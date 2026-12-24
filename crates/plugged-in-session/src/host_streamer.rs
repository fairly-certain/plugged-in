//! Live host streamer: QUIC I/O, ABR feedback, input injection, and cursor sampling.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use plugged_in_media::{
    CursorDatagram, CursorDatagramFilter, EncodedFrame, ReceiverVideoCapability, VideoModeRequest,
    clamp_negotiated_video_mode, now_monotonic_us,
};
use plugged_in_platform::{
    BufferProfile, HostCursorSampler, InputInjector, ModifierPolicy, NoopInjector,
};
use plugged_in_protocol::{
    ControlMessage, CursorOwner, CursorOwnershipDecision, INPUT_EVENT_WIRE_LEN, InputEvent,
    InputKind, ReceiverKeyState, resolve_cursor_ownership,
};
#[cfg(test)]
use plugged_in_transport::TransportSession;
use plugged_in_transport::{NetworkPath, NodeId, PathKind, QuicPeer, SessionRole, TrafficClass};

use crate::capture_loop::run_blocking_host_encoder;
use crate::config::{HostSourceMode, ScreenShareHost};
use crate::directory::{PeerDirectory, spawn_transport_probe};
use crate::media_send::{
    DeferredFlushReport, DeferredParityQueue, FrameSendError, HostRecoverySuppressor,
    PendingHostFrameTelemetry, commit_pending_frame_telemetry, effective_max_dgram, send_scheduled,
};
#[cfg(test)]
use crate::media_send::{SlicedSendReport, send_encoded_frame_sliced};
use crate::pairing::{MEDIA_PAIRING_TIMEOUT, dialer_pair_media, listener_pair_media};
use crate::recovery::{
    FirstPictureRecoveryConfig, ForcedIdrThrottle, GateAckOutcome, GenerationFencedAbrGate,
    next_stream_generation, wire_stream_gen,
};
use crate::runtime::{
    HostEndpointMode, RebindSources, emit_rebind_trace, network_path_code, rebind_endpoints,
    rebind_notice,
};
use crate::telemetry_hub::{TelemetryHub, input_kind_code};
use crate::{
    MAGIC_CLKP, MAGIC_CLKR, MAGIC_EXTM, MAGIC_SFEC, MAGIC_VACK, encode_vcfg_datagram,
    ephemeral_bind_for, telemetry,
};

/// Shared backpressured frame slicer + QUIC datagram sender used by BOTH macOS and Linux hosts,
/// generic over [`TransportSession`] so deterministic `SimSession` tests run the exact same code.
///
/// `max_dgram` must be queried per frame via [`effective_max_dgram`] right before calling.
/// Returns `Ok(SlicedSendReport)` on success.
#[cfg(test)]
pub(crate) async fn send_encoded_frame_backpressured<S: TransportSession>(
    media_session: &S,
    frame: &EncodedFrame,
    max_dgram: usize,
    fec_group_size: usize,
    include_ext_meta: bool,
) -> Result<SlicedSendReport, FrameSendError> {
    send_encoded_frame_sliced(
        media_session,
        frame,
        max_dgram,
        fec_group_size,
        include_ext_meta,
    )
    .await
}

/// Recover from a mid-session path-MTU shrink: the remaining slices of `frame` were already
/// aborted by the sender; surface a structured `host_oversized_datagram` drop and request a
/// recovery IDR. Never closes `media_session` or disturbs `ctrl_session`.
pub(crate) fn handle_host_oversized_datagram(
    host: &dyn ScreenShareHost,
    telemetry: &TelemetryHub,
    prod: &mut telemetry::FlightRecorderProducer,
    abr: &std::sync::Mutex<GenerationFencedAbrGate>,
    frame: &EncodedFrame,
    attempted: usize,
    max_allowed: Option<usize>,
) {
    let detail = format!(
        "Host media datagram ({attempted} B) exceeds live path max_datagram_size ({max_allowed:?}); remaining slices aborted and IDR requested"
    );
    host.on_drop_event(
        "host_oversized_datagram",
        frame.capture_seq,
        Some(frame.frame_id),
        &detail,
    );
    telemetry.record_drop(
        Some(prod),
        telemetry::TraceRole::Host,
        "host_oversized_datagram",
        frame.capture_seq,
        Some(frame.frame_id),
        &detail,
    );
    let _ = abr.lock().map(|mut g| g.request_manual_keyframe());
}

/// `PICR` cursor sampling cadence (120 Hz).
const CURSOR_TICK: Duration = Duration::from_micros(8_333);
/// Stop-flag poll cadence while the cursor is embedded in video (no `PICR` sampling).
const CURSOR_EMBEDDED_IDLE_TICK: Duration = Duration::from_millis(50);

/// The portal may downgrade an overlay request. Share its final answer with
/// the encoder, PICR sender and VCFG announcements before sending any frames.
#[derive(Clone)]
pub(crate) struct HostCursor {
    #[cfg(target_os = "linux")]
    pub(crate) requested: CursorOwner,
    #[cfg(target_os = "linux")]
    pub(crate) external: bool,
    #[cfg(target_os = "linux")]
    fallback: Arc<dyn HostCursorSampler>,
    resolved: Arc<std::sync::OnceLock<ResolvedCursor>>,
}

struct ResolvedCursor {
    sampler: Arc<dyn HostCursorSampler>,
    decision: CursorOwnershipDecision,
}

impl HostCursor {
    pub(crate) fn new(
        source: HostSourceMode,
        owner: Option<CursorOwner>,
        sampler: Option<Arc<dyn HostCursorSampler>>,
    ) -> Self {
        let requested = owner.unwrap_or(CursorOwner::PicrOverlay);
        #[cfg(target_os = "linux")]
        let supplied = sampler.is_some();
        let sampler = sampler.unwrap_or_else(plugged_in_platform::native_cursor_sampler);
        let decision = resolve_cursor_ownership(requested, sampler.supports_picr());
        let cursor = Self {
            #[cfg(target_os = "linux")]
            requested: if supplied { decision.owner } else { requested },
            #[cfg(target_os = "linux")]
            external: supplied && decision.cursor_separated,
            #[cfg(target_os = "linux")]
            fallback: sampler.clone(),
            resolved: Arc::default(),
        };
        if !cfg!(target_os = "linux") || source == HostSourceMode::Synthetic {
            cursor
                .resolved
                .get_or_init(|| ResolvedCursor { sampler, decision });
        }
        cursor
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn finish_linux(
        &self,
        capture: &plugged_in_platform::linux::LinuxScreenCastSession,
    ) -> CursorOwnershipDecision {
        self.resolve(capture.cursor_owner(), capture.cursor_sampler())
    }

    #[cfg(target_os = "linux")]
    fn resolve(
        &self,
        owner: CursorOwner,
        native: Option<Arc<dyn HostCursorSampler>>,
    ) -> CursorOwnershipDecision {
        self.resolved
            .get_or_init(|| {
                let sampler = native.unwrap_or_else(|| self.fallback.clone());
                let decision = resolve_cursor_ownership(owner, sampler.supports_picr());
                ResolvedCursor { sampler, decision }
            })
            .decision
    }

    pub(crate) fn decision(&self) -> Option<CursorOwnershipDecision> {
        self.resolved.get().map(|c| c.decision)
    }
}

/// Platform-agnostic `PICR` sender over the control session.
///
/// - [`CursorOwner::EmbeddedInVideo`]: emits one `embedded_in_video` datagram (never
///   `visible = true`), then idles until `stopped()`.
/// - [`CursorOwner::PicrOverlay`]: samples at 120 Hz and emits immediately on any change to
///   position, visibility, shape, `shape_id`, hotspot, scale, or owner (even while stationary).
///
/// `send` returns `false` once the session is closed, which ends the task.
pub(crate) fn spawn_cursor_sender<F, P>(
    cursor: HostCursor,
    active_display_id: Arc<AtomicU32>,
    stream_gen: u32,
    mut send: F,
    stopped: P,
) -> tokio::task::JoinHandle<()>
where
    F: FnMut(Bytes) -> bool + Send + 'static,
    P: Fn() -> bool + Send + Sync + 'static,
{
    tokio::spawn(async move {
        let ResolvedCursor { decision, sampler } = loop {
            if let Some(resolved) = cursor.resolved.get() {
                break resolved;
            }
            if stopped() {
                return;
            }
            tokio::time::sleep(CURSOR_TICK).await;
        };
        if decision.owner == CursorOwner::EmbeddedInVideo {
            let pkt = CursorDatagram::embedded_in_video(stream_gen, 1, 1).encode();
            if !send(Bytes::copy_from_slice(&pkt)) {
                return;
            }
            let mut idle = tokio::time::interval(CURSOR_EMBEDDED_IDLE_TICK);
            idle.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            while !stopped() {
                idle.tick().await;
            }
            return;
        }

        let mut emit_filter = CursorDatagramFilter::default();
        let mut cursor_seq: u32 = 0;
        let mut tick = tokio::time::interval(CURSOR_TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        while !stopped() {
            tick.tick().await;
            if stopped() {
                break;
            }
            let target_id = active_display_id.load(Ordering::Acquire);
            let target = (target_id != 0).then_some(target_id);
            let Some(sample) = sampler.sample(target) else {
                continue;
            };
            let candidate =
                CursorDatagram::from_sample(stream_gen, 1, cursor_seq.wrapping_add(1), &sample);
            if !emit_filter.should_emit(&candidate) {
                continue;
            }
            cursor_seq = candidate.seq;
            if !send(Bytes::copy_from_slice(&candidate.encode())) {
                break;
            }
        }
    })
}

/// Live host streamer: runs QUIC I/O, VACK ABR feedback, host-side `InputEvent` injection, and
/// 120 Hz `PICR` cursor metadata (single cursor owner) asynchronously while offloading blocking
/// capture & hardware HEVC encode to a dedicated OS thread feeding a bounded channel (`cap = 2`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_host_streamer_with_cursor(
    endpoint_mode: HostEndpointMode,
    source: HostSourceMode,
    host: Arc<dyn ScreenShareHost>,
    peer_directory: Arc<dyn PeerDirectory>,
    telemetry: Arc<TelemetryHub>,
    mut host_kf_rx: tokio::sync::mpsc::UnboundedReceiver<()>,
    host_stop: Arc<AtomicBool>,
    global_stop: Arc<AtomicBool>,
    use_noop_injector: bool,
    expected_client: Option<NodeId>,
    requested_video_mode: Option<VideoModeRequest>,
    receiver_video_capability: Option<ReceiverVideoCapability>,
    recovery_cfg: FirstPictureRecoveryConfig,
    rebind_sources: RebindSources,
    cfg_cursor_owner: Option<CursorOwner>,
    cfg_cursor_sampler: Option<Arc<dyn HostCursorSampler>>,
) {
    let cursor = HostCursor::new(source, cfg_cursor_owner, cfg_cursor_sampler);
    // `0` = primary/default display; the encoder thread stores the virtual display id.
    let active_display_id = Arc::new(AtomicU32::new(0));
    let label_addr = match endpoint_mode {
        HostEndpointMode::Dial { ctrl, .. } | HostEndpointMode::Listen { ctrl, .. } => ctrl,
    };
    let report_exit = |msg: String| {
        host.on_host_state(false, Some(label_addr), source, msg);
    };

    let mut effective_noop_injector = use_noop_injector;
    // Endpoints are kept for the whole session so a wake / network change can rebind them.
    let (ctrl_peer, media_peer, ctrl_session, media_session, peer_addr) = match endpoint_mode {
        HostEndpointMode::Dial {
            ctrl: target_ctrl,
            media: explicit_media,
        } => {
            let bind_any = ephemeral_bind_for(target_ctrl);
            let path = PathKind::classify_ip(target_ctrl.ip());

            let ctrl_peer = match QuicPeer::bind_with_options(
                bind_any,
                path,
                TrafficClass::InteractiveVoice,
                BufferProfile::Input,
            ) {
                Ok(p) => p,
                Err(e) => {
                    report_exit(format!("Host stopped: control bind failed ({e})"));
                    return;
                }
            };
            let media_peer = match QuicPeer::bind_with_options(
                bind_any,
                path,
                TrafficClass::InteractiveVideo,
                BufferProfile::Media,
            ) {
                Ok(p) => p,
                Err(e) => {
                    report_exit(format!("Host stopped: media bind failed ({e})"));
                    return;
                }
            };

            host.on_host_state(
                false,
                Some(target_ctrl),
                source,
                format!("Connecting to {target_ctrl} ({})...", source.label()),
            );

            let ctrl_session = match ctrl_peer
                .connect_with_role(target_ctrl, path, SessionRole::Input)
                .await
            {
                Ok(s) => s,
                Err(e) => {
                    report_exit(format!(
                        "Host stopped: control connect to {target_ctrl} failed ({e})"
                    ));
                    return;
                }
            };
            // Media leg: dial the port announced on the control leg (`MAGIC_MEDI`) or the
            // explicit media target, then prove the single-use binding token (`MAGIC_BIND`).
            let media_session = match dialer_pair_media(
                &ctrl_session,
                &media_peer,
                target_ctrl,
                explicit_media,
                path,
                MEDIA_PAIRING_TIMEOUT,
            )
            .await
            {
                Ok(s) => s,
                Err(e) => {
                    ctrl_session.close();
                    report_exit(format!(
                        "Host stopped: media pairing with {target_ctrl} failed ({e})"
                    ));
                    return;
                }
            };
            (
                ctrl_peer,
                media_peer,
                ctrl_session,
                media_session,
                target_ctrl,
            )
        }
        HostEndpointMode::Listen {
            ctrl: bind_ctrl,
            media: explicit_media_bind,
        } => {
            // Media leg binds an OS-assigned ephemeral port on the control IP unless an explicit
            // media address is configured (never `port + 1`).
            let bind_media =
                explicit_media_bind.unwrap_or_else(|| SocketAddr::new(bind_ctrl.ip(), 0));
            // If listening on wildcard `0.0.0.0` / `::`, use conservative Tailscale MTU cap
            // on the listener socket so inbound Tailscale mobile peers never hit a 1452 B MTU
            // blackhole before per-peer clamping.
            let bind_path = if bind_ctrl.ip().is_unspecified() {
                PathKind::Tailscale
            } else {
                PathKind::classify_ip(bind_ctrl.ip())
            };

            // Security invariant: NEVER open native OS input injection on an unauthenticated
            // host listener. Require mutual mTLS client certificate pinning (`expected_client`)
            // before allowing native injection.
            let (ctrl_peer, media_peer) = if let Some(client_id) = expected_client {
                let cp = match QuicPeer::bind_mutual_pinned(
                    bind_ctrl,
                    bind_path,
                    TrafficClass::InteractiveVoice,
                    BufferProfile::Input,
                    client_id,
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        report_exit(format!(
                            "Host stopped: pinned listen ctrl bind failed ({e})"
                        ));
                        return;
                    }
                };
                let mp = match QuicPeer::bind_mutual_pinned(
                    bind_media,
                    bind_path,
                    TrafficClass::InteractiveVideo,
                    BufferProfile::Media,
                    client_id,
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        report_exit(format!(
                            "Host stopped: pinned listen media bind failed ({e})"
                        ));
                        return;
                    }
                };
                (cp, mp)
            } else {
                if !effective_noop_injector {
                    effective_noop_injector = true;
                    host.on_notice(
                        "security: unauthenticated host listener cannot enable native OS input injection; falling back to NoopInjector (configure host_listener_expected_client for mutual mTLS control)".into(),
                    );
                }
                let cp = match QuicPeer::bind_with_options(
                    bind_ctrl,
                    bind_path,
                    TrafficClass::InteractiveVoice,
                    BufferProfile::Input,
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        report_exit(format!("Host stopped: listen ctrl bind failed ({e})"));
                        return;
                    }
                };
                let mp = match QuicPeer::bind_with_options(
                    bind_media,
                    bind_path,
                    TrafficClass::InteractiveVideo,
                    BufferProfile::Media,
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        report_exit(format!("Host stopped: listen media bind failed ({e})"));
                        return;
                    }
                };
                (cp, mp)
            };

            host.on_host_state(
                false,
                Some(bind_ctrl),
                source,
                format!(
                    "Listening for viewer on {bind_ctrl} ({})...",
                    source.label()
                ),
            );

            let (ctrl_session, media_session, remote) = loop {
                if host_stop.load(Ordering::Relaxed) || global_stop.load(Ordering::Relaxed) {
                    report_exit("Host sharing stopped".into());
                    return;
                }
                let ctrl_session = match tokio::time::timeout(
                    Duration::from_millis(200),
                    ctrl_peer.accept(),
                )
                .await
                {
                    Ok(Ok(Some(s))) => s,
                    Ok(Ok(None)) => {
                        report_exit("Host listener closed".into());
                        return;
                    }
                    Ok(Err(_)) | Err(_) => continue,
                };
                // Pair the media leg cryptographically via `MAGIC_MEDI` + single-use
                // `MAGIC_BIND` (never by `remote_addr().ip()`).
                match listener_pair_media(&ctrl_session, &media_peer, MEDIA_PAIRING_TIMEOUT).await {
                    Ok(ms) => {
                        let remote = ms.remote_addr();
                        break (ctrl_session, ms, remote);
                    }
                    Err(e) => {
                        ctrl_session.close();
                        host.on_notice(format!(
                            "Host media pairing failed ({e}); waiting for viewer"
                        ));
                    }
                }
            };
            (ctrl_peer, media_peer, ctrl_session, media_session, remote)
        }
    };

    spawn_transport_probe(
        Arc::clone(&peer_directory),
        Arc::clone(&host),
        Some(peer_addr.ip()),
    );

    host.on_host_state(
        true,
        Some(peer_addr),
        source,
        format!("Sharing {} -> {peer_addr}", source.label()),
    );

    let stream_generation = next_stream_generation();
    let wire_gen = wire_stream_gen(stream_generation);
    let negotiated_preview = clamp_negotiated_video_mode(
        requested_video_mode.unwrap_or_else(|| VideoModeRequest {
            width: 1920,
            height: 1080,
            fps: receiver_video_capability
                .map(|c| c.max_fps)
                .unwrap_or(60)
                .clamp(30, 120),
        }),
        receiver_video_capability.unwrap_or_default(),
    );
    if let Some(decision) = cursor.decision()
        && let Some(pkt) = encode_vcfg_datagram(
            wire_gen,
            negotiated_preview.width,
            negotiated_preview.height,
            negotiated_preview.fps,
            source == HostSourceMode::Virtual,
            decision.cursor_separated,
        )
    {
        let _ = ctrl_session.send_raw_datagram(pkt);
    }

    let mut abr_gate =
        GenerationFencedAbrGate::new(stream_generation, 20_000, 750, 35_000, recovery_cfg);
    let initial_rtt = media_session.rtt();
    if !initial_rtt.is_zero() {
        abr_gate.on_path_switch(
            now_monotonic_us(),
            Some(initial_rtt.as_secs_f64() * 1_000.0),
        );
    }
    let abr = Arc::new(std::sync::Mutex::new(abr_gate));
    let last_injected_input_seq = Arc::new(AtomicU64::new(0));
    let peer_supports_ext_meta = Arc::new(AtomicBool::new(false));
    let peer_supports_strided_fec = Arc::new(AtomicBool::new(false));
    let forced_idr_throttle = Arc::new(std::sync::Mutex::new(ForcedIdrThrottle::new()));

    let kf_gate_fwd = Arc::clone(&abr);
    let kf_task = tokio::spawn(async move {
        while host_kf_rx.recv().await.is_some() {
            if let Ok(mut g) = kf_gate_fwd.lock() {
                g.request_manual_keyframe();
            }
        }
    });

    // On macOS virtual-display hosts, claim the originating `VirtualDisplayBoundsGuard` owner
    // token BEFORE spawning `ack_task` and the encoder thread so this session's pinned injector
    // binds to its own owner immediately and cannot adopt a superseding session before valid
    // geometry arrives (R43 H5).
    #[cfg(target_os = "macos")]
    let initial_vd_bounds_guard = (source == HostSourceMode::Virtual)
        .then(plugged_in_platform::macos::inject::VirtualDisplayBoundsGuard::awaiting);
    #[cfg(target_os = "macos")]
    let initial_vd_awaiting_gen = initial_vd_bounds_guard
        .as_ref()
        .map(plugged_in_platform::macos::inject::VirtualDisplayBoundsGuard::awaiting_gen);

    // Host control receiver: VACK ABR feedback, CLKP RTT replies, EXTM/SFEC capability opt-in,
    // and 32-byte InputEvent injection.
    let abr_rx = Arc::clone(&abr);
    let ctrl_watch = ctrl_session.clone();
    let feedback_media = media_session.clone();
    let ctrl_host = Arc::clone(&host);
    let ctrl_tele = Arc::clone(&telemetry);
    let input_seq_rx = Arc::clone(&last_injected_input_seq);
    let ext_meta_rx = Arc::clone(&peer_supports_ext_meta);
    let strided_fec_rx = Arc::clone(&peer_supports_strided_fec);
    let idr_throttle_rx = Arc::clone(&forced_idr_throttle);
    let mut ack_flight_prod = telemetry.create_producer();
    let ack_task = tokio::spawn(async move {
        let mut injector: Box<dyn InputInjector> = if effective_noop_injector {
            Box::new(NoopInjector)
        } else {
            match plugged_in_platform::native_injector(ModifierPolicy::Physical) {
                Ok(mut inj) => {
                    if source == HostSourceMode::Virtual {
                        inj.set_require_explicit_display_bounds(true);
                        #[cfg(target_os = "macos")]
                        if let Some(awaiting_gen) = initial_vd_awaiting_gen {
                            inj.set_display_bounds_with_generation(
                                0.0,
                                0.0,
                                0.0,
                                0.0,
                                Some(awaiting_gen),
                            );
                        }
                    }
                    inj
                }
                Err(e) => {
                    ctrl_host.on_notice(format!(
                        "Host input injection unavailable ({e}); continuing video-only"
                    ));
                    Box::new(NoopInjector)
                }
            }
        };
        let mut key_state = ReceiverKeyState::default();
        let mut injected_count: u64 = 0;

        while let Ok(dgram) = ctrl_watch.recv_raw_datagram().await {
            if dgram.len() >= 4 && dgram[0..4] == MAGIC_EXTM {
                ext_meta_rx.store(true, Ordering::Release);
            } else if dgram.len() >= 4 && dgram[0..4] == MAGIC_SFEC {
                strided_fec_rx.store(true, Ordering::Release);
            } else if dgram.len() >= 12 && dgram[0..4] == MAGIC_CLKP {
                let t2_rx = now_monotonic_us();
                let mut reply = [0u8; 28];
                reply[0..4].copy_from_slice(&MAGIC_CLKR);
                reply[4..12].copy_from_slice(&dgram[4..12]);
                reply[12..20].copy_from_slice(&t2_rx.to_le_bytes());
                let t3_tx = now_monotonic_us();
                reply[20..28].copy_from_slice(&t3_tx.to_le_bytes());
                let _ = ctrl_watch.send_raw_datagram(Bytes::copy_from_slice(&reply));
            } else if dgram.len() > 4
                && dgram[0..4] == MAGIC_VACK
                && let Ok(ControlMessage::VideoAck(ack)) = ControlMessage::from_bytes(&dgram[4..])
            {
                let ce = feedback_media.stats().path.congestion_events;
                let accepted = abr_rx.lock().is_ok_and(|mut g| {
                    g.set_quic_congestion_events(ce);
                    matches!(
                        g.on_wire_video_ack(now_monotonic_us(), &ack),
                        GateAckOutcome::Accepted { .. }
                    )
                });
                if accepted
                    && !ack.needs_keyframe
                    && ack.last_decoded_frame > 0
                    && let Ok(mut throttle) = idr_throttle_rx.lock()
                {
                    throttle.on_idr_acked(ack.last_decoded_frame);
                }
            } else if dgram.len() == INPUT_EVENT_WIRE_LEN
                && let Some(ev) = InputEvent::decode(&dgram)
            {
                if ev.kind == InputKind::ReleaseAll {
                    let rx_us = now_monotonic_us();
                    let _ = injector.release_all(&mut key_state);
                    let inject_us = now_monotonic_us();
                    // Never clobber `last_injected_input_seq` with `ReleaseAll`'s synthetic
                    // 1..=3 burst sequence numbers.
                    let rec = telemetry::FlightRecord::input_trace(
                        inject_us,
                        telemetry::TraceRole::Host,
                        ev.seq,
                        input_kind_code(ev.kind),
                        0,
                        ev.ts_us,
                        0,
                        0,
                        rx_us,
                        inject_us,
                    );
                    if !ack_flight_prod.record(rec) {
                        ctrl_tele.record_flight(rec);
                    }
                    ctrl_tele.emit_record_if_tracing(rec);
                } else {
                    let rx_us = now_monotonic_us();
                    let should_inject = match ev.kind {
                        InputKind::KeyDown => key_state.on_key_down(ev.code as u8, rx_us).is_some(),
                        InputKind::KeyUp => key_state.on_key_up(ev.code as u8, rx_us).is_some(),
                        InputKind::MouseButton => key_state
                            .on_button(ev.code as u8, ev.val_a != 0, rx_us)
                            .is_some(),
                        _ => true,
                    };
                    if should_inject {
                        let inject_ok = injector.inject(&ev).is_ok();
                        let inject_us = now_monotonic_us();
                        if inject_ok {
                            if ev.seq > 0 {
                                input_seq_rx.fetch_max(ev.seq, Ordering::Release);
                            }
                            injected_count = injected_count.saturating_add(1);
                            if injected_count == 1 || injected_count.is_multiple_of(32) {
                                ctrl_host.on_host_injected_count(injected_count);
                            }
                            let rec = telemetry::FlightRecord::input_trace(
                                inject_us,
                                telemetry::TraceRole::Host,
                                ev.seq,
                                input_kind_code(ev.kind),
                                ev.code,
                                ev.ts_us,
                                0,
                                0,
                                rx_us,
                                inject_us,
                            );
                            if !ack_flight_prod.record(rec) {
                                ctrl_tele.record_flight(rec);
                            }
                            ctrl_tele.emit_record_if_tracing(rec);
                        }
                    }
                }
            }
        }
        let _ = injector.release_all(&mut key_state);
    });

    // `PICR` cursor metadata over `ctrl_session` (InteractiveVoice) rather than contending with
    // video bursts on `media_session`. Runs on every platform; the owner decides what is sent.
    let cursor_task = {
        let cur_ctrl = ctrl_session.clone();
        let cur_stop = Arc::clone(&host_stop);
        let g_stop = Arc::clone(&global_stop);
        spawn_cursor_sender(
            cursor.clone(),
            Arc::clone(&active_display_id),
            wire_gen,
            move |pkt| cur_ctrl.send_raw_datagram(pkt).is_ok(),
            move || cur_stop.load(Ordering::Relaxed) || g_stop.load(Ordering::Relaxed),
        )
    };

    let (frame_tx, mut frame_rx) = tokio::sync::mpsc::channel::<(EncodedFrame, usize, u64)>(2);
    let enc_abr = Arc::clone(&abr);
    let enc_input_seq = Arc::clone(&last_injected_input_seq);
    let enc_stop = Arc::clone(&host_stop);
    let enc_global_stop = Arc::clone(&global_stop);
    let enc_host = Arc::clone(&host);
    let enc_tele = Arc::clone(&telemetry);
    let enc_cursor = cursor.clone();
    let enc_display_id = Arc::clone(&active_display_id);

    let enc_thread = std::thread::Builder::new()
        .name("plugged-in-host-encode".into())
        .spawn(move || {
            run_blocking_host_encoder(
                peer_addr,
                source,
                frame_tx,
                enc_abr,
                enc_input_seq,
                enc_stop,
                enc_global_stop,
                enc_host,
                enc_tele,
                requested_video_mode,
                receiver_video_capability,
                enc_display_id,
                enc_cursor,
                #[cfg(target_os = "macos")]
                initial_vd_bounds_guard,
            );
        });

    if let Err(e) = enc_thread {
        host_stop.store(true, Ordering::SeqCst);
        ack_task.abort();
        kf_task.abort();
        cursor_task.abort();
        report_exit(format!(
            "Host stopped: failed to spawn encoder thread ({e})"
        ));
        return;
    }

    let mut host_tx_prod = telemetry.create_producer();
    let mut backpressure_since: Option<Instant> = None;
    let mut deferred_parity = DeferredParityQueue::default();
    let mut pending_frame_tele: Option<PendingHostFrameTelemetry> = None;
    let mut recovery_suppressor = HostRecoverySuppressor::default();
    let mut exit_reason = "Host sharing stopped".to_owned();
    // ~75 ms debounced wake / network-change rebind (`W3-03`; inert without sources).
    let mut rebind = rebind_sources.coordinator();
    let mut last_media_network_path: NetworkPath = media_session.network_path();
    while !host_stop.load(Ordering::Relaxed) && !global_stop.load(Ordering::Relaxed) {
        if ack_task.is_finished() {
            exit_reason = "Host control channel closed; stopping stream".into();
            break;
        }
        // A route change (e.g. `DirectLan` 5 ms -> `TailscaleDirect` 30 ms) re-anchors ABR
        // `min_rtt` at once instead of reading the higher base RTT as a standing queue.
        let current_path = media_session.network_path();
        if current_path != last_media_network_path {
            if let Ok(mut g) = abr.lock() {
                g.on_path_switch(now_monotonic_us(), None);
            }
            last_media_network_path = current_path;
        }
        let next_frame = tokio::select! {
            biased;
            ev = rebind.next_rebind() => {
                let started = Instant::now();
                let failures = rebind_endpoints(&[&ctrl_peer, &media_peer]).await;
                if let Ok(mut g) = abr.lock() {
                    g.on_path_switch(now_monotonic_us(), None);
                    g.request_manual_keyframe();
                }
                recovery_suppressor.clear();
                last_media_network_path = media_session.network_path();
                let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
                emit_rebind_trace(
                    &telemetry,
                    telemetry::TraceRole::Host,
                    network_path_code(&last_media_network_path),
                    &ev,
                    elapsed_us,
                    failures.len(),
                );
                host.on_notice(format!("host {}", rebind_notice(&ev, elapsed_us, &failures)));
                continue;
            }
            deadline = async {
                if let Some(deadline) = deferred_parity.next_deadline() {
                    tokio::time::sleep_until(deadline).await;
                    deadline
                } else {
                    std::future::pending::<tokio::time::Instant>().await
                }
            }, if !deferred_parity.is_empty() => {
                let report = deferred_parity
                    .flush_due(&media_session, tokio::time::Instant::now().max(deadline))
                    .await;
                if report.is_repeat || deferred_parity.is_empty() {
                    commit_pending_frame_telemetry(
                        &mut pending_frame_tele,
                        Some(&telemetry),
                        Some(&mut host_tx_prod),
                        report,
                    );
                }
                continue;
            }
            next = tokio::time::timeout(Duration::from_millis(25), frame_rx.recv()) => next,
        };
        match next_frame {
            Ok(Some((mut ef, fec_group, enc_start_us))) => {
                if host_stop.load(Ordering::Relaxed) || global_stop.load(Ordering::Relaxed) {
                    break;
                }
                if recovery_suppressor.should_suppress(ef.is_keyframe, Instant::now()) {
                    if ef.frame_id > 0 {
                        host.on_drop_event(
                            "host_backpressure",
                            ef.capture_seq,
                            Some(ef.frame_id),
                            "Host suppressed queued dependent P-frame while awaiting recovery IDR",
                        );
                        telemetry.record_drop(
                            Some(&mut host_tx_prod),
                            telemetry::TraceRole::Host,
                            "host_backpressure",
                            ef.capture_seq,
                            Some(ef.frame_id),
                            "Host suppressed queued dependent P-frame while awaiting recovery IDR",
                        );
                    }
                    continue;
                }
                let pre_report = deferred_parity
                    .flush_before_next_frame(&media_session, tokio::time::Instant::now())
                    .await;
                commit_pending_frame_telemetry(
                    &mut pending_frame_tele,
                    Some(&telemetry),
                    Some(&mut host_tx_prod),
                    pre_report,
                );
                let send_us = now_monotonic_us();
                ef.send_ts_us = send_us;
                let (abr_kbps, need_vcfg_reannounce) = if let Ok(g) = abr.lock() {
                    (
                        g.current_kbps(),
                        ef.is_keyframe && !g.is_first_picture_acknowledged(),
                    )
                } else {
                    (0, false)
                };
                if need_vcfg_reannounce
                    && let Some(pkt) = encode_vcfg_datagram(
                        wire_gen,
                        ef.width,
                        ef.height,
                        negotiated_preview.fps,
                        source == HostSourceMode::Virtual,
                        cursor.decision().is_some_and(|d| d.cursor_separated),
                    )
                {
                    let _ = ctrl_session.send_raw_datagram(pkt);
                }
                let include_ext = peer_supports_ext_meta.load(Ordering::Acquire);
                let strided_fec = peer_supports_strided_fec.load(Ordering::Acquire);
                // Query the live path datagram ceiling per frame (never cached at startup) so a
                // mid-session PMTU shrink is honoured on the very next frame.
                let max_dgram = effective_max_dgram(&media_session, peer_addr.ip());
                match send_scheduled(
                    &media_session,
                    &ef,
                    max_dgram,
                    fec_group,
                    include_ext,
                    strided_fec,
                    (abr_kbps > 0).then_some(abr_kbps),
                    None,
                )
                .await
                {
                    Ok(send_report) => {
                        backpressure_since = None;
                        if ef.is_keyframe {
                            recovery_suppressor.on_keyframe_sent();
                            if let Ok(mut throttle) = forced_idr_throttle.lock() {
                                throttle.on_idr_sent(Instant::now(), ef.frame_id);
                            }
                        }
                        let armed_repeat = send_report.deferred_parity_repeat
                            && !send_report.deferred_parity.is_empty();
                        if !send_report.deferred_parity.is_empty() {
                            deferred_parity.schedule(
                                tokio::time::Instant::now(),
                                send_report.deferred_parity,
                                send_report.deferred_parity_repeat,
                            );
                        }
                        let tx_done_us = now_monotonic_us();
                        if ef.frame_id > 0 {
                            let origin_us = if ef.source_pts_us > 0 {
                                ef.source_pts_us
                            } else {
                                ef.capture_ts_us
                            };
                            let pts_to_deq_us = ef.capture_ts_us.saturating_sub(origin_us);
                            let enc_in_us = if enc_start_us >= ef.capture_ts_us {
                                enc_start_us
                            } else {
                                ef.capture_ts_us
                            };
                            let deq_to_enc_us = enc_in_us.saturating_sub(ef.capture_ts_us);
                            let enc_end_us = if ef.encode_done_us >= enc_in_us {
                                ef.encode_done_us
                            } else {
                                send_us
                            };
                            let encode_us = enc_end_us.saturating_sub(enc_in_us);
                            let ch_queue_us = send_us.saturating_sub(enc_end_us);
                            let quic_tx_us = tx_done_us.saturating_sub(send_us);
                            let host_total_us = tx_done_us.saturating_sub(origin_us);
                            let wire_bytes = ef.hvcc_payload.len().min(u32::MAX as usize) as u32;
                            let rec = telemetry::FlightRecord::frame_host(
                                tx_done_us,
                                ef.capture_seq,
                                ef.frame_id,
                                ef.is_keyframe,
                                false,
                                wire_bytes,
                                send_report.wire_with_fec_bytes,
                                send_report.slice_count,
                                fec_group as u32,
                                abr_kbps,
                                ef.last_injected_input_seq,
                                origin_us,
                                host_total_us,
                            );
                            let stages_rec = telemetry::FlightRecord::host_stages(
                                tx_done_us,
                                ef.frame_id,
                                pts_to_deq_us.min(u64::from(u32::MAX)) as u32,
                                deq_to_enc_us.min(u64::from(u32::MAX)) as u32,
                                0,
                                encode_us.min(u64::from(u32::MAX)) as u32,
                                0,
                                ch_queue_us.min(u64::from(u32::MAX)) as u32,
                                quic_tx_us.min(u64::from(u32::MAX)) as u32,
                            );
                            let entry = PendingHostFrameTelemetry::new(
                                rec,
                                stages_rec,
                                pts_to_deq_us,
                                deq_to_enc_us,
                                encode_us,
                                ch_queue_us,
                                quic_tx_us,
                            );
                            if armed_repeat {
                                commit_pending_frame_telemetry(
                                    &mut pending_frame_tele,
                                    Some(&telemetry),
                                    Some(&mut host_tx_prod),
                                    DeferredFlushReport::default(),
                                );
                                pending_frame_tele = Some(entry);
                            } else {
                                entry.emit(&telemetry, Some(&mut host_tx_prod), 0, 0);
                            }
                        }
                    }
                    Err(FrameSendError::OversizedDatagram {
                        attempted,
                        max_allowed,
                    }) => {
                        // Live MTU shrank mid-frame: the rest of this frame was aborted. Keep both
                        // sessions open, record the drop, and request a recovery IDR; the next
                        // frame re-queries `max_datagram_size()` and slices to the new ceiling.
                        backpressure_since = None;
                        deferred_parity.clear();
                        commit_pending_frame_telemetry(
                            &mut pending_frame_tele,
                            Some(&telemetry),
                            Some(&mut host_tx_prod),
                            DeferredFlushReport::default(),
                        );
                        recovery_suppressor.arm(Instant::now());
                        handle_host_oversized_datagram(
                            host.as_ref(),
                            telemetry.as_ref(),
                            &mut host_tx_prod,
                            abr.as_ref(),
                            &ef,
                            attempted,
                            max_allowed,
                        );
                    }
                    Err(FrameSendError::Backpressure) => {
                        // Shed this frame and force recovery IDR rather than killing mobile/DERP
                        // sessions on a transient 50–165 ms DTIM/handover stall.
                        deferred_parity.clear();
                        commit_pending_frame_telemetry(
                            &mut pending_frame_tele,
                            Some(&telemetry),
                            Some(&mut host_tx_prod),
                            DeferredFlushReport::default(),
                        );
                        host.on_drop_event(
                            "host_backpressure",
                            ef.capture_seq,
                            Some(ef.frame_id),
                            "Host media send backpressure stall (>50 ms); frame shed and IDR requested",
                        );
                        telemetry.record_drop(
                            Some(&mut host_tx_prod),
                            telemetry::TraceRole::Host,
                            "host_backpressure",
                            ef.capture_seq,
                            Some(ef.frame_id),
                            "Host media send backpressure stall (>50 ms); frame shed and IDR requested",
                        );
                        let allow_idr = forced_idr_throttle.lock().is_ok_and(|mut throttle| {
                            throttle.allow_congested_idr(Instant::now(), media_session.rtt())
                        });
                        if allow_idr && let Ok(mut g) = abr.lock() {
                            g.request_manual_keyframe();
                            recovery_suppressor.arm(Instant::now());
                        }
                        let started = backpressure_since.get_or_insert_with(Instant::now);
                        if started.elapsed() >= Duration::from_secs(3) {
                            exit_reason = "Host media sustained backpressure timeout (>3s)".into();
                            break;
                        }
                    }
                    Err(FrameSendError::Disconnected | FrameSendError::Rejected) => {
                        host.on_drop_event(
                            "host_backpressure",
                            ef.capture_seq,
                            Some(ef.frame_id),
                            "Host media connection closed during send",
                        );
                        telemetry.record_drop(
                            Some(&mut host_tx_prod),
                            telemetry::TraceRole::Host,
                            "host_backpressure",
                            ef.capture_seq,
                            Some(ef.frame_id),
                            "Host media connection closed during send",
                        );
                        exit_reason = "Host media send disconnect".into();
                        break;
                    }
                }
            }
            Ok(None) => {
                exit_reason = "Host encoder thread exited".into();
                break;
            }
            Err(_) => {}
        }
    }

    let shutdown_report = if !deferred_parity.is_empty() && !media_session.is_closed() {
        deferred_parity.flush_for_shutdown(&media_session).await
    } else {
        deferred_parity.clear();
        DeferredFlushReport::default()
    };
    commit_pending_frame_telemetry(
        &mut pending_frame_tele,
        Some(&telemetry),
        Some(&mut host_tx_prod),
        shutdown_report,
    );
    host_stop.store(true, Ordering::SeqCst);
    // Allow QUIC transport a brief flush window so the final logged `FrameHost` datagrams
    // leave the socket before `media_session` drops and sends `CONNECTION_CLOSE`.
    tokio::time::sleep(Duration::from_millis(30)).await;
    ack_task.abort();
    kf_task.abort();
    cursor_task.abort();
    report_exit(exit_reason);
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use plugged_in_media::{FrameReassembler, VideoCodec, VideoFrame};
    use plugged_in_protocol::hid::HidKey;
    use plugged_in_transport::{NetProfile, SimSession};

    use super::*;
    use crate::config::FramePresentation;
    use crate::media_send::MIN_EFFECTIVE_MAX_DGRAM;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_cursor_waits_for_the_portal_and_honours_fallback() {
        use plugged_in_platform::MockCursorSampler;
        let cursor = HostCursor::new(HostSourceMode::Display, None, None);
        assert!(cursor.decision().is_none());
        assert_eq!(cursor.requested, CursorOwner::PicrOverlay);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let task = spawn_cursor_sender(
            cursor.clone(),
            Arc::default(),
            9,
            move |bytes| tx.send(CursorDatagram::decode(&bytes).unwrap()).is_ok(),
            || false,
        );
        tokio::time::sleep(CURSOR_TICK * 2).await;
        assert!(rx.try_recv().is_err());
        let decision = cursor.resolve(CursorOwner::EmbeddedInVideo, None);
        assert!(decision.capture_shows_cursor && !decision.cursor_separated);
        let packet = tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(packet, CursorDatagram::embedded_in_video(9, 1, 1));
        task.abort();

        let unsupported = HostCursor::new(
            HostSourceMode::Virtual,
            None,
            Some(Arc::new(MockCursorSampler::unsupported())),
        );
        assert_eq!(unsupported.requested, CursorOwner::EmbeddedInVideo);
        assert!(!unsupported.external);
        assert!(
            HostCursor::new(HostSourceMode::Synthetic, None, None)
                .decision()
                .is_some()
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires approved monitor, PipeWire metadata, and VA-API HEVC"]
    async fn monitor_cursor_alongside_video() {
        use plugged_in_media::linux::{LinuxEncoderSource, LinuxVaapiHevcEncoder};
        use plugged_in_media::{ColorMatrix, EncoderConfig, PixelFormat};
        use plugged_in_platform::linux::{
            LinuxScreenCastSession, PendingLinuxScreenCast, ScreenCastMode,
            has_persisted_screencast_token,
        };

        assert!(has_persisted_screencast_token());
        for (warm, owner) in [
            (false, CursorOwner::PicrOverlay),
            (true, CursorOwner::PicrOverlay),
            (false, CursorOwner::EmbeddedInVideo),
        ] {
            let cursor = HostCursor::new(HostSourceMode::Display, Some(owner), None);
            let mut session = if warm {
                PendingLinuxScreenCast::prestart_stream(cursor.requested, cursor.external)
                    .expect("prestart")
                    .finish(None)
            } else {
                LinuxScreenCastSession::start_for_stream(
                    ScreenCastMode::Monitor,
                    cursor.requested,
                    cursor.external,
                    None,
                )
            }
            .expect("restore approved monitor");
            let decision = cursor.finish_linux(&session);
            assert_eq!(decision.owner, owner);
            let source = LinuxEncoderSource::PipeWire {
                fd: session.take_pipewire_fd().unwrap(),
                node_id: session.node_id(),
            };
            let encoder = LinuxVaapiHevcEncoder::new(
                EncoderConfig {
                    width: 1920,
                    height: 1080,
                    fps: 60,
                    target_bitrate_bps: 20_000_000,
                    codec: VideoCodec::Hevc,
                    pixel_format: PixelFormat::Nv12,
                    matrix: ColorMatrix::Bt709Full,
                    data_rate_limit_multiplier: None,
                },
                source,
            )
            .unwrap();
            let frame = encoder
                .recv_timeout(Duration::from_secs(5))
                .expect("frame")
                .unwrap();
            assert!(frame.is_keyframe);
            assert!(!session.cursor_failed());
            assert_eq!(
                session.cursor_sampler().is_some(),
                decision.cursor_separated
            );
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let sender = spawn_cursor_sender(
                cursor,
                Arc::default(),
                9,
                move |bytes| {
                    tx.send(CursorDatagram::decode(&bytes).unwrap()).unwrap();
                    false
                },
                || false,
            );
            let packet = tokio::time::timeout(Duration::from_secs(1), rx.recv())
                .await
                .unwrap()
                .unwrap();
            sender.await.unwrap();
            assert_eq!(packet.owner, owner);
            assert!(owner.enforces_single_owner(decision.capture_shows_cursor, packet.visible));
            eprintln!("warm={warm} owner={owner:?} visible={}", packet.visible);
        }
    }

    #[derive(Default)]
    struct DropSink {
        drops: Mutex<Vec<(&'static str, Option<u32>)>>,
    }

    impl ScreenShareHost for DropSink {
        fn on_video_frame(&self, _frame: &VideoFrame, _is_warmup: bool) -> FramePresentation {
            FramePresentation::default()
        }

        fn on_drop_event(
            &self,
            stage: &'static str,
            _capture_seq: u64,
            frame_id: Option<u32>,
            _detail: &str,
        ) {
            if let Ok(mut g) = self.drops.lock() {
                g.push((stage, frame_id));
            }
        }
    }

    fn synthetic_frame(frame_id: u32, keyframe: bool, payload_len: usize) -> EncodedFrame {
        EncodedFrame {
            frame_id,
            capture_seq: u64::from(frame_id),
            capture_ts_us: 1_000 + u64::from(frame_id) * 16_666,
            source_pts_us: 0,
            encode_done_us: 0,
            last_injected_input_seq: 0,
            send_ts_us: 0,
            first_slice_rx_us: 0,
            fec_recovered: false,
            width: 1920,
            height: 1080,
            codec: VideoCodec::Hevc,
            is_keyframe: keyframe,
            param_sets: None,
            hvcc_payload: (0..payload_len)
                .map(|i| ((i * 31) ^ frame_id as usize) as u8)
                .collect(),
        }
    }

    /// Drain every media datagram currently queued on `rx` into `reasm`, returning the largest
    /// slice size seen and the completed frame ids.
    async fn drain_media(rx: &SimSession, reasm: &mut FrameReassembler) -> (usize, Vec<u32>) {
        let mut max_len = 0usize;
        let mut completed = Vec::new();
        while let Ok(Ok(d)) =
            tokio::time::timeout(Duration::from_millis(20), rx.recv_raw_datagram()).await
        {
            max_len = max_len.max(d.len());
            if let Ok(Some(ef)) = reasm.push_datagram_bytes(d) {
                completed.push(ef.frame_id);
            }
        }
        (max_len, completed)
    }

    #[tokio::test]
    async fn mid_session_mtu_shrink_1452_to_1200_recovers_video_and_preserves_input() {
        // Separate `VO` control pair and `VI` media pair (dual-channel split).
        let (ctrl_tx, ctrl_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 11);
        let (media_tx, media_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 12);
        media_tx.set_max_datagram_size(1452);
        let lan_remote: std::net::IpAddr = "192.168.0.20".parse().expect("ip");

        let sink = DropSink::default();
        let telemetry = TelemetryHub::in_memory();
        let mut prod = telemetry.create_producer();
        let abr = std::sync::Mutex::new(GenerationFencedAbrGate::new(
            next_stream_generation(),
            20_000,
            750,
            35_000,
            FirstPictureRecoveryConfig::default(),
        ));
        // Consume any start-up keyframe request so the post-shrink request is observable.
        let _ = abr
            .lock()
            .map(|mut g| g.poll_action(now_monotonic_us(), false));

        // Concurrent `VO` input stream: KeyDown / MouseAbs / KeyUp triples.
        let input_rx_task = tokio::spawn(async move {
            let mut key_state = ReceiverKeyState::default();
            let mut received = 0u64;
            while let Ok(Ok(ev)) =
                tokio::time::timeout(Duration::from_millis(300), ctrl_rx.recv_input_datagram())
                    .await
            {
                received += 1;
                let now = now_monotonic_us();
                match ev.kind {
                    InputKind::KeyDown => {
                        let _ = key_state.on_key_down(ev.code as HidKey, now);
                    }
                    InputKind::KeyUp => {
                        let _ = key_state.on_key_up(ev.code as HidKey, now);
                    }
                    _ => {}
                }
            }
            (received, key_state.has_held_inputs())
        });
        let input_tx_task = {
            let ctrl_tx = ctrl_tx.clone();
            tokio::spawn(async move {
                let mut sent = 0u64;
                let mut seq = 0u64;
                for i in 0..40u16 {
                    for (kind, code, a, b) in [
                        (InputKind::KeyDown, 0x04 + (i % 8), 1, 0),
                        (InputKind::MouseAbs, 0, i32::from(i) * 100, 32_768),
                        (InputKind::KeyUp, 0x04 + (i % 8), 0, 0),
                    ] {
                        seq += 1;
                        let ev = InputEvent::new(seq, now_monotonic_us(), kind, code, a, b);
                        ctrl_tx.send_input_datagram(&ev).expect("VO input send");
                        sent += 1;
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                sent
            })
        };

        let mut reasm = FrameReassembler::new(6);

        // Frame 1 at the full 1452 B path ceiling (keyframe).
        let max1 = effective_max_dgram(&media_tx, lan_remote);
        assert_eq!(max1, 1452);
        let f1 = synthetic_frame(1, true, 20_000);
        let sent1 = send_encoded_frame_backpressured(&media_tx, &f1, max1, 8, true)
            .await
            .expect("frame 1 sends cleanly at 1452");
        assert!(sent1.slice_count > 1);
        assert!(sent1.wire_with_fec_bytes >= f1.hvcc_payload.len() as u32);
        let (max_len1, done1) = drain_media(&media_rx, &mut reasm).await;
        assert!(max_len1 <= 1452, "slice {max_len1} B exceeds 1452");
        assert_eq!(done1, vec![1]);

        // Path MTU shrinks to 1200 right as frame 2 is sliced against the stale 1452 ceiling:
        // its very first slice must fail with OversizedDatagram and abort the rest of the frame.
        media_tx.set_max_datagram_size(1200);
        let tx_before = media_tx.stats().udp_tx.datagrams;
        let f2 = synthetic_frame(2, false, 20_000);
        let err = send_encoded_frame_backpressured(&media_tx, &f2, max1, 8, true)
            .await
            .expect_err("stale-ceiling frame must fail");
        let FrameSendError::OversizedDatagram {
            attempted,
            max_allowed,
        } = err
        else {
            panic!("expected OversizedDatagram, got {err:?}");
        };
        assert!(attempted > 1200, "attempted {attempted}");
        assert_eq!(max_allowed, Some(1200));
        assert_eq!(
            media_tx.stats().udp_tx.datagrams,
            tx_before,
            "no further slice of the oversized frame may be sent"
        );
        handle_host_oversized_datagram(
            &sink,
            &telemetry,
            &mut prod,
            &abr,
            &f2,
            attempted,
            max_allowed,
        );
        assert!(
            !media_tx.is_closed() && !ctrl_tx.is_closed(),
            "no disconnect"
        );
        assert!(
            sink.drops
                .lock()
                .expect("drops")
                .contains(&("host_oversized_datagram", Some(2)))
        );
        let poll = abr
            .lock()
            .map(|mut g| g.poll_action(now_monotonic_us(), false))
            .expect("abr lock");
        assert!(poll.force_keyframe, "recovery IDR must be requested");
        telemetry.drain_producers();
        let recorded = telemetry
            .flight_recorder()
            .to_trace_events("test")
            .into_iter()
            .any(|ev| {
                matches!(
                    ev.event,
                    telemetry::TraceEventKind::DropEvent {
                        stage: telemetry::DropStage::HostOversizedDatagram,
                        frame_id: Some(2),
                        ..
                    }
                )
            });
        assert!(
            recorded,
            "host_oversized_datagram must be in the flight recorder"
        );

        // Subsequent frames re-query the live ceiling (1200): IDR first, then P-frames.
        let mut completed = Vec::new();
        let mut max_len = 0usize;
        for fid in 3..=12u32 {
            let max_dgram = effective_max_dgram(&media_tx, lan_remote);
            assert_eq!(max_dgram, 1200);
            let f = synthetic_frame(fid, fid == 3, 9_000);
            send_encoded_frame_backpressured(&media_tx, &f, max_dgram, 8, true)
                .await
                .expect("post-shrink frame sends cleanly");
            let (m, done) = drain_media(&media_rx, &mut reasm).await;
            max_len = max_len.max(m);
            completed.extend(done);
        }
        assert!(
            max_len <= 1200,
            "post-shrink slice {max_len} B exceeds 1200"
        );
        assert_eq!(completed, (3..=12).collect::<Vec<_>>());
        let stats = reasm.stats();
        assert!(
            stats.frames_dropped_incomplete + stats.frames_lost_whole <= 1,
            "at most the single aborted frame may be lost across the transition: {stats:?}"
        );

        // Floor: the ceiling never collapses below header + minimum payload.
        media_tx.set_max_datagram_size(40);
        assert_eq!(
            effective_max_dgram(&media_tx, lan_remote),
            MIN_EFFECTIVE_MAX_DGRAM
        );
        // Tailscale remotes clamp to the safe 1162 B ceiling.
        media_tx.set_max_datagram_size(1452);
        assert_eq!(
            effective_max_dgram(&media_tx, "100.100.1.2".parse().expect("ip")),
            crate::TAILSCALE_SAFE_MAX_DGRAM
        );

        let sent = input_tx_task.await.expect("input tx");
        let (received, stuck) = input_rx_task.await.expect("input rx");
        assert_eq!(
            received, sent,
            "0 input drops on VO across the media MTU shrink"
        );
        assert!(!stuck, "0 stuck keys");
    }
}
