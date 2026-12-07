//! Live host streamer: QUIC I/O, ABR feedback, input injection, and cursor sampling.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
#[cfg(target_os = "macos")]
use plugged_in_media::CursorDatagram;
use plugged_in_media::{
    EncodedFrame, ReceiverVideoCapability, SliceConfig, VideoModeRequest,
    clamp_negotiated_video_mode, now_monotonic_us, slice_encoded_frame_cb_with_ext,
};
use plugged_in_platform::{BufferProfile, InputInjector, ModifierPolicy, NoopInjector};
use plugged_in_protocol::{
    ControlMessage, INPUT_EVENT_WIRE_LEN, InputEvent, InputKind, ReceiverKeyState,
};
use plugged_in_transport::{NodeId, PathKind, PeerSession, QuicPeer, SessionRole, TrafficClass};

use crate::capture_loop::run_blocking_host_encoder;
use crate::config::{HostSourceMode, ScreenShareHost};
use crate::directory::{PeerDirectory, spawn_transport_probe};
use crate::recovery::{
    FirstPictureRecoveryConfig, GenerationFencedAbrGate, next_stream_generation, wire_stream_gen,
};
use crate::runtime::HostEndpointMode;
use crate::telemetry_hub::{TelemetryHub, input_kind_code};
use crate::{
    MAGIC_CLKP, MAGIC_CLKR, MAGIC_EXTM, MAGIC_VACK, TAILSCALE_SAFE_MAX_DGRAM, encode_vcfg_datagram,
    ephemeral_bind_for, telemetry,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SendFrameError {
    /// Transient send-buffer backpressure stall (> 50 ms): shed this frame and request IDR
    /// instead of killing a mobile/DERP session on a single Wi-Fi DTIM or cellular spike.
    Backpressure,
    /// Underlying QUIC connection closed or errored.
    Disconnected,
}

/// Shared backpressured frame slicer + QUIC datagram sender used by BOTH macOS and Linux hosts.
/// Returns `Ok(slice_count)` on success.
async fn send_encoded_frame_backpressured(
    media_session: &PeerSession,
    frame: &EncodedFrame,
    max_dgram: usize,
    fec_group_size: usize,
    include_ext_meta: bool,
) -> Result<u16, SendFrameError> {
    let mut pending = Vec::new();
    let mut send_failed = false;
    let mut slice_count: u16 = 0;
    slice_encoded_frame_cb_with_ext(
        frame,
        max_dgram,
        SliceConfig { fec_group_size },
        include_ext_meta,
        |slice| {
            slice_count = slice_count.saturating_add(1);
            if send_failed {
                return;
            }
            if pending.is_empty()
                && media_session.datagram_send_buffer_space() >= slice.len() + 4096
            {
                if media_session.send_raw_datagram(slice).is_err() {
                    send_failed = true;
                }
            } else {
                pending.push(slice);
            }
        },
    );
    if send_failed {
        return Err(SendFrameError::Disconnected);
    }
    for slice in pending {
        let wait_deadline = Instant::now() + Duration::from_millis(50);
        while media_session.datagram_send_buffer_space() < slice.len() + 4096 {
            if Instant::now() >= wait_deadline {
                return Err(SendFrameError::Backpressure);
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        if media_session.send_raw_datagram(slice).is_err() {
            return Err(SendFrameError::Disconnected);
        }
    }
    Ok(slice_count)
}

/// Live host streamer: runs QUIC I/O, VACK ABR feedback, host-side `InputEvent` injection, and
/// 120 Hz real cursor sampling asynchronously while offloading blocking capture & hardware HEVC
/// encode to a dedicated OS thread feeding a bounded channel (`cap = 2`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_host_streamer(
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
) {
    let label_addr = match endpoint_mode {
        HostEndpointMode::Dial(addr) | HostEndpointMode::Listen(addr) => addr,
    };
    let report_exit = |msg: String| {
        host.on_host_state(false, Some(label_addr), source, msg);
    };

    let mut effective_noop_injector = use_noop_injector;
    let (ctrl_session, media_session, peer_addr) = match endpoint_mode {
        HostEndpointMode::Dial(target_ctrl) => {
            if target_ctrl.port() == u16::MAX {
                report_exit("Host stopped: port 65535 cannot allocate media port +1".into());
                return;
            }
            let target_media = SocketAddr::new(target_ctrl.ip(), target_ctrl.port() + 1);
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
            let media_session = match media_peer
                .connect_with_role(target_media, path, SessionRole::Media)
                .await
            {
                Ok(s) => s,
                Err(e) => {
                    report_exit(format!(
                        "Host stopped: media connect to {target_media} failed ({e})"
                    ));
                    return;
                }
            };
            (ctrl_session, media_session, target_ctrl)
        }
        HostEndpointMode::Listen(bind_ctrl) => {
            if bind_ctrl.port() == u16::MAX {
                report_exit("Host stopped: listen port 65535 cannot allocate media port +1".into());
                return;
            }
            let bind_media = SocketAddr::new(bind_ctrl.ip(), bind_ctrl.port() + 1);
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
                        report_exit(format!("Host stopped: pinned listen ctrl bind failed ({e})"));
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
                        report_exit(format!("Host stopped: pinned listen media bind failed ({e})"));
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
                format!("Listening for viewer on {bind_ctrl} ({})...", source.label()),
            );

            loop {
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
                let expected_ip = ctrl_session.remote_addr().ip();
                match tokio::time::timeout(Duration::from_secs(5), media_peer.accept()).await {
                    Ok(Ok(Some(ms))) if ms.remote_addr().ip() == expected_ip => {
                        let remote = ms.remote_addr();
                        break (ctrl_session, ms, remote);
                    }
                    Ok(Ok(None)) => {
                        report_exit("Host media listener closed".into());
                        return;
                    }
                    _ => continue,
                }
            }
        }
    };

    let peer_path = PathKind::classify_ip(peer_addr.ip());
    let mut max_dgram = media_session
        .max_datagram_size()
        .unwrap_or(TAILSCALE_SAFE_MAX_DGRAM);
    if peer_path == PathKind::Tailscale {
        max_dgram = max_dgram.min(TAILSCALE_SAFE_MAX_DGRAM);
    }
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
        requested_video_mode.unwrap_or(VideoModeRequest {
            width: 1920,
            height: 1080,
            fps: 60,
        }),
        receiver_video_capability.unwrap_or_default(),
    );
    if let Some(pkt) = encode_vcfg_datagram(
        wire_gen,
        negotiated_preview.width,
        negotiated_preview.height,
        negotiated_preview.fps,
        source == HostSourceMode::Virtual,
        cfg!(target_os = "macos"),
    ) {
        let _ = ctrl_session.send_raw_datagram(pkt);
    }

    let abr = Arc::new(std::sync::Mutex::new(GenerationFencedAbrGate::new(
        stream_generation,
        20_000,
        750,
        35_000,
        recovery_cfg,
    )));
    let last_injected_input_seq = Arc::new(AtomicU64::new(0));
    let peer_supports_ext_meta = Arc::new(AtomicBool::new(false));

    let kf_gate_fwd = Arc::clone(&abr);
    let kf_task = tokio::spawn(async move {
        while host_kf_rx.recv().await.is_some() {
            if let Ok(mut g) = kf_gate_fwd.lock() {
                g.request_manual_keyframe();
            }
        }
    });

    // Host control receiver: VACK ABR feedback, CLKP RTT replies, EXTM capability opt-in,
    // and 32-byte InputEvent injection.
    let abr_rx = Arc::clone(&abr);
    let ctrl_watch = ctrl_session.clone();
    let ctrl_host = Arc::clone(&host);
    let ctrl_tele = Arc::clone(&telemetry);
    let input_seq_rx = Arc::clone(&last_injected_input_seq);
    let ext_meta_rx = Arc::clone(&peer_supports_ext_meta);
    let mut ack_flight_prod = telemetry.create_producer();
    let ack_task = tokio::spawn(async move {
        let mut injector: Box<dyn InputInjector> = if effective_noop_injector {
            Box::new(NoopInjector)
        } else {
            match plugged_in_platform::native_injector(ModifierPolicy::Physical) {
                Ok(inj) => inj,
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
                && let Ok(mut g) = abr_rx.lock()
            {
                let _ = g.on_wire_video_ack(now_monotonic_us(), &ack);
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

    // Send 120 Hz `PICR` cursor updates over `ctrl_session` (InteractiveVoice) rather than
    // contending with video bursts on `media_session`.
    #[cfg(target_os = "macos")]
    let cursor_task = {
        let cur_ctrl = ctrl_session.clone();
        let cur_stop = Arc::clone(&host_stop);
        let g_stop = Arc::clone(&global_stop);
        tokio::spawn(async move {
            let mut cursor_seq: u32 = 0;
            let mut last_sent: Option<(u16, u16, bool)> = None;
            let mut tick = tokio::time::interval(Duration::from_micros(8_333));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            while !cur_stop.load(Ordering::Relaxed) && !g_stop.load(Ordering::Relaxed) {
                tick.tick().await;
                let bounds = plugged_in_platform::macos::main_display_bounds();
                let Some((cx, cy)) = plugged_in_platform::macos::current_cursor_pos() else {
                    continue;
                };
                if bounds.width <= 1.0 || bounds.height <= 1.0 {
                    continue;
                }
                let nx = ((cx - bounds.x) / bounds.width).clamp(0.0, 1.0) as f32;
                let ny = ((cy - bounds.y) / bounds.height).clamp(0.0, 1.0) as f32;
                let visible = plugged_in_platform::macos::is_cursor_visible();
                let qx = (nx * 65535.0).round() as u16;
                let qy = (ny * 65535.0).round() as u16;
                if last_sent == Some((qx, qy, visible)) {
                    continue;
                }
                last_sent = Some((qx, qy, visible));
                cursor_seq = cursor_seq.wrapping_add(1);
                let pkt = CursorDatagram::from_norm(1, 1, cursor_seq, 1, visible, nx, ny).encode();
                if cur_ctrl
                    .send_raw_datagram(Bytes::copy_from_slice(&pkt))
                    .is_err()
                {
                    break;
                }
            }
        })
    };

    let (frame_tx, mut frame_rx) = tokio::sync::mpsc::channel::<(EncodedFrame, usize, u64)>(2);
    let enc_abr = Arc::clone(&abr);
    let enc_input_seq = Arc::clone(&last_injected_input_seq);
    let enc_stop = Arc::clone(&host_stop);
    let enc_global_stop = Arc::clone(&global_stop);
    let enc_host = Arc::clone(&host);
    let enc_tele = Arc::clone(&telemetry);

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
            );
        });

    if let Err(e) = enc_thread {
        host_stop.store(true, Ordering::SeqCst);
        ack_task.abort();
        kf_task.abort();
        #[cfg(target_os = "macos")]
        cursor_task.abort();
        report_exit(format!("Host stopped: failed to spawn encoder thread ({e})"));
        return;
    }

    let mut host_tx_prod = telemetry.create_producer();
    let mut backpressure_since: Option<Instant> = None;
    let mut exit_reason = "Host sharing stopped".to_owned();
    while !host_stop.load(Ordering::Relaxed) && !global_stop.load(Ordering::Relaxed) {
        if ack_task.is_finished() {
            exit_reason = "Host control channel closed; stopping stream".into();
            break;
        }
        match tokio::time::timeout(Duration::from_millis(25), frame_rx.recv()).await {
            Ok(Some((mut ef, fec_group, enc_start_us))) => {
                if host_stop.load(Ordering::Relaxed) || global_stop.load(Ordering::Relaxed) {
                    break;
                }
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
                        cfg!(target_os = "macos"),
                    )
                {
                    let _ = ctrl_session.send_raw_datagram(pkt);
                }
                let include_ext = peer_supports_ext_meta.load(Ordering::Acquire);
                match send_encoded_frame_backpressured(
                    &media_session,
                    &ef,
                    max_dgram,
                    fec_group,
                    include_ext,
                )
                .await
                {
                    Ok(slice_count) => {
                        backpressure_since = None;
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
                                slice_count,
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
                            if !host_tx_prod.record(rec) {
                                telemetry.record_flight(rec);
                            }
                            if !host_tx_prod.record(stages_rec) {
                                telemetry.record_flight(stages_rec);
                            }
                            if telemetry.has_writer()
                                && let Some(mut tev) = rec.to_trace_event()
                            {
                                tev = tev
                                    .with_stage(
                                        telemetry::host_stages::SOURCE_PTS_TO_DEQUEUE,
                                        pts_to_deq_us,
                                    )
                                    .with_stage(
                                        telemetry::host_stages::DEQUEUE_TO_ENC_IN,
                                        deq_to_enc_us,
                                    )
                                    .with_stage(telemetry::host_stages::COLOR_CONVERT, 0)
                                    .with_stage(telemetry::host_stages::ENCODE, encode_us)
                                    .with_stage(telemetry::host_stages::ENC_OUT_QUEUE, 0)
                                    .with_stage(telemetry::host_stages::CHANNEL_QUEUE, ch_queue_us)
                                    .with_stage(telemetry::host_stages::QUIC_SLICE_TX, quic_tx_us);
                                telemetry.emit_trace(tev);
                            }
                        }
                    }
                    Err(SendFrameError::Backpressure) => {
                        // Shed this frame and force recovery IDR rather than killing mobile/DERP
                        // sessions on a transient 50–165 ms DTIM/handover stall.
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
                        if let Ok(mut g) = abr.lock() {
                            g.request_manual_keyframe();
                        }
                        let started = backpressure_since.get_or_insert_with(Instant::now);
                        if started.elapsed() >= Duration::from_secs(3) {
                            exit_reason = "Host media sustained backpressure timeout (>3s)".into();
                            break;
                        }
                    }
                    Err(SendFrameError::Disconnected) => {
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

    host_stop.store(true, Ordering::SeqCst);
    // Allow QUIC transport a brief flush window so the final logged `FrameHost` datagrams
    // leave the socket before `media_session` drops and sends `CONNECTION_CLOSE`.
    tokio::time::sleep(Duration::from_millis(30)).await;
    ack_task.abort();
    kf_task.abort();
    #[cfg(target_os = "macos")]
    cursor_task.abort();
    report_exit(exit_reason);
}
