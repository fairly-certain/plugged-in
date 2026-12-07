//! Dual-channel (`VO` control + `VI` media) mutually-pinned host streamer.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
#[cfg(target_os = "macos")]
use plugged_in_media::CursorDatagram;
use plugged_in_media::{EncodedFrame, now_monotonic_us};
use plugged_in_platform::{InputInjector, ModifierPolicy, NoopInjector, SeatLease};
use plugged_in_protocol::{
    ControlMessage, InputEvent, InputKind, KeyTransition, ReceiverKeyState, ScreenPermission,
    SeqWindow,
};
use plugged_in_transport::{PeerSession, TransportSession};

use super::encoder::run_pinned_blocking_encoder;
use super::{
    MAGIC_PIIN, PINNED_DEADMAN_TIMEOUT_US, PINNED_INJECTOR_INIT_TIMEOUT, PINNED_INPUT_WIRE_LEN,
};
use crate::binding::{BindLegRole, absorb_post_bind_datagram};
use crate::config::HostSourceMode;
use crate::media_send::{FrameSendError, effective_max_dgram, send_encoded_frame_sliced};
use crate::recovery::{
    FirstPictureRecoveryConfig, GenerationFencedAbrGate, next_stream_generation, wire_stream_gen,
};
use crate::telemetry_hub::TelemetryHub;
use crate::{
    MAGIC_CLKP, MAGIC_CLKR, MAGIC_RDY0, MAGIC_SYNC, MAGIC_VACK, encode_vcfg_datagram, telemetry,
};

/// Lock-free live telemetry updated by [`run_pinned_host_streamer`].
#[derive(Debug, Default)]
pub struct PinnedHostStats {
    pub frames_sent: AtomicU64,
    pub bitrate_kbps: AtomicU32,
    pub width: AtomicU32,
    pub height: AtomicU32,
    pub injected_events: AtomicU64,
    /// Count of viewer control/feedback datagrams (`VACK`, `CLKP`, `SYNC`, `RDY0`, `PIIN`)
    /// received on the `VO` control session.
    pub control_packets_rx: AtomicU64,
    /// Frames whose remaining slices were aborted because the live media path
    /// `max_datagram_size()` shrank mid-frame (`TransportError::OversizedDatagram`).
    pub oversized_datagram_drops: AtomicU64,
}

impl PinnedHostStats {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn frames_sent(&self) -> u64 {
        self.frames_sent.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn bitrate_kbps(&self) -> u32 {
        self.bitrate_kbps.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn width(&self) -> u32 {
        self.width.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn height(&self) -> u32 {
        self.height.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn injected_events(&self) -> u64 {
        self.injected_events.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn control_packets_rx(&self) -> u64 {
        self.control_packets_rx.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn oversized_datagram_drops(&self) -> u64 {
        self.oversized_datagram_drops.load(Ordering::Acquire)
    }
}

/// Configuration for [`run_pinned_host_streamer`] operating over two already-bound
/// mutually-pinned sessions: `control_session` (`VO`) and `media_session` (`VI`).
pub struct PinnedHostConfig {
    /// `VO` control/input leg (`SessionRole::Input`): `VCFG`, `CLKP`/`CLKR`, `SYNC`, `RDY0`,
    /// `VACK`, `PICR`, and `PIIN` (only when `permissions == Interactive`).
    pub control_session: PeerSession,
    /// `VI` media leg (`SessionRole::Media`): `PIVD` FEC video slices only.
    pub media_session: PeerSession,
    pub source: HostSourceMode,
    /// Host-authoritative interaction scope. `ViewOnly` never instantiates an injector and
    /// hard-refuses every `PIIN` frame.
    pub permissions: ScreenPermission,
    /// Single owned [`SeatLease`] passed from `plugged-in-agent` / `SeatService` so input
    /// injection never acquires a competing lease.
    pub seat_lease: Option<Arc<SeatLease>>,
    /// When `true`, use [`NoopInjector`] instead of OS input injection (for headless tests).
    pub use_noop_injector: bool,
    /// Optional caller-provided injector (takes precedence over `use_noop_injector` and native
    /// injection). Dropped unused when `permissions == ViewOnly`.
    pub custom_injector: Option<Box<dyn InputInjector>>,
    /// Optional structured drop telemetry / flight recorder sink.
    pub telemetry: Option<Arc<TelemetryHub>>,
    pub shutdown: tokio::sync::watch::Receiver<bool>,
    pub stats: Arc<PinnedHostStats>,
}

impl fmt::Debug for PinnedHostConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedHostConfig")
            .field("control_remote_addr", &self.control_session.remote_addr())
            .field("media_remote_addr", &self.media_session.remote_addr())
            .field("source", &self.source)
            .field("permissions", &self.permissions)
            .field("has_seat_lease", &self.seat_lease.is_some())
            .field("use_noop_injector", &self.use_noop_injector)
            .field("has_custom_injector", &self.custom_injector.is_some())
            .field("has_telemetry", &self.telemetry.is_some())
            .finish_non_exhaustive()
    }
}

/// RAII guard guaranteeing the dedicated OS capture thread and internal tasks stop immediately
/// even if `run_pinned_host_streamer` is aborted or dropped mid-stream on a static screen.
struct HostStopGuard {
    stop_flag: Arc<AtomicBool>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
}

impl Drop for HostStopGuard {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        let _ = self.shutdown_tx.send(true);
    }
}

/// RAII guard guaranteeing `release_all` is unconditionally called on disconnect, error,
/// shutdown, or task cancellation whenever `allow_input == true`.
struct InputInjectorGuard {
    _owned_lease: Option<SeatLease>,
    injector: Box<dyn InputInjector>,
    key_state: ReceiverKeyState,
}

impl Drop for InputInjectorGuard {
    fn drop(&mut self) {
        let _ = self.injector.release_all(&mut self.key_state);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PinnedSendOutcome {
    Sent,
    DroppedCongested,
    /// Live path MTU shrank mid-frame; remaining slices aborted, session still healthy.
    OversizedDatagram {
        attempted: usize,
        max_allowed: Option<usize>,
    },
    Closed,
}

/// Slice + send one frame on the `VI` media leg (generic over [`TransportSession`] so
/// deterministic `SimSession` tests exercise the exact production code).
pub(crate) async fn send_encoded_frame_pinned<S: TransportSession>(
    media_session: &S,
    frame: &EncodedFrame,
    max_dgram: usize,
    fec_group_size: usize,
) -> PinnedSendOutcome {
    match send_encoded_frame_sliced(media_session, frame, max_dgram, fec_group_size, true).await {
        Ok(_) => PinnedSendOutcome::Sent,
        Err(FrameSendError::OversizedDatagram {
            attempted,
            max_allowed,
        }) => PinnedSendOutcome::OversizedDatagram {
            attempted,
            max_allowed,
        },
        Err(FrameSendError::Backpressure | FrameSendError::Rejected) => {
            if media_session.is_closed() {
                PinnedSendOutcome::Closed
            } else {
                PinnedSendOutcome::DroppedCongested
            }
        }
        Err(FrameSendError::Disconnected) => PinnedSendOutcome::Closed,
    }
}

/// Recover from a mid-session media path-MTU shrink without touching either session: count the
/// drop, emit a structured `host_oversized_datagram` record, and request a recovery IDR.
pub(crate) fn handle_pinned_oversized_datagram(
    stats: &PinnedHostStats,
    telemetry: Option<&TelemetryHub>,
    abr: &std::sync::Mutex<GenerationFencedAbrGate>,
    frame: &EncodedFrame,
    attempted: usize,
    max_allowed: Option<usize>,
) {
    stats
        .oversized_datagram_drops
        .fetch_add(1, Ordering::AcqRel);
    if let Some(tele) = telemetry {
        tele.record_drop(
            None,
            telemetry::TraceRole::Host,
            "host_oversized_datagram",
            frame.capture_seq,
            Some(frame.frame_id),
            &format!(
                "pinned media datagram ({attempted} B) exceeds live max_datagram_size ({max_allowed:?}); remaining slices aborted and IDR requested"
            ),
        );
    }
    let _ = abr.lock().map(|mut g| g.request_manual_keyframe());
}

fn build_pinned_input_guard(
    seat_lease: Option<&Arc<SeatLease>>,
    use_noop_injector: bool,
) -> Option<InputInjectorGuard> {
    if use_noop_injector {
        return Some(InputInjectorGuard {
            _owned_lease: None,
            injector: Box::new(NoopInjector),
            key_state: ReceiverKeyState::default(),
        });
    }
    if let Some(lease) = seat_lease {
        return match plugged_in_platform::native_injector_with_lease(
            lease.as_ref(),
            ModifierPolicy::Physical,
        ) {
            Ok(injector) => Some(InputInjectorGuard {
                _owned_lease: None,
                injector,
                key_state: ReceiverKeyState::default(),
            }),
            Err(e) => {
                eprintln!(
                    "[plugged-in-session] pinned host input injection unavailable ({e}); continuing video-only"
                );
                None
            }
        };
    }
    match SeatLease::acquire("plugged-in-screen-host") {
        Ok(lease) => {
            match plugged_in_platform::native_injector_with_lease(&lease, ModifierPolicy::Physical)
            {
                Ok(injector) => Some(InputInjectorGuard {
                    _owned_lease: Some(lease),
                    injector,
                    key_state: ReceiverKeyState::default(),
                }),
                Err(e) => {
                    eprintln!(
                        "[plugged-in-session] pinned host input injection unavailable ({e}); continuing video-only"
                    );
                    None
                }
            }
        }
        Err(e) => {
            eprintln!(
                "[plugged-in-session] pinned host input injection skipped ({e}); continuing video-only"
            );
            None
        }
    }
}

/// Close both legs, stop capture, and await the control task so `InputInjectorGuard::drop`
/// deterministically runs `release_all()`.
async fn stop_and_join_ctrl(
    stop_flag: &AtomicBool,
    internal_shutdown_tx: &tokio::sync::watch::Sender<bool>,
    control_session: &PeerSession,
    media_session: &PeerSession,
    ctrl_task: tokio::task::JoinHandle<()>,
) {
    stop_flag.store(true, Ordering::SeqCst);
    let _ = internal_shutdown_tx.send(true);
    media_session.close();
    control_session.close();
    let mut ctrl_handle = ctrl_task;
    if tokio::time::timeout(Duration::from_millis(500), &mut ctrl_handle)
        .await
        .is_err()
    {
        ctrl_handle.abort();
        let _ = ctrl_handle.await;
    }
}

/// Run the dual-channel (`VO` control + `VI` media) mutually-pinned screen-sharing host.
///
/// Hardware capture and HEVC encode run exclusively on a dedicated OS thread
/// (`plugged-in-screen-host`), never blocking the Tokio runtime or KVM hot path. Video slices
/// go strictly on `media_session`, sliced per frame against its live `max_datagram_size()`;
/// a mid-session MTU shrink aborts only the affected frame and requests an IDR.
///
/// Exits when `cfg.shutdown` becomes `true` or EITHER session closes: stops capture, drops all
/// queued media, closes both sessions, and unconditionally releases held keys/buttons.
pub async fn run_pinned_host_streamer(mut cfg: PinnedHostConfig) -> Result<(), String> {
    let control_session = cfg.control_session;
    let media_session = cfg.media_session;
    if *cfg.shutdown.borrow() || control_session.is_closed() || media_session.is_closed() {
        media_session.close();
        control_session.close();
        return Ok(());
    }

    let source = cfg.source;
    // Host-authoritative: input is permitted strictly for `Interactive` sessions.
    let allow_input = cfg.permissions == ScreenPermission::Interactive;
    let stats = cfg.stats;
    let telemetry = cfg.telemetry;
    let remote_ip: IpAddr = media_session.remote_addr().ip();

    let stream_generation = next_stream_generation();
    let wire_gen = wire_stream_gen(stream_generation);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let abr = Arc::new(std::sync::Mutex::new(GenerationFencedAbrGate::new(
        stream_generation,
        20_000,
        750,
        35_000,
        FirstPictureRecoveryConfig::default(),
    )));
    stats.bitrate_kbps.store(20_000, Ordering::Release);

    let (internal_shutdown_tx, internal_shutdown_rx) = tokio::sync::watch::channel(false);
    let _host_stop_guard = HostStopGuard {
        stop_flag: Arc::clone(&stop_flag),
        shutdown_tx: internal_shutdown_tx.clone(),
    };
    let first_viewer_activity = Arc::new(tokio::sync::Notify::new());

    // `VI` media reader: the viewer never sends media-plane data after binding; absorb late
    // `MAGIC_BIND` retransmits (re-ACK with `MAGIC_BOK`) and discard everything else.
    let media_rx_session = media_session.clone();
    let mut media_rx_shutdown = internal_shutdown_rx.clone();
    let media_rx_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                changed = media_rx_shutdown.changed() => {
                    if changed.is_err() || *media_rx_shutdown.borrow() {
                        break;
                    }
                }
                res = media_rx_session.recv_raw_datagram() => match res {
                    Ok(d) => {
                        let _ = absorb_post_bind_datagram(&media_rx_session, &d, BindLegRole::Media);
                    }
                    Err(_) => break,
                }
            }
        }
    });

    // `VO` control/feedback + optional input-injection reader.
    let ctrl_session = control_session.clone();
    let ctrl_abr = Arc::clone(&abr);
    let ctrl_stats = Arc::clone(&stats);
    let mut ctrl_shutdown_rx = internal_shutdown_rx.clone();
    let ctrl_lease = cfg.seat_lease;
    let ctrl_noop = cfg.use_noop_injector;
    let ctrl_custom = if allow_input {
        cfg.custom_injector.take()
    } else {
        // ViewOnly: never keep (let alone use) any injector.
        drop(cfg.custom_injector.take());
        None
    };
    let ctrl_first_rx = Arc::clone(&first_viewer_activity);

    let ctrl_task = tokio::spawn(async move {
        // NEVER instantiate an injector when permissions != Interactive.
        // Build injector off-thread with a bounded timeout so Linux portal prompts never stall
        // Tokio workers shared with KVM.
        let mut input_guard = if !allow_input {
            None
        } else if let Some(injector) = ctrl_custom {
            Some(InputInjectorGuard {
                _owned_lease: None,
                injector,
                key_state: ReceiverKeyState::default(),
            })
        } else {
            match tokio::time::timeout(
                PINNED_INJECTOR_INIT_TIMEOUT,
                tokio::task::spawn_blocking(move || {
                    build_pinned_input_guard(ctrl_lease.as_ref(), ctrl_noop)
                }),
            )
            .await
            {
                Ok(Ok(guard)) => guard,
                Ok(Err(_)) | Err(_) => {
                    eprintln!(
                        "[plugged-in-session] pinned host injector init timed out; continuing video-only"
                    );
                    None
                }
            }
        };

        let mut seq_window = SeqWindow::new();
        let mut deadman_tick = tokio::time::interval(Duration::from_millis(100));
        deadman_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            let dgram = tokio::select! {
                biased;
                changed = ctrl_shutdown_rx.changed() => {
                    if changed.is_err() || *ctrl_shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                _ = deadman_tick.tick() => {
                    if let Some(ref mut guard) = input_guard {
                        let now_us = now_monotonic_us();
                        let injector = &mut guard.injector;
                        let mut released = 0u64;
                        guard.key_state.check_deadman(now_us, PINNED_DEADMAN_TIMEOUT_US, |tr| {
                            let ev = match tr {
                                KeyTransition::KeyUp(k) => InputEvent::new(
                                    0,
                                    now_us,
                                    InputKind::KeyUp,
                                    u16::from(k),
                                    0,
                                    0,
                                ),
                                KeyTransition::ButtonUp(b) => InputEvent::new(
                                    0,
                                    now_us,
                                    InputKind::MouseButton,
                                    u16::from(b),
                                    0,
                                    0,
                                ),
                                KeyTransition::KeyDown(_) | KeyTransition::ButtonDown(_) => return,
                            };
                            if injector.inject(&ev).is_ok() {
                                released += 1;
                            }
                        });
                        if released > 0 {
                            ctrl_stats.injected_events.fetch_add(released, Ordering::Release);
                        }
                    }
                    continue;
                }
                res = ctrl_session.recv_raw_datagram() => match res {
                    Ok(d) => d,
                    Err(_) => break,
                }
            };

            // Late `MAGIC_BIND` retransmit on the control leg (dialer missed our `MAGIC_BOK`).
            if absorb_post_bind_datagram(&ctrl_session, &dgram, BindLegRole::Control) {
                continue;
            }

            let rx_us = now_monotonic_us();
            if dgram.len() >= 12 && dgram[0..4] == MAGIC_CLKP {
                ctrl_stats
                    .control_packets_rx
                    .fetch_add(1, Ordering::Release);
                ctrl_first_rx.notify_waiters();
                if let Some(ref mut guard) = input_guard {
                    guard.key_state.on_keepalive(rx_us);
                }
                let mut reply = [0u8; 20];
                reply[0..4].copy_from_slice(&MAGIC_CLKR);
                reply[4..12].copy_from_slice(&dgram[4..12]);
                reply[12..20].copy_from_slice(&rx_us.to_le_bytes());
                let _ = ctrl_session.send_raw_datagram(Bytes::copy_from_slice(&reply));
            } else if dgram.len() >= 4 && dgram[0..4] == MAGIC_SYNC {
                ctrl_stats
                    .control_packets_rx
                    .fetch_add(1, Ordering::Release);
                ctrl_first_rx.notify_waiters();
                if let Some(ref mut guard) = input_guard {
                    guard.key_state.on_keepalive(rx_us);
                }
                let _ = ctrl_session.send_raw_datagram(Bytes::copy_from_slice(&MAGIC_SYNC));
            } else if dgram.len() >= 4 && dgram[0..4] == MAGIC_RDY0 {
                ctrl_stats
                    .control_packets_rx
                    .fetch_add(1, Ordering::Release);
                ctrl_first_rx.notify_waiters();
                if let Some(ref mut guard) = input_guard {
                    guard.key_state.on_keepalive(rx_us);
                }
                if let Ok(mut g) = ctrl_abr.lock() {
                    g.request_manual_keyframe();
                }
            } else if dgram.len() > 4
                && dgram[0..4] == MAGIC_VACK
                && let Ok(ControlMessage::VideoAck(ack)) = ControlMessage::from_bytes(&dgram[4..])
            {
                ctrl_stats
                    .control_packets_rx
                    .fetch_add(1, Ordering::Release);
                ctrl_first_rx.notify_waiters();
                if let Some(ref mut guard) = input_guard {
                    guard.key_state.on_keepalive(rx_us);
                }
                let ce = ctrl_session.stats().path.congestion_events;
                if let Ok(mut g) = ctrl_abr.lock() {
                    g.set_quic_congestion_events(ce);
                    let _ = g.on_wire_video_ack(rx_us, &ack);
                }
            } else if dgram.len() == PINNED_INPUT_WIRE_LEN && dgram[0..4] == MAGIC_PIIN {
                // Hard refusal: `PIIN` frames on a `ViewOnly` session are never decoded,
                // counted as viewer activity, or injected.
                if !allow_input {
                    continue;
                }
                let Some(ev) = InputEvent::decode(&dgram[4..]) else {
                    continue;
                };
                ctrl_stats
                    .control_packets_rx
                    .fetch_add(1, Ordering::Release);
                ctrl_first_rx.notify_waiters();
                if let Some(ref mut guard) = input_guard {
                    guard.key_state.on_keepalive(rx_us);
                    if ev.kind == InputKind::ReleaseAll {
                        let _ = guard.injector.release_all(&mut guard.key_state);
                    } else if ev.seq == 0 || seq_window.mark_seen(ev.seq) {
                        let should_inject = match ev.kind {
                            InputKind::KeyDown => {
                                guard.key_state.on_key_down(ev.code as u8, rx_us).is_some()
                            }
                            InputKind::KeyUp => {
                                guard.key_state.on_key_up(ev.code as u8, rx_us).is_some()
                            }
                            InputKind::MouseButton => guard
                                .key_state
                                .on_button(ev.code as u8, ev.val_a != 0, rx_us)
                                .is_some(),
                            _ => true,
                        };
                        if should_inject && guard.injector.inject(&ev).is_ok() {
                            ctrl_stats.injected_events.fetch_add(1, Ordering::Release);
                        }
                    }
                }
            }
        }
        // Explicitly drop `input_guard` (its Drop impl unconditionally calls `release_all`).
        drop(input_guard);
    });

    // Gate encoder/virtual-display creation on the first viewer control datagram so idle or
    // abandoned bound sessions never create/destroy a virtual display or spin capture.
    if stats.control_packets_rx() == 0 {
        let notified = first_viewer_activity.notified();
        tokio::pin!(notified);
        if stats.control_packets_rx() == 0 {
            let active = tokio::select! {
                biased;
                changed = cfg.shutdown.changed() => {
                    let _ = changed;
                    false
                }
                () = control_session.closed() => false,
                () = media_session.closed() => false,
                () = notified => true,
            };
            if !active {
                stop_and_join_ctrl(
                    &stop_flag,
                    &internal_shutdown_tx,
                    &control_session,
                    &media_session,
                    ctrl_task,
                )
                .await;
                media_rx_task.abort();
                return Ok(());
            }
        }
    }

    // 120 Hz hardware cursor sender (`PICR`) on macOS over the `VO` control session.
    #[cfg(target_os = "macos")]
    let cursor_task = {
        let cur_session = control_session.clone();
        let cur_stop = Arc::clone(&stop_flag);
        let mut cur_shutdown_rx = internal_shutdown_rx.clone();
        tokio::spawn(async move {
            let mut cursor_seq: u32 = 0;
            let mut last_sent: Option<(u16, u16, bool)> = None;
            let mut tick = tokio::time::interval(Duration::from_micros(8_333));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            while !cur_stop.load(Ordering::Relaxed) {
                tokio::select! {
                    biased;
                    changed = cur_shutdown_rx.changed() => {
                        if changed.is_err() || *cur_shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = tick.tick() => {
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
                        let pkt = CursorDatagram::from_norm(1, 1, cursor_seq, 1, visible, nx, ny)
                            .encode();
                        if cur_session
                            .send_raw_datagram(Bytes::copy_from_slice(&pkt))
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        })
    };

    let (frame_tx, mut frame_rx) = tokio::sync::mpsc::channel::<(EncodedFrame, usize)>(2);
    let (err_tx, mut err_rx) = tokio::sync::oneshot::channel::<String>();

    let enc_abr = Arc::clone(&abr);
    let enc_stop = Arc::clone(&stop_flag);
    let enc_stats = Arc::clone(&stats);

    let enc_thread = match std::thread::Builder::new()
        .name("plugged-in-screen-host".into())
        .spawn(move || {
            if let Err(err) =
                run_pinned_blocking_encoder(source, frame_tx, enc_abr, enc_stop, enc_stats)
            {
                let _ = err_tx.send(err);
            }
        }) {
        Ok(t) => t,
        Err(e) => {
            stop_and_join_ctrl(
                &stop_flag,
                &internal_shutdown_tx,
                &control_session,
                &media_session,
                ctrl_task,
            )
            .await;
            media_rx_task.abort();
            #[cfg(target_os = "macos")]
            let _ = tokio::time::timeout(Duration::from_millis(500), cursor_task).await;
            return Err(format!(
                "failed to spawn plugged-in-screen-host thread: {e}"
            ));
        }
    };

    let mut shutdown_requested = false;
    loop {
        tokio::select! {
            biased;
            changed = cfg.shutdown.changed() => {
                if changed.is_err() || *cfg.shutdown.borrow() {
                    shutdown_requested = true;
                    break;
                }
            }
            () = control_session.closed() => break,
            () = media_session.closed() => break,
            maybe_frame = frame_rx.recv() => {
                match maybe_frame {
                    Some((ef, fec_group)) => {
                        let need_vcfg_reannounce = ef.is_keyframe
                            && abr
                                .lock()
                                .map(|g| !g.is_first_picture_acknowledged())
                                .unwrap_or(false);
                        if need_vcfg_reannounce
                            && let Some(pkt) = encode_vcfg_datagram(
                                wire_gen,
                                ef.width,
                                ef.height,
                                60,
                                source == HostSourceMode::Virtual,
                                cfg!(target_os = "macos"),
                            )
                        {
                            let _ = control_session.send_raw_datagram(pkt);
                        }
                        // Query the live `VI` datagram ceiling per frame (never cached).
                        let max_dgram = effective_max_dgram(&media_session, remote_ip);
                        match send_encoded_frame_pinned(&media_session, &ef, max_dgram, fec_group)
                            .await
                        {
                            PinnedSendOutcome::Sent => {
                                if ef.frame_id > 0 {
                                    stats.frames_sent.fetch_add(1, Ordering::Release);
                                    stats.width.store(ef.width, Ordering::Release);
                                    stats.height.store(ef.height, Ordering::Release);
                                }
                            }
                            PinnedSendOutcome::OversizedDatagram {
                                attempted,
                                max_allowed,
                            } => {
                                handle_pinned_oversized_datagram(
                                    &stats,
                                    telemetry.as_deref(),
                                    &abr,
                                    &ef,
                                    attempted,
                                    max_allowed,
                                );
                            }
                            PinnedSendOutcome::DroppedCongested => {}
                            PinnedSendOutcome::Closed => break,
                        }
                    }
                    None => break,
                }
            }
        }
    }

    // Stop capture, drop every queued media slice, close BOTH legs, and wait for the control
    // task so `InputInjectorGuard::drop` runs `release_all()` deterministically.
    drop(frame_rx);
    stop_and_join_ctrl(
        &stop_flag,
        &internal_shutdown_tx,
        &control_session,
        &media_session,
        ctrl_task,
    )
    .await;
    media_rx_task.abort();

    #[cfg(target_os = "macos")]
    {
        let mut cursor_handle = cursor_task;
        if tokio::time::timeout(Duration::from_millis(500), &mut cursor_handle)
            .await
            .is_err()
        {
            cursor_handle.abort();
            let _ = cursor_handle.await;
        }
    }

    // Join the dedicated OS capture/encode thread off the Tokio worker pool so
    // `MacVirtualDisplay` / `MacScreenCapturer` / `LinuxVaapiHevcEncoder` drop cleanly.
    let _ = tokio::task::spawn_blocking(move || {
        let _ = enc_thread.join();
    })
    .await;

    if !shutdown_requested && let Ok(err) = err_rx.try_recv() {
        return Err(err);
    }
    Ok(())
}
