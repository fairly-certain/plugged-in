//! Single-connection mutually-pinned Phase 3A screen-sharing host streamer and zero-copy viewer.
//!
//! Operates over a single ephemeral mutually-pinned QUIC `PeerSession` (`SessionRole::Media`),
//! demultiplexing unambiguous RFC 9221 datagrams:
//! - `PIVD` video slices (`FrameReassembler` + hardware HEVC encode/decode)
//! - `PICR` 120 Hz hardware cursor updates (`CursorDatagram`)
//! - `VACK` 50 ms ABR + keyframe recovery feedback (`LiveVideoAbr`)
//! - `CLKP` / `CLKR` RTT probes, `SYNC`, and `RDY0` warm-up confirmation
//! - 32-byte `InputEvent` (ONLY when `allow_input == true`, with unconditional `release_all` on exit)

use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use plugged_in_media::{
    ColorMatrix, CursorDatagram, CursorDatagramFilter, EncodedFrame, FrameReassembler,
    IdleDecision, IdleDetector, LiveVideoAbr, PixelFormat, SliceConfig, now_monotonic_us,
    slice_encoded_frame_cb,
};
use plugged_in_platform::{InputInjector, ModifierPolicy, NoopInjector, SeatLease};
use plugged_in_protocol::{
    ControlMessage, INPUT_EVENT_WIRE_LEN, InputEvent, InputKind, KeyTransition, ReceiverKeyState,
    SeqWindow, VideoAckData,
};
use plugged_in_transport::{NodeId, PathKind, PeerSession, QuicPeer, SessionRole, TransportError};

use crate::{
    CursorUpdate, HostSourceMode, MAGIC_CLKP, MAGIC_CLKR, MAGIC_RDY0, MAGIC_SYNC, MAGIC_VACK,
    MAX_HOLD_US, ScreenShareHost, SessionLinkStatus, SessionStats, SessionTransportKind,
    encode_vack_datagram,
};

const PINNED_HAPPY_EYEBALLS_HEADSTART: Duration = Duration::from_millis(120);
const PINNED_VIEWER_DIAL_DEADLINE: Duration = Duration::from_secs(6);
const PINNED_MTU_CLAMP: usize = 1162;
const MAGIC_PIIN: [u8; 4] = *b"PIIN";
const PINNED_INPUT_WIRE_LEN: usize = 4 + INPUT_EVENT_WIRE_LEN;
const PINNED_DEADMAN_TIMEOUT_US: u64 = 750_000;
const PINNED_INJECTOR_INIT_TIMEOUT: Duration = Duration::from_secs(6);

fn encode_pinned_input(ev: &InputEvent) -> Bytes {
    let mut wire = [0u8; PINNED_INPUT_WIRE_LEN];
    wire[0..4].copy_from_slice(&MAGIC_PIIN);
    let mut body = [0u8; INPUT_EVENT_WIRE_LEN];
    ev.encode(&mut body);
    wire[4..].copy_from_slice(&body);
    Bytes::copy_from_slice(&wire)
}

fn send_pinned_input_datagram(session: &PeerSession, ev: &InputEvent) {
    let pkt = encode_pinned_input(ev);
    let copies = match ev.kind {
        InputKind::KeyDown | InputKind::KeyUp | InputKind::MouseButton => 2,
        InputKind::ReleaseAll => 3,
        _ => 1,
    };
    for _ in 0..copies {
        let _ = session.send_raw_datagram(pkt.clone());
    }
}

fn send_pinned_release_all(session: &PeerSession) {
    let ev = InputEvent::new(0, now_monotonic_us(), InputKind::ReleaseAll, 0, 0, 0);
    send_pinned_input_datagram(session, &ev);
}

/// Lock-free live telemetry updated by [`run_pinned_host_streamer`].
#[derive(Debug, Default)]
pub struct PinnedHostStats {
    pub frames_sent: AtomicU64,
    pub bitrate_kbps: AtomicU32,
    pub width: AtomicU32,
    pub height: AtomicU32,
    pub injected_events: AtomicU64,
    /// Count of viewer control/feedback datagrams (`VACK`, `CLKP`, `SYNC`, `RDY0`, `InputEvent`)
    /// received on this session.
    pub control_packets_rx: AtomicU64,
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
}

/// Configuration for [`run_pinned_host_streamer`] operating over a single mutually-pinned
/// ephemeral [`PeerSession`].
pub struct PinnedHostConfig {
    pub session: PeerSession,
    pub source: HostSourceMode,
    pub allow_input: bool,
    /// Single owned [`SeatLease`] passed from `plugged-in-agent` / `SeatService` so input
    /// injection never acquires a competing lease.
    pub seat_lease: Option<Arc<SeatLease>>,
    /// When `true`, use [`NoopInjector`] instead of OS input injection (for headless tests).
    pub use_noop_injector: bool,
    pub shutdown: tokio::sync::watch::Receiver<bool>,
    pub stats: Arc<PinnedHostStats>,
}

impl fmt::Debug for PinnedHostConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedHostConfig")
            .field("remote_addr", &self.session.remote_addr())
            .field("source", &self.source)
            .field("allow_input", &self.allow_input)
            .field("has_seat_lease", &self.seat_lease.is_some())
            .field("use_noop_injector", &self.use_noop_injector)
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
enum PinnedSendOutcome {
    Sent,
    DroppedCongested,
    Closed,
}

async fn send_encoded_frame_pinned(
    session: &PeerSession,
    frame: &EncodedFrame,
    max_dgram: usize,
    fec_group_size: usize,
) -> PinnedSendOutcome {
    let mut pending = Vec::new();
    let mut closed = false;
    let mut dropped = false;

    slice_encoded_frame_cb(frame, max_dgram, SliceConfig { fec_group_size }, |slice| {
        if closed || dropped {
            return;
        }
        if pending.is_empty() && session.datagram_send_buffer_space() >= slice.len() + 4096 {
            if session.send_raw_datagram(slice).is_err() {
                if session.is_closed() {
                    closed = true;
                } else {
                    dropped = true;
                }
            }
        } else {
            pending.push(slice);
        }
    });

    if closed || session.is_closed() {
        return PinnedSendOutcome::Closed;
    }
    if dropped {
        return PinnedSendOutcome::DroppedCongested;
    }

    for slice in pending {
        let wait_deadline = Instant::now() + Duration::from_millis(50);
        while session.datagram_send_buffer_space() < slice.len() + 4096 {
            if session.is_closed() {
                return PinnedSendOutcome::Closed;
            }
            if Instant::now() >= wait_deadline {
                return PinnedSendOutcome::DroppedCongested;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        if session.send_raw_datagram(slice).is_err() {
            return if session.is_closed() {
                PinnedSendOutcome::Closed
            } else {
                PinnedSendOutcome::DroppedCongested
            };
        }
    }
    PinnedSendOutcome::Sent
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
        Ok(lease) => match plugged_in_platform::native_injector_with_lease(
            &lease,
            ModifierPolicy::Physical,
        ) {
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
        },
        Err(e) => {
            eprintln!(
                "[plugged-in-session] pinned host input injection skipped ({e}); continuing video-only"
            );
            None
        }
    }
}

/// Run the single-connection mutually-pinned screen-sharing host streamer.
///
/// Hardware capture and HEVC encode run exclusively on a dedicated OS thread
/// (`plugged-in-screen-host`), never blocking the Tokio runtime or KVM hot path.
/// Exits cleanly when `cfg.shutdown` becomes `true` or `cfg.session.closed()` triggers,
/// joining the capture thread (dropping `MacVirtualDisplay` / `LinuxScreenCastSession`
/// cleanly) and unconditionally releasing any held keys/buttons when `allow_input == true`.
pub async fn run_pinned_host_streamer(mut cfg: PinnedHostConfig) -> Result<(), String> {
    if *cfg.shutdown.borrow() || cfg.session.is_closed() {
        return Ok(());
    }

    let session = cfg.session;
    let source = cfg.source;
    let allow_input = cfg.allow_input;
    let stats = cfg.stats;

    let max_dgram = session
        .max_datagram_size()
        .unwrap_or(PINNED_MTU_CLAMP)
        .min(PINNED_MTU_CLAMP);

    let stop_flag = Arc::new(AtomicBool::new(false));
    let manual_kf_flag = Arc::new(AtomicBool::new(false));
    let abr = Arc::new(std::sync::Mutex::new(LiveVideoAbr::new(
        1, 20_000, 750, 35_000,
    )));
    stats.bitrate_kbps.store(20_000, Ordering::Release);

    let (internal_shutdown_tx, internal_shutdown_rx) = tokio::sync::watch::channel(false);
    let _host_stop_guard = HostStopGuard {
        stop_flag: Arc::clone(&stop_flag),
        shutdown_tx: internal_shutdown_tx.clone(),
    };
    let first_viewer_activity = Arc::new(tokio::sync::Notify::new());

    // Async control/feedback + optional input-injection reader on the SAME PeerSession.
    let ctrl_session = session.clone();
    let ctrl_abr = Arc::clone(&abr);
    let ctrl_kf = Arc::clone(&manual_kf_flag);
    let ctrl_stats = Arc::clone(&stats);
    let mut ctrl_shutdown_rx = internal_shutdown_rx.clone();
    let ctrl_lease = cfg.seat_lease;
    let ctrl_noop = cfg.use_noop_injector;
    let ctrl_first_rx = Arc::clone(&first_viewer_activity);

    let ctrl_task = tokio::spawn(async move {
        // NEVER instantiate an injector when allow_input == false.
        // Build injector off-thread with a bounded timeout so Linux portal prompts never stall
        // Tokio workers shared with KVM.
        let mut input_guard = if allow_input {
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
        } else {
            None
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
                ctrl_kf.store(true, Ordering::SeqCst);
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
                if let Ok(mut a) = ctrl_abr.lock() {
                    a.set_quic_congestion_events(ce);
                    let _ = a.on_video_ack(
                        rx_us,
                        ack.stream_gen,
                        ack.ack_seq,
                        ack.last_decoded_frame,
                        ack.frames_fec_recovered,
                        ack.frames_dropped,
                        ack.needs_keyframe,
                        ack.echo_probe_us,
                        ack.receiver_hold_us,
                    );
                }
            } else if allow_input
                && dgram.len() == PINNED_INPUT_WIRE_LEN
                && dgram[0..4] == MAGIC_PIIN
                && let Some(ev) = InputEvent::decode(&dgram[4..])
            {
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

    // Gate encoder/virtual-display creation on the first viewer datagram so Happy-Eyeballs losing
    // legs and idle placeholder connections never create/destroy a virtual display or spin capture.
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
                _ = session.closed() => false,
                () = notified => true,
            };
            if !active {
                stop_flag.store(true, Ordering::SeqCst);
                let _ = internal_shutdown_tx.send(true);
                let mut ctrl_handle = ctrl_task;
                if tokio::time::timeout(Duration::from_millis(500), &mut ctrl_handle)
                    .await
                    .is_err()
                {
                    ctrl_handle.abort();
                    let _ = ctrl_handle.await;
                }
                return Ok(());
            }
        }
    }

    // 120 Hz hardware cursor sender (`PICR`) on macOS over the same PeerSession.
    #[cfg(target_os = "macos")]
    let cursor_task = {
        let cur_session = session.clone();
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
    let enc_kf = Arc::clone(&manual_kf_flag);
    let enc_stop = Arc::clone(&stop_flag);
    let enc_stats = Arc::clone(&stats);

    let enc_thread = match std::thread::Builder::new()
        .name("plugged-in-screen-host".into())
        .spawn(move || {
            if let Err(err) = run_pinned_blocking_encoder(
                source, frame_tx, enc_abr, enc_kf, enc_stop, enc_stats,
            ) {
                let _ = err_tx.send(err);
            }
        }) {
        Ok(t) => t,
        Err(e) => {
            stop_flag.store(true, Ordering::SeqCst);
            let _ = internal_shutdown_tx.send(true);
            let _ = tokio::time::timeout(Duration::from_millis(500), ctrl_task).await;
            #[cfg(target_os = "macos")]
            let _ = tokio::time::timeout(Duration::from_millis(500), cursor_task).await;
            return Err(format!("failed to spawn plugged-in-screen-host thread: {e}"));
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
            _ = session.closed() => {
                break;
            }
            maybe_frame = frame_rx.recv() => {
                match maybe_frame {
                    Some((ef, fec_group)) => {
                        let send_us = now_monotonic_us();
                        if let Ok(mut a) = abr.lock() {
                            a.note_frame_sent(send_us);
                            if ef.is_keyframe {
                                a.note_keyframe_sent(send_us, ef.frame_id);
                            }
                        }
                        match send_encoded_frame_pinned(&session, &ef, max_dgram, fec_group).await {
                            PinnedSendOutcome::Sent => {
                                if ef.frame_id > 0 {
                                    stats.frames_sent.fetch_add(1, Ordering::Release);
                                    stats.width.store(ef.width, Ordering::Release);
                                    stats.height.store(ef.height, Ordering::Release);
                                }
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

    // Stop capture thread cleanly and wake any blocked `frame_tx.blocking_send`.
    stop_flag.store(true, Ordering::SeqCst);
    let _ = internal_shutdown_tx.send(true);
    drop(frame_rx);

    // Wait for control task so InputInjectorGuard::drop runs deterministically.
    let mut ctrl_handle = ctrl_task;
    if tokio::time::timeout(Duration::from_millis(500), &mut ctrl_handle)
        .await
        .is_err()
    {
        ctrl_handle.abort();
        let _ = ctrl_handle.await;
    }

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

    if !shutdown_requested
        && let Ok(err) = err_rx.try_recv()
    {
        return Err(err);
    }
    Ok(())
}

fn run_pinned_blocking_encoder(
    source: HostSourceMode,
    frame_tx: tokio::sync::mpsc::Sender<(EncodedFrame, usize)>,
    abr: Arc<std::sync::Mutex<LiveVideoAbr>>,
    manual_kf_flag: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
    stats: Arc<PinnedHostStats>,
) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        use plugged_in_media::macos::{
            MacCaptureConfig, MacHevcEncoder, MacPixelBuffer, MacScreenCapturer, MacVirtualDisplay,
            VirtualDisplayConfig,
        };
        use plugged_in_media::{EncoderConfig, VideoCodec, generate_test_card_with_format};

        let width = 1920u32;
        let height = 1080u32;
        let fps = 60u32;
        stats.width.store(width, Ordering::Release);
        stats.height.store(height, Ordering::Release);
        stats.bitrate_kbps.store(20_000, Ordering::Release);

        let enc_cfg = EncoderConfig {
            width,
            height,
            fps,
            target_bitrate_bps: 20_000_000,
            codec: VideoCodec::Hevc,
            pixel_format: PixelFormat::Nv12,
            matrix: ColorMatrix::Bt709Full,
        };
        let mut encoder = MacHevcEncoder::new(enc_cfg)
            .map_err(|e| format!("macOS VT encoder init failed: {e}"))?;

        let _virtual_display = if source == HostSourceMode::Virtual {
            let vd = MacVirtualDisplay::new(VirtualDisplayConfig {
                width,
                height,
                refresh_hz: f64::from(fps),
                hi_dpi: false,
                name: "Plugged-In Virtual Display".into(),
                serial_num: 1,
            })
            .map_err(|e| format!("macOS virtual display failed: {e}"))?;
            Some(vd)
        } else {
            None
        };

        let capturer = if source != HostSourceMode::Synthetic {
            let cap_cfg = MacCaptureConfig {
                display_id: _virtual_display
                    .as_ref()
                    .map(MacVirtualDisplay::display_id),
                width,
                height,
                fps,
                pixel_format: PixelFormat::Nv12,
                matrix: ColorMatrix::Bt709Full,
                shows_cursor: false,
                queue_depth: 4,
            };
            let cap = MacScreenCapturer::start(cap_cfg, None)
                .map_err(|e| format!("macOS ScreenCaptureKit failed: {e}"))?;
            Some(cap)
        } else {
            None
        };

        // Emit frame #0 real-AU warm-up so viewer initializes VT/VA session before frame #1.
        let (warm_yuv, _) = generate_test_card_with_format(width, height, 0, PixelFormat::Nv12);
        if let Ok(mut pb) = MacPixelBuffer::new_with_format(
            width,
            height,
            PixelFormat::Nv12,
            ColorMatrix::Bt709Full,
        ) && pb.copy_from_nv12(warm_yuv.planes()).is_ok()
            && let Ok(warm) = encoder.encode_pixel_buffer(&pb, 0, now_monotonic_us(), true)
            && frame_tx.blocking_send((warm, 8)).is_err()
        {
            return Ok(());
        }

        let mut idle_detector = IdleDetector::new();
        let mut frame_id: u32 = 1;
        let frame_period = Duration::from_micros(16_667);

        while !stop_flag.load(Ordering::Relaxed) {
            let loop_start = Instant::now();
            let manual_kf = manual_kf_flag.swap(false, Ordering::SeqCst);
            let captured_frame = if let Some(ref cap) = capturer {
                cap.recv_timeout(Duration::from_millis(20))
            } else {
                None
            };
            let now_us = now_monotonic_us();
            let is_idle = capturer.is_some() && captured_frame.is_none();
            let action = abr.lock().map(|mut a| a.poll_action(now_us, is_idle)).ok();
            if let Some(act) = action
                && let Some(kbps) = act.set_bitrate_kbps
            {
                let _ = encoder.set_bitrate_kbps(kbps);
                stats.bitrate_kbps.store(kbps, Ordering::Release);
            }
            let force_kf = frame_id == 1 || manual_kf || action.is_some_and(|a| a.force_keyframe);
            let fec_group = action.map_or(8, |a| a.fec_group_size);

            let encoded = if let Some(captured) = captured_frame {
                encoder
                    .encode_pixel_buffer(&captured.pixel_buffer, frame_id, now_us, force_kf)
                    .ok()
            } else if capturer.is_some() {
                if force_kf
                    && let Some(ref cap) = capturer
                    && let Some(last_pb) = cap.last_complete_frame()
                {
                    encoder
                        .encode_pixel_buffer(&last_pb, frame_id, now_us, true)
                        .ok()
                } else {
                    None
                }
            } else {
                if force_kf {
                    idle_detector.invalidate();
                }
                let (yuv, _) =
                    generate_test_card_with_format(width, height, frame_id, PixelFormat::Nv12);
                if idle_detector.inspect_nv12(yuv.planes(), force_kf) == IdleDecision::SkipIdle {
                    None
                } else if let Ok(mut pb) = MacPixelBuffer::new_with_format(
                    width,
                    height,
                    PixelFormat::Nv12,
                    ColorMatrix::Bt709Full,
                ) && pb.copy_from_nv12(yuv.planes()).is_ok()
                {
                    encoder
                        .encode_pixel_buffer(&pb, frame_id, now_us, force_kf)
                        .ok()
                } else {
                    None
                }
            };

            if let Some(ef) = encoded {
                if frame_tx.blocking_send((ef, fec_group)).is_err() {
                    break;
                }
                frame_id = frame_id.wrapping_add(1).max(1);
            }
            if capturer.is_none() {
                let elapsed = loop_start.elapsed();
                if let Some(rem) = frame_period.checked_sub(elapsed) {
                    std::thread::sleep(rem);
                }
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        use plugged_in_media::linux::{LinuxEncoderSource, LinuxVaapiHevcEncoder};
        use plugged_in_media::{EncoderConfig, VideoCodec, generate_test_card_with_format};
        use plugged_in_platform::linux::{LinuxScreenCastSession, ScreenCastMode};

        let mut _sc_guard: Option<LinuxScreenCastSession> = None;
        let (width, height, enc_source) = if source != HostSourceMode::Synthetic {
            let mode = if source == HostSourceMode::Virtual {
                ScreenCastMode::Virtual
            } else {
                ScreenCastMode::Monitor
            };
            let mut sc = LinuxScreenCastSession::start_with_mode(mode, true)
                .map_err(|e| format!("Linux ScreenCast failed: {e}"))?;
            let (sw, sh) = sc.size();
            let node_id = sc.node_id();
            let fd = sc
                .take_pipewire_fd()
                .ok_or_else(|| "Linux ScreenCast missing PipeWire FD".to_owned())?;
            _sc_guard = Some(sc);
            (sw, sh, LinuxEncoderSource::PipeWire { fd, node_id })
        } else {
            (1920, 1080, LinuxEncoderSource::AppSrcNv12)
        };

        stats.width.store(width, Ordering::Release);
        stats.height.store(height, Ordering::Release);
        stats.bitrate_kbps.store(20_000, Ordering::Release);

        let is_pipewire = matches!(enc_source, LinuxEncoderSource::PipeWire { .. });
        let enc_cfg = EncoderConfig {
            width,
            height,
            fps: 60,
            target_bitrate_bps: 20_000_000,
            codec: VideoCodec::Hevc,
            pixel_format: PixelFormat::Nv12,
            matrix: ColorMatrix::Bt709Full,
        };
        let mut encoder = LinuxVaapiHevcEncoder::new(enc_cfg, enc_source)
            .map_err(|e| format!("Linux VA-API encoder init failed: {e}"))?;
        if let Ok(Some(warm)) = encoder.prewarm()
            && frame_tx.blocking_send((warm, 8)).is_err()
        {
            return Ok(());
        }

        let mut idle_detector = IdleDetector::new();
        let mut frame_id: u32 = 1;
        let frame_period = Duration::from_micros(16_667);

        while !stop_flag.load(Ordering::Relaxed) {
            let loop_start = Instant::now();
            let manual_kf = manual_kf_flag.swap(false, Ordering::SeqCst);
            let encoded = if is_pipewire {
                if manual_kf {
                    let _ = encoder.force_keyframe();
                }
                encoder
                    .recv_timeout(Duration::from_millis(20))
                    .and_then(Result::ok)
            } else {
                let force_kf = frame_id == 1 || manual_kf;
                if force_kf {
                    idle_detector.invalidate();
                    let _ = encoder.force_keyframe();
                }
                let (yuv, _) =
                    generate_test_card_with_format(width, height, frame_id, PixelFormat::Nv12);
                if idle_detector.inspect_nv12(yuv.planes(), force_kf) == IdleDecision::SkipIdle {
                    None
                } else {
                    encoder
                        .encode_nv12(yuv.planes(), frame_id, now_monotonic_us())
                        .ok()
                }
            };
            let now_us = now_monotonic_us();
            let is_idle = is_pipewire && encoded.is_none();
            let action = abr.lock().map(|mut a| a.poll_action(now_us, is_idle)).ok();
            if let Some(act) = action {
                if let Some(kbps) = act.set_bitrate_kbps {
                    let _ = encoder.set_bitrate_kbps(kbps);
                    stats.bitrate_kbps.store(kbps, Ordering::Release);
                }
                if act.force_keyframe || manual_kf {
                    let _ = encoder.force_keyframe();
                }
            } else if manual_kf {
                let _ = encoder.force_keyframe();
            }
            let fec_group = action.map_or(8, |a| a.fec_group_size);

            if let Some(ef) = encoded {
                if frame_tx.blocking_send((ef, fec_group)).is_err() {
                    break;
                }
                frame_id = frame_id.wrapping_add(1).max(1);
            }
            if !is_pipewire {
                let elapsed = loop_start.elapsed();
                if let Some(rem) = frame_period.checked_sub(elapsed) {
                    std::thread::sleep(rem);
                }
            }
        }
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (source, frame_tx, abr, manual_kf_flag, stop_flag, stats);
        Err("Host streaming requires macOS or Linux".to_owned())
    }
}

/// Configuration for [`spawn_pinned_viewer`], connecting a caller-owned client-only [`QuicPeer`]
/// to a mutually-pinned screen-sharing host over a single QUIC connection.
pub struct PinnedViewerConfig {
    pub peer: QuicPeer,
    pub expected_host: NodeId,
    /// Ordered host candidates (LAN first, Tailscale fallback), raced via 120 ms Happy-Eyeballs.
    pub candidates: Vec<(SocketAddr, PathKind)>,
    /// Whether viewer input forwarding is permitted for this session.
    pub allow_input: bool,
}

impl fmt::Debug for PinnedViewerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedViewerConfig")
            .field("expected_host", &self.expected_host)
            .field("candidates", &self.candidates)
            .field("allow_input", &self.allow_input)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
enum PinnedViewerCommand {
    ForwardInput(InputEvent),
    ReleaseAllNow,
    ForceKeyframe,
    Shutdown,
}

struct PinnedViewerShutdownGuard {
    tx: tokio::sync::mpsc::UnboundedSender<PinnedViewerCommand>,
    allow_input: bool,
    join: std::sync::Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Drop for PinnedViewerShutdownGuard {
    fn drop(&mut self) {
        if self.allow_input {
            let _ = self.tx.send(PinnedViewerCommand::ReleaseAllNow);
        }
        let _ = self.tx.send(PinnedViewerCommand::Shutdown);
        if let Ok(mut guard) = self.join.lock()
            && let Some(handle) = guard.take()
            && handle.thread().id() != std::thread::current().id()
        {
            let _ = handle.join();
        }
    }
}

/// Cloneable handle to a running single-connection mutually-pinned zero-copy screen viewer.
///
/// Dropping the last clone automatically sends `ReleaseAllNow` (when `allow_input == true`)
/// followed by `Shutdown`.
#[derive(Clone)]
pub struct PinnedViewerHandle {
    tx: tokio::sync::mpsc::UnboundedSender<PinnedViewerCommand>,
    allow_input: bool,
    _shutdown_guard: Arc<PinnedViewerShutdownGuard>,
}

impl fmt::Debug for PinnedViewerHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedViewerHandle")
            .field("allow_input", &self.allow_input)
            .finish_non_exhaustive()
    }
}

impl PinnedViewerHandle {
    /// Convenience alias for [`spawn_pinned_viewer`].
    #[must_use]
    pub fn spawn(cfg: PinnedViewerConfig, host: Arc<dyn ScreenShareHost>) -> Self {
        spawn_pinned_viewer(cfg, host)
    }

    #[must_use]
    pub const fn allow_input(&self) -> bool {
        self.allow_input
    }

    /// Forward a single 32-byte wire [`InputEvent`] to the host (no-op when `allow_input == false`).
    pub fn forward_input(&self, ev: InputEvent) {
        if self.allow_input {
            let _ = self.tx.send(PinnedViewerCommand::ForwardInput(ev));
        }
    }

    /// Send an ungated 3x redundant `ReleaseAll` burst (no-op when `allow_input == false`).
    pub fn release_all_now(&self) {
        if self.allow_input {
            let _ = self.tx.send(PinnedViewerCommand::ReleaseAllNow);
        }
    }

    /// Request an immediate recovery IDR keyframe from the host.
    pub fn force_keyframe(&self) {
        let _ = self.tx.send(PinnedViewerCommand::ForceKeyframe);
    }

    /// Gracefully release held keys (when `allow_input == true`) and shut down the viewer.
    pub fn shutdown(&self) {
        if self.allow_input {
            let _ = self.tx.send(PinnedViewerCommand::ReleaseAllNow);
        }
        let _ = self.tx.send(PinnedViewerCommand::Shutdown);
    }
}

/// Spawn a single-connection mutually-pinned screen-sharing viewer using the caller's
/// already-bound client-only [`QuicPeer`].
///
/// Runs the viewer loop and hardware HEVC decoder on a dedicated OS thread
/// (`plugged-in-pinned-viewer`) so neither caller Tokio workers nor GUI main threads are ever
/// blocked by VideoToolbox / VA-API decode or frame presentation.
#[must_use]
pub fn spawn_pinned_viewer(
    cfg: PinnedViewerConfig,
    host: Arc<dyn ScreenShareHost>,
) -> PinnedViewerHandle {
    let allow_input = cfg.allow_input;
    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel::<PinnedViewerCommand>();
    let guard_tx = cmd_tx.clone();
    let host_err = Arc::clone(&host);

    let join_handle = match std::thread::Builder::new()
        .name("plugged-in-pinned-viewer".into())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                host.on_notice("error: failed to start Tokio runtime for pinned viewer".into());
                return;
            };
            rt.block_on(run_pinned_viewer(cfg, host, cmd_rx));
        }) {
        Ok(handle) => Some(handle),
        Err(e) => {
            host_err.on_notice(format!("error: failed to spawn pinned viewer thread: {e}"));
            None
        }
    };

    PinnedViewerHandle {
        tx: cmd_tx,
        allow_input,
        _shutdown_guard: Arc::new(PinnedViewerShutdownGuard {
            tx: guard_tx,
            allow_input,
            join: std::sync::Mutex::new(join_handle),
        }),
    }
}

type PinnedDialFuture<'a> = Pin<
    Box<
        dyn Future<Output = (SocketAddr, PathKind, Result<PeerSession, TransportError>)>
            + Send
            + 'a,
    >,
>;

async fn dial_pinned_happy_eyeballs(
    peer: &QuicPeer,
    candidates: &[(SocketAddr, PathKind)],
    expected_host: NodeId,
) -> Result<(PeerSession, SocketAddr, PathKind), TransportError> {
    if candidates.is_empty() {
        return Err(TransportError::Config(
            "no pinned screen viewer dial candidates".into(),
        ));
    }
    if candidates.len() == 1 {
        let (addr, path) = candidates[0];
        let sess = peer
            .connect_pinned_with_role(addr, path, SessionRole::Media, expected_host)
            .await?;
        return Ok((sess, addr, path));
    }

    let has_lan = candidates.iter().any(|(_, p)| *p == PathKind::DirectLan);
    let has_ts = candidates.iter().any(|(_, p)| *p == PathKind::Tailscale);
    let (wave_a, mut wave_b): (Vec<_>, Vec<_>) = if has_lan && has_ts {
        candidates
            .iter()
            .copied()
            .partition(|(_, p)| *p == PathKind::DirectLan)
    } else {
        (vec![candidates[0]], candidates[1..].to_vec())
    };

    let make_fut = |addr: SocketAddr, path: PathKind| -> PinnedDialFuture<'_> {
        Box::pin(async move {
            let res = peer
                .connect_pinned_with_role(addr, path, SessionRole::Media, expected_host)
                .await;
            (addr, path, res)
        })
    };

    let mut active: Vec<PinnedDialFuture<'_>> =
        wave_a.into_iter().map(|(a, p)| make_fut(a, p)).collect();
    let mut last_err: Option<TransportError> = None;
    let stagger = tokio::time::sleep(PINNED_HAPPY_EYEBALLS_HEADSTART);
    tokio::pin!(stagger);

    loop {
        if active.is_empty() {
            if !wave_b.is_empty() {
                for (a, p) in wave_b.drain(..) {
                    active.push(make_fut(a, p));
                }
            } else {
                return Err(last_err.unwrap_or_else(|| {
                    TransportError::Config("all pinned screen dial candidates failed".into())
                }));
            }
        }

        let poll_next = std::future::poll_fn(|cx| {
            for idx in 0..active.len() {
                if let std::task::Poll::Ready((addr, path, res)) = active[idx].as_mut().poll(cx) {
                    let _completed = active.swap_remove(idx);
                    return std::task::Poll::Ready(res.map(|s| (s, addr, path)));
                }
            }
            std::task::Poll::Pending
        });

        tokio::select! {
            biased;
            res = poll_next => match res {
                Ok(winner) => {
                    // Cancel every losing leg immediately.
                    drop(active);
                    return Ok(winner);
                }
                Err(e) => last_err = Some(e),
            },
            _ = &mut stagger, if !wave_b.is_empty() => {
                for (a, p) in wave_b.drain(..) {
                    active.push(make_fut(a, p));
                }
            }
        }
    }
}

async fn run_pinned_viewer(
    cfg: PinnedViewerConfig,
    host: Arc<dyn ScreenShareHost>,
    mut cmd_rx: tokio::sync::mpsc::UnboundedReceiver<PinnedViewerCommand>,
) {
    let local_addr = cfg
        .peer
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    let allow_input = cfg.allow_input;

    let dial_result = {
        let dial_fut = tokio::time::timeout(
            PINNED_VIEWER_DIAL_DEADLINE,
            dial_pinned_happy_eyeballs(&cfg.peer, &cfg.candidates, cfg.expected_host),
        );
        tokio::pin!(dial_fut);

        loop {
            tokio::select! {
                biased;
                cmd = cmd_rx.recv() => match cmd {
                    Some(PinnedViewerCommand::Shutdown) | None => {
                        cfg.peer.close();
                        host.on_peer_disconnected(local_addr);
                        return;
                    }
                    Some(_) => {}
                },
                res = &mut dial_fut => break res,
            }
        }
    };

    let (session, winning_addr, winning_path) = match dial_result {
        Ok(Ok(triple)) => triple,
        Ok(Err(e)) => {
            host.on_notice(format!("Pinned screen viewer dial failed: {e}"));
            cfg.peer.close();
            host.on_peer_disconnected(local_addr);
            return;
        }
        Err(_) => {
            host.on_notice("Pinned screen viewer dial timed out".into());
            cfg.peer.close();
            host.on_peer_disconnected(local_addr);
            return;
        }
    };

    let (transport_kind, transport_label) = match winning_path {
        PathKind::DirectLan => (
            SessionTransportKind::DirectLan,
            format!("Pinned QUIC Direct LAN ({winning_addr})"),
        ),
        PathKind::Tailscale => (
            SessionTransportKind::TailscaleDirect,
            format!("Pinned QUIC Tailscale ({winning_addr})"),
        ),
    };
    host.on_transport_discovered(transport_kind, transport_label);
    host.on_peer_connected(winning_addr);

    // Send an immediate RTT probe so the host sees active traffic on this winning leg right away.
    {
        let mut ping = [0u8; 12];
        ping[0..4].copy_from_slice(&MAGIC_CLKP);
        ping[4..12].copy_from_slice(&now_monotonic_us().to_le_bytes());
        let _ = session.send_raw_datagram(Bytes::copy_from_slice(&ping));
    }

    let mut reassembler = FrameReassembler::new(6);
    let mut cursor_filter = CursorDatagramFilter::default();

    #[cfg(target_os = "macos")]
    let mut decoder = plugged_in_media::macos::MacHevcDecoder::with_format(
        PixelFormat::Nv12,
        ColorMatrix::Bt709Full,
    );
    #[cfg(target_os = "linux")]
    let dec_notify = Arc::new(tokio::sync::Notify::new());
    #[cfg(target_os = "linux")]
    let mut decoder: Option<plugged_in_media::linux::LinuxVaapiHevcDecoder> = None;
    #[cfg(target_os = "linux")]
    let mut decoder_dims: Option<(u32, u32)> = None;
    #[cfg(target_os = "linux")]
    let mut decoder_error: Option<String> = None;

    let mut frames_rendered: u64 = 0;
    let mut win_frames: u64 = 0;
    let mut win_bytes: u64 = 0;
    let mut prev_fec_recovered: u64 = 0;
    let mut prev_presented: u64 = host.presented_frame_count().unwrap_or(0);
    let mut last_hud = Instant::now();
    let mut hud_tick = tokio::time::interval(Duration::from_millis(250));
    let mut ack_tick = tokio::time::interval(Duration::from_millis(50));
    let mut ack_seq: u32 = 0;
    let mut last_decoded_frame: u32 = 0;
    let mut last_presented_frame: u32 = 0;
    let mut last_probe_ts_us: u64 = 0;
    let mut last_probe_rx_us: u64 = 0;
    let mut last_dec_ms = 0.0f64;
    let mut last_gpu_ms = 0.0f64;
    let mut last_zero_copy = false;
    let mut last_nv12_renderer = false;
    let mut last_dims = (1920u32, 1080u32);
    let mut manual_keyframe_req = false;
    let mut sent_release_on_exit = false;

    let send_vack = |session: &PeerSession,
                     reassembler: &FrameReassembler,
                     ack_seq: &mut u32,
                     last_decoded_frame: u32,
                     last_presented_frame: u32,
                     last_probe_ts_us: u64,
                     last_probe_rx_us: u64,
                     win_bytes: u64,
                     last_hud: Instant,
                     needs_kf: bool| {
        if last_probe_rx_us == 0 && !needs_kf {
            return;
        }
        *ack_seq = ack_seq.wrapping_add(1);
        let stats = reassembler.stats();
        let hold_us = if last_probe_rx_us > 0 {
            now_monotonic_us()
                .saturating_sub(last_probe_rx_us)
                .min(u64::from(MAX_HOLD_US)) as u32
        } else {
            0
        };
        let ack = VideoAckData {
            stream_gen: 1,
            ack_seq: *ack_seq,
            last_decoded_frame,
            last_presented_frame,
            frames_fec_recovered: stats.frames_fec_recovered as u32,
            frames_dropped: stats.frames_dropped_incomplete as u32,
            needs_keyframe: needs_kf,
            echo_probe_us: last_probe_ts_us,
            receiver_hold_us: hold_us,
            active_bitrate_kbps: ((win_bytes as f64 * 8.0)
                / last_hud.elapsed().as_secs_f64().max(0.05)
                / 1000.0) as u32,
        };
        if let Some(pkt) = encode_vack_datagram(&ack) {
            let _ = session.send_raw_datagram(pkt);
        }
    };

    loop {
        #[cfg(target_os = "linux")]
        {
            tokio::select! {
                cmd = cmd_rx.recv() => match cmd {
                    Some(PinnedViewerCommand::ForwardInput(ev)) => {
                        if allow_input {
                            send_pinned_input_datagram(&session, &ev);
                        }
                    }
                    Some(PinnedViewerCommand::ReleaseAllNow) => {
                        if allow_input {
                            send_pinned_release_all(&session);
                        }
                    }
                    Some(PinnedViewerCommand::ForceKeyframe) => {
                        manual_keyframe_req = true;
                        reassembler.mark_decode_error();
                        send_vack(
                            &session,
                            &reassembler,
                            &mut ack_seq,
                            last_decoded_frame,
                            last_presented_frame,
                            last_probe_ts_us,
                            last_probe_rx_us,
                            win_bytes,
                            last_hud,
                            true,
                        );
                    }
                    Some(PinnedViewerCommand::Shutdown) | None => {
                        if allow_input {
                            send_pinned_release_all(&session);
                            sent_release_on_exit = true;
                        }
                        break;
                    }
                },
                _ = ack_tick.tick() => {
                    let needs_kf = reassembler.needs_keyframe() || manual_keyframe_req;
                    manual_keyframe_req = false;
                    send_vack(
                        &session,
                        &reassembler,
                        &mut ack_seq,
                        last_decoded_frame,
                        last_presented_frame,
                        last_probe_ts_us,
                        last_probe_rx_us,
                        win_bytes,
                        last_hud,
                        needs_kf,
                    );
                }
                _ = hud_tick.tick() => {
                    let mut ping = [0u8; 12];
                    ping[0..4].copy_from_slice(&MAGIC_CLKP);
                    ping[4..12].copy_from_slice(&now_monotonic_us().to_le_bytes());
                    let _ = session.send_raw_datagram(Bytes::copy_from_slice(&ping));

                    let dt = last_hud.elapsed().as_secs_f64().max(1e-3);
                    let presented_now = host.presented_frame_count().unwrap_or(frames_rendered);
                    let presented_delta = presented_now.saturating_sub(prev_presented);
                    prev_presented = presented_now;
                    let fps = if presented_delta > 0 {
                        presented_delta as f64 / dt
                    } else {
                        win_frames as f64 / dt
                    };
                    let mbps = (win_bytes as f64 * 8.0) / (dt * 1_000_000.0);
                    let stats = reassembler.stats();
                    let needs_kf = reassembler.needs_keyframe();
                    let fec_delta = stats.frames_fec_recovered.saturating_sub(prev_fec_recovered);
                    prev_fec_recovered = stats.frames_fec_recovered;
                    let status = if decoder_error.is_some() {
                        SessionLinkStatus::Degraded
                    } else if win_frames == 0 && win_bytes == 0 {
                        SessionLinkStatus::IdleSkipping
                    } else if fec_delta > 0 || needs_kf {
                        SessionLinkStatus::Degraded
                    } else {
                        SessionLinkStatus::Live
                    };
                    host.on_stats(SessionStats {
                        status,
                        width: last_dims.0,
                        height: last_dims.1,
                        fps,
                        bitrate_mbps: mbps,
                        decode_ms: last_dec_ms,
                        gpu_ms: last_gpu_ms,
                        zero_copy: last_zero_copy,
                        used_nv12_renderer: last_nv12_renderer,
                        frames_rendered,
                        fec_recovered: stats.frames_fec_recovered,
                        needs_keyframe: needs_kf,
                        notice: decoder_error.clone(),
                    });
                    win_frames = 0;
                    win_bytes = 0;
                    last_hud = Instant::now();
                }
                _ = dec_notify.notified() => {
                    if let Some(ref dec) = decoder {
                        while let Some(Ok(decoded)) = dec.try_recv() {
                            let vf = decoded.frame;
                            if vf.frame_id == 0 {
                                let _ = host.on_video_frame(&vf, true);
                                let _ = session.send_raw_datagram(Bytes::copy_from_slice(&MAGIC_RDY0));
                                dec.recycle_frame(vf);
                                continue;
                            }
                            last_decoded_frame = vf.frame_id;
                            last_dec_ms =
                                vf.decode_done_us.saturating_sub(decoded.reasm_done_us) as f64
                                    / 1000.0;
                            last_dims = (vf.width, vf.height);
                            let pres = host.on_video_frame(&vf, false);
                            if pres.presented {
                                last_presented_frame = vf.frame_id;
                                frames_rendered += 1;
                                win_frames += 1;
                                last_zero_copy = pres.zero_copy;
                                last_nv12_renderer = pres.used_nv12_renderer;
                                last_gpu_ms = pres.gpu_ms;
                            }
                            dec.recycle_frame(vf);
                        }
                    }
                }
                res = session.recv_raw_datagram() => {
                    let Ok(dgram) = res else { break };
                    if dgram.len() >= 20 && dgram[0..4] == MAGIC_CLKR {
                        let t_sent =
                            u64::from_le_bytes(dgram[4..12].try_into().unwrap_or([0; 8]));
                        let rtt_ms = now_monotonic_us().saturating_sub(t_sent) as f64 / 1000.0;
                        if rtt_ms.is_finite() && rtt_ms < 5_000.0 {
                            host.on_rtt_ms(rtt_ms);
                        }
                        continue;
                    }
                    if dgram.len() >= 12 && dgram[0..4] == MAGIC_CLKP {
                        let t_rx = now_monotonic_us();
                        let mut reply = [0u8; 20];
                        reply[0..4].copy_from_slice(&MAGIC_CLKR);
                        reply[4..12].copy_from_slice(&dgram[4..12]);
                        reply[12..20].copy_from_slice(&t_rx.to_le_bytes());
                        let _ = session.send_raw_datagram(Bytes::copy_from_slice(&reply));
                        continue;
                    }
                    if dgram.len() >= 4 && dgram[0..4] == MAGIC_SYNC {
                        continue;
                    }
                    if let Some(pkt) = CursorDatagram::decode(&dgram) {
                        if cursor_filter.accept(pkt) {
                            host.on_cursor(CursorUpdate {
                                visible: pkt.visible,
                                norm_x: pkt.norm_x(),
                                norm_y: pkt.norm_y(),
                                shape_id: pkt.shape_id,
                                seq: pkt.seq,
                            });
                        }
                        continue;
                    }
                    win_bytes += dgram.len() as u64;
                    if let Ok(Some(encoded)) = reassembler.push_datagram_bytes(dgram) {
                        last_probe_ts_us = encoded.capture_ts_us;
                        last_probe_rx_us = now_monotonic_us();
                        let dims = (encoded.width.max(16), encoded.height.max(16));
                        if decoder_dims != Some(dims) {
                            let cb = Arc::clone(&dec_notify);
                            match plugged_in_media::linux::LinuxVaapiHevcDecoder::new(
                                dims.0,
                                dims.1,
                                ColorMatrix::Bt709Full,
                            ) {
                                Ok(d) => {
                                    decoder = Some(d.with_on_frame(Arc::new(move || cb.notify_one())));
                                    decoder_dims = Some(dims);
                                    decoder_error = None;
                                }
                                Err(e) => {
                                    decoder = None;
                                    decoder_dims = None;
                                    decoder_error = Some(format!(
                                        "VA-API HEVC decoder failed ({}x{}): {e}",
                                        dims.0, dims.1
                                    ));
                                }
                            }
                        }
                        if let Some(ref mut dec) = decoder
                            && dec.submit(&encoded, last_probe_rx_us).is_err()
                        {
                            reassembler.mark_decode_error();
                        }
                    }
                }
            }
        }

        #[cfg(not(target_os = "linux"))]
        {
            tokio::select! {
                cmd = cmd_rx.recv() => match cmd {
                    Some(PinnedViewerCommand::ForwardInput(ev)) => {
                        if allow_input {
                            send_pinned_input_datagram(&session, &ev);
                        }
                    }
                    Some(PinnedViewerCommand::ReleaseAllNow) => {
                        if allow_input {
                            send_pinned_release_all(&session);
                        }
                    }
                    Some(PinnedViewerCommand::ForceKeyframe) => {
                        manual_keyframe_req = true;
                        reassembler.mark_decode_error();
                        send_vack(
                            &session,
                            &reassembler,
                            &mut ack_seq,
                            last_decoded_frame,
                            last_presented_frame,
                            last_probe_ts_us,
                            last_probe_rx_us,
                            win_bytes,
                            last_hud,
                            true,
                        );
                    }
                    Some(PinnedViewerCommand::Shutdown) | None => {
                        if allow_input {
                            send_pinned_release_all(&session);
                            sent_release_on_exit = true;
                        }
                        break;
                    }
                },
                _ = ack_tick.tick() => {
                    let needs_kf = reassembler.needs_keyframe() || manual_keyframe_req;
                    manual_keyframe_req = false;
                    send_vack(
                        &session,
                        &reassembler,
                        &mut ack_seq,
                        last_decoded_frame,
                        last_presented_frame,
                        last_probe_ts_us,
                        last_probe_rx_us,
                        win_bytes,
                        last_hud,
                        needs_kf,
                    );
                }
                _ = hud_tick.tick() => {
                    let mut ping = [0u8; 12];
                    ping[0..4].copy_from_slice(&MAGIC_CLKP);
                    ping[4..12].copy_from_slice(&now_monotonic_us().to_le_bytes());
                    let _ = session.send_raw_datagram(Bytes::copy_from_slice(&ping));

                    let dt = last_hud.elapsed().as_secs_f64().max(1e-3);
                    let presented_now = host.presented_frame_count().unwrap_or(frames_rendered);
                    let presented_delta = presented_now.saturating_sub(prev_presented);
                    prev_presented = presented_now;
                    let fps = if presented_delta > 0 {
                        presented_delta as f64 / dt
                    } else {
                        win_frames as f64 / dt
                    };
                    let mbps = (win_bytes as f64 * 8.0) / (dt * 1_000_000.0);
                    let stats = reassembler.stats();
                    let needs_kf = reassembler.needs_keyframe();
                    let fec_delta = stats.frames_fec_recovered.saturating_sub(prev_fec_recovered);
                    prev_fec_recovered = stats.frames_fec_recovered;
                    let status = if win_frames == 0 && win_bytes == 0 {
                        SessionLinkStatus::IdleSkipping
                    } else if fec_delta > 0 || needs_kf {
                        SessionLinkStatus::Degraded
                    } else {
                        SessionLinkStatus::Live
                    };
                    host.on_stats(SessionStats {
                        status,
                        width: last_dims.0,
                        height: last_dims.1,
                        fps,
                        bitrate_mbps: mbps,
                        decode_ms: last_dec_ms,
                        gpu_ms: last_gpu_ms,
                        zero_copy: last_zero_copy,
                        used_nv12_renderer: last_nv12_renderer,
                        frames_rendered,
                        fec_recovered: stats.frames_fec_recovered,
                        needs_keyframe: needs_kf,
                        notice: None,
                    });
                    win_frames = 0;
                    win_bytes = 0;
                    last_hud = Instant::now();
                }
                res = session.recv_raw_datagram() => {
                    let Ok(dgram) = res else { break };
                    if dgram.len() >= 20 && dgram[0..4] == MAGIC_CLKR {
                        let t_sent =
                            u64::from_le_bytes(dgram[4..12].try_into().unwrap_or([0; 8]));
                        let rtt_ms = now_monotonic_us().saturating_sub(t_sent) as f64 / 1000.0;
                        if rtt_ms.is_finite() && rtt_ms < 5_000.0 {
                            host.on_rtt_ms(rtt_ms);
                        }
                        continue;
                    }
                    if dgram.len() >= 12 && dgram[0..4] == MAGIC_CLKP {
                        let t_rx = now_monotonic_us();
                        let mut reply = [0u8; 20];
                        reply[0..4].copy_from_slice(&MAGIC_CLKR);
                        reply[4..12].copy_from_slice(&dgram[4..12]);
                        reply[12..20].copy_from_slice(&t_rx.to_le_bytes());
                        let _ = session.send_raw_datagram(Bytes::copy_from_slice(&reply));
                        continue;
                    }
                    if dgram.len() >= 4 && dgram[0..4] == MAGIC_SYNC {
                        continue;
                    }
                    if let Some(pkt) = CursorDatagram::decode(&dgram) {
                        if cursor_filter.accept(pkt) {
                            host.on_cursor(CursorUpdate {
                                visible: pkt.visible,
                                norm_x: pkt.norm_x(),
                                norm_y: pkt.norm_y(),
                                shape_id: pkt.shape_id,
                                seq: pkt.seq,
                            });
                        }
                        continue;
                    }
                    win_bytes += dgram.len() as u64;
                    let Ok(Some(encoded)) = reassembler.push_datagram_bytes(dgram) else {
                        continue;
                    };
                    let reasm_us = now_monotonic_us();
                    last_probe_ts_us = encoded.capture_ts_us;
                    last_probe_rx_us = reasm_us;
                    #[cfg(target_os = "macos")]
                    match decoder.decode(&encoded) {
                        Ok(vf) => {
                            if vf.frame_id == 0 {
                                let _ = host.on_video_frame(&vf, true);
                                let _ = session.send_raw_datagram(Bytes::copy_from_slice(&MAGIC_RDY0));
                                continue;
                            }
                            last_decoded_frame = vf.frame_id;
                            last_dec_ms =
                                vf.decode_done_us.saturating_sub(reasm_us) as f64 / 1000.0;
                            last_dims = (vf.width, vf.height);
                            let pres = host.on_video_frame(&vf, false);
                            if pres.presented {
                                last_presented_frame = vf.frame_id;
                                frames_rendered += 1;
                                win_frames += 1;
                                last_zero_copy = pres.zero_copy;
                                last_nv12_renderer = pres.used_nv12_renderer;
                                last_gpu_ms = pres.gpu_ms;
                            }
                        }
                        Err(_) => {
                            reassembler.mark_decode_error();
                        }
                    }
                }
            }
        }
    }

    if allow_input && !sent_release_on_exit {
        send_pinned_release_all(&session);
    }
    // Flush queued ReleaseAll datagrams on the wire before sending CONNECTION_CLOSE, then await
    // endpoint idle under a bounded deadline so the host learns of disconnect immediately instead
    // of waiting ~15-20s for QUIC idle timeout.
    if allow_input {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    session.close();
    cfg.peer.close();
    let _ = tokio::time::timeout(Duration::from_millis(250), cfg.peer.wait_idle()).await;
    host.on_peer_disconnected(winning_addr);
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FramePresentation, VideoFrame};
    use plugged_in_platform::{BufferProfile, TrafficClass};

    struct PinnedUnitSink {
        frames: AtomicU64,
        connected: AtomicBool,
        disconnected: AtomicBool,
    }

    impl ScreenShareHost for PinnedUnitSink {
        fn on_video_frame(&self, _frame: &VideoFrame, is_warmup: bool) -> FramePresentation {
            if !is_warmup {
                self.frames.fetch_add(1, Ordering::SeqCst);
            }
            FramePresentation {
                presented: !is_warmup,
                zero_copy: true,
                used_nv12_renderer: false,
                gpu_ms: 0.1,
            }
        }

        fn on_peer_connected(&self, _peer_addr: SocketAddr) {
            self.connected.store(true, Ordering::SeqCst);
        }

        fn on_peer_disconnected(&self, _listen_addr: SocketAddr) {
            self.disconnected.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn pinned_host_and_viewer_enforce_allow_input_and_happy_eyeballs() {
        // Case 1: allow_input = true with Happy-Eyeballs (dead candidate + real host candidate).
        let viewer_peer = QuicPeer::bind_client_only(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            TrafficClass::InteractiveVideo,
            BufferProfile::Media,
        )
        .expect("bind viewer peer");
        let host_peer = QuicPeer::bind_mutual_pinned(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            PathKind::DirectLan,
            TrafficClass::InteractiveVideo,
            BufferProfile::Media,
            viewer_peer.node_id(),
        )
        .expect("bind host peer");

        let host_addr = host_peer.local_addr().expect("host addr");
        let host_node_id = host_peer.node_id();
        let stats = Arc::new(PinnedHostStats::new());
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        let stats_host = Arc::clone(&stats);
        let host_task = tokio::spawn(async move {
            let sess = host_peer
                .accept()
                .await
                .expect("accept ok")
                .expect("session");
            let res = run_pinned_host_streamer(PinnedHostConfig {
                session: sess.clone(),
                source: HostSourceMode::Synthetic,
                allow_input: true,
                seat_lease: None,
                use_noop_injector: true,
                shutdown: shutdown_rx,
                stats: stats_host,
            })
            .await;
            sess.close();
            host_peer.close();
            res
        });

        let sink = Arc::new(PinnedUnitSink {
            frames: AtomicU64::new(0),
            connected: AtomicBool::new(false),
            disconnected: AtomicBool::new(false),
        });
        // Put an unreachable port first, then the real host as Tailscale fallback so Happy-Eyeballs
        // must race and pick the live candidate cleanly.
        let dead_probe = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind dead probe");
        let dead_addr = dead_probe.local_addr().expect("dead addr");
        drop(dead_probe);

        let handle = spawn_pinned_viewer(
            PinnedViewerConfig {
                peer: viewer_peer,
                expected_host: host_node_id,
                candidates: vec![
                    (dead_addr, PathKind::DirectLan),
                    (host_addr, PathKind::Tailscale),
                ],
                allow_input: true,
            },
            Arc::clone(&sink) as Arc<dyn ScreenShareHost>,
        );

        let deadline = Instant::now() + Duration::from_secs(6);
        let mut sent_input = false;
        while Instant::now() < deadline {
            if sink.connected.load(Ordering::SeqCst) && !sent_input {
                handle.forward_input(InputEvent::new(
                    1,
                    now_monotonic_us(),
                    InputKind::KeyDown,
                    0x04,
                    1,
                    0,
                ));
                handle.forward_input(InputEvent::new(
                    2,
                    now_monotonic_us(),
                    InputKind::MouseAbs,
                    0,
                    32768,
                    32768,
                ));
                sent_input = true;
            }
            if sink.frames.load(Ordering::SeqCst) >= 3 && stats.injected_events() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        assert!(sink.frames.load(Ordering::SeqCst) >= 3);
        assert!(stats.frames_sent() > 0);
        assert!(stats.injected_events() >= 2);

        // Shutting down host must cleanly release held keys (KeyDown 0x04 above) and exit Ok(()).
        let _ = shutdown_tx.send(true);
        let host_res = tokio::time::timeout(Duration::from_secs(3), host_task)
            .await
            .expect("host exit timeout")
            .expect("host join");
        assert!(host_res.is_ok(), "host exited with error: {host_res:?}");
        handle.shutdown();

        // Case 2: allow_input = false must ignore any incoming InputEvent datagrams on host.
        let viewer_peer2 = QuicPeer::bind_client_only(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            TrafficClass::InteractiveVideo,
            BufferProfile::Media,
        )
        .expect("bind viewer peer 2");
        let host_peer2 = QuicPeer::bind_mutual_pinned(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            PathKind::DirectLan,
            TrafficClass::InteractiveVideo,
            BufferProfile::Media,
            viewer_peer2.node_id(),
        )
        .expect("bind host peer 2");
        let host_addr2 = host_peer2.local_addr().expect("host addr 2");
        let host_node_id2 = host_peer2.node_id();
        let stats2 = Arc::new(PinnedHostStats::new());
        let (shutdown_tx2, shutdown_rx2) = tokio::sync::watch::channel(false);

        let stats_host2 = Arc::clone(&stats2);
        let host_task2 = tokio::spawn(async move {
            let sess = host_peer2
                .accept()
                .await
                .expect("accept ok")
                .expect("session");
            let res = run_pinned_host_streamer(PinnedHostConfig {
                session: sess.clone(),
                source: HostSourceMode::Synthetic,
                allow_input: false,
                seat_lease: None,
                use_noop_injector: true,
                shutdown: shutdown_rx2,
                stats: stats_host2,
            })
            .await;
            sess.close();
            host_peer2.close();
            res
        });

        // Connect raw client session and send a raw 32-byte InputEvent + CLKP directly to verify
        // host-side enforcement even if a misbehaving viewer tries to inject input.
        let raw_sess = viewer_peer2
            .connect_pinned_with_role(
                host_addr2,
                PathKind::DirectLan,
                SessionRole::Media,
                host_node_id2,
            )
            .await
            .expect("connect view-only");
        let ev = InputEvent::new(1, now_monotonic_us(), InputKind::KeyDown, 0x04, 1, 0);
        raw_sess
            .send_raw_datagram(encode_pinned_input(&ev))
            .expect("send tagged input");
        let mut ping = [0u8; 12];
        ping[0..4].copy_from_slice(&MAGIC_CLKP);
        ping[4..12].copy_from_slice(&now_monotonic_us().to_le_bytes());
        raw_sess
            .send_raw_datagram(Bytes::copy_from_slice(&ping))
            .expect("send clkp");

        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < wait_deadline && stats2.control_packets_rx() == 0 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(
            stats2.control_packets_rx() >= 1,
            "host must process CLKP even when allow_input == false"
        );
        assert_eq!(
            stats2.injected_events(),
            0,
            "host MUST ignore InputEvent datagrams when allow_input == false"
        );

        let _ = shutdown_tx2.send(true);
        raw_sess.close();
        viewer_peer2.close();
        let host_res2 = tokio::time::timeout(Duration::from_secs(3), host_task2)
            .await
            .expect("host2 exit timeout")
            .expect("host2 join");
        assert!(host_res2.is_ok());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pinned_viewer_shutdown_releases_held_key_under_one_second() {
        let viewer_peer = QuicPeer::bind_client_only(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            TrafficClass::InteractiveVideo,
            BufferProfile::Media,
        )
        .expect("bind viewer peer");
        let host_peer = QuicPeer::bind_mutual_pinned(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            PathKind::DirectLan,
            TrafficClass::InteractiveVideo,
            BufferProfile::Media,
            viewer_peer.node_id(),
        )
        .expect("bind host peer");
        let host_addr = host_peer.local_addr().expect("host addr");
        let host_node_id = host_peer.node_id();
        let stats = Arc::new(PinnedHostStats::new());
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        let stats_host = Arc::clone(&stats);
        let host_task = tokio::spawn(async move {
            let sess = host_peer
                .accept()
                .await
                .expect("accept ok")
                .expect("session");
            let res = run_pinned_host_streamer(PinnedHostConfig {
                session: sess.clone(),
                source: HostSourceMode::Synthetic,
                allow_input: true,
                seat_lease: None,
                use_noop_injector: true,
                shutdown: shutdown_rx,
                stats: stats_host,
            })
            .await;
            sess.close();
            host_peer.close();
            res
        });

        let sink = Arc::new(PinnedUnitSink {
            frames: AtomicU64::new(0),
            connected: AtomicBool::new(false),
            disconnected: AtomicBool::new(false),
        });
        let handle = spawn_pinned_viewer(
            PinnedViewerConfig {
                peer: viewer_peer,
                expected_host: host_node_id,
                candidates: vec![(host_addr, PathKind::DirectLan)],
                allow_input: true,
            },
            sink.clone(),
        );

        let connect_deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < connect_deadline && !sink.connected.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(sink.connected.load(Ordering::Acquire), "viewer must connect");

        handle.forward_input(InputEvent::new(
            1,
            now_monotonic_us(),
            InputKind::KeyDown,
            0x04,
            1,
            0,
        ));
        let key_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < key_deadline && stats.injected_events() == 0 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(
            stats.injected_events(),
            1,
            "redundant KeyDown must deduplicate to exactly 1 injected event"
        );

        // Shut down ONLY the viewer (host shutdown_tx is NOT triggered!): host must receive
        // ReleaseAll + CONNECTION_CLOSE and exit cleanly in well under 1 second.
        let shutdown_start = Instant::now();
        handle.shutdown();
        let host_res = tokio::time::timeout(Duration::from_secs(1), host_task)
            .await
            .expect("host must observe viewer shutdown & release held keys in <1s")
            .expect("host join");
        assert!(host_res.is_ok());
        assert!(
            shutdown_start.elapsed() < Duration::from_secs(1),
            "viewer shutdown must close host session in <1s (took {:?})",
            shutdown_start.elapsed()
        );
    }
}
