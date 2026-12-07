//! UI-agnostic live screen-sharing and input-over-video session engine for `plugged-in`.
//!
//! Keeps all QUIC Control+Media pairing, hardware capture/encode/decode orchestration,
//! `LiveVideoAbr` (`VirtualAbrV4`), `PICR` 120 Hz hardware cursor streaming, `VACK`/`RDY0`
//! feedback, and host-side `InputInjector` + `ReceiverKeyState::release_all()` strictly inside
//! the core library — with `#![forbid(unsafe_code)]` and zero UI/GPU framework dependencies.
//!
//! Both standalone `plugged-in-desktop` and embedded `somewhere-desktop` (or any Swift/CLI
//! frontend) implement [`ScreenShareHost`] to present decoded [`VideoFrame`]s and fold status.
#![forbid(unsafe_code)]

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

mod pinned;

pub use pinned::{
    PinnedHostConfig, PinnedHostStats, PinnedViewerConfig, PinnedViewerHandle,
    run_pinned_host_streamer, spawn_pinned_viewer,
};
pub use plugged_in_media::VideoFrame;

use bytes::Bytes;
use plugged_in_media::{
    ColorMatrix, CursorDatagram, CursorDatagramFilter, EncodedFrame, FrameReassembler,
    LiveVideoAbr, PixelFormat, SliceConfig, now_monotonic_us, slice_encoded_frame_cb,
};
use plugged_in_platform::{BufferProfile, InputInjector, ModifierPolicy, NoopInjector, SeatLease};
use plugged_in_protocol::{
    ControlMessage, INPUT_EVENT_WIRE_LEN, InputEvent, InputKind, ReceiverKeyState, VideoAckData,
};
use plugged_in_transport::{
    PathKind, PeerSession, QuicPeer, SessionRole, TrafficClass, discover_tailscale,
};

const MAGIC_CLKP: [u8; 4] = *b"CLKP";
const MAGIC_CLKR: [u8; 4] = *b"CLKR";
const MAGIC_SYNC: [u8; 4] = *b"SYNC";
const MAGIC_RDY0: [u8; 4] = *b"RDY0";
const MAGIC_VACK: [u8; 4] = *b"VACK";
const MAX_HOLD_US: u32 = 10_000_000;

/// Host capture source mode for outgoing screen sharing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HostSourceMode {
    #[default]
    Display,
    Virtual,
    Synthetic,
}

impl HostSourceMode {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Display => "Primary Display",
            Self::Virtual => "Virtual Display (Sidecar)",
            Self::Synthetic => "Synthetic Test Card",
        }
    }

    #[must_use]
    pub fn from_wire_str(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "virtual" | "sidecar" => Self::Virtual,
            "synthetic" | "test" => Self::Synthetic,
            _ => Self::Display,
        }
    }

    #[must_use]
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Display => "display",
            Self::Virtual => "virtual",
            Self::Synthetic => "synthetic",
        }
    }
}

/// High-level viewer link state reported by [`ScreenShareSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SessionLinkStatus {
    #[default]
    Waiting,
    Live,
    IdleSkipping,
    Degraded,
}

/// Discovered transport path kind reported to UI hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SessionTransportKind {
    #[default]
    DirectLan,
    TailscaleDirect,
    DerpRelay,
}

/// Periodic viewer telemetry snapshot pushed at 4 Hz (never per-packet).
#[derive(Debug, Clone, Default)]
pub struct SessionStats {
    pub status: SessionLinkStatus,
    pub width: u32,
    pub height: u32,
    pub fps: f64,
    pub bitrate_mbps: f64,
    pub decode_ms: f64,
    pub gpu_ms: f64,
    pub zero_copy: bool,
    pub used_nv12_renderer: bool,
    pub frames_rendered: u64,
    pub fec_recovered: u64,
    pub needs_keyframe: bool,
    pub notice: Option<String>,
}

/// Coalesced hardware cursor position update (`PICR`).
#[derive(Debug, Clone, Copy, Default)]
pub struct CursorUpdate {
    pub visible: bool,
    pub norm_x: f32,
    pub norm_y: f32,
    pub shape_id: u32,
    pub seq: u32,
}

/// Result returned by [`ScreenShareHost::on_video_frame`] after presenting a decoded frame.
#[derive(Debug, Clone, Copy, Default)]
pub struct FramePresentation {
    pub presented: bool,
    pub zero_copy: bool,
    pub used_nv12_renderer: bool,
    pub gpu_ms: f64,
}

/// Configuration for spawning a live [`ScreenShareHandle`].
#[derive(Debug, Clone)]
pub struct SessionConfig {
    pub listen_addr: SocketAddr,
    pub initial_host_target: Option<SocketAddr>,
    pub initial_host_source: HostSourceMode,
    /// When true, skip real OS `InputInjector` on host (useful in headless tests).
    pub use_noop_injector: bool,
}

impl SessionConfig {
    #[must_use]
    pub fn new(listen_addr: SocketAddr) -> Self {
        Self {
            listen_addr,
            initial_host_target: None,
            initial_host_source: HostSourceMode::Display,
            use_noop_injector: false,
        }
    }
}

/// Commands dispatched from any UI/CLI frontend into the headless session runtime.
#[derive(Debug, Clone)]
pub enum SessionCommand {
    /// Forward a single 32-byte wire input event from viewer to connected host.
    ForwardInput(InputEvent),
    /// Ungated 3x redundant `ReleaseAll` burst (FocusLost, forwarding-off, disconnect, quit).
    ReleaseAllNow,
    /// Request an immediate recovery IDR on both incoming receiver and outgoing host.
    ForceKeyframe,
    /// Start (or restart) outgoing screen + control sharing to `target` using `source`.
    StartHost {
        target: SocketAddr,
        source: HostSourceMode,
    },
    /// Stop any active outgoing host streamer cleanly.
    StopHost,
    /// Attach or detach a local Sidecar virtual display (macOS `CGVirtualDisplay`).
    SetVirtualDisplay(bool),
    /// Gracefully release all keys and terminate receiver + host loops.
    Shutdown,
}

/// UI-agnostic callback sink implemented by desktop/mobile/headless frontends.
///
/// Every method is called from background session threads and MUST NOT block.
pub trait ScreenShareHost: Send + Sync + 'static {
    /// Present a decoded hardware/software [`VideoFrame`] (`is_warmup == true` for frame #0).
    fn on_video_frame(&self, frame: &VideoFrame, is_warmup: bool) -> FramePresentation;

    /// Optional hook returning cumulative surface presentation counter (for accurate FPS).
    fn presented_frame_count(&self) -> Option<u64> {
        None
    }

    fn on_transport_discovered(&self, _kind: SessionTransportKind, _label: String) {}
    fn on_peer_connected(&self, _peer_addr: SocketAddr) {}
    fn on_peer_disconnected(&self, _listen_addr: SocketAddr) {}
    fn on_stats(&self, _stats: SessionStats) {}
    fn on_cursor(&self, _cursor: CursorUpdate) {}
    fn on_rtt_ms(&self, _rtt_ms: f64) {}
    fn on_host_state(
        &self,
        _streaming: bool,
        _target: Option<SocketAddr>,
        _source: HostSourceMode,
        _status: String,
    ) {
    }
    fn on_host_abr(&self, _abr_target_kbps: u32, _fec_group_size: usize) {}
    fn on_host_injected_count(&self, _count: u64) {}
    fn on_virtual_display(&self, _active: bool, _notice: String) {}
    fn on_notice(&self, _message: String) {}
}

/// Cloneable handle to a running headless screen-sharing & remote-control session.
///
/// Dropping the last clone automatically sends `ReleaseAllNow` + `Shutdown`.
#[derive(Clone)]
pub struct ScreenShareHandle {
    tx: tokio::sync::mpsc::UnboundedSender<SessionCommand>,
    _shutdown_guard: Arc<SessionShutdownGuard>,
}

struct SessionShutdownGuard {
    tx: tokio::sync::mpsc::UnboundedSender<SessionCommand>,
}

impl Drop for SessionShutdownGuard {
    fn drop(&mut self) {
        let _ = self.tx.send(SessionCommand::ReleaseAllNow);
        let _ = self.tx.send(SessionCommand::Shutdown);
    }
}

impl fmt::Debug for ScreenShareHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScreenShareHandle").finish_non_exhaustive()
    }
}

impl ScreenShareHandle {
    /// Spawn the background multi-thread session runtime on a dedicated OS thread.
    #[must_use]
    pub fn spawn(cfg: SessionConfig, host: Arc<dyn ScreenShareHost>) -> Self {
        let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel::<SessionCommand>();
        let guard_tx = cmd_tx.clone();
        let host_err = Arc::clone(&host);

        let spawn_res = std::thread::Builder::new()
            .name("plugged-in-session".into())
            .spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                else {
                    host.on_notice("error: failed to start Tokio runtime".into());
                    return;
                };
                rt.block_on(run_session(cfg, host, cmd_rx));
            });
        if let Err(e) = spawn_res {
            host_err.on_notice(format!("error: failed to spawn session thread: {e}"));
        }

        Self {
            tx: cmd_tx,
            _shutdown_guard: Arc::new(SessionShutdownGuard { tx: guard_tx }),
        }
    }

    pub fn send(&self, cmd: SessionCommand) {
        let _ = self.tx.send(cmd);
    }

    pub fn start_host(&self, target: SocketAddr, source: HostSourceMode) {
        self.send(SessionCommand::StartHost { target, source });
    }

    pub fn stop_host(&self) {
        self.send(SessionCommand::StopHost);
    }

    pub fn release_all_now(&self) {
        self.send(SessionCommand::ReleaseAllNow);
    }

    pub fn shutdown(&self) {
        self.send(SessionCommand::ReleaseAllNow);
        self.send(SessionCommand::Shutdown);
    }
}

struct ActiveHostTask {
    stop_flag: Arc<AtomicBool>,
    kf_tx: tokio::sync::mpsc::UnboundedSender<()>,
    join: tokio::task::JoinHandle<()>,
}

impl ActiveHostTask {
    fn stop(self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        self.join.abort();
    }
}

async fn run_session(
    cfg: SessionConfig,
    host: Arc<dyn ScreenShareHost>,
    mut cmd_rx: tokio::sync::mpsc::UnboundedReceiver<SessionCommand>,
) {
    let stop = Arc::new(AtomicBool::new(false));
    let shutdown_notify = Arc::new(tokio::sync::Notify::new());

    // Probe Tailscale transport status off the UI thread.
    let ts_host = Arc::clone(&host);
    tokio::spawn(async move {
        let (kind, label) = match discover_tailscale().await {
            Ok(ts) => {
                if let Some(first_peer) = ts.peers.first() {
                    if matches!(
                        first_peer.path,
                        plugged_in_transport::TailscalePath::Relayed { .. }
                    ) {
                        (
                            SessionTransportKind::DerpRelay,
                            format!("Tailscale DERP Relay ({})", first_peer.host_name),
                        )
                    } else {
                        (
                            SessionTransportKind::TailscaleDirect,
                            format!("Tailscale Direct P2P ({})", first_peer.host_name),
                        )
                    }
                } else {
                    (
                        SessionTransportKind::DirectLan,
                        "QUIC Direct LAN (WMM VI/VO)".to_owned(),
                    )
                }
            }
            Err(_) => (
                SessionTransportKind::DirectLan,
                "QUIC Direct LAN (WMM VI/VO)".to_owned(),
            ),
        };
        ts_host.on_transport_discovered(kind, label);
    });

    let (input_tx, input_rx) = tokio::sync::mpsc::unbounded_channel::<InputEvent>();
    let (release_all_tx, release_all_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
    let (force_kf_tx, force_kf_rx) = tokio::sync::mpsc::unbounded_channel::<()>();

    let spawn_host_task = |target: SocketAddr,
                           source: HostSourceMode,
                           host_cb: Arc<dyn ScreenShareHost>,
                           global_stop: Arc<AtomicBool>,
                           use_noop_injector: bool|
     -> ActiveHostTask {
        let local_stop = Arc::new(AtomicBool::new(false));
        let (kf_tx, kf_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let stop_for_task = Arc::clone(&local_stop);
        let join = tokio::spawn(async move {
            run_host_streamer(
                target,
                source,
                host_cb,
                kf_rx,
                stop_for_task,
                global_stop,
                use_noop_injector,
            )
            .await;
        });
        ActiveHostTask {
            stop_flag: local_stop,
            kf_tx,
            join,
        }
    };

    let initial_host = cfg.initial_host_target.map(|target| {
        spawn_host_task(
            target,
            cfg.initial_host_source,
            Arc::clone(&host),
            Arc::clone(&stop),
            cfg.use_noop_injector,
        )
    });

    // Dispatch session commands off the UI thread.
    let cmd_host = Arc::clone(&host);
    let cmd_stop = Arc::clone(&stop);
    let cmd_shutdown = Arc::clone(&shutdown_notify);
    let use_noop_injector = cfg.use_noop_injector;
    let cmd_task = tokio::spawn(async move {
        let mut active_host: Option<ActiveHostTask> = initial_host;
        #[cfg(target_os = "macos")]
        let mut active_vd: Option<plugged_in_media::macos::MacVirtualDisplay> = None;

        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                SessionCommand::ForwardInput(ev) => {
                    let _ = input_tx.send(ev);
                }
                SessionCommand::ReleaseAllNow => {
                    let _ = release_all_tx.send(());
                }
                SessionCommand::ForceKeyframe => {
                    let _ = force_kf_tx.send(());
                    if let Some(ref h) = active_host {
                        let _ = h.kf_tx.send(());
                    }
                }
                SessionCommand::StartHost { target, source } => {
                    if let Some(prev) = active_host.take() {
                        prev.stop();
                    }
                    active_host = Some(spawn_host_task(
                        target,
                        source,
                        Arc::clone(&cmd_host),
                        Arc::clone(&cmd_stop),
                        use_noop_injector,
                    ));
                }
                SessionCommand::StopHost => {
                    if let Some(prev) = active_host.take() {
                        prev.stop();
                    }
                    cmd_host.on_host_state(
                        false,
                        None,
                        HostSourceMode::Display,
                        "Host sharing stopped".into(),
                    );
                }
                SessionCommand::SetVirtualDisplay(active) => {
                    #[cfg(target_os = "macos")]
                    {
                        if active {
                            if active_vd.is_none() {
                                match plugged_in_media::macos::MacVirtualDisplay::new(
                                    plugged_in_media::macos::VirtualDisplayConfig {
                                        width: 1920,
                                        height: 1080,
                                        refresh_hz: 60.0,
                                        hi_dpi: false,
                                        name: "Plugged-In Virtual Display".into(),
                                        serial_num: 1,
                                    },
                                ) {
                                    Ok(vd) => {
                                        active_vd = Some(vd);
                                        cmd_host.on_virtual_display(
                                            true,
                                            "macOS CGVirtualDisplay attached (1920x1080@60)".into(),
                                        );
                                    }
                                    Err(e) => {
                                        cmd_host.on_virtual_display(
                                            false,
                                            format!("Virtual display error: {e}"),
                                        );
                                    }
                                }
                            }
                        } else {
                            active_vd = None;
                            cmd_host.on_virtual_display(false, "Virtual display detached".into());
                        }
                    }
                    #[cfg(not(target_os = "macos"))]
                    {
                        cmd_host.on_virtual_display(
                            active,
                            if active {
                                "Select Virtual Display source and click Start Sharing to request a Wayland virtual monitor"
                                    .into()
                            } else {
                                "Virtual display detached".into()
                            },
                        );
                    }
                }
                SessionCommand::Shutdown => {
                    let _ = release_all_tx.send(());
                    if let Some(prev) = active_host.take() {
                        prev.stop();
                    }
                    cmd_stop.store(true, Ordering::SeqCst);
                    cmd_shutdown.notify_waiters();
                    break;
                }
            }
        }
        if let Some(prev) = active_host.take() {
            prev.stop();
        }
    });

    run_receiver_loop(
        cfg.listen_addr,
        host,
        input_rx,
        release_all_rx,
        force_kf_rx,
        stop,
        shutdown_notify,
    )
    .await;

    cmd_task.abort();
}

fn encode_vack_datagram(ack: &VideoAckData) -> Option<Bytes> {
    let payload = ControlMessage::VideoAck(*ack).to_bytes().ok()?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&MAGIC_VACK);
    out.extend_from_slice(&payload);
    Some(Bytes::from(out))
}

fn send_redundant_release_all(ctrl: &PeerSession) {
    let ts = now_monotonic_us();
    for i in 1..=3u64 {
        let ev = InputEvent::new(i, ts, InputKind::ReleaseAll, 0, 0, 0);
        let mut wire = [0u8; INPUT_EVENT_WIRE_LEN];
        ev.encode(&mut wire);
        let _ = ctrl.send_raw_datagram(Bytes::copy_from_slice(&wire));
    }
}

/// Shared backpressured frame slicer + QUIC datagram sender used by BOTH macOS and Linux hosts.
async fn send_encoded_frame_backpressured(
    media_session: &PeerSession,
    frame: &EncodedFrame,
    max_dgram: usize,
    fec_group_size: usize,
) -> Result<(), ()> {
    let mut pending = Vec::new();
    let mut send_failed = false;
    slice_encoded_frame_cb(frame, max_dgram, SliceConfig { fec_group_size }, |slice| {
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
    });
    if send_failed {
        return Err(());
    }
    for slice in pending {
        let wait_deadline = Instant::now() + Duration::from_millis(50);
        while media_session.datagram_send_buffer_space() < slice.len() + 4096 {
            if Instant::now() >= wait_deadline {
                return Err(());
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        if media_session.send_raw_datagram(slice).is_err() {
            return Err(());
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_receiver_loop(
    bind_addr: SocketAddr,
    host: Arc<dyn ScreenShareHost>,
    mut input_rx: tokio::sync::mpsc::UnboundedReceiver<InputEvent>,
    mut release_all_rx: tokio::sync::mpsc::UnboundedReceiver<()>,
    mut force_kf_rx: tokio::sync::mpsc::UnboundedReceiver<()>,
    stop: Arc<AtomicBool>,
    shutdown_notify: Arc<tokio::sync::Notify>,
) {
    if bind_addr.port() == u16::MAX {
        host.on_notice("error: listen port 65535 cannot allocate media port +1".into());
        return;
    }
    let media_addr = SocketAddr::new(bind_addr.ip(), bind_addr.port() + 1);

    let ctrl_peer = match QuicPeer::bind_with_options(
        bind_addr,
        PathKind::DirectLan,
        TrafficClass::InteractiveVoice,
        BufferProfile::Input,
    ) {
        Ok(p) => p,
        Err(e) => {
            host.on_notice(format!("bind error ({bind_addr}): {e}"));
            return;
        }
    };
    let media_peer = match QuicPeer::bind_with_options(
        media_addr,
        PathKind::DirectLan,
        TrafficClass::InteractiveVideo,
        BufferProfile::Media,
    ) {
        Ok(p) => p,
        Err(e) => {
            host.on_notice(format!("media bind error ({media_addr}): {e}"));
            return;
        }
    };

    while !stop.load(Ordering::Relaxed) {
        let ctrl_session = tokio::select! {
            _ = shutdown_notify.notified() => break,
            res = ctrl_peer.accept() => match res {
                Ok(Some(s)) => s,
                Ok(None) => break,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            }
        };

        // Bound media pairing wait to 5s and verify matching peer IP so a stray control-only
        // client cannot wedge the viewer or cross-pair with another peer.
        let expected_ip = ctrl_session.remote_addr().ip();
        let media_session = tokio::select! {
            _ = shutdown_notify.notified() => break,
            res = tokio::time::timeout(Duration::from_secs(5), media_peer.accept()) => match res {
                Ok(Ok(Some(s))) if s.remote_addr().ip() == expected_ip => s,
                Ok(Ok(Some(_))) => continue,
                Ok(Ok(None)) => break,
                Ok(Err(_)) | Err(_) => continue,
            }
        };

        host.on_peer_connected(media_session.remote_addr());

        let ctrl_for_ack = ctrl_session.clone();
        let ctrl_for_input = ctrl_session.clone();
        let rtt_host = Arc::clone(&host);
        let ctrl_task = tokio::spawn(async move {
            while let Ok(dgram) = ctrl_session.recv_raw_datagram().await {
                if dgram.len() >= 12 && dgram[0..4] == MAGIC_CLKP {
                    let t_rx = now_monotonic_us();
                    let mut reply = [0u8; 20];
                    reply[0..4].copy_from_slice(&MAGIC_CLKR);
                    reply[4..12].copy_from_slice(&dgram[4..12]);
                    reply[12..20].copy_from_slice(&t_rx.to_le_bytes());
                    let _ = ctrl_session.send_raw_datagram(Bytes::copy_from_slice(&reply));
                } else if dgram.len() >= 20 && dgram[0..4] == MAGIC_CLKR {
                    let t_sent = u64::from_le_bytes(dgram[4..12].try_into().unwrap_or([0; 8]));
                    let rtt_ms = now_monotonic_us().saturating_sub(t_sent) as f64 / 1000.0;
                    if rtt_ms.is_finite() && rtt_ms < 5_000.0 {
                        rtt_host.on_rtt_ms(rtt_ms);
                    }
                } else if dgram.len() >= 16 && dgram[0..4] == MAGIC_SYNC {
                    let _ = ctrl_session.send_raw_datagram(Bytes::copy_from_slice(&MAGIC_SYNC));
                }
            }
        });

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
        let mut pending_cursor: Option<CursorDatagram> = None;

        loop {
            #[cfg(target_os = "linux")]
            {
                tokio::select! {
                    _ = shutdown_notify.notified() => {
                        send_redundant_release_all(&ctrl_for_input);
                        break;
                    }
                    Some(()) = release_all_rx.recv() => {
                        send_redundant_release_all(&ctrl_for_input);
                    }
                    Some(ev) = input_rx.recv() => {
                        let mut wire = [0u8; INPUT_EVENT_WIRE_LEN];
                        ev.encode(&mut wire);
                        let _ = ctrl_for_input.send_raw_datagram(Bytes::copy_from_slice(&wire));
                    }
                    Some(()) = force_kf_rx.recv() => {
                        manual_keyframe_req = true;
                        reassembler.mark_decode_error();
                    }
                    _ = ack_tick.tick() => {
                        if let Some(pkt) = pending_cursor.take() {
                            host.on_cursor(CursorUpdate {
                                visible: pkt.visible,
                                norm_x: pkt.norm_x(),
                                norm_y: pkt.norm_y(),
                                shape_id: pkt.shape_id,
                                seq: pkt.seq,
                            });
                        }
                        let stats = reassembler.stats();
                        let needs_kf = reassembler.needs_keyframe() || manual_keyframe_req;
                        manual_keyframe_req = false;
                        if last_probe_rx_us == 0 && !needs_kf {
                            continue;
                        }
                        ack_seq = ack_seq.wrapping_add(1);
                        let hold_us = if last_probe_rx_us > 0 {
                            now_monotonic_us()
                                .saturating_sub(last_probe_rx_us)
                                .min(u64::from(MAX_HOLD_US)) as u32
                        } else {
                            0
                        };
                        let ack = VideoAckData {
                            stream_gen: 1,
                            ack_seq,
                            last_decoded_frame,
                            last_presented_frame,
                            frames_fec_recovered: stats.frames_fec_recovered as u32,
                            frames_dropped: stats.frames_dropped_incomplete as u32,
                            needs_keyframe: needs_kf,
                            echo_probe_us: last_probe_ts_us,
                            receiver_hold_us: hold_us,
                            active_bitrate_kbps: ((win_bytes as f64 * 8.0) / last_hud.elapsed().as_secs_f64().max(0.05) / 1000.0) as u32,
                        };
                        if let Some(pkt) = encode_vack_datagram(&ack) {
                            let _ = ctrl_for_ack.send_raw_datagram(pkt);
                        }
                    }
                    _ = hud_tick.tick() => {
                        let mut ping = [0u8; 12];
                        ping[0..4].copy_from_slice(&MAGIC_CLKP);
                        ping[4..12].copy_from_slice(&now_monotonic_us().to_le_bytes());
                        let _ = ctrl_for_ack.send_raw_datagram(Bytes::copy_from_slice(&ping));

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
                                    let _ = ctrl_for_ack.send_raw_datagram(Bytes::copy_from_slice(&MAGIC_RDY0));
                                    dec.recycle_frame(vf);
                                    continue;
                                }
                                last_decoded_frame = vf.frame_id;
                                last_dec_ms = vf.decode_done_us.saturating_sub(decoded.reasm_done_us) as f64 / 1000.0;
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
                    res = media_session.recv_raw_datagram() => {
                        let Ok(dgram) = res else { break };
                        if let Some(pkt) = CursorDatagram::decode(&dgram) {
                            if cursor_filter.accept(pkt) {
                                pending_cursor = Some(pkt);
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
                    _ = shutdown_notify.notified() => {
                        send_redundant_release_all(&ctrl_for_input);
                        break;
                    }
                    Some(()) = release_all_rx.recv() => {
                        send_redundant_release_all(&ctrl_for_input);
                    }
                    Some(ev) = input_rx.recv() => {
                        let mut wire = [0u8; INPUT_EVENT_WIRE_LEN];
                        ev.encode(&mut wire);
                        let _ = ctrl_for_input.send_raw_datagram(Bytes::copy_from_slice(&wire));
                    }
                    Some(()) = force_kf_rx.recv() => {
                        manual_keyframe_req = true;
                        reassembler.mark_decode_error();
                    }
                    _ = ack_tick.tick() => {
                        if let Some(pkt) = pending_cursor.take() {
                            host.on_cursor(CursorUpdate {
                                visible: pkt.visible,
                                norm_x: pkt.norm_x(),
                                norm_y: pkt.norm_y(),
                                shape_id: pkt.shape_id,
                                seq: pkt.seq,
                            });
                        }
                        let stats = reassembler.stats();
                        let needs_kf = reassembler.needs_keyframe() || manual_keyframe_req;
                        manual_keyframe_req = false;
                        if last_probe_rx_us == 0 && !needs_kf {
                            continue;
                        }
                        ack_seq = ack_seq.wrapping_add(1);
                        let hold_us = if last_probe_rx_us > 0 {
                            now_monotonic_us()
                                .saturating_sub(last_probe_rx_us)
                                .min(u64::from(MAX_HOLD_US)) as u32
                        } else {
                            0
                        };
                        let ack = VideoAckData {
                            stream_gen: 1,
                            ack_seq,
                            last_decoded_frame,
                            last_presented_frame,
                            frames_fec_recovered: stats.frames_fec_recovered as u32,
                            frames_dropped: stats.frames_dropped_incomplete as u32,
                            needs_keyframe: needs_kf,
                            echo_probe_us: last_probe_ts_us,
                            receiver_hold_us: hold_us,
                            active_bitrate_kbps: ((win_bytes as f64 * 8.0) / last_hud.elapsed().as_secs_f64().max(0.05) / 1000.0) as u32,
                        };
                        if let Some(pkt) = encode_vack_datagram(&ack) {
                            let _ = ctrl_for_ack.send_raw_datagram(pkt);
                        }
                    }
                    _ = hud_tick.tick() => {
                        let mut ping = [0u8; 12];
                        ping[0..4].copy_from_slice(&MAGIC_CLKP);
                        ping[4..12].copy_from_slice(&now_monotonic_us().to_le_bytes());
                        let _ = ctrl_for_ack.send_raw_datagram(Bytes::copy_from_slice(&ping));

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
                    res = media_session.recv_raw_datagram() => {
                        let Ok(dgram) = res else { break };
                        if let Some(pkt) = CursorDatagram::decode(&dgram) {
                            if cursor_filter.accept(pkt) {
                                pending_cursor = Some(pkt);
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
                                    let _ = ctrl_for_ack.send_raw_datagram(Bytes::copy_from_slice(&MAGIC_RDY0));
                                    continue;
                                }
                                last_decoded_frame = vf.frame_id;
                                last_dec_ms = vf.decode_done_us.saturating_sub(reasm_us) as f64 / 1000.0;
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

        send_redundant_release_all(&ctrl_for_input);
        ctrl_task.abort();
        host.on_peer_disconnected(bind_addr);
    }
}

/// Live host streamer: runs QUIC I/O, VACK ABR feedback, host-side `InputEvent` injection, and
/// 120 Hz real cursor sampling asynchronously while offloading blocking capture & hardware HEVC
/// encode to a dedicated OS thread feeding a bounded channel (`cap = 2`).
async fn run_host_streamer(
    target_ctrl: SocketAddr,
    source: HostSourceMode,
    host: Arc<dyn ScreenShareHost>,
    mut host_kf_rx: tokio::sync::mpsc::UnboundedReceiver<()>,
    host_stop: Arc<AtomicBool>,
    global_stop: Arc<AtomicBool>,
    use_noop_injector: bool,
) {
    let report_exit = |msg: String| {
        host.on_host_state(false, Some(target_ctrl), source, msg);
    };

    if target_ctrl.port() == u16::MAX {
        report_exit("Host stopped: port 65535 cannot allocate media port +1".into());
        return;
    }
    let target_media = SocketAddr::new(target_ctrl.ip(), target_ctrl.port() + 1);
    let Ok(bind_any) = "0.0.0.0:0".parse::<SocketAddr>() else {
        report_exit("Host stopped: failed to parse local bind address".into());
        return;
    };
    let ctrl_peer = match QuicPeer::bind_with_options(
        bind_any,
        PathKind::DirectLan,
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
        PathKind::DirectLan,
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
        .connect_with_role(target_ctrl, PathKind::DirectLan, SessionRole::Input)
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
        .connect_with_role(target_media, PathKind::DirectLan, SessionRole::Media)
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
    let max_dgram = media_session.max_datagram_size().unwrap_or(1162);

    host.on_host_state(
        true,
        Some(target_ctrl),
        source,
        format!("Sharing {} -> {target_ctrl}", source.label()),
    );

    let abr = Arc::new(std::sync::Mutex::new(LiveVideoAbr::new(
        1, 20_000, 750, 35_000,
    )));
    let manual_kf_flag = Arc::new(AtomicBool::new(false));

    let kf_flag_fwd = Arc::clone(&manual_kf_flag);
    let kf_task = tokio::spawn(async move {
        while host_kf_rx.recv().await.is_some() {
            kf_flag_fwd.store(true, Ordering::SeqCst);
        }
    });

    // Host control receiver: VACK ABR feedback, CLKP RTT replies, and 32-byte InputEvent injection.
    let abr_rx = Arc::clone(&abr);
    let ctrl_watch = ctrl_session.clone();
    let ctrl_host = Arc::clone(&host);
    let ack_task = tokio::spawn(async move {
        let (_seat_lease, mut injector): (Option<SeatLease>, Box<dyn InputInjector>) =
            if use_noop_injector {
                (None, Box::new(NoopInjector))
            } else {
                match SeatLease::acquire("plugged-in-session-host") {
                    Ok(lease) => match plugged_in_platform::native_injector_with_lease(
                        &lease,
                        ModifierPolicy::Physical,
                    ) {
                        Ok(inj) => (Some(lease), inj),
                        Err(e) => {
                            ctrl_host.on_notice(format!(
                                "Host input injection unavailable ({e}); continuing video-only"
                            ));
                            (None, Box::new(NoopInjector))
                        }
                    },
                    Err(e) => {
                        ctrl_host.on_notice(format!(
                            "Host OS input injection skipped ({e}); continuing video-only without colliding with active seat owner"
                        ));
                        (None, Box::new(NoopInjector))
                    }
                }
            };
        let mut key_state = ReceiverKeyState::default();
        let mut injected_count: u64 = 0;

        while let Ok(dgram) = ctrl_watch.recv_raw_datagram().await {
            if dgram.len() >= 12 && dgram[0..4] == MAGIC_CLKP {
                let t_rx = now_monotonic_us();
                let mut reply = [0u8; 20];
                reply[0..4].copy_from_slice(&MAGIC_CLKR);
                reply[4..12].copy_from_slice(&dgram[4..12]);
                reply[12..20].copy_from_slice(&t_rx.to_le_bytes());
                let _ = ctrl_watch.send_raw_datagram(Bytes::copy_from_slice(&reply));
            } else if dgram.len() > 4
                && dgram[0..4] == MAGIC_VACK
                && let Ok(ControlMessage::VideoAck(ack)) = ControlMessage::from_bytes(&dgram[4..])
                && let Ok(mut a) = abr_rx.lock()
            {
                let _ = a.on_video_ack(
                    now_monotonic_us(),
                    ack.stream_gen,
                    ack.ack_seq,
                    ack.last_decoded_frame,
                    ack.frames_fec_recovered,
                    ack.frames_dropped,
                    ack.needs_keyframe,
                    ack.echo_probe_us,
                    ack.receiver_hold_us,
                );
            } else if dgram.len() == INPUT_EVENT_WIRE_LEN
                && let Some(ev) = InputEvent::decode(&dgram)
            {
                if ev.kind == InputKind::ReleaseAll {
                    let _ = injector.release_all(&mut key_state);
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
                        let _ = injector.inject(&ev);
                        injected_count = injected_count.saturating_add(1);
                        if injected_count == 1 || injected_count.is_multiple_of(32) {
                            ctrl_host.on_host_injected_count(injected_count);
                        }
                    }
                }
            }
        }
        let _ = injector.release_all(&mut key_state);
    });

    #[cfg(target_os = "macos")]
    let cursor_task = {
        let cur_media = media_session.clone();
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
                if cur_media
                    .send_raw_datagram(Bytes::copy_from_slice(&pkt))
                    .is_err()
                {
                    break;
                }
            }
        })
    };

    let (frame_tx, mut frame_rx) = tokio::sync::mpsc::channel::<(EncodedFrame, usize)>(2);
    let enc_abr = Arc::clone(&abr);
    let enc_kf = Arc::clone(&manual_kf_flag);
    let enc_stop = Arc::clone(&host_stop);
    let enc_global_stop = Arc::clone(&global_stop);
    let enc_host = Arc::clone(&host);

    let enc_thread = std::thread::Builder::new()
        .name("plugged-in-host-encode".into())
        .spawn(move || {
            run_blocking_host_encoder(
                target_ctrl,
                source,
                frame_tx,
                enc_abr,
                enc_kf,
                enc_stop,
                enc_global_stop,
                enc_host,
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

    let mut exit_reason = "Host sharing stopped".to_owned();
    while !host_stop.load(Ordering::Relaxed) && !global_stop.load(Ordering::Relaxed) {
        if ack_task.is_finished() {
            exit_reason = "Host control channel closed; stopping stream".into();
            break;
        }
        match tokio::time::timeout(Duration::from_millis(100), frame_rx.recv()).await {
            Ok(Some((ef, fec_group))) => {
                let send_us = now_monotonic_us();
                if let Ok(mut a) = abr.lock() {
                    a.note_frame_sent(send_us);
                    if ef.is_keyframe {
                        a.note_keyframe_sent(send_us, ef.frame_id);
                    }
                }
                if send_encoded_frame_backpressured(&media_session, &ef, max_dgram, fec_group)
                    .await
                    .is_err()
                {
                    exit_reason = "Host media send backpressure timeout or disconnect".into();
                    break;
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
    ack_task.abort();
    kf_task.abort();
    #[cfg(target_os = "macos")]
    cursor_task.abort();
    report_exit(exit_reason);
}

#[allow(clippy::too_many_arguments)]
fn run_blocking_host_encoder(
    target_ctrl: SocketAddr,
    source: HostSourceMode,
    frame_tx: tokio::sync::mpsc::Sender<(EncodedFrame, usize)>,
    abr: Arc<std::sync::Mutex<LiveVideoAbr>>,
    manual_kf_flag: Arc<AtomicBool>,
    host_stop: Arc<AtomicBool>,
    global_stop: Arc<AtomicBool>,
    host: Arc<dyn ScreenShareHost>,
) {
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
        let enc_cfg = EncoderConfig {
            width,
            height,
            fps,
            target_bitrate_bps: 20_000_000,
            codec: VideoCodec::Hevc,
            pixel_format: PixelFormat::Nv12,
            matrix: ColorMatrix::Bt709Full,
        };
        let mut encoder = match MacHevcEncoder::new(enc_cfg) {
            Ok(enc) => enc,
            Err(e) => {
                host.on_host_state(
                    false,
                    Some(target_ctrl),
                    source,
                    format!("macOS VT encoder init failed: {e}"),
                );
                return;
            }
        };

        let _virtual_display = if source == HostSourceMode::Virtual {
            match MacVirtualDisplay::new(VirtualDisplayConfig {
                width,
                height,
                refresh_hz: f64::from(fps),
                hi_dpi: false,
                name: "Plugged-In Virtual Display".into(),
                serial_num: 1,
            }) {
                Ok(vd) => Some(vd),
                Err(e) => {
                    host.on_host_state(
                        false,
                        Some(target_ctrl),
                        source,
                        format!("macOS virtual display failed: {e}"),
                    );
                    return;
                }
            }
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
            match MacScreenCapturer::start(cap_cfg, None) {
                Ok(cap) => Some(cap),
                Err(e) => {
                    host.on_host_state(
                        false,
                        Some(target_ctrl),
                        source,
                        format!("macOS ScreenCaptureKit failed: {e}"),
                    );
                    return;
                }
            }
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
            return;
        }

        let mut frame_id: u32 = 1;
        let frame_period = Duration::from_micros(16_667);

        while !host_stop.load(Ordering::Relaxed) && !global_stop.load(Ordering::Relaxed) {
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
                host.on_host_abr(kbps, act.fec_group_size);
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
                let (yuv, _) =
                    generate_test_card_with_format(width, height, frame_id, PixelFormat::Nv12);
                if let Ok(mut pb) = MacPixelBuffer::new_with_format(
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
            match LinuxScreenCastSession::start_with_mode(mode, true) {
                Ok(mut sc) => {
                    let (sw, sh) = sc.size();
                    let node_id = sc.node_id();
                    if let Some(fd) = sc.take_pipewire_fd() {
                        _sc_guard = Some(sc);
                        (sw, sh, LinuxEncoderSource::PipeWire { fd, node_id })
                    } else {
                        host.on_host_state(
                            false,
                            Some(target_ctrl),
                            source,
                            "Linux ScreenCast missing PipeWire FD".into(),
                        );
                        return;
                    }
                }
                Err(e) => {
                    host.on_host_state(
                        false,
                        Some(target_ctrl),
                        source,
                        format!("Linux ScreenCast failed: {e}"),
                    );
                    return;
                }
            }
        } else {
            (1920, 1080, LinuxEncoderSource::AppSrcNv12)
        };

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
        let mut encoder = match LinuxVaapiHevcEncoder::new(enc_cfg, enc_source) {
            Ok(enc) => enc,
            Err(e) => {
                host.on_host_state(
                    false,
                    Some(target_ctrl),
                    source,
                    format!("Linux VA-API encoder init failed: {e}"),
                );
                return;
            }
        };
        if let Ok(Some(warm)) = encoder.prewarm()
            && frame_tx.blocking_send((warm, 8)).is_err()
        {
            return;
        }

        let mut frame_id: u32 = 1;
        let frame_period = Duration::from_micros(16_667);

        while !host_stop.load(Ordering::Relaxed) && !global_stop.load(Ordering::Relaxed) {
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
                if frame_id == 1 || manual_kf {
                    let _ = encoder.force_keyframe();
                }
                let (yuv, _) =
                    generate_test_card_with_format(width, height, frame_id, PixelFormat::Nv12);
                encoder
                    .encode_nv12(yuv.planes(), frame_id, now_monotonic_us())
                    .ok()
            };
            let now_us = now_monotonic_us();
            let is_idle = is_pipewire && encoded.is_none();
            let action = abr.lock().map(|mut a| a.poll_action(now_us, is_idle)).ok();
            if let Some(act) = action {
                if let Some(kbps) = act.set_bitrate_kbps {
                    let _ = encoder.set_bitrate_kbps(kbps);
                    host.on_host_abr(kbps, act.fec_group_size);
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
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (frame_tx, abr, manual_kf_flag, host_stop, global_stop);
        host.on_host_state(
            false,
            Some(target_ctrl),
            source,
            "Host streaming requires macOS or Linux".into(),
        );
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU64;

    use super::*;

    struct TestSink {
        frames: AtomicU64,
        injected: AtomicU64,
        connected: AtomicBool,
    }

    impl ScreenShareHost for TestSink {
        fn on_video_frame(&self, _frame: &VideoFrame, is_warmup: bool) -> FramePresentation {
            if !is_warmup {
                self.frames.fetch_add(1, Ordering::SeqCst);
            }
            FramePresentation {
                presented: !is_warmup,
                zero_copy: true,
                used_nv12_renderer: false,
                gpu_ms: 0.25,
            }
        }

        fn on_peer_connected(&self, _peer_addr: SocketAddr) {
            self.connected.store(true, Ordering::SeqCst);
        }

        fn on_host_injected_count(&self, count: u64) {
            self.injected.store(count, Ordering::SeqCst);
        }
    }

    #[test]
    fn screen_share_session_synthetic_loopback_delivers_frames_and_input() {
        // Reserve a free even/odd port pair on loopback.
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind probe");
        let base_port = probe.local_addr().expect("addr").port();
        drop(probe);
        if base_port >= u16::MAX - 2 {
            return;
        }
        let listen_addr: SocketAddr = format!("127.0.0.1:{base_port}").parse().expect("parse");

        let sink = Arc::new(TestSink {
            frames: AtomicU64::new(0),
            injected: AtomicU64::new(0),
            connected: AtomicBool::new(false),
        });
        let mut cfg = SessionConfig::new(listen_addr);
        cfg.use_noop_injector = true;

        let handle = ScreenShareHandle::spawn(cfg, Arc::clone(&sink) as Arc<dyn ScreenShareHost>);
        std::thread::sleep(Duration::from_millis(120));

        // Dynamically start outgoing synthetic sharing to our own loopback listener.
        handle.start_host(listen_addr, HostSourceMode::Synthetic);

        let deadline = Instant::now() + Duration::from_secs(6);
        let mut sent_input = false;
        while Instant::now() < deadline {
            if sink.connected.load(Ordering::SeqCst) && !sent_input {
                handle.send(SessionCommand::ForwardInput(InputEvent::new(
                    1,
                    now_monotonic_us(),
                    InputKind::MouseAbs,
                    0,
                    32768,
                    32768,
                )));
                sent_input = true;
            }
            if sink.frames.load(Ordering::SeqCst) >= 3 && sink.injected.load(Ordering::SeqCst) >= 1
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        let got_frames = sink.frames.load(Ordering::SeqCst);
        let got_injected = sink.injected.load(Ordering::SeqCst);
        handle.stop_host();
        handle.shutdown();

        assert!(
            got_frames >= 3,
            "expected >= 3 decoded loopback frames, got {got_frames}"
        );
        assert!(
            got_injected >= 1,
            "expected >= 1 host-injected input event, got {got_injected}"
        );
    }
}
