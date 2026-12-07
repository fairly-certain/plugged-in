//! UI-agnostic live screen-sharing and input-over-video session engine for `plugged-in`.
//!
//! Keeps all QUIC Control+Media pairing, hardware capture/encode/decode orchestration,
//! `LiveVideoAbr` (`VirtualAbrV4`), `PICR` 120 Hz hardware cursor streaming, `VACK`/`RDY0`
//! feedback, and host-side `InputInjector` + `ReceiverKeyState::release_all()` strictly inside
//! the core library — with `#![forbid(unsafe_code)]` and zero UI/GPU framework dependencies.
//!
//! Both standalone `plugged-in-desktop` and embedded `somewhere-desktop` (or any Swift/Kotlin/CLI
//! frontend) implement [`ScreenShareHost`] to present decoded [`VideoFrame`]s and fold status.
#![forbid(unsafe_code)]

pub mod telemetry;

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

mod pinned;

pub use pinned::{
    PinnedHostConfig, PinnedHostStats, PinnedViewerConfig, PinnedViewerHandle,
    run_pinned_host_streamer, spawn_pinned_viewer,
};
pub use plugged_in_media::VideoFrame;

use bytes::Bytes;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use plugged_in_media::MediaError;
use plugged_in_media::{
    ColorMatrix, CursorDatagram, CursorDatagramFilter, DecodedOutput, DecoderFactory, EncodedFrame,
    FrameReassembler, LiveVideoAbr, NativeDecoderFactory, PixelFormat, ReassemblerDropReason,
    SliceConfig, VideoDecoder, now_monotonic_us, slice_encoded_frame_cb_with_ext,
};
use plugged_in_platform::{BufferProfile, InputInjector, ModifierPolicy, NoopInjector};
use plugged_in_protocol::{
    ControlMessage, INPUT_EVENT_WIRE_LEN, InputEvent, InputKind, ReceiverKeyState, VideoAckData,
};
use plugged_in_transport::{
    NodeId, PathKind, PeerSession, QuicPeer, SessionRole, TrafficClass, discover_tailscale,
};

const MAGIC_CLKP: [u8; 4] = *b"CLKP";
const MAGIC_CLKR: [u8; 4] = *b"CLKR";
const MAGIC_SYNC: [u8; 4] = *b"SYNC";
const MAGIC_RDY0: [u8; 4] = *b"RDY0";
const MAGIC_VACK: [u8; 4] = *b"VACK";
/// 4-byte capability datagram sent by modern viewers on `ctrl_session` right after connect to
/// opt into `FLAG_HAS_EXT_META` (32-byte extended frame metadata). Legacy viewers never send
/// `EXTM` and continue receiving legacy frames without breakage.
const MAGIC_EXTM: [u8; 4] = *b"EXTM";
const MAX_HOLD_US: u32 = 10_000_000;
/// Minimum interval between prompt decoded-frame `VACK` datagrams (12 ms => up to ~60-83 Hz
/// live ABR feedback cadence, with the 50 ms `ack_tick` acting as the idle fallback timer).
const PROMPT_VACK_MIN_INTERVAL_US: u64 = 12_000;
/// Maximum safe QUIC media datagram payload over Tailscale's 1280 B IPv6/WireGuard floor.
const TAILSCALE_SAFE_MAX_DGRAM: usize = 1162;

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

/// High-level viewer link state reported by [`ScreenShareHandle`].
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

/// Transport metadata for a single discovered peer in a [`PeerDirectory`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerDirectoryEntry {
    pub host_name: String,
    pub ips: Vec<IpAddr>,
    pub transport_kind: SessionTransportKind,
    pub relay: Option<String>,
    pub hybrid_pq: bool,
}

/// Platform-agnostic peer directory used to classify the transport path for the **actual**
/// connected or target peer IP (replacing desktop-only `discover_tailscale()` / `peers.first()`).
pub trait PeerDirectory: Send + Sync + 'static {
    fn discover(&self) -> Pin<Box<dyn Future<Output = Vec<PeerDirectoryEntry>> + Send + '_>>;
}

/// Desktop default [`PeerDirectory`] backed by Tailscale LocalAPI / CLI discovery.
#[derive(Debug, Default, Clone, Copy)]
pub struct TailscalePeerDirectory;

impl PeerDirectory for TailscalePeerDirectory {
    fn discover(&self) -> Pin<Box<dyn Future<Output = Vec<PeerDirectoryEntry>> + Send + '_>> {
        Box::pin(async move {
            let Ok(ts) = discover_tailscale().await else {
                return Vec::new();
            };
            ts.peers
                .into_iter()
                .map(|p| {
                    let (transport_kind, relay) = match p.path {
                        plugged_in_transport::TailscalePath::Relayed(code) => {
                            (SessionTransportKind::DerpRelay, Some(code))
                        }
                        plugged_in_transport::TailscalePath::Direct(_)
                        | plugged_in_transport::TailscalePath::Inactive => {
                            (SessionTransportKind::TailscaleDirect, None)
                        }
                    };
                    PeerDirectoryEntry {
                        host_name: p.host_name,
                        ips: p.tailscale_ips,
                        transport_kind,
                        relay,
                        hybrid_pq: p.hybrid_pq,
                    }
                })
                .collect()
        })
    }
}

/// Static/CLI [`PeerDirectory`] for mobile sandboxes (Android/iOS), headless benchmarks, and tests.
#[derive(Debug, Default, Clone)]
pub struct StaticPeerDirectory {
    entries: Vec<PeerDirectoryEntry>,
}

impl StaticPeerDirectory {
    #[must_use]
    pub fn new(entries: Vec<PeerDirectoryEntry>) -> Self {
        Self { entries }
    }
}

impl PeerDirectory for StaticPeerDirectory {
    fn discover(&self) -> Pin<Box<dyn Future<Output = Vec<PeerDirectoryEntry>> + Send + '_>> {
        let entries = self.entries.clone();
        Box::pin(std::future::ready(entries))
    }
}

async fn resolve_peer_transport(
    dir: &dyn PeerDirectory,
    peer_ip: Option<IpAddr>,
) -> (SessionTransportKind, String) {
    let Some(ip) = peer_ip else {
        return (
            SessionTransportKind::DirectLan,
            "QUIC Direct LAN (WMM VI/VO)".to_owned(),
        );
    };

    let entries = dir.discover().await;
    if let Some(entry) = entries.into_iter().find(|e| e.ips.contains(&ip)) {
        let label = match entry.transport_kind {
            SessionTransportKind::DerpRelay => match entry.relay {
                Some(code) if !code.is_empty() => {
                    format!("Tailscale DERP Relay ({}, {code})", entry.host_name)
                }
                _ => format!("Tailscale DERP Relay ({})", entry.host_name),
            },
            SessionTransportKind::TailscaleDirect => {
                format!("Tailscale Direct P2P ({})", entry.host_name)
            }
            SessionTransportKind::DirectLan => {
                format!("QUIC Direct LAN ({})", entry.host_name)
            }
        };
        return (entry.transport_kind, label);
    }

    match PathKind::classify_ip(ip) {
        PathKind::Tailscale => (
            SessionTransportKind::TailscaleDirect,
            format!("Tailscale ({ip})"),
        ),
        PathKind::DirectLan => (
            SessionTransportKind::DirectLan,
            format!("QUIC Direct LAN ({ip})"),
        ),
    }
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
#[derive(Clone)]
pub struct SessionConfig {
    pub listen_addr: SocketAddr,
    pub initial_host_target: Option<SocketAddr>,
    pub initial_host_source: HostSourceMode,
    /// When true, skip real OS `InputInjector` on host (useful in headless tests).
    pub use_noop_injector: bool,
    /// Optional custom [`DecoderFactory`] (defaults to [`NativeDecoderFactory`]).
    pub decoder_factory: Option<Arc<dyn DecoderFactory>>,
    /// Optional custom [`PeerDirectory`] (defaults to [`TailscalePeerDirectory`]).
    pub peer_directory: Option<Arc<dyn PeerDirectory>>,
    /// Optional viewer-dials-host target address (for mobile/CGNAT viewers dialing a listening
    /// desktop host). When `Some(addr)`, the receiver dials `addr` (+ `port+1` media) instead of
    /// listening on `listen_addr`.
    pub viewer_dial_target: Option<SocketAddr>,
    /// Optional host-listens-for-viewer bind address (paired with `viewer_dial_target`).
    /// When `Some(addr)` (and `initial_host_target` is `None`), the host streamer listens on
    /// `addr` (+ `port+1` media) for an outbound viewer connection.
    pub host_listen_addr: Option<SocketAddr>,
    /// Required mutual-mTLS client [`NodeId`] pin when `host_listen_addr` is enabled with native
    /// OS input injection. If `None`, the host listener refuses to open the native OS
    /// `InputInjector` (falling back to `NoopInjector`) so an unauthenticated peer can never
    /// inject OS input.
    pub host_listener_expected_client: Option<NodeId>,
    /// Optional streaming JSONL telemetry trace output path (`schema_version: 1`).
    /// The always-on ~1 MiB zero-alloc `rtrb` flight recorder runs regardless of this field.
    pub trace_out_path: Option<PathBuf>,
}

impl fmt::Debug for SessionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionConfig")
            .field("listen_addr", &self.listen_addr)
            .field("initial_host_target", &self.initial_host_target)
            .field("initial_host_source", &self.initial_host_source)
            .field("use_noop_injector", &self.use_noop_injector)
            .field("has_custom_decoder_factory", &self.decoder_factory.is_some())
            .field("has_custom_peer_directory", &self.peer_directory.is_some())
            .field("viewer_dial_target", &self.viewer_dial_target)
            .field("host_listen_addr", &self.host_listen_addr)
            .field("host_listener_expected_client", &self.host_listener_expected_client)
            .field("trace_out_path", &self.trace_out_path)
            .finish()
    }
}

impl SessionConfig {
    #[must_use]
    pub fn new(listen_addr: SocketAddr) -> Self {
        Self {
            listen_addr,
            initial_host_target: None,
            initial_host_source: HostSourceMode::Display,
            use_noop_injector: false,
            decoder_factory: None,
            peer_directory: None,
            viewer_dial_target: None,
            host_listen_addr: None,
            host_listener_expected_client: None,
            trace_out_path: None,
        }
    }

    #[must_use]
    pub fn with_decoder_factory(mut self, factory: Arc<dyn DecoderFactory>) -> Self {
        self.decoder_factory = Some(factory);
        self
    }

    #[must_use]
    pub fn with_peer_directory(mut self, dir: Arc<dyn PeerDirectory>) -> Self {
        self.peer_directory = Some(dir);
        self
    }

    #[must_use]
    pub fn with_viewer_dial_target(mut self, target: SocketAddr) -> Self {
        self.viewer_dial_target = Some(target);
        self
    }

    #[must_use]
    pub fn with_host_listen_addr(mut self, bind: SocketAddr) -> Self {
        self.host_listen_addr = Some(bind);
        self
    }

    #[must_use]
    pub fn with_host_listener_expected_client(mut self, client_node_id: NodeId) -> Self {
        self.host_listener_expected_client = Some(client_node_id);
        self
    }

    #[must_use]
    pub fn with_trace_out(mut self, path: impl Into<PathBuf>) -> Self {
        self.trace_out_path = Some(path.into());
        self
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
    /// Asynchronous compositor/vsync presentation confirmation (`CAMetalDrawable.presentedTime`,
    /// Wayland `wp_presentation`, or Android `ASurfaceTransaction`).
    FramePresented {
        frame_id: u32,
        present_ts_us: u64,
    },
    /// Freeze and dump the always-on ~1 MiB `rtrb` flight-recorder ring to `path` as JSONL.
    DumpFlightRecorder {
        path: PathBuf,
        reason: String,
    },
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
    /// 4-timestamp NTP-style clock sync sample (`t1_tx`, `t2_rx`, `t3_tx`, `t4_rx`) on `ctrl_session`.
    fn on_clock_sync(&self, _t1_tx_us: u64, _t2_rx_us: u64, _t3_tx_us: u64, _t4_rx_us: u64) {}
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

    /// Asynchronous compositor/vsync presentation confirmation (`to_vsync` boundary).
    fn on_frame_presented(&self, _frame_id: u32, _present_ts_us: u64) {}

    /// Called when a [`VideoDecoder`] renders directly onto an opaque surface (or
    /// [`plugged_in_media::NullVideoDecoder`]) without returning a [`VideoFrame`].
    fn on_surface_rendered(
        &self,
        _frame_id: u32,
        _width: u32,
        _height: u32,
        _decode_done_us: u64,
    ) {
    }

    /// Per-frame measurement metadata received on the viewer (`capture_seq`, true OS
    /// `source_pts_us`, and host-echoed `last_injected_input_seq` for offset-free viewer-clock
    /// input-to-display latency).
    fn on_frame_meta(
        &self,
        _frame_id: u32,
        _capture_seq: u64,
        _source_pts_us: u64,
        _last_injected_input_seq: u64,
    ) {
    }

    /// Surfaced whenever a frame is dropped at any pipeline stage — including pre-`frame_id`
    /// capture overwrites, VideoToolbox dropped-frame flags, encode errors, queue shedding,
    /// backpressure timeouts, reassembly evictions, and decode errors (never silent).
    fn on_drop_event(
        &self,
        _stage: &'static str,
        _capture_seq: u64,
        _frame_id: Option<u32>,
        _detail: &str,
    ) {
    }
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

    /// Report an asynchronous compositor/vsync presentation timestamp for `frame_id`.
    pub fn frame_presented(&self, frame_id: u32, present_ts_us: u64) {
        self.send(SessionCommand::FramePresented {
            frame_id,
            present_ts_us,
        });
    }

    /// Freeze and dump the always-on ~1 MiB flight-recorder ring into a `schema_version: 1` JSONL file.
    pub fn dump_flight_recorder(&self, path: impl Into<PathBuf>, reason: impl Into<String>) {
        self.send(SessionCommand::DumpFlightRecorder {
            path: path.into(),
            reason: reason.into(),
        });
    }

    pub fn shutdown(&self) {
        self.send(SessionCommand::ReleaseAllNow);
        self.send(SessionCommand::Shutdown);
    }
}

#[derive(Debug, Clone, Copy)]
enum HostEndpointMode {
    Dial(SocketAddr),
    Listen(SocketAddr),
}

struct ActiveHostTask {
    stop_flag: Arc<AtomicBool>,
    kf_tx: tokio::sync::mpsc::UnboundedSender<()>,
    join: tokio::task::JoinHandle<()>,
}

impl ActiveHostTask {
    async fn stop_graceful(self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        let mut join = self.join;
        if tokio::time::timeout(Duration::from_millis(150), &mut join)
            .await
            .is_err()
        {
            join.abort();
        }
    }
}

fn spawn_transport_probe(
    peer_dir: Arc<dyn PeerDirectory>,
    host: Arc<dyn ScreenShareHost>,
    peer_ip: Option<IpAddr>,
) {
    tokio::spawn(async move {
        let (kind, label) = resolve_peer_transport(peer_dir.as_ref(), peer_ip).await;
        host.on_transport_discovered(kind, label);
    });
}

struct TelemetryHub {
    flight: telemetry::FlightRecorder,
    writer: Option<telemetry::TraceWriter>,
    clock_sync_seq: AtomicU64,
}

impl TelemetryHub {
    fn new(trace_out: Option<&std::path::Path>, host: &dyn ScreenShareHost) -> Self {
        let writer = trace_out.and_then(|p| match telemetry::TraceWriter::open(p) {
            Ok(w) => Some(w),
            Err(e) => {
                host.on_notice(format!("telemetry trace open failed ({}): {e}", p.display()));
                None
            }
        });
        Self {
            flight: telemetry::FlightRecorder::new(telemetry::TraceRole::Viewer),
            writer,
            clock_sync_seq: AtomicU64::new(0),
        }
    }

    #[inline]
    fn has_writer(&self) -> bool {
        self.writer.is_some()
    }

    fn create_producer(&self) -> telemetry::FlightRecorderProducer {
        self.flight
            .create_producer(telemetry::DEFAULT_PRODUCER_STAGING_CAPACITY)
    }

    fn drain_producers(&self) {
        let _ = self.flight.drain_producers();
    }

    fn record_flight(&self, rec: telemetry::FlightRecord) {
        self.flight.record(rec);
    }

    fn emit_trace(&self, ev: telemetry::TraceEvent) {
        if let Some(ref w) = self.writer {
            let _ = w.emit(ev);
        }
    }

    fn emit_record_if_tracing(&self, rec: telemetry::FlightRecord) {
        if self.writer.is_some()
            && let Some(ev) = rec.to_trace_event()
        {
            self.emit_trace(ev);
        }
    }

    fn record_clock_sync(
        &self,
        prod: &mut telemetry::FlightRecorderProducer,
        role: telemetry::TraceRole,
        t1_tx_us: u64,
        t2_rx_us: u64,
        t3_tx_us: u64,
        t4_rx_us: u64,
    ) {
        let seq = self.clock_sync_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let rec = telemetry::FlightRecord::clock_sync(
            t4_rx_us, role, seq, t1_tx_us, t2_rx_us, t3_tx_us, t4_rx_us, false,
        );
        if !prod.record(rec) {
            self.flight.record(rec);
        }
        self.emit_record_if_tracing(rec);
    }

    fn record_drop(
        &self,
        prod: Option<&mut telemetry::FlightRecorderProducer>,
        role: telemetry::TraceRole,
        stage_name: &'static str,
        capture_seq: u64,
        frame_id: Option<u32>,
        detail: &str,
    ) {
        let stage = match stage_name {
            "host_capture_overwritten" => telemetry::DropStage::HostCaptureOverwritten,
            "host_enc_dropped_flag" => telemetry::DropStage::HostEncDroppedFlag,
            "host_enc_err" => telemetry::DropStage::HostEncErr,
            "host_enc_queue_shed" => telemetry::DropStage::HostEncQueueShed,
            "host_backpressure" => telemetry::DropStage::HostBackpressure,
            "wire_reasm_incomplete" => telemetry::DropStage::WireReasmIncomplete,
            "wire_whole_frame_lost" => telemetry::DropStage::WireWholeFrameLost,
            "viewer_keyframe_wait_suppressed" => telemetry::DropStage::ViewerKeyframeWaitSuppressed,
            "viewer_decode_err" => telemetry::DropStage::ViewerDecodeErr,
            "viewer_surface_overwritten" => telemetry::DropStage::ViewerSurfaceOverwritten,
            _ => telemetry::DropStage::ViewerVsyncMissed,
        };
        let ts_us = now_monotonic_us();
        let rec = telemetry::FlightRecord::drop_event(ts_us, role, capture_seq, frame_id, stage, 0);
        if !prod.is_some_and(|p| p.record(rec)) {
            self.flight.record(rec);
        }
        if self.writer.is_some() {
            self.emit_trace(telemetry::TraceEvent::new(
                ts_us,
                role,
                telemetry::TraceEventKind::DropEvent {
                    capture_seq,
                    frame_id,
                    stage,
                    detail: detail.to_owned(),
                },
            ));
        }
    }
}

/// Per-frame viewer metadata keyed by `frame_id` so async decoders and delayed `FramePresented`
/// compositor callbacks always join against the exact matching frame.
#[derive(Clone, Copy, Debug)]
struct PendingViewerFrameMeta {
    last_injected_input_seq: u64,
    host_capture_ts_us: u64,
    first_slice_rx_us: u64,
    dec_submit_us: u64,
    fec_recovered: bool,
    present_call_us: u64,
}

fn input_kind_code(kind: InputKind) -> telemetry::InputKindCode {
    match kind {
        InputKind::MouseAbs => telemetry::InputKindCode::MouseAbs,
        InputKind::KeyDown => telemetry::InputKindCode::KeyDown,
        InputKind::KeyUp => telemetry::InputKindCode::KeyUp,
        InputKind::MouseButton => telemetry::InputKindCode::MouseButton,
        InputKind::ScrollContinuous => telemetry::InputKindCode::ScrollContinuous,
        InputKind::ReleaseAll => telemetry::InputKindCode::ReleaseAll,
        _ => telemetry::InputKindCode::Other,
    }
}

async fn run_session(
    cfg: SessionConfig,
    host: Arc<dyn ScreenShareHost>,
    mut cmd_rx: tokio::sync::mpsc::UnboundedReceiver<SessionCommand>,
) {
    let stop = Arc::new(AtomicBool::new(false));
    let shutdown_notify = Arc::new(tokio::sync::Notify::new());
    let telemetry = Arc::new(TelemetryHub::new(
        cfg.trace_out_path.as_deref(),
        host.as_ref(),
    ));
    let decoder_factory: Arc<dyn DecoderFactory> = cfg
        .decoder_factory
        .unwrap_or_else(|| Arc::new(NativeDecoderFactory));
    let peer_directory: Arc<dyn PeerDirectory> = cfg
        .peer_directory
        .unwrap_or_else(|| Arc::new(TailscalePeerDirectory));

    // Initial transport probe uses the explicit target IP when known (never `peers.first()`).
    let initial_peer_ip = cfg
        .viewer_dial_target
        .or(cfg.initial_host_target)
        .map(|a| a.ip());
    spawn_transport_probe(
        Arc::clone(&peer_directory),
        Arc::clone(&host),
        initial_peer_ip,
    );

    let (input_tx, input_rx) = tokio::sync::mpsc::unbounded_channel::<InputEvent>();
    let (release_all_tx, release_all_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
    let (force_kf_tx, force_kf_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
    let (presented_tx, presented_rx) = tokio::sync::mpsc::unbounded_channel::<(u32, u64)>();

    let spawn_host_task = |endpoint_mode: HostEndpointMode,
                           source: HostSourceMode,
                           host_cb: Arc<dyn ScreenShareHost>,
                           peer_dir: Arc<dyn PeerDirectory>,
                           tele: Arc<TelemetryHub>,
                           global_stop: Arc<AtomicBool>,
                           use_noop_injector: bool,
                           expected_client: Option<NodeId>|
     -> ActiveHostTask {
        let local_stop = Arc::new(AtomicBool::new(false));
        let (kf_tx, kf_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let stop_for_task = Arc::clone(&local_stop);
        let join = tokio::spawn(async move {
            run_host_streamer(
                endpoint_mode,
                source,
                host_cb,
                peer_dir,
                tele,
                kf_rx,
                stop_for_task,
                global_stop,
                use_noop_injector,
                expected_client,
            )
            .await;
        });
        ActiveHostTask {
            stop_flag: local_stop,
            kf_tx,
            join,
        }
    };

    let expected_client = cfg.host_listener_expected_client;
    let initial_host = if let Some(target) = cfg.initial_host_target {
        Some(spawn_host_task(
            HostEndpointMode::Dial(target),
            cfg.initial_host_source,
            Arc::clone(&host),
            Arc::clone(&peer_directory),
            Arc::clone(&telemetry),
            Arc::clone(&stop),
            cfg.use_noop_injector,
            expected_client,
        ))
    } else {
        cfg.host_listen_addr.map(|bind| {
            spawn_host_task(
                HostEndpointMode::Listen(bind),
                cfg.initial_host_source,
                Arc::clone(&host),
                Arc::clone(&peer_directory),
                Arc::clone(&telemetry),
                Arc::clone(&stop),
                cfg.use_noop_injector,
                expected_client,
            )
        })
    };

    // Dispatch session commands off the UI thread.
    let cmd_host = Arc::clone(&host);
    let cmd_peer_dir = Arc::clone(&peer_directory);
    let cmd_tele = Arc::clone(&telemetry);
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
                        prev.stop_graceful().await;
                    }
                    active_host = Some(spawn_host_task(
                        HostEndpointMode::Dial(target),
                        source,
                        Arc::clone(&cmd_host),
                        Arc::clone(&cmd_peer_dir),
                        Arc::clone(&cmd_tele),
                        Arc::clone(&cmd_stop),
                        use_noop_injector,
                        expected_client,
                    ));
                }
                SessionCommand::StopHost => {
                    if let Some(prev) = active_host.take() {
                        prev.stop_graceful().await;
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
                SessionCommand::FramePresented {
                    frame_id,
                    present_ts_us,
                } => {
                    cmd_host.on_frame_presented(frame_id, present_ts_us);
                    let _ = presented_tx.send((frame_id, present_ts_us));
                }
                SessionCommand::DumpFlightRecorder { path, reason } => {
                    cmd_tele.drain_producers();
                    match cmd_tele.flight.dump_to_jsonl(&path, &reason) {
                        Ok(n) => {
                            cmd_host.on_notice(format!(
                                "flight recorder dumped {n} events to {} ({reason})",
                                path.display()
                            ));
                        }
                        Err(e) => {
                            cmd_host.on_notice(format!(
                                "flight recorder dump failed ({}): {e}",
                                path.display()
                            ));
                        }
                    }
                }
                SessionCommand::Shutdown => {
                    let _ = release_all_tx.send(());
                    if let Some(prev) = active_host.take() {
                        prev.stop_graceful().await;
                    }
                    cmd_stop.store(true, Ordering::SeqCst);
                    cmd_shutdown.notify_waiters();
                    break;
                }
            }
        }
        if let Some(prev) = active_host.take() {
            prev.stop_graceful().await;
        }
    });

    run_receiver_loop(
        cfg.listen_addr,
        cfg.viewer_dial_target,
        host,
        decoder_factory,
        peer_directory,
        Arc::clone(&telemetry),
        input_rx,
        release_all_rx,
        force_kf_rx,
        presented_rx,
        stop,
        shutdown_notify,
    )
    .await;

    cmd_task.abort();
    if let Some(ref w) = telemetry.writer {
        let _ = w.flush();
    }
}

fn encode_vack_datagram(ack: &VideoAckData) -> Option<Bytes> {
    let payload = ControlMessage::VideoAck(*ack).to_bytes().ok()?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&MAGIC_VACK);
    out.extend_from_slice(&payload);
    Some(Bytes::from(out))
}

#[allow(clippy::too_many_arguments)]
fn maybe_send_vack(
    ctrl_for_ack: &PeerSession,
    reassembler: &FrameReassembler,
    manual_keyframe_req: &mut bool,
    ack_seq: &mut u32,
    last_vack_sent_us: &mut u64,
    last_decoded_frame: u32,
    last_presented_frame: u32,
    last_probe_ts_us: u64,
    last_probe_rx_us: u64,
    win_bytes: u64,
    last_hud: Instant,
    min_interval_us: u64,
) -> bool {
    let stats = reassembler.stats();
    let needs_kf = reassembler.needs_keyframe() || *manual_keyframe_req;
    if last_probe_rx_us == 0 && !needs_kf {
        return false;
    }
    let now_us = now_monotonic_us();
    if min_interval_us > 0
        && *last_vack_sent_us > 0
        && now_us.saturating_sub(*last_vack_sent_us) < min_interval_us
    {
        return false;
    }
    *manual_keyframe_req = false;
    *ack_seq = ack_seq.wrapping_add(1);
    *last_vack_sent_us = now_us;
    let hold_us = if last_probe_rx_us > 0 {
        now_us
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
        let _ = ctrl_for_ack.send_raw_datagram(pkt);
        return true;
    }
    false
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

fn handle_cursor_datagram(
    pkt: CursorDatagram,
    filter: &std::sync::Mutex<CursorDatagramFilter>,
    host: &dyn ScreenShareHost,
    telemetry: &TelemetryHub,
    flight_prod: &mut telemetry::FlightRecorderProducer,
) {
    let accepted = filter.lock().map(|mut f| f.accept(pkt)).unwrap_or(false);
    if accepted {
        let rx_us = now_monotonic_us();
        host.on_cursor(CursorUpdate {
            visible: pkt.visible,
            norm_x: pkt.norm_x(),
            norm_y: pkt.norm_y(),
            shape_id: pkt.shape_id,
            seq: pkt.seq,
        });
        let apply_us = now_monotonic_us();
        let rec = telemetry::FlightRecord::cursor_trace(
            apply_us,
            telemetry::TraceRole::Viewer,
            u64::from(pkt.seq),
            0,
            rx_us,
            apply_us,
            0,
        );
        if !flight_prod.record(rec) {
            telemetry.record_flight(rec);
        }
        telemetry.emit_record_if_tracing(rec);
    }
}

fn ephemeral_bind_for(remote: SocketAddr) -> SocketAddr {
    if remote.is_ipv6() {
        SocketAddr::from(([0u16; 8], 0))
    } else {
        SocketAddr::from(([0u8; 4], 0))
    }
}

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

#[allow(clippy::too_many_arguments)]
fn record_viewer_frame_telemetry(
    host: &dyn ScreenShareHost,
    telemetry: &TelemetryHub,
    flight_prod: &mut telemetry::FlightRecorderProducer,
    anomaly_detector: &mut telemetry::AnomalyDetector,
    pending_meta: &mut HashMap<u32, PendingViewerFrameMeta>,
    prev_viewer_present_us: &mut u64,
    prev_host_capture_us: &mut u64,
    frame_id: u32,
    zero_copy: bool,
    decode_done_us: u64,
    reasm_done_us: u64,
    before_present_us: u64,
    present_call_us: u64,
    fallback_host_capture_us: u64,
) {
    let meta = pending_meta.get_mut(&frame_id).map(|m| {
        m.present_call_us = present_call_us;
        *m
    });
    let first_slice_rx_us = meta.map_or(reasm_done_us, |m| {
        if m.first_slice_rx_us > 0 {
            m.first_slice_rx_us.min(reasm_done_us)
        } else {
            reasm_done_us
        }
    });
    let dec_submit_us = meta.map_or(reasm_done_us, |m| m.dec_submit_us.max(reasm_done_us));
    let host_capture_ts_us = meta.map_or(fallback_host_capture_us, |m| m.host_capture_ts_us);
    let input_seq = meta.map_or(0, |m| m.last_injected_input_seq);
    let fec_recovered = meta.is_some_and(|m| m.fec_recovered);

    let wire_span_us = reasm_done_us.saturating_sub(first_slice_rx_us);
    let reasm_to_dec_us = dec_submit_us.saturating_sub(reasm_done_us);
    let decode_us = decode_done_us.saturating_sub(dec_submit_us);
    let gpu_upload_us = before_present_us.saturating_sub(decode_done_us);
    let to_present_us = present_call_us.saturating_sub(before_present_us);
    let viewer_total_us = present_call_us.saturating_sub(first_slice_rx_us);

    let inter_frame_gap_us = if *prev_viewer_present_us > 0 {
        present_call_us.saturating_sub(*prev_viewer_present_us)
    } else {
        0
    };
    let host_gap_us = if *prev_host_capture_us > 0 {
        host_capture_ts_us.saturating_sub(*prev_host_capture_us)
    } else {
        0
    };
    let pacing_error_us = if *prev_viewer_present_us > 0 && *prev_host_capture_us > 0 {
        inter_frame_gap_us as i64 - host_gap_us as i64
    } else {
        0
    };
    *prev_viewer_present_us = present_call_us;
    *prev_host_capture_us = host_capture_ts_us;

    let freeze_ms = if pacing_error_us > 250_000 {
        (pacing_error_us / 1_000) as u64
    } else {
        0
    };
    if let Some(trig) =
        anomaly_detector.observe_viewer_frame(present_call_us, pacing_error_us, freeze_ms)
    {
        host.on_notice(format!("flight recorder anomaly: {}", trig.reason_label()));
    }

    let rec = telemetry::FlightRecord::frame_viewer(
        present_call_us,
        frame_id,
        input_seq,
        zero_copy,
        fec_recovered,
        0,
        inter_frame_gap_us,
        pacing_error_us,
        viewer_total_us,
        host_capture_ts_us,
        first_slice_rx_us,
        present_call_us,
    );
    let stages_rec = telemetry::FlightRecord::viewer_stages(
        present_call_us,
        frame_id,
        wire_span_us.min(u64::from(u32::MAX)) as u32,
        reasm_to_dec_us.min(u64::from(u32::MAX)) as u32,
        decode_us.min(u64::from(u32::MAX)) as u32,
        gpu_upload_us.min(u64::from(u32::MAX)) as u32,
        to_present_us.min(u64::from(u32::MAX)) as u32,
    );
    if !flight_prod.record(rec) {
        telemetry.record_flight(rec);
    }
    if !flight_prod.record(stages_rec) {
        telemetry.record_flight(stages_rec);
    }
    if telemetry.has_writer()
        && let Some(mut ev) = rec.to_trace_event()
    {
        ev = ev
            .with_stage(telemetry::viewer_stages::WIRE_FIRST_TO_LAST_SLICE, wire_span_us)
            .with_stage(telemetry::viewer_stages::REASM_TO_DEC_IN, reasm_to_dec_us)
            .with_stage(telemetry::viewer_stages::DECODE, decode_us)
            .with_stage(telemetry::viewer_stages::GPU_UPLOAD, gpu_upload_us)
            .with_stage(telemetry::viewer_stages::TO_PRESENT_CALL, to_present_us);
        telemetry.emit_trace(ev);
    }
}

#[allow(clippy::too_many_arguments)]
fn drain_decoder_outputs(
    dec: &mut dyn VideoDecoder,
    host: &dyn ScreenShareHost,
    telemetry: &TelemetryHub,
    flight_prod: &mut telemetry::FlightRecorderProducer,
    anomaly_detector: &mut telemetry::AnomalyDetector,
    pending_meta: &mut HashMap<u32, PendingViewerFrameMeta>,
    ctrl_for_ack: &PeerSession,
    reassembler: &mut FrameReassembler,
    last_decoded_frame: &mut u32,
    last_presented_frame: &mut u32,
    frames_rendered: &mut u64,
    win_frames: &mut u64,
    last_dec_ms: &mut f64,
    last_gpu_ms: &mut f64,
    last_zero_copy: &mut bool,
    last_nv12_renderer: &mut bool,
    last_dims: &mut (u32, u32),
    prev_viewer_present_us: &mut u64,
    prev_host_capture_us: &mut u64,
) -> bool {
    let mut decoded_any = false;
    while let Some(res) = dec.poll() {
        match res {
            Ok(DecodedOutput::Frame {
                frame: vf,
                reasm_done_us,
            }) => {
                if vf.frame_id == 0 {
                    let _ = host.on_video_frame(&vf, true);
                    let _ = ctrl_for_ack.send_raw_datagram(Bytes::copy_from_slice(&MAGIC_RDY0));
                    pending_meta.remove(&0);
                    dec.recycle(vf);
                    continue;
                }
                decoded_any = true;
                let decode_us = vf.decode_done_us.saturating_sub(reasm_done_us);
                *last_decoded_frame = vf.frame_id;
                *last_dec_ms = decode_us as f64 / 1000.0;
                *last_dims = (vf.width, vf.height);
                let before_present_us = now_monotonic_us();
                let pres = host.on_video_frame(&vf, false);
                let present_call_us = now_monotonic_us();
                if pres.presented {
                    *last_presented_frame = vf.frame_id;
                    *frames_rendered += 1;
                    *win_frames += 1;
                    *last_zero_copy = pres.zero_copy;
                    *last_nv12_renderer = pres.used_nv12_renderer;
                    *last_gpu_ms = pres.gpu_ms;
                    record_viewer_frame_telemetry(
                        host,
                        telemetry,
                        flight_prod,
                        anomaly_detector,
                        pending_meta,
                        prev_viewer_present_us,
                        prev_host_capture_us,
                        vf.frame_id,
                        pres.zero_copy,
                        vf.decode_done_us,
                        reasm_done_us,
                        before_present_us,
                        present_call_us,
                        vf.capture_ts_us,
                    );
                } else {
                    host.on_drop_event(
                        "viewer_surface_overwritten",
                        0,
                        Some(vf.frame_id),
                        "host on_video_frame returned presented=false",
                    );
                    telemetry.record_drop(
                        Some(flight_prod),
                        telemetry::TraceRole::Viewer,
                        "viewer_surface_overwritten",
                        0,
                        Some(vf.frame_id),
                        "host on_video_frame returned presented=false",
                    );
                    pending_meta.remove(&vf.frame_id);
                }
                dec.recycle(vf);
            }
            Ok(DecodedOutput::RenderedToSurface {
                frame_id,
                width,
                height,
                decode_done_us,
                reasm_done_us,
            }) => {
                if frame_id == 0 {
                    let _ = ctrl_for_ack.send_raw_datagram(Bytes::copy_from_slice(&MAGIC_RDY0));
                    pending_meta.remove(&0);
                    continue;
                }
                decoded_any = true;
                let decode_us = decode_done_us.saturating_sub(reasm_done_us);
                *last_decoded_frame = frame_id;
                *last_dec_ms = decode_us as f64 / 1000.0;
                *last_dims = (width, height);
                *last_presented_frame = frame_id;
                *frames_rendered += 1;
                *win_frames += 1;
                *last_zero_copy = true;
                *last_nv12_renderer = false;
                *last_gpu_ms = 0.0;
                let before_cb_us = now_monotonic_us();
                host.on_surface_rendered(frame_id, width, height, decode_done_us);
                let present_call_us = now_monotonic_us();
                record_viewer_frame_telemetry(
                    host,
                    telemetry,
                    flight_prod,
                    anomaly_detector,
                    pending_meta,
                    prev_viewer_present_us,
                    prev_host_capture_us,
                    frame_id,
                    true,
                    decode_done_us,
                    reasm_done_us,
                    before_cb_us,
                    present_call_us,
                    0,
                );
            }
            Ok(DecodedOutput::Discarded {
                frame_id,
                width,
                height,
                decode_done_us,
                reasm_done_us,
            }) => {
                if frame_id == 0 {
                    let _ = ctrl_for_ack.send_raw_datagram(Bytes::copy_from_slice(&MAGIC_RDY0));
                    pending_meta.remove(&0);
                    continue;
                }
                decoded_any = true;
                let decode_us = decode_done_us.saturating_sub(reasm_done_us);
                *last_decoded_frame = frame_id;
                *last_dec_ms = decode_us as f64 / 1000.0;
                *last_dims = (width, height);
                *last_presented_frame = frame_id;
                *frames_rendered += 1;
                *win_frames += 1;
                *last_zero_copy = false;
                *last_nv12_renderer = false;
                *last_gpu_ms = 0.0;
                let before_cb_us = now_monotonic_us();
                host.on_surface_rendered(frame_id, width, height, decode_done_us);
                let present_call_us = now_monotonic_us();
                record_viewer_frame_telemetry(
                    host,
                    telemetry,
                    flight_prod,
                    anomaly_detector,
                    pending_meta,
                    prev_viewer_present_us,
                    prev_host_capture_us,
                    frame_id,
                    false,
                    decode_done_us,
                    reasm_done_us,
                    before_cb_us,
                    present_call_us,
                    0,
                );
            }
            Err(e) => {
                let msg = e.to_string();
                reassembler.mark_decode_error();
                host.on_drop_event("viewer_decode_err", 0, None, &msg);
                telemetry.record_drop(
                    Some(flight_prod),
                    telemetry::TraceRole::Viewer,
                    "viewer_decode_err",
                    0,
                    None,
                    &msg,
                );
            }
        }
    }
    decoded_any
}

#[allow(clippy::too_many_arguments)]
async fn run_receiver_loop(
    bind_addr: SocketAddr,
    viewer_dial_target: Option<SocketAddr>,
    host: Arc<dyn ScreenShareHost>,
    decoder_factory: Arc<dyn DecoderFactory>,
    peer_directory: Arc<dyn PeerDirectory>,
    telemetry: Arc<TelemetryHub>,
    mut input_rx: tokio::sync::mpsc::UnboundedReceiver<InputEvent>,
    mut release_all_rx: tokio::sync::mpsc::UnboundedReceiver<()>,
    mut force_kf_rx: tokio::sync::mpsc::UnboundedReceiver<()>,
    mut presented_rx: tokio::sync::mpsc::UnboundedReceiver<(u32, u64)>,
    stop: Arc<AtomicBool>,
    shutdown_notify: Arc<tokio::sync::Notify>,
) {
    let (ctrl_peer, media_peer, disconnect_label_addr) = if let Some(target_ctrl) =
        viewer_dial_target
    {
        if target_ctrl.port() == u16::MAX {
            host.on_notice("error: dial port 65535 cannot allocate media port +1".into());
            return;
        }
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
                host.on_notice(format!("viewer dial ctrl bind error: {e}"));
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
                host.on_notice(format!("viewer dial media bind error: {e}"));
                return;
            }
        };
        (ctrl_peer, media_peer, target_ctrl)
    } else {
        if bind_addr.port() == u16::MAX {
            host.on_notice("error: listen port 65535 cannot allocate media port +1".into());
            return;
        }
        let media_addr = SocketAddr::new(bind_addr.ip(), bind_addr.port() + 1);
        let bind_path = PathKind::classify_ip(bind_addr.ip());

        let ctrl_peer = match QuicPeer::bind_with_options(
            bind_addr,
            bind_path,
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
            bind_path,
            TrafficClass::InteractiveVideo,
            BufferProfile::Media,
        ) {
            Ok(p) => p,
            Err(e) => {
                host.on_notice(format!("media bind error ({media_addr}): {e}"));
                return;
            }
        };
        (ctrl_peer, media_peer, bind_addr)
    };

    while !stop.load(Ordering::Relaxed) {
        let (ctrl_session, media_session) = if let Some(target_ctrl) = viewer_dial_target {
            let target_media = SocketAddr::new(target_ctrl.ip(), target_ctrl.port() + 1);
            let path = PathKind::classify_ip(target_ctrl.ip());
            let ctrl_session = tokio::select! {
                _ = shutdown_notify.notified() => break,
                res = ctrl_peer.connect_with_role(target_ctrl, path, SessionRole::Input) => match res {
                    Ok(s) => s,
                    Err(_) => {
                        tokio::select! {
                            _ = shutdown_notify.notified() => break,
                            _ = tokio::time::sleep(Duration::from_millis(100)) => continue,
                        }
                    }
                }
            };
            let media_session = tokio::select! {
                _ = shutdown_notify.notified() => break,
                res = media_peer.connect_with_role(target_media, path, SessionRole::Media) => match res {
                    Ok(s) => s,
                    Err(_) => {
                        tokio::select! {
                            _ = shutdown_notify.notified() => break,
                            _ = tokio::time::sleep(Duration::from_millis(100)) => continue,
                        }
                    }
                }
            };
            (ctrl_session, media_session)
        } else {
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
            (ctrl_session, media_session)
        };

        let remote_addr = media_session.remote_addr();
        host.on_peer_connected(remote_addr);
        // Announce extended metadata support immediately on connect so modern hosts opt into
        // 32-byte `FLAG_HAS_EXT_META` while legacy pinned desktop viewers stay 100% compatible.
        let _ = ctrl_session.send_raw_datagram(Bytes::from_static(&MAGIC_EXTM));
        spawn_transport_probe(
            Arc::clone(&peer_directory),
            Arc::clone(&host),
            Some(remote_addr.ip()),
        );

        let cursor_filter = Arc::new(std::sync::Mutex::new(CursorDatagramFilter::default()));
        let ctrl_cursor_filter = Arc::clone(&cursor_filter);
        let ctrl_for_ack = ctrl_session.clone();
        let ctrl_for_input = ctrl_session.clone();
        let ctrl_host = Arc::clone(&host);
        let ctrl_tele = Arc::clone(&telemetry);
        let mut ctrl_flight_prod = telemetry.create_producer();
        let ctrl_task = tokio::spawn(async move {
            while let Ok(dgram) = ctrl_session.recv_raw_datagram().await {
                if let Some(pkt) = CursorDatagram::decode(&dgram) {
                    // Immediate 120 Hz cursor delivery over InteractiveVoice control plane.
                    handle_cursor_datagram(
                        pkt,
                        ctrl_cursor_filter.as_ref(),
                        ctrl_host.as_ref(),
                        ctrl_tele.as_ref(),
                        &mut ctrl_flight_prod,
                    );
                } else if dgram.len() >= 12 && dgram[0..4] == MAGIC_CLKP {
                    let t2_rx = now_monotonic_us();
                    let mut reply = [0u8; 28];
                    reply[0..4].copy_from_slice(&MAGIC_CLKR);
                    reply[4..12].copy_from_slice(&dgram[4..12]);
                    reply[12..20].copy_from_slice(&t2_rx.to_le_bytes());
                    let t3_tx = now_monotonic_us();
                    reply[20..28].copy_from_slice(&t3_tx.to_le_bytes());
                    let _ = ctrl_session.send_raw_datagram(Bytes::copy_from_slice(&reply));
                } else if dgram.len() >= 20 && dgram[0..4] == MAGIC_CLKR {
                    let t4_rx = now_monotonic_us();
                    let t1_tx = u64::from_le_bytes(dgram[4..12].try_into().unwrap_or([0; 8]));
                    let t2_rx = u64::from_le_bytes(dgram[12..20].try_into().unwrap_or([0; 8]));
                    let t3_tx = if dgram.len() >= 28 {
                        u64::from_le_bytes(dgram[20..28].try_into().unwrap_or([0; 8]))
                    } else {
                        t2_rx
                    };
                    let rtt_ms = t4_rx.saturating_sub(t1_tx) as f64 / 1000.0;
                    if rtt_ms.is_finite() && rtt_ms < 5_000.0 {
                        ctrl_host.on_rtt_ms(rtt_ms);
                        ctrl_host.on_clock_sync(t1_tx, t2_rx, t3_tx, t4_rx);
                        ctrl_tele.record_clock_sync(
                            &mut ctrl_flight_prod,
                            telemetry::TraceRole::Viewer,
                            t1_tx,
                            t2_rx,
                            t3_tx,
                            t4_rx,
                        );
                    }
                } else if dgram.len() >= 16 && dgram[0..4] == MAGIC_SYNC {
                    let _ = ctrl_session.send_raw_datagram(Bytes::copy_from_slice(&MAGIC_SYNC));
                }
            }
        });

        let mut reassembler = FrameReassembler::new(6);
        let dec_notify = Arc::new(tokio::sync::Notify::new());
        let mut decoder: Option<Box<dyn VideoDecoder>> = None;
        let mut decoder_dims: Option<(u32, u32)> = None;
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
        let mut last_vack_sent_us: u64 = 0;
        let mut hud_ticks: u64 = 0;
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
        let mut prev_viewer_present_us: u64 = 0;
        let mut prev_host_capture_us: u64 = 0;
        let mut pending_meta: HashMap<u32, PendingViewerFrameMeta> = HashMap::with_capacity(64);
        let mut viewer_flight_prod = telemetry.create_producer();
        let mut anomaly_detector = telemetry::AnomalyDetector::new();

        // Unified platform-agnostic receiver loop driven by `VideoDecoder` + `DecoderFactory`.
        loop {
            tokio::select! {
                _ = shutdown_notify.notified() => {
                    send_redundant_release_all(&ctrl_for_input);
                    break;
                }
                Some(()) = release_all_rx.recv() => {
                    send_redundant_release_all(&ctrl_for_input);
                }
                Some(ev) = input_rx.recv() => {
                    let tx_us = now_monotonic_us();
                    let mut wire = [0u8; INPUT_EVENT_WIRE_LEN];
                    ev.encode(&mut wire);
                    let _ = ctrl_for_input.send_raw_datagram(Bytes::copy_from_slice(&wire));
                    let rec = telemetry::FlightRecord::input_trace(
                        tx_us,
                        telemetry::TraceRole::Viewer,
                        ev.seq,
                        input_kind_code(ev.kind),
                        ev.code,
                        ev.ts_us,
                        tx_us,
                        tx_us,
                        0,
                        0,
                    );
                    if !viewer_flight_prod.record(rec) {
                        telemetry.record_flight(rec);
                    }
                    telemetry.emit_record_if_tracing(rec);
                }
                Some(()) = force_kf_rx.recv() => {
                    manual_keyframe_req = true;
                    reassembler.mark_decode_error();
                }
                Some((presented_id, present_ts_us)) = presented_rx.recv() => {
                    if presented_id > last_presented_frame {
                        last_presented_frame = presented_id;
                    }
                    // Join against the exact matching `frame_id`'s recorded `present_call_us`.
                    let call_us = pending_meta
                        .remove(&presented_id)
                        .map(|m| m.present_call_us)
                        .filter(|&c| c > 0)
                        .unwrap_or(present_ts_us);
                    let delta_us = present_ts_us.saturating_sub(call_us);
                    let rec = telemetry::FlightRecord::frame_present(
                        present_ts_us,
                        presented_id,
                        call_us,
                        present_ts_us,
                        delta_us,
                        false,
                    );
                    if !viewer_flight_prod.record(rec) {
                        telemetry.record_flight(rec);
                    }
                    telemetry.emit_record_if_tracing(rec);
                }
                _ = ack_tick.tick() => {
                    // 50 ms idle fallback timer: fires immediately if keyframe recovery is needed
                    // or whenever no prompt per-frame VACK has been sent in the last ~45 ms.
                    let min_interval = if reassembler.needs_keyframe() || manual_keyframe_req {
                        0
                    } else {
                        45_000
                    };
                    let _ = maybe_send_vack(
                        &ctrl_for_ack,
                        &reassembler,
                        &mut manual_keyframe_req,
                        &mut ack_seq,
                        &mut last_vack_sent_us,
                        last_decoded_frame,
                        last_presented_frame,
                        last_probe_ts_us,
                        last_probe_rx_us,
                        win_bytes,
                        last_hud,
                        min_interval,
                    );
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
                    telemetry.drain_producers();
                    hud_ticks = hud_ticks.wrapping_add(1);
                    if hud_ticks.is_multiple_of(4) {
                        let path_code = match PathKind::classify_ip(remote_addr.ip()) {
                            PathKind::Tailscale => telemetry::PathKindCode::TailscaleDirect,
                            PathKind::DirectLan => telemetry::PathKindCode::DirectLan,
                        };
                        let net_rec = telemetry::FlightRecord::net_window(
                            now_monotonic_us(),
                            telemetry::TraceRole::Viewer,
                            path_code,
                            false,
                            media_session.max_datagram_size().unwrap_or(1162) as u16,
                            0.0,
                            0.0,
                            0,
                            0.0,
                            0,
                            0,
                            0,
                            0,
                            mbps,
                        );
                        if !viewer_flight_prod.record(net_rec) {
                            telemetry.record_flight(net_rec);
                        }
                        telemetry.emit_record_if_tracing(net_rec);
                    }
                    win_frames = 0;
                    win_bytes = 0;
                    last_hud = Instant::now();
                }
                _ = dec_notify.notified() => {
                    if let Some(ref mut dec) = decoder
                        && drain_decoder_outputs(
                            dec.as_mut(),
                            host.as_ref(),
                            telemetry.as_ref(),
                            &mut viewer_flight_prod,
                            &mut anomaly_detector,
                            &mut pending_meta,
                            &ctrl_for_ack,
                            &mut reassembler,
                            &mut last_decoded_frame,
                            &mut last_presented_frame,
                            &mut frames_rendered,
                            &mut win_frames,
                            &mut last_dec_ms,
                            &mut last_gpu_ms,
                            &mut last_zero_copy,
                            &mut last_nv12_renderer,
                            &mut last_dims,
                            &mut prev_viewer_present_us,
                            &mut prev_host_capture_us,
                        )
                    {
                        let _ = maybe_send_vack(
                            &ctrl_for_ack,
                            &reassembler,
                            &mut manual_keyframe_req,
                            &mut ack_seq,
                            &mut last_vack_sent_us,
                            last_decoded_frame,
                            last_presented_frame,
                            last_probe_ts_us,
                            last_probe_rx_us,
                            win_bytes,
                            last_hud,
                            PROMPT_VACK_MIN_INTERVAL_US,
                        );
                    }
                }
                res = media_session.recv_raw_datagram() => {
                    let Ok(dgram) = res else { break };
                    if let Some(pkt) = CursorDatagram::decode(&dgram) {
                        // Backwards-compatible immediate cursor delivery if a legacy host sends
                        // `PICR` on the Media connection.
                        handle_cursor_datagram(
                            pkt,
                            cursor_filter.as_ref(),
                            host.as_ref(),
                            telemetry.as_ref(),
                            &mut viewer_flight_prod,
                        );
                        continue;
                    }
                    win_bytes += dgram.len() as u64;
                    let reasm_res = reassembler.push_datagram_bytes(dgram);
                    for drop_rec in reassembler.drain_drops() {
                        let (stage, detail) = match drop_rec.reason {
                            ReassemblerDropReason::IncompleteEvicted => (
                                "wire_reasm_incomplete",
                                "incomplete frame evicted by reassembler",
                            ),
                            ReassemblerDropReason::WholeFrameLost => (
                                "wire_whole_frame_lost",
                                "all slices of intervening frame lost on wire",
                            ),
                            ReassemblerDropReason::SuppressedAwaitingKeyframe => (
                                "viewer_keyframe_wait_suppressed",
                                "dependent P-frame suppressed while awaiting recovery IDR",
                            ),
                        };
                        host.on_drop_event(stage, 0, Some(drop_rec.frame_id), detail);
                        telemetry.record_drop(
                            Some(&mut viewer_flight_prod),
                            telemetry::TraceRole::Viewer,
                            stage,
                            0,
                            Some(drop_rec.frame_id),
                            detail,
                        );
                        pending_meta.remove(&drop_rec.frame_id);
                    }
                    let encoded = match reasm_res {
                        Ok(Some(ef)) => ef,
                        Ok(None) => continue,
                        Err(e) => {
                            let msg = e.to_string();
                            host.on_drop_event("wire_reasm_incomplete", 0, None, &msg);
                            telemetry.record_drop(
                                Some(&mut viewer_flight_prod),
                                telemetry::TraceRole::Viewer,
                                "wire_reasm_incomplete",
                                0,
                                None,
                                &msg,
                            );
                            continue;
                        }
                    };

                    let reasm_us = now_monotonic_us();
                    // Echo dedicated send-time probe when present so encode/queue jitter never
                    // pollutes ABR RTT estimates (falling back to `capture_ts_us` for legacy hosts).
                    last_probe_ts_us = if encoded.send_ts_us > 0 {
                        encoded.send_ts_us
                    } else {
                        encoded.capture_ts_us
                    };
                    last_probe_rx_us = reasm_us;
                    host.on_frame_meta(
                        encoded.frame_id,
                        encoded.capture_seq,
                        encoded.source_pts_us,
                        encoded.last_injected_input_seq,
                    );

                    let dims = (encoded.width.max(16), encoded.height.max(16));
                    if decoder.is_none() || decoder_dims != Some(dims) {
                        let cb = Arc::clone(&dec_notify);
                        match decoder_factory.create(
                            dims.0,
                            dims.1,
                            PixelFormat::Nv12,
                            ColorMatrix::Bt709Full,
                            Some(Arc::new(move || cb.notify_one())),
                        ) {
                            Ok(d) => {
                                decoder = Some(d);
                                decoder_dims = Some(dims);
                                decoder_error = None;
                            }
                            Err(e) => {
                                let msg = format!(
                                    "Video decoder init failed ({}x{}): {e}",
                                    dims.0, dims.1
                                );
                                decoder = None;
                                decoder_dims = None;
                                decoder_error = Some(msg.clone());
                                reassembler.mark_decode_error();
                                host.on_drop_event(
                                    "viewer_decode_err",
                                    encoded.capture_seq,
                                    Some(encoded.frame_id),
                                    &msg,
                                );
                                telemetry.record_drop(
                                    Some(&mut viewer_flight_prod),
                                    telemetry::TraceRole::Viewer,
                                    "viewer_decode_err",
                                    encoded.capture_seq,
                                    Some(encoded.frame_id),
                                    &msg,
                                );
                            }
                        }
                    }

                    if let Some(ref mut dec) = decoder {
                        let dec_submit_us = now_monotonic_us();
                        if pending_meta.len() >= 128 {
                            let min_keep = encoded.frame_id.saturating_sub(64);
                            pending_meta.retain(|&fid, _| fid >= min_keep);
                        }
                        pending_meta.insert(
                            encoded.frame_id,
                            PendingViewerFrameMeta {
                                last_injected_input_seq: encoded.last_injected_input_seq,
                                host_capture_ts_us: if encoded.source_pts_us > 0 {
                                    encoded.source_pts_us
                                } else {
                                    encoded.capture_ts_us
                                },
                                first_slice_rx_us: encoded.first_slice_rx_us,
                                dec_submit_us,
                                fec_recovered: encoded.fec_recovered,
                                present_call_us: 0,
                            },
                        );
                        match dec.submit(&encoded, reasm_us) {
                            Ok(()) => {
                                if drain_decoder_outputs(
                                    dec.as_mut(),
                                    host.as_ref(),
                                    telemetry.as_ref(),
                                    &mut viewer_flight_prod,
                                    &mut anomaly_detector,
                                    &mut pending_meta,
                                    &ctrl_for_ack,
                                    &mut reassembler,
                                    &mut last_decoded_frame,
                                    &mut last_presented_frame,
                                    &mut frames_rendered,
                                    &mut win_frames,
                                    &mut last_dec_ms,
                                    &mut last_gpu_ms,
                                    &mut last_zero_copy,
                                    &mut last_nv12_renderer,
                                    &mut last_dims,
                                    &mut prev_viewer_present_us,
                                    &mut prev_host_capture_us,
                                ) {
                                    let _ = maybe_send_vack(
                                        &ctrl_for_ack,
                                        &reassembler,
                                        &mut manual_keyframe_req,
                                        &mut ack_seq,
                                        &mut last_vack_sent_us,
                                        last_decoded_frame,
                                        last_presented_frame,
                                        last_probe_ts_us,
                                        last_probe_rx_us,
                                        win_bytes,
                                        last_hud,
                                        PROMPT_VACK_MIN_INTERVAL_US,
                                    );
                                }
                            }
                            Err(e) => {
                                let msg = e.to_string();
                                reassembler.mark_decode_error();
                                pending_meta.remove(&encoded.frame_id);
                                host.on_drop_event(
                                    "viewer_decode_err",
                                    encoded.capture_seq,
                                    Some(encoded.frame_id),
                                    &msg,
                                );
                                telemetry.record_drop(
                                    Some(&mut viewer_flight_prod),
                                    telemetry::TraceRole::Viewer,
                                    "viewer_decode_err",
                                    encoded.capture_seq,
                                    Some(encoded.frame_id),
                                    &msg,
                                );
                            }
                        }
                    }
                }
            }
        }

        send_redundant_release_all(&ctrl_for_input);
        ctrl_task.abort();
        host.on_peer_disconnected(disconnect_label_addr);
    }
}

/// Live host streamer: runs QUIC I/O, VACK ABR feedback, host-side `InputEvent` injection, and
/// 120 Hz real cursor sampling asynchronously while offloading blocking capture & hardware HEVC
/// encode to a dedicated OS thread feeding a bounded channel (`cap = 2`).
#[allow(clippy::too_many_arguments)]
async fn run_host_streamer(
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

    let abr = Arc::new(std::sync::Mutex::new(LiveVideoAbr::new(
        1, 20_000, 750, 35_000,
    )));
    let manual_kf_flag = Arc::new(AtomicBool::new(false));
    let last_injected_input_seq = Arc::new(AtomicU64::new(0));
    let peer_supports_ext_meta = Arc::new(AtomicBool::new(false));

    let kf_flag_fwd = Arc::clone(&manual_kf_flag);
    let kf_task = tokio::spawn(async move {
        while host_kf_rx.recv().await.is_some() {
            kf_flag_fwd.store(true, Ordering::SeqCst);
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
    let enc_kf = Arc::clone(&manual_kf_flag);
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
                enc_kf,
                enc_input_seq,
                enc_stop,
                enc_global_stop,
                enc_host,
                enc_tele,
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
                let abr_kbps = if let Ok(mut a) = abr.lock() {
                    a.note_frame_sent(send_us);
                    if ef.is_keyframe {
                        a.note_keyframe_sent(send_us, ef.frame_id);
                    }
                    a.current_kbps()
                } else {
                    0
                };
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
                        manual_kf_flag.store(true, Ordering::SeqCst);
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

#[allow(clippy::too_many_arguments)]
fn run_blocking_host_encoder(
    target_ctrl: SocketAddr,
    source: HostSourceMode,
    frame_tx: tokio::sync::mpsc::Sender<(EncodedFrame, usize, u64)>,
    abr: Arc<std::sync::Mutex<LiveVideoAbr>>,
    manual_kf_flag: Arc<AtomicBool>,
    last_injected_input_seq: Arc<AtomicU64>,
    host_stop: Arc<AtomicBool>,
    global_stop: Arc<AtomicBool>,
    host: Arc<dyn ScreenShareHost>,
    telemetry: Arc<TelemetryHub>,
) {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let mut enc_flight_prod = telemetry.create_producer();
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
            && frame_tx.blocking_send((warm, 8, now_monotonic_us())).is_err()
        {
            return;
        }

        let mut frame_id: u32 = 1;
        let mut synth_capture_seq: u64 = 0;
        let mut prev_overwritten: u64 = 0;
        let frame_period = Duration::from_micros(16_667);

        while !host_stop.load(Ordering::Relaxed) && !global_stop.load(Ordering::Relaxed) {
            let loop_start = Instant::now();
            let manual_kf = manual_kf_flag.swap(false, Ordering::SeqCst);
            let captured_frame = if let Some(ref cap) = capturer {
                let frame = cap.recv_timeout(Duration::from_millis(20));
                let now_overwritten = cap.frames_overwritten();
                if now_overwritten > prev_overwritten {
                    let delta = now_overwritten - prev_overwritten;
                    prev_overwritten = now_overwritten;
                    let base_seq = frame.as_ref().map_or(0, |f| f.capture_seq);
                    for i in 0..delta {
                        let dropped_seq = base_seq.saturating_sub(delta - i);
                        host.on_drop_event(
                            "host_capture_overwritten",
                            dropped_seq,
                            None,
                            "ScreenCaptureKit latest-wins slot overwritten before encode",
                        );
                        telemetry.record_drop(
                            Some(&mut enc_flight_prod),
                            telemetry::TraceRole::Host,
                            "host_capture_overwritten",
                            dropped_seq,
                            None,
                            "ScreenCaptureKit latest-wins slot overwritten before encode",
                        );
                    }
                }
                frame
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
            let input_seq = last_injected_input_seq.load(Ordering::Acquire);

            let enc_start_us = now_monotonic_us();
            let encode_attempt: Option<(u64, Result<EncodedFrame, MediaError>)> =
                if let Some(captured) = captured_frame {
                    let cap_seq = captured.capture_seq;
                    Some((
                        cap_seq,
                        encoder.encode_pixel_buffer_with_meta(
                            &captured.pixel_buffer,
                            frame_id,
                            cap_seq,
                            captured.capture_ts_us,
                            captured.source_pts_us,
                            input_seq,
                            force_kf,
                        ),
                    ))
                } else if capturer.is_some() {
                    if force_kf
                        && let Some(ref cap) = capturer
                        && let Some(last_pb) = cap.last_complete_frame()
                    {
                        Some((
                            0,
                            encoder.encode_pixel_buffer_with_meta(
                                &last_pb, frame_id, 0, now_us, now_us, input_seq, true,
                            ),
                        ))
                    } else {
                        None
                    }
                } else {
                    synth_capture_seq = synth_capture_seq.wrapping_add(1);
                    let cap_ts = now_monotonic_us();
                    let (yuv, _) =
                        generate_test_card_with_format(width, height, frame_id, PixelFormat::Nv12);
                    match MacPixelBuffer::new_with_format(
                        width,
                        height,
                        PixelFormat::Nv12,
                        ColorMatrix::Bt709Full,
                    ) {
                        Ok(mut pb) => match pb.copy_from_nv12(yuv.planes()) {
                            Ok(()) => Some((
                                synth_capture_seq,
                                encoder.encode_pixel_buffer_with_meta(
                                    &pb,
                                    frame_id,
                                    synth_capture_seq,
                                    cap_ts,
                                    cap_ts,
                                    input_seq,
                                    force_kf,
                                ),
                            )),
                            Err(e) => Some((synth_capture_seq, Err(e))),
                        },
                        Err(e) => Some((synth_capture_seq, Err(e))),
                    }
                };

            if let Some((cap_seq, res)) = encode_attempt {
                match res {
                    Ok(ef) => {
                        if frame_tx.blocking_send((ef, fec_group, enc_start_us)).is_err() {
                            break;
                        }
                        frame_id = frame_id.wrapping_add(1).max(1);
                    }
                    Err(MediaError::FrameDropped(detail)) => {
                        host.on_drop_event(
                            "host_enc_dropped_flag",
                            cap_seq,
                            Some(frame_id),
                            &detail,
                        );
                        telemetry.record_drop(
                            Some(&mut enc_flight_prod),
                            telemetry::TraceRole::Host,
                            "host_enc_dropped_flag",
                            cap_seq,
                            Some(frame_id),
                            &detail,
                        );
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        host.on_drop_event("host_enc_err", cap_seq, Some(frame_id), &msg);
                        telemetry.record_drop(
                            Some(&mut enc_flight_prod),
                            telemetry::TraceRole::Host,
                            "host_enc_err",
                            cap_seq,
                            Some(frame_id),
                            &msg,
                        );
                    }
                }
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
        if is_pipewire {
            // Sample `last_injected_input_seq` at PipeWire buffer ingress (before encode).
            encoder.set_input_seq_source(Arc::clone(&last_injected_input_seq));
        }
        if let Ok(Some(warm)) = encoder.prewarm()
            && frame_tx.blocking_send((warm, 8, now_monotonic_us())).is_err()
        {
            return;
        }

        let mut frame_id: u32 = 1;
        let mut synth_capture_seq: u64 = 0;
        let mut prev_pw_capture_seq: u64 = 0;
        let frame_period = Duration::from_micros(16_667);

        while !host_stop.load(Ordering::Relaxed) && !global_stop.load(Ordering::Relaxed) {
            let loop_start = Instant::now();
            let manual_kf = manual_kf_flag.swap(false, Ordering::SeqCst);
            let input_seq = last_injected_input_seq.load(Ordering::Acquire);
            let encode_attempt: Option<Result<EncodedFrame, MediaError>> = if is_pipewire {
                if manual_kf {
                    let _ = encoder.force_keyframe();
                }
                encoder.recv_timeout(Duration::from_millis(20))
            } else {
                if frame_id == 1 || manual_kf {
                    let _ = encoder.force_keyframe();
                }
                synth_capture_seq = synth_capture_seq.wrapping_add(1);
                let cap_ts = now_monotonic_us();
                let (yuv, _) =
                    generate_test_card_with_format(width, height, frame_id, PixelFormat::Nv12);
                Some(encoder.encode_nv12_with_meta(
                    yuv.planes(),
                    frame_id,
                    synth_capture_seq,
                    cap_ts,
                    cap_ts,
                    input_seq,
                ))
            };
            let now_us = now_monotonic_us();
            let is_idle = is_pipewire && encode_attempt.is_none();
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

            let enc_start_us = now_monotonic_us();
            if let Some(res) = encode_attempt {
                match res {
                    Ok(ef) => {
                        if is_pipewire {
                            if prev_pw_capture_seq > 0
                                && ef.capture_seq > prev_pw_capture_seq.saturating_add(1)
                            {
                                for dropped_seq in (prev_pw_capture_seq + 1)..ef.capture_seq {
                                    host.on_drop_event(
                                        "host_enc_queue_shed",
                                        dropped_seq,
                                        None,
                                        "PipeWire frame shed inside GStreamer appsink/encoder queue",
                                    );
                                    telemetry.record_drop(
                                        Some(&mut enc_flight_prod),
                                        telemetry::TraceRole::Host,
                                        "host_enc_queue_shed",
                                        dropped_seq,
                                        None,
                                        "PipeWire frame shed inside GStreamer appsink/encoder queue",
                                    );
                                }
                            }
                            if ef.capture_seq > 0 {
                                prev_pw_capture_seq = ef.capture_seq;
                            }
                        }
                        let frame_enc_start = if is_pipewire {
                            ef.capture_ts_us
                        } else {
                            enc_start_us
                        };
                        if frame_tx.blocking_send((ef, fec_group, frame_enc_start)).is_err() {
                            break;
                        }
                        frame_id = frame_id.wrapping_add(1).max(1);
                    }
                    Err(MediaError::FrameDropped(detail)) => {
                        host.on_drop_event(
                            "host_enc_dropped_flag",
                            prev_pw_capture_seq,
                            Some(frame_id),
                            &detail,
                        );
                        telemetry.record_drop(
                            Some(&mut enc_flight_prod),
                            telemetry::TraceRole::Host,
                            "host_enc_dropped_flag",
                            prev_pw_capture_seq,
                            Some(frame_id),
                            &detail,
                        );
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        host.on_drop_event(
                            "host_enc_err",
                            prev_pw_capture_seq,
                            Some(frame_id),
                            &msg,
                        );
                        telemetry.record_drop(
                            Some(&mut enc_flight_prod),
                            telemetry::TraceRole::Host,
                            "host_enc_err",
                            prev_pw_capture_seq,
                            Some(frame_id),
                            &msg,
                        );
                    }
                }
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
        let _ = (
            frame_tx,
            abr,
            manual_kf_flag,
            last_injected_input_seq,
            host_stop,
            global_stop,
            telemetry,
        );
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
    use std::sync::Mutex;

    use plugged_in_media::NullDecoderFactory;

    use super::*;

    struct TestSink {
        frames: AtomicU64,
        surface_frames: AtomicU64,
        injected: AtomicU64,
        connected: AtomicBool,
        last_echoed_input_seq: AtomicU64,
        last_capture_seq: AtomicU64,
        presented_callbacks: AtomicU64,
        cursor_updates: AtomicU64,
        transport_events: Mutex<Vec<(SessionTransportKind, String)>>,
    }

    impl TestSink {
        fn new() -> Self {
            Self {
                frames: AtomicU64::new(0),
                surface_frames: AtomicU64::new(0),
                injected: AtomicU64::new(0),
                connected: AtomicBool::new(false),
                last_echoed_input_seq: AtomicU64::new(0),
                last_capture_seq: AtomicU64::new(0),
                presented_callbacks: AtomicU64::new(0),
                cursor_updates: AtomicU64::new(0),
                transport_events: Mutex::new(Vec::new()),
            }
        }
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

        fn on_surface_rendered(
            &self,
            _frame_id: u32,
            _width: u32,
            _height: u32,
            _decode_done_us: u64,
        ) {
            self.surface_frames.fetch_add(1, Ordering::SeqCst);
        }

        fn on_frame_meta(
            &self,
            _frame_id: u32,
            capture_seq: u64,
            _source_pts_us: u64,
            last_injected_input_seq: u64,
        ) {
            if capture_seq > 0 {
                self.last_capture_seq.store(capture_seq, Ordering::SeqCst);
            }
            if last_injected_input_seq > 0 {
                self.last_echoed_input_seq
                    .store(last_injected_input_seq, Ordering::SeqCst);
            }
        }

        fn on_frame_presented(&self, _frame_id: u32, _present_ts_us: u64) {
            self.presented_callbacks.fetch_add(1, Ordering::SeqCst);
        }

        fn on_cursor(&self, _cursor: CursorUpdate) {
            self.cursor_updates.fetch_add(1, Ordering::SeqCst);
        }

        fn on_transport_discovered(&self, kind: SessionTransportKind, label: String) {
            if let Ok(mut g) = self.transport_events.lock() {
                g.push((kind, label));
            }
        }

        fn on_peer_connected(&self, _peer_addr: SocketAddr) {
            self.connected.store(true, Ordering::SeqCst);
        }

        fn on_host_injected_count(&self, count: u64) {
            self.injected.store(count, Ordering::SeqCst);
        }
    }

    fn alloc_loopback_port_pair() -> Option<SocketAddr> {
        for _ in 0..16 {
            let probe = std::net::UdpSocket::bind("127.0.0.1:0").ok()?;
            let base_port = probe.local_addr().ok()?.port();
            if base_port >= u16::MAX - 2 {
                continue;
            }
            let next_addr: SocketAddr = format!("127.0.0.1:{}", base_port + 1).parse().ok()?;
            if std::net::UdpSocket::bind(next_addr).is_ok() {
                drop(probe);
                return format!("127.0.0.1:{base_port}").parse().ok();
            }
        }
        None
    }

    #[test]
    fn screen_share_session_synthetic_loopback_delivers_frames_and_input() {
        let Some(listen_addr) = alloc_loopback_port_pair() else {
            return;
        };

        let sink = Arc::new(TestSink::new());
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
                    77,
                    now_monotonic_us(),
                    InputKind::MouseAbs,
                    0,
                    32768,
                    32768,
                )));
                handle.frame_presented(1, now_monotonic_us());
                sent_input = true;
            }
            if sink.frames.load(Ordering::SeqCst) >= 3
                && sink.injected.load(Ordering::SeqCst) >= 1
                && sink.last_echoed_input_seq.load(Ordering::SeqCst) == 77
                && sink.presented_callbacks.load(Ordering::SeqCst) >= 1
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        let got_frames = sink.frames.load(Ordering::SeqCst);
        let got_injected = sink.injected.load(Ordering::SeqCst);
        let got_echoed = sink.last_echoed_input_seq.load(Ordering::SeqCst);
        let got_cap_seq = sink.last_capture_seq.load(Ordering::SeqCst);
        let got_presented = sink.presented_callbacks.load(Ordering::SeqCst);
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
        assert_eq!(
            got_echoed, 77,
            "expected host to echo last_injected_input_seq=77 over wire, got {got_echoed}"
        );
        assert!(
            got_cap_seq >= 1,
            "expected non-zero capture_seq over wire, got {got_cap_seq}"
        );
        assert!(
            got_presented >= 1,
            "expected FramePresented callback to fire, got {got_presented}"
        );
    }

    #[test]
    fn viewer_dials_host_with_null_decoder_factory_works_over_loopback() {
        let Some(host_listen_addr) = alloc_loopback_port_pair() else {
            return;
        };
        let Some(dummy_viewer_listen) = alloc_loopback_port_pair() else {
            return;
        };

        let host_sink = Arc::new(TestSink::new());
        let mut host_cfg = SessionConfig::new(dummy_viewer_listen)
            .with_host_listen_addr(host_listen_addr)
            .with_peer_directory(Arc::new(StaticPeerDirectory::default()));
        host_cfg.initial_host_source = HostSourceMode::Synthetic;
        host_cfg.use_noop_injector = true;

        let viewer_sink = Arc::new(TestSink::new());
        let mut viewer_cfg = SessionConfig::new(dummy_viewer_listen)
            .with_viewer_dial_target(host_listen_addr)
            .with_decoder_factory(Arc::new(NullDecoderFactory))
            .with_peer_directory(Arc::new(StaticPeerDirectory::default()));
        viewer_cfg.use_noop_injector = true;

        let host_handle =
            ScreenShareHandle::spawn(host_cfg, Arc::clone(&host_sink) as Arc<dyn ScreenShareHost>);
        std::thread::sleep(Duration::from_millis(120));
        let viewer_handle = ScreenShareHandle::spawn(
            viewer_cfg,
            Arc::clone(&viewer_sink) as Arc<dyn ScreenShareHost>,
        );

        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            if viewer_sink.surface_frames.load(Ordering::SeqCst) >= 3 {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        let surface_frames = viewer_sink.surface_frames.load(Ordering::SeqCst);
        viewer_handle.shutdown();
        host_handle.shutdown();

        assert!(
            surface_frames >= 3,
            "expected >= 3 NullVideoDecoder RenderedToSurface frames in viewer-dials-host mode, got {surface_frames}"
        );
    }

    #[tokio::test]
    async fn peer_directory_matches_exact_connected_ip_not_first_peer() {
        let dir = StaticPeerDirectory::new(vec![
            PeerDirectoryEntry {
                host_name: "alpha-phone".into(),
                ips: vec!["100.64.0.10".parse().expect("ip")],
                transport_kind: SessionTransportKind::DerpRelay,
                relay: Some("fra".into()),
                hybrid_pq: false,
            },
            PeerDirectoryEntry {
                host_name: "maybe".into(),
                ips: vec!["100.64.0.20".parse().expect("ip")],
                transport_kind: SessionTransportKind::TailscaleDirect,
                relay: None,
                hybrid_pq: true,
            },
        ]);

        let (kind_maybe, label_maybe) =
            resolve_peer_transport(&dir, Some("100.64.0.20".parse().expect("ip"))).await;
        assert_eq!(kind_maybe, SessionTransportKind::TailscaleDirect);
        assert!(label_maybe.contains("maybe"), "label was: {label_maybe}");

        let (kind_phone, label_phone) =
            resolve_peer_transport(&dir, Some("100.64.0.10".parse().expect("ip"))).await;
        assert_eq!(kind_phone, SessionTransportKind::DerpRelay);
        assert!(
            label_phone.contains("alpha-phone") && label_phone.contains("fra"),
            "label was: {label_phone}"
        );

        let (kind_lan, label_lan) =
            resolve_peer_transport(&dir, Some("192.168.0.50".parse().expect("ip"))).await;
        assert_eq!(kind_lan, SessionTransportKind::DirectLan);
        assert!(label_lan.contains("192.168.0.50"), "label was: {label_lan}");

        // Unknown Tailscale IP still classifies as Tailscale via PathKind::classify_ip!
        let (kind_unknown_ts, _) =
            resolve_peer_transport(&dir, Some("100.120.5.29".parse().expect("ip"))).await;
        assert_eq!(kind_unknown_ts, SessionTransportKind::TailscaleDirect);
    }

    #[tokio::test]
    async fn picr_cursor_datagrams_over_ctrl_deliver_immediately_without_50ms_throttling() {
        let Some(listen_addr) = alloc_loopback_port_pair() else {
            return;
        };
        let media_addr = SocketAddr::new(listen_addr.ip(), listen_addr.port() + 1);

        let sink = Arc::new(TestSink::new());
        let mut cfg = SessionConfig::new(listen_addr)
            .with_decoder_factory(Arc::new(NullDecoderFactory))
            .with_peer_directory(Arc::new(StaticPeerDirectory::default()));
        cfg.use_noop_injector = true;

        let handle = ScreenShareHandle::spawn(cfg, Arc::clone(&sink) as Arc<dyn ScreenShareHost>);
        tokio::time::sleep(Duration::from_millis(120)).await;

        let client_ctrl = QuicPeer::bind("127.0.0.1:0".parse().expect("addr"), PathKind::DirectLan)
            .expect("bind ctrl");
        let client_media =
            QuicPeer::bind("127.0.0.1:0".parse().expect("addr"), PathKind::DirectLan)
                .expect("bind media");
        let ctrl_sess = client_ctrl
            .connect_with_role(listen_addr, PathKind::DirectLan, SessionRole::Input)
            .await
            .expect("connect ctrl");
        let _media_sess = client_media
            .connect_with_role(media_addr, PathKind::DirectLan, SessionRole::Media)
            .await
            .expect("connect media");

        // Wait until viewer accepts both connections.
        let wait_conn = Instant::now() + Duration::from_secs(2);
        while !sink.connected.load(Ordering::SeqCst) && Instant::now() < wait_conn {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(sink.connected.load(Ordering::SeqCst));

        // Send 5 distinct PICR updates over ctrl_session within ~10ms.
        // If throttled by the 50ms ack_tick, they would coalesce to <= 1 update; with immediate
        // delivery, all 5 must arrive promptly.
        let t0 = Instant::now();
        for seq in 1..=5u32 {
            let pkt = CursorDatagram::from_norm(
                1,
                1,
                seq,
                1,
                true,
                seq as f32 * 0.1,
                seq as f32 * 0.1,
            )
            .encode();
            ctrl_sess
                .send_raw_datagram(Bytes::copy_from_slice(&pkt))
                .expect("send PICR on ctrl");
            tokio::time::sleep(Duration::from_millis(2)).await;
        }

        let deadline = Instant::now() + Duration::from_millis(500);
        while sink.cursor_updates.load(Ordering::SeqCst) < 5 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let elapsed = t0.elapsed();
        let got = sink.cursor_updates.load(Ordering::SeqCst);

        ctrl_sess.close();
        client_ctrl.close();
        client_media.close();
        handle.shutdown();

        assert_eq!(got, 5, "all 5 PICR cursor updates must be delivered uncoalesced");
        assert!(
            elapsed < Duration::from_millis(150),
            "expected immediate PICR delivery without 50ms tick coalescing, took {elapsed:?}"
        );
    }
}
