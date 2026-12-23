//! Public session configuration, status, command, host-callback, and handle types.

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use plugged_in_media::{CursorDatagram, DecoderFactory, ReceiverVideoCapability, VideoModeRequest};
use plugged_in_platform::{HostCursorSampler, NetworkCoordinator, PowerCoordinator};
use plugged_in_protocol::{CURSOR_SCALE_1X_Q8, CursorOwner, CursorShape, InputEvent, scale_to_q8};
use plugged_in_transport::NodeId;

use crate::VideoFrame;
use crate::directory::PeerDirectory;
use crate::recovery::FirstPictureRecoveryConfig;
use crate::runtime::run_session;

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
    Reconnecting,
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

/// Hardware cursor update (`PICR`): position, shape, hotspot, visibility, backing scale, and
/// the single cursor owner.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CursorUpdate {
    pub visible: bool,
    pub norm_x: f32,
    pub norm_y: f32,
    pub shape_id: u32,
    pub seq: u32,
    /// Canonical clean-room cursor shape (`Arrow`, `IBeam`, `PointingHand`, ..., `Custom`).
    pub shape: CursorShape,
    /// Cursor hotspot X in logical points.
    pub hotspot_x: f32,
    /// Cursor hotspot Y in logical points.
    pub hotspot_y: f32,
    /// Display backing scale in Q8.8 fixed point (`256` = 1.0x, `512` = 2.0x Retina).
    pub scale_factor_q8: u16,
    /// Display backing scale factor (`1.0` non-Retina, `2.0` Retina, `1.5` fractional HiDPI).
    pub scale: f32,
    /// Single cursor owner (`PicrOverlay` vs `EmbeddedInVideo`).
    pub owner: CursorOwner,
}

impl Default for CursorUpdate {
    fn default() -> Self {
        Self {
            visible: false,
            norm_x: 0.0,
            norm_y: 0.0,
            shape_id: CursorShape::Arrow.as_shape_id(),
            seq: 0,
            shape: CursorShape::Arrow,
            hotspot_x: 0.0,
            hotspot_y: 0.0,
            scale_factor_q8: CURSOR_SCALE_1X_Q8,
            scale: 1.0,
            owner: CursorOwner::PicrOverlay,
        }
    }
}

impl CursorUpdate {
    /// Converts a decoded `PICR` datagram. Enforces the single-owner rule: the overlay is
    /// visible only when the `PICR` overlay owns the cursor.
    #[must_use]
    pub fn from_datagram(pkt: CursorDatagram) -> Self {
        Self {
            visible: pkt.visible && pkt.owner.picr_renders_overlay(),
            norm_x: pkt.norm_x(),
            norm_y: pkt.norm_y(),
            shape_id: pkt.shape_id,
            seq: pkt.seq,
            shape: pkt.shape,
            hotspot_x: pkt.hotspot_x(),
            hotspot_y: pkt.hotspot_y(),
            scale_factor_q8: pkt.scale_factor_q8,
            scale: pkt.scale_factor(),
            owner: pkt.owner,
        }
    }

    /// `PICR`-overlay cursor update. `shape_id` is the shape's canonical id; non-finite or
    /// non-positive `scale` falls back to `1.0x`.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        visible: bool,
        norm_x: f32,
        norm_y: f32,
        shape: CursorShape,
        hotspot_x: f32,
        hotspot_y: f32,
        scale: f32,
        seq: u32,
    ) -> Self {
        let scale_factor_q8 = scale_to_q8(scale);
        let scale = if scale.is_finite() && scale > 0.0 {
            scale
        } else {
            1.0
        };
        Self {
            visible,
            norm_x,
            norm_y,
            shape_id: shape.as_shape_id(),
            seq,
            shape,
            hotspot_x,
            hotspot_y,
            scale_factor_q8,
            scale,
            owner: CursorOwner::PicrOverlay,
        }
    }

    /// The host composites the cursor into video: the viewer must draw no overlay cursor.
    #[must_use]
    pub fn embedded_in_video(seq: u32) -> Self {
        Self {
            visible: false,
            norm_x: 0.0,
            norm_y: 0.0,
            shape_id: 0,
            seq,
            shape: CursorShape::Hidden,
            hotspot_x: 0.0,
            hotspot_y: 0.0,
            scale_factor_q8: CURSOR_SCALE_1X_Q8,
            scale: 1.0,
            owner: CursorOwner::EmbeddedInVideo,
        }
    }

    /// Hotspot in physical (backing) pixels.
    #[must_use]
    pub fn hotspot_physical_px(&self) -> (f32, f32) {
        (self.hotspot_x * self.scale, self.hotspot_y * self.scale)
    }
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
    /// Optional custom [`DecoderFactory`] (defaults to [`NativeDecoderFactory`](plugged_in_media::NativeDecoderFactory)).
    pub decoder_factory: Option<Arc<dyn DecoderFactory>>,
    /// Optional custom [`PeerDirectory`] (defaults to [`TailscalePeerDirectory`](crate::TailscalePeerDirectory)).
    pub peer_directory: Option<Arc<dyn PeerDirectory>>,
    /// Optional viewer-dials-host target address (for mobile/CGNAT viewers dialing a listening
    /// desktop host). When `Some(addr)`, the receiver dials the `addr` control leg instead of
    /// listening on `listen_addr`, then dials the media leg announced by the host over the
    /// control leg (`MAGIC_MEDI`) and proves a single-use `MAGIC_BIND` token on it.
    pub viewer_dial_target: Option<SocketAddr>,
    /// Optional host-listens-for-viewer bind address (paired with `viewer_dial_target`).
    /// When `Some(addr)` (and `initial_host_target` is `None`), the host streamer listens on
    /// `addr` for the control leg and on [`Self::host_listen_media_addr`] (default: same IP,
    /// OS-assigned ephemeral port) for the media leg.
    pub host_listen_addr: Option<SocketAddr>,
    /// Optional explicit viewer media-leg listen address (default: `listen_addr.ip()` with an
    /// OS-assigned ephemeral port, announced to the dialer via `MAGIC_MEDI`).
    pub media_listen_addr: Option<SocketAddr>,
    /// Optional explicit host media-leg address dialed when `viewer_dial_target` is set
    /// (default: control target IP + the port announced via `MAGIC_MEDI`).
    pub viewer_dial_media_target: Option<SocketAddr>,
    /// Optional explicit host media-leg listen address used with `host_listen_addr`
    /// (default: `host_listen_addr.ip()` with an OS-assigned ephemeral port).
    pub host_listen_media_addr: Option<SocketAddr>,
    /// Optional explicit viewer media-leg address dialed by the initial host streamer when
    /// `initial_host_target` is set (default: target IP + the port announced via `MAGIC_MEDI`).
    pub initial_host_media_target: Option<SocketAddr>,
    /// Required mutual-mTLS client [`NodeId`] pin when `host_listen_addr` is enabled with native
    /// OS input injection. If `None`, the host listener refuses to open the native OS
    /// `InputInjector` (falling back to `NoopInjector`) so an unauthenticated peer can never
    /// inject OS input.
    pub host_listener_expected_client: Option<NodeId>,
    /// Optional streaming JSONL telemetry trace output path (`schema_version: 1`).
    /// The always-on ~1 MiB zero-alloc `rtrb` flight recorder runs regardless of this field.
    pub trace_out_path: Option<PathBuf>,
    /// Optional requested capture/encode mode clamped through ITU-T H.265/H.264 level limits
    /// and [`Self::receiver_video_capability`] before encoder/capture startup.
    pub requested_video_mode: Option<VideoModeRequest>,
    /// Optional advertised receiver video capability ceiling (defaults to H.265 Level 5.2 4K120).
    pub receiver_video_capability: Option<ReceiverVideoCapability>,
    /// Bounded first-visible-picture retry deadline configuration for static-screen joins and
    /// initial IDR/ACK loss recovery.
    pub first_picture_recovery: FirstPictureRecoveryConfig,
    /// Optional power source: `SystemDidWake` triggers a ~75 ms debounced port-preserving
    /// `rebind_and_flush()` of the viewer and host endpoints (`W3-03`).
    pub power: Option<Arc<PowerCoordinator>>,
    /// Optional network-change source driving the same debounced rebind (plus an ABR
    /// `min_rtt` re-anchor on the host).
    pub network: Option<Arc<NetworkCoordinator>>,
    /// Requested cursor owner (default [`CursorOwner::PicrOverlay`]). Falls back to
    /// [`CursorOwner::EmbeddedInVideo`] when the host cursor sampler cannot produce `PICR`.
    pub cursor_owner: Option<CursorOwner>,
    /// Optional host cursor sampler (defaults to
    /// [`native_cursor_sampler`](plugged_in_platform::native_cursor_sampler)).
    pub cursor_sampler: Option<Arc<dyn HostCursorSampler>>,
}

impl fmt::Debug for SessionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionConfig")
            .field("listen_addr", &self.listen_addr)
            .field("initial_host_target", &self.initial_host_target)
            .field("initial_host_source", &self.initial_host_source)
            .field("use_noop_injector", &self.use_noop_injector)
            .field(
                "has_custom_decoder_factory",
                &self.decoder_factory.is_some(),
            )
            .field("has_custom_peer_directory", &self.peer_directory.is_some())
            .field("viewer_dial_target", &self.viewer_dial_target)
            .field("host_listen_addr", &self.host_listen_addr)
            .field("media_listen_addr", &self.media_listen_addr)
            .field("viewer_dial_media_target", &self.viewer_dial_media_target)
            .field("host_listen_media_addr", &self.host_listen_media_addr)
            .field("initial_host_media_target", &self.initial_host_media_target)
            .field(
                "host_listener_expected_client",
                &self.host_listener_expected_client,
            )
            .field("trace_out_path", &self.trace_out_path)
            .field("requested_video_mode", &self.requested_video_mode)
            .field("receiver_video_capability", &self.receiver_video_capability)
            .field("first_picture_recovery", &self.first_picture_recovery)
            .field("has_power", &self.power.is_some())
            .field("has_network", &self.network.is_some())
            .field("cursor_owner", &self.cursor_owner)
            .field("has_cursor_sampler", &self.cursor_sampler.is_some())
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
            media_listen_addr: None,
            viewer_dial_media_target: None,
            host_listen_media_addr: None,
            initial_host_media_target: None,
            host_listener_expected_client: None,
            trace_out_path: None,
            requested_video_mode: None,
            receiver_video_capability: None,
            first_picture_recovery: FirstPictureRecoveryConfig::default(),
            power: None,
            network: None,
            cursor_owner: None,
            cursor_sampler: None,
        }
    }

    /// Request a cursor owner (resolved against the sampler's `PICR` support at stream start).
    #[must_use]
    pub fn with_cursor_owner(mut self, owner: CursorOwner) -> Self {
        self.cursor_owner = Some(owner);
        self
    }

    /// Use a custom host cursor sampler instead of the native one.
    #[must_use]
    pub fn with_cursor_sampler(mut self, sampler: Arc<dyn HostCursorSampler>) -> Self {
        self.cursor_sampler = Some(sampler);
        self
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

    /// Explicit viewer media-leg listen address (instead of an ephemeral port on `listen_addr.ip()`).
    #[must_use]
    pub fn with_media_listen_addr(mut self, bind: SocketAddr) -> Self {
        self.media_listen_addr = Some(bind);
        self
    }

    /// Explicit host media-leg address dialed together with `viewer_dial_target`.
    #[must_use]
    pub fn with_viewer_dial_media_target(mut self, target: SocketAddr) -> Self {
        self.viewer_dial_media_target = Some(target);
        self
    }

    /// Explicit host media-leg listen address used together with `host_listen_addr`.
    #[must_use]
    pub fn with_host_listen_media_addr(mut self, bind: SocketAddr) -> Self {
        self.host_listen_media_addr = Some(bind);
        self
    }

    /// Explicit viewer media-leg address dialed by the initial host streamer.
    #[must_use]
    pub fn with_initial_host_media_target(mut self, target: SocketAddr) -> Self {
        self.initial_host_media_target = Some(target);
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

    #[must_use]
    pub fn with_requested_video_mode(mut self, mode: VideoModeRequest) -> Self {
        self.requested_video_mode = Some(mode);
        self
    }

    #[must_use]
    pub fn with_receiver_video_capability(mut self, cap: ReceiverVideoCapability) -> Self {
        self.receiver_video_capability = Some(cap);
        self
    }

    #[must_use]
    pub fn with_first_picture_recovery(mut self, recovery: FirstPictureRecoveryConfig) -> Self {
        self.first_picture_recovery = recovery;
        self
    }

    /// Rebind both legs (debounced ~75 ms) when `power` reports `SystemDidWake`.
    #[must_use]
    pub fn with_power(mut self, power: Arc<PowerCoordinator>) -> Self {
        self.power = Some(power);
        self
    }

    /// Rebind both legs (debounced ~75 ms) on network changes from `network`.
    #[must_use]
    pub fn with_network(mut self, network: Arc<NetworkCoordinator>) -> Self {
        self.network = Some(network);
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
    FramePresented { frame_id: u32, present_ts_us: u64 },
    /// Freeze and dump the always-on ~1 MiB `rtrb` flight-recorder ring to `path` as JSONL.
    DumpFlightRecorder { path: PathBuf, reason: String },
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

    fn on_recovery_state(&self, _status: crate::RecoveryStatus) {}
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
    /// The host just ignored this viewer's input, because another device is in control. Called
    /// about twice a second for as long as that goes on.
    fn on_input_ignored(&self) {}

    /// Asynchronous compositor/vsync presentation confirmation (`to_vsync` boundary).
    fn on_frame_presented(&self, _frame_id: u32, _present_ts_us: u64) {}

    /// Called when a [`VideoDecoder`](plugged_in_media::VideoDecoder) renders directly onto an opaque surface (or
    /// [`plugged_in_media::NullVideoDecoder`]) without returning a [`VideoFrame`].
    fn on_surface_rendered(&self, _frame_id: u32, _width: u32, _height: u32, _decode_done_us: u64) {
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

    /// Called when the host advertises explicit display/monitor geometry (`VGEO`).
    fn on_display_geometry(&self, _geom: plugged_in_protocol::DisplayGeometryData) {}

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
