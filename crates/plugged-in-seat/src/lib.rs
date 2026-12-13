//! Single-owner graphical seat controller and peer-UID-verified Unix socket server
//! (`#![forbid(unsafe_code)]`).
//!
//! Owns the [`SeatLease`], pending ephemeral sender offers (30 s TTL), mutually pinned
//! ephemeral QUIC listeners/senders, local LAN + Tailscale candidate gathering, and
//! graceful `Yield` handoff.
//!
//! Screen sharing speaks Seat Wire Protocol v2 (ADR-004): every session runs two separate
//! mutually-pinned QUIC legs (`VO` control/input + `VI` media) in BOTH dial directions
//! (`ViewerDialsHost` and `HostDialsViewer`), each proven with the single-use
//! `session_binding_token`. Screen offers/answers fail closed on `protocol_version != 2`, while
//! KVM (`SeatOffer` / `SeatAnswer`) accepts `1..=2` for rolling upgrades.

#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
mod sound;

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use plugged_in_core::{
    Engine, EngineCommand, EngineHost, EngineSnapshot, FocusOwner, ReceiverConfig, SenderConfig,
    opposite_edge,
};
use plugged_in_platform::{
    BufferProfile, InputInjector, ModifierPolicy, NetworkCoordinator, PhysicalWakePolicy,
    PowerCoordinator, PowerEvent, SeatAuthPolicy, SeatLease, SleepAck, TrafficClass,
    native_display_topology, probe_permissions, request_and_open_settings,
    resolve_auth_policy_for_allowlist, reveal_current_app_in_finder, verify_unix_peer_with_policy,
};
use plugged_in_protocol::{
    ActiveScreenSession, ActiveSeatSession, CandidateAddr, CandidateKind, Edge, FormFactor,
    PermissionKind, PermissionStatus, PinScheme, SEAT_KVM_MIN_PROTOCOL_VERSION,
    SEAT_PROTOCOL_VERSION, ScreenDialDirection, ScreenPermission, ScreenShareAnswer,
    ScreenShareOffer, SeatAnswer, SeatDescriptor, SeatOffer, SeatReadiness, SeatRequest,
    SeatResponse, SeatRole, ViewerSessionGrant, is_valid_session_binding_token,
};
use plugged_in_protocol::{
    CarrierTier, IrohSessionEndpoints, RelayDescriptor, RelayFallbackPolicy, SourceMode,
    SourceResolution, resolve_source_mode,
};
use plugged_in_session::iroh_wan::{
    IrohDualRig, IrohDualRigConfig, IrohEndpointId, IrohRelayAuthToken, IrohRelayConfig,
    MediaRelayPolicy,
};
use plugged_in_session::{
    BindLegRole, HostSourceMode, PinnedHostConfig, PinnedHostStats, PinnedViewerTransport,
    PrestartedMonitorCapture, SingleUseBindSlot, VtDataRateLimitsMode, accept_pinned_leg,
    dial_pinned_leg_with_scope_ids, generate_session_binding_token,
};
use plugged_in_session::{
    LegPair, RelayClampGovernor, SessionFlightRecorder, StressController, WaterfallSnapshot,
    accept_three_tier,
};
use plugged_in_transport::{
    NodeId, PathKind, PeerSession, QuicPeer, SessionRole, SocketAddressFamily, TransportSession,
    gather_candidates_for_peer, gather_local_candidates, is_link_local_socket_addr,
    normalize_wire_candidate_addr, preferred_wildcard_bind_ip,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::{Mutex as AsyncMutex, Semaphore, mpsc, watch};

const OFFER_TTL_SECS: u64 = 30;
const OFFER_CLOCK_SKEW_SECS: u64 = 300;
const PROBE_CACHE_TTL: Duration = Duration::from_secs(2);
const MAX_REQUEST_BYTES: usize = 256 * 1024;
const MAX_SEAT_LOGS: usize = 40;
const MAX_CONCURRENT_UNIX_CLIENTS: usize = 16;
/// Per-role cap on validated dial candidates (ADR-004 §5 `MAX_VALIDATED_CANDIDATES`).
const MAX_CANDIDATES: usize = 8;
const CLIENT_READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Bound on dialing/accepting + binding both legs (ADR-004 §2, matches
/// `plugged_in_session::PINNED_VIEWER_DIAL_DEADLINE`).
const COMMIT_DIAL_DEADLINE: Duration = Duration::from_secs(10);

/// Factory producing a fresh host-side [`InputInjector`] for each `Interactive` screen session
/// (e.g. a recording injector in tests, or an embedder-provided injector).
pub type InjectorFactory = Arc<dyn Fn() -> Box<dyn InputInjector> + Send + Sync>;

/// Hook that conditionally restores a session-applied display mode (production wires
/// `native_display_mode_manager().restore_if_unchanged()`; tests inject a recording hook).
///
/// Runs on a blocking thread after a pinned host streamer exits and on every
/// [`SeatService::shutdown_active`]. It must be idempotent (a second call finds no record).
pub type DisplayRestoreHook = Arc<dyn Fn() + Send + Sync>;

/// Runtime options for [`SeatService`] (production defaults enable real OS capture/injection).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeatOptions {
    pub inject_to_os: bool,
    pub capture_os: bool,
    /// Include `127.0.0.1:<port>` in advertised candidates (used only in loopback integration tests).
    pub loopback_only: bool,
    /// Restrict `seat.sock` callers to verified trusted local executables (`swd`, `Somewhere.app`,
    /// `Plugged-In.app`, `plugged-in-agent`) in addition to same-UID enforcement.
    ///
    /// Only consulted when [`auth_policy`](Self::auth_policy) is `None`: the policy is then
    /// derived once at [`SeatService::new`] via [`resolve_auth_policy_for_allowlist`].
    pub enforce_peer_allowlist: bool,
    /// Explicit `seat.sock` peer authorization policy. When set it is used verbatim (no
    /// environment reads); resolved once at startup and immutable for the service lifetime.
    pub auth_policy: Option<SeatAuthPolicy>,
    /// Tier 3 sovereign `iroh` WAN media (`LegPair::Iroh`) configuration.
    pub iroh_tier: IrohTierOptions,
    /// An interactive (seated) consent dialog may be shown for `virtual` / `auto` sources.
    /// When `false` (unattended), requests without a ready source fail fast with
    /// `needs_consent` instead of hanging on an invisible portal dialog.
    pub interactive_consent: bool,
    /// Host-side `diagnostics_stress` permission: accept authorized `STRS` stress directives
    /// from the viewer (`PLUGGED_IN_DIAGNOSTICS_STRESS=1`; default OFF).
    pub diagnostics_stress: bool,
}

impl Default for SeatOptions {
    fn default() -> Self {
        Self {
            inject_to_os: true,
            capture_os: true,
            loopback_only: false,
            enforce_peer_allowlist: false,
            auth_policy: None,
            iroh_tier: IrohTierOptions::default(),
            interactive_consent: false,
            diagnostics_stress: false,
        }
    }
}

/// Tier 3 sovereign `iroh` WAN options (`PLUGGED_IN_IROH_WAN`, `PLUGGED_IN_IROH_RELAY_URLS`,
/// `PLUGGED_IN_IROH_RELAY_TOKEN`, `PLUGGED_IN_RELAY_FALLBACK`).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct IrohTierOptions {
    /// Bind a sovereign `IrohDualRig` alongside the `quinn` listeners (`ViewerDialsHost`).
    pub enabled: bool,
    /// Operator `iroh-relay` URLs (validated fail-closed against public N0 domains).
    pub relay_urls: Vec<String>,
    /// Optional opaque relay admission token advertised to viewers.
    pub admission_token: Option<String>,
    /// Locked Decision 3 relayed-media policy (default `CappedRecovery`).
    pub fallback: RelayFallbackPolicy,
}

impl std::fmt::Debug for IrohTierOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrohTierOptions")
            .field("enabled", &self.enabled)
            .field("relay_urls", &self.relay_urls)
            .field(
                "admission_token",
                &self.admission_token.as_ref().map(|_| "<redacted>"),
            )
            .field("fallback", &self.fallback)
            .finish()
    }
}

impl IrohTierOptions {
    /// Parse the `PLUGGED_IN_IROH_*` / `PLUGGED_IN_RELAY_FALLBACK` environment.
    #[must_use]
    pub fn from_env() -> Self {
        let relay_urls: Vec<String> = std::env::var("PLUGGED_IN_IROH_RELAY_URLS")
            .ok()
            .map(|v| {
                v.split(',')
                    .map(str::trim)
                    .filter(|u| !u.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let enabled = std::env::var("PLUGGED_IN_IROH_WAN")
            .is_ok_and(|v| matches!(v.trim(), "1" | "true" | "on"))
            || !relay_urls.is_empty();
        let fallback = match std::env::var("PLUGGED_IN_RELAY_FALLBACK").as_deref() {
            Ok("direct_only_pause") => RelayFallbackPolicy::DirectOnlyPause,
            _ => RelayFallbackPolicy::CappedRecovery,
        };
        Self {
            enabled,
            relay_urls,
            admission_token: std::env::var("PLUGGED_IN_IROH_RELAY_TOKEN")
                .ok()
                .filter(|t| !t.trim().is_empty()),
            fallback,
        }
    }

    /// Validated relay descriptor (`None` without relays). Any forbidden URL disables relays.
    #[must_use]
    pub fn relay_descriptor(&self) -> Option<RelayDescriptor> {
        let desc = RelayDescriptor {
            urls: self.relay_urls.clone(),
            admission_token: self.admission_token.clone(),
            region: None,
        };
        (!desc.urls.is_empty() && desc.validate().is_ok()).then_some(desc)
    }
}

struct SeatEngineHost {
    logs: Mutex<VecDeque<String>>,
}

impl SeatEngineHost {
    fn new() -> Self {
        Self {
            logs: Mutex::new(VecDeque::with_capacity(MAX_SEAT_LOGS)),
        }
    }

    fn recent_logs(&self) -> Vec<String> {
        self.logs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .cloned()
            .collect()
    }
}

impl EngineHost for SeatEngineHost {
    fn on_snapshot(&self, _snapshot: EngineSnapshot) {}

    fn on_log(&self, line: &str) {
        let mut logs = self
            .logs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if logs.len() >= MAX_SEAT_LOGS {
            logs.pop_front();
        }
        logs.push_back(line.to_owned());
    }
}

struct PendingSenderOffer {
    session_id: String,
    peer_daemon_id: Option<String>,
    peer_label: String,
    trigger_edge: Edge,
    enable_clipboard: bool,
    peer: QuicPeer,
    expires_at: Instant,
}

struct ActiveSession {
    session_id: String,
    peer_daemon_id: Option<String>,
    peer_label: String,
    role: String,
    edge: Edge,
    engine: Engine,
    host: Arc<SeatEngineHost>,
}

/// Who owns the viewer's `VO` + `VI` QUIC endpoints for a pending screen viewer offer.
enum ViewerCustody {
    /// A presentation process (`Plugged-In.app`, `Somewhere.app`, test harness) bound its own
    /// endpoints and receives a [`ViewerSessionGrant`] on commit.
    Delegated,
    /// The agent bound both endpoints itself and establishes both legs on commit.
    AgentOwned(Box<PinnedViewerTransport>),
}

struct PendingScreenViewerOffer {
    session_id: String,
    peer_daemon_id: Option<String>,
    peer_label: String,
    source_mode: String,
    pin_scheme: PinScheme,
    direction: ScreenDialDirection,
    permissions: ScreenPermission,
    session_binding_token: String,
    /// Viewer `VO` listener candidates (`HostDialsViewer` only).
    viewer_control_candidates: Vec<CandidateAddr>,
    /// Viewer `VI` listener candidates (`HostDialsViewer` only).
    viewer_media_candidates: Vec<CandidateAddr>,
    expires_at: Instant,
    expires_at_unix_s: u64,
    custody: ViewerCustody,
}

struct ActiveScreenSessionRuntime {
    session_id: String,
    peer_daemon_id: Option<String>,
    peer_label: String,
    role: String,
    source_mode: String,
    allow_input: bool,
    local_addr: String,
    peer_addr: Arc<Mutex<Option<SocketAddr>>>,
    connected: Arc<AtomicBool>,
    running: Arc<AtomicBool>,
    stats: Arc<PinnedHostStats>,
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
    /// Host-side bounded flight recorder (capture/encode telemetry + 10 Hz waterfall).
    flight: Option<Arc<SessionFlightRecorder>>,
}

impl Drop for ActiveScreenSessionRuntime {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.task.abort();
    }
}

impl ActiveScreenSessionRuntime {
    async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        let handle = &mut self.task;
        if tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .is_err()
        {
            self.task.abort();
            let _ = (&mut self.task).await;
        }
    }

    fn snapshot(&self) -> ActiveScreenSession {
        let peer_addr = self
            .peer_addr
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .map(|a| a.to_string());
        ActiveScreenSession {
            session_id: self.session_id.clone(),
            peer_daemon_id: self.peer_daemon_id.clone(),
            peer_label: self.peer_label.clone(),
            role: self.role.clone(),
            source_mode: self.source_mode.clone(),
            local_addr: self.local_addr.clone(),
            peer_addr,
            connected: self.connected.load(Ordering::Acquire),
            allow_input: self.allow_input,
            frames_sent: self.stats.frames_sent(),
            bitrate_kbps: self.stats.bitrate_kbps(),
            width: self.stats.width(),
            height: self.stats.height(),
            carrier_tier: self.stats.carrier_tier(),
            is_relayed_low_bandwidth: self.stats.is_relayed_low_bandwidth(),
        }
    }
}

struct SeatState {
    pending_sender: Option<PendingSenderOffer>,
    active: Option<ActiveSession>,
    pending_screen_viewer: Option<PendingScreenViewerOffer>,
    connecting_screen_session: Option<String>,
    accepting_screen_session: Option<String>,
    active_screen: Option<ActiveScreenSessionRuntime>,
    last_logs: Vec<String>,
    /// Most recent host flight recorder (kept after the session ends for export).
    last_flight: Option<(String, Arc<SessionFlightRecorder>)>,
}

struct CachedProbe {
    at: Instant,
    permissions: plugged_in_protocol::PermissionReport,
    topology: plugged_in_protocol::DisplayTopology,
}

/// Decoded `SeatRequest::PrepareScreenViewer` arguments.
struct PrepareScreenViewerArgs {
    session_id: String,
    peer_daemon_id: Option<String>,
    peer_label: String,
    source_mode: String,
    allow_input: bool,
    permissions: Option<ScreenPermission>,
    pin_scheme: PinScheme,
    viewer_node_id: Option<String>,
    viewer_media_node_id: Option<String>,
    direction: ScreenDialDirection,
    control_candidates: Vec<CandidateAddr>,
    media_candidates: Vec<CandidateAddr>,
}

/// `(error code, message)` returned as `SeatResponse::Error` (kept small for `Result`).
type Reject = (&'static str, String);

fn reject((code, message): Reject) -> SeatResponse {
    SeatResponse::Error {
        code: code.into(),
        message,
    }
}

fn error_response(code: &'static str, message: impl Into<String>) -> SeatResponse {
    reject((code, message.into()))
}

/// Pin scheme every KVM and screen session must use (ADR-005 `W3-01`): SHA-256 over the
/// `ML-DSA-65` RFC 7250 Raw Public Key `SubjectPublicKeyInfo`.
const ACTIVE_PIN_SCHEME: PinScheme = PinScheme::SpkiDerSha256V2;

/// Fails closed on any pin scheme other than [`ACTIVE_PIN_SCHEME`], including the retired
/// X.509 `cert-v1` scheme the transport no longer verifies.
fn require_active_pin_scheme(scheme: PinScheme) -> Result<(), Reject> {
    if scheme == ACTIVE_PIN_SCHEME {
        return Ok(());
    }
    Err((
        "unsupported_pin_scheme",
        format!(
            "pin scheme {} is retired; ML-DSA-65 RPK ({}) is required",
            scheme.prefix(),
            ACTIVE_PIN_SCHEME.prefix()
        ),
    ))
}

type OrderedCandidates = Vec<(SocketAddr, PathKind)>;

/// Validated v2 screen-offer fields the host needs after [`validate_screen_offer`].
struct ValidatedScreenOffer {
    expected_viewer_control: NodeId,
    expected_viewer_media: NodeId,
    source_mode: String,
    requested_interactive: bool,
}

/// Single-owner graphical seat runtime holding [`SeatLease`] for its lifetime.
pub struct SeatService {
    lease: Arc<SeatLease>,
    options: SeatOptions,
    host_name: String,
    state: AsyncMutex<SeatState>,
    probe_cache: Mutex<Option<CachedProbe>>,
    shutdown_tx: watch::Sender<bool>,
    injector_factory: Option<InjectorFactory>,
    /// Effective `seat.sock` peer policy, resolved once in [`SeatService::new`].
    auth_policy: SeatAuthPolicy,
    power: Option<Arc<PowerCoordinator>>,
    /// Interface snapshots for candidate gathering, plus network-change rebinds of every
    /// KVM / pinned screen endpoint. `None` falls back to [`NetworkCoordinator::system`] for
    /// gathering and skips rebind wiring.
    network: Option<Arc<NetworkCoordinator>>,
    display_restore_hook: Option<DisplayRestoreHook>,
}

impl SeatService {
    /// Build the seat runtime. The effective [`SeatAuthPolicy`] is resolved here exactly once:
    /// `options.auth_policy` verbatim, else derived from `options.enforce_peer_allowlist`.
    #[must_use]
    pub fn new(lease: SeatLease, options: SeatOptions) -> Self {
        plugged_in_session::prewarm_platform_encoder_async();
        let (shutdown_tx, _) = watch::channel(false);
        let auth_policy = options
            .auth_policy
            .clone()
            .unwrap_or_else(|| resolve_auth_policy_for_allowlist(options.enforce_peer_allowlist));
        Self {
            lease: Arc::new(lease),
            options,
            host_name: detect_host_name(),
            state: AsyncMutex::new(SeatState {
                pending_sender: None,
                active: None,
                pending_screen_viewer: None,
                connecting_screen_session: None,
                accepting_screen_session: None,
                active_screen: None,
                last_logs: Vec::new(),
                last_flight: None,
            }),
            probe_cache: Mutex::new(None),
            shutdown_tx,
            injector_factory: None,
            auth_policy,
            power: None,
            network: None,
            display_restore_hook: None,
        }
    }

    /// The immutable `seat.sock` peer authorization policy resolved at startup.
    #[must_use]
    pub fn auth_policy(&self) -> &SeatAuthPolicy {
        &self.auth_policy
    }

    /// Attach a process [`PowerCoordinator`]: KVM and pinned screen sessions receive it, and
    /// [`serve_seat_unix`] tears active sessions down before acknowledging system sleep.
    #[must_use]
    pub fn with_power_coordinator(mut self, power: Arc<PowerCoordinator>) -> Self {
        self.power = Some(power);
        self
    }

    /// The attached [`PowerCoordinator`], if any.
    #[must_use]
    pub fn power_coordinator(&self) -> Option<&Arc<PowerCoordinator>> {
        self.power.as_ref()
    }

    /// Attach a process [`NetworkCoordinator`]: local candidates are gathered from its interface
    /// snapshots, and KVM and pinned screen sessions rebind their endpoints on network changes.
    #[must_use]
    pub fn with_network_coordinator(mut self, network: Arc<NetworkCoordinator>) -> Self {
        self.network = Some(network);
        self
    }

    /// The attached [`NetworkCoordinator`], if any.
    #[must_use]
    pub fn network_coordinator(&self) -> Option<&Arc<NetworkCoordinator>> {
        self.network.as_ref()
    }

    /// Run `hook` after each pinned host streamer exits and on every
    /// [`shutdown_active`](Self::shutdown_active) to restore a session-applied display mode.
    #[must_use]
    pub fn with_display_restore_hook(mut self, hook: DisplayRestoreHook) -> Self {
        self.display_restore_hook = Some(hook);
        self
    }

    /// Use `factory` to build the host-side [`InputInjector`] for every `Interactive` screen
    /// session (takes precedence over OS / noop injection). `ViewOnly` sessions never call it.
    #[must_use]
    pub fn with_custom_injector_factory(mut self, factory: InjectorFactory) -> Self {
        self.injector_factory = Some(factory);
        self
    }

    fn probe_cached(
        &self,
        force_refresh: bool,
    ) -> (
        plugged_in_protocol::PermissionReport,
        plugged_in_protocol::DisplayTopology,
    ) {
        if !force_refresh
            && let Ok(guard) = self.probe_cache.lock()
            && let Some(ref cached) = *guard
            && cached.at.elapsed() < PROBE_CACHE_TTL
        {
            return (cached.permissions.clone(), cached.topology.clone());
        }
        let permissions = probe_permissions();
        let topology = native_display_topology();
        if let Ok(mut guard) = self.probe_cache.lock() {
            *guard = Some(CachedProbe {
                at: Instant::now(),
                permissions: permissions.clone(),
                topology: topology.clone(),
            });
        }
        (permissions, topology)
    }

    /// `127.0.0.1` when `loopback_only`, else the widest wildcard: `[::]` with
    /// `IPV6_V6ONLY = false` when the OS supports dual-stack sockets, otherwise `0.0.0.0`.
    fn bind_ip(&self) -> IpAddr {
        if self.options.loopback_only {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            preferred_wildcard_bind_ip()
        }
    }

    /// Candidates a remote peer may learn for `peer`'s bound socket (gathered, then gated).
    async fn candidates_for_peer(&self, peer: &QuicPeer) -> Vec<CandidateAddr> {
        let gathered =
            gather_candidates_for_peer(peer, self.options.loopback_only, self.network.as_deref())
                .await;
        advertisable_candidates(gathered, self.options.loopback_only)
    }

    /// Reuse one fresh, policy-filtered snapshot only for equivalent bindings.
    /// VO and VI still own independent sockets and advertise their own ports.
    async fn paired_candidates(
        &self,
        control: &QuicPeer,
        media: &QuicPeer,
    ) -> (Vec<CandidateAddr>, Vec<CandidateAddr>) {
        let ctrl = self.candidates_for_peer(control).await;
        let vi = match (control.local_addr(), media.local_addr()) {
            (Ok(c), Ok(m))
                if c.ip() == m.ip()
                    && c.ip().is_unspecified()
                    && c.port() != 0
                    && m.port() != 0
                    && control.socket_family() == media.socket_family() =>
            {
                let mut candidates = ctrl.clone();
                for candidate in &mut candidates {
                    candidate.addr.set_port(m.port());
                }
                candidates
            }
            // Specific binds skip discovery and must advertise only their own IP.
            _ => self.candidates_for_peer(media).await,
        };
        (ctrl, vi)
    }

    /// Candidates a remote peer may learn for a socket bound at `bound` (gathered, then gated).
    async fn candidates_for_bound_addr(&self, bound: Option<SocketAddr>) -> Vec<CandidateAddr> {
        let Some(bound) = bound.filter(|a| a.port() != 0) else {
            return Vec::new();
        };
        let gathered = gather_local_candidates(
            bound.port(),
            bound_socket_family(bound),
            self.options.loopback_only,
            self.network.as_deref(),
        )
        .await;
        advertisable_candidates(gathered, self.options.loopback_only)
    }

    async fn install_active_screen(&self, next: ActiveScreenSessionRuntime) {
        let prev = {
            let mut st = self.state.lock().await;
            st.active_screen.replace(next)
        };
        if let Some(prev) = prev {
            prev.shutdown().await;
        }
    }

    #[must_use]
    pub fn shutdown_sender(&self) -> watch::Sender<bool> {
        self.shutdown_tx.clone()
    }

    #[must_use]
    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    /// Gracefully stop any active KVM or screen-sharing session (releasing held keys &
    /// restoring local focus), then run the display restore hook (if configured).
    pub async fn shutdown_active(&self) {
        let (prev_kvm, prev_screen) = {
            let mut st = self.state.lock().await;
            st.pending_sender = None;
            st.pending_screen_viewer = None;
            (st.active.take(), st.active_screen.take())
        };
        if let Some(active) = prev_kvm {
            let _ = active.engine.shutdown().await;
            let mut st = self.state.lock().await;
            st.last_logs = active.host.recent_logs();
        }
        if let Some(screen) = prev_screen {
            screen.shutdown().await;
        }
        run_display_restore(self.display_restore_hook.as_ref()).await;
    }

    /// Handle one decoded [`SeatRequest`] from an authenticated same-UID client.
    pub async fn handle_request(&self, req: SeatRequest) -> SeatResponse {
        match req {
            SeatRequest::Status => SeatResponse::Status {
                descriptor: self.build_descriptor().await,
            },
            SeatRequest::PrepareSender {
                session_id,
                peer_daemon_id,
                peer_label,
                trigger_edge,
                enable_clipboard,
            } => {
                self.handle_prepare_sender(
                    session_id,
                    peer_daemon_id,
                    peer_label,
                    trigger_edge,
                    enable_clipboard,
                )
                .await
            }
            SeatRequest::AcceptOffer {
                offer,
                peer_daemon_id,
                modifier_policy,
            } => {
                self.handle_accept_offer(offer, peer_daemon_id, &modifier_policy)
                    .await
            }
            SeatRequest::CommitSender { session_id, answer } => {
                self.handle_commit_sender(&session_id, answer).await
            }
            SeatRequest::RequestFocus { remote } => self.handle_request_focus(remote).await,
            SeatRequest::StopSession { session_id } => {
                self.handle_stop_session(session_id.as_deref()).await
            }
            SeatRequest::PrepareScreenViewer {
                session_id,
                peer_daemon_id,
                peer_label,
                source_mode,
                allow_input,
                permissions,
                pin_scheme,
                viewer_node_id,
                viewer_media_node_id,
                direction,
                control_candidates,
                media_candidates,
            } => {
                self.handle_prepare_screen_viewer(PrepareScreenViewerArgs {
                    session_id,
                    peer_daemon_id,
                    peer_label,
                    source_mode,
                    allow_input,
                    permissions,
                    pin_scheme,
                    viewer_node_id,
                    viewer_media_node_id,
                    direction,
                    control_candidates,
                    media_candidates,
                })
                .await
            }
            SeatRequest::AcceptScreenOffer {
                offer,
                peer_daemon_id,
            } => self.handle_accept_screen_offer(offer, peer_daemon_id).await,
            SeatRequest::CommitScreenViewer { session_id, answer } => {
                self.handle_commit_screen_viewer(&session_id, answer).await
            }
            SeatRequest::StopScreenSession { session_id } => {
                self.handle_stop_screen_session(session_id.as_deref()).await
            }
            SeatRequest::RequestPermission { kind } => match request_and_open_settings(kind) {
                Ok(()) => {
                    let _ = self.probe_cached(true);
                    SeatResponse::Status {
                        descriptor: self.build_descriptor().await,
                    }
                }
                Err(e) => SeatResponse::Error {
                    code: "permission_action_failed".into(),
                    message: e.to_string(),
                },
            },
            SeatRequest::RevealAgentInFinder => match reveal_current_app_in_finder() {
                Ok(()) => SeatResponse::Ok {
                    message: "Revealed agent in Finder".into(),
                },
                Err(e) => SeatResponse::Error {
                    code: "reveal_failed".into(),
                    message: e.to_string(),
                },
            },
            SeatRequest::ExportTelemetry { session_id } => {
                self.handle_export_telemetry(session_id).await
            }
            SeatRequest::Yield => {
                self.shutdown_active().await;
                let _ = self.shutdown_tx.send(true);
                SeatResponse::Ok {
                    message: format!(
                        "Seat yielded cleanly (pid={}, gen={})",
                        self.lease.holder().pid,
                        self.lease.generation()
                    ),
                }
            }
        }
    }

    async fn build_descriptor(&self) -> SeatDescriptor {
        let (permissions, topology) = self.probe_cached(false);
        let ax_ok = (!self.options.capture_os && !self.options.inject_to_os)
            || permissions.is_granted(PermissionKind::Accessibility);
        let readiness = if ax_ok {
            SeatReadiness::Ready
        } else {
            SeatReadiness::NeedsConsent
        };

        let mut roles = vec![SeatRole::InputSource, SeatRole::InputSink];
        if permissions.is_granted(PermissionKind::ScreenRecording) || cfg!(target_os = "linux") {
            roles.push(SeatRole::ScreenSource);
        }
        roles.push(SeatRole::ScreenSink);

        let mut st = self.state.lock().await;
        // Reap expired pending offers so stale UDP sockets don't linger.
        if st
            .pending_sender
            .as_ref()
            .is_some_and(|p| Instant::now() > p.expires_at)
        {
            st.pending_sender = None;
        }
        if st
            .pending_screen_viewer
            .as_ref()
            .is_some_and(|p| Instant::now() > p.expires_at)
        {
            st.pending_screen_viewer = None;
        }
        // Reap finished engines (e.g. uncommitted receiver timeout or exhausted sender retries).
        if st
            .active
            .as_ref()
            .is_some_and(|a| !a.engine.snapshot().running)
            && let Some(dead) = st.active.take()
        {
            st.last_logs = dead.host.recent_logs();
        }
        if st
            .active_screen
            .as_ref()
            .is_some_and(|s| !s.running.load(Ordering::Acquire))
        {
            st.active_screen = None;
        }
        let active_screen_session = st
            .active_screen
            .as_ref()
            .map(ActiveScreenSessionRuntime::snapshot);
        let (active_session, recent_logs) = if let Some(ref active) = st.active {
            let snap = active.engine.snapshot();
            let sess = ActiveSeatSession {
                session_id: active.session_id.clone(),
                peer_daemon_id: active.peer_daemon_id.clone(),
                peer_label: active.peer_label.clone(),
                role: active.role.clone(),
                edge: active.edge,
                local_addr: snap
                    .local_addr
                    .map_or_else(|| "unbound".into(), |a| a.to_string()),
                peer_addr: snap.peer_addr.map(|a| a.to_string()),
                connected: snap.peer_connected,
                focus_remote: matches!(snap.focus, FocusOwner::Remote { .. }),
                events_forwarded: snap.events_forwarded,
                events_injected: snap.events_injected,
                clipboard_offers: snap.clipboard_offers,
                wakeup_send_p50_us: snap.wakeup_send_p50_us,
                wakeup_send_p99_us: snap.wakeup_send_p99_us,
                return_dead_p50_us: snap.return_dead_p50_us,
            };
            (Some(sess), active.host.recent_logs())
        } else {
            (None, st.last_logs.clone())
        };

        SeatDescriptor {
            protocol_version: SEAT_PROTOCOL_VERSION,
            os: std::env::consts::OS.to_owned(),
            host_name: self.host_name.clone(),
            form_factor: FormFactor::Desktop,
            roles,
            readiness,
            permissions,
            topology,
            owner_pid: self.lease.holder().pid,
            owner_generation: self.lease.generation(),
            active_session,
            active_screen_session,
            recent_logs,
            sources: if self.options.capture_os {
                plugged_in_platform::probe_source_statuses()
            } else {
                Vec::new()
            },
        }
    }

    /// Export the active (or most recent) host flight recorder as a `SCHEMA.md` JSON bundle.
    async fn handle_export_telemetry(&self, session_id: Option<String>) -> SeatResponse {
        let st = self.state.lock().await;
        let active = st.active_screen.as_ref().and_then(|a| {
            a.flight
                .as_ref()
                .map(|f| (a.session_id.clone(), Arc::clone(f), a.stats.carrier_tier()))
        });
        let candidate = active.or_else(|| {
            st.last_flight
                .as_ref()
                .map(|(sid, f)| (sid.clone(), Arc::clone(f), CarrierTier::Unavailable))
        });
        drop(st);
        let Some((sid, flight, tier)) = candidate else {
            return error_response("no_telemetry", "no host flight recorder is available");
        };
        if session_id.as_deref().is_some_and(|want| want != sid) {
            return error_response(
                "unknown_session",
                format!(
                    "no flight recorder for session {}",
                    session_id.unwrap_or_default()
                ),
            );
        }
        let path = match tier {
            CarrierTier::DirectLan => plugged_in_protocol::NetworkPath::DirectLan,
            CarrierTier::TailscaleDirect => plugged_in_protocol::NetworkPath::TailscaleDirect,
            _ => plugged_in_protocol::NetworkPath::Unavailable,
        };
        let bundle_json = flight.export_bundle_json(Some(&sid), path, tier, 0);
        SeatResponse::Telemetry {
            session_id: Some(sid),
            bundle_json,
        }
    }

    async fn handle_prepare_sender(
        &self,
        session_id: String,
        peer_daemon_id: Option<String>,
        peer_label: String,
        trigger_edge: Edge,
        enable_clipboard: bool,
    ) -> SeatResponse {
        if self.options.capture_os {
            let perms = probe_permissions();
            if perms.is_missing(PermissionKind::Accessibility) {
                let title = perms.display_title(PermissionKind::Accessibility);
                return SeatResponse::Error {
                    code: "needs_consent".into(),
                    message: format!(
                        "{title} permission required for {} before starting mouse & keyboard sharing",
                        perms.responsible_app
                    ),
                };
            }
        }

        // Reject overlapping prepare if a different unexpired pending offer is in flight.
        {
            let mut st = self.state.lock().await;
            if let Some(ref p) = st.pending_sender {
                if Instant::now() > p.expires_at {
                    st.pending_sender = None;
                } else if p.session_id != session_id {
                    return SeatResponse::Error {
                        code: "busy".into(),
                        message: format!(
                            "another share handshake ({}) is already in progress",
                            p.session_id
                        ),
                    };
                }
            }
        }

        let peer = match QuicPeer::bind_client_only(
            SocketAddr::new(self.bind_ip(), 0),
            TrafficClass::InteractiveVoice,
            BufferProfile::Input,
        ) {
            Ok(p) => p,
            Err(e) => {
                return SeatResponse::Error {
                    code: "bind_failed".into(),
                    message: format!("failed to bind ephemeral QUIC sender socket: {e}"),
                };
            }
        };

        let sender_node_id = peer.node_id().to_hex();
        let candidates = self.candidates_for_peer(&peer).await;
        let topology = native_display_topology();
        let now_unix = now_unix_secs();
        let expires_at_unix_s = now_unix.saturating_add(OFFER_TTL_SECS);

        let offer = SeatOffer {
            protocol_version: SEAT_PROTOCOL_VERSION,
            session_id: session_id.clone(),
            pin_scheme: ACTIVE_PIN_SCHEME,
            sender_node_id,
            sender_label: self.host_name.clone(),
            trigger_edge,
            enable_clipboard,
            candidates,
            topology,
            expires_at_unix_s,
            ttl_secs: OFFER_TTL_SECS,
        };

        let mut st = self.state.lock().await;
        st.pending_sender = Some(PendingSenderOffer {
            session_id,
            peer_daemon_id,
            peer_label,
            trigger_edge,
            enable_clipboard,
            peer,
            expires_at: Instant::now() + Duration::from_secs(OFFER_TTL_SECS),
        });

        SeatResponse::Offer { offer }
    }

    async fn handle_accept_offer(
        &self,
        offer: SeatOffer,
        peer_daemon_id: Option<String>,
        modifier_policy: &str,
    ) -> SeatResponse {
        if !kvm_protocol_supported(offer.protocol_version) {
            return SeatResponse::Error {
                code: "protocol_mismatch".into(),
                message: format!(
                    "unsupported seat protocol version {} (expected {SEAT_KVM_MIN_PROTOCOL_VERSION}..={SEAT_PROTOCOL_VERSION})",
                    offer.protocol_version
                ),
            };
        }
        if offer.session_id.trim().is_empty() {
            return SeatResponse::Error {
                code: "invalid_offer".into(),
                message: "offer session_id must not be empty".into(),
            };
        }
        if let Err(e) = require_active_pin_scheme(offer.pin_scheme) {
            return reject(e);
        }
        if offer.expires_at_unix_s > 0
            && now_unix_secs()
                > offer
                    .expires_at_unix_s
                    .saturating_add(OFFER_CLOCK_SKEW_SECS)
        {
            return SeatResponse::Error {
                code: "expired_offer".into(),
                message: "seat offer expired before acceptance".into(),
            };
        }
        let expected_client = match NodeId::from_hex(&offer.sender_node_id) {
            Ok(id) => id,
            Err(e) => {
                return SeatResponse::Error {
                    code: "invalid_offer".into(),
                    message: format!("invalid sender_node_id: {e}"),
                };
            }
        };

        let permissions = probe_permissions();
        let topology = native_display_topology();
        let return_edge = opposite_edge(offer.trigger_edge);

        if self.options.inject_to_os
            && permissions.status(PermissionKind::Accessibility) == PermissionStatus::Missing
        {
            return SeatResponse::Answer {
                answer: SeatAnswer {
                    protocol_version: SEAT_PROTOCOL_VERSION,
                    session_id: offer.session_id,
                    pin_scheme: ACTIVE_PIN_SCHEME,
                    receiver_node_id: String::new(),
                    receiver_label: self.host_name.clone(),
                    return_edge,
                    candidates: Vec::new(),
                    topology,
                    readiness: SeatReadiness::NeedsConsent,
                    permissions,
                },
            };
        }

        let policy = match modifier_policy {
            "swap_gui_ctrl" | "swap-cmd-ctrl" => ModifierPolicy::SwapGuiCtrl,
            _ => ModifierPolicy::Physical,
        };

        let ttl = offer.ttl_secs.clamp(5, 60);
        let (screen_w, screen_h) = topology_dimensions(&topology);
        let bind_addr = SocketAddr::new(self.bind_ip(), 0);
        let mut cfg = ReceiverConfig::new(bind_addr, policy, return_edge, screen_w, screen_h);
        cfg.inject_to_os = self.options.inject_to_os;
        cfg.expected_client_node_id = Some(expected_client);
        cfg.enable_clipboard = offer.enable_clipboard;
        cfg.accept_timeout = Some(Duration::from_secs(ttl.saturating_add(15)));
        cfg.topology = Some(topology.clone());
        cfg.power = self.power.clone();
        cfg.network = self.network.clone();

        // Shut down any previous session outside the state lock to avoid blocking Status/Yield.
        let prev = {
            let mut st = self.state.lock().await;
            st.active.take()
        };
        if let Some(prev) = prev {
            let _ = prev.engine.shutdown().await;
            let mut st = self.state.lock().await;
            st.last_logs = prev.host.recent_logs();
        }

        let host = Arc::new(SeatEngineHost::new());
        let engine = match Engine::spawn_receiver(cfg, host.clone()).await {
            Ok(e) => e,
            Err(e) => {
                return SeatResponse::Error {
                    code: "receiver_start_failed".into(),
                    message: format!("failed to start pinned KVM receiver: {e}"),
                };
            }
        };

        let receiver_node_id = engine.node_id().to_hex();
        let candidates = self.candidates_for_bound_addr(engine.local_addr()).await;

        let mut st = self.state.lock().await;
        st.active = Some(ActiveSession {
            session_id: offer.session_id.clone(),
            peer_daemon_id,
            peer_label: offer.sender_label.clone(),
            role: "receiver".into(),
            edge: return_edge,
            engine,
            host,
        });

        SeatResponse::Answer {
            answer: SeatAnswer {
                protocol_version: SEAT_PROTOCOL_VERSION,
                session_id: offer.session_id,
                pin_scheme: ACTIVE_PIN_SCHEME,
                receiver_node_id,
                receiver_label: self.host_name.clone(),
                return_edge,
                candidates,
                topology,
                readiness: SeatReadiness::Ready,
                permissions,
            },
        }
    }

    async fn handle_commit_sender(&self, session_id: &str, answer: SeatAnswer) -> SeatResponse {
        if !kvm_protocol_supported(answer.protocol_version) {
            return SeatResponse::Error {
                code: "protocol_mismatch".into(),
                message: format!(
                    "unsupported seat answer protocol version {} (expected {SEAT_KVM_MIN_PROTOCOL_VERSION}..={SEAT_PROTOCOL_VERSION})",
                    answer.protocol_version
                ),
            };
        }
        if answer.session_id != session_id {
            return SeatResponse::Error {
                code: "session_mismatch".into(),
                message: format!(
                    "answer session_id '{}' does not match commit session_id '{session_id}'",
                    answer.session_id
                ),
            };
        }
        if let Err(e) = require_active_pin_scheme(answer.pin_scheme) {
            return reject(e);
        }
        if answer.readiness != SeatReadiness::Ready {
            return SeatResponse::Error {
                code: "remote_not_ready".into(),
                message: format!(
                    "remote seat {} is not ready ({:?})",
                    answer.receiver_label, answer.readiness
                ),
            };
        }
        let expected_server = match NodeId::from_hex(&answer.receiver_node_id) {
            Ok(id) => id,
            Err(e) => {
                return SeatResponse::Error {
                    code: "invalid_answer".into(),
                    message: format!("invalid receiver_node_id: {e}"),
                };
            }
        };

        let ordered = filter_ordered_candidates(&answer.candidates, self.options.loopback_only);
        let Some((primary_addr, primary_path)) = ordered.first().copied() else {
            return SeatResponse::Error {
                code: "no_candidates".into(),
                message: "remote seat returned zero reachable UDP candidates".into(),
            };
        };
        let fallback_addrs: Vec<(SocketAddr, PathKind)> = ordered.into_iter().skip(1).collect();

        // Validate pending offer BEFORE taking/destroying it so mismatched commits never clobber a
        // newer offer.
        let (pending, prev_active) = {
            let mut st = self.state.lock().await;
            let Some(ref p) = st.pending_sender else {
                return SeatResponse::Error {
                    code: "no_pending_offer".into(),
                    message: "no pending sender offer found (expired or already committed)".into(),
                };
            };
            if p.session_id != session_id {
                return SeatResponse::Error {
                    code: "session_mismatch".into(),
                    message: "commit session_id does not match pending offer".into(),
                };
            }
            if Instant::now() > p.expires_at {
                st.pending_sender = None;
                return SeatResponse::Error {
                    code: "expired_offer".into(),
                    message: "pending sender offer expired before commit".into(),
                };
            }
            let pending = st.pending_sender.take().unwrap();
            let prev = st.active.take();
            (pending, prev)
        };

        // Shut down any previous active engine and dial outside the state mutex so Status/Stop/Yield
        // stay responsive under slow networks.
        if let Some(prev) = prev_active {
            let _ = prev.engine.shutdown().await;
            let mut st = self.state.lock().await;
            st.last_logs = prev.host.recent_logs();
        }

        let mut cfg = SenderConfig::new(primary_addr, primary_path, pending.trigger_edge);
        cfg.capture_os = self.options.capture_os;
        cfg.enable_clipboard = pending.enable_clipboard;
        cfg.auto_reconnect = true;
        cfg.expected_server_node_id = Some(expected_server);
        cfg.fallback_addrs = fallback_addrs;
        cfg.power = self.power.clone();
        cfg.network = self.network.clone();

        let host = Arc::new(SeatEngineHost::new());
        let engine = match tokio::time::timeout(
            COMMIT_DIAL_DEADLINE,
            Engine::spawn_sender_with_peer(cfg, host.clone(), Some(pending.peer)),
        )
        .await
        {
            Ok(Ok(e)) => e,
            Ok(Err(e)) => {
                return SeatResponse::Error {
                    code: "sender_start_failed".into(),
                    message: format!("failed to start pinned KVM sender: {e}"),
                };
            }
            Err(_) => {
                return SeatResponse::Error {
                    code: "dial_timeout".into(),
                    message: "timed out connecting mutually pinned KVM sender".into(),
                };
            }
        };

        let connected = engine.snapshot().peer_connected;
        let label = pending.peer_label;
        let edge = pending.trigger_edge;
        let mut st = self.state.lock().await;
        st.active = Some(ActiveSession {
            session_id: pending.session_id,
            peer_daemon_id: pending.peer_daemon_id,
            peer_label: label.clone(),
            role: "sender".into(),
            edge,
            engine,
            host,
        });

        let message = if connected {
            format!("Connected mutually pinned KVM session to {label} ({edge:?} edge)")
        } else {
            format!(
                "Armed pinned KVM session to {label} ({edge:?} edge) — waiting for peer handshake"
            )
        };
        SeatResponse::Committed { connected, message }
    }

    async fn handle_request_focus(&self, remote: bool) -> SeatResponse {
        let st = self.state.lock().await;
        let Some(ref active) = st.active else {
            return SeatResponse::Error {
                code: "no_active_session".into(),
                message: "no active KVM session on this seat".into(),
            };
        };
        if active.role != "sender" {
            return SeatResponse::Error {
                code: "not_sender".into(),
                message: "focus routing can only be initiated from the sending seat".into(),
            };
        }
        if !active.engine.snapshot().peer_connected {
            return SeatResponse::Error {
                code: "not_connected".into(),
                message: "peer is not currently connected".into(),
            };
        }
        if remote {
            active.engine.send_command(EngineCommand::FocusToRemote {
                edge_normalized: 0.5,
            });
            SeatResponse::Ok {
                message: "Focus routed to remote peer".into(),
            }
        } else {
            active.engine.send_command(EngineCommand::ReturnFocus {
                edge_normalized: 0.5,
            });
            SeatResponse::Ok {
                message: "Focus returned to local seat".into(),
            }
        }
    }

    async fn handle_stop_session(&self, session_id: Option<&str>) -> SeatResponse {
        let to_stop = {
            let mut st = self.state.lock().await;
            match session_id {
                Some(expected) => {
                    if st
                        .pending_sender
                        .as_ref()
                        .is_some_and(|p| p.session_id == expected)
                    {
                        st.pending_sender = None;
                    }
                    if st.active.as_ref().is_some_and(|a| a.session_id == expected) {
                        st.active.take()
                    } else {
                        return SeatResponse::Ok {
                            message: "Session already inactive".into(),
                        };
                    }
                }
                None => {
                    st.pending_sender = None;
                    st.active.take()
                }
            }
        };
        if let Some(active) = to_stop {
            let _ = active.engine.shutdown().await;
            let mut st = self.state.lock().await;
            st.last_logs = active.host.recent_logs();
            SeatResponse::Ok {
                message: "KVM session stopped cleanly".into(),
            }
        } else {
            SeatResponse::Ok {
                message: "No active KVM session".into(),
            }
        }
    }

    /// Prepare a v2 screen viewer offer (`ViewerDialsHost` or `HostDialsViewer`).
    ///
    /// - Delegated (`viewer_node_id: Some`): the caller bound its own `VO` + `VI` endpoints; the
    ///   agent validates them and later hands back a [`ViewerSessionGrant`].
    /// - Agent-owned (`viewer_node_id: None`): the agent binds both endpoints itself.
    ///
    /// Both paths generate a fresh CSPRNG `session_binding_token`.
    async fn handle_prepare_screen_viewer(&self, args: PrepareScreenViewerArgs) -> SeatResponse {
        let PrepareScreenViewerArgs {
            session_id,
            peer_daemon_id,
            peer_label,
            source_mode,
            allow_input,
            permissions,
            pin_scheme,
            viewer_node_id,
            viewer_media_node_id,
            direction,
            control_candidates,
            media_candidates,
        } = args;
        if session_id.trim().is_empty() {
            return error_response("invalid_request", "screen session_id must not be empty");
        }
        if let Err(e) = require_active_pin_scheme(pin_scheme) {
            return reject(e);
        }
        let permissions = permissions.unwrap_or(if allow_input {
            ScreenPermission::Interactive
        } else {
            ScreenPermission::ViewOnly
        });
        if permissions == ScreenPermission::Interactive && !allow_input {
            return error_response(
                "invalid_request",
                "permissions=interactive is inconsistent with allow_input=false",
            );
        }
        let effective_allow_input = permissions == ScreenPermission::Interactive;
        let source_mode = normalize_screen_source(&source_mode).to_owned();

        if let Err(r) = self.check_pending_screen_slot(&session_id).await {
            return reject(r);
        }

        let token = match generate_session_binding_token() {
            Ok(t) => t,
            Err(e) => return error_response("token_generation_failed", e),
        };

        let (viewer_control_hex, viewer_media_hex, ctrl_cands, media_cands, custody) =
            if let Some(hex) = viewer_node_id {
                match self.validate_delegated_viewer(
                    &hex,
                    viewer_media_node_id.as_deref(),
                    direction,
                    &control_candidates,
                    &media_candidates,
                ) {
                    Ok((ctrl, media)) => (
                        ctrl.to_hex(),
                        media.map(|m| m.to_hex()),
                        control_candidates,
                        media_candidates,
                        ViewerCustody::Delegated,
                    ),
                    Err(r) => return reject(r),
                }
            } else {
                if viewer_media_node_id.is_some() {
                    return error_response(
                        "invalid_request",
                        "viewer_media_node_id requires a delegated viewer_node_id",
                    );
                }
                if !control_candidates.is_empty() || !media_candidates.is_empty() {
                    return error_response(
                        "invalid_request",
                        "agent-owned screen viewers gather their own candidates",
                    );
                }
                let (transport, advert) =
                    match PinnedViewerTransport::bind_for_direction(self.bind_ip(), direction) {
                        Ok(pair) => pair,
                        Err(e) => {
                            return error_response(
                                "bind_failed",
                                format!("failed to bind viewer VO + VI QUIC endpoints: {e}"),
                            );
                        }
                    };
                let (ctrl_cands, media_cands) = match direction {
                    ScreenDialDirection::HostDialsViewer => {
                        let (c, m) = transport.peers();
                        self.paired_candidates(c, m).await
                    }
                    ScreenDialDirection::ViewerDialsHost => (Vec::new(), Vec::new()),
                };
                if direction == ScreenDialDirection::HostDialsViewer
                    && (ctrl_cands.is_empty() || media_cands.is_empty())
                {
                    let (c, m) = transport.peers();
                    c.close();
                    m.close();
                    return error_response(
                        "no_candidates",
                        "no reachable local candidates for the viewer VO + VI listeners",
                    );
                }
                (
                    advert.control_node_id.to_hex(),
                    Some(advert.media_node_id.to_hex()),
                    ctrl_cands,
                    media_cands,
                    ViewerCustody::AgentOwned(Box::new(transport)),
                )
            };

        let expires_at_unix_s = now_unix_secs().saturating_add(OFFER_TTL_SECS);
        let offer = ScreenShareOffer {
            protocol_version: SEAT_PROTOCOL_VERSION,
            session_id: session_id.clone(),
            pin_scheme,
            direction,
            viewer_node_id: viewer_control_hex,
            viewer_media_node_id: viewer_media_hex,
            viewer_label: self.host_name.clone(),
            source_mode: source_mode.clone(),
            permissions,
            allow_input: effective_allow_input,
            control_candidates: ctrl_cands.clone(),
            media_candidates: media_cands.clone(),
            candidates: Vec::new(),
            session_binding_token: token.clone(),
            expires_at_unix_s,
            ttl_secs: OFFER_TTL_SECS,
            iroh: None,
            // Advertise Tier 3 WAN capability (and the operator relay) when enabled.
            relay: (self.options.iroh_tier.enabled
                && direction == ScreenDialDirection::ViewerDialsHost)
                .then(|| {
                    self.options
                        .iroh_tier
                        .relay_descriptor()
                        .unwrap_or_default()
                }),
        };
        let pending = PendingScreenViewerOffer {
            session_id,
            peer_daemon_id,
            peer_label,
            source_mode,
            pin_scheme,
            direction,
            permissions,
            session_binding_token: token,
            viewer_control_candidates: ctrl_cands,
            viewer_media_candidates: media_cands,
            expires_at: Instant::now() + Duration::from_secs(OFFER_TTL_SECS),
            expires_at_unix_s,
            custody,
        };

        let mut st = self.state.lock().await;
        if let Some(ref p) = st.pending_screen_viewer
            && p.session_id != pending.session_id
            && Instant::now() <= p.expires_at
        {
            return error_response(
                "busy",
                format!(
                    "another screen-sharing handshake ({}) is already in progress",
                    p.session_id
                ),
            );
        }
        st.pending_screen_viewer = Some(pending);
        SeatResponse::ScreenOffer { offer }
    }

    /// Reject a new prepare while a different unexpired viewer handshake is pending.
    async fn check_pending_screen_slot(&self, session_id: &str) -> Result<(), Reject> {
        let mut st = self.state.lock().await;
        if let Some(ref p) = st.pending_screen_viewer {
            if Instant::now() > p.expires_at {
                st.pending_screen_viewer = None;
            } else if p.session_id != session_id {
                return Err((
                    "busy",
                    format!(
                        "another screen-sharing handshake ({}) is already in progress",
                        p.session_id
                    ),
                ));
            }
        }
        Ok(())
    }

    fn validate_delegated_viewer(
        &self,
        control_hex: &str,
        media_hex: Option<&str>,
        direction: ScreenDialDirection,
        control_candidates: &[CandidateAddr],
        media_candidates: &[CandidateAddr],
    ) -> Result<(NodeId, Option<NodeId>), Reject> {
        let control = NodeId::from_hex(control_hex)
            .map_err(|e| ("invalid_request", format!("invalid viewer_node_id: {e}")))?;
        let media = media_hex.map(NodeId::from_hex).transpose().map_err(|e| {
            (
                "invalid_request",
                format!("invalid viewer_media_node_id: {e}"),
            )
        })?;
        match direction {
            ScreenDialDirection::HostDialsViewer => {
                validate_role_candidates(
                    control_candidates,
                    media_candidates,
                    self.options.loopback_only,
                )
                .map_err(|e| ("invalid_request", e))?;
            }
            ScreenDialDirection::ViewerDialsHost => {
                if !control_candidates.is_empty() || !media_candidates.is_empty() {
                    return Err((
                        "invalid_request",
                        "viewer_dials_host viewers must not advertise listener candidates".into(),
                    ));
                }
            }
        }
        Ok((control, media))
    }

    /// Host side: validate a v2 offer and take in-process custody of BOTH legs (`VO` + `VI`)
    /// in either dial direction, streaming via `run_pinned_host_streamer`.
    async fn handle_accept_screen_offer(
        &self,
        offer: ScreenShareOffer,
        peer_daemon_id: Option<String>,
    ) -> SeatResponse {
        let validated = match validate_screen_offer(&offer) {
            Ok(v) => v,
            Err(r) => return reject(r),
        };
        let viewer_legs = match offer.direction {
            ScreenDialDirection::HostDialsViewer => match validate_role_candidates(
                &offer.control_candidates,
                &offer.media_candidates,
                self.options.loopback_only,
            ) {
                Ok(pair) => Some(pair),
                Err(e) => return error_response("invalid_offer", e),
            },
            ScreenDialDirection::ViewerDialsHost => None,
        };

        let (permissions, topology) = self.probe_cached(true);
        // Unattended per-source resolution: `auto` picks `display` when the physical display is
        // awake & unlocked, else `virtual`; `auto` / `virtual` without a ready source fail fast
        // (`needs_consent`, `display_asleep`, ...) instead of hanging on an invisible dialog.
        let requested_mode = SourceMode::parse(&offer.source_mode).unwrap_or_default();
        let source_explicit_display = requested_mode == SourceMode::Display;
        let source_mode = if matches!(requested_mode, SourceMode::Auto | SourceMode::Virtual) {
            if self.options.capture_os {
                match resolve_source_mode(
                    requested_mode,
                    &plugged_in_platform::probe_source_statuses(),
                    self.options.interactive_consent,
                ) {
                    SourceResolution::Use(mode) => mode.as_str().to_owned(),
                    SourceResolution::Refuse(readiness) => {
                        return error_response(
                            "source_unavailable",
                            format!(
                                "{}: no ready {} capture source for unattended session (run `plugged-in-agent --arm-unattended` while seated)",
                                readiness.as_str(),
                                requested_mode.as_str()
                            ),
                        );
                    }
                }
            } else if requested_mode == SourceMode::Auto {
                SourceMode::Display.as_str().to_owned()
            } else {
                validated.source_mode
            }
        } else {
            validated.source_mode
        };

        if self.options.capture_os
            && source_mode != "synthetic"
            && !cfg!(target_os = "linux")
            && !permissions.is_granted(PermissionKind::ScreenRecording)
        {
            return SeatResponse::ScreenAnswer {
                answer: ScreenShareAnswer {
                    protocol_version: SEAT_PROTOCOL_VERSION,
                    session_id: offer.session_id,
                    pin_scheme: offer.pin_scheme,
                    direction: offer.direction,
                    host_node_id: String::new(),
                    host_media_node_id: None,
                    host_label: self.host_name.clone(),
                    source_mode,
                    permissions: ScreenPermission::ViewOnly,
                    allow_input: false,
                    control_candidates: Vec::new(),
                    media_candidates: Vec::new(),
                    candidates: Vec::new(),
                    topology,
                    readiness: SeatReadiness::NeedsConsent,
                    os_permissions: permissions,
                    iroh: None,
                    relay: None,
                },
            };
        }

        // Atomically reserve the screen-host slot before binding/gathering so concurrent offers
        // cannot race past the busy check or clobber another live session.
        if let Err(r) = self.reserve_accepting_screen(&offer.session_id).await {
            return reject(r);
        }

        let res = self
            .start_host_custody(
                &offer,
                validated.expected_viewer_control,
                validated.expected_viewer_media,
                viewer_legs,
                validated.requested_interactive,
                &source_mode,
                source_explicit_display,
                &permissions,
                peer_daemon_id,
            )
            .await;
        {
            let mut st = self.state.lock().await;
            if st.accepting_screen_session.as_deref() == Some(offer.session_id.as_str()) {
                st.accepting_screen_session = None;
            }
        }
        match res {
            Ok(started) => SeatResponse::ScreenAnswer {
                answer: ScreenShareAnswer {
                    protocol_version: SEAT_PROTOCOL_VERSION,
                    session_id: offer.session_id,
                    pin_scheme: offer.pin_scheme,
                    direction: offer.direction,
                    host_node_id: started.host_node_id,
                    host_media_node_id: Some(started.host_media_node_id),
                    host_label: self.host_name.clone(),
                    source_mode,
                    permissions: started.permissions,
                    allow_input: started.permissions == ScreenPermission::Interactive,
                    control_candidates: started.control_candidates,
                    media_candidates: started.media_candidates,
                    candidates: Vec::new(),
                    topology,
                    readiness: SeatReadiness::Ready,
                    os_permissions: permissions,
                    iroh: started.iroh,
                    relay: started.relay,
                },
            },
            Err(r) => reject(r),
        }
    }

    /// Bind a Tier 3 sovereign `iroh` rig for every `ViewerDialsHost` offer whenever the host
    /// operator enabled Tier 3 (`PLUGGED_IN_IROH_WAN` / `PLUGGED_IN_IROH_RELAY_URLS`), even when
    /// the viewer's offer omits `relay` and `iroh` (`swd` sends neither). Relay URLs come from
    /// the host options, else from a valid sovereign `offer.relay`. Without any relay URL the
    /// rig is unreachable over Seat v2 JSON (no socket addresses on the wire), so it is skipped.
    /// Failures degrade to `quinn`-only (never fatal).
    async fn bind_iroh_tier(&self, offer: &ScreenShareOffer) -> Option<HostIrohTier> {
        let opts = &self.options.iroh_tier;
        if !opts.enabled || offer.direction != ScreenDialDirection::ViewerDialsHost {
            return None;
        }
        let offer_relay = offer
            .relay
            .as_ref()
            .filter(|d| !d.urls.is_empty() && d.validate().is_ok())
            .cloned();
        let Some(relay) = opts.relay_descriptor().or(offer_relay) else {
            eprintln!(
                "[plugged-in-seat] tier3 iroh enabled but no sovereign relay URL configured (quinn-only)"
            );
            return None;
        };
        let mut cfg = if self.options.loopback_only {
            IrohDualRigConfig::loopback_direct()
        } else {
            IrohDualRigConfig::default()
        };
        cfg.vo_relay_config = IrohRelayConfig::Custom(relay.urls.clone());
        cfg.vi_relay_config = IrohRelayConfig::Custom(relay.urls.clone());
        cfg.relay_auth_token = IrohRelayAuthToken::from_option(relay.admission_token.as_deref());
        cfg.media_relay_policy = MediaRelayPolicy::from_relay_fallback(opts.fallback);
        let rig = match IrohDualRig::bind(cfg).await {
            Ok(rig) => rig,
            Err(e) => {
                eprintln!("[plugged-in-seat] tier3 iroh rig bind failed (quinn-only): {e}");
                return None;
            }
        };
        let (expected_vo, expected_vi) = offer.iroh.as_ref().map_or((None, None), |b| {
            (
                IrohEndpointId::from_hex(&b.vo_endpoint_id).ok(),
                IrohEndpointId::from_hex(&b.vi_endpoint_id).ok(),
            )
        });
        Some(HostIrohTier {
            rig: Arc::new(rig),
            expected_vo,
            expected_vi,
            relay,
        })
    }

    async fn reserve_accepting_screen(&self, session_id: &str) -> Result<(), Reject> {
        let mut st = self.state.lock().await;
        if st
            .active_screen
            .as_ref()
            .is_some_and(|s| !s.running.load(Ordering::Acquire))
        {
            st.active_screen = None;
        }
        if let Some(ref in_flight) = st.accepting_screen_session
            && in_flight != session_id
        {
            return Err((
                "busy",
                format!("another screen-sharing accept ({in_flight}) is already in progress"),
            ));
        }
        if let Some(ref active) = st.active_screen
            && active.session_id != session_id
        {
            return Err((
                "busy",
                format!(
                    "screen sharing session ({}) is already active on this seat",
                    active.session_id
                ),
            ));
        }
        st.accepting_screen_session = Some(session_id.to_owned());
        Ok(())
    }

    /// Bind the host's two legs for `offer.direction`, spawn the custody task, and install it
    /// as the active screen session.
    #[allow(clippy::too_many_arguments)]
    async fn start_host_custody(
        &self,
        offer: &ScreenShareOffer,
        expected_viewer_control: NodeId,
        expected_viewer_media: NodeId,
        viewer_legs: Option<(OrderedCandidates, OrderedCandidates)>,
        requested_interactive: bool,
        source_mode: &str,
        source_explicit_display: bool,
        os_permissions: &plugged_in_protocol::PermissionReport,
        peer_daemon_id: Option<String>,
    ) -> Result<HostCustodyStarted, Reject> {
        // Host-authoritative scope: downgrade to ViewOnly when injection is not permitted.
        let granted_allow_input = requested_interactive
            && (!self.options.inject_to_os
                || os_permissions.is_granted(PermissionKind::Accessibility));
        let granted_permissions = if granted_allow_input {
            ScreenPermission::Interactive
        } else {
            ScreenPermission::ViewOnly
        };
        let bind_addr = SocketAddr::new(self.bind_ip(), 0);

        let (legs, control_candidates, media_candidates) = match viewer_legs {
            None => {
                let control = QuicPeer::bind_mutual_pinned(
                    bind_addr,
                    PathKind::DirectLan,
                    TrafficClass::InteractiveVoice,
                    BufferProfile::Input,
                    expected_viewer_control,
                )
                .map_err(|e| {
                    (
                        "screen_host_bind_failed",
                        format!("failed to bind mutually-pinned VO control listener: {e}"),
                    )
                })?;
                let media = match QuicPeer::bind_mutual_pinned(
                    bind_addr,
                    PathKind::DirectLan,
                    TrafficClass::InteractiveVideo,
                    BufferProfile::Media,
                    expected_viewer_media,
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        control.close();
                        return Err((
                            "screen_host_bind_failed",
                            format!("failed to bind mutually-pinned VI media listener: {e}"),
                        ));
                    }
                };
                let (ctrl_c, media_c) = self.paired_candidates(&control, &media).await;
                let slot = SingleUseBindSlot::new(&offer.session_id, &offer.session_binding_token);
                let (slot, ok_cands) = match slot {
                    Ok(s) => (s, !ctrl_c.is_empty() && !media_c.is_empty()),
                    Err(e) => {
                        control.close();
                        media.close();
                        return Err(("invalid_offer", format!("cannot arm bind slot: {e}")));
                    }
                };
                if !ok_cands {
                    control.close();
                    media.close();
                    return Err((
                        "no_candidates",
                        "no reachable local candidates for the host VO + VI listeners".into(),
                    ));
                }
                let accept_timeout =
                    Duration::from_secs(offer.ttl_secs.clamp(5, 60).saturating_add(15));
                let iroh = self.bind_iroh_tier(offer).await;
                (
                    HostLegs::Listen {
                        control: Arc::new(control),
                        media: Arc::new(media),
                        slot: Arc::new(slot),
                        timeout: accept_timeout,
                        token: offer.session_binding_token.clone(),
                        iroh,
                    },
                    ctrl_c,
                    media_c,
                )
            }
            Some((viewer_control, viewer_media)) => {
                let control = QuicPeer::bind_client_only(
                    bind_addr,
                    TrafficClass::InteractiveVoice,
                    BufferProfile::Input,
                )
                .map_err(|e| {
                    (
                        "screen_host_bind_failed",
                        format!("failed to bind VO control dialer: {e}"),
                    )
                })?;
                let media = match QuicPeer::bind_client_only(
                    bind_addr,
                    TrafficClass::InteractiveVideo,
                    BufferProfile::Media,
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        control.close();
                        return Err((
                            "screen_host_bind_failed",
                            format!("failed to bind VI media dialer: {e}"),
                        ));
                    }
                };
                (
                    HostLegs::Dial {
                        control: Arc::new(control),
                        media: Arc::new(media),
                        control_candidates: viewer_control,
                        media_candidates: viewer_media,
                        expected_control: expected_viewer_control,
                        expected_media: expected_viewer_media,
                        session_id: offer.session_id.clone(),
                        token: offer.session_binding_token.clone(),
                    },
                    Vec::new(),
                    Vec::new(),
                )
            }
        };

        let (iroh_block, relay_block) = legs.iroh_advertisement();
        let host_iroh_rig = legs.iroh_rig();
        let (control_peer, media_peer) = legs.peers();
        let host_node_id = control_peer.node_id().to_hex();
        let host_media_node_id = media_peer.node_id().to_hex();
        let local_addr = control_peer
            .local_addr()
            .map_or_else(|_| bind_addr.to_string(), |a| a.to_string());

        #[cfg(target_os = "linux")]
        let (sound_binding, sound_session, sound_auth) = (
            offer.session_binding_token.clone(),
            offer.session_id.clone(),
            self.auth_policy.clone(),
        );
        let host_source = if self.options.capture_os {
            HostSourceMode::from_wire_str(source_mode)
        } else {
            HostSourceMode::Synthetic
        };
        let host_lease = Arc::clone(&self.lease);
        let use_noop_injector = !self.options.inject_to_os;
        let injector_factory = if granted_permissions == ScreenPermission::Interactive {
            self.injector_factory.clone()
        } else {
            None
        };

        let peer_addr_slot: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
        let connected = Arc::new(AtomicBool::new(false));
        let running = Arc::new(AtomicBool::new(true));
        let stats = Arc::new(PinnedHostStats::new());
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        // Bounded host-side flight recorder (closes `telemetry: None`) with a session-scoped
        // stress controller so `STRS` directives never leak into other sessions.
        let stress = StressController::new_shared();
        let flight = Arc::new(SessionFlightRecorder::new("host", Arc::clone(&stress)));
        let flight_task = Arc::clone(&flight);
        let relay_clamp = Arc::new(RelayClampGovernor::new(self.options.iroh_tier.fallback));
        let diagnostics_stress = self.options.diagnostics_stress;
        let resolved_mode = SourceMode::parse(source_mode).unwrap_or_default();
        let physical_wake_policy =
            PhysicalWakePolicy::from_env().for_source(resolved_mode, source_explicit_display);

        let peer_slot_task = Arc::clone(&peer_addr_slot);
        let conn_task = Arc::clone(&connected);
        let run_task = Arc::clone(&running);
        let stats_task = Arc::clone(&stats);
        let power_task = self.power.clone();
        let network_task = self.network.clone();
        let (control_handle, media_handle) = legs.peer_handles();
        let restore_task = self.display_restore_hook.clone();
        let task = tokio::spawn(async move {
            let prestarted_capture = PrestartedMonitorCapture::try_start(host_source, None);
            let established = {
                let establish = legs.establish(network_task.as_ref());
                tokio::pin!(establish);
                tokio::select! {
                    biased;
                    () = wait_for_shutdown(&mut shutdown_rx) => None,
                    res = &mut establish => match res {
                        Ok(pair) => Some(pair),
                        Err(e) => {
                            eprintln!("[plugged-in-seat] screen host legs not established: {e}");
                            None
                        }
                    },
                }
            };
            if let Some(pair) = established {
                let iroh_rig = host_iroh_rig.filter(|_| pair.is_iroh());
                let (control_session, media_session) = pair.into_legs(&stress);
                let sampler = spawn_waterfall_sampler(
                    Arc::clone(&flight_task),
                    Arc::clone(&stats_task),
                    shutdown_rx.clone(),
                );
                *peer_slot_task
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                    Some(control_session.remote_addr());
                conn_task.store(true, Ordering::Release);
                let custom_injector = injector_factory.as_ref().map(|make| make());
                let config = PinnedHostConfig {
                    control_session: control_session.clone(),
                    media_session: media_session.clone(),
                    source: host_source,
                    permissions: granted_permissions,
                    seat_lease: Some(Arc::clone(&host_lease)),
                    use_noop_injector,
                    custom_injector,
                    telemetry: Some(flight_task.hub()),
                    shutdown: shutdown_rx.clone(),
                    stats: Arc::clone(&stats_task),
                    power: power_task,
                    physical_wake_policy,
                    network: network_task,
                    control_peer: Some(control_handle),
                    media_peer: Some(media_handle),
                    cursor_owner: None,
                    cursor_sampler: None,
                    bulk_pressure_feed: None,
                    bulk_workload: None,
                    target_bitrate_kbps: None,
                    high_entropy_synthetic: false,
                    vt_data_rate_limits_mode: VtDataRateLimitsMode::Default,
                    receiver_video_capability: None,
                    diagnostics_stress,
                    relay_clamp: Some(relay_clamp),
                    iroh_rig,
                };
                #[cfg(target_os = "linux")]
                let res = sound::run(
                    config,
                    prestarted_capture,
                    &sound_binding,
                    &sound_session,
                    &sound_auth,
                )
                .await;
                #[cfg(not(target_os = "linux"))]
                let res = plugged_in_session::run_pinned_host_streamer_prestarted(
                    config,
                    prestarted_capture,
                )
                .await;
                if let Err(err) = res {
                    eprintln!("[plugged-in-seat] pinned host streamer error: {err}");
                }
                control_session.close();
                media_session.close();
                sampler.abort();
                run_display_restore(restore_task.as_ref()).await;
            }
            conn_task.store(false, Ordering::Release);
            run_task.store(false, Ordering::Release);
            legs.close_all().await;
        });

        self.install_active_screen(ActiveScreenSessionRuntime {
            session_id: offer.session_id.clone(),
            peer_daemon_id,
            peer_label: offer.viewer_label.clone(),
            role: "host".into(),
            source_mode: source_mode.to_owned(),
            allow_input: granted_allow_input,
            local_addr,
            peer_addr: peer_addr_slot,
            connected,
            running,
            stats,
            shutdown_tx,
            task,
            flight: Some(Arc::clone(&flight)),
        })
        .await;
        self.state.lock().await.last_flight = Some((offer.session_id.clone(), flight));

        Ok(HostCustodyStarted {
            host_node_id,
            host_media_node_id,
            permissions: granted_permissions,
            control_candidates,
            media_candidates,
            iroh: iroh_block,
            relay: relay_block,
        })
    }

    /// Viewer side: validate the host's v2 answer against the pending offer, record the viewer
    /// lease, and return a [`ViewerSessionGrant`]. Agent-owned viewers also establish both legs.
    #[allow(clippy::too_many_lines)]
    async fn handle_commit_screen_viewer(
        &self,
        session_id: &str,
        answer: ScreenShareAnswer,
    ) -> SeatResponse {
        let validated = match self.validate_screen_answer(session_id, &answer) {
            Ok(v) => v,
            Err(r) => return reject(r),
        };

        let (pending, prev_screen) = {
            let mut st = self.state.lock().await;
            let Some(ref p) = st.pending_screen_viewer else {
                return error_response(
                    "no_pending_offer",
                    "no pending screen viewer offer found (expired or already committed)",
                );
            };
            if p.session_id != session_id {
                return error_response(
                    "session_mismatch",
                    "commit session_id does not match pending screen viewer offer",
                );
            }
            if Instant::now() > p.expires_at {
                st.pending_screen_viewer = None;
                return error_response(
                    "expired_offer",
                    "pending screen viewer offer expired before commit",
                );
            }
            if p.direction != answer.direction {
                return error_response(
                    "invalid_answer",
                    format!(
                        "answer direction {:?} does not match offer direction {:?}",
                        answer.direction, p.direction
                    ),
                );
            }
            if p.pin_scheme != answer.pin_scheme {
                return error_response("invalid_answer", "answer pin_scheme does not match offer");
            }
            if p.permissions == ScreenPermission::ViewOnly
                && answer.permissions == ScreenPermission::Interactive
            {
                return error_response(
                    "invalid_answer",
                    "host answer escalated a view_only request to interactive",
                );
            }
            let Some(pending) = st.pending_screen_viewer.take() else {
                return error_response("no_pending_offer", "pending screen viewer offer vanished");
            };
            if matches!(pending.custody, ViewerCustody::AgentOwned(_)) {
                st.connecting_screen_session = Some(pending.session_id.clone());
            }
            let prev = st.active_screen.take();
            (pending, prev)
        };

        if let Some(prev) = prev_screen {
            prev.shutdown().await;
        }

        let (grant_control, grant_media) = match &validated.host_candidates {
            Some((c, m)) => (to_candidate_addrs(c), to_candidate_addrs(m)),
            None => (
                pending.viewer_control_candidates.clone(),
                pending.viewer_media_candidates.clone(),
            ),
        };
        let grant = ViewerSessionGrant {
            session_id: pending.session_id.clone(),
            host_label: answer.host_label.clone(),
            host_node_id: validated.host_control.to_hex(),
            host_media_node_id: Some(validated.host_media.to_hex()),
            pin_scheme: pending.pin_scheme,
            direction: pending.direction,
            permissions: answer.permissions,
            control_candidates: grant_control,
            media_candidates: grant_media,
            session_binding_token: pending.session_binding_token.clone(),
            expires_at_unix_s: pending.expires_at_unix_s,
            carrier_tier: None,
            iroh: answer.iroh.clone(),
            relay: answer.relay.clone(),
        };
        let allow_input = answer.permissions == ScreenPermission::Interactive;
        let label = pending.peer_label.clone();
        let source_mode = pending.source_mode.clone();

        let PendingScreenViewerOffer {
            session_id: pending_session_id,
            peer_daemon_id,
            custody,
            ..
        } = pending;

        match custody {
            ViewerCustody::Delegated => {
                // The presentation process owns both legs; record the viewer lease so
                // `StopScreenSession` / `Status` see it.
                let peer_addr = grant
                    .control_candidates
                    .first()
                    .map(|c| c.addr)
                    .filter(|_| grant.direction == ScreenDialDirection::ViewerDialsHost);
                let connected = Arc::new(AtomicBool::new(true));
                let running = Arc::new(AtomicBool::new(true));
                let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
                let conn_task = Arc::clone(&connected);
                let run_task = Arc::clone(&running);
                let task = tokio::spawn(async move {
                    wait_for_shutdown(&mut shutdown_rx).await;
                    conn_task.store(false, Ordering::Release);
                    run_task.store(false, Ordering::Release);
                });
                self.install_active_screen(ActiveScreenSessionRuntime {
                    session_id: pending_session_id,
                    peer_daemon_id,
                    peer_label: label.clone(),
                    role: "viewer".into(),
                    source_mode: source_mode.clone(),
                    allow_input,
                    local_addr: "delegated".into(),
                    peer_addr: Arc::new(Mutex::new(peer_addr)),
                    connected,
                    running,
                    stats: Arc::new(PinnedHostStats::new()),
                    shutdown_tx,
                    task,
                    flight: Default::default(),
                })
                .await;
                SeatResponse::ScreenCommitted {
                    connected: true,
                    message: format!(
                        "Granted delegated dual-channel screen viewer for {label} ({source_mode}, {:?}, {:?})",
                        grant.direction, grant.permissions
                    ),
                    viewer_grant: Some(grant),
                }
            }
            ViewerCustody::AgentOwned(transport) => {
                let local_addr = transport
                    .peers()
                    .0
                    .local_addr()
                    .map_or_else(|_| "unbound".to_owned(), |a| a.to_string());
                let established = tokio::time::timeout(
                    COMMIT_DIAL_DEADLINE + Duration::from_secs(1),
                    establish_viewer_legs(&transport, &grant, &validated, self.network.as_ref()),
                )
                .await;
                let failure = match established {
                    Ok(Ok(legs)) => Ok(legs),
                    Ok(Err(e)) => Err((
                        "screen_dial_failed",
                        format!("failed to establish pinned VO + VI viewer legs: {e}"),
                    )),
                    Err(_) => Err((
                        "dial_timeout",
                        "timed out establishing pinned VO + VI viewer legs".to_owned(),
                    )),
                };
                let (control, media, peer) = match failure {
                    Ok(legs) => legs,
                    Err(r) => {
                        let mut st = self.state.lock().await;
                        if st.connecting_screen_session.as_deref() == Some(session_id) {
                            st.connecting_screen_session = None;
                        }
                        drop(st);
                        close_transport(&transport);
                        return reject(r);
                    }
                };

                // Check if StopScreenSession cancelled this in-flight commit while connecting.
                {
                    let mut st = self.state.lock().await;
                    if st.connecting_screen_session.as_deref() != Some(session_id) {
                        control.close();
                        media.close();
                        close_transport(&transport);
                        return error_response(
                            "cancelled",
                            "screen session was stopped while connecting",
                        );
                    }
                    st.connecting_screen_session = None;
                }

                let connected = Arc::new(AtomicBool::new(true));
                let running = Arc::new(AtomicBool::new(true));
                let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
                let conn_task = Arc::clone(&connected);
                let run_task = Arc::clone(&running);
                let task = tokio::spawn(async move {
                    tokio::select! {
                        () = wait_for_shutdown(&mut shutdown_rx) => {}
                        () = control.closed() => {}
                        () = media.closed() => {}
                    }
                    control.close();
                    media.close();
                    conn_task.store(false, Ordering::Release);
                    run_task.store(false, Ordering::Release);
                    close_transport(&transport);
                });

                self.install_active_screen(ActiveScreenSessionRuntime {
                    session_id: pending_session_id,
                    peer_daemon_id,
                    peer_label: label.clone(),
                    role: "viewer".into(),
                    source_mode: source_mode.clone(),
                    allow_input,
                    local_addr,
                    peer_addr: Arc::new(Mutex::new(Some(peer))),
                    connected,
                    running,
                    stats: Arc::new(PinnedHostStats::new()),
                    shutdown_tx,
                    task,
                    flight: Default::default(),
                })
                .await;

                SeatResponse::ScreenCommitted {
                    connected: true,
                    message: format!(
                        "Connected mutually pinned dual-channel screen viewer to {label} ({source_mode} via {peer})"
                    ),
                    viewer_grant: Some(grant),
                }
            }
        }
    }

    /// Stateless v2 answer checks (before touching the pending offer).
    fn validate_screen_answer(
        &self,
        session_id: &str,
        answer: &ScreenShareAnswer,
    ) -> Result<ValidatedScreenAnswer, Reject> {
        if answer.protocol_version != SEAT_PROTOCOL_VERSION {
            return Err((
                "protocol_mismatch",
                format!(
                    "unsupported screen answer protocol version {} (screen sharing requires {SEAT_PROTOCOL_VERSION})",
                    answer.protocol_version
                ),
            ));
        }
        if !answer.candidates.is_empty() {
            return Err((
                "invalid_answer",
                "legacy single-array candidates are rejected in v2 screen answers".into(),
            ));
        }
        if answer.session_id != session_id {
            return Err((
                "session_mismatch",
                format!(
                    "screen answer session_id '{}' does not match commit session_id '{session_id}'",
                    answer.session_id
                ),
            ));
        }
        if let Some(relay) = &answer.relay {
            relay
                .validate()
                .map_err(|e| ("forbidden_relay", e.to_string()))?;
        }
        if let Some(iroh) = &answer.iroh {
            iroh.validate()
                .map_err(|e| ("invalid_iroh_endpoints", e.to_string()))?;
        }
        if answer.readiness != SeatReadiness::Ready {
            return Err((
                "remote_not_ready",
                format!(
                    "remote screen host {} is not ready ({:?})",
                    answer.host_label, answer.readiness
                ),
            ));
        }
        let host_control = NodeId::from_hex(&answer.host_node_id)
            .map_err(|e| ("invalid_answer", format!("invalid host_node_id: {e}")))?;
        let host_media = answer
            .host_media_node_id
            .as_deref()
            .map(NodeId::from_hex)
            .transpose()
            .map_err(|e| ("invalid_answer", format!("invalid host_media_node_id: {e}")))?
            .unwrap_or(host_control);
        require_active_pin_scheme(answer.pin_scheme)?;
        if answer.permissions == ScreenPermission::Interactive && !answer.allow_input {
            return Err((
                "invalid_answer",
                "permissions=interactive is inconsistent with allow_input=false".into(),
            ));
        }
        let host_candidates = match answer.direction {
            // Iroh-only WAN grant: no `quinn` candidates, but a dialable `iroh` block (its
            // relay URLs possibly supplied by the answer's relay descriptor).
            ScreenDialDirection::ViewerDialsHost
                if answer.control_candidates.is_empty()
                    && answer.media_candidates.is_empty()
                    && answer.iroh.is_some() =>
            {
                let block = answer
                    .iroh
                    .clone()
                    .unwrap_or_default()
                    .with_relay_fallback(answer.relay.as_ref());
                block
                    .validate_dialable()
                    .map_err(|e| ("invalid_iroh_endpoints", e.to_string()))?;
                Some((Vec::new(), Vec::new()))
            }
            ScreenDialDirection::ViewerDialsHost => Some(
                validate_role_candidates(
                    &answer.control_candidates,
                    &answer.media_candidates,
                    self.options.loopback_only,
                )
                .map_err(|e| ("invalid_answer", e))?,
            ),
            ScreenDialDirection::HostDialsViewer => {
                if !answer.control_candidates.is_empty() || !answer.media_candidates.is_empty() {
                    return Err((
                        "invalid_answer",
                        "host_dials_viewer answers must not carry host candidates".into(),
                    ));
                }
                None
            }
        };
        Ok(ValidatedScreenAnswer {
            host_control,
            host_media,
            host_candidates,
        })
    }

    async fn handle_stop_screen_session(&self, session_id: Option<&str>) -> SeatResponse {
        let (to_stop, cancelled_connecting) = {
            let mut st = self.state.lock().await;
            match session_id {
                Some(expected) => {
                    if st
                        .pending_screen_viewer
                        .as_ref()
                        .is_some_and(|p| p.session_id == expected)
                    {
                        st.pending_screen_viewer = None;
                    }
                    let cancelled = if st.connecting_screen_session.as_deref() == Some(expected) {
                        st.connecting_screen_session = None;
                        true
                    } else {
                        false
                    };
                    if st
                        .active_screen
                        .as_ref()
                        .is_some_and(|a| a.session_id == expected)
                    {
                        (st.active_screen.take(), cancelled)
                    } else if cancelled {
                        (None, true)
                    } else {
                        return SeatResponse::Ok {
                            message: "Screen session already inactive".into(),
                        };
                    }
                }
                None => {
                    st.pending_screen_viewer = None;
                    let cancelled = st.connecting_screen_session.take().is_some();
                    (st.active_screen.take(), cancelled)
                }
            }
        };
        if let Some(screen) = to_stop {
            screen.shutdown().await;
            SeatResponse::Ok {
                message: "Screen session stopped cleanly".into(),
            }
        } else if cancelled_connecting {
            SeatResponse::Ok {
                message: "Cancelled in-flight screen session".into(),
            }
        } else {
            SeatResponse::Ok {
                message: "No active screen session".into(),
            }
        }
    }
}

struct HostCustodyStarted {
    host_node_id: String,
    host_media_node_id: String,
    permissions: ScreenPermission,
    control_candidates: Vec<CandidateAddr>,
    media_candidates: Vec<CandidateAddr>,
    iroh: Option<IrohSessionEndpoints>,
    relay: Option<RelayDescriptor>,
}

/// Tier 3 rig bound for one host session plus the viewer's expected `VO` / `VI` ids.
struct HostIrohTier {
    rig: Arc<IrohDualRig>,
    expected_vo: Option<IrohEndpointId>,
    expected_vi: Option<IrohEndpointId>,
    /// Sovereign relay set (and admission token) the rig was bound with.
    relay: RelayDescriptor,
}

/// 10 Hz host waterfall sampler feeding the session flight recorder until shutdown.
fn spawn_waterfall_sampler(
    flight: Arc<SessionFlightRecorder>,
    stats: Arc<PinnedHostStats>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let started = Instant::now();
        let mut last_frames = stats.frames_sent();
        loop {
            tokio::select! {
                biased;
                () = wait_for_shutdown(&mut shutdown_rx) => return,
                _ = tick.tick() => {}
            }
            let frames = stats.frames_sent();
            let fps = (frames.saturating_sub(last_frames)) as f32 * 10.0;
            last_frames = frames;
            let tier = stats.carrier_tier();
            flight.record_waterfall(WaterfallSnapshot {
                ts_us: u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
                bitrate_kbps: stats.bitrate_kbps(),
                fps,
                dropped_frames: stats.oversized_datagram_drops(),
                carrier_tier: tier,
                relayed_low_bandwidth: stats.is_relayed_low_bandwidth(),
                ..WaterfallSnapshot::default()
            });
        }
    })
}

struct ValidatedScreenAnswer {
    host_control: NodeId,
    host_media: NodeId,
    /// Sanitized host `(VO, VI)` dial candidates (`ViewerDialsHost` only).
    host_candidates: Option<(OrderedCandidates, OrderedCandidates)>,
}

/// Host-side endpoints for one screen session's two legs.
enum HostLegs {
    /// `ViewerDialsHost`: two mutually-pinned listeners verifying single-use bind proofs.
    Listen {
        control: Arc<QuicPeer>,
        media: Arc<QuicPeer>,
        slot: Arc<SingleUseBindSlot>,
        timeout: Duration,
        token: String,
        /// Optional Tier 3 sovereign `iroh` rig sharing `slot` with the `quinn` listeners.
        iroh: Option<HostIrohTier>,
    },
    /// `HostDialsViewer`: two client-only dialers proving the token to the viewer listeners.
    Dial {
        control: Arc<QuicPeer>,
        media: Arc<QuicPeer>,
        control_candidates: OrderedCandidates,
        media_candidates: OrderedCandidates,
        expected_control: NodeId,
        expected_media: NodeId,
        session_id: String,
        token: String,
    },
}

impl HostLegs {
    fn peers(&self) -> (&QuicPeer, &QuicPeer) {
        match self {
            Self::Listen { control, media, .. } | Self::Dial { control, media, .. } => {
                (control, media)
            }
        }
    }

    /// Shared handles to the `VO` / `VI` endpoints, rebound on wake / network change.
    fn peer_handles(&self) -> (Arc<QuicPeer>, Arc<QuicPeer>) {
        match self {
            Self::Listen { control, media, .. } | Self::Dial { control, media, .. } => {
                (Arc::clone(control), Arc::clone(media))
            }
        }
    }

    /// Seat v2 `iroh` grant block + relay descriptor advertised in the answer.
    fn iroh_advertisement(&self) -> (Option<IrohSessionEndpoints>, Option<RelayDescriptor>) {
        match self {
            Self::Listen {
                iroh: Some(tier), ..
            } => {
                let mut block = tier
                    .rig
                    .session_endpoints(tier.relay.admission_token.clone());
                block.relay_urls.clone_from(&tier.relay.urls);
                (Some(block), Some(tier.relay.clone()))
            }
            _ => (None, None),
        }
    }

    /// Shared handle to the Tier 3 rig (rebound on host network changes).
    fn iroh_rig(&self) -> Option<Arc<IrohDualRig>> {
        match self {
            Self::Listen {
                iroh: Some(tier), ..
            } => Some(Arc::clone(&tier.rig)),
            _ => None,
        }
    }

    /// Establish + bind BOTH legs concurrently (`VO` control and `VI` media). `Listen` races
    /// Tiers 1/2 (`quinn`) against Tier 3 (`iroh`) over one shared single-use bind slot.
    async fn establish(
        &self,
        network: Option<&Arc<NetworkCoordinator>>,
    ) -> Result<LegPair, String> {
        match self {
            Self::Listen {
                control,
                media,
                slot,
                timeout,
                token,
                iroh,
            } => {
                accept_three_tier(
                    Some((control.as_ref(), media.as_ref())),
                    iroh.as_ref()
                        .map(|t| (t.rig.as_ref(), t.expected_vo, t.expected_vi)),
                    Arc::clone(slot),
                    token,
                    *timeout,
                )
                .await
            }
            Self::Dial {
                control,
                media,
                control_candidates,
                media_candidates,
                expected_control,
                expected_media,
                session_id,
                token,
            } => {
                let control_scopes = local_scope_ids(control_candidates, network);
                let media_scopes = local_scope_ids(media_candidates, network);
                let ((c, _, _), (m, _, _)) = tokio::try_join!(
                    dial_pinned_leg_with_scope_ids(
                        control,
                        control_candidates,
                        SessionRole::Input,
                        *expected_control,
                        session_id,
                        BindLegRole::Control,
                        token,
                        COMMIT_DIAL_DEADLINE,
                        &control_scopes,
                    ),
                    dial_pinned_leg_with_scope_ids(
                        media,
                        media_candidates,
                        SessionRole::Media,
                        *expected_media,
                        session_id,
                        BindLegRole::Media,
                        token,
                        COMMIT_DIAL_DEADLINE,
                        &media_scopes,
                    ),
                )?;
                Ok(LegPair::Quinn {
                    control: c,
                    media: m,
                })
            }
        }
    }

    fn close(&self) {
        let (c, m) = self.peers();
        c.close();
        m.close();
    }

    /// Close the `quinn` endpoints and any Tier 3 `iroh` rig.
    async fn close_all(&self) {
        self.close();
        if let Self::Listen {
            iroh: Some(tier), ..
        } = self
        {
            tier.rig.close().await;
        }
    }
}

fn close_transport(transport: &PinnedViewerTransport) {
    let (c, m) = transport.peers();
    c.close();
    m.close();
}

/// Agent-owned viewer: dial (`ViewerDialsHost`) or arm + accept (`HostDialsViewer`) BOTH legs.
async fn establish_viewer_legs(
    transport: &PinnedViewerTransport,
    grant: &ViewerSessionGrant,
    validated: &ValidatedScreenAnswer,
    network: Option<&Arc<NetworkCoordinator>>,
) -> Result<(PeerSession, PeerSession, SocketAddr), String> {
    let sid = grant.session_id.as_str();
    let token = grant.session_binding_token.as_str();
    match transport {
        PinnedViewerTransport::Dial {
            control_peer,
            media_peer,
        } => {
            let Some((ctrl_cands, media_cands)) = validated.host_candidates.as_ref() else {
                return Err("viewer_dials_host answer carried no host candidates".into());
            };
            if ctrl_cands.is_empty() || media_cands.is_empty() {
                return Err(
                    "iroh-only grant (no quinn host candidates) requires the delegated pinned viewer"
                        .into(),
                );
            }
            let control_scopes = local_scope_ids(ctrl_cands, network);
            let media_scopes = local_scope_ids(media_cands, network);
            let ((control, addr, _), (media, _, _)) = tokio::try_join!(
                dial_pinned_leg_with_scope_ids(
                    control_peer,
                    ctrl_cands,
                    SessionRole::Input,
                    validated.host_control,
                    sid,
                    BindLegRole::Control,
                    token,
                    COMMIT_DIAL_DEADLINE,
                    &control_scopes,
                ),
                dial_pinned_leg_with_scope_ids(
                    media_peer,
                    media_cands,
                    SessionRole::Media,
                    validated.host_media,
                    sid,
                    BindLegRole::Media,
                    token,
                    COMMIT_DIAL_DEADLINE,
                    &media_scopes,
                ),
            )?;
            Ok((control, media, addr))
        }
        PinnedViewerTransport::ListenLateArmed {
            control_peer,
            control_pin,
            media_peer,
            media_pin,
        } => {
            control_pin
                .arm(grant.pin_scheme, validated.host_control)
                .map_err(|e| format!("arm control listener: {e}"))?;
            media_pin
                .arm(grant.pin_scheme, validated.host_media)
                .map_err(|e| format!("arm media listener: {e}"))?;
            let slot = Arc::new(
                SingleUseBindSlot::new(sid, token).map_err(|e| format!("bind slot: {e}"))?,
            );
            let (control, media) = tokio::try_join!(
                accept_pinned_leg(
                    control_peer,
                    BindLegRole::Control,
                    Arc::clone(&slot),
                    COMMIT_DIAL_DEADLINE,
                ),
                accept_pinned_leg(media_peer, BindLegRole::Media, slot, COMMIT_DIAL_DEADLINE),
            )?;
            let addr = control.remote_addr();
            Ok((control, media, addr))
        }
    }
}

/// Stateless v2 screen-offer validation (ADR-004 §1/§3): fails closed on anything but v2.
fn validate_screen_offer(offer: &ScreenShareOffer) -> Result<ValidatedScreenOffer, Reject> {
    if offer.protocol_version != SEAT_PROTOCOL_VERSION {
        return Err((
            "protocol_mismatch",
            format!(
                "unsupported screen offer protocol version {} (screen sharing requires {SEAT_PROTOCOL_VERSION})",
                offer.protocol_version
            ),
        ));
    }
    if offer.session_id.trim().is_empty() {
        return Err((
            "invalid_offer",
            "screen offer session_id must not be empty".into(),
        ));
    }
    if !offer.candidates.is_empty() {
        return Err((
            "invalid_offer",
            "legacy single-array candidates are rejected in v2 screen offers".into(),
        ));
    }
    if !is_valid_session_binding_token(&offer.session_binding_token) {
        return Err((
            "invalid_offer",
            "session_binding_token must be 32 lowercase hex characters".into(),
        ));
    }
    if offer.expires_at_unix_s > 0
        && now_unix_secs()
            > offer
                .expires_at_unix_s
                .saturating_add(OFFER_CLOCK_SKEW_SECS)
    {
        return Err((
            "expired_offer",
            "screen offer expired before acceptance".into(),
        ));
    }
    require_active_pin_scheme(offer.pin_scheme)?;
    if let Some(relay) = &offer.relay {
        relay
            .validate()
            .map_err(|e| ("forbidden_relay", e.to_string()))?;
    }
    if let Some(iroh) = &offer.iroh {
        iroh.validate()
            .map_err(|e| ("invalid_iroh_endpoints", e.to_string()))?;
    }
    if offer.permissions == ScreenPermission::Interactive && !offer.allow_input {
        return Err((
            "invalid_offer",
            "permissions=interactive is inconsistent with allow_input=false".into(),
        ));
    }
    let expected_viewer_control = NodeId::from_hex(&offer.viewer_node_id)
        .map_err(|e| ("invalid_offer", format!("invalid viewer_node_id: {e}")))?;
    let expected_viewer_media = offer
        .viewer_media_node_id
        .as_deref()
        .map(NodeId::from_hex)
        .transpose()
        .map_err(|e| {
            (
                "invalid_offer",
                format!("invalid viewer_media_node_id: {e}"),
            )
        })?
        .unwrap_or(expected_viewer_control);
    if offer.direction == ScreenDialDirection::ViewerDialsHost
        && (!offer.control_candidates.is_empty() || !offer.media_candidates.is_empty())
    {
        return Err((
            "invalid_offer",
            "viewer_dials_host offers must not carry viewer candidates".into(),
        ));
    }
    Ok(ValidatedScreenOffer {
        expected_viewer_control,
        expected_viewer_media,
        source_mode: normalize_screen_source(&offer.source_mode).to_owned(),
        requested_interactive: offer.permissions == ScreenPermission::Interactive
            && offer.allow_input,
    })
}

/// Validate a `(control, media)` candidate pair: disjoint `SocketAddr`s and at least one
/// sanitized dialable candidate per role.
fn validate_role_candidates(
    control: &[CandidateAddr],
    media: &[CandidateAddr],
    loopback_only: bool,
) -> Result<(OrderedCandidates, OrderedCandidates), String> {
    if let Some(c) = control
        .iter()
        .find(|c| media.iter().any(|m| m.addr == c.addr))
    {
        return Err(format!(
            "control and media candidates overlap on {} (each leg needs its own port)",
            c.addr
        ));
    }
    let ctrl = filter_ordered_candidates(control, loopback_only);
    if ctrl.is_empty() {
        return Err("no valid control (VO) candidates".into());
    }
    let med = filter_ordered_candidates(media, loopback_only);
    if med.is_empty() {
        return Err("no valid media (VI) candidates".into());
    }
    Ok((ctrl, med))
}

fn to_candidate_addrs(list: &[(SocketAddr, PathKind)]) -> Vec<CandidateAddr> {
    list.iter()
        .map(|(addr, path)| CandidateAddr {
            addr: *addr,
            kind: match path {
                PathKind::DirectLan => CandidateKind::DirectLan,
                PathKind::Tailscale => CandidateKind::Tailscale,
            },
        })
        .collect()
}

/// Resolve once `rx` reads `true` (or its sender is dropped).
async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow_and_update() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}

fn normalize_screen_source(raw: &str) -> &'static str {
    // `auto` is resolved host-side against live per-source readiness at accept time.
    if SourceMode::parse(raw) == Some(SourceMode::Auto) {
        return SourceMode::Auto.as_str();
    }
    HostSourceMode::from_wire_str(raw).as_wire_str()
}

/// Sanitize and order dial candidates: ULA/GUA/RFC 1918 `direct_lan` first, link-local
/// `direct_lan` next, Tailscale last; deduplicated and capped at [`MAX_CANDIDATES`].
fn filter_ordered_candidates(
    candidates: &[CandidateAddr],
    loopback_only: bool,
) -> OrderedCandidates {
    let mut ranked: Vec<(u8, SocketAddr, PathKind)> = Vec::new();
    for c in candidates {
        if !candidate_allowed(c, loopback_only) || ranked.iter().any(|(_, a, _)| *a == c.addr) {
            continue;
        }
        let (rank, path) = match c.kind {
            CandidateKind::DirectLan if is_link_local_ip(c.addr.ip()) => (1, PathKind::DirectLan),
            CandidateKind::DirectLan => (0, PathKind::DirectLan),
            CandidateKind::Tailscale => (2, PathKind::Tailscale),
        };
        ranked.push((rank, c.addr, path));
    }
    ranked.sort_by_key(|(rank, _, _)| *rank);
    ranked
        .into_iter()
        .take(MAX_CANDIDATES)
        .map(|(_, addr, path)| (addr, path))
        .collect()
}

fn candidate_allowed(c: &CandidateAddr, loopback_only: bool) -> bool {
    let ip = c.addr.ip();
    if c.addr.port() == 0 || ip.is_unspecified() || ip.is_multicast() || is_metadata_ip(ip) {
        return false;
    }
    if loopback_only && ip.is_loopback() {
        return true;
    }
    match (c.kind, ip) {
        (CandidateKind::DirectLan, IpAddr::V4(v4)) => is_direct_lan_ipv4(v4),
        (CandidateKind::Tailscale, IpAddr::V4(v4)) => is_tailscale_cgnat(v4),
        (CandidateKind::DirectLan, IpAddr::V6(v6)) => is_direct_lan_ipv6(v6),
        (CandidateKind::Tailscale, IpAddr::V6(v6)) => is_tailscale_ipv6(v6),
    }
}

fn is_link_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// Cloud/container metadata endpoints that must never be dialed (SSRF guard).
fn is_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4 == Ipv4Addr::new(169, 254, 169, 254) || v4 == Ipv4Addr::new(169, 254, 170, 2)
        }
        IpAddr::V6(v6) => {
            v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| is_metadata_ip(IpAddr::V4(v4)))
        }
    }
}

fn is_tailscale_cgnat(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 100 && (octets[1] & 0xC0) == 64
}

fn is_tailscale_ipv6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0
}

/// RFC 1918 + link-local IPv4 (excluding metadata, CGNAT, loopback, broadcast, documentation).
fn is_direct_lan_ipv4(ip: Ipv4Addr) -> bool {
    (ip.is_private() || ip.is_link_local())
        && !is_tailscale_cgnat(ip)
        && !is_metadata_ip(IpAddr::V4(ip))
        && !ip.is_loopback()
        && !ip.is_broadcast()
        && !ip.is_multicast()
        && !ip.is_documentation()
}

/// ULA (`fc00::/7`, minus Tailscale and EC2 metadata), link-local (`fe80::/10`), and global
/// unicast (`2000::/3`, minus documentation, 6to4, and Teredo).
fn is_direct_lan_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.to_ipv4_mapped().is_some()
        || is_tailscale_ipv6(ip)
        || is_metadata_ip(IpAddr::V6(ip))
    {
        return false;
    }
    let s = ip.segments();
    let ula = (s[0] & 0xfe00) == 0xfc00;
    let link_local = (s[0] & 0xffc0) == 0xfe80;
    let documentation = s[0] == 0x2001 && s[1] == 0x0db8;
    let teredo = s[0] == 0x2001 && s[1] == 0;
    let six_to_four = s[0] == 0x2002;
    let gua = (s[0] & 0xe000) == 0x2000 && !documentation && !teredo && !six_to_four;
    ula || link_local || gua
}

/// Run the display restore hook (if any) on a blocking thread, waiting for it to finish.
async fn run_display_restore(hook: Option<&DisplayRestoreHook>) {
    let Some(hook) = hook else {
        return;
    };
    let hook = Arc::clone(hook);
    if let Err(e) = tokio::task::spawn_blocking(move || hook()).await {
        eprintln!("[plugged-in-seat] display restore hook failed: {e}");
    }
}

/// Next forwarded `SystemWillSleep` ack, or pending forever when no coordinator is attached.
async fn next_sleep_ack(rx: &mut Option<mpsc::UnboundedReceiver<SleepAck>>) -> Option<SleepAck> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

/// Serve [`SeatService`] over a user-private Unix domain socket, verifying every peer against the
/// startup [`SeatService::auth_policy`] (no environment reads per connection) and exiting cleanly
/// on `Yield` or `SIGTERM`/`SIGINT`.
///
/// With a [`PowerCoordinator`] attached, each `SystemWillSleep` stops active sessions and runs
/// the display restore hook via [`SeatService::shutdown_active`] before releasing this server's
/// [`SleepAck`] share.
pub async fn serve_seat_unix(
    service: Arc<SeatService>,
    std_listener: std::os::unix::net::UnixListener,
) -> Result<(), std::io::Error> {
    std_listener.set_nonblocking(true)?;
    let listener = UnixListener::from_std(std_listener)?;
    let mut shutdown_rx = service.subscribe_shutdown();
    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_UNIX_CLIENTS));

    // Keep the guard alive for the whole loop; dropping it (and the receiver) on exit releases
    // any still-queued acks so the OS is never left waiting.
    let (mut sleep_rx, _power_guard) = match service.power_coordinator() {
        Some(power) => {
            let (tx, rx) = mpsc::unbounded_channel::<SleepAck>();
            let guard = power.register_listener(move |event| {
                if let PowerEvent::SystemWillSleep { ack } = event {
                    let _ = tx.send(ack);
                }
            });
            (Some(rx), Some(guard))
        }
        None => (None, None),
    };

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            ack = next_sleep_ack(&mut sleep_rx) => {
                let Some(ack) = ack else {
                    sleep_rx = None;
                    continue;
                };
                service.shutdown_active().await;
                ack.acknowledge();
            }
            accept_res = listener.accept() => {
                let (stream, _) = match accept_res {
                    Ok(pair) => pair,
                    Err(e) => {
                        eprintln!("[plugged-in-seat] accept error: {e}");
                        continue;
                    }
                };
                if let Err(err) = verify_unix_peer_with_policy(
                    stream.as_raw_fd(),
                    service.auth_policy(),
                ) {
                    eprintln!("[plugged-in-seat] rejected unauthorized Unix peer: {err}");
                    continue;
                }
                let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                    eprintln!("[plugged-in-seat] connection limit reached; dropping client");
                    continue;
                };
                let svc = Arc::clone(&service);
                tokio::spawn(async move {
                    let _permit = permit;
                    handle_unix_connection(svc, stream).await;
                });
            }
        }
    }

    service.shutdown_active().await;
    Ok(())
}

async fn handle_unix_connection(service: Arc<SeatService>, stream: tokio::net::UnixStream) {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(tokio::io::AsyncReadExt::take(
        read_half,
        MAX_REQUEST_BYTES as u64,
    ));
    let mut line = String::new();
    let n = match tokio::time::timeout(CLIENT_READ_TIMEOUT, reader.read_line(&mut line)).await {
        Ok(Ok(n)) => n,
        Ok(Err(_)) | Err(_) => return,
    };
    if n == 0 {
        return;
    }
    let resp = match serde_json::from_str::<SeatRequest>(line.trim()) {
        Ok(req) => service.handle_request(req).await,
        Err(e) => SeatResponse::Error {
            code: "bad_request".into(),
            message: format!("invalid JSON request: {e}"),
        },
    };
    if let Ok(mut encoded) = serde_json::to_vec(&resp) {
        encoded.push(b'\n');
        let _ = write_half.write_all(&encoded).await;
        let _ = write_half.flush().await;
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn detect_host_name() -> String {
    if let Ok(out) = std::process::Command::new("/bin/hostname")
        .arg("-s")
        .output()
        && out.status.success()
    {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if !s.is_empty() {
            return s;
        }
    }
    std::env::var("HOSTNAME").unwrap_or_else(|_| "local-seat".into())
}

fn topology_dimensions(topology: &plugged_in_protocol::DisplayTopology) -> (f64, f64) {
    if topology.displays.is_empty() {
        return (1920.0, 1080.0);
    }
    let mut min_x = i32::MAX;
    let mut min_y = i32::MAX;
    let mut max_x = i32::MIN;
    let mut max_y = i32::MIN;
    for d in &topology.displays {
        min_x = min_x.min(d.x);
        min_y = min_y.min(d.y);
        max_x = max_x.max(d.x.saturating_add(d.width as i32));
        max_y = max_y.max(d.y.saturating_add(d.height as i32));
    }
    let w = (max_x - min_x).max(640) as f64;
    let h = (max_y - min_y).max(480) as f64;
    (w, h)
}

fn kvm_protocol_supported(version: u32) -> bool {
    (SEAT_KVM_MIN_PROTOCOL_VERSION..=SEAT_PROTOCOL_VERSION).contains(&version)
}

/// [`SocketAddressFamily`] a socket bound at `bound` serves: `0.0.0.0` / any IPv4 is
/// IPv4-only, a wildcard `[::]` (bound via [`preferred_wildcard_bind_ip`], so `IPV6_V6ONLY =
/// false`) is dual-stack, and a specific IPv6 address is IPv6-only.
fn bound_socket_family(bound: SocketAddr) -> SocketAddressFamily {
    match bound.ip() {
        IpAddr::V4(_) => SocketAddressFamily::Ipv4Only,
        IpAddr::V6(v6) if v6.is_unspecified() => SocketAddressFamily::DualStack,
        IpAddr::V6(_) => SocketAddressFamily::Ipv6Only,
    }
}

/// Seat policy gate over gathered local candidates: only a non-zero port and an address
/// [`candidate_allowed`] accepts (honouring `loopback_only`) reaches the wire, IPv6 always with
/// `scope_id = 0`, deduplicated and capped at [`MAX_CANDIDATES`] in gathered order.
fn advertisable_candidates(
    gathered: Vec<CandidateAddr>,
    loopback_only: bool,
) -> Vec<CandidateAddr> {
    let mut out: Vec<CandidateAddr> = Vec::with_capacity(gathered.len().min(MAX_CANDIDATES));
    for c in gathered {
        let c = CandidateAddr {
            addr: normalize_wire_candidate_addr(c.addr),
            kind: c.kind,
        };
        if out.len() == MAX_CANDIDATES {
            break;
        }
        if c.addr.port() != 0
            && candidate_allowed(&c, loopback_only)
            && !out.iter().any(|o| o.addr == c.addr)
        {
            out.push(c);
        }
    }
    out
}

/// This host's active LAN IPv6 interface indices for re-scoping `fe80::/10` dial candidates
/// (empty when no candidate is link-local). Uses `network`, else [`NetworkCoordinator::system`].
fn local_scope_ids(
    candidates: &[(SocketAddr, PathKind)],
    network: Option<&Arc<NetworkCoordinator>>,
) -> Vec<u32> {
    if !candidates
        .iter()
        .any(|(addr, _)| is_link_local_socket_addr(*addr))
    {
        return Vec::new();
    }
    network.map_or_else(
        || NetworkCoordinator::system().active_lan_ipv6_scope_ids(),
        |n| n.active_lan_ipv6_scope_ids(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::PathBuf;
    use std::sync::OnceLock;
    use std::sync::atomic::AtomicU64;

    use plugged_in_platform::{
        InterfaceAddr, MockNetworkBackend, NetworkChangeKind, PlatformError,
        bind_private_unix_listener,
    };
    use plugged_in_protocol::{
        DisplayTopology, INPUT_EVENT_WIRE_LEN, InputEvent, InputKind, PermissionReport,
        ReceiverKeyState,
    };
    use plugged_in_seat_client::{PrepareScreenViewerParams, SeatClient, UnixSeatClient};
    use plugged_in_session::{
        FramePresentation, PinnedViewerConfig, ScreenShareHost, VideoFrame,
        ViewerEndpointAdvertisement, dial_pinned_leg, send_bind_proof, spawn_pinned_viewer,
    };

    const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    /// Serialise the heavy real-HEVC integration tests so hardware encoder/decoder sessions
    /// and loopback timing do not contend across parallel test threads.
    fn media_lock() -> &'static tokio::sync::Mutex<()> {
        static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
    }

    fn loopback_opts() -> SeatOptions {
        SeatOptions {
            inject_to_os: false,
            capture_os: false,
            loopback_only: true,
            enforce_peer_allowlist: false,
            auth_policy: Some(SeatAuthPolicy::DevSameUid),
            interactive_consent: Default::default(),
            iroh_tier: Default::default(),
            diagnostics_stress: false,
        }
    }

    struct TestSeat {
        svc: Arc<SeatService>,
        dir: PathBuf,
    }

    impl Drop for TestSeat {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn test_seat(tag: &str, injector: Option<InjectorFactory>) -> TestSeat {
        let dir = std::env::temp_dir().join(format!("pi-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let lease = SeatLease::acquire_in(&dir, &format!("test-{tag}")).expect("seat lease");
        let mut svc = SeatService::new(lease, loopback_opts());
        if let Some(factory) = injector {
            svc = svc.with_custom_injector_factory(factory);
        }
        TestSeat {
            svc: Arc::new(svc),
            dir,
        }
    }

    /// Test injector tracking the OS-visible held-key set (for "0 stuck keys" assertions).
    #[derive(Default)]
    struct InjectorState {
        injected: u64,
        held: BTreeSet<u16>,
        release_all_calls: u64,
        factory_calls: u64,
    }

    struct RecordingInjector(Arc<Mutex<InjectorState>>);

    impl InputInjector for RecordingInjector {
        fn inject(&mut self, event: &InputEvent) -> Result<(), PlatformError> {
            let mut g = self.0.lock().expect("injector state");
            g.injected += 1;
            match event.kind {
                InputKind::KeyDown => {
                    g.held.insert(event.code);
                }
                InputKind::KeyUp => {
                    g.held.remove(&event.code);
                }
                _ => {}
            }
            Ok(())
        }

        fn warp_normalized(&mut self, _x: f64, _y: f64) -> Result<(), PlatformError> {
            Ok(())
        }

        fn release_all(&mut self, key_state: &mut ReceiverKeyState) -> Result<(), PlatformError> {
            key_state.release_all(|_| {});
            let mut g = self.0.lock().expect("injector state");
            g.release_all_calls += 1;
            g.held.clear();
            Ok(())
        }
    }

    fn recording_factory(state: &Arc<Mutex<InjectorState>>) -> InjectorFactory {
        let state = Arc::clone(state);
        Arc::new(move || {
            state.lock().expect("injector state").factory_calls += 1;
            Box::new(RecordingInjector(Arc::clone(&state))) as Box<dyn InputInjector>
        })
    }

    /// Viewer sink decoding real host pixels: frame dimensions, the synthetic test card's
    /// per-frame 16-bit barcode and luma diversity, including GPU-only Linux surfaces.
    #[derive(Default)]
    struct PixelSink {
        #[cfg(target_os = "linux")]
        renderer: Option<Mutex<plugged_in_wgpu::HeadlessVideoRenderer>>,
        frames: AtomicU64,
        dims: Mutex<(u32, u32)>,
        barcode_ids: Mutex<BTreeSet<u32>>,
        max_luma_levels: AtomicU64,
        pixel_errors: Mutex<Vec<String>>,
        connected_addr: Mutex<Option<SocketAddr>>,
        disconnected: AtomicBool,
    }

    impl PixelSink {
        async fn inspecting_pixels() -> Self {
            Self {
                #[cfg(target_os = "linux")]
                renderer: Some(Mutex::new(
                    plugged_in_wgpu::HeadlessVideoRenderer::new()
                        .await
                        .expect("Vulkan renderer"),
                )),
                ..Self::default()
            }
        }

        fn inspect(&self, frame: &VideoFrame) -> Result<(Option<u32>, usize), String> {
            #[cfg(target_os = "linux")]
            if frame.is_gpu_backed() {
                let Some(renderer) = &self.renderer else {
                    return Ok((None, 0));
                };
                let mut renderer = renderer.lock().expect("renderer");
                renderer.render_frame(frame).map_err(|e| e.to_string())?;
                let rgba = renderer.readback_rgba().map_err(|e| e.to_string())?;
                return Ok(inspect_samples(frame.width, frame.height, |x, y| {
                    let i = (y as usize * frame.width as usize + x as usize) * 4;
                    let rgb = rgba.get(i..i + 3)?;
                    Some(
                        ((54 * u32::from(rgb[0])
                            + 183 * u32::from(rgb[1])
                            + 19 * u32::from(rgb[2]))
                            >> 8) as u8,
                    )
                }));
            }
            frame
                .with_nv12_planes(|p| {
                    let wide = format!("{:?}", p.pixel_format) == "P422_10";
                    inspect_luma(p.y_plane, p.y_stride, p.width, p.height, wide)
                })
                .map_err(|e| e.to_string())
        }

        fn frames(&self) -> u64 {
            self.frames.load(Ordering::SeqCst)
        }

        fn unique_barcodes(&self) -> usize {
            self.barcode_ids.lock().expect("barcodes").len()
        }
    }

    /// Read `(barcode frame id, distinct quantised luma levels)` from a decoded Y plane.
    fn inspect_luma(
        y_plane: &[u8],
        stride: usize,
        width: u32,
        height: u32,
        wide: bool,
    ) -> (Option<u32>, usize) {
        let luma = |x: u32, y: u32| -> Option<u8> {
            if wide {
                let off = y as usize * stride + x as usize * 2;
                let hi = *y_plane.get(off + 1)?;
                let lo = *y_plane.get(off)?;
                Some((u16::from_le_bytes([lo, hi]) >> 8) as u8)
            } else {
                y_plane.get(y as usize * stride + x as usize).copied()
            }
        };
        inspect_samples(width, height, luma)
    }

    fn inspect_samples(
        width: u32,
        height: u32,
        luma: impl Fn(u32, u32) -> Option<u8>,
    ) -> (Option<u32>, usize) {
        // 20-cell barcode band in rows 0..48: [START=1, CAL=0, 16 id bits LSB first, CAL=1, END=0].
        let cells = 20u32;
        let cell_w = width / cells;
        let mut bits = [false; 20];
        for (c, bit) in bits.iter_mut().enumerate() {
            let c = c as u32;
            let (mut sum, mut cnt) = (0u64, 0u64);
            for y in (12..36).step_by(3) {
                for x in ((c * cell_w + cell_w / 4)..((c + 1) * cell_w - cell_w / 4)).step_by(3) {
                    if let Some(v) = luma(x, y) {
                        sum += u64::from(v);
                        cnt += 1;
                    }
                }
            }
            *bit = cnt > 0 && sum / cnt >= 128;
        }
        let barcode = (bits[0] && !bits[1] && bits[18] && !bits[19])
            .then(|| (0..16).fold(0u32, |id, i| if bits[2 + i] { id | (1 << i) } else { id }));
        let mut levels = BTreeSet::new();
        for y in (48..height).step_by(37) {
            for x in (0..width).step_by(41) {
                if let Some(v) = luma(x, y) {
                    levels.insert(v / 8);
                }
            }
        }
        (barcode, levels.len())
    }

    impl ScreenShareHost for PixelSink {
        fn on_video_frame(&self, frame: &VideoFrame, is_warmup: bool) -> FramePresentation {
            if !is_warmup {
                self.frames.fetch_add(1, Ordering::SeqCst);
                *self.dims.lock().expect("dims") = (frame.width, frame.height);
                match self.inspect(frame) {
                    Ok((barcode, levels)) => {
                        if let Some(id) = barcode {
                            self.barcode_ids.lock().expect("barcodes").insert(id);
                        }
                        self.max_luma_levels
                            .fetch_max(levels as u64, Ordering::SeqCst);
                    }
                    Err(e) => self.pixel_errors.lock().expect("errors").push(e),
                }
            }
            FramePresentation {
                presented: !is_warmup,
                zero_copy: true,
                used_nv12_renderer: false,
                gpu_ms: 0.1,
            }
        }

        fn on_peer_connected(&self, peer_addr: SocketAddr) {
            *self.connected_addr.lock().expect("addr") = Some(peer_addr);
        }

        fn on_peer_disconnected(&self, _listen_addr: SocketAddr) {
            self.disconnected.store(true, Ordering::SeqCst);
        }
    }

    async fn wait_until(deadline: Duration, mut cond: impl FnMut() -> bool) -> bool {
        let end = Instant::now() + deadline;
        while Instant::now() < end {
            if cond() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        cond()
    }

    fn lan(addr: SocketAddr) -> CandidateAddr {
        CandidateAddr {
            addr,
            kind: CandidateKind::DirectLan,
        }
    }

    fn ordered(list: &[CandidateAddr]) -> OrderedCandidates {
        filter_ordered_candidates(list, true)
    }

    fn scope(interactive: bool) -> ScreenPermission {
        if interactive {
            ScreenPermission::Interactive
        } else {
            ScreenPermission::ViewOnly
        }
    }

    fn error_code(resp: &SeatResponse) -> &str {
        match resp {
            SeatResponse::Error { code, .. } => code,
            _ => "<not an error>",
        }
    }

    async fn status(seat: &TestSeat) -> SeatDescriptor {
        match seat.svc.handle_request(SeatRequest::Status).await {
            SeatResponse::Status { descriptor } => descriptor,
            other => panic!("status failed: {other:?}"),
        }
    }

    /// Delegated presentation-process viewer: bind its own `VO` + `VI` endpoints and prepare.
    async fn prepare_delegated(
        viewer: &TestSeat,
        sid: &str,
        direction: ScreenDialDirection,
        interactive: bool,
    ) -> (
        ScreenShareOffer,
        PinnedViewerTransport,
        ViewerEndpointAdvertisement,
    ) {
        let (transport, advert) =
            PinnedViewerTransport::bind_for_direction(LOOPBACK, direction).expect("bind viewer");
        let (control_candidates, media_candidates) = match direction {
            ScreenDialDirection::HostDialsViewer => {
                (vec![lan(advert.control_addr)], vec![lan(advert.media_addr)])
            }
            ScreenDialDirection::ViewerDialsHost => (Vec::new(), Vec::new()),
        };
        let resp = viewer
            .svc
            .handle_request(SeatRequest::PrepareScreenViewer {
                session_id: sid.into(),
                peer_daemon_id: None,
                peer_label: "test-host".into(),
                source_mode: "synthetic".into(),
                allow_input: interactive,
                permissions: Some(scope(interactive)),
                pin_scheme: PinScheme::SpkiDerSha256V2,
                viewer_node_id: Some(advert.control_node_id.to_hex()),
                viewer_media_node_id: Some(advert.media_node_id.to_hex()),
                direction,
                control_candidates,
                media_candidates,
            })
            .await;
        let SeatResponse::ScreenOffer { offer } = resp else {
            panic!("prepare {sid} failed: {resp:?}");
        };
        (offer, transport, advert)
    }

    async fn accept(host: &TestSeat, offer: ScreenShareOffer) -> ScreenShareAnswer {
        let sid = offer.session_id.clone();
        let resp = host
            .svc
            .handle_request(SeatRequest::AcceptScreenOffer {
                offer,
                peer_daemon_id: None,
            })
            .await;
        let SeatResponse::ScreenAnswer { answer } = resp else {
            panic!("accept {sid} failed: {resp:?}");
        };
        answer
    }

    async fn commit(viewer: &TestSeat, sid: &str, answer: ScreenShareAnswer) -> ViewerSessionGrant {
        let resp = viewer
            .svc
            .handle_request(SeatRequest::CommitScreenViewer {
                session_id: sid.into(),
                answer,
            })
            .await;
        let SeatResponse::ScreenCommitted {
            connected: true,
            viewer_grant: Some(grant),
            ..
        } = resp
        else {
            panic!("commit {sid} failed: {resp:?}");
        };
        grant
    }

    struct Negotiated {
        offer: ScreenShareOffer,
        answer: ScreenShareAnswer,
        grant: ViewerSessionGrant,
        transport: PinnedViewerTransport,
        advert: ViewerEndpointAdvertisement,
    }

    async fn negotiate(
        viewer: &TestSeat,
        host: &TestSeat,
        sid: &str,
        direction: ScreenDialDirection,
        interactive: bool,
    ) -> Negotiated {
        let (offer, transport, advert) =
            prepare_delegated(viewer, sid, direction, interactive).await;
        let answer = accept(host, offer.clone()).await;
        let grant = commit(viewer, sid, answer.clone()).await;
        Negotiated {
            offer,
            answer,
            grant,
            transport,
            advert,
        }
    }

    fn assert_v2_handshake(n: &Negotiated, direction: ScreenDialDirection) {
        let (offer, answer, grant) = (&n.offer, &n.answer, &n.grant);
        assert_eq!(offer.protocol_version, 2);
        assert_eq!(answer.protocol_version, 2);
        assert!(offer.candidates.is_empty() && answer.candidates.is_empty());
        assert!(is_valid_session_binding_token(&offer.session_binding_token));
        assert_eq!(offer.viewer_node_id, n.advert.control_node_id.to_hex());
        assert_eq!(
            offer.viewer_media_node_id.as_deref(),
            Some(n.advert.media_node_id.to_hex().as_str())
        );
        assert_eq!(
            (offer.direction, answer.direction, grant.direction),
            (direction, direction, direction)
        );
        assert_eq!(answer.readiness, SeatReadiness::Ready);
        let host_media = answer
            .host_media_node_id
            .clone()
            .expect("host_media_node_id");
        assert_ne!(
            answer.host_node_id, host_media,
            "VO and VI use distinct host identities"
        );
        let answer_json = serde_json::to_value(answer).expect("answer json");
        assert!(
            answer_json.get("session_binding_token").is_none(),
            "answer never echoes the token"
        );
        assert_eq!(grant.session_binding_token, offer.session_binding_token);
        assert_eq!(grant.host_node_id, answer.host_node_id);
        assert_eq!(
            grant.host_media_node_id.as_deref(),
            Some(host_media.as_str())
        );
        match direction {
            ScreenDialDirection::ViewerDialsHost => {
                assert!(
                    !answer.control_candidates.is_empty() && !answer.media_candidates.is_empty()
                );
                assert!(
                    answer
                        .control_candidates
                        .iter()
                        .all(|c| answer.media_candidates.iter().all(|m| m.addr != c.addr)),
                    "VO and VI candidates must be disjoint"
                );
                assert_eq!(grant.control_candidates, answer.control_candidates);
                assert_eq!(grant.media_candidates, answer.media_candidates);
            }
            ScreenDialDirection::HostDialsViewer => {
                assert!(answer.control_candidates.is_empty() && answer.media_candidates.is_empty());
                assert_eq!(grant.control_candidates, vec![lan(n.advert.control_addr)]);
                assert_eq!(grant.media_candidates, vec![lan(n.advert.media_addr)]);
            }
        }
    }

    fn piin(ev: &InputEvent) -> Vec<u8> {
        let mut body = [0u8; INPUT_EVENT_WIRE_LEN];
        ev.encode(&mut body);
        let mut wire = b"PIIN".to_vec();
        wire.extend_from_slice(&body);
        wire
    }

    fn clkp() -> Vec<u8> {
        let mut ping = b"CLKP".to_vec();
        ping.extend_from_slice(&42u64.to_le_bytes());
        ping
    }

    /// Dial BOTH legs of a delegated `ViewerDialsHost` grant directly (raw custody).
    async fn dial_raw_legs(
        transport: &PinnedViewerTransport,
        grant: &ViewerSessionGrant,
    ) -> (PeerSession, PeerSession) {
        let (ctrl_peer, media_peer) = transport.peers();
        let host_ctrl = NodeId::from_hex(&grant.host_node_id).expect("host id");
        let host_media = NodeId::from_hex(grant.host_media_node_id.as_deref().expect("media id"))
            .expect("media");
        let ctrl_cands = ordered(&grant.control_candidates);
        let media_cands = ordered(&grant.media_candidates);
        let ((c, _, _), (m, _, _)) = tokio::try_join!(
            dial_pinned_leg(
                ctrl_peer,
                &ctrl_cands,
                SessionRole::Input,
                host_ctrl,
                &grant.session_id,
                BindLegRole::Control,
                &grant.session_binding_token,
                Duration::from_secs(5),
            ),
            dial_pinned_leg(
                media_peer,
                &media_cands,
                SessionRole::Media,
                host_media,
                &grant.session_id,
                BindLegRole::Media,
                &grant.session_binding_token,
                Duration::from_secs(5),
            ),
        )
        .expect("raw viewer binds both legs");
        (c, m)
    }

    /// A pinned TLS handshake with the wrong identity must fail (or be closed on first I/O).
    async fn assert_pinned_handshake_rejected(
        peer: &QuicPeer,
        addr: SocketAddr,
        role: SessionRole,
        expected: NodeId,
    ) {
        match tokio::time::timeout(
            Duration::from_secs(2),
            peer.connect_pinned_with_role(addr, PathKind::DirectLan, role, expected),
        )
        .await
        {
            Ok(Err(_)) | Err(_) => {}
            Ok(Ok(sess)) => {
                let io = tokio::time::timeout(Duration::from_secs(2), sess.recv_raw_datagram())
                    .await
                    .expect("impostor session must be closed promptly");
                assert!(io.is_err(), "impostor session must not carry data");
            }
        }
    }

    async fn stop_screen(seat: &TestSeat, sid: &str) {
        let resp = seat
            .svc
            .handle_request(SeatRequest::StopScreenSession {
                session_id: Some(sid.into()),
            })
            .await;
        assert!(
            matches!(resp, SeatResponse::Ok { .. }),
            "stop {sid}: {resp:?}"
        );
    }

    async fn host_stats(seat: &TestSeat) -> Arc<PinnedHostStats> {
        let st = seat.svc.state.lock().await;
        Arc::clone(&st.active_screen.as_ref().expect("active host screen").stats)
    }

    // ---------------------------------------------------------------------------------------
    // Acceptance 1: unique host pixels end-to-end through SeatService, BOTH dial directions.
    // ---------------------------------------------------------------------------------------

    async fn run_unique_host_pixels_e2e(direction: ScreenDialDirection, tag: &str) {
        let _serial = media_lock().lock().await;
        let host = test_seat(&format!("{tag}h"), None);
        let viewer = test_seat(&format!("{tag}v"), None);
        let sid = format!("acc1-{tag}");

        let n = negotiate(&viewer, &host, &sid, direction, false).await;
        assert_v2_handshake(&n, direction);
        assert_eq!(n.grant.permissions, ScreenPermission::ViewOnly);
        let viewer_lease = status(&viewer)
            .await
            .active_screen_session
            .expect("viewer lease");
        assert_eq!(viewer_lease.role, "viewer");
        assert_eq!(viewer_lease.session_id, sid);

        let sink = Arc::new(PixelSink::inspecting_pixels().await);
        let cfg = PinnedViewerConfig::from_grant(&n.grant, n.transport).expect("viewer config");
        let handle = spawn_pinned_viewer(cfg, Arc::clone(&sink) as Arc<dyn ScreenShareHost>);

        let ok = wait_until(Duration::from_secs(12), || {
            sink.frames() >= 3 && sink.unique_barcodes() >= 3
        })
        .await;
        let errors = sink.pixel_errors.lock().expect("errors").clone();
        assert!(
            ok,
            "{direction:?}: frames={} unique_barcodes={} pixel_errors={errors:?}",
            sink.frames(),
            sink.unique_barcodes()
        );
        assert!(errors.is_empty(), "pixel access errors: {errors:?}");
        assert_eq!(*sink.dims.lock().expect("dims"), (1920, 1080));
        assert!(
            sink.max_luma_levels.load(Ordering::SeqCst) >= 4,
            "decoded test card must carry real non-uniform luma, got {} levels",
            sink.max_luma_levels.load(Ordering::SeqCst)
        );
        let ids = sink.barcode_ids.lock().expect("ids").clone();
        assert!(
            ids.iter().all(|id| *id > 0),
            "host frame ids start at 1: {ids:?}"
        );

        let host_live = status(&host)
            .await
            .active_screen_session
            .expect("host session");
        assert_eq!(host_live.role, "host");
        assert!(host_live.connected);
        assert!(host_live.frames_sent > 0);
        assert_eq!((host_live.width, host_live.height), (1920, 1080));
        assert_eq!(
            host_live.peer_addr.as_deref(),
            Some(n.advert.control_addr.to_string().as_str()),
            "host VO leg must terminate at this viewer's VO endpoint"
        );

        stop_screen(&host, &sid).await;
        assert!(
            wait_until(Duration::from_secs(3), || sink
                .disconnected
                .load(Ordering::SeqCst))
            .await,
            "viewer must observe host teardown"
        );
        stop_screen(&viewer, &sid).await;
        assert!(status(&viewer).await.active_screen_session.is_none());
        assert!(status(&host).await.active_screen_session.is_none());
        handle.shutdown();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn acceptance1_unique_host_pixels_e2e_viewer_dials_host() {
        run_unique_host_pixels_e2e(ScreenDialDirection::ViewerDialsHost, "a1vdh").await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn acceptance1_unique_host_pixels_e2e_host_dials_viewer() {
        run_unique_host_pixels_e2e(ScreenDialDirection::HostDialsViewer, "a1hdv").await;
    }

    // ---------------------------------------------------------------------------------------
    // Acceptance 2: two concurrent sessions cannot cross-wire.
    // ---------------------------------------------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::too_many_lines)]
    async fn acceptance2_two_concurrent_sessions_cannot_cross_wire() {
        let _serial = media_lock().lock().await;
        let host_a = test_seat("a2ha", None);
        let host_b = test_seat("a2hb", None);
        let viewer_a = test_seat("a2va", None);
        let viewer_b = test_seat("a2vb", None);
        let direction = ScreenDialDirection::ViewerDialsHost;

        let a = negotiate(&viewer_a, &host_a, "session-A", direction, false).await;
        let b = negotiate(&viewer_b, &host_b, "session-B", direction, false).await;
        assert_ne!(a.grant.session_binding_token, b.grant.session_binding_token);
        assert_ne!(a.answer.host_node_id, b.answer.host_node_id);

        let b_ctrl_addr = b.grant.control_candidates[0].addr;
        let b_media_addr = b.grant.media_candidates[0].addr;
        let b_host_ctrl = NodeId::from_hex(&b.grant.host_node_id).expect("id");
        let b_host_media =
            NodeId::from_hex(b.grant.host_media_node_id.as_deref().expect("id")).expect("id");
        let (a_ctrl_peer, _) = a.transport.peers();
        let (b_ctrl_peer, b_media_peer) = b.transport.peers();

        // (1) Session A's viewer identity cannot even complete TLS to session B's listener.
        assert_pinned_handshake_rejected(a_ctrl_peer, b_ctrl_addr, SessionRole::Input, b_host_ctrl)
            .await;

        // (2) Session A's (session_id, token) presented on session B's control listener.
        let cross_token = dial_pinned_leg(
            b_ctrl_peer,
            &[(b_ctrl_addr, PathKind::DirectLan)],
            SessionRole::Input,
            b_host_ctrl,
            "session-A",
            BindLegRole::Control,
            &a.grant.session_binding_token,
            Duration::from_millis(1500),
        )
        .await;
        assert!(
            cross_token.is_err(),
            "session A token must be rejected by session B"
        );
        // ... and A's token under B's session_id is rejected too.
        let cross_sid = dial_pinned_leg(
            b_ctrl_peer,
            &[(b_ctrl_addr, PathKind::DirectLan)],
            SessionRole::Input,
            b_host_ctrl,
            "session-B",
            BindLegRole::Control,
            &a.grant.session_binding_token,
            Duration::from_millis(1500),
        )
        .await;
        assert!(
            cross_sid.is_err(),
            "foreign token under the right session_id is rejected"
        );

        // (3) Leg-role swap: a Control proof on B's media listener is closed...
        let swapped = b_media_peer
            .connect_pinned_with_role(
                b_media_addr,
                PathKind::DirectLan,
                SessionRole::Media,
                b_host_media,
            )
            .await
            .expect("media TLS handshake (correct identity)");
        let swap_res = send_bind_proof(
            &swapped,
            "session-B",
            BindLegRole::Control,
            &b.grant.session_binding_token,
            Duration::from_millis(800),
        )
        .await;
        assert!(
            swap_res.is_err(),
            "Control proof on the VI leg must be rejected"
        );
        assert!(wait_until(Duration::from_secs(1), || swapped.is_closed()).await);
        // ... and the VO identity cannot handshake with the VI listener at all.
        assert_pinned_handshake_rejected(
            b_ctrl_peer,
            b_media_addr,
            SessionRole::Media,
            b_host_media,
        )
        .await;

        // Session A streams real decoded pixels; session B binds raw legs with its genuine
        // token (proving none of the attacks above consumed B's single-use slots).
        let sink_a = Arc::new(PixelSink::inspecting_pixels().await);
        let handle_a = spawn_pinned_viewer(
            PinnedViewerConfig::from_grant(&a.grant, a.transport).expect("cfg a"),
            Arc::clone(&sink_a) as Arc<dyn ScreenShareHost>,
        );
        let (b_ctrl, b_media) = dial_raw_legs(&b.transport, &b.grant).await;
        assert_eq!(b_ctrl.remote_addr(), b_ctrl_addr);
        assert_eq!(b_media.remote_addr(), b_media_addr);
        b_ctrl.send_raw_datagram(clkp().into()).expect("CLKP on B");
        let b_media_rx = Arc::new(AtomicU64::new(0));
        let b_rx_task = {
            let (media, counter) = (b_media.clone(), Arc::clone(&b_media_rx));
            tokio::spawn(async move {
                while let Ok(d) = media.recv_raw_datagram().await {
                    counter.fetch_add(d.len() as u64, Ordering::SeqCst);
                }
            })
        };

        assert!(
            wait_until(Duration::from_secs(12), || {
                sink_a.frames() >= 3
                    && sink_a.unique_barcodes() >= 3
                    && b_media_rx.load(Ordering::SeqCst) > 10_000
            })
            .await,
            "A frames={} barcodes={} B media bytes={}",
            sink_a.frames(),
            sink_a.unique_barcodes(),
            b_media_rx.load(Ordering::SeqCst)
        );

        // Each host's VO leg terminates at its own viewer (no cross-wiring).
        let live_a = status(&host_a).await.active_screen_session.expect("host A");
        let live_b = status(&host_b).await.active_screen_session.expect("host B");
        assert_eq!(live_a.session_id, "session-A");
        assert_eq!(live_b.session_id, "session-B");
        assert_eq!(live_a.peer_addr, Some(a.advert.control_addr.to_string()));
        assert_eq!(live_b.peer_addr, Some(b.advert.control_addr.to_string()));
        assert!(live_a.frames_sent > 0 && live_b.frames_sent > 0);
        assert_eq!(
            *sink_a.connected_addr.lock().expect("addr"),
            Some(a.grant.control_candidates[0].addr)
        );

        // (4) Replaying B's consumed token on a fresh connection never binds.
        let replay = dial_pinned_leg(
            b_ctrl_peer,
            &[(b_ctrl_addr, PathKind::DirectLan)],
            SessionRole::Input,
            b_host_ctrl,
            "session-B",
            BindLegRole::Control,
            &b.grant.session_binding_token,
            Duration::from_millis(1500),
        )
        .await;
        assert!(
            replay.is_err(),
            "replayed (session-B, Control) token must be rejected"
        );

        // Both sessions keep streaming independently after every attack.
        let (frames_a, bytes_b) = (sink_a.frames(), b_media_rx.load(Ordering::SeqCst));
        assert!(
            wait_until(Duration::from_secs(4), || {
                sink_a.frames() > frames_a && b_media_rx.load(Ordering::SeqCst) > bytes_b
            })
            .await,
            "both sessions must keep streaming"
        );
        let after_b = status(&host_b).await.active_screen_session.expect("host B");
        assert_eq!(after_b.peer_addr, Some(b.advert.control_addr.to_string()));

        stop_screen(&host_a, "session-A").await;
        stop_screen(&host_b, "session-B").await;
        assert!(
            wait_until(Duration::from_secs(3), || b_ctrl.is_closed()
                && b_media.is_closed())
            .await
        );
        assert!(
            wait_until(Duration::from_secs(3), || sink_a
                .disconnected
                .load(Ordering::SeqCst))
            .await
        );
        b_rx_task.abort();
        handle_a.shutdown();
        let (bc, bm) = b.transport.peers();
        bc.close();
        bm.close();
    }

    // ---------------------------------------------------------------------------------------
    // Acceptance 3: ViewOnly hard refusal of PIIN on the bound VO leg.
    // ---------------------------------------------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn acceptance3_view_only_hard_refuses_piin_injection() {
        let _serial = media_lock().lock().await;
        let injector = Arc::new(Mutex::new(InjectorState::default()));
        let host = test_seat("a3h", Some(recording_factory(&injector)));
        let viewer = test_seat("a3v", None);
        let sid = "acc3-view-only";

        let n = negotiate(
            &viewer,
            &host,
            sid,
            ScreenDialDirection::ViewerDialsHost,
            false,
        )
        .await;
        assert_eq!(n.answer.permissions, ScreenPermission::ViewOnly);
        assert!(!n.answer.allow_input);
        assert_eq!(n.grant.permissions, ScreenPermission::ViewOnly);

        // A misbehaving viewer binds both legs, then pushes PIIN input on `VO`.
        let (ctrl, media) = dial_raw_legs(&n.transport, &n.grant).await;
        for seq in 1..=4u64 {
            let down = InputEvent::new(seq, 0, InputKind::KeyDown, 0x04, 1, 0);
            ctrl.send_raw_datagram(piin(&down).into())
                .expect("PIIN KeyDown");
        }
        let mouse = InputEvent::new(5, 0, InputKind::MouseAbs, 0, 32_768, 32_768);
        ctrl.send_raw_datagram(piin(&mouse).into())
            .expect("PIIN MouseAbs");
        let release = InputEvent::new(6, 0, InputKind::ReleaseAll, 0, 0, 0);
        ctrl.send_raw_datagram(piin(&release).into())
            .expect("PIIN ReleaseAll");
        ctrl.send_raw_datagram(clkp().into()).expect("CLKP");

        // The host still services VO (CLKR reply) — proving the PIIN frames were received.
        let clkr = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let d = ctrl.recv_raw_datagram().await.expect("VO open");
                if d.starts_with(b"CLKR") {
                    break d;
                }
            }
        })
        .await
        .expect("host must reply CLKR on a ViewOnly session");
        assert_eq!(&clkr[4..12], &42u64.to_le_bytes());

        let stats = host_stats(&host).await;
        assert!(wait_until(Duration::from_secs(2), || stats.control_packets_rx() >= 1).await);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(stats.injected_events(), 0, "ViewOnly host injects 0 events");
        {
            let st = injector.lock().expect("injector");
            assert_eq!(st.injected, 0, "recording injector sees 0 inject() calls");
            assert_eq!(
                st.release_all_calls, 0,
                "ViewOnly never instantiates an injector"
            );
            assert_eq!(
                st.factory_calls, 0,
                "injector factory never invoked for ViewOnly"
            );
        }
        assert!(
            !status(&host)
                .await
                .active_screen_session
                .expect("host")
                .allow_input
        );

        stop_screen(&host, sid).await;
        assert!(
            wait_until(Duration::from_secs(3), || ctrl.is_closed()
                && media.is_closed())
            .await
        );
        assert_eq!(injector.lock().expect("injector").injected, 0);
        let (c, m) = n.transport.peers();
        c.close();
        m.close();
    }

    // ---------------------------------------------------------------------------------------
    // Acceptance 4: StopScreenSession revocation drains media and releases held keys.
    // ---------------------------------------------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn acceptance4_stop_screen_session_revokes_media_and_releases_keys() {
        let _serial = media_lock().lock().await;
        let injector = Arc::new(Mutex::new(InjectorState::default()));
        let host = test_seat("a4h", Some(recording_factory(&injector)));
        let viewer = test_seat("a4v", None);
        let sid = "acc4-revoke";

        let n = negotiate(
            &viewer,
            &host,
            sid,
            ScreenDialDirection::ViewerDialsHost,
            true,
        )
        .await;
        assert_eq!(n.answer.permissions, ScreenPermission::Interactive);
        assert!(n.answer.allow_input);
        assert_eq!(n.grant.permissions, ScreenPermission::Interactive);

        let sink = Arc::new(PixelSink::default());
        let handle = spawn_pinned_viewer(
            PinnedViewerConfig::from_grant(&n.grant, n.transport).expect("cfg"),
            Arc::clone(&sink) as Arc<dyn ScreenShareHost>,
        );
        assert!(handle.allow_input());
        assert!(
            wait_until(Duration::from_secs(12), || sink.frames() >= 2).await,
            "media must flow before revocation (frames={})",
            sink.frames()
        );

        handle.forward_input(InputEvent::new(1, 0, InputKind::KeyDown, 0x04, 1, 0));
        let held = wait_until(Duration::from_secs(3), || {
            injector.lock().expect("injector").held.contains(&0x04)
        })
        .await;
        assert!(held, "KeyDown must be injected and held on the host");
        let stats = host_stats(&host).await;
        assert!(stats.injected_events() >= 1);
        {
            let st = injector.lock().expect("injector");
            assert!(st.injected >= 1);
            assert_eq!(st.factory_calls, 1, "one injector per Interactive session");
        }

        // Revoke on the host.
        let started = Instant::now();
        stop_screen(&host, sid).await;
        {
            let st = injector.lock().expect("injector");
            assert!(
                st.release_all_calls >= 1,
                "revocation must call release_all()"
            );
            assert!(
                st.held.is_empty(),
                "0 stuck keys after revocation: {:?}",
                st.held
            );
        }
        assert!(status(&host).await.active_screen_session.is_none());
        assert!(
            wait_until(Duration::from_secs(3), || sink
                .disconnected
                .load(Ordering::SeqCst))
            .await,
            "viewer must observe disconnect"
        );
        assert!(started.elapsed() < Duration::from_secs(3));
        let frames_after = sink.frames();
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(sink.frames(), frames_after, "no media after revocation");

        handle.shutdown();
        stop_screen(&viewer, sid).await;
    }

    // ---------------------------------------------------------------------------------------
    // Acceptance 5: v1 screen rejection and KVM v1/v2 interop.
    // ---------------------------------------------------------------------------------------

    fn v2_offer(direction: ScreenDialDirection) -> ScreenShareOffer {
        let (control_candidates, media_candidates) = match direction {
            ScreenDialDirection::HostDialsViewer => (
                vec![lan("127.0.0.1:41000".parse().expect("addr"))],
                vec![lan("127.0.0.1:41001".parse().expect("addr"))],
            ),
            ScreenDialDirection::ViewerDialsHost => (Vec::new(), Vec::new()),
        };
        ScreenShareOffer {
            protocol_version: SEAT_PROTOCOL_VERSION,
            session_id: "scr-validate".into(),
            pin_scheme: PinScheme::SpkiDerSha256V2,
            direction,
            viewer_node_id: "aa".repeat(32),
            viewer_media_node_id: Some("bb".repeat(32)),
            viewer_label: "viewer".into(),
            source_mode: "synthetic".into(),
            permissions: ScreenPermission::ViewOnly,
            allow_input: false,
            control_candidates,
            media_candidates,
            candidates: Vec::new(),
            session_binding_token: "0123456789abcdef".repeat(2),
            expires_at_unix_s: now_unix_secs() + 60,
            ttl_secs: 30,
            iroh: None,
            relay: None,
        }
    }

    fn v2_answer(sid: &str, direction: ScreenDialDirection) -> ScreenShareAnswer {
        let (control_candidates, media_candidates) = match direction {
            ScreenDialDirection::ViewerDialsHost => (
                vec![lan("127.0.0.1:42000".parse().expect("addr"))],
                vec![lan("127.0.0.1:42001".parse().expect("addr"))],
            ),
            ScreenDialDirection::HostDialsViewer => (Vec::new(), Vec::new()),
        };
        ScreenShareAnswer {
            protocol_version: SEAT_PROTOCOL_VERSION,
            session_id: sid.into(),
            pin_scheme: PinScheme::SpkiDerSha256V2,
            direction,
            host_node_id: "cc".repeat(32),
            host_media_node_id: Some("dd".repeat(32)),
            host_label: "host".into(),
            source_mode: "synthetic".into(),
            permissions: ScreenPermission::ViewOnly,
            allow_input: false,
            control_candidates,
            media_candidates,
            candidates: Vec::new(),
            topology: DisplayTopology::default(),
            readiness: SeatReadiness::Ready,
            os_permissions: PermissionReport::default(),
            iroh: None,
            relay: None,
        }
    }

    fn kvm_offer(version: u32, sid: &str) -> SeatOffer {
        SeatOffer {
            protocol_version: version,
            session_id: sid.into(),
            pin_scheme: PinScheme::SpkiDerSha256V2,
            sender_node_id: "ab".repeat(32),
            sender_label: "kvm-peer".into(),
            trigger_edge: Edge::Left,
            enable_clipboard: false,
            candidates: Vec::new(),
            topology: DisplayTopology::default(),
            expires_at_unix_s: now_unix_secs() + 30,
            ttl_secs: 30,
        }
    }

    fn kvm_answer(version: u32, pin_scheme: PinScheme) -> SeatAnswer {
        SeatAnswer {
            protocol_version: version,
            session_id: "kvm-none".into(),
            pin_scheme,
            receiver_node_id: "cd".repeat(32),
            receiver_label: "peer".into(),
            return_edge: Edge::Right,
            candidates: vec![lan("127.0.0.1:43000".parse().expect("addr"))],
            topology: DisplayTopology::default(),
            readiness: SeatReadiness::Ready,
            permissions: PermissionReport::default(),
        }
    }

    #[tokio::test]
    async fn gate1b_iroh_only_viewer_dials_host_answer_is_accepted() {
        let seat = test_seat("g1b-iroh-only", None);
        let vdh = ScreenDialDirection::ViewerDialsHost;
        let iroh_only = |relay_in_block: bool, relay_desc: bool| {
            let mut a = v2_answer("scr-iroh", vdh);
            a.control_candidates.clear();
            a.media_candidates.clear();
            a.iroh = Some(IrohSessionEndpoints {
                vo_endpoint_id: "e".repeat(64),
                vi_endpoint_id: "f".repeat(64),
                relay_urls: if relay_in_block {
                    vec!["https://relay.example.org".into()]
                } else {
                    Vec::new()
                },
                ..IrohSessionEndpoints::default()
            });
            a.relay = relay_desc.then(|| RelayDescriptor {
                urls: vec!["https://relay.example.org".into()],
                admission_token: Some("tok".into()),
                region: None,
            });
            a
        };
        // Relay URLs in the block, or supplied by the answer's relay descriptor.
        for (in_block, desc) in [(true, false), (false, true), (true, true)] {
            let v = seat
                .svc
                .validate_screen_answer("scr-iroh", &iroh_only(in_block, desc))
                .unwrap_or_else(|e| panic!("iroh-only answer rejected: {e:?}"));
            let (c, m) = v.host_candidates.expect("viewer_dials_host");
            assert!(c.is_empty() && m.is_empty());
        }
        // No route at all (no relay anywhere, no wire direct addrs) fails closed.
        let err = seat
            .svc
            .validate_screen_answer("scr-iroh", &iroh_only(false, false))
            .err()
            .expect("undialable iroh-only answer");
        assert_eq!(err.0, "invalid_iroh_endpoints");
        // Without an iroh block, empty quinn candidates still fail.
        let mut a = v2_answer("scr-iroh", vdh);
        a.control_candidates.clear();
        a.media_candidates.clear();
        assert_eq!(
            seat.svc
                .validate_screen_answer("scr-iroh", &a)
                .err()
                .expect("no route")
                .0,
            "invalid_answer"
        );
    }

    #[test]
    fn iroh_tier_options_debug_redacts_token() {
        let opts = IrohTierOptions {
            enabled: true,
            relay_urls: vec!["https://relay.example.org".into()],
            admission_token: Some("super-secret".into()),
            fallback: RelayFallbackPolicy::CappedRecovery,
        };
        let dbg = format!("{opts:?}");
        assert!(!dbg.contains("super-secret") && dbg.contains("<redacted>"));
    }

    #[tokio::test]
    async fn acceptance5_v1_screen_rejected_and_kvm_v1_v2_interop() {
        let seat = test_seat("a5", None);

        // v1 ScreenShareOffer fails closed (even when shaped like a legacy v1 offer).
        let mut v1_offer = v2_offer(ScreenDialDirection::ViewerDialsHost);
        v1_offer.protocol_version = 1;
        let resp = seat
            .svc
            .handle_request(SeatRequest::AcceptScreenOffer {
                offer: v1_offer.clone(),
                peer_daemon_id: None,
            })
            .await;
        assert_eq!(error_code(&resp), "protocol_mismatch", "{resp:?}");
        v1_offer.candidates = vec![lan("127.0.0.1:40000".parse().expect("addr"))];
        v1_offer.session_binding_token = String::new();
        let resp = seat
            .svc
            .handle_request(SeatRequest::AcceptScreenOffer {
                offer: v1_offer,
                peer_daemon_id: None,
            })
            .await;
        assert_eq!(error_code(&resp), "protocol_mismatch", "{resp:?}");
        assert!(status(&seat).await.active_screen_session.is_none());

        // v1 ScreenShareAnswer on CommitScreenViewer fails closed.
        let mut v1_answer = v2_answer("scr-v1", ScreenDialDirection::ViewerDialsHost);
        v1_answer.protocol_version = 1;
        let resp = seat
            .svc
            .handle_request(SeatRequest::CommitScreenViewer {
                session_id: "scr-v1".into(),
                answer: v1_answer,
            })
            .await;
        assert_eq!(error_code(&resp), "protocol_mismatch", "{resp:?}");

        // KVM accepts both v1 and v2 offers and always answers with v2.
        for (version, sid) in [(1u32, "kvm-v1"), (2u32, "kvm-v2")] {
            let resp = seat
                .svc
                .handle_request(SeatRequest::AcceptOffer {
                    offer: kvm_offer(version, sid),
                    peer_daemon_id: None,
                    modifier_policy: "physical".into(),
                })
                .await;
            let SeatResponse::Answer { answer } = resp else {
                panic!("KVM v{version} offer must be accepted: {resp:?}");
            };
            assert_eq!(answer.protocol_version, SEAT_PROTOCOL_VERSION);
            assert_eq!(answer.session_id, sid);
            assert_eq!(answer.pin_scheme, PinScheme::SpkiDerSha256V2);
            assert_eq!(answer.readiness, SeatReadiness::Ready);
            assert_eq!(answer.receiver_node_id.len(), 64);
            assert!(!answer.candidates.is_empty());
        }
        // A KVM offer pinned under the retired X.509 `cert-v1` scheme fails closed, as does a
        // legacy payload that omits `pin_scheme` (serde defaults it to `cert-v1`).
        let resp = seat
            .svc
            .handle_request(SeatRequest::AcceptOffer {
                offer: SeatOffer {
                    pin_scheme: PinScheme::CertDerSha256V1,
                    ..kvm_offer(SEAT_PROTOCOL_VERSION, "kvm-cert-v1")
                },
                peer_daemon_id: None,
                modifier_policy: "physical".into(),
            })
            .await;
        assert_eq!(error_code(&resp), "unsupported_pin_scheme", "{resp:?}");
        let mut legacy = serde_json::to_value(kvm_offer(1, "kvm-legacy")).expect("serialize");
        legacy
            .as_object_mut()
            .expect("offer object")
            .remove("pin_scheme");
        let legacy: SeatOffer = serde_json::from_value(legacy).expect("legacy offer");
        assert_eq!(legacy.pin_scheme, PinScheme::CertDerSha256V1);
        let resp = seat
            .svc
            .handle_request(SeatRequest::AcceptOffer {
                offer: legacy,
                peer_daemon_id: None,
                modifier_policy: "physical".into(),
            })
            .await;
        assert_eq!(error_code(&resp), "unsupported_pin_scheme", "{resp:?}");
        // KVM v3 is still rejected.
        let resp = seat
            .svc
            .handle_request(SeatRequest::AcceptOffer {
                offer: kvm_offer(3, "kvm-v3"),
                peer_daemon_id: None,
                modifier_policy: "physical".into(),
            })
            .await;
        assert_eq!(error_code(&resp), "protocol_mismatch");
        // A v1 KVM answer passes the version gate (fails later only for lack of a pending offer).
        let resp = seat
            .svc
            .handle_request(SeatRequest::CommitSender {
                session_id: "kvm-none".into(),
                answer: kvm_answer(1, PinScheme::SpkiDerSha256V2),
            })
            .await;
        assert_eq!(error_code(&resp), "no_pending_offer", "{resp:?}");
        // A KVM answer pinned under the retired `cert-v1` scheme fails closed before any dial.
        let resp = seat
            .svc
            .handle_request(SeatRequest::CommitSender {
                session_id: "kvm-none".into(),
                answer: kvm_answer(SEAT_PROTOCOL_VERSION, PinScheme::CertDerSha256V1),
            })
            .await;
        assert_eq!(error_code(&resp), "unsupported_pin_scheme", "{resp:?}");

        assert_eq!(status(&seat).await.protocol_version, SEAT_PROTOCOL_VERSION);
        let _ = seat
            .svc
            .handle_request(SeatRequest::StopSession { session_id: None })
            .await;
    }

    // ---------------------------------------------------------------------------------------
    // v2 fail-closed validation & candidate sanitisation.
    // ---------------------------------------------------------------------------------------

    #[tokio::test]
    async fn v2_screen_offer_and_answer_validation_fails_closed() {
        let seat = test_seat("v2val", None);
        let accept_code = |offer: ScreenShareOffer| {
            let svc = Arc::clone(&seat.svc);
            async move {
                let resp = svc
                    .handle_request(SeatRequest::AcceptScreenOffer {
                        offer,
                        peer_daemon_id: None,
                    })
                    .await;
                error_code(&resp).to_owned()
            }
        };

        let mut o = v2_offer(ScreenDialDirection::ViewerDialsHost);
        o.candidates = vec![lan("127.0.0.1:40000".parse().expect("addr"))];
        assert_eq!(accept_code(o).await, "invalid_offer", "legacy candidates");
        let mut o = v2_offer(ScreenDialDirection::ViewerDialsHost);
        o.session_binding_token = String::new();
        assert_eq!(accept_code(o).await, "invalid_offer", "missing token");
        let mut o = v2_offer(ScreenDialDirection::ViewerDialsHost);
        o.session_binding_token = "0123456789ABCDEF".repeat(2);
        assert_eq!(accept_code(o).await, "invalid_offer", "uppercase token");
        let mut o = v2_offer(ScreenDialDirection::ViewerDialsHost);
        o.permissions = ScreenPermission::Interactive;
        o.allow_input = false;
        assert_eq!(
            accept_code(o).await,
            "invalid_offer",
            "interactive without allow_input"
        );
        let mut o = v2_offer(ScreenDialDirection::ViewerDialsHost);
        o.pin_scheme = PinScheme::CertDerSha256V1;
        assert_eq!(
            accept_code(o).await,
            "unsupported_pin_scheme",
            "retired cert-v1"
        );
        let mut o = v2_offer(ScreenDialDirection::ViewerDialsHost);
        o.viewer_media_node_id = Some("zz".into());
        assert_eq!(accept_code(o).await, "invalid_offer", "bad media node id");
        let mut o = v2_offer(ScreenDialDirection::ViewerDialsHost);
        o.control_candidates = vec![lan("127.0.0.1:41000".parse().expect("addr"))];
        assert_eq!(
            accept_code(o).await,
            "invalid_offer",
            "VDH offer with candidates"
        );
        let mut o = v2_offer(ScreenDialDirection::HostDialsViewer);
        o.media_candidates = o.control_candidates.clone();
        assert_eq!(
            accept_code(o).await,
            "invalid_offer",
            "overlapping VO/VI candidates"
        );
        let mut o = v2_offer(ScreenDialDirection::HostDialsViewer);
        o.media_candidates = Vec::new();
        assert_eq!(
            accept_code(o).await,
            "invalid_offer",
            "empty media candidates"
        );
        let mut o = v2_offer(ScreenDialDirection::HostDialsViewer);
        o.control_candidates = vec![lan("169.254.169.254:80".parse().expect("addr"))];
        assert_eq!(
            accept_code(o).await,
            "invalid_offer",
            "metadata SSRF candidate"
        );
        let mut o = v2_offer(ScreenDialDirection::ViewerDialsHost);
        o.expires_at_unix_s = 1;
        assert_eq!(accept_code(o).await, "expired_offer");
        assert!(status(&seat).await.active_screen_session.is_none());

        // PrepareScreenViewer validation.
        let prepare = |permissions: Option<ScreenPermission>,
                       allow_input: bool,
                       pin_scheme: PinScheme,
                       direction: ScreenDialDirection,
                       control: Vec<CandidateAddr>,
                       media: Vec<CandidateAddr>| {
            let svc = Arc::clone(&seat.svc);
            async move {
                svc.handle_request(SeatRequest::PrepareScreenViewer {
                    session_id: "scr-prep".into(),
                    peer_daemon_id: None,
                    peer_label: "host".into(),
                    source_mode: "synthetic".into(),
                    allow_input,
                    permissions,
                    pin_scheme,
                    viewer_node_id: Some("ee".repeat(32)),
                    viewer_media_node_id: Some("ef".repeat(32)),
                    direction,
                    control_candidates: control,
                    media_candidates: media,
                })
                .await
            }
        };
        let vdh = ScreenDialDirection::ViewerDialsHost;
        let hdv = ScreenDialDirection::HostDialsViewer;
        let c = || vec![lan("127.0.0.1:44000".parse().expect("addr"))];
        let m = || vec![lan("127.0.0.1:44001".parse().expect("addr"))];
        let r = prepare(None, false, PinScheme::CertDerSha256V1, vdh, vec![], vec![]).await;
        assert_eq!(error_code(&r), "unsupported_pin_scheme", "retired cert-v1");
        let SeatResponse::Error { message, .. } = &r else {
            panic!("cert-v1 prepare must fail: {r:?}");
        };
        assert!(
            message.contains("cert-v1") && message.contains("spki-v2"),
            "{message}"
        );
        let r = prepare(
            Some(ScreenPermission::Interactive),
            false,
            PinScheme::SpkiDerSha256V2,
            vdh,
            vec![],
            vec![],
        )
        .await;
        assert_eq!(error_code(&r), "invalid_request");
        let r = prepare(None, false, PinScheme::SpkiDerSha256V2, vdh, c(), m()).await;
        assert_eq!(
            error_code(&r),
            "invalid_request",
            "VDH delegated viewer with candidates"
        );
        let r = prepare(None, false, PinScheme::SpkiDerSha256V2, hdv, c(), c()).await;
        assert_eq!(
            error_code(&r),
            "invalid_request",
            "HDV overlapping candidates"
        );
        let r = prepare(None, false, PinScheme::SpkiDerSha256V2, hdv, c(), vec![]).await;
        assert_eq!(
            error_code(&r),
            "invalid_request",
            "HDV missing media candidates"
        );
        // ViewOnly forces allow_input=false even when allow_input=true is requested.
        let r = prepare(
            Some(ScreenPermission::ViewOnly),
            true,
            PinScheme::SpkiDerSha256V2,
            vdh,
            vec![],
            vec![],
        )
        .await;
        let SeatResponse::ScreenOffer { offer } = r else {
            panic!("valid prepare: {r:?}");
        };
        assert!(!offer.allow_input && offer.permissions == ScreenPermission::ViewOnly);
        assert!(is_valid_session_binding_token(&offer.session_binding_token));
        let r2 = prepare(None, false, PinScheme::SpkiDerSha256V2, vdh, vec![], vec![]).await;
        let SeatResponse::ScreenOffer { offer: offer2 } = r2 else {
            panic!("re-prepare: {r2:?}");
        };
        assert_ne!(
            offer.session_binding_token, offer2.session_binding_token,
            "fresh CSPRNG token"
        );

        // CommitScreenViewer validation against the pending ViewOnly / VDH offer.
        let commit_code = |answer: ScreenShareAnswer| {
            let svc = Arc::clone(&seat.svc);
            async move {
                let resp = svc
                    .handle_request(SeatRequest::CommitScreenViewer {
                        session_id: "scr-prep".into(),
                        answer,
                    })
                    .await;
                error_code(&resp).to_owned()
            }
        };
        let mut a = v2_answer("scr-prep", vdh);
        a.candidates = vec![lan("127.0.0.1:45000".parse().expect("addr"))];
        assert_eq!(
            commit_code(a).await,
            "invalid_answer",
            "legacy answer candidates"
        );
        let mut a = v2_answer("scr-prep", vdh);
        a.permissions = ScreenPermission::Interactive;
        a.allow_input = true;
        assert_eq!(commit_code(a).await, "invalid_answer", "host escalation");
        let mut a = v2_answer("scr-prep", vdh);
        a.permissions = ScreenPermission::Interactive;
        assert_eq!(
            commit_code(a).await,
            "invalid_answer",
            "interactive without allow_input"
        );
        assert_eq!(
            commit_code(v2_answer("scr-prep", hdv)).await,
            "invalid_answer",
            "direction"
        );
        let mut a = v2_answer("scr-prep", vdh);
        a.pin_scheme = PinScheme::CertDerSha256V1;
        assert_eq!(
            commit_code(a).await,
            "unsupported_pin_scheme",
            "retired cert-v1 answer"
        );
        let mut a = v2_answer("scr-prep", vdh);
        a.media_candidates = a.control_candidates.clone();
        assert_eq!(
            commit_code(a).await,
            "invalid_answer",
            "overlapping answer candidates"
        );
        let mut a = v2_answer("scr-prep", vdh);
        a.host_media_node_id = Some("nope".into());
        assert_eq!(commit_code(a).await, "invalid_answer", "bad host media id");
        let mut a = v2_answer("scr-prep", vdh);
        a.readiness = SeatReadiness::NeedsConsent;
        assert_eq!(commit_code(a).await, "remote_not_ready");
        let mut a = v2_answer("scr-other", vdh);
        a.session_id = "scr-other".into();
        assert_eq!(commit_code(a).await, "session_mismatch");

        // After every rejection the pending offer is intact and the valid answer commits.
        let grant = commit(&seat, "scr-prep", v2_answer("scr-prep", vdh)).await;
        assert_eq!(grant.session_binding_token, offer2.session_binding_token);
        assert_eq!(grant.permissions, ScreenPermission::ViewOnly);
        assert_eq!(
            grant.control_candidates,
            v2_answer("scr-prep", vdh).control_candidates
        );
        let lease = status(&seat)
            .await
            .active_screen_session
            .expect("viewer lease");
        assert_eq!(
            (lease.role.as_str(), lease.session_id.as_str()),
            ("viewer", "scr-prep")
        );
        // Single-use: a second commit has no pending offer.
        assert_eq!(
            commit_code(v2_answer("scr-prep", vdh)).await,
            "no_pending_offer"
        );
        stop_screen(&seat, "scr-prep").await;
        assert!(status(&seat).await.active_screen_session.is_none());
    }

    #[test]
    fn candidate_filter_supports_ipv6_lan_and_denies_metadata() {
        let cand = |addr: &str, kind: CandidateKind| CandidateAddr {
            addr: addr.parse().expect("addr"),
            kind,
        };
        let lan_c = |addr: &str| cand(addr, CandidateKind::DirectLan);
        let ts_c = |addr: &str| cand(addr, CandidateKind::Tailscale);
        let allowed = |c: CandidateAddr| !filter_ordered_candidates(&[c], false).is_empty();

        for ok in [
            "192.168.1.5:5000",
            "10.0.0.2:5000",
            "172.16.4.4:5000",
            "169.254.10.10:5000",
            "[fd12:3456::1]:5000",
            "[fe80::1]:5000",
            "[2a01:4f8::1]:5000",
        ] {
            assert!(
                allowed(lan_c(ok)),
                "{ok} must be an allowed direct_lan candidate"
            );
        }
        for denied in [
            "169.254.169.254:80",
            "169.254.170.2:80",
            "127.0.0.1:5000",
            "0.0.0.0:5000",
            "192.168.1.5:0",
            "100.64.1.1:5000",
            "224.0.0.1:5000",
            "8.8.8.8:5000",
            "[::1]:5000",
            "[::]:5000",
            "[ff02::1]:5000",
            "[::ffff:192.168.1.1]:5000",
            "[::ffff:169.254.169.254]:5000",
            "[fd00:ec2::254]:80",
            "[2001:db8::1]:5000",
            "[2002::1]:5000",
            "[2001:0:1::1]:5000",
            "[fd7a:115c:a1e0::1]:5000",
        ] {
            assert!(
                !allowed(lan_c(denied)),
                "{denied} must be denied as direct_lan"
            );
        }
        assert!(allowed(ts_c("100.101.102.103:5000")));
        assert!(allowed(ts_c("[fd7a:115c:a1e0::5]:5000")));
        assert!(!allowed(ts_c("192.168.1.5:5000")));
        assert!(!allowed(ts_c("[fd12::1]:5000")));

        // Loopback-only mode admits loopback but still denies metadata.
        assert!(!filter_ordered_candidates(&[lan_c("127.0.0.1:5000")], true).is_empty());
        assert!(!filter_ordered_candidates(&[lan_c("[::1]:5000")], true).is_empty());
        assert!(filter_ordered_candidates(&[lan_c("169.254.169.254:80")], true).is_empty());

        // Ordering: ULA/GUA/RFC1918 first, link-local next, Tailscale last; deduplicated.
        let ordered = filter_ordered_candidates(
            &[
                ts_c("100.64.0.9:5000"),
                lan_c("[fe80::1]:5000"),
                lan_c("[fd12::1]:5000"),
                lan_c("[fd12::1]:5000"),
                lan_c("192.168.0.4:5000"),
            ],
            false,
        );
        let addrs: Vec<String> = ordered.iter().map(|(a, _)| a.to_string()).collect();
        assert_eq!(
            addrs,
            vec![
                "[fd12::1]:5000",
                "192.168.0.4:5000",
                "[fe80::1]:5000",
                "100.64.0.9:5000"
            ]
        );
        assert_eq!(ordered[3].1, PathKind::Tailscale);

        // Disjointness between VO and VI candidate lists.
        let shared = [lan_c("192.168.0.4:5000")];
        assert!(validate_role_candidates(&shared, &shared, false).is_err());
        assert!(
            validate_role_candidates(
                &[lan_c("192.168.0.4:5000")],
                &[lan_c("192.168.0.4:5001")],
                false
            )
            .is_ok()
        );
    }

    // ---------------------------------------------------------------------------------------
    // Wire-level seat.sock flows (UnixSeatClient), including agent-owned viewers.
    // ---------------------------------------------------------------------------------------

    #[tokio::test]
    async fn two_seat_agents_complete_mutually_pinned_offer_answer_and_focus_handoff() {
        let base = std::env::temp_dir().join(format!("plugged-in-seat-e2e-{}", std::process::id()));
        let dir_a = base.join("seat-a");
        let dir_b = base.join("seat-b");
        let _ = std::fs::remove_dir_all(&base);

        let lease_a = SeatLease::acquire_in(&dir_a, "test-seat-a").expect("lease a");
        let lease_b = SeatLease::acquire_in(&dir_b, "test-seat-b").expect("lease b");
        let sock_a = lease_a.socket_path().to_path_buf();
        let sock_b = lease_b.socket_path().to_path_buf();
        let listener_a = bind_private_unix_listener(&lease_a).expect("listener a");
        let listener_b = bind_private_unix_listener(&lease_b).expect("listener b");

        let svc_a = Arc::new(SeatService::new(lease_a, loopback_opts()));
        let svc_b = Arc::new(SeatService::new(lease_b, loopback_opts()));

        let srv_a = tokio::spawn(serve_seat_unix(svc_a, listener_a));
        let srv_b = tokio::spawn(serve_seat_unix(svc_b, listener_b));

        // Drive blocking UnixSeatClient off the async runtime thread.
        tokio::task::spawn_blocking(move || {
            let client_a = UnixSeatClient::new(&sock_a);
            let client_b = UnixSeatClient::new(&sock_b);

            let status_a = client_a.status().expect("status a");
            assert_eq!(status_a.readiness, SeatReadiness::Ready);
            assert_eq!(status_a.protocol_version, SEAT_PROTOCOL_VERSION);
            assert!(status_a.active_session.is_none());

            let offer = client_a
                .prepare_sender("sess-01", "linux-peer", Edge::Left, false)
                .expect("prepare sender");
            assert_eq!(offer.sender_node_id.len(), 64);
            assert_eq!(offer.protocol_version, SEAT_PROTOCOL_VERSION);
            assert_eq!(offer.pin_scheme, PinScheme::SpkiDerSha256V2);

            let answer = client_b
                .accept_offer(offer, "physical")
                .expect("accept offer");
            assert_eq!(answer.readiness, SeatReadiness::Ready);
            assert_eq!(answer.return_edge, Edge::Right);
            assert_eq!(answer.receiver_node_id.len(), 64);
            assert_eq!(answer.pin_scheme, PinScheme::SpkiDerSha256V2);
            assert!(!answer.candidates.is_empty());

            client_a
                .commit_sender("sess-01", answer)
                .expect("commit sender");

            // Give QUIC handshake a brief moment to settle, then route focus & verify.
            std::thread::sleep(Duration::from_millis(80));
            client_a.request_focus(true).expect("focus remote");
            std::thread::sleep(Duration::from_millis(60));

            let live_a = client_a.status().expect("live status a");
            let active_a = live_a.active_session.expect("active session on a");
            assert!(
                active_a.connected,
                "sender must be connected over mutual TLS"
            );
            assert!(active_a.focus_remote, "focus must be routed to remote");

            client_a
                .stop_session(Some("sess-01".into()))
                .expect("stop a");
            client_b
                .stop_session(Some("sess-01".into()))
                .expect("stop b");
            client_a.request_yield().expect("yield a");
            client_b.request_yield().expect("yield b");
        })
        .await
        .expect("blocking driver");

        let _ = tokio::time::timeout(Duration::from_secs(2), srv_a).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), srv_b).await;
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Agent-owned viewer over `seat.sock` in BOTH directions: the viewing agent binds and
    /// holds its own `VO` + `VI` legs, the host agent takes in-process custody of both.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn agent_owned_dual_channel_screen_handshake_both_directions_over_seat_sock() {
        let _serial = media_lock().lock().await;
        let base = std::env::temp_dir().join(format!("pi-seat-scr-{}", std::process::id()));
        let dir_viewer = base.join("v");
        let dir_host = base.join("h");
        let _ = std::fs::remove_dir_all(&base);

        let lease_v = SeatLease::acquire_in(&dir_viewer, "test-screen-viewer").expect("lease v");
        let lease_h = SeatLease::acquire_in(&dir_host, "test-screen-host").expect("lease h");
        let sock_v = lease_v.socket_path().to_path_buf();
        let sock_h = lease_h.socket_path().to_path_buf();
        let listener_v = bind_private_unix_listener(&lease_v).expect("listener v");
        let listener_h = bind_private_unix_listener(&lease_h).expect("listener h");

        let svc_v = Arc::new(SeatService::new(lease_v, loopback_opts()));
        let svc_h = Arc::new(SeatService::new(lease_h, loopback_opts()));

        let srv_v = tokio::spawn(serve_seat_unix(svc_v, listener_v));
        let srv_h = tokio::spawn(serve_seat_unix(svc_h, listener_h));

        tokio::task::spawn_blocking(move || {
            let client_v = UnixSeatClient::new(&sock_v).with_timeout(Duration::from_secs(20));
            let client_h = UnixSeatClient::new(&sock_h).with_timeout(Duration::from_secs(20));

            for (sid, direction) in [
                ("screen-vdh", ScreenDialDirection::ViewerDialsHost),
                ("screen-hdv", ScreenDialDirection::HostDialsViewer),
            ] {
                let offer = client_v
                    .prepare_screen_viewer_v2(PrepareScreenViewerParams {
                        session_id: sid.into(),
                        peer_daemon_id: None,
                        peer_label: "linux-host".into(),
                        source_mode: "display".into(),
                        allow_input: true,
                        permissions: None,
                        pin_scheme: PinScheme::SpkiDerSha256V2,
                        viewer_node_id: None,
                        viewer_media_node_id: None,
                        direction,
                        control_candidates: Vec::new(),
                        media_candidates: Vec::new(),
                    })
                    .expect("prepare agent-owned screen viewer");
                assert_eq!(offer.protocol_version, SEAT_PROTOCOL_VERSION);
                assert_eq!(offer.viewer_node_id.len(), 64);
                assert_ne!(
                    offer.viewer_media_node_id.as_deref(),
                    Some(offer.viewer_node_id.as_str())
                );
                assert_eq!(offer.source_mode, "display");
                assert_eq!(offer.permissions, ScreenPermission::Interactive);
                assert!(offer.allow_input);
                assert_eq!(
                    !offer.control_candidates.is_empty(),
                    direction == ScreenDialDirection::HostDialsViewer
                );

                let answer = client_h
                    .accept_screen_offer(offer)
                    .expect("accept screen offer");
                assert_eq!(answer.readiness, SeatReadiness::Ready);
                assert_eq!(answer.direction, direction);
                assert_eq!(answer.host_node_id.len(), 64);
                assert_eq!(answer.permissions, ScreenPermission::Interactive);
                assert_eq!(
                    !answer.control_candidates.is_empty(),
                    direction == ScreenDialDirection::ViewerDialsHost
                );

                let (_msg, grant) = client_v
                    .commit_screen_viewer_with_grant(sid, answer)
                    .expect("commit screen viewer");
                let grant = grant.expect("viewer grant");
                assert_eq!(grant.direction, direction);

                std::thread::sleep(Duration::from_millis(100));
                let active_v = client_v
                    .status()
                    .expect("viewer status")
                    .active_screen_session
                    .expect("active screen session on viewer");
                assert_eq!(active_v.role, "viewer");
                assert!(active_v.connected, "viewer must hold both pinned legs");
                assert!(active_v.peer_addr.is_some());

                let active_h = client_h
                    .status()
                    .expect("host status")
                    .active_screen_session
                    .expect("active screen session on host");
                assert_eq!(active_h.role, "host");
                assert!(active_h.connected, "host must hold both pinned legs");
                assert!(active_h.allow_input);
                assert!(active_h.peer_addr.is_some());

                client_v
                    .stop_screen_session(Some(sid.into()))
                    .expect("stop viewer");
                client_h
                    .stop_screen_session(Some(sid.into()))
                    .expect("stop host");
                assert!(
                    client_v
                        .status()
                        .expect("v")
                        .active_screen_session
                        .is_none()
                );
                assert!(
                    client_h
                        .status()
                        .expect("h")
                        .active_screen_session
                        .is_none()
                );
            }

            client_v.request_yield().expect("yield v");
            client_h.request_yield().expect("yield h");
        })
        .await
        .expect("blocking driver");

        let _ = tokio::time::timeout(Duration::from_secs(2), srv_v).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), srv_h).await;
        let _ = std::fs::remove_dir_all(&base);
    }

    // ---------------------------------------------------------------------------------------- //
    // `seat.sock` auth policy + power teardown at the `serve_seat_unix` boundary
    // ---------------------------------------------------------------------------------------- //

    /// A served `seat.sock` with its own lease dir, cleaned up on drop.
    struct ServedSeat {
        svc: Arc<SeatService>,
        sock: PathBuf,
        dir: PathBuf,
        server: Option<tokio::task::JoinHandle<Result<(), std::io::Error>>>,
    }

    impl ServedSeat {
        async fn stop(mut self) {
            let _ = self.svc.shutdown_sender().send(true);
            if let Some(server) = self.server.take() {
                let res = tokio::time::timeout(Duration::from_secs(5), server)
                    .await
                    .expect("serve_seat_unix exits after shutdown")
                    .expect("serve_seat_unix task");
                res.expect("serve_seat_unix result");
            }
        }
    }

    impl Drop for ServedSeat {
        fn drop(&mut self) {
            if let Some(server) = self.server.take() {
                server.abort();
            }
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn serve_seat(
        tag: &str,
        auth_policy: SeatAuthPolicy,
        configure: impl FnOnce(SeatService) -> SeatService,
    ) -> ServedSeat {
        let dir = std::env::temp_dir().join(format!("pi-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let lease = SeatLease::acquire_in(&dir, &format!("test-{tag}")).expect("seat lease");
        let sock = lease.socket_path().to_path_buf();
        let listener = bind_private_unix_listener(&lease).expect("seat listener");
        let opts = SeatOptions {
            auth_policy: Some(auth_policy),
            ..loopback_opts()
        };
        let svc = Arc::new(configure(SeatService::new(lease, opts)));
        let server = tokio::spawn(serve_seat_unix(Arc::clone(&svc), listener));
        ServedSeat {
            svc,
            sock,
            dir,
            server: Some(server),
        }
    }

    /// How a raw one-shot `seat.sock` exchange ended.
    #[derive(Debug)]
    enum RawEnd {
        /// The server closed the connection (EOF or reset) after sending these bytes.
        Closed(Vec<u8>),
        /// The read timed out: the server neither answered nor closed.
        TimedOut,
    }

    /// Send one newline-delimited [`SeatRequest::Status`] over a raw std Unix stream and read
    /// until the server closes (blocking; run on `spawn_blocking`).
    fn raw_status_exchange(sock: &std::path::Path) -> RawEnd {
        use std::io::{ErrorKind, Read, Write};
        let mut stream = std::os::unix::net::UnixStream::connect(sock).expect("connect seat.sock");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("read timeout");
        let mut req = serde_json::to_vec(&SeatRequest::Status).expect("encode Status");
        req.push(b'\n');
        // A rejected peer may see EPIPE here; the read below classifies the outcome.
        let _ = stream.write_all(&req);
        let mut buf = Vec::new();
        match stream.read_to_end(&mut buf) {
            Ok(_) => RawEnd::Closed(buf),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                RawEnd::TimedOut
            }
            Err(_) => RawEnd::Closed(buf),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn serve_seat_unix_dev_same_uid_policy_answers_status() {
        let seat = serve_seat("auth-dev", SeatAuthPolicy::DevSameUid, |svc| svc);
        assert_eq!(seat.svc.auth_policy(), &SeatAuthPolicy::DevSameUid);

        let sock = seat.sock.clone();
        let end = tokio::task::spawn_blocking(move || raw_status_exchange(&sock))
            .await
            .expect("raw client");
        let RawEnd::Closed(bytes) = end else {
            panic!("same-UID dev peer must be answered, got {end:?}");
        };
        let line = std::str::from_utf8(&bytes).expect("utf8 response");
        let resp: SeatResponse = serde_json::from_str(line.trim()).expect("decode response");
        let SeatResponse::Status { descriptor } = resp else {
            panic!("expected SeatResponse::Status, got {resp:?}");
        };
        assert_eq!(descriptor.protocol_version, SEAT_PROTOCOL_VERSION);

        seat.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn serve_seat_unix_release_policy_rejects_unsigned_test_peer() {
        // macOS: the ad-hoc `cargo test` binary has no Apple-anchored `ZZZZZ99999` signature.
        // Linux trusts the server executable itself. Run this exchange from a separate
        // copy so the test actually supplies an untrusted executable to the policy.
        #[cfg(target_os = "linux")]
        if let Some(sock) = std::env::var_os("PI_TEST_UNTRUSTED_SEAT_SOCKET") {
            assert_rejected(raw_status_exchange(std::path::Path::new(&sock)));
            return;
        }

        fn assert_rejected(end: RawEnd) {
            match end {
                RawEnd::Closed(bytes) => assert!(bytes.is_empty(), "rejected peer received data"),
                RawEnd::TimedOut => panic!("rejected peer must be disconnected, not left open"),
            }
        }

        let release = SeatAuthPolicy::Release {
            team_id: "ZZZZZ99999".into(),
        };
        let seat = serve_seat("auth-rel", release.clone(), |svc| svc);
        assert_eq!(seat.svc.auth_policy(), &release);

        #[cfg(target_os = "linux")]
        let peer = {
            let client = seat.dir.join("untrusted-client");
            std::fs::copy(std::env::current_exe().expect("test path"), &client).expect("copy peer");
            client
        };
        for _ in 0..2 {
            let sock = seat.sock.clone();
            #[cfg(target_os = "linux")]
            let peer = peer.clone();
            tokio::task::spawn_blocking(move || {
                #[cfg(target_os = "linux")]
                {
                    let output = std::process::Command::new(peer)
                        .args([
                            "--exact",
                            "tests::serve_seat_unix_release_policy_rejects_unsigned_test_peer",
                        ])
                        .env("PI_TEST_UNTRUSTED_SEAT_SOCKET", sock)
                        .output()
                        .expect("run untrusted peer");
                    assert!(
                        output.status.success(),
                        "{}",
                        String::from_utf8_lossy(&output.stdout)
                    );
                    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
                }
                #[cfg(not(target_os = "linux"))]
                assert_rejected(raw_status_exchange(&sock));
            })
            .await
            .expect("raw client");
        }

        seat.stop().await;
    }

    #[test]
    fn seat_service_resolves_auth_policy_once_at_startup() {
        let dir = std::env::temp_dir().join(format!("pi-auth-resolve-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let custom = SeatAuthPolicy::Release {
            team_id: "CUSTOM1234".into(),
        };
        let lease = SeatLease::acquire_in(&dir.join("a"), "test-auth-a").expect("lease a");
        let svc = SeatService::new(
            lease,
            SeatOptions {
                auth_policy: Some(custom.clone()),
                enforce_peer_allowlist: false,
                ..loopback_opts()
            },
        );
        assert_eq!(
            svc.auth_policy(),
            &custom,
            "explicit policy is kept verbatim"
        );
        drop(svc);

        // No explicit policy and no allowlist enforcement always resolves to development mode.
        let lease = SeatLease::acquire_in(&dir.join("b"), "test-auth-b").expect("lease b");
        let svc = SeatService::new(
            lease,
            SeatOptions {
                auth_policy: None,
                enforce_peer_allowlist: false,
                ..loopback_opts()
            },
        );
        assert_eq!(svc.auth_policy(), &SeatAuthPolicy::DevSameUid);
        assert_eq!(SeatOptions::default().auth_policy, None);
        drop(svc);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn serve_seat_unix_sleep_runs_teardown_and_display_restore_before_ack() {
        use plugged_in_platform::{MockPowerBackend, MockPowerOp};

        let mock = MockPowerBackend::new();
        let power = PowerCoordinator::with_backend(mock.clone());
        // Each hook run records how many OS sleep acks had fired at that moment.
        let restore_runs: Arc<Mutex<Vec<usize>>> = Arc::new(Mutex::new(Vec::new()));
        let hook: DisplayRestoreHook = {
            let runs = Arc::clone(&restore_runs);
            let mock = Arc::clone(&mock);
            Arc::new(move || runs.lock().expect("runs").push(mock.sleep_acks()))
        };
        let seat = serve_seat("power-sleep", SeatAuthPolicy::DevSameUid, |svc| {
            svc.with_power_coordinator(Arc::clone(&power))
                .with_display_restore_hook(hook)
        });
        assert!(seat.svc.power_coordinator().is_some());

        assert!(
            wait_until(Duration::from_secs(5), || power.subscriber_count() == 1
                && mock.is_monitor_started())
            .await,
            "serve_seat_unix must register a power listener"
        );

        let acked = mock.trigger_will_sleep();
        assert!(
            wait_until(Duration::from_secs(5), || acked.load(Ordering::Acquire)).await,
            "seat teardown must release its SleepAck"
        );
        assert_eq!(mock.sleep_acks(), 1);
        assert_eq!(
            *restore_runs.lock().expect("runs"),
            vec![0],
            "display restore must run exactly once, before the OS sleep ack"
        );
        assert_eq!(
            mock.ops()
                .iter()
                .filter(|op| **op == MockPowerOp::SleepAcknowledged)
                .count(),
            1
        );

        // The server survives sleep teardown and keeps answering.
        let sock = seat.sock.clone();
        let end = tokio::task::spawn_blocking(move || raw_status_exchange(&sock))
            .await
            .expect("raw client");
        let RawEnd::Closed(bytes) = end else {
            panic!("server must still answer after sleep teardown, got {end:?}");
        };
        let resp: SeatResponse =
            serde_json::from_slice(bytes.trim_ascii()).expect("decode response");
        assert!(matches!(resp, SeatResponse::Status { .. }), "{resp:?}");

        seat.stop().await;
        // Clean shutdown drops the listener and runs restore once more (idempotent hook).
        assert_eq!(power.subscriber_count(), 0);
        assert_eq!(mock.sleep_acks(), 1);
        assert_eq!(*restore_runs.lock().expect("runs"), vec![0, 1]);
    }

    // ---------------------------------------------------------------------------------------
    // W3-03: multi-NIC dual-stack candidate gathering, seat policy gate, rebind wiring.
    // ---------------------------------------------------------------------------------------

    fn coordinated_seat(
        tag: &str,
        loopback_only: bool,
        power: Option<Arc<PowerCoordinator>>,
        network: Arc<NetworkCoordinator>,
    ) -> TestSeat {
        let dir = std::env::temp_dir().join(format!("pi-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let lease = SeatLease::acquire_in(&dir, &format!("test-{tag}")).expect("seat lease");
        let opts = SeatOptions {
            loopback_only,
            ..loopback_opts()
        };
        let mut svc = SeatService::new(lease, opts);
        if let Some(power) = power {
            svc = svc.with_power_coordinator(power);
        }
        TestSeat {
            svc: Arc::new(svc.with_network_coordinator(network)),
            dir,
        }
    }

    fn mock_iface(name: &str, index: u32, ip: &str, virtual_nic: bool) -> InterfaceAddr {
        InterfaceAddr {
            if_name: name.into(),
            if_index: index,
            ip: ip.parse().expect("iface ip"),
            is_up: true,
            is_running: true,
            is_loopback: false,
            is_point_to_point: virtual_nic && name.starts_with("utun"),
            is_tunnel_or_virtual: virtual_nic,
        }
    }

    /// Two physical NICs (RFC 1918 IPv4, ULA + GUA IPv6, `fe80::/10`), cloud metadata
    /// addresses on a physical NIC, and virtual `utun` / `awdl` interfaces.
    fn multi_nic_network() -> Arc<NetworkCoordinator> {
        let mock = MockNetworkBackend::new();
        mock.set_interfaces(vec![
            mock_iface("en0", 4, "192.168.1.20", false),
            mock_iface("en0", 4, "fd12:3456:789a::20", false),
            mock_iface("en0", 4, "2a01:4f8:c0de::20", false),
            mock_iface("en0", 4, "fe80::1c2b:3cff:fe4d:5e6f", false),
            mock_iface("en0", 4, "169.254.169.254", false),
            mock_iface("en0", 4, "fd00:ec2::254", false),
            mock_iface("en7", 9, "10.20.30.40", false),
            mock_iface("en7", 9, "172.16.3.4", false),
            mock_iface("utun3", 12, "10.8.0.2", true),
            mock_iface("utun3", 12, "fe80::99", true),
            mock_iface("awdl0", 13, "fe80::aa", true),
            mock_iface("awdl0", 13, "192.168.200.1", true),
        ]);
        NetworkCoordinator::with_backend(mock)
    }

    const MULTI_NIC_V4: [&str; 3] = ["192.168.1.20", "10.20.30.40", "172.16.3.4"];
    const MULTI_NIC_V6: [&str; 3] = [
        "fd12:3456:789a::20",
        "2a01:4f8:c0de::20",
        "fe80::1c2b:3cff:fe4d:5e6f",
    ];
    const NEVER_ADVERTISED: [&str; 6] = [
        "169.254.169.254",
        "fd00:ec2::254",
        "10.8.0.2",
        "fe80::99",
        "fe80::aa",
        "192.168.200.1",
    ];

    fn ips(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|s| s.parse().expect("ip")).collect()
    }

    /// Checks wire hygiene on every candidate and returns the `DirectLan` IPs in order. Any
    /// `Tailscale` candidate comes from this machine's real LocalAPI and must be in range.
    fn checked_direct_lan(cands: &[CandidateAddr], port: u16) -> Vec<IpAddr> {
        let never = ips(&NEVER_ADVERTISED);
        for c in cands {
            assert_eq!(c.addr.port(), port, "{c:?} must carry the bound port");
            assert!(
                !never.contains(&c.addr.ip()),
                "{c:?} must never be advertised"
            );
            if let SocketAddr::V6(v6) = c.addr {
                assert_eq!(v6.scope_id(), 0, "{c:?} must travel with scope_id = 0");
            }
            if c.kind == CandidateKind::Tailscale {
                assert!(
                    match c.addr.ip() {
                        IpAddr::V4(v4) => is_tailscale_cgnat(v4),
                        IpAddr::V6(v6) => is_tailscale_ipv6(v6),
                    },
                    "{c:?} is not a Tailscale address"
                );
            }
        }
        cands
            .iter()
            .filter(|c| c.kind == CandidateKind::DirectLan)
            .map(|c| c.addr.ip())
            .collect()
    }

    #[test]
    fn w3_03_seat_policy_gate_filters_normalizes_and_caps_gathered_candidates() {
        let scoped_ll = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1".parse().expect("ll"),
            5000,
            0,
            7,
        ));
        let sa = |s: &str| s.parse::<SocketAddr>().expect("addr");
        let ts = |s: &str| CandidateAddr {
            addr: sa(s),
            kind: CandidateKind::Tailscale,
        };
        let gathered = vec![
            lan(scoped_ll),
            lan(sa("192.168.1.20:0")),
            lan(sa("169.254.169.254:5000")),
            lan(sa("[fd00:ec2::254]:5000")),
            lan(sa("127.0.0.1:5000")),
            lan(sa("100.101.102.103:5000")),
            ts("100.101.102.103:5000"),
            lan(sa("192.168.1.20:5000")),
            lan(sa("192.168.1.20:5000")),
        ];
        assert_eq!(
            advertisable_candidates(gathered, false),
            vec![
                lan(sa("[fe80::1]:5000")),
                ts("100.101.102.103:5000"),
                lan(sa("192.168.1.20:5000")),
            ],
            "port 0, metadata, loopback and mis-kinded CGNAT dropped; zone stripped; deduped"
        );
        assert_eq!(
            advertisable_candidates(vec![lan(sa("127.0.0.1:5000"))], true),
            vec![lan(sa("127.0.0.1:5000"))]
        );
        let many: Vec<CandidateAddr> = (1..=20)
            .map(|i| lan(sa(&format!("10.0.0.{i}:5000"))))
            .collect();
        assert_eq!(advertisable_candidates(many, false).len(), MAX_CANDIDATES);

        assert_eq!(
            bound_socket_family(sa("0.0.0.0:1")),
            SocketAddressFamily::Ipv4Only
        );
        assert_eq!(
            bound_socket_family(sa("127.0.0.1:1")),
            SocketAddressFamily::Ipv4Only
        );
        assert_eq!(
            bound_socket_family(sa("[::]:1")),
            SocketAddressFamily::DualStack
        );
        assert_eq!(
            bound_socket_family(sa("[fd12::1]:1")),
            SocketAddressFamily::Ipv6Only
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn w3_03_multi_nic_dual_stack_candidates_and_no_dead_ipv6_on_ipv4_only() {
        let seat = coordinated_seat("w303cand", false, None, multi_nic_network());
        let svc = &seat.svc;
        assert!(svc.network_coordinator().is_some());
        assert_eq!(svc.bind_ip(), preferred_wildcard_bind_ip());
        let expected_v4 = ips(&MULTI_NIC_V4);

        // IPv4-only endpoint: every allowed IPv4 NIC address, never a (dead) IPv6 candidate.
        let v4_peer = QuicPeer::bind_client_only(
            SocketAddr::from(([0, 0, 0, 0], 0)),
            TrafficClass::InteractiveVoice,
            BufferProfile::Input,
        )
        .expect("bind ipv4-only peer");
        assert_eq!(v4_peer.socket_family(), SocketAddressFamily::Ipv4Only);
        let port = v4_peer.local_addr().expect("v4 addr").port();
        let vi_peer = QuicPeer::bind_client_only(
            SocketAddr::from(([0, 0, 0, 0], 0)),
            TrafficClass::InteractiveVideo,
            BufferProfile::Media,
        )
        .expect("bind VI");
        let vi_port = vi_peer.local_addr().unwrap().port();
        assert_ne!(port, vi_port);
        let (cands, vi) = svc.paired_candidates(&v4_peer, &vi_peer).await;
        assert_eq!(checked_direct_lan(&vi, vi_port), expected_v4);
        let mut projected = cands.clone();
        for candidate in &mut projected {
            candidate.addr.set_port(vi_port);
        }
        assert_eq!(vi, projected);
        vi_peer.close();
        assert!(
            cands.iter().all(|c| c.addr.is_ipv4()),
            "no IPv6 candidate may be advertised for an IPv4-only socket: {cands:?}"
        );
        assert_eq!(checked_direct_lan(&cands, port), expected_v4);
        v4_peer.close();

        // Same invariant on the KVM receiver path (family derived from the bound address).
        let cands = svc
            .candidates_for_bound_addr(Some(SocketAddr::from(([0, 0, 0, 0], 4242))))
            .await;
        assert!(cands.iter().all(|c| c.addr.is_ipv4()), "{cands:?}");
        assert_eq!(checked_direct_lan(&cands, 4242), expected_v4);

        assert!(svc.candidates_for_bound_addr(None).await.is_empty());
        assert!(
            svc.candidates_for_bound_addr(Some(SocketAddr::from(([0, 0, 0, 0], 0))))
                .await
                .is_empty()
        );

        if !preferred_wildcard_bind_ip().is_ipv6() {
            eprintln!("host lacks dual-stack sockets; skipping the dual-stack half");
            return;
        }
        // Dual-stack endpoint: IPv4, then ULA/GUA, then normalised `fe80::/10`.
        let mut expected_dual = expected_v4;
        expected_dual.extend(ips(&MULTI_NIC_V6));
        let ds_peer = QuicPeer::bind_client_only(
            SocketAddr::new(svc.bind_ip(), 0),
            TrafficClass::InteractiveVoice,
            BufferProfile::Input,
        )
        .expect("bind dual-stack peer");
        assert_eq!(ds_peer.socket_family(), SocketAddressFamily::DualStack);
        let port = ds_peer.local_addr().expect("ds addr").port();
        let cands = svc.candidates_for_peer(&ds_peer).await;
        assert_eq!(checked_direct_lan(&cands, port), expected_dual);
        ds_peer.close();

        let cands = svc
            .candidates_for_bound_addr(Some("[::]:4243".parse().expect("addr")))
            .await;
        assert_eq!(checked_direct_lan(&cands, 4243), expected_dual);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn w3_03_loopback_seat_with_network_coordinator_stays_loopback() {
        let seat = coordinated_seat("w303lo", true, None, multi_nic_network());
        assert_eq!(seat.svc.bind_ip(), LOOPBACK);
        let peer = QuicPeer::bind_client_only(
            SocketAddr::new(seat.svc.bind_ip(), 0),
            TrafficClass::InteractiveVoice,
            BufferProfile::Input,
        )
        .expect("bind loopback peer");
        let addr = peer.local_addr().expect("addr");
        assert_eq!(seat.svc.candidates_for_peer(&peer).await, vec![lan(addr)]);
        assert_eq!(
            seat.svc
                .candidates_for_bound_addr(Some(SocketAddr::new(LOOPBACK, 4244)))
                .await,
            vec![lan(SocketAddr::new(LOOPBACK, 4244))]
        );
        peer.close();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn w3_03_pinned_screen_session_survives_wake_and_network_change_burst() {
        use plugged_in_platform::MockPowerBackend;

        let _serial = media_lock().lock().await;
        let power_mock = MockPowerBackend::new();
        let power = PowerCoordinator::with_backend(power_mock.clone());
        let host_net_mock = MockNetworkBackend::new();
        let host_net = NetworkCoordinator::with_backend(host_net_mock.clone());
        let viewer_net_mock = MockNetworkBackend::new();
        let viewer_net = NetworkCoordinator::with_backend(viewer_net_mock.clone());

        let host = coordinated_seat(
            "w303h",
            true,
            Some(Arc::clone(&power)),
            Arc::clone(&host_net),
        );
        let viewer = coordinated_seat("w303v", true, None, Arc::clone(&viewer_net));
        let sid = "w303-burst";
        let n = negotiate(
            &viewer,
            &host,
            sid,
            ScreenDialDirection::ViewerDialsHost,
            false,
        )
        .await;

        let sink = Arc::new(PixelSink::default());
        let cfg = PinnedViewerConfig::from_grant_with_network(
            &n.grant,
            n.transport,
            viewer.svc.network_coordinator().cloned(),
        )
        .expect("viewer config");
        assert!(cfg.network.is_some());
        let handle = spawn_pinned_viewer(cfg, Arc::clone(&sink) as Arc<dyn ScreenShareHost>);
        assert!(
            wait_until(Duration::from_secs(12), || sink.frames() >= 3).await,
            "frames before burst: {}",
            sink.frames()
        );

        // The host streamer's rebind coordinator listens on the seat's own coordinators.
        assert!(
            wait_until(Duration::from_secs(5), || host_net.subscriber_count() >= 1
                && host_net_mock.monitor_started()
                && power.subscriber_count() >= 1)
            .await,
            "SeatService must wire network + power into PinnedHostConfig"
        );
        let stats = host_stats(&host).await;
        let rebinds_before = stats.rebinds();

        // Burst: interface + route churn on both sides, plus a wake, all inside one window.
        for _ in 0..5 {
            assert!(host_net_mock.emit_change(NetworkChangeKind::InterfaceOrAddressChanged) >= 1);
            host_net_mock.emit_change(NetworkChangeKind::RouteChanged);
            viewer_net_mock.emit_change(NetworkChangeKind::InterfaceOrAddressChanged);
        }
        assert!(power_mock.trigger_did_wake() >= 1);

        assert!(
            wait_until(Duration::from_secs(5), || stats.rebinds() > rebinds_before).await,
            "wake / network burst must rebind the host control + media endpoints"
        );
        tokio::time::sleep(Duration::from_millis(400)).await;
        let rebinds = stats.rebinds() - rebinds_before;
        assert!(
            rebinds <= 2,
            "burst must coalesce into a debounced rebind, got {rebinds}"
        );
        assert_eq!(
            stats.rebind_failures(),
            0,
            "port-preserving rebind must not fail"
        );

        let frames_after_burst = sink.frames();
        assert!(
            wait_until(Duration::from_secs(10), || sink.frames()
                >= frames_after_burst + 3)
            .await,
            "media must keep flowing after the rebind ({} -> {})",
            frames_after_burst,
            sink.frames()
        );
        let host_live = status(&host)
            .await
            .active_screen_session
            .expect("host session survives the burst");
        assert!(host_live.connected);
        assert!(!sink.disconnected.load(Ordering::SeqCst));

        stop_screen(&host, sid).await;
        stop_screen(&viewer, sid).await;
        assert!(status(&host).await.active_screen_session.is_none());
        handle.shutdown();
        assert!(
            wait_until(Duration::from_secs(3), || host_net.subscriber_count() == 0).await,
            "host teardown must unregister its network listener"
        );
    }
}
