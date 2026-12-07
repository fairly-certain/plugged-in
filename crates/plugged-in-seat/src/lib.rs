//! Single-owner graphical seat controller and peer-UID-verified Unix socket server
//! (`#![forbid(unsafe_code)]`).
//!
//! Owns the [`SeatLease`], pending ephemeral sender offers (30 s TTL), mutually pinned
//! ephemeral QUIC listeners/senders, local LAN + Tailscale candidate gathering, and
//! graceful `Yield` handoff.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use plugged_in_core::{
    Engine, EngineCommand, EngineHost, EngineSnapshot, FocusOwner, ReceiverConfig, SenderConfig,
    opposite_edge,
};
use plugged_in_platform::{
    BufferProfile, ModifierPolicy, SeatLease, TrafficClass, native_display_topology,
    probe_permissions, request_and_open_settings, reveal_current_app_in_finder,
    verify_unix_peer_authorized,
};
use plugged_in_protocol::{
    ActiveScreenSession, ActiveSeatSession, CandidateAddr, CandidateKind, Edge, FormFactor,
    PermissionKind, PermissionStatus, SEAT_PROTOCOL_VERSION, ScreenShareAnswer, ScreenShareOffer,
    SeatAnswer, SeatDescriptor, SeatOffer, SeatReadiness, SeatRequest, SeatResponse, SeatRole,
};
use plugged_in_session::{
    HostSourceMode, PinnedHostConfig, PinnedHostStats, run_pinned_host_streamer,
};
use plugged_in_transport::{NodeId, PathKind, PeerSession, QuicPeer, SessionRole, TransportError};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::{Mutex as AsyncMutex, Semaphore, watch};

const OFFER_TTL_SECS: u64 = 30;
const OFFER_CLOCK_SKEW_SECS: u64 = 300;
const PROBE_CACHE_TTL: Duration = Duration::from_secs(2);
const MAX_REQUEST_BYTES: usize = 256 * 1024;
const MAX_SEAT_LOGS: usize = 40;
const MAX_CONCURRENT_UNIX_CLIENTS: usize = 16;
const MAX_CANDIDATES: usize = 6;
const CLIENT_READ_TIMEOUT: Duration = Duration::from_secs(5);
const CANDIDATE_GATHER_TIMEOUT: Duration = Duration::from_millis(1500);
const COMMIT_DIAL_DEADLINE: Duration = Duration::from_secs(6);
const SCREEN_HAPPY_EYEBALLS_HEADSTART: Duration = Duration::from_millis(120);

/// Runtime options for [`SeatService`] (production defaults enable real OS capture/injection).
#[derive(Debug, Clone, Copy)]
pub struct SeatOptions {
    pub inject_to_os: bool,
    pub capture_os: bool,
    /// Include `127.0.0.1:<port>` in advertised candidates (used only in loopback integration tests).
    pub loopback_only: bool,
    /// Restrict `seat.sock` callers to verified trusted local executables (`swd`, `Somewhere.app`,
    /// `Plugged-In.app`, `plugged-in-agent`) in addition to same-UID enforcement.
    pub enforce_peer_allowlist: bool,
}

impl Default for SeatOptions {
    fn default() -> Self {
        Self {
            inject_to_os: true,
            capture_os: true,
            loopback_only: false,
            enforce_peer_allowlist: false,
        }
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

struct PendingScreenViewerOffer {
    session_id: String,
    peer_daemon_id: Option<String>,
    peer_label: String,
    source_mode: String,
    peer: QuicPeer,
    expires_at: Instant,
}

struct ActiveScreenSessionRuntime {
    session_id: String,
    peer_daemon_id: Option<String>,
    peer_label: String,
    role: String,
    source_mode: String,
    allow_input: bool,
    local_addr: SocketAddr,
    peer_addr: Arc<Mutex<Option<SocketAddr>>>,
    connected: Arc<AtomicBool>,
    running: Arc<AtomicBool>,
    stats: Arc<PinnedHostStats>,
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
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
            local_addr: self.local_addr.to_string(),
            peer_addr,
            connected: self.connected.load(Ordering::Acquire),
            allow_input: self.allow_input,
            frames_sent: self.stats.frames_sent(),
            bitrate_kbps: self.stats.bitrate_kbps(),
            width: self.stats.width(),
            height: self.stats.height(),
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
}

struct CachedProbe {
    at: Instant,
    permissions: plugged_in_protocol::PermissionReport,
    topology: plugged_in_protocol::DisplayTopology,
}

/// Single-owner graphical seat runtime holding [`SeatLease`] for its lifetime.
pub struct SeatService {
    lease: Arc<SeatLease>,
    options: SeatOptions,
    host_name: String,
    state: AsyncMutex<SeatState>,
    probe_cache: Mutex<Option<CachedProbe>>,
    shutdown_tx: watch::Sender<bool>,
}

impl SeatService {
    #[must_use]
    pub fn new(lease: SeatLease, options: SeatOptions) -> Self {
        let (shutdown_tx, _) = watch::channel(false);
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
            }),
            probe_cache: Mutex::new(None),
            shutdown_tx,
        }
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
    /// restoring local focus).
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
                viewer_node_id,
            } => {
                self.handle_prepare_screen_viewer(
                    session_id,
                    peer_daemon_id,
                    peer_label,
                    source_mode,
                    allow_input,
                    viewer_node_id,
                )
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

        let bind_ip = if self.options.loopback_only {
            SocketAddr::from(([127, 0, 0, 1], 0))
        } else {
            SocketAddr::from(([0, 0, 0, 0], 0))
        };
        let peer = match QuicPeer::bind_client_only(
            bind_ip,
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

        let local_port = peer.local_addr().map_or(0, |a| a.port());
        let sender_node_id = peer.node_id().to_hex();
        let candidates = gather_candidates_async(local_port, self.options.loopback_only).await;
        let topology = native_display_topology();
        let now_unix = now_unix_secs();
        let expires_at_unix_s = now_unix.saturating_add(OFFER_TTL_SECS);

        let offer = SeatOffer {
            protocol_version: SEAT_PROTOCOL_VERSION,
            session_id: session_id.clone(),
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
        if offer.protocol_version != SEAT_PROTOCOL_VERSION {
            return SeatResponse::Error {
                code: "protocol_mismatch".into(),
                message: format!(
                    "unsupported seat protocol version {} (expected {SEAT_PROTOCOL_VERSION})",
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
        if offer.expires_at_unix_s > 0
            && now_unix_secs() > offer.expires_at_unix_s.saturating_add(OFFER_CLOCK_SKEW_SECS)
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
        let bind_addr = if self.options.loopback_only {
            SocketAddr::from(([127, 0, 0, 1], 0))
        } else {
            SocketAddr::from(([0, 0, 0, 0], 0))
        };
        let mut cfg = ReceiverConfig::new(bind_addr, policy, return_edge, screen_w, screen_h);
        cfg.inject_to_os = self.options.inject_to_os;
        cfg.expected_client_node_id = Some(expected_client);
        cfg.enable_clipboard = offer.enable_clipboard;
        cfg.accept_timeout = Some(Duration::from_secs(ttl.saturating_add(15)));
        cfg.topology = Some(topology.clone());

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

        let bound_port = engine.local_addr().map_or(0, |a| a.port());
        let receiver_node_id = engine.node_id().to_hex();
        let candidates = gather_candidates_async(bound_port, self.options.loopback_only).await;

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
        if answer.protocol_version != SEAT_PROTOCOL_VERSION {
            return SeatResponse::Error {
                code: "protocol_mismatch".into(),
                message: format!(
                    "unsupported seat answer protocol version {} (expected {SEAT_PROTOCOL_VERSION})",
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

        let ordered = self.filter_ordered_candidates(&answer.candidates);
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
            format!("Armed pinned KVM session to {label} ({edge:?} edge) — waiting for peer handshake")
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
            active
                .engine
                .send_command(EngineCommand::FocusToRemote { edge_normalized: 0.5 });
            SeatResponse::Ok {
                message: "Focus routed to remote peer".into(),
            }
        } else {
            active
                .engine
                .send_command(EngineCommand::ReturnFocus { edge_normalized: 0.5 });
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

    fn filter_ordered_candidates(&self, candidates: &[CandidateAddr]) -> Vec<(SocketAddr, PathKind)> {
        let mut ordered: Vec<(SocketAddr, PathKind)> = Vec::new();
        for kind_filter in [CandidateKind::DirectLan, CandidateKind::Tailscale] {
            for c in candidates {
                if c.kind != kind_filter {
                    continue;
                }
                if c.addr.port() == 0 || c.addr.ip().is_unspecified() {
                    continue;
                }
                if !self.options.loopback_only {
                    let valid_class = match (c.kind, c.addr.ip()) {
                        (CandidateKind::DirectLan, IpAddr::V4(v4)) => {
                            is_private_lan_ipv4(v4)
                                && !is_tailscale_cgnat(v4)
                                && !v4.is_multicast()
                                && !v4.is_broadcast()
                        }
                        (CandidateKind::Tailscale, IpAddr::V4(v4)) => is_tailscale_cgnat(v4),
                        _ => false,
                    };
                    if !valid_class {
                        continue;
                    }
                }
                let path = match c.kind {
                    CandidateKind::DirectLan => PathKind::DirectLan,
                    CandidateKind::Tailscale => PathKind::Tailscale,
                };
                if !ordered.iter().any(|(a, _)| *a == c.addr) {
                    ordered.push((c.addr, path));
                    if ordered.len() >= MAX_CANDIDATES {
                        break;
                    }
                }
            }
            if ordered.len() >= MAX_CANDIDATES {
                break;
            }
        }
        ordered
    }

    async fn handle_prepare_screen_viewer(
        &self,
        session_id: String,
        peer_daemon_id: Option<String>,
        peer_label: String,
        source_mode: String,
        allow_input: bool,
        viewer_node_id: Option<String>,
    ) -> SeatResponse {
        if session_id.trim().is_empty() {
            return SeatResponse::Error {
                code: "invalid_request".into(),
                message: "screen session_id must not be empty".into(),
            };
        }
        let source_mode = normalize_screen_source(&source_mode).to_owned();

        // Client-owned zero-copy GUI viewer path: validate the caller's 64-hex NodeId and
        // return a ScreenShareOffer directly without binding an unused UDP socket in the agent.
        if let Some(hex) = viewer_node_id {
            let parsed = match NodeId::from_hex(&hex) {
                Ok(id) => id,
                Err(e) => {
                    return SeatResponse::Error {
                        code: "invalid_request".into(),
                        message: format!("invalid viewer_node_id: {e}"),
                    };
                }
            };
            let now_unix = now_unix_secs();
            let offer = ScreenShareOffer {
                protocol_version: SEAT_PROTOCOL_VERSION,
                session_id,
                viewer_node_id: parsed.to_hex(),
                viewer_label: self.host_name.clone(),
                source_mode,
                allow_input,
                candidates: Vec::new(),
                expires_at_unix_s: now_unix.saturating_add(OFFER_TTL_SECS),
                ttl_secs: OFFER_TTL_SECS,
            };
            return SeatResponse::ScreenOffer { offer };
        }

        {
            let mut st = self.state.lock().await;
            if let Some(ref p) = st.pending_screen_viewer {
                if Instant::now() > p.expires_at {
                    st.pending_screen_viewer = None;
                } else if p.session_id != session_id {
                    return SeatResponse::Error {
                        code: "busy".into(),
                        message: format!(
                            "another screen-sharing handshake ({}) is already in progress",
                            p.session_id
                        ),
                    };
                }
            }
        }

        let bind_ip = if self.options.loopback_only {
            SocketAddr::from(([127, 0, 0, 1], 0))
        } else {
            SocketAddr::from(([0, 0, 0, 0], 0))
        };
        let peer = match QuicPeer::bind_client_only(
            bind_ip,
            TrafficClass::InteractiveVideo,
            BufferProfile::Media,
        ) {
            Ok(p) => p,
            Err(e) => {
                return SeatResponse::Error {
                    code: "bind_failed".into(),
                    message: format!("failed to bind ephemeral screen viewer QUIC socket: {e}"),
                };
            }
        };

        let local_port = peer.local_addr().map_or(0, |a| a.port());
        let viewer_node_id = peer.node_id().to_hex();
        let candidates = gather_candidates_async(local_port, self.options.loopback_only).await;
        let now_unix = now_unix_secs();
        let expires_at_unix_s = now_unix.saturating_add(OFFER_TTL_SECS);

        let offer = ScreenShareOffer {
            protocol_version: SEAT_PROTOCOL_VERSION,
            session_id: session_id.clone(),
            viewer_node_id,
            viewer_label: self.host_name.clone(),
            source_mode: source_mode.clone(),
            allow_input,
            candidates,
            expires_at_unix_s,
            ttl_secs: OFFER_TTL_SECS,
        };

        let mut st = self.state.lock().await;
        st.pending_screen_viewer = Some(PendingScreenViewerOffer {
            session_id,
            peer_daemon_id,
            peer_label,
            source_mode,
            peer,
            expires_at: Instant::now() + Duration::from_secs(OFFER_TTL_SECS),
        });

        SeatResponse::ScreenOffer { offer }
    }

    async fn handle_accept_screen_offer(
        &self,
        offer: ScreenShareOffer,
        peer_daemon_id: Option<String>,
    ) -> SeatResponse {
        if offer.protocol_version != SEAT_PROTOCOL_VERSION {
            return SeatResponse::Error {
                code: "protocol_mismatch".into(),
                message: format!(
                    "unsupported seat protocol version {} (expected {SEAT_PROTOCOL_VERSION})",
                    offer.protocol_version
                ),
            };
        }
        if offer.session_id.trim().is_empty() {
            return SeatResponse::Error {
                code: "invalid_offer".into(),
                message: "screen offer session_id must not be empty".into(),
            };
        }
        if offer.expires_at_unix_s > 0
            && now_unix_secs() > offer.expires_at_unix_s.saturating_add(OFFER_CLOCK_SKEW_SECS)
        {
            return SeatResponse::Error {
                code: "expired_offer".into(),
                message: "screen offer expired before acceptance".into(),
            };
        }
        let expected_viewer = match NodeId::from_hex(&offer.viewer_node_id) {
            Ok(id) => id,
            Err(e) => {
                return SeatResponse::Error {
                    code: "invalid_offer".into(),
                    message: format!("invalid viewer_node_id: {e}"),
                };
            }
        };

        let source_mode = normalize_screen_source(&offer.source_mode).to_owned();
        let (permissions, topology) = self.probe_cached(true);

        if self.options.capture_os
            && source_mode != "synthetic"
            && !permissions.is_granted(PermissionKind::ScreenRecording)
        {
            return SeatResponse::ScreenAnswer {
                answer: ScreenShareAnswer {
                    protocol_version: SEAT_PROTOCOL_VERSION,
                    session_id: offer.session_id,
                    host_node_id: String::new(),
                    host_label: self.host_name.clone(),
                    source_mode,
                    allow_input: false,
                    candidates: Vec::new(),
                    topology,
                    readiness: SeatReadiness::NeedsConsent,
                    permissions,
                },
            };
        }

        // Atomically reserve the screen-host slot before binding/gathering so concurrent offers
        // cannot race past the busy check or clobber another live session.
        {
            let mut st = self.state.lock().await;
            if st
                .active_screen
                .as_ref()
                .is_some_and(|s| !s.running.load(Ordering::Acquire))
            {
                st.active_screen = None;
            }
            if let Some(ref in_flight) = st.accepting_screen_session
                && in_flight != &offer.session_id
            {
                return SeatResponse::Error {
                    code: "busy".into(),
                    message: format!(
                        "another screen-sharing accept ({in_flight}) is already in progress"
                    ),
                };
            }
            if let Some(ref active) = st.active_screen
                && active.session_id != offer.session_id
            {
                return SeatResponse::Error {
                    code: "busy".into(),
                    message: format!(
                        "screen sharing session ({}) is already active on this seat",
                        active.session_id
                    ),
                };
            }
            st.accepting_screen_session = Some(offer.session_id.clone());
        }
        let clear_accepting = || async {
            let mut st = self.state.lock().await;
            if st.accepting_screen_session.as_deref() == Some(offer.session_id.as_str()) {
                st.accepting_screen_session = None;
            }
        };

        let granted_allow_input = offer.allow_input
            && (!self.options.inject_to_os
                || permissions.is_granted(PermissionKind::Accessibility));

        let bind_addr = if self.options.loopback_only {
            SocketAddr::from(([127, 0, 0, 1], 0))
        } else {
            SocketAddr::from(([0, 0, 0, 0], 0))
        };
        let server = match QuicPeer::bind_mutual_pinned(
            bind_addr,
            PathKind::DirectLan,
            TrafficClass::InteractiveVideo,
            BufferProfile::Media,
            expected_viewer,
        ) {
            Ok(p) => p,
            Err(e) => {
                clear_accepting().await;
                return SeatResponse::Error {
                    code: "screen_host_bind_failed".into(),
                    message: format!("failed to bind mutually-pinned screen host listener: {e}"),
                };
            }
        };
        let local_addr = server.local_addr().unwrap_or(bind_addr);
        let host_node_id = server.node_id().to_hex();
        let candidates = gather_candidates_async(local_addr.port(), self.options.loopback_only).await;
        let accept_timeout = Duration::from_secs(offer.ttl_secs.clamp(5, 60).saturating_add(15));

        let host_source = if !self.options.capture_os {
            HostSourceMode::Synthetic
        } else {
            HostSourceMode::from_wire_str(&source_mode)
        };
        let host_lease = Arc::clone(&self.lease);
        let use_noop_injector = !self.options.inject_to_os;

        let peer_addr_slot: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
        let connected = Arc::new(AtomicBool::new(false));
        let running = Arc::new(AtomicBool::new(true));
        let stats = Arc::new(PinnedHostStats::new());
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let peer_slot_task = Arc::clone(&peer_addr_slot);
        let conn_task = Arc::clone(&connected);
        let run_task = Arc::clone(&running);
        let stats_task = Arc::clone(&stats);
        let task = tokio::spawn(async move {
            let (hs_tx, mut hs_rx) = tokio::sync::mpsc::channel::<PeerSession>(4);
            let hs_permits = Arc::new(Semaphore::new(8));
            let deadline = tokio::time::Instant::now() + accept_timeout;
            let accepted = loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break None;
                        }
                    }
                    _ = tokio::time::sleep_until(deadline) => {
                        break None;
                    }
                    ready = hs_rx.recv() => {
                        if let Some(sess) = ready {
                            break Some(sess);
                        }
                    }
                    inc = server.accept_incoming() => match inc {
                        Some(incoming) => {
                            let Ok(permit) = Arc::clone(&hs_permits).try_acquire_owned() else {
                                incoming.refuse();
                                continue;
                            };
                            let tx = hs_tx.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                if let Ok(Ok(conn)) =
                                    tokio::time::timeout(Duration::from_secs(4), incoming).await
                                {
                                    let _ = tx.try_send(QuicPeer::wrap_connection(conn));
                                }
                            });
                        }
                        None => break None,
                    }
                }
            };
            if let Some(mut current_session) = accepted {
                loop {
                    *peer_slot_task
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) =
                        Some(current_session.remote_addr());
                    conn_task.store(true, Ordering::Release);

                    let streamer_res = run_pinned_host_streamer(PinnedHostConfig {
                        session: current_session.clone(),
                        source: host_source,
                        allow_input: granted_allow_input,
                        seat_lease: Some(Arc::clone(&host_lease)),
                        use_noop_injector,
                        shutdown: shutdown_rx.clone(),
                        stats: Arc::clone(&stats_task),
                    })
                    .await;
                    let streamer_ok = match streamer_res {
                        Ok(()) => true,
                        Err(err) => {
                            eprintln!("[plugged-in-seat] pinned host streamer error: {err}");
                            false
                        }
                    };

                    current_session.close();
                    conn_task.store(false, Ordering::Release);

                    let stop_now = *shutdown_rx.borrow();
                    // Happy-Eyeballs race recovery: if the first accepted leg closed before the
                    // viewer sent any VACK/CLKP/SYNC/RDY0/input traffic (e.g., a losing dial leg)
                    // and a live winning leg is already queued in `hs_rx`, cleanly adopt it.
                    if streamer_ok
                        && !stop_now
                        && stats_task.control_packets_rx() == 0
                        && let Some(next_sess) = next_live_queued_session(&mut hs_rx)
                    {
                        current_session = next_sess;
                        continue;
                    }
                    break;
                }
            }
            while let Ok(stale) = hs_rx.try_recv() {
                stale.close();
            }
            conn_task.store(false, Ordering::Release);
            run_task.store(false, Ordering::Release);
            server.close();
        });

        self.install_active_screen(ActiveScreenSessionRuntime {
            session_id: offer.session_id.clone(),
            peer_daemon_id,
            peer_label: offer.viewer_label,
            role: "host".into(),
            source_mode: source_mode.clone(),
            allow_input: granted_allow_input,
            local_addr,
            peer_addr: peer_addr_slot,
            connected,
            running,
            stats,
            shutdown_tx,
            task,
        })
        .await;
        clear_accepting().await;

        SeatResponse::ScreenAnswer {
            answer: ScreenShareAnswer {
                protocol_version: SEAT_PROTOCOL_VERSION,
                session_id: offer.session_id,
                host_node_id,
                host_label: self.host_name.clone(),
                source_mode,
                allow_input: granted_allow_input,
                candidates,
                topology,
                readiness: SeatReadiness::Ready,
                permissions,
            },
        }
    }

    async fn handle_commit_screen_viewer(
        &self,
        session_id: &str,
        answer: ScreenShareAnswer,
    ) -> SeatResponse {
        if answer.protocol_version != SEAT_PROTOCOL_VERSION {
            return SeatResponse::Error {
                code: "protocol_mismatch".into(),
                message: format!(
                    "unsupported screen answer protocol version {} (expected {SEAT_PROTOCOL_VERSION})",
                    answer.protocol_version
                ),
            };
        }
        if answer.session_id != session_id {
            return SeatResponse::Error {
                code: "session_mismatch".into(),
                message: format!(
                    "screen answer session_id '{}' does not match commit session_id '{session_id}'",
                    answer.session_id
                ),
            };
        }
        if answer.readiness != SeatReadiness::Ready {
            return SeatResponse::Error {
                code: "remote_not_ready".into(),
                message: format!(
                    "remote screen host {} is not ready ({:?})",
                    answer.host_label, answer.readiness
                ),
            };
        }
        let expected_host = match NodeId::from_hex(&answer.host_node_id) {
            Ok(id) => id,
            Err(e) => {
                return SeatResponse::Error {
                    code: "invalid_answer".into(),
                    message: format!("invalid host_node_id: {e}"),
                };
            }
        };

        let ordered = self.filter_ordered_candidates(&answer.candidates);
        if ordered.is_empty() {
            return SeatResponse::Error {
                code: "no_candidates".into(),
                message: "remote screen host returned zero reachable UDP candidates".into(),
            };
        }

        let (pending, prev_screen) = {
            let mut st = self.state.lock().await;
            let Some(ref p) = st.pending_screen_viewer else {
                return SeatResponse::Error {
                    code: "no_pending_offer".into(),
                    message: "no pending screen viewer offer found (expired or already committed)"
                        .into(),
                };
            };
            if p.session_id != session_id {
                return SeatResponse::Error {
                    code: "session_mismatch".into(),
                    message: "commit session_id does not match pending screen viewer offer".into(),
                };
            }
            if Instant::now() > p.expires_at {
                st.pending_screen_viewer = None;
                return SeatResponse::Error {
                    code: "expired_offer".into(),
                    message: "pending screen viewer offer expired before commit".into(),
                };
            }
            let pending = st.pending_screen_viewer.take().unwrap();
            st.connecting_screen_session = Some(pending.session_id.clone());
            let prev = st.active_screen.take();
            (pending, prev)
        };

        if let Some(prev) = prev_screen {
            prev.shutdown().await;
        }

        let local_addr = pending
            .peer
            .local_addr()
            .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
        let (session, winning_addr) = match tokio::time::timeout(
            COMMIT_DIAL_DEADLINE,
            dial_screen_host(&pending.peer, &ordered, expected_host),
        )
        .await
        {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => {
                let mut st = self.state.lock().await;
                if st.connecting_screen_session.as_deref() == Some(session_id) {
                    st.connecting_screen_session = None;
                }
                return SeatResponse::Error {
                    code: "screen_dial_failed".into(),
                    message: format!("failed to connect mutually-pinned screen viewer: {e}"),
                };
            }
            Err(_) => {
                let mut st = self.state.lock().await;
                if st.connecting_screen_session.as_deref() == Some(session_id) {
                    st.connecting_screen_session = None;
                }
                return SeatResponse::Error {
                    code: "dial_timeout".into(),
                    message: "timed out connecting mutually-pinned screen viewer".into(),
                };
            }
        };

        // Check if StopScreenSession cancelled this in-flight commit while we were dialing.
        {
            let mut st = self.state.lock().await;
            if st.connecting_screen_session.as_deref() != Some(session_id) {
                session.close();
                pending.peer.close();
                return SeatResponse::Error {
                    code: "cancelled".into(),
                    message: "screen session was stopped while connecting".into(),
                };
            }
            st.connecting_screen_session = None;
        }

        let peer_addr_slot = Arc::new(Mutex::new(Some(winning_addr)));
        let connected = Arc::new(AtomicBool::new(true));
        let running = Arc::new(AtomicBool::new(true));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let conn_task = Arc::clone(&connected);
        let run_task = Arc::clone(&running);
        let peer_owned = pending.peer;
        let task = tokio::spawn(async move {
            tokio::select! {
                _ = shutdown_rx.changed() => {}
                _ = session.closed() => {}
            }
            session.close();
            conn_task.store(false, Ordering::Release);
            run_task.store(false, Ordering::Release);
            peer_owned.close();
        });

        let label = pending.peer_label;
        let source_mode = pending.source_mode;
        self.install_active_screen(ActiveScreenSessionRuntime {
            session_id: pending.session_id,
            peer_daemon_id: pending.peer_daemon_id,
            peer_label: label.clone(),
            role: "viewer".into(),
            source_mode: source_mode.clone(),
            allow_input: answer.allow_input,
            local_addr,
            peer_addr: peer_addr_slot,
            connected,
            running,
            stats: Arc::new(PinnedHostStats::new()),
            shutdown_tx,
            task,
        })
        .await;

        SeatResponse::ScreenCommitted {
            connected: true,
            message: format!(
                "Connected mutually pinned screen viewer to {label} ({source_mode} via {winning_addr})"
            ),
        }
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

fn normalize_screen_source(raw: &str) -> &'static str {
    HostSourceMode::from_wire_str(raw).as_wire_str()
}

fn next_live_queued_session(
    hs_rx: &mut tokio::sync::mpsc::Receiver<PeerSession>,
) -> Option<PeerSession> {
    while let Ok(sess) = hs_rx.try_recv() {
        if !sess.is_closed() {
            return Some(sess);
        }
        sess.close();
    }
    None
}

type ScreenDialFuture<'a> = Pin<
    Box<dyn Future<Output = (SocketAddr, Result<PeerSession, TransportError>)> + Send + 'a>,
>;

async fn dial_screen_host(
    peer: &QuicPeer,
    candidates: &[(SocketAddr, PathKind)],
    expected_host: NodeId,
) -> Result<(PeerSession, SocketAddr), TransportError> {
    if candidates.is_empty() {
        return Err(TransportError::Config("no screen dial candidates".into()));
    }
    if candidates.len() == 1 {
        let (addr, path) = candidates[0];
        let sess = peer
            .connect_pinned_with_role(addr, path, SessionRole::Media, expected_host)
            .await?;
        return Ok((sess, addr));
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

    let make_fut = |addr: SocketAddr, path: PathKind| -> ScreenDialFuture<'_> {
        Box::pin(async move {
            let res = peer
                .connect_pinned_with_role(addr, path, SessionRole::Media, expected_host)
                .await;
            (addr, res)
        })
    };

    let mut active: Vec<ScreenDialFuture<'_>> =
        wave_a.into_iter().map(|(a, p)| make_fut(a, p)).collect();
    let mut last_err: Option<TransportError> = None;
    let stagger = tokio::time::sleep(SCREEN_HAPPY_EYEBALLS_HEADSTART);
    tokio::pin!(stagger);

    loop {
        if active.is_empty() {
            if !wave_b.is_empty() {
                for (a, p) in wave_b.drain(..) {
                    active.push(make_fut(a, p));
                }
            } else {
                return Err(last_err.unwrap_or_else(|| {
                    TransportError::Config("all screen dial candidates failed".into())
                }));
            }
        }
        let poll_next = std::future::poll_fn(|cx| {
            for idx in 0..active.len() {
                if let std::task::Poll::Ready((addr, res)) = active[idx].as_mut().poll(cx) {
                    let _completed = active.swap_remove(idx);
                    return std::task::Poll::Ready(res.map(|s| (s, addr)));
                }
            }
            std::task::Poll::Pending
        });
        tokio::select! {
            biased;
            res = poll_next => match res {
                Ok(winner) => {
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

/// Serve [`SeatService`] over a user-private Unix domain socket, verifying peer credentials on
/// every connection and exiting cleanly on `Yield` or `SIGTERM`/`SIGINT`.
pub async fn serve_seat_unix(
    service: Arc<SeatService>,
    std_listener: std::os::unix::net::UnixListener,
) -> Result<(), std::io::Error> {
    std_listener.set_nonblocking(true)?;
    let listener = UnixListener::from_std(std_listener)?;
    let mut shutdown_rx = service.subscribe_shutdown();
    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_UNIX_CLIENTS));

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
            accept_res = listener.accept() => {
                let (stream, _) = match accept_res {
                    Ok(pair) => pair,
                    Err(e) => {
                        eprintln!("[plugged-in-seat] accept error: {e}");
                        continue;
                    }
                };
                if let Err(err) = verify_unix_peer_authorized(
                    stream.as_raw_fd(),
                    service.options.enforce_peer_allowlist,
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
    if let Ok(out) = std::process::Command::new("/bin/hostname").arg("-s").output()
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

fn is_tailscale_cgnat(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 100 && (octets[1] & 0xC0) == 64
}

fn is_private_lan_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_private() || ip.is_link_local()
}

fn detect_primary_lan_ipv4() -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if is_private_lan_ipv4(ip) && !is_tailscale_cgnat(ip) => Some(ip),
        _ => None,
    }
}

fn detect_tailscale_ipv4() -> Option<Ipv4Addr> {
    for bin in [
        "tailscale",
        "/usr/bin/tailscale",
        "/usr/local/bin/tailscale",
        "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
    ] {
        if let Ok(out) = std::process::Command::new(bin).args(["ip", "-4"]).output()
            && out.status.success()
        {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if let Ok(ip) = line.trim().parse::<Ipv4Addr>()
                    && is_tailscale_cgnat(ip)
                {
                    return Some(ip);
                }
            }
        }
    }
    None
}

async fn gather_candidates_async(port: u16, loopback_only: bool) -> Vec<CandidateAddr> {
    if port == 0 {
        return Vec::new();
    }
    if loopback_only {
        return vec![CandidateAddr {
            addr: SocketAddr::from(([127, 0, 0, 1], port)),
            kind: CandidateKind::DirectLan,
        }];
    }
    let lan_cand = detect_primary_lan_ipv4().map(|lan| CandidateAddr {
        addr: SocketAddr::new(IpAddr::V4(lan), port),
        kind: CandidateKind::DirectLan,
    });
    let ts_ip = tokio::time::timeout(
        CANDIDATE_GATHER_TIMEOUT,
        tokio::task::spawn_blocking(detect_tailscale_ipv4),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .flatten();

    let mut out = Vec::new();
    if let Some(lan) = lan_cand {
        out.push(lan);
    }
    if let Some(ts) = ts_ip {
        let ts_addr = SocketAddr::new(IpAddr::V4(ts), port);
        if !out.iter().any(|c| c.addr == ts_addr) {
            out.push(CandidateAddr {
                addr: ts_addr,
                kind: CandidateKind::Tailscale,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugged_in_platform::bind_private_unix_listener;
    use plugged_in_seat_client::{SeatClient, UnixSeatClient};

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

        let opts = SeatOptions {
            inject_to_os: false,
            capture_os: false,
            loopback_only: true,
            enforce_peer_allowlist: false,
        };
        let svc_a = Arc::new(SeatService::new(lease_a, opts));
        let svc_b = Arc::new(SeatService::new(lease_b, opts));

        let srv_a = tokio::spawn(serve_seat_unix(svc_a, listener_a));
        let srv_b = tokio::spawn(serve_seat_unix(svc_b, listener_b));

        // Drive blocking UnixSeatClient off the async runtime thread.
        tokio::task::spawn_blocking(move || {
            let client_a = UnixSeatClient::new(&sock_a);
            let client_b = UnixSeatClient::new(&sock_b);

            let status_a = client_a.status().expect("status a");
            assert_eq!(status_a.readiness, SeatReadiness::Ready);
            assert!(status_a.active_session.is_none());

            let offer = client_a
                .prepare_sender("sess-01", "linux-peer", Edge::Left, false)
                .expect("prepare sender");
            assert_eq!(offer.sender_node_id.len(), 64);

            let answer = client_b
                .accept_offer(offer, "physical")
                .expect("accept offer");
            assert_eq!(answer.readiness, SeatReadiness::Ready);
            assert_eq!(answer.return_edge, Edge::Right);
            assert_eq!(answer.receiver_node_id.len(), 64);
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
            assert!(active_a.connected, "sender must be connected over mutual TLS");
            assert!(active_a.focus_remote, "focus must be routed to remote");

            client_a.stop_session(Some("sess-01".into())).expect("stop a");
            client_b.stop_session(Some("sess-01".into())).expect("stop b");
            client_a.request_yield().expect("yield a");
            client_b.request_yield().expect("yield b");
        })
        .await
        .expect("blocking driver");

        let _ = tokio::time::timeout(Duration::from_secs(2), srv_a).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), srv_b).await;
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn two_seat_agents_complete_mutually_pinned_screen_share_handshake() {
        let base = std::env::temp_dir().join(format!(
            "plugged-in-seat-screen-e2e-{}",
            std::process::id()
        ));
        let dir_viewer = base.join("seat-viewer");
        let dir_host = base.join("seat-host");
        let _ = std::fs::remove_dir_all(&base);

        let lease_v = SeatLease::acquire_in(&dir_viewer, "test-screen-viewer").expect("lease v");
        let lease_h = SeatLease::acquire_in(&dir_host, "test-screen-host").expect("lease h");
        let sock_v = lease_v.socket_path().to_path_buf();
        let sock_h = lease_h.socket_path().to_path_buf();
        let listener_v = bind_private_unix_listener(&lease_v).expect("listener v");
        let listener_h = bind_private_unix_listener(&lease_h).expect("listener h");

        let opts = SeatOptions {
            inject_to_os: false,
            capture_os: false,
            loopback_only: true,
            enforce_peer_allowlist: false,
        };
        let svc_v = Arc::new(SeatService::new(lease_v, opts));
        let svc_h = Arc::new(SeatService::new(lease_h, opts));

        let srv_v = tokio::spawn(serve_seat_unix(svc_v, listener_v));
        let srv_h = tokio::spawn(serve_seat_unix(svc_h, listener_h));

        tokio::task::spawn_blocking(move || {
            let client_v = UnixSeatClient::new(&sock_v);
            let client_h = UnixSeatClient::new(&sock_h);

            let offer = client_v
                .prepare_screen_viewer("screen-01", "linux-host", "display", true)
                .expect("prepare screen viewer");
            assert_eq!(offer.viewer_node_id.len(), 64);
            assert_eq!(offer.source_mode, "display");
            assert!(offer.allow_input);

            let answer = client_h
                .accept_screen_offer(offer)
                .expect("accept screen offer");
            assert_eq!(answer.readiness, SeatReadiness::Ready);
            assert_eq!(answer.host_node_id.len(), 64);
            assert!(!answer.candidates.is_empty());

            client_v
                .commit_screen_viewer("screen-01", answer)
                .expect("commit screen viewer");

            std::thread::sleep(Duration::from_millis(60));

            let status_v = client_v.status().expect("viewer status");
            let active_v = status_v
                .active_screen_session
                .expect("active screen session on viewer");
            assert_eq!(active_v.role, "viewer");
            assert!(active_v.connected, "viewer must be connected over mutual TLS");
            assert!(active_v.peer_addr.is_some());

            let status_h = client_h.status().expect("host status");
            let active_h = status_h
                .active_screen_session
                .expect("active screen session on host");
            assert_eq!(active_h.role, "host");
            assert!(active_h.connected, "host must be connected over mutual TLS");
            assert!(active_h.peer_addr.is_some());

            client_v
                .stop_screen_session(Some("screen-01".into()))
                .expect("stop viewer screen");
            client_h
                .stop_screen_session(Some("screen-01".into()))
                .expect("stop host screen");

            assert!(client_v.status().expect("post-stop v").active_screen_session.is_none());
            assert!(client_h.status().expect("post-stop h").active_screen_session.is_none());

            client_v.request_yield().expect("yield v");
            client_h.request_yield().expect("yield h");
        })
        .await
        .expect("blocking driver");

        let _ = tokio::time::timeout(Duration::from_secs(2), srv_v).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), srv_h).await;
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn phase3a_zero_copy_client_pinned_screen_share_streams_hevc_and_rejects_impostor() {
        use std::sync::atomic::AtomicU64;

        use plugged_in_session::{
            FramePresentation, PinnedViewerConfig, ScreenShareHost, SessionTransportKind,
            VideoFrame, spawn_pinned_viewer,
        };

        struct PinnedTestSink {
            frames: AtomicU64,
            last_width: AtomicU64,
            last_height: AtomicU64,
            connected: AtomicBool,
            disconnected: AtomicBool,
            transport_ok: AtomicBool,
            rtt_ok: AtomicBool,
        }

        impl ScreenShareHost for PinnedTestSink {
            fn on_video_frame(&self, frame: &VideoFrame, is_warmup: bool) -> FramePresentation {
                if !is_warmup {
                    self.frames.fetch_add(1, Ordering::SeqCst);
                    self.last_width.store(u64::from(frame.width), Ordering::SeqCst);
                    self.last_height.store(u64::from(frame.height), Ordering::SeqCst);
                }
                FramePresentation {
                    presented: !is_warmup,
                    zero_copy: true,
                    used_nv12_renderer: false,
                    gpu_ms: 0.2,
                }
            }

            fn on_transport_discovered(&self, _kind: SessionTransportKind, _label: String) {
                self.transport_ok.store(true, Ordering::SeqCst);
            }

            fn on_peer_connected(&self, _peer_addr: SocketAddr) {
                self.connected.store(true, Ordering::SeqCst);
            }

            fn on_peer_disconnected(&self, _listen_addr: SocketAddr) {
                self.disconnected.store(true, Ordering::SeqCst);
            }

            fn on_rtt_ms(&self, rtt_ms: f64) {
                if rtt_ms.is_finite() {
                    self.rtt_ok.store(true, Ordering::SeqCst);
                }
            }
        }

        let base = std::env::temp_dir().join(format!("pi-p3a-{}", std::process::id()));
        let dir_viewer = base.join("v");
        let dir_host = base.join("h");
        let _ = std::fs::remove_dir_all(&base);

        let lease_v = SeatLease::acquire_in(&dir_viewer, "phase3a-viewer").expect("lease v");
        let lease_h = SeatLease::acquire_in(&dir_host, "phase3a-host").expect("lease h");
        let sock_v = lease_v.socket_path().to_path_buf();
        let sock_h = lease_h.socket_path().to_path_buf();
        let listener_v = bind_private_unix_listener(&lease_v).expect("listener v");
        let listener_h = bind_private_unix_listener(&lease_h).expect("listener h");

        let opts = SeatOptions {
            inject_to_os: false,
            capture_os: false,
            loopback_only: true,
            enforce_peer_allowlist: false,
        };
        let svc_v = Arc::new(SeatService::new(lease_v, opts));
        let svc_h = Arc::new(SeatService::new(lease_h, opts));

        let srv_v = tokio::spawn(serve_seat_unix(svc_v, listener_v));
        let srv_h = tokio::spawn(serve_seat_unix(svc_h, listener_h));

        // Client owns its own client-only QuicPeer for zero-copy GUI decoding.
        let viewer_peer = QuicPeer::bind_client_only(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            TrafficClass::InteractiveVideo,
            BufferProfile::Media,
        )
        .expect("bind client-only viewer peer");
        let viewer_node_hex = viewer_peer.node_id().to_hex();

        let sock_v_clone = sock_v.clone();
        let sock_h_clone = sock_h.clone();
        let viewer_hex_for_rpc = viewer_node_hex.clone();
        let answer = tokio::task::spawn_blocking(move || {
            let client_v = UnixSeatClient::new(&sock_v_clone);
            let client_h = UnixSeatClient::new(&sock_h_clone);

            // Bad viewer_node_id hex must be rejected with invalid_request.
            let bad = client_v.prepare_screen_viewer_with_node_id(
                "phase3a-bad",
                "host",
                "synthetic",
                false,
                Some("not-hex".into()),
            );
            assert!(bad.is_err(), "malformed viewer_node_id must be rejected");

            let offer = client_v
                .prepare_screen_viewer_with_node_id(
                    "phase3a-scr-1",
                    "mac-host",
                    "synthetic",
                    false,
                    Some(viewer_hex_for_rpc.clone()),
                )
                .expect("prepare screen viewer with client-owned node_id");
            assert_eq!(offer.viewer_node_id, viewer_hex_for_rpc);
            assert_eq!(offer.source_mode, "synthetic");
            assert!(!offer.allow_input);

            let answer = client_h
                .accept_screen_offer(offer)
                .expect("accept screen offer");
            assert_eq!(answer.readiness, SeatReadiness::Ready);
            assert_eq!(answer.source_mode, "synthetic");
            assert!(!answer.allow_input);
            assert!(!answer.candidates.is_empty());
            answer
        })
        .await
        .expect("signaling RPCs");

        let expected_host = NodeId::from_hex(&answer.host_node_id).expect("valid host_node_id");
        let candidates: Vec<(SocketAddr, PathKind)> = answer
            .candidates
            .iter()
            .map(|c| {
                let kind = match c.kind {
                    CandidateKind::DirectLan => PathKind::DirectLan,
                    CandidateKind::Tailscale => PathKind::Tailscale,
                };
                (c.addr, kind)
            })
            .collect();

        // Impostor client with a different ephemeral NodeId MUST be rejected by mutual TLS
        // pinning (in QUIC TLS 1.3, server rejects client cert with TLS alert CONNECTION_CLOSE
        // observed on first I/O).
        let impostor_peer = QuicPeer::bind_client_only(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            TrafficClass::InteractiveVideo,
            BufferProfile::Media,
        )
        .expect("bind impostor peer");
        let (host_addr, host_path) = candidates[0];
        match tokio::time::timeout(
            Duration::from_secs(2),
            impostor_peer.connect_pinned_with_role(
                host_addr,
                host_path,
                SessionRole::Media,
                expected_host,
            ),
        )
        .await
        {
            Ok(Err(TransportError::Connection(_))) => {}
            Ok(Ok(sess)) => {
                let io_err = tokio::time::timeout(Duration::from_secs(2), sess.recv_raw_datagram())
                    .await
                    .expect("impostor session must be closed promptly by server TLS alert")
                    .expect_err("impostor recv must fail after TLS client-cert rejection");
                assert!(
                    matches!(io_err, TransportError::Connection(_)),
                    "expected Connection error on impostor session, got: {io_err:?}"
                );
            }
            other => panic!("unexpected impostor dial outcome: {other:?}"),
        }
        impostor_peer.close();

        // Wrong expected_host NodeId must ALSO fail server-cert pinning immediately.
        let wrong_host_pin = NodeId([0xEE; 32]);
        let bad_pin_res = tokio::time::timeout(
            Duration::from_secs(2),
            viewer_peer.connect_pinned_with_role(
                host_addr,
                host_path,
                SessionRole::Media,
                wrong_host_pin,
            ),
        )
        .await;
        assert!(
            matches!(bad_pin_res, Ok(Err(TransportError::Connection(_)))),
            "viewer must reject host whose NodeId does not match expected_host pin"
        );

        // Legitimate client spawns zero-copy pinned viewer over the single QUIC connection.
        let sink = Arc::new(PinnedTestSink {
            frames: AtomicU64::new(0),
            last_width: AtomicU64::new(0),
            last_height: AtomicU64::new(0),
            connected: AtomicBool::new(false),
            disconnected: AtomicBool::new(false),
            transport_ok: AtomicBool::new(false),
            rtt_ok: AtomicBool::new(false),
        });
        let viewer_handle = spawn_pinned_viewer(
            PinnedViewerConfig {
                peer: viewer_peer,
                expected_host,
                candidates,
                allow_input: answer.allow_input,
            },
            Arc::clone(&sink) as Arc<dyn ScreenShareHost>,
        );

        let deadline = Instant::now() + Duration::from_secs(6);
        let mut host_frames_sent = 0u64;
        let mut host_dims = (0u32, 0u32);
        let mut host_bitrate = 0u32;
        while Instant::now() < deadline {
            if sink.frames.load(Ordering::SeqCst) >= 3 && sink.rtt_ok.load(Ordering::SeqCst) {
                let sock_h_poll = sock_h.clone();
                let active_h = tokio::task::spawn_blocking(move || {
                    UnixSeatClient::new(&sock_h_poll)
                        .status()
                        .ok()
                        .and_then(|d| d.active_screen_session)
                })
                .await
                .expect("poll host status");
                if let Some(sess) = active_h
                    && sess.connected
                    && sess.frames_sent > 0
                {
                    host_frames_sent = sess.frames_sent;
                    host_dims = (sess.width, sess.height);
                    host_bitrate = sess.bitrate_kbps;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }

        assert!(sink.connected.load(Ordering::SeqCst), "viewer must connect");
        assert!(
            sink.transport_ok.load(Ordering::SeqCst),
            "viewer must report transport discovery"
        );
        assert!(
            sink.frames.load(Ordering::SeqCst) >= 3,
            "expected >= 3 decoded HEVC synthetic frames, got {}",
            sink.frames.load(Ordering::SeqCst)
        );
        assert_eq!(
            (
                sink.last_width.load(Ordering::SeqCst),
                sink.last_height.load(Ordering::SeqCst)
            ),
            (1920, 1080)
        );
        assert!(
            sink.rtt_ok.load(Ordering::SeqCst),
            "expected CLKP/CLKR RTT measurement on single pinned connection"
        );
        assert!(
            host_frames_sent > 0,
            "expected host ActiveScreenSession.frames_sent > 0, got {host_frames_sent}"
        );
        assert_eq!(host_dims, (1920, 1080));
        assert!(host_bitrate > 0);

        // StopScreenSession on host must tear down cleanly and disconnect the viewer.
        let sock_v_end = sock_v.clone();
        let sock_h_end = sock_h.clone();
        tokio::task::spawn_blocking(move || {
            let client_v = UnixSeatClient::new(&sock_v_end);
            let client_h = UnixSeatClient::new(&sock_h_end);

            client_h
                .stop_screen_session(Some("phase3a-scr-1".into()))
                .expect("stop host screen session");
            assert!(
                client_h
                    .status()
                    .expect("post-stop host status")
                    .active_screen_session
                    .is_none(),
                "host active_screen_session must be cleared after StopScreenSession"
            );

            client_v.request_yield().expect("yield v");
            client_h.request_yield().expect("yield h");
        })
        .await
        .expect("stop + yield");

        let disc_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < disc_deadline && !sink.disconnected.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            sink.disconnected.load(Ordering::SeqCst),
            "viewer must observe clean peer disconnect after StopScreenSession"
        );
        viewer_handle.shutdown();

        let _ = tokio::time::timeout(Duration::from_secs(2), srv_v).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), srv_h).await;
        let _ = std::fs::remove_dir_all(&base);
    }
}
