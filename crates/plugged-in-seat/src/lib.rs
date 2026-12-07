//! Single-owner graphical seat controller and peer-UID-verified Unix socket server
//! (`#![forbid(unsafe_code)]`).
//!
//! Owns the [`SeatLease`], pending ephemeral sender offers (30 s TTL), mutually pinned
//! ephemeral QUIC listeners/senders, local LAN + Tailscale candidate gathering, and
//! graceful `Yield` handoff.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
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
    ActiveSeatSession, CandidateAddr, CandidateKind, Edge, FormFactor, PermissionKind,
    PermissionStatus, SEAT_PROTOCOL_VERSION, SeatAnswer, SeatDescriptor, SeatOffer, SeatReadiness,
    SeatRequest, SeatResponse, SeatRole,
};
use plugged_in_transport::{NodeId, PathKind, QuicPeer};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::{Mutex as AsyncMutex, Semaphore, watch};

const OFFER_TTL_SECS: u64 = 30;
const MAX_REQUEST_BYTES: usize = 256 * 1024;
const MAX_SEAT_LOGS: usize = 40;
const MAX_CONCURRENT_UNIX_CLIENTS: usize = 16;
const MAX_CANDIDATES: usize = 6;
const CLIENT_READ_TIMEOUT: Duration = Duration::from_secs(5);
const CANDIDATE_GATHER_TIMEOUT: Duration = Duration::from_millis(1500);
const COMMIT_DIAL_DEADLINE: Duration = Duration::from_secs(6);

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

struct SeatState {
    pending_sender: Option<PendingSenderOffer>,
    active: Option<ActiveSession>,
    last_logs: Vec<String>,
}

/// Single-owner graphical seat runtime holding [`SeatLease`] for its lifetime.
pub struct SeatService {
    lease: SeatLease,
    options: SeatOptions,
    host_name: String,
    state: AsyncMutex<SeatState>,
    shutdown_tx: watch::Sender<bool>,
}

impl SeatService {
    #[must_use]
    pub fn new(lease: SeatLease, options: SeatOptions) -> Self {
        let (shutdown_tx, _) = watch::channel(false);
        Self {
            lease,
            options,
            host_name: detect_host_name(),
            state: AsyncMutex::new(SeatState {
                pending_sender: None,
                active: None,
                last_logs: Vec::new(),
            }),
            shutdown_tx,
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

    /// Gracefully stop any active KVM session (releasing held keys & restoring local focus).
    pub async fn shutdown_active(&self) {
        let prev = {
            let mut st = self.state.lock().await;
            st.pending_sender = None;
            st.active.take()
        };
        if let Some(active) = prev {
            let _ = active.engine.shutdown().await;
            let mut st = self.state.lock().await;
            st.last_logs = active.host.recent_logs();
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
            SeatRequest::RequestPermission { kind } => match request_and_open_settings(kind) {
                Ok(()) => SeatResponse::Status {
                    descriptor: self.build_descriptor().await,
                },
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
        let permissions = probe_permissions();
        let topology = native_display_topology();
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
        // Reap finished engines (e.g. uncommitted receiver timeout or exhausted sender retries).
        if st
            .active
            .as_ref()
            .is_some_and(|a| !a.engine.snapshot().running)
            && let Some(dead) = st.active.take()
        {
            st.last_logs = dead.host.recent_logs();
        }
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

        // Deduplicate & cap candidates (DirectLan first, then Tailscale; reject unspecified/port 0).
        let mut ordered: Vec<(SocketAddr, PathKind)> = Vec::new();
        for kind_filter in [CandidateKind::DirectLan, CandidateKind::Tailscale] {
            for c in &answer.candidates {
                if c.kind != kind_filter {
                    continue;
                }
                if c.addr.port() == 0 || c.addr.ip().is_unspecified() {
                    continue;
                }
                if !self.options.loopback_only && c.addr.ip().is_loopback() {
                    continue;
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
}
