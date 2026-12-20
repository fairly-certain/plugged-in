//! Sovereign single-role [`IrohEndpoint`] and [`IrohIncoming`] implementing
//! [`TransportEndpoint`] and [`TransportIncoming`].
//!
//! Every endpoint is constructed strictly from [`iroh::endpoint::Builder::empty()`]
//! (never `presets::N0` or `N0DisableRelay`), binds a single [`SessionRole`] (`VO` or `VI`),
//! configures `X25519MLKEM768`-first `aws-lc-rs`, disables 0-RTT ticket caching, and drives
//! mobile network transitions via [`IrohEndpoint::on_mobile_network_change`].

use std::collections::HashMap;
use std::future::{Future, IntoFuture};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use iroh::endpoint::{Builder, Connection, Incoming, IncomingAddr, PortmapperConfig};
use iroh::{Endpoint, EndpointAddr, RelayMode, TransportAddr};
use plugged_in_protocol::{
    MobileNetworkAction, MobileNetworkKind, MobileNetworkStateMachine, MobileNetworkTransition,
};
use plugged_in_transport::{
    ConnectFailure, ConnectionFailure, NodeId, PathKind, SessionRole, TransportEndpoint,
    TransportError, TransportIncoming,
};

use crate::config::{
    ALPN_VI_DIRECT, ClipboardRelayPolicy, IrohEndpointConfig, IrohEndpointId, IrohRelayConfig,
    MediaRelayPolicy, alpn_for_role, validate_sovereign_relay_url,
};
use crate::crypto::{build_iroh_transport_config, build_pq_crypto_provider};
use crate::grant::DirectMediaOffer;
use crate::session::IrohSession;

/// Collect dialable non-wildcard direct UDP candidates for [`DirectMediaOffer`].
///
/// Prefers resolved non-unspecified candidates from `endpoint.addr().ip_addrs()`, then falls
/// back to non-unspecified `bound_sockets()` (and optionally local interface IPs discovered
/// without transmitting packets for wildcard-bound sockets). Loopback addresses are retained
/// only when the endpoint was explicitly bound exclusively to loopback.
fn collect_direct_media_addrs(
    endpoint_addr_ips: impl IntoIterator<Item = SocketAddr>,
    bound_sockets: &[SocketAddr],
    local_interface_ips: impl Fn(bool) -> Vec<IpAddr>,
) -> Vec<SocketAddr> {
    let explicit_loopback_only =
        !bound_sockets.is_empty() && bound_sockets.iter().all(|a| a.ip().is_loopback());

    let mut out = Vec::new();
    let push_unique = |out: &mut Vec<SocketAddr>, addr: SocketAddr| {
        if addr.port() == 0 || addr.ip().is_unspecified() {
            return;
        }
        if addr.ip().is_loopback() && !explicit_loopback_only {
            return;
        }
        if !out.contains(&addr) {
            out.push(addr);
        }
    };

    for addr in endpoint_addr_ips {
        push_unique(&mut out, addr);
    }

    if out.is_empty() {
        for addr in bound_sockets {
            push_unique(&mut out, *addr);
        }
    }

    if out.is_empty() {
        for addr in bound_sockets {
            if addr.port() != 0 && addr.ip().is_unspecified() {
                for ip in local_interface_ips(addr.is_ipv6()) {
                    push_unique(&mut out, SocketAddr::new(ip, addr.port()));
                }
            }
        }
    }

    out
}

/// Zero-packet route-table probe returning the primary local IP for the requested family.
fn probe_local_interface_ips(ipv6: bool) -> Vec<IpAddr> {
    let (bind_addr, target_addr) = if ipv6 {
        (
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            SocketAddr::new(IpAddr::V6("2001:db8::1".parse().expect("doc ipv6")), 9),
        )
    } else {
        (
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 9),
        )
    };
    let Ok(sock) = UdpSocket::bind(bind_addr) else {
        return Vec::new();
    };
    if sock.connect(target_addr).is_err() {
        return Vec::new();
    }
    let Ok(local) = sock.local_addr() else {
        return Vec::new();
    };
    let ip = local.ip();
    if ip.is_unspecified() || ip.is_loopback() {
        return Vec::new();
    }
    vec![ip]
}

struct DirectMediaHubInner {
    endpoint: Endpoint,
    pending_peers: Arc<Mutex<HashMap<IrohEndpointId, tokio::sync::oneshot::Sender<Connection>>>>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    accept_abort: Mutex<Option<tokio::task::AbortHandle>>,
    closed: AtomicBool,
}

impl Drop for DirectMediaHubInner {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.shutdown_tx.send_replace(true);
        if let Some(abort) = self
            .accept_abort
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            abort.abort();
        }
        self.pending_peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        let ep = self.endpoint.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                ep.close().await;
            });
        }
    }
}

/// Sibling `RelayMode::Disabled` endpoint used exclusively for `DirectOnlyPause` media datagrams
/// on relay-capable `VI` endpoints.
///
/// Because this endpoint has zero relay transport attached, datagrams sent over connections
/// owned by this hub can physically never traverse a relay, eliminating per-datagram
/// `conn.paths()` lookups in steady state.
///
/// Dropping the last handle cancels and aborts the background accept loop and closes the
/// sibling endpoint so no `Endpoint` clone or UDP socket leaks.
#[derive(Clone)]
pub(crate) struct DirectMediaHub {
    inner: Arc<DirectMediaHubInner>,
}

impl std::fmt::Debug for DirectMediaHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectMediaHub")
            .field("endpoint_id", &self.endpoint_id())
            .finish()
    }
}

impl DirectMediaHub {
    async fn bind(config: IrohEndpointConfig) -> Result<Self, TransportError> {
        Box::pin(async move {
            let transport_config =
                build_iroh_transport_config(config.path_kind, SessionRole::Media);
            let crypto_provider = build_pq_crypto_provider();
            let mut builder = Builder::empty()
                .crypto_provider(crypto_provider)
                .max_tls_tickets(0)
                .alpns(vec![ALPN_VI_DIRECT.to_vec()])
                .transport_config(transport_config)
                .clear_address_lookup()
                .portmapper_config(PortmapperConfig::Disabled)
                .relay_mode(RelayMode::Disabled);

            if !config.bind_addrs.is_empty() {
                builder = builder.clear_ip_transports();
                let mut seen_ips = Vec::new();
                for addr in &config.bind_addrs {
                    if !seen_ips.contains(&addr.ip()) {
                        seen_ips.push(addr.ip());
                        let ephemeral = SocketAddr::new(addr.ip(), 0);
                        builder = builder.bind_addr(ephemeral).map_err(|e| {
                            TransportError::Config(format!(
                                "invalid direct-media bind_addr {ephemeral}: {e}"
                            ))
                        })?;
                    }
                }
            }

            let endpoint = builder.bind().await.map_err(|e| {
                TransportError::Config(format!("failed to bind direct-media iroh endpoint: {e}"))
            })?;
            let pending_peers: Arc<
                Mutex<HashMap<IrohEndpointId, tokio::sync::oneshot::Sender<Connection>>>,
            > = Arc::new(Mutex::new(HashMap::new()));
            let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

            let accept_ep = endpoint.clone();
            let accept_pending = Arc::clone(&pending_peers);
            let accept_task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        changed = shutdown_rx.changed() => {
                            if changed.is_err() || *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        incoming_opt = accept_ep.accept() => {
                            let Some(incoming) = incoming_opt else {
                                break;
                            };
                            let pending = Arc::clone(&accept_pending);
                            let mut conn_shutdown = shutdown_rx.clone();
                            tokio::spawn(async move {
                                let conn = tokio::select! {
                                    biased;
                                    changed = conn_shutdown.changed() => {
                                        let _ = changed;
                                        return;
                                    }
                                    res = incoming => {
                                        let Ok(conn) = res else {
                                            return;
                                        };
                                        conn
                                    }
                                };
                                let peer_id = IrohEndpointId::from_iroh(conn.remote_id());
                                let sender = pending
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .remove(&peer_id);
                                if let Some(tx) = sender {
                                    if tx.send(conn).is_err() {
                                        // Waiter already cancelled or closed.
                                    }
                                } else {
                                    conn.close(7u32.into(), b"unexpected-direct-media-peer");
                                }
                            });
                        }
                    }
                }
            });

            Ok(Self {
                inner: Arc::new(DirectMediaHubInner {
                    endpoint,
                    pending_peers,
                    shutdown_tx,
                    accept_abort: Mutex::new(Some(accept_task.abort_handle())),
                    closed: AtomicBool::new(false),
                }),
            })
        })
        .await
    }

    pub(crate) fn endpoint(&self) -> &Endpoint {
        &self.inner.endpoint
    }

    pub(crate) fn endpoint_id(&self) -> IrohEndpointId {
        IrohEndpointId::from_iroh(self.inner.endpoint.id())
    }

    pub(crate) fn local_offer(&self) -> Option<DirectMediaOffer> {
        let endpoint_addr = self.inner.endpoint.addr();
        let bound = self.inner.endpoint.bound_sockets();
        let direct_addrs = collect_direct_media_addrs(
            endpoint_addr.ip_addrs().copied(),
            &bound,
            probe_local_interface_ips,
        );
        if direct_addrs.is_empty() {
            return None;
        }
        Some(DirectMediaOffer {
            endpoint_id: self.endpoint_id(),
            direct_addrs,
        })
    }

    pub(crate) fn register_expected_peer(
        &self,
        peer_id: IrohEndpointId,
    ) -> tokio::sync::oneshot::Receiver<Connection> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        if !self.inner.closed.load(Ordering::Acquire) {
            self.inner
                .pending_peers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(peer_id, tx);
        }
        rx
    }

    pub(crate) fn cancel_expected_peer(&self, peer_id: IrohEndpointId) {
        self.inner
            .pending_peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&peer_id);
    }

    pub(crate) async fn network_change(&self) {
        self.inner.endpoint.network_change().await;
    }

    pub(crate) async fn close(&self) {
        self.inner.closed.store(true, Ordering::Release);
        self.inner.shutdown_tx.send_replace(true);
        if let Some(abort) = self
            .inner
            .accept_abort
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            abort.abort();
        }
        self.inner
            .pending_peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        self.inner.endpoint.close().await;
    }
}

/// Pending incoming `iroh` handshake returned by [`IrohEndpoint::accept_incoming`].
pub struct IrohIncoming {
    inner: Incoming,
    local_id: IrohEndpointId,
    role: SessionRole,
    relay_configured: bool,
    media_relay_policy: MediaRelayPolicy,
    clipboard_relay_policy: ClipboardRelayPolicy,
    direct_media_hub: Option<DirectMediaHub>,
    sessions: Arc<Mutex<Vec<IrohSession>>>,
    mobile_offline: bool,
}

impl std::fmt::Debug for IrohIncoming {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrohIncoming")
            .field("role", &self.role)
            .field("remote_addr", &self.remote_addr())
            .finish()
    }
}

impl IrohIncoming {
    /// Remote UDP socket address (or `0.0.0.0:0` when arriving via a custom relay).
    #[must_use]
    pub fn remote_addr(&self) -> SocketAddr {
        match self.inner.remote_addr() {
            IncomingAddr::Ip(addr) => addr,
            _ => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        }
    }

    /// Immediately refuse the incoming handshake without completing TLS.
    pub fn refuse(self) {
        self.inner.refuse();
    }

    /// Complete the 1-RTT TLS 1.3 handshake and return an ungranted [`IrohSession`].
    ///
    /// Callers must call [`IrohSession::verify_post_handshake_grant`] before exchanging
    /// input, control, media, or clipboard payloads.
    pub async fn accept(self) -> Result<IrohSession, TransportError> {
        self.await
    }
}

/// Future returned by [`IrohIncoming::into_future`].
pub struct IrohIncomingFuture {
    fut: Pin<Box<dyn Future<Output = Result<IrohSession, TransportError>> + Send>>,
}

impl Future for IrohIncomingFuture {
    type Output = Result<IrohSession, TransportError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.fut.as_mut().poll(cx)
    }
}

impl IntoFuture for IrohIncoming {
    type Output = Result<IrohSession, TransportError>;
    type IntoFuture = IrohIncomingFuture;

    fn into_future(self) -> Self::IntoFuture {
        IrohIncomingFuture {
            fut: Box::pin(async move {
                let conn = self.inner.await.map_err(|e| {
                    TransportError::Connection(ConnectionFailure::new(e.to_string(), false))
                })?;
                let session = IrohSession::from_connection(
                    conn,
                    self.local_id,
                    self.role,
                    self.relay_configured,
                    self.media_relay_policy,
                    self.clipboard_relay_policy,
                    self.mobile_offline,
                    self.direct_media_hub,
                );
                register_active_session(&self.sessions, &session);
                Ok(session)
            }),
        }
    }
}

impl TransportIncoming for IrohIncoming {
    type Session = IrohSession;

    fn remote_addr(&self) -> SocketAddr {
        IrohIncoming::remote_addr(self)
    }

    fn refuse(self) {
        IrohIncoming::refuse(self);
    }
}

fn register_active_session(sessions: &Mutex<Vec<IrohSession>>, session: &IrohSession) {
    let mut guard = sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.retain(|s| !plugged_in_transport::TransportSession::is_closed(s));
    guard.push(session.clone());
}

/// Sovereign single-role `iroh 1.6` endpoint (`VO` Input OR `VI` Media — never merged).
#[derive(Clone)]
pub struct IrohEndpoint {
    endpoint: Endpoint,
    role: SessionRole,
    alpn: &'static [u8],
    relay_config: IrohRelayConfig,
    media_relay_policy: MediaRelayPolicy,
    clipboard_relay_policy: ClipboardRelayPolicy,
    direct_media_hub: Option<DirectMediaHub>,
    mobile_origin: Instant,
    mobile_state: Arc<Mutex<MobileNetworkStateMachine>>,
    sessions: Arc<Mutex<Vec<IrohSession>>>,
    peer_directory: Arc<Mutex<HashMap<SocketAddr, IrohEndpointId>>>,
}

impl std::fmt::Debug for IrohEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrohEndpoint")
            .field("endpoint_id", &self.endpoint_id())
            .field("role", &self.role)
            .field("relay_enabled", &self.relay_config.is_relay_enabled())
            .finish()
    }
}

impl IrohEndpoint {
    /// Bind a new sovereign single-role `iroh 1.6` endpoint from [`Builder::empty()`].
    pub async fn bind(config: IrohEndpointConfig) -> Result<Self, TransportError> {
        Box::pin(Self::bind_inner(config)).await
    }

    async fn bind_inner(config: IrohEndpointConfig) -> Result<Self, TransportError> {
        let relay_mode = config
            .relay_config
            .to_iroh_relay_mode_with_token(config.relay_auth_token.as_ref())?;
        let alpn = alpn_for_role(config.role);
        let transport_config = build_iroh_transport_config(config.path_kind, config.role);
        let crypto_provider = build_pq_crypto_provider();

        // Sovereignty: ALWAYS start from `Builder::empty()` — zero N0 relays, zero N0 DNS/pkarr!
        let mut builder = Builder::empty()
            .crypto_provider(crypto_provider)
            .max_tls_tickets(0)
            .alpns(vec![alpn.to_vec()])
            .transport_config(transport_config)
            .clear_address_lookup()
            .relay_mode(relay_mode);

        if config.enable_portmapper {
            #[cfg(feature = "portmapper")]
            {
                builder = builder.portmapper_config(PortmapperConfig::default());
            }
            #[cfg(not(feature = "portmapper"))]
            {
                return Err(TransportError::Config(
                    "portmapper requested but `plugged-in-transport-iroh/portmapper` feature is disabled"
                        .into(),
                ));
            }
        } else {
            builder = builder.portmapper_config(PortmapperConfig::Disabled);
        }

        if let Some(secret_key) = &config.secret_key {
            builder = builder.secret_key(secret_key.to_iroh());
        }

        if !config.bind_addrs.is_empty() {
            builder = builder.clear_ip_transports();
            for addr in &config.bind_addrs {
                builder = builder.bind_addr(*addr).map_err(|e| {
                    TransportError::Config(format!("invalid iroh bind_addr {addr}: {e}"))
                })?;
            }
        }

        let endpoint = builder
            .bind()
            .await
            .map_err(|e| TransportError::Config(format!("failed to bind iroh endpoint: {e}")))?;

        // For relay-capable `VI` endpoints enforcing `DirectOnlyPause`, bind a sibling
        // `RelayMode::Disabled` endpoint so steady-state direct video sends never acquire
        // iroh's `conn.paths()` mutex or risk leaking onto the relay during failover.
        let direct_media_hub = if config.role == SessionRole::Media
            && config.relay_config.is_relay_enabled()
            && config.media_relay_policy == MediaRelayPolicy::DirectOnlyPause
        {
            Some(DirectMediaHub::bind(config.clone()).await?)
        } else {
            None
        };

        Ok(Self {
            endpoint,
            role: config.role,
            alpn,
            relay_config: config.relay_config,
            media_relay_policy: config.media_relay_policy,
            clipboard_relay_policy: config.clipboard_relay_policy,
            direct_media_hub,
            mobile_origin: Instant::now(),
            mobile_state: Arc::new(Mutex::new(MobileNetworkStateMachine::new(
                MobileNetworkKind::Wifi,
                config.mobile_debounce_ms,
            ))),
            sessions: Arc::new(Mutex::new(Vec::new())),
            peer_directory: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Role strictly owned by this endpoint (`SessionRole::Input` or `SessionRole::Media`).
    #[must_use]
    pub const fn role(&self) -> SessionRole {
        self.role
    }

    /// ALPN enforced by this endpoint (`plugged-in-vo/2` or `plugged-in-vi/2`).
    #[must_use]
    pub const fn alpn(&self) -> &'static [u8] {
        self.alpn
    }

    /// Ed25519 [`IrohEndpointId`] of this endpoint.
    #[must_use]
    pub fn endpoint_id(&self) -> IrohEndpointId {
        IrohEndpointId::from_iroh(self.endpoint.id())
    }

    /// All currently bound local UDP socket addresses.
    #[must_use]
    pub fn bound_sockets(&self) -> Vec<SocketAddr> {
        self.endpoint.bound_sockets()
    }

    /// Returns `true` when this endpoint has a custom sovereign relay configured.
    #[must_use]
    pub fn is_relay_enabled(&self) -> bool {
        self.relay_config.is_relay_enabled()
    }

    /// Register a known `(SocketAddr, IrohEndpointId)` mapping for [`TransportEndpoint::connect_with_role`].
    pub fn register_peer_addr(&self, addr: SocketAddr, peer_id: IrohEndpointId) {
        self.peer_directory
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(addr, peer_id);
    }

    /// Dial a remote `iroh` peer using its authenticated [`IrohEndpointId`], direct socket
    /// addresses, and optional validated sovereign relay URL.
    ///
    /// Returns an ungranted [`IrohSession`]; callers must invoke
    /// [`IrohSession::exchange_post_handshake_grant`] before sending/receiving application data.
    pub async fn connect_peer(
        &self,
        peer_id: IrohEndpointId,
        direct_addrs: &[SocketAddr],
        relay_url: Option<&str>,
    ) -> Result<IrohSession, TransportError> {
        let mut transport_addrs: Vec<TransportAddr> = direct_addrs
            .iter()
            .copied()
            .map(TransportAddr::Ip)
            .collect();

        if let Some(raw_relay) = relay_url {
            let validated = validate_sovereign_relay_url(raw_relay)?;
            if !self.relay_config.is_relay_enabled() {
                return Err(TransportError::Config(
                    "peer ticket specifies a relay URL, but this endpoint is configured with IrohRelayConfig::Disabled"
                        .into(),
                ));
            }
            transport_addrs.push(TransportAddr::Relay(validated));
        }

        if transport_addrs.is_empty() {
            return Err(TransportError::Config(
                "cannot dial iroh peer with zero direct addresses and zero sovereign relay URLs"
                    .into(),
            ));
        }

        let endpoint_addr = EndpointAddr::from_parts(peer_id.to_iroh()?, transport_addrs);
        let conn = self
            .endpoint
            .connect(endpoint_addr, self.alpn)
            .await
            .map_err(|e| TransportError::Connect(ConnectFailure::new(e.to_string())))?;

        let offline = !self
            .mobile_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_online();
        let session = IrohSession::from_connection(
            conn,
            self.endpoint_id(),
            self.role,
            self.relay_config.is_relay_enabled(),
            self.media_relay_policy,
            self.clipboard_relay_policy,
            offline,
            self.direct_media_hub.clone(),
        );
        register_active_session(&self.sessions, &session);
        Ok(session)
    }

    /// Drive a mobile network transition from Kotlin `ConnectivityManager.NetworkCallback`
    /// (Android) or Swift `NWPathMonitor` (iOS).
    ///
    /// - Immediately pauses/resumes active sessions' media gate on `Offline` transitions.
    /// - Coalesces bursts with the configured debounce window (`75 ms` default) before
    ///   calling `iroh::Endpoint::network_change().await` to rebind sockets & refresh paths.
    pub async fn on_mobile_network_change(
        &self,
        kind: MobileNetworkKind,
        network_id: Option<String>,
    ) -> MobileNetworkTransition {
        let now_ms = u64::try_from(self.mobile_origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        let transition = {
            let mut sm = self
                .mobile_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            sm.on_platform_callback(kind, network_id, now_ms)
        };

        let offline = transition.is_offline();
        {
            let mut sessions = self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            sessions.retain(|s| !plugged_in_transport::TransportSession::is_closed(s));
            for s in sessions.iter() {
                s.set_mobile_offline(offline);
            }
        }

        if transition.action == MobileNetworkAction::RefreshAndRebind {
            if transition.debounce_remaining_ms > 0 {
                tokio::time::sleep(Duration::from_millis(transition.debounce_remaining_ms)).await;
            }
            self.endpoint.network_change().await;
            if let Some(ref hub) = self.direct_media_hub {
                hub.network_change().await;
            }
            let done_ms =
                u64::try_from(self.mobile_origin.elapsed().as_millis()).unwrap_or(u64::MAX);
            self.mobile_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .mark_rebind_dispatched(done_ms);
        }

        transition
    }

    /// Undebounced rebind + re-probe (`iroh::Endpoint::network_change`) for callers that
    /// already debounce (desktop `RebindCoordinator`, ~75 ms).
    pub async fn network_change(&self) {
        self.endpoint.network_change().await;
        if let Some(ref hub) = self.direct_media_hub {
            hub.network_change().await;
        }
    }

    /// Current mobile network kind tracked by this endpoint.
    #[must_use]
    pub fn mobile_network_kind(&self) -> MobileNetworkKind {
        self.mobile_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .current_kind()
    }

    /// Gracefully close the underlying `iroh::Endpoint` and wait for connection close frames.
    pub async fn close_gracefully(&self) {
        if let Some(ref hub) = self.direct_media_hub {
            hub.close().await;
        }
        self.endpoint.close().await;
    }

    fn verify_role(&self, requested: SessionRole) -> Result<(), TransportError> {
        if requested != self.role {
            return Err(TransportError::Config(format!(
                "cannot dial {requested:?} on a {:?} IrohEndpoint (Invariant #1: VO and VI must use separate iroh::Endpoints)",
                self.role
            )));
        }
        Ok(())
    }
}

impl TransportEndpoint for IrohEndpoint {
    type Session = IrohSession;
    type Incoming = IrohIncoming;

    fn node_id(&self) -> NodeId {
        self.endpoint_id().to_node_id()
    }

    fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        self.endpoint
            .bound_sockets()
            .into_iter()
            .next()
            .ok_or_else(|| TransportError::Config("iroh endpoint has no bound UDP socket".into()))
    }

    fn rebind(&self) -> Result<(), TransportError> {
        let ep = self.endpoint.clone();
        let hub = self.direct_media_hub.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                ep.network_change().await;
                if let Some(hub) = hub {
                    hub.network_change().await;
                }
            });
            Ok(())
        } else {
            Err(TransportError::Config(
                "IrohEndpoint::rebind requires an active Tokio runtime; prefer async rebind_and_flush()"
                    .into(),
            ))
        }
    }

    fn rebind_and_flush(&self) -> impl Future<Output = Result<(), TransportError>> + Send {
        let ep = self.endpoint.clone();
        let hub = self.direct_media_hub.clone();
        async move {
            ep.network_change().await;
            if let Some(hub) = hub {
                hub.network_change().await;
            }
            Ok(())
        }
    }

    fn accept(&self) -> impl Future<Output = Result<Option<Self::Session>, TransportError>> + Send {
        let this = self.clone();
        async move {
            let Some(incoming) = this.accept_incoming().await else {
                return Ok(None);
            };
            incoming.accept().await.map(Some)
        }
    }

    fn accept_incoming(&self) -> impl Future<Output = Option<Self::Incoming>> + Send {
        let this = self.clone();
        async move {
            let inner = this.endpoint.accept().await?;
            let offline = !this
                .mobile_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_online();
            Some(IrohIncoming {
                inner,
                local_id: this.endpoint_id(),
                role: this.role,
                relay_configured: this.relay_config.is_relay_enabled(),
                media_relay_policy: this.media_relay_policy,
                clipboard_relay_policy: this.clipboard_relay_policy,
                direct_media_hub: this.direct_media_hub.clone(),
                sessions: Arc::clone(&this.sessions),
                mobile_offline: offline,
            })
        }
    }

    fn connect_with_role(
        &self,
        addr: SocketAddr,
        _path: PathKind,
        role: SessionRole,
    ) -> impl Future<Output = Result<Self::Session, TransportError>> + Send {
        let this = self.clone();
        async move {
            this.verify_role(role)?;
            let peer_id = this
                .peer_directory
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&addr)
                .copied()
                .ok_or_else(|| {
                    TransportError::Config(format!(
                        "iroh requires a pinned peer EndpointId for {addr}: use connect_pinned_with_role or register_peer_addr"
                    ))
                })?;
            this.connect_peer(peer_id, &[addr], None).await
        }
    }

    fn connect_pinned_with_role(
        &self,
        addr: SocketAddr,
        _path: PathKind,
        role: SessionRole,
        expected_peer: NodeId,
    ) -> impl Future<Output = Result<Self::Session, TransportError>> + Send {
        let this = self.clone();
        async move {
            this.verify_role(role)?;
            let peer_id = IrohEndpointId::from_node_id(expected_peer);
            this.connect_peer(peer_id, &[addr], None).await
        }
    }

    fn close(&self) {
        let ep = self.endpoint.clone();
        let hub = self.direct_media_hub.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if let Some(hub) = hub {
                    hub.close().await;
                }
                ep.close().await;
            });
        }
    }

    fn wait_idle(&self) -> impl Future<Output = ()> + Send {
        let ep = self.endpoint.clone();
        let hub = self.direct_media_hub.clone();
        async move {
            if let Some(hub) = hub {
                hub.close().await;
            }
            ep.close().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_media_offer_filters_wildcards_and_keeps_loopback_only_when_explicit() {
        // 1. Wildcard binds with no resolved candidates must advertise nothing.
        let wild_bound: Vec<SocketAddr> = vec![
            "0.0.0.0:41000".parse().unwrap(),
            "[::]:41000".parse().unwrap(),
        ];
        assert!(
            collect_direct_media_addrs(std::iter::empty(), &wild_bound, |_| Vec::new()).is_empty()
        );

        // 2. Wildcard binds filter out unspecified and loopback candidates from endpoint.addr().
        let resolved: Vec<SocketAddr> = vec![
            "0.0.0.0:41000".parse().unwrap(),
            "127.0.0.1:41000".parse().unwrap(),
            "192.0.2.10:41000".parse().unwrap(),
            "[::]:41000".parse().unwrap(),
            "[::1]:41000".parse().unwrap(),
            "[2001:db8::1]:41000".parse().unwrap(),
            "192.0.2.11:0".parse().unwrap(),
        ];
        let filtered = collect_direct_media_addrs(resolved, &wild_bound, |_| Vec::new());
        assert_eq!(
            filtered,
            vec![
                "192.0.2.10:41000".parse::<SocketAddr>().unwrap(),
                "[2001:db8::1]:41000".parse::<SocketAddr>().unwrap(),
            ]
        );

        // 3. Fallback to probed local interface IP uses the wildcard bound port.
        let probed = collect_direct_media_addrs(std::iter::empty(), &wild_bound, |ipv6| {
            if ipv6 {
                vec!["2001:db8::9".parse().unwrap()]
            } else {
                vec!["198.51.100.7".parse().unwrap()]
            }
        });
        assert_eq!(
            probed,
            vec![
                "198.51.100.7:41000".parse::<SocketAddr>().unwrap(),
                "[2001:db8::9]:41000".parse::<SocketAddr>().unwrap(),
            ]
        );

        // 4. Explicit loopback bind retains loopback addresses.
        let lo_bound: Vec<SocketAddr> = vec!["127.0.0.1:42000".parse().unwrap()];
        let lo_addrs = collect_direct_media_addrs(std::iter::empty(), &lo_bound, |_| Vec::new());
        assert_eq!(lo_addrs, lo_bound);
    }

    #[tokio::test]
    async fn wildcard_bound_direct_media_hub_never_advertises_unspecified_addrs() {
        let cfg = IrohEndpointConfig::new(SessionRole::Media)
            .with_relay_config(IrohRelayConfig::Custom(vec![
                "http://127.0.0.1:49999".into(),
            ]))
            .with_media_relay_policy(MediaRelayPolicy::DirectOnlyPause);
        let hub = DirectMediaHub::bind(cfg).await.expect("bind hub");
        if let Some(offer) = hub.local_offer() {
            for addr in &offer.direct_addrs {
                assert!(
                    !addr.ip().is_unspecified(),
                    "wildcard address must never be advertised: {addr}"
                );
                assert_ne!(addr.port(), 0);
            }
        }
        hub.close().await;
    }

    #[tokio::test]
    async fn dropping_direct_media_hub_terminates_accept_task_and_closes_endpoint() {
        let cfg = IrohEndpointConfig::new(SessionRole::Media)
            .with_bind_addrs(vec![SocketAddr::from(([127, 0, 0, 1], 0))])
            .with_relay_config(IrohRelayConfig::Custom(vec![
                "http://127.0.0.1:49999".into(),
            ]))
            .with_media_relay_policy(MediaRelayPolicy::DirectOnlyPause);
        let ep = IrohEndpoint::bind(cfg).await.expect("bind endpoint");
        let hub = ep.direct_media_hub.clone().expect("direct media hub");
        let sibling_ep = hub.endpoint().clone();
        let abort_handle = hub
            .inner
            .accept_abort
            .lock()
            .unwrap()
            .clone()
            .expect("accept abort handle");
        assert!(!abort_handle.is_finished());
        assert!(!sibling_ep.is_closed());

        // Drop all owning handles without calling `.close()` / `.close_gracefully()`.
        drop(hub);
        drop(ep);

        tokio::time::timeout(Duration::from_secs(2), async {
            while !abort_handle.is_finished() || !sibling_ep.is_closed() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("dropping DirectMediaHub must terminate accept loop and close sibling endpoint");
    }
}
