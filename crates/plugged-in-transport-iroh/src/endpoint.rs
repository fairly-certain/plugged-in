//! Sovereign single-role [`IrohEndpoint`] and [`IrohIncoming`] implementing
//! [`TransportEndpoint`] and [`TransportIncoming`].
//!
//! Every endpoint is constructed strictly from [`iroh::endpoint::Builder::empty()`]
//! (never `presets::N0` or `N0DisableRelay`), binds a single [`SessionRole`] (`VO` or `VI`),
//! configures `X25519MLKEM768`-first `aws-lc-rs`, disables 0-RTT ticket caching, and drives
//! mobile network transitions via [`IrohEndpoint::on_mobile_network_change`].

use std::collections::HashMap;
use std::future::{Future, IntoFuture};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use iroh::endpoint::{Builder, Incoming, IncomingAddr, PortmapperConfig};
use iroh::{Endpoint, EndpointAddr, TransportAddr};
use plugged_in_protocol::{
    MobileNetworkAction, MobileNetworkKind, MobileNetworkStateMachine, MobileNetworkTransition,
};
use plugged_in_transport::{
    ConnectFailure, ConnectionFailure, NodeId, PathKind, SessionRole, TransportEndpoint,
    TransportError, TransportIncoming,
};

use crate::config::{
    ClipboardRelayPolicy, IrohEndpointConfig, IrohEndpointId, IrohRelayConfig, MediaRelayPolicy,
    alpn_for_role, validate_sovereign_relay_url,
};
use crate::crypto::{build_iroh_transport_config, build_pq_crypto_provider};
use crate::session::IrohSession;

/// Pending incoming `iroh` handshake returned by [`IrohEndpoint::accept_incoming`].
pub struct IrohIncoming {
    inner: Incoming,
    local_id: IrohEndpointId,
    role: SessionRole,
    relay_configured: bool,
    media_relay_policy: MediaRelayPolicy,
    clipboard_relay_policy: ClipboardRelayPolicy,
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

        Ok(Self {
            endpoint,
            role: config.role,
            alpn,
            relay_config: config.relay_config,
            media_relay_policy: config.media_relay_policy,
            clipboard_relay_policy: config.clipboard_relay_policy,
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
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                ep.network_change().await;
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
        async move {
            ep.network_change().await;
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
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                ep.close().await;
            });
        }
    }

    fn wait_idle(&self) -> impl Future<Output = ()> + Send {
        let ep = self.endpoint.clone();
        async move {
            ep.close().await;
        }
    }
}
