//! Dual-endpoint (`VO` Input + `VI` Media) sovereign `iroh 1.6` rig preserving Invariant #1.
//!
//! `SessionRole::Input` (`VO`, `plugged-in-vo/2`, `1 MiB` datagram send buffer) and
//! `SessionRole::Media` (`VI`, `plugged-in-vi/2`, `48 KiB` datagram send buffer) ALWAYS
//! run on two distinct `iroh::Endpoint`s with distinct Ed25519 keys and distinct UDP sockets.

use std::net::SocketAddr;

use plugged_in_protocol::{MobileNetworkKind, MobileNetworkTransition};
use plugged_in_transport::{PathKind, SessionRole, TransportEndpoint, TransportError};

use crate::config::{
    ClipboardRelayPolicy, IROH_TICKET_VERSION, IrohEndpointConfig, IrohEndpointId, IrohPeerTicket,
    IrohRelayAuthToken, IrohRelayConfig, MediaRelayPolicy,
};
use crate::endpoint::IrohEndpoint;
use crate::session::IrohSession;

/// Configuration for a paired dual-endpoint [`IrohDualRig`].
#[derive(Clone, Debug)]
pub struct IrohDualRigConfig {
    pub path_kind: PathKind,
    pub vo_relay_config: IrohRelayConfig,
    pub vi_relay_config: IrohRelayConfig,
    pub bind_addrs: Vec<SocketAddr>,
    pub media_relay_policy: MediaRelayPolicy,
    pub clipboard_relay_policy: ClipboardRelayPolicy,
    pub enable_portmapper: bool,
    pub mobile_debounce_ms: u64,
    /// Relay admission token applied to BOTH endpoints' relay maps (`Debug` redacts it).
    pub relay_auth_token: Option<IrohRelayAuthToken>,
}

impl Default for IrohDualRigConfig {
    fn default() -> Self {
        Self {
            path_kind: PathKind::DirectLan,
            vo_relay_config: IrohRelayConfig::Disabled,
            vi_relay_config: IrohRelayConfig::Disabled,
            bind_addrs: Vec::new(),
            media_relay_policy: MediaRelayPolicy::DirectOnlyPause,
            clipboard_relay_policy: ClipboardRelayPolicy::HardNoRelay,
            enable_portmapper: false,
            mobile_debounce_ms: plugged_in_protocol::DEFAULT_MOBILE_REBIND_DEBOUNCE_MS,
            relay_auth_token: None,
        }
    }
}

impl IrohDualRigConfig {
    /// Loopback-only sovereign dual-rig preset (zero external egress, relays disabled).
    #[must_use]
    pub fn loopback_direct() -> Self {
        let lo: SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
        Self {
            bind_addrs: vec![lo],
            ..Self::default()
        }
    }
}

/// Pair of authenticated `VO` (Input/Control/Clipboard) and `VI` (Media) sessions.
#[derive(Clone, Debug)]
pub struct IrohDualSession {
    pub vo_input: IrohSession,
    pub vi_media: IrohSession,
}

impl IrohDualSession {
    /// Live carrier tier of the `VI` media leg (drives `CappedRecovery` clamping).
    #[must_use]
    pub fn carrier_tier(&self) -> plugged_in_protocol::CarrierTier {
        self.vi_media.carrier_tier()
    }

    /// Close both `VO` and `VI` sessions gracefully.
    pub fn close(&self) {
        plugged_in_transport::TransportSession::close(&self.vo_input);
        plugged_in_transport::TransportSession::close(&self.vi_media);
    }
}

/// Sovereign dual-endpoint `iroh 1.6` rig pairing separate `VO` and `VI` endpoints.
#[derive(Clone, Debug)]
pub struct IrohDualRig {
    vo_input: IrohEndpoint,
    vi_media: IrohEndpoint,
    advertised_relay_url: Option<String>,
}

impl IrohDualRig {
    /// Bind two separate `iroh::Endpoint`s (`VO` for `SessionRole::Input` and `VI` for
    /// `SessionRole::Media`).
    pub async fn bind(config: IrohDualRigConfig) -> Result<Self, TransportError> {
        let advertised_relay_url = match &config.vo_relay_config {
            IrohRelayConfig::Custom(urls) => urls.first().cloned(),
            IrohRelayConfig::Disabled => None,
        };

        let mut vo_cfg = IrohEndpointConfig::new(SessionRole::Input)
            .with_path_kind(config.path_kind)
            .with_relay_config(config.vo_relay_config)
            .with_bind_addrs(config.bind_addrs.clone())
            .with_media_relay_policy(config.media_relay_policy)
            .with_clipboard_relay_policy(config.clipboard_relay_policy)
            .with_mobile_debounce_ms(config.mobile_debounce_ms)
            .with_relay_auth_token(config.relay_auth_token.clone());
        vo_cfg.enable_portmapper = config.enable_portmapper;

        let mut vi_cfg = IrohEndpointConfig::new(SessionRole::Media)
            .with_path_kind(config.path_kind)
            .with_relay_config(config.vi_relay_config)
            .with_bind_addrs(config.bind_addrs)
            .with_media_relay_policy(config.media_relay_policy)
            .with_clipboard_relay_policy(config.clipboard_relay_policy)
            .with_mobile_debounce_ms(config.mobile_debounce_ms)
            .with_relay_auth_token(config.relay_auth_token);
        vi_cfg.enable_portmapper = config.enable_portmapper;

        let (vo_input, vi_media) =
            tokio::try_join!(IrohEndpoint::bind(vo_cfg), IrohEndpoint::bind(vi_cfg),)?;

        if vo_input.endpoint_id() == vi_media.endpoint_id() {
            vo_input.close_gracefully().await;
            vi_media.close_gracefully().await;
            return Err(TransportError::Config(
                "VO and VI endpoints generated identical EndpointIds".into(),
            ));
        }

        Ok(Self {
            vo_input,
            vi_media,
            advertised_relay_url,
        })
    }

    /// Borrow the `SessionRole::Input` (`VO`, `plugged-in-vo/2`) endpoint.
    #[must_use]
    pub const fn vo_input(&self) -> &IrohEndpoint {
        &self.vo_input
    }

    /// Borrow the `SessionRole::Media` (`VI`, `plugged-in-vi/2`) endpoint.
    #[must_use]
    pub const fn vi_media(&self) -> &IrohEndpoint {
        &self.vi_media
    }

    /// Mint a validated out-of-band [`IrohPeerTicket`] advertising this rig's separate
    /// `VO` and `VI` endpoints, direct socket candidates, optional sovereign relay URL,
    /// single-use `session_binding_token`, and expiry timestamp.
    pub fn issue_ticket(
        &self,
        session_binding_token: impl Into<String>,
        now_unix_secs: u64,
        ttl_secs: u64,
    ) -> Result<IrohPeerTicket, TransportError> {
        let ticket = IrohPeerTicket {
            version: IROH_TICKET_VERSION,
            vo_endpoint_id: self.vo_input.endpoint_id(),
            vi_endpoint_id: self.vi_media.endpoint_id(),
            vo_direct_addrs: self.vo_input.bound_sockets(),
            vi_direct_addrs: self.vi_media.bound_sockets(),
            relay_url: self.advertised_relay_url.clone(),
            session_binding_token: session_binding_token.into(),
            expires_at_unix_secs: now_unix_secs.saturating_add(ttl_secs),
        };
        ticket.validate(now_unix_secs)?;
        Ok(ticket)
    }

    /// Dial a remote peer's [`IrohPeerTicket`] over BOTH separate `VO` and `VI` endpoints
    /// and complete the mandatory post-handshake [`crate::SessionGrant`] on both legs.
    pub async fn connect_ticket(
        &self,
        ticket: &IrohPeerTicket,
        now_unix_secs: u64,
    ) -> Result<IrohDualSession, TransportError> {
        ticket.validate(now_unix_secs)?;
        let vo_relay = if self.vo_input.is_relay_enabled() {
            ticket.relay_url.as_deref()
        } else {
            None
        };
        let vi_relay = if self.vi_media.is_relay_enabled() {
            ticket.relay_url.as_deref()
        } else {
            None
        };

        let (vo_session, vi_session) = tokio::try_join!(
            self.vo_input
                .connect_peer(ticket.vo_endpoint_id, &ticket.vo_direct_addrs, vo_relay),
            self.vi_media
                .connect_peer(ticket.vi_endpoint_id, &ticket.vi_direct_addrs, vi_relay),
        )?;

        tokio::try_join!(
            vo_session.exchange_post_handshake_grant(
                &ticket.session_binding_token,
                now_unix_secs,
                ticket.expires_at_unix_secs,
            ),
            vi_session.exchange_post_handshake_grant(
                &ticket.session_binding_token,
                now_unix_secs,
                ticket.expires_at_unix_secs,
            ),
        )?;

        Ok(IrohDualSession {
            vo_input: vo_session,
            vi_media: vi_session,
        })
    }

    /// Accept incoming `VO` and `VI` connections in parallel and verify the mandatory
    /// post-handshake [`crate::SessionGrant`] on both legs.
    pub async fn accept_dual(
        &self,
        expected_token: &str,
        expected_vo_peer: Option<IrohEndpointId>,
        expected_vi_peer: Option<IrohEndpointId>,
        now_unix_secs: u64,
    ) -> Result<IrohDualSession, TransportError> {
        let (vo_opt, vi_opt) = tokio::try_join!(self.vo_input.accept(), self.vi_media.accept())?;
        let vo_session = vo_opt.ok_or_else(|| {
            TransportError::Config("VO iroh endpoint closed while awaiting dual accept".into())
        })?;
        let vi_session = vi_opt.ok_or_else(|| {
            TransportError::Config("VI iroh endpoint closed while awaiting dual accept".into())
        })?;

        tokio::try_join!(
            vo_session.verify_post_handshake_grant(expected_token, expected_vo_peer, now_unix_secs),
            vi_session.verify_post_handshake_grant(expected_token, expected_vi_peer, now_unix_secs),
        )?;

        Ok(IrohDualSession {
            vo_input: vo_session,
            vi_media: vi_session,
        })
    }

    /// Mint the Seat v2 `iroh` grant block (`IrohSessionEndpoints`) advertising this rig.
    ///
    /// The JSON wire form carries only `vo_endpoint_id`, `vi_endpoint_id`, `relay_urls`, and
    /// `admission_token`; the bound sockets ride along in-process only (`#[serde(skip)]`).
    #[must_use]
    pub fn session_endpoints(
        &self,
        admission_token: Option<String>,
    ) -> plugged_in_protocol::IrohSessionEndpoints {
        plugged_in_protocol::IrohSessionEndpoints {
            vo_endpoint_id: self.vo_input.endpoint_id().to_hex(),
            vi_endpoint_id: self.vi_media.endpoint_id().to_hex(),
            vo_direct_addrs: self.vo_input.bound_sockets(),
            vi_direct_addrs: self.vi_media.bound_sockets(),
            relay_urls: self.advertised_relay_url.iter().cloned().collect(),
            admission_token,
        }
    }

    /// Propagate a mobile network callback (`ConnectivityManager` / `NWPathMonitor`) to
    /// BOTH `VO` and `VI` endpoints in parallel. A Wi-Fi <-> cellular switch triggers an
    /// immediate (debounced) `iroh` rebind + hole-punch on both legs.
    pub async fn on_mobile_network_change(
        &self,
        kind: MobileNetworkKind,
        network_id: Option<String>,
    ) -> (MobileNetworkTransition, MobileNetworkTransition) {
        tokio::join!(
            self.vo_input
                .on_mobile_network_change(kind, network_id.clone()),
            self.vi_media.on_mobile_network_change(kind, network_id),
        )
    }

    /// Undebounced rebind + re-probe of BOTH `VO` and `VI` endpoints in parallel (callers
    /// that already debounce, e.g. a desktop `RebindCoordinator` wake / network event).
    pub async fn network_change(&self) {
        tokio::join!(
            self.vo_input.network_change(),
            self.vi_media.network_change()
        );
    }

    /// Close both `VO` and `VI` endpoints gracefully.
    pub async fn close(&self) {
        tokio::join!(
            self.vo_input.close_gracefully(),
            self.vi_media.close_gracefully()
        );
    }
}
