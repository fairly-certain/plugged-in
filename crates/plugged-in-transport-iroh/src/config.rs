//! Sovereign configuration, validated relay policy, dual-leg tickets, and privacy
//! policies for `plugged-in-transport-iroh`.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use plugged_in_protocol::{
    DEFAULT_MOBILE_REBIND_DEBOUNCE_MS, IrohSessionEndpoints, RelayFallbackPolicy,
    is_valid_session_binding_token,
};
use plugged_in_transport::{NodeId, PathKind, SessionRole, TransportError};
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

/// Dedicated ALPN for the `SessionRole::Input` (`VO`) iroh endpoint.
pub const ALPN_VO: &[u8] = b"plugged-in-vo/2";

/// Dedicated ALPN for the `SessionRole::Media` (`VI`) iroh endpoint.
pub const ALPN_VI: &[u8] = b"plugged-in-vi/2";

/// Dedicated ALPN for the sibling relay-disabled (`RelayMode::Disabled`) direct-only media lane
/// used by `DirectOnlyPause` relay-capable `VI` endpoints to eliminate per-datagram `conn.paths()`
/// locking and make relay leakage physically impossible.
pub const ALPN_VI_DIRECT: &[u8] = b"plugged-in-vi-direct/2";

/// Current version for [`IrohPeerTicket`].
pub const IROH_TICKET_VERSION: u8 = 2;

/// Minimum allowed bitrate for [`MediaRelayPolicy::ExplicitLowRateFallback`] (1 Mbps).
pub const LOW_RATE_RELAY_MIN_BITRATE_BPS: u32 = 1_000_000;

/// Maximum allowed bitrate for [`MediaRelayPolicy::ExplicitLowRateFallback`] (2 Mbps).
///
/// Transport datagram-credit ceiling only. The ADR-006 §5 `CappedRecovery` default maps to
/// [`plugged_in_protocol::RELAYED_MAX_BITRATE_BPS`] (`1.5 Mbps`) via
/// [`MediaRelayPolicy::from_relay_fallback`], and the session `RelayClampGovernor` enforces
/// that `1.5 Mbps` encoder ceiling independently of this gate.
pub const LOW_RATE_RELAY_MAX_BITRATE_BPS: u32 = 2_000_000;

/// Maximum allowed frame rate for [`MediaRelayPolicy::ExplicitLowRateFallback`] (30 fps).
pub const LOW_RATE_RELAY_MAX_FPS: u8 = 30;

/// Forbidden public Number 0 / iroh infrastructure domain suffixes.
///
/// `plugged-in-transport-iroh` is strictly sovereign (`Builder::empty()`): traffic to
/// public `*.relay.iroh.network`, `*.iroh.link`, `*.iroh.network`, or `*.n0.computer`
/// infrastructure is unconditionally rejected. Shared verbatim with
/// `plugged-in-protocol` (single source of truth for Seat v2 grant validation).
pub use plugged_in_protocol::FORBIDDEN_PUBLIC_RELAY_DOMAINS as FORBIDDEN_PUBLIC_N0_DOMAINS;

/// Return the canonical ALPN bytes for a [`SessionRole`].
#[must_use]
pub const fn alpn_for_role(role: SessionRole) -> &'static [u8] {
    match role {
        SessionRole::Input => ALPN_VO,
        SessionRole::Media => ALPN_VI,
    }
}

/// Crate-owned 32-byte Ed25519 `iroh` endpoint identifier (`PI-PQC-003`).
///
/// Wraps the raw 32-byte Ed25519 public key without leaking `iroh::*` types across the
/// public API boundary.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct IrohEndpointId(pub [u8; 32]);

impl IrohEndpointId {
    /// Construct from a 32-byte Ed25519 public key.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw 32-byte Ed25519 public key.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encode all 32 bytes as 64 lowercase ASCII hex digits.
    #[must_use]
    pub fn to_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        for b in self.0 {
            use fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    /// Decode a 64-character ASCII hex string into an [`IrohEndpointId`].
    pub fn from_hex(hex: &str) -> Result<Self, TransportError> {
        let node = NodeId::from_hex(hex)?;
        Ok(Self(node.0))
    }

    /// Project this 32-byte identifier into a [`NodeId`] for [`plugged_in_transport::TransportEndpoint`].
    #[must_use]
    pub const fn to_node_id(&self) -> NodeId {
        NodeId(self.0)
    }

    /// Recover an [`IrohEndpointId`] from a [`NodeId`] produced by [`Self::to_node_id`].
    #[must_use]
    pub const fn from_node_id(node_id: NodeId) -> Self {
        Self(node_id.0)
    }

    pub(crate) fn from_iroh(id: iroh::EndpointId) -> Self {
        Self(*id.as_bytes())
    }

    pub(crate) fn to_iroh(self) -> Result<iroh::EndpointId, TransportError> {
        iroh::EndpointId::from_bytes(&self.0)
            .map_err(|e| TransportError::Identity(format!("invalid Ed25519 iroh EndpointId: {e}")))
    }
}

impl fmt::Debug for IrohEndpointId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IrohEndpointId(")?;
        for b in &self.0[..8] {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

impl fmt::Display for IrohEndpointId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in &self.0[..8] {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// Zeroized 32-byte Ed25519 secret key for an [`crate::IrohEndpoint`].
#[derive(Clone)]
pub struct IrohSecretKey {
    bytes: Zeroizing<[u8; 32]>,
}

impl IrohSecretKey {
    /// Generate a fresh random Ed25519 secret key using the OS CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let mut raw = Zeroizing::new([0u8; 32]);
        rand::fill(&mut *raw);
        Self { bytes: raw }
    }

    /// Construct from 32 secret key bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self {
            bytes: Zeroizing::new(bytes),
        }
    }

    /// Derive the public [`IrohEndpointId`] for this secret key.
    #[must_use]
    pub fn endpoint_id(&self) -> IrohEndpointId {
        IrohEndpointId::from_iroh(self.to_iroh().public())
    }

    pub(crate) fn to_iroh(&self) -> iroh::SecretKey {
        iroh::SecretKey::from_bytes(&self.bytes)
    }
}

impl fmt::Debug for IrohSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IrohSecretKey")
            .field("endpoint_id", &self.endpoint_id())
            .finish_non_exhaustive()
    }
}

/// Opaque sovereign relay admission token (`PLUGGED_IN_IROH_RELAY_TOKEN`,
/// `RelayDescriptor.admission_token`, `IrohSessionEndpoints.admission_token`).
///
/// Held in [`Zeroizing`] memory, never serialized, and `Debug` prints `"<redacted>"`. Sent to
/// every configured relay as `Authorization: Bearer <token>` on the relay WebSocket upgrade
/// via `iroh 1.6`'s `RelayMap::with_auth_token` (same API as `somewhere`'s mobile client).
#[derive(Clone, PartialEq, Eq)]
pub struct IrohRelayAuthToken(Zeroizing<String>);

impl IrohRelayAuthToken {
    /// Wrap a non-empty token (`None` for empty / whitespace-only input).
    #[must_use]
    pub fn new(token: impl Into<String>) -> Option<Self> {
        let token: String = token.into();
        if token.trim().is_empty() {
            return None;
        }
        Some(Self(Zeroizing::new(token)))
    }

    /// Wrap an optional token (`None` / empty -> `None`).
    #[must_use]
    pub fn from_option(token: Option<&str>) -> Option<Self> {
        token.and_then(|t| Self::new(t.to_owned()))
    }

    /// Borrow the raw token. Never log the result.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for IrohRelayAuthToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Operator/user-configured relay policy for [`crate::IrohEndpoint`].
///
/// Defaults to [`Self::Disabled`] (zero relay connections; pure direct UDP / hole-punching).
/// Public Number 0 relay infrastructure (`*.relay.iroh.network`, `*.iroh.link`) is never
/// permitted.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum IrohRelayConfig {
    /// Default: no relay transport is attached to the endpoint (`RelayMode::Disabled`).
    #[default]
    Disabled,
    /// Explicitly configured self-hosted / operator relay URLs (validated to reject all
    /// public `*.relay.iroh.network`, `*.iroh.link`, and `*.n0.computer` domains).
    Custom(Vec<String>),
}

impl IrohRelayConfig {
    /// Returns `true` when at least one custom relay URL is configured.
    #[must_use]
    pub fn is_relay_enabled(&self) -> bool {
        matches!(self, Self::Custom(urls) if !urls.is_empty())
    }

    /// Validate all configured relay URLs without constructing an endpoint.
    pub fn validate(&self) -> Result<(), TransportError> {
        let _ = self.to_iroh_relay_mode()?;
        Ok(())
    }

    pub(crate) fn to_iroh_relay_mode(&self) -> Result<iroh::RelayMode, TransportError> {
        self.to_iroh_relay_mode_with_token(None)
    }

    /// As [`Self::to_iroh_relay_mode`], attaching `auth_token` to every relay
    /// (`Authorization: Bearer` on the relay handshake, `iroh 1.6` `RelayMap::with_auth_token`).
    pub(crate) fn to_iroh_relay_mode_with_token(
        &self,
        auth_token: Option<&IrohRelayAuthToken>,
    ) -> Result<iroh::RelayMode, TransportError> {
        match self {
            Self::Disabled => Ok(iroh::RelayMode::Disabled),
            Self::Custom(urls) => {
                if urls.is_empty() {
                    return Err(TransportError::Config(
                        "IrohRelayConfig::Custom requires at least one sovereign relay URL".into(),
                    ));
                }
                let mut parsed = Vec::with_capacity(urls.len());
                for raw in urls {
                    parsed.push(validate_sovereign_relay_url(raw)?);
                }
                let map = iroh::RelayMap::from_iter(parsed);
                Ok(iroh::RelayMode::Custom(match auth_token {
                    Some(token) => map.with_auth_token(token.expose_secret()),
                    None => map,
                }))
            }
        }
    }
}

/// Returns `true` if `host` belongs to forbidden public Number 0 / `iroh` infrastructure.
#[must_use]
pub fn is_forbidden_public_n0_host(host: &str) -> bool {
    plugged_in_protocol::is_forbidden_public_relay_host(host)
}

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(v4)) => v4.is_loopback(),
        Some(url::Host::Ipv6(v6)) => v6.is_loopback(),
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

/// Validate a sovereign relay URL string, rejecting public `*.relay.iroh.network` /
/// `*.iroh.link` / `*.n0.computer` domains and non-loopback plaintext HTTP.
pub fn validate_sovereign_relay_url_str(raw: &str) -> Result<String, TransportError> {
    let url = validate_sovereign_relay_url(raw)?;
    Ok(url.to_string())
}

pub(crate) fn validate_sovereign_relay_url(raw: &str) -> Result<iroh::RelayUrl, TransportError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(TransportError::Config("relay URL must not be empty".into()));
    }
    // Shared dependency-free protocol blocklist first (identical verdicts across crates).
    plugged_in_protocol::validate_sovereign_relay_url(trimmed)
        .map_err(|e| TransportError::Config(format!("relay URL '{trimmed}': {e}")))?;
    let parsed = Url::parse(trimmed)
        .map_err(|e| TransportError::Config(format!("invalid relay URL '{trimmed}': {e}")))?;
    match parsed.scheme() {
        "https" => {}
        "http" if is_loopback_host(&parsed) => {}
        "http" => {
            return Err(TransportError::Config(format!(
                "insecure http:// relay URL '{trimmed}' is only permitted for loopback hosts"
            )));
        }
        other => {
            return Err(TransportError::Config(format!(
                "unsupported relay URL scheme '{other}' in '{trimmed}' (expected https://)"
            )));
        }
    }
    let host = parsed.host_str().ok_or_else(|| {
        TransportError::Config(format!("relay URL '{trimmed}' is missing a host"))
    })?;
    if is_forbidden_public_n0_host(host) {
        return Err(TransportError::Config(format!(
            "forbidden public N0 relay domain '{host}' in '{trimmed}': sovereign operator relay or Disabled required"
        )));
    }
    if parsed.username() != "" || parsed.password().is_some() {
        return Err(TransportError::Config(
            "relay URL must not embed credentials".into(),
        ));
    }
    let relay_url: iroh::RelayUrl = parsed.into();
    Ok(relay_url)
}

/// Policy governing RFC 9221 video datagrams on [`SessionRole::Media`] connections
/// when no direct UDP path is currently active (`IROH-AND-TRANSPORT-MODERNIZATION.md` §5.1).
///
/// This is a per-datagram transport gate: it reacts to the selected path at once in both
/// directions. ADR-006 §5 session policy (immediate clamp on any relay, `5 s` continuous
/// direct hold before caps lift, `HardNoRelay` clipboard both ways) lives in the session
/// `RelayClampGovernor`, which can only be stricter than this gate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum MediaRelayPolicy {
    /// Default: immediately pause/gate video datagrams whenever no direct UDP path is
    /// selected, without terminating the session or disrupting `VO` input/control.
    /// The transport gate reopens as soon as a direct UDP path returns; the session encoder
    /// stays paused until the ADR-006 `5 s` direct hold completes.
    #[default]
    DirectOnlyPause,
    /// Explicitly user-opted low-rate fallback over an operator-configured custom relay,
    /// strictly clamped to `1–2 Mbps` and `<= 30 fps`.
    ExplicitLowRateFallback { max_bitrate_bps: u32, max_fps: u8 },
}

impl MediaRelayPolicy {
    /// Map the Seat-level [`RelayFallbackPolicy`] (Locked Decision 3 / ADR-006 §5) onto the
    /// iroh media gate: `CappedRecovery` -> `ExplicitLowRateFallback { 1.5 Mbps, 30 fps }`.
    #[must_use]
    pub const fn from_relay_fallback(policy: RelayFallbackPolicy) -> Self {
        match policy {
            RelayFallbackPolicy::CappedRecovery => Self::explicit_low_rate_fallback(
                plugged_in_protocol::RELAYED_MAX_BITRATE_BPS,
                plugged_in_protocol::RELAYED_MAX_FPS as u8,
            ),
            RelayFallbackPolicy::DirectOnlyPause => Self::DirectOnlyPause,
        }
    }

    /// `true` when relayed media is admitted under a clamped `CappedRecovery` budget.
    #[must_use]
    pub const fn is_capped_recovery(self) -> bool {
        matches!(self, Self::ExplicitLowRateFallback { .. })
    }

    /// Construct an [`Self::ExplicitLowRateFallback`] clamped to `1–2 Mbps` and `1–30 fps`.
    #[must_use]
    pub const fn explicit_low_rate_fallback(max_bitrate_bps: u32, max_fps: u8) -> Self {
        let clamped_bitrate = if max_bitrate_bps < LOW_RATE_RELAY_MIN_BITRATE_BPS {
            LOW_RATE_RELAY_MIN_BITRATE_BPS
        } else if max_bitrate_bps > LOW_RATE_RELAY_MAX_BITRATE_BPS {
            LOW_RATE_RELAY_MAX_BITRATE_BPS
        } else {
            max_bitrate_bps
        };
        let clamped_fps = if max_fps == 0 {
            1
        } else if max_fps > LOW_RATE_RELAY_MAX_FPS {
            LOW_RATE_RELAY_MAX_FPS
        } else {
            max_fps
        };
        Self::ExplicitLowRateFallback {
            max_bitrate_bps: clamped_bitrate,
            max_fps: clamped_fps,
        }
    }
}

/// Policy governing `-10` bulk clipboard streams (`IROH-AND-TRANSPORT-MODERNIZATION.md` §5.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClipboardRelayPolicy {
    /// Default for restricted privacy policies: requires a **relay-disabled** transport
    /// instance (`IrohRelayConfig::Disabled`) AND an active direct IP path before opening
    /// any bulk clipboard stream. Refuses immediately whenever any relay transport is
    /// attached or no direct path is verified, eliminating any fallback race for queued bytes.
    #[default]
    HardNoRelay,
    /// Soft cost-control policy: pins `-10` bulk streams to an active direct IP path with
    /// `StreamAffinity::Sticky(direct_path_id)` and blocks/resets with
    /// `BULK_POLICY_CANCEL_CODE` (`TransportError::BulkCancelled`, retryable) on
    /// direct-path loss so queued bytes never spill onto a relay.
    SoftDirectSticky,
}

/// Authenticated out-of-band pairing ticket / Seat offer for a dual `VO` + `VI` iroh pair.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrohPeerTicket {
    /// Wire ticket schema version (must equal [`IROH_TICKET_VERSION`] = `2`).
    pub version: u8,
    /// Ed25519 identity of the peer's `SessionRole::Input` (`VO`, `plugged-in-vo/2`) endpoint.
    pub vo_endpoint_id: IrohEndpointId,
    /// Ed25519 identity of the peer's `SessionRole::Media` (`VI`, `plugged-in-vi/2`) endpoint.
    pub vi_endpoint_id: IrohEndpointId,
    /// Direct UDP socket candidates for the `VO` endpoint.
    pub vo_direct_addrs: Vec<SocketAddr>,
    /// Direct UDP socket candidates for the `VI` endpoint.
    pub vi_direct_addrs: Vec<SocketAddr>,
    /// Optional operator-configured sovereign relay URL (must never be public N0).
    pub relay_url: Option<String>,
    /// Single-use 16-byte (32-hex) session binding token exchanged post-handshake.
    pub session_binding_token: String,
    /// Unix epoch seconds after which this ticket is rejected fail-closed.
    pub expires_at_unix_secs: u64,
}

impl IrohPeerTicket {
    /// Validate ticket structure, dual-endpoint split, expiry, token format, and relay sovereignty.
    pub fn validate(&self, now_unix_secs: u64) -> Result<(), TransportError> {
        if self.version != IROH_TICKET_VERSION {
            return Err(TransportError::Config(format!(
                "unsupported IrohPeerTicket version {} (expected {IROH_TICKET_VERSION})",
                self.version
            )));
        }
        if self.vo_endpoint_id == self.vi_endpoint_id {
            return Err(TransportError::Config(
                "VO and VI endpoints must use distinct iroh::Endpoints (Invariant #1)".into(),
            ));
        }
        if now_unix_secs >= self.expires_at_unix_secs {
            return Err(TransportError::Identity(format!(
                "IrohPeerTicket expired at {} (now={now_unix_secs})",
                self.expires_at_unix_secs
            )));
        }
        if !is_valid_session_binding_token(&self.session_binding_token) {
            return Err(TransportError::Identity(
                "invalid session_binding_token (expected 32 hex chars)".into(),
            ));
        }
        if let Some(relay) = &self.relay_url {
            let _ = validate_sovereign_relay_url(relay)?;
        }
        if self.vo_direct_addrs.is_empty() && self.relay_url.is_none() {
            return Err(TransportError::Config(
                "IrohPeerTicket has no VO direct addresses and no sovereign relay URL".into(),
            ));
        }
        if self.vi_direct_addrs.is_empty() && self.relay_url.is_none() {
            return Err(TransportError::Config(
                "IrohPeerTicket has no VI direct addresses and no sovereign relay URL".into(),
            ));
        }
        Ok(())
    }

    /// Project this ticket onto the Seat v2 `iroh` grant block (token stays out-of-band in
    /// `session_binding_token` on the offer / grant).
    #[must_use]
    pub fn to_session_endpoints(&self, admission_token: Option<String>) -> IrohSessionEndpoints {
        IrohSessionEndpoints {
            vo_endpoint_id: self.vo_endpoint_id.to_hex(),
            vi_endpoint_id: self.vi_endpoint_id.to_hex(),
            vo_direct_addrs: self.vo_direct_addrs.clone(),
            vi_direct_addrs: self.vi_direct_addrs.clone(),
            relay_urls: self.relay_url.iter().cloned().collect(),
            admission_token,
        }
    }

    /// Rebuild a dialable ticket from a validated Seat v2 `iroh` grant block.
    pub fn from_session_endpoints(
        endpoints: &IrohSessionEndpoints,
        session_binding_token: impl Into<String>,
        expires_at_unix_secs: u64,
    ) -> Result<Self, TransportError> {
        endpoints
            .validate_dialable()
            .map_err(|e| TransportError::Config(format!("iroh grant block: {e}")))?;
        Ok(Self {
            version: IROH_TICKET_VERSION,
            vo_endpoint_id: IrohEndpointId::from_hex(&endpoints.vo_endpoint_id)?,
            vi_endpoint_id: IrohEndpointId::from_hex(&endpoints.vi_endpoint_id)?,
            vo_direct_addrs: endpoints.vo_direct_addrs.clone(),
            vi_direct_addrs: endpoints.vi_direct_addrs.clone(),
            relay_url: endpoints.relay_urls.first().cloned(),
            session_binding_token: session_binding_token.into(),
            expires_at_unix_secs,
        })
    }

    /// Check that all direct addresses on both legs are loopback-only (useful for offline tests).
    #[must_use]
    pub fn is_loopback_only(&self) -> bool {
        let all_loopback = |addrs: &[SocketAddr]| addrs.iter().all(|a| is_loopback_ip(a.ip()));
        all_loopback(&self.vo_direct_addrs) && all_loopback(&self.vi_direct_addrs)
    }
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

/// Configuration for binding one single-role [`crate::IrohEndpoint`].
#[derive(Clone, Debug)]
pub struct IrohEndpointConfig {
    /// Mandatory single role (`SessionRole::Input` for `VO` or `SessionRole::Media` for `VI`).
    pub role: SessionRole,
    /// MTU / RTT tuning profile (`DirectLan` vs `Tailscale`).
    pub path_kind: PathKind,
    /// Sovereign relay configuration (default: [`IrohRelayConfig::Disabled`]).
    pub relay_config: IrohRelayConfig,
    /// Explicit local UDP bind addresses. When non-empty, replaces default wildcard binds
    /// (e.g. `vec!["127.0.0.1:0".parse().unwrap()]` for loopback-only tests).
    pub bind_addrs: Vec<SocketAddr>,
    /// Optional caller-supplied secret key; generated fresh when `None`.
    pub secret_key: Option<IrohSecretKey>,
    /// Policy gating RFC 9221 video datagrams when no direct UDP path is selected.
    pub media_relay_policy: MediaRelayPolicy,
    /// Policy gating `-10` bulk clipboard streams.
    pub clipboard_relay_policy: ClipboardRelayPolicy,
    /// Opt-in UPnP/PCP/NAT-PMP portmapper probing (default: `false`).
    pub enable_portmapper: bool,
    /// Debounce window for mobile network callbacks (default: `75 ms`).
    pub mobile_debounce_ms: u64,
    /// Optional relay admission token (redacted in `Debug`).
    pub relay_auth_token: Option<IrohRelayAuthToken>,
}

impl IrohEndpointConfig {
    /// Create a default sovereign configuration for `role` with relays disabled,
    /// portmapper disabled, `DirectOnlyPause` media gating, and `HardNoRelay` clipboard gating.
    #[must_use]
    pub fn new(role: SessionRole) -> Self {
        Self {
            role,
            path_kind: PathKind::DirectLan,
            relay_config: IrohRelayConfig::Disabled,
            bind_addrs: Vec::new(),
            secret_key: None,
            media_relay_policy: MediaRelayPolicy::DirectOnlyPause,
            clipboard_relay_policy: ClipboardRelayPolicy::HardNoRelay,
            enable_portmapper: false,
            mobile_debounce_ms: DEFAULT_MOBILE_REBIND_DEBOUNCE_MS,
            relay_auth_token: None,
        }
    }

    /// Attach a relay admission token (sent only when a custom relay is configured).
    #[must_use]
    pub fn with_relay_auth_token(mut self, token: Option<IrohRelayAuthToken>) -> Self {
        self.relay_auth_token = token;
        self
    }

    #[must_use]
    pub fn with_path_kind(mut self, path_kind: PathKind) -> Self {
        self.path_kind = path_kind;
        self
    }

    #[must_use]
    pub fn with_relay_config(mut self, relay_config: IrohRelayConfig) -> Self {
        self.relay_config = relay_config;
        self
    }

    #[must_use]
    pub fn with_bind_addrs(mut self, bind_addrs: Vec<SocketAddr>) -> Self {
        self.bind_addrs = bind_addrs;
        self
    }

    #[must_use]
    pub fn with_secret_key(mut self, secret_key: IrohSecretKey) -> Self {
        self.secret_key = Some(secret_key);
        self
    }

    #[must_use]
    pub fn with_media_relay_policy(mut self, policy: MediaRelayPolicy) -> Self {
        self.media_relay_policy = policy;
        self
    }

    #[must_use]
    pub fn with_clipboard_relay_policy(mut self, policy: ClipboardRelayPolicy) -> Self {
        self.clipboard_relay_policy = policy;
        self
    }

    #[must_use]
    pub fn with_mobile_debounce_ms(mut self, debounce_ms: u64) -> Self {
        self.mobile_debounce_ms = debounce_ms;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_validator_rejects_public_n0_domains_and_allows_sovereign_urls() {
        for bad in [
            "https://use1-1.relay.iroh.network",
            "https://euw1-1.relay.iroh.network/",
            "https://RELAY.IROH.NETWORK.",
            "https://dns.iroh.link",
            "https://iroh.link",
            "https://staging.n0.computer",
            "http://relay.example.com",
            "ftp://relay.example.com",
            "",
        ] {
            assert!(
                validate_sovereign_relay_url_str(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }

        for good in [
            "https://relay.fairlycertain.internal",
            "https://relay.example.org:8443",
            "http://127.0.0.1:43210",
            "http://[::1]:43210",
            "http://localhost:43210",
        ] {
            assert!(
                validate_sovereign_relay_url_str(good).is_ok(),
                "expected acceptance for {good:?}"
            );
        }
    }

    #[test]
    fn capped_recovery_maps_to_1_5_mbps_30_fps_and_blocklist_is_shared() {
        assert_eq!(
            MediaRelayPolicy::from_relay_fallback(RelayFallbackPolicy::CappedRecovery),
            MediaRelayPolicy::ExplicitLowRateFallback {
                max_bitrate_bps: 1_500_000,
                max_fps: 30,
            }
        );
        // ADR-006 §5 caps come from the shared protocol constants, unclamped by the
        // transport's explicit-fallback range.
        assert_eq!(
            MediaRelayPolicy::from_relay_fallback(RelayFallbackPolicy::CappedRecovery),
            MediaRelayPolicy::ExplicitLowRateFallback {
                max_bitrate_bps: plugged_in_protocol::RELAYED_MAX_BITRATE_BPS,
                max_fps: u8::try_from(plugged_in_protocol::RELAYED_MAX_FPS).expect("30 fps"),
            }
        );
        assert!(
            MediaRelayPolicy::from_relay_fallback(RelayFallbackPolicy::CappedRecovery)
                .is_capped_recovery()
        );
        assert_eq!(
            MediaRelayPolicy::from_relay_fallback(RelayFallbackPolicy::DirectOnlyPause),
            MediaRelayPolicy::DirectOnlyPause
        );
        for host in [
            "foo.iroh.network",
            "n0.computer",
            "x.iroh.link",
            "myiroh.network",
        ] {
            assert_eq!(
                is_forbidden_public_n0_host(host),
                plugged_in_protocol::is_forbidden_public_relay_host(host)
            );
        }
    }

    #[test]
    fn relay_auth_token_is_redacted_and_attached() {
        let token = IrohRelayAuthToken::new("super-secret-relay-token").expect("token");
        assert_eq!(format!("{token:?}"), "<redacted>");
        assert!(IrohRelayAuthToken::new("  ").is_none());
        let cfg = IrohEndpointConfig::new(SessionRole::Input)
            .with_relay_config(IrohRelayConfig::Custom(vec![
                "https://relay.example.org".into(),
            ]))
            .with_relay_auth_token(Some(token.clone()));
        assert!(!format!("{cfg:?}").contains("super-secret"));
        let mode = cfg
            .relay_config
            .to_iroh_relay_mode_with_token(cfg.relay_auth_token.as_ref())
            .expect("mode");
        let iroh::RelayMode::Custom(map) = mode else {
            panic!("custom relay mode expected");
        };
        let url: iroh::RelayUrl = "https://relay.example.org".parse().expect("url");
        let relay = map.get(&url).expect("relay entry");
        assert_eq!(
            relay.auth_token.as_deref(),
            Some("super-secret-relay-token")
        );
    }

    #[test]
    fn ticket_session_endpoints_roundtrip() {
        let vo = IrohSecretKey::generate().endpoint_id();
        let vi = IrohSecretKey::generate().endpoint_id();
        let addr: SocketAddr = "127.0.0.1:40000".parse().expect("addr");
        let ticket = IrohPeerTicket {
            version: IROH_TICKET_VERSION,
            vo_endpoint_id: vo,
            vi_endpoint_id: vi,
            vo_direct_addrs: vec![addr],
            vi_direct_addrs: vec![addr],
            relay_url: Some("https://relay.example.org".into()),
            session_binding_token: "0123456789abcdef0123456789abcdef".into(),
            expires_at_unix_secs: 200,
        };
        let block = ticket.to_session_endpoints(None);
        assert!(block.validate().is_ok());
        let back = IrohPeerTicket::from_session_endpoints(
            &block,
            ticket.session_binding_token.clone(),
            200,
        )
        .expect("rebuild");
        assert_eq!(back.vo_endpoint_id, ticket.vo_endpoint_id);
        assert_eq!(back.vi_endpoint_id, ticket.vi_endpoint_id);
        let mut n0 = block;
        n0.relay_urls = vec!["https://use1-1.relay.iroh.network".into()];
        assert!(IrohPeerTicket::from_session_endpoints(&n0, "0".repeat(32), 200).is_err());
    }

    #[test]
    fn explicit_low_rate_fallback_clamps_to_spec_bounds() {
        assert_eq!(
            MediaRelayPolicy::explicit_low_rate_fallback(100_000, 0),
            MediaRelayPolicy::ExplicitLowRateFallback {
                max_bitrate_bps: 1_000_000,
                max_fps: 1,
            }
        );
        assert_eq!(
            MediaRelayPolicy::explicit_low_rate_fallback(10_000_000, 120),
            MediaRelayPolicy::ExplicitLowRateFallback {
                max_bitrate_bps: 2_000_000,
                max_fps: 30,
            }
        );
    }

    #[test]
    fn ticket_validation_rejects_merged_vo_vi_and_expiry() {
        let vo = IrohSecretKey::generate().endpoint_id();
        let vi = IrohSecretKey::generate().endpoint_id();
        let addr: SocketAddr = "127.0.0.1:40000".parse().expect("addr");
        let valid = IrohPeerTicket {
            version: IROH_TICKET_VERSION,
            vo_endpoint_id: vo,
            vi_endpoint_id: vi,
            vo_direct_addrs: vec![addr],
            vi_direct_addrs: vec![addr],
            relay_url: None,
            session_binding_token: "0123456789abcdef0123456789abcdef".into(),
            expires_at_unix_secs: 200,
        };
        assert!(valid.validate(100).is_ok());
        assert!(valid.validate(200).is_err());

        let merged = IrohPeerTicket {
            vi_endpoint_id: vo,
            ..valid.clone()
        };
        assert!(merged.validate(100).is_err());

        let n0_relay = IrohPeerTicket {
            relay_url: Some("https://use1-1.relay.iroh.network".into()),
            ..valid
        };
        assert!(n0_relay.validate(100).is_err());
    }
}
