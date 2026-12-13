//! 3-tier WAN carrier classification, sovereign relay descriptors, relayed-path fallback
//! policy, per-source host readiness, and stress-directive wire types (Wave 6, `G3` + `G4`).
//!
//! [`CarrierTier`] is a *companion* to the canonical 6-state [`crate::NetworkPath`]: the
//! canonical path keeps its exact six variants for `results.jsonl` and ratchets, while
//! `CarrierTier` additionally distinguishes sovereign `iroh` direct UDP from `iroh-relay`
//! HTTPS/TCP relaying.
//!
//! Zero OS or transport runtime dependencies (`#![forbid(unsafe_code)]` at crate root).

use serde::{Deserialize, Serialize};

use crate::seat::NetworkPath;

/// `CappedRecovery` video bitrate ceiling while the media leg is relayed over HTTPS/TCP.
pub const RELAYED_MAX_BITRATE_BPS: u32 = 1_500_000;

/// `CappedRecovery` frame pacing ceiling while the media leg is relayed over HTTPS/TCP.
pub const RELAYED_MAX_FPS: u32 = 30;

/// HUD pill label shown while the media leg is relayed and clamped.
pub const RELAYED_LOW_BANDWIDTH_LABEL: &str = "Relayed · Low-Bandwidth";

/// ADR-006 §5 exit hysteresis: a direct tier must hold **continuously** for this many seconds
/// before an active `CappedRecovery` clamp lifts. Entering the clamp is immediate.
pub const RELAY_LIFT_STABILITY_SECS: u64 = 5;

/// [`RELAY_LIFT_STABILITY_SECS`] in milliseconds.
pub const RELAY_LIFT_STABILITY_MS: u64 = RELAY_LIFT_STABILITY_SECS * 1_000;

/// [`RELAY_LIFT_STABILITY_SECS`] in microseconds (monotonic governor clock unit).
pub const RELAY_LIFT_STABILITY_US: u64 = RELAY_LIFT_STABILITY_MS * 1_000;

/// [`RELAY_LIFT_STABILITY_SECS`] as a [`std::time::Duration`].
#[must_use]
pub const fn relay_lift_stability() -> std::time::Duration {
    std::time::Duration::from_secs(RELAY_LIFT_STABILITY_SECS)
}

/// Forbidden public Number 0 / `iroh` infrastructure domain suffixes (shared sovereignty
/// blocklist for `plugged-in-protocol` and `plugged-in-transport-iroh`).
pub const FORBIDDEN_PUBLIC_RELAY_DOMAINS: &[&str] = &[
    "relay.iroh.network",
    "iroh.network",
    "iroh.link",
    "n0.computer",
];

/// Returns `true` if `host` is (a subdomain of) forbidden public `iroh` / N0 infrastructure.
///
/// Case-insensitive and tolerant of a trailing root dot (`RELAY.IROH.NETWORK.`).
#[must_use]
pub fn is_forbidden_public_relay_host(host: &str) -> bool {
    let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
    FORBIDDEN_PUBLIC_RELAY_DOMAINS.iter().any(|suffix| {
        normalized == *suffix
            || (normalized.len() > suffix.len()
                && normalized.ends_with(suffix)
                && normalized.as_bytes()[normalized.len() - suffix.len() - 1] == b'.')
    })
}

/// Reason a relay URL failed sovereignty validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayUrlError {
    Empty,
    MissingScheme,
    UnsupportedScheme(String),
    InsecureNonLoopbackHttp,
    MissingHost,
    EmbeddedCredentials,
    ForbiddenPublicRelay(String),
}

impl std::fmt::Display for RelayUrlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => f.write_str("relay URL must not be empty"),
            Self::MissingScheme => f.write_str("relay URL is missing a scheme"),
            Self::UnsupportedScheme(s) => write!(f, "unsupported relay URL scheme '{s}'"),
            Self::InsecureNonLoopbackHttp => {
                f.write_str("http:// relay URLs are only permitted for loopback hosts")
            }
            Self::MissingHost => f.write_str("relay URL is missing a host"),
            Self::EmbeddedCredentials => f.write_str("relay URL must not embed credentials"),
            Self::ForbiddenPublicRelay(h) => write!(
                f,
                "forbidden public N0 relay domain '{h}': sovereign operator relay required"
            ),
        }
    }
}

impl std::error::Error for RelayUrlError {}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h.eq_ignore_ascii_case("localhost")
        || h.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Dependency-free sovereignty check for a relay URL: `https://` (or loopback `http://`),
/// no embedded credentials, and never public `*.iroh.network` / `*.iroh.link` /
/// `*.n0.computer` infrastructure. Returns the lowercase host on success.
pub fn validate_sovereign_relay_url(raw: &str) -> Result<String, RelayUrlError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RelayUrlError::Empty);
    }
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or(RelayUrlError::MissingScheme)?;
    let scheme = scheme.to_ascii_lowercase();
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        return Err(RelayUrlError::EmbeddedCredentials);
    }
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        // IPv6 literal `[::1]:port`.
        let end = stripped.find(']').ok_or(RelayUrlError::MissingHost)?;
        format!("[{}]", &stripped[..end])
    } else {
        authority
            .rsplit_once(':')
            .map_or(authority, |(h, _port)| h)
            .to_owned()
    };
    if host.is_empty() || host == "[]" {
        return Err(RelayUrlError::MissingHost);
    }
    match scheme.as_str() {
        "https" => {}
        "http" if is_loopback_host(&host) => {}
        "http" => return Err(RelayUrlError::InsecureNonLoopbackHttp),
        other => return Err(RelayUrlError::UnsupportedScheme(other.to_owned())),
    }
    if is_forbidden_public_relay_host(&host) {
        return Err(RelayUrlError::ForbiddenPublicRelay(host));
    }
    Ok(host.to_ascii_lowercase())
}

/// Pluggable sovereign relay descriptor carried on Seat v2 offers / answers / grants.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RelayDescriptor {
    /// Operator-hosted `iroh-relay` URLs (validated fail-closed against public N0 domains).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub urls: Vec<String>,
    /// Optional opaque relay admission token (never logged).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission_token: Option<String>,
    /// Optional human-readable relay region code (e.g. `"fra"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
}

impl std::fmt::Debug for RelayDescriptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayDescriptor")
            .field("urls", &self.urls)
            .field(
                "admission_token",
                &self.admission_token.as_ref().map(|_| "<redacted>"),
            )
            .field("region", &self.region)
            .finish()
    }
}

impl RelayDescriptor {
    /// Validate every URL fail-closed (any forbidden URL rejects the whole descriptor).
    pub fn validate(&self) -> Result<(), RelayUrlError> {
        for url in &self.urls {
            validate_sovereign_relay_url(url)?;
        }
        Ok(())
    }
}

/// Seat v2 `iroh` grant block: the peer's separate `VO` (`plugged-in-vo/2`) and `VI`
/// (`plugged-in-vi/2`) Ed25519 endpoint ids plus sovereign relay hints.
///
/// The JSON wire shape is exactly `{ vo_endpoint_id, vi_endpoint_id, relay_urls,
/// admission_token }`, matching `swd`'s `IrohMediaEndpointsWire`
/// (`#[serde(deny_unknown_fields)]`). Local socket addresses NEVER reach Seat v2 signaling
/// JSON (Wave 6 sovereignty guardrail): `vo_direct_addrs` / `vi_direct_addrs` are
/// `#[serde(skip)]` in-process hole-punch seeds only (loopback tests, same-process rigs).
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct IrohSessionEndpoints {
    /// 64 lowercase hex Ed25519 public key of the `VO` endpoint.
    pub vo_endpoint_id: String,
    /// 64 lowercase hex Ed25519 public key of the `VI` endpoint (must differ from `VO`).
    pub vi_endpoint_id: String,
    /// In-process-only direct UDP seeds of the `VO` endpoint (never serialized).
    #[serde(skip)]
    pub vo_direct_addrs: Vec<std::net::SocketAddr>,
    /// In-process-only direct UDP seeds of the `VI` endpoint (never serialized).
    #[serde(skip)]
    pub vi_direct_addrs: Vec<std::net::SocketAddr>,
    /// Sovereign `iroh-relay` URLs reachable by both peers. May be empty on a viewer offer
    /// block (the host supplies its relay URLs in the answer).
    #[serde(default)]
    pub relay_urls: Vec<String>,
    /// Optional opaque relay admission token (never logged; `Debug` redacts it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission_token: Option<String>,
}

impl std::fmt::Debug for IrohSessionEndpoints {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrohSessionEndpoints")
            .field("vo_endpoint_id", &self.vo_endpoint_id)
            .field("vi_endpoint_id", &self.vi_endpoint_id)
            .field("vo_direct_addrs", &self.vo_direct_addrs.len())
            .field("vi_direct_addrs", &self.vi_direct_addrs.len())
            .field("relay_urls", &self.relay_urls)
            .field(
                "admission_token",
                &self.admission_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Validation failure for an [`IrohSessionEndpoints`] grant block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IrohEndpointsError {
    InvalidEndpointId,
    MergedVoVi,
    NoRoute,
    Relay(RelayUrlError),
}

impl std::fmt::Display for IrohEndpointsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidEndpointId => f.write_str("iroh endpoint id must be 64 lowercase hex"),
            Self::MergedVoVi => f.write_str("iroh VO and VI endpoint ids must differ"),
            Self::NoRoute => f.write_str("iroh grant has neither direct addrs nor relay URLs"),
            Self::Relay(e) => write!(f, "iroh relay: {e}"),
        }
    }
}

impl std::error::Error for IrohEndpointsError {}

impl IrohSessionEndpoints {
    /// Validate ids, the `VO`/`VI` split, and relay sovereignty (fail-closed).
    ///
    /// Empty `relay_urls` is accepted (a viewer offer block names only its endpoint ids;
    /// the host supplies relay URLs in the answer). Use [`Self::validate_dialable`] before
    /// actually dialing.
    pub fn validate(&self) -> Result<(), IrohEndpointsError> {
        if !crate::identity::is_valid_sha256_hex(&self.vo_endpoint_id)
            || !crate::identity::is_valid_sha256_hex(&self.vi_endpoint_id)
        {
            return Err(IrohEndpointsError::InvalidEndpointId);
        }
        if self.vo_endpoint_id == self.vi_endpoint_id {
            return Err(IrohEndpointsError::MergedVoVi);
        }
        for url in &self.relay_urls {
            validate_sovereign_relay_url(url).map_err(IrohEndpointsError::Relay)?;
        }
        Ok(())
    }

    /// [`Self::validate`] plus routability: at least one sovereign relay URL, or (in-process
    /// only) direct seeds for BOTH legs.
    pub fn validate_dialable(&self) -> Result<(), IrohEndpointsError> {
        self.validate()?;
        let has_relay = !self.relay_urls.is_empty();
        if !has_relay && (self.vo_direct_addrs.is_empty() || self.vi_direct_addrs.is_empty()) {
            return Err(IrohEndpointsError::NoRoute);
        }
        Ok(())
    }

    /// Fill empty `relay_urls` / `admission_token` from a host [`RelayDescriptor`].
    #[must_use]
    pub fn with_relay_fallback(mut self, relay: Option<&RelayDescriptor>) -> Self {
        if let Some(relay) = relay {
            if self.relay_urls.is_empty() {
                self.relay_urls.clone_from(&relay.urls);
            }
            if self.admission_token.is_none() {
                self.admission_token.clone_from(&relay.admission_token);
            }
        }
        self
    }
}

/// Companion carrier classification exposing sovereign `iroh` direct vs relayed state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CarrierTier {
    /// Tier 1: `quinn` over a direct LAN path.
    DirectLan,
    /// Tier 2: `quinn` over a direct Tailscale WireGuard tunnel.
    TailscaleDirect,
    /// Tier 2 (relayed): Tailscale peer relay or DERP.
    TailscaleRelay,
    /// Tier 3: sovereign `iroh` over a hole-punched direct UDP path.
    IrohDirect,
    /// Tier 3B: sovereign `iroh-relay` over HTTPS/TCP (UDP blocked).
    IrohRelay {
        /// `true` while the `CappedRecovery` clamp (`<= 1.5 Mbps`, `<= 30 fps`) is active.
        #[serde(default)]
        capped_recovery: bool,
    },
    Idle,
    #[default]
    Unavailable,
}

impl CarrierTier {
    /// Stable snake_case slug (`carrier_tier_slug` in telemetry and HUDs).
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::DirectLan => "direct_lan",
            Self::TailscaleDirect => "tailscale_direct",
            Self::TailscaleRelay => "tailscale_relay",
            Self::IrohDirect => "iroh_direct",
            Self::IrohRelay { .. } => "iroh_relay",
            Self::Idle => "idle",
            Self::Unavailable => "unavailable",
        }
    }

    /// Parse a [`Self::slug`] (`iroh_relay` parses with `capped_recovery = false`).
    #[must_use]
    pub fn from_slug(slug: &str) -> Option<Self> {
        Some(match slug {
            "direct_lan" => Self::DirectLan,
            "tailscale_direct" => Self::TailscaleDirect,
            "tailscale_relay" => Self::TailscaleRelay,
            "iroh_direct" => Self::IrohDirect,
            "iroh_relay" => Self::IrohRelay {
                capped_recovery: false,
            },
            "idle" => Self::Idle,
            "unavailable" => Self::Unavailable,
            _ => return None,
        })
    }

    /// Compact FFI code (`0..=6`, `IrohRelay` capped adds bit `0x80`).
    #[must_use]
    pub const fn to_code(self) -> u8 {
        match self {
            Self::DirectLan => 0,
            Self::TailscaleDirect => 1,
            Self::TailscaleRelay => 2,
            Self::IrohDirect => 3,
            Self::IrohRelay { capped_recovery } => {
                if capped_recovery {
                    4 | 0x80
                } else {
                    4
                }
            }
            Self::Idle => 5,
            Self::Unavailable => 6,
        }
    }

    /// Inverse of [`Self::to_code`].
    #[must_use]
    pub const fn from_code(code: u8) -> Self {
        match code & 0x7F {
            0 => Self::DirectLan,
            1 => Self::TailscaleDirect,
            2 => Self::TailscaleRelay,
            3 => Self::IrohDirect,
            4 => Self::IrohRelay {
                capped_recovery: code & 0x80 != 0,
            },
            5 => Self::Idle,
            _ => Self::Unavailable,
        }
    }

    /// Project a canonical `quinn` [`NetworkPath`] onto a carrier tier.
    #[must_use]
    pub const fn from_network_path(path: &NetworkPath) -> Self {
        match path {
            NetworkPath::DirectLan => Self::DirectLan,
            NetworkPath::TailscaleDirect => Self::TailscaleDirect,
            NetworkPath::TailscalePeerRelay | NetworkPath::TailscaleDerp { .. } => {
                Self::TailscaleRelay
            }
            NetworkPath::Idle => Self::Idle,
            NetworkPath::Unavailable => Self::Unavailable,
        }
    }

    /// `true` for sovereign `iroh` tiers.
    #[must_use]
    pub const fn is_iroh(self) -> bool {
        matches!(self, Self::IrohDirect | Self::IrohRelay { .. })
    }

    /// `true` when traffic traverses any relay.
    #[must_use]
    pub const fn is_relayed(self) -> bool {
        matches!(self, Self::TailscaleRelay | Self::IrohRelay { .. })
    }

    /// `true` on direct (non-relayed) data paths that lift every relay clamp.
    #[must_use]
    pub const fn is_direct(self) -> bool {
        matches!(
            self,
            Self::DirectLan | Self::TailscaleDirect | Self::IrohDirect
        )
    }

    /// `true` only for [`Self::IrohRelay`] with `capped_recovery` set. Tailscale relayed tiers
    /// cannot carry the flag on the wire (frozen code/serde shape); read the session
    /// governor's `is_relayed_low_bandwidth` for the tier-independent clamp state.
    #[must_use]
    pub const fn is_capped_recovery(self) -> bool {
        matches!(
            self,
            Self::IrohRelay {
                capped_recovery: true
            }
        )
    }

    /// Return `self` with `capped_recovery` set (no-op for non-`IrohRelay` tiers).
    #[must_use]
    pub const fn with_capped_recovery(self, capped: bool) -> Self {
        match self {
            Self::IrohRelay { .. } => Self::IrohRelay {
                capped_recovery: capped,
            },
            other => other,
        }
    }

    /// HUD label.
    #[must_use]
    pub const fn display_label(self) -> &'static str {
        match self {
            Self::DirectLan => "Direct LAN",
            Self::TailscaleDirect => "Tailscale Direct",
            Self::TailscaleRelay => "Tailscale Relay",
            Self::IrohDirect => "Iroh Direct",
            Self::IrohRelay {
                capped_recovery: true,
            } => RELAYED_LOW_BANDWIDTH_LABEL,
            Self::IrohRelay { .. } => "Iroh Relay",
            Self::Idle => "Idle",
            Self::Unavailable => "Unavailable",
        }
    }
}

/// Returns `true` when the active media leg is relayed over HTTPS/TCP: sovereign
/// `iroh-relay` ([`CarrierTier::IrohRelay`]) or Tailscale DERP ([`NetworkPath::TailscaleDerp`]).
///
/// Literal transport classification for telemetry and wire semantics. It deliberately
/// excludes [`NetworkPath::TailscalePeerRelay`] (UDP, not HTTPS/TCP). Policy code (clamp,
/// clipboard, HUD pill) must use [`is_capped_recovery_relayed`] instead.
#[must_use]
pub const fn is_https_relayed(tier: CarrierTier, path: &NetworkPath) -> bool {
    matches!(tier, CarrierTier::IrohRelay { .. })
        || matches!(path, NetworkPath::TailscaleDerp { .. })
}

/// ADR-006 §5 `CappedRecovery` trigger: `true` whenever media traverses **any** relay, i.e.
/// [`CarrierTier::IrohRelay`], [`NetworkPath::TailscaleDerp`], or
/// [`NetworkPath::TailscalePeerRelay`]. A superset of [`is_https_relayed`]. It also fails
/// closed on [`CarrierTier::TailscaleRelay`], which only ever names a peer relay or DERP.
///
/// Drives the `<= 1.5 Mbps` / `<= 30 fps` clamp, `HardNoRelay` clipboard suppression in
/// both directions, and the `Relayed · Low-Bandwidth` HUD pill.
#[must_use]
pub const fn is_capped_recovery_relayed(tier: CarrierTier, path: &NetworkPath) -> bool {
    is_https_relayed(tier, path)
        || matches!(tier, CarrierTier::TailscaleRelay)
        || matches!(path, NetworkPath::TailscalePeerRelay)
}

/// ADR-006 §5 exit predicate: `true` only when both enums agree the media leg is direct,
/// so the observation may advance the [`RELAY_LIFT_STABILITY_SECS`] stability timer.
///
/// Tier must be [`CarrierTier::DirectLan`], [`CarrierTier::TailscaleDirect`], or
/// [`CarrierTier::IrohDirect`], and the path must be [`NetworkPath::DirectLan`] or
/// [`NetworkPath::TailscaleDirect`]. `Idle`, `Unavailable`, and every relayed tier or path
/// return `false` and reset the timer.
#[must_use]
pub const fn is_direct_for_relay_lift(tier: CarrierTier, path: &NetworkPath) -> bool {
    tier.is_direct()
        && matches!(path, NetworkPath::DirectLan | NetworkPath::TailscaleDirect)
        && !is_capped_recovery_relayed(tier, path)
}

/// Locked Decision 3: behaviour of the media leg while relayed over HTTPS/TCP (`Tier 3B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayFallbackPolicy {
    /// Default: keep streaming, clamped to `<= 1.5 Mbps` and `<= 30 fps`, with static-screen
    /// idle skip, full-rate `VO` input/`PICR` cursor, and `HardNoRelay` clipboard.
    #[default]
    CappedRecovery,
    /// Pause video datagrams entirely until a direct path returns.
    DirectOnlyPause,
}

impl RelayFallbackPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CappedRecovery => "capped_recovery",
            Self::DirectOnlyPause => "direct_only_pause",
        }
    }
}

/// Requested host capture source (`source_mode` on the wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceMode {
    /// Capture the existing physical display.
    #[default]
    Display,
    /// Create a headless virtual display (`CGVirtualDisplay` / portal `VIRTUAL`).
    Virtual,
    /// Deterministic synthetic test card.
    Synthetic,
    /// Unattended host resolution: `Display` when awake & unlocked, else `Virtual`.
    Auto,
}

impl SourceMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Display => "display",
            Self::Virtual => "virtual",
            Self::Synthetic => "synthetic",
            Self::Auto => "auto",
        }
    }

    /// Parse a wire `source_mode` string (case-insensitive, trimmed).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "display" | "monitor" => Some(Self::Display),
            "virtual" => Some(Self::Virtual),
            "synthetic" => Some(Self::Synthetic),
            "auto" => Some(Self::Auto),
            _ => None,
        }
    }
}

/// Per-source readiness truth for an unattended host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceReadiness {
    Ready,
    NeedsConsent,
    DisplayAsleep,
    Locked,
    NoGuiSession,
    #[default]
    Unsupported,
}

impl SourceReadiness {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::NeedsConsent => "needs_consent",
            Self::DisplayAsleep => "display_asleep",
            Self::Locked => "locked",
            Self::NoGuiSession => "no_gui_session",
            Self::Unsupported => "unsupported",
        }
    }

    #[must_use]
    pub const fn is_ready(self) -> bool {
        matches!(self, Self::Ready)
    }
}

/// Readiness of one capture source (`display` or `virtual`) on a seat.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct SeatSourceStatus {
    pub mode: SourceMode,
    pub readiness: SourceReadiness,
    /// `true` when an unattended restore token (Linux portal) is persisted for this source.
    #[serde(default)]
    pub token_persisted: bool,
}

/// Outcome of resolving a requested [`SourceMode`] against live per-source readiness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceResolution {
    /// Capture this concrete source (`Display`, `Virtual`, or `Synthetic`).
    Use(SourceMode),
    /// Fail fast with this readiness instead of hanging on an invisible consent dialog.
    Refuse(SourceReadiness),
}

/// Resolve `requested` against per-source readiness.
///
/// - `Display` / `Virtual` / `Synthetic` pass through unchanged when ready (or when the
///   source is interactive-armable, i.e. `interactive_session_armed`).
/// - `Auto` picks `Display` when the physical display is ready, else `Virtual` when ready,
///   else `Display`/`Virtual` with a persisted token, else fails fast (`NeedsConsent` or the
///   physical display's blocking readiness).
#[must_use]
pub fn resolve_source_mode(
    requested: SourceMode,
    sources: &[SeatSourceStatus],
    interactive_session_armed: bool,
) -> SourceResolution {
    let status_of = |mode: SourceMode| sources.iter().find(|s| s.mode == mode).copied();
    let usable = |s: Option<SeatSourceStatus>| {
        s.is_some_and(|s| {
            s.readiness.is_ready()
                || (s.token_persisted && s.readiness != SourceReadiness::Unsupported)
        })
    };
    match requested {
        SourceMode::Synthetic => SourceResolution::Use(SourceMode::Synthetic),
        SourceMode::Display | SourceMode::Virtual => {
            let status = status_of(requested);
            if usable(status) || interactive_session_armed {
                SourceResolution::Use(requested)
            } else {
                SourceResolution::Refuse(
                    status.map_or(SourceReadiness::Unsupported, |s| s.readiness),
                )
            }
        }
        SourceMode::Auto => {
            let display = status_of(SourceMode::Display);
            let virt = status_of(SourceMode::Virtual);
            if display.is_some_and(|s| s.readiness.is_ready()) {
                return SourceResolution::Use(SourceMode::Display);
            }
            if virt.is_some_and(|s| s.readiness.is_ready()) {
                return SourceResolution::Use(SourceMode::Virtual);
            }
            if usable(virt) {
                return SourceResolution::Use(SourceMode::Virtual);
            }
            if usable(display) {
                return SourceResolution::Use(SourceMode::Display);
            }
            if interactive_session_armed {
                return SourceResolution::Use(SourceMode::Display);
            }
            let blocking = display
                .map(|s| s.readiness)
                .filter(|r| *r != SourceReadiness::Unsupported)
                .or_else(|| virt.map(|s| s.readiness))
                .unwrap_or(SourceReadiness::NeedsConsent);
            SourceResolution::Refuse(blocking)
        }
    }
}

/// Built-in stress presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StressPreset {
    /// Force-mask `DirectLan -> Tailscale -> IrohDirect -> IrohRelay` path roaming.
    PathRoam,
    /// Steady 2.0 % drop + 20 ms burst jitter.
    #[serde(rename = "netem_loss_2pct")]
    NetemLoss2Pct,
    /// Bitrate ceiling `1.5 -> 50 Mbps`, `30 <-> 60 <-> 120 Hz`, keyframe storm.
    AbrKeyframeSweep,
}

impl StressPreset {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PathRoam => "path_roam",
            Self::NetemLoss2Pct => "netem_loss_2pct",
            Self::AbrKeyframeSweep => "abr_keyframe_sweep",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "path_roam" => Some(Self::PathRoam),
            "netem_loss_2pct" => Some(Self::NetemLoss2Pct),
            "abr_keyframe_sweep" => Some(Self::AbrKeyframeSweep),
            _ => None,
        }
    }
}

/// Authorized stress control directive (`STRS` tagged `VO` datagram), gated host-side by
/// the `diagnostics_stress` / owner permission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StressDirective {
    Start {
        preset: StressPreset,
    },
    /// Step the encoder bitrate ceiling / frame rate / keyframe storm explicitly.
    EncoderSweep {
        max_bitrate_kbps: u32,
        fps: u16,
        force_keyframe: bool,
    },
    Stop,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carrier_tier_slugs_codes_and_json_roundtrip() {
        let all = [
            CarrierTier::DirectLan,
            CarrierTier::TailscaleDirect,
            CarrierTier::TailscaleRelay,
            CarrierTier::IrohDirect,
            CarrierTier::IrohRelay {
                capped_recovery: false,
            },
            CarrierTier::IrohRelay {
                capped_recovery: true,
            },
            CarrierTier::Idle,
            CarrierTier::Unavailable,
        ];
        for tier in all {
            assert_eq!(CarrierTier::from_code(tier.to_code()), tier);
            let raw = serde_json::to_string(&tier).expect("ser");
            let back: CarrierTier = serde_json::from_str(&raw).expect("de");
            assert_eq!(back, tier);
            let v: serde_json::Value = serde_json::from_str(&raw).expect("json");
            assert_eq!(v["kind"], tier.slug());
            assert_eq!(
                CarrierTier::from_slug(tier.slug()).map(|t| t.with_capped_recovery(false)),
                Some(tier.with_capped_recovery(false))
            );
        }
        assert_eq!(
            CarrierTier::IrohRelay {
                capped_recovery: true
            }
            .display_label(),
            "Relayed · Low-Bandwidth"
        );
        assert!(CarrierTier::IrohDirect.is_direct());
        assert!(
            !CarrierTier::IrohRelay {
                capped_recovery: true
            }
            .is_direct()
        );
    }

    #[test]
    fn canonical_network_path_maps_without_new_variants() {
        assert_eq!(
            CarrierTier::from_network_path(&NetworkPath::TailscaleDerp {
                region: "fra".into()
            }),
            CarrierTier::TailscaleRelay
        );
        assert!(is_https_relayed(
            CarrierTier::TailscaleRelay,
            &NetworkPath::TailscaleDerp {
                region: String::new()
            }
        ));
        assert!(!is_https_relayed(
            CarrierTier::TailscaleRelay,
            &NetworkPath::TailscalePeerRelay
        ));
        assert!(is_https_relayed(
            CarrierTier::IrohRelay {
                capped_recovery: false
            },
            &NetworkPath::Idle
        ));
    }

    #[test]
    fn adr006_capped_recovery_predicate_is_a_superset_of_literal_https_relay() {
        let derp = NetworkPath::TailscaleDerp {
            region: "fra".into(),
        };
        let relay = CarrierTier::IrohRelay {
            capped_recovery: false,
        };
        // Trap 7: the literal helper keeps excluding UDP peer relay.
        assert!(!is_https_relayed(
            CarrierTier::TailscaleRelay,
            &NetworkPath::TailscalePeerRelay
        ));
        // ADR-006 §5: every relay triggers capped recovery.
        for (tier, path) in [
            (relay, NetworkPath::Idle),
            (relay, derp.clone()),
            (CarrierTier::TailscaleRelay, derp.clone()),
            (CarrierTier::TailscaleRelay, NetworkPath::TailscalePeerRelay),
            // Fail closed: a relayed Tailscale tier never counts as direct.
            (CarrierTier::TailscaleRelay, NetworkPath::Idle),
            // ADR-006 §4: peer relay may report a direct tailnet tier.
            (
                CarrierTier::TailscaleDirect,
                NetworkPath::TailscalePeerRelay,
            ),
        ] {
            assert!(is_capped_recovery_relayed(tier, &path), "{tier:?}/{path:?}");
            assert!(!is_direct_for_relay_lift(tier, &path), "{tier:?}/{path:?}");
        }
        for (tier, path) in [
            (CarrierTier::DirectLan, NetworkPath::DirectLan),
            (CarrierTier::TailscaleDirect, NetworkPath::TailscaleDirect),
            (CarrierTier::IrohDirect, NetworkPath::DirectLan),
            (CarrierTier::IrohDirect, NetworkPath::TailscaleDirect),
        ] {
            assert!(!is_capped_recovery_relayed(tier, &path));
            assert!(is_direct_for_relay_lift(tier, &path), "{tier:?}/{path:?}");
        }
        // Idle / Unavailable are neither relayed nor direct: they never advance the timer.
        for (tier, path) in [
            (CarrierTier::Idle, NetworkPath::Idle),
            (CarrierTier::Unavailable, NetworkPath::Unavailable),
            (CarrierTier::IrohDirect, NetworkPath::Idle),
            (CarrierTier::IrohDirect, NetworkPath::Unavailable),
            (CarrierTier::Unavailable, NetworkPath::DirectLan),
        ] {
            assert!(!is_capped_recovery_relayed(tier, &path));
            assert!(!is_direct_for_relay_lift(tier, &path), "{tier:?}/{path:?}");
        }
        assert_eq!(RELAY_LIFT_STABILITY_MS, 5_000);
        assert_eq!(RELAY_LIFT_STABILITY_US, 5_000_000);
        assert_eq!(relay_lift_stability(), std::time::Duration::from_secs(5));
        assert!(relay.with_capped_recovery(true).is_capped_recovery());
        assert!(!relay.is_capped_recovery());
        assert!(!CarrierTier::TailscaleRelay.is_capped_recovery());
    }

    #[test]
    fn sovereignty_blocklist_rejects_public_n0_fail_closed() {
        for bad in [
            "https://use1-1.relay.iroh.network",
            "https://RELAY.IROH.NETWORK.",
            "https://foo.iroh.network/path",
            "https://iroh.network",
            "https://dns.iroh.link",
            "https://staging.n0.computer:443",
            "http://relay.example.com",
            "ftp://relay.example.com",
            "https://user:pw@relay.example.com",
            "",
            "relay.example.com",
        ] {
            assert!(validate_sovereign_relay_url(bad).is_err(), "{bad:?}");
        }
        for good in [
            "https://relay.fairlycertain.internal",
            "https://relay.example.org:8443/",
            "http://127.0.0.1:43210",
            "http://[::1]:43210",
            "http://localhost:43210",
            "https://notiroh.network.example.com",
            "https://myiroh.network",
        ] {
            assert!(validate_sovereign_relay_url(good).is_ok(), "{good:?}");
        }
        let desc = RelayDescriptor {
            urls: vec![
                "https://relay.example.org".into(),
                "https://euw1-1.relay.iroh.network".into(),
            ],
            admission_token: None,
            region: Some("fra".into()),
        };
        assert!(matches!(
            desc.validate(),
            Err(RelayUrlError::ForbiddenPublicRelay(_))
        ));
    }

    #[test]
    fn iroh_endpoints_validate_split_and_relays() {
        let ok = IrohSessionEndpoints {
            vo_endpoint_id: "a".repeat(64),
            vi_endpoint_id: "b".repeat(64),
            vo_direct_addrs: Vec::new(),
            vi_direct_addrs: Vec::new(),
            relay_urls: vec!["https://relay.example.org".into()],
            admission_token: None,
        };
        assert!(ok.validate().is_ok());
        let merged = IrohSessionEndpoints {
            vi_endpoint_id: "a".repeat(64),
            ..ok.clone()
        };
        assert_eq!(merged.validate(), Err(IrohEndpointsError::MergedVoVi));
        let n0 = IrohSessionEndpoints {
            relay_urls: vec!["https://use1-1.relay.iroh.network".into()],
            ..ok.clone()
        };
        assert!(matches!(n0.validate(), Err(IrohEndpointsError::Relay(_))));
        let no_route = IrohSessionEndpoints {
            relay_urls: Vec::new(),
            ..ok.clone()
        };
        // Viewer offer blocks may omit relays (host supplies them); dialing still needs one.
        assert!(no_route.validate().is_ok());
        assert_eq!(
            no_route.validate_dialable(),
            Err(IrohEndpointsError::NoRoute)
        );
        let filled = no_route.with_relay_fallback(Some(&RelayDescriptor {
            urls: vec!["https://relay.example.org".into()],
            admission_token: Some("s3cret".into()),
            region: None,
        }));
        assert!(filled.validate_dialable().is_ok());
        assert_eq!(filled.admission_token.as_deref(), Some("s3cret"));
        assert!(!format!("{filled:?}").contains("s3cret"));
    }

    #[test]
    fn iroh_endpoints_wire_is_exactly_swd_four_fields() {
        let block = IrohSessionEndpoints {
            vo_endpoint_id: "a".repeat(64),
            vi_endpoint_id: "b".repeat(64),
            vo_direct_addrs: vec!["192.168.1.20:40000".parse().expect("addr")],
            vi_direct_addrs: vec!["10.0.0.7:40001".parse().expect("addr")],
            relay_urls: vec!["https://relay.example.org".into()],
            admission_token: Some("tok".into()),
        };
        let v = serde_json::to_value(&block).expect("json");
        let keys: std::collections::BTreeSet<&str> = v
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        let allowed: std::collections::BTreeSet<&str> = [
            "vo_endpoint_id",
            "vi_endpoint_id",
            "relay_urls",
            "admission_token",
        ]
        .into();
        assert!(keys.is_subset(&allowed), "{keys:?}");
        let text = v.to_string();
        assert!(!text.contains("192.168.1.20") && !text.contains("10.0.0.7"));
        // swd payloads (4 fields, maybe no relays) round-trip.
        let swd: IrohSessionEndpoints = serde_json::from_str(&format!(
            r#"{{"vo_endpoint_id":"{}","vi_endpoint_id":"{}","relay_urls":[]}}"#,
            "c".repeat(64),
            "d".repeat(64)
        ))
        .expect("swd wire");
        assert!(swd.validate().is_ok());
    }

    #[test]
    fn auto_source_mode_resolution() {
        let st = |mode, readiness, token_persisted| SeatSourceStatus {
            mode,
            readiness,
            token_persisted,
        };
        // Awake & unlocked display wins.
        let awake = [
            st(SourceMode::Display, SourceReadiness::Ready, false),
            st(SourceMode::Virtual, SourceReadiness::Ready, false),
        ];
        assert_eq!(
            resolve_source_mode(SourceMode::Auto, &awake, false),
            SourceResolution::Use(SourceMode::Display)
        );
        // Asleep / lid-closed display falls back to virtual.
        let asleep = [
            st(SourceMode::Display, SourceReadiness::DisplayAsleep, false),
            st(SourceMode::Virtual, SourceReadiness::Ready, false),
        ];
        assert_eq!(
            resolve_source_mode(SourceMode::Auto, &asleep, false),
            SourceResolution::Use(SourceMode::Virtual)
        );
        // Linux: only a persisted virtual token -> virtual.
        let linux_virtual_token = [
            st(SourceMode::Display, SourceReadiness::NeedsConsent, false),
            st(SourceMode::Virtual, SourceReadiness::NeedsConsent, true),
        ];
        assert_eq!(
            resolve_source_mode(SourceMode::Auto, &linux_virtual_token, false),
            SourceResolution::Use(SourceMode::Virtual)
        );
        // Linux: only a persisted display token -> display.
        let linux_display_token = [
            st(SourceMode::Display, SourceReadiness::NeedsConsent, true),
            st(SourceMode::Virtual, SourceReadiness::NeedsConsent, false),
        ];
        assert_eq!(
            resolve_source_mode(SourceMode::Auto, &linux_display_token, false),
            SourceResolution::Use(SourceMode::Display)
        );
        // No token, nobody seated -> fail fast with needs_consent.
        let unarmed = [
            st(SourceMode::Display, SourceReadiness::NeedsConsent, false),
            st(SourceMode::Virtual, SourceReadiness::NeedsConsent, false),
        ];
        assert_eq!(
            resolve_source_mode(SourceMode::Auto, &unarmed, false),
            SourceResolution::Refuse(SourceReadiness::NeedsConsent)
        );
        assert_eq!(
            resolve_source_mode(SourceMode::Virtual, &unarmed, false),
            SourceResolution::Refuse(SourceReadiness::NeedsConsent)
        );
        // Interactive seated session may arm consent.
        assert_eq!(
            resolve_source_mode(SourceMode::Virtual, &unarmed, true),
            SourceResolution::Use(SourceMode::Virtual)
        );
        assert_eq!(
            resolve_source_mode(SourceMode::Synthetic, &[], false),
            SourceResolution::Use(SourceMode::Synthetic)
        );
        assert_eq!(SourceMode::parse(" AUTO "), Some(SourceMode::Auto));
    }

    #[test]
    fn stress_directive_postcard_roundtrip() {
        let d = StressDirective::EncoderSweep {
            max_bitrate_kbps: 50_000,
            fps: 120,
            force_keyframe: true,
        };
        let bytes = postcard::to_allocvec(&d).expect("enc");
        let back: StressDirective = postcard::from_bytes(&bytes).expect("dec");
        assert_eq!(back, d);
        assert_eq!(
            StressPreset::parse("netem_loss_2pct"),
            Some(StressPreset::NetemLoss2Pct)
        );
        assert_eq!(
            serde_json::to_value(StressPreset::NetemLoss2Pct).expect("ser"),
            "netem_loss_2pct"
        );
    }
}
