//! Carrier-agnostic seat descriptor, offer/answer signaling types, and local Unix socket
//! RPC wire messages shared by `plugged-in-agent`, `plugged-in-seat`, `plugged-in-seat-client`,
//! `Somewhere`, and future mobile/cloud carriers.
//!
//! Zero OS or transport runtime dependencies (`#![forbid(unsafe_code)]`).

use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

use crate::barrier::Edge;
use crate::control::DisplayTopology;
use crate::permissions::{PermissionKind, PermissionReport};
use crate::wan::{CarrierTier, IrohSessionEndpoints, RelayDescriptor, SeatSourceStatus};

/// Wire version for seat signaling (`SeatOffer` / `SeatAnswer` / local `seat.sock`).
///
/// - Screen sharing (`ScreenShareOffer` / `ScreenShareAnswer`) fails closed on `protocol_version != 2` (ADR-004).
/// - KVM (`SeatOffer` / `SeatAnswer`) and `SeatDescriptor` accept `1..=SEAT_PROTOCOL_VERSION` for rolling upgrades.
pub const SEAT_PROTOCOL_VERSION: u32 = 2;

/// Minimum wire version accepted for rolling KVM (`SeatOffer`/`SeatAnswer`) and `SeatDescriptor` interop.
pub const SEAT_KVM_MIN_PROTOCOL_VERSION: u32 = 1;

/// Backwards-compatible video chroma capability flags exchanged in JSON signaling.
///
/// Legacy peers omit these fields (deserializing as `false` / 4:2:0-only `Nv12`), and
/// 4:2:0-only platforms (e.g. Linux/AMD VA-API) keep them `false` so JSON output omits
/// them completely.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VideoChromaCapabilities {
    /// Peer supports 8-bit 4:4:4 HEVC (`'444f'` / `HEVC_Main444_AutoLevel`, e.g. Apple Silicon).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hevc_444_8: bool,
    /// Peer supports 10-bit 4:2:0 HEVC (`P010_10LE` / `'xf20'` / `'x420'`, Main 10 profile).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hevc_p010_10: bool,
}

impl VideoChromaCapabilities {
    /// Capabilities for a 4:2:0 8-bit-only peer (legacy peers or hardware without Main 10 / 4:4:4).
    #[must_use]
    pub const fn nv12_only() -> Self {
        Self {
            hevc_444_8: false,
            hevc_p010_10: false,
        }
    }

    /// Capabilities for an Apple Silicon peer supporting hardware HEVC 4:4:4 8-bit (`'444f'`).
    #[must_use]
    pub const fn apple_hevc_444_8() -> Self {
        Self {
            hevc_444_8: true,
            hevc_p010_10: false,
        }
    }

    /// Capabilities for a peer supporting hardware HEVC Main 10 10-bit 4:2:0 (`P010`).
    #[must_use]
    pub const fn hevc_p010_10() -> Self {
        Self {
            hevc_444_8: false,
            hevc_p010_10: true,
        }
    }

    /// Capabilities for a peer supporting both HEVC 4:4:4 8-bit and Main 10 `P010`.
    #[must_use]
    pub const fn apple_hevc_444_8_and_p010_10() -> Self {
        Self {
            hevc_444_8: true,
            hevc_p010_10: true,
        }
    }

    /// Returns `true` when no optional high-chroma or 10-bit capabilities are set.
    #[must_use]
    pub const fn is_nv12_only(self) -> bool {
        !self.hevc_444_8 && !self.hevc_p010_10
    }
}

/// Negotiated HEVC chroma layout selected from host and viewer capabilities.
///
/// New variants are strictly append-only to preserve wire discriminants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NegotiatedChroma {
    /// 8-bit 4:2:0 (`NV12`) — universal baseline and fallback.
    #[default]
    Nv12,
    /// 8-bit 4:4:4 (`'444f'`) — Apple-to-Apple hardware path.
    P444_8,
    /// 10-bit 4:2:0 (`P010_10LE` / `'xf20'` / `'x420'`) — HEVC Main 10 hardware path.
    P010,
}

/// Select the highest mutually supported chroma/bit-depth format from host and viewer
/// capabilities.
///
/// Preference order:
/// 1. [`NegotiatedChroma::P444_8`] when `prefer_hevc_444_8` is `true` and BOTH peers advertise
///    `hevc_444_8`.
/// 2. [`NegotiatedChroma::P010`] when BOTH peers advertise `hevc_p010_10`.
/// 3. [`NegotiatedChroma::Nv12`] universal fallback (including when either peer is legacy
///    `None` or advertises only one-sided support).
#[must_use]
pub const fn negotiate_video_chroma(
    host: Option<VideoChromaCapabilities>,
    viewer: Option<VideoChromaCapabilities>,
    prefer_hevc_444_8: bool,
) -> NegotiatedChroma {
    if let Some(h) = host
        && let Some(v) = viewer
    {
        if prefer_hevc_444_8 && h.hevc_444_8 && v.hevc_444_8 {
            NegotiatedChroma::P444_8
        } else if h.hevc_p010_10 && v.hevc_p010_10 {
            NegotiatedChroma::P010
        } else {
            NegotiatedChroma::Nv12
        }
    } else {
        NegotiatedChroma::Nv12
    }
}

/// Backwards-compatible `PIFS` file-transfer and lazy virtual-FS capability flags exchanged
/// in JSON signaling.
///
/// Legacy peers omit these fields (deserializing as `None` / unsupported), and peers with
/// no `PIFS` support keep them `false` so JSON output omits them completely.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PifsCapabilities {
    /// Peer supports Rung 1 eager chunked file transfers over `PIFS` v1.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub eager: bool,
    /// Peer supports Rung 2 lazy virtual-filesystem mounts over `PIFS` v1.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub lazy_mount: bool,
}

impl PifsCapabilities {
    /// Capabilities for a peer with no `PIFS` support.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            eager: false,
            lazy_mount: false,
        }
    }

    /// Capabilities for a peer supporting both eager transfers and lazy mounts.
    #[must_use]
    pub const fn eager_and_lazy() -> Self {
        Self {
            eager: true,
            lazy_mount: true,
        }
    }

    /// Returns `true` when no `PIFS` capabilities are enabled.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        !self.eager && !self.lazy_mount
    }
}

/// Intersect host and viewer `PIFS` capabilities.
///
/// Always returns [`PifsCapabilities::none()`] when either peer omits `pifs_capabilities`
/// (legacy N-1 peer).
#[must_use]
pub const fn negotiate_pifs_capabilities(
    host: Option<PifsCapabilities>,
    viewer: Option<PifsCapabilities>,
) -> PifsCapabilities {
    if let Some(h) = host
        && let Some(v) = viewer
    {
        PifsCapabilities {
            eager: h.eager && v.eager,
            lazy_mount: h.lazy_mount && v.lazy_mount,
        }
    } else {
        PifsCapabilities::none()
    }
}

/// Exact ASCII hex length of a 16-byte CSPRNG `session_binding_token`.
pub const SESSION_BINDING_TOKEN_HEX_LEN: usize = 32;

/// Returns `true` when `token` is exactly 32 lowercase ASCII hexadecimal characters (`16 bytes`).
#[must_use]
pub fn is_valid_session_binding_token(token: &str) -> bool {
    token.len() == SESSION_BINDING_TOKEN_HEX_LEN
        && token
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Physical or virtual form factor advertised by a seat provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormFactor {
    #[default]
    Desktop,
    Phone,
    Tablet,
    CloudDesktop,
}

impl FormFactor {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Desktop => "Desktop",
            Self::Phone => "Phone",
            Self::Tablet => "Tablet",
            Self::CloudDesktop => "Cloud Desktop",
        }
    }
}

/// Directional sharing roles supported by a seat provider (roles, not OS switches).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeatRole {
    InputSource,
    InputSink,
    ScreenSource,
    ScreenSink,
    TouchSource,
}

/// Live readiness of a graphical seat for accepting or initiating sharing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeatReadiness {
    Ready,
    NeedsConsent,
    Locked,
    #[default]
    Unavailable,
}

impl SeatReadiness {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ready => "Ready",
            Self::NeedsConsent => "Needs Permission",
            Self::Locked => "Screen Locked",
            Self::Unavailable => "Unavailable",
        }
    }
}

/// Network path classification for a candidate QUIC endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateKind {
    DirectLan,
    Tailscale,
}

/// Canonical 6-state peer transport route classification (`schema_version: 1`, `W0-04`)
/// shared identically across `plugged-in`, `plugged-in-desktop`, `somewhere` (`swd` / CLI `-o json`),
/// `Somewhere.app`, and `benchmarks/results.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NetworkPath {
    /// Active local LAN fast-path selected (IPv4 or IPv6).
    DirectLan,
    /// Active Tailscale WireGuard direct tunnel (non-empty `CurAddr`).
    TailscaleDirect,
    /// Active Tailscale peer-to-peer relay (`PeerRelay`).
    TailscalePeerRelay,
    /// Active Tailscale DERP-relayed connection (`Active == true`, empty `CurAddr`, non-empty `Relay`).
    TailscaleDerp {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        region: String,
    },
    /// Online peer with `Active != true` and no live `CurAddr` (never mislabeled as DERP or Direct).
    Idle,
    /// Offline peer or Tailscale LocalAPI / underlay unreachable.
    #[default]
    Unavailable,
}

impl NetworkPath {
    /// Stable snake_case identifier matching `sw devices status -o json` and `Somewhere.app`.
    #[must_use]
    pub const fn slug(&self) -> &'static str {
        match self {
            Self::DirectLan => "direct_lan",
            Self::TailscaleDirect => "tailscale_direct",
            Self::TailscalePeerRelay => "tailscale_peer_relay",
            Self::TailscaleDerp { .. } => "tailscale_derp",
            Self::Idle => "idle",
            Self::Unavailable => "unavailable",
        }
    }

    /// DERP region code (e.g. `"fra"`, `"lhr"`) when actively DERP-relayed.
    #[must_use]
    pub fn derp_region(&self) -> Option<&str> {
        match self {
            Self::TailscaleDerp { region } if !region.is_empty() => Some(region.as_str()),
            _ => None,
        }
    }

    /// Human-readable HUD / badge label.
    #[must_use]
    pub fn display_label(&self) -> String {
        match self {
            Self::DirectLan => "Direct LAN".to_owned(),
            Self::TailscaleDirect => "Tailscale Direct".to_owned(),
            Self::TailscalePeerRelay => "Tailscale Peer Relay".to_owned(),
            Self::TailscaleDerp { region } if !region.is_empty() => {
                format!("Tailscale DERP ({region})")
            }
            Self::TailscaleDerp { .. } => "Tailscale DERP".to_owned(),
            Self::Idle => "Idle".to_owned(),
            Self::Unavailable => "Unavailable".to_owned(),
        }
    }

    /// True when traffic traverses the Tailscale overlay (1280 IPv6 tunnel MTU floor applies).
    #[must_use]
    pub const fn is_tailscale(&self) -> bool {
        matches!(
            self,
            Self::TailscaleDirect | Self::TailscalePeerRelay | Self::TailscaleDerp { .. }
        )
    }

    /// True when packets traverse an intermediary relay (`PeerRelay` or `DERP`).
    #[must_use]
    pub const fn is_relayed(&self) -> bool {
        matches!(self, Self::TailscalePeerRelay | Self::TailscaleDerp { .. })
    }
}

/// Versioned cryptographic pin scheme disambiguating 64-hex `NodeId` digests (ADR-005 `W0-03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PinScheme {
    /// Legacy v1 SHA-256 over X.509 `CertificateDer` (`cert-v1:<64-hex>`).
    #[default]
    CertDerSha256V1,
    /// Native RFC 7250 Raw Public Key SHA-256 over `SubjectPublicKeyInfoDer` (`ML-DSA-65`, `spki-v2:<64-hex>`).
    SpkiDerSha256V2,
}

impl PinScheme {
    #[must_use]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::CertDerSha256V1 => "cert-v1",
            Self::SpkiDerSha256V2 => "spki-v2",
        }
    }

    /// Stable snake_case wire identifier (matches the serde JSON form).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CertDerSha256V1 => "cert_der_sha256_v1",
            Self::SpkiDerSha256V2 => "spki_der_sha256_v2",
        }
    }

    /// Format a pin URI (`cert-v1:<64-hex>` / `spki-v2:<64-hex>`). Does not validate `hex_64`.
    #[must_use]
    pub fn format_pin(self, hex_64: &str) -> String {
        format!("{}:{hex_64}", self.prefix())
    }

    /// Parse a pin URI into its scheme and 64 lowercase hex digest, rejecting unknown prefixes
    /// and malformed digests.
    #[must_use]
    pub fn parse_pin(uri: &str) -> Option<(Self, &str)> {
        let (prefix, hex) = uri.split_once(':')?;
        let scheme = match prefix {
            "cert-v1" => Self::CertDerSha256V1,
            "spki-v2" => Self::SpkiDerSha256V2,
            _ => return None,
        };
        crate::identity::is_valid_sha256_hex(hex).then_some((scheme, hex))
    }
}

/// Explicit dial direction for Seat Wire Protocol v2 dual-channel screen sessions (ADR-004 `W0-02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScreenDialDirection {
    /// Viewer dials host `control_candidates` (`VO`) and `media_candidates` (`VI`).
    #[default]
    ViewerDialsHost,
    /// Host dials viewer `control_candidates` (`VO`) and `media_candidates` (`VI`).
    HostDialsViewer,
}

/// Host-authoritative interaction scope for a screen-sharing session (ADR-004 `W0-02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScreenPermission {
    /// Read-only pixel + cursor streaming; all remote input/clipboard mutations are refused.
    #[default]
    ViewOnly,
    /// Live remote pointer, keyboard, and authorized clipboard interaction enabled.
    Interactive,
}

/// Validated viewer presentation handoff grant issued by `plugged-in-agent` (`seat.sock`) or
/// `swd` (`/v1/devices/screen/share`) to the viewer presentation process (`plugged-in-desktop`
/// or `plugged-in-bench session-e2e`) per ADR-004 (`W0-02`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ViewerSessionGrant {
    pub session_id: String,
    pub host_label: String,
    pub host_node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_media_node_id: Option<String>,
    #[serde(default)]
    pub pin_scheme: PinScheme,
    pub direction: ScreenDialDirection,
    pub permissions: ScreenPermission,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub control_candidates: Vec<CandidateAddr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub media_candidates: Vec<CandidateAddr>,
    /// Single-use 16-byte (32 lowercase hex) post-handshake binding token verified on both legs.
    pub session_binding_token: String,
    pub expires_at_unix_s: u64,
    /// Optional sovereign relay descriptor for Tier 3 (`LegPair::Iroh`) fallback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<RelayDescriptor>,
    /// Optional Seat v2 `iroh` grant block (separate `VO` / `VI` endpoint ids).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iroh: Option<IrohSessionEndpoints>,
    /// Expected/initial carrier tier hint (live tier is reported in session telemetry).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carrier_tier: Option<CarrierTier>,
    /// Negotiated HEVC chroma/bit-depth layout confirmed for this session (omitted for legacy NV12).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub negotiated_chroma: Option<NegotiatedChroma>,
}

/// One candidate UDP endpoint advertised inside a [`SeatOffer`] or [`SeatAnswer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateAddr {
    pub addr: SocketAddr,
    pub kind: CandidateKind,
}

/// Live telemetry & metadata for the currently active KVM session on a seat.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ActiveSeatSession {
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_daemon_id: Option<String>,
    pub peer_label: String,
    /// `"sender"` or `"receiver"`.
    pub role: String,
    pub edge: Edge,
    pub local_addr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_addr: Option<String>,
    pub connected: bool,
    pub focus_remote: bool,
    pub events_forwarded: u64,
    pub events_injected: u64,
    pub clipboard_offers: u64,
    pub wakeup_send_p50_us: u32,
    pub wakeup_send_p99_us: u32,
    pub return_dead_p50_us: u32,
}

/// Compact advertisement suitable for federation heartbeats (`PeerClaim`) without stale topology.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SeatSummary {
    pub protocol_version: u32,
    pub os: String,
    pub form_factor: FormFactor,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<SeatRole>,
    pub readiness: SeatReadiness,
}

/// Full local seat snapshot returned by `plugged-in-agent` over `seat.sock`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SeatDescriptor {
    pub protocol_version: u32,
    pub os: String,
    pub host_name: String,
    pub form_factor: FormFactor,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<SeatRole>,
    pub readiness: SeatReadiness,
    pub permissions: PermissionReport,
    pub topology: DisplayTopology,
    pub owner_pid: u32,
    pub owner_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_session: Option<ActiveSeatSession>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_screen_session: Option<ActiveScreenSession>,
    /// Further devices viewing this seat at the same time, besides `active_screen_session`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub more_screen_sessions: Vec<ActiveScreenSession>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_logs: Vec<String>,
    /// Per-source (`display` / `virtual`) unattended readiness truth.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<SeatSourceStatus>,
}

impl SeatDescriptor {
    #[must_use]
    pub fn summary(&self) -> SeatSummary {
        SeatSummary {
            protocol_version: self.protocol_version,
            os: self.os.clone(),
            form_factor: self.form_factor,
            roles: self.roles.clone(),
            readiness: self.readiness,
        }
    }
}

/// Ephemeral session offer created by the initiating seat and carried over an authenticated
/// control plane (e.g. `swd` Tailscale HTTPS federation) to the target seat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeatOffer {
    pub protocol_version: u32,
    pub session_id: String,
    /// Versioned pin scheme for `sender_node_id` (ADR-005). Defaults to `CertDerSha256V1`
    /// when a legacy v1 payload omits it.
    #[serde(default)]
    pub pin_scheme: PinScheme,
    /// 64-hex SHA-256 fingerprint of the sender's TLS 1.3 client identity under `pin_scheme`.
    pub sender_node_id: String,
    pub sender_label: String,
    pub trigger_edge: Edge,
    pub enable_clipboard: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<CandidateAddr>,
    pub topology: DisplayTopology,
    pub expires_at_unix_s: u64,
    /// Relative validity window in seconds (immune to cross-machine wall-clock skew).
    #[serde(default = "default_offer_ttl")]
    pub ttl_secs: u64,
}

/// Ephemeral session answer returned by the receiving seat after binding a mutually pinned
/// ephemeral UDP listener (`0.0.0.0:0`) pinned strictly to `offer.sender_node_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeatAnswer {
    pub protocol_version: u32,
    pub session_id: String,
    /// Versioned pin scheme for `receiver_node_id` (ADR-005). Defaults to `CertDerSha256V1`
    /// when a legacy v1 payload omits it.
    #[serde(default)]
    pub pin_scheme: PinScheme,
    /// 64-hex SHA-256 fingerprint of the receiver's TLS 1.3 server identity under `pin_scheme`.
    pub receiver_node_id: String,
    pub receiver_label: String,
    pub return_edge: Edge,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<CandidateAddr>,
    pub topology: DisplayTopology,
    pub readiness: SeatReadiness,
    pub permissions: PermissionReport,
}

/// Live telemetry & metadata for the currently active mutually-pinned screen-sharing session.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ActiveScreenSession {
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_daemon_id: Option<String>,
    pub peer_label: String,
    /// `"viewer"` or `"host"`.
    pub role: String,
    /// `"display"`, `"virtual"`, `"synthetic"`, or `"auto"`.
    #[serde(default = "default_screen_source")]
    pub source_mode: String,
    pub local_addr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_addr: Option<String>,
    pub connected: bool,
    #[serde(default)]
    pub allow_input: bool,
    #[serde(default)]
    pub frames_sent: u64,
    #[serde(default)]
    pub bitrate_kbps: u32,
    #[serde(default)]
    pub width: u32,
    #[serde(default)]
    pub height: u32,
    /// Live companion carrier tier (`IrohDirect` vs `IrohRelay` etc).
    #[serde(default)]
    pub carrier_tier: CarrierTier,
    /// `true` while the media leg is relayed over HTTPS/TCP and `CappedRecovery`-clamped.
    #[serde(default)]
    pub is_relayed_low_bandwidth: bool,
}

/// Ephemeral screen-sharing offer created by a viewing seat and carried over an authenticated
/// control plane (e.g. `swd` Tailscale HTTPS federation) to the screen-source host seat.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ScreenShareOffer {
    pub protocol_version: u32,
    pub session_id: String,
    /// Versioned pin scheme disambiguating 64-hex `NodeId` digests (ADR-005).
    #[serde(default)]
    pub pin_scheme: PinScheme,
    /// Explicit dial direction for dual-channel (`VO` + `VI`) screen sessions (ADR-004).
    #[serde(default)]
    pub direction: ScreenDialDirection,
    /// 64-hex SHA-256 fingerprint of the viewer's ephemeral TLS 1.3 control (`VO`) identity.
    pub viewer_node_id: String,
    /// Optional distinct 64-hex fingerprint for the viewer's media (`VI`) identity
    /// (defaults to `viewer_node_id` when omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewer_media_node_id: Option<String>,
    pub viewer_label: String,
    /// `"display"`, `"virtual"`, `"synthetic"`, or `"auto"`.
    #[serde(default = "default_screen_source")]
    pub source_mode: String,
    /// Requested interaction scope (`ViewOnly` | `Interactive`); kept consistent with `allow_input`.
    #[serde(default)]
    pub permissions: ScreenPermission,
    #[serde(default)]
    pub allow_input: bool,
    /// Explicit `VO` control/input candidates (populated on `HostDialsViewer`, empty on `ViewerDialsHost`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub control_candidates: Vec<CandidateAddr>,
    /// Explicit `VI` media candidates (populated on `HostDialsViewer`, empty on `ViewerDialsHost`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub media_candidates: Vec<CandidateAddr>,
    /// Legacy v1 single-array candidates (omitted and rejected in v2 screen handshakes).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<CandidateAddr>,
    /// Single-use 16-byte (32 lowercase hex) post-handshake binding token verified on both legs.
    /// Carried only on `ScreenShareOffer` and `ViewerSessionGrant` (never echoed on `ScreenShareAnswer`).
    #[serde(default)]
    pub session_binding_token: String,
    pub expires_at_unix_s: u64,
    /// Relative validity window in seconds (immune to cross-machine wall-clock skew).
    #[serde(default = "default_offer_ttl")]
    pub ttl_secs: u64,
    /// Optional sovereign relay descriptor for Tier 3 (`LegPair::Iroh`) fallback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<RelayDescriptor>,
    /// Optional Seat v2 `iroh` grant block (separate `VO` / `VI` endpoint ids).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iroh: Option<IrohSessionEndpoints>,
    /// Optional receiver display/decoder frame-rate ceiling (e.g. `120` on ProMotion or
    /// high-refresh desktop displays). `None` preserves the host's conservative 60 fps fallback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_fps: Option<u32>,
    /// Optional explicit virtual display width requested by the viewer (never derived from
    /// decoder upper-bound ceilings such as `3840x2160`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_width: Option<u32>,
    /// Optional explicit virtual display height requested by the viewer (never derived from
    /// decoder upper-bound ceilings such as `3840x2160`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_height: Option<u32>,
    /// Optional `PIFS` v1 file-transfer and lazy virtual-FS capabilities (N-1/N+1 compatible).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pifs_capabilities: Option<PifsCapabilities>,
    /// Optional video chroma/bit-depth capabilities (N-1/N+1 compatible; omitted for NV12-only/legacy).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub video_chroma: Option<VideoChromaCapabilities>,
    /// Optional explicit permission for uplink microphone capture/virtual mic.
    /// Defaults to `allow_input` when omitted by older relays/viewers (fail-closed for view-only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_mic: Option<bool>,
    /// Optional explicit permission for uplink camera capture/virtual camera.
    /// Defaults to `allow_input` when omitted by older relays/viewers (fail-closed for view-only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_camera: Option<bool>,
}

impl ScreenShareOffer {
    /// Effective uplink microphone permission: view-only sessions (`!allow_input`) always return
    /// `false`; omitted `allow_mic` defaults to `allow_input`.
    #[must_use]
    pub const fn effective_allow_mic(&self) -> bool {
        self.allow_input
            && match self.allow_mic {
                Some(v) => v,
                None => true,
            }
    }

    /// Effective uplink camera permission: view-only sessions (`!allow_input`) always return
    /// `false`; omitted `allow_camera` defaults to `allow_input`.
    #[must_use]
    pub const fn effective_allow_camera(&self) -> bool {
        self.allow_input
            && match self.allow_camera {
                Some(v) => v,
                None => true,
            }
    }
}

/// Fresh host legs for an existing grant. No binding secret or permission changes.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ScreenReplaceAnswer {
    pub session_id: String,
    pub pair_generation: u64,
    pub host_node_id: String,
    pub host_media_node_id: String,
    pub pin_scheme: PinScheme,
    pub direction: ScreenDialDirection,
    pub control_candidates: Vec<CandidateAddr>,
    pub media_candidates: Vec<CandidateAddr>,
}

/// Ephemeral screen-sharing answer returned by the screen-source host seat after binding/preparing
/// mutually pinned dual-channel (`VO` + `VI`) endpoints for the authorized viewer.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ScreenShareAnswer {
    pub protocol_version: u32,
    pub session_id: String,
    /// Versioned pin scheme disambiguating 64-hex `NodeId` digests (ADR-005).
    #[serde(default)]
    pub pin_scheme: PinScheme,
    /// Confirmed dial direction matching the accepted offer.
    #[serde(default)]
    pub direction: ScreenDialDirection,
    /// 64-hex SHA-256 fingerprint of the host's ephemeral TLS 1.3 control (`VO`) identity.
    pub host_node_id: String,
    /// Optional distinct 64-hex fingerprint for the host's media (`VI`) identity
    /// (defaults to `host_node_id` when omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_media_node_id: Option<String>,
    pub host_label: String,
    /// `"display"`, `"virtual"`, `"synthetic"`, or `"auto"`.
    #[serde(default = "default_screen_source")]
    pub source_mode: String,
    /// Host-authoritative interaction scope (`ViewOnly` | `Interactive`).
    #[serde(default)]
    pub permissions: ScreenPermission,
    /// Host-authoritative input-control grant (`true` iff `permissions == Interactive`).
    #[serde(default)]
    pub allow_input: bool,
    /// Explicit `VO` control/input candidates (populated on `ViewerDialsHost`, empty on `HostDialsViewer`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub control_candidates: Vec<CandidateAddr>,
    /// Explicit `VI` media candidates (populated on `ViewerDialsHost`, empty on `HostDialsViewer`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub media_candidates: Vec<CandidateAddr>,
    /// Legacy v1 single-array candidates (omitted and rejected in v2 screen handshakes).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<CandidateAddr>,
    pub topology: DisplayTopology,
    pub readiness: SeatReadiness,
    /// Host OS permission probe report (distinct from `permissions: ScreenPermission`).
    #[serde(default, alias = "permission_report")]
    pub os_permissions: PermissionReport,
    /// Optional sovereign relay descriptor for Tier 3 (`LegPair::Iroh`) fallback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<RelayDescriptor>,
    /// Optional Seat v2 `iroh` grant block (separate `VO` / `VI` endpoint ids).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iroh: Option<IrohSessionEndpoints>,
    /// Optional `PIFS` v1 file-transfer and lazy virtual-FS capabilities (N-1/N+1 compatible).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pifs_capabilities: Option<PifsCapabilities>,
    /// Optional video chroma/bit-depth capabilities (N-1/N+1 compatible; omitted for NV12-only/legacy).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub video_chroma: Option<VideoChromaCapabilities>,
    /// Host-negotiated HEVC chroma/bit-depth layout for this session (`"nv12"`, `"p010"`, or
    /// `"p444_8"`). Omitted by legacy N-1 hosts; viewers fall back to re-negotiating from
    /// `video_chroma`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub negotiated_chroma: Option<NegotiatedChroma>,
}

/// Newline-delimited JSON request envelope spoken over the local `seat.sock` Unix socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum SeatRequest {
    Status,
    PrepareSender {
        session_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_daemon_id: Option<String>,
        peer_label: String,
        trigger_edge: Edge,
        #[serde(default = "default_true")]
        enable_clipboard: bool,
    },
    AcceptOffer {
        offer: SeatOffer,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_daemon_id: Option<String>,
        /// `"physical"` or `"swap_gui_ctrl"`.
        #[serde(default = "default_policy")]
        modifier_policy: String,
    },
    CommitSender {
        session_id: String,
        answer: SeatAnswer,
    },
    RequestFocus {
        remote: bool,
    },
    StopSession {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
    },
    PrepareScreenViewer {
        session_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_daemon_id: Option<String>,
        peer_label: String,
        /// `"display"`, `"virtual"`, `"synthetic"`, or `"auto"`.
        #[serde(default = "default_screen_source")]
        source_mode: String,
        #[serde(default)]
        allow_input: bool,
        /// Optional explicit interaction scope (`ViewOnly` | `Interactive`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        permissions: Option<ScreenPermission>,
        /// Versioned cryptographic pin scheme. Local requests that omit it default to
        /// `SpkiDerSha256V2`; an explicit `"cert_der_sha256_v1"` still selects v1.
        #[serde(default = "default_pin_scheme_v2")]
        pin_scheme: PinScheme,
        /// Optional 64-hex SHA-256 TLS certificate fingerprint (`NodeId`) for client-owned
        /// zero-copy GUI viewers that bind their own `VO` control `QuicPeer`.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            alias = "delegated_viewer_node_id"
        )]
        viewer_node_id: Option<String>,
        /// Optional distinct 64-hex `NodeId` for client-owned `VI` media `QuicPeer`.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            alias = "delegated_viewer_media_node_id"
        )]
        viewer_media_node_id: Option<String>,
        /// Explicit dial direction for dual-channel (`VO` + `VI`) screen sharing.
        #[serde(default)]
        direction: ScreenDialDirection,
        /// Viewer `VO` control listener candidates when `direction == HostDialsViewer`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        control_candidates: Vec<CandidateAddr>,
        /// Viewer `VI` media listener candidates when `direction == HostDialsViewer`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        media_candidates: Vec<CandidateAddr>,
        /// Optional receiver frame-rate ceiling propagated onto the issued `ScreenShareOffer`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_fps: Option<u32>,
        /// Optional explicit virtual display width requested by the viewer (paired with `requested_height`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        requested_width: Option<u32>,
        /// Optional explicit virtual display height requested by the viewer (paired with `requested_width`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        requested_height: Option<u32>,
        /// Optional delegated viewer HEVC chroma/bit-depth capabilities. When `None`, the local
        /// agent probes its own hardware decoder capabilities.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        video_chroma: Option<VideoChromaCapabilities>,
    },
    AcceptScreenOffer {
        offer: ScreenShareOffer,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_daemon_id: Option<String>,
    },
    ReplaceScreenSession {
        session_id: String,
        pair_generation: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_daemon_id: Option<String>,
        viewer_node_id: String,
        viewer_media_node_id: String,
        session_binding_token: String,
        pin_scheme: PinScheme,
        #[serde(default)]
        direction: ScreenDialDirection,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        control_candidates: Vec<CandidateAddr>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        media_candidates: Vec<CandidateAddr>,
    },
    CommitScreenViewer {
        session_id: String,
        answer: ScreenShareAnswer,
    },
    StopScreenSession {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
    },
    RequestPermission {
        kind: PermissionKind,
    },
    RevealAgentInFinder,
    Yield,
    /// Export the bounded host-side flight-recorder (capture/encode telemetry) as a JSON
    /// bundle matching `plugged-in-bench` `SCHEMA.md`.
    ExportTelemetry {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
    },
}

fn default_true() -> bool {
    true
}

fn default_policy() -> String {
    "physical".to_owned()
}

fn default_screen_source() -> String {
    "display".to_owned()
}

fn default_offer_ttl() -> u64 {
    30
}

fn default_pin_scheme_v2() -> PinScheme {
    PinScheme::SpkiDerSha256V2
}

/// Newline-delimited JSON response envelope returned over the local `seat.sock` Unix socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum SeatResponse {
    Status {
        descriptor: SeatDescriptor,
    },
    Offer {
        offer: SeatOffer,
    },
    Answer {
        answer: SeatAnswer,
    },
    Committed {
        connected: bool,
        message: String,
    },
    ScreenOffer {
        offer: ScreenShareOffer,
    },
    ScreenAnswer {
        answer: ScreenShareAnswer,
    },
    ScreenReplaceAnswer {
        answer: ScreenReplaceAnswer,
    },
    ScreenCommitted {
        connected: bool,
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        viewer_grant: Option<ViewerSessionGrant>,
    },
    Ok {
        message: String,
    },
    Error {
        code: String,
        message: String,
    },
    /// Flight-recorder export (`bundle_json` is a self-contained JSON document).
    Telemetry {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
        bundle_json: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replacement_wire_is_additive_and_never_echoes_the_binding_token() {
        let request = serde_json::json!({
            "op": "replace_screen_session", "session_id": "live", "pair_generation": 2,
            "viewer_node_id": "aa".repeat(32), "viewer_media_node_id": "bb".repeat(32),
            "session_binding_token": "01".repeat(16),
            "pin_scheme": PinScheme::SpkiDerSha256V2, "future_field": true,
        });
        let req: SeatRequest = serde_json::from_value(request).unwrap();
        assert!(matches!(
            req,
            SeatRequest::ReplaceScreenSession {
                peer_daemon_id: None,
                pair_generation: 2,
                ..
            }
        ));
        let response: SeatResponse = serde_json::from_value(serde_json::json!({
            "kind": "screen_replace_answer",
            "answer": { "session_id": "live", "pair_generation": 2, "future_field": true }
        }))
        .unwrap();
        let wire = serde_json::to_value(response).unwrap();
        assert_eq!(wire["answer"]["pair_generation"], 2);
        assert!(wire["answer"].get("session_binding_token").is_none());
    }

    #[test]
    fn canonical_network_path_json_and_slugs_roundtrip() {
        let cases = [
            (NetworkPath::DirectLan, "direct_lan", false, false, None),
            (
                NetworkPath::TailscaleDirect,
                "tailscale_direct",
                true,
                false,
                None,
            ),
            (
                NetworkPath::TailscalePeerRelay,
                "tailscale_peer_relay",
                true,
                true,
                None,
            ),
            (
                NetworkPath::TailscaleDerp {
                    region: "fra".into(),
                },
                "tailscale_derp",
                true,
                true,
                Some("fra"),
            ),
            (NetworkPath::Idle, "idle", false, false, None),
            (NetworkPath::Unavailable, "unavailable", false, false, None),
        ];

        for (path, expected_slug, is_ts, is_relayed, region) in cases {
            assert_eq!(path.slug(), expected_slug);
            assert_eq!(path.is_tailscale(), is_ts);
            assert_eq!(path.is_relayed(), is_relayed);
            assert_eq!(path.derp_region(), region);

            let raw = serde_json::to_string(&path).expect("serialize NetworkPath");
            let val: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON");
            assert_eq!(val["kind"].as_str(), Some(expected_slug));
            let decoded: NetworkPath = serde_json::from_str(&raw).expect("deserialize NetworkPath");
            assert_eq!(decoded, path);
        }
    }

    #[test]
    fn pin_scheme_and_viewer_grant_roundtrip() {
        assert_eq!(PinScheme::default(), PinScheme::CertDerSha256V1);
        assert_eq!(PinScheme::CertDerSha256V1.prefix(), "cert-v1");
        assert_eq!(PinScheme::SpkiDerSha256V2.prefix(), "spki-v2");

        let grant = ViewerSessionGrant {
            session_id: "scr-0123456789abcdef0123456789abcdef".into(),
            host_label: "maybe".into(),
            host_node_id: "a".repeat(64),
            host_media_node_id: None,
            pin_scheme: PinScheme::SpkiDerSha256V2,
            direction: ScreenDialDirection::ViewerDialsHost,
            permissions: ScreenPermission::Interactive,
            control_candidates: vec![CandidateAddr {
                addr: "192.168.0.65:51000".parse().expect("valid addr"),
                kind: CandidateKind::DirectLan,
            }],
            media_candidates: vec![CandidateAddr {
                addr: "192.168.0.65:51001".parse().expect("valid addr"),
                kind: CandidateKind::DirectLan,
            }],
            session_binding_token: "b".repeat(32),
            expires_at_unix_s: 1_796_659_230,
            carrier_tier: None,
            iroh: None,
            relay: None,
            negotiated_chroma: None,
        };
        let raw = serde_json::to_string(&grant).expect("serialize grant");
        let back: ViewerSessionGrant = serde_json::from_str(&raw).expect("deserialize grant");
        assert_eq!(back, grant);
    }

    #[test]
    fn seat_v2_offer_answer_and_token_validation() {
        assert_eq!(SEAT_PROTOCOL_VERSION, 2);
        assert!(is_valid_session_binding_token(
            &"0123456789abcdef".repeat(2)
        ));
        assert!(!is_valid_session_binding_token(
            &"0123456789ABCDEF".repeat(2)
        ));
        assert!(!is_valid_session_binding_token("short"));
        assert!(!is_valid_session_binding_token(&"g".repeat(32)));

        let offer = ScreenShareOffer {
            protocol_version: SEAT_PROTOCOL_VERSION,
            session_id: "scr-v2-1".into(),
            pin_scheme: PinScheme::CertDerSha256V1,
            direction: ScreenDialDirection::HostDialsViewer,
            viewer_node_id: "aa".repeat(32),
            viewer_media_node_id: Some("bb".repeat(32)),
            viewer_label: "macbook".into(),
            source_mode: "display".into(),
            permissions: ScreenPermission::Interactive,
            allow_input: true,
            control_candidates: vec![CandidateAddr {
                addr: "192.168.0.10:51000".parse().unwrap(),
                kind: CandidateKind::DirectLan,
            }],
            media_candidates: vec![CandidateAddr {
                addr: "192.168.0.10:51001".parse().unwrap(),
                kind: CandidateKind::DirectLan,
            }],
            candidates: Vec::new(),
            session_binding_token: "cc".repeat(16),
            expires_at_unix_s: 1_800_000_000,
            ttl_secs: 30,
            iroh: None,
            relay: None,
            max_fps: None,
            requested_width: None,
            requested_height: None,
            pifs_capabilities: None,
            video_chroma: None,
            allow_mic: None,
            allow_camera: None,
        };
        let offer_val = serde_json::to_value(&offer).expect("serialize offer");
        assert_eq!(offer_val["protocol_version"], 2);
        assert_eq!(offer_val["direction"], "host_dials_viewer");
        assert_eq!(offer_val["permissions"], "interactive");
        assert_eq!(offer_val["pin_scheme"], "cert_der_sha256_v1");
        assert_eq!(offer_val["session_binding_token"], "cc".repeat(16));
        assert!(offer_val.get("candidates").is_none());
        let decoded_offer: ScreenShareOffer =
            serde_json::from_value(offer_val).expect("deserialize offer");
        assert_eq!(decoded_offer, offer);

        let answer = ScreenShareAnswer {
            protocol_version: SEAT_PROTOCOL_VERSION,
            session_id: "scr-v2-1".into(),
            pin_scheme: PinScheme::CertDerSha256V1,
            direction: ScreenDialDirection::HostDialsViewer,
            host_node_id: "dd".repeat(32),
            host_media_node_id: Some("ee".repeat(32)),
            host_label: "maybe".into(),
            source_mode: "display".into(),
            permissions: ScreenPermission::ViewOnly,
            allow_input: false,
            control_candidates: Vec::new(),
            media_candidates: Vec::new(),
            candidates: Vec::new(),
            topology: DisplayTopology::default(),
            readiness: SeatReadiness::Ready,
            os_permissions: PermissionReport::default(),
            iroh: None,
            relay: None,
            pifs_capabilities: None,
            video_chroma: None,
            negotiated_chroma: None,
        };
        let answer_val = serde_json::to_value(&answer).expect("serialize answer");
        assert_eq!(answer_val["permissions"], "view_only");
        assert!(answer_val.get("session_binding_token").is_none());
        let decoded_answer: ScreenShareAnswer =
            serde_json::from_value(answer_val).expect("deserialize answer");
        assert_eq!(decoded_answer, answer);

        // Verify delegated_viewer_node_id JSON alias deserializes cleanly.
        let alias_req = serde_json::json!({
            "op": "prepare_screen_viewer",
            "session_id": "scr-alias",
            "peer_label": "maybe",
            "delegated_viewer_node_id": "aa".repeat(32),
            "delegated_viewer_media_node_id": "bb".repeat(32),
            "direction": "host_dials_viewer",
            "control_candidates": [{ "addr": "127.0.0.1:41000", "kind": "direct_lan" }],
            "media_candidates": [{ "addr": "127.0.0.1:41001", "kind": "direct_lan" }]
        });
        let req: SeatRequest = serde_json::from_value(alias_req).expect("alias req");
        assert!(matches!(
            req,
            SeatRequest::PrepareScreenViewer {
                viewer_node_id: Some(_),
                viewer_media_node_id: Some(_),
                direction: ScreenDialDirection::HostDialsViewer,
                ..
            }
        ));
    }

    #[test]
    fn wave6_wan_fields_are_backward_compatible() {
        // Legacy grant JSON without `relay` / `iroh` / `carrier_tier` still decodes.
        let legacy = serde_json::json!({
            "session_id": "scr-legacy",
            "host_label": "maybe",
            "host_node_id": "a".repeat(64),
            "direction": "viewer_dials_host",
            "permissions": "view_only",
            "session_binding_token": "b".repeat(32),
            "expires_at_unix_s": 1_800_000_000u64
        });
        let grant: ViewerSessionGrant = serde_json::from_value(legacy).expect("legacy grant");
        assert!(grant.relay.is_none() && grant.iroh.is_none() && grant.carrier_tier.is_none());
        let out = serde_json::to_value(&grant).expect("ser");
        assert!(out.get("relay").is_none() && out.get("iroh").is_none());

        let grant = ViewerSessionGrant {
            relay: Some(crate::wan::RelayDescriptor {
                urls: vec!["https://relay.example.org".into()],
                admission_token: Some("adm".into()),
                region: Some("fra".into()),
            }),
            iroh: Some(crate::wan::IrohSessionEndpoints {
                vo_endpoint_id: "c".repeat(64),
                vi_endpoint_id: "d".repeat(64),
                relay_urls: vec!["https://relay.example.org".into()],
                ..Default::default()
            }),
            carrier_tier: Some(CarrierTier::IrohDirect),
            ..grant
        };
        let raw = serde_json::to_string(&grant).expect("ser");
        let back: ViewerSessionGrant = serde_json::from_str(&raw).expect("de");
        assert_eq!(back, grant);

        // Legacy descriptor without `sources` decodes; new descriptors roundtrip.
        let mut desc = SeatDescriptor::default();
        let v = serde_json::to_value(&desc).expect("ser desc");
        assert!(v.get("sources").is_none());
        desc.sources.push(crate::wan::SeatSourceStatus {
            mode: crate::wan::SourceMode::Virtual,
            readiness: crate::wan::SourceReadiness::NeedsConsent,
            token_persisted: false,
        });
        let v = serde_json::to_value(&desc).expect("ser desc");
        assert_eq!(v["sources"][0]["mode"], "virtual");
        assert_eq!(v["sources"][0]["readiness"], "needs_consent");
        let back: SeatDescriptor = serde_json::from_value(v).expect("de desc");
        assert_eq!(back, desc);

        let req: SeatRequest =
            serde_json::from_value(serde_json::json!({"op": "export_telemetry"})).expect("req");
        assert_eq!(req, SeatRequest::ExportTelemetry { session_id: None });
    }

    #[test]
    fn pin_scheme_as_str_and_pin_uri_roundtrip() {
        for scheme in [PinScheme::CertDerSha256V1, PinScheme::SpkiDerSha256V2] {
            assert_eq!(
                serde_json::to_value(scheme).expect("serialize scheme"),
                scheme.as_str()
            );
            let hex = "0123456789abcdef".repeat(4);
            let uri = scheme.format_pin(&hex);
            assert_eq!(uri, format!("{}:{hex}", scheme.prefix()));
            assert_eq!(PinScheme::parse_pin(&uri), Some((scheme, hex.as_str())));
        }
        assert_eq!(PinScheme::CertDerSha256V1.as_str(), "cert_der_sha256_v1");
        assert_eq!(PinScheme::SpkiDerSha256V2.as_str(), "spki_der_sha256_v2");

        let hex = "a".repeat(64);
        assert_eq!(PinScheme::parse_pin(&hex), None, "missing prefix");
        assert_eq!(
            PinScheme::parse_pin(&format!("rpk-v3:{hex}")),
            None,
            "unknown prefix"
        );
        assert_eq!(
            PinScheme::parse_pin(&format!("spki_der_sha256_v2:{hex}")),
            None
        );
        assert_eq!(
            PinScheme::parse_pin(&format!("spki-v2:{}", "A".repeat(64))),
            None
        );
        assert_eq!(
            PinScheme::parse_pin(&format!("spki-v2:{}", "a".repeat(63))),
            None
        );
        assert_eq!(PinScheme::parse_pin(&format!("spki-v2:{hex}:extra")), None);
    }

    #[test]
    fn seat_offer_answer_pin_scheme_defaults_to_v1_and_roundtrips_v2() {
        let legacy_offer = serde_json::json!({
            "protocol_version": 1,
            "session_id": "kvm-1",
            "sender_node_id": "aa".repeat(32),
            "sender_label": "mac",
            "trigger_edge": "right",
            "enable_clipboard": true,
            "topology": { "generation": 1, "displays": [] },
            "expires_at_unix_s": 1_800_000_000u64
        });
        let offer: SeatOffer = serde_json::from_value(legacy_offer).expect("legacy v1 offer");
        assert_eq!(offer.pin_scheme, PinScheme::CertDerSha256V1);
        assert_eq!(offer.ttl_secs, 30);

        let legacy_answer = serde_json::json!({
            "protocol_version": 1,
            "session_id": "kvm-1",
            "receiver_node_id": "bb".repeat(32),
            "receiver_label": "maybe",
            "return_edge": "left",
            "topology": { "generation": 1, "displays": [] },
            "readiness": "ready",
            "permissions": PermissionReport::default()
        });
        let answer: SeatAnswer = serde_json::from_value(legacy_answer).expect("legacy v1 answer");
        assert_eq!(answer.pin_scheme, PinScheme::CertDerSha256V1);

        let offer_v2 = SeatOffer {
            pin_scheme: PinScheme::SpkiDerSha256V2,
            protocol_version: SEAT_PROTOCOL_VERSION,
            ..offer
        };
        let val = serde_json::to_value(&offer_v2).expect("serialize v2 offer");
        assert_eq!(val["pin_scheme"], "spki_der_sha256_v2");
        let back: SeatOffer = serde_json::from_value(val).expect("deserialize v2 offer");
        assert_eq!(back, offer_v2);

        let answer_v2 = SeatAnswer {
            pin_scheme: PinScheme::SpkiDerSha256V2,
            protocol_version: SEAT_PROTOCOL_VERSION,
            ..answer
        };
        let val = serde_json::to_value(&answer_v2).expect("serialize v2 answer");
        assert_eq!(val["pin_scheme"], "spki_der_sha256_v2");
        let back: SeatAnswer = serde_json::from_value(val).expect("deserialize v2 answer");
        assert_eq!(back, answer_v2);
    }

    #[test]
    fn prepare_screen_viewer_pin_scheme_defaults_to_v2() {
        let omitted = serde_json::json!({
            "op": "prepare_screen_viewer",
            "session_id": "scr-1",
            "peer_label": "maybe"
        });
        let req: SeatRequest = serde_json::from_value(omitted).expect("omitted pin_scheme");
        assert!(matches!(
            req,
            SeatRequest::PrepareScreenViewer {
                pin_scheme: PinScheme::SpkiDerSha256V2,
                ..
            }
        ));

        let explicit_v1 = serde_json::json!({
            "op": "prepare_screen_viewer",
            "session_id": "scr-1",
            "peer_label": "maybe",
            "pin_scheme": "cert_der_sha256_v1"
        });
        let req: SeatRequest = serde_json::from_value(explicit_v1).expect("explicit v1");
        assert!(matches!(
            req,
            SeatRequest::PrepareScreenViewer {
                pin_scheme: PinScheme::CertDerSha256V1,
                max_fps: None,
                ..
            }
        ));

        let with_120 = serde_json::json!({
            "op": "prepare_screen_viewer",
            "session_id": "scr-120",
            "peer_label": "macbook",
            "max_fps": 120
        });
        let req_120: SeatRequest = serde_json::from_value(with_120).expect("max_fps 120");
        assert!(matches!(
            req_120,
            SeatRequest::PrepareScreenViewer {
                max_fps: Some(120),
                ..
            }
        ));

        let offer_none = ScreenShareOffer::default();
        let val_none = serde_json::to_value(&offer_none).expect("serialize default offer");
        assert!(val_none.get("max_fps").is_none());
        let offer_120 = ScreenShareOffer {
            max_fps: Some(120),
            ..ScreenShareOffer::default()
        };
        let val_120 = serde_json::to_value(&offer_120).expect("serialize 120 fps offer");
        assert_eq!(val_120["max_fps"], 120);
        let back_120: ScreenShareOffer =
            serde_json::from_value(val_120).expect("deserialize 120 fps offer");
        assert_eq!(back_120.max_fps, Some(120));

        // Optional requested virtual display dimensions omit when None and round-trip when set.
        assert!(val_none.get("requested_width").is_none());
        assert!(val_none.get("requested_height").is_none());
        let offer_dims = ScreenShareOffer {
            requested_width: Some(2160),
            requested_height: Some(1620),
            ..ScreenShareOffer::default()
        };
        let val_dims = serde_json::to_value(&offer_dims).expect("serialize dims offer");
        assert_eq!(val_dims["requested_width"], 2160);
        assert_eq!(val_dims["requested_height"], 1620);
        let back_dims: ScreenShareOffer =
            serde_json::from_value(val_dims).expect("deserialize dims offer");
        assert_eq!(back_dims.requested_width, Some(2160));
        assert_eq!(back_dims.requested_height, Some(1620));
    }

    #[test]
    fn prepare_screen_viewer_requested_dims_and_chroma_roundtrip() {
        // Legacy requests omitting the new optional fields still decode to None.
        let legacy: SeatRequest = serde_json::from_value(serde_json::json!({
            "op": "prepare_screen_viewer",
            "session_id": "scr-legacy-m1",
            "peer_label": "host"
        }))
        .expect("legacy PrepareScreenViewer");
        assert!(matches!(
            legacy,
            SeatRequest::PrepareScreenViewer {
                requested_width: None,
                requested_height: None,
                video_chroma: None,
                ..
            }
        ));

        let chroma = VideoChromaCapabilities {
            hevc_p010_10: true,
            hevc_444_8: false,
        };
        let req: SeatRequest = serde_json::from_value(serde_json::json!({
            "op": "prepare_screen_viewer",
            "session_id": "scr-m1",
            "peer_label": "host",
            "requested_width": 2160,
            "requested_height": 1620,
            "video_chroma": chroma,
        }))
        .expect("PrepareScreenViewer with dims and chroma");
        let raw = serde_json::to_value(&req).expect("serialize PrepareScreenViewer");
        assert_eq!(raw["requested_width"], 2160);
        assert_eq!(raw["requested_height"], 1620);
        assert_eq!(
            raw["video_chroma"],
            serde_json::json!({ "hevc_p010_10": true })
        );
        let roundtrip: SeatRequest = serde_json::from_value(raw).expect("roundtrip");
        assert!(matches!(
            roundtrip,
            SeatRequest::PrepareScreenViewer {
                requested_width: Some(2160),
                requested_height: Some(1620),
                video_chroma: Some(c),
                ..
            } if c == chroma
        ));
    }

    #[test]
    fn video_chroma_capabilities_are_n_minus_1_and_n_plus_1_compatible() {
        // Legacy peer omits all chroma fields -> defaults to NV12-only.
        let legacy: VideoChromaCapabilities =
            serde_json::from_value(serde_json::json!({})).expect("legacy empty object");
        assert_eq!(legacy, VideoChromaCapabilities::nv12_only());
        assert!(legacy.is_nv12_only());

        // NV12-only serialization omits `hevc_444_8` completely (identical to N-1 wire).
        let nv12_json = serde_json::to_value(VideoChromaCapabilities::nv12_only())
            .expect("serialize nv12-only capabilities");
        assert_eq!(nv12_json, serde_json::json!({}));

        // Apple Silicon advertises `hevc_444_8: true`.
        let apple = VideoChromaCapabilities::apple_hevc_444_8();
        assert!(!apple.is_nv12_only());
        let apple_json = serde_json::to_value(apple).expect("serialize apple capabilities");
        assert_eq!(apple_json, serde_json::json!({ "hevc_444_8": true }));
        let roundtrip: VideoChromaCapabilities =
            serde_json::from_value(apple_json).expect("deserialize apple capabilities");
        assert_eq!(roundtrip, apple);

        // N+1 peer carrying unknown future chroma flags still parses cleanly.
        let future: VideoChromaCapabilities = serde_json::from_value(serde_json::json!({
            "hevc_444_8": true,
            "hevc_444_10": true
        }))
        .expect("future fields ignored");
        assert_eq!(future, apple);

        // P010 capability omits `hevc_444_8` when false and round-trips cleanly.
        let p010 = VideoChromaCapabilities::hevc_p010_10();
        assert!(!p010.is_nv12_only());
        let p010_json = serde_json::to_value(p010).expect("serialize p010 capabilities");
        assert_eq!(p010_json, serde_json::json!({ "hevc_p010_10": true }));
        let p010_rt: VideoChromaCapabilities =
            serde_json::from_value(p010_json).expect("deserialize p010 capabilities");
        assert_eq!(p010_rt, p010);

        // Legacy peer with only `hevc_444_8` defaults `hevc_p010_10` to `false`.
        let legacy_444: VideoChromaCapabilities =
            serde_json::from_value(serde_json::json!({ "hevc_444_8": true }))
                .expect("legacy 444 without p010");
        assert!(!legacy_444.hevc_p010_10);
        assert!(legacy_444.hevc_444_8);

        // Append-only `NegotiatedChroma` discriminants.
        assert_eq!(NegotiatedChroma::Nv12 as u8, 0);
        assert_eq!(NegotiatedChroma::P444_8 as u8, 1);
        assert_eq!(NegotiatedChroma::P010 as u8, 2);
    }

    #[test]
    fn negotiate_video_chroma_matrix() {
        let apple = Some(VideoChromaCapabilities::apple_hevc_444_8());
        let apple_both = Some(VideoChromaCapabilities::apple_hevc_444_8_and_p010_10());
        let p010_only = Some(VideoChromaCapabilities::hevc_p010_10());
        let linux = Some(VideoChromaCapabilities::nv12_only());
        let legacy = None;

        // Apple <-> Apple: negotiates P444_8 only when opted in.
        assert_eq!(
            negotiate_video_chroma(apple, apple, true),
            NegotiatedChroma::P444_8
        );
        assert_eq!(
            negotiate_video_chroma(apple, apple, false),
            NegotiatedChroma::Nv12
        );

        // Both advertise 4:4:4 + P010: opt-in selects P444_8, otherwise P010.
        assert_eq!(
            negotiate_video_chroma(apple_both, apple_both, true),
            NegotiatedChroma::P444_8
        );
        assert_eq!(
            negotiate_video_chroma(apple_both, apple_both, false),
            NegotiatedChroma::P010
        );

        // Both advertise P010 (even when only one has 4:4:4): negotiates P010.
        assert_eq!(
            negotiate_video_chroma(p010_only, p010_only, false),
            NegotiatedChroma::P010
        );
        assert_eq!(
            negotiate_video_chroma(p010_only, p010_only, true),
            NegotiatedChroma::P010
        );
        assert_eq!(
            negotiate_video_chroma(apple_both, p010_only, true),
            NegotiatedChroma::P010
        );
        assert_eq!(
            negotiate_video_chroma(p010_only, apple_both, true),
            NegotiatedChroma::P010
        );

        // One-sided P010 or legacy always falls back to NV12.
        assert_eq!(
            negotiate_video_chroma(p010_only, linux, true),
            NegotiatedChroma::Nv12
        );
        assert_eq!(
            negotiate_video_chroma(linux, p010_only, true),
            NegotiatedChroma::Nv12
        );
        assert_eq!(
            negotiate_video_chroma(p010_only, apple, false),
            NegotiatedChroma::Nv12
        );
        assert_eq!(
            negotiate_video_chroma(p010_only, legacy, true),
            NegotiatedChroma::Nv12
        );
        assert_eq!(
            negotiate_video_chroma(legacy, p010_only, true),
            NegotiatedChroma::Nv12
        );

        // Apple <-> Linux and Linux <-> Linux always fall back to NV12.
        assert_eq!(
            negotiate_video_chroma(apple, linux, true),
            NegotiatedChroma::Nv12
        );
        assert_eq!(
            negotiate_video_chroma(linux, apple, true),
            NegotiatedChroma::Nv12
        );
        assert_eq!(
            negotiate_video_chroma(linux, linux, true),
            NegotiatedChroma::Nv12
        );

        // New <-> legacy peers always fall back to NV12.
        assert_eq!(
            negotiate_video_chroma(apple, legacy, true),
            NegotiatedChroma::Nv12
        );
        assert_eq!(
            negotiate_video_chroma(legacy, apple, true),
            NegotiatedChroma::Nv12
        );
        assert_eq!(
            negotiate_video_chroma(legacy, legacy, true),
            NegotiatedChroma::Nv12
        );
    }

    #[test]
    fn pifs_capabilities_are_n_minus_1_and_n_plus_1_compatible() {
        // Legacy empty object defaults to none.
        let legacy: PifsCapabilities =
            serde_json::from_value(serde_json::json!({})).expect("legacy empty object");
        assert_eq!(legacy, PifsCapabilities::none());
        assert!(legacy.is_empty());

        // none() omits both fields completely (identical to N-1 wire).
        let none_json =
            serde_json::to_value(PifsCapabilities::none()).expect("serialize empty caps");
        assert_eq!(none_json, serde_json::json!({}));

        // eager_and_lazy roundtrips both flags.
        let full = PifsCapabilities::eager_and_lazy();
        assert!(!full.is_empty());
        let full_json = serde_json::to_value(full).expect("serialize full caps");
        assert_eq!(
            full_json,
            serde_json::json!({ "eager": true, "lazy_mount": true })
        );
        let roundtrip: PifsCapabilities =
            serde_json::from_value(full_json).expect("deserialize full caps");
        assert_eq!(roundtrip, full);

        // N+1 unknown fields are ignored cleanly.
        let future: PifsCapabilities = serde_json::from_value(serde_json::json!({
            "eager": true,
            "lazy_mount": false,
            "delta_sync": true
        }))
        .expect("future fields ignored");
        assert_eq!(
            future,
            PifsCapabilities {
                eager: true,
                lazy_mount: false,
            }
        );

        // ScreenShareOffer / ScreenShareAnswer omit `pifs_capabilities` when None.
        let offer_none = ScreenShareOffer::default();
        let offer_val = serde_json::to_value(&offer_none).expect("serialize offer");
        assert!(offer_val.get("pifs_capabilities").is_none());
        let offer_back: ScreenShareOffer =
            serde_json::from_value(offer_val).expect("deserialize legacy offer");
        assert_eq!(offer_back.pifs_capabilities, None);

        let offer_with = ScreenShareOffer {
            pifs_capabilities: Some(full),
            ..ScreenShareOffer::default()
        };
        let offer_with_val = serde_json::to_value(&offer_with).expect("serialize offer with caps");
        assert_eq!(
            offer_with_val["pifs_capabilities"],
            serde_json::json!({ "eager": true, "lazy_mount": true })
        );
        let offer_with_back: ScreenShareOffer =
            serde_json::from_value(offer_with_val).expect("deserialize offer with caps");
        assert_eq!(offer_with_back.pifs_capabilities, Some(full));

        let answer_none = ScreenShareAnswer::default();
        let answer_val = serde_json::to_value(&answer_none).expect("serialize answer");
        assert!(answer_val.get("pifs_capabilities").is_none());
        let answer_back: ScreenShareAnswer =
            serde_json::from_value(answer_val).expect("deserialize legacy answer");
        assert_eq!(answer_back.pifs_capabilities, None);

        let answer_with = ScreenShareAnswer {
            pifs_capabilities: Some(PifsCapabilities {
                eager: true,
                lazy_mount: false,
            }),
            ..ScreenShareAnswer::default()
        };
        let answer_with_val =
            serde_json::to_value(&answer_with).expect("serialize answer with caps");
        assert_eq!(
            answer_with_val["pifs_capabilities"],
            serde_json::json!({ "eager": true })
        );
        let answer_with_back: ScreenShareAnswer =
            serde_json::from_value(answer_with_val).expect("deserialize answer with caps");
        assert_eq!(
            answer_with_back.pifs_capabilities,
            Some(PifsCapabilities {
                eager: true,
                lazy_mount: false,
            })
        );
    }

    #[test]
    fn screen_offer_mic_and_camera_permissions_fail_closed_for_view_only() {
        let mut legacy = ScreenShareOffer::default();
        assert!(!legacy.allow_input);
        assert_eq!(legacy.allow_mic, None);
        assert_eq!(legacy.allow_camera, None);
        assert!(!legacy.effective_allow_mic());
        assert!(!legacy.effective_allow_camera());

        let legacy_json = serde_json::to_value(&legacy).expect("serialize legacy offer");
        assert!(legacy_json.get("allow_mic").is_none());
        assert!(legacy_json.get("allow_camera").is_none());

        // View-only offer explicitly requesting mic/camera must STILL deny both.
        legacy.allow_mic = Some(true);
        legacy.allow_camera = Some(true);
        assert!(!legacy.effective_allow_mic());
        assert!(!legacy.effective_allow_camera());

        // Interactive offer defaults omitted mic/camera to allowed, honours explicit Some(false).
        let interactive = ScreenShareOffer {
            allow_input: true,
            allow_mic: None,
            allow_camera: None,
            ..ScreenShareOffer::default()
        };
        assert!(interactive.effective_allow_mic());
        assert!(interactive.effective_allow_camera());

        let mic_denied = ScreenShareOffer {
            allow_input: true,
            allow_mic: Some(false),
            allow_camera: Some(true),
            ..ScreenShareOffer::default()
        };
        assert!(!mic_denied.effective_allow_mic());
        assert!(mic_denied.effective_allow_camera());

        let cam_denied = ScreenShareOffer {
            allow_input: true,
            allow_mic: Some(true),
            allow_camera: Some(false),
            ..ScreenShareOffer::default()
        };
        assert!(cam_denied.effective_allow_mic());
        assert!(!cam_denied.effective_allow_camera());

        let rt: ScreenShareOffer =
            serde_json::from_value(serde_json::to_value(&mic_denied).unwrap()).unwrap();
        assert_eq!(rt.allow_mic, Some(false));
        assert_eq!(rt.allow_camera, Some(true));
    }

    #[test]
    fn screen_offer_answer_and_grant_video_chroma_backwards_compat() {
        // Legacy JSON omits video_chroma / negotiated_chroma -> None -> Nv12 fallback.
        let offer_none = ScreenShareOffer::default();
        let offer_val = serde_json::to_value(&offer_none).expect("serialize offer");
        assert!(offer_val.get("video_chroma").is_none());
        let offer_back: ScreenShareOffer =
            serde_json::from_value(offer_val).expect("deserialize legacy offer");
        assert_eq!(offer_back.video_chroma, None);
        assert_eq!(
            negotiate_video_chroma(
                offer_back.video_chroma,
                Some(VideoChromaCapabilities::hevc_p010_10()),
                false
            ),
            NegotiatedChroma::Nv12
        );

        let p010 = VideoChromaCapabilities::hevc_p010_10();
        let offer_p010 = ScreenShareOffer {
            video_chroma: Some(p010),
            ..ScreenShareOffer::default()
        };
        let offer_p010_val = serde_json::to_value(&offer_p010).expect("serialize p010 offer");
        assert_eq!(
            offer_p010_val["video_chroma"],
            serde_json::json!({ "hevc_p010_10": true })
        );
        let offer_p010_back: ScreenShareOffer =
            serde_json::from_value(offer_p010_val).expect("deserialize p010 offer");
        assert_eq!(offer_p010_back.video_chroma, Some(p010));

        let answer_p010 = ScreenShareAnswer {
            video_chroma: Some(p010),
            negotiated_chroma: Some(NegotiatedChroma::P010),
            ..ScreenShareAnswer::default()
        };
        let answer_p010_val = serde_json::to_value(&answer_p010).expect("serialize p010 answer");
        assert_eq!(
            answer_p010_val["negotiated_chroma"],
            serde_json::json!("p010")
        );
        let answer_p010_back: ScreenShareAnswer =
            serde_json::from_value(answer_p010_val).expect("deserialize p010 answer");
        assert_eq!(answer_p010_back.video_chroma, Some(p010));
        assert_eq!(
            answer_p010_back.negotiated_chroma,
            Some(NegotiatedChroma::P010)
        );
        assert_eq!(
            negotiate_video_chroma(
                answer_p010_back.video_chroma,
                offer_p010_back.video_chroma,
                false
            ),
            NegotiatedChroma::P010
        );

        let answer_nv12 = ScreenShareAnswer {
            negotiated_chroma: Some(NegotiatedChroma::Nv12),
            ..ScreenShareAnswer::default()
        };
        let answer_nv12_val = serde_json::to_value(&answer_nv12).expect("serialize nv12 answer");
        assert_eq!(
            answer_nv12_val["negotiated_chroma"],
            serde_json::json!("nv12")
        );
        let answer_nv12_back: ScreenShareAnswer =
            serde_json::from_value(answer_nv12_val).expect("deserialize nv12 answer");
        assert_eq!(
            answer_nv12_back.negotiated_chroma,
            Some(NegotiatedChroma::Nv12)
        );

        let answer_legacy = ScreenShareAnswer::default();
        let answer_legacy_val =
            serde_json::to_value(&answer_legacy).expect("serialize legacy answer");
        assert!(answer_legacy_val.get("negotiated_chroma").is_none());
        let answer_legacy_back: ScreenShareAnswer =
            serde_json::from_value(answer_legacy_val).expect("deserialize legacy answer");
        assert_eq!(answer_legacy_back.negotiated_chroma, None);

        let grant_none = ViewerSessionGrant::default();
        let grant_val = serde_json::to_value(&grant_none).expect("serialize grant");
        assert!(grant_val.get("negotiated_chroma").is_none());
        let grant_back: ViewerSessionGrant =
            serde_json::from_value(grant_val).expect("deserialize legacy grant");
        assert_eq!(grant_back.negotiated_chroma, None);

        let grant_p010 = ViewerSessionGrant {
            negotiated_chroma: Some(NegotiatedChroma::P010),
            ..ViewerSessionGrant::default()
        };
        let grant_p010_val = serde_json::to_value(&grant_p010).expect("serialize p010 grant");
        assert_eq!(
            grant_p010_val["negotiated_chroma"],
            serde_json::json!("p010")
        );
        let grant_p010_back: ViewerSessionGrant =
            serde_json::from_value(grant_p010_val).expect("deserialize p010 grant");
        assert_eq!(
            grant_p010_back.negotiated_chroma,
            Some(NegotiatedChroma::P010)
        );
    }

    #[test]
    fn negotiate_pifs_capabilities_matrix() {
        let full = Some(PifsCapabilities::eager_and_lazy());
        let eager_only = Some(PifsCapabilities {
            eager: true,
            lazy_mount: false,
        });
        let lazy_only = Some(PifsCapabilities {
            eager: false,
            lazy_mount: true,
        });
        let none = Some(PifsCapabilities::none());
        let legacy = None;

        assert_eq!(
            negotiate_pifs_capabilities(full, full),
            PifsCapabilities::eager_and_lazy()
        );
        assert_eq!(
            negotiate_pifs_capabilities(full, eager_only),
            PifsCapabilities {
                eager: true,
                lazy_mount: false,
            }
        );
        assert_eq!(
            negotiate_pifs_capabilities(full, lazy_only),
            PifsCapabilities {
                eager: false,
                lazy_mount: true,
            }
        );
        assert_eq!(
            negotiate_pifs_capabilities(eager_only, lazy_only),
            PifsCapabilities::none()
        );
        assert_eq!(
            negotiate_pifs_capabilities(full, none),
            PifsCapabilities::none()
        );
        assert_eq!(
            negotiate_pifs_capabilities(full, legacy),
            PifsCapabilities::none()
        );
        assert_eq!(
            negotiate_pifs_capabilities(legacy, full),
            PifsCapabilities::none()
        );
        assert_eq!(
            negotiate_pifs_capabilities(legacy, legacy),
            PifsCapabilities::none()
        );
    }
}
