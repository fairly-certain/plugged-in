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

/// Wire version for seat signaling (`SeatOffer` / `SeatAnswer` / local `seat.sock`).
pub const SEAT_PROTOCOL_VERSION: u32 = 1;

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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_logs: Vec<String>,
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
    /// 64-hex SHA-256 fingerprint of the sender's ephemeral TLS 1.3 client certificate.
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
    /// 64-hex SHA-256 fingerprint of the receiver's ephemeral TLS 1.3 server certificate.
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
    /// `"display"`, `"virtual"`, or `"synthetic"`.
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
}

/// Ephemeral screen-sharing offer created by a viewing seat and carried over an authenticated
/// control plane (e.g. `swd` Tailscale HTTPS federation) to the screen-source host seat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenShareOffer {
    pub protocol_version: u32,
    pub session_id: String,
    /// 64-hex SHA-256 fingerprint of the viewer's ephemeral TLS 1.3 client certificate.
    pub viewer_node_id: String,
    pub viewer_label: String,
    /// `"display"`, `"virtual"`, or `"synthetic"`.
    #[serde(default = "default_screen_source")]
    pub source_mode: String,
    #[serde(default)]
    pub allow_input: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<CandidateAddr>,
    pub expires_at_unix_s: u64,
    /// Relative validity window in seconds (immune to cross-machine wall-clock skew).
    #[serde(default = "default_offer_ttl")]
    pub ttl_secs: u64,
}

/// Ephemeral screen-sharing answer returned by the screen-source host seat after binding a
/// mutually pinned ephemeral UDP listener (`0.0.0.0:0`) pinned strictly to `offer.viewer_node_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenShareAnswer {
    pub protocol_version: u32,
    pub session_id: String,
    /// 64-hex SHA-256 fingerprint of the host's ephemeral TLS 1.3 server certificate.
    pub host_node_id: String,
    pub host_label: String,
    /// `"display"`, `"virtual"`, or `"synthetic"`.
    #[serde(default = "default_screen_source")]
    pub source_mode: String,
    /// Host-authoritative input-control grant (`true` only when requested AND permitted on host).
    #[serde(default)]
    pub allow_input: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<CandidateAddr>,
    pub topology: DisplayTopology,
    pub readiness: SeatReadiness,
    pub permissions: PermissionReport,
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
        /// `"display"`, `"virtual"`, or `"synthetic"`.
        #[serde(default = "default_screen_source")]
        source_mode: String,
        #[serde(default)]
        allow_input: bool,
        /// Optional 64-hex SHA-256 TLS certificate fingerprint (`NodeId`) for client-owned
        /// zero-copy GUI viewers that bind their own client-only `QuicPeer`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        viewer_node_id: Option<String>,
    },
    AcceptScreenOffer {
        offer: ScreenShareOffer,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_daemon_id: Option<String>,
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

/// Newline-delimited JSON response envelope returned over the local `seat.sock` Unix socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum SeatResponse {
    Status { descriptor: SeatDescriptor },
    Offer { offer: SeatOffer },
    Answer { answer: SeatAnswer },
    Committed { connected: bool, message: String },
    ScreenOffer { offer: ScreenShareOffer },
    ScreenAnswer { answer: ScreenShareAnswer },
    ScreenCommitted { connected: bool, message: String },
    Ok { message: String },
    Error { code: String, message: String },
}
