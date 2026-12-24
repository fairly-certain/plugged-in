//! Crate-owned transport traits and telemetry snapshots (`#![forbid(unsafe_code)]`).
//!
//! Isolates downstream crates (`plugged-in-core`, `plugged-in-session`, `plugged-in-seat`,
//! `plugged-in-bench`) from concrete QUIC implementation types (`quinn`, future `noq`/`iroh`)
//! while exposing per-path stats, dynamic `max_datagram_size()`, and canonical 6-state
//! [`NetworkPath`] truth for ABR, dynamic MTU clamping (`W1-02`), and bulk admission (`W3-05`).

use std::future::{Future, IntoFuture};
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use plugged_in_protocol::{CarrierTier, ControlMessage, InputEvent, NetworkPath};

use crate::bulk::{BulkTransferStats, PerPathBulkYielder};
use crate::quic::{NodeId, PathKind, SessionRole, TransportError};

/// Application close codes are stable across carriers. Only SUPR invites a retry.
pub const APP_CLOSE_NORMAL: u32 = 0;
pub const APP_CLOSE_USER_STOP: u32 = 0x5354_4F50;
pub const APP_CLOSE_REVOKED: u32 = 0x5245_564B;
pub const APP_CLOSE_SYSTEM_SLEEP: u32 = 0x534C_4550;
pub const APP_CLOSE_SUPERSEDED: u32 = 0x5355_5052;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionCloseDisposition {
    Open,
    LocalClose,
    PeerGraceful { code: u32 },
    Superseded,
    IdleTimeout,
    Reset,
    TransportLost(String),
}

impl SessionCloseDisposition {
    #[must_use]
    pub fn from_application_code(code: u64) -> Self {
        // Never truncate an unknown 62-bit code into the recovery signal.
        if code == u64::from(APP_CLOSE_SUPERSEDED) {
            Self::Superseded
        } else {
            Self::PeerGraceful {
                code: u32::try_from(code).unwrap_or(u32::MAX),
            }
        }
    }

    #[must_use]
    pub fn is_recoverable_blackout(&self) -> bool {
        matches!(
            self,
            Self::IdleTimeout | Self::Reset | Self::TransportLost(_) | Self::Superseded
        )
    }
}

/// Per-path congestion, RTT, loss, and MTU metrics snapshot.
///
/// Mirrors the telemetry fields needed by SCReAM/GCC ABR (`W1-02`) and per-path bulk
/// admission (`W3-05`) without leaking any underlying QUIC crate types.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransportPathStats {
    /// Current smoothed round-trip time estimate.
    pub rtt: Duration,
    /// Current congestion window in bytes.
    pub cwnd: u64,
    /// Cumulative number of congestion events recorded on this path.
    pub congestion_events: u64,
    /// Cumulative number of packets declared lost.
    pub lost_packets: u64,
    /// Cumulative number of bytes declared lost.
    pub lost_bytes: u64,
    /// Cumulative number of packets transmitted.
    pub sent_packets: u64,
    /// Current estimated path MTU in bytes.
    pub current_mtu: u16,
}

/// UDP datagram and byte counters for one direction (`tx` or `rx`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransportUdpStats {
    /// Cumulative number of UDP datagrams.
    pub datagrams: u64,
    /// Cumulative number of UDP payload bytes.
    pub bytes: u64,
}

/// Crate-owned snapshot of live session transport statistics and canonical route truth.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransportStats {
    pub path: TransportPathStats,
    pub udp_tx: TransportUdpStats,
    pub udp_rx: TransportUdpStats,
    pub network_path: NetworkPath,
    /// Companion carrier tier (sovereign `iroh` direct vs relayed) alongside the canonical
    /// 6-state `network_path` (which stays unchanged for ratchets).
    pub carrier_tier: CarrierTier,
}

impl TransportStats {
    /// Effective carrier tier: the explicit `carrier_tier` when set, else projected from the
    /// canonical `network_path` (for `quinn` sessions).
    #[must_use]
    pub fn effective_carrier_tier(&self) -> CarrierTier {
        if self.carrier_tier == CarrierTier::Unavailable {
            CarrierTier::from_network_path(&self.network_path)
        } else {
            self.carrier_tier
        }
    }
}

/// Carrier-agnostic peer session boundary implemented by [`crate::PeerSession`] (QUIC)
/// and [`crate::SimSession`] (deterministic in-memory fault-injection simulator).
pub trait TransportSession: Clone + Send + Sync + 'static {
    /// Remote socket address of the peer.
    fn remote_addr(&self) -> SocketAddr;

    /// Current smoothed round-trip time estimate.
    fn rtt(&self) -> Duration;

    /// Current maximum unreliable datagram payload size in bytes (`None` if disabled).
    ///
    /// Callers must query this dynamically per frame before slicing/FEC rather than caching
    /// once at startup.
    fn max_datagram_size(&self) -> Option<usize>;

    /// Remaining space in the local unreliable datagram send buffer in bytes.
    fn datagram_send_buffer_space(&self) -> usize;

    /// Live crate-owned path, UDP, and [`NetworkPath`] telemetry snapshot.
    fn stats(&self) -> TransportStats;

    /// Canonical 6-state peer route classification.
    fn network_path(&self) -> NetworkPath;

    /// Returns `true` when this session's current route is relayed (`TailscalePeerRelay` or
    /// `TailscaleDerp`), without cloning [`NetworkPath`] or any relay region `String`.
    fn is_relayed(&self) -> bool {
        self.network_path().is_relayed()
    }

    /// Send a raw unreliable datagram payload.
    ///
    /// Returns [`TransportError::OversizedDatagram`] if `payload.len()` exceeds the live
    /// path datagram ceiling.
    fn send_raw_datagram(&self, payload: Bytes) -> Result<(), TransportError>;

    /// Receive the next raw unreliable datagram payload.
    fn recv_raw_datagram(&self) -> impl Future<Output = Result<Bytes, TransportError>> + Send;

    /// Send a 32-byte real-time [`InputEvent`] over an unreliable datagram.
    fn send_input_datagram(&self, event: &InputEvent) -> Result<(), TransportError>;

    /// Receive the next 32-byte [`InputEvent`] datagram.
    fn recv_input_datagram(
        &self,
    ) -> impl Future<Output = Result<InputEvent, TransportError>> + Send;

    /// Send a high-priority reliable [`ControlMessage`] on a dedicated control stream.
    fn send_control<'a>(
        &'a self,
        msg: &'a ControlMessage,
    ) -> impl Future<Output = Result<(), TransportError>> + Send + 'a;

    /// Receive the next high-priority reliable [`ControlMessage`].
    fn recv_control(&self) -> impl Future<Output = Result<ControlMessage, TransportError>> + Send;

    /// Send a low-priority bulk clipboard payload over a dedicated unidirectional stream.
    fn send_clipboard_bulk<'a>(
        &'a self,
        offer_id: u64,
        mime_type: &'a str,
        data: &'a [u8],
    ) -> impl Future<Output = Result<(), TransportError>> + Send + 'a;

    /// Send a low-priority bulk clipboard payload in adaptive chunks paced by a strictly
    /// per-session [`PerPathBulkYielder`].
    ///
    /// Uses the same wire format as [`TransportSession::send_clipboard_bulk`], so receivers
    /// need no changes. Before each chunk the yielder picks the chunk size and an optional
    /// yield from this session's live [`TransportStats`], datagram send headroom, and the
    /// yielder's attached `BulkPressureFeed`.
    fn send_clipboard_bulk_paced<'a>(
        &'a self,
        offer_id: u64,
        mime_type: &'a str,
        data: &'a [u8],
        yielder: &'a mut PerPathBulkYielder,
    ) -> impl Future<Output = Result<BulkTransferStats, TransportError>> + Send + 'a;

    /// Receive a low-priority bulk clipboard payload.
    fn recv_clipboard_bulk(
        &self,
    ) -> impl Future<Output = Result<(u64, String, Vec<u8>), TransportError>> + Send;

    /// Close the session gracefully.
    fn close(&self);

    /// Resolves once the session has closed.
    fn closed(&self) -> impl Future<Output = ()> + Send;

    /// Returns `true` if the session is already closed.
    fn is_closed(&self) -> bool;
}

/// Carrier-agnostic pending incoming handshake returned by [`TransportEndpoint::accept_incoming`].
pub trait TransportIncoming:
    IntoFuture<Output = Result<Self::Session, TransportError>> + Send
{
    type Session: TransportSession;

    /// Remote UDP socket address initiating this handshake.
    fn remote_addr(&self) -> SocketAddr;

    /// Refuse the incoming handshake immediately without completing TLS.
    fn refuse(self);
}

/// Carrier-agnostic transport endpoint boundary implemented by [`crate::QuicPeer`].
pub trait TransportEndpoint: Send + Sync {
    type Session: TransportSession;
    type Incoming: TransportIncoming<Session = Self::Session>;

    /// Cryptographic peer identity of this local endpoint.
    fn node_id(&self) -> NodeId;

    /// Currently bound local socket address.
    fn local_addr(&self) -> Result<SocketAddr, TransportError>;

    /// Rebind the underlying socket to a fresh ephemeral port on the same IP family.
    fn rebind(&self) -> Result<(), TransportError>;

    /// Port-preserving async rebind and socket flush for OS sleep/wake and NAT recovery.
    fn rebind_and_flush(&self) -> impl Future<Output = Result<(), TransportError>> + Send;

    /// Accept the next fully authenticated incoming peer session.
    fn accept(&self) -> impl Future<Output = Result<Option<Self::Session>, TransportError>> + Send;

    /// Accept the next pending incoming handshake without awaiting completion inline.
    fn accept_incoming(&self) -> impl Future<Output = Option<Self::Incoming>> + Send;

    /// Dial a remote peer with an explicit [`PathKind`] and [`SessionRole`].
    fn connect_with_role(
        &self,
        addr: SocketAddr,
        path: PathKind,
        role: SessionRole,
    ) -> impl Future<Output = Result<Self::Session, TransportError>> + Send;

    /// Dial a remote peer while pinning its TLS identity to `expected_peer`.
    fn connect_pinned_with_role(
        &self,
        addr: SocketAddr,
        path: PathKind,
        role: SessionRole,
        expected_peer: NodeId,
    ) -> impl Future<Output = Result<Self::Session, TransportError>> + Send;

    /// Close the endpoint and stop accepting new sessions.
    fn close(&self);

    /// Wait until all active connections on this endpoint have flushed close frames and idled.
    fn wait_idle(&self) -> impl Future<Output = ()> + Send;
}

/// Convenience alias matching the transport-modernization spec naming (`TransportPeer`).
pub use TransportEndpoint as TransportPeer;
