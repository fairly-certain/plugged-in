//! Real `quinn` QUIC transport with BBR congestion control, RFC 9221 unreliable
//! datagrams, prioritized control streams, path-aware MTU caps, and `rebind()`
//! for sub-250ms OS sleep/wake recovery.

use std::fmt;
use std::future::{Future, IntoFuture};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use plugged_in_platform::{
    BufferProfile, GrantedBuffers, TrafficClass, apply_udp_qos, tune_udp_buffers,
};
use plugged_in_protocol::{
    ControlMessage, INPUT_EVENT_WIRE_LEN, InputEvent, NetworkPath, PinScheme,
};
use quinn::congestion::{BbrConfig, Controller, ControllerFactory, ControllerMetrics};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{
    AckFrequencyConfig, ClientConfig, Connection, Endpoint, EndpointConfig, MtuDiscoveryConfig,
    RecvStream, SendStream, ServerConfig, TransportConfig, VarInt,
};
use rustls::client::AlwaysResolvesClientRawPublicKeys;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::AlwaysResolvesServerRawPublicKeys;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};
use sha2::{Digest, Sha256};
use socket2::{Domain, Protocol, Socket, Type};
use thiserror::Error;

use crate::bulk::{
    BulkTransferStats, BulkYieldPolicy, PerPathBulkYielder, ResetOnDropSend, StopOnDropRecv,
};
use crate::identity::{DeviceIdentity, is_valid_ml_dsa_65_spki_der};
// Linked only to feature-unify `__rustls-post-quantum-test` onto quinn's `quinn-proto`
// (exposes `HandshakeData::negotiated_key_exchange_group`; see Cargo.toml).
use crate::traits::{
    TransportEndpoint, TransportIncoming, TransportPathStats, TransportSession, TransportStats,
    TransportUdpStats,
};
use quinn_proto as _;

const ALPN_PLUGGED_IN: &[u8] = b"plugged-in/1";

/// Cryptographic peer identity: SHA-256 over the peer's RFC 7250 `ML-DSA-65`
/// `SubjectPublicKeyInfoDer` (pin scheme `spki-v2`, ADR-005).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(pub [u8; 32]);

/// Constant-time (data-independent) equality for 32-byte digests (100% safe Rust).
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

impl NodeId {
    /// SHA-256 over an RFC 7250 `SubjectPublicKeyInfoDer` (`spki-v2`).
    #[must_use]
    pub fn from_spki_der(spki_der: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(spki_der);
        Self(hasher.finalize().into())
    }

    /// Simultaneous-connect tie-breaker: returns `true` if `self` should keep its
    /// outbound connection when dialing `other` concurrently.
    pub fn wins_tie_breaker(&self, other: &Self) -> bool {
        self.0 < other.0
    }

    /// Encode all 32 bytes as a 64-character lowercase hex string for offer/answer signaling.
    #[must_use]
    pub fn to_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        for b in self.0 {
            use fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    /// Decode a 64-character hex SHA-256 fingerprint back into a [`NodeId`].
    pub fn from_hex(hex: &str) -> Result<Self, TransportError> {
        let s = hex.trim();
        if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(TransportError::Config(format!(
                "invalid NodeId hex (expected 64 ASCII hex digits, got {} chars)",
                s.len()
            )));
        }
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
                .map_err(|e| TransportError::Config(format!("invalid NodeId hex: {e}")))?;
        }
        Ok(Self(out))
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in &self.0[..8] {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in &self.0[..8] {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// Network path class governing QUIC MTU discovery and keepalive tuning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathKind {
    /// Direct physical LAN (Ethernet / Wi-Fi): 1500 MTU, allow DPLPMTUD up to 1452.
    DirectLan,
    /// Tailscale WireGuard tunnel (1280 IPv6 floor): cap QUIC MTU at 1232 to avoid blackholes.
    Tailscale,
}

impl PathKind {
    /// Automatically classify a peer IP into [`PathKind::Tailscale`] or [`PathKind::DirectLan`].
    ///
    /// Classifies RFC 6598 CGNAT `100.64.0.0/10` (Tailscale IPv4), Tailscale ULA
    /// `fd7a:115c:a1e0::/48` (IPv6), and IPv4-mapped IPv6 `::ffff:100.64.0.0/10` as
    /// [`PathKind::Tailscale`]; all other addresses classify as [`PathKind::DirectLan`].
    #[must_use]
    pub const fn classify_ip(ip: std::net::IpAddr) -> Self {
        match ip {
            std::net::IpAddr::V4(v4) => {
                let octets = v4.octets();
                if octets[0] == 100 && (octets[1] & 0xC0) == 64 {
                    Self::Tailscale
                } else {
                    Self::DirectLan
                }
            }
            std::net::IpAddr::V6(v6) => {
                let segs = v6.segments();
                if segs[0] == 0xfd7a && segs[1] == 0x115c && segs[2] == 0xa1e0 {
                    Self::Tailscale
                } else if segs[0] == 0
                    && segs[1] == 0
                    && segs[2] == 0
                    && segs[3] == 0
                    && segs[4] == 0
                    && segs[5] == 0xffff
                {
                    let o0 = (segs[6] >> 8) as u8;
                    let o1 = (segs[6] & 0xff) as u8;
                    if o0 == 100 && (o1 & 0xC0) == 64 {
                        Self::Tailscale
                    } else {
                        Self::DirectLan
                    }
                } else {
                    Self::DirectLan
                }
            }
        }
    }
}

/// Role of a QUIC connection governing local datagram send-buffer sizing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum SessionRole {
    /// Interactive input & control plane (generous buffer, never drops locally).
    #[default]
    Input,
    /// Real-time 120Hz video stream: tiny 48 KB send buffer (~2–3 frames) so stale video
    /// is dropped locally at the sender instead of poisoning bottleneck queues on collapse.
    Media,
}

/// Crate-owned opaque error for QUIC endpoint dial/connect setup failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectFailure {
    message: String,
}

impl ConnectFailure {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for ConnectFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ConnectFailure {}

/// Crate-owned opaque error for active QUIC connection and handshake failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionFailure {
    message: String,
    rebind_candidate: bool,
}

impl ConnectionFailure {
    pub fn new(message: impl Into<String>, rebind_candidate: bool) -> Self {
        Self {
            message: message.into(),
            rebind_candidate,
        }
    }

    fn from_quinn(err: quinn::ConnectionError) -> Self {
        let rebind_candidate = matches!(
            err,
            quinn::ConnectionError::TimedOut
                | quinn::ConnectionError::Reset
                | quinn::ConnectionError::LocallyClosed
        );
        Self {
            message: err.to_string(),
            rebind_candidate,
        }
    }

    /// Returns `true` when this connection failure reflects a network timeout, reset, or
    /// local close (and never a TLS certificate / pin verification failure).
    #[must_use]
    pub const fn is_rebind_candidate(&self) -> bool {
        self.rebind_candidate
    }

    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for ConnectionFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ConnectionFailure {}

/// Crate-owned opaque error for non-MTU unreliable datagram send failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatagramSendFailure {
    message: String,
}

impl DatagramSendFailure {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for DatagramSendFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for DatagramSendFailure {}

/// Crate-owned opaque error for reliable stream write failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamWriteFailure {
    message: String,
}

impl StreamWriteFailure {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for StreamWriteFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for StreamWriteFailure {}

/// Crate-owned opaque error for reliable stream read failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamReadFailure {
    message: String,
}

impl StreamReadFailure {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for StreamReadFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for StreamReadFailure {}

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TLS error: {0}")]
    Tls(#[from] rustls::Error),
    #[error("identity error: {0}")]
    Identity(String),
    #[error("QUIC connect error: {0}")]
    Connect(ConnectFailure),
    #[error("QUIC connection error: {0}")]
    Connection(ConnectionFailure),
    #[error("QUIC datagram send error: {0}")]
    Datagram(DatagramSendFailure),
    #[error(
        "datagram payload ({attempted} bytes) exceeds peer max_datagram_size ({max_allowed:?})"
    )]
    OversizedDatagram {
        attempted: usize,
        max_allowed: Option<usize>,
    },
    #[error("QUIC stream write error: {0}")]
    Write(StreamWriteFailure),
    #[error("QUIC stream read error: {0}")]
    Read(StreamReadFailure),
    #[error("protocol serialization error: {0}")]
    Postcard(#[from] postcard::Error),
    #[error("invalid input datagram payload")]
    InvalidDatagram,
    #[error("QUIC dial timed out: {0}")]
    DialTimeout(String),
    #[error("QUIC config error: {0}")]
    Config(String),
    /// A bulk clipboard stream was cancelled by policy (ADR-006 `HardNoRelay` relay entry)
    /// on either side: `RESET_STREAM` / `STOP_SENDING` with
    /// [`crate::bulk::BULK_POLICY_CANCEL_CODE`], or a local cancel. Retryable: wait for the
    /// relay clamp to lift and start a fresh transfer.
    #[error("bulk clipboard stream cancelled by relay policy")]
    BulkCancelled,
}

impl TransportError {
    fn from_connect_error(err: quinn::ConnectError) -> Self {
        Self::Connect(ConnectFailure::new(err.to_string()))
    }

    pub(crate) fn from_connection_error(err: quinn::ConnectionError) -> Self {
        Self::Connection(ConnectionFailure::from_quinn(err))
    }

    fn from_write_error(err: quinn::WriteError) -> Self {
        Self::Write(StreamWriteFailure::new(err.to_string()))
    }

    fn from_read_to_end_error(err: quinn::ReadToEndError) -> Self {
        Self::Read(StreamReadFailure::new(err.to_string()))
    }

    fn from_read_exact_error(err: quinn::ReadExactError) -> Self {
        Self::Read(StreamReadFailure::new(err.to_string()))
    }

    /// Bulk-stream write error: a peer `STOP_SENDING` with the policy cancel code maps to
    /// [`Self::BulkCancelled`].
    pub(crate) fn from_bulk_write_error(err: quinn::WriteError) -> Self {
        match err {
            quinn::WriteError::Stopped(code) if crate::bulk::is_bulk_cancel_code(code) => {
                Self::BulkCancelled
            }
            other => Self::from_write_error(other),
        }
    }

    /// Bulk-stream read error: a peer `RESET_STREAM` with the policy cancel code maps to
    /// [`Self::BulkCancelled`].
    fn from_bulk_read_error(err: quinn::ReadError) -> Self {
        match err {
            quinn::ReadError::Reset(code) if crate::bulk::is_bulk_cancel_code(code) => {
                Self::BulkCancelled
            }
            other => Self::Read(StreamReadFailure::new(other.to_string())),
        }
    }

    pub(crate) fn from_bulk_read_exact_error(err: quinn::ReadExactError) -> Self {
        match err {
            quinn::ReadExactError::ReadError(e) => Self::from_bulk_read_error(e),
            other => Self::from_read_exact_error(other),
        }
    }

    /// `true` for a retryable bulk clipboard policy cancellation (either side).
    #[must_use]
    pub fn is_bulk_policy_cancelled(&self) -> bool {
        matches!(self, Self::BulkCancelled)
    }

    /// Returns `true` when this failure indicates a stale socket, network change, sleep/wake
    /// blackhole, or unreachable route where calling [`QuicPeer::rebind_ephemeral`] can recover
    /// connectivity without tearing down the peer's TLS identity.
    ///
    /// Explicitly excludes TLS/crypto errors so certificate pin mismatches never trigger rebind.
    #[must_use]
    pub fn is_network_rebind_candidate(&self) -> bool {
        match self {
            Self::Io(_) | Self::Connect(_) | Self::DialTimeout(_) => true,
            Self::Connection(conn_err) => conn_err.is_rebind_candidate(),
            _ => false,
        }
    }
}

fn send_datagram_checked(conn: &Connection, payload: Bytes) -> Result<(), TransportError> {
    let attempted = payload.len();
    conn.send_datagram(payload).map_err(|err| match err {
        quinn::SendDatagramError::TooLarge => TransportError::OversizedDatagram {
            attempted,
            max_allowed: conn.max_datagram_size(),
        },
        quinn::SendDatagramError::ConnectionLost(conn_err) => {
            TransportError::from_connection_error(conn_err)
        }
        other => TransportError::Datagram(DatagramSendFailure::new(other.to_string())),
    })
}

fn initial_network_path(remote_addr: SocketAddr, configured_path: PathKind) -> NetworkPath {
    if PathKind::classify_ip(canonical_socket_addr(remote_addr).ip()) == PathKind::Tailscale
        || configured_path == PathKind::Tailscale
    {
        NetworkPath::TailscaleDirect
    } else {
        NetworkPath::DirectLan
    }
}

fn ensure_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

const MEDIA_SEND_BUF_DIRECT_LAN: usize = 512 * 1024;
const MEDIA_SEND_BUF_TAILSCALE: usize = 256 * 1024;

fn media_datagram_send_buffer_size(path: PathKind) -> usize {
    match path {
        PathKind::DirectLan => MEDIA_SEND_BUF_DIRECT_LAN,
        PathKind::Tailscale => MEDIA_SEND_BUF_TAILSCALE,
    }
}

/// Large window returned while closing so `quinn-proto` cannot block `CONNECTION_CLOSE` behind
/// queued outgoing datagrams or pacing (exceeds `u32::MAX`, which disables `quinn-proto`'s pacer).
const CLOSING_BYPASS_WINDOW: u64 = 1 << 40;

/// Wraps Quinn's default BBR controller so `CONNECTION_CLOSE` is never starved by congestion
/// control or pacing when a connection or endpoint shuts down with queued outgoing datagrams.
///
/// Upstream `quinn-proto` 0.11.19 checks `cwnd` and pacing in `poll_transmit` whenever
/// `can_send_1rtt()` is true (including queued unreliable datagrams), even after `close_inner()`
/// has transitioned to `State::Closed` and stopped loss detection. Returning
/// [`CLOSING_BYPASS_WINDOW`] once `conn_closing` or `endpoint_closing` is set lets the close
/// frame bypass both checks before `Timer::Close` drains the connection.
///
/// It also keeps the window from falling below `min_window` ([`media_min_window`]) while the peer
/// answers. Once it has been silent for [`PEER_SILENT_AFTER`], more data only delays finding out
/// why: each packet sent puts off the probe that detects a path that swallows full-size packets.
struct CloseBypassBbr {
    inner: Box<dyn Controller>,
    min_window: u64,
    /// When the first packet not yet followed by an acknowledgement was sent.
    unanswered_since: Option<std::time::Instant>,
    peer_silent: bool,
    conn_closing: Arc<AtomicBool>,
    endpoint_closing: Arc<AtomicBool>,
}

impl Controller for CloseBypassBbr {
    fn on_sent(&mut self, now: std::time::Instant, bytes: u64, last_packet_number: u64) {
        let since = *self.unanswered_since.get_or_insert(now);
        self.peer_silent = now.saturating_duration_since(since) >= PEER_SILENT_AFTER;
        self.inner.on_sent(now, bytes, last_packet_number);
    }

    fn on_ack(
        &mut self,
        now: std::time::Instant,
        sent: std::time::Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        self.unanswered_since = None;
        self.peer_silent = false;
        self.inner.on_ack(now, sent, bytes, app_limited, rtt);
    }

    fn on_end_acks(
        &mut self,
        now: std::time::Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.inner
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
    }

    fn on_congestion_event(
        &mut self,
        now: std::time::Instant,
        sent: std::time::Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.inner
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.inner.on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        if self.conn_closing.load(Ordering::Acquire)
            || self.endpoint_closing.load(Ordering::Acquire)
        {
            CLOSING_BYPASS_WINDOW
        } else {
            let min_window = if self.peer_silent { 0 } else { self.min_window };
            self.inner.window().max(min_window)
        }
    }

    fn metrics(&self) -> ControllerMetrics {
        self.inner.metrics()
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            inner: self.inner.clone_box(),
            min_window: self.min_window,
            unanswered_since: self.unanswered_since,
            peer_silent: self.peer_silent,
            conn_closing: Arc::clone(&self.conn_closing),
            endpoint_closing: Arc::clone(&self.endpoint_closing),
        })
    }

    fn initial_window(&self) -> u64 {
        self.inner.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}

/// A peer on a LAN acknowledges within 10 ms or so, also while BBR drains the connection.
const PEER_SILENT_AFTER: Duration = Duration::from_millis(100);

/// The least that live video on a LAN may have in flight, whatever BBR makes of the link.
///
/// BBR drains the connection for 200 ms whenever ten seconds pass without a new lowest round trip,
/// and reads a sender that mostly waits for its next frame as a slow link. Measured on Wi-Fi with
/// no delay over 55 ms, that cut the window to 5 KB every ten seconds or so and held it near 45 KB
/// for seventeen seconds. A P-frame is given up on after 75 ms, so each time cost several frames
/// and a full picture. `LiveVideoAbr` already keeps the bitrate within what the link carries.
///
/// 1 MiB is a full picture at 35 Mbps. Slower paths keep BBR's own window: there it is what stops
/// video from filling a queue it shares.
const fn media_min_window(path: PathKind, role: SessionRole) -> u64 {
    match (path, role) {
        (PathKind::DirectLan, SessionRole::Media) => 1024 * 1024,
        (PathKind::DirectLan, SessionRole::Input) | (PathKind::Tailscale, _) => 0,
    }
}

struct CloseBypassBbrFactory {
    bbr: Arc<BbrConfig>,
    min_window: u64,
    conn_closing: Arc<AtomicBool>,
    endpoint_closing: Arc<AtomicBool>,
}

impl ControllerFactory for CloseBypassBbrFactory {
    fn build(self: Arc<Self>, now: std::time::Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(CloseBypassBbr {
            inner: Arc::clone(&self.bbr).build(now, current_mtu),
            min_window: self.min_window,
            unanswered_since: None,
            peer_silent: false,
            conn_closing: Arc::clone(&self.conn_closing),
            endpoint_closing: Arc::clone(&self.endpoint_closing),
        })
    }
}

fn build_transport_config(
    path: PathKind,
    role: SessionRole,
    conn_closing: Arc<AtomicBool>,
    endpoint_closing: Arc<AtomicBool>,
) -> Arc<TransportConfig> {
    let mut cfg = TransportConfig::default();
    // BBR avoids Cubic bufferbloat starving mouse/touch datagrams during bulk clipboard transfers.
    // Preserve Quinn's default BBR initial window (200 * 1200 = 240 KB in quinn-proto 0.11) so
    // ~200 KB startup IDRs are never throttled by an artificially shrunk cwnd.
    cfg.congestion_controller_factory(Arc::new(CloseBypassBbrFactory {
        bbr: Arc::new(BbrConfig::default()),
        min_window: media_min_window(path, role),
        conn_closing,
        endpoint_closing,
    }));
    // Path-aware initial_rtt: 5ms on Direct LAN, 25ms on Tailscale (avoids premature WAN PTOs).
    let init_rtt = match path {
        PathKind::DirectLan => Duration::from_millis(5),
        PathKind::Tailscale => Duration::from_millis(25),
    };
    cfg.initial_rtt(init_rtt);

    match role {
        SessionRole::Input => {
            cfg.datagram_send_buffer_size(1024 * 1024);
            // Force immediate peer ACK within 2ms to slash control/auth PTO tail by ~23ms.
            let mut ack = AckFrequencyConfig::default();
            ack.ack_eliciting_threshold(VarInt::from_u32(0));
            ack.max_ack_delay(Some(Duration::from_millis(2)));
            ack.reordering_threshold(VarInt::from_u32(1));
            cfg.ack_frequency_config(Some(ack));
        }
        SessionRole::Media => {
            // Path-aware send buffer: 512 KiB on Direct LAN absorbs 4K / high-entropy VideoToolbox
            // IDRs (255–380 KB) without overflowing localhost/LAN send buffers, while 256 KiB on
            // Tailscale/WAN covers 1 BDP at 35 Mbps x 55 ms (~241 KiB) and absorbs ~205 KB startup
            // IDRs without stalling `media_send` (stale P-frames stay bounded by `media_send`'s
            // adaptive deadline and ABR queue control).
            let media_send_buf = media_datagram_send_buffer_size(path);
            cfg.datagram_send_buffer_size(media_send_buf);
            // Unreliable video datagrams are never retransmitted: relax reorder thresholds so
            // wireless jitter does not trigger false BBR loss/Conservation, and cut reverse ACK
            // airtime ~4x.
            cfg.packet_threshold(24);
            cfg.time_threshold(1.75);
            let mut ack = AckFrequencyConfig::default();
            ack.ack_eliciting_threshold(VarInt::from_u32(8));
            ack.max_ack_delay(Some(Duration::from_millis(10)));
            ack.reordering_threshold(VarInt::from_u32(0));
            cfg.ack_frequency_config(Some(ack));
        }
    }

    cfg.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
    match role {
        SessionRole::Input => {
            // Fast dead-peer detection (<=4s even on hard crash/SIGKILL) while costing <100 B/s.
            cfg.keep_alive_interval(Some(Duration::from_secs(1)));
            cfg.max_idle_timeout(Some(
                Duration::from_secs(4)
                    .try_into()
                    .expect("valid idle timeout"),
            ));
        }
        SessionRole::Media => {
            cfg.keep_alive_interval(Some(Duration::from_secs(5)));
            cfg.max_idle_timeout(Some(
                Duration::from_secs(15)
                    .try_into()
                    .expect("valid idle timeout"),
            ));
        }
    }

    match path {
        PathKind::Tailscale => {
            // Tailscale's 1280 MTU floor: disable DPLPMTUD probes above 1200 to prevent drops.
            cfg.initial_mtu(1200);
            cfg.mtu_discovery_config(None);
        }
        PathKind::DirectLan => {
            cfg.initial_mtu(1200);
            let mut mtu = MtuDiscoveryConfig::default();
            mtu.upper_bound(1452);
            cfg.mtu_discovery_config(Some(mtu));
        }
    }

    Arc::new(cfg)
}

const RETIRED_CERT_V1: &str =
    "pin scheme cert-v1 (X.509) is retired; spki-v2 RFC 7250 ML-DSA-65 RPK is required";

fn verify_ml_dsa_65_tls13_signature(
    provider: &rustls::crypto::CryptoProvider,
    message: &[u8],
    spki: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, rustls::Error> {
    if dss.scheme != SignatureScheme::ML_DSA_65 {
        return Err(rustls::Error::General(format!(
            "TLS 1.3 handshake signature scheme {:?} rejected: only ML_DSA_65 is accepted",
            dss.scheme
        )));
    }
    if !is_valid_ml_dsa_65_spki_der(spki.as_ref()) {
        return Err(rustls::Error::General(
            "peer credential is not a valid ML-DSA-65 SubjectPublicKeyInfoDer".into(),
        ));
    }
    rustls::crypto::verify_tls13_signature_with_raw_key(
        message,
        &SubjectPublicKeyInfoDer::from(spki.as_ref()),
        dss,
        &provider.signature_verification_algorithms,
    )
}

fn tls12_disabled() -> rustls::Error {
    rustls::Error::General("TLS 1.2 is disabled on plugged-in transport".into())
}

/// Client-side verifier for the server's RFC 7250 `ML-DSA-65` Raw Public Key.
///
/// Accepts only an exact `ML-DSA-65` `SubjectPublicKeyInfoDer` (X.509 certificates and chains are
/// rejected), optionally pins it in constant time to `expected_peer` (`spki-v2`), and verifies
/// TLS 1.3 `CertificateVerify` signatures with `ML_DSA_65` only. TLS 1.2 always fails closed.
#[derive(Debug)]
struct PeerCertVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
    pin_scheme: PinScheme,
    expected_peer: Option<NodeId>,
}

impl ServerCertVerifier for PeerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if self.pin_scheme != PinScheme::SpkiDerSha256V2 {
            return Err(rustls::Error::General(RETIRED_CERT_V1.into()));
        }
        if !intermediates.is_empty() {
            return Err(rustls::Error::General(
                "RFC 7250 RPK must not include intermediate certificates".into(),
            ));
        }
        if !is_valid_ml_dsa_65_spki_der(end_entity.as_ref()) {
            return Err(rustls::Error::General(
                "peer credential is not a valid ML-DSA-65 SubjectPublicKeyInfoDer (X.509 certs are rejected)"
                    .into(),
            ));
        }
        if let Some(expected) = self.expected_peer {
            let actual = NodeId::from_spki_der(end_entity.as_ref());
            if !ct_eq_32(&actual.0, &expected.0) {
                return Err(rustls::Error::General(format!(
                    "peer spki-v2 NodeId mismatch: expected {expected}, got {actual}"
                )));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(tls12_disabled())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_ml_dsa_65_tls13_signature(&self.provider, message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ML_DSA_65]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ArmedPin {
    pin_scheme: PinScheme,
    expected_client: NodeId,
}

/// Handle used to arm a late-armed mutually-pinned QUIC listener once the peer's
/// expected `(PinScheme, NodeId)` arrives out-of-band (e.g. `ViewerSessionGrant`, ADR-004 §2).
///
/// Until [`LateArmedPinHandle::arm`] is called, the bound listener refuses all incoming
/// QUIC handshakes without completing TLS.
#[derive(Clone, Debug)]
pub struct LateArmedPinHandle {
    state: Arc<OnceLock<ArmedPin>>,
}

impl LateArmedPinHandle {
    /// Arm the listener with the expected client pin scheme and [`NodeId`].
    ///
    /// Single-use: subsequent calls return `Err(TransportError::Config(_))`.
    pub fn arm(
        &self,
        pin_scheme: PinScheme,
        expected_client: NodeId,
    ) -> Result<(), TransportError> {
        self.state
            .set(ArmedPin {
                pin_scheme,
                expected_client,
            })
            .map_err(|_| {
                TransportError::Config("late-armed mutual pin handle is already armed".into())
            })
    }

    /// Returns `true` once [`Self::arm`] has been called.
    #[must_use]
    pub fn is_armed(&self) -> bool {
        self.state.get().is_some()
    }

    /// Returns the armed `(PinScheme, NodeId)` pair, if already armed.
    #[must_use]
    pub fn armed_pin(&self) -> Option<(PinScheme, NodeId)> {
        self.state.get().map(|p| (p.pin_scheme, p.expected_client))
    }
}

/// Server-side client credential policy. Every `QuicPeer` listener requires an RFC 7250
/// `ML-DSA-65` client RPK (rustls aborts RPK clients against `with_no_client_auth()` servers with
/// `IncorrectCertificateTypeExtension`), so "unpinned" listeners use [`ClientPinPolicy::AnyRpk`].
#[derive(Debug)]
enum ClientPinPolicy {
    /// Accept any valid `ML-DSA-65` RPK (identity is authenticated later, e.g. via Tailscale).
    AnyRpk,
    Fixed {
        pin_scheme: PinScheme,
        expected_client: NodeId,
    },
    LateArmed(Arc<OnceLock<ArmedPin>>),
}

/// Server-side client verifier enforcing RFC 7250 `ML-DSA-65` RPK client authentication with
/// optional constant-time `spki-v2` pinning; fails closed when a late-armed pin is not yet armed
/// or when the retired `cert-v1` scheme is requested.
#[derive(Debug)]
struct PeerClientCertVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
    policy: ClientPinPolicy,
}

impl PeerClientCertVerifier {
    fn resolve_expected_pin(&self) -> Result<Option<(PinScheme, NodeId)>, rustls::Error> {
        match &self.policy {
            ClientPinPolicy::AnyRpk => Ok(None),
            ClientPinPolicy::Fixed {
                pin_scheme,
                expected_client,
            } => Ok(Some((*pin_scheme, *expected_client))),
            ClientPinPolicy::LateArmed(lock) => lock
                .get()
                .map(|p| Some((p.pin_scheme, p.expected_client)))
                .ok_or_else(|| {
                    rustls::Error::General(
                        "late-armed client verifier rejected handshake before arming".into(),
                    )
                }),
        }
    }
}

impl ClientCertVerifier for PeerClientCertVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        if !intermediates.is_empty() {
            return Err(rustls::Error::General(
                "RFC 7250 RPK must not include intermediate certificates".into(),
            ));
        }
        if !is_valid_ml_dsa_65_spki_der(end_entity.as_ref()) {
            return Err(rustls::Error::General(
                "client credential is not a valid ML-DSA-65 SubjectPublicKeyInfoDer (X.509 certs are rejected)"
                    .into(),
            ));
        }
        let Some((pin_scheme, expected_client)) = self.resolve_expected_pin()? else {
            return Ok(ClientCertVerified::assertion());
        };
        if pin_scheme != PinScheme::SpkiDerSha256V2 {
            return Err(rustls::Error::General(RETIRED_CERT_V1.into()));
        }
        let actual = NodeId::from_spki_der(end_entity.as_ref());
        if !ct_eq_32(&actual.0, &expected_client.0) {
            return Err(rustls::Error::General(format!(
                "client spki-v2 NodeId mismatch: expected {expected_client}, got {actual}"
            )));
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(tls12_disabled())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_ml_dsa_65_tls13_signature(&self.provider, message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ML_DSA_65]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// Production TLS 1.3-only server config: RFC 7250 `ML-DSA-65` RPK server credential, mandatory
/// RPK client auth, `plugged-in/1` ALPN, and 0-RTT disabled.
fn build_server_tls_config(
    identity: &DeviceIdentity,
    client_pin_policy: ClientPinPolicy,
) -> Result<rustls::ServerConfig, TransportError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let certified_key = identity.certified_key(&provider)?;
    let client_verifier = Arc::new(PeerClientCertVerifier {
        provider: Arc::clone(&provider),
        policy: client_pin_policy,
    });
    let mut server_tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(client_verifier)
        .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(
            certified_key,
        )));
    server_tls.alpn_protocols = vec![ALPN_PLUGGED_IN.to_vec()];
    // Disable 0-RTT early data: input/control messages lack application-level replay semantics.
    server_tls.max_early_data_size = 0;
    Ok(server_tls)
}

/// Production TLS 1.3-only client config: RFC 7250 `ML-DSA-65` RPK client credential, RPK-only
/// server verification (optionally pinned), `plugged-in/1` ALPN, and 0-RTT disabled.
fn build_client_tls_config(
    identity: &DeviceIdentity,
    pin_scheme: PinScheme,
    expected_peer: Option<NodeId>,
) -> Result<rustls::ClientConfig, TransportError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let certified_key = identity.certified_key(&provider)?;
    let verifier = Arc::new(PeerCertVerifier {
        provider: Arc::clone(&provider),
        pin_scheme,
        expected_peer,
    });
    let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(
            certified_key,
        )));
    client_tls.alpn_protocols = vec![ALPN_PLUGGED_IN.to_vec()];
    // Disable 0-RTT early data (retain TLS 1.3 1-RTT session resumption).
    client_tls.enable_early_data = false;
    Ok(client_tls)
}

/// Address families a bound UDP socket can actually send to and receive from.
///
/// A wildcard `[::]` socket with `IPV6_V6ONLY = false` is [`SocketAddressFamily::DualStack`]
/// and serves IPv4 peers through IPv4-mapped IPv6 (`::ffff:a.b.c.d`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketAddressFamily {
    /// `AF_INET` socket: IPv4 peers only.
    Ipv4Only,
    /// `AF_INET6` socket with `IPV6_V6ONLY = true` (or bound to a specific IPv6 address).
    Ipv6Only,
    /// Wildcard `AF_INET6` socket with `IPV6_V6ONLY = false`: IPv4 and IPv6 peers.
    DualStack,
}

impl SocketAddressFamily {
    /// `true` when the socket can reach IPv4 peers.
    #[must_use]
    pub const fn supports_ipv4(self) -> bool {
        matches!(self, Self::Ipv4Only | Self::DualStack)
    }

    /// `true` when the socket can reach native IPv6 peers.
    #[must_use]
    pub const fn supports_ipv6(self) -> bool {
        matches!(self, Self::Ipv6Only | Self::DualStack)
    }

    /// `true` when the socket can reach `ip`. IPv4-mapped IPv6 (`::ffff:a.b.c.d`) counts as IPv4.
    #[must_use]
    pub const fn supports_ip(self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(_) => self.supports_ipv4(),
            IpAddr::V6(v6) => {
                if v6.to_ipv4_mapped().is_some() {
                    self.supports_ipv4()
                } else {
                    self.supports_ipv6()
                }
            }
        }
    }
}

/// Collapse an IPv4-mapped IPv6 socket address (`[::ffff:a.b.c.d]:p`, as reported by a
/// dual-stack socket for IPv4 peers) to its canonical IPv4 form (`a.b.c.d:p`).
fn canonical_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => addr,
        },
        SocketAddr::V4(_) => addr,
    }
}

/// Rewrite a dial target into the form a socket of `family` can send to.
///
/// - [`SocketAddressFamily::DualStack`]: `a.b.c.d:p` becomes `[::ffff:a.b.c.d]:p`.
/// - [`SocketAddressFamily::Ipv4Only`]: `[::ffff:a.b.c.d]:p` becomes `a.b.c.d:p`.
/// - Anything else is returned unchanged.
#[must_use]
pub fn normalize_target_for_socket(addr: SocketAddr, family: SocketAddressFamily) -> SocketAddr {
    match (family, addr) {
        (SocketAddressFamily::DualStack, SocketAddr::V4(v4)) => {
            SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
        }
        (SocketAddressFamily::Ipv4Only, SocketAddr::V6(_)) => canonical_socket_addr(addr),
        _ => addr,
    }
}

/// Wildcard IP to bind for the widest reach: `::` when this host supports dual-stack sockets
/// (`IPV6_V6ONLY = false` sticks on a `[::]` socket), otherwise `0.0.0.0`.
///
/// Probes once per process by binding a throwaway `[::]:0` UDP socket, so hosts with IPv6
/// disabled fall back to IPv4 cleanly.
#[must_use]
pub fn preferred_wildcard_bind_ip() -> IpAddr {
    static PREFERRED: OnceLock<IpAddr> = OnceLock::new();
    *PREFERRED.get_or_init(|| {
        if probe_dual_stack() {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        }
    })
}

fn probe_dual_stack() -> bool {
    let Ok(sock) = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)) else {
        return false;
    };
    if sock.set_only_v6(false).is_err() {
        return false;
    }
    let addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
    sock.bind(&addr.into()).is_ok() && matches!(sock.only_v6(), Ok(false))
}

/// The wildcard address of `family` (`0.0.0.0` or `::`).
const fn wildcard_ip_for(family: SocketAddressFamily) -> IpAddr {
    match family {
        SocketAddressFamily::Ipv4Only => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        SocketAddressFamily::Ipv6Only | SocketAddressFamily::DualStack => {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        }
    }
}

fn bind_udp_socket(
    addr: SocketAddr,
    traffic_class: TrafficClass,
    profile: BufferProfile,
) -> Result<(UdpSocket, GrantedBuffers, SocketAddressFamily), TransportError> {
    bind_udp_socket_as(addr, traffic_class, profile, None)
}

/// Bind a tuned, QoS-tagged UDP socket.
///
/// For a wildcard `[::]` address, `want_dual_stack` selects `IPV6_V6ONLY`: `None` or
/// `Some(true)` tries dual-stack (`IPV6_V6ONLY = false`), `Some(false)` forces IPv6-only.
fn bind_udp_socket_as(
    addr: SocketAddr,
    traffic_class: TrafficClass,
    profile: BufferProfile,
    want_dual_stack: Option<bool>,
) -> Result<(UdpSocket, GrantedBuffers, SocketAddressFamily), TransportError> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = sock.set_reuse_address(true);
    let wildcard_v6 = matches!(addr, SocketAddr::V6(v6) if v6.ip().is_unspecified());
    if wildcard_v6 {
        let _ = sock.set_only_v6(!want_dual_stack.unwrap_or(true));
    }
    sock.bind(&addr.into())?;
    let family = match addr {
        SocketAddr::V4(_) => SocketAddressFamily::Ipv4Only,
        SocketAddr::V6(_) if wildcard_v6 && sock.only_v6().ok() == Some(false) => {
            SocketAddressFamily::DualStack
        }
        SocketAddr::V6(_) => SocketAddressFamily::Ipv6Only,
    };
    let std_sock: UdpSocket = sock.into();
    let granted = tune_udp_buffers(&std_sock, profile);
    let _ = apply_udp_qos(&std_sock, traffic_class);
    Ok((std_sock, granted, family))
}

/// Pending incoming QUIC peer handshake returned by [`QuicPeer::accept_incoming`].
///
/// Implements [`IntoFuture`] resolving to `Result<PeerSession, TransportError>` so callers
/// can drive multiple handshakes concurrently or explicitly refuse overload via
/// [`IncomingPeer::refuse`] without naming any underlying QUIC crate types.
pub struct IncomingPeer {
    inner: quinn::Incoming,
    server_path: PathKind,
    server_role: SessionRole,
    server_crypto: Option<Arc<dyn quinn::crypto::ServerConfig>>,
    endpoint_closing: Arc<AtomicBool>,
    arm_gate: Option<Arc<OnceLock<ArmedPin>>>,
}

impl fmt::Debug for IncomingPeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IncomingPeer")
            .field("remote_addr", &self.inner.remote_address())
            .finish()
    }
}

impl IncomingPeer {
    /// Remote UDP socket address of the peer initiating this QUIC handshake.
    #[must_use]
    ///
    /// IPv4 peers reaching a dual-stack socket are reported in canonical IPv4 form.
    pub fn remote_addr(&self) -> SocketAddr {
        canonical_socket_addr(self.inner.remote_address())
    }

    /// Immediately refuse the incoming QUIC handshake without completing TLS.
    pub fn refuse(self) {
        self.inner.refuse();
    }

    /// Drive the incoming handshake to completion, returning an authenticated [`PeerSession`].
    pub async fn accept(self) -> Result<PeerSession, TransportError> {
        self.await
    }
}

enum IncomingPeerFutureState {
    Refused,
    Failed(Option<TransportError>),
    Accepted {
        connecting: quinn::Connecting,
        server_path: PathKind,
        close_flag: Arc<AtomicBool>,
    },
    Connecting {
        connecting: quinn::IncomingFuture,
        server_path: PathKind,
        close_flag: Arc<AtomicBool>,
    },
}

/// Future returned by `IncomingPeer::into_future()`, resolving to an authenticated [`PeerSession`].
pub struct IncomingPeerFuture {
    state: IncomingPeerFutureState,
}

impl Future for IncomingPeerFuture {
    type Output = Result<PeerSession, TransportError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let (poll_res, server_path, close_flag) = match &mut self.state {
            IncomingPeerFutureState::Refused => {
                return Poll::Ready(Err(TransportError::Connection(ConnectionFailure::new(
                    "incoming QUIC handshake refused: listener pin not yet armed",
                    false,
                ))));
            }
            IncomingPeerFutureState::Failed(err) => {
                return Poll::Ready(Err(err
                    .take()
                    .expect("IncomingPeerFuture polled after completion")));
            }
            IncomingPeerFutureState::Accepted {
                connecting,
                server_path,
                close_flag,
            } => (
                Pin::new(connecting).poll(cx),
                *server_path,
                Arc::clone(close_flag),
            ),
            IncomingPeerFutureState::Connecting {
                connecting,
                server_path,
                close_flag,
            } => (
                Pin::new(connecting).poll(cx),
                *server_path,
                Arc::clone(close_flag),
            ),
        };
        match poll_res {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(conn)) => {
                let network_path = initial_network_path(conn.remote_address(), server_path);
                Poll::Ready(Ok(PeerSession::from_connection_with_close_flag(
                    conn,
                    network_path,
                    close_flag,
                )))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(TransportError::from_connection_error(err))),
        }
    }
}

impl IntoFuture for IncomingPeer {
    type Output = Result<PeerSession, TransportError>;
    type IntoFuture = IncomingPeerFuture;

    fn into_future(self) -> Self::IntoFuture {
        if let Some(gate) = &self.arm_gate
            && gate.get().is_none()
        {
            self.inner.refuse();
            return IncomingPeerFuture {
                state: IncomingPeerFutureState::Refused,
            };
        }
        let close_flag = Arc::new(AtomicBool::new(false));
        let state = if let Some(crypto) = self.server_crypto {
            let mut cfg = ServerConfig::with_crypto(crypto);
            cfg.transport_config(build_transport_config(
                self.server_path,
                self.server_role,
                Arc::clone(&close_flag),
                self.endpoint_closing,
            ));
            cfg.migration(true);
            match self.inner.accept_with(Arc::new(cfg)) {
                Ok(connecting) => IncomingPeerFutureState::Accepted {
                    connecting,
                    server_path: self.server_path,
                    close_flag,
                },
                Err(err) => IncomingPeerFutureState::Failed(Some(
                    TransportError::from_connection_error(err),
                )),
            }
        } else {
            IncomingPeerFutureState::Connecting {
                connecting: self.inner.into_future(),
                server_path: self.server_path,
                close_flag,
            }
        };
        IncomingPeerFuture { state }
    }
}

impl TransportIncoming for IncomingPeer {
    type Session = PeerSession;

    fn remote_addr(&self) -> SocketAddr {
        IncomingPeer::remote_addr(self)
    }

    fn refuse(self) {
        IncomingPeer::refuse(self);
    }
}

/// Symmetric dual-role QUIC endpoint (can accept and dial peers on the same UDP port).
///
/// Every endpoint authenticates with a native RFC 7250 `ML-DSA-65` Raw Public Key
/// ([`DeviceIdentity`]); private key bytes live in zeroizing memory owned by the identity.
pub struct QuicPeer {
    endpoint: Endpoint,
    identity: DeviceIdentity,
    bind_addr: SocketAddr,
    server_path: PathKind,
    server_role: SessionRole,
    server_crypto: Option<Arc<dyn quinn::crypto::ServerConfig>>,
    endpoint_closing: Arc<AtomicBool>,
    traffic_class: TrafficClass,
    buffer_profile: BufferProfile,
    granted_buffers: GrantedBuffers,
    socket_family: SocketAddressFamily,
    late_arm_gate: Option<Arc<OnceLock<ArmedPin>>>,
    client_lan_input: ClientConfig,
    client_lan_media: ClientConfig,
    client_ts_input: ClientConfig,
    client_ts_media: ClientConfig,
}

const fn role_for_profile(buffer_profile: BufferProfile) -> SessionRole {
    match buffer_profile {
        BufferProfile::Media => SessionRole::Media,
        BufferProfile::Input => SessionRole::Input,
    }
}

impl QuicPeer {
    /// Bind a client-only QUIC endpoint (no inbound server listener) with a fresh ephemeral
    /// `ML-DSA-65` RPK identity suitable for mutually-authenticated dialing.
    pub fn bind_client_only(
        bind_addr: SocketAddr,
        traffic_class: TrafficClass,
        buffer_profile: BufferProfile,
    ) -> Result<Self, TransportError> {
        Self::bind_internal(
            bind_addr,
            PathKind::DirectLan,
            traffic_class,
            buffer_profile,
            ClientPinPolicy::AnyRpk,
            SessionRole::Input,
            false,
            DeviceIdentity::generate_ml_dsa_65()?,
        )
    }

    /// Bind a new symmetric QUIC endpoint with a fresh ephemeral `ML-DSA-65` RPK identity.
    pub fn bind(bind_addr: SocketAddr, server_path: PathKind) -> Result<Self, TransportError> {
        Self::bind_with_traffic_class(bind_addr, server_path, TrafficClass::BestEffort)
    }

    /// Bind a new symmetric QUIC endpoint with an explicit OS `TrafficClass`
    /// (`SO_NET_SERVICE_TYPE` on macOS, `IP_TOS`/`SO_PRIORITY` on Linux).
    pub fn bind_with_traffic_class(
        bind_addr: SocketAddr,
        server_path: PathKind,
        traffic_class: TrafficClass,
    ) -> Result<Self, TransportError> {
        let profile = match traffic_class {
            TrafficClass::InteractiveVideo => BufferProfile::Media,
            TrafficClass::BestEffort | TrafficClass::InteractiveVoice => BufferProfile::Input,
        };
        Self::bind_with_options(bind_addr, server_path, traffic_class, profile)
    }

    /// Bind with explicit `TrafficClass` and kernel `BufferProfile` (`Input` vs `Media`).
    pub fn bind_with_options(
        bind_addr: SocketAddr,
        server_path: PathKind,
        traffic_class: TrafficClass,
        buffer_profile: BufferProfile,
    ) -> Result<Self, TransportError> {
        Self::bind_with_identity(
            bind_addr,
            server_path,
            traffic_class,
            buffer_profile,
            DeviceIdentity::generate_ml_dsa_65()?,
        )
    }

    /// Bind a symmetric QUIC endpoint presenting a caller-supplied (e.g. persisted
    /// [`crate::IdentityStore`]) `ML-DSA-65` identity. Accepts any valid `ML-DSA-65` RPK client.
    pub fn bind_with_identity(
        bind_addr: SocketAddr,
        server_path: PathKind,
        traffic_class: TrafficClass,
        buffer_profile: BufferProfile,
        identity: DeviceIdentity,
    ) -> Result<Self, TransportError> {
        Self::bind_internal(
            bind_addr,
            server_path,
            traffic_class,
            buffer_profile,
            ClientPinPolicy::AnyRpk,
            role_for_profile(buffer_profile),
            true,
            identity,
        )
    }

    /// Bind a mutually-authenticated QUIC listener that rejects any connecting client whose
    /// RFC 7250 `ML-DSA-65` SPKI digest (`spki-v2`) does not match `expected_client`.
    pub fn bind_mutual_pinned(
        bind_addr: SocketAddr,
        server_path: PathKind,
        traffic_class: TrafficClass,
        buffer_profile: BufferProfile,
        expected_client: NodeId,
    ) -> Result<Self, TransportError> {
        Self::bind_mutual_pinned_with_identity(
            bind_addr,
            server_path,
            traffic_class,
            buffer_profile,
            expected_client,
            DeviceIdentity::generate_ml_dsa_65()?,
        )
    }

    /// [`Self::bind_mutual_pinned`] presenting a caller-supplied `ML-DSA-65` identity.
    pub fn bind_mutual_pinned_with_identity(
        bind_addr: SocketAddr,
        server_path: PathKind,
        traffic_class: TrafficClass,
        buffer_profile: BufferProfile,
        expected_client: NodeId,
        identity: DeviceIdentity,
    ) -> Result<Self, TransportError> {
        Self::bind_internal(
            bind_addr,
            server_path,
            traffic_class,
            buffer_profile,
            ClientPinPolicy::Fixed {
                pin_scheme: PinScheme::SpkiDerSha256V2,
                expected_client,
            },
            role_for_profile(buffer_profile),
            true,
            identity,
        )
    }

    /// Bind a late-armed mutually-authenticated QUIC listener for reverse-dial flows
    /// (`HostDialsViewer`, ADR-004 §2).
    ///
    /// Any incoming QUIC `Initial` / TLS handshake arriving before
    /// [`LateArmedPinHandle::arm`] is called is immediately refused (`incoming.refuse()`
    /// plus verifier fail-closed rejection) so zero unauthenticated handshakes can complete.
    /// Arming with the retired `cert-v1` scheme fails every handshake closed.
    pub fn bind_late_armed_mutual_pinned(
        bind_addr: SocketAddr,
        server_path: PathKind,
        traffic_class: TrafficClass,
        buffer_profile: BufferProfile,
    ) -> Result<(Self, LateArmedPinHandle), TransportError> {
        let state = Arc::new(OnceLock::new());
        let handle = LateArmedPinHandle {
            state: Arc::clone(&state),
        };
        let peer = Self::bind_internal(
            bind_addr,
            server_path,
            traffic_class,
            buffer_profile,
            ClientPinPolicy::LateArmed(state),
            role_for_profile(buffer_profile),
            true,
            DeviceIdentity::generate_ml_dsa_65()?,
        )?;
        Ok((peer, handle))
    }

    /// Returns `true` if this endpoint is ready to accept pinned peers (always `true` for
    /// non-late-armed listeners; becomes `true` after [`LateArmedPinHandle::arm`] is called).
    #[must_use]
    pub fn is_armed(&self) -> bool {
        self.late_arm_gate
            .as_ref()
            .is_none_or(|gate| gate.get().is_some())
    }

    #[allow(clippy::too_many_arguments)]
    fn bind_internal(
        bind_addr: SocketAddr,
        server_path: PathKind,
        traffic_class: TrafficClass,
        buffer_profile: BufferProfile,
        client_pin_policy: ClientPinPolicy,
        server_role: SessionRole,
        enable_server: bool,
        identity: DeviceIdentity,
    ) -> Result<Self, TransportError> {
        ensure_crypto_provider();

        let late_arm_gate = match &client_pin_policy {
            ClientPinPolicy::LateArmed(state) => Some(Arc::clone(state)),
            _ => None,
        };

        let endpoint_closing = Arc::new(AtomicBool::new(false));
        let (server_crypto, server_cfg) = if enable_server {
            let server_tls = build_server_tls_config(&identity, client_pin_policy)?;
            let quic_server_tls: Arc<dyn quinn::crypto::ServerConfig> = Arc::new(
                QuicServerConfig::try_from(server_tls)
                    .map_err(|e| TransportError::Config(e.to_string()))?,
            );
            let mut cfg = ServerConfig::with_crypto(Arc::clone(&quic_server_tls));
            cfg.transport_config(build_transport_config(
                server_path,
                server_role,
                Arc::new(AtomicBool::new(false)),
                Arc::clone(&endpoint_closing),
            ));
            cfg.migration(true);
            (Some(quic_server_tls), Some(cfg))
        } else {
            (None, None)
        };

        let (std_sock, granted_buffers, socket_family) =
            bind_udp_socket(bind_addr, traffic_class, buffer_profile)?;
        let runtime = quinn::default_runtime()
            .ok_or_else(|| TransportError::Config("no async runtime found".into()))?;
        let endpoint = Endpoint::new(EndpointConfig::default(), server_cfg, std_sock, runtime)?;
        let actual_addr = endpoint.local_addr()?;

        let unpinned = |path, role| {
            Self::make_client_config(
                path,
                role,
                PinScheme::SpkiDerSha256V2,
                None,
                &identity,
                Arc::new(AtomicBool::new(false)),
                Arc::clone(&endpoint_closing),
            )
        };
        let client_lan_input = unpinned(PathKind::DirectLan, SessionRole::Input)?;
        let client_lan_media = unpinned(PathKind::DirectLan, SessionRole::Media)?;
        let client_ts_input = unpinned(PathKind::Tailscale, SessionRole::Input)?;
        let client_ts_media = unpinned(PathKind::Tailscale, SessionRole::Media)?;

        Ok(Self {
            endpoint,
            identity,
            bind_addr: actual_addr,
            server_path,
            server_role,
            server_crypto,
            endpoint_closing,
            traffic_class,
            buffer_profile,
            granted_buffers,
            socket_family,
            late_arm_gate,
            client_lan_input,
            client_lan_media,
            client_ts_input,
            client_ts_media,
        })
    }

    pub const fn granted_buffers(&self) -> GrantedBuffers {
        self.granted_buffers
    }

    /// Address families the bound UDP socket serves (fixed across [`Self::rebind`]).
    #[must_use]
    pub const fn socket_family(&self) -> SocketAddressFamily {
        self.socket_family
    }

    /// `true` when this endpoint can dial and accept IPv4 peers.
    #[must_use]
    pub const fn supports_ipv4(&self) -> bool {
        self.socket_family.supports_ipv4()
    }

    /// `true` when this endpoint can dial and accept native IPv6 peers.
    #[must_use]
    pub const fn supports_ipv6(&self) -> bool {
        self.socket_family.supports_ipv6()
    }

    fn make_client_config(
        path: PathKind,
        role: SessionRole,
        pin_scheme: PinScheme,
        expected_peer: Option<NodeId>,
        identity: &DeviceIdentity,
        conn_closing: Arc<AtomicBool>,
        endpoint_closing: Arc<AtomicBool>,
    ) -> Result<ClientConfig, TransportError> {
        let client_tls = build_client_tls_config(identity, pin_scheme, expected_peer)?;
        let quic_client_tls = QuicClientConfig::try_from(client_tls)
            .map_err(|e| TransportError::Config(e.to_string()))?;
        let mut client_cfg = ClientConfig::new(Arc::new(quic_client_tls));
        client_cfg.transport_config(build_transport_config(
            path,
            role,
            conn_closing,
            endpoint_closing,
        ));
        Ok(client_cfg)
    }

    /// SHA-256 over this endpoint's `ML-DSA-65` `SubjectPublicKeyInfoDer` (`spki-v2`).
    pub const fn node_id(&self) -> NodeId {
        self.identity.node_id()
    }

    /// Pin scheme of this endpoint's [`NodeId`] (always `spki-v2`).
    #[must_use]
    pub const fn pin_scheme(&self) -> PinScheme {
        self.identity.pin_scheme()
    }

    /// Exact 1974-byte RFC 7250 `ML-DSA-65` `SubjectPublicKeyInfoDer` presented to peers.
    #[must_use]
    pub fn spki_der(&self) -> &[u8] {
        self.identity.spki_der()
    }

    /// Key generation counter of the presented identity.
    #[must_use]
    pub const fn rotation_epoch(&self) -> u64 {
        self.identity.rotation_epoch()
    }

    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.endpoint.local_addr()?)
    }

    /// Bind a replacement socket on `addr` that keeps this endpoint's [`SocketAddressFamily`].
    ///
    /// Re-applies `IPV6_V6ONLY`, `SO_NET_SERVICE_TYPE` / `IP_TOS` and the kernel buffer profile.
    /// Fails when the OS would hand back a socket of a different family, so advertised
    /// candidates of the original family never go dead silently.
    fn bind_replacement_socket(&self, addr: SocketAddr) -> Result<UdpSocket, TransportError> {
        let want_dual_stack = match self.socket_family {
            SocketAddressFamily::DualStack => Some(true),
            SocketAddressFamily::Ipv6Only => Some(false),
            SocketAddressFamily::Ipv4Only => None,
        };
        let (socket, _, family) = bind_udp_socket_as(
            addr,
            self.traffic_class,
            self.buffer_profile,
            want_dual_stack,
        )?;
        if family != self.socket_family {
            return Err(TransportError::Config(format!(
                "rebind on {addr} produced a {family:?} socket, expected {:?}",
                self.socket_family
            )));
        }
        Ok(socket)
    }

    /// Bind a fresh ephemeral socket on this endpoint's IP, or on the family wildcard
    /// (`0.0.0.0` / `[::]`) when that specific IP has vanished (`AddrNotAvailable`).
    fn bind_fresh_ephemeral(&self) -> Result<UdpSocket, TransportError> {
        let fresh_addr = SocketAddr::new(self.bind_addr.ip(), 0);
        match self.bind_replacement_socket(fresh_addr) {
            Err(TransportError::Io(err))
                if err.kind() == std::io::ErrorKind::AddrNotAvailable
                    && !self.bind_addr.ip().is_unspecified() =>
            {
                let wildcard = SocketAddr::new(wildcard_ip_for(self.socket_family), 0);
                self.bind_replacement_socket(wildcard)
            }
            other => other,
        }
    }

    /// Rebind the underlying UDP socket to a fresh ephemeral port on the same IP
    /// family (call immediately on macOS/iOS/Linux sleep-wake or network interface
    /// change to clear zombie OS sockets and trigger seamless QUIC migration in <10ms).
    ///
    /// Keeps [`Self::socket_family`]: a dual-stack `[::]` socket is rebound dual-stack. When a
    /// specific bind IP has disappeared, falls back to the wildcard of the same family.
    pub fn rebind(&self) -> Result<(), TransportError> {
        let socket = self.bind_fresh_ephemeral()?;
        self.endpoint.rebind(socket)?;
        Ok(())
    }

    /// Zero-overlap **port-preserving** async rebind for double-NAT conntrack survival:
    /// 1. Swaps the endpoint through two temporary ephemeral sockets. `quinn` keeps the most
    ///    recent previous socket alive until traffic reaches the new one, so the second swap is
    ///    what makes it release the old fd deterministically, even on an idle endpoint.
    /// 2. Re-binds the exact previous local port (without `SO_REUSEPORT` overlap bugs on macOS)
    ///    on the IP chosen in step 1 (the original IP, or the family wildcard if it vanished)
    ///    and swaps it back in, falling back cleanly to the fresh ephemeral socket if the port
    ///    was claimed by another process.
    ///
    /// Every swap re-applies dual-stack `IPV6_V6ONLY = false`, QoS marking and buffer tuning.
    pub async fn rebind_and_flush(&self) -> Result<(), TransportError> {
        let prev_addr = self.endpoint.local_addr().unwrap_or(self.bind_addr);
        self.rebind()?;
        self.rebind()?;
        let step_one_ip = self
            .endpoint
            .local_addr()
            .map_or_else(|_| prev_addr.ip(), |addr| addr.ip());
        let target = SocketAddr::new(step_one_ip, prev_addr.port());
        // Yield briefly so connection tasks process the rebind and drop their old fd handles.
        for _ in 0..5 {
            tokio::task::yield_now().await;
            if let Ok(same_port_sock) = self.bind_replacement_socket(target) {
                self.endpoint.rebind(same_port_sock)?;
                tokio::task::yield_now().await;
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        // Fallback: keep the fresh ephemeral socket already bound in step 1.
        Ok(())
    }

    /// Rebind explicitly to a fresh ephemeral port (forces QUIC connection migration).
    pub fn rebind_ephemeral(&self) -> Result<(), TransportError> {
        self.rebind()
    }

    /// Accept the next incoming QUIC peer session (waits for the full TLS 1.3 handshake
    /// and peer transport parameters so `send_input_datagram` is immediately valid; 0-RTT
    /// early data is disabled).
    ///
    /// For late-armed listeners created with [`Self::bind_late_armed_mutual_pinned`], any
    /// incoming handshake arriving before [`LateArmedPinHandle::arm`] is immediately refused
    /// (`incoming.refuse()`) without completing TLS.
    pub async fn accept(&self) -> Result<Option<PeerSession>, TransportError> {
        loop {
            let Some(incoming) = self.endpoint.accept().await else {
                return Ok(None);
            };
            if !self.is_armed() {
                incoming.refuse();
                continue;
            }
            let close_flag = Arc::new(AtomicBool::new(false));
            let conn = if let Some(crypto) = &self.server_crypto {
                let mut cfg = ServerConfig::with_crypto(Arc::clone(crypto));
                cfg.transport_config(build_transport_config(
                    self.server_path,
                    self.server_role,
                    Arc::clone(&close_flag),
                    Arc::clone(&self.endpoint_closing),
                ));
                cfg.migration(true);
                incoming
                    .accept_with(Arc::new(cfg))
                    .map_err(TransportError::from_connection_error)?
                    .await
                    .map_err(TransportError::from_connection_error)?
            } else {
                incoming
                    .await
                    .map_err(TransportError::from_connection_error)?
            };
            let network_path = initial_network_path(conn.remote_address(), self.server_path);
            return Ok(Some(PeerSession::from_connection_with_close_flag(
                conn,
                network_path,
                close_flag,
            )));
        }
    }

    /// Accept the next pending incoming QUIC handshake without awaiting completion inline,
    /// allowing callers to drive multiple handshakes concurrently so one stalled LAN host
    /// cannot head-of-line block an authenticated peer.
    ///
    /// For late-armed listeners created with [`Self::bind_late_armed_mutual_pinned`], any
    /// incoming handshake arriving before [`LateArmedPinHandle::arm`] is immediately refused.
    pub async fn accept_incoming(&self) -> Option<IncomingPeer> {
        loop {
            let incoming = self.endpoint.accept().await?;
            if !self.is_armed() {
                incoming.refuse();
                continue;
            }
            return Some(IncomingPeer {
                inner: incoming,
                server_path: self.server_path,
                server_role: self.server_role,
                server_crypto: self.server_crypto.clone(),
                endpoint_closing: Arc::clone(&self.endpoint_closing),
                arm_gate: self.late_arm_gate.clone(),
            });
        }
    }

    /// Identity compatibility helper for callers that previously wrapped raw `quinn::Connection`
    /// handles into [`PeerSession`].
    #[must_use]
    pub fn wrap_connection(sess: PeerSession) -> PeerSession {
        sess
    }

    /// Dial a remote peer using path-appropriate MTU tuning (`DirectLan` or `Tailscale`).
    pub async fn connect(
        &self,
        addr: SocketAddr,
        path: PathKind,
    ) -> Result<PeerSession, TransportError> {
        self.connect_with_role(addr, path, SessionRole::Input).await
    }

    /// Dial a remote peer with an explicit [`SessionRole`] (`Input` vs `Media` 48KB send buffer).
    pub async fn connect_with_role(
        &self,
        addr: SocketAddr,
        path: PathKind,
        role: SessionRole,
    ) -> Result<PeerSession, TransportError> {
        let close_flag = Arc::new(AtomicBool::new(false));
        let mut cfg = self.client_config_for(path, role);
        cfg.transport_config(build_transport_config(
            path,
            role,
            Arc::clone(&close_flag),
            Arc::clone(&self.endpoint_closing),
        ));
        let addr = normalize_target_for_socket(addr, self.socket_family);
        let connecting = self
            .endpoint
            .connect_with(cfg, addr, "plugged-in.local")
            .map_err(TransportError::from_connect_error)?;
        let conn = connecting
            .await
            .map_err(TransportError::from_connection_error)?;
        let network_path = initial_network_path(conn.remote_address(), path);
        Ok(PeerSession::from_connection_with_close_flag(
            conn,
            network_path,
            close_flag,
        ))
    }

    /// Dial a remote peer and pin its RFC 7250 `ML-DSA-65` SPKI to an independently trusted
    /// [`NodeId`] (`spki-v2`) while presenting this peer's own RPK for mutual authentication.
    pub async fn connect_pinned_with_role(
        &self,
        addr: SocketAddr,
        path: PathKind,
        role: SessionRole,
        expected_peer: NodeId,
    ) -> Result<PeerSession, TransportError> {
        self.connect_pinned_with_scheme(addr, path, role, PinScheme::SpkiDerSha256V2, expected_peer)
            .await
    }

    /// Dial a remote peer pinned to `expected_peer` under an explicit [`PinScheme`].
    ///
    /// Only [`PinScheme::SpkiDerSha256V2`] can succeed: the retired `cert-v1` X.509 scheme fails
    /// closed during the handshake.
    pub async fn connect_pinned_with_scheme(
        &self,
        addr: SocketAddr,
        path: PathKind,
        role: SessionRole,
        pin_scheme: PinScheme,
        expected_peer: NodeId,
    ) -> Result<PeerSession, TransportError> {
        let close_flag = Arc::new(AtomicBool::new(false));
        let cfg = Self::make_client_config(
            path,
            role,
            pin_scheme,
            Some(expected_peer),
            &self.identity,
            Arc::clone(&close_flag),
            Arc::clone(&self.endpoint_closing),
        )?;
        let addr = normalize_target_for_socket(addr, self.socket_family);
        let connecting = self
            .endpoint
            .connect_with(cfg, addr, "plugged-in.local")
            .map_err(TransportError::from_connect_error)?;
        let conn = connecting
            .await
            .map_err(TransportError::from_connection_error)?;
        let network_path = initial_network_path(conn.remote_address(), path);
        Ok(PeerSession::from_connection_with_close_flag(
            conn,
            network_path,
            close_flag,
        ))
    }

    /// Dial a remote peer using TLS 1.3 1-RTT session resumption.
    ///
    /// 0-RTT early data is intentionally disabled because interactive input and control messages
    /// lack application-level replay semantics; this method remains source-compatible and always
    /// awaits the completed 1-RTT handshake, returning `(session, false)`.
    pub async fn connect_0rtt_with_role(
        &self,
        addr: SocketAddr,
        path: PathKind,
        role: SessionRole,
    ) -> Result<(PeerSession, bool), TransportError> {
        let session = self.connect_with_role(addr, path, role).await?;
        Ok((session, false))
    }

    fn client_config_for(&self, path: PathKind, role: SessionRole) -> ClientConfig {
        match (path, role) {
            (PathKind::DirectLan, SessionRole::Input) => self.client_lan_input.clone(),
            (PathKind::DirectLan, SessionRole::Media) => self.client_lan_media.clone(),
            (PathKind::Tailscale, SessionRole::Input) => self.client_ts_input.clone(),
            (PathKind::Tailscale, SessionRole::Media) => self.client_ts_media.clone(),
        }
    }

    pub fn close(&self) {
        self.endpoint_closing.store(true, Ordering::Release);
        self.endpoint.close(0u32.into(), b"shutdown");
    }

    /// Wait until all connections on this endpoint have flushed their close frames and gone idle.
    pub async fn wait_idle(&self) {
        self.endpoint.wait_idle().await;
    }
}

impl TransportEndpoint for QuicPeer {
    type Session = PeerSession;
    type Incoming = IncomingPeer;

    fn node_id(&self) -> NodeId {
        QuicPeer::node_id(self)
    }

    fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        QuicPeer::local_addr(self)
    }

    fn rebind(&self) -> Result<(), TransportError> {
        QuicPeer::rebind(self)
    }

    fn rebind_and_flush(&self) -> impl Future<Output = Result<(), TransportError>> + Send {
        QuicPeer::rebind_and_flush(self)
    }

    fn accept(&self) -> impl Future<Output = Result<Option<Self::Session>, TransportError>> + Send {
        QuicPeer::accept(self)
    }

    fn accept_incoming(&self) -> impl Future<Output = Option<Self::Incoming>> + Send {
        QuicPeer::accept_incoming(self)
    }

    fn connect_with_role(
        &self,
        addr: SocketAddr,
        path: PathKind,
        role: SessionRole,
    ) -> impl Future<Output = Result<Self::Session, TransportError>> + Send {
        QuicPeer::connect_with_role(self, addr, path, role)
    }

    fn connect_pinned_with_role(
        &self,
        addr: SocketAddr,
        path: PathKind,
        role: SessionRole,
        expected_peer: NodeId,
    ) -> impl Future<Output = Result<Self::Session, TransportError>> + Send {
        QuicPeer::connect_pinned_with_role(self, addr, path, role, expected_peer)
    }

    fn close(&self) {
        QuicPeer::close(self)
    }

    fn wait_idle(&self) -> impl Future<Output = ()> + Send {
        QuicPeer::wait_idle(self)
    }
}

/// An active authenticated QUIC session to a single peer.
#[derive(Clone, Debug)]
pub struct PeerSession {
    conn: Connection,
    network_path: Arc<RwLock<NetworkPath>>,
    close_flag: Arc<AtomicBool>,
}

impl PeerSession {
    pub fn close_with_reason(&self, code: u32, reason: &[u8]) {
        self.close_flag.store(true, Ordering::Release);
        self.conn.close(code.into(), reason);
    }

    #[must_use]
    pub fn close_disposition(&self) -> crate::SessionCloseDisposition {
        use crate::SessionCloseDisposition as D;
        use quinn::ConnectionError as E;
        match self.conn.close_reason() {
            None => D::Open,
            Some(E::LocallyClosed) => D::LocalClose,
            Some(E::ApplicationClosed(close)) => {
                D::from_application_code(close.error_code.into_inner())
            }
            Some(E::TimedOut) => D::IdleTimeout,
            Some(E::Reset) => D::Reset,
            Some(err) => D::TransportLost(err.to_string()),
        }
    }

    #[cfg(test)]
    fn from_connection(conn: Connection, network_path: NetworkPath) -> Self {
        Self::from_connection_with_close_flag(conn, network_path, Arc::new(AtomicBool::new(false)))
    }

    fn from_connection_with_close_flag(
        conn: Connection,
        network_path: NetworkPath,
        close_flag: Arc<AtomicBool>,
    ) -> Self {
        Self {
            conn,
            network_path: Arc::new(RwLock::new(network_path)),
            close_flag,
        }
    }

    /// Remote UDP address of the peer. IPv4 peers on a dual-stack socket are reported in
    /// canonical IPv4 form (`a.b.c.d:p`, never `[::ffff:a.b.c.d]:p`).
    pub fn remote_addr(&self) -> SocketAddr {
        canonical_socket_addr(self.conn.remote_address())
    }

    pub fn rtt(&self) -> Duration {
        self.conn.rtt()
    }

    /// TLS 1.3 key exchange group negotiated for this session (expected:
    /// [`rustls::NamedGroup::X25519MLKEM768`]).
    #[must_use]
    pub fn negotiated_key_exchange_group(&self) -> Option<rustls::NamedGroup> {
        self.conn
            .handshake_data()?
            .downcast::<quinn::crypto::rustls::HandshakeData>()
            .ok()
            .map(|data| data.negotiated_key_exchange_group)
    }

    /// `spki-v2` [`NodeId`] of the peer's authenticated RFC 7250 `ML-DSA-65` Raw Public Key.
    #[must_use]
    pub fn peer_spki_node_id(&self) -> Option<NodeId> {
        let certs = self
            .conn
            .peer_identity()?
            .downcast::<Vec<CertificateDer<'static>>>()
            .ok()?;
        certs.first().map(|c| NodeId::from_spki_der(c.as_ref()))
    }

    pub fn max_datagram_size(&self) -> Option<usize> {
        self.conn.max_datagram_size()
    }

    /// Remaining space in the local datagram send buffer (used for backpressure on Media).
    pub fn datagram_send_buffer_space(&self) -> usize {
        self.conn.datagram_send_buffer_space()
    }

    /// Canonical 6-state route classification for this session (`DirectLan`, `TailscaleDirect`,
    /// `TailscalePeerRelay`, `TailscaleDerp`, `Idle`, `Unavailable`).
    #[must_use]
    pub fn network_path(&self) -> NetworkPath {
        self.network_path
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Zero-allocation relay check avoiding cloning `NetworkPath` / DERP region `String`.
    #[must_use]
    pub fn is_relayed(&self) -> bool {
        self.network_path
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_relayed()
    }

    /// Update the live [`NetworkPath`] observed by Tailscale LocalAPI or multi-NIC route monitoring.
    pub fn set_network_path(&self, path: NetworkPath) {
        *self
            .network_path
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = path;
    }

    /// Create an amortized zero-alloc [`InputSender`] backed by a reusable 64 KB `BytesMut` slab.
    pub fn input_sender(&self) -> InputSender {
        InputSender {
            conn: self.conn.clone(),
            slab: BytesMut::with_capacity(64 * 1024),
        }
    }

    /// Open a persistent high-priority bidirectional [`ControlChannel`] (eliminates per-RPC
    /// `open_uni`/`finish`/`read_to_end` overhead and FIN packet stalls).
    pub async fn open_control_channel(&self) -> Result<ControlChannel, TransportError> {
        let (send, recv) = self
            .conn
            .open_bi()
            .await
            .map_err(TransportError::from_connection_error)?;
        let _ = send.set_priority(10);
        Ok(ControlChannel {
            send,
            recv,
            buf: Vec::with_capacity(1024),
        })
    }

    /// Accept a persistent bidirectional [`ControlChannel`] opened by the peer.
    pub async fn accept_control_channel(&self) -> Result<ControlChannel, TransportError> {
        let (send, recv) = self
            .conn
            .accept_bi()
            .await
            .map_err(TransportError::from_connection_error)?;
        let _ = send.set_priority(10);
        Ok(ControlChannel {
            send,
            recv,
            buf: Vec::with_capacity(1024),
        })
    }

    /// Open a dedicated low-priority (`-10`) bidirectional [`crate::PifsChannel`] prefixed
    /// with `PIFS` v1 for Rung 1 file transfers and Rung 2 lazy virtual-FS RPCs.
    pub async fn open_pifs_channel(&self) -> Result<crate::pifs::PifsChannel, TransportError> {
        crate::pifs::PifsChannel::open(&self.conn).await
    }

    /// Accept a dedicated low-priority (`-10`) bidirectional [`crate::PifsChannel`] opened
    /// by the peer and verify its `PIFS` v1 opening header.
    pub async fn accept_pifs_channel(&self) -> Result<crate::pifs::PifsChannel, TransportError> {
        crate::pifs::PifsChannel::accept(&self.conn).await
    }

    /// Expose live crate-owned [`TransportStats`] (`cwnd`, `rtt`, `lost_packets`,
    /// `congestion_events`, `current_mtu`, UDP counters, and canonical `network_path`)
    /// for SCReAM/GCC ABR (`W1-02`) and per-path bulk admission (`W3-05`).
    #[must_use]
    pub fn stats(&self) -> TransportStats {
        let raw = self.conn.stats();
        TransportStats {
            path: TransportPathStats {
                rtt: raw.path.rtt,
                cwnd: raw.path.cwnd,
                congestion_events: raw.path.congestion_events,
                lost_packets: raw.path.lost_packets,
                lost_bytes: raw.path.lost_bytes,
                sent_packets: raw.path.sent_packets,
                current_mtu: raw.path.current_mtu,
            },
            udp_tx: TransportUdpStats {
                datagrams: raw.udp_tx.datagrams,
                bytes: raw.udp_tx.bytes,
            },
            udp_rx: TransportUdpStats {
                datagrams: raw.udp_rx.datagrams,
                bytes: raw.udp_rx.bytes,
            },
            carrier_tier: plugged_in_protocol::CarrierTier::from_network_path(&self.network_path()),
            network_path: self.network_path(),
        }
    }

    /// Send a 1..=4 slot (32B..=128B) stride-interleaved input bundle (e.g. `[t, t-1, t-3, t-6]`).
    /// Cuts Gilbert-Elliott burst loss by 73x-500x with 0ms happy-path latency.
    pub fn send_input_bundle(&self, events: &[InputEvent]) -> Result<(), TransportError> {
        let count = events.len().clamp(1, 4);
        let mut buf = [0u8; INPUT_EVENT_WIRE_LEN * 4];
        for (i, ev) in events.iter().take(count).enumerate() {
            let mut slot = [0u8; INPUT_EVENT_WIRE_LEN];
            ev.encode(&mut slot);
            buf[i * INPUT_EVENT_WIRE_LEN..(i + 1) * INPUT_EVENT_WIRE_LEN].copy_from_slice(&slot);
        }
        send_datagram_checked(
            &self.conn,
            Bytes::copy_from_slice(&buf[..count * INPUT_EVENT_WIRE_LEN]),
        )
    }

    /// Send a 32-byte real-time [`InputEvent`] over an RFC 9221 unreliable QUIC datagram.
    pub fn send_input_datagram(&self, event: &InputEvent) -> Result<(), TransportError> {
        let mut buf = [0u8; INPUT_EVENT_WIRE_LEN];
        event.encode(&mut buf);
        send_datagram_checked(&self.conn, Bytes::copy_from_slice(&buf))
    }

    /// Send a 64-byte redundant input datagram carrying `[current (32B) | previous (32B)]`.
    /// Fits in the exact same Wi-Fi OFDM symbol as 32B while turning 1% random loss into 0.01%.
    pub fn send_redundant_input_datagram(
        &self,
        current: &InputEvent,
        previous: Option<&InputEvent>,
    ) -> Result<(), TransportError> {
        let mut buf = [0u8; INPUT_EVENT_WIRE_LEN * 2];
        let mut a = [0u8; INPUT_EVENT_WIRE_LEN];
        current.encode(&mut a);
        buf[..INPUT_EVENT_WIRE_LEN].copy_from_slice(&a);
        if let Some(prev) = previous {
            let mut b = [0u8; INPUT_EVENT_WIRE_LEN];
            prev.encode(&mut b);
            buf[INPUT_EVENT_WIRE_LEN..].copy_from_slice(&b);
            send_datagram_checked(&self.conn, Bytes::copy_from_slice(&buf))
        } else {
            send_datagram_checked(&self.conn, Bytes::copy_from_slice(&a))
        }
    }

    /// Receive the next 32-byte [`InputEvent`] datagram.
    pub async fn recv_input_datagram(&self) -> Result<InputEvent, TransportError> {
        let bytes = self
            .conn
            .read_datagram()
            .await
            .map_err(TransportError::from_connection_error)?;
        InputEvent::decode(&bytes).ok_or(TransportError::InvalidDatagram)
    }

    /// Send a raw unreliable QUIC datagram (used for MTU-sliced video frames / FEC).
    ///
    /// Returns [`TransportError::OversizedDatagram`] if `payload.len()` exceeds
    /// [`Self::max_datagram_size`].
    pub fn send_raw_datagram(&self, payload: Bytes) -> Result<(), TransportError> {
        send_datagram_checked(&self.conn, payload)
    }

    /// Receive the next raw unreliable QUIC datagram.
    pub async fn recv_raw_datagram(&self) -> Result<Bytes, TransportError> {
        self.conn
            .read_datagram()
            .await
            .map_err(TransportError::from_connection_error)
    }

    /// Send a high-priority reliable [`ControlMessage`] on a dedicated unidirectional stream.
    pub async fn send_control(&self, msg: &ControlMessage) -> Result<(), TransportError> {
        let mut stream = self
            .conn
            .open_uni()
            .await
            .map_err(TransportError::from_connection_error)?;
        let _ = stream.set_priority(10);
        let payload = msg.to_bytes()?;
        stream
            .write_all(&payload)
            .await
            .map_err(TransportError::from_write_error)?;
        stream
            .finish()
            .map_err(|e| TransportError::Config(e.to_string()))?;
        Ok(())
    }

    /// Receive the next high-priority [`ControlMessage`].
    pub async fn recv_control(&self) -> Result<ControlMessage, TransportError> {
        let mut stream = self
            .conn
            .accept_uni()
            .await
            .map_err(TransportError::from_connection_error)?;
        let payload = stream
            .read_to_end(256 * 1024)
            .await
            .map_err(TransportError::from_read_to_end_error)?;
        Ok(ControlMessage::from_bytes(&payload)?)
    }

    /// Send a lazy clipboard payload over a dedicated low-priority (`-10`) unidirectional
    /// QUIC stream so large copies never block `+10` control messages or real-time input.
    ///
    /// Paced by a fresh default [`PerPathBulkYielder`]; wire format is unchanged:
    /// `[offer_id: u64 LE][mime_len: u32 LE][mime][data_len: u32 LE][data]`.
    pub async fn send_clipboard_bulk(
        &self,
        offer_id: u64,
        mime_type: &str,
        data: &[u8],
    ) -> Result<(), TransportError> {
        let mut yielder = PerPathBulkYielder::new(BulkYieldPolicy::default());
        self.send_clipboard_bulk_paced(offer_id, mime_type, data, &mut yielder)
            .await
            .map(|_| ())
    }

    /// Send a lazy clipboard payload on a `-10` unidirectional stream in adaptive chunks
    /// paced by this session's own [`PerPathBulkYielder`]. Writes borrowed slices of `data`
    /// (no payload copy).
    pub async fn send_clipboard_bulk_paced(
        &self,
        offer_id: u64,
        mime_type: &str,
        data: &[u8],
        yielder: &mut PerPathBulkYielder,
    ) -> Result<BulkTransferStats, TransportError> {
        self.send_bulk_paced_from(
            offer_id,
            mime_type,
            data.len(),
            yielder,
            BulkSource::<fn(usize, &mut [u8])>::Borrowed(data),
        )
        .await
    }

    /// Like [`Self::send_clipboard_bulk_paced`], but the payload is produced on demand:
    /// `fill_chunk(offset, buf)` must fill `buf` with payload bytes
    /// `offset..offset + buf.len()`. Uses one reusable scratch buffer of at most
    /// `max_chunk_bytes`, so a 32 MiB transfer never allocates 32 MiB on the sender.
    pub async fn send_clipboard_bulk_stream_paced<F>(
        &self,
        offer_id: u64,
        mime_type: &str,
        total_len: usize,
        yielder: &mut PerPathBulkYielder,
        fill_chunk: F,
    ) -> Result<BulkTransferStats, TransportError>
    where
        F: FnMut(usize, &mut [u8]) + Send,
    {
        self.send_bulk_paced_from(
            offer_id,
            mime_type,
            total_len,
            yielder,
            BulkSource::Filled(fill_chunk),
        )
        .await
    }

    async fn send_bulk_paced_from<F>(
        &self,
        offer_id: u64,
        mime_type: &str,
        total_len: usize,
        yielder: &mut PerPathBulkYielder,
        mut source: BulkSource<'_, F>,
    ) -> Result<BulkTransferStats, TransportError>
    where
        F: FnMut(usize, &mut [u8]) + Send,
    {
        let header = encode_bulk_header(offer_id, mime_type, total_len)?;
        let started = std::time::Instant::now();
        // Dropping this future (relay clamp abort, shutdown) or any early error resets the
        // stream with `BULK_POLICY_CANCEL_CODE`: queued bytes never keep draining.
        let mut stream = ResetOnDropSend::new(
            self.conn
                .open_uni()
                .await
                .map_err(TransportError::from_connection_error)?,
        );
        let _ = stream.stream().set_priority(-10);
        stream
            .stream()
            .write_all(&header)
            .await
            .map_err(TransportError::from_bulk_write_error)?;

        let mut scratch = match source {
            BulkSource::Borrowed(_) => Vec::new(),
            BulkSource::Filled(_) => {
                Vec::with_capacity(yielder.policy().max_chunk_bytes.min(total_len))
            }
        };
        let mut transfer = BulkTransferStats::default();
        let mut offset = 0usize;
        while offset < total_len {
            let decision = yielder.decide_next_chunk(
                yielder.now_us(),
                &self.stats(),
                self.datagram_send_buffer_space(),
                None,
            );
            // Back off before the chunk so media gets the path while pressure is observed.
            if !decision.yield_delay.is_zero() {
                tokio::time::sleep(decision.yield_delay).await;
            }
            let end = offset
                .saturating_add(decision.chunk_bytes.max(1))
                .min(total_len);
            let chunk: &[u8] = match &mut source {
                BulkSource::Borrowed(data) => &data[offset..end],
                BulkSource::Filled(fill) => {
                    let len = end - offset;
                    if scratch.len() < len {
                        scratch.resize(len, 0);
                    }
                    let buf = &mut scratch[..len];
                    fill(offset, buf);
                    buf
                }
            };
            stream
                .stream()
                .write_all(chunk)
                .await
                .map_err(TransportError::from_bulk_write_error)?;
            yielder.record_chunk_sent(chunk.len(), &decision);
            transfer.record_chunk(chunk.len(), &decision);
            offset = end;
        }
        stream
            .stream()
            .finish()
            .map_err(|e| TransportError::Config(e.to_string()))?;
        // Stay cancellable until the peer acknowledges every byte, so a relay entry after
        // `finish()` still resets the buffered tail instead of draining it.
        match stream.stream().stopped().await {
            Ok(None) => {}
            Ok(Some(code)) if crate::bulk::is_bulk_cancel_code(code) => {
                return Err(TransportError::BulkCancelled);
            }
            Ok(Some(code)) => {
                return Err(TransportError::Write(StreamWriteFailure::new(format!(
                    "bulk stream stopped by peer (code {code})"
                ))));
            }
            Err(quinn::StoppedError::ConnectionLost(e)) => {
                return Err(TransportError::from_connection_error(e));
            }
            Err(e) => {
                return Err(TransportError::Write(StreamWriteFailure::new(
                    e.to_string(),
                )));
            }
        }
        stream.complete();
        transfer.duration_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        Ok(transfer)
    }

    /// Receive a lazy clipboard payload from a low-priority (`-10`) unidirectional QUIC stream.
    pub async fn recv_clipboard_bulk(&self) -> Result<(u64, String, Vec<u8>), TransportError> {
        let mut stream = StopOnDropRecv::new(
            self.conn
                .accept_uni()
                .await
                .map_err(TransportError::from_connection_error)?,
        );
        let (offer_id, mime, data_len) = read_bulk_header(stream.stream()).await?;
        let mut data = vec![0u8; data_len];
        stream
            .stream()
            .read_exact(&mut data)
            .await
            .map_err(TransportError::from_bulk_read_exact_error)?;
        expect_bulk_eof(&mut stream).await?;
        Ok((offer_id, mime, data))
    }

    /// Receive a lazy clipboard payload from a `-10` unidirectional stream without buffering
    /// it whole: `on_chunk` is called with successive slices of at most 64 KiB. Returns
    /// `(offer_id, mime_type, data_len)`. An `on_chunk` error aborts the receive.
    pub async fn recv_clipboard_bulk_chunks<F>(
        &self,
        mut on_chunk: F,
    ) -> Result<(u64, String, usize), TransportError>
    where
        F: FnMut(&[u8]) -> Result<(), TransportError> + Send,
    {
        const RECV_CHUNK_BYTES: usize = 64 * 1024;
        // Dropping this future (relay clamp abort, shutdown), an `on_chunk` error, or any read
        // error sends `STOP_SENDING` with `BULK_POLICY_CANCEL_CODE`.
        let mut stream = StopOnDropRecv::new(
            self.conn
                .accept_uni()
                .await
                .map_err(TransportError::from_connection_error)?,
        );
        let (offer_id, mime, data_len) = read_bulk_header(stream.stream()).await?;
        let mut buf = vec![0u8; RECV_CHUNK_BYTES.min(data_len)];
        let mut remaining = data_len;
        while remaining > 0 {
            let n = remaining.min(RECV_CHUNK_BYTES);
            stream
                .stream()
                .read_exact(&mut buf[..n])
                .await
                .map_err(TransportError::from_bulk_read_exact_error)?;
            on_chunk(&buf[..n])?;
            remaining -= n;
        }
        expect_bulk_eof(&mut stream).await?;
        Ok((offer_id, mime, data_len))
    }

    pub fn close(&self) {
        self.close_with_reason(crate::APP_CLOSE_NORMAL, b"bye");
    }

    /// Resolves as soon as the underlying QUIC connection closes (graceful close or idle timeout).
    pub async fn closed(&self) {
        let _ = self.conn.closed().await;
    }

    /// Returns `true` if the underlying QUIC connection has already closed.
    pub fn is_closed(&self) -> bool {
        self.conn.close_reason().is_some()
    }
}

/// Cap on a received bulk clipboard payload.
const MAX_CLIPBOARD_BYTES: usize = 32 * 1024 * 1024;
/// Cap on a received bulk clipboard MIME type.
const MAX_CLIPBOARD_MIME_BYTES: usize = 256;

/// Payload source for the shared paced bulk send loop.
enum BulkSource<'a, F> {
    /// Write borrowed slices of a caller-owned payload.
    Borrowed(&'a [u8]),
    /// Fill a reusable scratch buffer per chunk: `fill(offset, buf)`.
    Filled(F),
}

/// Read the bulk stream's FIN after the declared payload so the receiver never sends a
/// spurious `STOP_SENDING` and the sender's ACK wait completes cleanly.
async fn expect_bulk_eof(stream: &mut StopOnDropRecv) -> Result<(), TransportError> {
    let mut trailing = [0u8; 1];
    match stream
        .stream()
        .read(&mut trailing)
        .await
        .map_err(TransportError::from_bulk_read_error)?
    {
        None => {
            stream.complete();
            Ok(())
        }
        Some(_) => Err(TransportError::Config(
            "clipboard bulk stream carries bytes past its declared length".into(),
        )),
    }
}

/// `[offer_id: u64 LE][mime_len: u32 LE][mime][data_len: u32 LE]`.
fn encode_bulk_header(
    offer_id: u64,
    mime_type: &str,
    data_len: usize,
) -> Result<Vec<u8>, TransportError> {
    let mime_bytes = mime_type.as_bytes();
    let mime_len = u32::try_from(mime_bytes.len())
        .map_err(|_| TransportError::Config("clipboard mime_type exceeds u32".into()))?;
    let data_len = u32::try_from(data_len)
        .map_err(|_| TransportError::Config("clipboard payload exceeds u32 length".into()))?;
    let mut header = Vec::with_capacity(16 + mime_bytes.len());
    header.extend_from_slice(&offer_id.to_le_bytes());
    header.extend_from_slice(&mime_len.to_le_bytes());
    header.extend_from_slice(mime_bytes);
    header.extend_from_slice(&data_len.to_le_bytes());
    Ok(header)
}

/// Read and validate a bulk clipboard header, returning `(offer_id, mime, data_len)`.
async fn read_bulk_header(stream: &mut RecvStream) -> Result<(u64, String, usize), TransportError> {
    let mut head = [0u8; 12];
    stream
        .read_exact(&mut head)
        .await
        .map_err(TransportError::from_bulk_read_exact_error)?;
    let mut offer_bytes = [0u8; 8];
    offer_bytes.copy_from_slice(&head[0..8]);
    let mut mime_len_bytes = [0u8; 4];
    mime_len_bytes.copy_from_slice(&head[8..12]);
    let offer_id = u64::from_le_bytes(offer_bytes);
    let mime_len = u32::from_le_bytes(mime_len_bytes) as usize;
    if mime_len > MAX_CLIPBOARD_MIME_BYTES {
        return Err(TransportError::Config("clipboard mime_type > 256B".into()));
    }
    let mut mime_buf = vec![0u8; mime_len];
    stream
        .read_exact(&mut mime_buf)
        .await
        .map_err(TransportError::from_bulk_read_exact_error)?;
    let mime = String::from_utf8(mime_buf)
        .map_err(|e| TransportError::Config(format!("invalid clipboard mime utf8: {e}")))?;
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(TransportError::from_bulk_read_exact_error)?;
    let data_len = u32::from_le_bytes(len_buf) as usize;
    if data_len > MAX_CLIPBOARD_BYTES {
        return Err(TransportError::Config(
            "clipboard payload exceeds 32 MiB cap".into(),
        ));
    }
    Ok((offer_id, mime, data_len))
}

impl TransportSession for PeerSession {
    fn remote_addr(&self) -> SocketAddr {
        PeerSession::remote_addr(self)
    }

    fn rtt(&self) -> Duration {
        PeerSession::rtt(self)
    }

    fn max_datagram_size(&self) -> Option<usize> {
        PeerSession::max_datagram_size(self)
    }

    fn datagram_send_buffer_space(&self) -> usize {
        PeerSession::datagram_send_buffer_space(self)
    }

    fn stats(&self) -> TransportStats {
        PeerSession::stats(self)
    }

    fn network_path(&self) -> NetworkPath {
        PeerSession::network_path(self)
    }

    fn is_relayed(&self) -> bool {
        PeerSession::is_relayed(self)
    }

    fn send_raw_datagram(&self, payload: Bytes) -> Result<(), TransportError> {
        PeerSession::send_raw_datagram(self, payload)
    }

    fn recv_raw_datagram(&self) -> impl Future<Output = Result<Bytes, TransportError>> + Send {
        PeerSession::recv_raw_datagram(self)
    }

    fn send_input_datagram(&self, event: &InputEvent) -> Result<(), TransportError> {
        PeerSession::send_input_datagram(self, event)
    }

    fn recv_input_datagram(
        &self,
    ) -> impl Future<Output = Result<InputEvent, TransportError>> + Send {
        PeerSession::recv_input_datagram(self)
    }

    fn send_control<'a>(
        &'a self,
        msg: &'a ControlMessage,
    ) -> impl Future<Output = Result<(), TransportError>> + Send + 'a {
        PeerSession::send_control(self, msg)
    }

    fn recv_control(&self) -> impl Future<Output = Result<ControlMessage, TransportError>> + Send {
        PeerSession::recv_control(self)
    }

    fn send_clipboard_bulk<'a>(
        &'a self,
        offer_id: u64,
        mime_type: &'a str,
        data: &'a [u8],
    ) -> impl Future<Output = Result<(), TransportError>> + Send + 'a {
        PeerSession::send_clipboard_bulk(self, offer_id, mime_type, data)
    }

    fn send_clipboard_bulk_paced<'a>(
        &'a self,
        offer_id: u64,
        mime_type: &'a str,
        data: &'a [u8],
        yielder: &'a mut PerPathBulkYielder,
    ) -> impl Future<Output = Result<BulkTransferStats, TransportError>> + Send + 'a {
        PeerSession::send_clipboard_bulk_paced(self, offer_id, mime_type, data, yielder)
    }

    fn recv_clipboard_bulk(
        &self,
    ) -> impl Future<Output = Result<(u64, String, Vec<u8>), TransportError>> + Send {
        PeerSession::recv_clipboard_bulk(self)
    }

    fn close(&self) {
        PeerSession::close(self)
    }

    fn closed(&self) -> impl Future<Output = ()> + Send {
        PeerSession::closed(self)
    }

    fn is_closed(&self) -> bool {
        PeerSession::is_closed(self)
    }
}

/// Amortized zero-allocation input datagram sender backed by a reusable 64 KB `BytesMut` slab
/// (re-allocates only once every 512–2,048 datagrams instead of every single packet).
pub struct InputSender {
    conn: Connection,
    slab: BytesMut,
}

impl InputSender {
    pub fn send_bundle(&mut self, events: &[InputEvent]) -> Result<(), TransportError> {
        let count = events.len().clamp(1, 4);
        let total = count * INPUT_EVENT_WIRE_LEN;
        if self.slab.capacity() < total {
            self.slab = BytesMut::with_capacity(64 * 1024);
        }
        self.slab.resize(total, 0);
        for (i, ev) in events.iter().take(count).enumerate() {
            let chunk = &mut self.slab[i * INPUT_EVENT_WIRE_LEN..(i + 1) * INPUT_EVENT_WIRE_LEN];
            let arr: &mut [u8; INPUT_EVENT_WIRE_LEN] = chunk.try_into().expect("32B chunk");
            ev.encode(arr);
        }
        let bytes = self.slab.split_to(total).freeze();
        send_datagram_checked(&self.conn, bytes)
    }
}

/// Send half of a split [`ControlChannel`], allowing lock-free full-duplex control RPCs
/// without blocking on concurrent `recv().await` calls.
pub struct ControlSender {
    send: SendStream,
    buf: Vec<u8>,
}

impl ControlSender {
    pub async fn send(&mut self, msg: &ControlMessage) -> Result<(), TransportError> {
        let payload = msg.to_bytes()?;
        let len_bytes = (payload.len() as u32).to_le_bytes();
        self.buf.clear();
        self.buf.extend_from_slice(&len_bytes);
        self.buf.extend_from_slice(&payload);
        self.send
            .write_all(&self.buf)
            .await
            .map_err(TransportError::from_write_error)?;
        Ok(())
    }
}

/// Receive half of a split [`ControlChannel`] (pure event-driven `read_exact`, zero polling).
pub struct ControlReceiver {
    recv: RecvStream,
    buf: Vec<u8>,
}

impl ControlReceiver {
    pub async fn recv(&mut self) -> Result<ControlMessage, TransportError> {
        let mut len_buf = [0u8; 4];
        self.recv
            .read_exact(&mut len_buf)
            .await
            .map_err(TransportError::from_read_exact_error)?;
        let len = u32::from_le_bytes(len_buf) as usize;
        if len > 256 * 1024 {
            return Err(TransportError::Config("control frame exceeds 256KB".into()));
        }
        self.buf.resize(len, 0);
        self.recv
            .read_exact(&mut self.buf)
            .await
            .map_err(TransportError::from_read_exact_error)?;
        Ok(ControlMessage::from_bytes(&self.buf)?)
    }
}

/// Persistent length-prefixed (`[u32 len_le][postcard]`) high-priority bidirectional control stream.
pub struct ControlChannel {
    send: SendStream,
    recv: RecvStream,
    buf: Vec<u8>,
}

impl ControlChannel {
    /// Split into independent send and receive halves for zero-contention full-duplex control.
    pub fn split(self) -> (ControlSender, ControlReceiver) {
        (
            ControlSender {
                send: self.send,
                buf: Vec::with_capacity(256),
            },
            ControlReceiver {
                recv: self.recv,
                buf: self.buf,
            },
        )
    }

    pub async fn send(&mut self, msg: &ControlMessage) -> Result<(), TransportError> {
        let payload = msg.to_bytes()?;
        let len_bytes = (payload.len() as u32).to_le_bytes();
        self.buf.clear();
        self.buf.extend_from_slice(&len_bytes);
        self.buf.extend_from_slice(&payload);
        self.send
            .write_all(&self.buf)
            .await
            .map_err(TransportError::from_write_error)?;
        Ok(())
    }

    pub async fn recv(&mut self) -> Result<ControlMessage, TransportError> {
        let mut len_buf = [0u8; 4];
        self.recv
            .read_exact(&mut len_buf)
            .await
            .map_err(TransportError::from_read_exact_error)?;
        let len = u32::from_le_bytes(len_buf) as usize;
        if len > 256 * 1024 {
            return Err(TransportError::Config("control frame exceeds 256KB".into()));
        }
        self.buf.resize(len, 0);
        self.recv
            .read_exact(&mut self.buf)
            .await
            .map_err(TransportError::from_read_exact_error)?;
        Ok(ControlMessage::from_bytes(&self.buf)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugged_in_protocol::{InputKind, PeerCapabilities};

    #[tokio::test]
    async fn quic_loopback_datagram_and_control_round_trip() {
        let server = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let addr = server.local_addr().unwrap();
        let client = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();

        let accept_task = tokio::spawn(async move {
            let session = server.accept().await.unwrap().unwrap();
            let ev = session.recv_input_datagram().await.unwrap();
            session.send_input_datagram(&ev).unwrap();
            let ctrl = session.recv_control().await.unwrap();
            (ev, ctrl)
        });

        let session = client.connect(addr, PathKind::DirectLan).await.unwrap();
        let ping = InputEvent::new(7, 99_999, InputKind::Ping, 0, 12, -34);
        session.send_input_datagram(&ping).unwrap();
        let echoed = session.recv_input_datagram().await.unwrap();
        assert_eq!(echoed, ping);

        let hello = ControlMessage::Hello {
            protocol_version: 1,
            device_name: "mac".into(),
            capabilities: PeerCapabilities {
                input_capture: true,
                input_emulate: true,
                screen_capture: true,
                virtual_display: true,
                hevc_444: true,
                clipboard: true,
                biometric_auth: false,
            },
        };
        session.send_control(&hello).await.unwrap();

        let (srv_ev, srv_ctrl) = accept_task.await.unwrap();
        assert_eq!(srv_ev, ping);
        assert_eq!(srv_ctrl, hello);

        // Verify ephemeral rebind() succeeds without error.
        client.rebind().unwrap();
    }

    #[tokio::test]
    async fn quic_0rtt_session_resumption_and_post_rebind_datagram() {
        let server = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let addr = server.local_addr().unwrap();
        let client = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();

        let srv_task = tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok(Some(session)) = server.accept().await {
                    tokio::spawn(async move {
                        while let Ok(ev) = session.recv_input_datagram().await {
                            if session.send_input_datagram(&ev).is_err() {
                                break;
                            }
                        }
                    });
                }
            }
        });

        // 1st connection: cold 1-RTT handshake, receives TLS 1.3 NewSessionTicket.
        let (s1, used_0rtt_1) = client
            .connect_0rtt_with_role(addr, PathKind::DirectLan, SessionRole::Input)
            .await
            .unwrap();
        assert!(!used_0rtt_1);
        let p1 = InputEvent::new(1, 100, InputKind::Ping, 0, 1, 2);
        s1.send_input_datagram(&p1).unwrap();
        assert_eq!(s1.recv_input_datagram().await.unwrap(), p1);

        // Zero-overlap port-preserving rebind must keep the exact same port AND stay alive!
        let port_before = client.local_addr().unwrap().port();
        client.rebind_and_flush().await.unwrap();
        assert_eq!(client.local_addr().unwrap().port(), port_before);
        let p2 = InputEvent::new(2, 200, InputKind::Ping, 0, 3, 4);
        s1.send_input_datagram(&p2).unwrap();
        assert_eq!(s1.recv_input_datagram().await.unwrap(), p2);
        // Allow NewSessionTicket to arrive before closing s1.
        tokio::time::sleep(Duration::from_millis(20)).await;
        s1.close();

        // 2nd connection: 0-RTT early data is disabled for replay safety; awaits 1-RTT handshake.
        let (s2, used_0rtt_2) = client
            .connect_0rtt_with_role(addr, PathKind::DirectLan, SessionRole::Input)
            .await
            .unwrap();
        assert!(
            !used_0rtt_2,
            "0-RTT early data must remain disabled for input/control replay safety"
        );
        let p3 = InputEvent::new(3, 300, InputKind::Ping, 0, 5, 6);
        s2.send_input_datagram(&p3).unwrap();
        assert_eq!(s2.recv_input_datagram().await.unwrap(), p3);

        s2.close();
        client.close();
        srv_task.abort();
    }

    #[test]
    fn quic_provider_prefers_hybrid_pqc_x25519mlkem768() {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let first_kx = provider
            .kx_groups
            .first()
            .expect("aws-lc-rs must configure key exchange groups");
        assert_eq!(
            first_kx.name(),
            rustls::NamedGroup::X25519MLKEM768,
            "first preferred TLS 1.3 key exchange group must be hybrid X25519MLKEM768"
        );
    }

    #[tokio::test]
    async fn quic_pinned_peer_accepts_matching_node_id_and_rejects_mismatch() {
        let server = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let addr = server.local_addr().unwrap();
        let server_id = server.node_id();
        let client = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();

        let srv = tokio::spawn(async move {
            let _ = server.accept().await;
            let _ = server.accept().await;
        });

        let ok_session = client
            .connect_pinned_with_role(addr, PathKind::DirectLan, SessionRole::Input, server_id)
            .await
            .expect("matching pinned NodeId must succeed");
        ok_session.close();

        let wrong_id = NodeId([0xFF; 32]);
        let err = client
            .connect_pinned_with_role(addr, PathKind::DirectLan, SessionRole::Input, wrong_id)
            .await
            .expect_err("mismatched pinned NodeId must be rejected");
        assert!(
            matches!(err, TransportError::Connection(_)),
            "expected QUIC connection rejection on NodeId mismatch, got: {err:?}"
        );

        client.close();
        srv.abort();
    }

    #[tokio::test]
    async fn quic_mutual_pinned_accepts_matching_client_and_rejects_impostor() {
        let trusted_client =
            QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let impostor_client =
            QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let trusted_hex = trusted_client.node_id().to_hex();
        let parsed_id = NodeId::from_hex(&trusted_hex).expect("hex roundtrip");
        assert_eq!(parsed_id, trusted_client.node_id());

        let server = QuicPeer::bind_mutual_pinned(
            "127.0.0.1:0".parse().unwrap(),
            PathKind::DirectLan,
            TrafficClass::InteractiveVoice,
            BufferProfile::Input,
            trusted_client.node_id(),
        )
        .unwrap();
        let addr = server.local_addr().unwrap();
        let server_id = server.node_id();

        let srv = tokio::spawn(async move {
            let first = server.accept().await;
            assert!(first.is_ok(), "trusted client must be accepted");
            if let Ok(Some(sess)) = first {
                sess.close();
            }
            let second = server.accept().await;
            assert!(
                second.is_err(),
                "impostor client must be rejected by server mutual TLS verifier, got {second:?}"
            );
        });

        let ok_session = trusted_client
            .connect_pinned_with_role(addr, PathKind::DirectLan, SessionRole::Input, server_id)
            .await
            .expect("mutually pinned trusted client must succeed");
        ok_session.close();

        // In TLS 1.3 QUIC, the client finishes handshake after sending its client cert and
        // receives the server's TLS alert CONNECTION_CLOSE immediately afterward on first I/O.
        let impostor_res = impostor_client
            .connect_pinned_with_role(addr, PathKind::DirectLan, SessionRole::Input, server_id)
            .await;
        match impostor_res {
            Err(TransportError::Connection(_)) => {}
            Ok(sess) => {
                let io_err = tokio::time::timeout(Duration::from_secs(2), sess.recv_raw_datagram())
                    .await
                    .expect("impostor session must be closed promptly by server alert")
                    .expect_err("impostor recv must fail after TLS client-cert rejection");
                assert!(
                    matches!(io_err, TransportError::Connection(_)),
                    "expected Connection error on impostor session, got: {io_err:?}"
                );
            }
            Err(other) => panic!("unexpected error on impostor client: {other:?}"),
        }

        tokio::time::timeout(Duration::from_secs(2), srv)
            .await
            .expect("server task completed")
            .expect("server assertions passed");
        trusted_client.close();
        impostor_client.close();
    }

    #[tokio::test]
    async fn lazy_clipboard_bulk_stream_round_trip() {
        let server = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let addr = server.local_addr().unwrap();
        let client = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();

        let srv = tokio::spawn(async move {
            let sess = server.accept().await.unwrap().unwrap();
            sess.recv_clipboard_bulk().await.unwrap()
        });

        let sess = client.connect(addr, PathKind::DirectLan).await.unwrap();
        let payload = vec![0x5Au8; 128 * 1024];
        sess.send_clipboard_bulk(42, "text/plain;charset=utf-8", &payload)
            .await
            .unwrap();
        let (offer_id, mime, got) = srv.await.unwrap();
        assert_eq!(offer_id, 42);
        assert_eq!(mime, "text/plain;charset=utf-8");
        assert_eq!(got, payload);
        sess.close();
        client.close();
    }

    /// Deterministic synthetic payload byte at absolute `offset`.
    fn synthetic_bulk_byte(offset: usize) -> u8 {
        let x = (offset as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        (x >> 56) as u8 ^ (offset as u8)
    }

    #[tokio::test]
    async fn paced_bulk_stream_32_mib_loopback_round_trip_matches_sha256() {
        const TOTAL: usize = 32 * 1024 * 1024;
        assert_eq!(TOTAL, 33_554_432);

        let server = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let addr = server.local_addr().unwrap();
        let client = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();

        let srv = tokio::spawn(async move {
            let sess = server.accept().await.unwrap().unwrap();
            let mut hasher = Sha256::new();
            let mut received = 0usize;
            let mut max_chunk = 0usize;
            let (offer_id, mime, len) = sess
                .recv_clipboard_bulk_chunks(|chunk| {
                    hasher.update(chunk);
                    received += chunk.len();
                    max_chunk = max_chunk.max(chunk.len());
                    Ok(())
                })
                .await
                .unwrap();
            let digest: [u8; 32] = hasher.finalize().into();
            // Keep the session alive until the sender has seen the stream drain.
            let _ = tokio::time::timeout(Duration::from_secs(5), sess.closed()).await;
            (offer_id, mime, len, received, max_chunk, digest)
        });

        let sess = client.connect(addr, PathKind::DirectLan).await.unwrap();
        let mut yielder = PerPathBulkYielder::new(BulkYieldPolicy::default());
        let mut sender_hasher = Sha256::new();
        let stats = tokio::time::timeout(
            Duration::from_secs(120),
            sess.send_clipboard_bulk_stream_paced(
                77,
                "application/octet-stream",
                TOTAL,
                &mut yielder,
                |offset, buf| {
                    for (i, b) in buf.iter_mut().enumerate() {
                        *b = synthetic_bulk_byte(offset + i);
                    }
                    sender_hasher.update(&*buf);
                },
            ),
        )
        .await
        .expect("32 MiB paced transfer timed out")
        .unwrap();
        let expected: [u8; 32] = sender_hasher.finalize().into();

        let (offer_id, mime, len, received, max_chunk, digest) =
            tokio::time::timeout(Duration::from_secs(120), srv)
                .await
                .expect("receiver timed out")
                .unwrap();
        assert_eq!(offer_id, 77);
        assert_eq!(mime, "application/octet-stream");
        assert_eq!(len, TOTAL);
        assert_eq!(received, TOTAL);
        assert!(max_chunk <= 64 * 1024);
        assert_eq!(digest, expected, "SHA-256 mismatch after 32 MiB transfer");
        assert_eq!(stats.bytes_sent, TOTAL as u64);
        assert_eq!(yielder.total_bytes_sent(), TOTAL as u64);
        assert!(stats.chunks_sent >= (TOTAL / (64 * 1024)) as u64);
        assert!(stats.max_chunk_bytes <= 64 * 1024);
        assert!(stats.min_chunk_bytes >= 16 * 1024);
        sess.close();
        client.close();
    }

    #[tokio::test]
    async fn paced_bulk_slice_round_trips_through_legacy_receiver() {
        let server = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let addr = server.local_addr().unwrap();
        let client = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();

        let srv = tokio::spawn(async move {
            let sess = server.accept().await.unwrap().unwrap();
            let got = sess.recv_clipboard_bulk().await.unwrap();
            let _ = tokio::time::timeout(Duration::from_secs(5), sess.closed()).await;
            got
        });

        let sess = client.connect(addr, PathKind::DirectLan).await.unwrap();
        let payload: Vec<u8> = (0..300_001).map(synthetic_bulk_byte).collect();
        let mut yielder = PerPathBulkYielder::new(BulkYieldPolicy::disabled());
        let stats = sess
            .send_clipboard_bulk_paced(5, "image/png", &payload, &mut yielder)
            .await
            .unwrap();
        assert_eq!(stats.bytes_sent, payload.len() as u64);
        assert_eq!(stats.yield_events, 0);
        assert_eq!(stats.chunks_sent, 5);
        let (offer_id, mime, got) = srv.await.unwrap();
        assert_eq!(offer_id, 5);
        assert_eq!(mime, "image/png");
        assert_eq!(got, payload);
        sess.close();
        client.close();
    }

    /// Blocker 2: dropping a paced bulk send mid-flight resets the stream with
    /// `BULK_POLICY_CANCEL_CODE` (never `finish()`), so the receiver sees a retryable
    /// `BulkCancelled` instead of a completed or generic failure.
    #[tokio::test]
    async fn dropped_bulk_send_resets_with_policy_cancel_code() {
        let server = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let addr = server.local_addr().unwrap();
        let client = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let (accepted, connected) =
            tokio::join!(server.accept(), client.connect(addr, PathKind::DirectLan));
        let receiver = accepted.unwrap().unwrap();
        let sender = connected.unwrap();

        let (first_chunk_tx, first_chunk_rx) = tokio::sync::oneshot::channel::<()>();
        let rx_task = tokio::spawn(async move {
            let mut first = Some(first_chunk_tx);
            let res = receiver
                .recv_clipboard_bulk_chunks(|_| {
                    if let Some(tx) = first.take() {
                        let _ = tx.send(());
                    }
                    Ok(())
                })
                .await;
            (res, receiver)
        });
        // Slow, multi-chunk send: 16 KiB chunks with a 20 ms yield each.
        let policy = BulkYieldPolicy {
            max_chunk_bytes: 16 * 1024,
            ..BulkYieldPolicy::default()
        };
        let feed = crate::bulk::BulkPressureFeed::new();
        feed.update_abr_now(Some(20), true, 0);
        let mut yielder = PerPathBulkYielder::new(policy).with_pressure_feed(feed);
        let send = sender.send_clipboard_bulk_stream_paced(
            9,
            "application/octet-stream",
            8 * 1024 * 1024,
            &mut yielder,
            |_, buf| buf.fill(0xA5),
        );
        tokio::select! {
            res = send => panic!("8 MiB paced send must still be in flight: {res:?}"),
            _ = first_chunk_rx => {}
        }
        // `send` dropped above: RESET_STREAM(BULK_POLICY_CANCEL_CODE).
        let (res, receiver) = tokio::time::timeout(Duration::from_secs(5), rx_task)
            .await
            .expect("receiver sees the reset")
            .unwrap();
        let err = res.expect_err("transfer must not complete after a policy reset");
        assert!(err.is_bulk_policy_cancelled(), "{err:?}");
        assert!(!receiver.is_closed(), "only the stream is cancelled");
        sender.close();
        client.close();
    }

    /// Blocker 2: a receiver that abandons a bulk stream sends
    /// `STOP_SENDING(BULK_POLICY_CANCEL_CODE)` and the sender surfaces `BulkCancelled`.
    #[tokio::test]
    async fn dropped_bulk_receive_stops_sender_with_policy_cancel_code() {
        let server = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let addr = server.local_addr().unwrap();
        let client = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let (accepted, connected) =
            tokio::join!(server.accept(), client.connect(addr, PathKind::DirectLan));
        let receiver = accepted.unwrap().unwrap();
        let sender = connected.unwrap();

        let rx_task = tokio::spawn(async move {
            let mut seen = 0usize;
            let res = receiver
                .recv_clipboard_bulk_chunks(|chunk| {
                    seen += chunk.len();
                    if seen >= 64 * 1024 {
                        return Err(TransportError::BulkCancelled);
                    }
                    Ok(())
                })
                .await;
            (res, receiver)
        });
        let mut yielder = PerPathBulkYielder::new(BulkYieldPolicy::disabled());
        let err = tokio::time::timeout(
            Duration::from_secs(10),
            sender.send_clipboard_bulk_stream_paced(
                11,
                "application/octet-stream",
                32 * 1024 * 1024,
                &mut yielder,
                |_, buf| buf.fill(0x5A),
            ),
        )
        .await
        .expect("sender must observe STOP_SENDING")
        .expect_err("send must not complete after the receiver cancels");
        assert!(err.is_bulk_policy_cancelled(), "{err:?}");
        let (res, _receiver) = rx_task.await.unwrap();
        assert!(res.unwrap_err().is_bulk_policy_cancelled());
        sender.close();
        client.close();
    }

    #[test]
    fn path_kind_classify_ip_detects_tailscale_v4_v6_and_lan() {
        use std::net::IpAddr;

        for ts_ip in [
            "100.64.0.0",
            "100.64.0.1",
            "100.100.100.100",
            "100.120.5.29",
            "100.127.255.255",
            "fd7a:115c:a1e0::1",
            "fd7a:115c:a1e0:ab12::34",
            "::ffff:100.64.1.2",
        ] {
            let ip: IpAddr = ts_ip.parse().expect("valid IP");
            assert_eq!(
                PathKind::classify_ip(ip),
                PathKind::Tailscale,
                "expected Tailscale for {ts_ip}"
            );
        }

        for lan_ip in [
            "100.63.255.255",
            "100.128.0.0",
            "192.168.0.162",
            "10.0.0.1",
            "127.0.0.1",
            "0.0.0.0",
            "8.8.8.8",
            "fd7a:115c:a1e1::1",
            "fe80::1",
            "::1",
            "::",
            "::ffff:192.168.0.50",
        ] {
            let ip: IpAddr = lan_ip.parse().expect("valid IP");
            assert_eq!(
                PathKind::classify_ip(ip),
                PathKind::DirectLan,
                "expected DirectLan for {lan_ip}"
            );
        }
    }

    #[tokio::test]
    async fn oversized_datagram_returns_typed_error_without_dropping_session() {
        let server = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::Tailscale).unwrap();
        let addr = server.local_addr().unwrap();
        let client = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::Tailscale).unwrap();

        let srv = tokio::spawn(async move {
            let sess = server.accept().await.unwrap().unwrap();
            let got = sess.recv_raw_datagram().await.unwrap();
            (got, sess.stats())
        });

        let sess = client
            .connect_with_role(addr, PathKind::Tailscale, SessionRole::Media)
            .await
            .unwrap();
        let max_dgram = sess.max_datagram_size().expect("datagrams enabled");
        let attempted = max_dgram + 512;
        let err = sess
            .send_raw_datagram(Bytes::from(vec![0xAB; attempted]))
            .expect_err("oversized datagram must return typed error");
        match err {
            TransportError::OversizedDatagram {
                attempted: got_attempted,
                max_allowed,
            } => {
                assert_eq!(got_attempted, attempted);
                assert_eq!(max_allowed, Some(max_dgram));
            }
            other => panic!("expected OversizedDatagram, got {other:?}"),
        }

        // Session must stay healthy after an OversizedDatagram error.
        let valid_payload = Bytes::from_static(b"ok-after-oversize");
        sess.send_raw_datagram(valid_payload.clone()).unwrap();
        let (received, srv_stats) = srv.await.unwrap();
        assert_eq!(received, valid_payload);
        assert_eq!(srv_stats.network_path, NetworkPath::TailscaleDirect);
        assert!(srv_stats.path.current_mtu >= 1200);

        sess.close();
        client.close();
    }

    #[tokio::test]
    async fn incoming_peer_refuse_and_into_future_and_trait_roundtrip() {
        async fn echo_via_trait<E: TransportEndpoint>(
            server: &E,
            refuse_addr: SocketAddr,
        ) -> Result<(), TransportError> {
            let first = server.accept_incoming().await.expect("first incoming");
            assert_eq!(first.remote_addr(), refuse_addr);
            first.refuse();

            // Loop past any in-flight Initial retransmit from the refused client,
            // then accept the second client via `IntoFuture`.
            let sess = loop {
                let inc = server.accept_incoming().await.expect("next incoming");
                if inc.remote_addr() == refuse_addr {
                    inc.refuse();
                    continue;
                }
                break inc.await?;
            };
            let wrapped = sess.clone();
            let ev = wrapped.recv_input_datagram().await?;
            wrapped.send_input_datagram(&ev)?;
            wrapped.closed().await;
            Ok(())
        }

        let server = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let addr = server.local_addr().unwrap();
        let refused_client =
            QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let refuse_addr = refused_client.local_addr().unwrap();
        let accepted_client =
            QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();

        let srv = tokio::spawn(async move {
            echo_via_trait(&server, refuse_addr).await.unwrap();
        });

        let refused = refused_client
            .connect_with_role(addr, PathKind::DirectLan, SessionRole::Input)
            .await;
        assert!(
            matches!(refused, Err(TransportError::Connection(_))),
            "refused incoming peer must fail client dial cleanly, got: {refused:?}"
        );

        let sess = TransportEndpoint::connect_with_role(
            &accepted_client,
            addr,
            PathKind::DirectLan,
            SessionRole::Input,
        )
        .await
        .unwrap();
        let sess = QuicPeer::wrap_connection(sess);
        let ping = InputEvent::new(11, 5000, InputKind::Ping, 0, 1, -1);
        TransportSession::send_input_datagram(&sess, &ping).unwrap();
        let echoed = TransportSession::recv_input_datagram(&sess).await.unwrap();
        assert_eq!(echoed, ping);

        let st = TransportSession::stats(&sess);
        assert_eq!(st.network_path, NetworkPath::DirectLan);
        assert!(st.udp_tx.datagrams > 0);
        sess.set_network_path(NetworkPath::TailscalePeerRelay);
        assert_eq!(sess.stats().network_path, NetworkPath::TailscalePeerRelay);

        sess.close();
        srv.await.unwrap();
        refused_client.close();
        accepted_client.close();
    }

    #[tokio::test]
    async fn late_armed_mutual_pinned_refuses_before_arm_and_enforces_pin_after_arm() {
        let trusted_client =
            QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let impostor_client =
            QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();

        let (server, arm_handle) = QuicPeer::bind_late_armed_mutual_pinned(
            "127.0.0.1:0".parse().unwrap(),
            PathKind::DirectLan,
            TrafficClass::InteractiveVoice,
            BufferProfile::Input,
        )
        .unwrap();
        assert!(!arm_handle.is_armed());
        assert!(!server.is_armed());
        assert_eq!(arm_handle.armed_pin(), None);

        let addr = server.local_addr().unwrap();
        let server_id = server.node_id();

        let srv = tokio::spawn(async move {
            // While unarmed, server.accept() refuses early dials and stays in the accept loop.
            // Once armed, record rejections (impostor) and echo on the first accepted trusted peer.
            let mut saw_rejection = false;
            loop {
                match server.accept().await {
                    Err(_) => {
                        saw_rejection = true;
                    }
                    Ok(Some(trusted_sess)) => {
                        assert!(
                            saw_rejection,
                            "impostor client must have been rejected before trusted client connected"
                        );
                        let ev = trusted_sess.recv_input_datagram().await.unwrap();
                        trusted_sess.send_input_datagram(&ev).unwrap();
                        trusted_sess.closed().await;
                        break;
                    }
                    Ok(None) => panic!("server closed unexpectedly"),
                }
            }
        });

        // (a) Dial BEFORE .arm() must be refused cleanly without completing handshake.
        let pre_arm = tokio::time::timeout(
            Duration::from_secs(2),
            trusted_client.connect_pinned_with_role(
                addr,
                PathKind::DirectLan,
                SessionRole::Input,
                server_id,
            ),
        )
        .await
        .expect("pre-arm dial must fail promptly via incoming.refuse()");
        assert!(
            matches!(pre_arm, Err(TransportError::Connection(_))),
            "expected refused Connection error before arming, got {pre_arm:?}"
        );

        // Arm the listener once ViewerSessionGrant arrives.
        arm_handle
            .arm(PinScheme::SpkiDerSha256V2, trusted_client.node_id())
            .expect("first arm must succeed");
        assert!(arm_handle.is_armed());
        assert_eq!(
            arm_handle.armed_pin(),
            Some((PinScheme::SpkiDerSha256V2, trusted_client.node_id()))
        );
        // Single-use: second arm attempt must fail closed.
        assert!(
            arm_handle
                .arm(PinScheme::SpkiDerSha256V2, impostor_client.node_id())
                .is_err()
        );

        // (b1) Dial AFTER .arm() with WRONG NodeId must fail.
        let impostor_res = impostor_client
            .connect_pinned_with_role(addr, PathKind::DirectLan, SessionRole::Input, server_id)
            .await;
        match impostor_res {
            Err(TransportError::Connection(_)) => {}
            Ok(sess) => {
                let io_err = tokio::time::timeout(Duration::from_secs(2), sess.recv_raw_datagram())
                    .await
                    .expect("impostor session must be closed promptly by server alert")
                    .expect_err("impostor recv must fail after TLS client-cert rejection");
                assert!(
                    matches!(io_err, TransportError::Connection(_)),
                    "expected Connection error on impostor session, got: {io_err:?}"
                );
            }
            Err(other) => panic!("unexpected error on impostor client: {other:?}"),
        }

        // (b2) Dial AFTER .arm() with EXACT pinned NodeId must succeed and exchange datagrams.
        let ok_sess = trusted_client
            .connect_pinned_with_role(addr, PathKind::DirectLan, SessionRole::Input, server_id)
            .await
            .expect("exact pinned NodeId must succeed after arming");
        let ping = InputEvent::new(42, 12_345, InputKind::Ping, 0, 7, -3);
        ok_sess.send_input_datagram(&ping).unwrap();
        let echoed = ok_sess.recv_input_datagram().await.unwrap();
        assert_eq!(echoed, ping);
        ok_sess.close();

        tokio::time::timeout(Duration::from_secs(2), srv)
            .await
            .expect("server task finished")
            .expect("server assertions passed");
        trusted_client.close();
        impostor_client.close();
    }

    #[tokio::test]
    async fn late_armed_cert_v1_fails_closed_against_rpk_client() {
        let client = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let (server, arm_handle) = QuicPeer::bind_late_armed_mutual_pinned(
            "127.0.0.1:0".parse().unwrap(),
            PathKind::DirectLan,
            TrafficClass::InteractiveVoice,
            BufferProfile::Input,
        )
        .unwrap();
        // The retired X.509 `cert-v1` scheme can never match an RFC 7250 ML-DSA-65 RPK client.
        arm_handle
            .arm(PinScheme::CertDerSha256V1, client.node_id())
            .unwrap();
        let addr = server.local_addr().unwrap();
        let server_id = server.node_id();

        let srv = tokio::spawn(async move {
            let res = server.accept().await;
            assert!(
                res.is_err(),
                "cert-v1 pin must fail closed against an RPK client, got {res:?}"
            );
        });

        let dial_res = client
            .connect_pinned_with_role(addr, PathKind::DirectLan, SessionRole::Input, server_id)
            .await;
        match dial_res {
            Err(TransportError::Connection(_)) => {}
            Ok(sess) => {
                let err = tokio::time::timeout(Duration::from_secs(2), sess.recv_raw_datagram())
                    .await
                    .expect("prompt close")
                    .expect_err("must reject mismatched pin scheme");
                assert!(matches!(err, TransportError::Connection(_)));
            }
            Err(other) => panic!("unexpected error: {other:?}"),
        }

        tokio::time::timeout(Duration::from_secs(2), srv)
            .await
            .expect("server task completed")
            .expect("server assertions passed");
        client.close();
    }

    // ---------------------------------------------------------------------------------------
    // W3-01 Slice 2: native RFC 7250 ML-DSA-65 RPK + X25519MLKEM768 end-to-end verification.
    // ---------------------------------------------------------------------------------------

    use rustls::internal::msgs::codec::{Codec, Reader};
    use std::sync::atomic::{AtomicUsize, Ordering};

    const SNI: &str = "plugged-in.local";

    fn dss(scheme: SignatureScheme, sig: &[u8]) -> DigitallySignedStruct {
        let mut enc = Vec::with_capacity(4 + sig.len());
        enc.extend_from_slice(&u16::from(scheme).to_be_bytes());
        enc.extend_from_slice(&u16::try_from(sig.len()).unwrap().to_be_bytes());
        enc.extend_from_slice(sig);
        DigitallySignedStruct::read(&mut Reader::init(&enc)).unwrap()
    }

    fn x509_fixture() -> CertificateDer<'static> {
        CertificateDer::from(include_bytes!("testdata/x509_ecdsa_p256_selfsigned.der").to_vec())
    }

    /// Drive an in-memory rustls handshake; returns which side failed and why.
    fn drive_tls(
        client: &mut rustls::ClientConnection,
        server: &mut rustls::ServerConnection,
    ) -> Result<(), (&'static str, rustls::Error)> {
        for _ in 0..32 {
            let mut buf = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut buf).unwrap();
            }
            // ML-DSA-65 flights span several records: keep feeding until the buffer drains.
            let mut rd = buf.as_slice();
            while !rd.is_empty() {
                server.read_tls(&mut rd).unwrap();
                server.process_new_packets().map_err(|e| ("server", e))?;
            }
            let mut buf = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut buf).unwrap();
            }
            let mut rd = buf.as_slice();
            while !rd.is_empty() {
                client.read_tls(&mut rd).unwrap();
                client.process_new_packets().map_err(|e| ("client", e))?;
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok(());
            }
        }
        panic!("in-memory TLS handshake did not converge");
    }

    /// Classic WebPKI-style X.509 verifier stand-in that does NOT negotiate RFC 7250 RPKs.
    #[derive(Debug)]
    struct X509OnlyVerifier(Arc<rustls::crypto::CryptoProvider>);

    impl ServerCertVerifier for X509OnlyVerifier {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    #[tokio::test]
    async fn quic_handshake_negotiates_x25519mlkem768_and_ml_dsa_65_rpk() {
        let server = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let client = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let addr = server.local_addr().unwrap();
        let (server_id, client_id) = (server.node_id(), client.node_id());
        assert_eq!(server.spki_der().len(), 1974);
        assert_eq!(client.spki_der().len(), ML_DSA_65_SPKI_DER_LEN_FOR_TESTS);
        assert_eq!(server.pin_scheme(), PinScheme::SpkiDerSha256V2);
        assert_eq!(server.rotation_epoch(), 1);
        assert_eq!(server_id, NodeId::from_spki_der(server.spki_der()));

        let srv = tokio::spawn(async move {
            let sess = server.accept().await.unwrap().unwrap();
            let kex = sess.negotiated_key_exchange_group();
            let peer = sess.peer_spki_node_id();
            let ev = sess.recv_input_datagram().await.unwrap();
            sess.send_input_datagram(&ev).unwrap();
            sess.closed().await;
            (kex, peer, ev)
        });

        let sess = client
            .connect_pinned_with_role(addr, PathKind::DirectLan, SessionRole::Input, server_id)
            .await
            .expect("ML-DSA-65 RPK handshake must succeed");
        assert_eq!(
            sess.negotiated_key_exchange_group(),
            Some(rustls::NamedGroup::X25519MLKEM768),
            "client must negotiate hybrid PQ X25519MLKEM768"
        );
        assert_eq!(sess.peer_spki_node_id(), Some(server_id));

        let ping = InputEvent::new(5, 4242, InputKind::Ping, 0, 9, -9);
        sess.send_input_datagram(&ping).unwrap();
        assert_eq!(sess.recv_input_datagram().await.unwrap(), ping);
        sess.close();

        let (srv_kex, srv_peer, srv_ev) = tokio::time::timeout(Duration::from_secs(2), srv)
            .await
            .expect("server finished")
            .unwrap();
        assert_eq!(
            srv_kex,
            Some(rustls::NamedGroup::X25519MLKEM768),
            "server must negotiate hybrid PQ X25519MLKEM768"
        );
        assert_eq!(
            srv_peer,
            Some(client_id),
            "server sees client's ML-DSA-65 SPKI NodeId"
        );
        assert_eq!(srv_ev, ping);
        client.close();

        // Cross-check with rustls' own per-connection accounting over the production configs.
        let server_identity = DeviceIdentity::generate_ml_dsa_65().unwrap();
        let client_identity = DeviceIdentity::generate_ml_dsa_65().unwrap();
        let server_tls = build_server_tls_config(
            &server_identity,
            ClientPinPolicy::Fixed {
                pin_scheme: PinScheme::SpkiDerSha256V2,
                expected_client: client_identity.node_id(),
            },
        )
        .unwrap();
        let client_tls = build_client_tls_config(
            &client_identity,
            PinScheme::SpkiDerSha256V2,
            Some(server_identity.node_id()),
        )
        .unwrap();
        let mut c =
            rustls::ClientConnection::new(Arc::new(client_tls), ServerName::try_from(SNI).unwrap())
                .unwrap();
        let mut s = rustls::ServerConnection::new(Arc::new(server_tls)).unwrap();
        drive_tls(&mut c, &mut s).expect("in-memory RPK handshake");
        for (side, group, version, certs) in [
            (
                "client",
                c.negotiated_key_exchange_group().map(|g| g.name()),
                c.protocol_version(),
                c.peer_certificates().map(<[_]>::to_vec),
            ),
            (
                "server",
                s.negotiated_key_exchange_group().map(|g| g.name()),
                s.protocol_version(),
                s.peer_certificates().map(<[_]>::to_vec),
            ),
        ] {
            assert_eq!(
                group,
                Some(rustls::NamedGroup::X25519MLKEM768),
                "{side} kex"
            );
            assert_eq!(
                version,
                Some(rustls::ProtocolVersion::TLSv1_3),
                "{side} version"
            );
            let certs = certs.expect("peer RPK present");
            assert_eq!(certs.len(), 1, "{side}: RPK carries exactly one SPKI");
            assert_eq!(
                certs[0].as_ref().len(),
                1974,
                "{side}: ML-DSA-65 SPKI length"
            );
        }
        assert_eq!(
            NodeId::from_spki_der(c.peer_certificates().unwrap()[0].as_ref()),
            server_identity.node_id()
        );
        assert_eq!(
            NodeId::from_spki_der(s.peer_certificates().unwrap()[0].as_ref()),
            client_identity.node_id()
        );
    }

    const ML_DSA_65_SPKI_DER_LEN_FOR_TESTS: usize = crate::identity::ML_DSA_65_SPKI_DER_LEN;

    #[tokio::test]
    async fn rpk_rejects_wrong_pin_cert_v1_scheme_and_non_rpk_x509_peer() {
        // (a) Client dialing with the retired cert-v1 scheme fails closed (even with the right id).
        let server = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let addr = server.local_addr().unwrap();
        let server_id = server.node_id();
        let client = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let srv = tokio::spawn(async move {
            let mut results = Vec::new();
            for _ in 0..3 {
                results.push(server.accept().await.map(|s| s.is_some()).is_ok());
            }
            results
        });
        let err = client
            .connect_pinned_with_scheme(
                addr,
                PathKind::DirectLan,
                SessionRole::Input,
                PinScheme::CertDerSha256V1,
                server_id,
            )
            .await
            .expect_err("cert-v1 pin must fail closed");
        assert!(matches!(err, TransportError::Connection(_)), "{err:?}");
        let err = client
            .connect_pinned_with_scheme(
                addr,
                PathKind::DirectLan,
                SessionRole::Input,
                PinScheme::SpkiDerSha256V2,
                NodeId([0xA5; 32]),
            )
            .await
            .expect_err("wrong spki-v2 pin must fail closed");
        assert!(matches!(err, TransportError::Connection(_)), "{err:?}");
        let ok = client
            .connect_pinned_with_scheme(
                addr,
                PathKind::DirectLan,
                SessionRole::Input,
                PinScheme::SpkiDerSha256V2,
                server_id,
            )
            .await
            .expect("correct spki-v2 pin succeeds");
        ok.close();
        let results = tokio::time::timeout(Duration::from_secs(3), srv)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            results,
            [false, false, true],
            "server sees two failed + one good handshake"
        );
        client.close();

        // (b) Late-armed cert-v1: covered end-to-end by
        //     `late_armed_cert_v1_fails_closed_against_rpk_client`.

        // (c) Real rustls handshake: standard X.509 (non-RPK) client vs production server config.
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server_identity = DeviceIdentity::generate_ml_dsa_65().unwrap();
        let server_tls =
            build_server_tls_config(&server_identity, ClientPinPolicy::AnyRpk).unwrap();
        let mut x509_client_tls =
            rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(X509OnlyVerifier(Arc::clone(&provider))))
                .with_no_client_auth();
        x509_client_tls.alpn_protocols = vec![ALPN_PLUGGED_IN.to_vec()];
        let mut c = rustls::ClientConnection::new(
            Arc::new(x509_client_tls),
            ServerName::try_from(SNI).unwrap(),
        )
        .unwrap();
        let mut s = rustls::ServerConnection::new(Arc::new(server_tls)).unwrap();
        let (side, err) = drive_tls(&mut c, &mut s).expect_err("X.509 client must be rejected");
        assert_eq!(side, "server");
        assert_eq!(
            err,
            rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::IncorrectCertificateTypeExtension
            )
        );

        // (d) Verifier units: X.509 / non-ML-DSA-65 blobs, chains, pins, schemes, TLS 1.2.
        let id = DeviceIdentity::generate_ml_dsa_65().unwrap();
        let other = DeviceIdentity::generate_ml_dsa_65().unwrap();
        let spki = CertificateDer::from(id.spki_der().to_vec());
        let x509 = x509_fixture();
        let mut wrong_oid = id.spki_der().to_vec();
        wrong_oid[16] = 0x11; // id-ml-dsa-44
        let wrong_oid = CertificateDer::from(wrong_oid);
        let name = ServerName::try_from(SNI).unwrap();
        let now = UnixTime::now();

        let sv = PeerCertVerifier {
            provider: Arc::clone(&provider),
            pin_scheme: PinScheme::SpkiDerSha256V2,
            expected_peer: Some(id.node_id()),
        };
        assert!(sv.requires_raw_public_keys());
        assert_eq!(sv.supported_verify_schemes(), [SignatureScheme::ML_DSA_65]);
        assert!(sv.verify_server_cert(&spki, &[], &name, &[], now).is_ok());
        for bad in [&x509, &wrong_oid] {
            assert!(sv.verify_server_cert(bad, &[], &name, &[], now).is_err());
        }
        assert!(
            sv.verify_server_cert(&spki, std::slice::from_ref(&spki), &name, &[], now)
                .is_err(),
            "RPK with intermediates"
        );
        let sv_other = PeerCertVerifier {
            provider: Arc::clone(&provider),
            pin_scheme: PinScheme::SpkiDerSha256V2,
            expected_peer: Some(other.node_id()),
        };
        assert!(
            sv_other
                .verify_server_cert(&spki, &[], &name, &[], now)
                .is_err()
        );
        let sv_v1 = PeerCertVerifier {
            provider: Arc::clone(&provider),
            pin_scheme: PinScheme::CertDerSha256V1,
            expected_peer: None,
        };
        let v1_err = sv_v1
            .verify_server_cert(&spki, &[], &name, &[], now)
            .unwrap_err();
        assert!(v1_err.to_string().contains("retired"), "{v1_err}");

        let cv_any = PeerClientCertVerifier {
            provider: Arc::clone(&provider),
            policy: ClientPinPolicy::AnyRpk,
        };
        assert!(cv_any.requires_raw_public_keys());
        assert!(cv_any.client_auth_mandatory() && cv_any.offer_client_auth());
        assert_eq!(
            cv_any.supported_verify_schemes(),
            [SignatureScheme::ML_DSA_65]
        );
        assert!(cv_any.verify_client_cert(&spki, &[], now).is_ok());
        for bad in [&x509, &wrong_oid] {
            assert!(cv_any.verify_client_cert(bad, &[], now).is_err());
        }
        assert!(
            cv_any
                .verify_client_cert(&spki, std::slice::from_ref(&spki), now)
                .is_err()
        );
        for policy in [
            ClientPinPolicy::Fixed {
                pin_scheme: PinScheme::CertDerSha256V1,
                expected_client: id.node_id(),
            },
            ClientPinPolicy::Fixed {
                pin_scheme: PinScheme::SpkiDerSha256V2,
                expected_client: other.node_id(),
            },
            ClientPinPolicy::LateArmed(Arc::new(OnceLock::new())),
        ] {
            let cv = PeerClientCertVerifier {
                provider: Arc::clone(&provider),
                policy,
            };
            assert!(cv.verify_client_cert(&spki, &[], now).is_err(), "{cv:?}");
        }
        let cv_fixed = PeerClientCertVerifier {
            provider: Arc::clone(&provider),
            policy: ClientPinPolicy::Fixed {
                pin_scheme: PinScheme::SpkiDerSha256V2,
                expected_client: id.node_id(),
            },
        };
        assert!(cv_fixed.verify_client_cert(&spki, &[], now).is_ok());

        // Real ML-DSA-65 CertificateVerify signatures: accepted only under ML_DSA_65 for this key.
        let ck = id.certified_key(&provider).unwrap();
        let msg = b"TLS 1.3, server CertificateVerify\x00transcript-hash";
        let sig = ck
            .key
            .choose_scheme(&[SignatureScheme::ML_DSA_65])
            .unwrap()
            .sign(msg)
            .unwrap();
        let good = dss(SignatureScheme::ML_DSA_65, &sig);
        let ecdsa = dss(SignatureScheme::ECDSA_NISTP256_SHA256, &sig);
        let other_spki = CertificateDer::from(other.spki_der().to_vec());
        assert!(sv.verify_tls13_signature(msg, &spki, &good).is_ok());
        assert!(cv_any.verify_tls13_signature(msg, &spki, &good).is_ok());
        assert!(
            sv.verify_tls13_signature(b"tampered", &spki, &good)
                .is_err()
        );
        assert!(sv.verify_tls13_signature(msg, &other_spki, &good).is_err());
        assert!(sv.verify_tls13_signature(msg, &x509, &good).is_err());
        for v in [
            &sv as &dyn ServerCertVerifierProbe,
            &cv_any as &dyn ServerCertVerifierProbe,
        ] {
            let e = v.tls13(msg, &spki, &ecdsa).unwrap_err();
            assert!(e.to_string().contains("ML_DSA_65"), "{e}");
            let e = v.tls12(msg, &spki, &good).unwrap_err();
            assert!(e.to_string().contains("TLS 1.2"), "{e}");
        }
    }

    /// Uniform view over both verifier traits for the signature-scheme assertions above.
    trait ServerCertVerifierProbe {
        fn tls13(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error>;
        fn tls12(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error>;
    }

    impl ServerCertVerifierProbe for PeerCertVerifier {
        fn tls13(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            self.verify_tls13_signature(m, c, d)
        }
        fn tls12(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            self.verify_tls12_signature(m, c, d)
        }
    }

    impl ServerCertVerifierProbe for PeerClientCertVerifier {
        fn tls13(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            self.verify_tls13_signature(m, c, d)
        }
        fn tls12(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            self.verify_tls12_signature(m, c, d)
        }
    }

    /// RFC 5246 TLS 1.2 ClientHello record: legacy_version 0x0303, ECDHE-ECDSA/RSA AES-128-GCM
    /// suites, x25519 + ecdsa_secp256r1_sha256, ALPN `plugged-in/1`, no `supported_versions`.
    fn raw_tls12_client_hello() -> Vec<u8> {
        fn ext(out: &mut Vec<u8>, ty: u16, body: &[u8]) {
            out.extend_from_slice(&ty.to_be_bytes());
            out.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
            out.extend_from_slice(body);
        }
        let mut alpn = vec![0x00, 13, 12];
        alpn.extend_from_slice(ALPN_PLUGGED_IN);
        let mut exts = Vec::new();
        ext(&mut exts, 0x000a, &[0x00, 0x02, 0x00, 0x1d]); // supported_groups: x25519
        ext(&mut exts, 0x000b, &[0x01, 0x00]); // ec_point_formats: uncompressed
        ext(&mut exts, 0x000d, &[0x00, 0x02, 0x04, 0x03]); // signature_algorithms
        ext(&mut exts, 0x0010, &alpn);

        let mut body = vec![0x03, 0x03]; // client_version = TLS 1.2
        body.extend_from_slice(&[0x5a; 32]); // random
        body.push(0x00); // empty legacy_session_id
        body.extend_from_slice(&[0x00, 0x04, 0xc0, 0x2b, 0xc0, 0x2f]); // cipher_suites
        body.extend_from_slice(&[0x01, 0x00]); // compression_methods: null
        body.extend_from_slice(&u16::try_from(exts.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&exts);

        let len = u32::try_from(body.len()).unwrap().to_be_bytes();
        let mut handshake = vec![0x01, len[1], len[2], len[3]]; // ClientHello + uint24 length
        handshake.extend_from_slice(&body);
        let mut record = vec![0x16, 0x03, 0x01]; // handshake record, legacy record version
        record.extend_from_slice(&u16::try_from(handshake.len()).unwrap().to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn server_tls_config_rejects_raw_tls12_client_hello() {
        let identity = DeviceIdentity::generate_ml_dsa_65().unwrap();
        let server_tls = build_server_tls_config(&identity, ClientPinPolicy::AnyRpk).unwrap();
        assert_eq!(server_tls.max_early_data_size, 0);
        let mut server = rustls::ServerConnection::new(Arc::new(server_tls)).unwrap();

        let hello = raw_tls12_client_hello();
        assert_eq!(&hello[..3], &[0x16, 0x03, 0x01]);
        assert_eq!(
            &hello[9..11],
            &[0x03, 0x03],
            "ClientHello.client_version = TLS 1.2"
        );
        assert_eq!(server.read_tls(&mut hello.as_slice()).unwrap(), hello.len());
        let err = server
            .process_new_packets()
            .expect_err("TLS 1.3-only server must reject a TLS 1.2 ClientHello");
        assert!(
            matches!(err, rustls::Error::PeerIncompatible(_)),
            "expected a version incompatibility (not a parse error), got {err:?}"
        );
        // The server answers with a fatal TLS alert record and never reaches a handshake state.
        let mut out = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut out).unwrap();
        }
        assert_eq!(
            out.first(),
            Some(&0x15),
            "fatal alert record expected, got {out:02x?}"
        );
        assert!(server.protocol_version().is_none() || !server.is_handshaking());
    }

    /// Counts TLS 1.3 tickets stored / taken by the client (proves resumption was offered).
    #[derive(Debug)]
    struct CountingSessionStore {
        inner: rustls::client::ClientSessionMemoryCache,
        inserted: AtomicUsize,
        taken: AtomicUsize,
    }

    impl CountingSessionStore {
        fn new() -> Self {
            Self {
                inner: rustls::client::ClientSessionMemoryCache::new(16),
                inserted: AtomicUsize::new(0),
                taken: AtomicUsize::new(0),
            }
        }
    }

    impl rustls::client::ClientSessionStore for CountingSessionStore {
        fn set_kx_hint(&self, n: ServerName<'static>, g: rustls::NamedGroup) {
            self.inner.set_kx_hint(n, g);
        }
        fn kx_hint(&self, n: &ServerName<'_>) -> Option<rustls::NamedGroup> {
            self.inner.kx_hint(n)
        }
        fn set_tls12_session(
            &self,
            n: ServerName<'static>,
            v: rustls::client::Tls12ClientSessionValue,
        ) {
            self.inner.set_tls12_session(n, v);
        }
        fn tls12_session(
            &self,
            n: &ServerName<'_>,
        ) -> Option<rustls::client::Tls12ClientSessionValue> {
            self.inner.tls12_session(n)
        }
        fn remove_tls12_session(&self, n: &ServerName<'static>) {
            self.inner.remove_tls12_session(n);
        }
        fn insert_tls13_ticket(
            &self,
            n: ServerName<'static>,
            v: rustls::client::Tls13ClientSessionValue,
        ) {
            self.inserted.fetch_add(1, Ordering::SeqCst);
            self.inner.insert_tls13_ticket(n, v);
        }
        fn take_tls13_ticket(
            &self,
            n: &ServerName<'static>,
        ) -> Option<rustls::client::Tls13ClientSessionValue> {
            let v = self.inner.take_tls13_ticket(n);
            if v.is_some() {
                self.taken.fetch_add(1, Ordering::SeqCst);
            }
            v
        }
    }

    /// Wraps the production [`PeerCertVerifier`], counting full certificate verifications
    /// (a resumed TLS 1.3 PSK handshake carries no server Certificate, so the count stays put).
    #[derive(Debug)]
    struct CountingServerVerifier {
        inner: PeerCertVerifier,
        calls: Arc<AtomicUsize>,
    }

    impl ServerCertVerifier for CountingServerVerifier {
        fn verify_server_cert(
            &self,
            e: &CertificateDer<'_>,
            i: &[CertificateDer<'_>],
            n: &ServerName<'_>,
            o: &[u8],
            t: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.inner.verify_server_cert(e, i, n, o, t)
        }
        fn verify_tls12_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            self.inner.verify_tls12_signature(m, c, d)
        }
        fn verify_tls13_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            self.inner.verify_tls13_signature(m, c, d)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.inner.supported_verify_schemes()
        }
        fn requires_raw_public_keys(&self) -> bool {
            self.inner.requires_raw_public_keys()
        }
    }

    #[tokio::test]
    async fn quic_0rtt_early_data_disabled_and_rejected() {
        let server = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let client = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let addr = server.local_addr().unwrap();
        let server_id = server.node_id();

        // Production configs: 0-RTT is off on both sides.
        let server_tls =
            build_server_tls_config(&server.identity, ClientPinPolicy::AnyRpk).unwrap();
        assert_eq!(server_tls.max_early_data_size, 0);
        let client_tls = build_client_tls_config(
            &client.identity,
            PinScheme::SpkiDerSha256V2,
            Some(server_id),
        )
        .unwrap();
        assert!(!client_tls.enable_early_data);

        let srv = tokio::spawn(async move {
            loop {
                match server.accept().await {
                    Ok(Some(sess)) => {
                        tokio::spawn(async move {
                            while let Ok(ev) = sess.recv_input_datagram().await {
                                if sess.send_input_datagram(&ev).is_err() {
                                    break;
                                }
                            }
                        });
                    }
                    Ok(None) => break,
                    Err(_) => {}
                }
            }
        });

        // `rogue_client_early_data = true` models a peer that wants 0-RTT: our server's tickets
        // advertise `max_early_data_size = 0`, so it still cannot send early data.
        for rogue_client_early_data in [false, true] {
            let store = Arc::new(CountingSessionStore::new());
            let full_verifications = Arc::new(AtomicUsize::new(0));
            let mut tls = build_client_tls_config(
                &client.identity,
                PinScheme::SpkiDerSha256V2,
                Some(server_id),
            )
            .unwrap();
            tls.resumption = rustls::client::Resumption::store(store.clone());
            tls.dangerous()
                .set_certificate_verifier(Arc::new(CountingServerVerifier {
                    inner: PeerCertVerifier {
                        provider: Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
                        pin_scheme: PinScheme::SpkiDerSha256V2,
                        expected_peer: Some(server_id),
                    },
                    calls: Arc::clone(&full_verifications),
                }));
            tls.enable_early_data = rogue_client_early_data;
            let mut cfg = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
            cfg.transport_config(build_transport_config(
                PathKind::DirectLan,
                SessionRole::Input,
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicBool::new(false)),
            ));

            // 1st connection: full 1-RTT handshake, then wait for the NewSessionTicket.
            let conn1 = client
                .endpoint
                .connect_with(cfg.clone(), addr, SNI)
                .unwrap()
                .await
                .expect("cold 1-RTT handshake");
            let s1 = PeerSession::from_connection(conn1, NetworkPath::DirectLan);
            let p1 = InputEvent::new(1, 10, InputKind::Ping, 0, 1, 1);
            s1.send_input_datagram(&p1).unwrap();
            assert_eq!(s1.recv_input_datagram().await.unwrap(), p1);
            tokio::time::timeout(Duration::from_secs(2), async {
                while store.inserted.load(Ordering::SeqCst) == 0 {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .expect("server must issue a TLS 1.3 NewSessionTicket");
            assert_eq!(full_verifications.load(Ordering::SeqCst), 1);
            s1.close();

            // 2nd connection: 0-RTT must be refused; the 1-RTT resumption must still succeed.
            let connecting = client.endpoint.connect_with(cfg, addr, SNI).unwrap();
            let connecting = match connecting.into_0rtt() {
                Ok(_) => panic!(
                    "0-RTT must be rejected (client enable_early_data = {rogue_client_early_data})"
                ),
                Err(connecting) => connecting,
            };
            let conn2 = connecting.await.expect("1-RTT resumption handshake");
            assert_eq!(
                store.taken.load(Ordering::SeqCst),
                1,
                "client must offer the stored resumption ticket"
            );
            assert_eq!(
                full_verifications.load(Ordering::SeqCst),
                1,
                "resumed PSK handshake must not need a second full RPK verification"
            );
            let s2 = PeerSession::from_connection(conn2, NetworkPath::DirectLan);
            assert_eq!(s2.peer_spki_node_id(), Some(server_id));
            assert_eq!(
                s2.negotiated_key_exchange_group(),
                Some(rustls::NamedGroup::X25519MLKEM768)
            );
            let p2 = InputEvent::new(2, 20, InputKind::Ping, 0, 2, 2);
            s2.send_input_datagram(&p2).unwrap();
            assert_eq!(s2.recv_input_datagram().await.unwrap(), p2);
            s2.close();
        }

        client.close();
        srv.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn file_identity_store_reload_and_rotation_over_real_quic_handshake() {
        use crate::identity::tests::fs_fixture::ScratchDir;
        use crate::{FileIdentityStore, IdentityStore};

        let scratch = ScratchDir::new("quic");
        let server_dir = scratch.path().join("server");
        let client_dir = scratch.path().join("client");

        // First "process": mint and persist both identities; the client pins the server NodeId.
        let pinned_server_id = FileIdentityStore::new(server_dir.clone())
            .load_or_generate_ml_dsa_65()
            .unwrap()
            .node_id();
        let client_identity = FileIdentityStore::new(client_dir.clone())
            .load_or_generate_ml_dsa_65()
            .unwrap();
        let client_id = client_identity.node_id();

        // Restart: reload from disk and complete a mutually pinned handshake with the old pins.
        let server_identity = FileIdentityStore::new(server_dir.clone())
            .load_or_generate_ml_dsa_65()
            .unwrap();
        assert_eq!(server_identity.node_id(), pinned_server_id);
        let reloaded_client = FileIdentityStore::new(client_dir)
            .load_or_generate_ml_dsa_65()
            .unwrap();
        assert_eq!(reloaded_client.node_id(), client_id);

        let server = QuicPeer::bind_mutual_pinned_with_identity(
            "127.0.0.1:0".parse().unwrap(),
            PathKind::DirectLan,
            TrafficClass::InteractiveVoice,
            BufferProfile::Input,
            client_id,
            server_identity,
        )
        .unwrap();
        assert_eq!(server.node_id(), pinned_server_id);
        let addr = server.local_addr().unwrap();
        let client = QuicPeer::bind_with_identity(
            "127.0.0.1:0".parse().unwrap(),
            PathKind::DirectLan,
            TrafficClass::BestEffort,
            BufferProfile::Input,
            reloaded_client,
        )
        .unwrap();
        assert_eq!(client.node_id(), client_id);

        let srv = tokio::spawn(async move {
            let sess = server.accept().await.unwrap().unwrap();
            let peer = sess.peer_spki_node_id();
            let ev = sess.recv_input_datagram().await.unwrap();
            sess.send_input_datagram(&ev).unwrap();
            sess.closed().await;
            server.close();
            peer
        });
        let sess = client
            .connect_pinned_with_role(
                addr,
                PathKind::DirectLan,
                SessionRole::Input,
                pinned_server_id,
            )
            .await
            .expect("reloaded identities must satisfy pre-restart pins");
        let ping = InputEvent::new(9, 900, InputKind::Ping, 0, 3, 3);
        sess.send_input_datagram(&ping).unwrap();
        assert_eq!(sess.recv_input_datagram().await.unwrap(), ping);
        sess.close();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), srv)
                .await
                .unwrap()
                .unwrap(),
            Some(client_id)
        );

        // Rotation: the server's epoch-2 key no longer satisfies the epoch-1 pin.
        let rotated = FileIdentityStore::new(server_dir)
            .rotate_ml_dsa_65()
            .unwrap();
        assert_eq!(rotated.rotation_epoch(), 2);
        assert_ne!(rotated.node_id(), pinned_server_id);
        let rotated_id = rotated.node_id();
        let server2 = QuicPeer::bind_mutual_pinned_with_identity(
            "127.0.0.1:0".parse().unwrap(),
            PathKind::DirectLan,
            TrafficClass::InteractiveVoice,
            BufferProfile::Input,
            client_id,
            rotated,
        )
        .unwrap();
        assert_eq!(server2.rotation_epoch(), 2);
        let addr2 = server2.local_addr().unwrap();
        let srv2 = tokio::spawn(async move {
            let stale = server2.accept().await;
            let fresh = server2.accept().await;
            (stale.is_err(), matches!(fresh, Ok(Some(_))))
        });
        let stale = client
            .connect_pinned_with_role(
                addr2,
                PathKind::DirectLan,
                SessionRole::Input,
                pinned_server_id,
            )
            .await;
        assert!(
            stale.is_err(),
            "stale epoch-1 pin must fail closed after rotation"
        );
        let fresh = client
            .connect_pinned_with_role(addr2, PathKind::DirectLan, SessionRole::Input, rotated_id)
            .await
            .expect("re-pinned epoch-2 NodeId succeeds");
        fresh.close();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), srv2)
                .await
                .unwrap()
                .unwrap(),
            (true, true)
        );
        client.close();
    }

    // ----------------------------------------------------------------------------------------- //
    // W3-03: dual-stack sockets, family-preserving rebind
    // ----------------------------------------------------------------------------------------- //

    fn ipv6_loopback_available() -> bool {
        UdpSocket::bind("[::1]:0").is_ok()
    }

    fn dual_stack_available() -> bool {
        preferred_wildcard_bind_ip().is_ipv6()
    }

    /// Spawn an echo server that echoes every input datagram on up to `sessions` connections.
    fn spawn_echo_server(
        server: QuicPeer,
        sessions: usize,
    ) -> tokio::task::JoinHandle<Vec<SocketAddr>> {
        tokio::spawn(async move {
            let mut remotes = Vec::new();
            for _ in 0..sessions {
                let Ok(Some(session)) = server.accept().await else {
                    break;
                };
                remotes.push(session.remote_addr());
                tokio::spawn(async move {
                    while let Ok(ev) = session.recv_input_datagram().await {
                        if session.send_input_datagram(&ev).is_err() {
                            break;
                        }
                    }
                });
            }
            // Keep the endpoint alive while echo tasks run.
            tokio::time::sleep(Duration::from_secs(3)).await;
            remotes
        })
    }

    async fn echo_round_trip(session: &PeerSession, seq: u64) {
        let ping = InputEvent::new(seq, seq * 10, InputKind::Ping, 0, 1, 2);
        session.send_input_datagram(&ping).unwrap();
        let echoed = tokio::time::timeout(Duration::from_secs(2), session.recv_input_datagram())
            .await
            .expect("echo within 2 s")
            .unwrap();
        assert_eq!(echoed, ping);
    }

    #[test]
    fn socket_address_family_reports_supported_ips() {
        let v4 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2));
        let v6 = IpAddr::V6("fd00::1".parse().unwrap());
        let mapped = IpAddr::V6(Ipv4Addr::new(192, 168, 1, 2).to_ipv6_mapped());

        let fam = SocketAddressFamily::Ipv4Only;
        assert!(fam.supports_ipv4() && !fam.supports_ipv6());
        assert!(fam.supports_ip(v4) && !fam.supports_ip(v6) && fam.supports_ip(mapped));

        let fam = SocketAddressFamily::Ipv6Only;
        assert!(!fam.supports_ipv4() && fam.supports_ipv6());
        assert!(!fam.supports_ip(v4) && fam.supports_ip(v6) && !fam.supports_ip(mapped));

        let fam = SocketAddressFamily::DualStack;
        assert!(fam.supports_ipv4() && fam.supports_ipv6());
        assert!(fam.supports_ip(v4) && fam.supports_ip(v6) && fam.supports_ip(mapped));
    }

    #[test]
    fn normalize_target_maps_and_unmaps_ipv4() {
        let v4: SocketAddr = "127.0.0.1:4433".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:4433".parse().unwrap();
        let v6: SocketAddr = "[fd00::1]:4433".parse().unwrap();

        assert_eq!(
            normalize_target_for_socket(v4, SocketAddressFamily::DualStack),
            mapped
        );
        assert_eq!(
            normalize_target_for_socket(v6, SocketAddressFamily::DualStack),
            v6
        );
        assert_eq!(
            normalize_target_for_socket(mapped, SocketAddressFamily::Ipv4Only),
            v4
        );
        assert_eq!(
            normalize_target_for_socket(v4, SocketAddressFamily::Ipv4Only),
            v4
        );
        assert_eq!(
            normalize_target_for_socket(v6, SocketAddressFamily::Ipv6Only),
            v6
        );
        assert_eq!(canonical_socket_addr(mapped), v4);
        assert_eq!(canonical_socket_addr(v6), v6);
    }

    #[test]
    fn classify_ip_handles_ipv4_mapped_ipv6() {
        let ts_mapped = IpAddr::V6(Ipv4Addr::new(100, 101, 102, 103).to_ipv6_mapped());
        let lan_mapped = IpAddr::V6(Ipv4Addr::new(192, 168, 7, 9).to_ipv6_mapped());
        assert_eq!(PathKind::classify_ip(ts_mapped), PathKind::Tailscale);
        assert_eq!(PathKind::classify_ip(lan_mapped), PathKind::DirectLan);
        assert_eq!(
            initial_network_path(SocketAddr::new(ts_mapped, 1), PathKind::DirectLan),
            NetworkPath::TailscaleDirect
        );
        assert_eq!(
            initial_network_path(SocketAddr::new(lan_mapped, 1), PathKind::DirectLan),
            NetworkPath::DirectLan
        );
    }

    #[test]
    fn bind_udp_socket_reports_family() {
        let tc = TrafficClass::BestEffort;
        let profile = BufferProfile::Input;
        let (_s, _, fam) = bind_udp_socket("127.0.0.1:0".parse().unwrap(), tc, profile).unwrap();
        assert_eq!(fam, SocketAddressFamily::Ipv4Only);
        let (_s, _, fam) = bind_udp_socket("0.0.0.0:0".parse().unwrap(), tc, profile).unwrap();
        assert_eq!(fam, SocketAddressFamily::Ipv4Only);
        if ipv6_loopback_available() {
            let (_s, _, fam) = bind_udp_socket("[::1]:0".parse().unwrap(), tc, profile).unwrap();
            assert_eq!(fam, SocketAddressFamily::Ipv6Only);
        }
        if dual_stack_available() {
            let (_s, _, fam) = bind_udp_socket("[::]:0".parse().unwrap(), tc, profile).unwrap();
            assert_eq!(fam, SocketAddressFamily::DualStack);
            let (_s, _, fam) =
                bind_udp_socket_as("[::]:0".parse().unwrap(), tc, profile, Some(false)).unwrap();
            assert_eq!(fam, SocketAddressFamily::Ipv6Only);
        }
    }

    #[test]
    fn preferred_wildcard_bind_ip_is_unspecified_and_stable() {
        let ip = preferred_wildcard_bind_ip();
        assert!(ip.is_unspecified());
        assert_eq!(ip, preferred_wildcard_bind_ip());
        assert_eq!(ip.is_ipv6(), probe_dual_stack());
    }

    #[tokio::test]
    async fn quic_peer_reports_socket_family() {
        let v4 = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        assert_eq!(v4.socket_family(), SocketAddressFamily::Ipv4Only);
        assert!(v4.supports_ipv4() && !v4.supports_ipv6());
        v4.close();
        if dual_stack_available() {
            let ds = QuicPeer::bind("[::]:0".parse().unwrap(), PathKind::DirectLan).unwrap();
            assert_eq!(ds.socket_family(), SocketAddressFamily::DualStack);
            assert!(ds.supports_ipv4() && ds.supports_ipv6());
            ds.close();
        }
    }

    #[tokio::test]
    async fn ipv4_only_endpoint_rejects_native_ipv6_target_but_accepts_mapped() {
        let server = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let port = server.local_addr().unwrap().port();
        let echo = spawn_echo_server(server, 1);
        let client = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();

        let native_v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port);
        assert!(matches!(
            client.connect(native_v6, PathKind::DirectLan).await,
            Err(TransportError::Connect(_))
        ));
        // An IPv4-mapped target is unmapped for the IPv4-only socket instead of failing.
        let mapped = SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), port);
        let session = client.connect(mapped, PathKind::DirectLan).await.unwrap();
        assert_eq!(
            session.remote_addr(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
        );
        echo_round_trip(&session, 1).await;
        session.close();
        client.close();
        echo.abort();
    }

    #[tokio::test]
    async fn dual_stack_endpoint_accepts_and_dials_ipv4_and_ipv6_and_survives_rebind() {
        if !dual_stack_available() || !ipv6_loopback_available() {
            eprintln!("skipping: host lacks dual-stack sockets or ::1");
            return;
        }

        // 1. A dual-stack `[::]` listener accepts both an IPv4 and an IPv6 client.
        let ds_server = QuicPeer::bind("[::]:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        assert_eq!(ds_server.socket_family(), SocketAddressFamily::DualStack);
        let ds_port = ds_server.local_addr().unwrap().port();
        let ds_echo = spawn_echo_server(ds_server, 2);

        let v4_client =
            QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let v4_target = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), ds_port);
        let v4_session = v4_client
            .connect(v4_target, PathKind::DirectLan)
            .await
            .unwrap();
        echo_round_trip(&v4_session, 1).await;

        let v6_client = QuicPeer::bind("[::1]:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let v6_target = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), ds_port);
        let v6_session = v6_client
            .connect(v6_target, PathKind::DirectLan)
            .await
            .unwrap();
        echo_round_trip(&v6_session, 2).await;

        // 2. A dual-stack `[::]` dialer reaches an IPv4-only and an IPv6-only listener, passing
        //    plain `SocketAddr::V4` targets straight through `connect`.
        let v4_server =
            QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let v4_server_addr = v4_server.local_addr().unwrap();
        let v4_echo = spawn_echo_server(v4_server, 1);
        let v6_server = QuicPeer::bind("[::1]:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let v6_server_addr = v6_server.local_addr().unwrap();
        let v6_echo = spawn_echo_server(v6_server, 1);

        let ds_client = QuicPeer::bind("[::]:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        assert_eq!(ds_client.socket_family(), SocketAddressFamily::DualStack);
        let to_v4 = ds_client
            .connect(v4_server_addr, PathKind::DirectLan)
            .await
            .unwrap();
        assert_eq!(
            to_v4.remote_addr(),
            v4_server_addr,
            "IPv4 peer reported canonically"
        );
        assert_eq!(to_v4.network_path(), NetworkPath::DirectLan);
        let to_v6 = ds_client
            .connect(v6_server_addr, PathKind::DirectLan)
            .await
            .unwrap();
        assert_eq!(to_v6.remote_addr(), v6_server_addr);
        echo_round_trip(&to_v4, 3).await;
        echo_round_trip(&to_v6, 4).await;

        // 3. Port-preserving rebind keeps the port AND dual-stack family; both paths keep flowing.
        let before = ds_client.local_addr().unwrap();
        ds_client.rebind_and_flush().await.unwrap();
        let after = ds_client.local_addr().unwrap();
        assert_eq!(after.port(), before.port());
        assert!(after.ip().is_unspecified() && after.is_ipv6());
        assert_eq!(ds_client.socket_family(), SocketAddressFamily::DualStack);
        echo_round_trip(&to_v4, 5).await;
        echo_round_trip(&to_v6, 6).await;

        // A plain ephemeral rebind also stays dual-stack and keeps both paths alive.
        ds_client.rebind().unwrap();
        assert!(ds_client.local_addr().unwrap().is_ipv6());
        echo_round_trip(&to_v4, 7).await;
        echo_round_trip(&to_v6, 8).await;

        // The dual-stack listener saw the IPv4 client in canonical IPv4 form.
        for session in [&v4_session, &v6_session, &to_v4, &to_v6] {
            session.close();
        }
        for peer in [&v4_client, &v6_client, &ds_client] {
            peer.close();
        }
        ds_echo.abort();
        v4_echo.abort();
        v6_echo.abort();
    }

    #[tokio::test]
    async fn dual_stack_listener_reports_ipv4_clients_canonically() {
        if !dual_stack_available() {
            eprintln!("skipping: host lacks dual-stack sockets");
            return;
        }
        let server = QuicPeer::bind("[::]:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let port = server.local_addr().unwrap().port();
        let accept = tokio::spawn(async move {
            let incoming = server.accept_incoming().await.unwrap();
            let incoming_remote = incoming.remote_addr();
            let session = incoming.await.unwrap();
            (
                incoming_remote,
                session.remote_addr(),
                session.network_path(),
                server,
            )
        });
        let client = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let client_addr = client.local_addr().unwrap();
        let session = client
            .connect(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                PathKind::DirectLan,
            )
            .await
            .unwrap();
        let (incoming_remote, session_remote, path, server) =
            tokio::time::timeout(Duration::from_secs(3), accept)
                .await
                .unwrap()
                .unwrap();
        assert_eq!(incoming_remote, client_addr);
        assert_eq!(session_remote, client_addr);
        assert_eq!(path, NetworkPath::DirectLan);
        session.close();
        client.close();
        server.close();
    }

    #[tokio::test]
    async fn rebind_falls_back_to_family_wildcard_when_bind_ip_vanishes() {
        // 192.0.2.0/24 (TEST-NET-1) is never assigned locally, so binding it fails with
        // `AddrNotAvailable`, exactly like a Wi-Fi address that vanished across sleep.
        let mut peer = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        peer.bind_addr = "192.0.2.77:0".parse().unwrap();
        peer.rebind().unwrap();
        let addr = peer.local_addr().unwrap();
        assert_eq!(addr.ip(), IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(peer.socket_family(), SocketAddressFamily::Ipv4Only);
        peer.rebind_and_flush().await.unwrap();
        assert_eq!(
            peer.local_addr().unwrap(),
            addr,
            "port preserved on the wildcard"
        );
        peer.close();

        if ipv6_loopback_available() {
            let mut peer = QuicPeer::bind("[::1]:0".parse().unwrap(), PathKind::DirectLan).unwrap();
            assert_eq!(peer.socket_family(), SocketAddressFamily::Ipv6Only);
            peer.bind_addr = "[2001:db8::77]:0".parse().unwrap();
            peer.rebind().unwrap();
            let addr = peer.local_addr().unwrap();
            assert_eq!(addr.ip(), IpAddr::V6(Ipv6Addr::UNSPECIFIED));
            assert_eq!(peer.socket_family(), SocketAddressFamily::Ipv6Only);
            peer.close();
        }
    }

    #[tokio::test]
    async fn rebind_and_flush_keeps_ipv4_session_flowing() {
        let server = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let addr = server.local_addr().unwrap();
        let echo = spawn_echo_server(server, 1);
        let client = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let session = client.connect(addr, PathKind::DirectLan).await.unwrap();
        echo_round_trip(&session, 1).await;
        let before = client.local_addr().unwrap();
        client.rebind_and_flush().await.unwrap();
        assert_eq!(client.local_addr().unwrap(), before);
        assert_eq!(client.socket_family(), SocketAddressFamily::Ipv4Only);
        echo_round_trip(&session, 2).await;
        session.close();
        client.close();
        echo.abort();
    }

    #[tokio::test]
    async fn media_transport_config_sets_tailscale_send_buf_and_preserves_bbr_default() {
        use quinn::congestion::ControllerFactory;

        assert_eq!(
            media_datagram_send_buffer_size(PathKind::DirectLan),
            512 * 1024
        );
        assert_eq!(
            media_datagram_send_buffer_size(PathKind::Tailscale),
            256 * 1024
        );

        // Guard against accidentally shrinking Quinn's default BBR initial window (200 * 1200 B).
        let now = std::time::Instant::now();
        let default_cc = Arc::new(BbrConfig::default()).build(now, 1200);
        assert!(
            default_cc.initial_window() >= 200 * 1200,
            "expected Quinn BBR default initial window >= 240_000 B, got {}",
            default_cc.initial_window()
        );

        let server = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::Tailscale).unwrap();
        let addr = server.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let session = server.accept().await.unwrap().unwrap();
            (session, server)
        });
        let client = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::Tailscale).unwrap();
        let media_session = client
            .connect_with_role(addr, PathKind::Tailscale, SessionRole::Media)
            .await
            .unwrap();
        let (server_session, server) = tokio::time::timeout(Duration::from_secs(2), accept)
            .await
            .unwrap()
            .unwrap();

        let space = media_session.datagram_send_buffer_space();
        assert!(
            (256 * 1024 - 128..=256 * 1024).contains(&space),
            "Tailscale Media session should expose ~256 KiB datagram send buffer space, got {space}"
        );

        media_session.close();
        server_session.close();
        client.close();
        server.close();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn media_close_not_starved_by_queued_datagrams() {
        let payload = Bytes::from(vec![0xABu8; 1100]);
        for trial in 0..30 {
            let server =
                QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
            let addr = server.local_addr().unwrap();
            let accept = tokio::spawn(async move {
                let session = server.accept().await.unwrap().unwrap();
                (session, server)
            });
            let client =
                QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
            let client_session = client
                .connect_with_role(addr, PathKind::DirectLan, SessionRole::Media)
                .await
                .unwrap();
            let (server_session, server) = tokio::time::timeout(Duration::from_secs(2), accept)
                .await
                .unwrap()
                .unwrap();

            for _ in 0..450 {
                let _ = server_session.send_raw_datagram(payload.clone());
            }
            if trial % 2 == 1 {
                tokio::time::sleep(Duration::from_millis(1)).await;
                for _ in 0..200 {
                    let _ = server_session.send_raw_datagram(payload.clone());
                }
            }
            server_session.close_with_reason(crate::APP_CLOSE_USER_STOP, b"stop");
            server.close();

            let res = tokio::time::timeout(Duration::from_secs(3), client_session.closed()).await;
            assert!(
                res.is_ok(),
                "trial={trial}: client_session did not receive CONNECTION_CLOSE within 3s; \
                 server_stats={:?} client_frame_rx={:?}",
                server_session.conn.stats().path,
                client_session.conn.stats().frame_rx,
            );
            client_session.close();
            client.close();
        }
    }

    /// Sends 35 Mbps in 45 frames a second for twelve seconds, long enough for BBR to drain the
    /// connection once, and watches the window. Real time, since BBR reads the clock itself.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_video_on_a_lan_is_never_throttled_to_measure_the_link() {
        let server = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let addr = server.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let session = server.accept().await.unwrap().unwrap();
            while session.recv_raw_datagram().await.is_ok() {}
            server
        });
        let client = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let session = client
            .connect_with_role(addr, PathKind::DirectLan, SessionRole::Media)
            .await
            .unwrap();
        let slice = Bytes::from(vec![0xAB_u8; 1100]);
        let mut frames = tokio::time::interval(Duration::from_micros(22_222));
        let mut smallest = u64::MAX;
        for _ in 0..540 {
            frames.tick().await;
            for _ in 0..88 {
                session.send_raw_datagram(slice.clone()).unwrap();
            }
            smallest = smallest.min(session.stats().path.cwnd);
        }
        assert!(
            smallest >= media_min_window(PathKind::DirectLan, SessionRole::Media),
            "the window fell to {smallest} bytes"
        );
        session.close();
        client.close();
        accept.await.unwrap().close();
        // Elsewhere BBR keeps the last word.
        assert_eq!(media_min_window(PathKind::Tailscale, SessionRole::Media), 0);
        assert_eq!(media_min_window(PathKind::DirectLan, SessionRole::Input), 0);
    }
}
