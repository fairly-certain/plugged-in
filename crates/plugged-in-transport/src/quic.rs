//! Real `quinn` QUIC transport with BBR congestion control, RFC 9221 unreliable
//! datagrams, prioritized control streams, path-aware MTU caps, and `rebind()`
//! for sub-250ms OS sleep/wake recovery.

use std::fmt;
use std::future::{Future, IntoFuture};
use std::net::{SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::{Arc, OnceLock, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use plugged_in_platform::{BufferProfile, GrantedBuffers, TrafficClass, apply_udp_qos, tune_udp_buffers};
use plugged_in_protocol::{
    ControlMessage, INPUT_EVENT_WIRE_LEN, InputEvent, NetworkPath, PinScheme,
};
use quinn::congestion::BbrConfig;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{
    AckFrequencyConfig, ClientConfig, Connection, Endpoint, EndpointConfig, MtuDiscoveryConfig,
    RecvStream, SendStream, ServerConfig, TransportConfig, VarInt,
};
use socket2::{Domain, Protocol, Socket, Type};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::traits::{
    TransportEndpoint, TransportIncoming, TransportPathStats, TransportSession, TransportStats,
    TransportUdpStats,
};

const ALPN_PLUGGED_IN: &[u8] = b"plugged-in/1";

/// Cryptographic peer identity derived as SHA-256 of the peer's ECDSA P-256 TLS certificate DER.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(pub [u8; 32]);

impl NodeId {
    pub fn from_cert_der(der: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(der);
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
    pub(crate) fn new(message: impl Into<String>) -> Self {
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
    pub(crate) fn new(message: impl Into<String>, rebind_candidate: bool) -> Self {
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
    pub(crate) fn new(message: impl Into<String>) -> Self {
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
    pub(crate) fn new(message: impl Into<String>) -> Self {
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
    pub(crate) fn new(message: impl Into<String>) -> Self {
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
    #[error("certificate generation error: {0}")]
    Cert(#[from] rcgen::Error),
    #[error("QUIC connect error: {0}")]
    Connect(ConnectFailure),
    #[error("QUIC connection error: {0}")]
    Connection(ConnectionFailure),
    #[error("QUIC datagram send error: {0}")]
    Datagram(DatagramSendFailure),
    #[error("datagram payload ({attempted} bytes) exceeds peer max_datagram_size ({max_allowed:?})")]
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
}

impl TransportError {
    fn from_connect_error(err: quinn::ConnectError) -> Self {
        Self::Connect(ConnectFailure::new(err.to_string()))
    }

    fn from_connection_error(err: quinn::ConnectionError) -> Self {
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
    if PathKind::classify_ip(remote_addr.ip()) == PathKind::Tailscale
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

fn build_transport_config(path: PathKind, role: SessionRole) -> Arc<TransportConfig> {
    let mut cfg = TransportConfig::default();
    // BBR avoids Cubic bufferbloat starving mouse/touch datagrams during bulk clipboard transfers.
    cfg.congestion_controller_factory(Arc::new(BbrConfig::default()));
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
            // 48 KB cap (~2-3 frames): drops stale video locally instead of poisoning queues!
            cfg.datagram_send_buffer_size(48 * 1024);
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

/// Self-signed peer certificate verifier that validates TLS 1.3 handshake signatures
/// while authenticating peers via their ECDSA P-256 certificate fingerprint (`NodeId`) or
/// Tailscale `whois` trust (rather than WebPKI CA roots).
#[derive(Debug)]
struct PeerCertVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
    expected_peer: Option<NodeId>,
}

impl ServerCertVerifier for PeerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Some(expected) = self.expected_peer {
            let actual = NodeId::from_cert_der(end_entity.as_ref());
            if actual != expected {
                return Err(rustls::Error::General(format!(
                    "peer NodeId mismatch: expected {expected}, got {actual}"
                )));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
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

#[derive(Debug)]
enum ClientPinPolicy {
    Fixed {
        pin_scheme: PinScheme,
        expected_client: NodeId,
    },
    LateArmed(Arc<OnceLock<ArmedPin>>),
}

/// Server-side client certificate verifier enforcing mutual TLS fingerprint pinning:
/// rejects any client whose TLS 1.3 certificate SHA-256 does not equal `expected_client`,
/// and fails closed if a late-armed verifier has not yet been armed.
#[derive(Debug)]
struct PeerClientCertVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
    policy: ClientPinPolicy,
}

impl PeerClientCertVerifier {
    fn resolve_expected_pin(&self) -> Result<(PinScheme, NodeId), rustls::Error> {
        match &self.policy {
            ClientPinPolicy::Fixed {
                pin_scheme,
                expected_client,
            } => Ok((*pin_scheme, *expected_client)),
            ClientPinPolicy::LateArmed(lock) => lock
                .get()
                .map(|p| (p.pin_scheme, p.expected_client))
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
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let (pin_scheme, expected_client) = self.resolve_expected_pin()?;
        match pin_scheme {
            PinScheme::CertDerSha256V1 => {
                let actual = NodeId::from_cert_der(end_entity.as_ref());
                if actual != expected_client {
                    return Err(rustls::Error::General(format!(
                        "client NodeId mismatch: expected {expected_client}, got {actual}"
                    )));
                }
                Ok(ClientCertVerified::assertion())
            }
            PinScheme::SpkiDerSha256V2 => Err(rustls::Error::General(
                "client pin scheme spki-v2 requires RFC 7250 RPK credentials (not X.509)".into(),
            )),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn bind_udp_socket(
    addr: SocketAddr,
    traffic_class: TrafficClass,
    profile: BufferProfile,
) -> Result<(UdpSocket, GrantedBuffers), TransportError> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = sock.set_reuse_address(true);
    sock.bind(&addr.into())?;
    let std_sock: UdpSocket = sock.into();
    let granted = tune_udp_buffers(&std_sock, profile);
    let _ = apply_udp_qos(&std_sock, traffic_class);
    Ok((std_sock, granted))
}

/// Pending incoming QUIC peer handshake returned by [`QuicPeer::accept_incoming`].
///
/// Implements [`IntoFuture`] resolving to `Result<PeerSession, TransportError>` so callers
/// can drive multiple handshakes concurrently or explicitly refuse overload via
/// [`IncomingPeer::refuse`] without naming any underlying QUIC crate types.
pub struct IncomingPeer {
    inner: quinn::Incoming,
    server_path: PathKind,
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
    pub fn remote_addr(&self) -> SocketAddr {
        self.inner.remote_address()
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
    Connecting {
        connecting: quinn::IncomingFuture,
        server_path: PathKind,
    },
}

/// Future returned by `IncomingPeer::into_future()`, resolving to an authenticated [`PeerSession`].
pub struct IncomingPeerFuture {
    state: IncomingPeerFutureState,
}

impl Future for IncomingPeerFuture {
    type Output = Result<PeerSession, TransportError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match &mut self.state {
            IncomingPeerFutureState::Refused => Poll::Ready(Err(TransportError::Connection(
                ConnectionFailure::new(
                    "incoming QUIC handshake refused: listener pin not yet armed",
                    false,
                ),
            ))),
            IncomingPeerFutureState::Connecting {
                connecting,
                server_path,
            } => {
                let server_path = *server_path;
                match Pin::new(connecting).poll(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Ok(conn)) => {
                        let network_path = initial_network_path(conn.remote_address(), server_path);
                        Poll::Ready(Ok(PeerSession::from_connection(conn, network_path)))
                    }
                    Poll::Ready(Err(err)) => {
                        Poll::Ready(Err(TransportError::from_connection_error(err)))
                    }
                }
            }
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
        IncomingPeerFuture {
            state: IncomingPeerFutureState::Connecting {
                connecting: self.inner.into_future(),
                server_path: self.server_path,
            },
        }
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
pub struct QuicPeer {
    endpoint: Endpoint,
    node_id: NodeId,
    cert_der: CertificateDer<'static>,
    key_der_bytes: Vec<u8>,
    bind_addr: SocketAddr,
    server_path: PathKind,
    traffic_class: TrafficClass,
    buffer_profile: BufferProfile,
    granted_buffers: GrantedBuffers,
    late_arm_gate: Option<Arc<OnceLock<ArmedPin>>>,
    client_lan_input: ClientConfig,
    client_lan_media: ClientConfig,
    client_ts_input: ClientConfig,
    client_ts_media: ClientConfig,
}

impl Drop for QuicPeer {
    fn drop(&mut self) {
        // Best-effort zeroize of ephemeral private key material on drop (100% safe Rust).
        self.key_der_bytes.fill(0);
        std::hint::black_box(&self.key_der_bytes);
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

impl QuicPeer {
    /// Bind a client-only QUIC endpoint (no inbound server listener) with a fresh ECDSA P-256
    /// ephemeral client certificate identity suitable for mutually-authenticated dialing.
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
            None,
            SessionRole::Input,
            false,
        )
    }

    /// Bind a new symmetric QUIC endpoint with a fresh ECDSA P-256 self-signed identity.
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
        let role = match buffer_profile {
            BufferProfile::Media => SessionRole::Media,
            BufferProfile::Input => SessionRole::Input,
        };
        Self::bind_internal(
            bind_addr,
            server_path,
            traffic_class,
            buffer_profile,
            None,
            role,
            true,
        )
    }

    /// Bind a mutually-authenticated QUIC listener that rejects any connecting client whose
    /// TLS 1.3 certificate fingerprint does not match `expected_client`.
    pub fn bind_mutual_pinned(
        bind_addr: SocketAddr,
        server_path: PathKind,
        traffic_class: TrafficClass,
        buffer_profile: BufferProfile,
        expected_client: NodeId,
    ) -> Result<Self, TransportError> {
        let role = match buffer_profile {
            BufferProfile::Media => SessionRole::Media,
            BufferProfile::Input => SessionRole::Input,
        };
        Self::bind_internal(
            bind_addr,
            server_path,
            traffic_class,
            buffer_profile,
            Some(ClientPinPolicy::Fixed {
                pin_scheme: PinScheme::CertDerSha256V1,
                expected_client,
            }),
            role,
            true,
        )
    }

    /// Bind a late-armed mutually-authenticated QUIC listener for reverse-dial flows
    /// (`HostDialsViewer`, ADR-004 §2).
    ///
    /// Any incoming QUIC `Initial` / TLS handshake arriving before
    /// [`LateArmedPinHandle::arm`] is called is immediately refused (`incoming.refuse()`
    /// plus verifier fail-closed rejection) so zero unauthenticated handshakes can complete.
    pub fn bind_late_armed_mutual_pinned(
        bind_addr: SocketAddr,
        server_path: PathKind,
        traffic_class: TrafficClass,
        buffer_profile: BufferProfile,
    ) -> Result<(Self, LateArmedPinHandle), TransportError> {
        let role = match buffer_profile {
            BufferProfile::Media => SessionRole::Media,
            BufferProfile::Input => SessionRole::Input,
        };
        let state = Arc::new(OnceLock::new());
        let handle = LateArmedPinHandle {
            state: Arc::clone(&state),
        };
        let peer = Self::bind_internal(
            bind_addr,
            server_path,
            traffic_class,
            buffer_profile,
            Some(ClientPinPolicy::LateArmed(state)),
            role,
            true,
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

    fn bind_internal(
        bind_addr: SocketAddr,
        server_path: PathKind,
        traffic_class: TrafficClass,
        buffer_profile: BufferProfile,
        client_pin_policy: Option<ClientPinPolicy>,
        server_role: SessionRole,
        enable_server: bool,
    ) -> Result<Self, TransportError> {
        ensure_crypto_provider();

        let late_arm_gate = match &client_pin_policy {
            Some(ClientPinPolicy::LateArmed(state)) => Some(Arc::clone(state)),
            _ => None,
        };

        let cert = rcgen::generate_simple_self_signed(vec!["plugged-in.local".to_string()])?;
        let cert_der = CertificateDer::from(cert.cert);
        let key_der_bytes = cert.key_pair.serialize_der();
        let node_id = NodeId::from_cert_der(cert_der.as_ref());

        let server_cfg = if enable_server {
            let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der_bytes.clone()));
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let server_builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(&[&rustls::version::TLS13])?;
            let mut server_tls = if let Some(policy) = client_pin_policy {
                let client_verifier = Arc::new(PeerClientCertVerifier {
                    provider: Arc::clone(&provider),
                    policy,
                });
                server_builder
                    .with_client_cert_verifier(client_verifier)
                    .with_single_cert(vec![cert_der.clone()], key_der)?
            } else {
                server_builder
                    .with_no_client_auth()
                    .with_single_cert(vec![cert_der.clone()], key_der)?
            };
            server_tls.alpn_protocols = vec![ALPN_PLUGGED_IN.to_vec()];
            // Disable 0-RTT early data: input/control messages lack application-level replay semantics.
            server_tls.max_early_data_size = 0;

            let quic_server_tls = QuicServerConfig::try_from(server_tls)
                .map_err(|e| TransportError::Config(e.to_string()))?;
            let mut cfg = ServerConfig::with_crypto(Arc::new(quic_server_tls));
            cfg.transport_config(build_transport_config(server_path, server_role));
            cfg.migration(true);
            Some(cfg)
        } else {
            None
        };

        let (std_sock, granted_buffers) = bind_udp_socket(bind_addr, traffic_class, buffer_profile)?;
        let runtime = quinn::default_runtime()
            .ok_or_else(|| TransportError::Config("no async runtime found".into()))?;
        let endpoint = Endpoint::new(
            EndpointConfig::default(),
            server_cfg,
            std_sock,
            runtime,
        )?;
        let actual_addr = endpoint.local_addr()?;

        let client_lan_input = Self::make_client_config(
            PathKind::DirectLan,
            SessionRole::Input,
            None,
            &cert_der,
            &key_der_bytes,
        )?;
        let client_lan_media = Self::make_client_config(
            PathKind::DirectLan,
            SessionRole::Media,
            None,
            &cert_der,
            &key_der_bytes,
        )?;
        let client_ts_input = Self::make_client_config(
            PathKind::Tailscale,
            SessionRole::Input,
            None,
            &cert_der,
            &key_der_bytes,
        )?;
        let client_ts_media = Self::make_client_config(
            PathKind::Tailscale,
            SessionRole::Media,
            None,
            &cert_der,
            &key_der_bytes,
        )?;

        Ok(Self {
            endpoint,
            node_id,
            cert_der,
            key_der_bytes,
            bind_addr: actual_addr,
            server_path,
            traffic_class,
            buffer_profile,
            granted_buffers,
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

    fn make_client_config(
        path: PathKind,
        role: SessionRole,
        expected_peer: Option<NodeId>,
        cert_der: &CertificateDer<'static>,
        key_der_bytes: &[u8],
    ) -> Result<ClientConfig, TransportError> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = Arc::new(PeerCertVerifier {
            provider: Arc::clone(&provider),
            expected_peer,
        });
        let client_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der_bytes.to_vec()));
        let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(vec![cert_der.clone()], client_key)?;
        client_tls.alpn_protocols = vec![ALPN_PLUGGED_IN.to_vec()];
        // Disable 0-RTT early data (retain TLS 1.3 1-RTT session resumption).
        client_tls.enable_early_data = false;

        let quic_client_tls = QuicClientConfig::try_from(client_tls)
            .map_err(|e| TransportError::Config(e.to_string()))?;
        let mut client_cfg = ClientConfig::new(Arc::new(quic_client_tls));
        client_cfg.transport_config(build_transport_config(path, role));
        Ok(client_cfg)
    }

    pub const fn node_id(&self) -> NodeId {
        self.node_id
    }

    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.endpoint.local_addr()?)
    }

    /// Rebind the underlying UDP socket to a fresh ephemeral port on the same IP
    /// family (call immediately on macOS/iOS/Linux sleep-wake or network interface
    /// change to clear zombie OS sockets and trigger seamless QUIC migration in <10ms).
    pub fn rebind(&self) -> Result<(), TransportError> {
        let fresh_addr = SocketAddr::new(self.bind_addr.ip(), 0);
        let (socket, _) = bind_udp_socket(fresh_addr, self.traffic_class, self.buffer_profile)?;
        self.endpoint.rebind(socket)?;
        Ok(())
    }

    /// Zero-overlap **port-preserving** async rebind for double-NAT conntrack survival:
    /// 1. Swaps the endpoint to a temporary ephemeral socket so `quinn` closes the old fd.
    /// 2. Re-binds the exact previous local port (without `SO_REUSEPORT` overlap bugs on macOS)
    ///    and swaps it back in, falling back cleanly to the fresh ephemeral socket if the port
    ///    was claimed by another process.
    pub async fn rebind_and_flush(&self) -> Result<(), TransportError> {
        let prev_addr = self.endpoint.local_addr().unwrap_or(self.bind_addr);
        self.rebind()?;
        // Yield briefly so `EndpointDriver` drops the old fd and releases `prev_addr`.
        for _ in 0..5 {
            tokio::task::yield_now().await;
            if let Ok((same_port_sock, _)) =
                bind_udp_socket(prev_addr, self.traffic_class, self.buffer_profile)
            {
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
            let conn = incoming
                .await
                .map_err(TransportError::from_connection_error)?;
            let network_path = initial_network_path(conn.remote_address(), self.server_path);
            return Ok(Some(PeerSession::from_connection(conn, network_path)));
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
        let cfg = self.client_config_for(path, role);
        let connecting = self
            .endpoint
            .connect_with(cfg, addr, "plugged-in.local")
            .map_err(TransportError::from_connect_error)?;
        let conn = connecting
            .await
            .map_err(TransportError::from_connection_error)?;
        let network_path = initial_network_path(conn.remote_address(), path);
        Ok(PeerSession::from_connection(conn, network_path))
    }

    /// Dial a remote peer and pin its TLS certificate to an independently trusted [`NodeId`]
    /// while presenting this peer's own certificate for mutual TLS authentication.
    pub async fn connect_pinned_with_role(
        &self,
        addr: SocketAddr,
        path: PathKind,
        role: SessionRole,
        expected_peer: NodeId,
    ) -> Result<PeerSession, TransportError> {
        let cfg = Self::make_client_config(
            path,
            role,
            Some(expected_peer),
            &self.cert_der,
            &self.key_der_bytes,
        )?;
        let connecting = self
            .endpoint
            .connect_with(cfg, addr, "plugged-in.local")
            .map_err(TransportError::from_connect_error)?;
        let conn = connecting
            .await
            .map_err(TransportError::from_connection_error)?;
        let network_path = initial_network_path(conn.remote_address(), path);
        Ok(PeerSession::from_connection(conn, network_path))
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
}

impl PeerSession {
    fn from_connection(conn: Connection, network_path: NetworkPath) -> Self {
        Self {
            conn,
            network_path: Arc::new(RwLock::new(network_path)),
        }
    }

    pub fn remote_addr(&self) -> SocketAddr {
        self.conn.remote_address()
    }

    pub fn rtt(&self) -> Duration {
        self.conn.rtt()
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
        stream.finish().map_err(|e| TransportError::Config(e.to_string()))?;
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
    pub async fn send_clipboard_bulk(
        &self,
        offer_id: u64,
        mime_type: &str,
        data: &[u8],
    ) -> Result<(), TransportError> {
        let mut stream = self
            .conn
            .open_uni()
            .await
            .map_err(TransportError::from_connection_error)?;
        let _ = stream.set_priority(-10);
        let mime_bytes = mime_type.as_bytes();
        let mut header = Vec::with_capacity(16 + mime_bytes.len());
        header.extend_from_slice(&offer_id.to_le_bytes());
        header.extend_from_slice(&(mime_bytes.len() as u32).to_le_bytes());
        header.extend_from_slice(mime_bytes);
        header.extend_from_slice(&(data.len() as u32).to_le_bytes());
        stream
            .write_all(&header)
            .await
            .map_err(TransportError::from_write_error)?;
        stream
            .write_all(data)
            .await
            .map_err(TransportError::from_write_error)?;
        stream
            .finish()
            .map_err(|e| TransportError::Config(e.to_string()))?;
        Ok(())
    }

    /// Receive a lazy clipboard payload from a low-priority (`-10`) unidirectional QUIC stream.
    pub async fn recv_clipboard_bulk(&self) -> Result<(u64, String, Vec<u8>), TransportError> {
        const MAX_CLIPBOARD_BYTES: usize = 32 * 1024 * 1024;
        let mut stream = self
            .conn
            .accept_uni()
            .await
            .map_err(TransportError::from_connection_error)?;
        let mut head = [0u8; 12];
        stream
            .read_exact(&mut head)
            .await
            .map_err(TransportError::from_read_exact_error)?;
        let offer_id = u64::from_le_bytes(head[0..8].try_into().unwrap());
        let mime_len = u32::from_le_bytes(head[8..12].try_into().unwrap()) as usize;
        if mime_len > 256 {
            return Err(TransportError::Config("clipboard mime_type > 256B".into()));
        }
        let mut mime_buf = vec![0u8; mime_len];
        stream
            .read_exact(&mut mime_buf)
            .await
            .map_err(TransportError::from_read_exact_error)?;
        let mime = String::from_utf8(mime_buf)
            .map_err(|e| TransportError::Config(format!("invalid clipboard mime utf8: {e}")))?;
        let mut len_buf = [0u8; 4];
        stream
            .read_exact(&mut len_buf)
            .await
            .map_err(TransportError::from_read_exact_error)?;
        let data_len = u32::from_le_bytes(len_buf) as usize;
        if data_len > MAX_CLIPBOARD_BYTES {
            return Err(TransportError::Config(
                "clipboard payload exceeds 32 MiB cap".into(),
            ));
        }
        let mut data = vec![0u8; data_len];
        stream
            .read_exact(&mut data)
            .await
            .map_err(TransportError::from_read_exact_error)?;
        Ok((offer_id, mime, data))
    }

    pub fn close(&self) {
        self.conn.close(0u32.into(), b"bye");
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
                let io_err = tokio::time::timeout(
                    Duration::from_secs(2),
                    sess.recv_raw_datagram(),
                )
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
            .arm(PinScheme::CertDerSha256V1, trusted_client.node_id())
            .expect("first arm must succeed");
        assert!(arm_handle.is_armed());
        assert_eq!(
            arm_handle.armed_pin(),
            Some((PinScheme::CertDerSha256V1, trusted_client.node_id()))
        );
        // Single-use: second arm attempt must fail closed.
        assert!(
            arm_handle
                .arm(PinScheme::CertDerSha256V1, impostor_client.node_id())
                .is_err()
        );

        // (b1) Dial AFTER .arm() with WRONG NodeId must fail.
        let impostor_res = impostor_client
            .connect_pinned_with_role(addr, PathKind::DirectLan, SessionRole::Input, server_id)
            .await;
        match impostor_res {
            Err(TransportError::Connection(_)) => {}
            Ok(sess) => {
                let io_err = tokio::time::timeout(
                    Duration::from_secs(2),
                    sess.recv_raw_datagram(),
                )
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
    async fn late_armed_spki_v2_fails_closed_against_x509_client() {
        let client = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let (server, arm_handle) = QuicPeer::bind_late_armed_mutual_pinned(
            "127.0.0.1:0".parse().unwrap(),
            PathKind::DirectLan,
            TrafficClass::InteractiveVoice,
            BufferProfile::Input,
        )
        .unwrap();
        arm_handle
            .arm(PinScheme::SpkiDerSha256V2, client.node_id())
            .unwrap();
        let addr = server.local_addr().unwrap();
        let server_id = server.node_id();

        let srv = tokio::spawn(async move {
            let res = server.accept().await;
            assert!(
                res.is_err(),
                "spki-v2 pin must fail closed on X.509 handshake, got {res:?}"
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
}
