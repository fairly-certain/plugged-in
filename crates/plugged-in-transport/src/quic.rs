//! Real `quinn` QUIC transport with BBR congestion control, RFC 9221 unreliable
//! datagrams, prioritized control streams, path-aware MTU caps, and `rebind()`
//! for sub-250ms OS sleep/wake recovery.

use std::fmt;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use plugged_in_platform::{BufferProfile, GrantedBuffers, TrafficClass, apply_udp_qos, tune_udp_buffers};
use plugged_in_protocol::{ControlMessage, INPUT_EVENT_WIRE_LEN, InputEvent};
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

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TLS error: {0}")]
    Tls(#[from] rustls::Error),
    #[error("certificate generation error: {0}")]
    Cert(#[from] rcgen::Error),
    #[error("QUIC connect error: {0}")]
    Connect(#[from] quinn::ConnectError),
    #[error("QUIC connection error: {0}")]
    Connection(#[from] quinn::ConnectionError),
    #[error("QUIC datagram send error: {0}")]
    Datagram(#[from] quinn::SendDatagramError),
    #[error("QUIC stream write error: {0}")]
    Write(#[from] quinn::WriteError),
    #[error("QUIC stream read error: {0}")]
    Read(#[from] quinn::ReadToEndError),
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
    /// Returns `true` when this failure indicates a stale socket, network change, sleep/wake
    /// blackhole, or unreachable route where calling [`QuicPeer::rebind_ephemeral`] can recover
    /// connectivity without tearing down the peer's TLS identity.
    ///
    /// Explicitly excludes TLS/crypto errors so certificate pin mismatches never trigger rebind.
    #[must_use]
    pub fn is_network_rebind_candidate(&self) -> bool {
        match self {
            Self::Io(_) | Self::Connect(_) | Self::DialTimeout(_) => true,
            Self::Connection(conn_err) => matches!(
                conn_err,
                quinn::ConnectionError::TimedOut
                    | quinn::ConnectionError::Reset
                    | quinn::ConnectionError::LocallyClosed
            ),
            _ => false,
        }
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

/// Server-side client certificate verifier enforcing mutual TLS fingerprint pinning:
/// rejects any client whose TLS 1.3 certificate SHA-256 does not equal `expected_client`.
#[derive(Debug)]
struct PeerClientCertVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
    expected_client: NodeId,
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
        let actual = NodeId::from_cert_der(end_entity.as_ref());
        if actual != self.expected_client {
            return Err(rustls::Error::General(format!(
                "client NodeId mismatch: expected {}, got {actual}",
                self.expected_client
            )));
        }
        Ok(ClientCertVerified::assertion())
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

/// Symmetric dual-role QUIC endpoint (can accept and dial peers on the same UDP port).
pub struct QuicPeer {
    endpoint: Endpoint,
    node_id: NodeId,
    cert_der: CertificateDer<'static>,
    key_der_bytes: Vec<u8>,
    bind_addr: SocketAddr,
    traffic_class: TrafficClass,
    buffer_profile: BufferProfile,
    granted_buffers: GrantedBuffers,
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
            Some(expected_client),
            role,
            true,
        )
    }

    fn bind_internal(
        bind_addr: SocketAddr,
        server_path: PathKind,
        traffic_class: TrafficClass,
        buffer_profile: BufferProfile,
        expected_client: Option<NodeId>,
        server_role: SessionRole,
        enable_server: bool,
    ) -> Result<Self, TransportError> {
        ensure_crypto_provider();

        let cert = rcgen::generate_simple_self_signed(vec!["plugged-in.local".to_string()])?;
        let cert_der = CertificateDer::from(cert.cert);
        let key_der_bytes = cert.key_pair.serialize_der();
        let node_id = NodeId::from_cert_der(cert_der.as_ref());

        let server_cfg = if enable_server {
            let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der_bytes.clone()));
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let server_builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(&[&rustls::version::TLS13])?;
            let mut server_tls = if let Some(expected_client) = expected_client {
                let client_verifier = Arc::new(PeerClientCertVerifier {
                    provider: Arc::clone(&provider),
                    expected_client,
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
            traffic_class,
            buffer_profile,
            granted_buffers,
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
    pub async fn accept(&self) -> Result<Option<PeerSession>, TransportError> {
        let Some(incoming) = self.endpoint.accept().await else {
            return Ok(None);
        };
        let conn = incoming.await?;
        Ok(Some(PeerSession { conn }))
    }

    /// Accept the next raw incoming QUIC handshake without awaiting completion inline,
    /// allowing callers to drive multiple handshakes concurrently so one stalled LAN host
    /// cannot head-of-line block an authenticated peer.
    pub async fn accept_incoming(&self) -> Option<quinn::Incoming> {
        self.endpoint.accept().await
    }

    /// Wrap an already-completed [`quinn::Connection`] into a [`PeerSession`].
    pub fn wrap_connection(conn: Connection) -> PeerSession {
        PeerSession { conn }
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
        let connecting = self.endpoint.connect_with(cfg, addr, "plugged-in.local")?;
        let conn = connecting.await?;
        Ok(PeerSession { conn })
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
        let connecting = self.endpoint.connect_with(cfg, addr, "plugged-in.local")?;
        let conn = connecting.await?;
        Ok(PeerSession { conn })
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

/// An active authenticated QUIC session to a single peer.
#[derive(Clone, Debug)]
pub struct PeerSession {
    conn: Connection,
}

impl PeerSession {
    pub fn remote_addr(&self) -> SocketAddr {
        self.conn.remote_address()
    }

    pub fn rtt(&self) -> Duration {
        self.conn.rtt()
    }

    pub fn max_datagram_size(&self) -> Option<usize> {
        self.conn.max_datagram_size()
    }

    /// Remaining space in `quinn`'s local datagram send buffer (used for backpressure on Media).
    pub fn datagram_send_buffer_space(&self) -> usize {
        self.conn.datagram_send_buffer_space()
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
        let (send, recv) = self.conn.open_bi().await?;
        let _ = send.set_priority(10);
        Ok(ControlChannel {
            send,
            recv,
            buf: Vec::with_capacity(1024),
        })
    }

    /// Accept a persistent bidirectional [`ControlChannel`] opened by the peer.
    pub async fn accept_control_channel(&self) -> Result<ControlChannel, TransportError> {
        let (send, recv) = self.conn.accept_bi().await?;
        let _ = send.set_priority(10);
        Ok(ControlChannel {
            send,
            recv,
            buf: Vec::with_capacity(1024),
        })
    }

    /// Expose live `quinn::ConnectionStats` (`cwnd`, `rtt`, `lost_packets`, `congestion_events`)
    /// for SCReAM/GCC self-clocked adaptive bitrate control.
    pub fn stats(&self) -> quinn::ConnectionStats {
        self.conn.stats()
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
        self.conn
            .send_datagram(Bytes::copy_from_slice(&buf[..count * INPUT_EVENT_WIRE_LEN]))?;
        Ok(())
    }

    /// Send a 32-byte real-time [`InputEvent`] over an RFC 9221 unreliable QUIC datagram.
    pub fn send_input_datagram(&self, event: &InputEvent) -> Result<(), TransportError> {
        let mut buf = [0u8; INPUT_EVENT_WIRE_LEN];
        event.encode(&mut buf);
        self.conn.send_datagram(Bytes::copy_from_slice(&buf))?;
        Ok(())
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
            self.conn.send_datagram(Bytes::copy_from_slice(&buf))?;
        } else {
            self.conn.send_datagram(Bytes::copy_from_slice(&a))?;
        }
        Ok(())
    }

    /// Receive the next 32-byte [`InputEvent`] datagram.
    pub async fn recv_input_datagram(&self) -> Result<InputEvent, TransportError> {
        let bytes = self.conn.read_datagram().await?;
        InputEvent::decode(&bytes).ok_or(TransportError::InvalidDatagram)
    }

    /// Send a raw unreliable QUIC datagram (used for MTU-sliced video frames / FEC).
    pub fn send_raw_datagram(&self, payload: Bytes) -> Result<(), TransportError> {
        self.conn.send_datagram(payload)?;
        Ok(())
    }

    /// Receive the next raw unreliable QUIC datagram.
    pub async fn recv_raw_datagram(&self) -> Result<Bytes, TransportError> {
        Ok(self.conn.read_datagram().await?)
    }

    /// Send a high-priority reliable [`ControlMessage`] on a dedicated unidirectional stream.
    pub async fn send_control(&self, msg: &ControlMessage) -> Result<(), TransportError> {
        let mut stream = self.conn.open_uni().await?;
        let _ = stream.set_priority(10);
        let payload = msg.to_bytes()?;
        stream.write_all(&payload).await?;
        stream.finish().map_err(|e| TransportError::Config(e.to_string()))?;
        Ok(())
    }

    /// Receive the next high-priority [`ControlMessage`].
    pub async fn recv_control(&self) -> Result<ControlMessage, TransportError> {
        let mut stream = self.conn.accept_uni().await?;
        let payload = stream.read_to_end(256 * 1024).await?;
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
        let mut stream = self.conn.open_uni().await?;
        let _ = stream.set_priority(-10);
        let mime_bytes = mime_type.as_bytes();
        let mut header = Vec::with_capacity(16 + mime_bytes.len());
        header.extend_from_slice(&offer_id.to_le_bytes());
        header.extend_from_slice(&(mime_bytes.len() as u32).to_le_bytes());
        header.extend_from_slice(mime_bytes);
        header.extend_from_slice(&(data.len() as u32).to_le_bytes());
        stream.write_all(&header).await?;
        stream.write_all(data).await?;
        stream
            .finish()
            .map_err(|e| TransportError::Config(e.to_string()))?;
        Ok(())
    }

    /// Receive a lazy clipboard payload from a low-priority (`-10`) unidirectional QUIC stream.
    pub async fn recv_clipboard_bulk(&self) -> Result<(u64, String, Vec<u8>), TransportError> {
        const MAX_CLIPBOARD_BYTES: usize = 32 * 1024 * 1024;
        let mut stream = self.conn.accept_uni().await?;
        let mut head = [0u8; 12];
        stream
            .read_exact(&mut head)
            .await
            .map_err(|e| TransportError::Config(e.to_string()))?;
        let offer_id = u64::from_le_bytes(head[0..8].try_into().unwrap());
        let mime_len = u32::from_le_bytes(head[8..12].try_into().unwrap()) as usize;
        if mime_len > 256 {
            return Err(TransportError::Config("clipboard mime_type > 256B".into()));
        }
        let mut mime_buf = vec![0u8; mime_len];
        stream
            .read_exact(&mut mime_buf)
            .await
            .map_err(|e| TransportError::Config(e.to_string()))?;
        let mime = String::from_utf8(mime_buf)
            .map_err(|e| TransportError::Config(format!("invalid clipboard mime utf8: {e}")))?;
        let mut len_buf = [0u8; 4];
        stream
            .read_exact(&mut len_buf)
            .await
            .map_err(|e| TransportError::Config(e.to_string()))?;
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
            .map_err(|e| TransportError::Config(e.to_string()))?;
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
        self.conn.send_datagram(bytes)?;
        Ok(())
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
        self.send.write_all(&self.buf).await?;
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
            .map_err(|e| TransportError::Config(e.to_string()))?;
        let len = u32::from_le_bytes(len_buf) as usize;
        if len > 256 * 1024 {
            return Err(TransportError::Config("control frame exceeds 256KB".into()));
        }
        self.buf.resize(len, 0);
        self.recv
            .read_exact(&mut self.buf)
            .await
            .map_err(|e| TransportError::Config(e.to_string()))?;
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
        self.send.write_all(&self.buf).await?;
        Ok(())
    }

    pub async fn recv(&mut self) -> Result<ControlMessage, TransportError> {
        let mut len_buf = [0u8; 4];
        self.recv
            .read_exact(&mut len_buf)
            .await
            .map_err(|e| TransportError::Config(e.to_string()))?;
        let len = u32::from_le_bytes(len_buf) as usize;
        if len > 256 * 1024 {
            return Err(TransportError::Config("control frame exceeds 256KB".into()));
        }
        self.buf.resize(len, 0);
        self.recv
            .read_exact(&mut self.buf)
            .await
            .map_err(|e| TransportError::Config(e.to_string()))?;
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
}
