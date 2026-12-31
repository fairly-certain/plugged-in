//! Transport layer for `plugged-in`:
//! - `bulk`: Strictly per-session adaptive bulk chunking & yield pacing (`PerPathBulkYielder`)
//! - `traits`: Carrier-agnostic `TransportSession` / `TransportEndpoint` traits & `TransportStats`
//! - `identity`: Native `ML-DSA-65` RFC 7250 Raw Public Key `DeviceIdentity` + `IdentityStore`
//! - `quic_tuning`: Canonical QUIC tuning constants shared by `quinn` and `iroh`
//! - `clipboard_header`: Canonical bulk clipboard stream header codec shared by both transports
//! - `quic`: Real `quinn` QUIC (TLS 1.3 RPK, BBR, RFC 9221 datagrams, 1232/1452 MTU, `rebind()`)
//! - `tailscale`: Tailscale LocalAPI + CLI peer discovery & canonical 6-state `NetworkPath` truth
//! - `sim`: Zero-allocation deterministic in-memory fault-injection simulator & `SimSession`
//! - `candidates`: Multi-NIC dual-stack candidate gathering & dial-side `fe80::/10` scope expansion
//! - `lifecycle`: ~75 ms debounced `RebindCoordinator` over sleep/wake and network changes
#![forbid(unsafe_code)]

#[cfg(all(
    feature = "macos-fast-udp",
    any(target_os = "ios", plugged_in_app_store)
))]
compile_error!(
    "`macos-fast-udp` (`quinn-udp/fast-apple-datapath`) uses private Darwin `sendmsg_x`/`recvmsg_x` symbols and is forbidden on iOS and App Store builds."
);

// Linked only behind `macos-fast-udp` to feature-unify `fast-apple-datapath` onto
// `quinn`'s own `quinn-udp 0.5.16` dependency (see Cargo.toml).
#[cfg(feature = "macos-fast-udp")]
use quinn_udp as _;

pub mod bulk;
pub mod candidates;
pub mod clipboard_header;
pub mod identity;
pub mod lifecycle;
pub mod pifs;
pub mod quic;
pub mod quic_tuning;
pub mod sim;
pub mod tailscale;
pub mod traits;

pub use bulk::{
    BulkChunkDecision, BulkPressureFeed, BulkPressureSnapshot, BulkTransferStats, BulkYieldMode,
    BulkYieldPolicy, PerPathBulkYielder,
};
pub use candidates::{
    MAX_GATHERED_CANDIDATES, TAILSCALE_GATHER_TIMEOUT, build_candidates_from_snapshot,
    expand_dial_candidates, gather_candidates_for_peer, gather_local_candidates,
    is_allowed_direct_lan_ipv4, is_allowed_direct_lan_ipv6, is_link_local_ipv6,
    is_link_local_socket_addr, is_tailscale_ipv4, is_tailscale_ipv6, normalize_wire_candidate_addr,
};
#[cfg(unix)]
pub use identity::FileIdentityStore;
pub use identity::{DeviceIdentity, EphemeralIdentityStore, IdentityStore, ML_DSA_65_SPKI_DER_LEN};
pub use lifecycle::{
    DEFAULT_REBIND_DEBOUNCE, DEFAULT_REBIND_MAX_COALESCE, RebindCoordinator, RebindDebounceConfig,
    RebindEvent, RebindReason,
};
pub use pifs::{PIFS_STREAM_PRIORITY, PifsChannel, PifsReceiver, PifsSender};
pub use plugged_in_platform::TrafficClass;
pub use plugged_in_protocol::{
    ML_DSA_65_ALGORITHM, NetworkPath, PEER_TRUST_RECORD_SCHEMA_VERSION, PeerTrustRecord,
    PeerTrustStore, PinScheme, TrustAuthority,
};
pub use quic::{
    ConnectFailure, ConnectionFailure, ControlChannel, ControlReceiver, ControlSender,
    DatagramSendFailure, IncomingPeer, IncomingPeerFuture, InputSender, LateArmedPinHandle, NodeId,
    PathKind, PeerSession, QuicPeer, SessionRole, SocketAddressFamily, StreamReadFailure,
    StreamWriteFailure, TransportError, normalize_target_for_socket, preferred_wildcard_bind_ip,
};
pub use sim::{InMemoryLink, NetProfile, PacketDelivery, SimSession, SimStats};
pub use tailscale::{
    IpnBusNotification, IpnBusStream, LocalApiClient, LocalApiEndpoint, TailscaleLanProximityHint,
    TailscalePath, TailscalePathTransition, TailscalePathWatcher, TailscalePeer, TailscaleStatus,
    TailscaleStatusUpdate, TailscaleWatcherConfig, discover_tailscale,
};
pub use traits::{
    APP_CLOSE_NORMAL, APP_CLOSE_REVOKED, APP_CLOSE_SUPERSEDED, APP_CLOSE_SYSTEM_SLEEP,
    APP_CLOSE_USER_STOP, SessionCloseDisposition, TransportEndpoint, TransportIncoming,
    TransportPathStats, TransportPeer, TransportSession, TransportStats, TransportUdpStats,
};

#[cfg(all(test, target_os = "macos", feature = "macos-fast-udp"))]
mod macos_fast_udp_tests {
    #[test]
    fn quinn_udp_apple_fast_datapath_enables_batch_32() {
        assert_eq!(quinn_udp::BATCH_SIZE, 32);
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind loopback udp");
        let state = quinn_udp::UdpSocketState::new((&sock).into()).expect("init UdpSocketState");
        assert_eq!(state.max_gso_segments(), 32);
        assert_eq!(state.gro_segments(), 1);
    }
}
