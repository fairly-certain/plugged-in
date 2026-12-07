//! Transport layer for `plugged-in`:
//! - `traits`: Carrier-agnostic `TransportSession` / `TransportEndpoint` traits & `TransportStats`
//! - `identity`: Native `ML-DSA-65` RFC 7250 Raw Public Key `DeviceIdentity` + `IdentityStore`
//! - `quic`: Real `quinn` QUIC (TLS 1.3 RPK, BBR, RFC 9221 datagrams, 1232/1452 MTU, `rebind()`)
//! - `tailscale`: Tailscale LocalAPI + CLI peer discovery & canonical 6-state `NetworkPath` truth
//! - `sim`: Zero-allocation deterministic in-memory fault-injection simulator & `SimSession`
#![forbid(unsafe_code)]

pub mod identity;
pub mod quic;
pub mod sim;
pub mod tailscale;
pub mod traits;

#[cfg(unix)]
pub use identity::FileIdentityStore;
pub use identity::{DeviceIdentity, EphemeralIdentityStore, IdentityStore, ML_DSA_65_SPKI_DER_LEN};
pub use plugged_in_platform::TrafficClass;
pub use plugged_in_protocol::{
    ML_DSA_65_ALGORITHM, NetworkPath, PEER_TRUST_RECORD_SCHEMA_VERSION, PeerTrustRecord,
    PeerTrustStore, PinScheme, TrustAuthority,
};
pub use quic::{
    ConnectFailure, ConnectionFailure, ControlChannel, ControlReceiver, ControlSender,
    DatagramSendFailure, IncomingPeer, IncomingPeerFuture, InputSender, LateArmedPinHandle,
    NodeId, PathKind, PeerSession, QuicPeer, SessionRole, StreamReadFailure, StreamWriteFailure,
    TransportError,
};
pub use sim::{InMemoryLink, NetProfile, PacketDelivery, SimSession, SimStats};
pub use tailscale::{TailscalePath, TailscalePeer, TailscaleStatus, discover_tailscale};
pub use traits::{
    TransportEndpoint, TransportIncoming, TransportPathStats, TransportPeer, TransportSession,
    TransportStats, TransportUdpStats,
};
