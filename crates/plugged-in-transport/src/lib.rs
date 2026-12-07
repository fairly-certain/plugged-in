//! Transport layer for `plugged-in`:
//! - `traits`: Carrier-agnostic `TransportSession` / `TransportEndpoint` traits & `TransportStats`
//! - `quic`: Real `quinn` QUIC (TLS 1.3, BBR, RFC 9221 datagrams, 1232/1452 MTU, `rebind()`)
//! - `tailscale`: Tailscale LocalAPI + CLI peer discovery & canonical 6-state `NetworkPath` truth
//! - `sim`: Zero-allocation deterministic in-memory fault-injection simulator & `SimSession`
#![forbid(unsafe_code)]

pub mod quic;
pub mod sim;
pub mod tailscale;
pub mod traits;

pub use plugged_in_platform::TrafficClass;
pub use plugged_in_protocol::{NetworkPath, PinScheme};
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
