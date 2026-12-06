//! Transport layer for `plugged-in`:
//! - `quic`: Real `quinn` QUIC (TLS 1.3, BBR, RFC 9221 datagrams, 1232/1452 MTU, `rebind()`)
//! - `tailscale`: Tailscale LocalAPI + CLI peer discovery & direct-vs-DERP detection
//! - `sim`: Zero-allocation deterministic in-memory fault-injection simulator
#![forbid(unsafe_code)]

pub mod quic;
pub mod sim;
pub mod tailscale;

pub use plugged_in_platform::TrafficClass;
pub use quic::{
    ControlChannel, ControlReceiver, ControlSender, InputSender, NodeId, PathKind, PeerSession,
    QuicPeer, SessionRole, TransportError,
};
pub use sim::{InMemoryLink, NetProfile, PacketDelivery, SimStats};
pub use tailscale::{TailscalePath, TailscalePeer, TailscaleStatus, discover_tailscale};
