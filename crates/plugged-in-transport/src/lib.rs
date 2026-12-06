//! Transport abstractions and deterministic in-memory fault-injection simulator.
#![forbid(unsafe_code)]

pub mod sim;

pub use sim::{InMemoryLink, NetProfile, PacketDelivery, SimStats};
