//! `plugged-in-core` — safe, embeddable KVM + device-fabric engine (`#![forbid(unsafe_code)]`).
//!
//! Zero `wgpu`, `winit`, or `rune` dependencies so it embeds cleanly into both
//! `somewhere-desktop` and standalone `plugged-in-desktop`.
#![forbid(unsafe_code)]

#[cfg(feature = "engine")]
pub mod controller;
#[cfg(feature = "engine")]
pub mod engine;
#[cfg(feature = "fake-engine")]
pub mod fake;
pub mod focus;
pub mod host;
pub mod packer;
pub mod telemetry;

#[cfg(feature = "engine")]
pub use controller::KvmController;
#[cfg(feature = "engine")]
pub use engine::{
    Engine, EngineCommand, EngineError, ReceiverConfig, SenderConfig, run_receiver, run_sender,
};
#[cfg(feature = "fake-engine")]
pub use fake::FakeEngine;
pub use focus::{FocusOwner, FocusStateMachine, RemoteCursorTracker, opposite_edge};
pub use host::{CoalescingHost, EngineHost, EngineSnapshot, KvmRole, SilentHost, StdoutHost};
pub use packer::TwoLanePacker;
pub use telemetry::LatencyRing;
