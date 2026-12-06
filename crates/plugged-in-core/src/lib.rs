//! `plugged-in-core` — safe, embeddable KVM + device-fabric engine (`#![forbid(unsafe_code)]`).
//!
//! Zero `wgpu`, `winit`, or `rune` dependencies so it embeds cleanly into both
//! `somewhere-desktop` and standalone `plugged-in-desktop`.
#![forbid(unsafe_code)]

pub mod engine;
pub mod focus;
pub mod host;

pub use engine::{EngineError, ReceiverConfig, SenderConfig, run_receiver, run_sender};
pub use focus::{FocusOwner, RemoteCursorTracker, opposite_edge};
pub use host::{EngineHost, EngineSnapshot, StdoutHost};
