//! Non-blocking embeddable host boundary (`EngineHost` + `EngineSnapshot`).
//!
//! UI shells (`somewhere-desktop` Rune `AppHandle`, `plugged-in-desktop`, mobile FFI)
//! implement [`EngineHost`] without pulling any `wgpu`/`winit`/`rune` types into `plugged-in-core`.

use std::net::SocketAddr;

use crate::focus::FocusOwner;

/// Immutable telemetry snapshot pushed to host UIs on state changes.
#[derive(Clone, Debug, PartialEq)]
pub struct EngineSnapshot {
    pub peer_connected: bool,
    pub peer_addr: Option<SocketAddr>,
    pub focus: FocusOwner,
    pub events_forwarded: u64,
    pub clipboard_offers: u64,
}

impl Default for EngineSnapshot {
    fn default() -> Self {
        Self {
            peer_connected: false,
            peer_addr: None,
            focus: FocusOwner::Local,
            events_forwarded: 0,
            clipboard_offers: 0,
        }
    }
}

/// Non-blocking callback boundary implemented by embedding host shells.
pub trait EngineHost: Send + Sync + 'static {
    fn on_snapshot(&self, snapshot: EngineSnapshot);
    fn on_log(&self, line: &str);
}

/// Default stdout logger host for CLI/daemon runs.
pub struct StdoutHost;

impl EngineHost for StdoutHost {
    fn on_snapshot(&self, _snapshot: EngineSnapshot) {}

    fn on_log(&self, line: &str) {
        println!("{line}");
    }
}
