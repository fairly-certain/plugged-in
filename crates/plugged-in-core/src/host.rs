//! Non-blocking embeddable host boundary (`EngineHost` + `EngineSnapshot`).
//!
//! UI shells (`somewhere-desktop` Rune `AppHandle`, `plugged-in-desktop`, mobile FFI)
//! implement [`EngineHost`] without pulling any `wgpu`/`winit`/`rune` types into `plugged-in-core`.

use std::net::SocketAddr;

use plugged_in_protocol::ReceiverTelemetry;

use crate::focus::FocusOwner;

/// Immutable telemetry snapshot pushed to host UIs on state changes and exposed
/// wait-free via [`crate::Engine::snapshot`] (`ArcSwap<EngineSnapshot>`).
#[derive(Clone, Debug, PartialEq)]
pub struct EngineSnapshot {
    pub running: bool,
    pub peer_connected: bool,
    pub local_addr: Option<SocketAddr>,
    pub peer_addr: Option<SocketAddr>,
    pub focus: FocusOwner,
    pub events_forwarded: u64,
    pub events_injected: u64,
    pub clipboard_offers: u64,
    pub edge_crossings: u64,
    pub return_crossings: u64,
    /// Latest measured `CGEventPost -> CGEventTap` overhead in microseconds (probe mode).
    pub last_tap_overhead_us: u64,
    /// Latest measured `capture -> rtrb -> QUIC send` latency in microseconds.
    pub last_wakeup_send_us: u64,
    /// Sender-side wakeup+send P50/P99 over recent events (microseconds).
    pub wakeup_send_p50_us: u32,
    pub wakeup_send_p99_us: u32,
    /// Latest measured `CGEventPost -> CGEventTap` P50/P99 in microseconds (probe mode).
    pub tap_overhead_p50_us: u32,
    pub tap_overhead_p99_us: u32,
    /// Real-HID feel telemetry: time from `return_to_local` completion to first moved local event.
    pub last_return_dead_us: u64,
    pub return_dead_p50_us: u32,
    pub return_dead_p99_us: u32,
    /// `CursorActor` WindowServer transaction duration (`warp -> associate(1) -> show`) in microseconds.
    pub return_actor_p50_us: u32,
    pub return_actor_p99_us: u32,
    /// Last non-zero macOS `CGError` from `CursorActor` (`0` = clean).
    pub last_cursor_cg_error: i32,
    /// Synthetic OS warp spikes (`|dx|>1000 || |dy|>1000`) caught and suppressed.
    pub warp_spikes_suppressed: u64,
    /// True if physical human input aborted an active synthetic probe run.
    pub human_override: bool,
    /// Last received closed-loop receiver telemetry report (if queried).
    pub remote_telemetry: Option<ReceiverTelemetry>,
}

impl Default for EngineSnapshot {
    fn default() -> Self {
        Self {
            running: false,
            peer_connected: false,
            local_addr: None,
            peer_addr: None,
            focus: FocusOwner::Local,
            events_forwarded: 0,
            events_injected: 0,
            clipboard_offers: 0,
            edge_crossings: 0,
            return_crossings: 0,
            last_tap_overhead_us: 0,
            last_wakeup_send_us: 0,
            wakeup_send_p50_us: 0,
            wakeup_send_p99_us: 0,
            tap_overhead_p50_us: 0,
            tap_overhead_p99_us: 0,
            last_return_dead_us: 0,
            return_dead_p50_us: 0,
            return_dead_p99_us: 0,
            return_actor_p50_us: 0,
            return_actor_p99_us: 0,
            last_cursor_cg_error: 0,
            warp_spikes_suppressed: 0,
            human_override: false,
            remote_telemetry: None,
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

/// Silent host for structured JSONL benchmarks and unit tests.
pub struct SilentHost;

impl EngineHost for SilentHost {
    fn on_snapshot(&self, _snapshot: EngineSnapshot) {}

    fn on_log(&self, _line: &str) {}
}
