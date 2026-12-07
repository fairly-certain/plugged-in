//! Non-blocking embeddable host boundary (`EngineHost` + `EngineSnapshot`).
//!
//! UI shells (`somewhere-desktop` Rune `AppHandle`, `plugged-in-desktop`, mobile FFI)
//! implement [`EngineHost`] without pulling any `wgpu`/`winit`/`rune` types into `plugged-in-core`.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use plugged_in_protocol::ReceiverTelemetry;

use crate::focus::FocusOwner;

/// Operating role for standalone KVM mouse/keyboard sharing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KvmRole {
    /// This computer's physical mouse & keyboard control a remote peer across a screen edge.
    #[default]
    Sender,
    /// This computer listens for incoming control from another machine's mouse & keyboard.
    Receiver,
}

impl KvmRole {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Sender => "Control Peer (Sender)",
            Self::Receiver => "Receive Control (Receiver)",
        }
    }
}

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
    /// Latest remote display topology bounding size `(width, height)` received via `TopologyUpdate`.
    pub remote_display_size: Option<(u32, u32)>,
    /// Latest remote `DisplayTopology::generation` received via `TopologyUpdate`.
    pub remote_topology_generation: u32,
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
            remote_display_size: None,
            remote_topology_generation: 0,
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

/// Shared UI-agnostic coalescing [`EngineHost`] adapter used by both `somewhere-desktop`
/// and standalone `plugged-in-desktop`.
///
/// Stores every incoming snapshot wait-free into an [`ArcSwap<EngineSnapshot>`], keeps a
/// bounded log ring (`max_logs` lines), and invokes `notify` at most once per burst until
/// the UI calls [`CoalescingHost::drain`] (preventing 20 Hz engine updates from triggering
/// redundant full UI rebuilds).
pub struct CoalescingHost<F> {
    latest: Arc<ArcSwap<EngineSnapshot>>,
    pending: Arc<AtomicBool>,
    logs: Arc<Mutex<VecDeque<String>>>,
    max_logs: usize,
    notify: F,
}

impl<F> std::fmt::Debug for CoalescingHost<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoalescingHost")
            .field("pending", &self.pending.load(Ordering::Relaxed))
            .field("max_logs", &self.max_logs)
            .finish_non_exhaustive()
    }
}

impl<F> CoalescingHost<F>
where
    F: Fn() + Send + Sync + 'static,
{
    pub fn new(max_logs: usize, notify: F) -> Self {
        Self {
            latest: Arc::new(ArcSwap::from_pointee(EngineSnapshot::default())),
            pending: Arc::new(AtomicBool::new(false)),
            logs: Arc::new(Mutex::new(VecDeque::with_capacity(max_logs.max(1)))),
            max_logs: max_logs.max(1),
            notify,
        }
    }

    /// Wait-free handle to the latest [`EngineSnapshot`].
    pub fn latest_snapshot(&self) -> Arc<EngineSnapshot> {
        self.latest.load_full()
    }

    /// Clear the coalescing flag and return `(latest_snapshot, log_window)` for UI folding.
    ///
    /// Note: `log_window` returns the bounded rolling window of up to `max_logs` recent lines
    /// (replace-window semantics, not destructive consume). Callers whose `notify` schedules an
    /// asynchronous UI task must ensure every notification eventually leads to a `drain()` or
    /// `pending.swap(false, SeqCst)` clear.
    pub fn drain(&self) -> (Arc<EngineSnapshot>, Vec<String>) {
        // Use SeqCst RMW so the Dekker store-buffering pattern (producer stores `latest` then
        // swaps `pending=true`; consumer swaps `pending=false` then loads `latest`) is formally
        // sound on all memory models without relying on `arc-swap` internals.
        let _ = self.pending.swap(false, Ordering::SeqCst);
        let snap = self.latest.load_full();
        let logs = self
            .logs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .cloned()
            .collect();
        (snap, logs)
    }

    /// Snapshot handle clone for readers that want direct `ArcSwap` access.
    pub fn snapshot_cell(&self) -> Arc<ArcSwap<EngineSnapshot>> {
        Arc::clone(&self.latest)
    }

    /// Coalesce latch handle clone so an `AppHandle::update_if` closure can drain cleanly.
    pub fn pending_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.pending)
    }

    /// Log ring handle clone so an `AppHandle::update_if` closure can read logs cleanly.
    pub fn log_ring(&self) -> Arc<Mutex<VecDeque<String>>> {
        Arc::clone(&self.logs)
    }

    fn trigger_notify(&self) {
        if !self.pending.swap(true, Ordering::SeqCst) {
            (self.notify)();
        }
    }
}

impl<F> EngineHost for CoalescingHost<F>
where
    F: Fn() + Send + Sync + 'static,
{
    fn on_snapshot(&self, snapshot: EngineSnapshot) {
        self.latest.store(Arc::new(snapshot));
        self.trigger_notify();
    }

    fn on_log(&self, line: &str) {
        let mut q = self
            .logs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if q.len() >= self.max_logs {
            q.pop_front();
        }
        q.push_back(line.to_owned());
        drop(q);
        self.trigger_notify();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;

    #[test]
    fn coalescing_host_collapses_1000_snapshots_to_single_notify_until_drained() {
        let posts = Arc::new(AtomicUsize::new(0));
        let posts_cb = Arc::clone(&posts);
        let host = CoalescingHost::new(50, move || {
            posts_cb.fetch_add(1, Ordering::SeqCst);
        });

        for i in 1..=1_000u64 {
            host.on_snapshot(EngineSnapshot {
                running: true,
                peer_connected: true,
                events_forwarded: i,
                ..EngineSnapshot::default()
            });
        }
        assert_eq!(posts.load(Ordering::SeqCst), 1);

        let (snap, _) = host.drain();
        assert_eq!(snap.events_forwarded, 1_000);

        // Next burst after drain triggers exactly one more notification.
        for i in 0..75usize {
            host.on_log(&format!("line-{i}"));
        }
        assert_eq!(posts.load(Ordering::SeqCst), 2);
        let (_, logs) = host.drain();
        assert_eq!(logs.len(), 50);
        assert_eq!(logs.first().map(String::as_str), Some("line-25"));
        assert_eq!(logs.last().map(String::as_str), Some("line-74"));
    }

    #[test]
    fn coalescing_host_never_loses_final_snapshot_under_concurrent_drain() {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let host = Arc::new(CoalescingHost::new(16, move || {
            let _ = tx.send(());
        }));
        let producer_host = Arc::clone(&host);
        let producer = std::thread::spawn(move || {
            for i in 1..=5_000u64 {
                producer_host.on_snapshot(EngineSnapshot {
                    running: true,
                    peer_connected: true,
                    events_forwarded: i,
                    ..EngineSnapshot::default()
                });
            }
        });

        let mut last_seen = 0u64;
        while last_seen < 5_000 {
            if rx
                .recv_timeout(std::time::Duration::from_millis(500))
                .is_err()
            {
                break;
            }
            let (snap, _) = host.drain();
            assert!(snap.events_forwarded >= last_seen);
            last_seen = snap.events_forwarded;
        }
        producer.join().expect("producer join");
        assert_eq!(last_seen, 5_000);
    }
}
