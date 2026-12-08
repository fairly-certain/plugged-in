//! Debounced socket-rebind trigger for sleep/wake and network changes (Wave 3 `W3-03`).
//!
//! A wake or a Wi-Fi roam rarely arrives as one OS notification: macOS and Linux emit a burst
//! of route, address and link messages over tens of milliseconds, often alongside
//! `SystemDidWake`. Rebinding QUIC sockets on every one of them would churn ports and stall
//! migration. [`RebindCoordinator`] folds such a burst into one [`RebindEvent`]:
//!
//! - the first trigger starts a trailing-edge timer of [`RebindDebounceConfig::debounce`]
//!   (default [`DEFAULT_REBIND_DEBOUNCE`], 75 ms);
//! - each further trigger pushes the timer out again, but never past
//!   `first trigger + `[`RebindDebounceConfig::max_coalesce`] (default
//!   [`DEFAULT_REBIND_MAX_COALESCE`], 150 ms), so a storm cannot postpone recovery;
//! - when the timer fires, [`RebindCoordinator::next_rebind`] returns one event counting every
//!   folded trigger.
//!
//! Only `PowerEvent::SystemDidWake` and network changes count. `SystemWillSleep` is ignored
//! and its `SleepAck` share is released at once, so this coordinator never delays sleep.
//!
//! The coordinator spawns no tasks: OS listeners bump two atomic counters and wake the caller.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use plugged_in_platform::{
    NetworkCoordinator, NetworkListenerGuard, PowerCoordinator, PowerEvent, PowerListenerGuard,
};
use tokio::sync::Notify;
use tokio::time::Instant;

/// Default trailing-edge debounce window for rebind triggers.
pub const DEFAULT_REBIND_DEBOUNCE: Duration = Duration::from_millis(75);

/// Default cap on how long a burst of triggers can postpone one rebind.
pub const DEFAULT_REBIND_MAX_COALESCE: Duration = Duration::from_millis(150);

/// Why a [`RebindEvent`] fired.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RebindReason {
    /// Only `SystemDidWake` notifications were folded into this event.
    SystemWake,
    /// Only network topology changes were folded into this event.
    NetworkChange,
    /// Both kinds arrived within one debounce window.
    Combined { wakes: u32, net_changes: u32 },
}

/// One debounced rebind request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RebindEvent {
    /// Per-coordinator sequence number, starting at `1`.
    pub seq: u64,
    pub reason: RebindReason,
    /// Raw triggers folded into this event (always at least `1`).
    pub coalesced_events: u32,
}

/// Debounce timing for a [`RebindCoordinator`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RebindDebounceConfig {
    /// Quiet time after the latest trigger before the rebind fires.
    pub debounce: Duration,
    /// Longest the first trigger can wait, however many triggers follow it.
    pub max_coalesce: Duration,
}

impl Default for RebindDebounceConfig {
    fn default() -> Self {
        Self {
            debounce: DEFAULT_REBIND_DEBOUNCE,
            max_coalesce: DEFAULT_REBIND_MAX_COALESCE,
        }
    }
}

/// Trigger counters shared with the OS listener callbacks.
#[derive(Default)]
struct TriggerState {
    wakes: AtomicU32,
    net_changes: AtomicU32,
    notify: Notify,
}

impl TriggerState {
    fn record_wake(&self) {
        self.wakes.fetch_add(1, Ordering::AcqRel);
        self.notify.notify_one();
    }

    fn record_net_change(&self) {
        self.net_changes.fetch_add(1, Ordering::AcqRel);
        self.notify.notify_one();
    }

    fn take(&self) -> (u32, u32) {
        (
            self.wakes.swap(0, Ordering::AcqRel),
            self.net_changes.swap(0, Ordering::AcqRel),
        )
    }
}

/// A burst being debounced. Kept on the coordinator so `next_rebind` is cancel-safe.
#[derive(Clone, Copy, Debug)]
struct PendingBurst {
    first_at: Instant,
    last_at: Instant,
    wakes: u32,
    net_changes: u32,
}

/// Debounces `SystemDidWake` and network changes into single [`RebindEvent`]s.
/// See the [module docs](self).
///
/// Dropping the coordinator unregisters its power and network listeners.
pub struct RebindCoordinator {
    config: RebindDebounceConfig,
    state: Arc<TriggerState>,
    pending: Option<PendingBurst>,
    seq: u64,
    has_sources: bool,
    _power_guard: Option<PowerListenerGuard>,
    _network_guard: Option<NetworkListenerGuard>,
}

impl RebindCoordinator {
    /// Listen to `power` (wakes only) and `network` (all changes) with `config` timing.
    ///
    /// With neither source, the coordinator is inert: [`Self::next_rebind`] waits forever
    /// unless a manual trigger arrives.
    #[must_use]
    pub fn new(
        power: Option<Arc<PowerCoordinator>>,
        network: Option<Arc<NetworkCoordinator>>,
        config: RebindDebounceConfig,
    ) -> Self {
        let state = Arc::new(TriggerState::default());
        let has_sources = power.is_some() || network.is_some();
        let power_guard = power.map(|power| {
            let state = Arc::clone(&state);
            power.register_listener(move |event: PowerEvent| {
                // `SystemWillSleep` is not a rebind trigger. Dropping `event` here releases its
                // `SleepAck` share immediately, so sleep is never held up by this listener.
                if event.is_did_wake() {
                    state.record_wake();
                }
            })
        });
        let network_guard = network.map(|network| {
            let state = Arc::clone(&state);
            network.register_listener(move |_event| state.record_net_change())
        });
        Self {
            config,
            state,
            pending: None,
            seq: 0,
            has_sources,
            _power_guard: power_guard,
            _network_guard: network_guard,
        }
    }

    /// [`Self::new`] with the default 75 ms debounce and 150 ms coalescing cap.
    #[must_use]
    pub fn default_window(
        power: Option<Arc<PowerCoordinator>>,
        network: Option<Arc<NetworkCoordinator>>,
    ) -> Self {
        Self::new(power, network, RebindDebounceConfig::default())
    }

    /// The debounce timing in use.
    #[must_use]
    pub const fn config(&self) -> RebindDebounceConfig {
        self.config
    }

    /// `true` when no power or network source is attached (only manual triggers fire).
    #[must_use]
    pub const fn is_inert(&self) -> bool {
        !self.has_sources
    }

    /// Inject a network-change trigger (tests, or callers with their own change signal).
    pub fn trigger_manual_network_change(&self) {
        self.state.record_net_change();
    }

    /// Inject a wake trigger (tests, or callers with their own wake signal).
    pub fn trigger_manual_wake(&self) {
        self.state.record_wake();
    }

    /// Wait for the next debounced rebind.
    ///
    /// Cancel-safe: triggers already counted stay pending if the future is dropped, and the
    /// burst's original deadline still applies on the next call.
    pub async fn next_rebind(&mut self) -> RebindEvent {
        loop {
            self.absorb_triggers();
            if self.pending.is_some() {
                break;
            }
            self.state.notify.notified().await;
        }
        loop {
            let Some(burst) = self.pending else {
                unreachable!("a pending burst exists once the first trigger is absorbed");
            };
            let deadline = burst.first_at + self.config.max_coalesce;
            let fire_at = (burst.last_at + self.config.debounce).min(deadline);
            if Instant::now() >= fire_at {
                break;
            }
            tokio::select! {
                () = self.state.notify.notified() => self.absorb_triggers(),
                () = tokio::time::sleep_until(fire_at) => break,
            }
        }
        // Sweep triggers that landed after the last wake-up into this event.
        self.absorb_triggers();
        let Some(burst) = self.pending.take() else {
            unreachable!("the pending burst is only taken here");
        };
        self.seq += 1;
        RebindEvent {
            seq: self.seq,
            reason: match (burst.wakes, burst.net_changes) {
                (_, 0) => RebindReason::SystemWake,
                (0, _) => RebindReason::NetworkChange,
                (wakes, net_changes) => RebindReason::Combined { wakes, net_changes },
            },
            coalesced_events: burst.wakes.saturating_add(burst.net_changes),
        }
    }

    /// Move counted triggers into the pending burst, starting one if needed.
    fn absorb_triggers(&mut self) {
        let (wakes, net_changes) = self.state.take();
        if wakes == 0 && net_changes == 0 {
            return;
        }
        let now = Instant::now();
        let burst = self.pending.get_or_insert(PendingBurst {
            first_at: now,
            last_at: now,
            wakes: 0,
            net_changes: 0,
        });
        burst.last_at = now;
        burst.wakes = burst.wakes.saturating_add(wakes);
        burst.net_changes = burst.net_changes.saturating_add(net_changes);
    }
}

impl fmt::Debug for RebindCoordinator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RebindCoordinator")
            .field("config", &self.config)
            .field("seq", &self.seq)
            .field("pending", &self.pending.is_some())
            .field("power", &self._power_guard.is_some())
            .field("network", &self._network_guard.is_some())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    use plugged_in_platform::{MockNetworkBackend, MockPowerBackend, NetworkChangeKind};

    /// Real-clock tests: generous upper bounds keep them stable on a loaded CI host.
    const SLACK: Duration = Duration::from_millis(400);

    struct Rig {
        power_backend: Arc<MockPowerBackend>,
        network_backend: Arc<MockNetworkBackend>,
        power: Arc<PowerCoordinator>,
        network: Arc<NetworkCoordinator>,
    }

    fn rig() -> Rig {
        let power_backend = MockPowerBackend::new();
        let network_backend = MockNetworkBackend::new();
        let power = PowerCoordinator::with_backend(power_backend.clone());
        let network = NetworkCoordinator::with_backend(network_backend.clone());
        Rig {
            power_backend,
            network_backend,
            power,
            network,
        }
    }

    impl Rig {
        fn coordinator(&self) -> RebindCoordinator {
            RebindCoordinator::default_window(
                Some(Arc::clone(&self.power)),
                Some(Arc::clone(&self.network)),
            )
        }

        fn net_change(&self) {
            assert_eq!(
                self.network_backend
                    .emit_change(NetworkChangeKind::InterfaceOrAddressChanged),
                1
            );
        }

        fn wake(&self) {
            assert_eq!(self.power_backend.trigger_did_wake(), 1);
        }
    }

    async fn assert_quiet(coordinator: &mut RebindCoordinator, window: Duration) {
        assert!(
            tokio::time::timeout(window, coordinator.next_rebind())
                .await
                .is_err(),
            "no rebind expected"
        );
    }

    #[test]
    fn default_config_is_75_and_150_ms() {
        let config = RebindDebounceConfig::default();
        assert_eq!(config.debounce, Duration::from_millis(75));
        assert_eq!(config.max_coalesce, Duration::from_millis(150));
    }

    #[test]
    fn coordinator_is_send() {
        fn assert_send<T: Send>() {}
        assert_send::<RebindCoordinator>();
        assert_send::<RebindEvent>();
    }

    #[tokio::test]
    async fn inert_coordinator_pends_forever_without_sources() {
        let mut coordinator = RebindCoordinator::default_window(None, None);
        assert!(coordinator.is_inert());
        assert_quiet(&mut coordinator, Duration::from_millis(250)).await;
    }

    #[tokio::test]
    async fn manual_trigger_fires_even_without_sources() {
        let mut coordinator = RebindCoordinator::default_window(None, None);
        coordinator.trigger_manual_network_change();
        let event = coordinator.next_rebind().await;
        assert_eq!(
            event,
            RebindEvent {
                seq: 1,
                reason: RebindReason::NetworkChange,
                coalesced_events: 1
            }
        );
        coordinator.trigger_manual_wake();
        let event = coordinator.next_rebind().await;
        assert_eq!(event.seq, 2);
        assert_eq!(event.reason, RebindReason::SystemWake);
    }

    #[tokio::test]
    async fn single_network_change_fires_after_debounce() {
        let rig = rig();
        let mut coordinator = rig.coordinator();
        assert!(!coordinator.is_inert());
        let started = Instant::now();
        rig.net_change();
        let event = coordinator.next_rebind().await;
        let elapsed = started.elapsed();
        assert_eq!(
            event,
            RebindEvent {
                seq: 1,
                reason: RebindReason::NetworkChange,
                coalesced_events: 1
            }
        );
        assert!(
            elapsed >= Duration::from_millis(70),
            "fired early: {elapsed:?}"
        );
        assert!(
            elapsed < DEFAULT_REBIND_DEBOUNCE + SLACK,
            "fired late: {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn wake_and_network_burst_coalesces_into_one_combined_event() {
        let rig = rig();
        let mut coordinator = rig.coordinator();
        rig.wake();
        rig.net_change();
        rig.net_change();
        rig.network_backend
            .emit_change(NetworkChangeKind::RouteChanged);
        let event = coordinator.next_rebind().await;
        assert_eq!(
            event,
            RebindEvent {
                seq: 1,
                reason: RebindReason::Combined {
                    wakes: 1,
                    net_changes: 3
                },
                coalesced_events: 4
            }
        );
        assert_quiet(&mut coordinator, Duration::from_millis(200)).await;
    }

    #[tokio::test]
    async fn trailing_trigger_extends_window_up_to_max_coalesce() {
        let rig = rig();
        let mut coordinator = rig.coordinator();
        let started = Instant::now();
        rig.wake();
        let driver = {
            let backend = Arc::clone(&rig.network_backend);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                backend.emit_change(NetworkChangeKind::RouteChanged);
            })
        };
        let event = coordinator.next_rebind().await;
        let elapsed = started.elapsed();
        driver.await.unwrap();
        assert_eq!(
            event.reason,
            RebindReason::Combined {
                wakes: 1,
                net_changes: 1
            }
        );
        // Trailing edge moved to ~125 ms (50 + 75), still inside the 150 ms cap.
        assert!(
            elapsed >= Duration::from_millis(115),
            "fired early: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(125) + SLACK,
            "fired late: {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn trigger_storm_is_capped_at_max_coalesce() {
        let rig = rig();
        let mut coordinator = rig.coordinator();
        let stop = Arc::new(AtomicBool::new(false));
        let storm = {
            let backend = Arc::clone(&rig.network_backend);
            let stop = Arc::clone(&stop);
            tokio::spawn(async move {
                while !stop.load(Ordering::Acquire) {
                    backend.emit_change(NetworkChangeKind::RouteChanged);
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
        };
        let started = Instant::now();
        let first = coordinator.next_rebind().await;
        let first_elapsed = started.elapsed();
        let second = coordinator.next_rebind().await;
        stop.store(true, Ordering::Release);
        storm.await.unwrap();

        assert_eq!(first.seq, 1);
        assert_eq!(second.seq, 2);
        assert_eq!(first.reason, RebindReason::NetworkChange);
        assert!(first.coalesced_events >= 2, "storm folded: {first:?}");
        // A 20 ms storm never leaves 75 ms of quiet; only the 150 ms cap can end the burst.
        assert!(
            first_elapsed >= Duration::from_millis(140),
            "fired before the cap: {first_elapsed:?}"
        );
        assert!(
            first_elapsed < DEFAULT_REBIND_MAX_COALESCE + SLACK,
            "cap not enforced: {first_elapsed:?}"
        );
    }

    #[tokio::test]
    async fn will_sleep_is_ignored_and_acknowledged_immediately() {
        let rig = rig();
        let mut coordinator = rig.coordinator();
        let acked = rig.power_backend.trigger_will_sleep();
        assert!(
            acked.load(Ordering::Acquire),
            "the listener must not hold the SleepAck"
        );
        assert_quiet(&mut coordinator, Duration::from_millis(200)).await;
    }

    #[tokio::test]
    async fn next_rebind_is_cancel_safe() {
        let rig = rig();
        let mut coordinator = rig.coordinator();
        rig.net_change();
        rig.wake();
        // Cancel mid-debounce, after the triggers were absorbed.
        assert!(
            tokio::time::timeout(Duration::from_millis(20), coordinator.next_rebind())
                .await
                .is_err()
        );
        let event = coordinator.next_rebind().await;
        assert_eq!(
            event,
            RebindEvent {
                seq: 1,
                reason: RebindReason::Combined {
                    wakes: 1,
                    net_changes: 1
                },
                coalesced_events: 2
            }
        );
    }

    #[tokio::test]
    async fn separate_bursts_get_increasing_seq() {
        let rig = rig();
        let mut coordinator = rig.coordinator();
        rig.net_change();
        let first = coordinator.next_rebind().await;
        rig.wake();
        let second = coordinator.next_rebind().await;
        assert_eq!((first.seq, first.reason), (1, RebindReason::NetworkChange));
        assert_eq!((second.seq, second.reason), (2, RebindReason::SystemWake));
    }

    #[tokio::test]
    async fn power_only_and_network_only_sources() {
        let rig = rig();
        let mut power_only = RebindCoordinator::default_window(Some(Arc::clone(&rig.power)), None);
        let mut network_only =
            RebindCoordinator::default_window(None, Some(Arc::clone(&rig.network)));
        rig.wake();
        assert_eq!(
            power_only.next_rebind().await.reason,
            RebindReason::SystemWake
        );
        assert_quiet(&mut network_only, Duration::from_millis(150)).await;
        rig.net_change();
        assert_eq!(
            network_only.next_rebind().await.reason,
            RebindReason::NetworkChange
        );
        assert_quiet(&mut power_only, Duration::from_millis(150)).await;
    }

    #[test]
    fn drop_unregisters_listeners() {
        let rig = rig();
        let coordinator = rig.coordinator();
        assert_eq!(rig.power.subscriber_count(), 1);
        assert_eq!(rig.network.subscriber_count(), 1);
        drop(coordinator);
        assert_eq!(rig.power.subscriber_count(), 0);
        assert_eq!(rig.network.subscriber_count(), 0);
        assert_eq!(rig.power_backend.trigger_did_wake(), 0);
        assert_eq!(
            rig.network_backend
                .emit_change(NetworkChangeKind::InterfaceOrAddressChanged),
            0
        );
    }
}
