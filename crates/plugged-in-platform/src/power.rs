//! Unified cross-platform power coordination (`W3-02`).
//!
//! [`PowerCoordinator`] owns every OS power interaction for the process:
//! - **Sleep/wake events**: [`PowerEvent::SystemWillSleep`] carries a reference-counted
//!   [`SleepAck`] barrier. The OS sleep acknowledgement (`IOAllowPowerChange` on macOS, dropping
//!   the `systemd-logind` delay inhibitor fd on Linux) fires exactly once, when the last subscriber
//!   acknowledges or drops its clone. [`PowerEvent::SystemDidWake`] lets media/transport layers
//!   rebind and flush immediately after wake.
//! - **Latency-critical activity**: any number of [`LatencyCriticalGuard`]s hold at most one OS
//!   `NSProcessInfo` activity token.
//! - **Display-sleep prevention**: any number of [`DisplaySleepAssertionGuard`]s hold at most one
//!   OS `PreventUserIdleDisplaySleep` assertion.
//! - **Physical display wake**: strictly opt-in via [`PhysicalWakePolicy`] and never for virtual
//!   displays.
//! - **Ordered teardown**: [`GenerationFencedTeardown`] runs the canonical
//!   input -> media/clipboard -> display -> sleep-ack sequence exactly once per generation.
//!
//! The module has no async-runtime dependency. Async crates bridge via
//! [`PowerCoordinator::register_listener`] (immediate callback) into their own channels.
//!
//! Provenance: clean-room, derived from Apple `IOKit/pwr_mgt/IOPMLib.h`, `IOKit/IOMessage.h`,
//! `Foundation/NSProcessInfo.h` and the freedesktop `org.freedesktop.login1.Manager` documentation.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant};

use crate::traits::PlatformError;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_owned()
    }
}

// --------------------------------------------------------------------------------------------- //
// SleepAck barrier
// --------------------------------------------------------------------------------------------- //

type AckCallback = Box<dyn FnOnce() + Send + 'static>;

struct SleepAckShared {
    acknowledged: AtomicBool,
    callback: Mutex<Option<AckCallback>>,
}

impl SleepAckShared {
    fn fire(&self) {
        let callback = lock(&self.callback).take();
        if let Some(callback) = callback {
            // A panicking OS-ack closure must never unwind into an arbitrary subscriber's drop.
            let _ = catch_unwind(AssertUnwindSafe(callback));
            self.acknowledged.store(true, Ordering::Release);
        }
    }
}

/// The barrier token: its `Drop` (when the last [`SleepAck`] clone goes away) fires the OS ack.
struct SleepAckBarrier {
    shared: Arc<SleepAckShared>,
}

impl Drop for SleepAckBarrier {
    fn drop(&mut self) {
        self.shared.fire();
    }
}

/// Reference-counted multi-subscriber sleep barrier.
///
/// Every subscriber receives a clone. The wrapped OS acknowledgement fires **exactly once**, when
/// the last clone is [acknowledged](Self::acknowledge) or dropped (including a dropped
/// [`PowerSubscription`] that never read the event, or a panicking listener).
#[derive(Clone)]
pub struct SleepAck {
    barrier: Arc<SleepAckBarrier>,
    shared: Arc<SleepAckShared>,
}

impl SleepAck {
    /// Create a barrier whose `on_final_ack` runs once when the last clone is released.
    #[must_use]
    pub fn new(on_final_ack: impl FnOnce() + Send + 'static) -> Self {
        let shared = Arc::new(SleepAckShared {
            acknowledged: AtomicBool::new(false),
            callback: Mutex::new(Some(Box::new(on_final_ack))),
        });
        Self {
            barrier: Arc::new(SleepAckBarrier {
                shared: Arc::clone(&shared),
            }),
            shared,
        }
    }

    /// Release this holder's share of the barrier. The OS is acknowledged once every holder has
    /// acknowledged (or dropped) its clone.
    pub fn acknowledge(self) {
        drop(self);
    }

    /// `true` once the underlying OS acknowledgement has fired.
    ///
    /// While this clone is alive the barrier is still held, so this only returns `true` if the
    /// acknowledgement was forced elsewhere (it never is by this crate); it is mainly useful on
    /// clones observed after a teardown helper consumed another clone.
    #[must_use]
    pub fn is_acknowledged(&self) -> bool {
        self.shared.acknowledged.load(Ordering::Acquire)
    }

    /// Number of outstanding holders (clones) of this barrier, including `self`.
    #[must_use]
    pub fn outstanding_holders(&self) -> usize {
        Arc::strong_count(&self.barrier)
    }
}

impl fmt::Debug for SleepAck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SleepAck")
            .field("outstanding_holders", &self.outstanding_holders())
            .field("acknowledged", &self.is_acknowledged())
            .finish()
    }
}

// --------------------------------------------------------------------------------------------- //
// Events, sinks, backends
// --------------------------------------------------------------------------------------------- //

/// A system power transition delivered to every subscriber and listener.
#[derive(Clone, Debug)]
pub enum PowerEvent {
    /// The system is about to sleep. Finish pre-sleep teardown, then acknowledge (or drop) `ack`.
    SystemWillSleep { ack: SleepAck },
    /// The system finished waking up. Rebind sockets and flush stale media immediately.
    SystemDidWake,
}

impl PowerEvent {
    /// `true` for [`PowerEvent::SystemWillSleep`].
    #[must_use]
    pub const fn is_will_sleep(&self) -> bool {
        matches!(self, Self::SystemWillSleep { .. })
    }

    /// `true` for [`PowerEvent::SystemDidWake`].
    #[must_use]
    pub const fn is_did_wake(&self) -> bool {
        matches!(self, Self::SystemDidWake)
    }
}

/// Handle a [`PowerBackend`] uses to deliver OS sleep/wake notifications to its coordinator.
///
/// Holds only a weak reference, so a backend storing the sink never keeps its coordinator alive.
#[derive(Clone)]
pub struct PowerEventSink {
    coordinator: Weak<PowerCoordinator>,
}

impl PowerEventSink {
    /// A sink with no coordinator: every will-sleep is acknowledged immediately.
    #[must_use]
    pub fn detached() -> Self {
        Self {
            coordinator: Weak::new(),
        }
    }

    /// Deliver `SystemWillSleep`. `on_final_ack` (the OS acknowledgement) runs exactly once:
    /// immediately when nobody is subscribed, otherwise when the last subscriber releases its
    /// [`SleepAck`]. Returns the number of subscribers and listeners that received the event.
    pub fn system_will_sleep(&self, on_final_ack: impl FnOnce() + Send + 'static) -> usize {
        let ack = SleepAck::new(on_final_ack);
        match self.coordinator.upgrade() {
            Some(coordinator) => coordinator.dispatch(PowerEvent::SystemWillSleep { ack }),
            None => {
                ack.acknowledge();
                0
            }
        }
    }

    /// Deliver `SystemDidWake`. Returns the number of subscribers and listeners notified.
    pub fn system_did_wake(&self) -> usize {
        self.coordinator.upgrade().map_or(0, |coordinator| {
            coordinator.dispatch(PowerEvent::SystemDidWake)
        })
    }
}

impl fmt::Debug for PowerEventSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PowerEventSink")
            .field("attached", &(self.coordinator.strong_count() > 0))
            .finish()
    }
}

/// OS power primitives driven by [`PowerCoordinator`].
///
/// The coordinator performs all reference counting; a backend only ever sees balanced
/// `begin`/`end` and `create`/`release` transitions (at most one OS object of each kind).
pub trait PowerBackend: Send + Sync + 'static {
    /// Take the single OS latency-critical activity token (`0 -> 1` transition).
    fn begin_latency_critical(&self) -> Result<(), PlatformError>;
    /// Release the OS latency-critical activity token (`1 -> 0` transition).
    fn end_latency_critical(&self);
    /// Take the single OS display-sleep assertion (`0 -> 1` transition).
    fn create_display_sleep_assertion(&self, reason: &str) -> Result<(), PlatformError>;
    /// Release the OS display-sleep assertion (`1 -> 0` transition).
    fn release_display_sleep_assertion(&self);
    /// Declare local user activity (may power on a physical display). Only called when the
    /// caller's [`PhysicalWakePolicy`] explicitly allows it for a physical target.
    fn declare_user_activity(&self, reason: &str) -> Result<(), PlatformError>;
    /// Start delivering OS sleep/wake notifications to `sink`. Called at most once per
    /// successful start.
    fn start_monitor(&self, sink: PowerEventSink) -> Result<(), PlatformError>;
    /// Stop delivering notifications (called when the owning coordinator is dropped).
    fn stop_monitor(&self) {}
}

/// The native OS power backend for the current platform.
#[must_use]
pub fn native_power_backend() -> Arc<dyn PowerBackend> {
    #[cfg(target_os = "macos")]
    {
        Arc::new(crate::macos::power::MacPowerBackend::new())
    }
    #[cfg(target_os = "ios")]
    {
        Arc::new(crate::ios_power::IosPowerBackend::new())
    }
    #[cfg(target_os = "linux")]
    {
        Arc::new(crate::linux::power::LinuxPowerBackend::new())
    }
    #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "linux")))]
    {
        Arc::new(NoopPowerBackend)
    }
}

#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "linux")))]
struct NoopPowerBackend;

#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "linux")))]
impl PowerBackend for NoopPowerBackend {
    fn begin_latency_critical(&self) -> Result<(), PlatformError> {
        Ok(())
    }
    fn end_latency_critical(&self) {}
    fn create_display_sleep_assertion(&self, _reason: &str) -> Result<(), PlatformError> {
        Ok(())
    }
    fn release_display_sleep_assertion(&self) {}
    fn declare_user_activity(&self, _reason: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unavailable(
            "user-activity declaration not supported on this OS".into(),
        ))
    }
    fn start_monitor(&self, _sink: PowerEventSink) -> Result<(), PlatformError> {
        Err(PlatformError::Unavailable(
            "sleep/wake notifications not supported on this OS".into(),
        ))
    }
}

// --------------------------------------------------------------------------------------------- //
// Subscriptions
// --------------------------------------------------------------------------------------------- //

#[derive(Default)]
struct QueueState {
    events: VecDeque<PowerEvent>,
    closed: bool,
}

#[derive(Default)]
struct SubscriptionQueue {
    state: Mutex<QueueState>,
    ready: Condvar,
}

impl SubscriptionQueue {
    /// Returns `false` (dropping the event, and so its `SleepAck` share) when closed.
    fn push(&self, event: PowerEvent) -> bool {
        let mut state = lock(&self.state);
        if state.closed {
            drop(state);
            drop(event);
            return false;
        }
        state.events.push_back(event);
        drop(state);
        self.ready.notify_all();
        true
    }

    fn close(&self) {
        let drained = {
            let mut state = lock(&self.state);
            state.closed = true;
            std::mem::take(&mut state.events)
        };
        self.ready.notify_all();
        // Release any queued `SleepAck` shares outside the lock (their final drop may call the OS).
        drop(drained);
    }
}

type Listener = Arc<dyn Fn(PowerEvent) + Send + Sync + 'static>;

#[derive(Default, Clone)]
struct Registry {
    next_id: u64,
    queues: BTreeMap<u64, Arc<SubscriptionQueue>>,
    listeners: BTreeMap<u64, Listener>,
}

/// A blocking, runtime-agnostic [`PowerEvent`] receiver.
///
/// Dropping it unregisters from the coordinator and releases any queued [`SleepAck`] shares, so
/// an abandoned subscription never stalls sleep.
#[must_use = "dropping a PowerSubscription immediately unsubscribes it"]
pub struct PowerSubscription {
    id: u64,
    queue: Arc<SubscriptionQueue>,
    coordinator: Weak<PowerCoordinator>,
}

impl PowerSubscription {
    /// Block until the next event. Returns `None` once the coordinator has shut down.
    pub fn recv(&self) -> Option<PowerEvent> {
        let mut state = lock(&self.queue.state);
        loop {
            if let Some(event) = state.events.pop_front() {
                return Some(event);
            }
            if state.closed {
                return None;
            }
            state = self
                .queue
                .ready
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Pop the next event without blocking.
    pub fn try_recv(&self) -> Option<PowerEvent> {
        lock(&self.queue.state).events.pop_front()
    }

    /// Block for at most `timeout` waiting for the next event.
    pub fn recv_timeout(&self, timeout: Duration) -> Option<PowerEvent> {
        let deadline = Instant::now().checked_add(timeout);
        let mut state = lock(&self.queue.state);
        loop {
            if let Some(event) = state.events.pop_front() {
                return Some(event);
            }
            if state.closed {
                return None;
            }
            let remaining = match deadline {
                Some(deadline) => deadline.saturating_duration_since(Instant::now()),
                None => timeout,
            };
            if remaining.is_zero() {
                return None;
            }
            let (next, _) = self
                .queue
                .ready
                .wait_timeout(state, remaining)
                .unwrap_or_else(PoisonError::into_inner);
            state = next;
        }
    }

    /// Number of queued, unread events.
    #[must_use]
    pub fn pending(&self) -> usize {
        lock(&self.queue.state).events.len()
    }
}

impl Drop for PowerSubscription {
    fn drop(&mut self) {
        if let Some(coordinator) = self.coordinator.upgrade() {
            lock(&coordinator.registry).queues.remove(&self.id);
        }
        self.queue.close();
    }
}

impl fmt::Debug for PowerSubscription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PowerSubscription")
            .field("id", &self.id)
            .field("pending", &self.pending())
            .finish()
    }
}

/// RAII registration for a [`PowerCoordinator::register_listener`] callback.
#[must_use = "dropping a PowerListenerGuard immediately unregisters the listener"]
pub struct PowerListenerGuard {
    id: u64,
    coordinator: Weak<PowerCoordinator>,
}

impl Drop for PowerListenerGuard {
    fn drop(&mut self) {
        if let Some(coordinator) = self.coordinator.upgrade() {
            let removed = lock(&coordinator.registry).listeners.remove(&self.id);
            drop(removed);
        }
    }
}

impl fmt::Debug for PowerListenerGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PowerListenerGuard")
            .field("id", &self.id)
            .finish()
    }
}

// --------------------------------------------------------------------------------------------- //
// Coordinator
// --------------------------------------------------------------------------------------------- //

#[derive(Default)]
struct LatencyState {
    count: usize,
    os_held: bool,
}

/// Strictly opt-in policy for waking a sleeping **physical** monitor when a remote viewer
/// attaches. Default is OFF.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct PhysicalWakePolicy {
    /// Allow `IOPMAssertionDeclareUserActivity` (macOS) to power on a physical display.
    pub allow_physical_wake: bool,
}

impl PhysicalWakePolicy {
    /// `true` only when wake is explicitly allowed **and** the target is a physical display.
    #[must_use]
    pub const fn permits_wake(self, target_is_virtual_display: bool) -> bool {
        self.allow_physical_wake && !target_is_virtual_display
    }
}

/// Process-wide power coordinator. See the [module docs](self).
pub struct PowerCoordinator {
    backend: Arc<dyn PowerBackend>,
    self_weak: Weak<PowerCoordinator>,
    registry: Mutex<Registry>,
    latency: Mutex<LatencyState>,
    display_assertions: Mutex<usize>,
    monitor_started: Mutex<bool>,
}

impl PowerCoordinator {
    /// The process-global coordinator backed by the native OS backend.
    ///
    /// The OS sleep/wake monitor starts lazily on the first [`subscribe`](Self::subscribe) /
    /// [`register_listener`](Self::register_listener) or an explicit
    /// [`ensure_monitor_started`](Self::ensure_monitor_started).
    #[must_use]
    pub fn system() -> Arc<Self> {
        static SYSTEM: OnceLock<Arc<PowerCoordinator>> = OnceLock::new();
        Arc::clone(SYSTEM.get_or_init(|| Self::with_backend(native_power_backend())))
    }

    /// A coordinator over an explicit backend (e.g. [`MockPowerBackend`] for hermetic tests).
    #[must_use]
    pub fn with_backend(backend: Arc<dyn PowerBackend>) -> Arc<Self> {
        Arc::new_cyclic(|weak| Self {
            backend,
            self_weak: weak.clone(),
            registry: Mutex::new(Registry::default()),
            latency: Mutex::new(LatencyState::default()),
            display_assertions: Mutex::new(0),
            monitor_started: Mutex::new(false),
        })
    }

    /// Start the backend's OS sleep/wake monitor once. Retries on later calls if it failed.
    ///
    /// # Errors
    /// Propagates the backend's start error (e.g. no system D-Bus in a headless container).
    pub fn ensure_monitor_started(&self) -> Result<(), PlatformError> {
        let mut started = lock(&self.monitor_started);
        if *started {
            return Ok(());
        }
        self.backend.start_monitor(PowerEventSink {
            coordinator: self.self_weak.clone(),
        })?;
        *started = true;
        Ok(())
    }

    /// `true` once the OS sleep/wake monitor is running.
    #[must_use]
    pub fn is_monitor_started(&self) -> bool {
        *lock(&self.monitor_started)
    }

    /// Subscribe to power events via a blocking queue. Starts the OS monitor if needed (a start
    /// failure is tolerated: the subscription simply receives no OS events).
    pub fn subscribe(&self) -> PowerSubscription {
        let queue = Arc::new(SubscriptionQueue::default());
        let id = {
            let mut registry = lock(&self.registry);
            let id = registry.next_id;
            registry.next_id += 1;
            registry.queues.insert(id, Arc::clone(&queue));
            id
        };
        let _ = self.ensure_monitor_started();
        PowerSubscription {
            id,
            queue,
            coordinator: self.self_weak.clone(),
        }
    }

    /// Register an immediate callback (runs on the OS notification thread; keep it short, e.g.
    /// forward into a `tokio::sync::mpsc` channel). Starts the OS monitor if needed.
    pub fn register_listener<F>(&self, listener: F) -> PowerListenerGuard
    where
        F: Fn(PowerEvent) + Send + Sync + 'static,
    {
        let id = {
            let mut registry = lock(&self.registry);
            let id = registry.next_id;
            registry.next_id += 1;
            registry.listeners.insert(id, Arc::new(listener));
            id
        };
        let _ = self.ensure_monitor_started();
        PowerListenerGuard {
            id,
            coordinator: self.self_weak.clone(),
        }
    }

    /// Number of live subscriptions plus listeners.
    #[must_use]
    pub fn subscriber_count(&self) -> usize {
        let registry = lock(&self.registry);
        registry.queues.len() + registry.listeners.len()
    }

    /// Deliver `event` to every subscriber and listener; returns how many received it. The
    /// caller's own `SleepAck` share is released on return, so a will-sleep with no recipients
    /// is acknowledged immediately.
    fn dispatch(&self, event: PowerEvent) -> usize {
        let snapshot = lock(&self.registry).clone();
        let mut delivered = 0;
        for queue in snapshot.queues.values() {
            if queue.push(event.clone()) {
                delivered += 1;
            }
        }
        for listener in snapshot.listeners.values() {
            let ev = event.clone();
            // A panicking listener drops its `SleepAck` share during unwind; never propagate
            // into the OS notification thread.
            let _ = catch_unwind(AssertUnwindSafe(|| listener(ev)));
            delivered += 1;
        }
        drop(snapshot);
        drop(event);
        delivered
    }

    // ---- Latency-critical activity ---------------------------------------------------------

    /// Acquire a reference-counted latency-critical guard on this coordinator.
    pub fn acquire_latency_critical(self: &Arc<Self>) -> LatencyCriticalGuard {
        let mut state = lock(&self.latency);
        state.count += 1;
        if !state.os_held {
            state.os_held = self.backend.begin_latency_critical().is_ok();
        }
        drop(state);
        LatencyCriticalGuard {
            coordinator: Arc::clone(self),
        }
    }

    fn release_latency_critical(&self) {
        let mut state = lock(&self.latency);
        state.count = state.count.saturating_sub(1);
        if state.count == 0 && state.os_held {
            state.os_held = false;
            self.backend.end_latency_critical();
        }
    }

    /// Number of live [`LatencyCriticalGuard`]s on this coordinator.
    #[must_use]
    pub fn latency_critical_count(&self) -> usize {
        lock(&self.latency).count
    }

    /// `true` while the single OS latency-critical activity token is held.
    #[must_use]
    pub fn is_latency_critical_active(&self) -> bool {
        lock(&self.latency).os_held
    }

    // ---- Display-sleep assertion -----------------------------------------------------------

    /// Acquire a reference-counted display-sleep assertion. The first guard creates the single
    /// OS `PreventUserIdleDisplaySleep` assertion; the last guard to drop releases it.
    ///
    /// # Errors
    /// Propagates the backend error when the `0 -> 1` OS assertion cannot be created.
    pub fn acquire_display_sleep_assertion(
        self: &Arc<Self>,
        reason: impl Into<String>,
    ) -> Result<DisplaySleepAssertionGuard, PlatformError> {
        let reason = reason.into();
        let mut count = lock(&self.display_assertions);
        if *count == 0 {
            self.backend.create_display_sleep_assertion(&reason)?;
        }
        *count += 1;
        drop(count);
        Ok(DisplaySleepAssertionGuard {
            coordinator: Arc::clone(self),
        })
    }

    fn release_display_sleep_assertion(&self) {
        let mut count = lock(&self.display_assertions);
        if *count == 0 {
            return;
        }
        *count -= 1;
        if *count == 0 {
            self.backend.release_display_sleep_assertion();
        }
    }

    /// Number of live [`DisplaySleepAssertionGuard`]s.
    #[must_use]
    pub fn display_sleep_assertion_count(&self) -> usize {
        *lock(&self.display_assertions)
    }

    /// `true` while the OS display-sleep assertion is held.
    #[must_use]
    pub fn is_display_sleep_prevented(&self) -> bool {
        self.display_sleep_assertion_count() > 0
    }

    // ---- Physical wake ---------------------------------------------------------------------

    /// Declare local user activity (which may power on a sleeping physical monitor) **only**
    /// when `policy.allow_physical_wake` is set and the target is not a virtual display.
    ///
    /// Returns `Ok(false)` without touching the OS otherwise.
    ///
    /// # Errors
    /// Propagates the backend error when the OS declaration fails.
    pub fn declare_user_activity(
        &self,
        policy: PhysicalWakePolicy,
        target_is_virtual_display: bool,
        reason: &str,
    ) -> Result<bool, PlatformError> {
        if !policy.permits_wake(target_is_virtual_display) {
            return Ok(false);
        }
        self.backend.declare_user_activity(reason)?;
        Ok(true)
    }
}

impl Drop for PowerCoordinator {
    fn drop(&mut self) {
        if *lock(&self.monitor_started) {
            self.backend.stop_monitor();
        }
        let registry = std::mem::take(&mut *lock(&self.registry));
        for queue in registry.queues.values() {
            queue.close();
        }
    }
}

impl fmt::Debug for PowerCoordinator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PowerCoordinator")
            .field("subscribers", &self.subscriber_count())
            .field("latency_critical_count", &self.latency_critical_count())
            .field(
                "display_sleep_assertion_count",
                &self.display_sleep_assertion_count(),
            )
            .field("monitor_started", &self.is_monitor_started())
            .finish()
    }
}

// --------------------------------------------------------------------------------------------- //
// Guards
// --------------------------------------------------------------------------------------------- //

/// Canonical reference-counted latency-critical guard.
///
/// On macOS, while at least one guard is alive the process holds exactly one `NSProcessInfo`
/// `NSActivityUserInitiatedAllowingIdleSystemSleep | NSActivityLatencyCritical` activity, which
/// keeps App Nap and timer coalescing away from real-time input/media threads while still
/// allowing idle system sleep. A no-op elsewhere.
#[must_use = "dropping a LatencyCriticalGuard immediately releases it"]
pub struct LatencyCriticalGuard {
    coordinator: Arc<PowerCoordinator>,
}

impl LatencyCriticalGuard {
    /// Acquire a guard on the process-global [`PowerCoordinator::system`].
    pub fn acquire() -> Self {
        PowerCoordinator::system().acquire_latency_critical()
    }

    /// `true` while the coordinator holds the OS activity token on behalf of its guards.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.coordinator.is_latency_critical_active()
    }
}

impl Drop for LatencyCriticalGuard {
    fn drop(&mut self) {
        self.coordinator.release_latency_critical();
    }
}

impl fmt::Debug for LatencyCriticalGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LatencyCriticalGuard")
            .field("active", &self.is_active())
            .field("count", &self.coordinator.latency_critical_count())
            .finish()
    }
}

/// Reference-counted share of the single OS display-sleep assertion. Released on
/// [`release`](Self::release) or `Drop` (the kernel also releases it if the process dies).
#[must_use = "dropping a DisplaySleepAssertionGuard immediately releases it"]
pub struct DisplaySleepAssertionGuard {
    coordinator: Arc<PowerCoordinator>,
}

impl DisplaySleepAssertionGuard {
    /// Release this share now (equivalent to dropping it).
    pub fn release(self) {
        drop(self);
    }
}

impl Drop for DisplaySleepAssertionGuard {
    fn drop(&mut self) {
        self.coordinator.release_display_sleep_assertion();
    }
}

impl fmt::Debug for DisplaySleepAssertionGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DisplaySleepAssertionGuard")
            .field("count", &self.coordinator.display_sleep_assertion_count())
            .finish()
    }
}

// --------------------------------------------------------------------------------------------- //
// Generation-fenced ordered teardown
// --------------------------------------------------------------------------------------------- //

/// Why a session is being torn down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TeardownReason {
    SystemWillSleep,
    Revocation,
    Disconnect,
    Shutdown,
}

/// One step of the canonical teardown order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TeardownStep {
    ReleaseInput,
    StopMediaAndClipboard,
    ReleaseDisplayAssertionAndRestoreMode,
    AcknowledgeSleep,
}

impl TeardownStep {
    /// The canonical order every teardown follows.
    pub const ORDER: [Self; 4] = [
        Self::ReleaseInput,
        Self::StopMediaAndClipboard,
        Self::ReleaseDisplayAssertionAndRestoreMode,
        Self::AcknowledgeSleep,
    ];
}

/// What a [`GenerationFencedTeardown::execute_ordered`] call did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeardownReport {
    /// The generation the caller asked to tear down.
    pub generation: u64,
    pub reason: TeardownReason,
    /// `false` when the generation was stale (already torn down or superseded); no session
    /// steps ran. A supplied `SleepAck` is still acknowledged and recorded in `steps`.
    pub executed: bool,
    /// Steps that ran, in order (including ones that returned an error).
    pub steps: Vec<TeardownStep>,
    /// Steps that failed or panicked, with their message.
    pub errors: Vec<(TeardownStep, String)>,
}

impl TeardownReport {
    /// `true` when the teardown ran and every step succeeded.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.executed && self.errors.is_empty()
    }
}

/// Canonical generation-fenced teardown shared by session, core and seat.
///
/// Each session generation is torn down at most once: concurrent triggers (sleep, revocation,
/// disconnect, shutdown) race on an atomic compare-exchange, and only the winner runs the steps.
#[derive(Debug)]
pub struct GenerationFencedTeardown {
    generation: AtomicU64,
}

impl GenerationFencedTeardown {
    /// Start with `initial_generation` as the active generation.
    #[must_use]
    pub const fn new(initial_generation: u64) -> Self {
        Self {
            generation: AtomicU64::new(initial_generation),
        }
    }

    /// Invalidate the active generation (e.g. on reconnect) and return the new active one.
    pub fn advance_generation(&self) -> u64 {
        self.generation
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1)
    }

    /// The currently active (not yet torn down) generation.
    #[must_use]
    pub fn current_generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Tear down `expected_generation` exactly once, strictly in [`TeardownStep::ORDER`].
    ///
    /// On success the active generation advances to `expected_generation + 1`. Every step runs
    /// even if an earlier one failed or panicked; `sleep_ack` is always acknowledged last, and is
    /// acknowledged even for a stale generation so the OS never waits on a no-op.
    pub fn execute_ordered<F1, F2, F3>(
        &self,
        expected_generation: u64,
        reason: TeardownReason,
        release_input: F1,
        stop_media_and_clipboard: F2,
        release_display_and_restore: F3,
        sleep_ack: Option<SleepAck>,
    ) -> TeardownReport
    where
        F1: FnOnce() -> Result<(), String>,
        F2: FnOnce() -> Result<(), String>,
        F3: FnOnce() -> Result<(), String>,
    {
        let mut report = TeardownReport {
            generation: expected_generation,
            reason,
            executed: false,
            steps: Vec::with_capacity(TeardownStep::ORDER.len()),
            errors: Vec::new(),
        };

        let won = self
            .generation
            .compare_exchange(
                expected_generation,
                expected_generation.wrapping_add(1),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok();

        if won {
            report.executed = true;
            run_step(&mut report, TeardownStep::ReleaseInput, release_input);
            run_step(
                &mut report,
                TeardownStep::StopMediaAndClipboard,
                stop_media_and_clipboard,
            );
            run_step(
                &mut report,
                TeardownStep::ReleaseDisplayAssertionAndRestoreMode,
                release_display_and_restore,
            );
        }

        if let Some(ack) = sleep_ack {
            report.steps.push(TeardownStep::AcknowledgeSleep);
            ack.acknowledge();
        }
        report
    }
}

fn run_step<F>(report: &mut TeardownReport, step: TeardownStep, f: F)
where
    F: FnOnce() -> Result<(), String>,
{
    report.steps.push(step);
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => {}
        Ok(Err(e)) => report.errors.push((step, e)),
        Err(payload) => report
            .errors
            .push((step, format!("panicked: {}", panic_message(&*payload)))),
    }
}

// --------------------------------------------------------------------------------------------- //
// Mock backend (always available for downstream hermetic tests)
// --------------------------------------------------------------------------------------------- //

/// One recorded [`MockPowerBackend`] operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MockPowerOp {
    BeginLatencyCritical,
    EndLatencyCritical,
    CreateDisplayAssertion { reason: String },
    ReleaseDisplayAssertion,
    DeclareUserActivity { reason: String },
    MonitorStarted,
    MonitorStopped,
    SleepAcknowledged,
}

#[derive(Default)]
struct MockInner {
    ops: Mutex<Vec<MockPowerOp>>,
    sink: Mutex<Option<PowerEventSink>>,
    latency_critical_begins: AtomicUsize,
    latency_critical_ends: AtomicUsize,
    display_assertion_creates: AtomicUsize,
    display_assertion_releases: AtomicUsize,
    physical_wake_calls: AtomicUsize,
    sleep_acks: AtomicUsize,
    fail_display_assertion: AtomicBool,
    fail_monitor_start: AtomicBool,
}

impl MockInner {
    fn record(&self, op: MockPowerOp) {
        lock(&self.ops).push(op);
    }
}

/// Deterministic in-memory [`PowerBackend`] for hermetic tests.
#[derive(Default)]
pub struct MockPowerBackend {
    inner: Arc<MockInner>,
}

impl MockPowerBackend {
    /// A fresh mock, ready to pass to [`PowerCoordinator::with_backend`].
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Simulate the OS announcing imminent sleep. The returned flag flips to `true` when the
    /// OS acknowledgement fires (immediately if no monitor/subscriber is attached).
    pub fn trigger_will_sleep(&self) -> Arc<AtomicBool> {
        let acked = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&acked);
        let inner = Arc::clone(&self.inner);
        let on_ack = move || {
            inner.sleep_acks.fetch_add(1, Ordering::AcqRel);
            inner.record(MockPowerOp::SleepAcknowledged);
            flag.store(true, Ordering::Release);
        };
        let sink = lock(&self.inner.sink).clone();
        match sink {
            Some(sink) => {
                sink.system_will_sleep(on_ack);
            }
            None => on_ack(),
        }
        acked
    }

    /// Simulate the OS finishing a wake. Returns how many subscribers were notified.
    pub fn trigger_did_wake(&self) -> usize {
        let sink = lock(&self.inner.sink).clone();
        sink.map_or(0, |sink| sink.system_did_wake())
    }

    /// Make the next display-assertion creations fail (simulates a missing OS service).
    pub fn set_fail_display_assertion(&self, fail: bool) {
        self.inner
            .fail_display_assertion
            .store(fail, Ordering::Release);
    }

    /// Make monitor starts fail (simulates no system bus).
    pub fn set_fail_monitor_start(&self, fail: bool) {
        self.inner.fail_monitor_start.store(fail, Ordering::Release);
    }

    /// Every recorded operation, in order.
    #[must_use]
    pub fn ops(&self) -> Vec<MockPowerOp> {
        lock(&self.inner.ops).clone()
    }

    #[must_use]
    pub fn latency_critical_begins(&self) -> usize {
        self.inner.latency_critical_begins.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn latency_critical_ends(&self) -> usize {
        self.inner.latency_critical_ends.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn display_assertion_creates(&self) -> usize {
        self.inner.display_assertion_creates.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn display_assertion_releases(&self) -> usize {
        self.inner
            .display_assertion_releases
            .load(Ordering::Acquire)
    }

    #[must_use]
    pub fn physical_wake_calls(&self) -> usize {
        self.inner.physical_wake_calls.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn sleep_acks(&self) -> usize {
        self.inner.sleep_acks.load(Ordering::Acquire)
    }

    /// `true` while a coordinator's monitor is attached.
    #[must_use]
    pub fn is_monitor_started(&self) -> bool {
        lock(&self.inner.sink).is_some()
    }
}

impl PowerBackend for MockPowerBackend {
    fn begin_latency_critical(&self) -> Result<(), PlatformError> {
        self.inner
            .latency_critical_begins
            .fetch_add(1, Ordering::AcqRel);
        self.inner.record(MockPowerOp::BeginLatencyCritical);
        Ok(())
    }

    fn end_latency_critical(&self) {
        self.inner
            .latency_critical_ends
            .fetch_add(1, Ordering::AcqRel);
        self.inner.record(MockPowerOp::EndLatencyCritical);
    }

    fn create_display_sleep_assertion(&self, reason: &str) -> Result<(), PlatformError> {
        if self.inner.fail_display_assertion.load(Ordering::Acquire) {
            return Err(PlatformError::Unavailable(
                "mock display assertion failure".into(),
            ));
        }
        self.inner
            .display_assertion_creates
            .fetch_add(1, Ordering::AcqRel);
        self.inner.record(MockPowerOp::CreateDisplayAssertion {
            reason: reason.to_owned(),
        });
        Ok(())
    }

    fn release_display_sleep_assertion(&self) {
        self.inner
            .display_assertion_releases
            .fetch_add(1, Ordering::AcqRel);
        self.inner.record(MockPowerOp::ReleaseDisplayAssertion);
    }

    fn declare_user_activity(&self, reason: &str) -> Result<(), PlatformError> {
        self.inner
            .physical_wake_calls
            .fetch_add(1, Ordering::AcqRel);
        self.inner.record(MockPowerOp::DeclareUserActivity {
            reason: reason.to_owned(),
        });
        Ok(())
    }

    fn start_monitor(&self, sink: PowerEventSink) -> Result<(), PlatformError> {
        if self.inner.fail_monitor_start.load(Ordering::Acquire) {
            return Err(PlatformError::Unavailable("mock monitor failure".into()));
        }
        *lock(&self.inner.sink) = Some(sink);
        self.inner.record(MockPowerOp::MonitorStarted);
        Ok(())
    }

    fn stop_monitor(&self) {
        if lock(&self.inner.sink).take().is_some() {
            self.inner.record(MockPowerOp::MonitorStopped);
        }
    }
}

impl fmt::Debug for MockPowerBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockPowerBackend")
            .field("ops", &self.ops())
            .finish()
    }
}

// --------------------------------------------------------------------------------------------- //
// Tests
// --------------------------------------------------------------------------------------------- //

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    fn mock_coordinator() -> (Arc<MockPowerBackend>, Arc<PowerCoordinator>) {
        let mock = MockPowerBackend::new();
        let coordinator = PowerCoordinator::with_backend(mock.clone());
        (mock, coordinator)
    }

    #[test]
    fn latency_guard_is_ref_counted_to_one_os_token() {
        let (mock, coord) = mock_coordinator();
        let g1 = coord.acquire_latency_critical();
        let g2 = coord.acquire_latency_critical();
        assert_eq!(coord.latency_critical_count(), 2);
        assert_eq!(mock.latency_critical_begins(), 1);
        assert!(g1.is_active() && g2.is_active());

        drop(g1);
        assert_eq!(coord.latency_critical_count(), 1);
        assert_eq!(mock.latency_critical_ends(), 0);
        assert!(g2.is_active());

        drop(g2);
        assert_eq!(coord.latency_critical_count(), 0);
        assert_eq!(mock.latency_critical_ends(), 1);
        assert!(!coord.is_latency_critical_active());

        let g3 = coord.acquire_latency_critical();
        assert!(g3.is_active());
        assert_eq!(mock.latency_critical_begins(), 2);
        drop(g3);
        assert_eq!(mock.latency_critical_ends(), 2);
        assert_eq!(
            mock.ops(),
            vec![
                MockPowerOp::BeginLatencyCritical,
                MockPowerOp::EndLatencyCritical,
                MockPowerOp::BeginLatencyCritical,
                MockPowerOp::EndLatencyCritical,
            ]
        );
    }

    #[test]
    fn display_assertion_is_ref_counted_without_leaks() {
        let (mock, coord) = mock_coordinator();
        let a = coord.acquire_display_sleep_assertion("session A").unwrap();
        let b = coord.acquire_display_sleep_assertion("session B").unwrap();
        assert_eq!(mock.display_assertion_creates(), 1);
        assert_eq!(coord.display_sleep_assertion_count(), 2);
        assert!(coord.is_display_sleep_prevented());

        a.release();
        assert_eq!(mock.display_assertion_releases(), 0);
        assert!(coord.is_display_sleep_prevented());

        drop(b);
        assert_eq!(mock.display_assertion_releases(), 1);
        assert_eq!(coord.display_sleep_assertion_count(), 0);
        assert!(!coord.is_display_sleep_prevented());
        assert_eq!(
            mock.display_assertion_creates(),
            mock.display_assertion_releases()
        );
        assert_eq!(
            mock.ops(),
            vec![
                MockPowerOp::CreateDisplayAssertion {
                    reason: "session A".into()
                },
                MockPowerOp::ReleaseDisplayAssertion,
            ]
        );
    }

    #[test]
    fn display_assertion_failure_does_not_count() {
        let (mock, coord) = mock_coordinator();
        mock.set_fail_display_assertion(true);
        assert!(coord.acquire_display_sleep_assertion("x").is_err());
        assert_eq!(coord.display_sleep_assertion_count(), 0);
        mock.set_fail_display_assertion(false);
        let g = coord.acquire_display_sleep_assertion("x").unwrap();
        assert_eq!(coord.display_sleep_assertion_count(), 1);
        drop(g);
        assert_eq!(mock.display_assertion_releases(), 1);
    }

    #[test]
    fn physical_wake_is_strictly_opt_in() {
        let (mock, coord) = mock_coordinator();
        let default = PhysicalWakePolicy::default();
        assert!(!default.allow_physical_wake);
        assert!(!coord.declare_user_activity(default, false, "r").unwrap());
        assert!(!coord.declare_user_activity(default, true, "r").unwrap());

        let allow = PhysicalWakePolicy {
            allow_physical_wake: true,
        };
        assert!(!coord.declare_user_activity(allow, true, "virtual").unwrap());
        assert_eq!(mock.physical_wake_calls(), 0);

        assert!(
            coord
                .declare_user_activity(allow, false, "physical")
                .unwrap()
        );
        assert_eq!(mock.physical_wake_calls(), 1);
        assert_eq!(
            mock.ops(),
            vec![MockPowerOp::DeclareUserActivity {
                reason: "physical".into()
            }]
        );
    }

    #[test]
    fn will_sleep_with_no_subscribers_acks_immediately() {
        let (mock, coord) = mock_coordinator();
        // Monitor not even started: acks immediately.
        assert!(mock.trigger_will_sleep().load(Ordering::Acquire));
        // Monitor started but nobody subscribed: acks immediately.
        coord.ensure_monitor_started().unwrap();
        assert!(mock.trigger_will_sleep().load(Ordering::Acquire));
        assert_eq!(mock.sleep_acks(), 2);
    }

    #[test]
    fn sleep_ack_barrier_waits_for_every_subscriber() {
        let (mock, coord) = mock_coordinator();
        let s1 = coord.subscribe();
        let s2 = coord.subscribe();
        let (tx, rx) = mpsc::channel::<SleepAck>();
        let tx = Mutex::new(tx);
        let _listener = coord.register_listener(move |ev| {
            if let PowerEvent::SystemWillSleep { ack } = ev {
                let _ = lock(&tx).send(ack);
            }
        });
        assert!(mock.is_monitor_started());
        assert_eq!(coord.subscriber_count(), 3);

        let acked = mock.trigger_will_sleep();
        assert!(!acked.load(Ordering::Acquire));

        let Some(PowerEvent::SystemWillSleep { ack: a1 }) = s1.try_recv() else {
            panic!("s1 missed will-sleep");
        };
        let Some(PowerEvent::SystemWillSleep { ack: a2 }) = s2.recv_timeout(Duration::from_secs(1))
        else {
            panic!("s2 missed will-sleep");
        };
        let a3 = rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(a1.outstanding_holders(), 3);

        a1.acknowledge();
        assert!(!acked.load(Ordering::Acquire));
        drop(a3);
        assert!(!acked.load(Ordering::Acquire));
        assert!(!a2.is_acknowledged());
        a2.acknowledge();
        assert!(acked.load(Ordering::Acquire));
        assert_eq!(mock.sleep_acks(), 1, "OS ack must fire exactly once");

        assert_eq!(mock.trigger_did_wake(), 3);
        assert!(s1.try_recv().unwrap().is_did_wake());
        assert!(s2.recv().unwrap().is_did_wake());
    }

    #[test]
    fn dropped_subscription_never_stalls_sleep() {
        let (mock, coord) = mock_coordinator();
        let reader = coord.subscribe();
        let abandoned = coord.subscribe();

        let acked = mock.trigger_will_sleep();
        assert_eq!(abandoned.pending(), 1);
        drop(abandoned); // never read: its queued share must be released
        assert_eq!(coord.subscriber_count(), 1);
        assert!(!acked.load(Ordering::Acquire));

        let ev = reader.try_recv().unwrap();
        drop(ev);
        assert!(acked.load(Ordering::Acquire));
        assert_eq!(mock.sleep_acks(), 1);

        drop(reader);
        assert_eq!(coord.subscriber_count(), 0);
        assert!(mock.trigger_will_sleep().load(Ordering::Acquire));
    }

    #[test]
    fn listener_guard_unregisters_and_panicking_listener_still_acks() {
        let (mock, coord) = mock_coordinator();
        let guard = coord.register_listener(|_ev| panic!("listener bug"));
        let acked = mock.trigger_will_sleep();
        assert!(acked.load(Ordering::Acquire));
        drop(guard);
        assert_eq!(coord.subscriber_count(), 0);
        assert_eq!(mock.trigger_did_wake(), 0);
    }

    #[test]
    fn subscription_recv_timeout_and_shutdown() {
        let (mock, coord) = mock_coordinator();
        let sub = coord.subscribe();
        assert!(sub.recv_timeout(Duration::from_millis(10)).is_none());
        let waiter = std::thread::spawn(move || sub.recv().map(|e| e.is_did_wake()));
        std::thread::sleep(Duration::from_millis(20));
        mock.trigger_did_wake();
        assert_eq!(waiter.join().unwrap(), Some(true));

        let sub2 = coord.subscribe();
        drop(coord);
        assert!(
            sub2.recv().is_none(),
            "coordinator drop closes subscriptions"
        );
        assert!(mock.ops().contains(&MockPowerOp::MonitorStopped));
    }

    #[test]
    fn monitor_start_failure_is_tolerated_and_retried() {
        let (mock, coord) = mock_coordinator();
        mock.set_fail_monitor_start(true);
        let _sub = coord.subscribe();
        assert!(!coord.is_monitor_started());
        mock.set_fail_monitor_start(false);
        coord.ensure_monitor_started().unwrap();
        assert!(coord.is_monitor_started());
        coord.ensure_monitor_started().unwrap();
        assert_eq!(
            mock.ops()
                .iter()
                .filter(|op| **op == MockPowerOp::MonitorStarted)
                .count(),
            1
        );
    }

    #[test]
    fn teardown_runs_in_canonical_order_once() {
        let (mock, coord) = mock_coordinator();
        let sub = coord.subscribe();
        let acked = mock.trigger_will_sleep();
        let Some(PowerEvent::SystemWillSleep { ack }) = sub.try_recv() else {
            panic!("missing will-sleep");
        };

        let order = Mutex::new(Vec::new());
        let teardown = GenerationFencedTeardown::new(7);
        let report = teardown.execute_ordered(
            7,
            TeardownReason::SystemWillSleep,
            || {
                lock(&order).push(TeardownStep::ReleaseInput);
                Ok(())
            },
            || {
                lock(&order).push(TeardownStep::StopMediaAndClipboard);
                Ok(())
            },
            || {
                assert!(!acked.load(Ordering::Acquire), "ack must come last");
                lock(&order).push(TeardownStep::ReleaseDisplayAssertionAndRestoreMode);
                Ok(())
            },
            Some(ack),
        );
        assert!(report.executed && report.is_clean());
        assert_eq!(report.generation, 7);
        assert_eq!(report.steps, TeardownStep::ORDER.to_vec());
        assert_eq!(lock(&order).len(), 3);
        assert!(acked.load(Ordering::Acquire));
        assert_eq!(teardown.current_generation(), 8);
    }

    #[test]
    fn stale_generation_is_rejected_but_still_acks_sleep() {
        let (mock, coord) = mock_coordinator();
        let teardown = GenerationFencedTeardown::new(1);
        let first = teardown.execute_ordered(
            1,
            TeardownReason::Disconnect,
            || Ok(()),
            || Ok(()),
            || Ok(()),
            None,
        );
        assert!(first.executed);
        assert_eq!(first.steps.len(), 3);

        let sub = coord.subscribe();
        let acked = mock.trigger_will_sleep();
        let Some(PowerEvent::SystemWillSleep { ack }) = sub.try_recv() else {
            panic!("missing will-sleep");
        };
        let ran = AtomicBool::new(false);
        let stale = teardown.execute_ordered(
            1,
            TeardownReason::SystemWillSleep,
            || {
                ran.store(true, Ordering::Release);
                Ok(())
            },
            || {
                ran.store(true, Ordering::Release);
                Ok(())
            },
            || {
                ran.store(true, Ordering::Release);
                Ok(())
            },
            Some(ack),
        );
        assert!(!stale.executed);
        assert!(!ran.load(Ordering::Acquire));
        assert_eq!(stale.steps, vec![TeardownStep::AcknowledgeSleep]);
        assert!(
            acked.load(Ordering::Acquire),
            "stale teardown must still ack"
        );
        assert_eq!(teardown.current_generation(), 2);

        assert_eq!(teardown.advance_generation(), 3);
        let superseded = teardown.execute_ordered(
            2,
            TeardownReason::Revocation,
            || Ok(()),
            || Ok(()),
            || Ok(()),
            None,
        );
        assert!(!superseded.executed && superseded.steps.is_empty());
    }

    #[test]
    fn teardown_errors_never_skip_display_restore_or_ack() {
        let (mock, coord) = mock_coordinator();
        let sub = coord.subscribe();
        let acked = mock.trigger_will_sleep();
        let Some(PowerEvent::SystemWillSleep { ack }) = sub.try_recv() else {
            panic!("missing will-sleep");
        };
        let display_ran = AtomicBool::new(false);
        let teardown = GenerationFencedTeardown::new(0);
        let report = teardown.execute_ordered(
            0,
            TeardownReason::SystemWillSleep,
            || Err("input release failed".into()),
            || panic!("media stop panicked"),
            || {
                display_ran.store(true, Ordering::Release);
                Ok(())
            },
            Some(ack),
        );
        assert!(report.executed && !report.is_clean());
        assert_eq!(report.steps, TeardownStep::ORDER.to_vec());
        assert!(display_ran.load(Ordering::Acquire));
        assert!(acked.load(Ordering::Acquire));
        assert_eq!(report.errors.len(), 2);
        assert_eq!(report.errors[0].0, TeardownStep::ReleaseInput);
        assert_eq!(report.errors[1].0, TeardownStep::StopMediaAndClipboard);
        assert!(report.errors[1].1.contains("media stop panicked"));
    }

    #[test]
    fn concurrent_teardown_triggers_run_exactly_once() {
        let teardown = Arc::new(GenerationFencedTeardown::new(42));
        let runs = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::with_capacity(8);
        for _ in 0..8 {
            let teardown = Arc::clone(&teardown);
            let runs = Arc::clone(&runs);
            handles.push(std::thread::spawn(move || {
                teardown
                    .execute_ordered(
                        42,
                        TeardownReason::Shutdown,
                        || {
                            runs.fetch_add(1, Ordering::AcqRel);
                            Ok(())
                        },
                        || Ok(()),
                        || Ok(()),
                        None,
                    )
                    .executed
            }));
        }
        let mut executed = 0;
        for handle in handles {
            if handle.join().unwrap() {
                executed += 1;
            }
        }
        assert_eq!(executed, 1);
        assert_eq!(runs.load(Ordering::Acquire), 1);
    }

    #[test]
    fn detached_sink_acks_immediately() {
        let fired = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&fired);
        assert_eq!(
            PowerEventSink::detached()
                .system_will_sleep(move || flag.store(true, Ordering::Release)),
            0
        );
        assert!(fired.load(Ordering::Acquire));
    }

    #[test]
    fn system_latency_guard_is_shared_and_balanced() {
        let system = PowerCoordinator::system();
        let base = system.latency_critical_count();
        let g1 = LatencyCriticalGuard::acquire();
        let g2 = LatencyCriticalGuard::acquire();
        assert!(system.latency_critical_count() >= base + 2);
        drop(g1);
        drop(g2);
        assert!(Arc::ptr_eq(&system, &PowerCoordinator::system()));
    }
}
