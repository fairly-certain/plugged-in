//! Bounded native callback waits and bounded native teardown (`F-13`).
//!
//! Pure Rust with no platform FFI, so the same state machines back Apple `VideoToolbox`
//! (`apple/codec.rs`, `macos/codec.rs`) and Linux GStreamer (`linux/mod.rs`, `linux/encode.rs`)
//! and their unit tests run on every host.
//!
//! Two independent pieces:
//!
//! 1. [`CallbackRegistry`] + [`CallbackFence`]: generation-fenced native callback contexts. The
//!    refcons handed to a native framework are opaque integers (a session token and a per-frame
//!    ticket), never owning pointers. A callback resolves the token to an `Arc` context and claims
//!    its ticket. A timed-out, cancelled, or retired generation resolves to nothing, so a late
//!    callback discards its output without touching freed memory or a newer frame.
//! 2. [`TeardownRegistry`]: runs a native teardown closure on a helper thread with a deadline.
//!    A wedged closure is abandoned (never killed, never freed underneath) and recorded as a
//!    queryable fault with its age until it eventually returns.

use std::any::Any;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Maximum wait for one native per-frame completion callback.
pub const CALLBACK_WAIT_BUDGET: Duration = Duration::from_millis(500);

/// Maximum wait for one native teardown (session invalidate, `STATE_NULL`, reader join).
pub const TEARDOWN_BUDGET: Duration = Duration::from_millis(1_000);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Process-wide map from an opaque session token to its live callback context.
///
/// The token is passed to the native framework in place of a context pointer. Retiring the token
/// fences every later callback of that session: [`Self::resolve`] returns `None` and the callback
/// returns without dereferencing anything. Tokens are never reused.
pub struct CallbackRegistry<C> {
    live: Mutex<BTreeMap<usize, Arc<C>>>,
    next_token: AtomicUsize,
}

impl<C> CallbackRegistry<C> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            live: Mutex::new(BTreeMap::new()),
            next_token: AtomicUsize::new(1),
        }
    }

    /// Register `ctx` and return its non-zero session token.
    pub fn register(&self, ctx: Arc<C>) -> usize {
        let mut live = lock(&self.live);
        loop {
            let token = self.next_token.fetch_add(1, Ordering::Relaxed);
            if token != 0 && !live.contains_key(&token) {
                live.insert(token, ctx);
                return token;
            }
        }
    }

    /// Resolve a token delivered by a native callback. `None` means the session was retired.
    pub fn resolve(&self, token: usize) -> Option<Arc<C>> {
        lock(&self.live).get(&token).cloned()
    }

    /// Retire a session token. Later callbacks carrying it are ignored.
    pub fn retire(&self, token: usize) -> Option<Arc<C>> {
        lock(&self.live).remove(&token)
    }

    /// Number of live (not yet retired) session contexts.
    pub fn live_count(&self) -> usize {
        lock(&self.live).len()
    }
}

impl<C> Default for CallbackRegistry<C> {
    fn default() -> Self {
        Self::new()
    }
}

/// Why a bounded callback wait returned without an output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallbackWaitError {
    /// The native callback did not complete within the budget. The ticket is now fenced.
    TimedOut { waited: Duration },
    /// The ticket was cancelled, invalidated, or replaced by a newer submission.
    Superseded,
}

enum Slot<M, O> {
    Idle,
    Pending { ticket: usize, meta: M },
    Claimed { ticket: usize },
    Ready { ticket: usize, output: O },
}

impl<M, O> Slot<M, O> {
    fn ticket(&self) -> Option<usize> {
        match self {
            Self::Idle => None,
            Self::Pending { ticket, .. }
            | Self::Claimed { ticket }
            | Self::Ready { ticket, .. } => Some(*ticket),
        }
    }
}

struct FenceState<M, O> {
    slot: Slot<M, O>,
    next_ticket: usize,
}

/// Single in-flight submission slot with a generation ticket.
///
/// The submitter calls [`Self::begin`] with the frame metadata and passes the returned ticket to
/// the native framework as the per-frame refcon. The native callback calls [`Self::claim`] and
/// then [`Self::deliver`]. The submitter calls [`Self::wait`] with a deadline.
///
/// Only the current ticket is ever honoured. After a timeout, cancel, or newer `begin`, a late
/// callback gets `None` from `claim` (or `false` from `deliver`) and its output is dropped.
/// Steady-state operation performs no heap allocation.
pub struct CallbackFence<M, O> {
    state: Mutex<FenceState<M, O>>,
    ready: Condvar,
    late_callbacks: AtomicU64,
    timeouts: AtomicU64,
}

impl<M, O> CallbackFence<M, O> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: Mutex::new(FenceState {
                slot: Slot::Idle,
                next_ticket: 1,
            }),
            ready: Condvar::new(),
            late_callbacks: AtomicU64::new(0),
            timeouts: AtomicU64::new(0),
        }
    }

    /// Open a new generation carrying `meta` and return its non-zero ticket. Any earlier
    /// in-flight generation is fenced.
    pub fn begin(&self, meta: M) -> usize {
        let (ticket, previous) = {
            let mut st = lock(&self.state);
            let ticket = st.next_ticket;
            st.next_ticket = st.next_ticket.wrapping_add(1).max(1);
            let previous = std::mem::replace(&mut st.slot, Slot::Pending { ticket, meta });
            (ticket, previous)
        };
        self.ready.notify_all();
        drop(previous);
        ticket
    }

    /// Callback side: take the metadata of `ticket` if it is still the pending generation.
    /// `None` means the callback is late or stale and must discard its output.
    pub fn claim(&self, ticket: usize) -> Option<M> {
        let mut st = lock(&self.state);
        match std::mem::replace(&mut st.slot, Slot::Idle) {
            Slot::Pending { ticket: t, meta } if t == ticket => {
                st.slot = Slot::Claimed { ticket };
                return Some(meta);
            }
            other => st.slot = other,
        }
        drop(st);
        self.late_callbacks.fetch_add(1, Ordering::Relaxed);
        None
    }

    /// Callback side: publish the output of a claimed `ticket`. Returns `false` (and drops
    /// `output`) when the waiter already timed out, cancelled, or moved to a newer generation.
    pub fn deliver(&self, ticket: usize, output: O) -> bool {
        let mut st = lock(&self.state);
        if matches!(&st.slot, Slot::Claimed { ticket: t } if *t == ticket) {
            st.slot = Slot::Ready { ticket, output };
            drop(st);
            self.ready.notify_all();
            return true;
        }
        drop(st);
        self.late_callbacks.fetch_add(1, Ordering::Relaxed);
        drop(output);
        false
    }

    /// Submitter side: wait up to `timeout` for the output of `ticket`. On timeout the ticket is
    /// fenced so a late callback is discarded.
    pub fn wait(&self, ticket: usize, timeout: Duration) -> Result<O, CallbackWaitError> {
        let start = Instant::now();
        let mut st = lock(&self.state);
        loop {
            match std::mem::replace(&mut st.slot, Slot::Idle) {
                Slot::Ready { ticket: t, output } if t == ticket => return Ok(output),
                other if other.ticket() == Some(ticket) => st.slot = other,
                other => {
                    st.slot = other;
                    return Err(CallbackWaitError::Superseded);
                }
            }
            let waited = start.elapsed();
            if waited >= timeout {
                let abandoned = std::mem::replace(&mut st.slot, Slot::Idle);
                drop(st);
                drop(abandoned);
                self.timeouts.fetch_add(1, Ordering::Relaxed);
                return Err(CallbackWaitError::TimedOut { waited });
            }
            let (guard, _) = self
                .ready
                .wait_timeout(st, timeout - waited)
                .unwrap_or_else(PoisonError::into_inner);
            st = guard;
        }
    }

    /// Fence `ticket` without waiting (for example after a synchronous submit error). Returns
    /// `true` if it was the current generation.
    pub fn cancel(&self, ticket: usize) -> bool {
        let previous = {
            let mut st = lock(&self.state);
            if st.slot.ticket() != Some(ticket) {
                return false;
            }
            std::mem::replace(&mut st.slot, Slot::Idle)
        };
        self.ready.notify_all();
        drop(previous);
        true
    }

    /// Fence whatever generation is in flight (session teardown).
    pub fn invalidate(&self) {
        let previous = std::mem::replace(&mut lock(&self.state).slot, Slot::Idle);
        self.ready.notify_all();
        drop(previous);
    }

    /// Callbacks that arrived for a fenced generation and were discarded.
    pub fn late_callbacks(&self) -> u64 {
        self.late_callbacks.load(Ordering::Relaxed)
    }

    /// Waits that hit their deadline.
    pub fn timeouts(&self) -> u64 {
        self.timeouts.load(Ordering::Relaxed)
    }
}

impl<M, O> Default for CallbackFence<M, O> {
    fn default() -> Self {
        Self::new()
    }
}

/// Result of a bounded native teardown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TeardownOutcome {
    /// The teardown closure returned within its budget.
    Completed,
    /// The teardown closure was still running at the deadline, or the helper thread could not be
    /// spawned. In either case the caller returned within bound, resources stay retained safely
    /// off the caller thread, and the fault is listed by [`TeardownRegistry::abandoned`].
    Abandoned,
}

/// Fault record of a native teardown worker that exceeded its deadline or could not be spawned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AbandonedWorker {
    /// Unique id of this fault record within the process.
    pub id: u64,
    /// Static worker name given to [`TeardownRegistry::run_bounded`].
    pub name: &'static str,
    /// `now_monotonic_us()` when the teardown started.
    pub started_at_us: u64,
    /// How long the worker has been abandoned, measured when the record was read.
    pub age: Duration,
    /// Why the teardown was abandoned (deadline exceeded or helper thread spawn failure).
    pub reason: String,
}

struct AbandonedEntry {
    name: &'static str,
    started: Instant,
    started_at_us: u64,
    reason: String,
    /// Retains the unexecuted teardown closure (and any native handles it owns) when spawning a
    /// helper thread fails, so nothing is executed or dropped inline on the caller thread.
    _retained: Option<Box<dyn Any + Send>>,
}

struct JobState {
    done: bool,
    abandoned_id: Option<u64>,
}

struct Job {
    state: Mutex<JobState>,
    done: Condvar,
}

/// Marks its job finished (and clears its fault record) when dropped, including on unwind.
struct JobFinish {
    job: Arc<Job>,
    registry: &'static TeardownRegistry,
}

impl Drop for JobFinish {
    fn drop(&mut self) {
        let mut st = lock(&self.job.state);
        st.done = true;
        if let Some(id) = st.abandoned_id.take() {
            lock(&self.registry.abandoned).remove(&id);
        }
        drop(st);
        self.job.done.notify_all();
    }
}

/// Runs native teardown closures with a deadline and tracks the ones that wedge.
pub struct TeardownRegistry {
    abandoned: Mutex<BTreeMap<u64, AbandonedEntry>>,
    next_id: AtomicU64,
    abandoned_total: AtomicU64,
}

impl TeardownRegistry {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            abandoned: Mutex::new(BTreeMap::new()),
            next_id: AtomicU64::new(1),
            abandoned_total: AtomicU64::new(0),
        }
    }

    /// Run `teardown` on a helper thread and wait at most `budget` for it.
    ///
    /// A wedged native call cannot be cancelled. When the deadline passes the helper thread is
    /// detached with everything `teardown` owns, so nothing it still uses is freed, and a fault
    /// record is kept until it returns. If no helper thread can be spawned, `teardown` is NEVER
    /// executed or dropped inline on the caller thread; instead, the closure and its owned
    /// resources are retained in the fault registry, an abandoned worker record with the spawn
    /// failure reason is recorded, and [`TeardownOutcome::Abandoned`] is returned immediately.
    pub fn run_bounded<F>(
        &'static self,
        name: &'static str,
        budget: Duration,
        teardown: F,
    ) -> TeardownOutcome
    where
        F: FnOnce() + Send + 'static,
    {
        self.run_bounded_with_spawner(name, budget, teardown, |work| {
            std::thread::Builder::new()
                .name("pi-teardown".into())
                .spawn(work)
                .map(|_| ())
        })
    }

    fn run_bounded_with_spawner<F, S>(
        &'static self,
        name: &'static str,
        budget: Duration,
        teardown: F,
        spawn: S,
    ) -> TeardownOutcome
    where
        F: FnOnce() + Send + 'static,
        S: FnOnce(Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()>,
    {
        let started = Instant::now();
        let started_at_us = crate::now_monotonic_us();
        let job = Arc::new(Job {
            state: Mutex::new(JobState {
                done: false,
                abandoned_id: None,
            }),
            done: Condvar::new(),
        });
        let work = Arc::new(Mutex::new(Some(teardown)));

        let worker_job = Arc::clone(&job);
        let worker_work = Arc::clone(&work);
        let registry: &'static Self = self;
        let spawned = spawn(Box::new(move || {
            let _finish = JobFinish {
                job: worker_job,
                registry,
            };
            let teardown = lock(&worker_work).take();
            if let Some(teardown) = teardown {
                teardown();
            }
        }));
        if let Err(err) = spawned {
            // Never execute or drop `teardown` inline when helper spawn fails: retain the closure
            // and all owned native handles inside the fault registry and return immediately.
            let retained = lock(&work).take();
            let reason = format!("helper thread spawn failed: {err}");
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let active = {
                let mut abandoned = lock(&self.abandoned);
                abandoned.insert(
                    id,
                    AbandonedEntry {
                        name,
                        started,
                        started_at_us,
                        reason,
                        _retained: retained.map(|f| Box::new(f) as Box<dyn Any + Send>),
                    },
                );
                self.abandoned_total.fetch_add(1, Ordering::Relaxed);
                abandoned.len()
            };
            eprintln!(
                "  [fault] native teardown worker '{name}' failed to spawn ({err}) and was \
                 abandoned without inline execution (age={} ms, active_abandoned={active})",
                started.elapsed().as_millis()
            );
            return TeardownOutcome::Abandoned;
        }

        let st = lock(&job.state);
        let (mut st, _) = job
            .done
            .wait_timeout_while(st, budget, |s| !s.done)
            .unwrap_or_else(PoisonError::into_inner);
        if st.done {
            return TeardownOutcome::Completed;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let reason = format!("exceeded {} ms teardown budget", budget.as_millis());
        let active = {
            let mut abandoned = lock(&self.abandoned);
            abandoned.insert(
                id,
                AbandonedEntry {
                    name,
                    started,
                    started_at_us,
                    reason,
                    _retained: None,
                },
            );
            self.abandoned_total.fetch_add(1, Ordering::Relaxed);
            abandoned.len()
        };
        st.abandoned_id = Some(id);
        drop(st);
        eprintln!(
            "  [fault] native teardown worker '{name}' exceeded {} ms and was abandoned \
             (age={} ms, active_abandoned={active})",
            budget.as_millis(),
            started.elapsed().as_millis()
        );
        TeardownOutcome::Abandoned
    }

    /// Workers that were abandoned and are still running (or retained after spawn failure), oldest
    /// first.
    pub fn abandoned(&self) -> Vec<AbandonedWorker> {
        lock(&self.abandoned)
            .iter()
            .map(|(id, entry)| AbandonedWorker {
                id: *id,
                name: entry.name,
                started_at_us: entry.started_at_us,
                age: entry.started.elapsed(),
                reason: entry.reason.clone(),
            })
            .collect()
    }

    /// Number of abandoned workers that are still running.
    pub fn abandoned_count(&self) -> usize {
        lock(&self.abandoned).len()
    }

    /// Cumulative number of workers ever abandoned, including ones that later returned.
    pub fn abandoned_total(&self) -> u64 {
        self.abandoned_total.load(Ordering::Relaxed)
    }
}

impl Default for TeardownRegistry {
    fn default() -> Self {
        Self::new()
    }
}

static NATIVE_TEARDOWN: TeardownRegistry = TeardownRegistry::new();

/// The process-wide registry behind [`run_bounded_teardown`] and [`abandoned_native_workers`].
pub fn native_teardown_registry() -> &'static TeardownRegistry {
    &NATIVE_TEARDOWN
}

/// Run a native media teardown closure against the process-wide registry.
pub fn run_bounded_teardown<F>(name: &'static str, budget: Duration, teardown: F) -> TeardownOutcome
where
    F: FnOnce() + Send + 'static,
{
    NATIVE_TEARDOWN.run_bounded(name, budget, teardown)
}

/// Native media teardown workers that were abandoned and are still wedged, oldest first.
pub fn abandoned_native_workers() -> Vec<AbandonedWorker> {
    NATIVE_TEARDOWN.abandoned()
}

/// Number of native media teardown workers currently wedged past their deadline.
pub fn abandoned_native_worker_count() -> usize {
    NATIVE_TEARDOWN.abandoned_count()
}

/// Cumulative number of native media teardown workers ever abandoned in this process.
pub fn abandoned_native_worker_total() -> u64 {
    NATIVE_TEARDOWN.abandoned_total()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::sync::mpsc;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Tag {
        frame_id: u32,
        capture_seq: u64,
        capture_ts_us: u64,
    }

    /// Stand-in for a native session context. Counts drops to prove balanced ownership.
    struct FakeContext {
        fence: CallbackFence<Tag, Tag>,
        drops: Arc<AtomicU64>,
    }

    impl Drop for FakeContext {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn fake_context() -> (Arc<FakeContext>, Arc<AtomicU64>) {
        let drops = Arc::new(AtomicU64::new(0));
        let ctx = Arc::new(FakeContext {
            fence: CallbackFence::new(),
            drops: Arc::clone(&drops),
        });
        (ctx, drops)
    }

    /// The shape of a native completion callback: integer refcons in, output delivered or
    /// discarded. Returns whether the output was accepted.
    fn native_callback(
        registry: &CallbackRegistry<FakeContext>,
        session_token: usize,
        frame_ticket: usize,
    ) -> bool {
        let Some(ctx) = registry.resolve(session_token) else {
            return false;
        };
        let Some(tag) = ctx.fence.claim(frame_ticket) else {
            return false;
        };
        ctx.fence.deliver(frame_ticket, tag)
    }

    #[test]
    fn normal_callback_returns_exact_frame_metadata() {
        static REGISTRY: CallbackRegistry<FakeContext> = CallbackRegistry::new();
        let (ctx, _drops) = fake_context();
        let token = REGISTRY.register(Arc::clone(&ctx));

        for frame_id in 1..=5u32 {
            let tag = Tag {
                frame_id,
                capture_seq: u64::from(frame_id) * 10,
                capture_ts_us: u64::from(frame_id) * 1_000,
            };
            let ticket = ctx.fence.begin(tag);
            let native = std::thread::spawn(move || native_callback(&REGISTRY, token, ticket));
            let out = ctx
                .fence
                .wait(ticket, Duration::from_secs(5))
                .expect("callback delivered");
            assert_eq!(out, tag);
            assert!(native.join().unwrap());
        }
        assert_eq!(ctx.fence.late_callbacks(), 0);
        assert_eq!(ctx.fence.timeouts(), 0);
        REGISTRY.retire(token);
    }

    #[test]
    fn withheld_callback_times_out_then_late_callback_is_discarded() {
        static REGISTRY: CallbackRegistry<FakeContext> = CallbackRegistry::new();
        let (ctx, drops) = fake_context();
        let token = REGISTRY.register(Arc::clone(&ctx));
        let budget = Duration::from_millis(40);

        let stale = Tag {
            frame_id: 7,
            capture_seq: 70,
            capture_ts_us: 7_000,
        };
        let stale_ticket = ctx.fence.begin(stale);
        let t0 = Instant::now();
        let err = ctx.fence.wait(stale_ticket, budget).unwrap_err();
        let elapsed = t0.elapsed();
        assert!(matches!(err, CallbackWaitError::TimedOut { waited } if waited >= budget));
        assert!(elapsed >= budget, "returned before its budget: {elapsed:?}");
        assert!(
            elapsed < Duration::from_secs(2),
            "wait overran: {elapsed:?}"
        );
        assert_eq!(ctx.fence.timeouts(), 1);

        // A newer frame is submitted, then the withheld callback of the old frame finally fires.
        let fresh = Tag {
            frame_id: 8,
            capture_seq: 80,
            capture_ts_us: 8_000,
        };
        let fresh_ticket = ctx.fence.begin(fresh);
        assert_ne!(fresh_ticket, stale_ticket);
        assert!(!native_callback(&REGISTRY, token, stale_ticket));
        assert_eq!(ctx.fence.late_callbacks(), 1);

        // The newer frame is not confused by the late completion.
        assert!(native_callback(&REGISTRY, token, fresh_ticket));
        assert_eq!(
            ctx.fence.wait(fresh_ticket, Duration::from_secs(5)),
            Ok(fresh)
        );

        // Registry + this test hold the only two references; nothing leaked or double-dropped.
        assert_eq!(Arc::strong_count(&ctx), 2);
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        REGISTRY.retire(token);
    }

    #[test]
    fn callback_after_session_retire_is_ignored_and_context_drops_exactly_once() {
        static REGISTRY: CallbackRegistry<FakeContext> = CallbackRegistry::new();
        let (ctx, drops) = fake_context();
        let token = REGISTRY.register(Arc::clone(&ctx));
        let ticket = ctx.fence.begin(Tag {
            frame_id: 1,
            capture_seq: 1,
            capture_ts_us: 1,
        });

        // Session teardown: fence the session, then release the owner's reference.
        ctx.fence.invalidate();
        let retired = REGISTRY.retire(token).expect("registered");
        assert_eq!(REGISTRY.live_count(), 0);
        drop(retired);
        assert_eq!(Arc::strong_count(&ctx), 1);
        drop(ctx);
        assert_eq!(drops.load(Ordering::SeqCst), 1);

        // The framework delivers the in-flight callback after invalidation, repeatedly.
        for _ in 0..3 {
            assert!(!native_callback(&REGISTRY, token, ticket));
        }
        assert_eq!(drops.load(Ordering::SeqCst), 1);

        // A new session gets a new token; the stale token never resolves to it.
        let (next, _next_drops) = fake_context();
        let next_token = REGISTRY.register(Arc::clone(&next));
        assert_ne!(next_token, token);
        assert!(REGISTRY.resolve(token).is_none());
        REGISTRY.retire(next_token);
    }

    #[test]
    fn output_of_claimed_ticket_is_dropped_when_waiter_already_timed_out() {
        let fence: CallbackFence<Tag, Arc<AtomicBool>> = CallbackFence::new();
        let tag = Tag {
            frame_id: 3,
            capture_seq: 3,
            capture_ts_us: 3,
        };
        let ticket = fence.begin(tag);
        // The callback starts (claims) but is slow to finish.
        assert_eq!(fence.claim(ticket), Some(tag));
        assert!(matches!(
            fence.wait(ticket, Duration::from_millis(10)),
            Err(CallbackWaitError::TimedOut { .. })
        ));
        assert_eq!(fence.timeouts(), 1);
        let output = Arc::new(AtomicBool::new(true));
        assert!(!fence.deliver(ticket, Arc::clone(&output)));
        assert_eq!(Arc::strong_count(&output), 1, "late output must be dropped");
        assert_eq!(fence.late_callbacks(), 1);

        // Cancel after a synchronous submit error fences the ticket the same way.
        let cancelled = fence.begin(tag);
        assert!(fence.cancel(cancelled));
        assert!(!fence.cancel(cancelled));
        assert_eq!(fence.claim(cancelled), None);
        assert_eq!(
            fence.wait(cancelled, Duration::from_millis(1)).map(|_| ()),
            Err(CallbackWaitError::Superseded)
        );
    }

    #[test]
    fn healthy_teardown_completes_with_zero_abandoned_workers() {
        static REGISTRY: TeardownRegistry = TeardownRegistry::new();
        let ran = Arc::new(AtomicBool::new(false));
        let ran_worker = Arc::clone(&ran);
        let outcome = REGISTRY.run_bounded("test-healthy", Duration::from_secs(5), move || {
            ran_worker.store(true, Ordering::SeqCst);
        });
        assert_eq!(outcome, TeardownOutcome::Completed);
        assert!(ran.load(Ordering::SeqCst));
        assert_eq!(REGISTRY.abandoned_count(), 0);
        assert_eq!(REGISTRY.abandoned_total(), 0);
        assert!(REGISTRY.abandoned().is_empty());
    }

    #[test]
    fn wedged_teardown_returns_within_bound_and_records_abandoned_worker_with_age() {
        static REGISTRY: TeardownRegistry = TeardownRegistry::new();
        let budget = Duration::from_millis(50);
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let (exited_tx, exited_rx) = mpsc::channel::<()>();

        let t0 = Instant::now();
        let outcome = REGISTRY.run_bounded("test-wedged", budget, move || {
            // Stands in for a native call that does not return.
            let _ = release_rx.recv();
            let _ = exited_tx.send(());
        });
        let elapsed = t0.elapsed();
        assert_eq!(outcome, TeardownOutcome::Abandoned);
        assert!(elapsed >= budget, "returned before its budget: {elapsed:?}");
        assert!(
            elapsed < Duration::from_secs(2),
            "bounded teardown overran: {elapsed:?}"
        );

        let faults = REGISTRY.abandoned();
        assert_eq!(faults.len(), 1);
        assert_eq!(faults[0].name, "test-wedged");
        assert!(faults[0].age > Duration::ZERO);
        assert!(faults[0].age >= budget);
        assert_eq!(REGISTRY.abandoned_count(), 1);
        assert_eq!(REGISTRY.abandoned_total(), 1);

        // When the native call finally returns, the active fault clears and the total stays.
        release_tx.send(()).unwrap();
        exited_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while REGISTRY.abandoned_count() != 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(REGISTRY.abandoned_count(), 0);
        assert_eq!(REGISTRY.abandoned_total(), 1);
    }

    #[test]
    fn failed_helper_spawn_abandons_immediately_without_running_or_dropping_inline() {
        static REGISTRY: TeardownRegistry = TeardownRegistry::new();

        struct DropProbe {
            dropped: Arc<AtomicBool>,
        }

        impl Drop for DropProbe {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::SeqCst);
            }
        }

        let ran = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicBool::new(false));
        let (_gate_tx, gate_rx) = mpsc::channel::<()>();
        let ran_worker = Arc::clone(&ran);
        let probe = DropProbe {
            dropped: Arc::clone(&dropped),
        };

        let t0 = Instant::now();
        let outcome = REGISTRY.run_bounded_with_spawner(
            "test-spawn-fail",
            Duration::from_secs(30),
            move || {
                ran_worker.store(true, Ordering::SeqCst);
                let _ = gate_rx.recv();
                drop(probe);
            },
            |_| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "thread limit reached",
                ))
            },
        );
        let elapsed = t0.elapsed();

        assert_eq!(outcome, TeardownOutcome::Abandoned);
        assert!(
            elapsed < Duration::from_secs(1),
            "spawn failure must return immediately, took {elapsed:?}"
        );
        assert!(
            !ran.load(Ordering::SeqCst),
            "blocking teardown closure must never run inline on spawn failure"
        );
        assert!(
            !dropped.load(Ordering::SeqCst),
            "captured native resource must not be dropped inline on spawn failure"
        );

        std::thread::sleep(Duration::from_millis(2));
        let faults = REGISTRY.abandoned();
        assert_eq!(faults.len(), 1);
        assert_eq!(faults[0].name, "test-spawn-fail");
        assert!(faults[0].age > Duration::ZERO);
        assert!(
            faults[0].reason.contains("spawn failed")
                && faults[0].reason.contains("thread limit reached"),
            "unexpected reason: {}",
            faults[0].reason
        );
        assert_eq!(REGISTRY.abandoned_count(), 1);
        assert_eq!(REGISTRY.abandoned_total(), 1);
    }
}
