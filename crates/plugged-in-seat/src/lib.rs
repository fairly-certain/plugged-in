//! Single-owner graphical seat controller and peer-UID-verified Unix socket server
//! (`#![forbid(unsafe_code)]`).
//!
//! Owns the [`SeatLease`], pending ephemeral sender offers (30 s TTL), mutually pinned
//! ephemeral QUIC listeners/senders, local LAN + Tailscale candidate gathering, and
//! graceful `Yield` handoff.
//!
//! Screen sharing speaks Seat Wire Protocol v2 (ADR-004): every session runs two separate
//! mutually-pinned QUIC legs (`VO` control/input + `VI` media) in BOTH dial directions
//! (`ViewerDialsHost` and `HostDialsViewer`), each proven with the single-use
//! `session_binding_token`. Screen offers/answers fail closed on `protocol_version != 2`, while
//! KVM (`SeatOffer` / `SeatAnswer`) accepts `1..=2` for rolling upgrades.

#![forbid(unsafe_code)]

#[cfg(target_os = "macos")]
mod mac_sound;
#[cfg(target_os = "linux")]
mod sound;

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use plugged_in_core::{
    Engine, EngineCommand, EngineHost, EngineSnapshot, FocusOwner, ReceiverConfig, SenderConfig,
    opposite_edge,
};
use plugged_in_platform::{
    BufferProfile, InputInjector, ModifierPolicy, NetworkCoordinator, PhysicalWakePolicy,
    PlatformError, PowerCoordinator, PowerEvent, SeatAuthPolicy, SeatLease, SleepAck, TrafficClass,
    native_display_topology, probe_permissions, request_and_open_settings,
    resolve_auth_policy_for_allowlist, reveal_current_app_in_finder, verify_unix_peer_with_policy,
};
use plugged_in_protocol::seat::ScreenReplaceAnswer;
use plugged_in_protocol::{
    ActiveScreenSession, ActiveSeatSession, CandidateAddr, CandidateKind, Edge, FormFactor,
    PermissionKind, PermissionStatus, PinScheme, ReceiverKeyState, SEAT_KVM_MIN_PROTOCOL_VERSION,
    SEAT_PROTOCOL_VERSION, ScreenDialDirection, ScreenPermission, ScreenShareAnswer,
    ScreenShareOffer, SeatAnswer, SeatDescriptor, SeatOffer, SeatReadiness, SeatRequest,
    SeatResponse, SeatRole, ViewerSessionGrant, is_valid_session_binding_token,
};
use plugged_in_protocol::{
    CarrierTier, IrohSessionEndpoints, NegotiatedChroma, RelayDescriptor, RelayFallbackPolicy,
    SourceMode, SourceResolution, VideoChromaCapabilities, negotiate_video_chroma,
    resolve_source_mode,
};
use plugged_in_session::iroh_wan::{
    IrohDualRig, IrohDualRigConfig, IrohEndpointId, IrohRelayAuthToken, IrohRelayConfig,
    MediaRelayPolicy,
};
use plugged_in_session::{
    BindLegRole, HostSourceMode, PinnedHostConfig, PinnedHostStats, PinnedViewerTransport,
    PrestartedMonitorCapture, ReceiverVideoCapability, SingleUseBindSlot, VtDataRateLimitsMode,
    accept_pinned_leg, dial_pinned_leg_with_scope_ids, generate_session_binding_token,
};
use plugged_in_session::{
    LegPair, RelayClampGovernor, SessionFlightRecorder, StressController, WaterfallSnapshot,
    accept_three_tier,
};
use plugged_in_session::{
    RecoveryError, ReplacementFuture, ReplacementLegPair, ReplacementPairProvider,
    ReplacementPairRequest, SessionRecoveryConfig,
};
use plugged_in_transport::{
    NodeId, PathKind, PeerSession, QuicPeer, SessionRole, SocketAddressFamily, TransportSession,
    gather_candidates_for_peer, gather_local_candidates, is_link_local_socket_addr,
    normalize_wire_candidate_addr, preferred_wildcard_bind_ip,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::{Mutex as AsyncMutex, Semaphore, mpsc, watch};

const OFFER_TTL_SECS: u64 = 30;
const OFFER_CLOCK_SKEW_SECS: u64 = 300;
const MAX_BOUNDED_OFFER_TTL_SECS: u64 = 60;
/// Upper bound on a received offer's local lifetime, measured on the monotonic clock from its
/// first receipt (the top of the `ttl_secs.clamp(5, 60)` accept window).
const MAX_BOUNDED_OFFER_TTL: Duration = Duration::from_secs(MAX_BOUNDED_OFFER_TTL_SECS);
/// Shortest time the ledger remembers a received offer after its first receipt: the longest
/// local lifetime plus the wall-clock skew tolerance (360 s).
const OFFER_REPLAY_RETENTION: Duration =
    Duration::from_secs(MAX_BOUNDED_OFFER_TTL_SECS + OFFER_CLOCK_SKEW_SECS);
/// Longest time one received offer may hold a ledger slot. Also the retention of an offer
/// without a wall-clock expiry.
const MAX_OFFER_RETENTION: Duration = Duration::from_secs(3_600);
/// Received offers tracked at once. A full ledger refuses new offers; it never evicts an
/// entry that is still inside its retention window.
const MAX_TRACKED_INCOMING_OFFERS: usize = 1024;
/// Retired screen session ids remembered; the oldest is forgotten first.
const MAX_RETIRED_SCREEN_SESSIONS: usize = 4096;
const PROBE_CACHE_TTL: Duration = Duration::from_secs(2);
const MAX_REQUEST_BYTES: usize = 256 * 1024;
const MAX_SEAT_LOGS: usize = 40;
const MAX_CONCURRENT_UNIX_CLIENTS: usize = 16;
/// Per-role cap on validated dial candidates (ADR-004 §5 `MAX_VALIDATED_CANDIDATES`).
const MAX_CANDIDATES: usize = 8;
const CLIENT_READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Bound on dialing/accepting + binding both legs (ADR-004 §2, matches
/// `plugged_in_session::PINNED_VIEWER_DIAL_DEADLINE`).
const COMMIT_DIAL_DEADLINE: Duration = Duration::from_secs(10);

/// Factory producing a fresh host-side [`InputInjector`] for each `Interactive` screen session
/// (e.g. a recording injector in tests, or an embedder-provided injector).
pub type InjectorFactory = Arc<dyn Fn() -> Box<dyn InputInjector> + Send + Sync>;

/// Hook that conditionally restores a session-applied display mode (production wires
/// `native_display_mode_manager().restore_if_unchanged()`; tests inject a recording hook).
///
/// Runs on a blocking thread after a pinned host streamer exits and on every
/// [`SeatService::shutdown_active`]. It must be idempotent (a second call finds no record).
pub type DisplayRestoreHook = Arc<dyn Fn() + Send + Sync>;

/// F-13 Seat stop budget (`<= 3 s` in total; display restore `<= 2 s`): wait this long for a
/// screen task to stop after revocation before aborting it.
const SCREEN_TASK_STOP_BUDGET: Duration = Duration::from_millis(1_200);
/// Grace after `abort()`. A task stuck inside a synchronous native call never sees the
/// abort, so it is detached and reported after this.
const SCREEN_TASK_ABORT_GRACE: Duration = Duration::from_millis(100);
/// Bound on waiting for the display restore hook (runs concurrently with fallback input release).
/// The hook keeps running on its blocking thread past this, but Seat returns and reports it.
const DISPLAY_RESTORE_BUDGET: Duration = Duration::from_millis(500);
/// Bound on waiting for Seat's fallback `InputInjector::release_all()` (runs concurrently with
/// display restore).
const INPUT_FALLBACK_BUDGET: Duration = Duration::from_millis(500);
/// Seat-wide `shutdown_active()` absolute deadline across KVM + screen + display restore (`<= 3 s`).
const SEAT_SHUTDOWN_DEADLINE: Duration = Duration::from_millis(2_750);
/// Screen/Seat teardown faults kept for `Status` (`recent_logs`).
const MAX_SCREEN_FAULTS: usize = 16;
/// Cooldown between repeated identical `seat.sock` peer-rejection log lines.
const PEER_REJECTION_LOG_COOLDOWN: Duration = Duration::from_secs(60);
/// Upper bound on distinct rejection reasons tracked by [`PeerRejectionLimiter`].
const MAX_PEER_REJECTION_KEYS: usize = 32;
/// Rate-limited peer-rejection alerts kept for `Status` (`recent_logs`).
const MAX_PEER_REJECTION_LOGS: usize = 16;

fn panic_payload_to_string(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&'static str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_owned()
    }
}

/// Kind of blocking OS resource operation tracked by [`SeatResourceFence`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AbandonedOpKind {
    Input,
    Display,
}

/// Seat-wide fence tracking the active host display session generation and any actively wedged
/// (abandoned) OS input or display-restore operations (F-13 Blocker 3).
#[derive(Default)]
struct SeatResourceFence {
    /// Monotonically increasing generation of the newest admitted host screen session.
    active_display_gen: AtomicU64,
    /// Generations of the host sessions that still use the display. Whoever leaves last restores
    /// its mode, so one viewer leaving never changes the screen under another.
    display_users: Mutex<HashSet<u64>>,
    /// Wedged/abandoned OS input injector calls still in flight inside the OS/injector.
    abandoned_input_ops: AtomicUsize,
    /// Wedged/abandoned OS display-restore calls still in flight inside the OS/hook.
    abandoned_display_ops: AtomicUsize,
    /// Active host protective cleanups in flight (prevents a successor from racing predecessor
    /// display restore or fallback input release before protective cleanup closes).
    active_cleanups: AtomicUsize,
}

impl SeatResourceFence {
    fn activate_host_session(&self) -> u64 {
        let generation = self.active_display_gen.fetch_add(1, Ordering::AcqRel) + 1;
        self.display_users().insert(generation);
        generation
    }

    fn display_users(&self) -> std::sync::MutexGuard<'_, HashSet<u64>> {
        self.display_users
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn leave_display(&self, session_gen: u64) {
        self.display_users().remove(&session_gen);
    }

    fn display_in_use(&self) -> bool {
        !self.display_users().is_empty()
    }

    fn current_display_gen(&self) -> u64 {
        self.active_display_gen.load(Ordering::Acquire)
    }

    fn inc_cleanup(&self) {
        self.active_cleanups.fetch_add(1, Ordering::AcqRel);
    }

    fn dec_cleanup(&self) {
        self.active_cleanups.fetch_sub(1, Ordering::AcqRel);
    }

    fn active_cleanups(&self) -> usize {
        self.active_cleanups.load(Ordering::Acquire)
    }

    fn inc(&self, kind: AbandonedOpKind) {
        match kind {
            AbandonedOpKind::Input => {
                self.abandoned_input_ops.fetch_add(1, Ordering::AcqRel);
            }
            AbandonedOpKind::Display => {
                self.abandoned_display_ops.fetch_add(1, Ordering::AcqRel);
            }
        }
    }

    fn dec(&self, kind: AbandonedOpKind) {
        match kind {
            AbandonedOpKind::Input => {
                self.abandoned_input_ops.fetch_sub(1, Ordering::AcqRel);
            }
            AbandonedOpKind::Display => {
                self.abandoned_display_ops.fetch_sub(1, Ordering::AcqRel);
            }
        }
    }

    fn abandoned_input_ops(&self) -> usize {
        self.abandoned_input_ops.load(Ordering::Acquire)
    }

    fn abandoned_display_ops(&self) -> usize {
        self.abandoned_display_ops.load(Ordering::Acquire)
    }
}

/// Race-free token for one in-flight blocking OS operation:
/// - `0`: ACTIVE
/// - `1`: ABANDONED (already incremented the matching [`SeatResourceFence`] counter)
/// - `2`: FINISHED (guard dropped; decrements counter iff transitioned from `1`)
struct AbandonedOpToken {
    fence: Arc<SeatResourceFence>,
    kind: AbandonedOpKind,
    state: AtomicU8,
}

impl AbandonedOpToken {
    fn new(fence: Arc<SeatResourceFence>, kind: AbandonedOpKind) -> Arc<Self> {
        Arc::new(Self {
            fence,
            kind,
            state: AtomicU8::new(0),
        })
    }

    fn mark_abandoned(&self) {
        if self
            .state
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            self.fence.inc(self.kind);
        }
    }
}

/// RAII guard paired with [`AbandonedOpToken`]: clears the active-op slot and decrements the
/// Seat abandoned-op counter if teardown abandoned this call while it was still blocked.
struct OpGuard {
    token: Arc<AbandonedOpToken>,
    slot: Option<Arc<Mutex<Option<Arc<AbandonedOpToken>>>>>,
}

impl OpGuard {
    fn new(
        token: Arc<AbandonedOpToken>,
        slot: Option<Arc<Mutex<Option<Arc<AbandonedOpToken>>>>>,
    ) -> Self {
        if let Some(ref s) = slot {
            *s.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::clone(&token));
        }
        Self { token, slot }
    }
}

impl Drop for OpGuard {
    fn drop(&mut self) {
        if let Some(ref s) = self.slot {
            let mut guard = s.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard
                .as_ref()
                .is_some_and(|cur| Arc::ptr_eq(cur, &self.token))
            {
                *guard = None;
            }
        }
        if self.token.state.swap(2, Ordering::AcqRel) == 1 {
            self.token.fence.dec(self.token.kind);
        }
    }
}

/// RAII guard reserving conflicting host resources while protective cleanup is in progress.
struct CleanupFenceGuard {
    fence: Arc<SeatResourceFence>,
}

impl CleanupFenceGuard {
    fn acquire(fence: Arc<SeatResourceFence>) -> Self {
        fence.inc_cleanup();
        Self { fence }
    }
}

impl Drop for CleanupFenceGuard {
    fn drop(&mut self) {
        self.fence.dec_cleanup();
    }
}

/// Shared bounded teardown fault sink (short-held sync mutex, never held across `.await`) so
/// cancellation-independent cleanup supervisors and natural exits persist faults immediately.
#[derive(Default)]
struct SeatFaultSink {
    faults: Mutex<VecDeque<AbandonedScreenWorker>>,
}

impl SeatFaultSink {
    fn push(&self, fault: AbandonedScreenWorker) {
        let mut guard = self
            .faults
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= MAX_SCREEN_FAULTS {
            guard.pop_front();
        }
        guard.push_back(fault);
    }

    fn push_all(&self, faults: &[AbandonedScreenWorker]) {
        if faults.is_empty() {
            return;
        }
        let mut guard = self
            .faults
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for fault in faults {
            if guard.len() >= MAX_SCREEN_FAULTS {
                guard.pop_front();
            }
            guard.push_back(fault.clone());
        }
    }

    fn snapshot(&self) -> Vec<AbandonedScreenWorker> {
        self.faults
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .cloned()
            .collect()
    }
}

/// Shared bounded sink of rate-limited unauthorized `seat.sock` peer rejection alerts surfaced
/// in `Status` (`recent_logs`) so desktop clients and operators see recurring auth failures.
#[derive(Default)]
struct PeerRejectionSink {
    entries: Mutex<VecDeque<String>>,
}

impl PeerRejectionSink {
    fn push(&self, line: String) {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= MAX_PEER_REJECTION_LOGS {
            guard.pop_front();
        }
        guard.push_back(line);
    }

    fn snapshot(&self) -> Vec<String> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .cloned()
            .collect()
    }
}

/// Emitted event from [`PeerRejectionLimiter`].
#[derive(Debug, Clone, PartialEq, Eq)]
enum PeerRejectionLog {
    First {
        reason: String,
    },
    Summary {
        reason: String,
        suppressed: u64,
        window_secs: u64,
    },
}

impl PeerRejectionLog {
    fn format_line(&self) -> String {
        match self {
            Self::First { reason } => {
                if Self::is_codesign_mismatch(reason) {
                    format!(
                        "[plugged-in-seat] rejected unauthorized Unix peer: {reason} \
                         (hint: reinstall swd and Plugged-In Agent.app with the same Team ID, \
                         or run scripts/check-macos-codesign-contract.py --verify-installed)"
                    )
                } else {
                    format!("[plugged-in-seat] rejected unauthorized Unix peer: {reason}")
                }
            }
            Self::Summary {
                reason,
                suppressed,
                window_secs,
            } => format!(
                "[plugged-in-seat] rejected unauthorized Unix peer \
                 ({suppressed} identical rejections suppressed in last {window_secs}s): {reason}"
            ),
        }
    }

    fn is_codesign_mismatch(reason: &str) -> bool {
        reason.contains("code-signature") || reason.contains("Team ID") || reason.contains("ad-hoc")
    }
}

struct PeerRejectionBucket {
    window_start: Instant,
    last_seen: Instant,
    suppressed: u64,
}

/// Per-reason rate limiter for rejected `seat.sock` peer logs.
///
/// Emits the first occurrence of each distinct reason immediately, suppresses identical bursts
/// for `cooldown`, and emits a rolled-up summary once the window elapses (or on flush).
/// Bounded to [`MAX_PEER_REJECTION_KEYS`] distinct reasons so untrusted callers cannot grow
/// memory without bound.
struct PeerRejectionLimiter {
    cooldown: Duration,
    max_keys: usize,
    buckets: HashMap<String, PeerRejectionBucket>,
}

impl PeerRejectionLimiter {
    fn new(cooldown: Duration) -> Self {
        Self::with_capacity(cooldown, MAX_PEER_REJECTION_KEYS)
    }

    fn with_capacity(cooldown: Duration, max_keys: usize) -> Self {
        Self {
            cooldown,
            max_keys: max_keys.max(1),
            buckets: HashMap::new(),
        }
    }

    fn record(&mut self, reason: &str, now: Instant) -> Option<PeerRejectionLog> {
        if let Some(bucket) = self.buckets.get_mut(reason) {
            bucket.last_seen = now;
            let elapsed = now.saturating_duration_since(bucket.window_start);
            if elapsed >= self.cooldown {
                let suppressed = bucket.suppressed;
                bucket.window_start = now;
                bucket.suppressed = 0;
                if suppressed > 0 {
                    return Some(PeerRejectionLog::Summary {
                        reason: reason.to_owned(),
                        suppressed,
                        window_secs: elapsed.as_secs().max(1),
                    });
                }
                return Some(PeerRejectionLog::First {
                    reason: reason.to_owned(),
                });
            }
            bucket.suppressed = bucket.suppressed.saturating_add(1);
            return None;
        }

        if self.buckets.len() >= self.max_keys
            && let Some(oldest_key) = self
                .buckets
                .iter()
                .min_by_key(|(_, b)| b.last_seen)
                .map(|(k, _)| k.clone())
        {
            self.buckets.remove(&oldest_key);
        }

        self.buckets.insert(
            reason.to_owned(),
            PeerRejectionBucket {
                window_start: now,
                last_seen: now,
                suppressed: 0,
            },
        );
        Some(PeerRejectionLog::First {
            reason: reason.to_owned(),
        })
    }

    /// Emit summaries for any expired window with suppressed rejections, and prune idle expired
    /// keys so memory stays clean after a transient mismatch resolves.
    fn flush_due(&mut self, now: Instant) -> Vec<PeerRejectionLog> {
        let mut emitted = Vec::new();
        let mut remove_keys = Vec::new();
        for (reason, bucket) in &mut self.buckets {
            let elapsed = now.saturating_duration_since(bucket.window_start);
            if elapsed < self.cooldown {
                continue;
            }
            if bucket.suppressed > 0 {
                emitted.push(PeerRejectionLog::Summary {
                    reason: reason.clone(),
                    suppressed: bucket.suppressed,
                    window_secs: elapsed.as_secs().max(1),
                });
                bucket.window_start = now;
                bucket.suppressed = 0;
            } else if now.saturating_duration_since(bucket.last_seen) >= self.cooldown {
                remove_keys.push(reason.clone());
            }
        }
        for key in remove_keys {
            self.buckets.remove(&key);
        }
        emitted
    }

    /// Emit any pending suppressed counts on server shutdown.
    fn flush_all(&mut self, now: Instant) -> Vec<PeerRejectionLog> {
        let mut emitted = Vec::new();
        for (reason, bucket) in self.buckets.drain() {
            if bucket.suppressed > 0 {
                let elapsed = now.saturating_duration_since(bucket.window_start);
                emitted.push(PeerRejectionLog::Summary {
                    reason,
                    suppressed: bucket.suppressed,
                    window_secs: elapsed.as_secs().max(1),
                });
            }
        }
        emitted
    }
}

/// A screen worker that missed its stop deadline (F-13). Seat never reports such a stop as
/// clean: the fault appears in the stop response, in `Status` `recent_logs`, and on stderr.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbandonedScreenWorker {
    /// Screen session the worker belonged to.
    pub session_id: String,
    /// Worker name (e.g. `plugged-in-seat-screen-task`, `plugged-in-screen-host`).
    pub name: String,
    /// Worker age when Seat gave up on it.
    pub age: Duration,
    /// `true` when the worker is still running detached; `false` when it was aborted.
    pub detached: bool,
    /// What happened.
    pub detail: String,
}

impl AbandonedScreenWorker {
    /// One-line fault record (`fault:` prefix).
    #[must_use]
    pub fn log_line(&self) -> String {
        format!(
            "fault: screen session {} worker {} {} (age {} ms, detached={})",
            self.session_id,
            self.name,
            self.detail,
            self.age.as_millis(),
            self.detached
        )
    }
}

/// Outcome of [`SessionDisplayRestore::run_once`].
#[derive(Debug, Clone, PartialEq, Eq)]
enum RestoreOutcome {
    /// Hook executed and completed cleanly within budget.
    Completed,
    /// Skipped because a newer host session generation superseded this session (Blocker 3).
    SkippedSuperseded,
    /// Hook panicked during execution.
    Panicked(String),
    /// Hook did not finish within budget and continues detached (tracked in `abandoned_display_ops`).
    TimedOut(Duration),
}

/// Per-session display restore that runs at most once, fenced by active session generation and
/// revocation flag so a late/wedged session A can never clobber successor session B's display
/// mode (F-13 Blockers 3 & 4).
struct SessionDisplayRestore {
    hook: DisplayRestoreHook,
    fence: Arc<SeatResourceFence>,
    session_gen: u64,
    revoked: Arc<AtomicBool>,
    started: AtomicBool,
    done: Arc<watch::Sender<Option<RestoreOutcome>>>,
    active_op: Arc<Mutex<Option<Arc<AbandonedOpToken>>>>,
}

impl SessionDisplayRestore {
    fn new(hook: DisplayRestoreHook, fence: Arc<SeatResourceFence>, session_gen: u64) -> Arc<Self> {
        Arc::new(Self {
            hook,
            fence,
            session_gen,
            revoked: Arc::new(AtomicBool::new(false)),
            started: AtomicBool::new(false),
            done: Arc::new(watch::channel(None).0),
            active_op: Arc::new(Mutex::new(None)),
        })
    }

    /// Fence this session's restore because a successor host session has been admitted.
    fn mark_revoked(&self) {
        self.revoked.store(true, Ordering::Release);
        self.fence.leave_display(self.session_gen);
    }

    /// Start the hook if nobody has, then wait up to `budget`.
    async fn run_once(&self, budget: Duration) -> RestoreOutcome {
        let mut done_rx = self.done.subscribe();
        if !self.started.swap(true, Ordering::AcqRel) {
            let hook = Arc::clone(&self.hook);
            let fence = Arc::clone(&self.fence);
            let revoked = Arc::clone(&self.revoked);
            fence.leave_display(self.session_gen);
            let superseded = revoked.load(Ordering::Acquire) || fence.display_in_use();
            let done = Arc::clone(&self.done);
            let active_op = Arc::clone(&self.active_op);
            if superseded {
                done.send_replace(Some(RestoreOutcome::SkippedSuperseded));
            } else {
                let token = AbandonedOpToken::new(Arc::clone(&fence), AbandonedOpKind::Display);
                *active_op
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::clone(&token));
                // Detached on purpose: aborting the awaiting task never cancels the restore.
                drop(tokio::task::spawn_blocking(move || {
                    let _op_guard = OpGuard::new(token, Some(active_op));
                    if revoked.load(Ordering::Acquire) || fence.display_in_use() {
                        done.send_replace(Some(RestoreOutcome::SkippedSuperseded));
                        return;
                    }
                    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hook()));
                    match res {
                        Ok(()) => {
                            done.send_replace(Some(RestoreOutcome::Completed));
                        }
                        Err(payload) => {
                            let msg = panic_payload_to_string(payload.as_ref());
                            eprintln!("[plugged-in-seat] display restore hook panicked: {msg}");
                            done.send_replace(Some(RestoreOutcome::Panicked(msg)));
                        }
                    }
                }));
            }
        }
        let started = Instant::now();
        match tokio::time::timeout(budget, done_rx.wait_for(|o| o.is_some())).await {
            Ok(Ok(outcome)) => outcome.clone().unwrap_or(RestoreOutcome::Completed),
            Ok(Err(_)) => RestoreOutcome::Panicked("display restore channel closed".into()),
            Err(_) => {
                if let Some(tok) = self
                    .active_op
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .as_ref()
                {
                    tok.mark_abandoned();
                }
                RestoreOutcome::TimedOut(started.elapsed())
            }
        }
    }
}

impl Drop for SessionDisplayRestore {
    fn drop(&mut self) {
        self.fence.leave_display(self.session_gen);
    }
}

/// How long the device in control must be idle, holding nothing, before another may take over.
const CONTROL_IDLE: Duration = Duration::from_millis(1_500);

/// Which of several interactive sessions drives this seat's keyboard and pointer.
///
/// Whoever is using it keeps it. Input from any other session is dropped until the holder has
/// been idle for [`CONTROL_IDLE`] with no key or button down, or has left. So two people never
/// fight over the pointer, and picking up another device just works.
#[derive(Default)]
struct ControlFloor(Mutex<Option<FloorHolder>>);

struct FloorHolder {
    session_gen: u64,
    last_input: Instant,
    holding: bool,
}

impl ControlFloor {
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<FloorHolder>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether `session_gen` may inject now. Takes the floor when it is free.
    fn admit(&self, session_gen: u64, now: Instant) -> bool {
        let mut holder = self.lock();
        match holder.as_mut() {
            Some(h) if h.session_gen == session_gen => {
                h.last_input = now;
                true
            }
            Some(h) if h.holding || now.saturating_duration_since(h.last_input) < CONTROL_IDLE => {
                false
            }
            _ => {
                *holder = Some(FloorHolder {
                    session_gen,
                    last_input: now,
                    holding: false,
                });
                true
            }
        }
    }

    /// Whether `session_gen` has the floor, without taking it.
    fn holds(&self, session_gen: u64) -> bool {
        self.lock()
            .as_ref()
            .is_some_and(|h| h.session_gen == session_gen)
    }

    /// Record whether the holder has a key or button down.
    fn set_holding(&self, session_gen: u64, holding: bool) {
        if let Some(h) = self.lock().as_mut()
            && h.session_gen == session_gen
        {
            h.holding = holding;
        }
    }

    fn leave(&self, session_gen: u64) {
        let mut holder = self.lock();
        if holder
            .as_ref()
            .is_some_and(|h| h.session_gen == session_gen)
        {
            *holder = None;
        }
    }
}

/// Injector state shared between the host session and Seat's fallback release.
struct TrackedInjectorState {
    inner: Box<dyn InputInjector>,
    /// Keys and buttons the OS has accepted as held, mirrored from successful injections.
    mirror: ReceiverKeyState,
}

/// Outcome of [`InputReleaseFallback::release_if_held_bounded`] (F-13 Blocker 2).
#[derive(Debug, Clone, PartialEq, Eq)]
enum FallbackReleaseOutcome {
    /// No held keys or buttons remained (session already released cleanly).
    NothingHeld,
    /// Fallback issued `release_all()` and cleared every held key, button, and dirty release.
    Released,
    /// `release_all()` returned `Err(err)`.
    Failed(String),
    /// `release_all()` returned `Ok(())`, but held inputs or dirty releases still remained.
    Incomplete {
        held_keys: u32,
        held_buttons: u32,
        dirty_keys: u32,
        dirty_buttons: u32,
    },
    /// The injector mutex is currently held by a wedged call; fallback could not acquire it.
    Busy,
    /// Fallback `release_all()` missed its teardown budget and was detached.
    TimedOut(Duration),
    /// Fallback `release_all()` panicked or its blocking helper exited unexpectedly.
    Panicked(String),
}

/// Seat-side fallback input release (F-13 Blockers 2 & 3) for embedder-provided injectors:
/// fences late injections on revocation, bounds fallback `release_all()` off the Tokio worker
/// thread, tracks actively wedged OS input ops, and disables late `release_all()` once teardown
/// closes so a detached session A can never disturb successor session B.
struct InputReleaseFallback {
    state: Mutex<Option<TrackedInjectorState>>,
    fence: Arc<SeatResourceFence>,
    floor: Arc<ControlFloor>,
    session_gen: u64,
    /// Told when this session's input is dropped, so its viewer can be told why.
    stats: Arc<PinnedHostStats>,
    /// Set immediately on session revocation: blocks all further `inject` / `warp` / `reset`.
    revoked: AtomicBool,
    /// Set once session teardown closes: blocks late `release_all()` from detached guards.
    teardown_closed: AtomicBool,
    /// Active in-flight OS call token (for marking abandoned on `Busy` / `TimedOut`).
    active_op: Arc<Mutex<Option<Arc<AbandonedOpToken>>>>,
}

impl InputReleaseFallback {
    fn new(
        fence: Arc<SeatResourceFence>,
        floor: Arc<ControlFloor>,
        session_gen: u64,
        stats: Arc<PinnedHostStats>,
    ) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(None),
            fence,
            floor,
            session_gen,
            stats,
            revoked: AtomicBool::new(false),
            teardown_closed: AtomicBool::new(false),
            active_op: Arc::new(Mutex::new(None)),
        })
    }

    /// Fence all new `inject()` / `warp_normalized()` / `reset_mouse_accumulator()` calls.
    fn revoke(&self) {
        self.revoked.store(true, Ordering::Release);
    }

    /// Close teardown so a late detached `InputInjectorGuard::drop` can never call `release_all()`.
    fn close_teardown(&self) {
        self.revoked.store(true, Ordering::Release);
        self.teardown_closed.store(true, Ordering::Release);
        self.floor.leave(self.session_gen);
    }

    /// Whether this session may inject now, taking control if it is free.
    fn admit(&self) -> bool {
        let admitted = self.floor.admit(self.session_gen, Instant::now());
        if !admitted {
            self.stats.note_input_ignored();
        }
        admitted
    }

    /// Wrap `inner` so this fallback sees every injection and enforces session revocation.
    fn install(self: &Arc<Self>, inner: Box<dyn InputInjector>) -> Box<dyn InputInjector> {
        *self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(TrackedInjectorState {
            inner,
            mirror: ReceiverKeyState::default(),
        });
        Box::new(TrackedInjector(Arc::clone(self)))
    }

    /// Release held inputs on a blocking worker bounded by `budget` (NEVER synchronously on the
    /// Tokio worker thread). Distinguishes clean release from `Failed`, `Incomplete`, `Busy`,
    /// `TimedOut`, and `Panicked` (F-13 Blocker 2).
    async fn release_if_held_bounded(self: &Arc<Self>, budget: Duration) -> FallbackReleaseOutcome {
        self.revoke();
        let started = Instant::now();
        let fb = Arc::clone(self);
        let timed_out = Arc::new(AtomicBool::new(false));
        let timed_out_bg = Arc::clone(&timed_out);
        let (tx, rx) = tokio::sync::oneshot::channel::<FallbackReleaseOutcome>();
        drop(tokio::task::spawn_blocking(move || {
            let outcome = fb.release_if_held_blocking(&timed_out_bg);
            let _ = tx.send(outcome);
        }));
        match tokio::time::timeout(budget, rx).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(_)) => FallbackReleaseOutcome::Panicked(
                "fallback input release worker closed unexpectedly".into(),
            ),
            Err(_) => {
                timed_out.store(true, Ordering::Release);
                if let Some(tok) = self
                    .active_op
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .as_ref()
                {
                    tok.mark_abandoned();
                }
                FallbackReleaseOutcome::TimedOut(started.elapsed())
            }
        }
    }

    fn release_if_held_blocking(&self, timed_out: &AtomicBool) -> FallbackReleaseOutcome {
        let mut guard = match self.state.try_lock() {
            Ok(g) => g,
            Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                if let Some(tok) = self
                    .active_op
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .as_ref()
                {
                    tok.mark_abandoned();
                }
                eprintln!(
                    "[plugged-in-seat] fault: input injector busy at stop; fallback release skipped"
                );
                return FallbackReleaseOutcome::Busy;
            }
        };
        if timed_out.load(Ordering::Acquire) {
            return FallbackReleaseOutcome::TimedOut(Duration::ZERO);
        }
        let Some(st) = guard.as_mut() else {
            return FallbackReleaseOutcome::NothingHeld;
        };
        if !st.mirror.has_held_inputs() && !st.mirror.has_dirty_releases() {
            return FallbackReleaseOutcome::NothingHeld;
        }
        let token = AbandonedOpToken::new(Arc::clone(&self.fence), AbandonedOpKind::Input);
        let _op_guard = OpGuard::new(Arc::clone(&token), Some(Arc::clone(&self.active_op)));
        if timed_out.load(Ordering::Acquire) {
            return FallbackReleaseOutcome::TimedOut(Duration::ZERO);
        }
        let call_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            st.inner.release_all(&mut st.mirror)
        }));
        match call_res {
            Err(payload) => {
                FallbackReleaseOutcome::Panicked(panic_payload_to_string(payload.as_ref()))
            }
            Ok(Err(e)) => {
                eprintln!("[plugged-in-seat] fallback input release failed: {e}");
                FallbackReleaseOutcome::Failed(e.to_string())
            }
            Ok(Ok(())) => {
                if st.mirror.has_held_inputs() || st.mirror.has_dirty_releases() {
                    FallbackReleaseOutcome::Incomplete {
                        held_keys: st.mirror.pressed_keys().count(),
                        held_buttons: st.mirror.pressed_buttons().count_ones(),
                        dirty_keys: st.mirror.dirty_release_keys().count(),
                        dirty_buttons: st.mirror.dirty_release_buttons().count_ones(),
                    }
                } else {
                    FallbackReleaseOutcome::Released
                }
            }
        }
    }
}

impl Drop for InputReleaseFallback {
    fn drop(&mut self) {
        self.floor.leave(self.session_gen);
    }
}

struct TrackedInjector(Arc<InputReleaseFallback>);

impl InputInjector for TrackedInjector {
    fn inject(&mut self, event: &plugged_in_protocol::InputEvent) -> Result<(), PlatformError> {
        use plugged_in_protocol::InputKind;
        if self.0.revoked.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut guard = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.0.revoked.load(Ordering::Acquire) {
            return Ok(());
        }
        let Some(st) = guard.as_mut() else {
            return Ok(());
        };
        // Letting go is no claim to control: a device losing focus does it unprompted.
        let letting_go = match event.kind {
            InputKind::KeyUp | InputKind::ReleaseAll => true,
            InputKind::MouseButton => event.val_a == 0,
            _ => false,
        };
        if (letting_go && !self.0.floor.holds(self.0.session_gen)) || !self.0.admit() {
            return Ok(());
        }
        let token = AbandonedOpToken::new(Arc::clone(&self.0.fence), AbandonedOpKind::Input);
        let _op_guard = OpGuard::new(token, Some(Arc::clone(&self.0.active_op)));
        st.inner.inject(event)?;
        // The mirror only tracks held state for release; its deadman timing is unused.
        let now_us = 0;
        match event.kind {
            InputKind::KeyDown => {
                if let Ok(k) = u8::try_from(event.code) {
                    let _ = st.mirror.on_key_down(k, now_us);
                }
            }
            InputKind::KeyUp => {
                if let Ok(k) = u8::try_from(event.code) {
                    let _ = st.mirror.on_key_up(k, now_us);
                }
            }
            InputKind::MouseButton => {
                if let Ok(b) = u8::try_from(event.code) {
                    let _ = st.mirror.on_button(b, event.val_a != 0, now_us);
                }
            }
            InputKind::ReleaseAll => st.mirror.release_all(|_| {}),
            _ => {}
        }
        self.0
            .floor
            .set_holding(self.0.session_gen, st.mirror.has_held_inputs());
        Ok(())
    }

    fn warp_normalized(&mut self, norm_x: f64, norm_y: f64) -> Result<(), PlatformError> {
        if self.0.revoked.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut guard = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.0.revoked.load(Ordering::Acquire) {
            return Ok(());
        }
        let Some(st) = guard.as_mut() else {
            return Ok(());
        };
        if !self.0.admit() {
            return Ok(());
        }
        let token = AbandonedOpToken::new(Arc::clone(&self.0.fence), AbandonedOpKind::Input);
        let _op_guard = OpGuard::new(token, Some(Arc::clone(&self.0.active_op)));
        st.inner.warp_normalized(norm_x, norm_y)
    }

    fn reset_mouse_accumulator(&mut self) {
        if self.0.revoked.load(Ordering::Acquire) {
            return;
        }
        let mut guard = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.0.revoked.load(Ordering::Acquire) {
            return;
        }
        if let Some(st) = guard.as_mut() {
            let token = AbandonedOpToken::new(Arc::clone(&self.0.fence), AbandonedOpKind::Input);
            let _op_guard = OpGuard::new(token, Some(Arc::clone(&self.0.active_op)));
            st.inner.reset_mouse_accumulator();
        }
    }

    fn set_display_bounds(&mut self, x: f64, y: f64, width: f64, height: f64) {
        if self.0.revoked.load(Ordering::Acquire) {
            return;
        }
        let mut guard = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.0.revoked.load(Ordering::Acquire) {
            return;
        }
        if let Some(st) = guard.as_mut() {
            let token = AbandonedOpToken::new(Arc::clone(&self.0.fence), AbandonedOpKind::Input);
            let _op_guard = OpGuard::new(token, Some(Arc::clone(&self.0.active_op)));
            st.inner.set_display_bounds(x, y, width, height);
        }
    }

    fn set_display_bounds_with_generation(
        &mut self,
        x: f64,
        y: f64,
        width: f64,
        height: f64,
        publication_gen: Option<u64>,
    ) {
        if self.0.revoked.load(Ordering::Acquire) {
            return;
        }
        let mut guard = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.0.revoked.load(Ordering::Acquire) {
            return;
        }
        if let Some(st) = guard.as_mut() {
            let token = AbandonedOpToken::new(Arc::clone(&self.0.fence), AbandonedOpKind::Input);
            let _op_guard = OpGuard::new(token, Some(Arc::clone(&self.0.active_op)));
            st.inner
                .set_display_bounds_with_generation(x, y, width, height, publication_gen);
        }
    }

    fn set_require_explicit_display_bounds(&mut self, required: bool) {
        if self.0.revoked.load(Ordering::Acquire) {
            return;
        }
        let mut guard = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.0.revoked.load(Ordering::Acquire) {
            return;
        }
        if let Some(st) = guard.as_mut() {
            let token = AbandonedOpToken::new(Arc::clone(&self.0.fence), AbandonedOpKind::Input);
            let _op_guard = OpGuard::new(token, Some(Arc::clone(&self.0.active_op)));
            st.inner.set_require_explicit_display_bounds(required);
        }
    }

    fn invalidate_display_bounds(&mut self) {
        if self.0.revoked.load(Ordering::Acquire) {
            return;
        }
        let mut guard = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.0.revoked.load(Ordering::Acquire) {
            return;
        }
        if let Some(st) = guard.as_mut() {
            let token = AbandonedOpToken::new(Arc::clone(&self.0.fence), AbandonedOpKind::Input);
            let _op_guard = OpGuard::new(token, Some(Arc::clone(&self.0.active_op)));
            st.inner.invalidate_display_bounds();
        }
    }

    fn supports_text_commit(&self) -> bool {
        if self.0.revoked.load(Ordering::Acquire) {
            return false;
        }
        let guard = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.0.revoked.load(Ordering::Acquire) {
            return false;
        }
        guard
            .as_ref()
            .is_some_and(|st| st.inner.supports_text_commit())
    }

    fn inject_text(&mut self, text: &str) -> Result<bool, PlatformError> {
        if self.0.revoked.load(Ordering::Acquire) {
            return Ok(false);
        }
        let mut guard = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.0.revoked.load(Ordering::Acquire) {
            return Ok(false);
        }
        let Some(st) = guard.as_mut() else {
            return Ok(false);
        };
        if !self.0.admit() {
            // Consumed, not refused: the caller would otherwise retype it key by key.
            return Ok(true);
        }
        let token = AbandonedOpToken::new(Arc::clone(&self.0.fence), AbandonedOpKind::Input);
        let _op_guard = OpGuard::new(token, Some(Arc::clone(&self.0.active_op)));
        st.inner.inject_text(text)
    }

    fn release_all(&mut self, key_state: &mut ReceiverKeyState) -> Result<(), PlatformError> {
        // F-13 Blocker 3: once teardown has closed, a detached session A's late
        // `InputInjectorGuard::drop` must NEVER release successor session B's keys.
        if self.0.teardown_closed.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut guard = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.0.teardown_closed.load(Ordering::Acquire) {
            return Ok(());
        }
        let Some(st) = guard.as_mut() else {
            return Ok(());
        };
        if !st.mirror.has_held_inputs()
            && !st.mirror.has_dirty_releases()
            && !self.0.floor.holds(self.0.session_gen)
        {
            // These keys never reached the OS. Releasing them would let go of the same keys
            // held by the device in control.
            key_state.release_all(|_| {});
            return Ok(());
        }
        let token = AbandonedOpToken::new(Arc::clone(&self.0.fence), AbandonedOpKind::Input);
        let _op_guard = OpGuard::new(token, Some(Arc::clone(&self.0.active_op)));
        let res = st.inner.release_all(key_state);
        if res.is_ok() && !key_state.has_held_inputs() && !key_state.has_dirty_releases() {
            st.mirror.release_all(|_| {});
            self.0.floor.set_holding(self.0.session_gen, false);
        }
        res
    }
}

/// Runtime options for [`SeatService`] (production defaults enable real OS capture/injection).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeatOptions {
    pub inject_to_os: bool,
    pub capture_os: bool,
    /// Include `127.0.0.1:<port>` in advertised candidates (used only in loopback integration tests).
    pub loopback_only: bool,
    /// Restrict `seat.sock` callers to verified trusted local executables (`swd`, `Somewhere.app`,
    /// `Plugged-In.app`, `plugged-in-agent`) in addition to same-UID enforcement.
    ///
    /// Only consulted when [`auth_policy`](Self::auth_policy) is `None`: the policy is then
    /// derived once at [`SeatService::new`] via [`resolve_auth_policy_for_allowlist`].
    pub enforce_peer_allowlist: bool,
    /// Explicit `seat.sock` peer authorization policy. When set it is used verbatim (no
    /// environment reads); resolved once at startup and immutable for the service lifetime.
    pub auth_policy: Option<SeatAuthPolicy>,
    /// Tier 3 sovereign `iroh` WAN media (`LegPair::Iroh`) configuration.
    pub iroh_tier: IrohTierOptions,
    /// An interactive (seated) consent dialog may be shown for `virtual` / `auto` sources.
    /// When `false` (unattended), requests without a ready source fail fast with
    /// `needs_consent` instead of hanging on an invisible portal dialog.
    pub interactive_consent: bool,
    /// Host-side `diagnostics_stress` permission: accept authorized `STRS` stress directives
    /// from the viewer (`PLUGGED_IN_DIAGNOSTICS_STRESS=1`; default OFF).
    pub diagnostics_stress: bool,
    /// Prefer hardware HEVC 4:4:4 8-bit (`NegotiatedChroma::P444_8`) when both host and viewer
    /// advertise hardware-verified `hevc_444_8` support (default ON; R41 M8).
    pub prefer_hevc_444_8: bool,
}

impl Default for SeatOptions {
    fn default() -> Self {
        Self {
            inject_to_os: true,
            capture_os: true,
            loopback_only: false,
            enforce_peer_allowlist: false,
            auth_policy: None,
            iroh_tier: IrohTierOptions::default(),
            interactive_consent: false,
            diagnostics_stress: false,
            prefer_hevc_444_8: true,
        }
    }
}

/// Factory building an optional Phase 3B/3D [`plugged_in_session::PortalHostAttachment`] for a
/// newly accepted seat-mediated host screen session (`session_id`, `allow_input`).
pub type PortalAttachmentFactory =
    Arc<dyn Fn(&str, bool) -> Option<plugged_in_session::PortalHostAttachment> + Send + Sync>;

/// Factory building an optional external Phase 4A [`plugged_in_session::StaticTileWireReceiver`]
/// for a newly accepted seat-mediated host screen session (`session_id`). When `None` is
/// returned (or no factory is configured), the host streamer still runs its built-in automatic
/// static-tile producer whenever a viewer negotiates `MAGIC_RTIL`.
pub type StaticTileRxFactory =
    Arc<dyn Fn(&str) -> Option<plugged_in_session::StaticTileWireReceiver> + Send + Sync>;

/// Tier 3 sovereign `iroh` WAN options (`PLUGGED_IN_IROH_WAN`, `PLUGGED_IN_IROH_RELAY_URLS`,
/// `PLUGGED_IN_IROH_RELAY_TOKEN`, `PLUGGED_IN_RELAY_FALLBACK`).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct IrohTierOptions {
    /// Bind a sovereign `IrohDualRig` alongside the `quinn` listeners (`ViewerDialsHost`).
    pub enabled: bool,
    /// Operator `iroh-relay` URLs (validated fail-closed against public N0 domains).
    pub relay_urls: Vec<String>,
    /// Optional opaque relay admission token advertised to viewers.
    pub admission_token: Option<String>,
    /// Locked Decision 3 relayed-media policy (default `CappedRecovery`).
    pub fallback: RelayFallbackPolicy,
}

impl std::fmt::Debug for IrohTierOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrohTierOptions")
            .field("enabled", &self.enabled)
            .field("relay_urls", &self.relay_urls)
            .field(
                "admission_token",
                &self.admission_token.as_ref().map(|_| "<redacted>"),
            )
            .field("fallback", &self.fallback)
            .finish()
    }
}

impl IrohTierOptions {
    /// Parse the `PLUGGED_IN_IROH_*` / `PLUGGED_IN_RELAY_FALLBACK` environment.
    #[must_use]
    pub fn from_env() -> Self {
        let relay_urls: Vec<String> = std::env::var("PLUGGED_IN_IROH_RELAY_URLS")
            .ok()
            .map(|v| {
                v.split(',')
                    .map(str::trim)
                    .filter(|u| !u.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let enabled = std::env::var("PLUGGED_IN_IROH_WAN")
            .is_ok_and(|v| matches!(v.trim(), "1" | "true" | "on"))
            || !relay_urls.is_empty();
        let fallback = match std::env::var("PLUGGED_IN_RELAY_FALLBACK").as_deref() {
            Ok("direct_only_pause") => RelayFallbackPolicy::DirectOnlyPause,
            _ => RelayFallbackPolicy::CappedRecovery,
        };
        Self {
            enabled,
            relay_urls,
            admission_token: std::env::var("PLUGGED_IN_IROH_RELAY_TOKEN")
                .ok()
                .filter(|t| !t.trim().is_empty()),
            fallback,
        }
    }

    /// Validated relay descriptor (`None` without relays). Any forbidden URL disables relays.
    #[must_use]
    pub fn relay_descriptor(&self) -> Option<RelayDescriptor> {
        let desc = RelayDescriptor {
            urls: self.relay_urls.clone(),
            admission_token: self.admission_token.clone(),
            region: None,
        };
        (!desc.urls.is_empty() && desc.validate().is_ok()).then_some(desc)
    }
}

struct SeatEngineHost {
    logs: Mutex<VecDeque<String>>,
}

impl SeatEngineHost {
    fn new() -> Self {
        Self {
            logs: Mutex::new(VecDeque::with_capacity(MAX_SEAT_LOGS)),
        }
    }

    fn recent_logs(&self) -> Vec<String> {
        self.logs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .cloned()
            .collect()
    }
}

impl EngineHost for SeatEngineHost {
    fn on_snapshot(&self, _snapshot: EngineSnapshot) {}

    fn on_log(&self, line: &str) {
        let mut logs = self
            .logs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if logs.len() >= MAX_SEAT_LOGS {
            logs.pop_front();
        }
        logs.push_back(line.to_owned());
    }
}

struct PendingSenderOffer {
    session_id: String,
    peer_daemon_id: Option<String>,
    peer_label: String,
    trigger_edge: Edge,
    enable_clipboard: bool,
    peer: QuicPeer,
    expires_at: Instant,
}

struct ActiveSession {
    session_id: String,
    peer_daemon_id: Option<String>,
    peer_label: String,
    role: String,
    edge: Edge,
    engine: Engine,
    host: Arc<SeatEngineHost>,
    started_at: Instant,
    /// Test-only hook simulating a hung/pending KVM shutdown future (F-13 Blocker 5).
    #[cfg(test)]
    test_shutdown: Option<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>>,
}

/// Who owns the viewer's `VO` + `VI` QUIC endpoints for a pending screen viewer offer.
enum ViewerCustody {
    /// A presentation process (`Plugged-In.app`, `Somewhere.app`, test harness) bound its own
    /// endpoints and receives a [`ViewerSessionGrant`] on commit.
    Delegated,
    /// The agent bound both endpoints itself and establishes both legs on commit.
    AgentOwned(Box<PinnedViewerTransport>),
}

struct PendingScreenViewerOffer {
    session_id: String,
    peer_daemon_id: Option<String>,
    peer_label: String,
    source_mode: String,
    pin_scheme: PinScheme,
    direction: ScreenDialDirection,
    permissions: ScreenPermission,
    session_binding_token: String,
    /// Viewer `VO` listener candidates (`HostDialsViewer` only).
    viewer_control_candidates: Vec<CandidateAddr>,
    /// Viewer `VI` listener candidates (`HostDialsViewer` only).
    viewer_media_candidates: Vec<CandidateAddr>,
    expires_at: Instant,
    expires_at_unix_s: u64,
    viewer_video_chroma: Option<VideoChromaCapabilities>,
    custody: ViewerCustody,
}

impl PendingScreenViewerOffer {
    /// Close the agent-owned `VO` + `VI` endpoints (a delegated viewer owns its own).
    fn close(&self) {
        if let ViewerCustody::AgentOwned(transport) = &self.custody {
            close_transport(transport);
        }
    }
}

/// Cancellation-independent cleanup supervisor for one screen session (F-13 Blockers 2, 3, 4
/// and Bugs 6, 7, 8, 9).
///
/// Spawned on the Tokio runtime at revocation (so dropping/cancelling the caller's stop future
/// can NEVER skip child abort, fallback input release, or display restore), and also driven by
/// natural host task completion before `running` flips `false` so peer-disconnect exits never
/// drop fallback releases or restore/worker faults.
struct ScreenCleanupSupervisor {
    session_id: String,
    started_at: Instant,
    stats: Arc<PinnedHostStats>,
    shutdown_tx: watch::Sender<bool>,
    display_restore: Option<Arc<SessionDisplayRestore>>,
    input_fallback: Option<Arc<InputReleaseFallback>>,
    fault_sink: Arc<SeatFaultSink>,
    resource_fence: Arc<SeatResourceFence>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    cleanup_started: AtomicBool,
    cleanup_done: Arc<watch::Sender<Option<Vec<AbandonedScreenWorker>>>>,
}

impl ScreenCleanupSupervisor {
    #[allow(clippy::too_many_arguments)]
    fn new(
        session_id: String,
        started_at: Instant,
        stats: Arc<PinnedHostStats>,
        shutdown_tx: watch::Sender<bool>,
        display_restore: Option<Arc<SessionDisplayRestore>>,
        input_fallback: Option<Arc<InputReleaseFallback>>,
        fault_sink: Arc<SeatFaultSink>,
        resource_fence: Arc<SeatResourceFence>,
    ) -> Arc<Self> {
        Arc::new(Self {
            session_id,
            started_at,
            stats,
            shutdown_tx,
            display_restore,
            input_fallback,
            fault_sink,
            resource_fence,
            task: Mutex::new(None),
            cleanup_started: AtomicBool::new(false),
            cleanup_done: Arc::new(watch::channel(None).0),
        })
    }

    fn set_task(&self, task: tokio::task::JoinHandle<()>) {
        *self
            .task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(task);
    }

    fn fault(&self, name: &str, detached: bool, detail: &str) -> AbandonedScreenWorker {
        self.fault_since(name, self.started_at, detached, detail)
    }

    fn fault_since(
        &self,
        name: &str,
        op_started: Instant,
        detached: bool,
        detail: &str,
    ) -> AbandonedScreenWorker {
        AbandonedScreenWorker {
            session_id: self.session_id.clone(),
            name: name.to_owned(),
            age: op_started.elapsed(),
            detached,
            detail: detail.to_owned(),
        }
    }

    fn acquire_cleanup_guard(&self) -> Option<CleanupFenceGuard> {
        (self.display_restore.is_some() || self.input_fallback.is_some())
            .then(|| CleanupFenceGuard::acquire(Arc::clone(&self.resource_fence)))
    }

    /// Signal revocation under the state lock AND spawn the cancellation-independent cleanup
    /// supervisor (idempotent: at most one cleanup run per session).
    fn revoke_and_supervise(self: &Arc<Self>) {
        self.shutdown_tx.send_replace(true);
        if let Some(ref fb) = self.input_fallback {
            fb.revoke();
        }
        if !self.cleanup_started.swap(true, Ordering::AcqRel) {
            let cleanup_guard = self.acquire_cleanup_guard();
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                let sup = Arc::clone(self);
                drop(rt.spawn(async move {
                    sup.run_explicit_cleanup(cleanup_guard).await;
                }));
            } else {
                if let Some(task) = self
                    .task
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                {
                    task.abort();
                }
                drop(cleanup_guard);
            }
        }
    }

    /// Explicit stop / revocation supervisor body (runs on its own spawned task).
    async fn run_explicit_cleanup(self: Arc<Self>, cleanup_guard: Option<CleanupFenceGuard>) {
        let mut faults = Vec::new();
        let task = self
            .task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(mut task) = task {
            match tokio::time::timeout(SCREEN_TASK_STOP_BUDGET, &mut task).await {
                Ok(Ok(())) => {}
                Ok(Err(join_err)) => {
                    if join_err.is_panic() {
                        let msg = panic_payload_to_string(join_err.into_panic().as_ref());
                        faults.push(self.fault(
                            "plugged-in-seat-screen-task",
                            false,
                            &format!("panicked during teardown: {msg}"),
                        ));
                    } else {
                        faults.push(self.fault(
                            "plugged-in-seat-screen-task",
                            false,
                            "cancelled before clean teardown",
                        ));
                    }
                }
                Err(_) => {
                    task.abort();
                    match tokio::time::timeout(SCREEN_TASK_ABORT_GRACE, &mut task).await {
                        Ok(Err(join_err)) if join_err.is_panic() => {
                            let msg = panic_payload_to_string(join_err.into_panic().as_ref());
                            faults.push(self.fault(
                                "plugged-in-seat-screen-task",
                                false,
                                &format!("panicked after abort: {msg}"),
                            ));
                        }
                        Ok(_) => {
                            faults.push(self.fault(
                                "plugged-in-seat-screen-task",
                                false,
                                "missed its stop budget and was aborted",
                            ));
                        }
                        Err(_) => {
                            faults.push(self.fault(
                                "plugged-in-seat-screen-task",
                                true,
                                "ignored revocation and abort; detached",
                            ));
                        }
                    }
                }
            }
        }
        self.run_protective_cleanup(&mut faults, true).await;
        drop(cleanup_guard);
        self.finalize_faults(faults);
    }

    /// Natural host-task completion path (F-13 Bug 9): runs BEFORE `running = false` so peer
    /// disconnect exits follow the EXACT SAME protective cleanup and fault-recording path as
    /// explicit stop. If explicit stop already claimed cleanup, yields to that supervisor.
    async fn run_natural_exit_cleanup(self: &Arc<Self>, run_restore_and_fallback: bool) {
        if self.cleanup_started.swap(true, Ordering::AcqRel) {
            return;
        }
        let _cleanup_guard = self.acquire_cleanup_guard();
        let mut faults = Vec::new();
        self.run_protective_cleanup(&mut faults, run_restore_and_fallback)
            .await;
        drop(_cleanup_guard);
        self.finalize_faults(faults);
    }

    /// Shared protective cleanup: runs fallback input release (`<= 500 ms`) AND display restore
    /// (`<= 500 ms`) **concurrently**, closes late teardown release, and harvests EVERY host
    /// worker fault with exact worker name and age.
    async fn run_protective_cleanup(
        &self,
        faults: &mut Vec<AbandonedScreenWorker>,
        run_restore_and_fallback: bool,
    ) {
        if run_restore_and_fallback {
            let cleanup_started = Instant::now();
            let fallback_fut = async {
                match &self.input_fallback {
                    Some(fb) => fb.release_if_held_bounded(INPUT_FALLBACK_BUDGET).await,
                    None => FallbackReleaseOutcome::NothingHeld,
                }
            };
            let restore_fut = async {
                match &self.display_restore {
                    Some(restore) => Some(restore.run_once(DISPLAY_RESTORE_BUDGET).await),
                    None => None,
                }
            };
            let (fb_outcome, restore_outcome) = tokio::join!(fallback_fut, restore_fut);
            if let Some(ref fb) = self.input_fallback {
                fb.close_teardown();
            }
            match fb_outcome {
                FallbackReleaseOutcome::NothingHeld => {}
                FallbackReleaseOutcome::Released => {
                    eprintln!(
                        "[plugged-in-seat] screen session {}: fallback input release issued at stop",
                        self.session_id
                    );
                }
                FallbackReleaseOutcome::Failed(err) => {
                    faults.push(self.fault_since(
                        "plugged-in-seat-input-injector",
                        cleanup_started,
                        false,
                        &format!("fallback input release failed: {err}"),
                    ));
                }
                FallbackReleaseOutcome::Incomplete {
                    held_keys,
                    held_buttons,
                    dirty_keys,
                    dirty_buttons,
                } => {
                    faults.push(self.fault_since(
                        "plugged-in-seat-input-injector",
                        cleanup_started,
                        false,
                        &format!(
                            "fallback input release incomplete (held_keys={held_keys}, held_buttons={held_buttons}, dirty_keys={dirty_keys}, dirty_buttons={dirty_buttons})"
                        ),
                    ));
                }
                FallbackReleaseOutcome::Busy => {
                    faults.push(self.fault_since(
                        "plugged-in-seat-input-injector",
                        cleanup_started,
                        true,
                        "input injector busy at stop; fallback release skipped",
                    ));
                }
                FallbackReleaseOutcome::TimedOut(waited) => {
                    faults.push(self.fault_since(
                        "plugged-in-seat-input-injector",
                        cleanup_started,
                        true,
                        &format!(
                            "fallback input release still running after {} ms; detached",
                            waited.as_millis()
                        ),
                    ));
                }
                FallbackReleaseOutcome::Panicked(msg) => {
                    faults.push(self.fault_since(
                        "plugged-in-seat-input-injector",
                        cleanup_started,
                        false,
                        &format!("fallback input release panicked: {msg}"),
                    ));
                }
            }
            match restore_outcome {
                None | Some(RestoreOutcome::Completed | RestoreOutcome::SkippedSuperseded) => {}
                Some(RestoreOutcome::Panicked(msg)) => {
                    faults.push(self.fault_since(
                        "plugged-in-seat-display-restore",
                        cleanup_started,
                        false,
                        &format!("display restore hook panicked: {msg}"),
                    ));
                }
                Some(RestoreOutcome::TimedOut(waited)) => {
                    faults.push(self.fault_since(
                        "plugged-in-seat-display-restore",
                        cleanup_started,
                        true,
                        &format!(
                            "display restore still running after {} ms; detached",
                            waited.as_millis()
                        ),
                    ));
                }
            }
        } else if let Some(ref fb) = self.input_fallback {
            fb.close_teardown();
        }
        self.collect_host_faults(faults);
    }

    fn collect_host_faults(&self, faults: &mut Vec<AbandonedScreenWorker>) {
        let records = self.stats.abandoned_worker_records();
        if !records.is_empty() {
            for (name, age, _waited, disposition, detail) in records {
                let detached = matches!(disposition, "timed_out" | "spawn_failed");
                faults.push(AbandonedScreenWorker {
                    session_id: self.session_id.clone(),
                    name,
                    age,
                    detached,
                    detail,
                });
            }
            return;
        }
        // Fallback for callers that only populated the legacy atomic counters directly.
        if self.stats.abandoned_workers() > 0 {
            let detail = self
                .stats
                .last_abandoned_worker()
                .unwrap_or_else(|| "capture/encode worker abandoned at teardown".into());
            let age = Duration::from_millis(
                self.stats
                    .last_abandoned_worker_age_ms
                    .load(Ordering::Acquire),
            );
            faults.push(AbandonedScreenWorker {
                session_id: self.session_id.clone(),
                name: "plugged-in-screen-host".into(),
                age,
                detached: true,
                detail,
            });
        }
    }

    fn finalize_faults(&self, faults: Vec<AbandonedScreenWorker>) {
        for fault in &faults {
            eprintln!("[plugged-in-seat] {}", fault.log_line());
        }
        self.fault_sink.push_all(&faults);
        self.cleanup_done.send_replace(Some(faults));
    }

    async fn wait_for_cleanup(&self) -> Vec<AbandonedScreenWorker> {
        let mut rx = self.cleanup_done.subscribe();
        match rx.wait_for(|done| done.is_some()).await {
            Ok(val) => val.clone().unwrap_or_default(),
            Err(_) => Vec::new(),
        }
    }
}

struct ActiveScreenSessionRuntime {
    replacement: Option<Arc<SeatHostReplacementProvider>>,
    /// Custody generation of the reservation that installed this session.
    custody_gen: u64,
    session_id: String,
    /// The `session_binding_token` of the offer this session was built from. A host accept
    /// under the same session id must present the same offer.
    binding_token: String,
    peer_daemon_id: Option<String>,
    peer_label: String,
    role: String,
    source_mode: String,
    allow_input: bool,
    local_addr: String,
    peer_addr: Arc<Mutex<Option<SocketAddr>>>,
    connected: Arc<AtomicBool>,
    running: Arc<AtomicBool>,
    stats: Arc<PinnedHostStats>,
    /// Host-side bounded flight recorder (capture/encode telemetry + 10 Hz waterfall).
    flight: Option<Arc<SessionFlightRecorder>>,
    /// Cancellation-independent cleanup supervisor owning shutdown, abort, fallback release,
    /// display restore, and fault persistence (F-13 Blockers 2–4 & Bug 9).
    supervisor: Arc<ScreenCleanupSupervisor>,
}

impl Drop for ActiveScreenSessionRuntime {
    fn drop(&mut self) {
        self.revoke();
    }
}

impl ActiveScreenSessionRuntime {
    /// Signal the custody task to stop capture, input, and both legs and spawn the
    /// cancellation-independent cleanup supervisor immediately under the state lock.
    fn revoke(&self) {
        if let Some(provider) = &self.replacement {
            provider.cancel();
        }
        self.supervisor.revoke_and_supervise();
    }

    /// Bounded stop (F-13, `<= 3 s`, display restore `<= 2 s`): awaits the cancellation-
    /// independent cleanup supervisor spawned at revocation. Returns every fault; empty means
    /// clean.
    async fn shutdown(self) -> Vec<AbandonedScreenWorker> {
        self.revoke();
        self.supervisor.wait_for_cleanup().await
    }

    fn snapshot(&self) -> ActiveScreenSession {
        let peer_addr = self
            .peer_addr
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .map(|a| a.to_string());
        ActiveScreenSession {
            session_id: self.session_id.clone(),
            peer_daemon_id: self.peer_daemon_id.clone(),
            peer_label: self.peer_label.clone(),
            role: self.role.clone(),
            source_mode: self.source_mode.clone(),
            local_addr: self.local_addr.clone(),
            peer_addr,
            connected: self.connected.load(Ordering::Acquire),
            allow_input: self.allow_input,
            frames_sent: self.stats.frames_sent(),
            bitrate_kbps: self.stats.bitrate_kbps(),
            width: self.stats.width(),
            height: self.stats.height(),
            carrier_tier: self.stats.carrier_tier(),
            is_relayed_low_bandwidth: self.stats.is_relayed_low_bandwidth(),
        }
    }
}

/// Stage of in-flight screen custody work that drops the state lock for async setup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CustodyStage {
    /// `PrepareScreenViewer` binding endpoints and gathering candidates.
    PreparingViewer,
    /// `AcceptScreenOffer` probing, then binding the host legs.
    AcceptingHost,
    /// `CommitScreenViewer` granting or connecting the viewer legs.
    ConnectingViewer,
}

impl CustodyStage {
    /// The stage ends by installing a session into the single active screen slot.
    fn installs_session(self) -> bool {
        matches!(self, Self::AcceptingHost | Self::ConnectingViewer)
    }
}

/// State-side record of one in-flight custody reservation.
struct CustodyReservation {
    stage: CustodyStage,
    session_id: String,
    generation: u64,
    /// Set to `true` when the reservation is fenced, so in-flight awaits abort at once.
    revoke_tx: watch::Sender<bool>,
    /// Dangling once the holder's [`ReservationGuard`] is dropped.
    holder: Weak<()>,
}

/// RAII handle on one custody reservation, taken under the state lock before it is dropped
/// for async setup.
///
/// Dropping the guard ends the reservation. That covers every early return and a request
/// future that is dropped or aborted mid-flight: the guard's liveness handle dies with it,
/// and the fence discards a reservation without a holder before it makes any decision. A
/// dropped future can therefore never leave a reservation that makes the seat `busy`.
/// An install consumes the reservation through [`CustodyFence::claim_install`]; dropping the
/// guard afterwards is harmless.
struct ReservationGuard {
    generation: u64,
    /// Reads `true` (or closes) once the reservation is fenced or released.
    revoked: watch::Receiver<bool>,
    /// Only this guard holds it. The reservation keeps the matching `Weak`.
    _holder: Arc<()>,
}

/// Monotonic custody generation fence over every in-flight screen prepare, accept, and commit.
///
/// Each of those drops the state lock for async setup (probe, bind, gather, dial). Before it
/// does, it takes a reservation with the next generation. A stop fences reservations at once:
/// a targeted stop revokes the reservations for its session, and a seat-wide stop (sleep,
/// yield, shutdown, or `StopScreenSession` without a session id) revokes all of them and
/// raises the watermark. The in-flight work may install or start capture and input only when
/// [`claim_install`](Self::claim_install) (or [`release`](Self::release) for a pending viewer
/// offer) reports under the state lock that the reservation is still live.
///
/// Generations are never reused, so a stale reservation cannot pass for a newer one that
/// reuses its session id. `highest_installed_gen` outlives the active session: an older
/// reservation stays refused after the newer session that overtook it has been taken down.
#[derive(Default)]
struct CustodyFence {
    host_providers: Vec<Weak<SeatHostReplacementProvider>>,
    /// Last issued generation.
    custody_gen: u64,
    /// Seat-wide stop watermark: every generation at or below it is dead.
    fenced_through: u64,
    /// Generation of the newest session ever installed. Never lowered, also not when that
    /// session leaves the active slot.
    highest_installed_gen: u64,
    in_flight: Vec<CustodyReservation>,
}

impl CustodyFence {
    /// Discard reservations whose [`ReservationGuard`] was dropped. Every method that reads
    /// or counts reservations calls this first.
    fn prune_dropped(&mut self) {
        self.in_flight.retain(|r| r.holder.strong_count() > 0);
    }

    /// Reserve `stage` for `session_id` under the next generation.
    fn reserve(&mut self, stage: CustodyStage, session_id: &str) -> ReservationGuard {
        self.prune_dropped();
        self.custody_gen += 1;
        let generation = self.custody_gen;
        let (revoke_tx, revoked) = watch::channel(false);
        let holder = Arc::new(());
        self.in_flight.push(CustodyReservation {
            stage,
            session_id: session_id.to_owned(),
            generation,
            revoke_tx,
            holder: Arc::downgrade(&holder),
        });
        ReservationGuard {
            generation,
            revoked,
            _holder: holder,
        }
    }

    /// The oldest in-flight reservation for `stage`, if any.
    fn in_flight(&mut self, stage: CustodyStage) -> Option<&CustodyReservation> {
        self.prune_dropped();
        self.in_flight.iter().find(|r| r.stage == stage)
    }

    /// In-flight reservations that still have a holder.
    #[cfg(test)]
    fn live_reservations(&mut self) -> usize {
        self.prune_dropped();
        self.in_flight.len()
    }

    /// `token`'s reservation is still in flight and no stop has fenced it.
    fn is_live(&self, token: &ReservationGuard) -> bool {
        token.generation > self.fenced_through
            && self
                .in_flight
                .iter()
                .any(|r| r.generation == token.generation)
    }

    /// End `token`'s reservation (installed, failed, or aborted). Returns whether it was still
    /// live. Releasing twice is harmless: the second call reports `false`.
    fn release(&mut self, token: &ReservationGuard) -> bool {
        let live = self.is_live(token);
        self.in_flight.retain(|r| r.generation != token.generation);
        live
    }

    /// End `token`'s reservation and report whether it may install a session now.
    ///
    /// It may when the reservation is still live and no session of a newer generation was
    /// ever installed. A successful claim records the generation and revokes every older
    /// reservation that would install into the same slot, so none of them can install later,
    /// whatever happens to this session meanwhile.
    fn claim_install(&mut self, token: &ReservationGuard) -> bool {
        if !self.release(token) || token.generation <= self.highest_installed_gen {
            return false;
        }
        let installed = token.generation;
        self.highest_installed_gen = installed;
        self.revoke_where(|r| r.stage.installs_session() && r.generation < installed);
        true
    }

    /// A newer reservation replaces older ones in `stage` (only those for `session_id` when
    /// given). Returns how many were revoked.
    fn supersede(&mut self, stage: CustodyStage, session_id: Option<&str>) -> usize {
        self.prune_dropped();
        self.revoke_where(|r| r.stage == stage && session_id.is_none_or(|sid| r.session_id == sid))
    }

    /// Targeted stop: revoke every in-flight reservation for `session_id`, leaving other
    /// sessions untouched. Returns how many were revoked.
    fn fence_session(&mut self, session_id: &str) -> usize {
        for provider in self.host_providers.iter().filter_map(Weak::upgrade) {
            if provider.session_id == session_id {
                provider.cancel();
            }
        }
        self.prune_dropped();
        self.revoke_where(|r| r.session_id == session_id)
    }

    /// Seat-wide stop: revoke every in-flight reservation and fence every issued generation.
    /// Returns how many were revoked.
    fn fence_all(&mut self) -> usize {
        for provider in self.host_providers.iter().filter_map(Weak::upgrade) {
            provider.cancel();
        }
        self.prune_dropped();
        self.fenced_through = self.custody_gen;
        self.revoke_where(|_| true)
    }

    fn revoke_where(&mut self, mut dead: impl FnMut(&CustodyReservation) -> bool) -> usize {
        let before = self.in_flight.len();
        self.in_flight.retain(|r| {
            if dead(r) {
                let _ = r.revoke_tx.send(true);
                false
            } else {
                true
            }
        });
        before - self.in_flight.len()
    }
}

/// Clean result for custody work that a stop, sleep, or yield fenced while it was in flight.
fn custody_fenced(doing: &str) -> Reject {
    (
        "cancelled",
        format!("screen session was stopped while {doing}"),
    )
}

/// A screen session id that a stop named, or whose session left the active slot.
fn session_retired(session_id: &str) -> Reject {
    (
        "session_retired",
        format!(
            "screen session {session_id} was stopped or has ended; a new session needs a new session id"
        ),
    )
}

/// A screen session id that already belongs to a different offer on this seat.
fn session_id_in_use(session_id: &str) -> Reject {
    (
        "session_id_in_use",
        format!(
            "screen session id {session_id} already belongs to another offer on this seat; a new session needs a new session id"
        ),
    )
}

/// Which handshake a received offer belongs to (part of its ledger identity).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IncomingOfferKind {
    Kvm,
    Screen,
}

/// The fields of a received offer that decide its lifetime.
struct IncomingOffer<'a> {
    kind: IncomingOfferKind,
    session_id: &'a str,
    /// Per-offer nonce: the screen `session_binding_token`, or the KVM sender node id.
    nonce: &'a str,
    expires_at_unix_s: u64,
    ttl_secs: u64,
}

/// Ledger identity and lifetime fields of a received KVM offer.
fn kvm_offer_lease(offer: &SeatOffer) -> IncomingOffer<'_> {
    IncomingOffer {
        kind: IncomingOfferKind::Kvm,
        session_id: &offer.session_id,
        nonce: &offer.sender_node_id,
        expires_at_unix_s: offer.expires_at_unix_s,
        ttl_secs: offer.ttl_secs,
    }
}

/// Ledger identity and lifetime fields of a received screen offer.
fn screen_offer_lease(offer: &ScreenShareOffer) -> IncomingOffer<'_> {
    IncomingOffer {
        kind: IncomingOfferKind::Screen,
        session_id: &offer.session_id,
        nonce: &offer.session_binding_token,
        expires_at_unix_s: offer.expires_at_unix_s,
        ttl_secs: offer.ttl_secs,
    }
}

/// One received offer's lifetime, bound to the local monotonic clock at first receipt.
struct IncomingOfferLease {
    kind: IncomingOfferKind,
    session_id: String,
    nonce: String,
    /// The offer is dead once the monotonic clock reaches this instant.
    deadline: Instant,
    /// The entry may be evicted for a new offer only once the monotonic clock reaches this
    /// instant.
    retain_until: Instant,
    /// The offer was live at its first receipt (as opposed to first seen already expired).
    admitted_live: bool,
}

/// Why the ledger refused a received offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OfferRefused {
    /// The offer is past its wall-clock or its locally bound monotonic lifetime.
    Expired,
    /// The ledger is full of offers still inside their retention window, so a new offer
    /// cannot be tracked. Refusing it keeps every tracked offer's replay protection.
    LedgerFull,
}

/// The `SeatResponse::Error` for a ledger refusal.
fn offer_refusal(kind: IncomingOfferKind, refused: OfferRefused) -> Reject {
    let what = match kind {
        IncomingOfferKind::Kvm => "seat offer",
        IncomingOfferKind::Screen => "screen offer",
    };
    match refused {
        OfferRefused::Expired => ("expired_offer", format!("{what} expired before acceptance")),
        OfferRefused::LedgerFull => (
            "busy",
            format!(
                "too many recent offers are still inside their replay-protection window; retry the {what} shortly"
            ),
        ),
    }
}

/// Wall-clock lifetime left in an offer, with [`OFFER_CLOCK_SKEW_SECS`] tolerance for the
/// sender's clock. `None` once it has expired.
///
/// An unset expiry (`0`) never expires on the wall clock: only the local monotonic bound
/// ends such an offer, and the ledger keeps it for [`MAX_OFFER_RETENTION`].
fn offer_wall_remaining(expires_at_unix_s: u64, wall_now_unix_s: u64) -> Option<Duration> {
    if expires_at_unix_s == 0 {
        return Some(MAX_BOUNDED_OFFER_TTL);
    }
    let limit = expires_at_unix_s.saturating_add(OFFER_CLOCK_SKEW_SECS);
    (wall_now_unix_s <= limit).then(|| Duration::from_secs(limit - wall_now_unix_s))
}

/// How long the ledger must remember an offer after its first receipt.
///
/// - An offer with a wall-clock expiry: for as long as an unstepped wall clock would still
///   accept it, and never less than [`OFFER_REPLAY_RETENTION`] nor more than
///   [`MAX_OFFER_RETENTION`]. An offer first seen already expired gets the minimum.
/// - An offer without a wall-clock expiry: [`MAX_OFFER_RETENTION`], because the wall clock
///   never ends it.
fn offer_retention(expires_at_unix_s: u64, wall_remaining: Option<Duration>) -> Duration {
    if expires_at_unix_s == 0 {
        return MAX_OFFER_RETENTION;
    }
    wall_remaining
        .unwrap_or(Duration::ZERO)
        .clamp(OFFER_REPLAY_RETENTION, MAX_OFFER_RETENTION)
}

/// Monotonic, bounded expiry for received offers.
///
/// The wire carries only the sender's wall clock (`expires_at_unix_s`), so the first receipt
/// is judged against the local wall clock with skew tolerance. From then on the offer lives
/// only until `first receipt + min(wall remaining, declared TTL, MAX_BOUNDED_OFFER_TTL)` on
/// the local monotonic clock. A backward wall-clock step can neither extend an offer nor
/// revive an expired one; a forward step can only end it early. Monotonic timestamps never
/// leave this process and are never compared across machines.
///
/// Retention policy: every offer, live or expired at first sight, stays tracked for at least
/// [`offer_retention`] of monotonic time after its first receipt. Inside that window it is
/// never evicted, so a replay is always judged against the recorded lifetime. The ledger holds
/// at most [`MAX_TRACKED_INCOMING_OFFERS`] entries. When it is full, the oldest entry past its
/// window makes room; when none is, a new offer is refused ([`OfferRefused::LedgerFull`])
/// and nothing is evicted. An entry past its window is forgotten only under that pressure.
///
/// Limits: replay protection is bounded by the retention window. After it, an offer that an
/// honest wall clock still accepts (an unset expiry, or an expiry more than
/// [`MAX_OFFER_RETENTION`] ahead) is admitted as new with a fresh bounded lifetime, and a
/// backward wall-clock step larger than the offer's age can revive a forgotten one. An offer
/// first seen already expired while the ledger is saturated is refused but cannot be
/// recorded.
#[derive(Default)]
struct IncomingOfferLedger {
    leases: VecDeque<IncomingOfferLease>,
}

impl IncomingOfferLedger {
    fn position(&self, offer: &IncomingOffer<'_>) -> Option<usize> {
        self.leases.iter().position(|l| {
            l.kind == offer.kind && l.session_id == offer.session_id && l.nonce == offer.nonce
        })
    }

    /// Judge a lease that was bound at an earlier receipt: its lifetime can only shrink.
    fn judge_known(
        lease: &mut IncomingOfferLease,
        wall_remaining: Option<Duration>,
        now: Instant,
    ) -> Result<Instant, OfferRefused> {
        if wall_remaining.is_none() || now >= lease.deadline {
            lease.deadline = lease.deadline.min(now);
            return Err(OfferRefused::Expired);
        }
        Ok(lease.deadline)
    }

    /// Judge `offer` at wall time `wall_now_unix_s` and monotonic time `now`, recording the
    /// verdict. Returns the monotonic deadline of a live offer.
    fn admit(
        &mut self,
        offer: &IncomingOffer<'_>,
        wall_now_unix_s: u64,
        now: Instant,
    ) -> Result<Instant, OfferRefused> {
        let wall_remaining = offer_wall_remaining(offer.expires_at_unix_s, wall_now_unix_s);
        if let Some(i) = self.position(offer) {
            return Self::judge_known(&mut self.leases[i], wall_remaining, now);
        }
        // First receipt. An already expired offer is recorded too, so a later backward
        // wall-clock step cannot revive it.
        let declared_ttl = Duration::from_secs(offer.ttl_secs.clamp(5, MAX_BOUNDED_OFFER_TTL_SECS));
        let live_until = wall_remaining
            .map(|remaining| now + remaining.min(declared_ttl).min(MAX_BOUNDED_OFFER_TTL));
        if self.leases.len() >= MAX_TRACKED_INCOMING_OFFERS && !self.evict_past_retention(now) {
            // Saturated with entries that are all inside their retention window: fail closed
            // without evicting one of them.
            return Err(if live_until.is_some() {
                OfferRefused::LedgerFull
            } else {
                OfferRefused::Expired
            });
        }
        self.leases.push_back(IncomingOfferLease {
            kind: offer.kind,
            session_id: offer.session_id.to_owned(),
            nonce: offer.nonce.to_owned(),
            deadline: live_until.unwrap_or(now),
            retain_until: now + offer_retention(offer.expires_at_unix_s, wall_remaining),
            admitted_live: live_until.is_some(),
        });
        live_until.ok_or(OfferRefused::Expired)
    }

    /// Judge an already admitted `offer` again, against its recorded lease and the current
    /// wall clock. In-flight work calls this under the state lock right before it starts or
    /// installs anything, instead of trusting a deadline it copied before it paused. An
    /// offer without a lease fails closed.
    fn revalidate(
        &mut self,
        offer: &IncomingOffer<'_>,
        wall_now_unix_s: u64,
        now: Instant,
    ) -> Result<(), OfferRefused> {
        let wall_remaining = offer_wall_remaining(offer.expires_at_unix_s, wall_now_unix_s);
        let Some(i) = self.position(offer) else {
            return Err(OfferRefused::Expired);
        };
        Self::judge_known(&mut self.leases[i], wall_remaining, now).map(|_| ())
    }

    /// A different offer of the same kind was admitted live under `offer`'s session id and
    /// is still tracked.
    fn bound_to_other_offer(&self, offer: &IncomingOffer<'_>) -> bool {
        self.leases.iter().any(|l| {
            l.admitted_live
                && l.kind == offer.kind
                && l.session_id == offer.session_id
                && l.nonce != offer.nonce
        })
    }

    /// Drop the oldest entry that is past its retention window. Returns whether one was.
    fn evict_past_retention(&mut self, now: Instant) -> bool {
        let evictable = self.leases.iter().position(|l| now >= l.retain_until);
        evictable.is_some_and(|i| self.leases.remove(i).is_some())
    }
}

/// Screen session ids that may not be used again on this seat (see the session id contract
/// on [`SeatService::handle_stop_screen_session`]).
///
/// Holds one keyed 64-bit hash per id, so memory stays bounded whatever the id length. A hash
/// collision can only refuse a fresh id; it can never admit a retired one. The newest
/// [`MAX_RETIRED_SCREEN_SESSIONS`] ids are remembered for the lifetime of the process.
struct RetiredSessionIds {
    keys: RandomState,
    ids: VecDeque<u64>,
}

impl RetiredSessionIds {
    fn new() -> Self {
        Self {
            keys: RandomState::new(),
            ids: VecDeque::new(),
        }
    }

    fn key(&self, session_id: &str) -> u64 {
        self.keys.hash_one(session_id)
    }

    fn retire(&mut self, session_id: &str) {
        let key = self.key(session_id);
        if self.ids.contains(&key) {
            return;
        }
        if self.ids.len() >= MAX_RETIRED_SCREEN_SESSIONS {
            self.ids.pop_front();
        }
        self.ids.push_back(key);
    }

    fn contains(&self, session_id: &str) -> bool {
        self.ids.contains(&self.key(session_id))
    }
}

/// How many devices may view this seat at once.
const MAX_SCREEN_VIEWERS: usize = 4;

struct SeatState {
    pending_sender: Option<PendingSenderOffer>,
    active: Option<ActiveSession>,
    pending_screen_viewer: Option<PendingScreenViewerOffer>,
    /// Fence over in-flight screen custody: the accepting host session, the connecting viewer
    /// session, and pending viewer offers being prepared.
    custody: CustodyFence,
    /// The first active screen session, and the only one a viewer role may use. While any
    /// session is active this slot is filled: the next one moves up when it empties.
    active_screen: Option<ActiveScreenSessionRuntime>,
    /// Further host sessions, for other devices viewing this seat at the same time.
    more_screens: Vec<ActiveScreenSessionRuntime>,
    /// Screen session ids that a stop named or whose session left the active slot.
    retired_screen_sessions: RetiredSessionIds,
    last_logs: Vec<String>,
    /// Most recent host flight recorder (kept after the session ends for export).
    last_flight: Option<(String, Arc<SessionFlightRecorder>)>,
    /// Monotonic lifetimes of received KVM and screen offers.
    incoming_offers: IncomingOfferLedger,
}

impl SeatState {
    /// U3 only continues an existing host grant. Seat-wide sleep and lockdown
    /// fence all preceding generations before asynchronous teardown starts.
    fn verify_same_generation_grant(
        &self,
        session_id: &str,
        custody_gen: u64,
    ) -> Result<(), String> {
        if let Some(active) = self.screen(session_id)
            && active.role == "host"
            && active.custody_gen == custody_gen
            && custody_gen > self.custody.fenced_through
            && !self.retired_screen_sessions.contains(session_id)
            && active.running.load(Ordering::Acquire)
            && active.connected.load(Ordering::Acquire)
            && !active.supervisor.cleanup_started.load(Ordering::Acquire)
            && !*active.supervisor.shutdown_tx.borrow()
        {
            return Ok(());
        }
        Err("screen host grant is no longer active".into())
    }

    /// Final custody gate, called under the state lock right before a screen session is
    /// spawned and installed. Ends `token`'s reservation and reports whether the install may
    /// go ahead: the reservation must still be live, and no session from a newer generation
    /// may be active or may ever have been installed (see [`CustodyFence::claim_install`]).
    fn claim_screen_install(&mut self, token: &ReservationGuard) -> bool {
        if self.screens().all(|a| a.custody_gen <= token.generation) {
            self.custody.claim_install(token)
        } else {
            self.custody.release(token);
            false
        }
    }

    fn screens(&self) -> impl Iterator<Item = &ActiveScreenSessionRuntime> {
        self.active_screen.iter().chain(&self.more_screens)
    }

    fn screen(&self, session_id: &str) -> Option<&ActiveScreenSessionRuntime> {
        self.screens().find(|s| s.session_id == session_id)
    }

    /// Take every active screen session. Each revocation is signalled here, under the state
    /// lock, so capture and input stop before the caller awaits anything. A session's id is
    /// retired unless `successor` continues it.
    fn take_screens(&mut self, successor: Option<&str>) -> Vec<ActiveScreenSessionRuntime> {
        let taken: Vec<_> = self
            .active_screen
            .take()
            .into_iter()
            .chain(self.more_screens.drain(..))
            .collect();
        for prev in &taken {
            self.displace(prev, successor);
        }
        taken
    }

    /// Take the one active screen session `session_id`, revoked as in [`Self::take_screens`].
    fn take_screen(&mut self, session_id: &str) -> Option<ActiveScreenSessionRuntime> {
        let prev = if self
            .active_screen
            .as_ref()
            .is_some_and(|s| s.session_id == session_id)
        {
            self.active_screen.take()
        } else {
            let at = self
                .more_screens
                .iter()
                .position(|s| s.session_id == session_id)?;
            Some(self.more_screens.remove(at))
        }?;
        self.fill_first_screen();
        self.displace(&prev, None);
        Some(prev)
    }

    fn fill_first_screen(&mut self) {
        if self.active_screen.is_none() && !self.more_screens.is_empty() {
            self.active_screen = Some(self.more_screens.remove(0));
        }
    }

    /// Install `session` and return the one it displaced, already revoked. A host session takes
    /// the place of an earlier one under its own id, else joins the others. A viewer session
    /// needs the seat to itself and displaces the first; its commit has ended the rest. A
    /// displaced session under another id has that id retired.
    fn install_screen(
        &mut self,
        session: ActiveScreenSessionRuntime,
    ) -> Option<ActiveScreenSessionRuntime> {
        self.custody.host_providers.retain(|p| p.strong_count() > 0);
        self.custody
            .host_providers
            .extend(session.replacement.as_ref().map(Arc::downgrade));
        let successor = session.session_id.clone();
        let successor_is_host = session.role == "host";
        let prev = if successor_is_host
            && let Some(same) = self
                .more_screens
                .iter_mut()
                .find(|s| s.session_id == successor)
        {
            std::mem::replace(same, session)
        } else if successor_is_host
            && self
                .active_screen
                .as_ref()
                .is_some_and(|s| s.role == "host" && s.session_id != successor)
        {
            self.more_screens.push(session);
            return None;
        } else {
            self.active_screen.replace(session)?
        };
        if successor_is_host && let Some(ref restore) = prev.supervisor.display_restore {
            restore.mark_revoked();
        }
        self.displace(&prev, Some(&successor));
        Some(prev)
    }

    fn displace(&mut self, prev: &ActiveScreenSessionRuntime, successor: Option<&str>) {
        prev.revoke();
        if successor != Some(prev.session_id.as_str()) {
            self.retired_screen_sessions.retire(&prev.session_id);
        }
    }

    /// Reap active screen sessions whose task has already finished. Natural completion
    /// already persisted faults via its [`ScreenCleanupSupervisor`]; calling `take_screen`
    /// also revokes/supervises any synthetic task that exited without running natural cleanup.
    fn reap_finished_screens(&mut self) {
        let finished: Vec<String> = self
            .screens()
            .filter(|s| !s.running.load(Ordering::Acquire))
            .map(|s| s.session_id.clone())
            .collect();
        for session_id in finished {
            let _ = self.take_screen(&session_id);
        }
    }
}

/// Where a test can pause in-flight custody work.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CustodyCheckpoint {
    /// The pending viewer offer is built; the final locked install is next.
    PrepareBeforeInstall,
    /// The screen offer is admitted and its custody reserved; permission and source probing
    /// is next.
    HostAfterAdmission,
    /// The host legs are bound; the final locked spawn and install is next.
    HostBeforeInstall,
    /// The agent-owned viewer is about to establish its legs.
    ViewerBeforeConnect,
    /// The viewer legs are granted or connected; the final locked install is next.
    ViewerBeforeInstall,
    /// `shutdown_active` fenced and revoked everything under the state lock; the KVM and
    /// screen teardown is next.
    ShutdownBeforeTeardown,
    /// KVM accept: the previous engine is torn down; the receiver start is next.
    KvmBeforeStart,
    /// KVM accept: the receiver is started; the final locked install is next.
    KvmBeforeInstall,
}

/// One-shot test barrier: reports the first arrival at a checkpoint and can hold it there.
#[cfg(test)]
struct CustodyBarrier {
    at: CustodyCheckpoint,
    /// Hold the arrival until `release_rx` reads `true`; otherwise only report it.
    hold: bool,
    armed: AtomicBool,
    reached_tx: mpsc::UnboundedSender<()>,
    release_rx: watch::Receiver<bool>,
}

#[cfg(test)]
impl CustodyBarrier {
    async fn pass(&self, at: CustodyCheckpoint) {
        if at != self.at || !self.armed.swap(false, Ordering::AcqRel) {
            return;
        }
        let _ = self.reached_tx.send(());
        if self.hold {
            let mut release = self.release_rx.clone();
            wait_for_shutdown(&mut release).await;
        }
    }
}

struct CachedProbe {
    at: Instant,
    permissions: plugged_in_protocol::PermissionReport,
    topology: plugged_in_protocol::DisplayTopology,
}

/// Decoded `SeatRequest::PrepareScreenViewer` arguments.
struct PrepareScreenViewerArgs {
    session_id: String,
    peer_daemon_id: Option<String>,
    peer_label: String,
    source_mode: String,
    allow_input: bool,
    permissions: Option<ScreenPermission>,
    pin_scheme: PinScheme,
    viewer_node_id: Option<String>,
    viewer_media_node_id: Option<String>,
    direction: ScreenDialDirection,
    control_candidates: Vec<CandidateAddr>,
    media_candidates: Vec<CandidateAddr>,
    max_fps: Option<u32>,
    requested_width: Option<u32>,
    requested_height: Option<u32>,
    video_chroma: Option<VideoChromaCapabilities>,
}

/// `(error code, message)` returned as `SeatResponse::Error` (kept small for `Result`).
type Reject = (&'static str, String);

fn reject((code, message): Reject) -> SeatResponse {
    SeatResponse::Error {
        code: code.into(),
        message,
    }
}

fn error_response(code: &'static str, message: impl Into<String>) -> SeatResponse {
    reject((code, message.into()))
}

/// Pin scheme every KVM and screen session must use (ADR-005 `W3-01`): SHA-256 over the
/// `ML-DSA-65` RFC 7250 Raw Public Key `SubjectPublicKeyInfo`.
const ACTIVE_PIN_SCHEME: PinScheme = PinScheme::SpkiDerSha256V2;

/// Fails closed on any pin scheme other than [`ACTIVE_PIN_SCHEME`], including the retired
/// X.509 `cert-v1` scheme the transport no longer verifies.
fn require_active_pin_scheme(scheme: PinScheme) -> Result<(), Reject> {
    if scheme == ACTIVE_PIN_SCHEME {
        return Ok(());
    }
    Err((
        "unsupported_pin_scheme",
        format!(
            "pin scheme {} is retired; ML-DSA-65 RPK ({}) is required",
            scheme.prefix(),
            ACTIVE_PIN_SCHEME.prefix()
        ),
    ))
}

type OrderedCandidates = Vec<(SocketAddr, PathKind)>;

/// Validated v2 screen-offer fields the host needs after [`validate_screen_offer`].
struct ValidatedScreenOffer {
    expected_viewer_control: NodeId,
    expected_viewer_media: NodeId,
    source_mode: String,
    requested_interactive: bool,
}

/// Single-owner graphical seat runtime holding [`SeatLease`] for its lifetime.
pub struct SeatService {
    lease: Arc<SeatLease>,
    options: SeatOptions,
    host_name: String,
    state: AsyncMutex<SeatState>,
    probe_cache: Mutex<Option<CachedProbe>>,
    shutdown_tx: watch::Sender<bool>,
    injector_factory: Option<InjectorFactory>,
    portal_attachment_factory: Mutex<Option<PortalAttachmentFactory>>,
    static_tile_rx_factory: Mutex<Option<StaticTileRxFactory>>,
    /// Effective `seat.sock` peer policy, resolved once in [`SeatService::new`].
    auth_policy: SeatAuthPolicy,
    power: Option<Arc<PowerCoordinator>>,
    /// Interface snapshots for candidate gathering, plus network-change rebinds of every
    /// KVM / pinned screen endpoint. `None` falls back to [`NetworkCoordinator::system`] for
    /// gathering and skips rebind wiring.
    network: Option<Arc<NetworkCoordinator>>,
    display_restore_hook: Option<DisplayRestoreHook>,
    control_floor: Arc<ControlFloor>,
    /// Shared bounded sink of screen/seat teardown faults surfaced in `Status` (F-13).
    fault_sink: Arc<SeatFaultSink>,
    /// Shared bounded sink of rate-limited unauthorized `seat.sock` peer rejections surfaced in
    /// `Status` (`recent_logs`).
    peer_rejection_sink: Arc<PeerRejectionSink>,
    /// Shared generation + abandoned-op fence protecting successor sessions from wedged OS calls
    /// (F-13 Blocker 3).
    resource_fence: Arc<SeatResourceFence>,
    /// Test seam: pauses in-flight custody work at a [`CustodyCheckpoint`].
    #[cfg(test)]
    custody_barrier: Mutex<Option<Arc<CustodyBarrier>>>,
    /// Test seam: when non-zero, the wall clock that received offers are judged against.
    #[cfg(test)]
    test_wall_unix_s: std::sync::atomic::AtomicU64,
}

impl SeatService {
    /// Build the seat runtime. The effective [`SeatAuthPolicy`] is resolved here exactly once:
    /// `options.auth_policy` verbatim, else derived from `options.enforce_peer_allowlist`.
    #[must_use]
    pub fn new(lease: SeatLease, options: SeatOptions) -> Self {
        plugged_in_session::prewarm_platform_encoder_async();
        let (shutdown_tx, _) = watch::channel(false);
        let auth_policy = options
            .auth_policy
            .clone()
            .unwrap_or_else(|| resolve_auth_policy_for_allowlist(options.enforce_peer_allowlist));
        Self {
            lease: Arc::new(lease),
            options,
            host_name: detect_host_name(),
            state: AsyncMutex::new(SeatState {
                pending_sender: None,
                active: None,
                pending_screen_viewer: None,
                custody: CustodyFence::default(),
                active_screen: None,
                more_screens: Vec::new(),
                retired_screen_sessions: RetiredSessionIds::new(),
                last_logs: Vec::new(),
                last_flight: None,
                incoming_offers: IncomingOfferLedger::default(),
            }),
            probe_cache: Mutex::new(None),
            shutdown_tx,
            injector_factory: None,
            portal_attachment_factory: Mutex::new(None),
            static_tile_rx_factory: Mutex::new(None),
            auth_policy,
            power: None,
            network: None,
            display_restore_hook: None,
            control_floor: Arc::default(),
            fault_sink: Arc::new(SeatFaultSink::default()),
            peer_rejection_sink: Arc::new(PeerRejectionSink::default()),
            resource_fence: Arc::new(SeatResourceFence::default()),
            #[cfg(test)]
            custody_barrier: Mutex::new(None),
            #[cfg(test)]
            test_wall_unix_s: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// The immutable `seat.sock` peer authorization policy resolved at startup.
    #[must_use]
    pub fn auth_policy(&self) -> &SeatAuthPolicy {
        &self.auth_policy
    }

    /// Record a rate-limited unauthorized peer rejection alert for `Status` (`recent_logs`).
    fn record_peer_rejection(&self, line: String) {
        self.peer_rejection_sink.push(line);
    }

    /// Attach a process [`PowerCoordinator`]: KVM and pinned screen sessions receive it, and
    /// [`serve_seat_unix`] tears active sessions down before acknowledging system sleep.
    #[must_use]
    pub fn with_power_coordinator(mut self, power: Arc<PowerCoordinator>) -> Self {
        self.power = Some(power);
        self
    }

    /// The attached [`PowerCoordinator`], if any.
    #[must_use]
    pub fn power_coordinator(&self) -> Option<&Arc<PowerCoordinator>> {
        self.power.as_ref()
    }

    /// Attach a process [`NetworkCoordinator`]: local candidates are gathered from its interface
    /// snapshots, and KVM and pinned screen sessions rebind their endpoints on network changes.
    #[must_use]
    pub fn with_network_coordinator(mut self, network: Arc<NetworkCoordinator>) -> Self {
        self.network = Some(network);
        self
    }

    /// The attached [`NetworkCoordinator`], if any.
    #[must_use]
    pub fn network_coordinator(&self) -> Option<&Arc<NetworkCoordinator>> {
        self.network.as_ref()
    }

    /// Run `hook` after each pinned host streamer exits and on every
    /// [`shutdown_active`](Self::shutdown_active) to restore a session-applied display mode.
    #[must_use]
    pub fn with_display_restore_hook(mut self, hook: DisplayRestoreHook) -> Self {
        self.display_restore_hook = Some(hook);
        self
    }

    /// Use `factory` to build the host-side [`InputInjector`] for every `Interactive` screen
    /// session (takes precedence over OS / noop injection). `ViewOnly` sessions never call it.
    #[must_use]
    pub fn with_custom_injector_factory(mut self, factory: InjectorFactory) -> Self {
        self.injector_factory = Some(factory);
        self
    }

    /// Attach a [`PortalAttachmentFactory`] so seat-mediated host screen sessions wire live
    /// Phase 3B/3D zero-reencode HEVC portals and direct input bypass (R41 H6).
    #[must_use]
    pub fn with_portal_attachment_factory(self, factory: PortalAttachmentFactory) -> Self {
        self.set_portal_attachment_factory(Some(factory));
        self
    }

    /// Dynamically install or clear the [`PortalAttachmentFactory`] used by newly accepted
    /// seat-mediated host screen sessions.
    pub fn set_portal_attachment_factory(&self, factory: Option<PortalAttachmentFactory>) {
        *self
            .portal_attachment_factory
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = factory;
    }

    /// Attach an external [`StaticTileRxFactory`] supplying Phase 4A `MAGIC_RTIL` static tile
    /// payloads for seat-mediated host screen sessions (overrides the built-in automatic
    /// encoder static-tile producer when returning `Some`).
    #[must_use]
    pub fn with_static_tile_rx_factory(self, factory: StaticTileRxFactory) -> Self {
        self.set_static_tile_rx_factory(Some(factory));
        self
    }

    /// Dynamically install or clear the [`StaticTileRxFactory`] used by newly accepted
    /// seat-mediated host screen sessions.
    pub fn set_static_tile_rx_factory(&self, factory: Option<StaticTileRxFactory>) {
        *self
            .static_tile_rx_factory
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = factory;
    }

    fn probe_cached(
        &self,
        force_refresh: bool,
    ) -> (
        plugged_in_protocol::PermissionReport,
        plugged_in_protocol::DisplayTopology,
    ) {
        if !force_refresh
            && let Ok(guard) = self.probe_cache.lock()
            && let Some(ref cached) = *guard
            && cached.at.elapsed() < PROBE_CACHE_TTL
        {
            return (cached.permissions.clone(), cached.topology.clone());
        }
        let permissions = probe_permissions();
        let topology = native_display_topology();
        if let Ok(mut guard) = self.probe_cache.lock() {
            *guard = Some(CachedProbe {
                at: Instant::now(),
                permissions: permissions.clone(),
                topology: topology.clone(),
            });
        }
        (permissions, topology)
    }

    /// `127.0.0.1` when `loopback_only`, else the widest wildcard: `[::]` with
    /// `IPV6_V6ONLY = false` when the OS supports dual-stack sockets, otherwise `0.0.0.0`.
    fn bind_ip(&self) -> IpAddr {
        if self.options.loopback_only {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            preferred_wildcard_bind_ip()
        }
    }

    /// Candidates a remote peer may learn for `peer`'s bound socket (gathered, then gated).
    async fn candidates_for_peer(&self, peer: &QuicPeer) -> Vec<CandidateAddr> {
        let gathered =
            gather_candidates_for_peer(peer, self.options.loopback_only, self.network.as_deref())
                .await;
        advertisable_candidates(gathered, self.options.loopback_only)
    }

    /// Reuse one fresh, policy-filtered snapshot only for equivalent bindings.
    /// VO and VI still own independent sockets and advertise their own ports.
    async fn paired_candidates(
        &self,
        control: &QuicPeer,
        media: &QuicPeer,
    ) -> (Vec<CandidateAddr>, Vec<CandidateAddr>) {
        let ctrl = self.candidates_for_peer(control).await;
        let vi = match (control.local_addr(), media.local_addr()) {
            (Ok(c), Ok(m))
                if c.ip() == m.ip()
                    && c.ip().is_unspecified()
                    && c.port() != 0
                    && m.port() != 0
                    && control.socket_family() == media.socket_family() =>
            {
                let mut candidates = ctrl.clone();
                for candidate in &mut candidates {
                    candidate.addr.set_port(m.port());
                }
                candidates
            }
            // Specific binds skip discovery and must advertise only their own IP.
            _ => self.candidates_for_peer(media).await,
        };
        (ctrl, vi)
    }

    /// Candidates a remote peer may learn for a socket bound at `bound` (gathered, then gated).
    async fn candidates_for_bound_addr(&self, bound: Option<SocketAddr>) -> Vec<CandidateAddr> {
        let Some(bound) = bound.filter(|a| a.port() != 0) else {
            return Vec::new();
        };
        let gathered = gather_local_candidates(
            bound.port(),
            bound_socket_family(bound),
            self.options.loopback_only,
            self.network.as_deref(),
        )
        .await;
        advertisable_candidates(gathered, self.options.loopback_only)
    }

    /// `token`'s reservation is still live. Use between async setup steps to stop early; the
    /// authoritative check is [`SeatState::claim_screen_install`] under the install lock.
    async fn custody_live(&self, token: &ReservationGuard) -> bool {
        self.state.lock().await.custody.is_live(token)
    }

    /// The wall clock that received offers are judged against.
    fn wall_now_unix_secs(&self) -> u64 {
        #[cfg(test)]
        {
            let forced = self.test_wall_unix_s.load(Ordering::Acquire);
            if forced != 0 {
                return forced;
            }
        }
        now_unix_secs()
    }

    /// Pause at `at` when a test armed a [`CustodyBarrier`] for it.
    #[cfg(test)]
    async fn custody_checkpoint(&self, at: CustodyCheckpoint) {
        let barrier = self
            .custody_barrier
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(barrier) = barrier {
            barrier.pass(at).await;
        }
    }

    /// Bind a received offer's lifetime to the local monotonic clock (see
    /// [`IncomingOfferLedger`]). Succeeds while the offer is live.
    async fn admit_incoming_offer(&self, offer: &IncomingOffer<'_>) -> Result<(), Reject> {
        let wall_now = self.wall_now_unix_secs();
        let mut st = self.state.lock().await;
        st.incoming_offers
            .admit(offer, wall_now, Instant::now())
            .map(|_| ())
            .map_err(|refused| offer_refusal(offer.kind, refused))
    }

    /// Judge an already admitted offer again, against its ledger entry and the current wall
    /// clock (see [`IncomingOfferLedger::revalidate`]).
    async fn revalidate_incoming_offer(&self, offer: &IncomingOffer<'_>) -> Result<(), Reject> {
        let wall_now = self.wall_now_unix_secs();
        let mut st = self.state.lock().await;
        st.incoming_offers
            .revalidate(offer, wall_now, Instant::now())
            .map_err(|refused| offer_refusal(offer.kind, refused))
    }

    #[must_use]
    pub fn shutdown_sender(&self) -> watch::Sender<bool> {
        self.shutdown_tx.clone()
    }

    #[must_use]
    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    /// Check host custody under the same lock used for stop and replacement.
    pub async fn verify_same_generation_grant(
        &self,
        session_id: &str,
        custody_gen: u64,
    ) -> Result<(), String> {
        self.state
            .lock()
            .await
            .verify_same_generation_grant(session_id, custody_gen)
    }

    /// Gracefully stop any active KVM or screen-sharing session (releasing held keys &
    /// restoring local focus), then run the display restore hook (if configured).
    ///
    /// Also fences every in-flight screen prepare, accept, and commit, so none of them can
    /// install or start capture and input after this seat-wide stop (sleep, yield, shutdown).
    ///
    /// Everything that revokes screen custody happens in one critical section, before
    /// anything is awaited: the fence watermark is raised and the active screen session's
    /// shutdown is signalled under the state lock. The KVM engine and the screen task are
    /// then joined outside the lock, side by side, so a slow KVM teardown cannot keep capture
    /// or input running.
    pub async fn shutdown_active(&self) {
        let shutdown_started = Instant::now();
        let deadline = tokio::time::Instant::now() + SEAT_SHUTDOWN_DEADLINE;
        let (prev_kvm, prev_screens) = {
            let mut st = self.state.lock().await;
            st.custody.fence_all();
            st.pending_sender = None;
            st.pending_screen_viewer = None;
            let prev_screens = st.take_screens(None);
            (st.active.take(), prev_screens)
        };

        #[cfg(test)]
        self.custody_checkpoint(CustodyCheckpoint::ShutdownBeforeTeardown)
            .await;

        let has_session_restore = prev_screens
            .iter()
            .any(|s| s.supervisor.display_restore.is_some());
        let standalone_restore = if !has_session_restore {
            self.display_restore_hook.clone().map(|hook| {
                SessionDisplayRestore::new(
                    hook,
                    Arc::clone(&self.resource_fence),
                    self.resource_fence.current_display_gen(),
                )
            })
        } else {
            None
        };

        // F-13 Blocker 5: enforce ONE shared absolute deadline (`2_750 ms <= 3 s`) across KVM
        // shutdown, screen shutdown, and standalone display restore so a hung KVM shutdown can
        // NEVER stall `shutdown_active()` or prevent display restore from running.
        let kvm_teardown = async {
            let active = prev_kvm?;
            let kvm_session_id = active.session_id.clone();
            let kvm_started = active.started_at;
            let host = Arc::clone(&active.host);
            let engine = active.engine;
            #[cfg(test)]
            let custom_shutdown = active.test_shutdown;

            let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
            let kvm_task = tokio::spawn(async move {
                #[cfg(test)]
                if let Some(fut) = custom_shutdown {
                    let _keep_engine = engine;
                    fut.await;
                    let _ = done_tx.send(());
                    return;
                }
                let _ = engine.shutdown().await;
                let _ = done_tx.send(());
            });

            let res = tokio::time::timeout_at(deadline, done_rx).await;
            let logs = host.recent_logs();
            self.state.lock().await.last_logs = logs;
            match res {
                Ok(Ok(())) => None,
                Ok(Err(_)) => Some(AbandonedScreenWorker {
                    session_id: kvm_session_id,
                    name: "plugged-in-seat-kvm-engine".into(),
                    age: kvm_started.elapsed(),
                    detached: false,
                    detail: "KVM shutdown task panicked or terminated unexpectedly".into(),
                }),
                Err(_) => {
                    kvm_task.abort();
                    Some(AbandonedScreenWorker {
                        session_id: kvm_session_id,
                        name: "plugged-in-seat-kvm-engine".into(),
                        age: kvm_started.elapsed(),
                        detached: true,
                        detail: format!(
                            "KVM shutdown timed out after {} ms; detached",
                            shutdown_started.elapsed().as_millis()
                        ),
                    })
                }
            }
        };

        // Every session was revoked under the lock above, so they wind down side by side.
        let screen_teardown = async {
            for screen in prev_screens {
                let sid = screen.session_id.clone();
                let started_at = screen.supervisor.started_at;
                if tokio::time::timeout_at(deadline, screen.shutdown())
                    .await
                    .is_err()
                {
                    let fault = AbandonedScreenWorker {
                        session_id: sid,
                        name: "plugged-in-seat-screen-shutdown".into(),
                        age: started_at.elapsed(),
                        detached: true,
                        detail: format!(
                            "screen shutdown exceeded seat deadline ({} ms); cleanup supervisor detached",
                            shutdown_started.elapsed().as_millis()
                        ),
                    };
                    eprintln!("[plugged-in-seat] {}", fault.log_line());
                    self.fault_sink.push(fault);
                }
            }
        };

        let standalone_restore_fut = async {
            let Some(restore) = standalone_restore else {
                return;
            };
            let remaining = deadline
                .saturating_duration_since(tokio::time::Instant::now())
                .min(DISPLAY_RESTORE_BUDGET);
            match restore.run_once(remaining).await {
                RestoreOutcome::Completed | RestoreOutcome::SkippedSuperseded => {}
                RestoreOutcome::Panicked(msg) => {
                    let fault = AbandonedScreenWorker {
                        session_id: "seat-shutdown".into(),
                        name: "plugged-in-seat-display-restore".into(),
                        age: shutdown_started.elapsed(),
                        detached: false,
                        detail: format!("display restore hook panicked: {msg}"),
                    };
                    eprintln!("[plugged-in-seat] {}", fault.log_line());
                    self.fault_sink.push(fault);
                }
                RestoreOutcome::TimedOut(waited) => {
                    let fault = AbandonedScreenWorker {
                        session_id: "seat-shutdown".into(),
                        name: "plugged-in-seat-display-restore".into(),
                        age: shutdown_started.elapsed(),
                        detached: true,
                        detail: format!(
                            "display restore still running after {} ms; detached",
                            waited.as_millis()
                        ),
                    };
                    eprintln!("[plugged-in-seat] {}", fault.log_line());
                    self.fault_sink.push(fault);
                }
            }
        };

        let (kvm_fault, (), ()) =
            tokio::join!(kvm_teardown, screen_teardown, standalone_restore_fut);
        if let Some(fault) = kvm_fault {
            eprintln!("[plugged-in-seat] {}", fault.log_line());
            self.fault_sink.push(fault);
        }
    }

    /// Screen workers abandoned or aborted at teardown (most recent last, bounded).
    pub async fn screen_teardown_faults(&self) -> Vec<AbandonedScreenWorker> {
        self.fault_sink.snapshot()
    }

    /// Handle one decoded [`SeatRequest`] from an authenticated same-UID client.
    pub async fn handle_request(&self, req: SeatRequest) -> SeatResponse {
        self.dispatch_request(req, false).await
    }

    async fn dispatch_request(&self, req: SeatRequest, from_daemon: bool) -> SeatResponse {
        match req {
            SeatRequest::Status => SeatResponse::Status {
                descriptor: self.build_descriptor().await,
            },
            SeatRequest::PrepareSender {
                session_id,
                peer_daemon_id,
                peer_label,
                trigger_edge,
                enable_clipboard,
            } => {
                self.handle_prepare_sender(
                    session_id,
                    peer_daemon_id,
                    peer_label,
                    trigger_edge,
                    enable_clipboard,
                )
                .await
            }
            SeatRequest::AcceptOffer {
                offer,
                peer_daemon_id,
                modifier_policy,
            } => {
                self.handle_accept_offer(offer, peer_daemon_id, &modifier_policy)
                    .await
            }
            SeatRequest::CommitSender { session_id, answer } => {
                self.handle_commit_sender(&session_id, answer).await
            }
            SeatRequest::RequestFocus { remote } => self.handle_request_focus(remote).await,
            SeatRequest::StopSession { session_id } => {
                self.handle_stop_session(session_id.as_deref()).await
            }
            SeatRequest::PrepareScreenViewer {
                session_id,
                peer_daemon_id,
                peer_label,
                source_mode,
                allow_input,
                permissions,
                pin_scheme,
                viewer_node_id,
                viewer_media_node_id,
                direction,
                control_candidates,
                media_candidates,
                max_fps,
                requested_width,
                requested_height,
                video_chroma,
            } => {
                self.handle_prepare_screen_viewer(PrepareScreenViewerArgs {
                    session_id,
                    peer_daemon_id,
                    peer_label,
                    source_mode,
                    allow_input,
                    permissions,
                    pin_scheme,
                    viewer_node_id,
                    viewer_media_node_id,
                    direction,
                    control_candidates,
                    media_candidates,
                    max_fps,
                    requested_width,
                    requested_height,
                    video_chroma,
                })
                .await
            }
            SeatRequest::AcceptScreenOffer {
                offer,
                peer_daemon_id,
            } => {
                self.handle_accept_screen_offer(offer, peer_daemon_id, from_daemon)
                    .await
            }
            req @ SeatRequest::ReplaceScreenSession { .. } => {
                match self.replace_screen_session(req, from_daemon).await {
                    Ok(answer) => SeatResponse::ScreenReplaceAnswer { answer },
                    Err(reason) => reject(reason),
                }
            }
            SeatRequest::CommitScreenViewer { session_id, answer } => {
                self.handle_commit_screen_viewer(&session_id, answer).await
            }
            SeatRequest::StopScreenSession { session_id } => {
                self.handle_stop_screen_session(session_id.as_deref()).await
            }
            SeatRequest::RequestPermission { kind } => match request_and_open_settings(kind) {
                Ok(()) => {
                    let _ = self.probe_cached(true);
                    SeatResponse::Status {
                        descriptor: self.build_descriptor().await,
                    }
                }
                Err(e) => SeatResponse::Error {
                    code: "permission_action_failed".into(),
                    message: e.to_string(),
                },
            },
            SeatRequest::RevealAgentInFinder => match reveal_current_app_in_finder() {
                Ok(()) => SeatResponse::Ok {
                    message: "Revealed agent in Finder".into(),
                },
                Err(e) => SeatResponse::Error {
                    code: "reveal_failed".into(),
                    message: e.to_string(),
                },
            },
            SeatRequest::ExportTelemetry { session_id } => {
                self.handle_export_telemetry(session_id).await
            }
            SeatRequest::Yield => {
                self.shutdown_active().await;
                let _ = self.shutdown_tx.send(true);
                SeatResponse::Ok {
                    message: format!(
                        "Seat yielded cleanly (pid={}, gen={})",
                        self.lease.holder().pid,
                        self.lease.generation()
                    ),
                }
            }
        }
    }

    async fn build_descriptor(&self) -> SeatDescriptor {
        let (permissions, topology) = self.probe_cached(false);
        let ax_ok = (!self.options.capture_os && !self.options.inject_to_os)
            || permissions.is_granted(PermissionKind::Accessibility);
        let readiness = if ax_ok {
            SeatReadiness::Ready
        } else {
            SeatReadiness::NeedsConsent
        };

        let mut roles = vec![SeatRole::InputSource, SeatRole::InputSink];
        if permissions.is_granted(PermissionKind::ScreenRecording) || cfg!(target_os = "linux") {
            roles.push(SeatRole::ScreenSource);
        }
        roles.push(SeatRole::ScreenSink);

        let mut st = self.state.lock().await;
        // Reap expired pending offers so stale UDP sockets don't linger.
        if st
            .pending_sender
            .as_ref()
            .is_some_and(|p| Instant::now() > p.expires_at)
        {
            st.pending_sender = None;
        }
        if st
            .pending_screen_viewer
            .as_ref()
            .is_some_and(|p| Instant::now() > p.expires_at)
        {
            st.pending_screen_viewer = None;
        }
        // Reap finished engines (e.g. uncommitted receiver timeout or exhausted sender retries).
        if st
            .active
            .as_ref()
            .is_some_and(|a| !a.engine.snapshot().running)
            && let Some(dead) = st.active.take()
        {
            st.last_logs = dead.host.recent_logs();
        }
        st.reap_finished_screens();
        let active_screen_session = st
            .active_screen
            .as_ref()
            .map(ActiveScreenSessionRuntime::snapshot);
        let more_screen_sessions = st
            .more_screens
            .iter()
            .map(ActiveScreenSessionRuntime::snapshot)
            .collect();
        let (active_session, mut recent_logs) = if let Some(ref active) = st.active {
            let snap = active.engine.snapshot();
            let sess = ActiveSeatSession {
                session_id: active.session_id.clone(),
                peer_daemon_id: active.peer_daemon_id.clone(),
                peer_label: active.peer_label.clone(),
                role: active.role.clone(),
                edge: active.edge,
                local_addr: snap
                    .local_addr
                    .map_or_else(|| "unbound".into(), |a| a.to_string()),
                peer_addr: snap.peer_addr.map(|a| a.to_string()),
                connected: snap.peer_connected,
                focus_remote: matches!(snap.focus, FocusOwner::Remote { .. }),
                events_forwarded: snap.events_forwarded,
                events_injected: snap.events_injected,
                clipboard_offers: snap.clipboard_offers,
                wakeup_send_p50_us: snap.wakeup_send_p50_us,
                wakeup_send_p99_us: snap.wakeup_send_p99_us,
                return_dead_p50_us: snap.return_dead_p50_us,
            };
            (Some(sess), active.host.recent_logs())
        } else {
            (None, st.last_logs.clone())
        };
        recent_logs.extend(
            self.fault_sink
                .snapshot()
                .iter()
                .map(AbandonedScreenWorker::log_line),
        );
        recent_logs.extend(self.peer_rejection_sink.snapshot());

        SeatDescriptor {
            protocol_version: SEAT_PROTOCOL_VERSION,
            os: std::env::consts::OS.to_owned(),
            host_name: self.host_name.clone(),
            form_factor: FormFactor::Desktop,
            roles,
            readiness,
            permissions,
            topology,
            owner_pid: self.lease.holder().pid,
            owner_generation: self.lease.generation(),
            active_session,
            active_screen_session,
            more_screen_sessions,
            recent_logs,
            sources: if self.options.capture_os {
                plugged_in_platform::probe_source_statuses()
            } else {
                Vec::new()
            },
        }
    }

    /// Export the active (or most recent) host flight recorder as a `SCHEMA.md` JSON bundle.
    async fn handle_export_telemetry(&self, session_id: Option<String>) -> SeatResponse {
        let st = self.state.lock().await;
        let wanted = match session_id.as_deref() {
            Some(id) => st.screen(id),
            None => st.active_screen.as_ref(),
        };
        let active = wanted.and_then(|a| {
            a.flight
                .as_ref()
                .map(|f| (a.session_id.clone(), Arc::clone(f), a.stats.carrier_tier()))
        });
        let candidate = active.or_else(|| {
            st.last_flight
                .as_ref()
                .map(|(sid, f)| (sid.clone(), Arc::clone(f), CarrierTier::Unavailable))
        });
        drop(st);
        let Some((sid, flight, tier)) = candidate else {
            return error_response("no_telemetry", "no host flight recorder is available");
        };
        if session_id.as_deref().is_some_and(|want| want != sid) {
            return error_response(
                "unknown_session",
                format!(
                    "no flight recorder for session {}",
                    session_id.unwrap_or_default()
                ),
            );
        }
        let path = match tier {
            CarrierTier::DirectLan => plugged_in_protocol::NetworkPath::DirectLan,
            CarrierTier::TailscaleDirect => plugged_in_protocol::NetworkPath::TailscaleDirect,
            _ => plugged_in_protocol::NetworkPath::Unavailable,
        };
        let bundle_json = flight.export_bundle_json(Some(&sid), path, tier, 0);
        SeatResponse::Telemetry {
            session_id: Some(sid),
            bundle_json,
        }
    }

    async fn handle_prepare_sender(
        &self,
        session_id: String,
        peer_daemon_id: Option<String>,
        peer_label: String,
        trigger_edge: Edge,
        enable_clipboard: bool,
    ) -> SeatResponse {
        if self.options.capture_os {
            let perms = probe_permissions();
            if perms.is_missing(PermissionKind::Accessibility) {
                let title = perms.display_title(PermissionKind::Accessibility);
                return SeatResponse::Error {
                    code: "needs_consent".into(),
                    message: format!(
                        "{title} permission required for {} before starting mouse & keyboard sharing",
                        perms.responsible_app
                    ),
                };
            }
        }

        // Reject overlapping prepare if a different unexpired pending offer is in flight.
        {
            let mut st = self.state.lock().await;
            if let Some(ref p) = st.pending_sender {
                if Instant::now() > p.expires_at {
                    st.pending_sender = None;
                } else if p.session_id != session_id {
                    return SeatResponse::Error {
                        code: "busy".into(),
                        message: format!(
                            "another share handshake ({}) is already in progress",
                            p.session_id
                        ),
                    };
                }
            }
        }

        let peer = match QuicPeer::bind_client_only(
            SocketAddr::new(self.bind_ip(), 0),
            TrafficClass::InteractiveVoice,
            BufferProfile::Input,
        ) {
            Ok(p) => p,
            Err(e) => {
                return SeatResponse::Error {
                    code: "bind_failed".into(),
                    message: format!("failed to bind ephemeral QUIC sender socket: {e}"),
                };
            }
        };

        let sender_node_id = peer.node_id().to_hex();
        let candidates = self.candidates_for_peer(&peer).await;
        let topology = native_display_topology();
        let now_unix = now_unix_secs();
        let expires_at_unix_s = now_unix.saturating_add(OFFER_TTL_SECS);

        let offer = SeatOffer {
            protocol_version: SEAT_PROTOCOL_VERSION,
            session_id: session_id.clone(),
            pin_scheme: ACTIVE_PIN_SCHEME,
            sender_node_id,
            sender_label: self.host_name.clone(),
            trigger_edge,
            enable_clipboard,
            candidates,
            topology,
            expires_at_unix_s,
            ttl_secs: OFFER_TTL_SECS,
        };

        let mut st = self.state.lock().await;
        st.pending_sender = Some(PendingSenderOffer {
            session_id,
            peer_daemon_id,
            peer_label,
            trigger_edge,
            enable_clipboard,
            peer,
            expires_at: Instant::now() + Duration::from_secs(OFFER_TTL_SECS),
        });

        SeatResponse::Offer { offer }
    }

    async fn handle_accept_offer(
        &self,
        offer: SeatOffer,
        peer_daemon_id: Option<String>,
        modifier_policy: &str,
    ) -> SeatResponse {
        if !kvm_protocol_supported(offer.protocol_version) {
            return SeatResponse::Error {
                code: "protocol_mismatch".into(),
                message: format!(
                    "unsupported seat protocol version {} (expected {SEAT_KVM_MIN_PROTOCOL_VERSION}..={SEAT_PROTOCOL_VERSION})",
                    offer.protocol_version
                ),
            };
        }
        if offer.session_id.trim().is_empty() {
            return SeatResponse::Error {
                code: "invalid_offer".into(),
                message: "offer session_id must not be empty".into(),
            };
        }
        if let Err(e) = require_active_pin_scheme(offer.pin_scheme) {
            return reject(e);
        }
        // Bind the offer's remaining lifetime to the local monotonic clock at first receipt.
        // The ledger keeps that deadline; it is enforced again before the receiver starts and
        // before it is installed.
        if let Err(r) = self.admit_incoming_offer(&kvm_offer_lease(&offer)).await {
            return reject(r);
        }
        let expected_client = match NodeId::from_hex(&offer.sender_node_id) {
            Ok(id) => id,
            Err(e) => {
                return SeatResponse::Error {
                    code: "invalid_offer".into(),
                    message: format!("invalid sender_node_id: {e}"),
                };
            }
        };

        let permissions = probe_permissions();
        let topology = native_display_topology();
        let return_edge = opposite_edge(offer.trigger_edge);

        if self.options.inject_to_os
            && permissions.status(PermissionKind::Accessibility) == PermissionStatus::Missing
        {
            return SeatResponse::Answer {
                answer: SeatAnswer {
                    protocol_version: SEAT_PROTOCOL_VERSION,
                    session_id: offer.session_id,
                    pin_scheme: ACTIVE_PIN_SCHEME,
                    receiver_node_id: String::new(),
                    receiver_label: self.host_name.clone(),
                    return_edge,
                    candidates: Vec::new(),
                    topology,
                    readiness: SeatReadiness::NeedsConsent,
                    permissions,
                },
            };
        }

        let policy = match modifier_policy {
            "swap_gui_ctrl" | "swap-cmd-ctrl" => ModifierPolicy::SwapGuiCtrl,
            _ => ModifierPolicy::Physical,
        };

        let ttl = offer.ttl_secs.clamp(5, 60);
        let (screen_w, screen_h) = topology_dimensions(&topology);
        let bind_addr = SocketAddr::new(self.bind_ip(), 0);
        let mut cfg = ReceiverConfig::new(bind_addr, policy, return_edge, screen_w, screen_h);
        cfg.inject_to_os = self.options.inject_to_os;
        cfg.expected_client_node_id = Some(expected_client);
        cfg.enable_clipboard = offer.enable_clipboard;
        cfg.accept_timeout = Some(Duration::from_secs(ttl.saturating_add(15)));
        cfg.topology = Some(topology.clone());
        cfg.power = self.power.clone();
        cfg.network = self.network.clone();

        // Shut down any previous session outside the state lock to avoid blocking Status/Yield.
        let prev = {
            let mut st = self.state.lock().await;
            st.active.take()
        };
        if let Some(prev) = prev {
            let _ = prev.engine.shutdown().await;
            let mut st = self.state.lock().await;
            st.last_logs = prev.host.recent_logs();
        }

        #[cfg(test)]
        self.custody_checkpoint(CustodyCheckpoint::KvmBeforeStart)
            .await;

        // The teardown took time: start no receiver for an offer that ran out meanwhile.
        if let Err(r) = self
            .revalidate_incoming_offer(&kvm_offer_lease(&offer))
            .await
        {
            return reject(r);
        }

        let host = Arc::new(SeatEngineHost::new());
        let engine = match Engine::spawn_receiver(cfg, host.clone()).await {
            Ok(e) => e,
            Err(e) => {
                return SeatResponse::Error {
                    code: "receiver_start_failed".into(),
                    message: format!("failed to start pinned KVM receiver: {e}"),
                };
            }
        };

        let receiver_node_id = engine.node_id().to_hex();
        let candidates = self.candidates_for_bound_addr(engine.local_addr()).await;

        #[cfg(test)]
        self.custody_checkpoint(CustodyCheckpoint::KvmBeforeInstall)
            .await;

        // Install only while the offer is still live on its ledger entry and on the current
        // wall clock. A receiver that started for an offer that has since expired is shut
        // down outside the lock and never installed.
        let mut st = self.state.lock().await;
        let wall_now = self.wall_now_unix_secs();
        if let Err(refused) =
            st.incoming_offers
                .revalidate(&kvm_offer_lease(&offer), wall_now, Instant::now())
        {
            drop(st);
            let _ = engine.shutdown().await;
            return reject(offer_refusal(IncomingOfferKind::Kvm, refused));
        }
        st.active = Some(ActiveSession {
            session_id: offer.session_id.clone(),
            peer_daemon_id,
            peer_label: offer.sender_label.clone(),
            role: "receiver".into(),
            edge: return_edge,
            engine,
            host,
            started_at: Instant::now(),
            #[cfg(test)]
            test_shutdown: None,
        });

        SeatResponse::Answer {
            answer: SeatAnswer {
                protocol_version: SEAT_PROTOCOL_VERSION,
                session_id: offer.session_id,
                pin_scheme: ACTIVE_PIN_SCHEME,
                receiver_node_id,
                receiver_label: self.host_name.clone(),
                return_edge,
                candidates,
                topology,
                readiness: SeatReadiness::Ready,
                permissions,
            },
        }
    }

    async fn handle_commit_sender(&self, session_id: &str, answer: SeatAnswer) -> SeatResponse {
        if !kvm_protocol_supported(answer.protocol_version) {
            return SeatResponse::Error {
                code: "protocol_mismatch".into(),
                message: format!(
                    "unsupported seat answer protocol version {} (expected {SEAT_KVM_MIN_PROTOCOL_VERSION}..={SEAT_PROTOCOL_VERSION})",
                    answer.protocol_version
                ),
            };
        }
        if answer.session_id != session_id {
            return SeatResponse::Error {
                code: "session_mismatch".into(),
                message: format!(
                    "answer session_id '{}' does not match commit session_id '{session_id}'",
                    answer.session_id
                ),
            };
        }
        if let Err(e) = require_active_pin_scheme(answer.pin_scheme) {
            return reject(e);
        }
        if answer.readiness != SeatReadiness::Ready {
            return SeatResponse::Error {
                code: "remote_not_ready".into(),
                message: format!(
                    "remote seat {} is not ready ({:?})",
                    answer.receiver_label, answer.readiness
                ),
            };
        }
        let expected_server = match NodeId::from_hex(&answer.receiver_node_id) {
            Ok(id) => id,
            Err(e) => {
                return SeatResponse::Error {
                    code: "invalid_answer".into(),
                    message: format!("invalid receiver_node_id: {e}"),
                };
            }
        };

        let ordered = filter_ordered_candidates(&answer.candidates, self.options.loopback_only);
        let Some((primary_addr, primary_path)) = ordered.first().copied() else {
            return SeatResponse::Error {
                code: "no_candidates".into(),
                message: "remote seat returned zero reachable UDP candidates".into(),
            };
        };
        let fallback_addrs: Vec<(SocketAddr, PathKind)> = ordered.into_iter().skip(1).collect();

        // Validate pending offer BEFORE taking/destroying it so mismatched commits never clobber a
        // newer offer.
        let (pending, prev_active) = {
            let mut st = self.state.lock().await;
            let Some(ref p) = st.pending_sender else {
                return SeatResponse::Error {
                    code: "no_pending_offer".into(),
                    message: "no pending sender offer found (expired or already committed)".into(),
                };
            };
            if p.session_id != session_id {
                return SeatResponse::Error {
                    code: "session_mismatch".into(),
                    message: "commit session_id does not match pending offer".into(),
                };
            }
            if Instant::now() > p.expires_at {
                st.pending_sender = None;
                return SeatResponse::Error {
                    code: "expired_offer".into(),
                    message: "pending sender offer expired before commit".into(),
                };
            }
            let pending = st.pending_sender.take().unwrap();
            let prev = st.active.take();
            (pending, prev)
        };

        // Shut down any previous active engine and dial outside the state mutex so Status/Stop/Yield
        // stay responsive under slow networks.
        if let Some(prev) = prev_active {
            let _ = prev.engine.shutdown().await;
            let mut st = self.state.lock().await;
            st.last_logs = prev.host.recent_logs();
        }

        let mut cfg = SenderConfig::new(primary_addr, primary_path, pending.trigger_edge);
        cfg.capture_os = self.options.capture_os;
        cfg.enable_clipboard = pending.enable_clipboard;
        cfg.auto_reconnect = true;
        cfg.expected_server_node_id = Some(expected_server);
        cfg.fallback_addrs = fallback_addrs;
        cfg.power = self.power.clone();
        cfg.network = self.network.clone();

        let host = Arc::new(SeatEngineHost::new());
        let engine = match tokio::time::timeout(
            COMMIT_DIAL_DEADLINE,
            Engine::spawn_sender_with_peer(cfg, host.clone(), Some(pending.peer)),
        )
        .await
        {
            Ok(Ok(e)) => e,
            Ok(Err(e)) => {
                return SeatResponse::Error {
                    code: "sender_start_failed".into(),
                    message: format!("failed to start pinned KVM sender: {e}"),
                };
            }
            Err(_) => {
                return SeatResponse::Error {
                    code: "dial_timeout".into(),
                    message: "timed out connecting mutually pinned KVM sender".into(),
                };
            }
        };

        let connected = engine.snapshot().peer_connected;
        let label = pending.peer_label;
        let edge = pending.trigger_edge;
        let mut st = self.state.lock().await;
        st.active = Some(ActiveSession {
            session_id: pending.session_id,
            peer_daemon_id: pending.peer_daemon_id,
            peer_label: label.clone(),
            role: "sender".into(),
            edge,
            engine,
            host,
            started_at: Instant::now(),
            #[cfg(test)]
            test_shutdown: None,
        });

        let message = if connected {
            format!("Connected mutually pinned KVM session to {label} ({edge:?} edge)")
        } else {
            format!(
                "Armed pinned KVM session to {label} ({edge:?} edge) — waiting for peer handshake"
            )
        };
        SeatResponse::Committed { connected, message }
    }

    async fn handle_request_focus(&self, remote: bool) -> SeatResponse {
        let st = self.state.lock().await;
        let Some(ref active) = st.active else {
            return SeatResponse::Error {
                code: "no_active_session".into(),
                message: "no active KVM session on this seat".into(),
            };
        };
        if active.role != "sender" {
            return SeatResponse::Error {
                code: "not_sender".into(),
                message: "focus routing can only be initiated from the sending seat".into(),
            };
        }
        if !active.engine.snapshot().peer_connected {
            return SeatResponse::Error {
                code: "not_connected".into(),
                message: "peer is not currently connected".into(),
            };
        }
        if remote {
            active.engine.send_command(EngineCommand::FocusToRemote {
                edge_normalized: 0.5,
            });
            SeatResponse::Ok {
                message: "Focus routed to remote peer".into(),
            }
        } else {
            active.engine.send_command(EngineCommand::ReturnFocus {
                edge_normalized: 0.5,
            });
            SeatResponse::Ok {
                message: "Focus returned to local seat".into(),
            }
        }
    }

    async fn handle_stop_session(&self, session_id: Option<&str>) -> SeatResponse {
        let to_stop = {
            let mut st = self.state.lock().await;
            match session_id {
                Some(expected) => {
                    if st
                        .pending_sender
                        .as_ref()
                        .is_some_and(|p| p.session_id == expected)
                    {
                        st.pending_sender = None;
                    }
                    if st.active.as_ref().is_some_and(|a| a.session_id == expected) {
                        st.active.take()
                    } else {
                        return SeatResponse::Ok {
                            message: "Session already inactive".into(),
                        };
                    }
                }
                None => {
                    st.pending_sender = None;
                    st.active.take()
                }
            }
        };
        if let Some(active) = to_stop {
            let _ = active.engine.shutdown().await;
            let mut st = self.state.lock().await;
            st.last_logs = active.host.recent_logs();
            SeatResponse::Ok {
                message: "KVM session stopped cleanly".into(),
            }
        } else {
            SeatResponse::Ok {
                message: "No active KVM session".into(),
            }
        }
    }

    /// Prepare a v2 screen viewer offer (`ViewerDialsHost` or `HostDialsViewer`).
    ///
    /// - Delegated (`viewer_node_id: Some`): the caller bound its own `VO` + `VI` endpoints; the
    ///   agent validates them and later hands back a [`ViewerSessionGrant`].
    /// - Agent-owned (`viewer_node_id: None`): the agent binds both endpoints itself.
    ///
    /// Both paths generate a fresh CSPRNG `session_binding_token`.
    async fn handle_prepare_screen_viewer(&self, args: PrepareScreenViewerArgs) -> SeatResponse {
        if args.session_id.trim().is_empty() {
            return error_response("invalid_request", "screen session_id must not be empty");
        }
        if let Err(e) = require_active_pin_scheme(args.pin_scheme) {
            return reject(e);
        }
        let permissions = args.permissions.unwrap_or(if args.allow_input {
            ScreenPermission::Interactive
        } else {
            ScreenPermission::ViewOnly
        });
        if permissions == ScreenPermission::Interactive && !args.allow_input {
            return error_response(
                "invalid_request",
                "permissions=interactive is inconsistent with allow_input=false",
            );
        }
        if args.max_fps.is_some_and(|fps| fps == 0 || fps > 240) {
            return error_response(
                "invalid_request",
                "screen max_fps must be between 1 and 240 when specified",
            );
        }
        if let Err(msg) = validate_requested_dimensions(args.requested_width, args.requested_height)
        {
            return error_response("invalid_request", msg);
        }
        let source_mode = normalize_screen_source(&args.source_mode).to_owned();

        // Reserve under the state lock before binding and gathering, so a stop or sleep that
        // lands during that async setup fences this prepare.
        let custody = match self.reserve_pending_screen_slot(&args.session_id).await {
            Ok(token) => token,
            Err(r) => return reject(r),
        };
        let (offer, pending) = match self
            .build_pending_screen_viewer(args, permissions, source_mode)
            .await
        {
            Ok(built) => built,
            // Returning drops the guard, which ends the reservation.
            Err(r) => return reject(r),
        };

        #[cfg(test)]
        self.custody_checkpoint(CustodyCheckpoint::PrepareBeforeInstall)
            .await;

        let mut st = self.state.lock().await;
        if !st.custody.release(&custody) {
            drop(st);
            pending.close();
            return reject(custody_fenced("preparing"));
        }
        if let Some(ref p) = st.pending_screen_viewer
            && p.session_id != pending.session_id
            && Instant::now() <= p.expires_at
        {
            return error_response(
                "busy",
                format!(
                    "another screen-sharing handshake ({}) is already in progress",
                    p.session_id
                ),
            );
        }
        st.pending_screen_viewer = Some(pending);
        SeatResponse::ScreenOffer { offer }
    }

    /// Build the offer and the pending record for a reserved viewer prepare: validate a
    /// delegated viewer's endpoints, or bind and gather for an agent-owned one.
    async fn build_pending_screen_viewer(
        &self,
        args: PrepareScreenViewerArgs,
        permissions: ScreenPermission,
        source_mode: String,
    ) -> Result<(ScreenShareOffer, PendingScreenViewerOffer), Reject> {
        let PrepareScreenViewerArgs {
            session_id,
            peer_daemon_id,
            peer_label,
            pin_scheme,
            viewer_node_id,
            viewer_media_node_id,
            direction,
            control_candidates,
            media_candidates,
            max_fps,
            requested_width,
            requested_height,
            video_chroma,
            ..
        } = args;
        let effective_allow_input = permissions == ScreenPermission::Interactive;
        let token = generate_session_binding_token().map_err(|e| ("token_generation_failed", e))?;

        let (viewer_control_hex, viewer_media_hex, ctrl_cands, media_cands, custody) =
            if let Some(hex) = viewer_node_id {
                let (ctrl, media) = self.validate_delegated_viewer(
                    &hex,
                    viewer_media_node_id.as_deref(),
                    direction,
                    &control_candidates,
                    &media_candidates,
                )?;
                (
                    ctrl.to_hex(),
                    media.map(|m| m.to_hex()),
                    control_candidates,
                    media_candidates,
                    ViewerCustody::Delegated,
                )
            } else {
                if viewer_media_node_id.is_some() {
                    return Err((
                        "invalid_request",
                        "viewer_media_node_id requires a delegated viewer_node_id".into(),
                    ));
                }
                if !control_candidates.is_empty() || !media_candidates.is_empty() {
                    return Err((
                        "invalid_request",
                        "agent-owned screen viewers gather their own candidates".into(),
                    ));
                }
                let (transport, advert) =
                    PinnedViewerTransport::bind_for_direction(self.bind_ip(), direction).map_err(
                        |e| {
                            (
                                "bind_failed",
                                format!("failed to bind viewer VO + VI QUIC endpoints: {e}"),
                            )
                        },
                    )?;
                let (ctrl_cands, media_cands) = match direction {
                    ScreenDialDirection::HostDialsViewer => {
                        let (c, m) = transport.peers();
                        self.paired_candidates(c, m).await
                    }
                    ScreenDialDirection::ViewerDialsHost => (Vec::new(), Vec::new()),
                };
                if direction == ScreenDialDirection::HostDialsViewer
                    && (ctrl_cands.is_empty() || media_cands.is_empty())
                {
                    close_transport(&transport);
                    return Err((
                        "no_candidates",
                        "no reachable local candidates for the viewer VO + VI listeners".into(),
                    ));
                }
                (
                    advert.control_node_id.to_hex(),
                    Some(advert.media_node_id.to_hex()),
                    ctrl_cands,
                    media_cands,
                    ViewerCustody::AgentOwned(Box::new(transport)),
                )
            };

        let expires_at_unix_s = now_unix_secs().saturating_add(OFFER_TTL_SECS);
        // Never substitute the preparing agent's own decoder capabilities when a delegated
        // external viewer omits `video_chroma` (fail safe to NV12-only, R41 M7).
        let advertised_chroma = match (video_chroma, &custody) {
            (Some(explicit), _) => Some(explicit),
            (None, ViewerCustody::Delegated) => None,
            (None, ViewerCustody::AgentOwned(_)) => {
                let local_chroma = local_viewer_chroma_capabilities();
                (!local_chroma.is_nv12_only()).then_some(local_chroma)
            }
        };
        let offer = ScreenShareOffer {
            protocol_version: SEAT_PROTOCOL_VERSION,
            session_id: session_id.clone(),
            pin_scheme,
            direction,
            viewer_node_id: viewer_control_hex,
            viewer_media_node_id: viewer_media_hex,
            viewer_label: self.host_name.clone(),
            source_mode: source_mode.clone(),
            permissions,
            allow_input: effective_allow_input,
            control_candidates: ctrl_cands.clone(),
            media_candidates: media_cands.clone(),
            candidates: Vec::new(),
            session_binding_token: token.clone(),
            expires_at_unix_s,
            ttl_secs: OFFER_TTL_SECS,
            iroh: None,
            max_fps,
            requested_width,
            requested_height,
            pifs_capabilities: Some(plugged_in_protocol::PifsCapabilities::eager_and_lazy()),
            video_chroma: advertised_chroma,
            allow_mic: None,
            allow_camera: None,
            // Advertise Tier 3 WAN capability (and the operator relay) when enabled.
            relay: (self.options.iroh_tier.enabled
                && direction == ScreenDialDirection::ViewerDialsHost)
                .then(|| {
                    self.options
                        .iroh_tier
                        .relay_descriptor()
                        .unwrap_or_default()
                }),
        };
        let pending = PendingScreenViewerOffer {
            session_id,
            peer_daemon_id,
            peer_label,
            source_mode,
            pin_scheme,
            direction,
            permissions,
            session_binding_token: token,
            viewer_control_candidates: ctrl_cands,
            viewer_media_candidates: media_cands,
            expires_at: Instant::now() + Duration::from_secs(OFFER_TTL_SECS),
            expires_at_unix_s,
            viewer_video_chroma: advertised_chroma,
            custody,
        };
        Ok((offer, pending))
    }

    /// Reject a new prepare while a different unexpired viewer handshake is pending; otherwise
    /// reserve custody for this prepare.
    ///
    /// A retired session id is refused, and so is the id of a session that is already
    /// established: a prepare always mints a new offer, and a new offer needs a new id. Before
    /// the session is established, a newer prepare of the same session replaces the older
    /// attempt: it revokes an older prepare that is still in flight and an older commit that
    /// is still granting or connecting (delegated or agent-owned), so neither can install.
    async fn reserve_pending_screen_slot(
        &self,
        session_id: &str,
    ) -> Result<ReservationGuard, Reject> {
        let mut st = self.state.lock().await;
        if st.retired_screen_sessions.contains(session_id) {
            return Err(session_retired(session_id));
        }
        if st.screen(session_id).is_some() {
            return Err(session_id_in_use(session_id));
        }
        if let Some(ref p) = st.pending_screen_viewer {
            if Instant::now() > p.expires_at {
                st.pending_screen_viewer = None;
            } else if p.session_id != session_id {
                return Err((
                    "busy",
                    format!(
                        "another screen-sharing handshake ({}) is already in progress",
                        p.session_id
                    ),
                ));
            } else {
                // Atomically invalidate the superseded pending offer so a racing commit cannot
                // consume it while the replacement prepare is in flight.
                st.pending_screen_viewer = None;
            }
        }
        st.custody
            .supersede(CustodyStage::PreparingViewer, Some(session_id));
        st.custody
            .supersede(CustodyStage::ConnectingViewer, Some(session_id));
        Ok(st
            .custody
            .reserve(CustodyStage::PreparingViewer, session_id))
    }

    fn validate_delegated_viewer(
        &self,
        control_hex: &str,
        media_hex: Option<&str>,
        direction: ScreenDialDirection,
        control_candidates: &[CandidateAddr],
        media_candidates: &[CandidateAddr],
    ) -> Result<(NodeId, Option<NodeId>), Reject> {
        let control = NodeId::from_hex(control_hex)
            .map_err(|e| ("invalid_request", format!("invalid viewer_node_id: {e}")))?;
        let media = media_hex.map(NodeId::from_hex).transpose().map_err(|e| {
            (
                "invalid_request",
                format!("invalid viewer_media_node_id: {e}"),
            )
        })?;
        match direction {
            ScreenDialDirection::HostDialsViewer => {
                validate_role_candidates(
                    control_candidates,
                    media_candidates,
                    self.options.loopback_only,
                )
                .map_err(|e| ("invalid_request", e))?;
            }
            ScreenDialDirection::ViewerDialsHost => {
                if !control_candidates.is_empty() || !media_candidates.is_empty() {
                    return Err((
                        "invalid_request",
                        "viewer_dials_host viewers must not advertise listener candidates".into(),
                    ));
                }
            }
        }
        Ok((control, media))
    }

    /// Host side: validate a v2 offer and take in-process custody of BOTH legs (`VO` + `VI`)
    /// in either dial direction, streaming via `run_pinned_host_streamer`.
    async fn handle_accept_screen_offer(
        &self,
        offer: ScreenShareOffer,
        peer_daemon_id: Option<String>,
        from_daemon: bool,
    ) -> SeatResponse {
        let validated = match validate_screen_offer(&offer) {
            Ok(v) => v,
            Err(r) => return reject(r),
        };
        // Admit the offer and reserve the screen-host slot in ONE critical section, before any
        // probing. From here on a stop, lockdown, or sleep finds this accept and fences it.
        // The guard ends the reservation on every early return below and when this future is
        // dropped.
        let custody = match self.admit_and_reserve_host(&offer).await {
            Ok(guard) => guard,
            Err(r) => return reject(r),
        };

        #[cfg(test)]
        self.custody_checkpoint(CustodyCheckpoint::HostAfterAdmission)
            .await;

        let viewer_legs = match offer.direction {
            ScreenDialDirection::HostDialsViewer => match validate_role_candidates(
                &offer.control_candidates,
                &offer.media_candidates,
                self.options.loopback_only,
            ) {
                Ok(pair) => Some(pair),
                Err(e) => return error_response("invalid_offer", e),
            },
            ScreenDialDirection::ViewerDialsHost => None,
        };

        let (permissions, topology) = self.probe_cached(true);
        // Unattended per-source resolution: `auto` picks `display` when the physical display is
        // awake & unlocked, else `virtual`; `auto` / `virtual` without a ready source fail fast
        // (`needs_consent`, `display_asleep`, ...) instead of hanging on an invisible dialog.
        let requested_mode = SourceMode::parse(&offer.source_mode).unwrap_or_default();
        let source_explicit_display = requested_mode == SourceMode::Display;
        let source_mode = if matches!(requested_mode, SourceMode::Auto | SourceMode::Virtual) {
            if self.options.capture_os {
                match resolve_source_mode(
                    requested_mode,
                    &plugged_in_platform::probe_source_statuses(),
                    self.options.interactive_consent,
                ) {
                    SourceResolution::Use(mode) => mode.as_str().to_owned(),
                    SourceResolution::Refuse(readiness) => {
                        return error_response(
                            "source_unavailable",
                            format!(
                                "{}: no ready {} capture source for unattended session (run `plugged-in-agent --arm-unattended` while seated)",
                                readiness.as_str(),
                                requested_mode.as_str()
                            ),
                        );
                    }
                }
            } else if requested_mode == SourceMode::Auto {
                SourceMode::Display.as_str().to_owned()
            } else {
                validated.source_mode
            }
        } else {
            validated.source_mode
        };

        if self.options.capture_os
            && source_mode != "synthetic"
            && !cfg!(target_os = "linux")
            && !permissions.is_granted(PermissionKind::ScreenRecording)
        {
            return SeatResponse::ScreenAnswer {
                answer: ScreenShareAnswer {
                    protocol_version: SEAT_PROTOCOL_VERSION,
                    session_id: offer.session_id,
                    pin_scheme: offer.pin_scheme,
                    direction: offer.direction,
                    host_node_id: String::new(),
                    host_media_node_id: None,
                    host_label: self.host_name.clone(),
                    source_mode,
                    permissions: ScreenPermission::ViewOnly,
                    allow_input: false,
                    control_candidates: Vec::new(),
                    media_candidates: Vec::new(),
                    candidates: Vec::new(),
                    topology,
                    readiness: SeatReadiness::NeedsConsent,
                    os_permissions: permissions,
                    iroh: None,
                    relay: None,
                    pifs_capabilities: Some(plugged_in_protocol::PifsCapabilities::none()),
                    video_chroma: None,
                    negotiated_chroma: None,
                },
            };
        }

        // A stop that landed during the probing: bind nothing.
        if !self.custody_live(&custody).await {
            return reject(custody_fenced("accepting"));
        }

        let res = self
            .start_host_custody(
                &offer,
                &custody,
                validated.expected_viewer_control,
                validated.expected_viewer_media,
                viewer_legs,
                validated.requested_interactive,
                &source_mode,
                source_explicit_display,
                &permissions,
                peer_daemon_id,
                from_daemon,
            )
            .await;
        // Ends the reservation on every failure path (a successful install already ended it).
        // Keyed by generation, so it never touches a newer accept of the same session.
        drop(custody);
        match res {
            Ok(started) => {
                let local_chroma = local_host_encode_chroma_capabilities();
                SeatResponse::ScreenAnswer {
                    answer: ScreenShareAnswer {
                        protocol_version: SEAT_PROTOCOL_VERSION,
                        session_id: offer.session_id,
                        pin_scheme: offer.pin_scheme,
                        direction: offer.direction,
                        host_node_id: started.host_node_id,
                        host_media_node_id: Some(started.host_media_node_id),
                        host_label: self.host_name.clone(),
                        source_mode,
                        permissions: started.permissions,
                        allow_input: started.permissions == ScreenPermission::Interactive,
                        control_candidates: started.control_candidates,
                        media_candidates: started.media_candidates,
                        candidates: Vec::new(),
                        topology,
                        readiness: SeatReadiness::Ready,
                        os_permissions: permissions,
                        iroh: started.iroh,
                        relay: started.relay,
                        pifs_capabilities: Some(started.pifs_capabilities),
                        video_chroma: (!local_chroma.is_nv12_only()).then_some(local_chroma),
                        negotiated_chroma: Some(started.negotiated_chroma),
                    },
                }
            }
            Err(r) => reject(r),
        }
    }

    /// Bind a Tier 3 sovereign `iroh` rig for every `ViewerDialsHost` offer whenever the host
    /// operator enabled Tier 3 (`PLUGGED_IN_IROH_WAN` / `PLUGGED_IN_IROH_RELAY_URLS`), even when
    /// the viewer's offer omits `relay` and `iroh` (`swd` sends neither). Relay URLs come from
    /// the host options, else from a valid sovereign `offer.relay`. Without any relay URL the
    /// rig is unreachable over Seat v2 JSON (no socket addresses on the wire), so it is skipped.
    /// Failures degrade to `quinn`-only (never fatal).
    async fn bind_iroh_tier(&self, offer: &ScreenShareOffer) -> Option<HostIrohTier> {
        let opts = &self.options.iroh_tier;
        if !opts.enabled || offer.direction != ScreenDialDirection::ViewerDialsHost {
            return None;
        }
        let offer_relay = offer
            .relay
            .as_ref()
            .filter(|d| !d.urls.is_empty() && d.validate().is_ok())
            .cloned();
        let Some(relay) = opts.relay_descriptor().or(offer_relay) else {
            eprintln!(
                "[plugged-in-seat] tier3 iroh enabled but no sovereign relay URL configured (quinn-only)"
            );
            return None;
        };
        let mut cfg = if self.options.loopback_only {
            IrohDualRigConfig::loopback_direct()
        } else {
            IrohDualRigConfig::default()
        };
        cfg.vo_relay_config = IrohRelayConfig::Custom(relay.urls.clone());
        cfg.vi_relay_config = IrohRelayConfig::Custom(relay.urls.clone());
        cfg.relay_auth_token = IrohRelayAuthToken::from_option(relay.admission_token.as_deref());
        cfg.media_relay_policy = MediaRelayPolicy::from_relay_fallback(opts.fallback);
        let rig = match IrohDualRig::bind(cfg).await {
            Ok(rig) => rig,
            Err(e) => {
                eprintln!("[plugged-in-seat] tier3 iroh rig bind failed (quinn-only): {e}");
                return None;
            }
        };
        let (expected_vo, expected_vi) = offer.iroh.as_ref().map_or((None, None), |b| {
            (
                IrohEndpointId::from_hex(&b.vo_endpoint_id).ok(),
                IrohEndpointId::from_hex(&b.vi_endpoint_id).ok(),
            )
        });
        Some(HostIrohTier {
            rig: Arc::new(rig),
            expected_vo,
            expected_vi,
            relay,
        })
    }

    /// Admit a validated screen offer and reserve the screen-host slot for it, atomically
    /// under the state lock.
    ///
    /// In order: the session id must not be retired; it must not belong to another offer;
    /// the offer must be live on the ledger; and no other session may be in flight or
    /// active. A newer accept of the same offer replaces an older one that is still in flight
    /// or active (it is a retry of the same session). See the session id contract on
    /// [`handle_stop_screen_session`](Self::handle_stop_screen_session).
    async fn admit_and_reserve_host(
        &self,
        offer: &ScreenShareOffer,
    ) -> Result<ReservationGuard, Reject> {
        let session_id = offer.session_id.as_str();
        let lease = screen_offer_lease(offer);
        let wall_now = self.wall_now_unix_secs();
        let mut st = self.state.lock().await;
        // A session that already ended leaves the slot and retires its id.
        st.reap_finished_screens();
        // F-13 Blocker 3: refuse conflicting host screen / interactive admission while an
        // abandoned OS display-restore or input-injector call from a prior wedged session is
        // still blocked inside the OS/driver.
        if self.resource_fence.active_cleanups() > 0 {
            return Err((
                "resource_wedged",
                "previous host session protective cleanup is still in progress; refusing new host screen session until it completes".into(),
            ));
        }
        if self.resource_fence.abandoned_display_ops() > 0 {
            return Err((
                "resource_wedged",
                "previous session display restore is still wedged in the OS; refusing new host screen session until it completes".into(),
            ));
        }
        let wants_interactive =
            offer.permissions == ScreenPermission::Interactive || offer.allow_input;
        if wants_interactive && self.resource_fence.abandoned_input_ops() > 0 {
            return Err((
                "resource_wedged",
                "previous session input injector is still wedged in the OS; refusing new interactive session until it completes".into(),
            ));
        }
        if st.retired_screen_sessions.contains(session_id) {
            return Err(session_retired(session_id));
        }
        // Checked before the offer is recorded, so a refused offer never binds the id.
        if st.incoming_offers.bound_to_other_offer(&lease) {
            return Err(session_id_in_use(session_id));
        }
        st.incoming_offers
            .admit(&lease, wall_now, Instant::now())
            .map_err(|refused| offer_refusal(IncomingOfferKind::Screen, refused))?;
        if let Some(in_flight) = st.custody.in_flight(CustodyStage::AcceptingHost)
            && in_flight.session_id != session_id
        {
            return Err((
                "busy",
                format!(
                    "another screen-sharing accept ({}) is already in progress",
                    in_flight.session_id
                ),
            ));
        }
        if let Some(active) = st.screen(session_id) {
            // The ledger may have forgotten a long-running session's offer by now.
            if active.binding_token != offer.session_binding_token {
                return Err(session_id_in_use(session_id));
            }
        } else if let Some(first) = &st.active_screen {
            // This seat viewing elsewhere, or a full house.
            if first.role != "host" {
                return Err((
                    "busy",
                    format!(
                        "screen sharing session ({}) is already active on this seat",
                        first.session_id
                    ),
                ));
            }
            if st.screens().count() >= MAX_SCREEN_VIEWERS {
                return Err((
                    "busy",
                    format!("{MAX_SCREEN_VIEWERS} devices are already viewing this seat"),
                ));
            }
        }
        st.custody
            .supersede(CustodyStage::AcceptingHost, Some(session_id));
        Ok(st.custody.reserve(CustodyStage::AcceptingHost, session_id))
    }

    #[allow(clippy::too_many_lines)]
    async fn replace_screen_session(
        &self,
        req: SeatRequest,
        from_daemon: bool,
    ) -> Result<ScreenReplaceAnswer, Reject> {
        let SeatRequest::ReplaceScreenSession {
            session_id,
            pair_generation,
            peer_daemon_id,
            viewer_node_id,
            viewer_media_node_id,
            session_binding_token,
            pin_scheme,
            direction,
            control_candidates,
            media_candidates,
        } = req
        else {
            return Err(invalid_replacement());
        };
        let provider = {
            let st = self.state.lock().await;
            let active = st.screen(&session_id).ok_or_else(invalid_replacement)?;
            let provider = active
                .replacement
                .as_ref()
                .ok_or_else(invalid_replacement)?;
            st.verify_same_generation_grant(&session_id, provider.custody_generation)
                .map_err(|_| invalid_replacement())?;
            if active.peer_daemon_id != peer_daemon_id || (provider.from_daemon && !from_daemon) {
                return Err(invalid_replacement());
            }
            provider.check_generation(pair_generation)?;
            Arc::clone(provider)
        };
        require_active_pin_scheme(pin_scheme)?;
        let parse = |id: &str| {
            if id.len() != 64 {
                return Err(invalid_replacement());
            }
            NodeId::from_hex(id).map_err(|_| invalid_replacement())
        };
        let pins = [parse(&viewer_node_id)?, parse(&viewer_media_node_id)?];
        if pins[0] == pins[1] || !is_valid_session_binding_token(&session_binding_token) {
            return Err(invalid_replacement());
        }
        // Refuse replay before binding sockets. Publish checks again after discovery.
        {
            let state = provider.lock();
            if state
                .used_tokens
                .contains(&provider.token_keys.hash_one(&session_binding_token))
                || pins.iter().any(|id| state.used_pins.contains(id))
            {
                return Err(invalid_replacement());
            }
        }
        let targets = match direction {
            ScreenDialDirection::HostDialsViewer => Some(
                validate_role_candidates(
                    &control_candidates,
                    &media_candidates,
                    self.options.loopback_only,
                )
                .map_err(|_| invalid_replacement())?,
            ),
            ScreenDialDirection::ViewerDialsHost
                if control_candidates.is_empty() && media_candidates.is_empty() =>
            {
                None
            }
            ScreenDialDirection::ViewerDialsHost => return Err(invalid_replacement()),
        };
        let bind_addr = SocketAddr::new(self.bind_ip(), 0);
        let bind = |class, profile, pin| -> Result<Arc<QuicPeer>, Reject> {
            if targets.is_some() {
                QuicPeer::bind_client_only(bind_addr, class, profile)
            } else {
                QuicPeer::bind_mutual_pinned(bind_addr, PathKind::DirectLan, class, profile, pin)
            }
            .map(Arc::new)
            .map_err(|_| ("screen_host_bind_failed", "replacement bind failed".into()))
        };
        let slot = SingleUseBindSlot::new(&session_id, &session_binding_token)
            .map_err(|_| invalid_replacement())?;
        let control = bind(
            TrafficClass::InteractiveVoice,
            BufferProfile::Input,
            pins[0],
        )?;
        let media = bind(
            TrafficClass::InteractiveVideo,
            BufferProfile::Media,
            pins[1],
        )
        .inspect_err(|_| control.close())?;
        let legs = match targets {
            None => HostLegs::Listen {
                control,
                media,
                slot: Arc::new(slot),
                timeout: plugged_in_session::RECOVERY_PER_ATTEMPT_TIMEOUT,
                token: session_binding_token.clone(),
                iroh: None,
            },
            Some((control_candidates, media_candidates)) => HostLegs::Dial {
                control,
                media,
                control_candidates,
                media_candidates,
                expected_control: pins[0],
                expected_media: pins[1],
                session_id: session_id.clone(),
                token: session_binding_token.clone(),
            },
        };
        let candidate = ReplacementCandidate {
            legs,
            pair_generation,
            handed_off: false,
        };
        let (control, media) = candidate.legs.peers();
        let (control_candidates, media_candidates) =
            if direction == ScreenDialDirection::ViewerDialsHost {
                let pair = tokio::select! {
                    biased;
                    () = provider.cancelled() => return Err(invalid_replacement()),
                    pair = self.paired_candidates(control, media) => pair,
                };
                if pair.0.is_empty() || pair.1.is_empty() {
                    return Err(invalid_replacement());
                }
                pair
            } else {
                (Vec::new(), Vec::new())
            };
        let answer = ScreenReplaceAnswer {
            session_id,
            pair_generation,
            pin_scheme,
            direction,
            host_node_id: control.node_id().to_hex(),
            host_media_node_id: media.node_id().to_hex(),
            control_candidates,
            media_candidates,
        };

        // Candidate gathering may have crossed a stop or a same-id re-accept.
        let st = self.state.lock().await;
        st.verify_same_generation_grant(&answer.session_id, provider.custody_generation)
            .map_err(|_| invalid_replacement())?;
        let active = st
            .screen(&answer.session_id)
            .ok_or_else(invalid_replacement)?;
        provider.publish(candidate, pins, &session_binding_token)?;
        active.stats.request_pair_replacement(pair_generation);
        Ok(answer)
    }

    /// Bind the host's two legs for `offer.direction`, then, only while `custody` is still
    /// live and the offer is still live on its ledger entry under the state lock, spawn the
    /// custody task and install it as the active screen session. A fenced or expired accept
    /// closes its legs and starts no capture or input.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn start_host_custody(
        &self,
        offer: &ScreenShareOffer,
        custody: &ReservationGuard,
        expected_viewer_control: NodeId,
        expected_viewer_media: NodeId,
        viewer_legs: Option<(OrderedCandidates, OrderedCandidates)>,
        requested_interactive: bool,
        source_mode: &str,
        source_explicit_display: bool,
        os_permissions: &plugged_in_protocol::PermissionReport,
        peer_daemon_id: Option<String>,
        #[cfg_attr(not(target_os = "linux"), allow(unused_variables))] from_daemon: bool,
    ) -> Result<HostCustodyStarted, Reject> {
        // Host-authoritative scope: downgrade to ViewOnly when injection is not permitted.
        let granted_allow_input = requested_interactive
            && (!self.options.inject_to_os
                || os_permissions.is_granted(PermissionKind::Accessibility));
        let granted_permissions = if granted_allow_input {
            ScreenPermission::Interactive
        } else {
            ScreenPermission::ViewOnly
        };
        let bind_addr = SocketAddr::new(self.bind_ip(), 0);

        let (legs, control_candidates, media_candidates) = match viewer_legs {
            None => {
                let control = QuicPeer::bind_mutual_pinned(
                    bind_addr,
                    PathKind::DirectLan,
                    TrafficClass::InteractiveVoice,
                    BufferProfile::Input,
                    expected_viewer_control,
                )
                .map_err(|e| {
                    (
                        "screen_host_bind_failed",
                        format!("failed to bind mutually-pinned VO control listener: {e}"),
                    )
                })?;
                let media = match QuicPeer::bind_mutual_pinned(
                    bind_addr,
                    PathKind::DirectLan,
                    TrafficClass::InteractiveVideo,
                    BufferProfile::Media,
                    expected_viewer_media,
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        control.close();
                        return Err((
                            "screen_host_bind_failed",
                            format!("failed to bind mutually-pinned VI media listener: {e}"),
                        ));
                    }
                };
                let (ctrl_c, media_c) = self.paired_candidates(&control, &media).await;
                let slot = SingleUseBindSlot::new(&offer.session_id, &offer.session_binding_token);
                let (slot, ok_cands) = match slot {
                    Ok(s) => (s, !ctrl_c.is_empty() && !media_c.is_empty()),
                    Err(e) => {
                        control.close();
                        media.close();
                        return Err(("invalid_offer", format!("cannot arm bind slot: {e}")));
                    }
                };
                if !ok_cands {
                    control.close();
                    media.close();
                    return Err((
                        "no_candidates",
                        "no reachable local candidates for the host VO + VI listeners".into(),
                    ));
                }
                let accept_timeout =
                    Duration::from_secs(offer.ttl_secs.clamp(5, 60).saturating_add(15));
                // Stop early when already fenced, before binding a Tier 3 rig.
                if !self.custody_live(custody).await {
                    control.close();
                    media.close();
                    return Err(custody_fenced("accepting"));
                }
                let iroh = self.bind_iroh_tier(offer).await;
                (
                    HostLegs::Listen {
                        control: Arc::new(control),
                        media: Arc::new(media),
                        slot: Arc::new(slot),
                        timeout: accept_timeout,
                        token: offer.session_binding_token.clone(),
                        iroh,
                    },
                    ctrl_c,
                    media_c,
                )
            }
            Some((viewer_control, viewer_media)) => {
                let control = QuicPeer::bind_client_only(
                    bind_addr,
                    TrafficClass::InteractiveVoice,
                    BufferProfile::Input,
                )
                .map_err(|e| {
                    (
                        "screen_host_bind_failed",
                        format!("failed to bind VO control dialer: {e}"),
                    )
                })?;
                let media = match QuicPeer::bind_client_only(
                    bind_addr,
                    TrafficClass::InteractiveVideo,
                    BufferProfile::Media,
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        control.close();
                        return Err((
                            "screen_host_bind_failed",
                            format!("failed to bind VI media dialer: {e}"),
                        ));
                    }
                };
                (
                    HostLegs::Dial {
                        control: Arc::new(control),
                        media: Arc::new(media),
                        control_candidates: viewer_control,
                        media_candidates: viewer_media,
                        expected_control: expected_viewer_control,
                        expected_media: expected_viewer_media,
                        session_id: offer.session_id.clone(),
                        token: offer.session_binding_token.clone(),
                    },
                    Vec::new(),
                    Vec::new(),
                )
            }
        };
        // Shared with the custody task, so a fenced accept can still close the legs.
        let legs = Arc::new(legs);

        let (iroh_block, relay_block) = legs.iroh_advertisement();
        let host_iroh_rig = legs.iroh_rig();
        let (control_peer, media_peer) = legs.peers();
        let host_node_id = control_peer.node_id().to_hex();
        let host_media_node_id = media_peer.node_id().to_hex();
        let local_addr = control_peer
            .local_addr()
            .map_or_else(|_| bind_addr.to_string(), |a| a.to_string());

        // Only swd vouches for the authenticated federation caller. Other
        // seat clients can put arbitrary peer IDs in the request for display.
        #[cfg(target_os = "linux")]
        let sound_peer = peer_daemon_id
            .clone()
            .filter(|_| sound::eligible(from_daemon, &offer.source_mode, source_mode));
        #[cfg(target_os = "macos")]
        let mac_sound_binding = offer.session_binding_token.clone();
        #[cfg(target_os = "linux")]
        let (sound_binding, sound_session, sound_auth) = (
            offer.session_binding_token.clone(),
            offer.session_id.clone(),
            self.auth_policy.clone(),
        );
        let host_source = if self.options.capture_os {
            HostSourceMode::from_wire_str(source_mode)
        } else {
            HostSourceMode::Synthetic
        };
        let host_lease = Arc::clone(&self.lease);
        let use_noop_injector = !self.options.inject_to_os;
        let injector_factory = if granted_permissions == ScreenPermission::Interactive {
            self.injector_factory.clone()
        } else {
            None
        };
        let portal_attachment_factory = self
            .portal_attachment_factory
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let static_tile_rx_factory = self
            .static_tile_rx_factory
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let session_id_for_factories = offer.session_id.clone();

        let peer_addr_slot: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
        let connected = Arc::new(AtomicBool::new(false));
        let running = Arc::new(AtomicBool::new(true));
        let stats = Arc::new(PinnedHostStats::new());
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        // Bounded host-side flight recorder (closes `telemetry: None`) with a session-scoped
        // stress controller so `STRS` directives never leak into other sessions.
        let stress = StressController::new_shared();
        let flight = Arc::new(SessionFlightRecorder::new("host", Arc::clone(&stress)));
        let flight_task = Arc::clone(&flight);
        let relay_clamp = Arc::new(RelayClampGovernor::new(self.options.iroh_tier.fallback));
        let diagnostics_stress = self.options.diagnostics_stress;
        let resolved_mode = SourceMode::parse(source_mode).unwrap_or_default();
        let physical_wake_policy =
            PhysicalWakePolicy::from_env().for_source(resolved_mode, source_explicit_display);

        let peer_slot_task = Arc::clone(&peer_addr_slot);
        let conn_task = Arc::clone(&connected);
        let run_task = Arc::clone(&running);
        let stats_task = Arc::clone(&stats);
        let power_task = self.power.clone();
        let network_task = self.network.clone();
        let (control_handle, media_handle) = legs.peer_handles();
        let legs_task = Arc::clone(&legs);

        #[cfg(test)]
        self.custody_checkpoint(CustodyCheckpoint::HostBeforeInstall)
            .await;

        // Atomic custody gate: verify the reservation, spawn the custody task, and install
        // the session in one critical section. A stop that lands earlier fences this accept
        // before anything starts; one that lands later finds the installed session and stops
        // it through `shutdown_tx`.
        //
        // The offer's lifetime is judged here against its authoritative ledger entry and the
        // current wall clock, not against a deadline copied before the async setup: the entry
        // may have been ended since (a forward wall-clock step seen by a resubmit), and a
        // later clock correction must not revive it.
        let mut st = self.state.lock().await;
        let wall_now = self.wall_now_unix_secs();
        let refused = if self.resource_fence.active_cleanups() > 0 {
            Some((
                "resource_wedged",
                "previous host session protective cleanup is still in progress; refusing new host screen session until it completes".to_owned(),
            ))
        } else if self.resource_fence.abandoned_display_ops() > 0 {
            Some((
                "resource_wedged",
                "previous session display restore is still wedged in the OS; refusing new host screen session until it completes".to_owned(),
            ))
        } else if granted_allow_input && self.resource_fence.abandoned_input_ops() > 0 {
            Some((
                "resource_wedged",
                "previous session input injector is still wedged in the OS; refusing new interactive session until it completes".to_owned(),
            ))
        } else if !st.custody.is_live(custody) {
            Some(custody_fenced("accepting"))
        } else if st
            .incoming_offers
            .revalidate(&screen_offer_lease(offer), wall_now, Instant::now())
            .is_err()
        {
            Some((
                "expired_offer",
                "screen offer expired before the host session could start".to_owned(),
            ))
        } else if st.screens().any(|other| {
            other.session_id != offer.session_id
                && [other.source_mode.as_str(), source_mode].contains(&"virtual")
        }) {
            // Each virtual display is its own monitor, so a second viewer would not see the first.
            Some((
                "busy",
                "another device is viewing this seat, and a virtual display takes only one viewer"
                    .to_owned(),
            ))
        } else if !st.claim_screen_install(custody) {
            Some(custody_fenced("accepting"))
        } else {
            None
        };
        if let Some(r) = refused {
            drop(st);
            legs.close_all().await;
            return Err(r);
        }
        // Advance the active host display generation under the install lock so any older
        // session's late unstarted display restore is fenced out (F-13 Blocker 3).
        let session_gen = self.resource_fence.activate_host_session();
        let display_restore = self.display_restore_hook.clone().map(|hook| {
            SessionDisplayRestore::new(hook, Arc::clone(&self.resource_fence), session_gen)
        });
        let input_fallback = (granted_permissions == ScreenPermission::Interactive
            && (!use_noop_injector || injector_factory.is_some()))
        .then(|| {
            InputReleaseFallback::new(
                Arc::clone(&self.resource_fence),
                Arc::clone(&self.control_floor),
                session_gen,
                Arc::clone(&stats),
            )
        });
        // The seat has one virtual microphone and camera: the first device keeps them.
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let (offer_allow_mic, offer_allow_camera) = if st
            .screens()
            .any(|other| other.session_id != offer.session_id)
        {
            (Some(false), Some(false))
        } else {
            (offer.allow_mic, offer.allow_camera)
        };
        let fallback_task = input_fallback.clone();
        let host_caps = host_pifs_capabilities();
        let effective_pifs =
            resolve_host_pifs_answer(granted_permissions, offer.pifs_capabilities, host_caps);
        // Always record negotiated PIFS capabilities on stats BEFORE launching the host streamer,
        // including PifsCapabilities::none() for ViewOnly or explicitly disabled sessions.
        stats.set_pifs_capabilities(effective_pifs);
        let started_at = Instant::now();
        let supervisor = ScreenCleanupSupervisor::new(
            offer.session_id.clone(),
            started_at,
            Arc::clone(&stats),
            shutdown_tx.clone(),
            display_restore,
            input_fallback,
            Arc::clone(&self.fault_sink),
            Arc::clone(&self.resource_fence),
        );
        let provider = Arc::new(SeatHostReplacementProvider::new(
            offer,
            custody.generation,
            from_daemon,
            self.network.clone(),
        ));
        let mut recovery = SessionRecoveryConfig::new(
            offer.session_id.clone(),
            custody.generation,
            provider.clone(),
        );
        recovery.enabled = true;
        let task_provider = Arc::clone(&provider);
        let sup_task = Arc::clone(&supervisor);
        let (offer_video_capability, negotiated_chroma) =
            resolve_offer_video_capability_with_chroma(
                offer.max_fps,
                Some(local_host_encode_chroma_capabilities()),
                offer.video_chroma,
                self.options.prefer_hevc_444_8,
            );
        let offer_requested_width = offer.requested_width;
        let offer_requested_height = offer.requested_height;
        let offer_viewer_chroma = offer.video_chroma;
        let negotiated_pixel_format = plugged_in_session::PixelFormat::from(negotiated_chroma);
        let task = tokio::spawn(async move {
            let legs = legs_task;
            // A stop can win the race to this task's first poll: start no capture then.
            let stopped = *shutdown_rx.borrow();
            // On an idle Mutter desktop the first PipeWire consumer can get
            // the only image until damage. For view-only physical shares let
            // video be that consumer, including prebuild and cold fallback.
            let cursor_owner = (cfg!(target_os = "linux")
                && host_source == HostSourceMode::Display
                && !granted_allow_input)
                .then_some(plugged_in_protocol::CursorOwner::EmbeddedInVideo);
            let mut started_capture = if stopped {
                None
            } else {
                PrestartedMonitorCapture::try_start_for_with_format(
                    host_source,
                    cursor_owner,
                    offer_video_capability,
                    Some(negotiated_pixel_format),
                    None,
                )
            };
            if let Some(ref mut cap) = started_capture {
                cap.attach_stats(Arc::clone(&stats_task));
            }
            // The revocation is signalled under the state lock and can land while the capture
            // is starting: cancel any started capture boundedly so faults reach `stats_task`.
            let revoked_meanwhile = *shutdown_rx.borrow();
            let prestarted_capture = if revoked_meanwhile {
                if let Some(cap) = started_capture {
                    cap.cancel_bounded().await;
                }
                None
            } else {
                started_capture
            };
            let established = {
                let establish = legs.establish(network_task.as_ref());
                tokio::pin!(establish);
                tokio::select! {
                    biased;
                    () = wait_for_shutdown(&mut shutdown_rx) => None,
                    res = &mut establish => match res {
                        Ok(pair) => Some(pair),
                        Err(e) => {
                            eprintln!("[plugged-in-seat] screen host legs not established: {e}");
                            None
                        }
                    },
                }
            };
            // Last revocation check before the injector and the streamer exist. The streamer
            // watches `shutdown_rx` itself from then on.
            let revoked_before_start = *shutdown_rx.borrow();
            let established = if revoked_before_start {
                None
            } else {
                established
            };
            let ran_streamer = established.is_some();
            if let Some(pair) = established {
                let iroh_rig = host_iroh_rig.filter(|_| pair.is_iroh());
                let (control_session, media_session) = pair.into_legs(&stress);
                // B2 & L2: attach session-owned HostPifsManager when effective PIFS capabilities
                // are non-empty (Interactive sessions where the viewer omitted capabilities or
                // advertised overlapping capabilities; disabled for ViewOnly or explicit none()).
                stats_task.set_pifs_capabilities(effective_pifs);
                let pifs_manager = if !effective_pifs.is_empty() {
                    let mgr_cfg = plugged_in_session::HostPifsManagerConfig {
                        mode_pref: if effective_pifs.lazy_mount {
                            plugged_in_protocol::TransferMode::LazyMount
                        } else {
                            plugged_in_protocol::TransferMode::EagerStream
                        },
                        publish_to_clipboard: cfg!(any(target_os = "macos", target_os = "linux")),
                        allowed_capabilities: Some(effective_pifs),
                        ..plugged_in_session::HostPifsManagerConfig::default()
                    };
                    let mgr = Arc::new(plugged_in_session::HostPifsManager::new(
                        mgr_cfg,
                        Arc::clone(&stats_task),
                    ));
                    let pifs_allow_input = granted_permissions == ScreenPermission::Interactive;
                    let relay_in_use = control_session.network_path().is_relayed()
                        || media_session.network_path().is_relayed();
                    stats_task
                        .set_pifs_config(mgr.host_pifs_config(pifs_allow_input, relay_in_use));
                    Some(mgr)
                } else {
                    None
                };
                let sampler = spawn_waterfall_sampler(
                    Arc::clone(&flight_task),
                    Arc::clone(&stats_task),
                    shutdown_rx.clone(),
                );
                *peer_slot_task
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                    Some(control_session.remote_addr());
                conn_task.store(true, Ordering::Release);
                let custom_injector = if let Some(make) = injector_factory.as_ref() {
                    let inner = make();
                    Some(match fallback_task.as_ref() {
                        Some(fallback) => fallback.install(inner),
                        None => inner,
                    })
                } else if granted_permissions == ScreenPermission::Interactive && !use_noop_injector
                {
                    match plugged_in_platform::native_injector_with_lease(
                        host_lease.as_ref(),
                        plugged_in_platform::ModifierPolicy::Physical,
                    ) {
                        Ok(inner) => Some(match fallback_task.as_ref() {
                            Some(fallback) => fallback.install(inner),
                            None => inner,
                        }),
                        Err(e) => {
                            eprintln!(
                                "[plugged-in-seat] native host input injection unavailable ({e}); continuing video-only"
                            );
                            None
                        }
                    }
                } else {
                    None
                };
                let portal = portal_attachment_factory
                    .as_ref()
                    .and_then(|make| make(&session_id_for_factories, granted_allow_input))
                    .map(|att| att.with_viewer_video_chroma(offer_viewer_chroma))
                    .filter(|att| {
                        plugged_in_session::portal_chroma_compatible_with_viewer(
                            att.frame_tap.source_chroma(),
                            att.viewer_video_chroma,
                        )
                    });
                let static_tile_rx = static_tile_rx_factory
                    .as_ref()
                    .and_then(|make| make(&session_id_for_factories));
                let config = PinnedHostConfig {
                    control_session: control_session.clone(),
                    media_session: media_session.clone(),
                    source: host_source,
                    permissions: granted_permissions,
                    seat_lease: Some(Arc::clone(&host_lease)),
                    use_noop_injector,
                    custom_injector,
                    telemetry: Some(flight_task.hub()),
                    shutdown: shutdown_rx.clone(),
                    stats: Arc::clone(&stats_task),
                    power: power_task,
                    physical_wake_policy,
                    network: network_task,
                    control_peer: Some(control_handle),
                    media_peer: Some(media_handle),
                    cursor_owner,
                    cursor_sampler: None,
                    bulk_pressure_feed: None,
                    bulk_workload: None,
                    target_bitrate_kbps: None,
                    high_entropy_synthetic: false,
                    vt_data_rate_limits_mode: VtDataRateLimitsMode::Default,
                    receiver_video_capability: offer_video_capability,
                    requested_width: offer_requested_width,
                    requested_height: offer_requested_height,
                    pixel_format: Some(negotiated_pixel_format),
                    diagnostics_stress,
                    relay_clamp: Some(relay_clamp),
                    recovery: Some(recovery),
                    iroh_rig,
                    portal,
                    static_tile_rx,
                    gdr_loss_recovery: false,
                };
                #[cfg(target_os = "linux")]
                let res = sound::run(
                    config,
                    prestarted_capture,
                    &sound_binding,
                    &sound_session,
                    &sound_auth,
                    sound_peer.as_deref(),
                    offer_allow_mic,
                    offer_allow_camera,
                )
                .await;
                #[cfg(target_os = "macos")]
                let res = mac_sound::run(
                    config,
                    prestarted_capture,
                    &mac_sound_binding,
                    offer_allow_mic,
                    offer_allow_camera,
                )
                .await;
                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                let res = plugged_in_session::run_pinned_host_streamer_prestarted(
                    config,
                    prestarted_capture,
                )
                .await;
                if let Err(err) = res {
                    eprintln!("[plugged-in-seat] pinned host streamer error: {err}");
                }
                if let Some(mgr) = pifs_manager {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(10),
                        tokio::task::spawn_blocking(move || mgr.teardown()),
                    )
                    .await;
                }
                control_session.close();
                media_session.close();
                sampler.abort();
            } else if let Some(cap) = prestarted_capture {
                cap.cancel_bounded().await;
            }
            task_provider.cancel();
            // F-13 Bug 9: route natural completion through the EXACT SAME protective cleanup +
            // fault-recording path as explicit stop BEFORE flipping `running = false`.
            sup_task.run_natural_exit_cleanup(ran_streamer).await;
            conn_task.store(false, Ordering::Release);
            run_task.store(false, Ordering::Release);
            legs.close_all().await;
        });
        supervisor.set_task(task);

        // A displaced session is revoked here, under the lock, and joined outside it.
        let prev = st.install_screen(ActiveScreenSessionRuntime {
            replacement: Some(provider),
            custody_gen: custody.generation,
            session_id: offer.session_id.clone(),
            binding_token: offer.session_binding_token.clone(),
            peer_daemon_id,
            peer_label: offer.viewer_label.clone(),
            role: "host".into(),
            source_mode: source_mode.to_owned(),
            allow_input: granted_allow_input,
            local_addr,
            peer_addr: peer_addr_slot,
            connected,
            running,
            stats,
            flight: Some(Arc::clone(&flight)),
            supervisor,
        });
        st.last_flight = Some((offer.session_id.clone(), flight));
        drop(st);
        if let Some(prev) = prev {
            let _ = prev.shutdown().await;
        }

        Ok(HostCustodyStarted {
            host_node_id,
            host_media_node_id,
            permissions: granted_permissions,
            control_candidates,
            media_candidates,
            iroh: iroh_block,
            relay: relay_block,
            pifs_capabilities: effective_pifs,
            negotiated_chroma,
        })
    }

    /// Viewer side: validate the host's v2 answer against the pending offer, record the viewer
    /// lease, and return a [`ViewerSessionGrant`]. Agent-owned viewers also establish both legs.
    #[allow(clippy::too_many_lines)]
    async fn handle_commit_screen_viewer(
        &self,
        session_id: &str,
        answer: ScreenShareAnswer,
    ) -> SeatResponse {
        let validated = match self.validate_screen_answer(session_id, &answer) {
            Ok(v) => v,
            Err(r) => return reject(r),
        };

        let (pending, prev_screens, reservation) = {
            let mut st = self.state.lock().await;
            let Some(ref p) = st.pending_screen_viewer else {
                return error_response(
                    "no_pending_offer",
                    "no pending screen viewer offer found (expired or already committed)",
                );
            };
            if p.session_id != session_id {
                return error_response(
                    "session_mismatch",
                    "commit session_id does not match pending screen viewer offer",
                );
            }
            if st.retired_screen_sessions.contains(session_id) {
                st.pending_screen_viewer = None;
                return reject(session_retired(session_id));
            }
            if Instant::now() > p.expires_at {
                st.pending_screen_viewer = None;
                return error_response(
                    "expired_offer",
                    "pending screen viewer offer expired before commit",
                );
            }
            if p.direction != answer.direction {
                return error_response(
                    "invalid_answer",
                    format!(
                        "answer direction {:?} does not match offer direction {:?}",
                        answer.direction, p.direction
                    ),
                );
            }
            if p.pin_scheme != answer.pin_scheme {
                return error_response("invalid_answer", "answer pin_scheme does not match offer");
            }
            if p.permissions == ScreenPermission::ViewOnly
                && answer.permissions == ScreenPermission::Interactive
            {
                return error_response(
                    "invalid_answer",
                    "host answer escalated a view_only request to interactive",
                );
            }
            let Some(pending) = st.pending_screen_viewer.take() else {
                return error_response("no_pending_offer", "pending screen viewer offer vanished");
            };
            // Reserve custody for BOTH viewer custody kinds before the lock drops: a stop or
            // sleep during the previous session's teardown, the grant, or the connect fences
            // this commit. The newest commit replaces any older one still in flight. The
            // guard ends the reservation on every early return and when this future is
            // dropped.
            st.custody.supersede(CustodyStage::ConnectingViewer, None);
            let reservation = st
                .custody
                .reserve(CustodyStage::ConnectingViewer, &pending.session_id);
            // The sessions this commit replaces are revoked here, under the lock.
            let prev = st.take_screens(Some(&pending.session_id));
            (pending, prev, reservation)
        };

        for prev in prev_screens {
            let _ = prev.shutdown().await;
        }

        let (grant_control, grant_media) = match &validated.host_candidates {
            Some((c, m)) => (to_candidate_addrs(c), to_candidate_addrs(m)),
            None => (
                pending.viewer_control_candidates.clone(),
                pending.viewer_media_candidates.clone(),
            ),
        };
        let negotiated_chroma = answer.negotiated_chroma.unwrap_or_else(|| {
            resolve_offer_video_capability_with_chroma(
                None,
                answer.video_chroma,
                pending.viewer_video_chroma,
                self.options.prefer_hevc_444_8,
            )
            .1
        });
        let grant = ViewerSessionGrant {
            session_id: pending.session_id.clone(),
            host_label: answer.host_label.clone(),
            host_node_id: validated.host_control.to_hex(),
            host_media_node_id: Some(validated.host_media.to_hex()),
            pin_scheme: pending.pin_scheme,
            direction: pending.direction,
            permissions: answer.permissions,
            control_candidates: grant_control,
            media_candidates: grant_media,
            session_binding_token: pending.session_binding_token.clone(),
            expires_at_unix_s: pending.expires_at_unix_s,
            carrier_tier: None,
            iroh: answer.iroh.clone(),
            relay: answer.relay.clone(),
            negotiated_chroma: (negotiated_chroma != NegotiatedChroma::Nv12)
                .then_some(negotiated_chroma),
        };
        let allow_input = answer.permissions == ScreenPermission::Interactive;
        let label = pending.peer_label.clone();
        let source_mode = pending.source_mode.clone();

        let PendingScreenViewerOffer {
            session_id: pending_session_id,
            peer_daemon_id,
            session_binding_token: binding_token,
            custody,
            ..
        } = pending;

        match custody {
            ViewerCustody::Delegated => {
                // The presentation process owns both legs; record the viewer lease so
                // `StopScreenSession` / `Status` see it.
                let peer_addr = grant
                    .control_candidates
                    .first()
                    .map(|c| c.addr)
                    .filter(|_| grant.direction == ScreenDialDirection::ViewerDialsHost);
                let connected = Arc::new(AtomicBool::new(true));
                let running = Arc::new(AtomicBool::new(true));
                let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
                let conn_task = Arc::clone(&connected);
                let run_task = Arc::clone(&running);

                #[cfg(test)]
                self.custody_checkpoint(CustodyCheckpoint::ViewerBeforeInstall)
                    .await;

                // Atomic custody gate: a fenced commit records no viewer lease and hands out
                // no grant.
                let mut st = self.state.lock().await;
                if !st.claim_screen_install(&reservation) {
                    return reject(custody_fenced("connecting"));
                }
                let stats = Arc::new(PinnedHostStats::new());
                let supervisor = ScreenCleanupSupervisor::new(
                    pending_session_id.clone(),
                    Instant::now(),
                    Arc::clone(&stats),
                    shutdown_tx,
                    None,
                    None,
                    Arc::clone(&self.fault_sink),
                    Arc::clone(&self.resource_fence),
                );
                let task = tokio::spawn(async move {
                    wait_for_shutdown(&mut shutdown_rx).await;
                    conn_task.store(false, Ordering::Release);
                    run_task.store(false, Ordering::Release);
                });
                supervisor.set_task(task);
                let prev = st.install_screen(ActiveScreenSessionRuntime {
                    replacement: None,
                    custody_gen: reservation.generation,
                    session_id: pending_session_id,
                    binding_token,
                    peer_daemon_id,
                    peer_label: label.clone(),
                    role: "viewer".into(),
                    source_mode: source_mode.clone(),
                    allow_input,
                    local_addr: "delegated".into(),
                    peer_addr: Arc::new(Mutex::new(peer_addr)),
                    connected,
                    running,
                    stats,
                    flight: Default::default(),
                    supervisor,
                });
                drop(st);
                if let Some(prev) = prev {
                    let _ = prev.shutdown().await;
                }
                SeatResponse::ScreenCommitted {
                    connected: true,
                    message: format!(
                        "Granted delegated dual-channel screen viewer for {label} ({source_mode}, {:?}, {:?})",
                        grant.direction, grant.permissions
                    ),
                    viewer_grant: Some(grant),
                }
            }
            ViewerCustody::AgentOwned(transport) => {
                let local_addr = transport
                    .peers()
                    .0
                    .local_addr()
                    .map_or_else(|_| "unbound".to_owned(), |a| a.to_string());
                #[cfg(test)]
                self.custody_checkpoint(CustodyCheckpoint::ViewerBeforeConnect)
                    .await;

                // A fence aborts the connect at once instead of letting it run to its deadline.
                let mut revoked = reservation.revoked.clone();
                let established = tokio::select! {
                    biased;
                    () = wait_for_shutdown(&mut revoked) => None,
                    res = tokio::time::timeout(
                        COMMIT_DIAL_DEADLINE + Duration::from_secs(1),
                        establish_viewer_legs(
                            &transport,
                            &grant,
                            &validated,
                            self.network.as_ref(),
                        ),
                    ) => Some(res),
                };
                let outcome = match established {
                    None => Err(custody_fenced("connecting")),
                    Some(Ok(Ok(legs))) => Ok(legs),
                    Some(Ok(Err(e))) => Err((
                        "screen_dial_failed",
                        format!("failed to establish pinned VO + VI viewer legs: {e}"),
                    )),
                    Some(Err(_)) => Err((
                        "dial_timeout",
                        "timed out establishing pinned VO + VI viewer legs".to_owned(),
                    )),
                };
                let (control, media, peer) = match outcome {
                    Ok(legs) => legs,
                    Err(r) => {
                        // Returning drops the guard, which ends the reservation.
                        close_transport(&transport);
                        return reject(r);
                    }
                };

                let connected = Arc::new(AtomicBool::new(true));
                let running = Arc::new(AtomicBool::new(true));
                let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
                let conn_task = Arc::clone(&connected);
                let run_task = Arc::clone(&running);

                #[cfg(test)]
                self.custody_checkpoint(CustodyCheckpoint::ViewerBeforeInstall)
                    .await;

                // Atomic custody gate: a stop that landed while connecting closes both legs
                // and installs nothing. Verify, spawn, and install in one critical section.
                let mut st = self.state.lock().await;
                if !st.claim_screen_install(&reservation) {
                    drop(st);
                    control.close();
                    media.close();
                    close_transport(&transport);
                    return reject(custody_fenced("connecting"));
                }
                let stats = Arc::new(PinnedHostStats::new());
                let supervisor = ScreenCleanupSupervisor::new(
                    pending_session_id.clone(),
                    Instant::now(),
                    Arc::clone(&stats),
                    shutdown_tx,
                    None,
                    None,
                    Arc::clone(&self.fault_sink),
                    Arc::clone(&self.resource_fence),
                );
                let task = tokio::spawn(async move {
                    tokio::select! {
                        () = wait_for_shutdown(&mut shutdown_rx) => {}
                        () = control.closed() => {}
                        () = media.closed() => {}
                    }
                    control.close();
                    media.close();
                    conn_task.store(false, Ordering::Release);
                    run_task.store(false, Ordering::Release);
                    close_transport(&transport);
                });
                supervisor.set_task(task);
                let prev = st.install_screen(ActiveScreenSessionRuntime {
                    replacement: None,
                    custody_gen: reservation.generation,
                    session_id: pending_session_id,
                    binding_token,
                    peer_daemon_id,
                    peer_label: label.clone(),
                    role: "viewer".into(),
                    source_mode: source_mode.clone(),
                    allow_input,
                    local_addr,
                    peer_addr: Arc::new(Mutex::new(Some(peer))),
                    connected,
                    running,
                    stats,
                    flight: Default::default(),
                    supervisor,
                });
                drop(st);
                if let Some(prev) = prev {
                    let _ = prev.shutdown().await;
                }

                SeatResponse::ScreenCommitted {
                    connected: true,
                    message: format!(
                        "Connected mutually pinned dual-channel screen viewer to {label} ({source_mode} via {peer})"
                    ),
                    viewer_grant: Some(grant),
                }
            }
        }
    }

    /// Stateless v2 answer checks (before touching the pending offer).
    fn validate_screen_answer(
        &self,
        session_id: &str,
        answer: &ScreenShareAnswer,
    ) -> Result<ValidatedScreenAnswer, Reject> {
        if answer.protocol_version != SEAT_PROTOCOL_VERSION {
            return Err((
                "protocol_mismatch",
                format!(
                    "unsupported screen answer protocol version {} (screen sharing requires {SEAT_PROTOCOL_VERSION})",
                    answer.protocol_version
                ),
            ));
        }
        if !answer.candidates.is_empty() {
            return Err((
                "invalid_answer",
                "legacy single-array candidates are rejected in v2 screen answers".into(),
            ));
        }
        if answer.session_id != session_id {
            return Err((
                "session_mismatch",
                format!(
                    "screen answer session_id '{}' does not match commit session_id '{session_id}'",
                    answer.session_id
                ),
            ));
        }
        if let Some(relay) = &answer.relay {
            relay
                .validate()
                .map_err(|e| ("forbidden_relay", e.to_string()))?;
        }
        if let Some(iroh) = &answer.iroh {
            iroh.validate()
                .map_err(|e| ("invalid_iroh_endpoints", e.to_string()))?;
        }
        if answer.readiness != SeatReadiness::Ready {
            return Err((
                "remote_not_ready",
                format!(
                    "remote screen host {} is not ready ({:?})",
                    answer.host_label, answer.readiness
                ),
            ));
        }
        let host_control = NodeId::from_hex(&answer.host_node_id)
            .map_err(|e| ("invalid_answer", format!("invalid host_node_id: {e}")))?;
        let host_media = answer
            .host_media_node_id
            .as_deref()
            .map(NodeId::from_hex)
            .transpose()
            .map_err(|e| ("invalid_answer", format!("invalid host_media_node_id: {e}")))?
            .unwrap_or(host_control);
        require_active_pin_scheme(answer.pin_scheme)?;
        if answer.permissions == ScreenPermission::Interactive && !answer.allow_input {
            return Err((
                "invalid_answer",
                "permissions=interactive is inconsistent with allow_input=false".into(),
            ));
        }
        let host_candidates = match answer.direction {
            // Iroh-only WAN grant: no `quinn` candidates, but a dialable `iroh` block (its
            // relay URLs possibly supplied by the answer's relay descriptor).
            ScreenDialDirection::ViewerDialsHost
                if answer.control_candidates.is_empty()
                    && answer.media_candidates.is_empty()
                    && answer.iroh.is_some() =>
            {
                let block = answer
                    .iroh
                    .clone()
                    .unwrap_or_default()
                    .with_relay_fallback(answer.relay.as_ref());
                block
                    .validate_dialable()
                    .map_err(|e| ("invalid_iroh_endpoints", e.to_string()))?;
                Some((Vec::new(), Vec::new()))
            }
            ScreenDialDirection::ViewerDialsHost => Some(
                validate_role_candidates(
                    &answer.control_candidates,
                    &answer.media_candidates,
                    self.options.loopback_only,
                )
                .map_err(|e| ("invalid_answer", e))?,
            ),
            ScreenDialDirection::HostDialsViewer => {
                if !answer.control_candidates.is_empty() || !answer.media_candidates.is_empty() {
                    return Err((
                        "invalid_answer",
                        "host_dials_viewer answers must not carry host candidates".into(),
                    ));
                }
                None
            }
        };
        Ok(ValidatedScreenAnswer {
            host_control,
            host_media,
            host_candidates,
        })
    }

    /// Stop the screen session `session_id`, or every screen session when `None`.
    ///
    /// The custody fence is raised first, under the same lock that takes the active session:
    /// a targeted stop revokes only the in-flight prepare, accept, and commit of its own
    /// session (a newer session under another id is untouched), and a seat-wide stop revokes
    /// all of them. The active session's shutdown is signalled under that lock too.
    ///
    /// # Session id contract
    ///
    /// The wire stop carries a session id and nothing else, so the seat cannot tell which
    /// attempt a stop was meant for. A stop that arrives late must therefore never find a
    /// different session under the id it names. The seat guarantees that by making a screen
    /// session id single-use:
    ///
    /// 1. A targeted stop is final for its id. The id is retired whether the stop found an
    ///    active session, in-flight work, or nothing at all (a stop that overtakes its own
    ///    accept). `AcceptScreenOffer`, `PrepareScreenViewer`, and `CommitScreenViewer` under
    ///    a retired id fail with `session_retired`.
    /// 2. A session that leaves the active slot retires its id: stopped by a seat-wide stop,
    ///    sleep or yield, replaced by a session under another id, or ended on its own.
    /// 3. On the host an id belongs to one offer, identified by its `session_binding_token`.
    ///    A different offer under an id that was admitted, is in flight, or is active fails
    ///    with `session_id_in_use`. The same offer sent again is a retry of the same session
    ///    and replaces the earlier attempt.
    /// 4. On the viewer a prepare mints a new offer every time. Before the session is
    ///    established, a newer prepare under the same id replaces the older attempt (pending
    ///    offer, in-flight prepare, in-flight commit). Once the session is established, a
    ///    prepare under its id fails with `session_id_in_use`.
    ///
    /// So a delayed stop for an id can only end the session that id has always named, or an
    /// attempt of that same session. A distinct newer session needs a new id, which the stop
    /// does not match. A seat-wide stop names no id: it ends whatever is there when it
    /// arrives and retires only the id of an established session.
    ///
    /// Limits: retired ids are remembered per process, newest [`MAX_RETIRED_SCREEN_SESSIONS`]
    /// first, and the host's offer binding lasts as long as the ledger tracks the offer (at
    /// least [`OFFER_REPLAY_RETENTION`]) or the session is active. A caller that reuses an id
    /// after those bounds is outside the contract.
    async fn handle_stop_screen_session(&self, session_id: Option<&str>) -> SeatResponse {
        let (to_stop, cancelled_connecting) = {
            let mut st = self.state.lock().await;
            match session_id {
                Some(expected) => {
                    let cancelled = st.custody.fence_session(expected) > 0;
                    if st
                        .pending_screen_viewer
                        .as_ref()
                        .is_some_and(|p| p.session_id == expected)
                    {
                        st.pending_screen_viewer = None;
                    }
                    // Final for this id, whatever the stop found.
                    st.retired_screen_sessions.retire(expected);
                    if let Some(screen) = st.take_screen(expected) {
                        (vec![screen], cancelled)
                    } else if cancelled {
                        (Vec::new(), true)
                    } else {
                        return SeatResponse::Ok {
                            message: "Screen session already inactive".into(),
                        };
                    }
                }
                None => {
                    let cancelled = st.custody.fence_all() > 0;
                    st.pending_screen_viewer = None;
                    (st.take_screens(None), cancelled)
                }
            }
        };
        if !to_stop.is_empty() {
            // Already revoked, so they wind down side by side.
            let mut faults = Vec::new();
            for screen in to_stop {
                faults.extend(screen.shutdown().await);
            }
            let lines: Vec<String> = faults.iter().map(AbandonedScreenWorker::log_line).collect();
            if lines.is_empty() {
                SeatResponse::Ok {
                    message: "Screen session stopped cleanly".into(),
                }
            } else {
                // Stopped (custody revoked, input released, display restored), but never
                // claim a clean exit when a worker was aborted or abandoned.
                SeatResponse::Ok {
                    message: format!("Screen session stopped with faults: {}", lines.join("; ")),
                }
            }
        } else if cancelled_connecting {
            SeatResponse::Ok {
                message: "Cancelled in-flight screen session".into(),
            }
        } else {
            SeatResponse::Ok {
                message: "No active screen session".into(),
            }
        }
    }
}

struct HostCustodyStarted {
    host_node_id: String,
    host_media_node_id: String,
    permissions: ScreenPermission,
    control_candidates: Vec<CandidateAddr>,
    media_candidates: Vec<CandidateAddr>,
    iroh: Option<IrohSessionEndpoints>,
    relay: Option<RelayDescriptor>,
    pifs_capabilities: plugged_in_protocol::PifsCapabilities,
    negotiated_chroma: NegotiatedChroma,
}

fn host_pifs_capabilities() -> plugged_in_protocol::PifsCapabilities {
    plugged_in_protocol::PifsCapabilities {
        eager: true,
        lazy_mount: plugged_in_platform::host_supports_lazy_mount(),
    }
}

const fn resolve_host_pifs_answer(
    granted_permissions: ScreenPermission,
    offer_caps: Option<plugged_in_protocol::PifsCapabilities>,
    host_caps: plugged_in_protocol::PifsCapabilities,
) -> plugged_in_protocol::PifsCapabilities {
    if !matches!(granted_permissions, ScreenPermission::Interactive) {
        return plugged_in_protocol::PifsCapabilities::none();
    }
    match offer_caps {
        Some(viewer_caps) if viewer_caps.is_empty() => {
            plugged_in_protocol::PifsCapabilities::none()
        }
        Some(viewer_caps) => {
            plugged_in_protocol::negotiate_pifs_capabilities(Some(host_caps), Some(viewer_caps))
        }
        // `swd` direct-offer path omits `pifs_capabilities`; enable host capabilities on
        // Interactive sessions.
        None => host_caps,
    }
}

/// Tier 3 rig bound for one host session plus the viewer's expected `VO` / `VI` ids.
struct HostIrohTier {
    rig: Arc<IrohDualRig>,
    expected_vo: Option<IrohEndpointId>,
    expected_vi: Option<IrohEndpointId>,
    /// Sovereign relay set (and admission token) the rig was bound with.
    relay: RelayDescriptor,
}

/// 10 Hz host waterfall sampler feeding the session flight recorder until shutdown.
fn spawn_waterfall_sampler(
    flight: Arc<SessionFlightRecorder>,
    stats: Arc<PinnedHostStats>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let started = Instant::now();
        let mut last_frames = stats.frames_sent();
        loop {
            tokio::select! {
                biased;
                () = wait_for_shutdown(&mut shutdown_rx) => return,
                _ = tick.tick() => {}
            }
            let frames = stats.frames_sent();
            let fps = (frames.saturating_sub(last_frames)) as f32 * 10.0;
            last_frames = frames;
            let tier = stats.carrier_tier();
            flight.record_waterfall(WaterfallSnapshot {
                ts_us: u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
                bitrate_kbps: stats.bitrate_kbps(),
                fps,
                dropped_frames: stats.oversized_datagram_drops(),
                carrier_tier: tier,
                relayed_low_bandwidth: stats.is_relayed_low_bandwidth(),
                ..WaterfallSnapshot::default()
            });
        }
    })
}

struct ValidatedScreenAnswer {
    host_control: NodeId,
    host_media: NodeId,
    /// Sanitized host `(VO, VI)` dial candidates (`ViewerDialsHost` only).
    host_candidates: Option<(OrderedCandidates, OrderedCandidates)>,
}

fn invalid_replacement() -> Reject {
    (
        "invalid_replacement",
        "invalid or inactive screen replacement".into(),
    )
}

/// Own both endpoints until the supervisor takes the proved pair. This guard
/// also covers cancellation during discovery, accept, dial and bind proof.
struct ReplacementCandidate {
    legs: HostLegs,
    pair_generation: u64,
    handed_off: bool,
}

impl Drop for ReplacementCandidate {
    fn drop(&mut self) {
        if !self.handed_off {
            self.legs.close();
        }
    }
}

struct ReplacementState {
    installed: u64,
    last_offered: u64,
    used_tokens: HashSet<u64>,
    used_pins: HashSet<NodeId>,
    pending: Option<ReplacementCandidate>,
}

struct ReplacementAttemptGuard<'a> {
    provider: &'a SeatHostReplacementProvider,
    generation: u64,
    armed: bool,
}

impl Drop for ReplacementAttemptGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut state = self.provider.lock();
            if state.installed < self.generation && state.pending.is_none() {
                state.last_offered = state.installed;
            }
        }
    }
}

struct SeatHostReplacementProvider {
    session_id: String,
    custody_generation: u64,
    from_daemon: bool,
    network: Option<Arc<NetworkCoordinator>>,
    token_keys: RandomState,
    state: Mutex<ReplacementState>,
    ready: tokio::sync::Notify,
    revoked: watch::Sender<bool>,
}

impl SeatHostReplacementProvider {
    fn new(
        offer: &ScreenShareOffer,
        custody_generation: u64,
        from_daemon: bool,
        network: Option<Arc<NetworkCoordinator>>,
    ) -> Self {
        let token_keys = RandomState::new();
        let used_pins = [
            Some(offer.viewer_node_id.as_str()),
            offer.viewer_media_node_id.as_deref(),
        ]
        .into_iter()
        .flatten()
        .filter_map(|s| NodeId::from_hex(s).ok())
        .collect();
        Self {
            session_id: offer.session_id.clone(),
            custody_generation,
            from_daemon,
            network,
            state: Mutex::new(ReplacementState {
                installed: 1,
                last_offered: 1,
                used_tokens: HashSet::from([token_keys.hash_one(&offer.session_binding_token)]),
                used_pins,
                pending: None,
            }),
            token_keys,
            ready: tokio::sync::Notify::new(),
            revoked: watch::channel(false).0,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ReplacementState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn check_generation(&self, generation: u64) -> Result<(), Reject> {
        let state = self.lock();
        if *self.revoked.borrow()
            || generation <= state.last_offered
            || state.installed.checked_add(1) != Some(generation)
        {
            return Err(invalid_replacement());
        }
        Ok(())
    }

    fn publish(
        &self,
        candidate: ReplacementCandidate,
        pins: [NodeId; 2],
        token: &str,
    ) -> Result<(), Reject> {
        let mut state = self.lock();
        if *self.revoked.borrow()
            || candidate.pair_generation <= state.last_offered
            || state.installed.checked_add(1) != Some(candidate.pair_generation)
            || pins.iter().any(|id| state.used_pins.contains(id))
            || !state.used_tokens.insert(self.token_keys.hash_one(token))
        {
            return Err(invalid_replacement());
        }
        state.used_pins.extend(pins);
        state.last_offered = candidate.pair_generation;
        state.pending = Some(candidate);
        self.ready.notify_one();
        Ok(())
    }

    async fn establish(
        &self,
        req: ReplacementPairRequest,
    ) -> Result<ReplacementLegPair, RecoveryError> {
        let invalid = || RecoveryError::Terminal("screen replacement revoked or stale".into());
        if req.session_id != self.session_id || req.custody_generation != self.custody_generation {
            return Err(invalid());
        }
        let mut candidate = loop {
            {
                let mut state = self.lock();
                if *self.revoked.borrow()
                    || state.installed.checked_add(1) != Some(req.next_pair_generation)
                {
                    return Err(invalid());
                }
                if let Some(candidate) = state.pending.take() {
                    break candidate;
                }
            }
            self.ready.notified().await;
        };
        let mut attempt_guard = ReplacementAttemptGuard {
            provider: self,
            generation: candidate.pair_generation,
            armed: true,
        };
        let pair = candidate
            .legs
            .establish(self.network.as_ref())
            .await
            .map_err(|err| RecoveryError::Transient(format!("replacement bind failed: {err}")))?;
        let carrier = pair.carrier_tier();
        let LegPair::Quinn { control, media } = pair else {
            return Err(invalid());
        };
        let label_addr = control.remote_addr();
        let (control_peer, media_peer) = candidate.legs.peer_handles();
        let mut state = self.lock();
        if *self.revoked.borrow() {
            return Err(invalid());
        }
        if control.is_closed() || media.is_closed() {
            return Err(RecoveryError::Transient(
                "replacement leg closed before handoff".into(),
            ));
        }
        state.installed = candidate.pair_generation;
        candidate.handed_off = true;
        attempt_guard.armed = false;
        Ok(ReplacementLegPair {
            pair_generation: candidate.pair_generation,
            control: control.into(),
            media: media.into(),
            label_addr,
            path: PathKind::classify_ip(label_addr.ip()),
            carrier,
            control_peer: Some(control_peer),
            media_peer: Some(media_peer),
        })
    }
}

impl ReplacementPairProvider for SeatHostReplacementProvider {
    fn establish_replacement(&self, request: ReplacementPairRequest) -> ReplacementFuture<'_> {
        Box::pin(async move {
            tokio::select! {
                biased;
                () = self.cancelled() => Err(RecoveryError::Terminal("screen grant revoked".into())),
                result = self.establish(request) => result,
            }
        })
    }

    fn cancelled(&self) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            let mut rx = self.revoked.subscribe();
            wait_for_shutdown(&mut rx).await;
        })
    }

    fn cancel(&self) {
        let mut state = self.lock();
        self.revoked.send_replace(true);
        drop(state.pending.take());
    }
}

/// Host-side endpoints for one screen session's two legs.
enum HostLegs {
    /// `ViewerDialsHost`: two mutually-pinned listeners verifying single-use bind proofs.
    Listen {
        control: Arc<QuicPeer>,
        media: Arc<QuicPeer>,
        slot: Arc<SingleUseBindSlot>,
        timeout: Duration,
        token: String,
        /// Optional Tier 3 sovereign `iroh` rig sharing `slot` with the `quinn` listeners.
        iroh: Option<HostIrohTier>,
    },
    /// `HostDialsViewer`: two client-only dialers proving the token to the viewer listeners.
    Dial {
        control: Arc<QuicPeer>,
        media: Arc<QuicPeer>,
        control_candidates: OrderedCandidates,
        media_candidates: OrderedCandidates,
        expected_control: NodeId,
        expected_media: NodeId,
        session_id: String,
        token: String,
    },
}

impl HostLegs {
    fn peers(&self) -> (&QuicPeer, &QuicPeer) {
        match self {
            Self::Listen { control, media, .. } | Self::Dial { control, media, .. } => {
                (control, media)
            }
        }
    }

    /// Shared handles to the `VO` / `VI` endpoints, rebound on wake / network change.
    fn peer_handles(&self) -> (Arc<QuicPeer>, Arc<QuicPeer>) {
        match self {
            Self::Listen { control, media, .. } | Self::Dial { control, media, .. } => {
                (Arc::clone(control), Arc::clone(media))
            }
        }
    }

    /// Seat v2 `iroh` grant block + relay descriptor advertised in the answer.
    fn iroh_advertisement(&self) -> (Option<IrohSessionEndpoints>, Option<RelayDescriptor>) {
        match self {
            Self::Listen {
                iroh: Some(tier), ..
            } => {
                let mut block = tier
                    .rig
                    .session_endpoints(tier.relay.admission_token.clone());
                block.relay_urls.clone_from(&tier.relay.urls);
                (Some(block), Some(tier.relay.clone()))
            }
            _ => (None, None),
        }
    }

    /// Shared handle to the Tier 3 rig (rebound on host network changes).
    fn iroh_rig(&self) -> Option<Arc<IrohDualRig>> {
        match self {
            Self::Listen {
                iroh: Some(tier), ..
            } => Some(Arc::clone(&tier.rig)),
            _ => None,
        }
    }

    /// Establish + bind BOTH legs concurrently (`VO` control and `VI` media). `Listen` races
    /// Tiers 1/2 (`quinn`) against Tier 3 (`iroh`) over one shared single-use bind slot.
    async fn establish(
        &self,
        network: Option<&Arc<NetworkCoordinator>>,
    ) -> Result<LegPair, String> {
        match self {
            Self::Listen {
                control,
                media,
                slot,
                timeout,
                token,
                iroh,
            } => {
                accept_three_tier(
                    Some((control.as_ref(), media.as_ref())),
                    iroh.as_ref()
                        .map(|t| (t.rig.as_ref(), t.expected_vo, t.expected_vi)),
                    Arc::clone(slot),
                    token,
                    *timeout,
                )
                .await
            }
            Self::Dial {
                control,
                media,
                control_candidates,
                media_candidates,
                expected_control,
                expected_media,
                session_id,
                token,
            } => {
                let control_scopes = local_scope_ids(control_candidates, network);
                let media_scopes = local_scope_ids(media_candidates, network);
                let ((c, _, _), (m, _, _)) = tokio::try_join!(
                    dial_pinned_leg_with_scope_ids(
                        control,
                        control_candidates,
                        SessionRole::Input,
                        *expected_control,
                        session_id,
                        BindLegRole::Control,
                        token,
                        COMMIT_DIAL_DEADLINE,
                        &control_scopes,
                    ),
                    dial_pinned_leg_with_scope_ids(
                        media,
                        media_candidates,
                        SessionRole::Media,
                        *expected_media,
                        session_id,
                        BindLegRole::Media,
                        token,
                        COMMIT_DIAL_DEADLINE,
                        &media_scopes,
                    ),
                )?;
                Ok(LegPair::Quinn {
                    control: c,
                    media: m,
                })
            }
        }
    }

    fn close(&self) {
        let (c, m) = self.peers();
        c.close();
        m.close();
    }

    /// Close the `quinn` endpoints and any Tier 3 `iroh` rig.
    async fn close_all(&self) {
        self.close();
        if let Self::Listen {
            iroh: Some(tier), ..
        } = self
        {
            tier.rig.close().await;
        }
    }
}

fn close_transport(transport: &PinnedViewerTransport) {
    let (c, m) = transport.peers();
    c.close();
    m.close();
}

/// Agent-owned viewer: dial (`ViewerDialsHost`) or arm + accept (`HostDialsViewer`) BOTH legs.
async fn establish_viewer_legs(
    transport: &PinnedViewerTransport,
    grant: &ViewerSessionGrant,
    validated: &ValidatedScreenAnswer,
    network: Option<&Arc<NetworkCoordinator>>,
) -> Result<(PeerSession, PeerSession, SocketAddr), String> {
    let sid = grant.session_id.as_str();
    let token = grant.session_binding_token.as_str();
    match transport {
        PinnedViewerTransport::Dial {
            control_peer,
            media_peer,
        } => {
            let Some((ctrl_cands, media_cands)) = validated.host_candidates.as_ref() else {
                return Err("viewer_dials_host answer carried no host candidates".into());
            };
            if ctrl_cands.is_empty() || media_cands.is_empty() {
                return Err(
                    "iroh-only grant (no quinn host candidates) requires the delegated pinned viewer"
                        .into(),
                );
            }
            let control_scopes = local_scope_ids(ctrl_cands, network);
            let media_scopes = local_scope_ids(media_cands, network);
            let ((control, addr, _), (media, _, _)) = tokio::try_join!(
                dial_pinned_leg_with_scope_ids(
                    control_peer,
                    ctrl_cands,
                    SessionRole::Input,
                    validated.host_control,
                    sid,
                    BindLegRole::Control,
                    token,
                    COMMIT_DIAL_DEADLINE,
                    &control_scopes,
                ),
                dial_pinned_leg_with_scope_ids(
                    media_peer,
                    media_cands,
                    SessionRole::Media,
                    validated.host_media,
                    sid,
                    BindLegRole::Media,
                    token,
                    COMMIT_DIAL_DEADLINE,
                    &media_scopes,
                ),
            )?;
            Ok((control, media, addr))
        }
        PinnedViewerTransport::ListenLateArmed {
            control_peer,
            control_pin,
            media_peer,
            media_pin,
        } => {
            control_pin
                .arm(grant.pin_scheme, validated.host_control)
                .map_err(|e| format!("arm control listener: {e}"))?;
            media_pin
                .arm(grant.pin_scheme, validated.host_media)
                .map_err(|e| format!("arm media listener: {e}"))?;
            let slot = Arc::new(
                SingleUseBindSlot::new(sid, token).map_err(|e| format!("bind slot: {e}"))?,
            );
            let (control, media) = tokio::try_join!(
                accept_pinned_leg(
                    control_peer,
                    BindLegRole::Control,
                    Arc::clone(&slot),
                    COMMIT_DIAL_DEADLINE,
                ),
                accept_pinned_leg(media_peer, BindLegRole::Media, slot, COMMIT_DIAL_DEADLINE),
            )?;
            let addr = control.remote_addr();
            Ok((control, media, addr))
        }
    }
}

/// Stateless v2 screen-offer validation (ADR-004 §1/§3): fails closed on anything but v2.
fn validate_screen_offer(offer: &ScreenShareOffer) -> Result<ValidatedScreenOffer, Reject> {
    if offer.protocol_version != SEAT_PROTOCOL_VERSION {
        return Err((
            "protocol_mismatch",
            format!(
                "unsupported screen offer protocol version {} (screen sharing requires {SEAT_PROTOCOL_VERSION})",
                offer.protocol_version
            ),
        ));
    }
    if offer.session_id.trim().is_empty() {
        return Err((
            "invalid_offer",
            "screen offer session_id must not be empty".into(),
        ));
    }
    if !offer.candidates.is_empty() {
        return Err((
            "invalid_offer",
            "legacy single-array candidates are rejected in v2 screen offers".into(),
        ));
    }
    if !is_valid_session_binding_token(&offer.session_binding_token) {
        return Err((
            "invalid_offer",
            "session_binding_token must be 32 lowercase hex characters".into(),
        ));
    }
    // Expiry is stateful: `SeatService::admit_incoming_offer` judges it right after this.
    require_active_pin_scheme(offer.pin_scheme)?;
    if let Some(relay) = &offer.relay {
        relay
            .validate()
            .map_err(|e| ("forbidden_relay", e.to_string()))?;
    }
    if let Some(iroh) = &offer.iroh {
        iroh.validate()
            .map_err(|e| ("invalid_iroh_endpoints", e.to_string()))?;
    }
    if offer.permissions == ScreenPermission::Interactive && !offer.allow_input {
        return Err((
            "invalid_offer",
            "permissions=interactive is inconsistent with allow_input=false".into(),
        ));
    }
    if offer.max_fps.is_some_and(|fps| fps == 0 || fps > 240) {
        return Err((
            "invalid_offer",
            "screen offer max_fps must be between 1 and 240 when specified".into(),
        ));
    }
    validate_requested_dimensions(offer.requested_width, offer.requested_height)
        .map_err(|msg| ("invalid_offer", msg))?;
    let expected_viewer_control = NodeId::from_hex(&offer.viewer_node_id)
        .map_err(|e| ("invalid_offer", format!("invalid viewer_node_id: {e}")))?;
    let expected_viewer_media = offer
        .viewer_media_node_id
        .as_deref()
        .map(NodeId::from_hex)
        .transpose()
        .map_err(|e| {
            (
                "invalid_offer",
                format!("invalid viewer_media_node_id: {e}"),
            )
        })?
        .unwrap_or(expected_viewer_control);
    if offer.direction == ScreenDialDirection::ViewerDialsHost
        && (!offer.control_candidates.is_empty() || !offer.media_candidates.is_empty())
    {
        return Err((
            "invalid_offer",
            "viewer_dials_host offers must not carry viewer candidates".into(),
        ));
    }
    Ok(ValidatedScreenOffer {
        expected_viewer_control,
        expected_viewer_media,
        source_mode: normalize_screen_source(&offer.source_mode).to_owned(),
        requested_interactive: offer.permissions == ScreenPermission::Interactive
            && offer.allow_input,
    })
}

fn validate_requested_dimensions(
    requested_width: Option<u32>,
    requested_height: Option<u32>,
) -> Result<(), String> {
    match (requested_width, requested_height) {
        (Some(w), Some(h)) if (320..=7680).contains(&w) && (240..=4320).contains(&h) => Ok(()),
        (None, None) => Ok(()),
        _ => Err(
            "screen requested_width/requested_height must both be set within 320..=7680 x 240..=4320"
                .into(),
        ),
    }
}

fn parse_p010_opt_in(value: Option<&str>) -> bool {
    matches!(value, Some("1" | "true" | "TRUE" | "yes" | "YES"))
}

/// Whether 10-bit `P010` HEVC Main 10 has been explicitly opted into on this host
/// (`PLUGGED_IN_ENABLE_P010=1`). Defaults to `false` so 4K desktop sessions stay on
/// zero-copy 60 fps `NV12` until zero-copy 10-bit display exists.
#[must_use]
pub fn p010_opt_in_enabled() -> bool {
    parse_p010_opt_in(std::env::var("PLUGGED_IN_ENABLE_P010").ok().as_deref())
}

/// Pure helper computing advertised chroma capabilities from explicit opt-in and
/// runtime probe results (never assuming Main 10 purely from `target_os`).
#[must_use]
pub const fn local_chroma_capabilities_for(
    is_apple_silicon: bool,
    enable_p010: bool,
    probed_p010: bool,
) -> VideoChromaCapabilities {
    let p010 = enable_p010 && probed_p010;
    if is_apple_silicon {
        if p010 {
            VideoChromaCapabilities::apple_hevc_444_8_and_p010_10()
        } else {
            VideoChromaCapabilities::apple_hevc_444_8()
        }
    } else if p010 {
        VideoChromaCapabilities::hevc_p010_10()
    } else {
        VideoChromaCapabilities::nv12_only()
    }
}

/// Hardware HEVC encode chroma capabilities advertised by this host platform.
///
/// Main 10 `P010` is **opt-in** (`PLUGGED_IN_ENABLE_P010=1`) and gated on a runtime
/// hardware encoder probe (`plugged_in_media::probe_platform_p010_support()`), never
/// assumed solely from `#[cfg(target_os = ...)]`. By default, Linux advertises `NV12`
/// only and Apple Silicon advertises `hevc_444_8` (which negotiates `P444_8` when both
/// peers advertise hardware-verified `hevc_444_8` and `SeatOptions::prefer_hevc_444_8` is enabled).
#[must_use]
pub fn local_host_encode_chroma_capabilities() -> VideoChromaCapabilities {
    let enable_p010 = p010_opt_in_enabled();
    let probed_p010 = enable_p010 && plugged_in_session::probe_platform_p010_support();
    local_chroma_capabilities_for(
        cfg!(all(target_os = "macos", target_arch = "aarch64")),
        enable_p010,
        probed_p010,
    )
}

/// Alias for [`local_host_encode_chroma_capabilities`] preserved for existing callers and tests.
#[must_use]
pub fn local_chroma_capabilities() -> VideoChromaCapabilities {
    local_host_encode_chroma_capabilities()
}

/// Pure helper computing advertised viewer HEVC decode chroma capabilities.
///
/// Apple viewers (`is_apple == true`) advertise ONLY the runtime hardware-verified decode probe
/// result (never encoder/arch guesses), so an A13 iPad never advertises `hevc_444_8`.
#[must_use]
pub const fn local_viewer_chroma_capabilities_for(
    is_apple: bool,
    probed_apple_decode: VideoChromaCapabilities,
    enable_p010: bool,
    probed_p010: bool,
) -> VideoChromaCapabilities {
    if is_apple {
        probed_apple_decode
    } else if enable_p010 && probed_p010 {
        VideoChromaCapabilities::hevc_p010_10()
    } else {
        VideoChromaCapabilities::nv12_only()
    }
}

/// Hardware-verified HEVC decode chroma capabilities advertised by this viewer platform.
///
/// On macOS/iOS, calls `plugged_in_session::probe_platform_hevc_decode_chroma()` (real IDR
/// decode with `RequireHardwareAcceleratedVideoDecoder` and `IOSurface` output checks). On
/// non-Apple platforms, stays conservative (`NV12` unless opt-in `P010` is probed).
#[must_use]
pub fn local_viewer_chroma_capabilities() -> VideoChromaCapabilities {
    if cfg!(any(target_os = "macos", target_os = "ios")) {
        plugged_in_session::probe_platform_hevc_decode_chroma()
    } else {
        let enable_p010 = p010_opt_in_enabled();
        let probed_p010 = enable_p010 && plugged_in_session::probe_platform_p010_support();
        local_viewer_chroma_capabilities_for(
            false,
            VideoChromaCapabilities::nv12_only(),
            enable_p010,
            probed_p010,
        )
    }
}

/// Map an optional `ScreenShareOffer::max_fps` into an explicit [`ReceiverVideoCapability`].
///
/// `None` stays `None` so legacy/unknown viewers keep the host's conservative 60 fps fallback.
fn resolve_offer_video_capability(max_fps: Option<u32>) -> Option<ReceiverVideoCapability> {
    max_fps.map(|fps| {
        let clamped_fps = fps.min(120);
        let base = if clamped_fps > 60 {
            ReceiverVideoCapability::hevc_4k120()
        } else {
            ReceiverVideoCapability::hevc_4k60()
        };
        ReceiverVideoCapability {
            max_fps: clamped_fps,
            ..base
        }
    })
}

/// Resolve both frame-rate video capability and negotiated HEVC chroma format.
///
/// Always negotiates [`NegotiatedChroma::Nv12`] when either peer is legacy (`None`),
/// 4:2:0-only (Linux/AMD/Intel macOS), or has not opted into 4:4:4 (`prefer_hevc_444_8 == false`).
#[must_use]
pub fn resolve_offer_video_capability_with_chroma(
    max_fps: Option<u32>,
    host_chroma: Option<VideoChromaCapabilities>,
    viewer_chroma: Option<VideoChromaCapabilities>,
    prefer_hevc_444_8: bool,
) -> (Option<ReceiverVideoCapability>, NegotiatedChroma) {
    let cap = resolve_offer_video_capability(max_fps);
    let chroma = negotiate_video_chroma(host_chroma, viewer_chroma, prefer_hevc_444_8);
    (cap, chroma)
}

/// Validate a `(control, media)` candidate pair: disjoint `SocketAddr`s and at least one
/// sanitized dialable candidate per role.
fn validate_role_candidates(
    control: &[CandidateAddr],
    media: &[CandidateAddr],
    loopback_only: bool,
) -> Result<(OrderedCandidates, OrderedCandidates), String> {
    if let Some(c) = control
        .iter()
        .find(|c| media.iter().any(|m| m.addr == c.addr))
    {
        return Err(format!(
            "control and media candidates overlap on {} (each leg needs its own port)",
            c.addr
        ));
    }
    let ctrl = filter_ordered_candidates(control, loopback_only);
    if ctrl.is_empty() {
        return Err("no valid control (VO) candidates".into());
    }
    let med = filter_ordered_candidates(media, loopback_only);
    if med.is_empty() {
        return Err("no valid media (VI) candidates".into());
    }
    Ok((ctrl, med))
}

fn to_candidate_addrs(list: &[(SocketAddr, PathKind)]) -> Vec<CandidateAddr> {
    list.iter()
        .map(|(addr, path)| CandidateAddr {
            addr: *addr,
            kind: match path {
                PathKind::DirectLan => CandidateKind::DirectLan,
                PathKind::Tailscale => CandidateKind::Tailscale,
            },
        })
        .collect()
}

/// Resolve once `rx` reads `true` (or its sender is dropped).
async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow_and_update() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}

fn normalize_screen_source(raw: &str) -> &'static str {
    // `auto` is resolved host-side against live per-source readiness at accept time.
    if SourceMode::parse(raw) == Some(SourceMode::Auto) {
        return SourceMode::Auto.as_str();
    }
    HostSourceMode::from_wire_str(raw).as_wire_str()
}

/// Sanitize and order dial candidates: ULA/GUA/RFC 1918 `direct_lan` first, link-local
/// `direct_lan` next, Tailscale last; deduplicated and capped at [`MAX_CANDIDATES`].
fn filter_ordered_candidates(
    candidates: &[CandidateAddr],
    loopback_only: bool,
) -> OrderedCandidates {
    let mut ranked: Vec<(u8, SocketAddr, PathKind)> = Vec::new();
    for c in candidates {
        if !candidate_allowed(c, loopback_only) || ranked.iter().any(|(_, a, _)| *a == c.addr) {
            continue;
        }
        let (rank, path) = match c.kind {
            CandidateKind::DirectLan if is_link_local_ip(c.addr.ip()) => (1, PathKind::DirectLan),
            CandidateKind::DirectLan => (0, PathKind::DirectLan),
            CandidateKind::Tailscale => (2, PathKind::Tailscale),
        };
        ranked.push((rank, c.addr, path));
    }
    ranked.sort_by_key(|(rank, _, _)| *rank);
    ranked
        .into_iter()
        .take(MAX_CANDIDATES)
        .map(|(_, addr, path)| (addr, path))
        .collect()
}

fn candidate_allowed(c: &CandidateAddr, loopback_only: bool) -> bool {
    let ip = c.addr.ip();
    if c.addr.port() == 0 || ip.is_unspecified() || ip.is_multicast() || is_metadata_ip(ip) {
        return false;
    }
    if loopback_only && ip.is_loopback() {
        return true;
    }
    match (c.kind, ip) {
        (CandidateKind::DirectLan, IpAddr::V4(v4)) => is_direct_lan_ipv4(v4),
        (CandidateKind::Tailscale, IpAddr::V4(v4)) => is_tailscale_cgnat(v4),
        (CandidateKind::DirectLan, IpAddr::V6(v6)) => is_direct_lan_ipv6(v6),
        (CandidateKind::Tailscale, IpAddr::V6(v6)) => is_tailscale_ipv6(v6),
    }
}

fn is_link_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// Cloud/container metadata endpoints that must never be dialed (SSRF guard).
fn is_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4 == Ipv4Addr::new(169, 254, 169, 254) || v4 == Ipv4Addr::new(169, 254, 170, 2)
        }
        IpAddr::V6(v6) => {
            v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| is_metadata_ip(IpAddr::V4(v4)))
        }
    }
}

fn is_tailscale_cgnat(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 100 && (octets[1] & 0xC0) == 64
}

fn is_tailscale_ipv6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0
}

/// RFC 1918 + link-local IPv4 (excluding metadata, CGNAT, loopback, broadcast, documentation).
fn is_direct_lan_ipv4(ip: Ipv4Addr) -> bool {
    (ip.is_private() || ip.is_link_local())
        && !is_tailscale_cgnat(ip)
        && !is_metadata_ip(IpAddr::V4(ip))
        && !ip.is_loopback()
        && !ip.is_broadcast()
        && !ip.is_multicast()
        && !ip.is_documentation()
}

/// ULA (`fc00::/7`, minus Tailscale and EC2 metadata), link-local (`fe80::/10`), and global
/// unicast (`2000::/3`, minus documentation, 6to4, and Teredo).
fn is_direct_lan_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.to_ipv4_mapped().is_some()
        || is_tailscale_ipv6(ip)
        || is_metadata_ip(IpAddr::V6(ip))
    {
        return false;
    }
    let s = ip.segments();
    let ula = (s[0] & 0xfe00) == 0xfc00;
    let link_local = (s[0] & 0xffc0) == 0xfe80;
    let documentation = s[0] == 0x2001 && s[1] == 0x0db8;
    let teredo = s[0] == 0x2001 && s[1] == 0;
    let six_to_four = s[0] == 0x2002;
    let gua = (s[0] & 0xe000) == 0x2000 && !documentation && !teredo && !six_to_four;
    ula || link_local || gua
}

/// Next forwarded `SystemWillSleep` ack, or pending forever when no coordinator is attached.
async fn next_sleep_ack(rx: &mut Option<mpsc::UnboundedReceiver<SleepAck>>) -> Option<SleepAck> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

/// Serve [`SeatService`] over a user-private Unix domain socket, verifying every peer against the
/// startup [`SeatService::auth_policy`] (no environment reads per connection) and exiting cleanly
/// on `Yield` or `SIGTERM`/`SIGINT`.
///
/// With a [`PowerCoordinator`] attached, each `SystemWillSleep` stops active sessions and runs
/// the display restore hook via [`SeatService::shutdown_active`] before releasing this server's
/// [`SleepAck`] share.
pub async fn serve_seat_unix(
    service: Arc<SeatService>,
    std_listener: std::os::unix::net::UnixListener,
) -> Result<(), std::io::Error> {
    std_listener.set_nonblocking(true)?;
    let listener = UnixListener::from_std(std_listener)?;
    let mut shutdown_rx = service.subscribe_shutdown();
    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_UNIX_CLIENTS));

    // Keep the guard alive for the whole loop; dropping it (and the receiver) on exit releases
    // any still-queued acks so the OS is never left waiting.
    let (mut sleep_rx, _power_guard) = match service.power_coordinator() {
        Some(power) => {
            let (tx, rx) = mpsc::unbounded_channel::<SleepAck>();
            let guard = power.register_listener(move |event| {
                if let PowerEvent::SystemWillSleep { ack } = event {
                    let _ = tx.send(ack);
                }
            });
            (Some(rx), Some(guard))
        }
        None => (None, None),
    };

    let mut rejection_limiter = PeerRejectionLimiter::new(PEER_REJECTION_LOG_COOLDOWN);
    let mut rejection_flush_tick = tokio::time::interval(PEER_REJECTION_LOG_COOLDOWN);
    rejection_flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Skip the immediate tick so the first flush runs after one full cooldown interval.
    rejection_flush_tick.tick().await;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            ack = next_sleep_ack(&mut sleep_rx) => {
                let Some(ack) = ack else {
                    sleep_rx = None;
                    continue;
                };
                service.shutdown_active().await;
                ack.acknowledge();
            }
            _ = rejection_flush_tick.tick() => {
                for entry in rejection_limiter.flush_due(Instant::now()) {
                    let line = entry.format_line();
                    eprintln!("{line}");
                    service.record_peer_rejection(line);
                }
            }
            accept_res = listener.accept() => {
                let (stream, _) = match accept_res {
                    Ok(pair) => pair,
                    Err(e) => {
                        eprintln!("[plugged-in-seat] accept error: {e}");
                        continue;
                    }
                };
                let from_daemon = match verify_unix_peer_with_policy(
                    stream.as_raw_fd(),
                    service.auth_policy(),
                ) {
                    #[cfg(target_os = "linux")]
                    Ok(peer) => sound::installed_daemon(service.auth_policy(), peer.exe_path.as_deref()),
                    #[cfg(not(target_os = "linux"))]
                    Ok(_) => false,
                    Err(err) => {
                        if let Some(entry) =
                            rejection_limiter.record(&err.to_string(), Instant::now())
                        {
                            let line = entry.format_line();
                            eprintln!("{line}");
                            service.record_peer_rejection(line);
                        }
                        continue;
                    }
                };
                let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                    eprintln!("[plugged-in-seat] connection limit reached; dropping client");
                    continue;
                };
                let svc = Arc::clone(&service);
                tokio::spawn(async move {
                    let _permit = permit;
                    handle_unix_connection(svc, stream, from_daemon).await;
                });
            }
        }
    }

    for entry in rejection_limiter.flush_all(Instant::now()) {
        let line = entry.format_line();
        eprintln!("{line}");
        service.record_peer_rejection(line);
    }

    service.shutdown_active().await;
    Ok(())
}

async fn handle_unix_connection(
    service: Arc<SeatService>,
    stream: tokio::net::UnixStream,
    from_daemon: bool,
) {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(tokio::io::AsyncReadExt::take(
        read_half,
        MAX_REQUEST_BYTES as u64,
    ));
    let mut line = String::new();
    let n = match tokio::time::timeout(CLIENT_READ_TIMEOUT, reader.read_line(&mut line)).await {
        Ok(Ok(n)) => n,
        Ok(Err(_)) | Err(_) => return,
    };
    if n == 0 {
        return;
    }
    let resp = match serde_json::from_str::<SeatRequest>(line.trim()) {
        Ok(req) => service.dispatch_request(req, from_daemon).await,
        Err(e) => SeatResponse::Error {
            code: "bad_request".into(),
            message: format!("invalid JSON request: {e}"),
        },
    };
    if let Ok(mut encoded) = serde_json::to_vec(&resp) {
        encoded.push(b'\n');
        let _ = write_half.write_all(&encoded).await;
        let _ = write_half.flush().await;
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn detect_host_name() -> String {
    if let Ok(out) = std::process::Command::new("/bin/hostname")
        .arg("-s")
        .output()
        && out.status.success()
    {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if !s.is_empty() {
            return s;
        }
    }
    std::env::var("HOSTNAME").unwrap_or_else(|_| "local-seat".into())
}

fn topology_dimensions(topology: &plugged_in_protocol::DisplayTopology) -> (f64, f64) {
    if topology.displays.is_empty() {
        return (1920.0, 1080.0);
    }
    let mut min_x = i32::MAX;
    let mut min_y = i32::MAX;
    let mut max_x = i32::MIN;
    let mut max_y = i32::MIN;
    for d in &topology.displays {
        min_x = min_x.min(d.x);
        min_y = min_y.min(d.y);
        max_x = max_x.max(d.x.saturating_add(d.width as i32));
        max_y = max_y.max(d.y.saturating_add(d.height as i32));
    }
    let w = (max_x - min_x).max(640) as f64;
    let h = (max_y - min_y).max(480) as f64;
    (w, h)
}

fn kvm_protocol_supported(version: u32) -> bool {
    (SEAT_KVM_MIN_PROTOCOL_VERSION..=SEAT_PROTOCOL_VERSION).contains(&version)
}

/// [`SocketAddressFamily`] a socket bound at `bound` serves: `0.0.0.0` / any IPv4 is
/// IPv4-only, a wildcard `[::]` (bound via [`preferred_wildcard_bind_ip`], so `IPV6_V6ONLY =
/// false`) is dual-stack, and a specific IPv6 address is IPv6-only.
fn bound_socket_family(bound: SocketAddr) -> SocketAddressFamily {
    match bound.ip() {
        IpAddr::V4(_) => SocketAddressFamily::Ipv4Only,
        IpAddr::V6(v6) if v6.is_unspecified() => SocketAddressFamily::DualStack,
        IpAddr::V6(_) => SocketAddressFamily::Ipv6Only,
    }
}

/// Seat policy gate over gathered local candidates: only a non-zero port and an address
/// [`candidate_allowed`] accepts (honouring `loopback_only`) reaches the wire, IPv6 always with
/// `scope_id = 0`, deduplicated and capped at [`MAX_CANDIDATES`] in gathered order.
fn advertisable_candidates(
    gathered: Vec<CandidateAddr>,
    loopback_only: bool,
) -> Vec<CandidateAddr> {
    let mut out: Vec<CandidateAddr> = Vec::with_capacity(gathered.len().min(MAX_CANDIDATES));
    for c in gathered {
        let c = CandidateAddr {
            addr: normalize_wire_candidate_addr(c.addr),
            kind: c.kind,
        };
        if out.len() == MAX_CANDIDATES {
            break;
        }
        if c.addr.port() != 0
            && candidate_allowed(&c, loopback_only)
            && !out.iter().any(|o| o.addr == c.addr)
        {
            out.push(c);
        }
    }
    out
}

/// This host's active LAN IPv6 interface indices for re-scoping `fe80::/10` dial candidates
/// (empty when no candidate is link-local). Uses `network`, else [`NetworkCoordinator::system`].
fn local_scope_ids(
    candidates: &[(SocketAddr, PathKind)],
    network: Option<&Arc<NetworkCoordinator>>,
) -> Vec<u32> {
    if !candidates
        .iter()
        .any(|(addr, _)| is_link_local_socket_addr(*addr))
    {
        return Vec::new();
    }
    network.map_or_else(
        || NetworkCoordinator::system().active_lan_ipv6_scope_ids(),
        |n| n.active_lan_ipv6_scope_ids(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::PathBuf;
    use std::sync::OnceLock;
    use std::sync::atomic::AtomicU64;

    use plugged_in_platform::{
        InterfaceAddr, MockNetworkBackend, NetworkChangeKind, PlatformError,
        bind_private_unix_listener,
    };
    use plugged_in_protocol::{
        DisplayTopology, INPUT_EVENT_WIRE_LEN, InputEvent, InputKind, PermissionReport,
        ReceiverKeyState,
    };
    use plugged_in_seat_client::{PrepareScreenViewerParams, SeatClient, UnixSeatClient};
    use plugged_in_session::{
        FramePresentation, PinnedViewerConfig, ScreenShareHost, VideoFrame,
        ViewerEndpointAdvertisement, dial_pinned_leg, send_bind_proof, spawn_pinned_viewer,
    };

    const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    /// Serialise the heavy real-HEVC integration tests so hardware encoder/decoder sessions
    /// and loopback timing do not contend across parallel test threads.
    fn media_lock() -> &'static tokio::sync::Mutex<()> {
        static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
    }

    fn loopback_opts() -> SeatOptions {
        SeatOptions {
            inject_to_os: false,
            capture_os: false,
            loopback_only: true,
            enforce_peer_allowlist: false,
            auth_policy: Some(SeatAuthPolicy::DevSameUid),
            interactive_consent: Default::default(),
            iroh_tier: Default::default(),
            diagnostics_stress: false,
            prefer_hevc_444_8: true,
        }
    }

    struct TestSeat {
        svc: Arc<SeatService>,
        dir: PathBuf,
    }

    impl Drop for TestSeat {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn test_seat(tag: &str, injector: Option<InjectorFactory>) -> TestSeat {
        let dir = std::env::temp_dir().join(format!("pi-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let lease = SeatLease::acquire_in(&dir, &format!("test-{tag}")).expect("seat lease");
        let mut svc = SeatService::new(lease, loopback_opts());
        if let Some(factory) = injector {
            svc = svc.with_custom_injector_factory(factory);
        }
        TestSeat {
            svc: Arc::new(svc),
            dir,
        }
    }

    /// Test injector tracking the OS-visible held-key set (for "0 stuck keys" assertions).
    #[derive(Default)]
    struct InjectorState {
        injected: u64,
        held: BTreeSet<u16>,
        release_all_calls: u64,
        factory_calls: u64,
    }

    struct RecordingInjector(Arc<Mutex<InjectorState>>);

    impl InputInjector for RecordingInjector {
        fn inject(&mut self, event: &InputEvent) -> Result<(), PlatformError> {
            let mut g = self.0.lock().expect("injector state");
            g.injected += 1;
            match event.kind {
                InputKind::KeyDown => {
                    g.held.insert(event.code);
                }
                InputKind::KeyUp => {
                    g.held.remove(&event.code);
                }
                _ => {}
            }
            Ok(())
        }

        fn warp_normalized(&mut self, _x: f64, _y: f64) -> Result<(), PlatformError> {
            Ok(())
        }

        fn release_all(&mut self, key_state: &mut ReceiverKeyState) -> Result<(), PlatformError> {
            key_state.release_all(|_| {});
            let mut g = self.0.lock().expect("injector state");
            g.release_all_calls += 1;
            g.held.clear();
            Ok(())
        }
    }

    fn recording_factory(state: &Arc<Mutex<InjectorState>>) -> InjectorFactory {
        let state = Arc::clone(state);
        Arc::new(move || {
            state.lock().expect("injector state").factory_calls += 1;
            Box::new(RecordingInjector(Arc::clone(&state))) as Box<dyn InputInjector>
        })
    }

    /// Viewer sink decoding real host pixels: frame dimensions, the synthetic test card's
    /// per-frame 16-bit barcode and luma diversity, including GPU-only Linux surfaces.
    #[derive(Default)]
    struct PixelSink {
        #[cfg(target_os = "linux")]
        renderer: Option<Mutex<plugged_in_wgpu::HeadlessVideoRenderer>>,
        frames: AtomicU64,
        dims: Mutex<(u32, u32)>,
        barcode_ids: Mutex<BTreeSet<u32>>,
        max_luma_levels: AtomicU64,
        pixel_errors: Mutex<Vec<String>>,
        connected_addr: Mutex<Option<SocketAddr>>,
        disconnected: AtomicBool,
    }

    impl PixelSink {
        async fn inspecting_pixels() -> Self {
            Self {
                #[cfg(target_os = "linux")]
                renderer: Some(Mutex::new(
                    plugged_in_wgpu::HeadlessVideoRenderer::new()
                        .await
                        .expect("Vulkan renderer"),
                )),
                ..Self::default()
            }
        }

        fn inspect(&self, frame: &VideoFrame) -> Result<(Option<u32>, usize), String> {
            #[cfg(target_os = "linux")]
            if frame.is_gpu_backed() {
                let Some(renderer) = &self.renderer else {
                    return Ok((None, 0));
                };
                let mut renderer = renderer.lock().expect("renderer");
                renderer.render_frame(frame).map_err(|e| e.to_string())?;
                let rgba = renderer.readback_rgba().map_err(|e| e.to_string())?;
                return Ok(inspect_samples(frame.width, frame.height, |x, y| {
                    let i = (y as usize * frame.width as usize + x as usize) * 4;
                    let rgb = rgba.get(i..i + 3)?;
                    Some(
                        ((54 * u32::from(rgb[0])
                            + 183 * u32::from(rgb[1])
                            + 19 * u32::from(rgb[2]))
                            >> 8) as u8,
                    )
                }));
            }
            frame
                .with_nv12_planes(|p| {
                    // Use sample byte width so 8-bit formats (`Nv12` and `P444_8`) read 1-byte
                    // luma while 10-bit-in-16-bit (`P422_10`) reads 16-bit luma without stringifying
                    // `Debug` output.
                    let wide = p.pixel_format.bytes_per_component() == 2;
                    inspect_luma(p.y_plane, p.y_stride, p.width, p.height, wide)
                })
                .map_err(|e| e.to_string())
        }

        fn frames(&self) -> u64 {
            self.frames.load(Ordering::SeqCst)
        }

        fn unique_barcodes(&self) -> usize {
            self.barcode_ids.lock().expect("barcodes").len()
        }
    }

    /// Read `(barcode frame id, distinct quantised luma levels)` from a decoded Y plane.
    fn inspect_luma(
        y_plane: &[u8],
        stride: usize,
        width: u32,
        height: u32,
        wide: bool,
    ) -> (Option<u32>, usize) {
        let luma = |x: u32, y: u32| -> Option<u8> {
            if wide {
                let off = y as usize * stride + x as usize * 2;
                let hi = *y_plane.get(off + 1)?;
                let lo = *y_plane.get(off)?;
                Some((u16::from_le_bytes([lo, hi]) >> 8) as u8)
            } else {
                y_plane.get(y as usize * stride + x as usize).copied()
            }
        };
        inspect_samples(width, height, luma)
    }

    fn inspect_samples(
        width: u32,
        height: u32,
        luma: impl Fn(u32, u32) -> Option<u8>,
    ) -> (Option<u32>, usize) {
        // 20-cell barcode band in rows 0..48: [START=1, CAL=0, 16 id bits LSB first, CAL=1, END=0].
        let cells = 20u32;
        let cell_w = width / cells;
        let mut bits = [false; 20];
        for (c, bit) in bits.iter_mut().enumerate() {
            let c = c as u32;
            let (mut sum, mut cnt) = (0u64, 0u64);
            for y in (12..36).step_by(3) {
                for x in ((c * cell_w + cell_w / 4)..((c + 1) * cell_w - cell_w / 4)).step_by(3) {
                    if let Some(v) = luma(x, y) {
                        sum += u64::from(v);
                        cnt += 1;
                    }
                }
            }
            *bit = cnt > 0 && sum / cnt >= 128;
        }
        let barcode = (bits[0] && !bits[1] && bits[18] && !bits[19])
            .then(|| (0..16).fold(0u32, |id, i| if bits[2 + i] { id | (1 << i) } else { id }));
        let mut levels = BTreeSet::new();
        for y in (48..height).step_by(37) {
            for x in (0..width).step_by(41) {
                if let Some(v) = luma(x, y) {
                    levels.insert(v / 8);
                }
            }
        }
        (barcode, levels.len())
    }

    impl ScreenShareHost for PixelSink {
        fn on_video_frame(&self, frame: &VideoFrame, is_warmup: bool) -> FramePresentation {
            if !is_warmup {
                self.frames.fetch_add(1, Ordering::SeqCst);
                *self.dims.lock().expect("dims") = (frame.width, frame.height);
                match self.inspect(frame) {
                    Ok((barcode, levels)) => {
                        if let Some(id) = barcode {
                            self.barcode_ids.lock().expect("barcodes").insert(id);
                        }
                        self.max_luma_levels
                            .fetch_max(levels as u64, Ordering::SeqCst);
                    }
                    Err(e) => self.pixel_errors.lock().expect("errors").push(e),
                }
            }
            FramePresentation {
                presented: !is_warmup,
                zero_copy: true,
                used_nv12_renderer: false,
                gpu_ms: 0.1,
            }
        }

        fn on_peer_connected(&self, peer_addr: SocketAddr) {
            *self.connected_addr.lock().expect("addr") = Some(peer_addr);
        }

        fn on_peer_disconnected(&self, _listen_addr: SocketAddr) {
            self.disconnected.store(true, Ordering::SeqCst);
        }
    }

    async fn wait_until(deadline: Duration, mut cond: impl FnMut() -> bool) -> bool {
        let end = Instant::now() + deadline;
        while Instant::now() < end {
            if cond() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        cond()
    }

    fn lan(addr: SocketAddr) -> CandidateAddr {
        CandidateAddr {
            addr,
            kind: CandidateKind::DirectLan,
        }
    }

    fn ordered(list: &[CandidateAddr]) -> OrderedCandidates {
        filter_ordered_candidates(list, true)
    }

    fn scope(interactive: bool) -> ScreenPermission {
        if interactive {
            ScreenPermission::Interactive
        } else {
            ScreenPermission::ViewOnly
        }
    }

    fn error_code(resp: &SeatResponse) -> &str {
        match resp {
            SeatResponse::Error { code, .. } => code,
            _ => "<not an error>",
        }
    }

    async fn status(seat: &TestSeat) -> SeatDescriptor {
        match seat.svc.handle_request(SeatRequest::Status).await {
            SeatResponse::Status { descriptor } => descriptor,
            other => panic!("status failed: {other:?}"),
        }
    }

    /// Delegated presentation-process viewer: bind its own `VO` + `VI` endpoints and prepare.
    async fn prepare_delegated(
        viewer: &TestSeat,
        sid: &str,
        direction: ScreenDialDirection,
        interactive: bool,
    ) -> (
        ScreenShareOffer,
        PinnedViewerTransport,
        ViewerEndpointAdvertisement,
    ) {
        let (transport, advert) =
            PinnedViewerTransport::bind_for_direction(LOOPBACK, direction).expect("bind viewer");
        let (control_candidates, media_candidates) = match direction {
            ScreenDialDirection::HostDialsViewer => {
                (vec![lan(advert.control_addr)], vec![lan(advert.media_addr)])
            }
            ScreenDialDirection::ViewerDialsHost => (Vec::new(), Vec::new()),
        };
        let resp = viewer
            .svc
            .handle_request(SeatRequest::PrepareScreenViewer {
                session_id: sid.into(),
                peer_daemon_id: None,
                peer_label: "test-host".into(),
                source_mode: "synthetic".into(),
                allow_input: interactive,
                permissions: Some(scope(interactive)),
                pin_scheme: PinScheme::SpkiDerSha256V2,
                viewer_node_id: Some(advert.control_node_id.to_hex()),
                viewer_media_node_id: Some(advert.media_node_id.to_hex()),
                direction,
                control_candidates,
                media_candidates,
                max_fps: None,
                requested_width: None,
                requested_height: None,
                video_chroma: None,
            })
            .await;
        let SeatResponse::ScreenOffer { offer } = resp else {
            panic!("prepare {sid} failed: {resp:?}");
        };
        (offer, transport, advert)
    }

    async fn accept(host: &TestSeat, offer: ScreenShareOffer) -> ScreenShareAnswer {
        let sid = offer.session_id.clone();
        let resp = host
            .svc
            .handle_request(SeatRequest::AcceptScreenOffer {
                offer,
                peer_daemon_id: None,
            })
            .await;
        let SeatResponse::ScreenAnswer { answer } = resp else {
            panic!("accept {sid} failed: {resp:?}");
        };
        answer
    }

    async fn commit(viewer: &TestSeat, sid: &str, answer: ScreenShareAnswer) -> ViewerSessionGrant {
        let resp = viewer
            .svc
            .handle_request(SeatRequest::CommitScreenViewer {
                session_id: sid.into(),
                answer,
            })
            .await;
        let SeatResponse::ScreenCommitted {
            connected: true,
            viewer_grant: Some(grant),
            ..
        } = resp
        else {
            panic!("commit {sid} failed: {resp:?}");
        };
        grant
    }

    struct Negotiated {
        offer: ScreenShareOffer,
        answer: ScreenShareAnswer,
        grant: ViewerSessionGrant,
        transport: PinnedViewerTransport,
        advert: ViewerEndpointAdvertisement,
    }

    async fn negotiate(
        viewer: &TestSeat,
        host: &TestSeat,
        sid: &str,
        direction: ScreenDialDirection,
        interactive: bool,
    ) -> Negotiated {
        let (offer, transport, advert) =
            prepare_delegated(viewer, sid, direction, interactive).await;
        let answer = accept(host, offer.clone()).await;
        let grant = commit(viewer, sid, answer.clone()).await;
        Negotiated {
            offer,
            answer,
            grant,
            transport,
            advert,
        }
    }

    fn assert_v2_handshake(n: &Negotiated, direction: ScreenDialDirection) {
        let (offer, answer, grant) = (&n.offer, &n.answer, &n.grant);
        assert_eq!(offer.protocol_version, 2);
        assert_eq!(answer.protocol_version, 2);
        assert!(offer.candidates.is_empty() && answer.candidates.is_empty());
        assert!(is_valid_session_binding_token(&offer.session_binding_token));
        assert_eq!(offer.viewer_node_id, n.advert.control_node_id.to_hex());
        assert_eq!(
            offer.viewer_media_node_id.as_deref(),
            Some(n.advert.media_node_id.to_hex().as_str())
        );
        assert_eq!(
            (offer.direction, answer.direction, grant.direction),
            (direction, direction, direction)
        );
        assert_eq!(answer.readiness, SeatReadiness::Ready);
        let host_media = answer
            .host_media_node_id
            .clone()
            .expect("host_media_node_id");
        assert_ne!(
            answer.host_node_id, host_media,
            "VO and VI use distinct host identities"
        );
        let answer_json = serde_json::to_value(answer).expect("answer json");
        assert!(
            answer_json.get("session_binding_token").is_none(),
            "answer never echoes the token"
        );
        assert_eq!(grant.session_binding_token, offer.session_binding_token);
        assert_eq!(grant.host_node_id, answer.host_node_id);
        assert_eq!(
            grant.host_media_node_id.as_deref(),
            Some(host_media.as_str())
        );
        match direction {
            ScreenDialDirection::ViewerDialsHost => {
                assert!(
                    !answer.control_candidates.is_empty() && !answer.media_candidates.is_empty()
                );
                assert!(
                    answer
                        .control_candidates
                        .iter()
                        .all(|c| answer.media_candidates.iter().all(|m| m.addr != c.addr)),
                    "VO and VI candidates must be disjoint"
                );
                assert_eq!(grant.control_candidates, answer.control_candidates);
                assert_eq!(grant.media_candidates, answer.media_candidates);
            }
            ScreenDialDirection::HostDialsViewer => {
                assert!(answer.control_candidates.is_empty() && answer.media_candidates.is_empty());
                assert_eq!(grant.control_candidates, vec![lan(n.advert.control_addr)]);
                assert_eq!(grant.media_candidates, vec![lan(n.advert.media_addr)]);
            }
        }
    }

    fn piin(ev: &InputEvent) -> Vec<u8> {
        let mut body = [0u8; INPUT_EVENT_WIRE_LEN];
        ev.encode(&mut body);
        let mut wire = b"PIIN".to_vec();
        wire.extend_from_slice(&body);
        wire
    }

    fn clkp() -> Vec<u8> {
        let mut ping = b"CLKP".to_vec();
        ping.extend_from_slice(&42u64.to_le_bytes());
        ping
    }

    /// Dial BOTH legs of a delegated `ViewerDialsHost` grant directly (raw custody).
    async fn dial_raw_legs(
        transport: &PinnedViewerTransport,
        grant: &ViewerSessionGrant,
    ) -> (PeerSession, PeerSession) {
        let (ctrl_peer, media_peer) = transport.peers();
        let host_ctrl = NodeId::from_hex(&grant.host_node_id).expect("host id");
        let host_media = NodeId::from_hex(grant.host_media_node_id.as_deref().expect("media id"))
            .expect("media");
        let ctrl_cands = ordered(&grant.control_candidates);
        let media_cands = ordered(&grant.media_candidates);
        let ((c, _, _), (m, _, _)) = tokio::try_join!(
            dial_pinned_leg(
                ctrl_peer,
                &ctrl_cands,
                SessionRole::Input,
                host_ctrl,
                &grant.session_id,
                BindLegRole::Control,
                &grant.session_binding_token,
                Duration::from_secs(5),
            ),
            dial_pinned_leg(
                media_peer,
                &media_cands,
                SessionRole::Media,
                host_media,
                &grant.session_id,
                BindLegRole::Media,
                &grant.session_binding_token,
                Duration::from_secs(5),
            ),
        )
        .expect("raw viewer binds both legs");
        (c, m)
    }

    /// A pinned TLS handshake with the wrong identity must fail (or be closed on first I/O).
    async fn assert_pinned_handshake_rejected(
        peer: &QuicPeer,
        addr: SocketAddr,
        role: SessionRole,
        expected: NodeId,
    ) {
        match tokio::time::timeout(
            Duration::from_secs(2),
            peer.connect_pinned_with_role(addr, PathKind::DirectLan, role, expected),
        )
        .await
        {
            Ok(Err(_)) | Err(_) => {}
            Ok(Ok(sess)) => {
                let io = tokio::time::timeout(Duration::from_secs(2), sess.recv_raw_datagram())
                    .await
                    .expect("impostor session must be closed promptly");
                assert!(io.is_err(), "impostor session must not carry data");
            }
        }
    }

    async fn stop_screen(seat: &TestSeat, sid: &str) {
        let resp = seat
            .svc
            .handle_request(SeatRequest::StopScreenSession {
                session_id: Some(sid.into()),
            })
            .await;
        assert!(
            matches!(resp, SeatResponse::Ok { .. }),
            "stop {sid}: {resp:?}"
        );
    }

    async fn host_stats(seat: &TestSeat) -> Arc<PinnedHostStats> {
        let st = seat.svc.state.lock().await;
        Arc::clone(&st.active_screen.as_ref().expect("active host screen").stats)
    }

    // ---------------------------------------------------------------------------------------
    // Acceptance 1: unique host pixels end-to-end through SeatService, BOTH dial directions.
    // ---------------------------------------------------------------------------------------

    async fn run_unique_host_pixels_e2e(direction: ScreenDialDirection, tag: &str) {
        let _serial = media_lock().lock().await;
        let host = test_seat(&format!("{tag}h"), None);
        let viewer = test_seat(&format!("{tag}v"), None);
        let sid = format!("acc1-{tag}");

        let n = negotiate(&viewer, &host, &sid, direction, false).await;
        assert_v2_handshake(&n, direction);
        assert_eq!(n.grant.permissions, ScreenPermission::ViewOnly);
        let viewer_lease = status(&viewer)
            .await
            .active_screen_session
            .expect("viewer lease");
        assert_eq!(viewer_lease.role, "viewer");
        assert_eq!(viewer_lease.session_id, sid);

        let sink = Arc::new(PixelSink::inspecting_pixels().await);
        let cfg = PinnedViewerConfig::from_grant(&n.grant, n.transport).expect("viewer config");
        let handle = spawn_pinned_viewer(cfg, Arc::clone(&sink) as Arc<dyn ScreenShareHost>);

        let ok = wait_until(Duration::from_secs(12), || {
            sink.frames() >= 3 && sink.unique_barcodes() >= 3
        })
        .await;
        let errors = sink.pixel_errors.lock().expect("errors").clone();
        assert!(
            ok,
            "{direction:?}: frames={} unique_barcodes={} pixel_errors={errors:?}",
            sink.frames(),
            sink.unique_barcodes()
        );
        assert!(errors.is_empty(), "pixel access errors: {errors:?}");
        assert_eq!(*sink.dims.lock().expect("dims"), (1920, 1080));
        assert!(
            sink.max_luma_levels.load(Ordering::SeqCst) >= 4,
            "decoded test card must carry real non-uniform luma, got {} levels",
            sink.max_luma_levels.load(Ordering::SeqCst)
        );
        let ids = sink.barcode_ids.lock().expect("ids").clone();
        assert!(
            ids.iter().all(|id| *id > 0),
            "host frame ids start at 1: {ids:?}"
        );

        let host_live = status(&host)
            .await
            .active_screen_session
            .expect("host session");
        assert_eq!(host_live.role, "host");
        assert!(host_live.connected);
        assert!(host_live.frames_sent > 0);
        assert_eq!((host_live.width, host_live.height), (1920, 1080));
        assert_eq!(
            host_live.peer_addr.as_deref(),
            Some(n.advert.control_addr.to_string().as_str()),
            "host VO leg must terminate at this viewer's VO endpoint"
        );

        stop_screen(&host, &sid).await;
        assert!(
            wait_until(Duration::from_secs(3), || sink
                .disconnected
                .load(Ordering::SeqCst))
            .await,
            "viewer must observe host teardown"
        );
        stop_screen(&viewer, &sid).await;
        assert!(status(&viewer).await.active_screen_session.is_none());
        assert!(status(&host).await.active_screen_session.is_none());
        handle.shutdown();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn acceptance1_unique_host_pixels_e2e_viewer_dials_host() {
        run_unique_host_pixels_e2e(ScreenDialDirection::ViewerDialsHost, "a1vdh").await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn acceptance1_unique_host_pixels_e2e_host_dials_viewer() {
        run_unique_host_pixels_e2e(ScreenDialDirection::HostDialsViewer, "a1hdv").await;
    }

    // ---------------------------------------------------------------------------------------
    // Acceptance 2: two concurrent sessions cannot cross-wire.
    // ---------------------------------------------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::too_many_lines)]
    async fn acceptance2_two_concurrent_sessions_cannot_cross_wire() {
        let _serial = media_lock().lock().await;
        let host_a = test_seat("a2ha", None);
        let host_b = test_seat("a2hb", None);
        let viewer_a = test_seat("a2va", None);
        let viewer_b = test_seat("a2vb", None);
        let direction = ScreenDialDirection::ViewerDialsHost;

        let a = negotiate(&viewer_a, &host_a, "session-A", direction, false).await;
        let b = negotiate(&viewer_b, &host_b, "session-B", direction, false).await;
        assert_ne!(a.grant.session_binding_token, b.grant.session_binding_token);
        assert_ne!(a.answer.host_node_id, b.answer.host_node_id);

        let b_ctrl_addr = b.grant.control_candidates[0].addr;
        let b_media_addr = b.grant.media_candidates[0].addr;
        let b_host_ctrl = NodeId::from_hex(&b.grant.host_node_id).expect("id");
        let b_host_media =
            NodeId::from_hex(b.grant.host_media_node_id.as_deref().expect("id")).expect("id");
        let (a_ctrl_peer, _) = a.transport.peers();
        let (b_ctrl_peer, b_media_peer) = b.transport.peers();

        // (1) Session A's viewer identity cannot even complete TLS to session B's listener.
        assert_pinned_handshake_rejected(a_ctrl_peer, b_ctrl_addr, SessionRole::Input, b_host_ctrl)
            .await;

        // (2) Session A's (session_id, token) presented on session B's control listener.
        let cross_token = dial_pinned_leg(
            b_ctrl_peer,
            &[(b_ctrl_addr, PathKind::DirectLan)],
            SessionRole::Input,
            b_host_ctrl,
            "session-A",
            BindLegRole::Control,
            &a.grant.session_binding_token,
            Duration::from_millis(1500),
        )
        .await;
        assert!(
            cross_token.is_err(),
            "session A token must be rejected by session B"
        );
        // ... and A's token under B's session_id is rejected too.
        let cross_sid = dial_pinned_leg(
            b_ctrl_peer,
            &[(b_ctrl_addr, PathKind::DirectLan)],
            SessionRole::Input,
            b_host_ctrl,
            "session-B",
            BindLegRole::Control,
            &a.grant.session_binding_token,
            Duration::from_millis(1500),
        )
        .await;
        assert!(
            cross_sid.is_err(),
            "foreign token under the right session_id is rejected"
        );

        // (3) Leg-role swap: a Control proof on B's media listener is closed...
        let swapped = b_media_peer
            .connect_pinned_with_role(
                b_media_addr,
                PathKind::DirectLan,
                SessionRole::Media,
                b_host_media,
            )
            .await
            .expect("media TLS handshake (correct identity)");
        let swap_res = send_bind_proof(
            &swapped,
            "session-B",
            BindLegRole::Control,
            &b.grant.session_binding_token,
            Duration::from_millis(800),
        )
        .await;
        assert!(
            swap_res.is_err(),
            "Control proof on the VI leg must be rejected"
        );
        assert!(wait_until(Duration::from_secs(1), || swapped.is_closed()).await);
        // ... and the VO identity cannot handshake with the VI listener at all.
        assert_pinned_handshake_rejected(
            b_ctrl_peer,
            b_media_addr,
            SessionRole::Media,
            b_host_media,
        )
        .await;

        // Session A streams real decoded pixels; session B binds raw legs with its genuine
        // token (proving none of the attacks above consumed B's single-use slots).
        let sink_a = Arc::new(PixelSink::inspecting_pixels().await);
        let handle_a = spawn_pinned_viewer(
            PinnedViewerConfig::from_grant(&a.grant, a.transport).expect("cfg a"),
            Arc::clone(&sink_a) as Arc<dyn ScreenShareHost>,
        );
        let (b_ctrl, b_media) = dial_raw_legs(&b.transport, &b.grant).await;
        assert_eq!(b_ctrl.remote_addr(), b_ctrl_addr);
        assert_eq!(b_media.remote_addr(), b_media_addr);
        b_ctrl.send_raw_datagram(clkp().into()).expect("CLKP on B");
        let b_media_rx = Arc::new(AtomicU64::new(0));
        let b_rx_task = {
            let (media, counter) = (b_media.clone(), Arc::clone(&b_media_rx));
            tokio::spawn(async move {
                while let Ok(d) = media.recv_raw_datagram().await {
                    counter.fetch_add(d.len() as u64, Ordering::SeqCst);
                }
            })
        };

        assert!(
            wait_until(Duration::from_secs(12), || {
                sink_a.frames() >= 3
                    && sink_a.unique_barcodes() >= 3
                    && b_media_rx.load(Ordering::SeqCst) > 10_000
            })
            .await,
            "A frames={} barcodes={} B media bytes={}",
            sink_a.frames(),
            sink_a.unique_barcodes(),
            b_media_rx.load(Ordering::SeqCst)
        );

        // Each host's VO leg terminates at its own viewer (no cross-wiring).
        let live_a = status(&host_a).await.active_screen_session.expect("host A");
        let live_b = status(&host_b).await.active_screen_session.expect("host B");
        assert_eq!(live_a.session_id, "session-A");
        assert_eq!(live_b.session_id, "session-B");
        assert_eq!(live_a.peer_addr, Some(a.advert.control_addr.to_string()));
        assert_eq!(live_b.peer_addr, Some(b.advert.control_addr.to_string()));
        assert!(live_a.frames_sent > 0 && live_b.frames_sent > 0);
        assert_eq!(
            *sink_a.connected_addr.lock().expect("addr"),
            Some(a.grant.control_candidates[0].addr)
        );

        // (4) Replaying B's consumed token on a fresh connection never binds.
        let replay = dial_pinned_leg(
            b_ctrl_peer,
            &[(b_ctrl_addr, PathKind::DirectLan)],
            SessionRole::Input,
            b_host_ctrl,
            "session-B",
            BindLegRole::Control,
            &b.grant.session_binding_token,
            Duration::from_millis(1500),
        )
        .await;
        assert!(
            replay.is_err(),
            "replayed (session-B, Control) token must be rejected"
        );

        // Both sessions keep streaming independently after every attack.
        let (frames_a, bytes_b) = (sink_a.frames(), b_media_rx.load(Ordering::SeqCst));
        assert!(
            wait_until(Duration::from_secs(4), || {
                sink_a.frames() > frames_a && b_media_rx.load(Ordering::SeqCst) > bytes_b
            })
            .await,
            "both sessions must keep streaming"
        );
        let after_b = status(&host_b).await.active_screen_session.expect("host B");
        assert_eq!(after_b.peer_addr, Some(b.advert.control_addr.to_string()));

        stop_screen(&host_a, "session-A").await;
        stop_screen(&host_b, "session-B").await;
        assert!(
            wait_until(Duration::from_secs(3), || b_ctrl.is_closed()
                && b_media.is_closed())
            .await
        );
        assert!(
            wait_until(Duration::from_secs(3), || sink_a
                .disconnected
                .load(Ordering::SeqCst))
            .await
        );
        b_rx_task.abort();
        handle_a.shutdown();
        let (bc, bm) = b.transport.peers();
        bc.close();
        bm.close();
    }

    // ---------------------------------------------------------------------------------------
    // Several devices viewing one seat.
    // ---------------------------------------------------------------------------------------

    fn viewing(d: &SeatDescriptor) -> Vec<&str> {
        d.active_screen_session
            .iter()
            .chain(&d.more_screen_sessions)
            .map(|s| s.session_id.as_str())
            .collect()
    }

    /// Bytes of video a raw viewer has received so far.
    fn count_media(media: &PeerSession) -> Arc<AtomicU64> {
        let bytes = Arc::new(AtomicU64::new(0));
        let (media, counter) = (media.clone(), Arc::clone(&bytes));
        drop(tokio::spawn(async move {
            while let Ok(d) = media.recv_raw_datagram().await {
                counter.fetch_add(d.len() as u64, Ordering::SeqCst);
            }
        }));
        bytes
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn several_devices_view_one_seat_and_leave_independently() {
        let _serial = media_lock().lock().await;
        let host = test_seat("mvh", None);
        let mut viewers = Vec::new();
        for i in 0..MAX_SCREEN_VIEWERS {
            let seat = test_seat(&format!("mvv{i}"), None);
            let sid = format!("view-{i}");
            let n = negotiate(
                &seat,
                &host,
                &sid,
                ScreenDialDirection::ViewerDialsHost,
                false,
            )
            .await;
            let (ctrl, media) = dial_raw_legs(&n.transport, &n.grant).await;
            ctrl.send_raw_datagram(clkp().into()).expect("CLKP");
            let bytes = count_media(&media);
            viewers.push((seat, ctrl, media, bytes, n.transport));
        }
        assert_eq!(
            viewing(&status(&host).await),
            ["view-0", "view-1", "view-2", "view-3"]
        );
        assert!(
            wait_until(Duration::from_secs(15), || viewers
                .iter()
                .all(|v| v.3.load(Ordering::SeqCst) > 10_000))
            .await,
            "every device must get video: {:?}",
            viewers
                .iter()
                .map(|v| v.3.load(Ordering::SeqCst))
                .collect::<Vec<_>>()
        );

        // One more than the seat takes is refused, and disturbs nobody.
        let late = test_seat("mvlate", None);
        let (offer, _t, _a) =
            prepare_delegated(&late, "late", ScreenDialDirection::ViewerDialsHost, false).await;
        let refused = host
            .svc
            .handle_request(SeatRequest::AcceptScreenOffer {
                offer,
                peer_daemon_id: None,
            })
            .await;
        assert_eq!(error_code(&refused), "busy", "{refused:?}");

        // The first and a later one leave, one stopped and one just gone. The rest play on.
        stop_screen(&host, "view-0").await;
        viewers[2].1.close();
        viewers[2].2.close();
        let gone = Instant::now() + Duration::from_secs(10);
        while viewing(&status(&host).await).len() > 2 && Instant::now() < gone {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(viewing(&status(&host).await), ["view-1", "view-3"]);
        let before = [1, 3].map(|i: usize| viewers[i].3.load(Ordering::SeqCst));
        assert!(
            wait_until(Duration::from_secs(5), || {
                viewers[1].3.load(Ordering::SeqCst) > before[0]
                    && viewers[3].3.load(Ordering::SeqCst) > before[1]
            })
            .await,
            "the devices that stayed must keep getting video"
        );

        // A seat-wide stop still ends them all.
        host.svc.shutdown_active().await;
        assert!(viewing(&status(&host).await).is_empty());
        assert!(
            wait_until(Duration::from_secs(5), || viewers[1].2.is_closed()
                && viewers[3].2.is_closed())
            .await
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn only_the_device_in_use_controls_the_seat() {
        let _serial = media_lock().lock().await;
        let os = Arc::new(Mutex::new(InjectorState::default()));
        let host = test_seat("cth", Some(recording_factory(&os)));
        let held = || {
            os.lock()
                .expect("os")
                .held
                .iter()
                .copied()
                .collect::<Vec<_>>()
        };
        let mut legs = Vec::new();
        for name in ["mac", "ipad"] {
            let seat = test_seat(&format!("ct{name}"), None);
            let n = negotiate(
                &seat,
                &host,
                name,
                ScreenDialDirection::ViewerDialsHost,
                true,
            )
            .await;
            assert!(n.answer.allow_input, "both may control, one at a time");
            let (ctrl, media) = dial_raw_legs(&n.transport, &n.grant).await;
            legs.push((seat, ctrl, media, n.transport, 0_u64));
        }
        let mac = legs[0].1.clone();
        let mut send = |who: usize, kind: InputKind, code: u16| {
            legs[who].4 += 1;
            let ev = InputEvent::new(legs[who].4, 0, kind, code, 1, 0);
            legs[who]
                .1
                .send_raw_datagram(piin(&ev).into())
                .expect("PIIN");
        };
        const SHIFT: u16 = 0xE1;
        const W: u16 = 0x1A;
        const Q: u16 = 0x14;

        send(0, InputKind::KeyDown, SHIFT);
        assert!(wait_until(Duration::from_secs(5), || held() == [SHIFT]).await);

        // The Mac holds a key, so the iPad cannot take over however long it waits. Letting go
        // on the iPad must not let go of the Mac's key either.
        let holding = {
            let ctrl = mac.clone();
            tokio::spawn(async move {
                let mut keys = plugged_in_protocol::PressedKeys::default();
                keys.insert(SHIFT as u8);
                loop {
                    let mut wire = [0; plugged_in_protocol::KEY_STATE_SNAPSHOT_DATAGRAM_LEN];
                    plugged_in_protocol::KeyStateSnapshot::new(1, keys, 0)
                        .encode_datagram(&mut wire);
                    let _ = ctrl.send_raw_datagram(wire.to_vec().into());
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            })
        };
        tokio::time::sleep(CONTROL_IDLE + Duration::from_millis(200)).await;
        send(1, InputKind::KeyDown, W);
        send(1, InputKind::ReleaseAll, 0);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(held(), [SHIFT]);
        holding.abort();

        // Still the Mac's right after it lets go, then free once it has been idle.
        send(0, InputKind::KeyUp, SHIFT);
        assert!(wait_until(Duration::from_secs(5), || held().is_empty()).await);
        send(1, InputKind::KeyDown, W);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(held().is_empty(), "the Mac was in use a moment ago");
        send(1, InputKind::KeyUp, W);
        tokio::time::sleep(CONTROL_IDLE).await;
        send(1, InputKind::KeyDown, Q);
        assert!(wait_until(Duration::from_secs(5), || held() == [Q]).await);
        send(0, InputKind::KeyDown, W);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(held(), [Q], "now the iPad has control");
        let told = tokio::time::timeout(Duration::from_secs(3), async {
            while mac.recv_raw_datagram().await.expect("VO open")[..] != *b"PCTL" {}
        })
        .await;
        assert!(told.is_ok(), "the Mac must learn why its key did nothing");

        // The iPad leaves mid-press: its key is let go and the Mac has control at once.
        stop_screen(&host, "ipad").await;
        assert!(held().is_empty(), "no stuck keys");
        send(0, InputKind::KeyUp, W);
        send(0, InputKind::KeyDown, Q);
        assert!(wait_until(Duration::from_secs(5), || held() == [Q]).await);
        stop_screen(&host, "mac").await;
        assert!(held().is_empty(), "no stuck keys");
    }

    #[tokio::test]
    async fn the_last_device_to_leave_restores_the_display() {
        let restored = Arc::new(AtomicU64::new(0));
        let hook: DisplayRestoreHook = {
            let restored = Arc::clone(&restored);
            Arc::new(move || {
                restored.fetch_add(1, Ordering::SeqCst);
            })
        };
        // Whichever order they leave in.
        for leaving_order in [[0, 1, 2], [2, 1, 0], [1, 2, 0]] {
            restored.store(0, Ordering::SeqCst);
            let fence = Arc::new(SeatResourceFence::default());
            let sessions: Vec<_> = (0..3)
                .map(|_| {
                    let generation = fence.activate_host_session();
                    SessionDisplayRestore::new(Arc::clone(&hook), Arc::clone(&fence), generation)
                })
                .collect();
            for (left, i) in leaving_order.into_iter().enumerate() {
                assert_eq!(restored.load(Ordering::SeqCst), 0, "{left} have left");
                let outcome = sessions[i].run_once(Duration::from_secs(2)).await;
                let last = left == 2;
                assert_eq!(outcome == RestoreOutcome::Completed, last, "{outcome:?}");
            }
            assert_eq!(restored.load(Ordering::SeqCst), 1);
        }
    }

    // ---------------------------------------------------------------------------------------
    // Acceptance 3: ViewOnly hard refusal of PIIN on the bound VO leg.
    // ---------------------------------------------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn acceptance3_view_only_hard_refuses_piin_injection() {
        let _serial = media_lock().lock().await;
        let injector = Arc::new(Mutex::new(InjectorState::default()));
        let host = test_seat("a3h", Some(recording_factory(&injector)));
        let viewer = test_seat("a3v", None);
        let sid = "acc3-view-only";

        let n = negotiate(
            &viewer,
            &host,
            sid,
            ScreenDialDirection::ViewerDialsHost,
            false,
        )
        .await;
        assert_eq!(n.answer.permissions, ScreenPermission::ViewOnly);
        assert!(!n.answer.allow_input);
        assert_eq!(n.grant.permissions, ScreenPermission::ViewOnly);

        // A misbehaving viewer binds both legs, then pushes PIIN input on `VO`.
        let (ctrl, media) = dial_raw_legs(&n.transport, &n.grant).await;
        for seq in 1..=4u64 {
            let down = InputEvent::new(seq, 0, InputKind::KeyDown, 0x04, 1, 0);
            ctrl.send_raw_datagram(piin(&down).into())
                .expect("PIIN KeyDown");
        }
        let mouse = InputEvent::new(5, 0, InputKind::MouseAbs, 0, 32_768, 32_768);
        ctrl.send_raw_datagram(piin(&mouse).into())
            .expect("PIIN MouseAbs");
        let release = InputEvent::new(6, 0, InputKind::ReleaseAll, 0, 0, 0);
        ctrl.send_raw_datagram(piin(&release).into())
            .expect("PIIN ReleaseAll");
        ctrl.send_raw_datagram(clkp().into()).expect("CLKP");

        // The host still services VO (CLKR reply) — proving the PIIN frames were received.
        let clkr = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let d = ctrl.recv_raw_datagram().await.expect("VO open");
                if d.starts_with(b"CLKR") {
                    break d;
                }
            }
        })
        .await
        .expect("host must reply CLKR on a ViewOnly session");
        assert_eq!(&clkr[4..12], &42u64.to_le_bytes());

        let stats = host_stats(&host).await;
        assert!(wait_until(Duration::from_secs(2), || stats.control_packets_rx() >= 1).await);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(stats.injected_events(), 0, "ViewOnly host injects 0 events");
        {
            let st = injector.lock().expect("injector");
            assert_eq!(st.injected, 0, "recording injector sees 0 inject() calls");
            assert_eq!(
                st.release_all_calls, 0,
                "ViewOnly never instantiates an injector"
            );
            assert_eq!(
                st.factory_calls, 0,
                "injector factory never invoked for ViewOnly"
            );
        }
        assert!(
            !status(&host)
                .await
                .active_screen_session
                .expect("host")
                .allow_input
        );

        stop_screen(&host, sid).await;
        assert!(
            wait_until(Duration::from_secs(3), || ctrl.is_closed()
                && media.is_closed())
            .await
        );
        assert_eq!(injector.lock().expect("injector").injected, 0);
        let (c, m) = n.transport.peers();
        c.close();
        m.close();
    }

    // ---------------------------------------------------------------------------------------
    // Acceptance 4: StopScreenSession revocation drains media and releases held keys.
    // ---------------------------------------------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn acceptance4_stop_screen_session_revokes_media_and_releases_keys() {
        let _serial = media_lock().lock().await;
        let injector = Arc::new(Mutex::new(InjectorState::default()));
        let host = test_seat("a4h", Some(recording_factory(&injector)));
        let viewer = test_seat("a4v", None);
        let sid = "acc4-revoke";

        let n = negotiate(
            &viewer,
            &host,
            sid,
            ScreenDialDirection::ViewerDialsHost,
            true,
        )
        .await;
        assert_eq!(n.answer.permissions, ScreenPermission::Interactive);
        assert!(n.answer.allow_input);
        assert_eq!(n.grant.permissions, ScreenPermission::Interactive);

        let sink = Arc::new(PixelSink::default());
        let handle = spawn_pinned_viewer(
            PinnedViewerConfig::from_grant(&n.grant, n.transport).expect("cfg"),
            Arc::clone(&sink) as Arc<dyn ScreenShareHost>,
        );
        assert!(handle.allow_input());
        assert!(
            wait_until(Duration::from_secs(12), || sink.frames() >= 2).await,
            "media must flow before revocation (frames={})",
            sink.frames()
        );

        handle.forward_input(InputEvent::new(1, 0, InputKind::KeyDown, 0x04, 1, 0));
        let held = wait_until(Duration::from_secs(3), || {
            injector.lock().expect("injector").held.contains(&0x04)
        })
        .await;
        assert!(held, "KeyDown must be injected and held on the host");
        let stats = host_stats(&host).await;
        assert!(stats.injected_events() >= 1);
        {
            let st = injector.lock().expect("injector");
            assert!(st.injected >= 1);
            assert_eq!(st.factory_calls, 1, "one injector per Interactive session");
        }

        // Revoke on the host.
        let started = Instant::now();
        stop_screen(&host, sid).await;
        {
            let st = injector.lock().expect("injector");
            assert!(
                st.release_all_calls >= 1,
                "revocation must call release_all()"
            );
            assert!(
                st.held.is_empty(),
                "0 stuck keys after revocation: {:?}",
                st.held
            );
        }
        assert!(status(&host).await.active_screen_session.is_none());
        assert!(
            wait_until(Duration::from_secs(3), || sink
                .disconnected
                .load(Ordering::SeqCst))
            .await,
            "viewer must observe disconnect"
        );
        assert!(started.elapsed() < Duration::from_secs(3));
        let frames_after = sink.frames();
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(sink.frames(), frames_after, "no media after revocation");

        handle.shutdown();
        stop_screen(&viewer, sid).await;
    }

    // ---------------------------------------------------------------------------------------
    // Acceptance 5: v1 screen rejection and KVM v1/v2 interop.
    // ---------------------------------------------------------------------------------------

    fn v2_offer(direction: ScreenDialDirection) -> ScreenShareOffer {
        let (control_candidates, media_candidates) = match direction {
            ScreenDialDirection::HostDialsViewer => (
                vec![lan("127.0.0.1:41000".parse().expect("addr"))],
                vec![lan("127.0.0.1:41001".parse().expect("addr"))],
            ),
            ScreenDialDirection::ViewerDialsHost => (Vec::new(), Vec::new()),
        };
        ScreenShareOffer {
            protocol_version: SEAT_PROTOCOL_VERSION,
            session_id: "scr-validate".into(),
            pin_scheme: PinScheme::SpkiDerSha256V2,
            direction,
            viewer_node_id: "aa".repeat(32),
            viewer_media_node_id: Some("bb".repeat(32)),
            viewer_label: "viewer".into(),
            source_mode: "synthetic".into(),
            permissions: ScreenPermission::ViewOnly,
            allow_input: false,
            control_candidates,
            media_candidates,
            candidates: Vec::new(),
            session_binding_token: "0123456789abcdef".repeat(2),
            expires_at_unix_s: now_unix_secs() + 60,
            ttl_secs: 30,
            iroh: None,
            relay: None,
            max_fps: None,
            requested_width: None,
            requested_height: None,
            pifs_capabilities: None,
            video_chroma: None,
            allow_mic: None,
            allow_camera: None,
        }
    }

    fn v2_answer(sid: &str, direction: ScreenDialDirection) -> ScreenShareAnswer {
        let (control_candidates, media_candidates) = match direction {
            ScreenDialDirection::ViewerDialsHost => (
                vec![lan("127.0.0.1:42000".parse().expect("addr"))],
                vec![lan("127.0.0.1:42001".parse().expect("addr"))],
            ),
            ScreenDialDirection::HostDialsViewer => (Vec::new(), Vec::new()),
        };
        ScreenShareAnswer {
            protocol_version: SEAT_PROTOCOL_VERSION,
            session_id: sid.into(),
            pin_scheme: PinScheme::SpkiDerSha256V2,
            direction,
            host_node_id: "cc".repeat(32),
            host_media_node_id: Some("dd".repeat(32)),
            host_label: "host".into(),
            source_mode: "synthetic".into(),
            permissions: ScreenPermission::ViewOnly,
            allow_input: false,
            control_candidates,
            media_candidates,
            candidates: Vec::new(),
            topology: DisplayTopology::default(),
            readiness: SeatReadiness::Ready,
            os_permissions: PermissionReport::default(),
            iroh: None,
            relay: None,
            pifs_capabilities: None,
            video_chroma: None,
            negotiated_chroma: None,
        }
    }

    fn kvm_offer(version: u32, sid: &str) -> SeatOffer {
        SeatOffer {
            protocol_version: version,
            session_id: sid.into(),
            pin_scheme: PinScheme::SpkiDerSha256V2,
            sender_node_id: "ab".repeat(32),
            sender_label: "kvm-peer".into(),
            trigger_edge: Edge::Left,
            enable_clipboard: false,
            candidates: Vec::new(),
            topology: DisplayTopology::default(),
            expires_at_unix_s: now_unix_secs() + 30,
            ttl_secs: 30,
        }
    }

    fn kvm_answer(version: u32, pin_scheme: PinScheme) -> SeatAnswer {
        SeatAnswer {
            protocol_version: version,
            session_id: "kvm-none".into(),
            pin_scheme,
            receiver_node_id: "cd".repeat(32),
            receiver_label: "peer".into(),
            return_edge: Edge::Right,
            candidates: vec![lan("127.0.0.1:43000".parse().expect("addr"))],
            topology: DisplayTopology::default(),
            readiness: SeatReadiness::Ready,
            permissions: PermissionReport::default(),
        }
    }

    #[tokio::test]
    async fn gate1b_iroh_only_viewer_dials_host_answer_is_accepted() {
        let seat = test_seat("g1b-iroh-only", None);
        let vdh = ScreenDialDirection::ViewerDialsHost;
        let iroh_only = |relay_in_block: bool, relay_desc: bool| {
            let mut a = v2_answer("scr-iroh", vdh);
            a.control_candidates.clear();
            a.media_candidates.clear();
            a.iroh = Some(IrohSessionEndpoints {
                vo_endpoint_id: "e".repeat(64),
                vi_endpoint_id: "f".repeat(64),
                relay_urls: if relay_in_block {
                    vec!["https://relay.example.org".into()]
                } else {
                    Vec::new()
                },
                ..IrohSessionEndpoints::default()
            });
            a.relay = relay_desc.then(|| RelayDescriptor {
                urls: vec!["https://relay.example.org".into()],
                admission_token: Some("tok".into()),
                region: None,
            });
            a
        };
        // Relay URLs in the block, or supplied by the answer's relay descriptor.
        for (in_block, desc) in [(true, false), (false, true), (true, true)] {
            let v = seat
                .svc
                .validate_screen_answer("scr-iroh", &iroh_only(in_block, desc))
                .unwrap_or_else(|e| panic!("iroh-only answer rejected: {e:?}"));
            let (c, m) = v.host_candidates.expect("viewer_dials_host");
            assert!(c.is_empty() && m.is_empty());
        }
        // No route at all (no relay anywhere, no wire direct addrs) fails closed.
        let err = seat
            .svc
            .validate_screen_answer("scr-iroh", &iroh_only(false, false))
            .err()
            .expect("undialable iroh-only answer");
        assert_eq!(err.0, "invalid_iroh_endpoints");
        // Without an iroh block, empty quinn candidates still fail.
        let mut a = v2_answer("scr-iroh", vdh);
        a.control_candidates.clear();
        a.media_candidates.clear();
        assert_eq!(
            seat.svc
                .validate_screen_answer("scr-iroh", &a)
                .err()
                .expect("no route")
                .0,
            "invalid_answer"
        );
    }

    #[test]
    fn iroh_tier_options_debug_redacts_token() {
        let opts = IrohTierOptions {
            enabled: true,
            relay_urls: vec!["https://relay.example.org".into()],
            admission_token: Some("super-secret".into()),
            fallback: RelayFallbackPolicy::CappedRecovery,
        };
        let dbg = format!("{opts:?}");
        assert!(!dbg.contains("super-secret") && dbg.contains("<redacted>"));
    }

    #[tokio::test]
    async fn acceptance5_v1_screen_rejected_and_kvm_v1_v2_interop() {
        let seat = test_seat("a5", None);

        // v1 ScreenShareOffer fails closed (even when shaped like a legacy v1 offer).
        let mut v1_offer = v2_offer(ScreenDialDirection::ViewerDialsHost);
        v1_offer.protocol_version = 1;
        let resp = seat
            .svc
            .handle_request(SeatRequest::AcceptScreenOffer {
                offer: v1_offer.clone(),
                peer_daemon_id: None,
            })
            .await;
        assert_eq!(error_code(&resp), "protocol_mismatch", "{resp:?}");
        v1_offer.candidates = vec![lan("127.0.0.1:40000".parse().expect("addr"))];
        v1_offer.session_binding_token = String::new();
        let resp = seat
            .svc
            .handle_request(SeatRequest::AcceptScreenOffer {
                offer: v1_offer,
                peer_daemon_id: None,
            })
            .await;
        assert_eq!(error_code(&resp), "protocol_mismatch", "{resp:?}");
        assert!(status(&seat).await.active_screen_session.is_none());

        // v1 ScreenShareAnswer on CommitScreenViewer fails closed.
        let mut v1_answer = v2_answer("scr-v1", ScreenDialDirection::ViewerDialsHost);
        v1_answer.protocol_version = 1;
        let resp = seat
            .svc
            .handle_request(SeatRequest::CommitScreenViewer {
                session_id: "scr-v1".into(),
                answer: v1_answer,
            })
            .await;
        assert_eq!(error_code(&resp), "protocol_mismatch", "{resp:?}");

        // KVM accepts both v1 and v2 offers and always answers with v2.
        for (version, sid) in [(1u32, "kvm-v1"), (2u32, "kvm-v2")] {
            let resp = seat
                .svc
                .handle_request(SeatRequest::AcceptOffer {
                    offer: kvm_offer(version, sid),
                    peer_daemon_id: None,
                    modifier_policy: "physical".into(),
                })
                .await;
            let SeatResponse::Answer { answer } = resp else {
                panic!("KVM v{version} offer must be accepted: {resp:?}");
            };
            assert_eq!(answer.protocol_version, SEAT_PROTOCOL_VERSION);
            assert_eq!(answer.session_id, sid);
            assert_eq!(answer.pin_scheme, PinScheme::SpkiDerSha256V2);
            assert_eq!(answer.readiness, SeatReadiness::Ready);
            assert_eq!(answer.receiver_node_id.len(), 64);
            assert!(!answer.candidates.is_empty());
        }
        // A KVM offer pinned under the retired X.509 `cert-v1` scheme fails closed, as does a
        // legacy payload that omits `pin_scheme` (serde defaults it to `cert-v1`).
        let resp = seat
            .svc
            .handle_request(SeatRequest::AcceptOffer {
                offer: SeatOffer {
                    pin_scheme: PinScheme::CertDerSha256V1,
                    ..kvm_offer(SEAT_PROTOCOL_VERSION, "kvm-cert-v1")
                },
                peer_daemon_id: None,
                modifier_policy: "physical".into(),
            })
            .await;
        assert_eq!(error_code(&resp), "unsupported_pin_scheme", "{resp:?}");
        let mut legacy = serde_json::to_value(kvm_offer(1, "kvm-legacy")).expect("serialize");
        legacy
            .as_object_mut()
            .expect("offer object")
            .remove("pin_scheme");
        let legacy: SeatOffer = serde_json::from_value(legacy).expect("legacy offer");
        assert_eq!(legacy.pin_scheme, PinScheme::CertDerSha256V1);
        let resp = seat
            .svc
            .handle_request(SeatRequest::AcceptOffer {
                offer: legacy,
                peer_daemon_id: None,
                modifier_policy: "physical".into(),
            })
            .await;
        assert_eq!(error_code(&resp), "unsupported_pin_scheme", "{resp:?}");
        // KVM v3 is still rejected.
        let resp = seat
            .svc
            .handle_request(SeatRequest::AcceptOffer {
                offer: kvm_offer(3, "kvm-v3"),
                peer_daemon_id: None,
                modifier_policy: "physical".into(),
            })
            .await;
        assert_eq!(error_code(&resp), "protocol_mismatch");
        // A v1 KVM answer passes the version gate (fails later only for lack of a pending offer).
        let resp = seat
            .svc
            .handle_request(SeatRequest::CommitSender {
                session_id: "kvm-none".into(),
                answer: kvm_answer(1, PinScheme::SpkiDerSha256V2),
            })
            .await;
        assert_eq!(error_code(&resp), "no_pending_offer", "{resp:?}");
        // A KVM answer pinned under the retired `cert-v1` scheme fails closed before any dial.
        let resp = seat
            .svc
            .handle_request(SeatRequest::CommitSender {
                session_id: "kvm-none".into(),
                answer: kvm_answer(SEAT_PROTOCOL_VERSION, PinScheme::CertDerSha256V1),
            })
            .await;
        assert_eq!(error_code(&resp), "unsupported_pin_scheme", "{resp:?}");

        assert_eq!(status(&seat).await.protocol_version, SEAT_PROTOCOL_VERSION);
        let _ = seat
            .svc
            .handle_request(SeatRequest::StopSession { session_id: None })
            .await;
    }

    // ---------------------------------------------------------------------------------------
    // v2 fail-closed validation & candidate sanitisation.
    // ---------------------------------------------------------------------------------------

    #[tokio::test]
    async fn v2_screen_offer_and_answer_validation_fails_closed() {
        let seat = test_seat("v2val", None);
        let accept_code = |offer: ScreenShareOffer| {
            let svc = Arc::clone(&seat.svc);
            async move {
                let resp = svc
                    .handle_request(SeatRequest::AcceptScreenOffer {
                        offer,
                        peer_daemon_id: None,
                    })
                    .await;
                error_code(&resp).to_owned()
            }
        };

        let mut o = v2_offer(ScreenDialDirection::ViewerDialsHost);
        o.candidates = vec![lan("127.0.0.1:40000".parse().expect("addr"))];
        assert_eq!(accept_code(o).await, "invalid_offer", "legacy candidates");
        let mut o = v2_offer(ScreenDialDirection::ViewerDialsHost);
        o.session_binding_token = String::new();
        assert_eq!(accept_code(o).await, "invalid_offer", "missing token");
        let mut o = v2_offer(ScreenDialDirection::ViewerDialsHost);
        o.session_binding_token = "0123456789ABCDEF".repeat(2);
        assert_eq!(accept_code(o).await, "invalid_offer", "uppercase token");
        let mut o = v2_offer(ScreenDialDirection::ViewerDialsHost);
        o.permissions = ScreenPermission::Interactive;
        o.allow_input = false;
        assert_eq!(
            accept_code(o).await,
            "invalid_offer",
            "interactive without allow_input"
        );
        let mut o = v2_offer(ScreenDialDirection::ViewerDialsHost);
        o.pin_scheme = PinScheme::CertDerSha256V1;
        assert_eq!(
            accept_code(o).await,
            "unsupported_pin_scheme",
            "retired cert-v1"
        );
        let mut o = v2_offer(ScreenDialDirection::ViewerDialsHost);
        o.viewer_media_node_id = Some("zz".into());
        assert_eq!(accept_code(o).await, "invalid_offer", "bad media node id");
        let mut o = v2_offer(ScreenDialDirection::ViewerDialsHost);
        o.control_candidates = vec![lan("127.0.0.1:41000".parse().expect("addr"))];
        assert_eq!(
            accept_code(o).await,
            "invalid_offer",
            "VDH offer with candidates"
        );
        let mut o = v2_offer(ScreenDialDirection::HostDialsViewer);
        o.media_candidates = o.control_candidates.clone();
        assert_eq!(
            accept_code(o).await,
            "invalid_offer",
            "overlapping VO/VI candidates"
        );
        let mut o = v2_offer(ScreenDialDirection::HostDialsViewer);
        o.media_candidates = Vec::new();
        assert_eq!(
            accept_code(o).await,
            "invalid_offer",
            "empty media candidates"
        );
        let mut o = v2_offer(ScreenDialDirection::HostDialsViewer);
        o.control_candidates = vec![lan("169.254.169.254:80".parse().expect("addr"))];
        assert_eq!(
            accept_code(o).await,
            "invalid_offer",
            "metadata SSRF candidate"
        );
        let mut o = v2_offer(ScreenDialDirection::ViewerDialsHost);
        o.expires_at_unix_s = 1;
        assert_eq!(accept_code(o).await, "expired_offer");
        assert!(status(&seat).await.active_screen_session.is_none());

        // PrepareScreenViewer validation.
        let prepare = |permissions: Option<ScreenPermission>,
                       allow_input: bool,
                       pin_scheme: PinScheme,
                       direction: ScreenDialDirection,
                       control: Vec<CandidateAddr>,
                       media: Vec<CandidateAddr>| {
            let svc = Arc::clone(&seat.svc);
            async move {
                svc.handle_request(SeatRequest::PrepareScreenViewer {
                    session_id: "scr-prep".into(),
                    peer_daemon_id: None,
                    peer_label: "host".into(),
                    source_mode: "synthetic".into(),
                    allow_input,
                    permissions,
                    pin_scheme,
                    viewer_node_id: Some("ee".repeat(32)),
                    viewer_media_node_id: Some("ef".repeat(32)),
                    direction,
                    control_candidates: control,
                    media_candidates: media,
                    max_fps: None,
                    requested_width: None,
                    requested_height: None,
                    video_chroma: None,
                })
                .await
            }
        };
        let vdh = ScreenDialDirection::ViewerDialsHost;
        let hdv = ScreenDialDirection::HostDialsViewer;
        let c = || vec![lan("127.0.0.1:44000".parse().expect("addr"))];
        let m = || vec![lan("127.0.0.1:44001".parse().expect("addr"))];
        let r = prepare(None, false, PinScheme::CertDerSha256V1, vdh, vec![], vec![]).await;
        assert_eq!(error_code(&r), "unsupported_pin_scheme", "retired cert-v1");
        let SeatResponse::Error { message, .. } = &r else {
            panic!("cert-v1 prepare must fail: {r:?}");
        };
        assert!(
            message.contains("cert-v1") && message.contains("spki-v2"),
            "{message}"
        );
        let r = prepare(
            Some(ScreenPermission::Interactive),
            false,
            PinScheme::SpkiDerSha256V2,
            vdh,
            vec![],
            vec![],
        )
        .await;
        assert_eq!(error_code(&r), "invalid_request");
        let r = prepare(None, false, PinScheme::SpkiDerSha256V2, vdh, c(), m()).await;
        assert_eq!(
            error_code(&r),
            "invalid_request",
            "VDH delegated viewer with candidates"
        );
        let r = prepare(None, false, PinScheme::SpkiDerSha256V2, hdv, c(), c()).await;
        assert_eq!(
            error_code(&r),
            "invalid_request",
            "HDV overlapping candidates"
        );
        let r = prepare(None, false, PinScheme::SpkiDerSha256V2, hdv, c(), vec![]).await;
        assert_eq!(
            error_code(&r),
            "invalid_request",
            "HDV missing media candidates"
        );
        // ViewOnly forces allow_input=false even when allow_input=true is requested.
        let r = prepare(
            Some(ScreenPermission::ViewOnly),
            true,
            PinScheme::SpkiDerSha256V2,
            vdh,
            vec![],
            vec![],
        )
        .await;
        let SeatResponse::ScreenOffer { offer } = r else {
            panic!("valid prepare: {r:?}");
        };
        assert!(!offer.allow_input && offer.permissions == ScreenPermission::ViewOnly);
        assert!(is_valid_session_binding_token(&offer.session_binding_token));
        let r2 = prepare(None, false, PinScheme::SpkiDerSha256V2, vdh, vec![], vec![]).await;
        let SeatResponse::ScreenOffer { offer: offer2 } = r2 else {
            panic!("re-prepare: {r2:?}");
        };
        assert_ne!(
            offer.session_binding_token, offer2.session_binding_token,
            "fresh CSPRNG token"
        );

        // CommitScreenViewer validation against the pending ViewOnly / VDH offer.
        let commit_code = |answer: ScreenShareAnswer| {
            let svc = Arc::clone(&seat.svc);
            async move {
                let resp = svc
                    .handle_request(SeatRequest::CommitScreenViewer {
                        session_id: "scr-prep".into(),
                        answer,
                    })
                    .await;
                error_code(&resp).to_owned()
            }
        };
        let mut a = v2_answer("scr-prep", vdh);
        a.candidates = vec![lan("127.0.0.1:45000".parse().expect("addr"))];
        assert_eq!(
            commit_code(a).await,
            "invalid_answer",
            "legacy answer candidates"
        );
        let mut a = v2_answer("scr-prep", vdh);
        a.permissions = ScreenPermission::Interactive;
        a.allow_input = true;
        assert_eq!(commit_code(a).await, "invalid_answer", "host escalation");
        let mut a = v2_answer("scr-prep", vdh);
        a.permissions = ScreenPermission::Interactive;
        assert_eq!(
            commit_code(a).await,
            "invalid_answer",
            "interactive without allow_input"
        );
        assert_eq!(
            commit_code(v2_answer("scr-prep", hdv)).await,
            "invalid_answer",
            "direction"
        );
        let mut a = v2_answer("scr-prep", vdh);
        a.pin_scheme = PinScheme::CertDerSha256V1;
        assert_eq!(
            commit_code(a).await,
            "unsupported_pin_scheme",
            "retired cert-v1 answer"
        );
        let mut a = v2_answer("scr-prep", vdh);
        a.media_candidates = a.control_candidates.clone();
        assert_eq!(
            commit_code(a).await,
            "invalid_answer",
            "overlapping answer candidates"
        );
        let mut a = v2_answer("scr-prep", vdh);
        a.host_media_node_id = Some("nope".into());
        assert_eq!(commit_code(a).await, "invalid_answer", "bad host media id");
        let mut a = v2_answer("scr-prep", vdh);
        a.readiness = SeatReadiness::NeedsConsent;
        assert_eq!(commit_code(a).await, "remote_not_ready");
        let mut a = v2_answer("scr-other", vdh);
        a.session_id = "scr-other".into();
        assert_eq!(commit_code(a).await, "session_mismatch");

        // After every rejection the pending offer is intact and the valid answer commits.
        let grant = commit(&seat, "scr-prep", v2_answer("scr-prep", vdh)).await;
        assert_eq!(grant.session_binding_token, offer2.session_binding_token);
        assert_eq!(grant.permissions, ScreenPermission::ViewOnly);
        assert_eq!(
            grant.control_candidates,
            v2_answer("scr-prep", vdh).control_candidates
        );
        let lease = status(&seat)
            .await
            .active_screen_session
            .expect("viewer lease");
        assert_eq!(
            (lease.role.as_str(), lease.session_id.as_str()),
            ("viewer", "scr-prep")
        );
        // Single-use: a second commit has no pending offer.
        assert_eq!(
            commit_code(v2_answer("scr-prep", vdh)).await,
            "no_pending_offer"
        );
        stop_screen(&seat, "scr-prep").await;
        assert!(status(&seat).await.active_screen_session.is_none());
    }

    #[test]
    fn candidate_filter_supports_ipv6_lan_and_denies_metadata() {
        let cand = |addr: &str, kind: CandidateKind| CandidateAddr {
            addr: addr.parse().expect("addr"),
            kind,
        };
        let lan_c = |addr: &str| cand(addr, CandidateKind::DirectLan);
        let ts_c = |addr: &str| cand(addr, CandidateKind::Tailscale);
        let allowed = |c: CandidateAddr| !filter_ordered_candidates(&[c], false).is_empty();

        for ok in [
            "192.168.1.5:5000",
            "10.0.0.2:5000",
            "172.16.4.4:5000",
            "169.254.10.10:5000",
            "[fd12:3456::1]:5000",
            "[fe80::1]:5000",
            "[2a01:4f8::1]:5000",
        ] {
            assert!(
                allowed(lan_c(ok)),
                "{ok} must be an allowed direct_lan candidate"
            );
        }
        for denied in [
            "169.254.169.254:80",
            "169.254.170.2:80",
            "127.0.0.1:5000",
            "0.0.0.0:5000",
            "192.168.1.5:0",
            "100.64.1.1:5000",
            "224.0.0.1:5000",
            "8.8.8.8:5000",
            "[::1]:5000",
            "[::]:5000",
            "[ff02::1]:5000",
            "[::ffff:192.168.1.1]:5000",
            "[::ffff:169.254.169.254]:5000",
            "[fd00:ec2::254]:80",
            "[2001:db8::1]:5000",
            "[2002::1]:5000",
            "[2001:0:1::1]:5000",
            "[fd7a:115c:a1e0::1]:5000",
        ] {
            assert!(
                !allowed(lan_c(denied)),
                "{denied} must be denied as direct_lan"
            );
        }
        assert!(allowed(ts_c("100.101.102.103:5000")));
        assert!(allowed(ts_c("[fd7a:115c:a1e0::5]:5000")));
        assert!(!allowed(ts_c("192.168.1.5:5000")));
        assert!(!allowed(ts_c("[fd12::1]:5000")));

        // Loopback-only mode admits loopback but still denies metadata.
        assert!(!filter_ordered_candidates(&[lan_c("127.0.0.1:5000")], true).is_empty());
        assert!(!filter_ordered_candidates(&[lan_c("[::1]:5000")], true).is_empty());
        assert!(filter_ordered_candidates(&[lan_c("169.254.169.254:80")], true).is_empty());

        // Ordering: ULA/GUA/RFC1918 first, link-local next, Tailscale last; deduplicated.
        let ordered = filter_ordered_candidates(
            &[
                ts_c("100.64.0.9:5000"),
                lan_c("[fe80::1]:5000"),
                lan_c("[fd12::1]:5000"),
                lan_c("[fd12::1]:5000"),
                lan_c("192.168.0.4:5000"),
            ],
            false,
        );
        let addrs: Vec<String> = ordered.iter().map(|(a, _)| a.to_string()).collect();
        assert_eq!(
            addrs,
            vec![
                "[fd12::1]:5000",
                "192.168.0.4:5000",
                "[fe80::1]:5000",
                "100.64.0.9:5000"
            ]
        );
        assert_eq!(ordered[3].1, PathKind::Tailscale);

        // Disjointness between VO and VI candidate lists.
        let shared = [lan_c("192.168.0.4:5000")];
        assert!(validate_role_candidates(&shared, &shared, false).is_err());
        assert!(
            validate_role_candidates(
                &[lan_c("192.168.0.4:5000")],
                &[lan_c("192.168.0.4:5001")],
                false
            )
            .is_ok()
        );
    }

    // ---------------------------------------------------------------------------------------
    // Wire-level seat.sock flows (UnixSeatClient), including agent-owned viewers.
    // ---------------------------------------------------------------------------------------

    #[tokio::test]
    async fn two_seat_agents_complete_mutually_pinned_offer_answer_and_focus_handoff() {
        let base = std::env::temp_dir().join(format!("plugged-in-seat-e2e-{}", std::process::id()));
        let dir_a = base.join("seat-a");
        let dir_b = base.join("seat-b");
        let _ = std::fs::remove_dir_all(&base);

        let lease_a = SeatLease::acquire_in(&dir_a, "test-seat-a").expect("lease a");
        let lease_b = SeatLease::acquire_in(&dir_b, "test-seat-b").expect("lease b");
        let sock_a = lease_a.socket_path().to_path_buf();
        let sock_b = lease_b.socket_path().to_path_buf();
        let listener_a = bind_private_unix_listener(&lease_a).expect("listener a");
        let listener_b = bind_private_unix_listener(&lease_b).expect("listener b");

        let svc_a = Arc::new(SeatService::new(lease_a, loopback_opts()));
        let svc_b = Arc::new(SeatService::new(lease_b, loopback_opts()));

        let srv_a = tokio::spawn(serve_seat_unix(svc_a, listener_a));
        let srv_b = tokio::spawn(serve_seat_unix(svc_b, listener_b));

        // Drive blocking UnixSeatClient off the async runtime thread.
        tokio::task::spawn_blocking(move || {
            let client_a = UnixSeatClient::new(&sock_a);
            let client_b = UnixSeatClient::new(&sock_b);

            let status_a = client_a.status().expect("status a");
            assert_eq!(status_a.readiness, SeatReadiness::Ready);
            assert_eq!(status_a.protocol_version, SEAT_PROTOCOL_VERSION);
            assert!(status_a.active_session.is_none());

            let offer = client_a
                .prepare_sender("sess-01", "linux-peer", Edge::Left, false)
                .expect("prepare sender");
            assert_eq!(offer.sender_node_id.len(), 64);
            assert_eq!(offer.protocol_version, SEAT_PROTOCOL_VERSION);
            assert_eq!(offer.pin_scheme, PinScheme::SpkiDerSha256V2);

            let answer = client_b
                .accept_offer(offer, "physical")
                .expect("accept offer");
            assert_eq!(answer.readiness, SeatReadiness::Ready);
            assert_eq!(answer.return_edge, Edge::Right);
            assert_eq!(answer.receiver_node_id.len(), 64);
            assert_eq!(answer.pin_scheme, PinScheme::SpkiDerSha256V2);
            assert!(!answer.candidates.is_empty());

            client_a
                .commit_sender("sess-01", answer)
                .expect("commit sender");

            // Give QUIC handshake a brief moment to settle, then route focus & verify.
            std::thread::sleep(Duration::from_millis(80));
            client_a.request_focus(true).expect("focus remote");
            std::thread::sleep(Duration::from_millis(60));

            let live_a = client_a.status().expect("live status a");
            let active_a = live_a.active_session.expect("active session on a");
            assert!(
                active_a.connected,
                "sender must be connected over mutual TLS"
            );
            assert!(active_a.focus_remote, "focus must be routed to remote");

            client_a
                .stop_session(Some("sess-01".into()))
                .expect("stop a");
            client_b
                .stop_session(Some("sess-01".into()))
                .expect("stop b");
            client_a.request_yield().expect("yield a");
            client_b.request_yield().expect("yield b");
        })
        .await
        .expect("blocking driver");

        let _ = tokio::time::timeout(Duration::from_secs(2), srv_a).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), srv_b).await;
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Agent-owned viewer over `seat.sock` in BOTH directions: the viewing agent binds and
    /// holds its own `VO` + `VI` legs, the host agent takes in-process custody of both.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn agent_owned_dual_channel_screen_handshake_both_directions_over_seat_sock() {
        let _serial = media_lock().lock().await;
        let base = std::env::temp_dir().join(format!("pi-seat-scr-{}", std::process::id()));
        let dir_viewer = base.join("v");
        let dir_host = base.join("h");
        let _ = std::fs::remove_dir_all(&base);

        let lease_v = SeatLease::acquire_in(&dir_viewer, "test-screen-viewer").expect("lease v");
        let lease_h = SeatLease::acquire_in(&dir_host, "test-screen-host").expect("lease h");
        let sock_v = lease_v.socket_path().to_path_buf();
        let sock_h = lease_h.socket_path().to_path_buf();
        let listener_v = bind_private_unix_listener(&lease_v).expect("listener v");
        let listener_h = bind_private_unix_listener(&lease_h).expect("listener h");

        let svc_v = Arc::new(SeatService::new(lease_v, loopback_opts()));
        let svc_h = Arc::new(SeatService::new(lease_h, loopback_opts()));

        let srv_v = tokio::spawn(serve_seat_unix(svc_v, listener_v));
        let srv_h = tokio::spawn(serve_seat_unix(svc_h, listener_h));

        tokio::task::spawn_blocking(move || {
            let client_v = UnixSeatClient::new(&sock_v).with_timeout(Duration::from_secs(20));
            let client_h = UnixSeatClient::new(&sock_h).with_timeout(Duration::from_secs(20));

            for (sid, direction) in [
                ("screen-vdh", ScreenDialDirection::ViewerDialsHost),
                ("screen-hdv", ScreenDialDirection::HostDialsViewer),
            ] {
                let offer = client_v
                    .prepare_screen_viewer_v2(PrepareScreenViewerParams {
                        session_id: sid.into(),
                        peer_daemon_id: None,
                        peer_label: "linux-host".into(),
                        source_mode: "display".into(),
                        allow_input: true,
                        permissions: None,
                        pin_scheme: PinScheme::SpkiDerSha256V2,
                        viewer_node_id: None,
                        viewer_media_node_id: None,
                        direction,
                        control_candidates: Vec::new(),
                        media_candidates: Vec::new(),
                        max_fps: None,
                        requested_width: None,
                        requested_height: None,
                        video_chroma: None,
                    })
                    .expect("prepare agent-owned screen viewer");
                assert_eq!(offer.protocol_version, SEAT_PROTOCOL_VERSION);
                assert_eq!(offer.viewer_node_id.len(), 64);
                assert_ne!(
                    offer.viewer_media_node_id.as_deref(),
                    Some(offer.viewer_node_id.as_str())
                );
                assert_eq!(offer.source_mode, "display");
                assert_eq!(offer.permissions, ScreenPermission::Interactive);
                assert!(offer.allow_input);
                assert_eq!(
                    !offer.control_candidates.is_empty(),
                    direction == ScreenDialDirection::HostDialsViewer
                );

                let answer = client_h
                    .accept_screen_offer(offer)
                    .expect("accept screen offer");
                assert_eq!(answer.readiness, SeatReadiness::Ready);
                assert_eq!(answer.direction, direction);
                assert_eq!(answer.host_node_id.len(), 64);
                assert_eq!(answer.permissions, ScreenPermission::Interactive);
                assert_eq!(
                    !answer.control_candidates.is_empty(),
                    direction == ScreenDialDirection::ViewerDialsHost
                );

                let (_msg, grant) = client_v
                    .commit_screen_viewer_with_grant(sid, answer)
                    .expect("commit screen viewer");
                let grant = grant.expect("viewer grant");
                assert_eq!(grant.direction, direction);

                std::thread::sleep(Duration::from_millis(100));
                let active_v = client_v
                    .status()
                    .expect("viewer status")
                    .active_screen_session
                    .expect("active screen session on viewer");
                assert_eq!(active_v.role, "viewer");
                assert!(active_v.connected, "viewer must hold both pinned legs");
                assert!(active_v.peer_addr.is_some());

                let active_h = client_h
                    .status()
                    .expect("host status")
                    .active_screen_session
                    .expect("active screen session on host");
                assert_eq!(active_h.role, "host");
                assert!(active_h.connected, "host must hold both pinned legs");
                assert!(active_h.allow_input);
                assert!(active_h.peer_addr.is_some());

                client_v
                    .stop_screen_session(Some(sid.into()))
                    .expect("stop viewer");
                client_h
                    .stop_screen_session(Some(sid.into()))
                    .expect("stop host");
                assert!(
                    client_v
                        .status()
                        .expect("v")
                        .active_screen_session
                        .is_none()
                );
                assert!(
                    client_h
                        .status()
                        .expect("h")
                        .active_screen_session
                        .is_none()
                );
            }

            client_v.request_yield().expect("yield v");
            client_h.request_yield().expect("yield h");
        })
        .await
        .expect("blocking driver");

        let _ = tokio::time::timeout(Duration::from_secs(2), srv_v).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), srv_h).await;
        let _ = std::fs::remove_dir_all(&base);
    }

    // ---------------------------------------------------------------------------------------- //
    // `seat.sock` auth policy + power teardown at the `serve_seat_unix` boundary
    // ---------------------------------------------------------------------------------------- //

    /// A served `seat.sock` with its own lease dir, cleaned up on drop.
    struct ServedSeat {
        svc: Arc<SeatService>,
        sock: PathBuf,
        dir: PathBuf,
        server: Option<tokio::task::JoinHandle<Result<(), std::io::Error>>>,
    }

    impl ServedSeat {
        async fn stop(mut self) {
            let _ = self.svc.shutdown_sender().send(true);
            if let Some(server) = self.server.take() {
                let res = tokio::time::timeout(Duration::from_secs(5), server)
                    .await
                    .expect("serve_seat_unix exits after shutdown")
                    .expect("serve_seat_unix task");
                res.expect("serve_seat_unix result");
            }
        }
    }

    impl Drop for ServedSeat {
        fn drop(&mut self) {
            if let Some(server) = self.server.take() {
                server.abort();
            }
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn serve_seat(
        tag: &str,
        auth_policy: SeatAuthPolicy,
        configure: impl FnOnce(SeatService) -> SeatService,
    ) -> ServedSeat {
        let dir = std::env::temp_dir().join(format!("pi-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let lease = SeatLease::acquire_in(&dir, &format!("test-{tag}")).expect("seat lease");
        let sock = lease.socket_path().to_path_buf();
        let listener = bind_private_unix_listener(&lease).expect("seat listener");
        let opts = SeatOptions {
            auth_policy: Some(auth_policy),
            ..loopback_opts()
        };
        let svc = Arc::new(configure(SeatService::new(lease, opts)));
        let server = tokio::spawn(serve_seat_unix(Arc::clone(&svc), listener));
        ServedSeat {
            svc,
            sock,
            dir,
            server: Some(server),
        }
    }

    /// How a raw one-shot `seat.sock` exchange ended.
    #[derive(Debug)]
    enum RawEnd {
        /// The server closed the connection (EOF or reset) after sending these bytes.
        Closed(Vec<u8>),
        /// The read timed out: the server neither answered nor closed.
        TimedOut,
    }

    /// Send one newline-delimited [`SeatRequest::Status`] over a raw std Unix stream and read
    /// until the server closes (blocking; run on `spawn_blocking`).
    fn raw_status_exchange(sock: &std::path::Path) -> RawEnd {
        use std::io::{ErrorKind, Read, Write};
        let mut stream = std::os::unix::net::UnixStream::connect(sock).expect("connect seat.sock");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("read timeout");
        let mut req = serde_json::to_vec(&SeatRequest::Status).expect("encode Status");
        req.push(b'\n');
        // A rejected peer may see EPIPE here; the read below classifies the outcome.
        let _ = stream.write_all(&req);
        let mut buf = Vec::new();
        match stream.read_to_end(&mut buf) {
            Ok(_) => RawEnd::Closed(buf),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                RawEnd::TimedOut
            }
            Err(_) => RawEnd::Closed(buf),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn serve_seat_unix_dev_same_uid_policy_answers_status() {
        let seat = serve_seat("auth-dev", SeatAuthPolicy::DevSameUid, |svc| svc);
        assert_eq!(seat.svc.auth_policy(), &SeatAuthPolicy::DevSameUid);

        let sock = seat.sock.clone();
        let end = tokio::task::spawn_blocking(move || raw_status_exchange(&sock))
            .await
            .expect("raw client");
        let RawEnd::Closed(bytes) = end else {
            panic!("same-UID dev peer must be answered, got {end:?}");
        };
        let line = std::str::from_utf8(&bytes).expect("utf8 response");
        let resp: SeatResponse = serde_json::from_str(line.trim()).expect("decode response");
        let SeatResponse::Status { descriptor } = resp else {
            panic!("expected SeatResponse::Status, got {resp:?}");
        };
        assert_eq!(descriptor.protocol_version, SEAT_PROTOCOL_VERSION);

        seat.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn serve_seat_unix_release_policy_rejects_unsigned_test_peer() {
        // macOS: the ad-hoc `cargo test` binary has no Apple-anchored `ZZZZZ99999` signature.
        // Linux trusts the server executable itself. Run this exchange from a separate
        // copy so the test actually supplies an untrusted executable to the policy.
        #[cfg(target_os = "linux")]
        if let Some(sock) = std::env::var_os("PI_TEST_UNTRUSTED_SEAT_SOCKET") {
            assert_rejected(raw_status_exchange(std::path::Path::new(&sock)));
            return;
        }

        fn assert_rejected(end: RawEnd) {
            match end {
                RawEnd::Closed(bytes) => assert!(bytes.is_empty(), "rejected peer received data"),
                RawEnd::TimedOut => panic!("rejected peer must be disconnected, not left open"),
            }
        }

        let release = SeatAuthPolicy::Release {
            team_id: "ZZZZZ99999".into(),
        };
        let seat = serve_seat("auth-rel", release.clone(), |svc| svc);
        assert_eq!(seat.svc.auth_policy(), &release);

        #[cfg(target_os = "linux")]
        let peer = {
            let client = seat.dir.join("untrusted-client");
            std::fs::copy(std::env::current_exe().expect("test path"), &client).expect("copy peer");
            client
        };
        for _ in 0..2 {
            let sock = seat.sock.clone();
            #[cfg(target_os = "linux")]
            let peer = peer.clone();
            tokio::task::spawn_blocking(move || {
                #[cfg(target_os = "linux")]
                {
                    let output = std::process::Command::new(peer)
                        .args([
                            "--exact",
                            "tests::serve_seat_unix_release_policy_rejects_unsigned_test_peer",
                        ])
                        .env("PI_TEST_UNTRUSTED_SEAT_SOCKET", sock)
                        .output()
                        .expect("run untrusted peer");
                    assert!(
                        output.status.success(),
                        "{}",
                        String::from_utf8_lossy(&output.stdout)
                    );
                    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
                }
                #[cfg(not(target_os = "linux"))]
                assert_rejected(raw_status_exchange(&sock));
            })
            .await
            .expect("raw client");
        }

        let svc = Arc::clone(&seat.svc);
        seat.stop().await;

        // Verify the two identical rejections were rate-limited to one immediate alert plus
        // one shutdown summary of the 1 suppressed duplicate.
        let logs = svc.peer_rejection_sink.snapshot();
        assert_eq!(
            logs.len(),
            2,
            "expected first rejection + shutdown summary for 1 suppressed repeat, got {logs:?}"
        );
        assert!(logs[0].contains("rejected unauthorized Unix peer:"));
        assert!(logs[1].contains("1 identical rejections suppressed"));
    }

    #[test]
    fn peer_rejection_limiter_emits_first_suppresses_burst_and_rolls_up() {
        let t0 = Instant::now();
        let mut limiter = PeerRejectionLimiter::new(Duration::from_secs(60));
        let reason = r#"OS permission denied: seat.sock peer "dev.fairlycertain.somewhere.swd" failed code-signature validation"#;

        let first = limiter.record(reason, t0).expect("first rejection logs");
        assert!(matches!(first, PeerRejectionLog::First { .. }));
        assert!(
            first
                .format_line()
                .contains("check-macos-codesign-contract.py"),
            "codesign failure must include actionable remediation hint"
        );

        // 100 identical rejections inside the 60s window are all suppressed.
        for sec in 1..=59 {
            assert_eq!(limiter.record(reason, t0 + Duration::from_secs(sec)), None);
        }

        // Next rejection after cooldown emits one rolled-up summary of the 59 suppressed events.
        let summary = limiter
            .record(reason, t0 + Duration::from_secs(60))
            .expect("summary emitted after cooldown");
        assert_eq!(
            summary,
            PeerRejectionLog::Summary {
                reason: reason.to_owned(),
                suppressed: 59,
                window_secs: 60,
            }
        );
        assert!(
            summary
                .format_line()
                .contains("59 identical rejections suppressed in last 60s")
        );
    }

    #[test]
    fn peer_rejection_limiter_bounds_distinct_keys_and_flushes_pending() {
        let t0 = Instant::now();
        let mut limiter = PeerRejectionLimiter::with_capacity(Duration::from_secs(60), 3);

        for i in 0..5 {
            let key = format!("err-{i}");
            assert!(
                limiter
                    .record(&key, t0 + Duration::from_secs(i as u64))
                    .is_some()
            );
        }
        assert_eq!(limiter.buckets.len(), 3);

        // Burst on an active key, then flush_due after cooldown.
        assert_eq!(limiter.record("err-4", t0 + Duration::from_secs(5)), None);
        assert_eq!(limiter.record("err-4", t0 + Duration::from_secs(6)), None);
        assert!(limiter.flush_due(t0 + Duration::from_secs(30)).is_empty());

        let flushed = limiter.flush_due(t0 + Duration::from_secs(70));
        assert_eq!(
            flushed,
            vec![PeerRejectionLog::Summary {
                reason: "err-4".to_owned(),
                suppressed: 2,
                window_secs: 66,
            }]
        );
        // Idle keys with zero suppressed repeats were pruned by flush_due.
        assert_eq!(limiter.buckets.len(), 1);
    }

    #[test]
    fn seat_service_resolves_auth_policy_once_at_startup() {
        let dir = std::env::temp_dir().join(format!("pi-auth-resolve-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let custom = SeatAuthPolicy::Release {
            team_id: "CUSTOM1234".into(),
        };
        let lease = SeatLease::acquire_in(&dir.join("a"), "test-auth-a").expect("lease a");
        let svc = SeatService::new(
            lease,
            SeatOptions {
                auth_policy: Some(custom.clone()),
                enforce_peer_allowlist: false,
                ..loopback_opts()
            },
        );
        assert_eq!(
            svc.auth_policy(),
            &custom,
            "explicit policy is kept verbatim"
        );
        drop(svc);

        // No explicit policy and no allowlist enforcement always resolves to development mode.
        let lease = SeatLease::acquire_in(&dir.join("b"), "test-auth-b").expect("lease b");
        let svc = SeatService::new(
            lease,
            SeatOptions {
                auth_policy: None,
                enforce_peer_allowlist: false,
                ..loopback_opts()
            },
        );
        assert_eq!(svc.auth_policy(), &SeatAuthPolicy::DevSameUid);
        assert_eq!(SeatOptions::default().auth_policy, None);
        drop(svc);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn serve_seat_unix_sleep_runs_teardown_and_display_restore_before_ack() {
        use plugged_in_platform::{MockPowerBackend, MockPowerOp};

        let mock = MockPowerBackend::new();
        let power = PowerCoordinator::with_backend(mock.clone());
        // Each hook run records how many OS sleep acks had fired at that moment.
        let restore_runs: Arc<Mutex<Vec<usize>>> = Arc::new(Mutex::new(Vec::new()));
        let hook: DisplayRestoreHook = {
            let runs = Arc::clone(&restore_runs);
            let mock = Arc::clone(&mock);
            Arc::new(move || runs.lock().expect("runs").push(mock.sleep_acks()))
        };
        let seat = serve_seat("power-sleep", SeatAuthPolicy::DevSameUid, |svc| {
            svc.with_power_coordinator(Arc::clone(&power))
                .with_display_restore_hook(hook)
        });
        assert!(seat.svc.power_coordinator().is_some());

        assert!(
            wait_until(Duration::from_secs(5), || power.subscriber_count() == 1
                && mock.is_monitor_started())
            .await,
            "serve_seat_unix must register a power listener"
        );

        let acked = mock.trigger_will_sleep();
        assert!(
            wait_until(Duration::from_secs(5), || acked.load(Ordering::Acquire)).await,
            "seat teardown must release its SleepAck"
        );
        assert_eq!(mock.sleep_acks(), 1);
        assert_eq!(
            *restore_runs.lock().expect("runs"),
            vec![0],
            "display restore must run exactly once, before the OS sleep ack"
        );
        assert_eq!(
            mock.ops()
                .iter()
                .filter(|op| **op == MockPowerOp::SleepAcknowledged)
                .count(),
            1
        );

        // The server survives sleep teardown and keeps answering.
        let sock = seat.sock.clone();
        let end = tokio::task::spawn_blocking(move || raw_status_exchange(&sock))
            .await
            .expect("raw client");
        let RawEnd::Closed(bytes) = end else {
            panic!("server must still answer after sleep teardown, got {end:?}");
        };
        let resp: SeatResponse =
            serde_json::from_slice(bytes.trim_ascii()).expect("decode response");
        assert!(matches!(resp, SeatResponse::Status { .. }), "{resp:?}");

        seat.stop().await;
        // Clean shutdown drops the listener and runs restore once more (idempotent hook).
        assert_eq!(power.subscriber_count(), 0);
        assert_eq!(mock.sleep_acks(), 1);
        assert_eq!(*restore_runs.lock().expect("runs"), vec![0, 1]);
    }

    // ---------------------------------------------------------------------------------------
    // W3-03: multi-NIC dual-stack candidate gathering, seat policy gate, rebind wiring.
    // ---------------------------------------------------------------------------------------

    fn coordinated_seat(
        tag: &str,
        loopback_only: bool,
        power: Option<Arc<PowerCoordinator>>,
        network: Arc<NetworkCoordinator>,
    ) -> TestSeat {
        let dir = std::env::temp_dir().join(format!("pi-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let lease = SeatLease::acquire_in(&dir, &format!("test-{tag}")).expect("seat lease");
        let opts = SeatOptions {
            loopback_only,
            ..loopback_opts()
        };
        let mut svc = SeatService::new(lease, opts);
        if let Some(power) = power {
            svc = svc.with_power_coordinator(power);
        }
        TestSeat {
            svc: Arc::new(svc.with_network_coordinator(network)),
            dir,
        }
    }

    fn mock_iface(name: &str, index: u32, ip: &str, virtual_nic: bool) -> InterfaceAddr {
        InterfaceAddr {
            if_name: name.into(),
            if_index: index,
            ip: ip.parse().expect("iface ip"),
            is_up: true,
            is_running: true,
            is_loopback: false,
            is_point_to_point: virtual_nic && name.starts_with("utun"),
            is_tunnel_or_virtual: virtual_nic,
        }
    }

    /// Two physical NICs (RFC 1918 IPv4, ULA + GUA IPv6, `fe80::/10`), cloud metadata
    /// addresses on a physical NIC, and virtual `utun` / `awdl` interfaces.
    fn multi_nic_network() -> Arc<NetworkCoordinator> {
        let mock = MockNetworkBackend::new();
        mock.set_interfaces(vec![
            mock_iface("en0", 4, "192.168.1.20", false),
            mock_iface("en0", 4, "fd12:3456:789a::20", false),
            mock_iface("en0", 4, "2a01:4f8:c0de::20", false),
            mock_iface("en0", 4, "fe80::1c2b:3cff:fe4d:5e6f", false),
            mock_iface("en0", 4, "169.254.169.254", false),
            mock_iface("en0", 4, "fd00:ec2::254", false),
            mock_iface("en7", 9, "10.20.30.40", false),
            mock_iface("en7", 9, "172.16.3.4", false),
            mock_iface("utun3", 12, "10.8.0.2", true),
            mock_iface("utun3", 12, "fe80::99", true),
            mock_iface("awdl0", 13, "fe80::aa", true),
            mock_iface("awdl0", 13, "192.168.200.1", true),
        ]);
        NetworkCoordinator::with_backend(mock)
    }

    const MULTI_NIC_V4: [&str; 3] = ["192.168.1.20", "10.20.30.40", "172.16.3.4"];
    const MULTI_NIC_V6: [&str; 3] = [
        "fd12:3456:789a::20",
        "2a01:4f8:c0de::20",
        "fe80::1c2b:3cff:fe4d:5e6f",
    ];
    const NEVER_ADVERTISED: [&str; 6] = [
        "169.254.169.254",
        "fd00:ec2::254",
        "10.8.0.2",
        "fe80::99",
        "fe80::aa",
        "192.168.200.1",
    ];

    fn ips(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|s| s.parse().expect("ip")).collect()
    }

    /// Checks wire hygiene on every candidate and returns the `DirectLan` IPs in order. Any
    /// `Tailscale` candidate comes from this machine's real LocalAPI and must be in range.
    fn checked_direct_lan(cands: &[CandidateAddr], port: u16) -> Vec<IpAddr> {
        let never = ips(&NEVER_ADVERTISED);
        for c in cands {
            assert_eq!(c.addr.port(), port, "{c:?} must carry the bound port");
            assert!(
                !never.contains(&c.addr.ip()),
                "{c:?} must never be advertised"
            );
            if let SocketAddr::V6(v6) = c.addr {
                assert_eq!(v6.scope_id(), 0, "{c:?} must travel with scope_id = 0");
            }
            if c.kind == CandidateKind::Tailscale {
                assert!(
                    match c.addr.ip() {
                        IpAddr::V4(v4) => is_tailscale_cgnat(v4),
                        IpAddr::V6(v6) => is_tailscale_ipv6(v6),
                    },
                    "{c:?} is not a Tailscale address"
                );
            }
        }
        cands
            .iter()
            .filter(|c| c.kind == CandidateKind::DirectLan)
            .map(|c| c.addr.ip())
            .collect()
    }

    #[test]
    fn w3_03_seat_policy_gate_filters_normalizes_and_caps_gathered_candidates() {
        let scoped_ll = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1".parse().expect("ll"),
            5000,
            0,
            7,
        ));
        let sa = |s: &str| s.parse::<SocketAddr>().expect("addr");
        let ts = |s: &str| CandidateAddr {
            addr: sa(s),
            kind: CandidateKind::Tailscale,
        };
        let gathered = vec![
            lan(scoped_ll),
            lan(sa("192.168.1.20:0")),
            lan(sa("169.254.169.254:5000")),
            lan(sa("[fd00:ec2::254]:5000")),
            lan(sa("127.0.0.1:5000")),
            lan(sa("100.101.102.103:5000")),
            ts("100.101.102.103:5000"),
            lan(sa("192.168.1.20:5000")),
            lan(sa("192.168.1.20:5000")),
        ];
        assert_eq!(
            advertisable_candidates(gathered, false),
            vec![
                lan(sa("[fe80::1]:5000")),
                ts("100.101.102.103:5000"),
                lan(sa("192.168.1.20:5000")),
            ],
            "port 0, metadata, loopback and mis-kinded CGNAT dropped; zone stripped; deduped"
        );
        assert_eq!(
            advertisable_candidates(vec![lan(sa("127.0.0.1:5000"))], true),
            vec![lan(sa("127.0.0.1:5000"))]
        );
        let many: Vec<CandidateAddr> = (1..=20)
            .map(|i| lan(sa(&format!("10.0.0.{i}:5000"))))
            .collect();
        assert_eq!(advertisable_candidates(many, false).len(), MAX_CANDIDATES);

        assert_eq!(
            bound_socket_family(sa("0.0.0.0:1")),
            SocketAddressFamily::Ipv4Only
        );
        assert_eq!(
            bound_socket_family(sa("127.0.0.1:1")),
            SocketAddressFamily::Ipv4Only
        );
        assert_eq!(
            bound_socket_family(sa("[::]:1")),
            SocketAddressFamily::DualStack
        );
        assert_eq!(
            bound_socket_family(sa("[fd12::1]:1")),
            SocketAddressFamily::Ipv6Only
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn w3_03_multi_nic_dual_stack_candidates_and_no_dead_ipv6_on_ipv4_only() {
        let seat = coordinated_seat("w303cand", false, None, multi_nic_network());
        let svc = &seat.svc;
        assert!(svc.network_coordinator().is_some());
        assert_eq!(svc.bind_ip(), preferred_wildcard_bind_ip());
        let expected_v4 = ips(&MULTI_NIC_V4);

        // IPv4-only endpoint: every allowed IPv4 NIC address, never a (dead) IPv6 candidate.
        let v4_peer = QuicPeer::bind_client_only(
            SocketAddr::from(([0, 0, 0, 0], 0)),
            TrafficClass::InteractiveVoice,
            BufferProfile::Input,
        )
        .expect("bind ipv4-only peer");
        assert_eq!(v4_peer.socket_family(), SocketAddressFamily::Ipv4Only);
        let port = v4_peer.local_addr().expect("v4 addr").port();
        let vi_peer = QuicPeer::bind_client_only(
            SocketAddr::from(([0, 0, 0, 0], 0)),
            TrafficClass::InteractiveVideo,
            BufferProfile::Media,
        )
        .expect("bind VI");
        let vi_port = vi_peer.local_addr().unwrap().port();
        assert_ne!(port, vi_port);
        let (cands, vi) = svc.paired_candidates(&v4_peer, &vi_peer).await;
        assert_eq!(checked_direct_lan(&vi, vi_port), expected_v4);
        let mut projected = cands.clone();
        for candidate in &mut projected {
            candidate.addr.set_port(vi_port);
        }
        assert_eq!(vi, projected);
        vi_peer.close();
        assert!(
            cands.iter().all(|c| c.addr.is_ipv4()),
            "no IPv6 candidate may be advertised for an IPv4-only socket: {cands:?}"
        );
        assert_eq!(checked_direct_lan(&cands, port), expected_v4);
        v4_peer.close();

        // Same invariant on the KVM receiver path (family derived from the bound address).
        let cands = svc
            .candidates_for_bound_addr(Some(SocketAddr::from(([0, 0, 0, 0], 4242))))
            .await;
        assert!(cands.iter().all(|c| c.addr.is_ipv4()), "{cands:?}");
        assert_eq!(checked_direct_lan(&cands, 4242), expected_v4);

        assert!(svc.candidates_for_bound_addr(None).await.is_empty());
        assert!(
            svc.candidates_for_bound_addr(Some(SocketAddr::from(([0, 0, 0, 0], 0))))
                .await
                .is_empty()
        );

        if !preferred_wildcard_bind_ip().is_ipv6() {
            eprintln!("host lacks dual-stack sockets; skipping the dual-stack half");
            return;
        }
        // Dual-stack endpoint: IPv4, then ULA/GUA, then normalised `fe80::/10`.
        let mut expected_dual = expected_v4;
        expected_dual.extend(ips(&MULTI_NIC_V6));
        let ds_peer = QuicPeer::bind_client_only(
            SocketAddr::new(svc.bind_ip(), 0),
            TrafficClass::InteractiveVoice,
            BufferProfile::Input,
        )
        .expect("bind dual-stack peer");
        assert_eq!(ds_peer.socket_family(), SocketAddressFamily::DualStack);
        let port = ds_peer.local_addr().expect("ds addr").port();
        let cands = svc.candidates_for_peer(&ds_peer).await;
        assert_eq!(checked_direct_lan(&cands, port), expected_dual);
        ds_peer.close();

        let cands = svc
            .candidates_for_bound_addr(Some("[::]:4243".parse().expect("addr")))
            .await;
        assert_eq!(checked_direct_lan(&cands, 4243), expected_dual);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn w3_03_loopback_seat_with_network_coordinator_stays_loopback() {
        let seat = coordinated_seat("w303lo", true, None, multi_nic_network());
        assert_eq!(seat.svc.bind_ip(), LOOPBACK);
        let peer = QuicPeer::bind_client_only(
            SocketAddr::new(seat.svc.bind_ip(), 0),
            TrafficClass::InteractiveVoice,
            BufferProfile::Input,
        )
        .expect("bind loopback peer");
        let addr = peer.local_addr().expect("addr");
        assert_eq!(seat.svc.candidates_for_peer(&peer).await, vec![lan(addr)]);
        assert_eq!(
            seat.svc
                .candidates_for_bound_addr(Some(SocketAddr::new(LOOPBACK, 4244)))
                .await,
            vec![lan(SocketAddr::new(LOOPBACK, 4244))]
        );
        peer.close();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn w3_03_pinned_screen_session_survives_wake_and_network_change_burst() {
        use plugged_in_platform::MockPowerBackend;

        let _serial = media_lock().lock().await;
        let power_mock = MockPowerBackend::new();
        let power = PowerCoordinator::with_backend(power_mock.clone());
        let host_net_mock = MockNetworkBackend::new();
        let host_net = NetworkCoordinator::with_backend(host_net_mock.clone());
        let viewer_net_mock = MockNetworkBackend::new();
        let viewer_net = NetworkCoordinator::with_backend(viewer_net_mock.clone());

        let host = coordinated_seat(
            "w303h",
            true,
            Some(Arc::clone(&power)),
            Arc::clone(&host_net),
        );
        let viewer = coordinated_seat("w303v", true, None, Arc::clone(&viewer_net));
        let sid = "w303-burst";
        let n = negotiate(
            &viewer,
            &host,
            sid,
            ScreenDialDirection::ViewerDialsHost,
            false,
        )
        .await;

        let sink = Arc::new(PixelSink::default());
        let cfg = PinnedViewerConfig::from_grant_with_network(
            &n.grant,
            n.transport,
            viewer.svc.network_coordinator().cloned(),
        )
        .expect("viewer config");
        assert!(cfg.network.is_some());
        let handle = spawn_pinned_viewer(cfg, Arc::clone(&sink) as Arc<dyn ScreenShareHost>);
        assert!(
            wait_until(Duration::from_secs(12), || sink.frames() >= 3).await,
            "frames before burst: {}",
            sink.frames()
        );

        // The host streamer's rebind coordinator listens on the seat's own coordinators.
        assert!(
            wait_until(Duration::from_secs(5), || host_net.subscriber_count() >= 1
                && host_net_mock.monitor_started()
                && power.subscriber_count() >= 1)
            .await,
            "SeatService must wire network + power into PinnedHostConfig"
        );
        let stats = host_stats(&host).await;
        let rebinds_before = stats.rebinds();

        // Burst: interface + route churn on both sides, plus a wake, all inside one window.
        for _ in 0..5 {
            assert!(host_net_mock.emit_change(NetworkChangeKind::InterfaceOrAddressChanged) >= 1);
            host_net_mock.emit_change(NetworkChangeKind::RouteChanged);
            viewer_net_mock.emit_change(NetworkChangeKind::InterfaceOrAddressChanged);
        }
        assert!(power_mock.trigger_did_wake() >= 1);

        assert!(
            wait_until(Duration::from_secs(5), || stats.rebinds() > rebinds_before).await,
            "wake / network burst must rebind the host control + media endpoints"
        );
        tokio::time::sleep(Duration::from_millis(400)).await;
        let rebinds = stats.rebinds() - rebinds_before;
        assert!(
            rebinds <= 2,
            "burst must coalesce into a debounced rebind, got {rebinds}"
        );
        assert_eq!(
            stats.rebind_failures(),
            0,
            "port-preserving rebind must not fail"
        );

        let frames_after_burst = sink.frames();
        assert!(
            wait_until(Duration::from_secs(10), || sink.frames()
                >= frames_after_burst + 3)
            .await,
            "media must keep flowing after the rebind ({} -> {})",
            frames_after_burst,
            sink.frames()
        );
        let host_live = status(&host)
            .await
            .active_screen_session
            .expect("host session survives the burst");
        assert!(host_live.connected);
        assert!(!sink.disconnected.load(Ordering::SeqCst));

        stop_screen(&host, sid).await;
        stop_screen(&viewer, sid).await;
        assert!(status(&host).await.active_screen_session.is_none());
        handle.shutdown();
        assert!(
            wait_until(Duration::from_secs(3), || host_net.subscriber_count() == 0).await,
            "host teardown must unregister its network listener"
        );
    }

    // ---------------------------------------------------------------------------------------
    // A01 (F-05 / C1): atomic custody generation fence. Barriers and channels only: every
    // wait below is on an event that must happen, bounded so a regression fails instead of
    // hanging. Nothing is paced with a sleep.
    // ---------------------------------------------------------------------------------------

    /// Bound on waiting for an event that must happen.
    const BARRIER_WAIT: Duration = Duration::from_secs(30);

    struct ArmedBarrier {
        reached_rx: mpsc::UnboundedReceiver<()>,
        release_tx: watch::Sender<bool>,
    }

    impl ArmedBarrier {
        /// Wait until in-flight custody work arrives at the checkpoint.
        async fn reached(&mut self) {
            tokio::time::timeout(BARRIER_WAIT, self.reached_rx.recv())
                .await
                .expect("custody work must reach the barrier")
                .expect("barrier dropped before it was reached");
        }

        /// Let held custody work resume.
        fn release(&self) {
            let _ = self.release_tx.send(true);
        }
    }

    /// Arm a one-shot barrier on `seat` at `at`. With `hold`, the first arrival pauses there
    /// until released; without it, the arrival is only reported.
    fn arm_barrier(seat: &TestSeat, at: CustodyCheckpoint, hold: bool) -> ArmedBarrier {
        let (reached_tx, reached_rx) = mpsc::unbounded_channel();
        let (release_tx, release_rx) = watch::channel(false);
        *seat.svc.custody_barrier.lock().expect("barrier slot") = Some(Arc::new(CustodyBarrier {
            at,
            hold,
            armed: AtomicBool::new(true),
            reached_tx,
            release_rx,
        }));
        ArmedBarrier {
            reached_rx,
            release_tx,
        }
    }

    /// The ways a stop reaches in-flight custody work.
    #[derive(Debug, Clone, Copy)]
    enum FenceBy {
        /// `StopScreenSession` for one session id.
        TargetedStop,
        /// Seat-wide lockdown: `StopScreenSession` without a session id.
        Lockdown,
        /// System sleep, yield, or shutdown: [`SeatService::shutdown_active`].
        Sleep,
    }

    const FENCES: [FenceBy; 3] = [FenceBy::TargetedStop, FenceBy::Lockdown, FenceBy::Sleep];

    /// Stop `session_id` (or every screen session) and return the response message.
    async fn stop_message(seat: &TestSeat, session_id: Option<&str>) -> String {
        let resp = seat
            .svc
            .handle_request(SeatRequest::StopScreenSession {
                session_id: session_id.map(str::to_owned),
            })
            .await;
        let SeatResponse::Ok { message } = resp else {
            panic!("stop {session_id:?} failed: {resp:?}");
        };
        message
    }

    /// Raise the fence over in-flight work for `sid` the way `by` does.
    async fn fence(seat: &TestSeat, by: FenceBy, sid: &str) {
        let target = match by {
            FenceBy::TargetedStop => Some(sid),
            FenceBy::Lockdown => None,
            FenceBy::Sleep => {
                seat.svc.shutdown_active().await;
                return;
            }
        };
        assert_eq!(
            stop_message(seat, target).await,
            "Cancelled in-flight screen session",
            "{by:?}"
        );
    }

    /// `(in-flight custody reservations, active screen session id)`.
    async fn custody_view(seat: &TestSeat) -> (usize, Option<String>) {
        let mut st = seat.svc.state.lock().await;
        let in_flight = st.custody.live_reservations();
        (
            in_flight,
            st.active_screen.as_ref().map(|a| a.session_id.clone()),
        )
    }

    /// Session id of the active KVM session.
    async fn kvm_session(seat: &TestSeat) -> Option<String> {
        let st = seat.svc.state.lock().await;
        st.active.as_ref().map(|a| a.session_id.clone())
    }

    /// Pin the wall clock that `seat` judges received offers against.
    fn set_wall(seat: &TestSeat, unix_s: u64) {
        seat.svc.test_wall_unix_s.store(unix_s, Ordering::Release);
    }

    fn accept_offer_request(offer: ScreenShareOffer) -> SeatRequest {
        SeatRequest::AcceptScreenOffer {
            offer,
            peer_daemon_id: None,
        }
    }

    fn kvm_accept_request(offer: SeatOffer) -> SeatRequest {
        SeatRequest::AcceptOffer {
            offer,
            peer_daemon_id: None,
            modifier_policy: "physical".into(),
        }
    }

    /// `(session id, custody generation, running)` of the active screen session.
    async fn active_view(seat: &TestSeat) -> Option<(String, u64, bool)> {
        let st = seat.svc.state.lock().await;
        st.active_screen.as_ref().map(|a| {
            (
                a.session_id.clone(),
                a.custody_gen,
                a.running.load(Ordering::Acquire),
            )
        })
    }

    fn spawn_request(seat: &TestSeat, req: SeatRequest) -> tokio::task::JoinHandle<SeatResponse> {
        let svc = Arc::clone(&seat.svc);
        tokio::spawn(async move { svc.handle_request(req).await })
    }

    async fn joined(task: tokio::task::JoinHandle<SeatResponse>) -> SeatResponse {
        tokio::time::timeout(BARRIER_WAIT, task)
            .await
            .expect("request must finish")
            .expect("request task")
    }

    /// A valid `ViewerDialsHost` offer for `sid` from a viewer that never dials.
    fn host_offer(sid: &str) -> ScreenShareOffer {
        let mut offer = v2_offer(ScreenDialDirection::ViewerDialsHost);
        offer.session_id = sid.into();
        offer
    }

    fn accept_request(sid: &str) -> SeatRequest {
        SeatRequest::AcceptScreenOffer {
            offer: host_offer(sid),
            peer_daemon_id: None,
        }
    }

    fn commit_request(sid: &str, answer: ScreenShareAnswer) -> SeatRequest {
        SeatRequest::CommitScreenViewer {
            session_id: sid.into(),
            answer,
        }
    }

    fn agent_owned_prepare_request(sid: &str) -> SeatRequest {
        SeatRequest::PrepareScreenViewer {
            session_id: sid.into(),
            peer_daemon_id: None,
            peer_label: "test-host".into(),
            source_mode: "synthetic".into(),
            allow_input: false,
            permissions: Some(ScreenPermission::ViewOnly),
            pin_scheme: PinScheme::SpkiDerSha256V2,
            viewer_node_id: None,
            viewer_media_node_id: None,
            direction: ScreenDialDirection::ViewerDialsHost,
            control_candidates: Vec::new(),
            media_candidates: Vec::new(),
            max_fps: None,
            requested_width: None,
            requested_height: None,
            video_chroma: None,
        }
    }

    #[test]
    fn a01_custody_fence_generations_are_monotonic_and_fenced_precisely() {
        let mut fence = CustodyFence::default();
        let a = fence.reserve(CustodyStage::AcceptingHost, "sess-a");
        let b = fence.reserve(CustodyStage::ConnectingViewer, "sess-b");
        assert!(a.generation < b.generation);
        assert!(fence.is_live(&a) && fence.is_live(&b));
        assert!(!*a.revoked.borrow() && !*b.revoked.borrow());

        // A targeted stop revokes only its own session.
        assert_eq!(fence.fence_session("sess-a"), 1);
        assert!(!fence.is_live(&a) && *a.revoked.borrow());
        assert!(fence.is_live(&b) && !*b.revoked.borrow());
        assert_eq!(fence.fence_session("sess-a"), 0, "nothing left to revoke");
        assert!(
            !fence.release(&a),
            "a fenced reservation never reports live"
        );

        // A newer reservation under the same session id is a new generation: the stale token
        // cannot pass for it, and releasing the stale token leaves it alone.
        let a2 = fence.reserve(CustodyStage::AcceptingHost, "sess-a");
        assert!(a2.generation > b.generation);
        assert!(fence.is_live(&a2) && !fence.is_live(&a));
        assert!(!fence.release(&a));
        assert!(fence.is_live(&a2));

        // A seat-wide stop fences every issued generation, and none after it.
        assert_eq!(fence.fence_all(), 2);
        assert!(!fence.is_live(&a2) && !fence.is_live(&b));
        assert!(*a2.revoked.borrow() && *b.revoked.borrow());
        let c = fence.reserve(CustodyStage::PreparingViewer, "sess-c");
        assert!(c.generation > a2.generation);
        assert!(fence.is_live(&c));

        // The newest reservation in a stage replaces older ones; other stages are untouched.
        let d = fence.reserve(CustodyStage::ConnectingViewer, "sess-d");
        assert_eq!(fence.supersede(CustodyStage::ConnectingViewer, None), 1);
        assert!(!fence.is_live(&d) && fence.is_live(&c));
        assert_eq!(
            fence.supersede(CustodyStage::PreparingViewer, Some("sess-x")),
            0
        );
        assert!(fence.release(&c), "a live reservation releases as live");
        assert!(!fence.release(&c), "releasing twice is harmless");
        assert!(fence.in_flight.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a01_stop_while_accept_is_paused_fences_the_install() {
        for (i, by) in FENCES.into_iter().enumerate() {
            let host = test_seat(&format!("a01-acc{i}"), None);
            let sid = "a01-accept";
            let mut barrier = arm_barrier(&host, CustodyCheckpoint::HostBeforeInstall, true);
            let accepting = spawn_request(&host, accept_request(sid));
            barrier.reached().await;
            // Paused with both host legs bound: reserved, nothing installed.
            assert_eq!(custody_view(&host).await, (1, None), "{by:?}");

            fence(&host, by, sid).await;
            // The fence lands at once, before the accept resumes.
            assert_eq!(custody_view(&host).await, (0, None), "{by:?}");

            barrier.release();
            let resp = joined(accepting).await;
            assert_eq!(error_code(&resp), "cancelled", "{by:?}: {resp:?}");
            assert_eq!(custody_view(&host).await, (0, None), "{by:?}");
            assert!(
                status(&host).await.active_screen_session.is_none(),
                "{by:?}"
            );
            assert!(
                host.svc.state.lock().await.last_flight.is_none(),
                "{by:?}: a fenced accept must not start a custody task"
            );

            // The aborted accept left the host slot free, and the fence does not outlive it.
            let next = "a01-accept-next";
            let answer = accept(&host, host_offer(next)).await;
            assert_eq!(answer.readiness, SeatReadiness::Ready, "{by:?}");
            assert_eq!(
                custody_view(&host).await,
                (0, Some(next.to_owned())),
                "{by:?}"
            );
            stop_screen(&host, next).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a01_stop_while_viewer_prepare_is_paused_fences_the_pending_offer() {
        for (i, by) in FENCES.into_iter().enumerate() {
            let viewer = test_seat(&format!("a01-prep{i}"), None);
            let sid = "a01-prepare";
            let mut barrier = arm_barrier(&viewer, CustodyCheckpoint::PrepareBeforeInstall, true);
            let preparing = spawn_request(&viewer, agent_owned_prepare_request(sid));
            barrier.reached().await;
            assert_eq!(custody_view(&viewer).await, (1, None), "{by:?}");

            fence(&viewer, by, sid).await;
            barrier.release();
            let resp = joined(preparing).await;
            assert_eq!(error_code(&resp), "cancelled", "{by:?}: {resp:?}");
            assert_eq!(custody_view(&viewer).await, (0, None), "{by:?}");
            assert!(
                viewer
                    .svc
                    .state
                    .lock()
                    .await
                    .pending_screen_viewer
                    .is_none(),
                "{by:?}: a fenced prepare must not install a pending offer"
            );

            // A targeted stop is final for its id. A seat-wide stop names no id, and nothing
            // was established under this one, so a later prepare is a new generation and
            // installs normally.
            let resp = viewer
                .svc
                .handle_request(agent_owned_prepare_request(sid))
                .await;
            if matches!(by, FenceBy::TargetedStop) {
                assert_eq!(error_code(&resp), "session_retired", "{by:?}: {resp:?}");
                let resp = viewer
                    .svc
                    .handle_request(agent_owned_prepare_request("a01-prepare-next"))
                    .await;
                assert!(
                    matches!(resp, SeatResponse::ScreenOffer { .. }),
                    "{by:?}: {resp:?}"
                );
            } else {
                assert!(
                    matches!(resp, SeatResponse::ScreenOffer { .. }),
                    "{by:?}: {resp:?}"
                );
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a01_stop_while_viewer_connect_is_in_flight_fences_the_install() {
        let vdh = ScreenDialDirection::ViewerDialsHost;

        // Both viewer custody kinds, paused at their last step before the install.
        for (i, by) in FENCES.into_iter().enumerate() {
            for agent_owned in [false, true] {
                let viewer = test_seat(&format!("a01-vw{i}{}", u8::from(agent_owned)), None);
                let sid = "a01-viewer";
                // Keep a delegated viewer's own endpoints alive for the whole case.
                let _delegated = if agent_owned {
                    let resp = viewer
                        .svc
                        .handle_request(agent_owned_prepare_request(sid))
                        .await;
                    assert!(matches!(resp, SeatResponse::ScreenOffer { .. }), "{resp:?}");
                    None
                } else {
                    Some(prepare_delegated(&viewer, sid, vdh, false).await)
                };
                let at = if agent_owned {
                    CustodyCheckpoint::ViewerBeforeConnect
                } else {
                    CustodyCheckpoint::ViewerBeforeInstall
                };
                let mut barrier = arm_barrier(&viewer, at, true);
                let committing = spawn_request(&viewer, commit_request(sid, v2_answer(sid, vdh)));
                barrier.reached().await;
                assert_eq!(
                    custody_view(&viewer).await,
                    (1, None),
                    "{by:?} agent_owned={agent_owned}"
                );

                fence(&viewer, by, sid).await;
                assert_eq!(
                    custody_view(&viewer).await,
                    (0, None),
                    "{by:?} agent_owned={agent_owned}"
                );

                barrier.release();
                let resp = joined(committing).await;
                assert_eq!(
                    error_code(&resp),
                    "cancelled",
                    "{by:?} agent_owned={agent_owned}: {resp:?}"
                );
                assert_eq!(
                    custody_view(&viewer).await,
                    (0, None),
                    "{by:?} agent_owned={agent_owned}"
                );
                assert!(
                    status(&viewer).await.active_screen_session.is_none(),
                    "{by:?} agent_owned={agent_owned}"
                );
            }
        }

        // The dial itself in flight against a peer that never answers: the stop aborts the
        // connect at once instead of leaving it to run to its dial deadline.
        let viewer = test_seat("a01-dial", None);
        let sid = "a01-dial";
        let resp = viewer
            .svc
            .handle_request(agent_owned_prepare_request(sid))
            .await;
        assert!(matches!(resp, SeatResponse::ScreenOffer { .. }), "{resp:?}");
        let silent_control = std::net::UdpSocket::bind((LOOPBACK, 0)).expect("silent VO peer");
        let silent_media = std::net::UdpSocket::bind((LOOPBACK, 0)).expect("silent VI peer");
        silent_control
            .set_read_timeout(Some(BARRIER_WAIT))
            .expect("silent VO read timeout");
        let mut answer = v2_answer(sid, vdh);
        answer.control_candidates = vec![lan(silent_control.local_addr().expect("VO addr"))];
        answer.media_candidates = vec![lan(silent_media.local_addr().expect("VI addr"))];
        let committing = spawn_request(&viewer, commit_request(sid, answer));

        // Proof that the dial started: the viewer's VO endpoint sent a datagram to the silent
        // peer. Only then is the stop sent.
        let probe = silent_control.try_clone().expect("clone silent VO peer");
        let (dialed_len, viewer_vo_addr) = tokio::task::spawn_blocking(move || {
            let mut buf = [0u8; 2048];
            probe.recv_from(&mut buf)
        })
        .await
        .expect("silent VO peer task")
        .expect("the viewer must dial the silent VO peer before the stop");
        assert!(dialed_len > 0, "an empty datagram is not a QUIC dial");
        assert_eq!(custody_view(&viewer).await, (1, None));

        fence(&viewer, FenceBy::TargetedStop, sid).await;
        let resp = tokio::time::timeout(COMMIT_DIAL_DEADLINE / 2, committing)
            .await
            .expect("a fenced connect must abort before its dial deadline")
            .expect("commit task");
        assert_eq!(error_code(&resp), "cancelled", "{resp:?}");
        assert_eq!(custody_view(&viewer).await, (0, None));
        assert!(status(&viewer).await.active_screen_session.is_none());
        // Endpoint release: the viewer's VO socket is closed, so its address binds again.
        assert!(
            wait_until(BARRIER_WAIT, || {
                std::net::UdpSocket::bind(viewer_vo_addr).is_ok()
            })
            .await,
            "the cancelled viewer must release its VO endpoint ({viewer_vo_addr})"
        );

        // Agent-owned viewer paused AFTER both legs are established with a real host, at its
        // last step before the install. The fence closes both legs and installs nothing.
        let _serial = media_lock().lock().await;
        for (i, by) in FENCES.into_iter().enumerate() {
            let host = test_seat(&format!("a01-est-h{i}"), None);
            let viewer = test_seat(&format!("a01-est-v{i}"), None);
            let sid = "a01-established";
            let resp = viewer
                .svc
                .handle_request(agent_owned_prepare_request(sid))
                .await;
            let SeatResponse::ScreenOffer { offer } = resp else {
                panic!("{by:?}: agent-owned prepare failed: {resp:?}");
            };
            let answer = accept(&host, offer).await;
            assert_eq!(answer.readiness, SeatReadiness::Ready, "{by:?}");
            let host_connected = {
                let st = host.svc.state.lock().await;
                Arc::clone(&st.active_screen.as_ref().expect("host session").connected)
            };

            let mut barrier = arm_barrier(&viewer, CustodyCheckpoint::ViewerBeforeInstall, true);
            let committing = spawn_request(&viewer, commit_request(sid, answer));
            barrier.reached().await;
            assert!(
                wait_until(BARRIER_WAIT, || host_connected.load(Ordering::Acquire)).await,
                "{by:?}: both legs must be established before the fence"
            );
            assert_eq!(custody_view(&viewer).await, (1, None), "{by:?}");

            fence(&viewer, by, sid).await;
            assert_eq!(custody_view(&viewer).await, (0, None), "{by:?}");

            barrier.release();
            let resp = joined(committing).await;
            assert_eq!(error_code(&resp), "cancelled", "{by:?}: {resp:?}");
            assert_eq!(custody_view(&viewer).await, (0, None), "{by:?}");
            assert!(
                status(&viewer).await.active_screen_session.is_none(),
                "{by:?}"
            );
            // The fenced viewer closed both established legs: the host loses its viewer.
            assert!(
                wait_until(BARRIER_WAIT, || !host_connected.load(Ordering::Acquire)).await,
                "{by:?}: the fenced viewer must close its established legs"
            );
            stop_screen(&host, sid).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a01_stale_stop_cannot_kill_a_newer_replacement_session() {
        let vdh = ScreenDialDirection::ViewerDialsHost;

        // A stale stop for session A leaves the active replacement B running.
        let host = test_seat("a01-stale-act", None);
        accept(&host, host_offer("sess-b")).await;
        let active_b = active_view(&host).await.expect("sess-b installed");
        assert_eq!(
            (active_b.0.as_str(), active_b.2),
            ("sess-b", true),
            "{active_b:?}"
        );
        assert_eq!(
            stop_message(&host, Some("sess-a")).await,
            "Screen session already inactive"
        );
        assert_eq!(active_view(&host).await, Some(active_b));
        stop_screen(&host, "sess-b").await;

        // A stale stop for A while B's accept is in flight does not fence B: B installs.
        let host = test_seat("a01-stale-acc", None);
        let mut barrier = arm_barrier(&host, CustodyCheckpoint::HostBeforeInstall, true);
        let accepting = spawn_request(&host, accept_request("sess-b"));
        barrier.reached().await;
        assert_eq!(
            stop_message(&host, Some("sess-a")).await,
            "Screen session already inactive"
        );
        assert_eq!(custody_view(&host).await, (1, None));
        barrier.release();
        let resp = joined(accepting).await;
        assert!(
            matches!(&resp, SeatResponse::ScreenAnswer { answer }
                if answer.readiness == SeatReadiness::Ready),
            "{resp:?}"
        );
        assert_eq!(custody_view(&host).await, (0, Some("sess-b".to_owned())));
        stop_screen(&host, "sess-b").await;

        // The same on the viewer side, with a delegated commit in flight.
        let viewer = test_seat("a01-stale-vw", None);
        let _delegated = prepare_delegated(&viewer, "sess-b", vdh, false).await;
        let mut barrier = arm_barrier(&viewer, CustodyCheckpoint::ViewerBeforeInstall, true);
        let committing = spawn_request(&viewer, commit_request("sess-b", v2_answer("sess-b", vdh)));
        barrier.reached().await;
        assert_eq!(
            stop_message(&viewer, Some("sess-a")).await,
            "Screen session already inactive"
        );
        barrier.release();
        let resp = joined(committing).await;
        assert!(
            matches!(
                resp,
                SeatResponse::ScreenCommitted {
                    connected: true,
                    ..
                }
            ),
            "{resp:?}"
        );
        assert_eq!(custody_view(&viewer).await, (0, Some("sess-b".to_owned())));
        stop_screen(&viewer, "sess-b").await;

        // An old generation of the SAME session id and the SAME offer (a retry): a seat-wide
        // stop (or, with `None`, the newer accept alone) fences generation 1 while it is
        // paused. The retry takes a newer generation and installs. When the stale accept
        // resumes it reports cancelled, and neither its install attempt nor its cleanup
        // touches the retry. A targeted stop retires the id instead; see
        // `a01_a_late_stop_cannot_reach_a_distinct_newer_session`.
        let fences = [Some(FenceBy::Lockdown), Some(FenceBy::Sleep), None];
        for (i, by) in fences.into_iter().enumerate() {
            let host = test_seat(&format!("a01-stale-gen{i}"), None);
            let sid = "sess-regen";
            let mut barrier = arm_barrier(&host, CustodyCheckpoint::HostBeforeInstall, true);
            let stale = spawn_request(&host, accept_request(sid));
            barrier.reached().await;
            if let Some(by) = by {
                fence(&host, by, sid).await;
            }

            // The barrier is one-shot, so the replacement runs straight through.
            let answer = accept(&host, host_offer(sid)).await;
            assert_eq!(answer.readiness, SeatReadiness::Ready, "{by:?}");
            let replacement = active_view(&host).await.expect("replacement installed");
            assert_eq!(
                (replacement.0.as_str(), replacement.2),
                (sid, true),
                "{by:?}: {replacement:?}"
            );

            barrier.release();
            let resp = joined(stale).await;
            assert_eq!(error_code(&resp), "cancelled", "{by:?}: {resp:?}");
            assert_eq!(
                active_view(&host).await,
                Some(replacement),
                "{by:?}: the stale generation must not replace or stop the replacement"
            );
            assert_eq!(
                custody_view(&host).await,
                (0, Some(sid.to_owned())),
                "{by:?}"
            );
            stop_screen(&host, sid).await;
        }
    }

    #[test]
    fn a01_dropped_reservation_guard_ends_its_reservation() {
        let mut fence = CustodyFence::default();
        let a = fence.reserve(CustodyStage::AcceptingHost, "sess-a");
        assert_eq!(fence.live_reservations(), 1);
        assert!(fence.in_flight(CustodyStage::AcceptingHost).is_some());

        // The holder goes away without a release, as a dropped request future does.
        drop(a);
        assert!(
            fence.in_flight(CustodyStage::AcceptingHost).is_none(),
            "a reservation without a holder must not make the seat busy"
        );
        assert_eq!(fence.live_reservations(), 0);
        assert_eq!(fence.fence_session("sess-a"), 0, "nothing left to cancel");
        assert_eq!(fence.fence_all(), 0);

        // The next reservation is unaffected and still takes a newer generation.
        let b = fence.reserve(CustodyStage::AcceptingHost, "sess-b");
        assert!(fence.is_live(&b) && b.generation > 1);
        let c = fence.reserve(CustodyStage::ConnectingViewer, "sess-c");
        drop(c);
        assert_eq!(fence.supersede(CustodyStage::ConnectingViewer, None), 0);
        assert_eq!(fence.live_reservations(), 1);
        assert!(fence.release(&b));
    }

    #[test]
    fn a01_install_generation_outlives_the_active_session() {
        let mut fence = CustodyFence::default();
        let h1 = fence.reserve(CustodyStage::AcceptingHost, "host-1");
        let prep = fence.reserve(CustodyStage::PreparingViewer, "prep");
        let v2 = fence.reserve(CustodyStage::ConnectingViewer, "viewer-2");

        // V2 installs first. That revokes the older accept, which would install into the same
        // slot, and leaves the pending viewer prepare alone.
        assert!(fence.claim_install(&v2));
        assert_eq!(fence.highest_installed_gen, v2.generation);
        assert!(*h1.revoked.borrow() && !fence.is_live(&h1));
        assert!(!*prep.revoked.borrow() && fence.is_live(&prep));
        assert!(!fence.claim_install(&h1), "the overtaken accept is refused");
        assert!(!fence.claim_install(&v2), "a reservation installs once");

        // A newer generation installs and moves the mark up.
        let v3 = fence.reserve(CustodyStage::ConnectingViewer, "viewer-3");
        assert!(fence.claim_install(&v3));
        assert_eq!(fence.highest_installed_gen, v3.generation);

        // The mark alone refuses an older generation, even one that is still live, and it
        // does not depend on any session being active.
        let stale = fence.reserve(CustodyStage::AcceptingHost, "host-4");
        fence.highest_installed_gen = stale.generation + 1;
        assert!(fence.is_live(&stale));
        assert!(!fence.claim_install(&stale));
        assert_eq!(fence.highest_installed_gen, stale.generation + 1);

        // A seat-wide stop never lowers it.
        fence.fence_all();
        assert_eq!(fence.highest_installed_gen, stale.generation + 1);
    }

    #[test]
    fn a01_retired_session_ids_are_bounded_and_forget_the_oldest_first() {
        let mut retired = RetiredSessionIds::new();
        assert!(!retired.contains("s-0"));
        for i in 0..MAX_RETIRED_SCREEN_SESSIONS {
            retired.retire(&format!("s-{i}"));
        }
        retired.retire("s-0");
        assert_eq!(retired.ids.len(), MAX_RETIRED_SCREEN_SESSIONS);
        assert!(retired.contains("s-0"));
        assert!(retired.contains(&format!("s-{}", MAX_RETIRED_SCREEN_SESSIONS - 1)));

        retired.retire("s-new");
        assert_eq!(retired.ids.len(), MAX_RETIRED_SCREEN_SESSIONS);
        assert!(!retired.contains("s-0"), "the oldest id is forgotten first");
        assert!(retired.contains("s-1") && retired.contains("s-new"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a01_stop_right_after_admission_fences_the_accept() {
        for (i, by) in FENCES.into_iter().enumerate() {
            let host = test_seat(&format!("a01-adm{i}"), None);
            let sid = "a01-admitted";
            let mut barrier = arm_barrier(&host, CustodyCheckpoint::HostAfterAdmission, true);
            let accepting = spawn_request(&host, accept_request(sid));
            barrier.reached().await;
            // Paused right after admission, before any permission or source probing. The
            // reservation was taken in the same critical section as the admission.
            assert_eq!(custody_view(&host).await, (1, None), "{by:?}");

            // The stop finds the accept: a targeted stop and a lockdown report it cancelled.
            fence(&host, by, sid).await;
            assert_eq!(custody_view(&host).await, (0, None), "{by:?}");

            barrier.release();
            let resp = joined(accepting).await;
            assert_eq!(error_code(&resp), "cancelled", "{by:?}: {resp:?}");
            assert_eq!(custody_view(&host).await, (0, None), "{by:?}");
            assert!(
                status(&host).await.active_screen_session.is_none(),
                "{by:?}"
            );
            assert!(
                host.svc.state.lock().await.last_flight.is_none(),
                "{by:?}: a fenced accept must not start a custody task"
            );

            // The host slot is free again.
            let next = "a01-admitted-next";
            let answer = accept(&host, host_offer(next)).await;
            assert_eq!(answer.readiness, SeatReadiness::Ready, "{by:?}");
            assert_eq!(
                custody_view(&host).await,
                (0, Some(next.to_owned())),
                "{by:?}"
            );
            stop_screen(&host, next).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a01_shutdown_revokes_screen_custody_before_a_stalled_kvm_teardown() {
        let vdh = ScreenDialDirection::ViewerDialsHost;
        for host_role in [true, false] {
            let seat = test_seat(&format!("a01-stall{}", u8::from(host_role)), None);
            let sid = "a01-stall";
            // An active KVM receiver that the same shutdown has to tear down.
            let resp = seat
                .svc
                .handle_request(kvm_accept_request(kvm_offer(
                    SEAT_PROTOCOL_VERSION,
                    "a01-stall-kvm",
                )))
                .await;
            assert!(
                matches!(&resp, SeatResponse::Answer { answer }
                    if answer.readiness == SeatReadiness::Ready),
                "{resp:?}"
            );
            assert_eq!(
                kvm_session(&seat).await.as_deref(),
                Some("a01-stall-kvm"),
                "host_role={host_role}"
            );
            // An active screen session: a host custody task, or a delegated viewer lease.
            let _delegated = if host_role {
                accept(&seat, host_offer(sid)).await;
                None
            } else {
                let delegated = prepare_delegated(&seat, sid, vdh, false).await;
                commit(&seat, sid, v2_answer(sid, vdh)).await;
                Some(delegated)
            };
            let (revoked, running) = {
                let st = seat.svc.state.lock().await;
                let active = st.active_screen.as_ref().expect("active screen session");
                (
                    active.supervisor.shutdown_tx.subscribe(),
                    Arc::clone(&active.running),
                )
            };
            let revoked_before = *revoked.borrow();
            assert!(
                !revoked_before && running.load(Ordering::Acquire),
                "host_role={host_role}"
            );

            // Stall the shutdown right after its locked section, before the KVM teardown.
            let mut barrier = arm_barrier(&seat, CustodyCheckpoint::ShutdownBeforeTeardown, true);
            let svc = Arc::clone(&seat.svc);
            let shutting_down = tokio::spawn(async move { svc.shutdown_active().await });
            barrier.reached().await;

            // The KVM teardown has not started. The screen session is revoked already, the
            // fence watermark is raised, and the custody task stops without waiting for it.
            let revoked_now = *revoked.borrow();
            assert!(
                revoked_now,
                "host_role={host_role}: revocation must be signalled under the state lock"
            );
            assert!(
                wait_until(BARRIER_WAIT, || !running.load(Ordering::Acquire)).await,
                "host_role={host_role}: the screen task must stop while KVM teardown is stalled"
            );
            {
                let st = seat.svc.state.lock().await;
                assert!(st.active_screen.is_none(), "host_role={host_role}");
                assert_eq!(
                    st.custody.fenced_through, st.custody.custody_gen,
                    "host_role={host_role}: watermark"
                );
            }
            // An accept that starts during the stalled teardown is a new generation above the
            // watermark, and the session id that was shut down is retired.
            let resp = seat
                .svc
                .handle_request(agent_owned_prepare_request(sid))
                .await;
            assert_eq!(
                error_code(&resp),
                "session_retired",
                "host_role={host_role}: {resp:?}"
            );

            barrier.release();
            tokio::time::timeout(BARRIER_WAIT, shutting_down)
                .await
                .expect("shutdown must finish")
                .expect("shutdown task");
            assert!(kvm_session(&seat).await.is_none(), "host_role={host_role}");
            assert_eq!(
                custody_view(&seat).await,
                (0, None),
                "host_role={host_role}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a01_a_late_stop_cannot_reach_a_distinct_newer_session() {
        let other_token = "fedcba9876543210".repeat(2);

        // Generation 1 holds session X. A distinct offer cannot take the id, so there is never
        // a "generation 2" under X for a late stop to hit.
        let host = test_seat("a01-late-distinct", None);
        let sid = "sess-x";
        accept(&host, host_offer(sid)).await;
        let gen1 = active_view(&host).await.expect("generation 1 installed");
        let mut distinct = host_offer(sid);
        distinct.session_binding_token = other_token.clone();
        let resp = host
            .svc
            .handle_request(accept_offer_request(distinct.clone()))
            .await;
        assert_eq!(error_code(&resp), "session_id_in_use", "{resp:?}");
        assert_eq!(
            active_view(&host).await,
            Some(gen1),
            "generation 1 is untouched"
        );

        // The stop for X ends generation 1, the only session X ever named, and retires X for
        // both offers.
        assert_eq!(
            stop_message(&host, Some(sid)).await,
            "Screen session stopped cleanly"
        );
        for offer in [host_offer(sid), distinct] {
            let resp = host.svc.handle_request(accept_offer_request(offer)).await;
            assert_eq!(error_code(&resp), "session_retired", "{resp:?}");
        }
        assert_eq!(custody_view(&host).await, (0, None));

        // The distinct newer session runs under a new id. The stop for X arrives again AFTER
        // it installed, and does not touch it.
        let newer = "sess-y";
        let mut offer = host_offer(newer);
        offer.session_binding_token = other_token;
        accept(&host, offer).await;
        let gen2 = active_view(&host).await.expect("generation 2 installed");
        assert_eq!((gen2.0.as_str(), gen2.2), (newer, true), "{gen2:?}");
        assert_eq!(
            stop_message(&host, Some(sid)).await,
            "Screen session already inactive"
        );
        assert_eq!(active_view(&host).await, Some(gen2));
        stop_screen(&host, newer).await;

        // A stop that overtakes its own accept still wins: the id is retired before the
        // accept arrives.
        let host = test_seat("a01-late-first", None);
        assert_eq!(
            stop_message(&host, Some("sess-early")).await,
            "Screen session already inactive"
        );
        let resp = host.svc.handle_request(accept_request("sess-early")).await;
        assert_eq!(error_code(&resp), "session_retired", "{resp:?}");
        assert_eq!(custody_view(&host).await, (0, None));

        // A targeted stop while generation 1 is paused: the same offer sent again is refused,
        // so nothing can install under the stopped id.
        let host = test_seat("a01-late-stopped", None);
        let sid = "sess-stopped";
        let mut barrier = arm_barrier(&host, CustodyCheckpoint::HostBeforeInstall, true);
        let stale = spawn_request(&host, accept_request(sid));
        barrier.reached().await;
        fence(&host, FenceBy::TargetedStop, sid).await;
        let resp = host.svc.handle_request(accept_request(sid)).await;
        assert_eq!(error_code(&resp), "session_retired", "{resp:?}");
        barrier.release();
        let resp = joined(stale).await;
        assert_eq!(error_code(&resp), "cancelled", "{resp:?}");
        assert_eq!(custody_view(&host).await, (0, None));

        // The same offer sent again BEFORE any stop is a retry of the same session. It takes
        // generation 2 and installs. The late stop names that same session, ends it, and
        // retires the id.
        let host = test_seat("a01-late-retry", None);
        let sid = "sess-retry";
        let mut barrier = arm_barrier(&host, CustodyCheckpoint::HostBeforeInstall, true);
        let stale = spawn_request(&host, accept_request(sid));
        barrier.reached().await;
        let answer = accept(&host, host_offer(sid)).await;
        assert_eq!(answer.readiness, SeatReadiness::Ready);
        let retry = active_view(&host).await.expect("retry installed");
        barrier.release();
        let resp = joined(stale).await;
        assert_eq!(error_code(&resp), "cancelled", "{resp:?}");
        assert_eq!(active_view(&host).await, Some(retry));
        assert_eq!(
            stop_message(&host, Some(sid)).await,
            "Screen session stopped cleanly"
        );
        assert!(active_view(&host).await.is_none());
        let resp = host.svc.handle_request(accept_request(sid)).await;
        assert_eq!(error_code(&resp), "session_retired", "{resp:?}");

        // A session that ended on its own retires its id too: replaying its offer cannot
        // start it again, and the slot is free for a new id.
        let host = test_seat("a01-late-ended", None);
        let sid = "sess-ended";
        accept(&host, host_offer(sid)).await;
        {
            let st = host.svc.state.lock().await;
            let active = st.active_screen.as_ref().expect("active session");
            active.running.store(false, Ordering::Release);
        }
        let resp = host.svc.handle_request(accept_request(sid)).await;
        assert_eq!(error_code(&resp), "session_retired", "{resp:?}");
        assert_eq!(custody_view(&host).await, (0, None));
        let answer = accept(&host, host_offer("sess-ended-next")).await;
        assert_eq!(answer.readiness, SeatReadiness::Ready);
        stop_screen(&host, "sess-ended-next").await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a01_viewer_session_ids_are_single_use_once_established_or_stopped() {
        let vdh = ScreenDialDirection::ViewerDialsHost;
        let viewer = test_seat("a01-vw-ids", None);
        let sid = "sess-v";

        // Before the session is established, a newer prepare replaces the older one.
        let _first = prepare_delegated(&viewer, sid, vdh, false).await;
        let _second = prepare_delegated(&viewer, sid, vdh, false).await;
        commit(&viewer, sid, v2_answer(sid, vdh)).await;
        let established = active_view(&viewer).await.expect("viewer session");

        // Established: a prepare under the same id would be a distinct newer session.
        let resp = viewer
            .svc
            .handle_request(agent_owned_prepare_request(sid))
            .await;
        assert_eq!(error_code(&resp), "session_id_in_use", "{resp:?}");
        assert_eq!(active_view(&viewer).await, Some(established));

        // The stop retires the id.
        stop_screen(&viewer, sid).await;
        let resp = viewer
            .svc
            .handle_request(agent_owned_prepare_request(sid))
            .await;
        assert_eq!(error_code(&resp), "session_retired", "{resp:?}");
        assert!(
            viewer
                .svc
                .state
                .lock()
                .await
                .pending_screen_viewer
                .is_none()
        );

        // The newer session runs under a new id, and a late stop for the old id leaves it
        // alone.
        let next = "sess-v-next";
        let _third = prepare_delegated(&viewer, next, vdh, false).await;
        commit(&viewer, next, v2_answer(next, vdh)).await;
        let newer = active_view(&viewer).await.expect("newer viewer session");
        assert_eq!(
            stop_message(&viewer, Some(sid)).await,
            "Screen session already inactive"
        );
        assert_eq!(active_view(&viewer).await, Some(newer));
        stop_screen(&viewer, next).await;

        // A seat-wide stop names no id: it retires only the id of an established session.
        let viewer = test_seat("a01-vw-wide", None);
        let sid = "sess-w";
        let _pending = prepare_delegated(&viewer, sid, vdh, false).await;
        assert_eq!(
            stop_message(&viewer, None).await,
            "No active screen session"
        );
        let _again = prepare_delegated(&viewer, sid, vdh, false).await;
        commit(&viewer, sid, v2_answer(sid, vdh)).await;
        assert_eq!(
            stop_message(&viewer, None).await,
            "Screen session stopped cleanly"
        );
        let resp = viewer
            .svc
            .handle_request(agent_owned_prepare_request(sid))
            .await;
        assert_eq!(error_code(&resp), "session_retired", "{resp:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a01_an_overtaken_install_stays_refused_after_the_newer_session_is_gone() {
        let vdh = ScreenDialDirection::ViewerDialsHost;

        // Host first. H1 pauses before its install and viewer V2 installs. V3 then takes V2
        // for teardown, so nothing is active when H1 resumes. V3 either installs later or
        // fails. H1 must not install either way.
        for replacement_fails in [false, true] {
            let seat = test_seat(&format!("a01-ovt-h{}", u8::from(replacement_fails)), None);
            let mut h1_barrier = arm_barrier(&seat, CustodyCheckpoint::HostBeforeInstall, true);
            let h1 = spawn_request(&seat, accept_request("ovt-h1"));
            h1_barrier.reached().await;

            let _v2 = prepare_delegated(&seat, "ovt-v2", vdh, false).await;
            commit(&seat, "ovt-v2", v2_answer("ovt-v2", vdh)).await;
            let v2_gen = active_view(&seat).await.expect("V2 installed").1;
            // V2's install revoked the older accept at once.
            assert_eq!(
                custody_view(&seat).await,
                (0, Some("ovt-v2".to_owned())),
                "replacement_fails={replacement_fails}"
            );

            let _v3 = prepare_delegated(&seat, "ovt-v3", vdh, false).await;
            let mut v3_barrier = arm_barrier(&seat, CustodyCheckpoint::ViewerBeforeInstall, true);
            let v3 = spawn_request(&seat, commit_request("ovt-v3", v2_answer("ovt-v3", vdh)));
            v3_barrier.reached().await;
            // V3 took V2 out of the slot and has not installed yet.
            assert_eq!(
                custody_view(&seat).await,
                (1, None),
                "replacement_fails={replacement_fails}"
            );
            assert_eq!(
                seat.svc.state.lock().await.custody.highest_installed_gen,
                v2_gen,
                "the install mark outlives the session that set it"
            );
            if replacement_fails {
                assert_eq!(
                    stop_message(&seat, Some("ovt-v3")).await,
                    "Cancelled in-flight screen session"
                );
            }

            // H1 resumes with the slot empty.
            h1_barrier.release();
            let resp = joined(h1).await;
            assert_eq!(
                error_code(&resp),
                "cancelled",
                "replacement_fails={replacement_fails}: {resp:?}"
            );
            assert!(
                active_view(&seat).await.is_none(),
                "replacement_fails={replacement_fails}: H1 must not install into the empty slot"
            );

            v3_barrier.release();
            let resp = joined(v3).await;
            if replacement_fails {
                assert_eq!(error_code(&resp), "cancelled", "{resp:?}");
                assert_eq!(custody_view(&seat).await, (0, None));
            } else {
                assert!(
                    matches!(
                        resp,
                        SeatResponse::ScreenCommitted {
                            connected: true,
                            ..
                        }
                    ),
                    "{resp:?}"
                );
                assert_eq!(custody_view(&seat).await, (0, Some("ovt-v3".to_owned())));
                stop_screen(&seat, "ovt-v3").await;
            }

            // The seat is not stuck: a new accept takes a newer generation and installs.
            let answer = accept(&seat, host_offer("ovt-next")).await;
            assert_eq!(
                answer.readiness,
                SeatReadiness::Ready,
                "replacement_fails={replacement_fails}"
            );
            stop_screen(&seat, "ovt-next").await;
        }

        // Viewer first. V1 pauses before its install, host H2 installs and is then stopped.
        // V1 must not install into the empty slot.
        let seat = test_seat("a01-ovt-v", None);
        let _v1 = prepare_delegated(&seat, "ovt-v1", vdh, false).await;
        let mut v1_barrier = arm_barrier(&seat, CustodyCheckpoint::ViewerBeforeInstall, true);
        let v1 = spawn_request(&seat, commit_request("ovt-v1", v2_answer("ovt-v1", vdh)));
        v1_barrier.reached().await;

        accept(&seat, host_offer("ovt-h2")).await;
        let h2_gen = active_view(&seat).await.expect("H2 installed").1;
        assert_eq!(custody_view(&seat).await, (0, Some("ovt-h2".to_owned())));
        stop_screen(&seat, "ovt-h2").await;
        assert!(active_view(&seat).await.is_none());
        assert_eq!(
            seat.svc.state.lock().await.custody.highest_installed_gen,
            h2_gen
        );

        v1_barrier.release();
        let resp = joined(v1).await;
        assert_eq!(error_code(&resp), "cancelled", "{resp:?}");
        assert!(
            active_view(&seat).await.is_none(),
            "V1 must not install into the empty slot"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a01_a_newer_prepare_cancels_an_older_commit_of_the_same_session() {
        let vdh = ScreenDialDirection::ViewerDialsHost;
        for agent_owned in [false, true] {
            let viewer = test_seat(&format!("a01-reprep{}", u8::from(agent_owned)), None);
            let sid = "a01-reprepare";
            // Keep a delegated viewer's own endpoints alive for the whole case.
            let _delegated = if agent_owned {
                let resp = viewer
                    .svc
                    .handle_request(agent_owned_prepare_request(sid))
                    .await;
                assert!(matches!(resp, SeatResponse::ScreenOffer { .. }), "{resp:?}");
                None
            } else {
                Some(prepare_delegated(&viewer, sid, vdh, false).await)
            };
            let at = if agent_owned {
                CustodyCheckpoint::ViewerBeforeConnect
            } else {
                CustodyCheckpoint::ViewerBeforeInstall
            };
            let mut barrier = arm_barrier(&viewer, at, true);
            let committing = spawn_request(&viewer, commit_request(sid, v2_answer(sid, vdh)));
            barrier.reached().await;
            assert_eq!(
                custody_view(&viewer).await,
                (1, None),
                "agent_owned={agent_owned}"
            );

            // The replacement prepare takes effect: the older commit is revoked at once.
            let replacement = prepare_delegated(&viewer, sid, vdh, false).await;
            assert_eq!(
                custody_view(&viewer).await,
                (0, None),
                "agent_owned={agent_owned}: the older commit must be revoked"
            );

            barrier.release();
            let resp = joined(committing).await;
            assert_eq!(
                error_code(&resp),
                "cancelled",
                "agent_owned={agent_owned}: {resp:?}"
            );
            assert!(
                status(&viewer).await.active_screen_session.is_none(),
                "agent_owned={agent_owned}"
            );

            // The replacement offer is intact and commits.
            let grant = commit(&viewer, sid, v2_answer(sid, vdh)).await;
            assert_eq!(
                grant.session_binding_token, replacement.0.session_binding_token,
                "agent_owned={agent_owned}"
            );
            assert_eq!(
                custody_view(&viewer).await,
                (0, Some(sid.to_owned())),
                "agent_owned={agent_owned}"
            );
            stop_screen(&viewer, sid).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a01_an_aborted_request_releases_its_reservation() {
        let vdh = ScreenDialDirection::ViewerDialsHost;

        // A host accept dropped right after admission, and one dropped right before its
        // install. No stop and no explicit release follows the abort.
        let checkpoints = [
            CustodyCheckpoint::HostAfterAdmission,
            CustodyCheckpoint::HostBeforeInstall,
        ];
        for (i, at) in checkpoints.into_iter().enumerate() {
            let host = test_seat(&format!("a01-abort-h{i}"), None);
            let mut barrier = arm_barrier(&host, at, true);
            let accepting = spawn_request(&host, accept_request("abort-a"));
            barrier.reached().await;
            assert_eq!(custody_view(&host).await, (1, None), "{at:?}");

            accepting.abort();
            let aborted = accepting.await.expect_err("the accept was aborted");
            assert!(aborted.is_cancelled(), "{at:?}: {aborted:?}");
            assert_eq!(
                custody_view(&host).await,
                (0, None),
                "{at:?}: the dropped accept must not strand its reservation"
            );

            // A different session is accepted cleanly instead of being refused as busy.
            let answer = accept(&host, host_offer("abort-b")).await;
            assert_eq!(answer.readiness, SeatReadiness::Ready, "{at:?}");
            assert_eq!(
                custody_view(&host).await,
                (0, Some("abort-b".to_owned())),
                "{at:?}"
            );
            stop_screen(&host, "abort-b").await;
        }

        // A viewer prepare and a viewer commit dropped at their last step.
        let viewer = test_seat("a01-abort-v", None);
        let mut barrier = arm_barrier(&viewer, CustodyCheckpoint::PrepareBeforeInstall, true);
        let preparing = spawn_request(&viewer, agent_owned_prepare_request("abort-p"));
        barrier.reached().await;
        assert_eq!(custody_view(&viewer).await, (1, None));
        preparing.abort();
        assert!(
            preparing
                .await
                .expect_err("the prepare was aborted")
                .is_cancelled()
        );
        assert_eq!(custody_view(&viewer).await, (0, None));

        let _delegated = prepare_delegated(&viewer, "abort-c", vdh, false).await;
        let mut barrier = arm_barrier(&viewer, CustodyCheckpoint::ViewerBeforeInstall, true);
        let committing = spawn_request(
            &viewer,
            commit_request("abort-c", v2_answer("abort-c", vdh)),
        );
        barrier.reached().await;
        assert_eq!(custody_view(&viewer).await, (1, None));
        committing.abort();
        assert!(
            committing
                .await
                .expect_err("the commit was aborted")
                .is_cancelled()
        );
        assert_eq!(custody_view(&viewer).await, (0, None));

        // A different session prepares and commits cleanly.
        let _next = prepare_delegated(&viewer, "abort-d", vdh, false).await;
        commit(&viewer, "abort-d", v2_answer("abort-d", vdh)).await;
        assert_eq!(custody_view(&viewer).await, (0, Some("abort-d".to_owned())));
        stop_screen(&viewer, "abort-d").await;
    }

    // ---------------------------------------------------------------------------------------
    // A10 (F-07 / M2): monotonic, bounded incoming offer expiry. The ledger takes both clocks
    // as arguments, so the wall clock is stepped by hand while the monotonic clock advances.
    // ---------------------------------------------------------------------------------------

    const WALL: u64 = 1_800_000_000;
    const HOUR: u64 = 3_600;

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    fn screen_lease(sid: &str, expires_at_unix_s: u64, ttl_secs: u64) -> IncomingOffer<'_> {
        IncomingOffer {
            kind: IncomingOfferKind::Screen,
            session_id: sid,
            nonce: "0123456789abcdef0123456789abcdef",
            expires_at_unix_s,
            ttl_secs,
        }
    }

    #[test]
    fn a10_backward_wall_clock_step_cannot_extend_a_received_offer() {
        let t0 = Instant::now();
        let mut ledger = IncomingOfferLedger::default();
        let offer = screen_lease("m2-back", WALL + 30, 30);
        // First receipt: 330 s left on the wall clock with skew, bound to the 30 s TTL.
        assert_eq!(ledger.admit(&offer, WALL, t0), Ok(t0 + secs(30)));

        // The wall clock steps back one hour while the monotonic clock advances.
        assert_eq!(
            ledger.admit(&offer, WALL - HOUR, t0 + secs(29)),
            Ok(t0 + secs(30)),
            "the bound deadline does not move"
        );
        assert!(
            offer_wall_remaining(offer.expires_at_unix_s, WALL - HOUR)
                .is_some_and(|left| left > secs(HOUR)),
            "the wall clock alone would now grant over an hour"
        );
        assert_eq!(
            ledger.admit(&offer, WALL - HOUR, t0 + secs(30)),
            Err(OfferRefused::Expired)
        );
        assert_eq!(
            ledger.admit(&offer, WALL - HOUR, t0 + secs(31)),
            Err(OfferRefused::Expired)
        );

        // Still dead when re-sent with a later expiry and an even earlier wall clock.
        let resent = screen_lease("m2-back", WALL + 10 * HOUR, 30);
        assert_eq!(
            ledger.admit(&resent, WALL - 2 * HOUR, t0 + secs(32)),
            Err(OfferRefused::Expired)
        );
    }

    #[test]
    fn a10_forward_wall_clock_step_ends_an_offer_and_stepping_back_cannot_revive_it() {
        let t0 = Instant::now();
        let mut ledger = IncomingOfferLedger::default();
        let offer = screen_lease("m2-fwd", WALL + 30, 30);
        assert_eq!(ledger.admit(&offer, WALL, t0), Ok(t0 + secs(30)));

        // One hour forward: past the wall-clock expiry, so the offer fails closed early.
        assert_eq!(
            ledger.admit(&offer, WALL + HOUR, t0 + secs(1)),
            Err(OfferRefused::Expired)
        );
        // The clock is corrected, then steps back a further hour: the offer stays dead even
        // though its original monotonic deadline has not passed.
        assert_eq!(
            ledger.admit(&offer, WALL, t0 + secs(2)),
            Err(OfferRefused::Expired)
        );
        assert_eq!(
            ledger.admit(&offer, WALL - HOUR, t0 + secs(3)),
            Err(OfferRefused::Expired)
        );
    }

    #[test]
    fn a10_offer_first_seen_expired_cannot_be_revived_by_a_backward_step() {
        let t0 = Instant::now();
        let mut ledger = IncomingOfferLedger::default();
        // One second past the 300 s skew tolerance.
        let offer = screen_lease("m2-dead", WALL - 301, 30);
        assert_eq!(ledger.admit(&offer, WALL, t0), Err(OfferRefused::Expired));

        assert!(
            offer_wall_remaining(offer.expires_at_unix_s, WALL - HOUR).is_some(),
            "an hour earlier the wall clock alone would accept it"
        );
        assert_eq!(
            ledger.admit(&offer, WALL - HOUR, t0),
            Err(OfferRefused::Expired)
        );
        assert_eq!(
            ledger.admit(&offer, WALL - HOUR, t0 + secs(1)),
            Err(OfferRefused::Expired)
        );
    }

    #[test]
    fn a10_received_offer_lifetime_is_bounded_and_keeps_the_skew_tolerance() {
        let t0 = Instant::now();
        let mut ledger = IncomingOfferLedger::default();
        let ten_years = 10 * 365 * 24 * HOUR;

        // The 300 s skew tolerance still applies at first receipt.
        assert_eq!(
            ledger.admit(&screen_lease("m2-skew", WALL - 299, 30), WALL, t0),
            Ok(t0 + secs(1))
        );
        assert_eq!(
            ledger.admit(&screen_lease("m2-edge", WALL - 300, 30), WALL, t0),
            Ok(t0),
            "the last tolerated second is accepted once"
        );
        assert_eq!(
            ledger.admit(&screen_lease("m2-edge", WALL - 300, 30), WALL, t0),
            Err(OfferRefused::Expired)
        );

        // A sender clock far ahead cannot buy lifetime: the declared TTL bounds it.
        assert_eq!(
            ledger.admit(&screen_lease("m2-ahead", WALL + ten_years, 30), WALL, t0),
            Ok(t0 + secs(30))
        );
        // Nor can a huge declared TTL, or an unset expiry.
        assert_eq!(
            ledger.admit(&screen_lease("m2-ttl", WALL + ten_years, 86_400), WALL, t0),
            Ok(t0 + MAX_BOUNDED_OFFER_TTL)
        );
        let unset = screen_lease("m2-unset", 0, 86_400);
        assert_eq!(
            ledger.admit(&unset, WALL, t0),
            Ok(t0 + MAX_BOUNDED_OFFER_TTL)
        );
        // With the wall clock frozen, the monotonic clock alone ends them.
        assert_eq!(
            ledger.admit(&unset, WALL, t0 + MAX_BOUNDED_OFFER_TTL),
            Err(OfferRefused::Expired)
        );
        assert_eq!(
            ledger.admit(
                &screen_lease("m2-ahead", WALL + ten_years, 30),
                WALL,
                t0 + secs(30)
            ),
            Err(OfferRefused::Expired)
        );

        // Offers are independent: another nonce or kind under the same session id is new.
        let mut other_nonce = screen_lease("m2-ahead", WALL + 30, 30);
        other_nonce.nonce = "fedcba9876543210fedcba9876543210";
        assert_eq!(
            ledger.admit(&other_nonce, WALL, t0 + secs(40)),
            Ok(t0 + secs(70))
        );
        let mut kvm = screen_lease("m2-ahead", WALL + 30, 30);
        kvm.kind = IncomingOfferKind::Kvm;
        assert_eq!(ledger.admit(&kvm, WALL, t0 + secs(40)), Ok(t0 + secs(70)));
    }

    #[test]
    fn a10_saturated_ledger_fails_closed_and_keeps_replay_protection() {
        let t0 = Instant::now();
        let mut ledger = IncomingOfferLedger::default();

        // Two offers to replay later: one that runs out, and one first seen already expired.
        let victim = screen_lease("m2-victim", WALL + 30, 30);
        let dead = screen_lease("m2-first-dead", WALL - 301, 30);
        assert_eq!(ledger.admit(&victim, WALL, t0), Ok(t0 + secs(30)));
        assert_eq!(ledger.admit(&dead, WALL, t0), Err(OfferRefused::Expired));
        assert_eq!(
            ledger.admit(&victim, WALL, t0 + secs(30)),
            Err(OfferRefused::Expired)
        );

        // Fill every remaining slot with other live offers.
        let t1 = t0 + secs(31);
        for i in 2..MAX_TRACKED_INCOMING_OFFERS {
            let sid = format!("m2-many-{i}");
            assert_eq!(
                ledger.admit(&screen_lease(&sid, WALL + 61, 30), WALL + 31, t1),
                Ok(t1 + secs(30))
            );
        }
        assert_eq!(ledger.leases.len(), MAX_TRACKED_INCOMING_OFFERS);

        // Saturated, and every entry is inside its retention window: a new offer is refused
        // and nothing is evicted to make room for it.
        let t2 = t0 + secs(32);
        assert_eq!(
            ledger.admit(&screen_lease("m2-overflow", WALL + 62, 30), WALL + 32, t2),
            Err(OfferRefused::LedgerFull)
        );
        assert_eq!(
            ledger.admit(
                &screen_lease("m2-overflow-dead", WALL - 400, 30),
                WALL + 32,
                t2
            ),
            Err(OfferRefused::Expired),
            "an offer that is expired anyway is reported as expired"
        );
        assert_eq!(ledger.leases.len(), MAX_TRACKED_INCOMING_OFFERS);
        assert!(ledger.position(&victim).is_some() && ledger.position(&dead).is_some());

        // The wall clock steps back an hour. Each replay would pass the wall check alone,
        // and each stays dead: the flood did not push them out of the ledger.
        let last = t0 + OFFER_REPLAY_RETENTION - secs(1);
        for replay in [&victim, &dead] {
            assert!(offer_wall_remaining(replay.expires_at_unix_s, WALL - HOUR).is_some());
            for now in [t2, last] {
                assert_eq!(
                    ledger.admit(replay, WALL - HOUR, now),
                    Err(OfferRefused::Expired),
                    "{}",
                    replay.session_id
                );
            }
        }
        // Still saturated on the last instant of the first retention window.
        assert_eq!(
            ledger.admit(
                &screen_lease("m2-overflow", WALL + 400, 30),
                WALL + 359,
                last
            ),
            Err(OfferRefused::LedgerFull)
        );

        // An entry past its window makes room, oldest first, one per new offer.
        let t3 = t0 + OFFER_REPLAY_RETENTION;
        assert_eq!(
            ledger.admit(&screen_lease("m2-late-0", WALL + 400, 30), WALL + 360, t3),
            Ok(t3 + secs(30))
        );
        assert!(ledger.position(&victim).is_none() && ledger.position(&dead).is_some());
        assert_eq!(
            ledger.admit(&screen_lease("m2-late-1", WALL + 400, 30), WALL + 360, t3),
            Ok(t3 + secs(30))
        );
        assert!(ledger.position(&dead).is_none());
        assert_eq!(ledger.leases.len(), MAX_TRACKED_INCOMING_OFFERS);
        // Every other entry is still inside its window, so the ledger is full again.
        assert_eq!(
            ledger.admit(&screen_lease("m2-late-2", WALL + 400, 30), WALL + 360, t3),
            Err(OfferRefused::LedgerFull)
        );
        // On an honest wall clock the forgotten offers are dead by their own expiry.
        assert_eq!(
            offer_wall_remaining(victim.expires_at_unix_s, WALL + 360),
            None
        );
    }

    #[test]
    fn a10_offer_retention_policy_covers_set_and_unset_wall_expiry() {
        // A wall expiry: at least the skew tolerance plus the longest lifetime.
        assert!(OFFER_REPLAY_RETENTION >= secs(OFFER_CLOCK_SKEW_SECS + 60));
        assert_eq!(
            offer_retention(WALL + 30, offer_wall_remaining(WALL + 30, WALL)),
            OFFER_REPLAY_RETENTION
        );
        assert_eq!(offer_retention(WALL - 301, None), OFFER_REPLAY_RETENTION);
        // A sender clock ahead: for as long as the wall clock would still accept the offer.
        assert_eq!(
            offer_retention(WALL + 600, offer_wall_remaining(WALL + 600, WALL)),
            secs(900)
        );
        assert_eq!(
            offer_retention(
                WALL + 10 * HOUR,
                offer_wall_remaining(WALL + 10 * HOUR, WALL)
            ),
            MAX_OFFER_RETENTION
        );
        // No wall expiry: the wall clock never ends the offer, so it gets the longest window.
        assert_eq!(
            offer_retention(0, offer_wall_remaining(0, WALL)),
            MAX_OFFER_RETENTION
        );

        // An unset-expiry offer outlives a full turnover of the ledger around it.
        let t0 = Instant::now();
        let mut ledger = IncomingOfferLedger::default();
        let unset = screen_lease("m2-unset-kept", 0, 30);
        assert_eq!(ledger.admit(&unset, WALL, t0), Ok(t0 + secs(30)));
        for i in 1..MAX_TRACKED_INCOMING_OFFERS {
            let sid = format!("m2-old-{i}");
            assert_eq!(
                ledger.admit(&screen_lease(&sid, WALL + 30, 30), WALL, t0),
                Ok(t0 + secs(30))
            );
        }
        let late = t0 + MAX_OFFER_RETENTION - secs(1);
        let late_wall = WALL + 3_599;
        for i in 1..MAX_TRACKED_INCOMING_OFFERS {
            let sid = format!("m2-new-{i}");
            assert_eq!(
                ledger.admit(&screen_lease(&sid, late_wall + 30, 30), late_wall, late),
                Ok(late + secs(30)),
                "an entry past its window makes room"
            );
        }
        assert_eq!(
            ledger.admit(
                &screen_lease("m2-new-extra", late_wall + 30, 30),
                late_wall,
                late
            ),
            Err(OfferRefused::LedgerFull),
            "the unset-expiry offer is still inside its window and is not evicted"
        );
        assert!(ledger.position(&unset).is_some());
        assert_eq!(
            ledger.admit(&unset, WALL - HOUR, late),
            Err(OfferRefused::Expired)
        );
    }

    #[test]
    fn a10_revalidation_enforces_the_recorded_deadline_at_the_1s_and_0s_boundaries() {
        let t0 = Instant::now();
        let mut ledger = IncomingOfferLedger::default();

        // One second left at first receipt.
        let one = screen_lease("m2-one", WALL - 299, 30);
        assert_eq!(ledger.admit(&one, WALL, t0), Ok(t0 + secs(1)));
        assert_eq!(ledger.revalidate(&one, WALL, t0), Ok(()));
        assert_eq!(
            ledger.revalidate(&one, WALL, t0 + Duration::from_millis(999)),
            Ok(())
        );
        assert_eq!(
            ledger.revalidate(&one, WALL, t0 + secs(1)),
            Err(OfferRefused::Expired)
        );

        // Zero seconds left: admitted once, and dead at any later check.
        let zero = screen_lease("m2-zero", WALL - 300, 30);
        assert_eq!(ledger.admit(&zero, WALL, t0), Ok(t0));
        assert_eq!(
            ledger.revalidate(&zero, WALL, t0),
            Err(OfferRefused::Expired)
        );

        // A forward wall-clock step ends a live offer on its ledger entry. Correcting the
        // clock afterwards does not revive it, although its first deadline has not passed.
        let live = screen_lease("m2-live", WALL + 30, 30);
        assert_eq!(ledger.admit(&live, WALL, t0), Ok(t0 + secs(30)));
        assert_eq!(ledger.revalidate(&live, WALL, t0 + secs(1)), Ok(()));
        assert_eq!(
            ledger.revalidate(&live, WALL + HOUR, t0 + secs(2)),
            Err(OfferRefused::Expired)
        );
        assert_eq!(
            ledger.revalidate(&live, WALL, t0 + secs(3)),
            Err(OfferRefused::Expired)
        );

        // An offer the ledger never admitted fails closed and is not recorded.
        assert_eq!(
            ledger.revalidate(&screen_lease("m2-unknown", WALL + 30, 30), WALL, t0),
            Err(OfferRefused::Expired)
        );
        assert_eq!(ledger.leases.len(), 3);
    }

    #[tokio::test]
    async fn a10_expired_offers_stay_expired_when_presented_again_as_unexpired() {
        let seat = test_seat("a10-m2", None);
        let accept_code = |offer: ScreenShareOffer| {
            let svc = Arc::clone(&seat.svc);
            async move {
                let resp = svc
                    .handle_request(SeatRequest::AcceptScreenOffer {
                        offer,
                        peer_daemon_id: None,
                    })
                    .await;
                error_code(&resp).to_owned()
            }
        };

        let mut dead = host_offer("m2-svc");
        dead.expires_at_unix_s = 1;
        assert_eq!(accept_code(dead).await, "expired_offer");
        // The same offer (session id + binding token) now looks unexpired, as it would after
        // the wall clock stepped back past its expiry. It stays dead.
        assert_eq!(accept_code(host_offer("m2-svc")).await, "expired_offer");
        assert!(status(&seat).await.active_screen_session.is_none());

        // A fresh offer for the same session id carries a new binding token and is accepted.
        let mut fresh = host_offer("m2-svc");
        fresh.session_binding_token = "fedcba9876543210".repeat(2);
        let answer = accept(&seat, fresh).await;
        assert_eq!(answer.readiness, SeatReadiness::Ready);
        stop_screen(&seat, "m2-svc").await;

        // KVM offers go through the same ledger.
        let kvm_code = |offer: SeatOffer| {
            let svc = Arc::clone(&seat.svc);
            async move {
                let resp = svc
                    .handle_request(SeatRequest::AcceptOffer {
                        offer,
                        peer_daemon_id: None,
                        modifier_policy: "physical".into(),
                    })
                    .await;
                error_code(&resp).to_owned()
            }
        };
        let mut dead = kvm_offer(SEAT_PROTOCOL_VERSION, "m2-kvm");
        dead.expires_at_unix_s = 1;
        assert_eq!(kvm_code(dead).await, "expired_offer");
        assert_eq!(
            kvm_code(kvm_offer(SEAT_PROTOCOL_VERSION, "m2-kvm")).await,
            "expired_offer"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a10_install_revalidates_the_ledger_entry_and_the_current_wall_clock() {
        for resubmit_then_correct in [true, false] {
            let host = test_seat(
                &format!("a10-reval{}", u8::from(resubmit_then_correct)),
                None,
            );
            let wall = now_unix_secs();
            set_wall(&host, wall);
            let sid = "m2-reval";
            let mut barrier = arm_barrier(&host, CustodyCheckpoint::HostBeforeInstall, true);
            let accepting = spawn_request(&host, accept_request(sid));
            barrier.reached().await;
            assert_eq!(custody_view(&host).await, (1, None));

            // The wall clock steps forward, past the offer's expiry and skew tolerance.
            set_wall(&host, wall + HOUR);
            if resubmit_then_correct {
                // The same offer is submitted again and the ledger ends it. That refusal does
                // not fence the paused accept: only the ledger entry can stop it now.
                let resp = host.svc.handle_request(accept_request(sid)).await;
                assert_eq!(error_code(&resp), "expired_offer", "{resp:?}");
                assert_eq!(custody_view(&host).await, (1, None));
                // The clock is corrected before the paused accept resumes.
                set_wall(&host, wall);
            }

            barrier.release();
            let resp = joined(accepting).await;
            assert_eq!(
                error_code(&resp),
                "expired_offer",
                "resubmit_then_correct={resubmit_then_correct}: {resp:?}"
            );
            assert_eq!(custody_view(&host).await, (0, None));
            assert!(status(&host).await.active_screen_session.is_none());
            assert!(
                host.svc.state.lock().await.last_flight.is_none(),
                "an expired accept must not start a custody task"
            );

            // With the clock correct again the offer stays dead.
            set_wall(&host, wall);
            let resp = host.svc.handle_request(accept_request(sid)).await;
            assert_eq!(error_code(&resp), "expired_offer", "{resp:?}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a10_kvm_accept_enforces_the_offer_deadline_before_start_and_install() {
        // 0 s left: the ledger admits the last tolerated second once, and the deadline check
        // before the receiver start refuses it.
        let seat = test_seat("a10-kvm0", None);
        let wall = now_unix_secs();
        set_wall(&seat, wall);
        let mut offer = kvm_offer(SEAT_PROTOCOL_VERSION, "m2-kvm-0s");
        offer.expires_at_unix_s = wall - OFFER_CLOCK_SKEW_SECS;
        let resp = seat.svc.handle_request(kvm_accept_request(offer)).await;
        assert_eq!(error_code(&resp), "expired_offer", "{resp:?}");
        assert!(kvm_session(&seat).await.is_none());

        // 1 s left, held across the deadline while the previous engine is torn down: no
        // receiver starts.
        let seat = test_seat("a10-kvm1", None);
        let wall = now_unix_secs();
        set_wall(&seat, wall);
        let resp = seat
            .svc
            .handle_request(kvm_accept_request(kvm_offer(
                SEAT_PROTOCOL_VERSION,
                "m2-kvm-prev",
            )))
            .await;
        assert!(
            matches!(&resp, SeatResponse::Answer { answer }
                if answer.readiness == SeatReadiness::Ready),
            "{resp:?}"
        );
        let mut offer = kvm_offer(SEAT_PROTOCOL_VERSION, "m2-kvm-1s");
        offer.expires_at_unix_s = wall - OFFER_CLOCK_SKEW_SECS + 1;
        let mut barrier = arm_barrier(&seat, CustodyCheckpoint::KvmBeforeStart, true);
        let accepting = spawn_request(&seat, kvm_accept_request(offer));
        barrier.reached().await;
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        barrier.release();
        let resp = joined(accepting).await;
        assert_eq!(error_code(&resp), "expired_offer", "{resp:?}");
        assert!(
            kvm_session(&seat).await.is_none(),
            "no receiver may be installed for an offer that ran out during the teardown"
        );

        // A receiver that started in time, held before its install while the wall clock steps
        // past the offer's expiry: it is shut down and never installed.
        let seat = test_seat("a10-kvm2", None);
        let wall = now_unix_secs();
        set_wall(&seat, wall);
        let mut barrier = arm_barrier(&seat, CustodyCheckpoint::KvmBeforeInstall, true);
        let accepting = spawn_request(
            &seat,
            kvm_accept_request(kvm_offer(SEAT_PROTOCOL_VERSION, "m2-kvm-late")),
        );
        barrier.reached().await;
        set_wall(&seat, wall + HOUR);
        barrier.release();
        let resp = joined(accepting).await;
        assert_eq!(error_code(&resp), "expired_offer", "{resp:?}");
        assert!(kvm_session(&seat).await.is_none());
        // The clock is corrected: the offer stays dead.
        set_wall(&seat, wall);
        let resp = seat
            .svc
            .handle_request(kvm_accept_request(kvm_offer(
                SEAT_PROTOCOL_VERSION,
                "m2-kvm-late",
            )))
            .await;
        assert_eq!(error_code(&resp), "expired_offer", "{resp:?}");
        assert!(kvm_session(&seat).await.is_none());
    }

    // ---------------------------------------------------------------------------------------
    // F-13 / A05: Bounded Seat teardown (<= 3 s), guaranteed display restore, fallback input
    // release, and honest abandoned-worker fault surfacing.
    // ---------------------------------------------------------------------------------------

    /// Install a synthetic active host screen runtime directly into `svc` for deterministic
    /// Tier A bounded-teardown tests (no physical GPU or display server required).
    async fn install_test_host_screen(
        svc: &SeatService,
        session_id: &str,
        stats: Arc<PinnedHostStats>,
        shutdown_tx: watch::Sender<bool>,
        task: tokio::task::JoinHandle<()>,
        display_restore: Option<Arc<SessionDisplayRestore>>,
        input_fallback: Option<Arc<InputReleaseFallback>>,
    ) {
        let supervisor = ScreenCleanupSupervisor::new(
            session_id.to_owned(),
            Instant::now(),
            Arc::clone(&stats),
            shutdown_tx,
            display_restore,
            input_fallback,
            Arc::clone(&svc.fault_sink),
            Arc::clone(&svc.resource_fence),
        );
        supervisor.set_task(task);
        let mut st = svc.state.lock().await;
        let custody_gen = st.custody.custody_gen + 1;
        st.custody.custody_gen = custody_gen;
        let _ = st.install_screen(ActiveScreenSessionRuntime {
            replacement: None,
            custody_gen,
            session_id: session_id.to_owned(),
            binding_token: "0123456789abcdef0123456789abcdef".into(),
            peer_daemon_id: None,
            peer_label: "a05-viewer".into(),
            role: "host".into(),
            source_mode: "synthetic".into(),
            allow_input: true,
            local_addr: "127.0.0.1:0".into(),
            peer_addr: Arc::new(Mutex::new(None)),
            connected: Arc::new(AtomicBool::new(true)),
            running: Arc::new(AtomicBool::new(true)),
            stats,
            flight: None,
            supervisor,
        });
    }

    fn replace_request(
        sid: &str,
        advert: &ViewerEndpointAdvertisement,
        token: &str,
    ) -> SeatRequest {
        SeatRequest::ReplaceScreenSession {
            session_id: sid.into(),
            pair_generation: 2,
            peer_daemon_id: None,
            viewer_node_id: advert.control_node_id.to_hex(),
            viewer_media_node_id: advert.media_node_id.to_hex(),
            session_binding_token: token.into(),
            pin_scheme: ACTIVE_PIN_SCHEME,
            direction: ScreenDialDirection::ViewerDialsHost,
            control_candidates: Vec::new(),
            media_candidates: Vec::new(),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn viewer_first_replacement_wakes_live_host_and_proves_both_new_legs() {
        let _serial = media_lock().lock().await;
        let host = test_seat("replace-host", None);
        let viewer = test_seat("replace-viewer", None);
        let sid = "replace-live";
        let direction = ScreenDialDirection::ViewerDialsHost;
        let n = negotiate(&viewer, &host, sid, direction, false).await;
        let (old_control, old_media) = dial_raw_legs(&n.transport, &n.grant).await;
        let provider = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                {
                    let st = host.svc.state.lock().await;
                    let active = st.active_screen.as_ref().unwrap();
                    if active.connected.load(Ordering::Acquire) {
                        break active.replacement.clone().unwrap();
                    }
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let (transport, advert) =
            PinnedViewerTransport::bind_for_direction(LOOPBACK, direction).unwrap();
        let token = generate_session_binding_token().unwrap();
        let req = replace_request(sid, &advert, &token);
        let SeatResponse::ScreenReplaceAnswer { answer } =
            host.svc.handle_request(req.clone()).await
        else {
            panic!("live replacement refused");
        };
        assert_eq!(answer.pair_generation, 2);
        assert_ne!(answer.host_node_id, n.answer.host_node_id);
        assert_ne!(
            Some(&answer.host_media_node_id),
            n.answer.host_media_node_id.as_ref()
        );
        assert_ne!(
            answer.control_candidates[0].addr,
            n.grant.control_candidates[0].addr
        );
        assert_ne!(
            answer.media_candidates[0].addr,
            n.grant.media_candidates[0].addr
        );
        assert!(matches!(
            host.svc.handle_request(req).await,
            SeatResponse::Error { .. }
        ));
        let grant = ViewerSessionGrant {
            host_node_id: answer.host_node_id,
            host_media_node_id: Some(answer.host_media_node_id),
            control_candidates: answer.control_candidates,
            media_candidates: answer.media_candidates,
            session_binding_token: token,
            ..n.grant
        };
        let (control, media) = dial_raw_legs(&transport, &grant).await;
        assert!(
            wait_until(Duration::from_secs(3), || provider.lock().installed == 2
                && old_control.is_closed()
                && old_media.is_closed())
            .await
        );
        assert_eq!(
            old_control.close_disposition(),
            plugged_in_transport::SessionCloseDisposition::Superseded
        );
        assert!(!control.is_closed() && !media.is_closed());
        stop_screen(&host, sid).await;
        stop_screen(&viewer, sid).await;
    }

    async fn replacement_fixture(tag: &str) -> (TestSeat, Arc<SeatHostReplacementProvider>) {
        let seat = test_seat(tag, None);
        let (tx, mut rx) = watch::channel(false);
        let task = tokio::spawn(async move { wait_for_shutdown(&mut rx).await });
        install_test_host_screen(
            &seat.svc,
            "active",
            Arc::new(PinnedHostStats::new()),
            tx,
            task,
            None,
            None,
        )
        .await;
        let provider = {
            let mut st = seat.svc.state.lock().await;
            let active = st.active_screen.as_mut().unwrap();
            let provider = Arc::new(SeatHostReplacementProvider::new(
                &host_offer("active"),
                active.custody_gen,
                true,
                None,
            ));
            active.peer_daemon_id = Some("owner".into());
            active.replacement = Some(provider.clone());
            st.custody.host_providers = vec![Arc::downgrade(&provider)];
            provider
        };
        (seat, provider)
    }

    #[tokio::test]
    async fn replacement_rejects_bad_grants_and_cannot_cross_custody_fences() {
        let (_transport, advert) = PinnedViewerTransport::bind_for_direction(
            LOOPBACK,
            ScreenDialDirection::ViewerDialsHost,
        )
        .unwrap();
        let mut valid = replace_request(
            "active",
            &advert,
            &generate_session_binding_token().unwrap(),
        );
        if let SeatRequest::ReplaceScreenSession { peer_daemon_id, .. } = &mut valid {
            *peer_daemon_id = Some("owner".into());
        }
        for action in ["stop", "yield", "sleep", "lockdown", "fence"] {
            let (seat, provider) = replacement_fixture(&format!("replace-{action}")).await;
            let svc = &seat.svc;
            assert!(matches!(
                svc.handle_request(valid.clone()).await,
                SeatResponse::Error { .. }
            ));
            for case in 0..8 {
                let mut bad = valid.clone();
                let SeatRequest::ReplaceScreenSession {
                    session_id,
                    peer_daemon_id,
                    pair_generation,
                    viewer_node_id,
                    viewer_media_node_id,
                    session_binding_token,
                    ..
                } = &mut bad
                else {
                    unreachable!()
                };
                match case {
                    0 => *session_id = "other".into(),
                    1 => *peer_daemon_id = Some("other".into()),
                    2 => *pair_generation = 1,
                    3 => *pair_generation = 3,
                    4 => *viewer_node_id = "z".repeat(64),
                    5 => viewer_media_node_id.clear(),
                    6 => session_binding_token.clear(),
                    _ => *session_binding_token = host_offer("active").session_binding_token,
                }
                assert!(matches!(
                    svc.dispatch_request(bad, true).await,
                    SeatResponse::Error { .. }
                ));
                assert_eq!(provider.lock().last_offered, 1);
                assert!(
                    svc.verify_same_generation_grant("active", provider.custody_generation)
                        .await
                        .is_ok()
                );
            }
            match action {
                "stop" => stop_screen(&seat, "active").await,
                "yield" => {
                    svc.handle_request(SeatRequest::Yield).await;
                }
                "sleep" => svc.shutdown_active().await,
                "lockdown" => {
                    stop_message(&seat, None).await;
                }
                _ => {
                    svc.state.lock().await.custody.fence_all();
                }
            }
            tokio::time::timeout(Duration::from_secs(1), provider.cancelled())
                .await
                .unwrap();
            assert!(matches!(
                svc.dispatch_request(valid.clone(), true).await,
                SeatResponse::Error { .. }
            ));
            assert!(provider.lock().pending.is_none());
            svc.shutdown_active().await;
        }
    }

    #[tokio::test]
    async fn dropping_or_revoking_replacement_closes_both_candidate_peers() {
        for revoke in [false, true] {
            let (seat, provider) = replacement_fixture("replace-abort").await;
            let (_transport, advert) = PinnedViewerTransport::bind_for_direction(
                LOOPBACK,
                ScreenDialDirection::ViewerDialsHost,
            )
            .unwrap();
            let mut req = replace_request(
                "active",
                &advert,
                &generate_session_binding_token().unwrap(),
            );
            if let SeatRequest::ReplaceScreenSession { peer_daemon_id, .. } = &mut req {
                *peer_daemon_id = Some("owner".into());
            }
            assert!(matches!(
                seat.svc.dispatch_request(req, true).await,
                SeatResponse::ScreenReplaceAnswer { .. }
            ));
            let (control, media) = provider
                .lock()
                .pending
                .as_ref()
                .unwrap()
                .legs
                .peer_handles();
            let mut establishing = provider.establish_replacement(ReplacementPairRequest {
                session_id: "active".into(),
                custody_generation: provider.custody_generation,
                next_pair_generation: 2,
                attempt: 1,
                max_attempts: 1,
                deadline: Duration::from_secs(5),
                failure_kind: plugged_in_session::LegFailureKind::PeerSuperseded,
            });
            tokio::select! {
                biased;
                _ = &mut establishing => panic!("unexpected handoff without viewer"),
                () = std::future::ready(()) => {}
            }
            assert!(provider.lock().pending.is_none());
            if revoke {
                stop_screen(&seat, "active").await;
                assert!(matches!(
                    establishing.await,
                    Err(RecoveryError::Terminal(_))
                ));
            } else {
                drop(establishing);
            }
            for peer in [control, media] {
                assert!(
                    tokio::time::timeout(Duration::from_secs(1), peer.accept())
                        .await
                        .unwrap()
                        .unwrap()
                        .is_none()
                );
            }
            seat.svc.shutdown_active().await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn failed_replacement_attempt_rolls_back_and_allows_fresh_same_generation_retry() {
        let (seat, provider) = replacement_fixture("replace-retry").await;
        let direction = ScreenDialDirection::ViewerDialsHost;
        let (_t1, advert1) =
            PinnedViewerTransport::bind_for_direction(LOOPBACK, direction).unwrap();
        let token1 = generate_session_binding_token().unwrap();
        let mut req1 = replace_request("active", &advert1, &token1);
        if let SeatRequest::ReplaceScreenSession { peer_daemon_id, .. } = &mut req1 {
            *peer_daemon_id = Some("owner".into());
        }
        assert!(matches!(
            seat.svc.dispatch_request(req1.clone(), true).await,
            SeatResponse::ScreenReplaceAnswer { .. }
        ));
        // Simulate a 5 s per-attempt dial timeout (no viewer dial) dropping the future.
        let timed_out = tokio::time::timeout(
            Duration::from_millis(40),
            provider.establish_replacement(ReplacementPairRequest {
                session_id: "active".into(),
                custody_generation: provider.custody_generation,
                next_pair_generation: 2,
                attempt: 1,
                max_attempts: 6,
                deadline: Duration::from_secs(5),
                failure_kind: plugged_in_session::LegFailureKind::Both,
            }),
        )
        .await;
        assert!(timed_out.is_err());
        assert_eq!(provider.lock().last_offered, 1);
        // Replaying the burned token/pins from attempt 1 must still fail closed.
        assert!(matches!(
            seat.svc.dispatch_request(req1, true).await,
            SeatResponse::Error { .. }
        ));
        // A second attempt for generation 2 with fresh pins and token must succeed.
        let (t2, advert2) = PinnedViewerTransport::bind_for_direction(LOOPBACK, direction).unwrap();
        let token2 = generate_session_binding_token().unwrap();
        let mut req2 = replace_request("active", &advert2, &token2);
        if let SeatRequest::ReplaceScreenSession { peer_daemon_id, .. } = &mut req2 {
            *peer_daemon_id = Some("owner".into());
        }
        let SeatResponse::ScreenReplaceAnswer { answer } =
            seat.svc.dispatch_request(req2, true).await
        else {
            panic!("fresh retry for generation 2 refused");
        };
        assert_eq!(answer.pair_generation, 2);
        let grant = ViewerSessionGrant {
            session_id: "active".into(),
            host_label: "replace-retry".into(),
            host_node_id: answer.host_node_id,
            host_media_node_id: Some(answer.host_media_node_id),
            pin_scheme: answer.pin_scheme,
            direction,
            permissions: ScreenPermission::ViewOnly,
            control_candidates: answer.control_candidates,
            media_candidates: answer.media_candidates,
            session_binding_token: token2,
            expires_at_unix_s: u64::MAX,
            ..ViewerSessionGrant::default()
        };
        let (host_res, (viewer_ctrl, viewer_media)) = tokio::join!(
            provider.establish_replacement(ReplacementPairRequest {
                session_id: "active".into(),
                custody_generation: provider.custody_generation,
                next_pair_generation: 2,
                attempt: 2,
                max_attempts: 6,
                deadline: Duration::from_secs(5),
                failure_kind: plugged_in_session::LegFailureKind::Both,
            }),
            dial_raw_legs(&t2, &grant),
        );
        let replaced = host_res.expect("fresh retry establish should succeed");
        assert_eq!(replaced.pair_generation, 2);
        assert_eq!(provider.lock().installed, 2);
        assert!(!viewer_ctrl.is_closed() && !viewer_media.is_closed());
        seat.svc.shutdown_active().await;
    }

    #[tokio::test]
    async fn a06_only_the_live_host_grant_can_replace_a_pair() {
        let dir = std::env::temp_dir().join(format!("pi-a06-{}", std::process::id()));
        let lease = SeatLease::acquire_in(&dir, "test-a06").expect("seat lease");
        let svc = SeatService::new(lease, loopback_opts());
        let (tx, mut rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let _ = rx.changed().await;
        });
        install_test_host_screen(
            &svc,
            "active",
            Arc::new(PinnedHostStats::new()),
            tx.clone(),
            task,
            None,
            None,
        )
        .await;
        {
            let mut st = svc.state.lock().await;
            let generation = st.active_screen.as_ref().unwrap().custody_gen;
            assert!(
                st.verify_same_generation_grant("active", generation)
                    .is_ok()
            );
            assert!(
                st.verify_same_generation_grant("other", generation)
                    .is_err()
            );
            assert!(
                st.verify_same_generation_grant("active", generation + 1)
                    .is_err()
            );
            st.active_screen.as_mut().unwrap().role = "viewer".into();
            assert!(
                st.verify_same_generation_grant("active", generation)
                    .is_err()
            );
            st.active_screen.as_mut().unwrap().role = "host".into();
            // The same watermark is raised for sleep and seat-wide lockdown.
            st.custody.fence_all();
            assert!(
                st.verify_same_generation_grant("active", generation)
                    .is_err()
            );
            tx.send_replace(true);
            assert!(
                st.verify_same_generation_grant("active", generation)
                    .is_err()
            );
        }
        svc.shutdown_active().await;
        assert!(svc.verify_same_generation_grant("active", 1).await.is_err());
        drop(svc);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a06_replacement_waits_for_seat_custody_and_lockdown_cancels_both_peers() {
        use plugged_in_session::{
            GrantCheckOutcome, LegFailureKind, RecoveryError, ReplacementPairRequest,
            SameGrantReplacementCoordinator,
        };
        use tokio::time::timeout;

        let seat = test_seat("a06-lockdown", None);
        let (tx, mut rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let _ = rx.changed().await;
        });
        install_test_host_screen(
            &seat.svc,
            "active",
            Arc::new(PinnedHostStats::new()),
            tx,
            task,
            None,
            None,
        )
        .await;
        let state = seat.svc.state.lock().await;
        let generation = state.active_screen.as_ref().unwrap().custody_gen;
        let svc = seat.svc.clone();
        let (events, mut checks) = tokio::sync::mpsc::unbounded_channel();
        let coordinator = SameGrantReplacementCoordinator::new(
            "active".into(),
            generation,
            move |id, generation| {
                let svc = svc.clone();
                let id = id.to_owned();
                let events = events.clone();
                async move {
                    events.send("checking").unwrap();
                    match svc.verify_same_generation_grant(&id, generation).await {
                        Ok(()) => {
                            events.send("valid").unwrap();
                            GrantCheckOutcome::Valid
                        }
                        Err(reason) => {
                            events.send("revoked").unwrap();
                            GrantCheckOutcome::Revoked(reason)
                        }
                    }
                }
            },
        );
        let request = ReplacementPairRequest {
            session_id: "active".into(),
            custody_generation: generation,
            next_pair_generation: 2,
            attempt: 1,
            max_attempts: 6,
            deadline: Duration::from_secs(5),
            failure_kind: LegFailureKind::Both,
        };
        let host = coordinator.host_provider();
        let viewer = coordinator.viewer_provider();
        let host_request = request.clone();
        let waiting = tokio::spawn(async move { host.establish_replacement(host_request).await });
        let budget = Duration::from_secs(1);
        assert_eq!(
            timeout(budget, checks.recv()).await.unwrap(),
            Some("checking")
        );
        assert!(!waiting.is_finished());
        drop(state);
        assert_eq!(timeout(budget, checks.recv()).await.unwrap(), Some("valid"));

        // The host is parked in rendezvous. Lockdown fences the grant under
        // the same mutex the viewer is already queued on.
        let mut state = seat.svc.state.lock().await;
        let joining = tokio::spawn(async move { viewer.establish_replacement(request).await });
        assert_eq!(
            timeout(budget, checks.recv()).await.unwrap(),
            Some("checking")
        );
        state.custody.fence_all();
        drop(state);
        timeout(budget, async {
            assert_eq!(checks.recv().await, Some("revoked"));
            for peer in [joining, waiting] {
                assert!(matches!(
                    peer.await.unwrap(),
                    Err(RecoveryError::Terminal(_))
                ));
            }
            coordinator.host_provider().cancelled().await;
        })
        .await
        .expect("lockdown must wake both peers without waiting for the dial deadline");
        assert!(coordinator.last_binding_digest().is_none());
        seat.svc.shutdown_active().await;
    }

    /// Tier A `A05`: a wedged Seat host task (both abortable-on-timeout and truly unabortable /
    /// detached inside a blocking call) must complete `StopScreenSession` within `<= 3 s`,
    /// ALWAYS run the `display_mode::restore_if_unchanged` hook outside the child task within
    /// `< 2.0 s` (Blocker 4), release held input via fallback, and report the abandoned worker
    /// with age in both the stop response and `Status.recent_logs`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn a05_wedged_seat_host_task_stops_within_3s_restores_display_and_releases_input() {
        for detached_mode in [false, true] {
            let tag = if detached_mode {
                "a05-detached"
            } else {
                "a05-aborted"
            };
            let dir = std::env::temp_dir().join(format!("pi-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let lease = SeatLease::acquire_in(&dir, &format!("test-{tag}")).expect("seat lease");
            let restore_calls = Arc::new(AtomicUsize::new(0));
            let restore_at: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
            let hook_calls = Arc::clone(&restore_calls);
            let hook_at = Arc::clone(&restore_at);
            let restore_hook: DisplayRestoreHook = Arc::new(move || {
                hook_calls.fetch_add(1, Ordering::AcqRel);
                *hook_at
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now());
            });
            let svc = Arc::new(
                SeatService::new(lease, loopback_opts())
                    .with_display_restore_hook(Arc::clone(&restore_hook)),
            );

            // Simulate a key held on the embedder injector that the wedged host task never drops.
            let injector_state = Arc::new(Mutex::new(InjectorState::default()));
            let fallback = InputReleaseFallback::new(
                Arc::clone(&svc.resource_fence),
                Arc::default(),
                1,
                Arc::default(),
            );
            let mut tracked =
                fallback.install(Box::new(RecordingInjector(Arc::clone(&injector_state))));
            let key_down = InputEvent::new(1, 100, InputKind::KeyDown, 0x04, 0, 0);
            tracked.inject(&key_down).expect("inject key down");
            assert!(
                injector_state
                    .lock()
                    .expect("injector")
                    .held
                    .contains(&0x04)
            );

            let (shutdown_tx, _shutdown_rx) = watch::channel(false);
            let (unblock_tx, unblock_rx) = std::sync::mpsc::channel::<()>();
            let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
            let task = if detached_mode {
                // Blocks a Tokio worker thread synchronously so neither shutdown_tx nor abort()
                // can cancel it before SCREEN_TASK_STOP_BUDGET + SCREEN_TASK_ABORT_GRACE.
                tokio::spawn(async move {
                    let _ = started_tx.send(());
                    let _ = unblock_rx.recv_timeout(Duration::from_secs(10));
                    drop(tracked);
                })
            } else {
                // Ignores shutdown_tx, so Seat must abort it at SCREEN_TASK_STOP_BUDGET.
                tokio::spawn(async move {
                    let _ = started_tx.send(());
                    let _keep = tracked;
                    std::future::pending::<()>().await;
                })
            };
            started_rx.await.expect("wedged task started");
            tokio::time::sleep(Duration::from_millis(25)).await;

            let sid = if detached_mode {
                "a05-host-detached"
            } else {
                "a05-host-aborted"
            };
            let session_gen = svc.resource_fence.activate_host_session();
            install_test_host_screen(
                &svc,
                sid,
                Arc::new(PinnedHostStats::new()),
                shutdown_tx,
                task,
                Some(SessionDisplayRestore::new(
                    restore_hook,
                    Arc::clone(&svc.resource_fence),
                    session_gen,
                )),
                Some(fallback),
            )
            .await;

            let start = Instant::now();
            let resp = svc
                .handle_request(SeatRequest::StopScreenSession {
                    session_id: Some(sid.into()),
                })
                .await;
            let elapsed = start.elapsed();

            // 1. Bounded stop <= 3 s (waited at least the 1.2 s task stop budget).
            assert!(
                elapsed >= SCREEN_TASK_STOP_BUDGET,
                "detached_mode={detached_mode}: stopped too early ({elapsed:?})"
            );
            assert!(
                elapsed <= Duration::from_secs(3),
                "detached_mode={detached_mode}: Seat stop exceeded 3 s bound ({elapsed:?})"
            );

            // 2. Display restore hook ALWAYS ran outside the wedged child task in < 2.0 s.
            assert_eq!(
                restore_calls.load(Ordering::Acquire),
                1,
                "detached_mode={detached_mode}: restore_if_unchanged hook must execute once"
            );
            let restore_elapsed = restore_at
                .lock()
                .expect("restore_at")
                .expect("restore timestamp")
                .saturating_duration_since(start);
            assert!(
                restore_elapsed < Duration::from_secs(2),
                "detached_mode={detached_mode}: display restore took {restore_elapsed:?} (>= 2.0 s)"
            );

            // 3. Fallback input release cleared the held key before Seat returned.
            {
                let inj = injector_state.lock().expect("injector");
                assert!(
                    inj.held.is_empty(),
                    "detached_mode={detached_mode}: held keys must be released on stop"
                );
                assert!(
                    inj.release_all_calls >= 1,
                    "detached_mode={detached_mode}: fallback release_all must run"
                );
            }

            // 4. Stop response and Status honestly report the faulted/abandoned worker with age.
            let SeatResponse::Ok { message } = resp else {
                panic!("detached_mode={detached_mode}: unexpected stop response: {resp:?}");
            };
            assert!(
                message.contains("fault") && !message.contains("cleanly"),
                "detached_mode={detached_mode}: stop message must report fault: {message}"
            );
            assert!(
                message.contains("plugged-in-seat-screen-task") && message.contains("(age "),
                "detached_mode={detached_mode}: stop message missing worker name/age: {message}"
            );

            let faults = svc.screen_teardown_faults().await;
            let fault = faults
                .iter()
                .find(|f| f.session_id == sid && f.name == "plugged-in-seat-screen-task")
                .expect("fault recorded for wedged screen task");
            assert_eq!(fault.detached, detached_mode);
            assert!(
                fault.age >= SCREEN_TASK_STOP_BUDGET,
                "fault age {:?} must reflect worker lifetime",
                fault.age
            );

            let SeatResponse::Status { descriptor } = svc.handle_request(SeatRequest::Status).await
            else {
                panic!("status request failed");
            };
            assert!(descriptor.active_screen_session.is_none());
            assert!(
                descriptor.recent_logs.iter().any(|line| line.contains(sid)
                    && line.contains("plugged-in-seat-screen-task")
                    && line.contains("(age ")),
                "Status recent_logs must surface abandoned worker fault: {:?}",
                descriptor.recent_logs
            );

            drop(unblock_tx);
            drop(svc);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// Tier A `A05`: `shutdown_active()` completes within `<= 3 s` even when a screen host task
    /// is wedged, runs display restore exactly once, and propagates an abandoned
    /// `plugged-in-screen-host` encoder worker fault with its age into `Status`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a05_seat_shutdown_active_and_abandoned_host_worker_surface_faults_within_3s() {
        let dir = std::env::temp_dir().join(format!("pi-a05-shutdown-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let lease = SeatLease::acquire_in(&dir, "test-a05-shutdown").expect("seat lease");
        let restore_calls = Arc::new(AtomicUsize::new(0));
        let hook_calls = Arc::clone(&restore_calls);
        let restore_hook: DisplayRestoreHook = Arc::new(move || {
            hook_calls.fetch_add(1, Ordering::AcqRel);
        });
        let svc = Arc::new(
            SeatService::new(lease, loopback_opts())
                .with_display_restore_hook(Arc::clone(&restore_hook)),
        );

        let stats = Arc::new(PinnedHostStats::new());
        let task_stats = Arc::clone(&stats);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let _ = shutdown_rx.changed().await;
            // Simulate run_pinned_host_streamer detaching a wedged encoder thread at teardown.
            task_stats
                .last_abandoned_worker_age_ms
                .store(1_750, Ordering::Release);
            task_stats.abandoned_workers.fetch_add(1, Ordering::AcqRel);
        });

        let session_gen = svc.resource_fence.activate_host_session();
        install_test_host_screen(
            &svc,
            "a05-host-encoder-abandoned",
            stats,
            shutdown_tx,
            task,
            Some(SessionDisplayRestore::new(
                restore_hook,
                Arc::clone(&svc.resource_fence),
                session_gen,
            )),
            None,
        )
        .await;

        let start = Instant::now();
        svc.shutdown_active().await;
        let elapsed = start.elapsed();

        assert!(
            elapsed <= Duration::from_secs(3),
            "shutdown_active exceeded 3 s bound: {elapsed:?}"
        );
        assert_eq!(
            restore_calls.load(Ordering::Acquire),
            1,
            "shutdown_active must run display restore once without double-waiting"
        );

        let faults = svc.screen_teardown_faults().await;
        let enc_fault = faults
            .iter()
            .find(|f| {
                f.session_id == "a05-host-encoder-abandoned" && f.name == "plugged-in-screen-host"
            })
            .expect("abandoned encoder worker fault must be recorded");
        assert!(enc_fault.detached);
        assert_eq!(enc_fault.age, Duration::from_millis(1_750));

        let SeatResponse::Status { descriptor } = svc.handle_request(SeatRequest::Status).await
        else {
            panic!("status request failed");
        };
        assert!(
            descriptor.recent_logs.iter().any(|line| {
                line.contains("a05-host-encoder-abandoned")
                    && line.contains("plugged-in-screen-host")
                    && line.contains("age 1750 ms")
            }),
            "Status recent_logs must surface abandoned encoder worker: {:?}",
            descriptor.recent_logs
        );

        drop(svc);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Test injector covering all 3 Blocker 2 failure modes: blocking `release_all()`,
    /// returning `Err`, and returning `Ok(())` while leaving dirty releases pending.
    enum FallbackFaultInjectorMode {
        BlockRelease(Mutex<Option<std::sync::mpsc::Receiver<()>>>),
        ReturnErr,
        LeaveDirtyAfterOk,
    }

    struct FallbackFaultInjector(FallbackFaultInjectorMode);

    impl InputInjector for FallbackFaultInjector {
        fn inject(&mut self, _event: &InputEvent) -> Result<(), PlatformError> {
            Ok(())
        }

        fn warp_normalized(&mut self, _norm_x: f64, _norm_y: f64) -> Result<(), PlatformError> {
            Ok(())
        }

        fn release_all(&mut self, key_state: &mut ReceiverKeyState) -> Result<(), PlatformError> {
            match &self.0 {
                FallbackFaultInjectorMode::BlockRelease(rx_slot) => {
                    if let Some(rx) = rx_slot
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take()
                    {
                        let _ = rx.recv_timeout(Duration::from_secs(10));
                    }
                    key_state.release_all(|_| {});
                    Ok(())
                }
                FallbackFaultInjectorMode::ReturnErr => Err(PlatformError::Unavailable(
                    "synthetic fallback release error".into(),
                )),
                FallbackFaultInjectorMode::LeaveDirtyAfterOk => {
                    // Fail OS key-up inside `try_release_all` so dirty releases stay pending,
                    // yet return `Ok(())` from `release_all`.
                    let _ = key_state.try_release_all(|_| Err(()));
                    Ok(())
                }
            }
        }
    }

    /// F-13 Blocker 2: fallback input release runs bounded off-thread concurrently with display
    /// restore and records explicit faults for blocking (`TimedOut`), `Err` (`Failed`), and
    /// dirty-remaining (`Incomplete`) outcomes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn a05_seat_fallback_release_bounded_and_distinguishes_block_err_and_incomplete() {
        for case in ["block", "err", "incomplete"] {
            let dir = std::env::temp_dir().join(format!("pi-b2-{case}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let lease = SeatLease::acquire_in(&dir, &format!("test-b2-{case}")).expect("lease");
            let restore_calls = Arc::new(AtomicUsize::new(0));
            let hook_calls = Arc::clone(&restore_calls);
            let restore_hook: DisplayRestoreHook = Arc::new(move || {
                hook_calls.fetch_add(1, Ordering::AcqRel);
            });
            let svc = Arc::new(
                SeatService::new(lease, loopback_opts())
                    .with_display_restore_hook(Arc::clone(&restore_hook)),
            );

            let (unblock_tx, unblock_rx) = std::sync::mpsc::channel::<()>();
            let injector = match case {
                "block" => FallbackFaultInjector(FallbackFaultInjectorMode::BlockRelease(
                    Mutex::new(Some(unblock_rx)),
                )),
                "err" => FallbackFaultInjector(FallbackFaultInjectorMode::ReturnErr),
                _ => FallbackFaultInjector(FallbackFaultInjectorMode::LeaveDirtyAfterOk),
            };
            let fallback = InputReleaseFallback::new(
                Arc::clone(&svc.resource_fence),
                Arc::default(),
                1,
                Arc::default(),
            );
            let mut tracked = fallback.install(Box::new(injector));
            let key_down = InputEvent::new(1, 100, InputKind::KeyDown, 0x04, 1, 0);
            tracked.inject(&key_down).expect("inject key down");

            // Task exits cleanly on shutdown WITHOUT calling release_all so fallback must run.
            let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
            let task = tokio::spawn(async move {
                let _keep = tracked;
                let _ = shutdown_rx.changed().await;
            });

            let sid = format!("b2-{case}");
            let session_gen = svc.resource_fence.activate_host_session();
            install_test_host_screen(
                &svc,
                &sid,
                Arc::new(PinnedHostStats::new()),
                shutdown_tx,
                task,
                Some(SessionDisplayRestore::new(
                    restore_hook,
                    Arc::clone(&svc.resource_fence),
                    session_gen,
                )),
                Some(fallback),
            )
            .await;

            let start = Instant::now();
            let resp = svc
                .handle_request(SeatRequest::StopScreenSession {
                    session_id: Some(sid.clone()),
                })
                .await;
            let elapsed = start.elapsed();

            assert!(
                elapsed <= Duration::from_secs(3),
                "{case}: stop exceeded 3 s bound ({elapsed:?})"
            );
            assert_eq!(
                restore_calls.load(Ordering::Acquire),
                1,
                "{case}: display restore must run concurrently even when fallback fails/blocks"
            );
            let SeatResponse::Ok { message } = resp else {
                panic!("{case}: unexpected response: {resp:?}");
            };
            assert!(
                message.contains("fault") && !message.contains("cleanly"),
                "{case}: stop response must report fault, not clean: {message}"
            );

            let faults = svc.screen_teardown_faults().await;
            let inj_fault = faults
                .iter()
                .find(|f| f.session_id == sid && f.name == "plugged-in-seat-input-injector")
                .unwrap_or_else(|| panic!("{case}: missing injector fault in {faults:?}"));
            match case {
                "block" => {
                    assert!(inj_fault.detached, "blocking release must be detached");
                    assert!(
                        inj_fault.detail.contains("still running")
                            || inj_fault.detail.contains("detached"),
                        "{}",
                        inj_fault.detail
                    );
                    assert_eq!(svc.resource_fence.abandoned_input_ops(), 1);
                    drop(unblock_tx);
                    // Wait for RAII OpGuard to decrement abandoned_input_ops once unblocked.
                    let deadline = Instant::now() + Duration::from_secs(2);
                    while svc.resource_fence.abandoned_input_ops() > 0 && Instant::now() < deadline
                    {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    assert_eq!(svc.resource_fence.abandoned_input_ops(), 0);
                }
                "err" => {
                    assert!(!inj_fault.detached);
                    assert!(
                        inj_fault.detail.contains("failed")
                            && inj_fault
                                .detail
                                .contains("synthetic fallback release error"),
                        "{}",
                        inj_fault.detail
                    );
                    drop(unblock_tx);
                }
                _ => {
                    assert!(!inj_fault.detached);
                    assert!(
                        inj_fault.detail.contains("incomplete")
                            && inj_fault.detail.contains("dirty_keys=1"),
                        "{}",
                        inj_fault.detail
                    );
                    drop(unblock_tx);
                }
            }

            drop(svc);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// Injector whose `inject()` blocks on a channel on the first call, then records any later
    /// calls so Blocker 3 tests can prove late unblocked calls are fenced out.
    struct WedgedInjectTestInjector {
        entered_tx: Mutex<Option<std::sync::mpsc::Sender<()>>>,
        unblock_rx: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        post_wedge_injects: Arc<AtomicUsize>,
        post_wedge_releases: Arc<AtomicUsize>,
        wedged_done: Arc<AtomicBool>,
    }

    impl InputInjector for WedgedInjectTestInjector {
        fn inject(&mut self, _event: &InputEvent) -> Result<(), PlatformError> {
            if let Some(tx) = self
                .entered_tx
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
            {
                let _ = tx.send(());
                if let Some(rx) = self
                    .unblock_rx
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                {
                    let _ = rx.recv_timeout(Duration::from_secs(10));
                }
                self.wedged_done.store(true, Ordering::Release);
                return Ok(());
            }
            self.post_wedge_injects.fetch_add(1, Ordering::AcqRel);
            Ok(())
        }

        fn warp_normalized(&mut self, _norm_x: f64, _norm_y: f64) -> Result<(), PlatformError> {
            Ok(())
        }

        fn release_all(&mut self, _key_state: &mut ReceiverKeyState) -> Result<(), PlatformError> {
            self.post_wedge_releases.fetch_add(1, Ordering::AcqRel);
            Ok(())
        }
    }

    /// F-13 Blocker 3: wedged session A (separately inside injection and display restore)
    /// blocks conflicting admission while actively wedged, decrements its abandoned-op counter
    /// on unblock, and fences any late injection/release/restore so successor session B's input
    /// and display remain untouched.
    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn a05_late_wedged_session_a_never_clobbers_successor_session_b() {
        // --- Part 1: Wedged inside `inject()` ---
        {
            let dir = std::env::temp_dir().join(format!("pi-b3-inj-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let lease = SeatLease::acquire_in(&dir, "test-b3-inj").expect("lease");
            let b_state = Arc::new(Mutex::new(InjectorState::default()));
            let b_factory_state = Arc::clone(&b_state);
            let svc = Arc::new(
                SeatService::new(lease, loopback_opts()).with_custom_injector_factory(Arc::new(
                    move || Box::new(RecordingInjector(Arc::clone(&b_factory_state))),
                )),
            );

            let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
            let (unblock_tx, unblock_rx) = std::sync::mpsc::channel::<()>();
            let post_wedge_injects = Arc::new(AtomicUsize::new(0));
            let post_wedge_releases = Arc::new(AtomicUsize::new(0));
            let wedged_done = Arc::new(AtomicBool::new(false));

            let fallback_a = InputReleaseFallback::new(
                Arc::clone(&svc.resource_fence),
                Arc::default(),
                1,
                Arc::default(),
            );
            let mut tracked_a = fallback_a.install(Box::new(WedgedInjectTestInjector {
                entered_tx: Mutex::new(Some(entered_tx)),
                unblock_rx: Mutex::new(Some(unblock_rx)),
                post_wedge_injects: Arc::clone(&post_wedge_injects),
                post_wedge_releases: Arc::clone(&post_wedge_releases),
                wedged_done: Arc::clone(&wedged_done),
            }));

            let (late_done_tx, late_done_rx) = std::sync::mpsc::channel::<()>();
            let (shutdown_tx, _shutdown_rx) = watch::channel(false);
            let task_a = tokio::task::spawn_blocking(move || {
                let ev1 = InputEvent::new(1, 100, InputKind::KeyDown, 0x04, 1, 0);
                let _ = tracked_a.inject(&ev1);
                // Once unblocked after session A stopped, attempt stale inject + release_all.
                let ev2 = InputEvent::new(2, 200, InputKind::KeyDown, 0x05, 1, 0);
                let _ = tracked_a.inject(&ev2);
                let mut ks = ReceiverKeyState::default();
                let _ = tracked_a.release_all(&mut ks);
                let _ = late_done_tx.send(());
            });
            entered_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("session A entered inject()");

            let gen_a = svc.resource_fence.activate_host_session();
            let _ = gen_a;
            install_test_host_screen(
                &svc,
                "b3-session-a",
                Arc::new(PinnedHostStats::new()),
                shutdown_tx,
                task_a,
                None,
                Some(fallback_a),
            )
            .await;

            // Stop A while wedged in inject() -> Busy fault + abandoned_input_ops == 1.
            let _ = svc
                .handle_request(SeatRequest::StopScreenSession {
                    session_id: Some("b3-session-a".into()),
                })
                .await;
            assert_eq!(svc.resource_fence.abandoned_input_ops(), 1);

            // Attempt to admit interactive Session B while A is still wedged -> rejected.
            let mut offer_b = host_offer("b3-session-b");
            offer_b.permissions = ScreenPermission::Interactive;
            offer_b.allow_input = true;
            let resp_refused = svc
                .handle_request(SeatRequest::AcceptScreenOffer {
                    offer: offer_b.clone(),
                    peer_daemon_id: None,
                })
                .await;
            assert_eq!(
                error_code(&resp_refused),
                "resource_wedged",
                "{resp_refused:?}"
            );

            // Unblock A -> RAII guard clears abandoned_input_ops, and A's late inject/release are
            // fenced out so zero post-wedge OS calls occur.
            let _ = unblock_tx.send(());
            late_done_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("late A calls completed");
            assert!(wedged_done.load(Ordering::Acquire));
            assert_eq!(svc.resource_fence.abandoned_input_ops(), 0);
            assert_eq!(
                post_wedge_injects.load(Ordering::Acquire),
                0,
                "revoked session A must not inject after unblocking"
            );
            assert_eq!(
                post_wedge_releases.load(Ordering::Acquire),
                0,
                "closed session A must not call release_all after unblocking"
            );

            // Now Session B is admitted cleanly and its input state is untouched.
            let resp_b = svc
                .handle_request(SeatRequest::AcceptScreenOffer {
                    offer: offer_b,
                    peer_daemon_id: None,
                })
                .await;
            assert!(
                matches!(resp_b, SeatResponse::ScreenAnswer { .. }),
                "Session B must be admitted after A unblocks: {resp_b:?}"
            );
            assert!(b_state.lock().expect("b_state").held.is_empty());

            svc.shutdown_active().await;
            drop(svc);
            let _ = std::fs::remove_dir_all(&dir);
        }

        // --- Part 2: Wedged inside display restore + late unstarted restore fencing ---
        {
            let dir = std::env::temp_dir().join(format!("pi-b3-disp-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let lease = SeatLease::acquire_in(&dir, "test-b3-disp").expect("lease");
            let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
            let (unblock_tx, unblock_rx) = std::sync::mpsc::channel::<()>();
            let entered_slot = Arc::new(Mutex::new(Some(entered_tx)));
            let unblock_slot = Arc::new(Mutex::new(Some(unblock_rx)));
            let restore_calls = Arc::new(AtomicUsize::new(0));
            let hook_calls = Arc::clone(&restore_calls);
            let restore_hook: DisplayRestoreHook = Arc::new(move || {
                hook_calls.fetch_add(1, Ordering::AcqRel);
                if let Some(tx) = entered_slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                {
                    let _ = tx.send(());
                }
                if let Some(rx) = unblock_slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                {
                    let _ = rx.recv_timeout(Duration::from_secs(10));
                }
            });

            let svc = Arc::new(
                SeatService::new(lease, loopback_opts())
                    .with_display_restore_hook(Arc::clone(&restore_hook)),
            );

            let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
            let task_a = tokio::spawn(async move {
                let _ = shutdown_rx.changed().await;
            });
            let gen_a = svc.resource_fence.activate_host_session();
            install_test_host_screen(
                &svc,
                "b3-disp-a",
                Arc::new(PinnedHostStats::new()),
                shutdown_tx,
                task_a,
                Some(SessionDisplayRestore::new(
                    Arc::clone(&restore_hook),
                    Arc::clone(&svc.resource_fence),
                    gen_a,
                )),
                None,
            )
            .await;

            // Stop A -> restore blocks past 500 ms -> abandoned_display_ops == 1.
            let start = Instant::now();
            let _ = svc
                .handle_request(SeatRequest::StopScreenSession {
                    session_id: Some("b3-disp-a".into()),
                })
                .await;
            assert!(start.elapsed() <= Duration::from_secs(3));
            entered_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("restore hook entered");
            assert_eq!(svc.resource_fence.abandoned_display_ops(), 1);

            // While A's display restore is wedged, Session B admission must be rejected.
            let offer_b = host_offer("b3-disp-b");
            let resp_refused = svc
                .handle_request(SeatRequest::AcceptScreenOffer {
                    offer: offer_b.clone(),
                    peer_daemon_id: None,
                })
                .await;
            assert_eq!(
                error_code(&resp_refused),
                "resource_wedged",
                "{resp_refused:?}"
            );

            // Unblock A's display restore -> abandoned_display_ops drops back to 0.
            let _ = unblock_tx.send(());
            let deadline = Instant::now() + Duration::from_secs(2);
            while svc.resource_fence.abandoned_display_ops() > 0 && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(svc.resource_fence.abandoned_display_ops(), 0);

            // Session B is now admitted and advances `active_display_gen` past `gen_a`.
            let resp_b = svc
                .handle_request(SeatRequest::AcceptScreenOffer {
                    offer: offer_b,
                    peer_daemon_id: None,
                })
                .await;
            assert!(
                matches!(resp_b, SeatResponse::ScreenAnswer { .. }),
                "Session B must be admitted once A's restore unblocks: {resp_b:?}"
            );

            // A late unstarted SessionDisplayRestore carrying older `gen_a` must skip running
            // the hook so it never clobbers Session B's display mode!
            let calls_before = restore_calls.load(Ordering::Acquire);
            let stale_restore_a =
                SessionDisplayRestore::new(restore_hook, Arc::clone(&svc.resource_fence), gen_a);
            let outcome = stale_restore_a.run_once(DISPLAY_RESTORE_BUDGET).await;
            assert_eq!(outcome, RestoreOutcome::SkippedSuperseded);
            assert_eq!(
                restore_calls.load(Ordering::Acquire),
                calls_before,
                "stale session A restore must NOT run after session B started"
            );

            svc.shutdown_active().await;
            drop(svc);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// F-13 Blocker 4(a): cancelling/dropping the caller's `StopScreenSession` future right after
    /// Seat removes the active screen state must STILL run display restore (once, `< 2.0 s`) and
    /// fallback input release via the cancellation-independent cleanup supervisor.
    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn a05_cancelled_stop_future_still_completes_display_restore_and_fallback_once() {
        let dir = std::env::temp_dir().join(format!("pi-b4-cancel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let lease = SeatLease::acquire_in(&dir, "test-b4-cancel").expect("lease");
        let restore_calls = Arc::new(AtomicUsize::new(0));
        let restore_at: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
        let hook_calls = Arc::clone(&restore_calls);
        let hook_at = Arc::clone(&restore_at);
        let restore_hook: DisplayRestoreHook = Arc::new(move || {
            hook_calls.fetch_add(1, Ordering::AcqRel);
            *hook_at
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now());
        });
        let svc = Arc::new(
            SeatService::new(lease, loopback_opts())
                .with_display_restore_hook(Arc::clone(&restore_hook)),
        );

        let injector_state = Arc::new(Mutex::new(InjectorState::default()));
        let fallback = InputReleaseFallback::new(
            Arc::clone(&svc.resource_fence),
            Arc::default(),
            1,
            Arc::default(),
        );
        let mut tracked =
            fallback.install(Box::new(RecordingInjector(Arc::clone(&injector_state))));
        let key_down = InputEvent::new(1, 100, InputKind::KeyDown, 0x04, 1, 0);
        tracked.inject(&key_down).expect("inject key down");

        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let _keep = tracked;
            std::future::pending::<()>().await;
        });

        let session_gen = svc.resource_fence.activate_host_session();
        install_test_host_screen(
            &svc,
            "b4-cancelled-stop",
            Arc::new(PinnedHostStats::new()),
            shutdown_tx,
            task,
            Some(SessionDisplayRestore::new(
                restore_hook,
                Arc::clone(&svc.resource_fence),
                session_gen,
            )),
            Some(fallback),
        )
        .await;

        let start = Instant::now();
        let svc_stop = Arc::clone(&svc);
        let stop_handle = tokio::spawn(async move {
            svc_stop
                .handle_request(SeatRequest::StopScreenSession {
                    session_id: Some("b4-cancelled-stop".into()),
                })
                .await
        });

        // Wait until Seat removes the session from active_screen, then immediately cancel the
        // caller's stop future.
        let remove_deadline = Instant::now() + Duration::from_secs(1);
        while svc.state.lock().await.active_screen.is_some() && Instant::now() < remove_deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(svc.state.lock().await.active_screen.is_none());
        stop_handle.abort();
        let _ = stop_handle.await;

        // The cancellation-independent cleanup supervisor must still complete restore (< 2 s)
        // and fallback input release cleanly once.
        let wait_deadline = Instant::now() + Duration::from_millis(2_500);
        while restore_calls.load(Ordering::Acquire) == 0 && Instant::now() < wait_deadline {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(
            restore_calls.load(Ordering::Acquire),
            1,
            "display restore must still execute exactly once after stop future cancellation"
        );
        let restore_elapsed = restore_at
            .lock()
            .expect("restore_at")
            .expect("restore timestamp")
            .saturating_duration_since(start);
        assert!(
            restore_elapsed < Duration::from_secs(2),
            "display restore exceeded 2.0 s after stop cancellation ({restore_elapsed:?})"
        );
        {
            let inj = injector_state.lock().expect("injector");
            assert!(
                inj.held.is_empty(),
                "fallback release must still clear held keys"
            );
            assert!(inj.release_all_calls >= 1);
        }
        let fault_deadline = Instant::now() + Duration::from_secs(1);
        while svc.screen_teardown_faults().await.is_empty() && Instant::now() < fault_deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let faults = svc.screen_teardown_faults().await;
        assert!(
            faults
                .iter()
                .any(|f| f.session_id == "b4-cancelled-stop"
                    && f.name == "plugged-in-seat-screen-task"),
            "cancelled stop supervisor must still persist task fault: {faults:?}"
        );

        drop(svc);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// F-13 Blocker 5: `shutdown_active()` bounds a pending KVM shutdown future under the shared
    /// `<= 3 s` deadline BOTH alongside a wedged screen task AND with no active screen, always
    /// running display restore and recording the KVM shutdown timeout fault.
    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn a05_seat_shutdown_active_bounds_pending_kvm_with_and_without_screen() {
        for with_screen in [true, false] {
            let tag = if with_screen {
                "b5-kvm-and-screen"
            } else {
                "b5-kvm-only"
            };
            let dir = std::env::temp_dir().join(format!("pi-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let lease = SeatLease::acquire_in(&dir, &format!("test-{tag}")).expect("lease");
            let restore_calls = Arc::new(AtomicUsize::new(0));
            let restore_at: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
            let hook_calls = Arc::clone(&restore_calls);
            let hook_at = Arc::clone(&restore_at);
            let restore_hook: DisplayRestoreHook = Arc::new(move || {
                hook_calls.fetch_add(1, Ordering::AcqRel);
                *hook_at
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now());
            });
            let svc = Arc::new(
                SeatService::new(lease, loopback_opts())
                    .with_display_restore_hook(Arc::clone(&restore_hook)),
            );

            // Install a real loopback KVM receiver, then inject a pending test shutdown future.
            let kvm_sid = format!("{tag}-kvm");
            let resp = svc
                .handle_request(kvm_accept_request(kvm_offer(
                    SEAT_PROTOCOL_VERSION,
                    &kvm_sid,
                )))
                .await;
            assert!(
                matches!(resp, SeatResponse::Answer { .. }),
                "{tag}: kvm accept failed: {resp:?}"
            );
            {
                let mut st = svc.state.lock().await;
                st.active.as_mut().expect("active kvm").test_shutdown =
                    Some(Box::pin(std::future::pending::<()>()));
            }

            if with_screen {
                let (shutdown_tx, _shutdown_rx) = watch::channel(false);
                let task = tokio::spawn(async move {
                    std::future::pending::<()>().await;
                });
                let session_gen = svc.resource_fence.activate_host_session();
                install_test_host_screen(
                    &svc,
                    "b5-wedged-screen",
                    Arc::new(PinnedHostStats::new()),
                    shutdown_tx,
                    task,
                    Some(SessionDisplayRestore::new(
                        restore_hook,
                        Arc::clone(&svc.resource_fence),
                        session_gen,
                    )),
                    None,
                )
                .await;
            }

            let start = Instant::now();
            svc.shutdown_active().await;
            let elapsed = start.elapsed();

            assert!(
                elapsed <= Duration::from_secs(3),
                "{tag}: shutdown_active exceeded 3 s bound ({elapsed:?})"
            );
            assert_eq!(
                restore_calls.load(Ordering::Acquire),
                1,
                "{tag}: display restore must run once even with pending KVM shutdown"
            );
            let restore_elapsed = restore_at
                .lock()
                .expect("restore_at")
                .expect("restore timestamp")
                .saturating_duration_since(start);
            assert!(
                restore_elapsed < Duration::from_secs(2),
                "{tag}: display restore delayed past 2.0 s ({restore_elapsed:?})"
            );

            let faults = svc.screen_teardown_faults().await;
            assert!(
                faults.iter().any(|f| f.session_id == kvm_sid
                    && f.name == "plugged-in-seat-kvm-engine"
                    && f.detached),
                "{tag}: expected KVM timeout fault, got {faults:?}"
            );
            if with_screen {
                assert!(
                    faults.iter().any(|f| f.session_id == "b5-wedged-screen"
                        && f.name == "plugged-in-seat-screen-task"),
                    "{tag}: expected wedged screen task fault, got {faults:?}"
                );
            }

            drop(svc);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// F-13 Bug 9: natural host completion (peer disconnect without explicit `StopScreenSession`)
    /// runs the SAME protective cleanup (fallback release + display restore + fault persistence)
    /// BEFORE marking `running = false`, so restore panics and fallback releases are never dropped.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a05_natural_host_completion_runs_fallback_and_persists_restore_faults() {
        let dir = std::env::temp_dir().join(format!("pi-b9-natural-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let lease = SeatLease::acquire_in(&dir, "test-b9-natural").expect("lease");
        let restore_hook: DisplayRestoreHook = Arc::new(|| {
            panic!("natural-exit-restore-panic");
        });
        let svc = Arc::new(
            SeatService::new(lease, loopback_opts())
                .with_display_restore_hook(Arc::clone(&restore_hook)),
        );

        let injector_state = Arc::new(Mutex::new(InjectorState::default()));
        let fallback = InputReleaseFallback::new(
            Arc::clone(&svc.resource_fence),
            Arc::default(),
            1,
            Arc::default(),
        );
        let mut tracked =
            fallback.install(Box::new(RecordingInjector(Arc::clone(&injector_state))));
        let key_down = InputEvent::new(1, 100, InputKind::KeyDown, 0x04, 1, 0);
        tracked.inject(&key_down).expect("inject key down");

        let stats = Arc::new(PinnedHostStats::new());
        let running = Arc::new(AtomicBool::new(true));
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let session_gen = svc.resource_fence.activate_host_session();
        let supervisor = ScreenCleanupSupervisor::new(
            "b9-natural-exit".into(),
            Instant::now(),
            Arc::clone(&stats),
            shutdown_tx,
            Some(SessionDisplayRestore::new(
                restore_hook,
                Arc::clone(&svc.resource_fence),
                session_gen,
            )),
            Some(fallback),
            Arc::clone(&svc.fault_sink),
            Arc::clone(&svc.resource_fence),
        );

        let sup_task = Arc::clone(&supervisor);
        let run_task = Arc::clone(&running);
        let task = tokio::spawn(async move {
            // Simulate peer disconnect exiting `run_pinned_host_streamer` while key is still held.
            let _keep = tracked;
            sup_task.run_natural_exit_cleanup(true).await;
            run_task.store(false, Ordering::Release);
        });
        supervisor.set_task(task);
        {
            let mut st = svc.state.lock().await;
            let custody_gen = st.custody.custody_gen + 1;
            st.custody.custody_gen = custody_gen;
            let _ = st.install_screen(ActiveScreenSessionRuntime {
                replacement: None,
                custody_gen,
                session_id: "b9-natural-exit".into(),
                binding_token: "0123456789abcdef0123456789abcdef".into(),
                peer_daemon_id: None,
                peer_label: "b9-viewer".into(),
                role: "host".into(),
                source_mode: "synthetic".into(),
                allow_input: true,
                local_addr: "127.0.0.1:0".into(),
                peer_addr: Arc::new(Mutex::new(None)),
                connected: Arc::new(AtomicBool::new(false)),
                running: Arc::clone(&running),
                stats,
                flight: None,
                supervisor,
            });
        }

        // Wait for natural exit (`running == false`) with NO explicit StopScreenSession call.
        let deadline = Instant::now() + Duration::from_secs(2);
        while running.load(Ordering::Acquire) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            !running.load(Ordering::Acquire),
            "natural host task must finish"
        );

        // Fallback release ran and display-restore panic fault was persisted BEFORE running=false.
        {
            let inj = injector_state.lock().expect("injector");
            assert!(
                inj.held.is_empty(),
                "natural exit must run fallback release"
            );
            assert!(inj.release_all_calls >= 1);
        }
        let faults = svc.screen_teardown_faults().await;
        assert!(
            faults.iter().any(|f| f.session_id == "b9-natural-exit"
                && f.name == "plugged-in-seat-display-restore"
                && f.detail.contains("natural-exit-restore-panic")),
            "natural exit must persist display restore panic fault: {faults:?}"
        );

        let SeatResponse::Status { descriptor } = svc.handle_request(SeatRequest::Status).await
        else {
            panic!("status failed");
        };
        assert!(descriptor.active_screen_session.is_none());
        assert!(
            descriptor.recent_logs.iter().any(|l| {
                l.contains("b9-natural-exit")
                    && l.contains("plugged-in-seat-display-restore")
                    && l.contains("natural-exit-restore-panic")
            }),
            "Status must surface natural-exit restore fault: {:?}",
            descriptor.recent_logs
        );

        drop(svc);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn screen_offer_max_fps_negotiates_120hz_and_preserves_legacy_fallback() {
        assert_eq!(resolve_offer_video_capability(None), None);
        assert_eq!(
            resolve_offer_video_capability(Some(60)),
            Some(ReceiverVideoCapability::hevc_4k60())
        );
        assert_eq!(
            resolve_offer_video_capability(Some(120)),
            Some(ReceiverVideoCapability::hevc_4k120())
        );
        let preserved_low =
            resolve_offer_video_capability(Some(15)).expect("low ceiling preserved");
        assert_eq!(preserved_low.max_fps, 15);
        let clamped_high = resolve_offer_video_capability(Some(240)).expect("high clamp");
        assert_eq!(clamped_high.max_fps, 120);

        let seat = test_seat("fps-negotiate", None);
        for bad_fps in [0u32, 241u32] {
            let resp = seat
                .svc
                .handle_request(SeatRequest::PrepareScreenViewer {
                    session_id: format!("scr-bad-{bad_fps}"),
                    peer_daemon_id: None,
                    peer_label: "host".into(),
                    source_mode: "synthetic".into(),
                    allow_input: false,
                    permissions: Some(ScreenPermission::ViewOnly),
                    pin_scheme: PinScheme::SpkiDerSha256V2,
                    viewer_node_id: Some("aa".repeat(32)),
                    viewer_media_node_id: Some("bb".repeat(32)),
                    direction: ScreenDialDirection::ViewerDialsHost,
                    control_candidates: Vec::new(),
                    media_candidates: Vec::new(),
                    max_fps: Some(bad_fps),
                    requested_width: None,
                    requested_height: None,
                    video_chroma: None,
                })
                .await;
            assert_eq!(
                error_code(&resp),
                "invalid_request",
                "max_fps={bad_fps} must be rejected on PrepareScreenViewer"
            );
        }

        let ok_resp = seat
            .svc
            .handle_request(SeatRequest::PrepareScreenViewer {
                session_id: "scr-120".into(),
                peer_daemon_id: None,
                peer_label: "host".into(),
                source_mode: "synthetic".into(),
                allow_input: false,
                permissions: Some(ScreenPermission::ViewOnly),
                pin_scheme: PinScheme::SpkiDerSha256V2,
                viewer_node_id: Some("aa".repeat(32)),
                viewer_media_node_id: Some("bb".repeat(32)),
                direction: ScreenDialDirection::ViewerDialsHost,
                control_candidates: Vec::new(),
                media_candidates: Vec::new(),
                max_fps: Some(120),
                requested_width: None,
                requested_height: None,
                video_chroma: None,
            })
            .await;
        let SeatResponse::ScreenOffer { mut offer } = ok_resp else {
            panic!("120 fps PrepareScreenViewer must succeed: {ok_resp:?}");
        };
        assert_eq!(offer.max_fps, Some(120));
        assert!(validate_screen_offer(&offer).is_ok());

        offer.max_fps = Some(0);
        assert!(matches!(
            validate_screen_offer(&offer),
            Err(("invalid_offer", _))
        ));
        offer.max_fps = Some(241);
        assert!(matches!(
            validate_screen_offer(&offer),
            Err(("invalid_offer", _))
        ));
    }

    #[tokio::test]
    async fn prepare_screen_viewer_propagates_requested_dims_and_delegated_chroma() {
        let seat = test_seat("viewer-negotiate-m1", None);
        let explicit_chroma = VideoChromaCapabilities {
            hevc_p010_10: true,
            hevc_444_8: false,
        };
        let resp = seat
            .svc
            .handle_request(SeatRequest::PrepareScreenViewer {
                session_id: "scr-m1".into(),
                peer_daemon_id: None,
                peer_label: "host".into(),
                source_mode: "virtual".into(),
                allow_input: false,
                permissions: Some(ScreenPermission::ViewOnly),
                pin_scheme: PinScheme::SpkiDerSha256V2,
                viewer_node_id: Some("aa".repeat(32)),
                viewer_media_node_id: Some("bb".repeat(32)),
                direction: ScreenDialDirection::ViewerDialsHost,
                control_candidates: Vec::new(),
                media_candidates: Vec::new(),
                max_fps: Some(120),
                requested_width: Some(2160),
                requested_height: Some(1620),
                video_chroma: Some(explicit_chroma),
            })
            .await;
        let SeatResponse::ScreenOffer { offer } = resp else {
            panic!("PrepareScreenViewer with dims and chroma must succeed: {resp:?}");
        };
        assert_eq!(offer.requested_width, Some(2160));
        assert_eq!(offer.requested_height, Some(1620));
        assert_eq!(offer.video_chroma, Some(explicit_chroma));
        assert!(validate_screen_offer(&offer).is_ok());

        // Explicit NV12-only delegated viewer capability must not be overwritten by local probe.
        let nv12_seat = test_seat("viewer-negotiate-m1-nv12", None);
        let nv12_resp = nv12_seat
            .svc
            .handle_request(SeatRequest::PrepareScreenViewer {
                session_id: "scr-m1-nv12".into(),
                peer_daemon_id: None,
                peer_label: "host".into(),
                source_mode: "virtual".into(),
                allow_input: false,
                permissions: Some(ScreenPermission::ViewOnly),
                pin_scheme: PinScheme::SpkiDerSha256V2,
                viewer_node_id: Some("aa".repeat(32)),
                viewer_media_node_id: Some("bb".repeat(32)),
                direction: ScreenDialDirection::ViewerDialsHost,
                control_candidates: Vec::new(),
                media_candidates: Vec::new(),
                max_fps: None,
                requested_width: None,
                requested_height: None,
                video_chroma: Some(VideoChromaCapabilities::nv12_only()),
            })
            .await;
        let SeatResponse::ScreenOffer { offer: nv12_offer } = nv12_resp else {
            panic!("PrepareScreenViewer with explicit nv12_only must succeed: {nv12_resp:?}");
        };
        assert_eq!(
            nv12_offer.video_chroma,
            Some(VideoChromaCapabilities::nv12_only())
        );

        // Partial or out-of-range dimensions must fail closed.
        for (bad_w, bad_h) in [
            (Some(2160), None),
            (None, Some(1620)),
            (Some(319), Some(1080)),
            (Some(7681), Some(1080)),
            (Some(1920), Some(239)),
            (Some(1920), Some(4321)),
        ] {
            let bad = seat
                .svc
                .handle_request(SeatRequest::PrepareScreenViewer {
                    session_id: "scr-m1-bad".into(),
                    peer_daemon_id: None,
                    peer_label: "host".into(),
                    source_mode: "virtual".into(),
                    allow_input: false,
                    permissions: Some(ScreenPermission::ViewOnly),
                    pin_scheme: PinScheme::SpkiDerSha256V2,
                    viewer_node_id: Some("aa".repeat(32)),
                    viewer_media_node_id: Some("bb".repeat(32)),
                    direction: ScreenDialDirection::ViewerDialsHost,
                    control_candidates: Vec::new(),
                    media_candidates: Vec::new(),
                    max_fps: None,
                    requested_width: bad_w,
                    requested_height: bad_h,
                    video_chroma: None,
                })
                .await;
            assert_eq!(
                error_code(&bad),
                "invalid_request",
                "dims ({bad_w:?}, {bad_h:?}) must be rejected"
            );
        }
    }

    #[test]
    fn p010_negotiation_flows_to_pixel_format_with_legacy_nv12_fallback() {
        let p010 = Some(VideoChromaCapabilities::hevc_p010_10());
        let (_cap, chroma) =
            resolve_offer_video_capability_with_chroma(Some(60), p010, p010, false);
        assert_eq!(chroma, NegotiatedChroma::P010);
        assert_eq!(
            plugged_in_session::PixelFormat::from(chroma),
            plugged_in_session::PixelFormat::P010
        );

        let (_cap, legacy_chroma) =
            resolve_offer_video_capability_with_chroma(Some(60), p010, None, false);
        assert_eq!(legacy_chroma, NegotiatedChroma::Nv12);
        assert_eq!(
            plugged_in_session::PixelFormat::from(legacy_chroma),
            plugged_in_session::PixelFormat::Nv12
        );
    }

    #[test]
    fn chroma_capability_negotiation_matrix_and_platform_default() {
        let apple_both = Some(VideoChromaCapabilities::apple_hevc_444_8_and_p010_10());
        let apple_444_only = Some(VideoChromaCapabilities::apple_hevc_444_8());
        let linux_p010 = Some(VideoChromaCapabilities::hevc_p010_10());
        let nv12 = Some(VideoChromaCapabilities::nv12_only());
        let legacy = None;

        // Apple <-> Apple negotiates P444_8 only when opted in; otherwise falls through to P010.
        let (cap, chroma) =
            resolve_offer_video_capability_with_chroma(Some(120), apple_both, apple_both, true);
        assert_eq!(cap, Some(ReceiverVideoCapability::hevc_4k120()));
        assert_eq!(chroma, NegotiatedChroma::P444_8);

        let (cap, chroma) =
            resolve_offer_video_capability_with_chroma(Some(120), apple_both, apple_both, false);
        assert_eq!(cap, Some(ReceiverVideoCapability::hevc_4k120()));
        assert_eq!(chroma, NegotiatedChroma::P010);

        let (cap, chroma) = resolve_offer_video_capability_with_chroma(
            Some(120),
            apple_444_only,
            apple_444_only,
            false,
        );
        assert_eq!(cap, Some(ReceiverVideoCapability::hevc_4k120()));
        assert_eq!(chroma, NegotiatedChroma::Nv12);

        // Legacy max_fps=None fallback is preserved even when P444_8 is negotiated.
        let (cap, chroma) =
            resolve_offer_video_capability_with_chroma(None, apple_both, apple_both, true);
        assert_eq!(cap, None);
        assert_eq!(chroma, NegotiatedChroma::P444_8);

        // Real cross-platform Mac <-> Linux (and Linux <-> Linux) negotiate Main 10 P010.
        for (host, viewer) in [
            (apple_both, linux_p010),
            (linux_p010, apple_both),
            (linux_p010, linux_p010),
        ] {
            let (_cap, chroma) =
                resolve_offer_video_capability_with_chroma(Some(60), host, viewer, true);
            assert_eq!(
                chroma,
                NegotiatedChroma::P010,
                "expected P010 for host={host:?}, viewer={viewer:?}"
            );
        }

        // Legacy (None) and NV12-only peers ALWAYS fall back to NV12.
        for (host, viewer) in [
            (apple_both, nv12),
            (linux_p010, nv12),
            (apple_both, legacy),
            (legacy, apple_both),
            (linux_p010, legacy),
            (legacy, linux_p010),
            (legacy, legacy),
        ] {
            let (_cap, chroma) =
                resolve_offer_video_capability_with_chroma(Some(60), host, viewer, true);
            assert_eq!(
                chroma,
                NegotiatedChroma::Nv12,
                "expected NV12 for host={host:?}, viewer={viewer:?}"
            );
        }

        // Default capability advertisement keeps P010 off (opt-in required), so Linux
        // advertises NV12-only and Apple Silicon advertises 4:4:4-only (which still
        // negotiates NV12 unless viewer opts into 4:4:4).
        let expected_local = if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
            VideoChromaCapabilities::apple_hevc_444_8()
        } else {
            VideoChromaCapabilities::nv12_only()
        };
        assert_eq!(local_chroma_capabilities(), expected_local);
        assert!(!local_chroma_capabilities().hevc_p010_10);

        // Opt-in alone is not enough when runtime probe reports false.
        assert_eq!(
            local_chroma_capabilities_for(false, false, true),
            VideoChromaCapabilities::nv12_only()
        );
        assert_eq!(
            local_chroma_capabilities_for(false, true, false),
            VideoChromaCapabilities::nv12_only()
        );
        assert_eq!(
            local_chroma_capabilities_for(false, true, true),
            VideoChromaCapabilities::hevc_p010_10()
        );
        assert_eq!(
            local_chroma_capabilities_for(true, false, true),
            VideoChromaCapabilities::apple_hevc_444_8()
        );
        assert_eq!(
            local_chroma_capabilities_for(true, true, false),
            VideoChromaCapabilities::apple_hevc_444_8()
        );
        assert_eq!(
            local_chroma_capabilities_for(true, true, true),
            VideoChromaCapabilities::apple_hevc_444_8_and_p010_10()
        );
        assert!(parse_p010_opt_in(Some("1")));
        assert!(!parse_p010_opt_in(None));
        assert!(!parse_p010_opt_in(Some("0")));

        // Apple viewers advertise ONLY hardware-verified decode caps (never host arch guesses).
        let a13_decode = VideoChromaCapabilities::hevc_p010_10();
        assert_eq!(
            local_viewer_chroma_capabilities_for(true, a13_decode, false, false),
            VideoChromaCapabilities::hevc_p010_10()
        );
        assert_eq!(
            local_viewer_chroma_capabilities_for(
                true,
                VideoChromaCapabilities::nv12_only(),
                true,
                true,
            ),
            VideoChromaCapabilities::nv12_only()
        );
        assert_eq!(
            local_viewer_chroma_capabilities_for(
                false,
                VideoChromaCapabilities::apple_hevc_444_8_and_p010_10(),
                false,
                true,
            ),
            VideoChromaCapabilities::nv12_only()
        );
        assert_eq!(
            local_viewer_chroma_capabilities_for(
                false,
                VideoChromaCapabilities::nv12_only(),
                true,
                true,
            ),
            VideoChromaCapabilities::hevc_p010_10()
        );
        // Host encode intersection still drops any profile not supported by the host encoder.
        assert_eq!(
            negotiate_video_chroma(
                Some(VideoChromaCapabilities::nv12_only()),
                Some(VideoChromaCapabilities::apple_hevc_444_8_and_p010_10()),
                true,
            ),
            NegotiatedChroma::Nv12
        );
    }

    #[test]
    fn pixel_sink_inspect_luma_handles_8bit_and_10bit_formats() {
        let width = 200u32;
        let height = 100u32;
        let frame_id = 0x5A3Cu32;
        let cell_w = width / 20;

        let cell_on = |c: u32| match c {
            0 | 18 => true,
            1 | 19 => false,
            _ => (frame_id & (1 << (c - 2))) != 0,
        };

        // 8-bit luma layout shared by both Nv12 and P444_8 (`bytes_per_component() == 1`, wide=false).
        let mut y_8 = vec![16u8; (width * height) as usize];
        for y in 0..48u32 {
            for c in 0..20u32 {
                let v = if cell_on(c) { 240u8 } else { 16u8 };
                for x in (c * cell_w)..((c + 1) * cell_w) {
                    y_8[(y * width + x) as usize] = v;
                }
            }
        }
        let (barcode_8, _) = inspect_luma(&y_8, width as usize, width, height, false);
        assert_eq!(barcode_8, Some(frame_id));

        // 10-bit-in-16-bit luma layout for P422_10 (`bytes_per_component() == 2`, wide=true).
        let stride_16 = width as usize * 2;
        let mut y_16 = vec![0u8; stride_16 * height as usize];
        for y in 0..48u32 {
            for c in 0..20u32 {
                let v: u16 = if cell_on(c) { 0xF000 } else { 0x1000 };
                let [lo, hi] = v.to_le_bytes();
                for x in (c * cell_w)..((c + 1) * cell_w) {
                    let off = y as usize * stride_16 + x as usize * 2;
                    y_16[off] = lo;
                    y_16[off + 1] = hi;
                }
            }
        }
        let (barcode_16, _) = inspect_luma(&y_16, stride_16, width, height, true);
        assert_eq!(barcode_16, Some(frame_id));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn r2_accept_screen_offer_pifs_capabilities_and_host_manager() {
        let host_caps = host_pifs_capabilities();
        assert!(host_caps.eager);
        assert_eq!(
            host_caps.lazy_mount,
            plugged_in_platform::host_supports_lazy_mount()
        );

        let host = test_seat("r2-pifs-host", None);
        let viewer1 = test_seat("r2-pifs-viewer1", None);
        let viewer2 = test_seat("r2-pifs-viewer2", None);
        let viewer3 = test_seat("r2-pifs-viewer3", None);
        let make_grant =
            |offer: &ScreenShareOffer, answer: &ScreenShareAnswer| ViewerSessionGrant {
                session_id: offer.session_id.clone(),
                host_label: answer.host_label.clone(),
                host_node_id: answer.host_node_id.clone(),
                host_media_node_id: answer.host_media_node_id.clone(),
                pin_scheme: offer.pin_scheme,
                direction: offer.direction,
                permissions: answer.permissions,
                control_candidates: answer.control_candidates.clone(),
                media_candidates: answer.media_candidates.clone(),
                session_binding_token: offer.session_binding_token.clone(),
                expires_at_unix_s: offer.expires_at_unix_s,
                relay: answer.relay.clone(),
                iroh: answer.iroh.clone(),
                carrier_tier: None,
                negotiated_chroma: None,
            };

        // Case 1: Interactive + offer.pifs_capabilities == None (`swd` direct-offer path)
        // MUST return Some(host_caps) and enable HostPifsManager on the host session.
        let (mut offer_swd, transport1, _adv1) = prepare_delegated(
            &viewer1,
            "r2-pifs-swd",
            ScreenDialDirection::ViewerDialsHost,
            true,
        )
        .await;
        offer_swd.pifs_capabilities = None;
        let answer_swd = accept(&host, offer_swd.clone()).await;
        assert_eq!(answer_swd.permissions, ScreenPermission::Interactive);
        assert_eq!(answer_swd.pifs_capabilities, Some(host_caps));
        assert!(answer_swd.pifs_capabilities.is_some_and(|c| !c.is_empty()));
        let grant_swd = make_grant(&offer_swd, &answer_swd);
        let (c1, m1) = dial_raw_legs(&transport1, &grant_swd).await;
        let has_pifs_cfg = {
            let stats = {
                let st = host.svc.state.lock().await;
                st.active_screen.as_ref().map(|a| Arc::clone(&a.stats))
            }
            .expect("active screen session");
            let ok = wait_until(Duration::from_secs(3), || stats.pifs_config().is_some()).await;
            if ok {
                assert_eq!(stats.pifs_capabilities(), Some(host_caps));
                assert_eq!(
                    stats.pifs_config().and_then(|c| c.allowed_capabilities),
                    Some(host_caps)
                );
            }
            ok
        };
        assert!(
            has_pifs_cfg,
            "Interactive offer with pifs_capabilities: None must enable HostPifsManager"
        );
        c1.close();
        m1.close();
        drop(transport1);
        let _ = host
            .svc
            .handle_request(SeatRequest::StopScreenSession {
                session_id: Some("r2-pifs-swd".into()),
            })
            .await;

        // Case 2: ViewOnly + offer.pifs_capabilities == None -> Some(none()) & manager disabled.
        let (mut offer_vo, transport2, _adv2) = prepare_delegated(
            &viewer2,
            "r2-pifs-vo",
            ScreenDialDirection::ViewerDialsHost,
            false,
        )
        .await;
        offer_vo.pifs_capabilities = None;
        let answer_vo = accept(&host, offer_vo.clone()).await;
        assert_eq!(answer_vo.permissions, ScreenPermission::ViewOnly);
        assert_eq!(
            answer_vo.pifs_capabilities,
            Some(plugged_in_protocol::PifsCapabilities::none())
        );
        let grant_vo = make_grant(&offer_vo, &answer_vo);
        let (c2, m2) = dial_raw_legs(&transport2, &grant_vo).await;
        let vo_connected = {
            let st = host.svc.state.lock().await;
            let a = st.active_screen.as_ref().expect("active screen");
            (Arc::clone(&a.connected), Arc::clone(&a.stats))
        };
        assert!(
            wait_until(Duration::from_secs(3), || vo_connected
                .0
                .load(Ordering::Acquire))
            .await
        );
        assert!(
            vo_connected.1.pifs_config().is_none(),
            "ViewOnly session must leave HostPifsManager disabled"
        );
        assert_eq!(
            vo_connected.1.pifs_capabilities(),
            Some(plugged_in_protocol::PifsCapabilities::none())
        );
        assert!(
            vo_connected.1.pifs_sender().is_none(),
            "ViewOnly session must not publish host PIFS sender"
        );
        c2.close();
        m2.close();
        drop(transport2);
        let _ = host
            .svc
            .handle_request(SeatRequest::StopScreenSession {
                session_id: Some("r2-pifs-vo".into()),
            })
            .await;

        // Case 3: Interactive + offer.pifs_capabilities == Some(none()) -> Some(none()) & disabled.
        let (mut offer_none, transport3, _adv3) = prepare_delegated(
            &viewer3,
            "r2-pifs-none",
            ScreenDialDirection::ViewerDialsHost,
            true,
        )
        .await;
        offer_none.pifs_capabilities = Some(plugged_in_protocol::PifsCapabilities::none());
        let answer_none = accept(&host, offer_none.clone()).await;
        assert_eq!(answer_none.permissions, ScreenPermission::Interactive);
        assert_eq!(
            answer_none.pifs_capabilities,
            Some(plugged_in_protocol::PifsCapabilities::none())
        );
        let grant_none = make_grant(&offer_none, &answer_none);
        let (c3, m3) = dial_raw_legs(&transport3, &grant_none).await;
        let none_connected = {
            let st = host.svc.state.lock().await;
            let a = st.active_screen.as_ref().expect("active screen");
            (Arc::clone(&a.connected), Arc::clone(&a.stats))
        };
        assert!(
            wait_until(Duration::from_secs(3), || none_connected
                .0
                .load(Ordering::Acquire))
            .await
        );
        assert!(
            none_connected.1.pifs_config().is_none(),
            "Interactive offer with explicit PifsCapabilities::none() must leave HostPifsManager disabled"
        );
        assert_eq!(
            none_connected.1.pifs_capabilities(),
            Some(plugged_in_protocol::PifsCapabilities::none())
        );
        assert!(
            none_connected.1.pifs_sender().is_none(),
            "disabled PIFS session must not publish host PIFS sender"
        );
        c3.close();
        m3.close();
        drop(transport3);

        host.svc.shutdown_active().await;
        viewer1.svc.shutdown_active().await;
        viewer2.svc.shutdown_active().await;
        viewer3.svc.shutdown_active().await;
    }

    #[test]
    fn tracked_injector_forwards_text_commit_and_stops_after_revocation() {
        struct RecordingTextInjector {
            calls: Arc<std::sync::Mutex<Vec<String>>>,
        }

        impl InputInjector for RecordingTextInjector {
            fn inject(
                &mut self,
                _event: &plugged_in_protocol::InputEvent,
            ) -> Result<(), PlatformError> {
                Ok(())
            }

            fn warp_normalized(&mut self, _norm_x: f64, _norm_y: f64) -> Result<(), PlatformError> {
                Ok(())
            }

            fn supports_text_commit(&self) -> bool {
                true
            }

            fn inject_text(&mut self, text: &str) -> Result<bool, PlatformError> {
                self.calls.lock().unwrap().push(text.to_string());
                Ok(true)
            }
        }

        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let fence = Arc::new(SeatResourceFence::default());
        let fallback = InputReleaseFallback::new(fence, Arc::default(), 1, Arc::default());
        let mut injector = fallback.install(Box::new(RecordingTextInjector {
            calls: Arc::clone(&calls),
        }));

        assert!(injector.supports_text_commit());
        assert!(injector.inject_text("Fáilte 🌍").unwrap());
        assert_eq!(*calls.lock().unwrap(), vec!["Fáilte 🌍".to_string()]);

        fallback.revoke();
        assert!(!injector.supports_text_commit());
        assert!(!injector.inject_text("after revoke").unwrap());
        assert_eq!(*calls.lock().unwrap(), vec!["Fáilte 🌍".to_string()]);
    }

    /// Astra Round 41 M7 & M8:
    /// - Delegated viewers omitting `video_chroma` MUST keep `offer.video_chroma == None` (never
    ///   inheriting the preparing agent's own decoder probe capabilities).
    /// - `SeatOptions::default().prefer_hevc_444_8` is `true` so mutually advertised hardware
    ///   4:4:4 negotiates `NegotiatedChroma::P444_8` in production, while `prefer_hevc_444_8:
    ///   false` falls back to `P010` / `Nv12`.
    #[tokio::test]
    async fn r41_m7_m8_delegated_chroma_and_default_444_negotiation() {
        assert!(
            SeatOptions::default().prefer_hevc_444_8,
            "R41 M8: production default SeatOptions must enable 4:4:4 negotiation when mutually supported"
        );

        let seat = test_seat("r41-m7-delegated", None);
        let resp = seat
            .svc
            .handle_request(SeatRequest::PrepareScreenViewer {
                session_id: "scr-r41-m7".into(),
                peer_daemon_id: None,
                peer_label: "host".into(),
                source_mode: "virtual".into(),
                allow_input: false,
                permissions: Some(ScreenPermission::ViewOnly),
                pin_scheme: PinScheme::SpkiDerSha256V2,
                viewer_node_id: Some("aa".repeat(32)),
                viewer_media_node_id: Some("bb".repeat(32)),
                direction: ScreenDialDirection::ViewerDialsHost,
                control_candidates: Vec::new(),
                media_candidates: Vec::new(),
                max_fps: Some(60),
                requested_width: None,
                requested_height: None,
                video_chroma: None,
            })
            .await;
        let SeatResponse::ScreenOffer { offer } = resp else {
            panic!("delegated PrepareScreenViewer must succeed: {resp:?}");
        };
        assert_eq!(
            offer.video_chroma, None,
            "R41 M7: delegated viewer omitting video_chroma must fail safe to None (NV12-only)"
        );

        let apple_both = Some(VideoChromaCapabilities::apple_hevc_444_8_and_p010_10());
        let (_, default_negotiated) = resolve_offer_video_capability_with_chroma(
            Some(60),
            apple_both,
            apple_both,
            SeatOptions::default().prefer_hevc_444_8,
        );
        assert_eq!(default_negotiated, NegotiatedChroma::P444_8);

        let opted_out = SeatOptions {
            prefer_hevc_444_8: false,
            ..SeatOptions::default()
        };
        let (_, fallback_negotiated) = resolve_offer_video_capability_with_chroma(
            Some(60),
            apple_both,
            apple_both,
            opted_out.prefer_hevc_444_8,
        );
        assert_eq!(fallback_negotiated, NegotiatedChroma::P010);

        // Verify viewer-side fallback in ConnectScreenViewer honors `prefer_hevc_444_8` when the
        // host answer omits `negotiated_chroma`.
        let v_seat = test_seat("r41-m8-viewer-fallback", None);
        let v_resp = v_seat
            .svc
            .handle_request(SeatRequest::PrepareScreenViewer {
                session_id: "scr-r41-m8-v".into(),
                peer_daemon_id: None,
                peer_label: "mac-host".into(),
                source_mode: "virtual".into(),
                allow_input: false,
                permissions: Some(ScreenPermission::ViewOnly),
                pin_scheme: PinScheme::SpkiDerSha256V2,
                viewer_node_id: Some("11".repeat(32)),
                viewer_media_node_id: Some("22".repeat(32)),
                direction: ScreenDialDirection::ViewerDialsHost,
                control_candidates: Vec::new(),
                media_candidates: Vec::new(),
                max_fps: Some(60),
                requested_width: None,
                requested_height: None,
                video_chroma: apple_both,
            })
            .await;
        let SeatResponse::ScreenOffer { offer: v_offer } = v_resp else {
            panic!("prepare failed: {v_resp:?}");
        };
        let answer = ScreenShareAnswer {
            protocol_version: SEAT_PROTOCOL_VERSION,
            session_id: v_offer.session_id.clone(),
            pin_scheme: PinScheme::SpkiDerSha256V2,
            direction: ScreenDialDirection::ViewerDialsHost,
            host_node_id: "33".repeat(32),
            host_media_node_id: Some("44".repeat(32)),
            host_label: "mac-host".into(),
            source_mode: "virtual".into(),
            permissions: ScreenPermission::ViewOnly,
            allow_input: false,
            control_candidates: vec![CandidateAddr {
                addr: "127.0.0.1:41001".parse().unwrap(),
                kind: CandidateKind::DirectLan,
            }],
            media_candidates: vec![CandidateAddr {
                addr: "127.0.0.1:41002".parse().unwrap(),
                kind: CandidateKind::DirectLan,
            }],
            candidates: Vec::new(),
            topology: DisplayTopology::default(),
            readiness: SeatReadiness::Ready,
            os_permissions: PermissionReport::default(),
            iroh: None,
            relay: None,
            pifs_capabilities: None,
            video_chroma: apple_both,
            negotiated_chroma: None,
        };
        let conn_resp = v_seat
            .svc
            .handle_request(SeatRequest::CommitScreenViewer {
                session_id: v_offer.session_id.clone(),
                answer,
            })
            .await;
        let SeatResponse::ScreenCommitted {
            connected: true,
            viewer_grant: Some(grant),
            ..
        } = conn_resp
        else {
            panic!("CommitScreenViewer failed: {conn_resp:?}");
        };
        assert_eq!(
            grant.negotiated_chroma,
            Some(NegotiatedChroma::P444_8),
            "R41 M8: production SeatService viewer grant must negotiate P444_8 when both peers advertise 4:4:4"
        );
        v_seat.svc.shutdown_active().await;
    }

    /// Astra Round 41 H6: A real seat-mediated host session (`SeatService::AcceptScreenOffer`)
    /// wires both Phase 3B/3D zero-reencode HEVC portals + direct input bypass AND Phase 4A
    /// lossless `MAGIC_RTIL` static tiles end-to-end to a real `PinnedViewerConfig`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r41_h6_seat_mediated_session_wires_portal_and_static_tiles() {
        use plugged_in_protocol::{
            InputEvent, InputKind, PortalRect, StaticTileWireFrame, encode_qoi_rgbx,
        };
        use plugged_in_session::{
            DecodedStaticTile, EncodedFrame, PinnedViewerConfig, PortalDirectInputBridge,
            PortalFrameTap, PortalHostAttachment, PortalReceiverSink, PortalUpstreamSink,
            StaticTileReceiverSink, VideoCodec,
        };

        #[cfg(target_os = "linux")]
        if !std::path::Path::new("/dev/dri/renderD128").exists() {
            eprintln!("skipping r41_h6 live-encoder test: /dev/dri/renderD128 unavailable");
            return;
        }

        let _guard = media_lock().lock().await;

        struct RecordingVo(Mutex<Vec<Vec<u8>>>);
        impl PortalUpstreamSink for RecordingVo {
            fn send_upstream_vo(&self, dgram: &[u8]) -> Result<(), String> {
                self.0.lock().unwrap().push(dgram.to_vec());
                Ok(())
            }
        }
        struct RecordingPortalSink {
            rects: Mutex<Vec<PortalRect>>,
            frames: Mutex<Vec<(u8, EncodedFrame)>>,
        }
        impl PortalReceiverSink for RecordingPortalSink {
            fn on_portal_rect(&self, rect: PortalRect, _generation: u32) -> bool {
                self.rects.lock().unwrap().push(rect);
                true
            }
            fn on_portal_encoded_frame(&self, stream_id: u8, frame: EncodedFrame) {
                self.frames.lock().unwrap().push((stream_id, frame));
            }
        }
        struct RecordingTileSink(Mutex<Vec<DecodedStaticTile>>);
        impl StaticTileReceiverSink for RecordingTileSink {
            fn on_static_tile(&self, tile: DecodedStaticTile) {
                self.0.lock().unwrap().push(tile);
            }
        }

        const SID: u8 = 2;
        let tap = Arc::new(PortalFrameTap::new());
        let upstream_vo = Arc::new(RecordingVo(Mutex::new(Vec::new())));
        let portal_rect = PortalRect {
            stream_id: SID,
            generation: 1,
            norm_x: 0.25,
            norm_y: 0.25,
            norm_w: 0.50,
            norm_h: 0.50,
            z_order: 1,
            visible: true,
        };
        let (_rect_tx, rect_rx) = watch::channel(Some(portal_rect));
        let (tile_tx, tile_rx) = tokio::sync::mpsc::channel(16);
        let tile_rx_slot = Arc::new(Mutex::new(Some(tile_rx)));

        let tap_for_factory = Arc::clone(&tap);
        let vo_for_factory = Arc::clone(&upstream_vo);
        let host_dir = std::env::temp_dir().join(format!("pi-r41-h6-host-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&host_dir);
        let host_lease = SeatLease::acquire_in(&host_dir, "r41-h6-host").expect("lease");
        let host_svc = Arc::new(
            SeatService::new(host_lease, loopback_opts())
                .with_portal_attachment_factory(Arc::new(move |_sid, allow_input| {
                    let mut bridge = PortalDirectInputBridge::new();
                    bridge.set_allow_input(allow_input);
                    let _ = bridge.register_stream(
                        SID,
                        Arc::clone(&vo_for_factory) as Arc<dyn PortalUpstreamSink>,
                        Some(Arc::clone(&tap_for_factory)),
                    );
                    let _ = bridge.upsert_rect(portal_rect);
                    Some(PortalHostAttachment {
                        stream_id: SID,
                        frame_tap: Arc::clone(&tap_for_factory),
                        input_bridge: Some(bridge),
                        rect_rx: Some(rect_rx.clone()),
                        text_ack_rx: None,
                        viewer_video_chroma: None,
                    })
                }))
                .with_static_tile_rx_factory(Arc::new(move |_sid| {
                    tile_rx_slot.lock().unwrap().take()
                })),
        );
        let viewer_seat = test_seat("r41-h6-viewer", None);

        let (offer, transport, _adv) = prepare_delegated(
            &viewer_seat,
            "scr-r41-h6",
            ScreenDialDirection::ViewerDialsHost,
            true,
        )
        .await;
        let accept_resp = host_svc
            .handle_request(SeatRequest::AcceptScreenOffer {
                offer: offer.clone(),
                peer_daemon_id: None,
            })
            .await;
        let SeatResponse::ScreenAnswer { answer } = accept_resp else {
            panic!("AcceptScreenOffer failed: {accept_resp:?}");
        };
        let grant = commit(&viewer_seat, &offer.session_id, answer).await;

        let portal_sink = Arc::new(RecordingPortalSink {
            rects: Mutex::new(Vec::new()),
            frames: Mutex::new(Vec::new()),
        });
        let tile_sink = Arc::new(RecordingTileSink(Mutex::new(Vec::new())));
        let pixel_sink = Arc::new(PixelSink::default());
        let viewer_cfg = PinnedViewerConfig::from_grant(&grant, transport)
            .expect("viewer config from grant")
            .with_portal_receiver(Arc::clone(&portal_sink) as Arc<dyn PortalReceiverSink>)
            .with_static_tile_receiver(Arc::clone(&tile_sink) as Arc<dyn StaticTileReceiverSink>);
        let viewer_handle = spawn_pinned_viewer(
            viewer_cfg,
            Arc::clone(&pixel_sink) as Arc<dyn ScreenShareHost>,
        );

        // 1. Verify Phase 3B PRCT layout reaches viewer via production SeatService host.
        assert!(
            wait_until(Duration::from_secs(5), || !portal_sink
                .rects
                .lock()
                .unwrap()
                .is_empty())
            .await,
            "R41 H6: viewer must receive MAGIC_PRCT through production SeatService host"
        );
        // Push a zero-reencode HEVC keyframe into the tapped portal and verify Phase 3B PVID.
        let sample_hevc = vec![0x00, 0x00, 0x00, 0x04, 0x26, 0x01, 0xAA, 0xBB];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            if !portal_sink.frames.lock().unwrap().is_empty() {
                break;
            }
            tap.tap_frame(&EncodedFrame {
                frame_id: 1,
                capture_seq: 1,
                capture_ts_us: 1_000,
                source_pts_us: 1_000,
                encode_done_us: 1_100,
                last_injected_input_seq: 0,
                send_ts_us: 1_200,
                first_slice_rx_us: 0,
                fec_recovered: false,
                width: 640,
                height: 360,
                codec: VideoCodec::Hevc,
                is_keyframe: true,
                param_sets: None,
                hvcc_payload: sample_hevc.clone(),
            });
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        assert!(
            !portal_sink.frames.lock().unwrap().is_empty(),
            "R41 H6: viewer must receive zero-reencode MAGIC_PVID frames through SeatService host"
        );

        // 2. Verify Phase 3D direct input bypass routes pointer+key inside portal rect to upstream VO.
        viewer_handle.forward_input(InputEvent::new(
            1,
            1_000,
            InputKind::MouseAbs,
            0,
            32_768,
            32_768,
        ));
        viewer_handle.forward_input(InputEvent::new(2, 1_100, InputKind::KeyDown, 4, 1, 0));
        assert!(
            wait_until(Duration::from_secs(3), || !upstream_vo
                .0
                .lock()
                .unwrap()
                .is_empty())
            .await,
            "R41 H6: portal input must bypass directly to upstream VO sink via SeatService host"
        );

        // 3. Verify Phase 4A lossless MAGIC_RTIL tile delivery through production SeatService host.
        // Wait > 80 ms after input so static tile settle window is open, and stamp the tile with
        // the live `(stream_gen, frame_id)` fence matching the running synthetic stream.
        tokio::time::sleep(Duration::from_millis(120)).await;
        let rgba = vec![0x42u8; 64 * 64 * 4];
        let qoi = encode_qoi_rgbx(&rgba, 64, 64).expect("qoi encode");
        let fence_handle = viewer_handle.decoded_frame_stream_gen_handle();
        let tile_deadline = tokio::time::Instant::now() + Duration::from_secs(4);
        while tokio::time::Instant::now() < tile_deadline {
            if !tile_sink.0.lock().unwrap().is_empty() {
                break;
            }
            let packed = fence_handle.load(Ordering::Acquire);
            let live_fid = ((packed >> 32) as u32).saturating_add(120);
            let live_gen = viewer_handle.active_stream_gen().max(1);
            let wire = StaticTileWireFrame {
                frame_id: live_fid,
                stream_gen: live_gen,
                tile_x: 0,
                tile_y: 0,
                tile_w: 64,
                tile_h: 64,
                qoi_bytes: qoi.clone(),
            }
            .encode_wire()
            .expect("encode RTIL");
            let _ = tile_tx.try_send(wire.into());
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            !tile_sink.0.lock().unwrap().is_empty(),
            "R41 H6: viewer must receive lossless MAGIC_RTIL tile through SeatService host"
        );

        viewer_handle.shutdown();
        host_svc.shutdown_active().await;
        viewer_seat.svc.shutdown_active().await;
        let _ = std::fs::remove_dir_all(&host_dir);
    }

    /// Astra Round 42 H5: A zero-reencode portal carrying upstream HEVC 4:4:4 (or P010) MUST NOT
    /// be attached or activate input routing when the outer viewer is NV12-only (or legacy `None`),
    /// while compatible portals remain allowed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r42_h5_incompatible_444_portal_blocked_for_nv12_viewer() {
        use plugged_in_protocol::{InputEvent, InputKind, PortalRect};
        use plugged_in_session::{
            EncodedFrame, PinnedViewerConfig, PortalDirectInputBridge, PortalFrameTap,
            PortalHostAttachment, PortalReceiverSink, PortalUpstreamSink,
            portal_chroma_compatible_with_viewer,
        };

        // Pure compatibility matrix check.
        assert!(portal_chroma_compatible_with_viewer(
            NegotiatedChroma::Nv12,
            None
        ));
        assert!(portal_chroma_compatible_with_viewer(
            NegotiatedChroma::Nv12,
            Some(VideoChromaCapabilities::nv12_only())
        ));
        assert!(!portal_chroma_compatible_with_viewer(
            NegotiatedChroma::P444_8,
            None
        ));
        assert!(!portal_chroma_compatible_with_viewer(
            NegotiatedChroma::P444_8,
            Some(VideoChromaCapabilities::nv12_only())
        ));
        assert!(!portal_chroma_compatible_with_viewer(
            NegotiatedChroma::P444_8,
            Some(VideoChromaCapabilities::hevc_p010_10())
        ));
        assert!(portal_chroma_compatible_with_viewer(
            NegotiatedChroma::P444_8,
            Some(VideoChromaCapabilities::apple_hevc_444_8())
        ));
        assert!(!portal_chroma_compatible_with_viewer(
            NegotiatedChroma::P010,
            Some(VideoChromaCapabilities::nv12_only())
        ));
        assert!(portal_chroma_compatible_with_viewer(
            NegotiatedChroma::P010,
            Some(VideoChromaCapabilities::hevc_p010_10())
        ));

        #[cfg(target_os = "linux")]
        if !std::path::Path::new("/dev/dri/renderD128").exists() {
            eprintln!("skipping r42_h5 live-encoder portion: /dev/dri/renderD128 unavailable");
            return;
        }

        let _guard = media_lock().lock().await;

        struct RecordingVo(Mutex<Vec<Vec<u8>>>);
        impl PortalUpstreamSink for RecordingVo {
            fn send_upstream_vo(&self, dgram: &[u8]) -> Result<(), String> {
                self.0.lock().unwrap().push(dgram.to_vec());
                Ok(())
            }
        }
        struct RecordingPortalSink {
            rects: Mutex<Vec<PortalRect>>,
        }
        impl PortalReceiverSink for RecordingPortalSink {
            fn on_portal_rect(&self, rect: PortalRect, _generation: u32) -> bool {
                self.rects.lock().unwrap().push(rect);
                true
            }
            fn on_portal_encoded_frame(&self, _stream_id: u8, _frame: EncodedFrame) {}
        }

        const SID: u8 = 3;
        // Upstream portal negotiated HEVC 4:4:4 (`P444_8`), incompatible with an NV12-only viewer.
        let tap = Arc::new(PortalFrameTap::new().with_source_chroma(NegotiatedChroma::P444_8));
        let upstream_vo = Arc::new(RecordingVo(Mutex::new(Vec::new())));
        let portal_rect = PortalRect {
            stream_id: SID,
            generation: 1,
            norm_x: 0.25,
            norm_y: 0.25,
            norm_w: 0.50,
            norm_h: 0.50,
            z_order: 1,
            visible: true,
        };
        let (_rect_tx, rect_rx) = watch::channel(Some(portal_rect));

        let tap_for_factory = Arc::clone(&tap);
        let vo_for_factory = Arc::clone(&upstream_vo);
        let host_dir = std::env::temp_dir().join(format!("pi-r42-h5-host-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&host_dir);
        let host_lease = SeatLease::acquire_in(&host_dir, "r42-h5-host").expect("lease");
        let host_svc = Arc::new(
            SeatService::new(host_lease, loopback_opts()).with_portal_attachment_factory(Arc::new(
                move |_sid, allow_input| {
                    let mut bridge = PortalDirectInputBridge::new();
                    bridge.set_allow_input(allow_input);
                    let _ = bridge.register_stream(
                        SID,
                        Arc::clone(&vo_for_factory) as Arc<dyn PortalUpstreamSink>,
                        Some(Arc::clone(&tap_for_factory)),
                    );
                    let _ = bridge.upsert_rect(portal_rect);
                    Some(PortalHostAttachment {
                        stream_id: SID,
                        frame_tap: Arc::clone(&tap_for_factory),
                        input_bridge: Some(bridge),
                        rect_rx: Some(rect_rx.clone()),
                        text_ack_rx: None,
                        viewer_video_chroma: None,
                    })
                },
            )),
        );
        let viewer_seat = test_seat("r42-h5-viewer", None);
        let (mut offer, transport, _adv) = prepare_delegated(
            &viewer_seat,
            "scr-r42-h5",
            ScreenDialDirection::ViewerDialsHost,
            true,
        )
        .await;
        offer.video_chroma = Some(VideoChromaCapabilities::nv12_only());
        let accept_resp = host_svc
            .handle_request(SeatRequest::AcceptScreenOffer {
                offer: offer.clone(),
                peer_daemon_id: None,
            })
            .await;
        let SeatResponse::ScreenAnswer { answer } = accept_resp else {
            panic!("AcceptScreenOffer failed: {accept_resp:?}");
        };
        let grant = commit(&viewer_seat, &offer.session_id, answer).await;

        let portal_sink = Arc::new(RecordingPortalSink {
            rects: Mutex::new(Vec::new()),
        });
        let pixel_sink = Arc::new(PixelSink::default());
        let viewer_cfg = PinnedViewerConfig::from_grant(&grant, transport)
            .expect("viewer config")
            .with_portal_receiver(Arc::clone(&portal_sink) as Arc<dyn PortalReceiverSink>);
        let viewer_handle = spawn_pinned_viewer(
            viewer_cfg,
            Arc::clone(&pixel_sink) as Arc<dyn ScreenShareHost>,
        );

        assert!(
            wait_until(Duration::from_secs(5), || pixel_sink.frames() >= 1).await,
            "primary stream should still run normally"
        );
        viewer_handle.forward_input(InputEvent::new(
            1,
            1_000,
            InputKind::MouseAbs,
            0,
            32_768,
            32_768,
        ));
        viewer_handle.forward_input(InputEvent::new(2, 1_100, InputKind::KeyDown, 4, 1, 0));
        tokio::time::sleep(Duration::from_millis(250)).await;

        assert!(
            portal_sink.rects.lock().unwrap().is_empty(),
            "R42 H5: NV12-only viewer must never receive PRCT for an undecodable P444_8 portal"
        );
        assert!(
            upstream_vo.0.lock().unwrap().is_empty(),
            "R42 H5: host must never route input into an undecodable P444_8 portal"
        );

        viewer_handle.shutdown();
        host_svc.shutdown_active().await;
        viewer_seat.svc.shutdown_active().await;
        let _ = std::fs::remove_dir_all(&host_dir);
    }
}
