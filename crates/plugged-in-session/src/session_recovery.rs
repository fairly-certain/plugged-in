//! Same-grant recovery replaces both transports together. A local close or
//! application close on either transport vetoes recovery of the entire pair.
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use plugged_in_platform::{BufferProfile, TrafficClass};
use plugged_in_protocol::CarrierTier;
use plugged_in_transport::{
    APP_CLOSE_SUPERSEDED, PathKind, QuicPeer, RebindCoordinator, SessionCloseDisposition,
    SessionRole, TransportSession,
};
use tokio::sync::{oneshot, watch};

use crate::{
    BindLegRole, LegSession, SingleUseBindSlot, generate_session_binding_token, send_bind_proof,
    verify_incoming_bind,
};

pub const RECOVERY_OVERALL_BUDGET: Duration = Duration::from_secs(45);
pub const RECOVERY_MAX_ATTEMPTS: u32 = 6;
pub const RECOVERY_PER_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);
/// Periodic probe cadence for upgrading an active Tailscale session back to Direct LAN/cable.
pub const PROACTIVE_UPGRADE_PROBE_INTERVAL: Duration = Duration::from_secs(15);
/// Debounce window after a link/interface change before dialing a proactive shadow `G+1` pair.
pub const PROACTIVE_UPGRADE_NET_CHANGE_DEBOUNCE: Duration = Duration::from_millis(75);
/// Dual-leg `VO` input overlap window during a make-before-break `G -> G+1` cutover.
pub const MBB_INPUT_OVERLAP_WINDOW: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryPhase {
    Idle,
    Reconnecting,
    AwaitingFirstFrame,
    Recovered,
    FailedTerminal,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryStatus {
    pub phase: RecoveryPhase,
    pub pair_generation: u64,
    pub attempt: u32,
    pub max_attempts: u32,
    pub reason: Option<String>,
    pub next_retry_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegFailureKind {
    ControlOnly,
    MediaOnly,
    Both,
    PeerSuperseded,
    /// Proactive make-before-break upgrade (e.g. Tailscale -> Direct LAN or Wi-Fi -> Thunderbolt).
    ProactiveUpgrade,
}

impl LegFailureKind {
    pub fn classify(
        control: SessionCloseDisposition,
        media: SessionCloseDisposition,
    ) -> Option<Self> {
        use SessionCloseDisposition::{LocalClose, PeerGraceful, Superseded};
        match (&control, &media) {
            (LocalClose | PeerGraceful { .. }, _) | (_, LocalClose | PeerGraceful { .. }) => None,
            (Superseded, _) | (_, Superseded) => Some(Self::PeerSuperseded),
            _ => match (
                control.is_recoverable_blackout(),
                media.is_recoverable_blackout(),
            ) {
                (true, true) => Some(Self::Both),
                (true, false) => Some(Self::ControlOnly),
                (false, true) => Some(Self::MediaOnly),
                (false, false) => None,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryError {
    Transient(String),
    Terminal(String),
}

#[derive(Debug, Clone)]
pub struct ReplacementPairRequest {
    pub session_id: String,
    pub custody_generation: u64,
    pub next_pair_generation: u64,
    pub attempt: u32,
    pub max_attempts: u32,
    /// Relative timeout, including pin exchange and both bind proofs.
    pub deadline: Duration,
    pub failure_kind: LegFailureKind,
}

pub struct ReplacementLegPair {
    pub pair_generation: u64,
    pub control: LegSession,
    pub media: LegSession,
    pub label_addr: SocketAddr,
    pub path: PathKind,
    pub carrier: CarrierTier,
    pub control_peer: Option<Arc<QuicPeer>>,
    pub media_peer: Option<Arc<QuicPeer>>,
}

pub type ReplacementFuture<'a> =
    Pin<Box<dyn Future<Output = Result<ReplacementLegPair, RecoveryError>> + Send + 'a>>;

/// Dropping the future must cancel establishment and retire both candidate legs.
/// Implementations must verify the live grant before dial and before handoff.
pub trait ReplacementPairProvider: Send + Sync + 'static {
    fn establish_replacement(&self, request: ReplacementPairRequest) -> ReplacementFuture<'_>;

    /// A sticky cancellation signal for revocation outside the session command loop.
    fn cancelled(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(std::future::pending())
    }

    fn cancel(&self) {}
}

#[derive(Clone)]
pub struct SessionRecoveryConfig {
    pub enabled: bool,
    pub session_id: String,
    pub custody_generation: u64,
    pub overall_budget: Duration,
    pub max_attempts: u32,
    pub provider: Arc<dyn ReplacementPairProvider>,
}

impl SessionRecoveryConfig {
    pub fn new(
        session_id: String,
        custody_generation: u64,
        provider: Arc<dyn ReplacementPairProvider>,
    ) -> Self {
        Self {
            enabled: false,
            session_id,
            custody_generation,
            provider,
            overall_budget: RECOVERY_OVERALL_BUDGET,
            max_attempts: RECOVERY_MAX_ATTEMPTS,
        }
    }
}

/// A single blackout's monotonic clock and attempt ledger. All timestamps are
/// microseconds in the caller's clock domain. Neither rebind nor retry extends it.
pub struct SessionRecoverySupervisor {
    expires: u64,
    next: u64,
    started: Option<u64>,
    last_failure: u64,
    attempt: u32,
    limit: u32,
    terminal: bool,
}

impl SessionRecoverySupervisor {
    pub fn new(now_us: u64, budget: Duration, max_attempts: u32) -> Self {
        let budget = budget.min(RECOVERY_OVERALL_BUDGET).as_micros() as u64;
        Self {
            expires: now_us.saturating_add(budget),
            next: now_us,
            started: None,
            last_failure: now_us,
            attempt: 0,
            limit: max_attempts.min(RECOVERY_MAX_ATTEMPTS),
            terminal: false,
        }
    }

    pub fn remaining(&self, now_us: u64) -> Duration {
        Duration::from_micros(self.expires.saturating_sub(now_us))
    }

    pub fn attempt(&self) -> u32 {
        self.attempt
    }

    pub fn cancel(&mut self) {
        self.terminal = true;
    }

    pub fn retry_after(&self, now_us: u64) -> Option<Duration> {
        if self.terminal
            || self.started.is_some()
            || self.attempt >= self.limit
            || self.next.max(now_us) >= self.expires
        {
            return None;
        }
        Some(Duration::from_micros(self.next.saturating_sub(now_us)))
    }

    pub fn network_changed(&mut self) {
        if self.attempt > 0 && self.started.is_none() {
            self.next = self.next.min(self.last_failure.saturating_add(250_000));
        }
    }

    pub fn begin_attempt(&mut self, now_us: u64) -> Option<Duration> {
        if !self.retry_after(now_us)?.is_zero() {
            return None;
        }
        self.started = Some(now_us);
        self.attempt += 1;
        let remaining = self.remaining(now_us);
        Some(if self.attempt == self.limit {
            remaining
        } else {
            remaining.min(RECOVERY_PER_ATTEMPT_TIMEOUT)
        })
    }

    pub fn failed(&mut self, now_us: u64, error: &RecoveryError) {
        if matches!(error, RecoveryError::Terminal(_)) {
            self.cancel();
        }
        if let Some(started) = self.started.take() {
            self.last_failure = now_us;
            let k = u64::from(self.attempt);
            self.next = started
                .saturating_add(k * 2_000_000)
                .max(now_us.saturating_add(k * 500_000));
        }
    }
}

/// Decide whether dual-leg `VO` input mirroring should be enabled.
///
/// Empirical Track 1 measurements proved that continuous mirroring over Tailscale on a single
/// shared Wi-Fi radio burns ~10% Mac CPU for zero steady-state benefit and cannot defeat
/// physical-layer `awdl0` radio blanking. Mirroring is therefore gated to:
/// 1. active make-before-break cutover overlap windows (`500 ms`), or
/// 2. genuinely disjoint physical interfaces (e.g. Thunderbolt/Ethernet + Wi-Fi, or Wi-Fi + Cellular).
#[must_use]
pub fn should_mirror_input_dual_leg(
    in_cutover_overlap: bool,
    primary_if_name: Option<&str>,
    secondary_if_name: Option<&str>,
) -> bool {
    if in_cutover_overlap {
        return true;
    }
    match (primary_if_name, secondary_if_name) {
        (Some(a), Some(b)) => !a.is_empty() && !b.is_empty() && a != b,
        _ => false,
    }
}

/// Zero-allocation deduplicator for dual-leg (`G` + `G+1`) mirrored input datagrams during
/// make-before-break cutovers or disjoint-NIC redundancy, backed by `SeqWindow`.
#[derive(Debug, Default)]
pub struct DualLegInputDeduper {
    window: plugged_in_protocol::SeqWindow,
    accepted: u64,
    duplicates: u64,
}

impl DualLegInputDeduper {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            window: plugged_in_protocol::SeqWindow::new(),
            accepted: 0,
            duplicates: 0,
        }
    }

    /// Read-only duplicate check that does NOT advance the window. Callers can validate
    /// downstream ordering before committing `seq` via [`Self::accept`].
    #[inline]
    #[must_use]
    pub const fn would_accept(&self, seq: u64) -> bool {
        self.window.would_accept(seq)
    }

    /// Account for a duplicate rejected after [`Self::would_accept`] returned `false`.
    #[inline]
    pub fn record_duplicate(&mut self) {
        self.duplicates += 1;
    }

    /// Returns `true` if `seq` is fresh and should be applied; `false` if already seen on the
    /// sibling leg or outside the window.
    #[inline]
    pub fn accept(&mut self, seq: u64) -> bool {
        if self.window.mark_seen(seq) {
            self.accepted += 1;
            true
        } else {
            self.duplicates += 1;
            false
        }
    }

    #[must_use]
    pub const fn accepted(&self) -> u64 {
        self.accepted
    }

    #[must_use]
    pub const fn duplicates(&self) -> u64 {
        self.duplicates
    }
}

/// Deterministic scheduler for proactive Tailscale-to-Direct-LAN (or Wi-Fi-to-Thunderbolt/Wired)
/// make-before-break shadow `G+1` upgrades.
#[derive(Debug, Clone)]
pub struct ProactiveUpgradeScheduler {
    probe_interval_us: u64,
    net_change_debounce_us: u64,
    last_probe_us: Option<u64>,
    pending_net_change_at_us: Option<u64>,
    in_flight: bool,
}

impl Default for ProactiveUpgradeScheduler {
    fn default() -> Self {
        Self::new(
            PROACTIVE_UPGRADE_PROBE_INTERVAL,
            PROACTIVE_UPGRADE_NET_CHANGE_DEBOUNCE,
        )
    }
}

impl ProactiveUpgradeScheduler {
    #[must_use]
    pub fn new(probe_interval: Duration, net_change_debounce: Duration) -> Self {
        Self {
            probe_interval_us: probe_interval.as_micros() as u64,
            net_change_debounce_us: net_change_debounce.as_micros() as u64,
            last_probe_us: None,
            pending_net_change_at_us: None,
            in_flight: false,
        }
    }

    /// Record an OS interface/route change (e.g. Thunderbolt cable plugged in or LAN joined).
    pub fn on_network_change(&mut self, now_us: u64) {
        self.pending_net_change_at_us = Some(now_us.saturating_add(self.net_change_debounce_us));
    }

    /// Mark whether a shadow `G+1` upgrade attempt is currently running.
    pub fn set_in_flight(&mut self, in_flight: bool, now_us: u64) {
        self.in_flight = in_flight;
        if in_flight {
            self.last_probe_us = Some(now_us);
            self.pending_net_change_at_us = None;
        }
    }

    /// Returns `true` when the session should proactively dial a shadow `G+1` `quinn` `LegPair`
    /// without disrupting active generation `G`.
    ///
    /// Upgrades trigger when:
    /// - active path is `PathKind::Tailscale` and a `DirectLan` candidate or debounced network
    ///   change / periodic probe interval elapsed, OR
    /// - active path is `DirectLan` on a slower medium (e.g. Wi-Fi) and a higher-priority
    ///   interface (Thunderbolt / Wired) just became active after the debounce window.
    #[must_use]
    pub fn should_probe_upgrade(
        &self,
        now_us: u64,
        active_path: PathKind,
        active_media: plugged_in_platform::InterfaceMediaKind,
        best_available_media: Option<plugged_in_platform::InterfaceMediaKind>,
        has_direct_lan_candidate: bool,
    ) -> bool {
        if self.in_flight || !has_direct_lan_candidate {
            return false;
        }
        let debounced_ready = self.pending_net_change_at_us.is_some_and(|at| now_us >= at);
        match active_path {
            PathKind::Tailscale => {
                if debounced_ready {
                    return true;
                }
                match self.last_probe_us {
                    None => true,
                    Some(prev) => now_us.saturating_sub(prev) >= self.probe_interval_us,
                }
            }
            PathKind::DirectLan => {
                let better_medium = best_available_media
                    .is_some_and(|m| m.priority_rank() < active_media.priority_rank());
                better_medium && debounced_ready
            }
        }
    }
}

pub(crate) fn close_pair(control: &LegSession, media: &LegSession, code: u32) {
    let reason: &[u8] = match code {
        APP_CLOSE_SUPERSEDED => b"superseded",
        plugged_in_transport::APP_CLOSE_SYSTEM_SLEEP => b"sleep",
        plugged_in_transport::APP_CLOSE_USER_STOP => b"stop",
        plugged_in_transport::APP_CLOSE_REVOKED => b"revoked",
        _ => b"bye",
    };
    for leg in [control, media] {
        if !leg.is_closed() {
            leg.close_with_reason(code, reason);
        }
    }
}

pub(crate) async fn cancelled(config: Option<&SessionRecoveryConfig>) {
    match config {
        Some(config) => config.provider.cancelled().await,
        None => std::future::pending().await,
    }
}

/// Shared host/viewer retry driver. The caller races this whole future against
/// stop and sleep so cancellation covers backoff, both dials and both proofs.
pub(crate) async fn replace_pair(
    config: &SessionRecoveryConfig,
    active: u64,
    failure_kind: LegFailureKind,
    rebind: &mut RebindCoordinator,
    supervisor: &mut SessionRecoverySupervisor,
    mut report: impl FnMut(RecoveryStatus),
) -> Result<ReplacementLegPair, String> {
    let next_pair_generation = active.checked_add(1).ok_or("pair generation exhausted")?;
    let now = plugged_in_media::now_monotonic_us;
    let mut reason = format!("{failure_kind:?}");
    // A replacement that drops before its first picture belongs to the same
    // blackout. Charge its attempt and retain the original absolute deadline.
    if supervisor.started.is_some() {
        supervisor.failed(now(), &RecoveryError::Transient(reason.clone()));
    }
    while let Some(delay) = supervisor.retry_after(now()) {
        if !delay.is_zero() {
            tokio::select! {
                () = tokio::time::sleep(delay) => {}
                _ = rebind.next_rebind() => supervisor.network_changed(),
            }
            continue;
        }
        let Some(deadline) = supervisor.begin_attempt(now()) else {
            break;
        };
        let request = ReplacementPairRequest {
            session_id: config.session_id.clone(),
            custody_generation: config.custody_generation,
            next_pair_generation,
            attempt: supervisor.attempt,
            max_attempts: supervisor.limit,
            deadline,
            failure_kind,
        };
        let mut status = RecoveryStatus {
            phase: RecoveryPhase::Reconnecting,
            pair_generation: active,
            attempt: request.attempt,
            max_attempts: request.max_attempts,
            reason: Some(reason.clone()),
            next_retry_ms: None,
        };
        report(status.clone());
        let remaining = supervisor.remaining(now());
        if remaining.is_zero() {
            break;
        }
        let result = tokio::time::timeout(
            deadline.min(remaining),
            config.provider.establish_replacement(request),
        )
        .await
        .unwrap_or_else(|_| Err(RecoveryError::Transient("replacement timed out".into())));
        let error = match result {
            Ok(pair)
                if pair.pair_generation == next_pair_generation
                    && !supervisor.remaining(now()).is_zero()
                    && !pair.control.is_closed()
                    && !pair.media.is_closed() =>
            {
                return Ok(pair);
            }
            Ok(pair) => {
                close_pair(
                    &pair.control,
                    &pair.media,
                    plugged_in_transport::APP_CLOSE_REVOKED,
                );
                RecoveryError::Terminal(
                    "unexpected generation, expired or closed replacement pair".into(),
                )
            }
            Err(err) => err,
        };
        supervisor.failed(now(), &error);
        reason = match error {
            RecoveryError::Terminal(s) => return Err(s),
            RecoveryError::Transient(s) => s,
        };
        if let Some(delay) = supervisor.retry_after(now()) {
            status.reason = Some(reason.clone());
            status.next_retry_ms = Some(delay.as_millis() as u64);
            report(status);
        }
    }
    Err(format!("replacement budget exhausted ({reason})"))
}

type PairResult = Result<ReplacementLegPair, RecoveryError>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantCheckOutcome {
    Valid,
    Retry(String),
    Revoked(String),
}

type GrantCheck =
    dyn Fn(&str, u64) -> Pin<Box<dyn Future<Output = GrantCheckOutcome> + Send>> + Send + Sync;
type DialTarget = dyn Fn(BindLegRole, SocketAddr) -> SocketAddr + Send + Sync;

struct WaitingPeer {
    host: bool,
    generation: u64,
    sender: oneshot::Sender<PairResult>,
}

/// In-process rendezvous. Neither half can establish a new session or make
/// forward progress alone. The grant check must consult current host custody.
/// Call revoke on stop, sleep, lockdown or displacement to wake both halves.
pub struct SameGrantReplacementCoordinator {
    session_id: String,
    custody_generation: u64,
    verify: Arc<GrantCheck>,
    dial_target: Box<DialTarget>,
    revoked: watch::Sender<bool>,
    waiting: Mutex<Option<WaitingPeer>>,
    // Serialise generation reads with handoff and rollback. No caller can
    // observe the provisional generation if the peer drops its receiver.
    committed_binding: Mutex<Option<[u8; 32]>>,
    generation: std::sync::atomic::AtomicU64,
}

struct Participant {
    coordinator: Arc<SameGrantReplacementCoordinator>,
    host: bool,
}

impl SameGrantReplacementCoordinator {
    /// Convenience for synchronous authorities where every rejection is definitive.
    pub fn new_sync(
        session_id: String,
        custody_generation: u64,
        verify: impl Fn(&str, u64) -> Result<(), String> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Self::new(session_id, custody_generation, move |id, generation| {
            std::future::ready(match verify(id, generation) {
                Ok(()) => GrantCheckOutcome::Valid,
                Err(reason) => GrantCheckOutcome::Revoked(reason),
            })
        })
    }

    pub fn new<F>(
        session_id: String,
        custody_generation: u64,
        verify: impl Fn(&str, u64) -> F + Send + Sync + 'static,
    ) -> Arc<Self>
    where
        F: Future<Output = GrantCheckOutcome> + Send + 'static,
    {
        Self::with_leg_dial_proxy(session_id, custody_generation, verify, |_, addr| addr)
    }

    /// Route each new dial via a forwarding address. Pins and proofs still
    /// authenticate the original listener, independently of the UDP route.
    pub fn with_leg_dial_proxy<F>(
        session_id: String,
        custody_generation: u64,
        verify: impl Fn(&str, u64) -> F + Send + Sync + 'static,
        dial_target: impl Fn(BindLegRole, SocketAddr) -> SocketAddr + Send + Sync + 'static,
    ) -> Arc<Self>
    where
        F: Future<Output = GrantCheckOutcome> + Send + 'static,
    {
        Arc::new(Self {
            session_id,
            custody_generation,
            verify: Arc::new(move |id, generation| Box::pin(verify(id, generation))),
            dial_target: Box::new(dial_target),
            revoked: watch::channel(false).0,
            waiting: Mutex::new(None),
            committed_binding: Mutex::new(None),
            generation: std::sync::atomic::AtomicU64::new(1),
        })
    }

    pub fn host_provider(self: &Arc<Self>) -> Arc<dyn ReplacementPairProvider> {
        Arc::new(Participant {
            coordinator: self.clone(),
            host: true,
        })
    }

    pub fn viewer_provider(self: &Arc<Self>) -> Arc<dyn ReplacementPairProvider> {
        Arc::new(Participant {
            coordinator: self.clone(),
            host: false,
        })
    }

    /// Digest only, recorded after both proofs and a successful handoff.
    pub fn last_binding_digest(&self) -> Option<[u8; 32]> {
        *self
            .committed_binding
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn revoke(&self) {
        self.revoked.send_replace(true);
    }

    async fn validate(&self, req: &ReplacementPairRequest) -> Result<(), RecoveryError> {
        if *self.revoked.borrow()
            || self.session_id.is_empty()
            || req.session_id != self.session_id
            || req.custody_generation != self.custody_generation
        {
            return Err(RecoveryError::Terminal(
                "grant revoked or mismatched".into(),
            ));
        }
        let outcome = (self.verify)(&req.session_id, req.custody_generation).await;
        if *self.revoked.borrow() {
            return Err(RecoveryError::Terminal("grant revoked".into()));
        }
        match outcome {
            GrantCheckOutcome::Valid => Ok(()),
            GrantCheckOutcome::Retry(reason) => Err(RecoveryError::Transient(reason)),
            GrantCheckOutcome::Revoked(reason) => {
                self.revoke();
                Err(RecoveryError::Terminal(reason))
            }
        }
    }

    async fn rendezvous(&self, host: bool, req: ReplacementPairRequest) -> PairResult {
        use std::sync::atomic::Ordering;
        self.validate(&req).await?;
        let current = {
            let _commit = self
                .committed_binding
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.generation.load(Ordering::Acquire)
        };
        if current.checked_add(1) != Some(req.next_pair_generation) {
            return Err(RecoveryError::Terminal(
                "stale replacement generation".into(),
            ));
        }
        let (sender, receiver) = oneshot::channel();
        let other = {
            let mut slot = self
                .waiting
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(other) = slot.take().filter(|p| !p.sender.is_closed()) {
                if other.host == host || other.generation != req.next_pair_generation {
                    *slot = Some(other);
                    return Err(RecoveryError::Terminal(
                        "incompatible replacement request".into(),
                    ));
                }
                Some(other.sender)
            } else {
                *slot = Some(WaitingPeer {
                    host,
                    generation: req.next_pair_generation,
                    sender,
                });
                None
            }
        };
        let Some(other) = other else {
            // Both parties share the final authority check below. A second
            // async check after commit could strand one side on a retry.
            return receiver
                .await
                .map_err(|_| RecoveryError::Transient("peer cancelled dial".into()))?;
        };
        let result = self.fresh_pair(&req).await;
        let (server, client, digest) = match result {
            Ok(legs) => legs,
            Err(error) => {
                let _ = other.send(Err(error.clone()));
                return Err(error);
            }
        };
        let (local, remote) = if host {
            (server, client)
        } else {
            (client, server)
        };
        let retire = |pair: &ReplacementLegPair| {
            close_pair(&pair.control, &pair.media, APP_CLOSE_SUPERSEDED);
        };
        if let Err(error) = self.validate(&req).await {
            retire(&local);
            retire(&remote);
            let _ = other.send(Err(error.clone()));
            return Err(error);
        }
        let mut committed_digest = self
            .committed_binding
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if other.is_closed() {
            retire(&local);
            retire(&remote);
            return Err(RecoveryError::Transient(
                "peer rendezvous timed out before commit".into(),
            ));
        }
        if self
            .generation
            .compare_exchange(
                current,
                req.next_pair_generation,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            retire(&local);
            retire(&remote);
            return Err(RecoveryError::Terminal(
                "generation already committed".into(),
            ));
        }
        if let Err(undelivered) = other.send(Ok(remote)) {
            let _ = self.generation.compare_exchange(
                req.next_pair_generation,
                current,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            retire(&local);
            if let Ok(remote) = undelivered {
                retire(&remote);
            }
            return Err(RecoveryError::Transient(
                "peer left during pair commit".into(),
            ));
        }
        *committed_digest = Some(digest);
        Ok(local)
    }

    async fn fresh_pair(
        &self,
        req: &ReplacementPairRequest,
    ) -> Result<(ReplacementLegPair, ReplacementLegPair, [u8; 32]), RecoveryError> {
        let token = generate_session_binding_token().map_err(RecoveryError::Terminal)?;
        let slot = SingleUseBindSlot::new(&req.session_id, &token)
            .map_err(|e| RecoveryError::Terminal(e.to_string()))?;
        let route = self.dial_target.as_ref();
        let (control, media) = tokio::try_join!(
            fresh_leg(req, BindLegRole::Control, &slot, &token, route),
            fresh_leg(req, BindLegRole::Media, &slot, &token, route),
        )?;
        use sha2::{Digest, Sha256};
        if !slot.is_consumed(BindLegRole::Control)
            || !slot.is_consumed(BindLegRole::Media)
            || !matches!(
                slot.verify_proof(&req.session_id, token.as_bytes()),
                Err(crate::binding::BindError::Replay(_))
            )
        {
            return Err(RecoveryError::Terminal("binding not consumed".into()));
        }
        let digest = Sha256::digest(token.as_bytes()).into();
        let pair =
            |(control, control_peer): OwnedLeg, (media, media_peer): OwnedLeg| ReplacementLegPair {
                pair_generation: req.next_pair_generation,
                label_addr: control.remote_addr(),
                control,
                media,
                path: PathKind::DirectLan,
                carrier: CarrierTier::DirectLan,
                control_peer: Some(control_peer),
                media_peer: Some(media_peer),
            };
        Ok((pair(control.0, media.0), pair(control.1, media.1), digest))
    }
}

impl ReplacementPairProvider for Participant {
    fn establish_replacement(&self, request: ReplacementPairRequest) -> ReplacementFuture<'_> {
        Box::pin(async move {
            tokio::select! {
                biased;
                () = self.cancelled() => Err(RecoveryError::Terminal("grant revoked".into())),
                result = self.coordinator.rendezvous(self.host, request) => result,
            }
        })
    }

    fn cancelled(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            let mut revoked = self.coordinator.revoked.subscribe();
            let _ = revoked.wait_for(|b| *b).await;
        })
    }

    fn cancel(&self) {
        self.coordinator.revoke();
    }
}

type OwnedLeg = (LegSession, Arc<QuicPeer>);

async fn fresh_leg(
    req: &ReplacementPairRequest,
    role: BindLegRole,
    slot: &SingleUseBindSlot,
    token: &str,
    dial_target: &DialTarget,
) -> Result<(OwnedLeg, OwnedLeg), RecoveryError> {
    let (class, profile, session_role) = match role {
        BindLegRole::Control => (
            TrafficClass::InteractiveVoice,
            BufferProfile::Input,
            SessionRole::Input,
        ),
        BindLegRole::Media => (
            TrafficClass::InteractiveVideo,
            BufferProfile::Media,
            SessionRole::Media,
        ),
    };
    let bind = SocketAddr::from(([127, 0, 0, 1], 0));
    let setup_error = |e: plugged_in_transport::TransportError| {
        if e.is_network_rebind_candidate() {
            RecoveryError::Transient(e.to_string())
        } else {
            RecoveryError::Terminal(e.to_string())
        }
    };
    let client = Arc::new(QuicPeer::bind_client_only(bind, class, profile).map_err(setup_error)?);
    let server = Arc::new(
        QuicPeer::bind_mutual_pinned(bind, PathKind::DirectLan, class, profile, client.node_id())
            .map_err(setup_error)?,
    );
    let addr = dial_target(role, server.local_addr().map_err(setup_error)?);
    let (accepted, dialled) = tokio::try_join!(
        server.accept(),
        client.connect_pinned_with_role(addr, PathKind::DirectLan, session_role, server.node_id())
    )
    .map_err(setup_error)?;
    let accepted = accepted.ok_or_else(|| RecoveryError::Terminal("listener closed".into()))?;
    tokio::try_join!(
        verify_incoming_bind(&accepted, role, slot, req.deadline),
        send_bind_proof(&dialled, &req.session_id, role, token, req.deadline),
    )
    .map_err(RecoveryError::Terminal)?;
    Ok(((accepted.into(), server), (dialled.into(), client)))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct SuppliedPair(Mutex<Option<ReplacementLegPair>>);

    impl ReplacementPairProvider for SuppliedPair {
        fn establish_replacement(&self, req: ReplacementPairRequest) -> ReplacementFuture<'_> {
            assert_eq!(req.next_pair_generation, 2);
            let pair = self.0.lock().unwrap().take().unwrap();
            Box::pin(std::future::ready(Ok(pair)))
        }
    }

    #[tokio::test]
    async fn a06_driver_retires_stale_and_skipped_provider_generations() {
        let coordinator =
            SameGrantReplacementCoordinator::new_sync("active".into(), 1, |_, _| Ok(()));
        for generation in [1, 3] {
            let req = ReplacementPairRequest {
                session_id: "active".into(),
                custody_generation: 1,
                next_pair_generation: generation,
                attempt: 1,
                max_attempts: 1,
                deadline: RECOVERY_PER_ATTEMPT_TIMEOUT,
                failure_kind: LegFailureKind::Both,
            };
            let (pair, _peer, _) = tokio::time::timeout(req.deadline, coordinator.fresh_pair(&req))
                .await
                .unwrap()
                .unwrap();
            let control = pair.control.clone();
            let media = pair.media.clone();
            let provider = Arc::new(SuppliedPair(Mutex::new(Some(pair))));
            let config = SessionRecoveryConfig::new(req.session_id, 1, provider);
            let mut supervisor = SessionRecoverySupervisor::new(
                plugged_in_media::now_monotonic_us(),
                RECOVERY_OVERALL_BUDGET,
                1,
            );
            let result = replace_pair(
                &config,
                1,
                LegFailureKind::Both,
                &mut RebindCoordinator::default_window(None, None),
                &mut supervisor,
                |_| {},
            )
            .await;
            assert!(result.is_err());
            assert!(control.is_closed() && media.is_closed());
        }
    }

    #[test]
    fn dual_leg_input_policy_gates_single_radio_and_deduplicates_blackout() {
        assert!(should_mirror_input_dual_leg(true, Some("en0"), Some("en0")));
        assert!(!should_mirror_input_dual_leg(
            false,
            Some("en0"),
            Some("en0")
        ));
        assert!(!should_mirror_input_dual_leg(false, Some("en0"), None));
        assert!(should_mirror_input_dual_leg(
            false,
            Some("bridge0"),
            Some("en0")
        ));

        let mut deduper = DualLegInputDeduper::new();
        // Simulate 250 Hz stream across a 350 ms primary blackout (88 seqs arrive on leg G+1 only).
        for seq in 1u64..=200 {
            let primary_blackout = (50..138).contains(&seq);
            let got_primary = !primary_blackout && deduper.accept(seq);
            let got_secondary = deduper.accept(seq);
            assert!(
                got_primary ^ got_secondary,
                "seq {seq} must be delivered exactly once"
            );
        }
        assert_eq!(deduper.accepted(), 200);
        assert_eq!(deduper.duplicates(), 112);
    }

    #[test]
    fn proactive_upgrade_scheduler_promotes_tailscale_and_thunderbolt_debounced() {
        use plugged_in_platform::InterfaceMediaKind;

        let mut sched = ProactiveUpgradeScheduler::default();
        assert!(sched.should_probe_upgrade(
            0,
            PathKind::Tailscale,
            InterfaceMediaKind::Wifi,
            Some(InterfaceMediaKind::Wifi),
            true,
        ));
        sched.set_in_flight(true, 1_000);
        assert!(!sched.should_probe_upgrade(
            2_000,
            PathKind::Tailscale,
            InterfaceMediaKind::Wifi,
            Some(InterfaceMediaKind::Wifi),
            true,
        ));
        sched.set_in_flight(false, 2_000);
        // Before 15 s periodic interval, does not spam.
        assert!(!sched.should_probe_upgrade(
            5_000_000,
            PathKind::Tailscale,
            InterfaceMediaKind::Wifi,
            Some(InterfaceMediaKind::Wifi),
            true,
        ));
        // After 15 s periodic interval, retries LAN upgrade.
        assert!(sched.should_probe_upgrade(
            16_000_000,
            PathKind::Tailscale,
            InterfaceMediaKind::Wifi,
            Some(InterfaceMediaKind::Wifi),
            true,
        ));

        // On Direct LAN Wi-Fi, plugging in Thunderbolt triggers upgrade only after 75 ms debounce.
        sched.on_network_change(20_000_000);
        assert!(!sched.should_probe_upgrade(
            20_050_000,
            PathKind::DirectLan,
            InterfaceMediaKind::Wifi,
            Some(InterfaceMediaKind::Thunderbolt),
            true,
        ));
        assert!(sched.should_probe_upgrade(
            20_080_000,
            PathKind::DirectLan,
            InterfaceMediaKind::Wifi,
            Some(InterfaceMediaKind::Thunderbolt),
            true,
        ));
        // No upgrade when already on Thunderbolt.
        assert!(!sched.should_probe_upgrade(
            20_080_000,
            PathKind::DirectLan,
            InterfaceMediaKind::Thunderbolt,
            Some(InterfaceMediaKind::Thunderbolt),
            true,
        ));
    }
}
