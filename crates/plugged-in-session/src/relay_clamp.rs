//! Locked Decision 3 / ADR-006 §5 — default-on `CappedRecovery` relay governor.
//!
//! While **either** session leg traverses **any** relay ([`CarrierTier::IrohRelay`],
//! [`NetworkPath::TailscaleDerp`], or [`NetworkPath::TailscalePeerRelay`], see
//! [`is_capped_recovery_relayed`]):
//! - [`RelayFallbackPolicy::CappedRecovery`] (default): clamp the ABR video target to
//!   `<= 1.5 Mbps` and frame pacing to `<= 30 fps` (forced keyframes included: they take the
//!   next free 33.3 ms slot), keep `0.0 Mbps` static-screen idle skip, and leave `VO` HID
//!   input + `PICR` cursor at full rate (never touched here).
//! - [`RelayFallbackPolicy::DirectOnlyPause`]: pause video entirely.
//! - `HardNoRelay` clipboard guard: refuse bulk clipboard in **both** directions while
//!   relayed. [`ClipboardAbortSignal`] lets host and viewer abort an in-flight transfer the
//!   instant the clamp engages.
//!
//! Two legs: bulk clipboard rides the `VO` control leg while video rides `VI`. Feed both with
//! [`RelayClampGovernor::observe_legs`]: the clamp engages when **either** leg is relayed and
//! lifts only after **both** legs have held direct for the full window, so a direct `VI` can
//! never re-enable clipboard over a relayed `VO`. [`RelayClampGovernor::observe`] feeds a
//! single leg (the `VI` media leg, or one shared leg).
//!
//! Entering the clamp is immediate. Lifting it requires a **continuous**
//! [`RELAY_LIFT_STABILITY_SECS`] (`5 s`) window of direct observations
//! ([`is_direct_for_relay_lift`]); any relayed, `Idle`, or `Unavailable` observation resets
//! the window (and counts in [`RelayClampGovernor::lift_resets`]). A session that starts
//! direct is never clamped. The literal [`plugged_in_protocol::is_https_relayed`] helper stays
//! for telemetry only.
//!
//! Concurrency: observations are serialized by a small internal mutex, so two tasks feeding
//! the governor at once can never interleave a lift with a newer relay entry or publish clamp
//! signals out of order; an observation older than the last accepted one is ignored. Readers
//! stay lock-free: [`RelayClampGovernor::clamp_kbps`], [`RelayClampGovernor::clamp_fps`],
//! [`RelayClampGovernor::admit_frame`], [`RelayClampGovernor::is_relayed`],
//! [`RelayClampGovernor::is_relayed_low_bandwidth`], [`RelayClampGovernor::video_paused`],
//! [`RelayClampGovernor::clipboard_allowed`], and [`RelayClampGovernor::carrier_tier`] read
//! one packed atomic (tier and clamp bit together, so a single read never tears).

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use plugged_in_protocol::{
    CarrierTier, NetworkPath, RELAY_LIFT_STABILITY_SECS, RELAY_LIFT_STABILITY_US,
    RELAYED_MAX_BITRATE_BPS, RELAYED_MAX_FPS, RelayFallbackPolicy, is_capped_recovery_relayed,
    is_direct_for_relay_lift,
};
use tokio::sync::watch;

/// `CappedRecovery` bitrate ceiling in kbps.
pub const RELAYED_MAX_KBPS: u32 = RELAYED_MAX_BITRATE_BPS / 1000;
/// Minimum inter-frame interval under the `<= 30 fps` clamp.
pub const RELAYED_MIN_FRAME_INTERVAL_US: u64 = 1_000_000 / RELAYED_MAX_FPS as u64;
/// Scheduling slack so a frame landing a hair early (capture phase jitter) is not pushed to
/// the next slot, which would halve the effective rate. Never admits more than 30 fps over 1 s.
const PACING_SLACK_US: u64 = 1_000;
/// Sentinel for "no direct stability window running" in the lock-free countdown mirror.
const NO_DIRECT_SINCE: u64 = u64::MAX;
/// Clamp bit of the packed `(relayed, tier)` state; the low byte is the tier code.
const RELAYED_BIT: u16 = 1 << 8;

const fn pack(relayed: bool, tier: CarrierTier) -> u16 {
    (tier.to_code() as u16) | if relayed { RELAYED_BIT } else { 0 }
}

/// Direction of the transition at the atomic swap, even if the tier changes again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayTransition {
    /// The clamp engaged (immediately on the first relayed observation).
    Entered,
    /// The clamp lifted after `5 s` of continuous direct observations.
    Lifted,
}

/// Pre-encode admission verdict from [`RelayClampGovernor::admit_frame_kind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameAdmission {
    /// Do not encode this frame (idle skip, paused, or paced out).
    Skip,
    /// Encode this frame normally.
    Emit,
    /// Encode this frame as a keyframe: it was forced now, or an earlier forced keyframe was
    /// deferred to this slot by the `<= 30 fps` clamp.
    EmitKeyframe,
}

/// Clamp state published to [`ClipboardAbortSignal`] subscribers on every transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct ClampSignal {
    /// Monotonic count of clamp entries.
    entries: u64,
    relayed: bool,
}

/// Writer-side hysteresis state, only touched under the governor's `observe_state` mutex.
#[derive(Debug, Default)]
struct ObserveState {
    /// Last accepted observation (`µs` since `epoch`); older observations are ignored.
    last_observed_us: Option<u64>,
    /// Start of the current continuous direct window (`µs` since `epoch`).
    direct_since_us: Option<u64>,
    relayed: bool,
}

/// One leg observation: carrier tier plus canonical path.
#[derive(Clone, Copy)]
struct Leg<'a> {
    tier: CarrierTier,
    path: &'a NetworkPath,
}

impl Leg<'_> {
    fn relayed(self) -> bool {
        is_capped_recovery_relayed(self.tier, self.path)
    }

    fn direct(self) -> bool {
        is_direct_for_relay_lift(self.tier, self.path)
    }
}

/// Tier reported while clamped: always a relay tier, so a held tier alone tells every reader
/// (HUD, FFI) that the clamp is engaged. A direct-looking tier relayed only by its path
/// (`TailscaleDirect` over `TailscalePeerRelay` / `TailscaleDerp`) reads as
/// `TailscaleRelay`; an `IrohDirect` tier relayed by path reads as `IrohRelay`.
fn relayed_display_tier(leg: Leg<'_>) -> CarrierTier {
    match (leg.tier, leg.path) {
        (CarrierTier::IrohRelay { .. } | CarrierTier::TailscaleRelay, _) => leg.tier,
        (_, NetworkPath::TailscaleDerp { .. } | NetworkPath::TailscalePeerRelay) => {
            CarrierTier::TailscaleRelay
        }
        (CarrierTier::IrohDirect, _) => CarrierTier::IrohRelay {
            capped_recovery: false,
        },
        (tier, _) => tier,
    }
}

/// `true` when `tier` is one [`RelayClampGovernor::carrier_tier`] reports only while clamped
/// (or a raw relayed tier): use it to read an already-held tier without stacking a second
/// `5 s` hold.
#[must_use]
pub const fn is_held_relay_tier(tier: CarrierTier) -> bool {
    matches!(
        tier,
        CarrierTier::IrohRelay { .. } | CarrierTier::TailscaleRelay
    )
}

/// Relay clamp state shared by the session loop (writer) and the encoder thread, HUD and
/// clipboard tasks (lock-free readers).
#[derive(Debug)]
pub struct RelayClampGovernor {
    policy: RelayFallbackPolicy,
    /// Base of the governor's monotonic microsecond clock.
    epoch: Instant,
    /// Packed `(relayed, tier)`: [`RELAYED_BIT`] plus the tier code.
    state: AtomicU16,
    transitions: AtomicU64,
    relay_entries: AtomicU64,
    /// Lock-free mirror of [`ObserveState::direct_since_us`] for the HUD countdown, or
    /// [`NO_DIRECT_SINCE`].
    direct_since_us: AtomicU64,
    lift_resets: AtomicU64,
    /// Next admissible frame slot (`0` = unpaced).
    last_frame_us: AtomicU64,
    /// A forced keyframe was paced out and is owed at the next admitted slot.
    deferred_keyframe: AtomicBool,
    frames_paced_out: AtomicU64,
    idle_skips: AtomicU64,
    clipboard_refusals: AtomicU64,
    /// Serializes observations; every clamp transition and watch publish happens under it.
    observe_state: Mutex<ObserveState>,
    clipboard_signal: watch::Sender<ClampSignal>,
}

impl Default for RelayClampGovernor {
    fn default() -> Self {
        Self::new(RelayFallbackPolicy::default())
    }
}

impl RelayClampGovernor {
    #[must_use]
    pub fn new(policy: RelayFallbackPolicy) -> Self {
        Self {
            policy,
            epoch: Instant::now(),
            state: AtomicU16::new(pack(false, CarrierTier::Unavailable)),
            transitions: AtomicU64::new(0),
            relay_entries: AtomicU64::new(0),
            direct_since_us: AtomicU64::new(NO_DIRECT_SINCE),
            lift_resets: AtomicU64::new(0),
            last_frame_us: AtomicU64::new(0),
            deferred_keyframe: AtomicBool::new(false),
            frames_paced_out: AtomicU64::new(0),
            idle_skips: AtomicU64::new(0),
            clipboard_refusals: AtomicU64::new(0),
            observe_state: Mutex::new(ObserveState::default()),
            clipboard_signal: watch::channel(ClampSignal::default()).0,
        }
    }

    #[must_use]
    pub const fn policy(&self) -> RelayFallbackPolicy {
        self.policy
    }

    /// ADR-006 §5 lift hysteresis window (`5 s`).
    #[must_use]
    pub const fn lift_stability() -> Duration {
        Duration::from_secs(RELAY_LIFT_STABILITY_SECS)
    }

    /// Feed the live media-leg tier + canonical path at `Instant::now()`. Returns `true` when
    /// the clamp state flipped so callers re-apply encoder targets. Call it periodically
    /// (the host path tick runs at 10 Hz) so a held direct path lifts the clamp after `5 s`
    /// even when the tier itself never changes again.
    pub fn observe(&self, tier: CarrierTier, path: &NetworkPath) -> bool {
        self.observe_at(tier, path, Instant::now())
    }

    /// [`Self::observe`] at an explicit monotonic instant (deterministic tests, replay).
    pub fn observe_at(&self, tier: CarrierTier, path: &NetworkPath, now: Instant) -> bool {
        self.observe_transition_at(tier, path, now).is_some()
    }

    /// [`Self::observe_transition_at`] at `Instant::now()`.
    pub fn observe_transition(
        &self,
        tier: CarrierTier,
        path: &NetworkPath,
    ) -> Option<RelayTransition> {
        self.observe_transition_at(tier, path, Instant::now())
    }

    /// Feed one single-leg observation at monotonic `now` and report the clamp transition:
    /// - relayed ([`is_capped_recovery_relayed`]) -> clamp at once, reset the direct window,
    ///   fire [`ClipboardAbortSignal`];
    /// - unclamped and not relayed -> pass-through (no stability penalty);
    /// - clamped and direct ([`is_direct_for_relay_lift`]) -> start or continue the direct
    ///   window; lift once it has held for `>= 5 s`;
    /// - clamped and `Idle` / `Unavailable` -> reset the direct window, stay clamped.
    ///
    /// While clamped, [`Self::carrier_tier`] keeps reporting the last relayed tier until the
    /// lift, so the HUD pill never clears early. An instant earlier than the last accepted
    /// observation is ignored (returns `None`, changes nothing).
    pub fn observe_transition_at(
        &self,
        tier: CarrierTier,
        path: &NetworkPath,
        now: Instant,
    ) -> Option<RelayTransition> {
        self.observe_inner(Leg { tier, path }, None, now)
    }

    /// Feed both session legs at `Instant::now()`: `media` (`VI`, video) and `control` (`VO`,
    /// input + bulk clipboard). Returns `true` when the clamp flipped.
    pub fn observe_legs(
        &self,
        media_tier: CarrierTier,
        media_path: &NetworkPath,
        control_tier: CarrierTier,
        control_path: &NetworkPath,
    ) -> bool {
        self.observe_legs_at(
            media_tier,
            media_path,
            control_tier,
            control_path,
            Instant::now(),
        )
    }

    /// [`Self::observe_legs`] at an explicit monotonic instant.
    pub fn observe_legs_at(
        &self,
        media_tier: CarrierTier,
        media_path: &NetworkPath,
        control_tier: CarrierTier,
        control_path: &NetworkPath,
        now: Instant,
    ) -> bool {
        self.observe_legs_transition_at(media_tier, media_path, control_tier, control_path, now)
            .is_some()
    }

    /// Two-leg [`Self::observe_transition_at`]: the clamp engages when **either** leg is
    /// relayed, and the `5 s` lift window advances only while **both** legs are direct. Any
    /// non-direct observation on either leg resets the window. The reported tier is the
    /// media tier, or the relayed control tier while only `VO` is relayed (so the HUD shows
    /// `Relayed` whenever clipboard is suppressed).
    pub fn observe_legs_transition_at(
        &self,
        media_tier: CarrierTier,
        media_path: &NetworkPath,
        control_tier: CarrierTier,
        control_path: &NetworkPath,
        now: Instant,
    ) -> Option<RelayTransition> {
        self.observe_inner(
            Leg {
                tier: media_tier,
                path: media_path,
            },
            Some(Leg {
                tier: control_tier,
                path: control_path,
            }),
            now,
        )
    }

    fn observe_inner(
        &self,
        media: Leg<'_>,
        control: Option<Leg<'_>>,
        now: Instant,
    ) -> Option<RelayTransition> {
        let now_us = self.monotonic_us(now);
        let mut st = self
            .observe_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if st.last_observed_us.is_some_and(|last| now_us < last) {
            // Stale: a newer observation already won the lock (out-of-order caller).
            return None;
        }
        st.last_observed_us = Some(now_us);

        let relayed_leg = if media.relayed() {
            Some(media)
        } else {
            control.filter(|c| c.relayed())
        };
        if let Some(leg) = relayed_leg {
            self.reset_direct_hold(&mut st);
            let capped = self.policy == RelayFallbackPolicy::CappedRecovery;
            self.state.store(
                pack(true, relayed_display_tier(leg).with_capped_recovery(capped)),
                Ordering::Release,
            );
            if st.relayed {
                return None;
            }
            st.relayed = true;
            self.transitions.fetch_add(1, Ordering::AcqRel);
            let entries = self
                .relay_entries
                .fetch_add(1, Ordering::AcqRel)
                .saturating_add(1);
            self.clipboard_signal.send_replace(ClampSignal {
                entries,
                relayed: true,
            });
            return Some(RelayTransition::Entered);
        }
        if !st.relayed {
            self.reset_direct_hold(&mut st);
            self.state.store(
                pack(false, media.tier.with_capped_recovery(false)),
                Ordering::Release,
            );
            return None;
        }
        if !(media.direct() && control.is_none_or(Leg::direct)) {
            self.reset_direct_hold(&mut st);
            return None;
        }
        let since = *st.direct_since_us.get_or_insert(now_us);
        self.direct_since_us.store(since, Ordering::Release);
        if now_us.saturating_sub(since) < RELAY_LIFT_STABILITY_US {
            return None;
        }
        st.relayed = false;
        st.direct_since_us = None;
        self.direct_since_us
            .store(NO_DIRECT_SINCE, Ordering::Release);
        self.state.store(
            pack(false, media.tier.with_capped_recovery(false)),
            Ordering::Release,
        );
        self.transitions.fetch_add(1, Ordering::AcqRel);
        self.clipboard_signal.send_replace(ClampSignal {
            entries: self.relay_entries.load(Ordering::Acquire),
            relayed: false,
        });
        Some(RelayTransition::Lifted)
    }

    /// The one interruption path for every non-direct observation (relayed, `Idle`,
    /// `Unavailable`, non-direct path, or a non-direct second leg): counts an interrupted
    /// direct window in [`Self::lift_resets`].
    fn reset_direct_hold(&self, st: &mut ObserveState) {
        if st.direct_since_us.take().is_some() {
            self.lift_resets.fetch_add(1, Ordering::Relaxed);
        }
        self.direct_since_us
            .store(NO_DIRECT_SINCE, Ordering::Release);
    }

    /// Microseconds since `epoch`, saturating below [`NO_DIRECT_SINCE`].
    fn monotonic_us(&self, now: Instant) -> u64 {
        u64::try_from(now.saturating_duration_since(self.epoch).as_micros())
            .unwrap_or(NO_DIRECT_SINCE - 1)
            .min(NO_DIRECT_SINCE - 1)
    }

    /// Remaining direct hold before the clamp lifts at `now`: `Some` only while clamped
    /// with a direct stability window running (HUD countdown, diagnostics). Lock-free.
    #[must_use]
    pub fn pending_lift_remaining_at(&self, now: Instant) -> Option<Duration> {
        if !self.is_relayed() {
            return None;
        }
        let since = self.direct_since_us.load(Ordering::Acquire);
        if since == NO_DIRECT_SINCE {
            return None;
        }
        let held = self.monotonic_us(now).saturating_sub(since);
        Some(Duration::from_micros(
            RELAY_LIFT_STABILITY_US.saturating_sub(held),
        ))
    }

    /// Subscribe a bulk-clipboard sender (host `VO` bulk or viewer outbound clipboard) to
    /// clamp transitions. The signal is armed at the current entry count: call
    /// [`ClipboardAbortSignal::rearm`] right before each new transfer.
    #[must_use]
    pub fn clipboard_abort_signal(&self) -> ClipboardAbortSignal {
        let rx = self.clipboard_signal.subscribe();
        let armed_entries = rx.borrow().entries;
        ClipboardAbortSignal { rx, armed_entries }
    }

    /// Monotonic count of clamp entries (each one aborts in-flight clipboard transfers).
    #[must_use]
    pub fn relay_entries(&self) -> u64 {
        self.relay_entries.load(Ordering::Acquire)
    }

    /// Count of direct stability windows interrupted before the `5 s` lift.
    #[must_use]
    pub fn lift_resets(&self) -> u64 {
        self.lift_resets.load(Ordering::Relaxed)
    }

    /// Live carrier tier (with `capped_recovery` set while clamped). Lock-free.
    #[must_use]
    pub fn carrier_tier(&self) -> CarrierTier {
        CarrierTier::from_code((self.state.load(Ordering::Acquire) & 0xFF) as u8)
    }

    /// `true` while the clamp is engaged (any relay on either fed leg, either policy),
    /// including the `5 s` direct hold before a lift.
    #[inline]
    #[must_use]
    pub fn is_relayed(&self) -> bool {
        self.state.load(Ordering::Acquire) & RELAYED_BIT != 0
    }

    /// `true` while relayed AND clamped under `CappedRecovery` (`Relayed · Low-Bandwidth`).
    #[inline]
    #[must_use]
    pub fn is_relayed_low_bandwidth(&self) -> bool {
        self.is_relayed() && self.policy == RelayFallbackPolicy::CappedRecovery
    }

    /// `true` while relayed under `DirectOnlyPause` (no video datagrams at all).
    #[inline]
    #[must_use]
    pub fn video_paused(&self) -> bool {
        self.is_relayed() && self.policy == RelayFallbackPolicy::DirectOnlyPause
    }

    /// Monotonic count of clamp enter/leave transitions.
    #[must_use]
    pub fn transitions(&self) -> u64 {
        self.transitions.load(Ordering::Acquire)
    }

    /// Clamp an ABR target (kbps) to `<= 1.5 Mbps` while relayed-low-bandwidth.
    #[inline]
    #[must_use]
    pub fn clamp_kbps(&self, kbps: u32) -> u32 {
        if self.is_relayed_low_bandwidth() {
            kbps.min(RELAYED_MAX_KBPS)
        } else {
            kbps
        }
    }

    /// Clamp a frame rate to `<= 30 fps` while relayed-low-bandwidth.
    #[inline]
    #[must_use]
    pub fn clamp_fps(&self, fps: u32) -> u32 {
        if self.is_relayed_low_bandwidth() {
            fps.min(RELAYED_MAX_FPS)
        } else {
            fps
        }
    }

    /// Effective encoder frame period (`>= 33.3 ms` while clamped).
    #[must_use]
    pub fn frame_period(&self, native: Duration) -> Duration {
        if self.is_relayed_low_bandwidth() {
            native.max(Duration::from_micros(RELAYED_MIN_FRAME_INTERVAL_US))
        } else {
            native
        }
    }

    /// Frame admission at `now_us`:
    /// - static screen (`content_changed == false`, not forced) -> never emit (`0.0 Mbps`);
    /// - `DirectOnlyPause` while relayed -> never emit;
    /// - `CappedRecovery` while relayed -> at most one frame per 33.3 ms. Forced keyframes
    ///   obey the same slots: one that lands before the next slot is paced out and recorded
    ///   as owed (repeated requests coalesce), and [`Self::admit_frame_kind`] upgrades the
    ///   next admitted frame to a keyframe, so recovery IDRs are never starved and never
    ///   exceed 30 fps;
    /// - direct path -> always emit.
    pub fn admit_frame(&self, now_us: u64, content_changed: bool, force_keyframe: bool) -> bool {
        if !content_changed && !force_keyframe {
            self.idle_skips.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if self.video_paused() {
            self.frames_paced_out.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if !self.is_relayed_low_bandwidth() {
            self.last_frame_us.store(0, Ordering::Release);
            return true;
        }
        if self.take_relayed_slot(now_us) {
            return true;
        }
        self.frames_paced_out.fetch_add(1, Ordering::Relaxed);
        if force_keyframe {
            self.deferred_keyframe.store(true, Ordering::Release);
        }
        false
    }

    /// [`Self::admit_frame`] plus the keyframe decision: an admitted frame is
    /// [`FrameAdmission::EmitKeyframe`] when forced now or when a forced keyframe was paced
    /// out earlier (consumed here, so concurrent callers emit it once).
    pub fn admit_frame_kind(
        &self,
        now_us: u64,
        content_changed: bool,
        force_keyframe: bool,
    ) -> FrameAdmission {
        let owed = self.deferred_keyframe.load(Ordering::Acquire);
        if !self.admit_frame(now_us, content_changed || owed, force_keyframe) {
            return FrameAdmission::Skip;
        }
        if self.deferred_keyframe.swap(false, Ordering::AcqRel) || force_keyframe {
            FrameAdmission::EmitKeyframe
        } else {
            FrameAdmission::Emit
        }
    }

    /// Take (and clear) a forced keyframe that the `<= 30 fps` clamp deferred. Encoder loops
    /// that only use [`Self::admit_frame`] OR this into their next admitted frame's
    /// keyframe flag.
    pub fn take_deferred_keyframe(&self) -> bool {
        self.deferred_keyframe.swap(false, Ordering::AcqRel)
    }

    /// Claim the next `<= 30 fps` slot at `now_us`. Slot-based pacing: each admitted frame
    /// advances the next slot by exactly one 33.3 ms interval, so the sustained rate can
    /// never exceed 30 fps even with the small early-arrival slack.
    fn take_relayed_slot(&self, now_us: u64) -> bool {
        let mut next = self.last_frame_us.load(Ordering::Acquire);
        loop {
            if next != 0 && now_us.saturating_add(PACING_SLACK_US) < next {
                return false;
            }
            let new_next =
                if next == 0 || now_us > next.saturating_add(RELAYED_MIN_FRAME_INTERVAL_US) {
                    now_us.saturating_add(RELAYED_MIN_FRAME_INTERVAL_US)
                } else {
                    next.saturating_add(RELAYED_MIN_FRAME_INTERVAL_US)
                };
            match self.last_frame_us.compare_exchange_weak(
                next,
                new_next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => next = actual,
            }
        }
    }

    /// `HardNoRelay` guard: bulk clipboard is refused in both directions whenever
    /// [`Self::is_relayed`] (`IrohRelay`, `TailscaleDerp`, or `TailscalePeerRelay`, and
    /// through the `5 s` direct hold before a lift).
    pub fn clipboard_allowed(&self) -> bool {
        let relayed = self.is_relayed();
        if relayed {
            self.clipboard_refusals.fetch_add(1, Ordering::Relaxed);
        }
        !relayed
    }

    #[must_use]
    pub fn frames_paced_out(&self) -> u64 {
        self.frames_paced_out.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn idle_skips(&self) -> u64 {
        self.idle_skips.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn clipboard_refusals(&self) -> u64 {
        self.clipboard_refusals.load(Ordering::Relaxed)
    }
}

/// Bidirectional `HardNoRelay` abort hook for in-flight bulk clipboard transfers.
///
/// Obtain one per sender with [`RelayClampGovernor::clipboard_abort_signal`], call
/// [`Self::rearm`] right before starting a transfer, and race the transfer against
/// [`Self::aborted`] in a `tokio::select!`. Both futures are cancel-safe. If the governor is
/// dropped, [`Self::aborted`] resolves (fail closed) and [`Self::resumed`] never does.
#[derive(Debug, Clone)]
pub struct ClipboardAbortSignal {
    rx: watch::Receiver<ClampSignal>,
    armed_entries: u64,
}

impl ClipboardAbortSignal {
    /// Arm at the current clamp-entry count so only a *new* relay entry aborts the next
    /// transfer. Returns `false` if the clamp is engaged right now (do not start).
    pub fn rearm(&mut self) -> bool {
        let state = *self.rx.borrow_and_update();
        self.armed_entries = state.entries;
        !state.relayed
    }

    /// `true` when the clamp is engaged now or has engaged since the last [`Self::rearm`].
    #[must_use]
    pub fn is_aborted(&self) -> bool {
        let state = *self.rx.borrow();
        state.relayed || state.entries != self.armed_entries
    }

    /// Resolve as soon as the clamp engages (or already has since [`Self::rearm`]).
    pub async fn aborted(&mut self) {
        loop {
            let state = *self.rx.borrow_and_update();
            if state.relayed || state.entries != self.armed_entries {
                return;
            }
            if self.rx.changed().await.is_err() {
                return;
            }
        }
    }

    /// Resolve once the clamp has lifted (clipboard allowed again after the `5 s` hold).
    pub async fn resumed(&mut self) {
        loop {
            if !self.rx.borrow_and_update().relayed {
                return;
            }
            if self.rx.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RELAY: CarrierTier = CarrierTier::IrohRelay {
        capped_recovery: false,
    };

    fn derp() -> NetworkPath {
        NetworkPath::TailscaleDerp {
            region: "fra".into(),
        }
    }

    /// Observe a direct path at `t` and again after the full `5 s` stability window.
    fn lift_at(g: &RelayClampGovernor, tier: CarrierTier, path: &NetworkPath, t: Instant) -> bool {
        let first = g.observe_at(tier, path, t);
        first || g.observe_at(tier, path, t + RelayClampGovernor::lift_stability())
    }

    #[test]
    fn only_a_stable_relay_exit_reports_a_lift() {
        let g = RelayClampGovernor::default();
        let t0 = Instant::now();
        let ms = |v| t0 + Duration::from_millis(v);
        let direct =
            |t| g.observe_transition_at(CarrierTier::IrohDirect, &NetworkPath::DirectLan, t);
        assert_eq!(
            direct(ms(0)),
            None,
            "direct start is unclamped, no transition"
        );
        assert_eq!(
            g.observe_transition_at(RELAY, &NetworkPath::Idle, ms(10)),
            Some(RelayTransition::Entered)
        );
        assert_eq!(
            g.observe_transition_at(RELAY, &NetworkPath::Idle, ms(20)),
            None
        );
        assert_eq!(direct(ms(100)), None);
        assert_eq!(direct(ms(5_099)), None);
        assert_eq!(direct(ms(5_100)), Some(RelayTransition::Lifted));
        assert_eq!(direct(ms(5_200)), None);
        assert_eq!(g.transitions(), 2);
        assert_eq!(g.relay_entries(), 1);
    }

    #[test]
    fn capped_recovery_clamps_at_once_and_lifts_after_5s_direct() {
        let g = RelayClampGovernor::default();
        let t0 = Instant::now();
        assert_eq!(g.policy(), RelayFallbackPolicy::CappedRecovery);
        assert!(!g.observe_at(CarrierTier::DirectLan, &NetworkPath::DirectLan, t0));
        assert_eq!(g.clamp_kbps(35_000), 35_000);
        assert_eq!(g.clamp_fps(120), 120);

        assert!(g.observe_at(RELAY, &NetworkPath::Idle, t0));
        assert!(g.is_relayed_low_bandwidth());
        assert!(g.carrier_tier().is_capped_recovery());
        assert_eq!(g.clamp_kbps(35_000), 1_500);
        assert!(g.clamp_kbps(35_000) * 1000 <= RELAYED_MAX_BITRATE_BPS);
        assert_eq!(g.clamp_kbps(900), 900);
        assert_eq!(g.clamp_fps(120), 30);
        assert_eq!(
            g.frame_period(Duration::from_micros(16_667)),
            Duration::from_micros(33_333)
        );

        // Hole-punch upgrade: still clamped until 5 s of continuous direct.
        let up = t0 + Duration::from_secs(1);
        assert!(!g.observe_at(CarrierTier::IrohDirect, &NetworkPath::DirectLan, up));
        assert!(g.is_relayed_low_bandwidth());
        assert!(
            g.carrier_tier().is_capped_recovery(),
            "HUD keeps the relayed tier"
        );
        assert_eq!(
            g.pending_lift_remaining_at(up + Duration::from_millis(1_500)),
            Some(Duration::from_millis(3_500))
        );
        assert!(g.observe_at(
            CarrierTier::IrohDirect,
            &NetworkPath::DirectLan,
            up + Duration::from_secs(5)
        ));
        assert!(!g.is_relayed_low_bandwidth());
        assert_eq!(g.carrier_tier(), CarrierTier::IrohDirect);
        assert_eq!(
            g.pending_lift_remaining_at(up + Duration::from_secs(6)),
            None
        );
        assert_eq!(g.clamp_kbps(35_000), 35_000);
        assert_eq!(g.clamp_fps(120), 120);
        assert_eq!(g.transitions(), 2);
    }

    #[test]
    fn peer_relay_and_derp_clamp_like_iroh_relay() {
        for (tier, path) in [
            (RELAY, NetworkPath::Idle),
            (CarrierTier::TailscaleRelay, derp()),
            (CarrierTier::TailscaleRelay, NetworkPath::TailscalePeerRelay),
            (
                CarrierTier::TailscaleDirect,
                NetworkPath::TailscalePeerRelay,
            ),
        ] {
            let g = RelayClampGovernor::default();
            assert!(g.observe(tier, &path), "{tier:?}/{path:?}");
            assert!(g.is_relayed_low_bandwidth());
            assert_eq!(g.clamp_kbps(8_000), RELAYED_MAX_KBPS);
            assert_eq!(g.clamp_fps(60), RELAYED_MAX_FPS);
            assert!(!g.clipboard_allowed(), "HardNoRelay on {tier:?}/{path:?}");
            assert_eq!(g.clipboard_refusals(), 1);
        }
    }

    #[test]
    fn hard_no_relay_clipboard_matrix() {
        let cases = [
            (CarrierTier::DirectLan, NetworkPath::DirectLan, true),
            (
                CarrierTier::TailscaleDirect,
                NetworkPath::TailscaleDirect,
                true,
            ),
            (CarrierTier::IrohDirect, NetworkPath::DirectLan, true),
            (CarrierTier::Idle, NetworkPath::Idle, true),
            (
                CarrierTier::TailscaleRelay,
                NetworkPath::TailscalePeerRelay,
                false,
            ),
            (RELAY, NetworkPath::Idle, false),
            (CarrierTier::TailscaleRelay, derp(), false),
        ];
        for (tier, path, allowed) in cases {
            let g = RelayClampGovernor::default();
            g.observe(tier, &path);
            assert_eq!(g.clipboard_allowed(), allowed, "{tier:?} / {path:?}");
        }
    }

    #[test]
    fn interruptions_reset_the_direct_window() {
        let g = RelayClampGovernor::default();
        let t0 = Instant::now();
        let ms = |v| t0 + Duration::from_millis(v);
        let direct = |t| {
            g.observe_at(
                CarrierTier::TailscaleDirect,
                &NetworkPath::TailscaleDirect,
                t,
            )
        };
        assert!(g.observe_at(
            CarrierTier::TailscaleRelay,
            &NetworkPath::TailscalePeerRelay,
            ms(0)
        ));
        assert!(!direct(ms(100)));
        assert!(!direct(ms(4_999)));
        // Unavailable at 4.9 s into the window resets it (and never advances it).
        assert!(!g.observe_at(
            CarrierTier::Unavailable,
            &NetworkPath::Unavailable,
            ms(5_000)
        ));
        assert_eq!(g.lift_resets(), 1);
        assert!(!direct(ms(5_100)));
        assert!(
            !direct(ms(10_000)),
            "4.9 s after the reset is still clamped"
        );
        assert!(g.is_relayed());
        // Idle also resets.
        assert!(!g.observe_at(CarrierTier::Idle, &NetworkPath::Idle, ms(10_001)));
        assert_eq!(g.lift_resets(), 2);
        assert!(!direct(ms(10_002)));
        assert!(direct(ms(15_002)));
        assert!(g.clipboard_allowed());
    }

    #[test]
    fn frame_pacing_30fps_static_idle_skip_and_keyframes() {
        let g = RelayClampGovernor::default();
        let t0 = Instant::now();
        g.observe_at(RELAY, &NetworkPath::Idle, t0);
        // Offer a 120 Hz frame stream for 1 s.
        let admitted = (0..120u64)
            .filter(|i| g.admit_frame(1 + i * 8_333, true, false))
            .count();
        assert!((28..=30).contains(&admitted), "admitted={admitted}");
        // Static screen: zero frames, zero packets.
        let before = g.idle_skips();
        assert!((0..60u64).all(|i| !g.admit_frame(2_000_000 + i * 16_667, false, false)));
        assert_eq!(g.idle_skips() - before, 60);
        // A forced keyframe inside an occupied slot is deferred (coalesced) to the next
        // 33.3 ms slot and emitted there as a keyframe, never above 30 fps.
        assert!(g.admit_frame(3_000_000, true, false));
        assert!(!g.admit_frame(3_000_001, true, true));
        assert!(!g.admit_frame(3_000_002, true, true));
        assert_eq!(
            g.admit_frame_kind(3_010_000, true, false),
            FrameAdmission::Skip
        );
        assert_eq!(
            g.admit_frame_kind(3_033_333, false, false),
            FrameAdmission::EmitKeyframe,
            "owed keyframe takes the next slot even on a static screen"
        );
        assert!(!g.take_deferred_keyframe(), "emitted once");
        assert_eq!(
            g.admit_frame_kind(3_066_666, true, true),
            FrameAdmission::EmitKeyframe
        );
        // Direct path (after the 5 s hold): full native rate.
        assert!(lift_at(
            &g,
            CarrierTier::IrohDirect,
            &NetworkPath::DirectLan,
            t0
        ));
        let direct = (0..120u64)
            .filter(|i| g.admit_frame(4_000_000 + i * 8_333, true, false))
            .count();
        assert_eq!(direct, 120);
    }

    #[test]
    fn hard_no_relay_clipboard_and_direct_only_pause() {
        let g = RelayClampGovernor::default();
        let pause = RelayClampGovernor::new(RelayFallbackPolicy::DirectOnlyPause);
        let t0 = Instant::now();
        g.observe_at(RELAY, &NetworkPath::Idle, t0);
        assert!(!g.clipboard_allowed());
        assert_eq!(g.clipboard_refusals(), 1);
        assert!(lift_at(
            &g,
            CarrierTier::IrohDirect,
            &NetworkPath::DirectLan,
            t0
        ));
        assert!(g.clipboard_allowed());

        pause.observe_at(RELAY, &NetworkPath::Idle, t0);
        assert!(pause.video_paused());
        assert!(!pause.is_relayed_low_bandwidth());
        assert!(!pause.admit_frame(1, true, true));
        assert_eq!(pause.carrier_tier(), RELAY);
        assert!(!pause.observe_at(CarrierTier::IrohDirect, &NetworkPath::DirectLan, t0));
        assert!(pause.video_paused(), "pause also holds for 5 s");
        assert!(lift_at(
            &pause,
            CarrierTier::IrohDirect,
            &NetworkPath::DirectLan,
            t0
        ));
        assert!(pause.admit_frame(2, true, false));
    }

    #[test]
    fn clipboard_abort_signal_fires_on_entry_and_rearms() {
        let g = RelayClampGovernor::default();
        let t0 = Instant::now();
        let mut sig = g.clipboard_abort_signal();
        assert!(sig.rearm());
        assert!(!sig.is_aborted());
        g.observe_at(CarrierTier::DirectLan, &NetworkPath::DirectLan, t0);
        assert!(!sig.is_aborted(), "direct observations never abort");
        g.observe_at(
            CarrierTier::TailscaleRelay,
            &NetworkPath::TailscalePeerRelay,
            t0,
        );
        assert!(sig.is_aborted());
        assert!(!sig.rearm(), "do not start a transfer while clamped");
        assert!(lift_at(
            &g,
            CarrierTier::DirectLan,
            &NetworkPath::DirectLan,
            t0
        ));
        assert!(!sig.is_aborted(), "a lift alone is not an abort");
        assert!(sig.rearm());
        // A brief relay blip that already lifted still aborts the armed transfer.
        let t1 = t0 + Duration::from_secs(10);
        g.observe_at(RELAY, &NetworkPath::Idle, t1);
        assert!(lift_at(
            &g,
            CarrierTier::IrohDirect,
            &NetworkPath::DirectLan,
            t1
        ));
        assert!(sig.is_aborted());
        assert_eq!(g.relay_entries(), 2);
    }

    #[test]
    fn stale_observation_never_lifts_over_a_newer_relay_entry() {
        let g = RelayClampGovernor::default();
        let t0 = Instant::now();
        let ms = |v| t0 + Duration::from_millis(v);
        g.observe_at(RELAY, &NetworkPath::Idle, ms(0));
        assert!(!g.observe_at(CarrierTier::IrohDirect, &NetworkPath::DirectLan, ms(10)));
        // Newer relay observation wins first...
        g.observe_at(RELAY, &NetworkPath::Idle, ms(5_020));
        // ...then a lift computed from an older instant arrives late: ignored.
        assert_eq!(
            g.observe_transition_at(CarrierTier::IrohDirect, &NetworkPath::DirectLan, ms(5_010)),
            None
        );
        assert!(g.is_relayed());
        assert!(!g.clipboard_allowed());
        assert_eq!(g.lift_resets(), 1, "the relay entry interrupted the window");
    }

    #[test]
    fn forced_keyframes_never_exceed_30_fps_while_relayed() {
        let g = RelayClampGovernor::default();
        g.observe_at(RELAY, &NetworkPath::Idle, Instant::now());
        let admitted = (0..120u64)
            .filter(|i| g.admit_frame(1 + i * 8_333, true, true))
            .count();
        assert!(admitted <= 31, "admitted={admitted}");
        assert!(admitted >= 28, "admitted={admitted}");
    }

    #[test]
    fn governor_is_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<RelayClampGovernor>();
        assert_send_sync::<ClipboardAbortSignal>();
    }
}
