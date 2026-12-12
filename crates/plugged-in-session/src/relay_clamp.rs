//! Locked Decision 3 — `Tier 3B` UDP-blocked firewall fallback governor.
//!
//! While the active media leg is relayed over HTTPS/TCP ([`CarrierTier::IrohRelay`] or
//! [`NetworkPath::TailscaleDerp`]):
//! - [`RelayFallbackPolicy::CappedRecovery`] (default): clamp the ABR video target to
//!   `<= 1.5 Mbps` and frame pacing to `<= 30 fps`, keep `0.0 Mbps` static-screen idle skip,
//!   and leave `VO` HID input + `PICR` cursor at full rate (never touched here).
//! - [`RelayFallbackPolicy::DirectOnlyPause`]: pause video entirely.
//! - `HardNoRelay` clipboard guard: refuse bulk clipboard while relayed over HTTPS/TCP
//!   (`IrohRelay` AND `TailscaleDerp`); `DirectLan`, `TailscaleDirect`,
//!   `TailscalePeerRelay`, and `IrohDirect` allow it.
//!
//! The clamp lifts the instant the tier returns to `IrohDirect` / `DirectLan` /
//! `TailscaleDirect` (one [`RelayClampGovernor::observe`] call). Lock-free; safe to read
//! from the encoder thread and write from the async session loop.

use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::time::Duration;

use plugged_in_protocol::{
    CarrierTier, NetworkPath, RELAYED_MAX_BITRATE_BPS, RELAYED_MAX_FPS, RelayFallbackPolicy,
    is_https_relayed,
};

/// `CappedRecovery` bitrate ceiling in kbps.
pub const RELAYED_MAX_KBPS: u32 = RELAYED_MAX_BITRATE_BPS / 1000;
/// Minimum inter-frame interval under the `<= 30 fps` clamp.
pub const RELAYED_MIN_FRAME_INTERVAL_US: u64 = 1_000_000 / RELAYED_MAX_FPS as u64;
/// Scheduling slack so a frame landing a hair early (capture phase jitter) is not pushed to
/// the next slot, which would halve the effective rate. Never admits more than 30 fps over 1 s.
const PACING_SLACK_US: u64 = 1_000;

/// Direction of the transition at the atomic swap, even if the tier changes again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelayTransition {
    Entered,
    Lifted,
}

/// Lock-free relay clamp state shared by the session loop and the encoder thread.
#[derive(Debug)]
pub struct RelayClampGovernor {
    policy: RelayFallbackPolicy,
    tier: AtomicU8,
    relayed: AtomicBool,
    transitions: AtomicU64,
    /// Next admissible frame slot (`0` = unpaced).
    last_frame_us: AtomicU64,
    frames_paced_out: AtomicU64,
    idle_skips: AtomicU64,
    clipboard_refusals: AtomicU64,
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
            tier: AtomicU8::new(CarrierTier::Unavailable.to_code()),
            relayed: AtomicBool::new(false),
            transitions: AtomicU64::new(0),
            last_frame_us: AtomicU64::new(0),
            frames_paced_out: AtomicU64::new(0),
            idle_skips: AtomicU64::new(0),
            clipboard_refusals: AtomicU64::new(0),
        }
    }

    #[must_use]
    pub const fn policy(&self) -> RelayFallbackPolicy {
        self.policy
    }

    /// Feed the live media-leg tier + canonical path. Returns `true` when the clamp state
    /// flipped (entering or leaving the relayed state) so callers re-apply encoder targets.
    pub fn observe(&self, tier: CarrierTier, path: &NetworkPath) -> bool {
        self.observe_transition(tier, path).is_some()
    }

    pub(crate) fn observe_transition(
        &self,
        tier: CarrierTier,
        path: &NetworkPath,
    ) -> Option<RelayTransition> {
        let relayed = is_https_relayed(tier, path);
        let capped = relayed && self.policy == RelayFallbackPolicy::CappedRecovery;
        let tier = tier.with_capped_recovery(capped);
        self.tier.store(tier.to_code(), Ordering::Release);
        let prev = self.relayed.swap(relayed, Ordering::AcqRel);
        if prev != relayed {
            self.transitions.fetch_add(1, Ordering::AcqRel);
            Some(if relayed {
                RelayTransition::Entered
            } else {
                RelayTransition::Lifted
            })
        } else {
            None
        }
    }

    /// Live carrier tier (with `capped_recovery` set while clamped).
    #[must_use]
    pub fn carrier_tier(&self) -> CarrierTier {
        CarrierTier::from_code(self.tier.load(Ordering::Acquire))
    }

    /// `true` while relayed over HTTPS/TCP (either policy).
    #[inline]
    #[must_use]
    pub fn is_relayed(&self) -> bool {
        self.relayed.load(Ordering::Acquire)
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
    /// - `CappedRecovery` while relayed -> at most one frame per 33.3 ms (keyframes forced
    ///   through so recovery IDRs are never starved);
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
        if self.is_relayed_low_bandwidth() && !force_keyframe {
            // Slot-based pacing: each admitted frame advances the next slot by exactly one
            // 33.3 ms interval, so the sustained rate can never exceed 30 fps even with the
            // small early-arrival slack.
            let next = self.last_frame_us.load(Ordering::Acquire);
            if next != 0 && now_us.saturating_add(PACING_SLACK_US) < next {
                self.frames_paced_out.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            let new_next =
                if next == 0 || now_us > next.saturating_add(RELAYED_MIN_FRAME_INTERVAL_US) {
                    now_us.saturating_add(RELAYED_MIN_FRAME_INTERVAL_US)
                } else {
                    next.saturating_add(RELAYED_MIN_FRAME_INTERVAL_US)
                };
            self.last_frame_us.store(new_next, Ordering::Release);
        } else {
            self.last_frame_us.store(0, Ordering::Release);
        }
        true
    }

    /// `HardNoRelay` guard: bulk clipboard is refused while the media leg is relayed over
    /// HTTPS/TCP (`IrohRelay` or `TailscaleDerp`), i.e. whenever [`Self::is_relayed`].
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

#[cfg(test)]
mod tests {
    use super::*;

    const RELAY: CarrierTier = CarrierTier::IrohRelay {
        capped_recovery: false,
    };

    #[test]
    fn only_a_relay_exit_reports_a_lift() {
        let g = RelayClampGovernor::default();
        let direct = || g.observe_transition(CarrierTier::IrohDirect, &NetworkPath::DirectLan);
        assert_eq!(direct(), None);
        assert_eq!(
            g.observe_transition(RELAY, &NetworkPath::Idle),
            Some(RelayTransition::Entered)
        );
        assert_eq!(g.observe_transition(RELAY, &NetworkPath::Idle), None);
        assert_eq!(direct(), Some(RelayTransition::Lifted));
        assert_eq!(direct(), None);
        assert_eq!(g.transitions(), 2);
    }

    #[test]
    fn capped_recovery_clamps_and_lifts_instantly_on_iroh_direct() {
        let g = RelayClampGovernor::default();
        assert_eq!(g.policy(), RelayFallbackPolicy::CappedRecovery);
        assert!(!g.observe(CarrierTier::DirectLan, &NetworkPath::DirectLan));
        assert_eq!(g.clamp_kbps(35_000), 35_000);
        assert_eq!(g.clamp_fps(120), 120);

        assert!(g.observe(RELAY, &NetworkPath::Idle));
        assert!(g.is_relayed_low_bandwidth());
        assert_eq!(
            g.carrier_tier(),
            CarrierTier::IrohRelay {
                capped_recovery: true
            }
        );
        assert_eq!(g.clamp_kbps(35_000), 1_500);
        assert!(g.clamp_kbps(35_000) * 1000 <= RELAYED_MAX_BITRATE_BPS);
        assert_eq!(g.clamp_kbps(900), 900);
        assert_eq!(g.clamp_fps(120), 30);
        assert_eq!(
            g.frame_period(Duration::from_micros(16_667)),
            Duration::from_micros(33_333)
        );

        // Instant un-clamp on hole-punch upgrade.
        assert!(g.observe(CarrierTier::IrohDirect, &NetworkPath::DirectLan));
        assert!(!g.is_relayed_low_bandwidth());
        assert_eq!(g.clamp_kbps(35_000), 35_000);
        assert_eq!(g.clamp_fps(120), 120);
        assert_eq!(g.transitions(), 2);
    }

    #[test]
    fn tailscale_derp_also_clamps_but_peer_relay_does_not() {
        let g = RelayClampGovernor::default();
        g.observe(
            CarrierTier::TailscaleRelay,
            &NetworkPath::TailscaleDerp {
                region: "fra".into(),
            },
        );
        assert!(g.is_relayed_low_bandwidth());
        assert!(
            !g.clipboard_allowed(),
            "HardNoRelay suppresses clipboard on TailscaleDerp too"
        );
        assert_eq!(g.clipboard_refusals(), 1);
        g.observe(
            CarrierTier::TailscaleRelay,
            &NetworkPath::TailscalePeerRelay,
        );
        assert!(!g.is_relayed_low_bandwidth());
        assert!(g.clipboard_allowed(), "peer relay is not HTTPS-relayed");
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
            (
                CarrierTier::TailscaleRelay,
                NetworkPath::TailscalePeerRelay,
                true,
            ),
            (CarrierTier::IrohDirect, NetworkPath::DirectLan, true),
            (RELAY, NetworkPath::Idle, false),
            (
                CarrierTier::TailscaleRelay,
                NetworkPath::TailscaleDerp {
                    region: "fra".into(),
                },
                false,
            ),
        ];
        for (tier, path, allowed) in cases {
            let g = RelayClampGovernor::default();
            g.observe(tier, &path);
            assert_eq!(g.clipboard_allowed(), allowed, "{tier:?} / {path:?}");
        }
    }

    #[test]
    fn frame_pacing_30fps_static_idle_skip_and_keyframes() {
        let g = RelayClampGovernor::default();
        g.observe(RELAY, &NetworkPath::Idle);
        // Offer a 120 Hz frame stream for 1 s.
        let admitted = (0..120u64)
            .filter(|i| g.admit_frame(1 + i * 8_333, true, false))
            .count();
        assert!((28..=30).contains(&admitted), "admitted={admitted}");
        // Static screen: zero frames, zero packets.
        let before = g.idle_skips();
        assert!((0..60u64).all(|i| !g.admit_frame(2_000_000 + i * 16_667, false, false)));
        assert_eq!(g.idle_skips() - before, 60);
        // Recovery keyframes bypass pacing.
        assert!(g.admit_frame(3_000_000, true, false));
        assert!(g.admit_frame(3_000_001, true, true));
        // Direct path: full native rate.
        g.observe(CarrierTier::IrohDirect, &NetworkPath::DirectLan);
        let direct = (0..120u64)
            .filter(|i| g.admit_frame(4_000_000 + i * 8_333, true, false))
            .count();
        assert_eq!(direct, 120);
    }

    #[test]
    fn hard_no_relay_clipboard_and_direct_only_pause() {
        let g = RelayClampGovernor::default();
        g.observe(RELAY, &NetworkPath::Idle);
        assert!(!g.clipboard_allowed());
        assert_eq!(g.clipboard_refusals(), 1);
        g.observe(CarrierTier::IrohDirect, &NetworkPath::DirectLan);
        assert!(g.clipboard_allowed());

        let pause = RelayClampGovernor::new(RelayFallbackPolicy::DirectOnlyPause);
        pause.observe(RELAY, &NetworkPath::Idle);
        assert!(pause.video_paused());
        assert!(!pause.is_relayed_low_bandwidth());
        assert!(!pause.admit_frame(1, true, true));
        assert_eq!(pause.carrier_tier(), RELAY);
        pause.observe(CarrierTier::IrohDirect, &NetworkPath::DirectLan);
        assert!(pause.admit_frame(2, true, false));
    }
}
