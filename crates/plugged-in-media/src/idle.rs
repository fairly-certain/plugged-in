//! Event-driven `0.0 Mbps` idle-frame detector.
//!
//! When consecutive captured frames are pixel-identical (or OS capture reports
//! `SCStreamFrameInfo.status == Idle` / empty `SPA_META_VideoDamage`), the encoder
//! and radio stay completely asleep (`0` encoded frames, `0.0 Mbps` on the wire).

use crate::types::Nv12PlanesRef;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdleDecision {
    /// Content changed (or first frame): encode and transmit normally.
    Encode,
    /// Content is byte-identical to the last encoded frame: skip encoding (`0.0 Mbps`).
    SkipIdle,
}

/// Fast FNV-1a sampled/full content hash idle detector.
#[derive(Clone, Debug, Default)]
pub struct IdleDetector {
    last_hash: Option<u64>,
    skipped_frames: u64,
    encoded_frames: u64,
}

impl IdleDetector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Force the next frame to encode (e.g., on IDR/RFI request or peer reconnect).
    pub fn invalidate(&mut self) {
        self.last_hash = None;
    }

    pub fn skipped_frames(&self) -> u64 {
        self.skipped_frames
    }

    pub fn encoded_frames(&self) -> u64 {
        self.encoded_frames
    }

    /// Inspect an NV12 frame and decide whether to encode or skip at `0.0 Mbps`.
    pub fn inspect_nv12(&mut self, planes: Nv12PlanesRef<'_>, force_encode: bool) -> IdleDecision {
        let hash = hash_nv12(planes);
        if !force_encode && self.last_hash == Some(hash) {
            self.skipped_frames += 1;
            IdleDecision::SkipIdle
        } else {
            self.last_hash = Some(hash);
            self.encoded_frames += 1;
            IdleDecision::Encode
        }
    }
}

/// Fast 64-bit FNV-1a with 4 independent accumulators to break the serial multiply chain.
fn hash_nv12(planes: Nv12PlanesRef<'_>) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut acc = [
        OFFSET,
        OFFSET ^ 0x9e37_79b9_7f4a_7c15,
        OFFSET ^ 0xbf58_476d_1ce4_e5b9,
        OFFSET ^ 0x94d0_49bb_1331_11eb,
    ];
    let bpc = planes.pixel_format.bytes_per_component();
    let row_bytes = planes.width as usize * bpc;
    let h_px = planes.height as usize;
    let uv_rows = h_px / planes.pixel_format.chroma_height_div() as usize;

    for row in 0..h_px {
        let start = row * planes.y_stride;
        let slice = &planes.y_plane[start..start + row_bytes];
        hash_bytes_4x(&mut acc, slice);
    }
    for row in 0..uv_rows {
        let start = row * planes.uv_stride;
        let slice = &planes.uv_plane[start..start + row_bytes];
        hash_bytes_4x(&mut acc, slice);
    }

    let mut h = acc[0];
    for &lane in &acc[1..] {
        h ^= lane;
        h = h.wrapping_mul(PRIME);
    }
    h
}

#[inline]
fn hash_bytes_4x(acc: &mut [u64; 4], bytes: &[u8]) {
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let (blocks, rem32) = bytes.as_chunks::<32>();
    for block in blocks {
        let (w0, rest) = block.split_at(8);
        let (w1, rest) = rest.split_at(8);
        let (w2, w3) = rest.split_at(8);
        acc[0] = (acc[0] ^ u64::from_le_bytes(w0.try_into().unwrap())).wrapping_mul(PRIME);
        acc[1] = (acc[1] ^ u64::from_le_bytes(w1.try_into().unwrap())).wrapping_mul(PRIME);
        acc[2] = (acc[2] ^ u64::from_le_bytes(w2.try_into().unwrap())).wrapping_mul(PRIME);
        acc[3] = (acc[3] ^ u64::from_le_bytes(w3.try_into().unwrap())).wrapping_mul(PRIME);
    }
    let (chunks, rem) = rem32.as_chunks::<8>();
    for (i, c) in chunks.iter().enumerate() {
        let lane = &mut acc[i & 3];
        *lane = (*lane ^ u64::from_le_bytes(*c)).wrapping_mul(PRIME);
    }
    for &b in rem {
        acc[0] = (acc[0] ^ b as u64).wrapping_mul(PRIME);
    }
}

/// Policy tuning for bounded "top-off" static-frame refinement.
///
/// After motion stops and captured pixels remain unchanged for `settle_us`, the encoder may
/// re-encode the identical last frame up to `passes` times as plain P-frames (zero IDR, zero
/// encoder reconfiguration, bounded by `max_bytes`), then enter true `0.000 Mbps` idle skip
/// until real content changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticRefinePolicy {
    /// Quiet period after the last real content frame before pass 1 emits (default `150_000` us).
    pub settle_us: u64,
    /// Minimum spacing between successive refinement passes when `passes > 1` (default `50_000` us).
    pub pass_interval_us: u64,
    /// Number of plain P-frame top-off passes per static episode (`0` disables refinement; default `2`).
    pub passes: u8,
    /// Minimum effective bitrate required for refinement (default `750` kbps; relayed links
    /// remain excluded by `!input.relayed`).
    pub min_kbps: u32,
    /// Per-refinement encoded payload ceiling in bytes at `>= 4_000` kbps (default `65_536` = 64 KiB).
    pub max_bytes: usize,
    /// Backoff duration after a refinement frame exceeds `max_bytes` (default `30_000_000` us = 30 s).
    pub overshoot_backoff_us: u64,
}

impl StaticRefinePolicy {
    /// Preset policy for the viewer-selected [`plugged_in_protocol::QualityPreset`]:
    /// - `Auto`: existing defaults (`150 ms` settle, `2` passes, `64 KiB`).
    /// - `CrispText`: `120 ms` settle, `3` passes, up to `128 KiB` on direct LAN (`>= 8 Mbps`).
    /// - `LowLatencyMotion`: `passes = 0` (idle refinement disabled for lowest latency).
    #[must_use]
    pub const fn for_preset(preset: plugged_in_protocol::QualityPreset) -> Self {
        match preset {
            plugged_in_protocol::QualityPreset::Auto => Self {
                settle_us: 150_000,
                pass_interval_us: 50_000,
                passes: 2,
                min_kbps: 750,
                max_bytes: 65_536,
                overshoot_backoff_us: 30_000_000,
            },
            plugged_in_protocol::QualityPreset::CrispText => Self {
                settle_us: 120_000,
                pass_interval_us: 50_000,
                passes: 3,
                min_kbps: 750,
                max_bytes: 131_072,
                overshoot_backoff_us: 30_000_000,
            },
            plugged_in_protocol::QualityPreset::LowLatencyMotion => Self {
                settle_us: 150_000,
                pass_interval_us: 50_000,
                passes: 0,
                min_kbps: 750,
                max_bytes: 65_536,
                overshoot_backoff_us: 30_000_000,
            },
        }
    }

    /// Effective per-refinement encoded payload ceiling scaled proportionally to link bitrate
    /// so constrained direct links get crisp pause refinement without stalling:
    /// - `< 2_000` kbps: `16 KiB` (`16 * 1024`)
    /// - `< 4_000` kbps: `32 KiB` (`32 * 1024`)
    /// - `< 8_000` kbps: `64 KiB` (`64 * 1024`)
    /// - `>= 8_000` kbps: `self.max_bytes` (`64 KiB` for `Auto`, `128 KiB` for `CrispText`)
    #[must_use]
    pub const fn max_bytes_for_kbps(&self, effective_kbps: u32) -> usize {
        if effective_kbps < 2_000 {
            let cap = 16 * 1024;
            if self.max_bytes < cap {
                self.max_bytes
            } else {
                cap
            }
        } else if effective_kbps < 4_000 {
            let cap = 32 * 1024;
            if self.max_bytes < cap {
                self.max_bytes
            } else {
                cap
            }
        } else if effective_kbps < 8_000 {
            let cap = 64 * 1024;
            if self.max_bytes < cap {
                self.max_bytes
            } else {
                cap
            }
        } else {
            self.max_bytes
        }
    }
}

impl Default for StaticRefinePolicy {
    fn default() -> Self {
        Self::for_preset(plugged_in_protocol::QualityPreset::Auto)
    }
}

/// Action returned by [`StaticRefiner::poll`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefineAction {
    /// Stay asleep (`0.000 Mbps` idle) or keep waiting for the settle/pass deadline.
    None,
    /// Re-encode the identical last frame as a plain P-frame (never an IDR).
    EmitRefine,
}

/// Snapshot of encoder/link conditions evaluated by [`is_refine_eligible`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RefineEligibilityInput {
    pub relayed: bool,
    pub video_paused: bool,
    pub effective_kbps: u32,
    pub force_keyframe: bool,
    pub stress_keyframe: bool,
    pub drain_active: bool,
    pub input_pending: bool,
    pub new_capture_pending: bool,
}

/// Pure eligibility gate for static-frame top-off refinement.
///
/// Strictly refuses refinement while relayed, paused, below `policy.min_kbps`, servicing a
/// keyframe/stress IDR, draining congestion, or when fresh input/capture work is waiting.
#[must_use]
pub const fn is_refine_eligible(
    input: RefineEligibilityInput,
    policy: &StaticRefinePolicy,
) -> bool {
    !input.relayed
        && !input.video_paused
        && input.effective_kbps >= policy.min_kbps
        && !input.force_keyframe
        && !input.stress_keyframe
        && !input.drain_active
        && !input.input_pending
        && !input.new_capture_pending
}

/// Cumulative counters recorded by [`StaticRefiner`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StaticRefineStats {
    pub refine_frames: u64,
    pub refine_bytes: u64,
    pub suppressed_ineligible: u64,
    pub suppressed_overshoot: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StaticRefineState {
    Idle,
    Active { last_content_us: u64 },
    Refining { next_emit_us: u64, passes_done: u8 },
}

/// Deterministic, bounded static-frame top-off refinement state machine.
///
/// Lifecycle per static episode:
/// `Active { last_content_us }` -> `Refining { next_emit_us, passes_done }` -> `Idle`.
///
/// If refinement is ineligible when the settle window elapses, the episode transitions directly
/// to `Idle` so it never emits a stale refinement frame late (for example after a relay lift).
#[derive(Debug, Clone)]
pub struct StaticRefiner {
    policy: StaticRefinePolicy,
    state: StaticRefineState,
    backoff_until_us: Option<u64>,
    stats: StaticRefineStats,
}

impl Default for StaticRefiner {
    fn default() -> Self {
        Self::new(StaticRefinePolicy::default())
    }
}

impl StaticRefiner {
    /// Create a refiner starting in `Idle` with `policy`.
    #[must_use]
    pub const fn new(policy: StaticRefinePolicy) -> Self {
        Self {
            policy,
            state: StaticRefineState::Idle,
            backoff_until_us: None,
            stats: StaticRefineStats {
                refine_frames: 0,
                refine_bytes: 0,
                suppressed_ineligible: 0,
                suppressed_overshoot: 0,
            },
        }
    }

    /// Borrow the active refinement policy.
    #[must_use]
    pub const fn policy(&self) -> &StaticRefinePolicy {
        &self.policy
    }

    /// Update the active refinement policy live without clearing any active overshoot backoff.
    /// Cancels any active refinement immediately when `policy.passes == 0` or when the number of
    /// completed passes in the current episode already meets or exceeds `policy.passes`.
    pub fn set_policy(&mut self, policy: StaticRefinePolicy) {
        self.policy = policy;
        match self.state {
            StaticRefineState::Idle => {}
            StaticRefineState::Active { .. } => {
                if policy.passes == 0 {
                    self.state = StaticRefineState::Idle;
                }
            }
            StaticRefineState::Refining { passes_done, .. } => {
                if passes_done >= policy.passes {
                    self.state = StaticRefineState::Idle;
                }
            }
        }
    }

    /// Returns `true` when the current static episode is finished and asleep (`0.000 Mbps`).
    #[must_use]
    pub const fn is_idle(&self) -> bool {
        matches!(self.state, StaticRefineState::Idle)
    }

    /// Notify the refiner that a real frame with changed pixels was captured/encoded at `now_us`.
    ///
    /// **Important:** Recovery IDRs, stress keyframes, idle keepalives, and refinement passes
    /// themselves MUST NOT call `on_content`, so every static episode stays strictly bounded.
    pub fn on_content(&mut self, now_us: u64) {
        self.state = StaticRefineState::Active {
            last_content_us: now_us,
        };
    }

    /// Advance the state machine at monotonic timestamp `now_us` with live `eligible` status.
    #[must_use]
    pub fn poll(&mut self, now_us: u64, eligible: bool) -> RefineAction {
        let in_backoff = match self.backoff_until_us {
            Some(until) if now_us < until => true,
            Some(_) => {
                self.backoff_until_us = None;
                false
            }
            None => false,
        };

        match self.state {
            StaticRefineState::Idle => RefineAction::None,
            StaticRefineState::Active { last_content_us } => {
                if now_us.saturating_sub(last_content_us) < self.policy.settle_us {
                    return RefineAction::None;
                }
                if self.policy.passes == 0 || in_backoff {
                    self.state = StaticRefineState::Idle;
                    return RefineAction::None;
                }
                if !eligible {
                    self.stats.suppressed_ineligible =
                        self.stats.suppressed_ineligible.saturating_add(1);
                    self.state = StaticRefineState::Idle;
                    return RefineAction::None;
                }
                if self.policy.passes == 1 {
                    self.state = StaticRefineState::Idle;
                } else {
                    self.state = StaticRefineState::Refining {
                        next_emit_us: now_us.saturating_add(self.policy.pass_interval_us),
                        passes_done: 1,
                    };
                }
                RefineAction::EmitRefine
            }
            StaticRefineState::Refining {
                next_emit_us,
                passes_done,
            } => {
                if passes_done >= self.policy.passes || in_backoff {
                    self.state = StaticRefineState::Idle;
                    return RefineAction::None;
                }
                if now_us < next_emit_us {
                    return RefineAction::None;
                }
                if !eligible {
                    self.stats.suppressed_ineligible =
                        self.stats.suppressed_ineligible.saturating_add(1);
                    self.state = StaticRefineState::Idle;
                    return RefineAction::None;
                }
                let next_done = passes_done.saturating_add(1);
                if next_done >= self.policy.passes {
                    self.state = StaticRefineState::Idle;
                } else {
                    self.state = StaticRefineState::Refining {
                        next_emit_us: now_us.saturating_add(self.policy.pass_interval_us),
                        passes_done: next_done,
                    };
                }
                RefineAction::EmitRefine
            }
        }
    }

    /// Record a completed refinement frame's encoded size (`encoded_bytes`) at `now_us`.
    ///
    /// If `encoded_bytes > self.policy.max_bytes`, arms overshoot backoff for
    /// `self.policy.overshoot_backoff_us`, increments `suppressed_overshoot`, and cancels any
    /// remaining passes in this episode.
    pub fn on_refine_encoded(&mut self, encoded_bytes: usize, now_us: u64) {
        self.on_refine_encoded_for_kbps(encoded_bytes, now_us, 4_000);
    }

    /// Record a completed refinement frame's encoded size (`encoded_bytes`) at `now_us` using
    /// the bandwidth-scaled ceiling [`StaticRefinePolicy::max_bytes_for_kbps`].
    pub fn on_refine_encoded_for_kbps(
        &mut self,
        encoded_bytes: usize,
        now_us: u64,
        effective_kbps: u32,
    ) {
        self.stats.refine_frames = self.stats.refine_frames.saturating_add(1);
        self.stats.refine_bytes = self.stats.refine_bytes.saturating_add(encoded_bytes as u64);
        if encoded_bytes > self.policy.max_bytes_for_kbps(effective_kbps) {
            self.backoff_until_us = Some(now_us.saturating_add(self.policy.overshoot_backoff_us));
            self.stats.suppressed_overshoot = self.stats.suppressed_overshoot.saturating_add(1);
            self.state = StaticRefineState::Idle;
        }
    }

    /// Cancel any pending settle/refinement pass and transition immediately to `Idle`.
    pub fn cancel(&mut self) {
        self.state = StaticRefineState::Idle;
    }

    /// Return a copy of cumulative refinement statistics.
    #[must_use]
    pub const fn stats(&self) -> StaticRefineStats {
        self.stats
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ColorMatrix, Nv12Buffer};

    #[test]
    fn skips_identical_frames_and_wakes_immediately_on_single_pixel_change() {
        let mut buf = Nv12Buffer::new(128, 128, ColorMatrix::Bt709Full);
        let mut det = IdleDetector::new();

        assert_eq!(det.inspect_nv12(buf.planes(), false), IdleDecision::Encode);
        assert_eq!(
            det.inspect_nv12(buf.planes(), false),
            IdleDecision::SkipIdle
        );
        assert_eq!(
            det.inspect_nv12(buf.planes(), false),
            IdleDecision::SkipIdle
        );

        buf.y_plane[4096] = 200;
        assert_eq!(det.inspect_nv12(buf.planes(), false), IdleDecision::Encode);
        assert_eq!(det.skipped_frames(), 2);
        assert_eq!(det.encoded_frames(), 2);
    }

    #[test]
    fn static_refiner_emits_bounded_passes_then_stays_idle() {
        let policy = StaticRefinePolicy::default();
        let mut refiner = StaticRefiner::new(policy);

        // Before any content, stays strictly Idle.
        assert_eq!(refiner.poll(0, true), RefineAction::None);
        assert!(refiner.is_idle());

        refiner.on_content(0);
        let mut emit_times = Vec::new();
        for t in (0u64..=10_000_000).step_by(1_000) {
            if refiner.poll(t, true) == RefineAction::EmitRefine {
                emit_times.push(t);
                refiner.on_refine_encoded(12_000, t);
            }
        }
        assert_eq!(
            emit_times,
            vec![policy.settle_us, policy.settle_us + policy.pass_interval_us]
        );
        assert!(refiner.is_idle());
        assert_eq!(refiner.stats().refine_frames, u64::from(policy.passes));
        assert_eq!(refiner.stats().refine_bytes, 24_000);
        assert_eq!(refiner.stats().suppressed_ineligible, 0);
        assert_eq!(refiner.stats().suppressed_overshoot, 0);

        // Disabled policy (`passes == 0`) emits zero frames and settles to Idle.
        let mut disabled = StaticRefiner::new(StaticRefinePolicy {
            passes: 0,
            ..policy
        });
        disabled.on_content(0);
        for t in (0u64..=1_000_000).step_by(1_000) {
            assert_eq!(disabled.poll(t, true), RefineAction::None);
        }
        assert!(disabled.is_idle());
    }

    #[test]
    fn static_refiner_waits_full_settle_window_and_rearms_on_motion() {
        let policy = StaticRefinePolicy::default();
        let mut refiner = StaticRefiner::new(policy);

        refiner.on_content(0);
        assert_eq!(refiner.poll(policy.settle_us - 1, true), RefineAction::None);

        // Fresh motion at 100 ms re-arms the settle window to 100_000 + settle_us.
        refiner.on_content(100_000);
        assert_eq!(refiner.poll(policy.settle_us, true), RefineAction::None);
        assert_eq!(refiner.poll(200_000, true), RefineAction::None);
        assert_eq!(
            refiner.poll(100_000 + policy.settle_us - 1, true),
            RefineAction::None
        );
        assert_eq!(
            refiner.poll(100_000 + policy.settle_us, true),
            RefineAction::EmitRefine
        );
        assert_eq!(
            refiner.poll(
                100_000 + policy.settle_us + policy.pass_interval_us - 1,
                true
            ),
            RefineAction::None
        );

        // Motion arriving before pass 2 re-arms to Active and requires a fresh settle window.
        let motion_t = 100_000 + policy.settle_us + 10_000;
        refiner.on_content(motion_t);
        assert_eq!(
            refiner.poll(motion_t + policy.settle_us - 1, true),
            RefineAction::None
        );
        assert_eq!(
            refiner.poll(motion_t + policy.settle_us, true),
            RefineAction::EmitRefine
        );
        assert_eq!(
            refiner.poll(motion_t + policy.settle_us + policy.pass_interval_us, true),
            RefineAction::EmitRefine
        );
        assert_eq!(
            refiner.poll(
                motion_t + policy.settle_us + policy.pass_interval_us * 2,
                true
            ),
            RefineAction::None
        );
        assert!(refiner.is_idle());
    }

    #[test]
    fn static_refiner_ineligible_at_settle_never_emits_late_after_relay_lift() {
        let policy = StaticRefinePolicy::default();
        let mut refiner = StaticRefiner::new(policy);

        refiner.on_content(0);
        // Relayed / ineligible right when settle elapses -> straight to Idle.
        assert_eq!(refiner.poll(policy.settle_us, false), RefineAction::None);
        assert!(refiner.is_idle());
        assert_eq!(refiner.stats().suppressed_ineligible, 1);

        // Even after relay lifts (`eligible == true`), this static episode never emits late.
        for t in [
            policy.settle_us + 1_000,
            policy.settle_us + 50_000,
            1_000_000,
            5_000_000,
        ] {
            assert_eq!(refiner.poll(t, true), RefineAction::None);
        }
        assert_eq!(refiner.stats().refine_frames, 0);

        // Ineligible on pass 2 also drops straight to Idle without emitting late.
        refiner.on_content(6_000_000);
        assert_eq!(
            refiner.poll(6_000_000 + policy.settle_us, true),
            RefineAction::EmitRefine
        );
        assert_eq!(
            refiner.poll(
                6_000_000 + policy.settle_us + policy.pass_interval_us,
                false
            ),
            RefineAction::None
        );
        assert!(refiner.is_idle());
        assert_eq!(refiner.stats().suppressed_ineligible, 2);
        assert_eq!(
            refiner.poll(6_000_000 + policy.settle_us + 500_000, true),
            RefineAction::None
        );
    }

    #[test]
    fn static_refiner_overshoot_triggers_backoff() {
        let policy = StaticRefinePolicy::default();
        let mut refiner = StaticRefiner::new(policy);

        refiner.on_content(0);
        let t1 = policy.settle_us;
        assert_eq!(refiner.poll(t1, true), RefineAction::EmitRefine);
        // Payload exceeds max_bytes -> triggers 30 s backoff and cancels pass 2.
        refiner.on_refine_encoded(policy.max_bytes + 1, t1);
        assert!(refiner.is_idle());
        assert_eq!(refiner.stats().refine_frames, 1);
        assert_eq!(refiner.stats().refine_bytes, (policy.max_bytes + 1) as u64);
        assert_eq!(refiner.stats().suppressed_overshoot, 1);

        // Pass 2 is suppressed.
        assert_eq!(
            refiner.poll(t1 + policy.pass_interval_us, true),
            RefineAction::None
        );

        // New static episodes settling before backoff expires are suppressed.
        refiner.on_content(1_000_000);
        assert_eq!(
            refiner.poll(1_000_000 + policy.settle_us, true),
            RefineAction::None
        );
        assert!(refiner.is_idle());

        let just_before_end = t1 + policy.overshoot_backoff_us - 1;
        refiner.on_content(just_before_end - policy.settle_us);
        assert_eq!(refiner.poll(just_before_end, true), RefineAction::None);
        assert!(refiner.is_idle());

        // Once backoff elapses, a fresh static episode refines normally again.
        let after_backoff = t1 + policy.overshoot_backoff_us;
        refiner.on_content(after_backoff);
        assert_eq!(
            refiner.poll(after_backoff + policy.settle_us, true),
            RefineAction::EmitRefine
        );
        refiner.on_refine_encoded(policy.max_bytes, after_backoff + policy.settle_us);
        assert_eq!(refiner.stats().suppressed_overshoot, 1);
        assert_eq!(
            refiner.poll(
                after_backoff + policy.settle_us + policy.pass_interval_us,
                true
            ),
            RefineAction::EmitRefine
        );
    }

    #[test]
    fn static_refiner_eligibility_matrix() {
        let policy = StaticRefinePolicy::default();
        let baseline = RefineEligibilityInput {
            relayed: false,
            video_paused: false,
            effective_kbps: policy.min_kbps,
            force_keyframe: false,
            stress_keyframe: false,
            drain_active: false,
            input_pending: false,
            new_capture_pending: false,
        };
        assert!(is_refine_eligible(baseline, &policy));

        let cases: [(&str, RefineEligibilityInput, bool); 9] = [
            (
                "above min_kbps",
                RefineEligibilityInput {
                    effective_kbps: 20_000,
                    ..baseline
                },
                true,
            ),
            (
                "relayed",
                RefineEligibilityInput {
                    relayed: true,
                    ..baseline
                },
                false,
            ),
            (
                "video_paused",
                RefineEligibilityInput {
                    video_paused: true,
                    ..baseline
                },
                false,
            ),
            (
                "low_bw below 750 kbps",
                RefineEligibilityInput {
                    effective_kbps: policy.min_kbps - 1,
                    ..baseline
                },
                false,
            ),
            (
                "force_keyframe",
                RefineEligibilityInput {
                    force_keyframe: true,
                    ..baseline
                },
                false,
            ),
            (
                "stress_keyframe",
                RefineEligibilityInput {
                    stress_keyframe: true,
                    ..baseline
                },
                false,
            ),
            (
                "drain_active",
                RefineEligibilityInput {
                    drain_active: true,
                    ..baseline
                },
                false,
            ),
            (
                "input_pending",
                RefineEligibilityInput {
                    input_pending: true,
                    ..baseline
                },
                false,
            ),
            (
                "new_capture_pending",
                RefineEligibilityInput {
                    new_capture_pending: true,
                    ..baseline
                },
                false,
            ),
        ];

        for (label, input, expected) in cases {
            assert_eq!(
                is_refine_eligible(input, &policy),
                expected,
                "eligibility mismatch for case '{label}'"
            );
        }
    }

    #[test]
    fn static_refine_scales_max_bytes_for_low_bandwidth_and_excludes_relay() {
        let policy = StaticRefinePolicy::default();
        assert_eq!(policy.min_kbps, 750);
        assert_eq!(policy.max_bytes_for_kbps(750), 16 * 1024);
        assert_eq!(policy.max_bytes_for_kbps(1_999), 16 * 1024);
        assert_eq!(policy.max_bytes_for_kbps(2_000), 32 * 1024);
        assert_eq!(policy.max_bytes_for_kbps(3_999), 32 * 1024);
        assert_eq!(policy.max_bytes_for_kbps(4_000), 64 * 1024);
        assert_eq!(policy.max_bytes_for_kbps(20_000), 64 * 1024);

        // Near-3G direct (1.2 Mbps) is eligible; relayed remains excluded even at 1.5 Mbps.
        let near_3g = RefineEligibilityInput {
            relayed: false,
            effective_kbps: 1_200,
            ..RefineEligibilityInput::default()
        };
        assert!(is_refine_eligible(near_3g, &policy));
        assert!(!is_refine_eligible(
            RefineEligibilityInput {
                relayed: true,
                effective_kbps: 1_500,
                ..near_3g
            },
            &policy
        ));

        // On Near-3G (< 2 Mbps), a 20 KiB refinement frame exceeds the 16 KiB ceiling and arms backoff.
        let mut refiner = StaticRefiner::new(policy);
        refiner.on_content(0);
        assert_eq!(
            refiner.poll(policy.settle_us, true),
            RefineAction::EmitRefine
        );
        refiner.on_refine_encoded_for_kbps(20 * 1024, policy.settle_us, 1_200);
        assert_eq!(refiner.stats().suppressed_overshoot, 1);
        assert!(refiner.is_idle());

        // At 3 Mbps, 20 KiB fits within the 32 KiB ceiling and allows pass 2.
        let mut mid = StaticRefiner::new(policy);
        mid.on_content(0);
        assert_eq!(mid.poll(policy.settle_us, true), RefineAction::EmitRefine);
        mid.on_refine_encoded_for_kbps(20 * 1024, policy.settle_us, 3_000);
        assert_eq!(mid.stats().suppressed_overshoot, 0);
        assert_eq!(
            mid.poll(policy.settle_us + policy.pass_interval_us, true),
            RefineAction::EmitRefine
        );
    }

    #[test]
    fn static_refine_policy_presets_and_overshoot_safety() {
        use plugged_in_protocol::QualityPreset;

        let auto = StaticRefinePolicy::for_preset(QualityPreset::Auto);
        assert_eq!(auto, StaticRefinePolicy::default());
        assert_eq!(auto.settle_us, 150_000);
        assert_eq!(auto.passes, 2);
        assert_eq!(auto.max_bytes, 65_536);

        let crisp = StaticRefinePolicy::for_preset(QualityPreset::CrispText);
        assert_eq!(crisp.settle_us, 120_000);
        assert_eq!(crisp.passes, 3);
        assert_eq!(crisp.max_bytes, 131_072);
        // Bandwidth caps remain strictly enforced below 8 Mbps LAN.
        assert_eq!(crisp.max_bytes_for_kbps(1_500), 16 * 1024);
        assert_eq!(crisp.max_bytes_for_kbps(3_000), 32 * 1024);
        assert_eq!(crisp.max_bytes_for_kbps(6_000), 64 * 1024);
        assert_eq!(crisp.max_bytes_for_kbps(8_000), 128 * 1024);
        assert_eq!(crisp.max_bytes_for_kbps(25_000), 128 * 1024);

        let low_lat = StaticRefinePolicy::for_preset(QualityPreset::LowLatencyMotion);
        assert_eq!(low_lat.passes, 0);

        // CrispText emits 3 passes on LAN and stays strictly suppressed during overshoot backoff.
        let mut refiner = StaticRefiner::new(crisp);
        refiner.on_content(0);
        let mut emits = Vec::new();
        for t in (0u64..=1_000_000).step_by(1_000) {
            if refiner.poll(t, true) == RefineAction::EmitRefine {
                emits.push(t);
                refiner.on_refine_encoded_for_kbps(96 * 1024, t, 20_000);
            }
        }
        assert_eq!(emits, vec![120_000, 170_000, 220_000]);
        assert!(refiner.is_idle());
        assert_eq!(refiner.stats().suppressed_overshoot, 0);

        // Switching policy live does NOT clear overshoot backoff!
        refiner.on_content(1_000_000);
        let t_over = 1_120_000;
        assert_eq!(refiner.poll(t_over, true), RefineAction::EmitRefine);
        // Overshoot at 4 Mbps (> 64 KiB cap).
        refiner.on_refine_encoded_for_kbps(80 * 1024, t_over, 4_000);
        assert_eq!(refiner.stats().suppressed_overshoot, 1);
        refiner.set_policy(StaticRefinePolicy::for_preset(QualityPreset::Auto));
        refiner.set_policy(crisp);
        refiner.on_content(2_000_000);
        assert_eq!(refiner.poll(2_120_000, true), RefineAction::None);

        // Switching to LowLatencyMotion cancels any pending refinement immediately.
        let mut cancel_test = StaticRefiner::new(crisp);
        cancel_test.on_content(0);
        cancel_test.set_policy(low_lat);
        assert!(cancel_test.is_idle());
        assert_eq!(cancel_test.poll(120_000, true), RefineAction::None);

        // Switching CrispText (3 passes) -> Auto (2 passes) after 2 completed passes cancels
        // immediately so no 3rd pass is emitted.
        let mut reduce_test = StaticRefiner::new(crisp);
        reduce_test.on_content(0);
        assert_eq!(
            reduce_test.poll(crisp.settle_us, true),
            RefineAction::EmitRefine
        );
        reduce_test.on_refine_encoded_for_kbps(8 * 1024, crisp.settle_us, 20_000);
        let t2 = crisp.settle_us + crisp.pass_interval_us;
        assert_eq!(reduce_test.poll(t2, true), RefineAction::EmitRefine);
        reduce_test.on_refine_encoded_for_kbps(8 * 1024, t2, 20_000);
        assert!(!reduce_test.is_idle());
        reduce_test.set_policy(auto);
        assert!(reduce_test.is_idle());
        assert_eq!(
            reduce_test.poll(t2 + crisp.pass_interval_us, true),
            RefineAction::None
        );
    }
}
