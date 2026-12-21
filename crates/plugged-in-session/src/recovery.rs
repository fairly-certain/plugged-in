//! Bounded first-visible-picture deadline and generation-fenced ABR feedback gate.
//!
//! Provenance: clean-room-spec-only.
//!
//! A host that suppresses static-screen frames (`0.00 Mbps` idle) must still guarantee that the
//! viewer has presented at least one visible picture for the current stream generation. If the
//! initial IDR (or the viewer's first `VACK`) is lost on the wire, the host would otherwise sit
//! idle forever with a black viewer. [`FirstPictureRecovery`] retries the IDR on a bounded
//! `<= 250 ms` cadence until a same-generation `VACK` confirms a visible frame, then hands
//! control back to idle suppression. After `max_retries` silent attempts it enters an idle
//! backoff instead of spamming keyframes forever, and re-arms on an explicit keyframe request.
//!
//! [`GenerationFencedAbrGate`] couples that state machine with [`LiveVideoAbr`] under a single
//! `u64` stream generation epoch, so feedback from a previous generation can never confirm a
//! first picture, latch a keyframe, or move the bitrate of the current one.
//!
//! Everything here is pure and clock-parameterised (`now_us`), so tests are deterministic.

pub use crate::session_recovery::*;

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use plugged_in_media::{LiveAbrAction, LiveVideoAbr};
use plugged_in_protocol::VideoAckData;

static NEXT_STREAM_GENERATION: AtomicU64 = AtomicU64::new(1);

/// Allocate a fresh process-wide, monotonic, non-zero stream generation epoch.
pub fn next_stream_generation() -> u64 {
    loop {
        let generation = NEXT_STREAM_GENERATION.fetch_add(1, Ordering::Relaxed);
        if generation != 0 {
            return generation;
        }
    }
}

/// Map a `u64` stream generation onto the wire `VideoAckData::stream_gen: u32` field.
///
/// Exact for `1..=u32::MAX`; larger epochs fold into `1..=u32::MAX`. Never returns `0`.
pub const fn wire_stream_gen(stream_generation: u64) -> u32 {
    let modulus = u32::MAX as u64;
    ((stream_generation.wrapping_sub(1) % modulus) + 1) as u32
}

/// Hard ceiling (250 ms) for the first-visible-picture IDR retry cadence.
pub const MAX_FIRST_PICTURE_RETRY_CADENCE_US: u64 = 250_000;
/// Default first-visible-picture IDR retry cadence (200 ms).
pub const DEFAULT_FIRST_PICTURE_RETRY_CADENCE_US: u64 = 200_000;
/// Default bounded number of recovery IDR retries before entering idle backoff.
pub const DEFAULT_FIRST_PICTURE_MAX_RETRIES: u32 = 8;

/// Tuning for [`FirstPictureRecovery`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FirstPictureRecoveryConfig {
    /// Retry cadence; sanitised to `1..=MAX_FIRST_PICTURE_RETRY_CADENCE_US` on use.
    pub retry_cadence_us: u64,
    /// Recovery retries (after the initial IDR) before entering idle backoff.
    pub max_retries: u32,
}

impl Default for FirstPictureRecoveryConfig {
    fn default() -> Self {
        Self {
            retry_cadence_us: DEFAULT_FIRST_PICTURE_RETRY_CADENCE_US,
            max_retries: DEFAULT_FIRST_PICTURE_MAX_RETRIES,
        }
    }
}

impl FirstPictureRecoveryConfig {
    fn sanitized(self) -> Self {
        Self {
            retry_cadence_us: self
                .retry_cadence_us
                .clamp(1, MAX_FIRST_PICTURE_RETRY_CADENCE_US),
            max_retries: self.max_retries,
        }
    }
}

/// First-visible-picture recovery state for one stream generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirstPictureState {
    /// No same-generation `VACK` has confirmed a visible frame yet.
    AwaitingFirstPicture { retries_sent: u32 },
    /// The viewer confirmed a visible frame; idle suppression is allowed.
    Acknowledged { acknowledged_frame_id: u32 },
    /// The bounded retry budget ran out without a viewer `VACK`.
    IdleBackoff { retries_sent: u32 },
}

/// What the encoder owner should do on this poll.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirstPictureAction {
    /// Emit an IDR now. `retry_index == 0` is the initial first visible IDR; `1..=max_retries`
    /// are bounded recovery retries.
    EmitKeyframe { retry_index: u32 },
    /// Waiting for an ACK inside the current retry window.
    Wait { next_retry_in_us: u64 },
    /// First visible picture acknowledged; `0.00 Mbps` static-screen suppression is active.
    IdleAllowed,
    /// Retry budget exhausted without a viewer ACK; back off at `0.00 Mbps`.
    IdleBackoff,
}

/// Result of feeding a viewer ACK into [`FirstPictureRecovery`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirstPictureAckResult {
    /// ACK generation differs from the current generation; ignored with zero state change.
    StaleGeneration,
    /// Transitioned into `Acknowledged`; the caller may return to `0.00 Mbps` idle.
    FirstPictureConfirmed { frame_id: u32 },
    /// A visible picture was already confirmed for this generation.
    AlreadyAcknowledged,
    /// Valid generation, but no visible frame yet (`frame_id == 0`, e.g. warmup only).
    PendingFirstPicture,
    /// Viewer explicitly requested a keyframe; re-arms recovery when in `IdleBackoff`.
    NeedsKeyframe,
}

/// Bounded first-visible-picture deadline state machine.
#[derive(Clone, Debug)]
pub struct FirstPictureRecovery {
    stream_generation: u64,
    config: FirstPictureRecoveryConfig,
    state: FirstPictureState,
    last_emission_us: Option<u64>,
    initial_emitted: bool,
    first_emitted_frame_id: Option<u32>,
}

impl FirstPictureRecovery {
    pub fn new(stream_generation: u64, config: FirstPictureRecoveryConfig) -> Self {
        Self {
            stream_generation,
            config: config.sanitized(),
            state: FirstPictureState::AwaitingFirstPicture { retries_sent: 0 },
            last_emission_us: None,
            initial_emitted: false,
            first_emitted_frame_id: None,
        }
    }

    pub fn stream_generation(&self) -> u64 {
        self.stream_generation
    }

    pub fn state(&self) -> FirstPictureState {
        self.state
    }

    pub fn config(&self) -> FirstPictureRecoveryConfig {
        self.config
    }

    /// First visible frame ID emitted in this generation, if any.
    pub fn first_emitted_frame_id(&self) -> Option<u32> {
        self.first_emitted_frame_id
    }

    pub fn is_acknowledged(&self) -> bool {
        matches!(self.state, FirstPictureState::Acknowledged { .. })
    }

    /// Start over for a new stream generation.
    pub fn reset_for_generation(&mut self, new_generation: u64) {
        self.stream_generation = new_generation;
        self.state = FirstPictureState::AwaitingFirstPicture { retries_sent: 0 };
        self.last_emission_us = None;
        self.initial_emitted = false;
        self.first_emitted_frame_id = None;
    }

    /// Re-arm recovery from `IdleBackoff` (explicit keyframe request or real content wake).
    pub fn rearm_if_unacknowledged(&mut self) {
        if matches!(self.state, FirstPictureState::IdleBackoff { .. }) {
            self.state = FirstPictureState::AwaitingFirstPicture { retries_sent: 0 };
            self.last_emission_us = None;
        }
    }

    /// Record that the encoder emitted an IDR with `frame_id` at `now_us`.
    ///
    /// Warmup frame `0` is not a visible picture and never advances the deadline.
    pub fn note_keyframe_emitted(&mut self, now_us: u64, frame_id: u32) {
        if frame_id == 0 {
            return;
        }
        self.last_emission_us = Some(now_us);
        if !self.initial_emitted {
            self.initial_emitted = true;
            self.first_emitted_frame_id = Some(frame_id);
        } else if let FirstPictureState::AwaitingFirstPicture { retries_sent } = self.state {
            self.state = FirstPictureState::AwaitingFirstPicture {
                retries_sent: retries_sent.saturating_add(1),
            };
        }
    }

    /// Evaluate the deadline at `now_us`.
    pub fn poll(&mut self, now_us: u64) -> FirstPictureAction {
        match self.state {
            FirstPictureState::Acknowledged { .. } => FirstPictureAction::IdleAllowed,
            FirstPictureState::IdleBackoff { .. } => FirstPictureAction::IdleBackoff,
            FirstPictureState::AwaitingFirstPicture { retries_sent } => {
                let last_emit = match self.last_emission_us {
                    Some(last) if self.initial_emitted => last,
                    _ => return FirstPictureAction::EmitKeyframe { retry_index: 0 },
                };
                let cadence = self.config.retry_cadence_us;
                let elapsed = now_us.saturating_sub(last_emit);
                if elapsed >= cadence {
                    if retries_sent >= self.config.max_retries {
                        self.state = FirstPictureState::IdleBackoff { retries_sent };
                        FirstPictureAction::IdleBackoff
                    } else {
                        FirstPictureAction::EmitKeyframe {
                            retry_index: retries_sent.saturating_add(1),
                        }
                    }
                } else {
                    FirstPictureAction::Wait {
                        next_retry_in_us: cadence - elapsed,
                    }
                }
            }
        }
    }

    /// Ingest a viewer ACK tagged with `ack_generation`.
    pub fn on_viewer_ack(
        &mut self,
        ack_generation: u64,
        last_decoded_frame: u32,
        last_presented_frame: u32,
        needs_keyframe: bool,
    ) -> FirstPictureAckResult {
        if ack_generation != self.stream_generation {
            return FirstPictureAckResult::StaleGeneration;
        }
        if needs_keyframe {
            self.rearm_if_unacknowledged();
            return FirstPictureAckResult::NeedsKeyframe;
        }
        let visible_frame = last_presented_frame.max(last_decoded_frame);
        if visible_frame > 0
            && self
                .first_emitted_frame_id
                .is_some_and(|first| visible_frame >= first)
        {
            if self.is_acknowledged() {
                return FirstPictureAckResult::AlreadyAcknowledged;
            }
            self.state = FirstPictureState::Acknowledged {
                acknowledged_frame_id: visible_frame,
            };
            FirstPictureAckResult::FirstPictureConfirmed {
                frame_id: visible_frame,
            }
        } else {
            FirstPictureAckResult::PendingFirstPicture
        }
    }
}

/// Outcome of feeding a `VACK` into [`GenerationFencedAbrGate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateAckOutcome {
    /// Feedback from another generation; neither ABR nor first-picture state was touched.
    StaleGeneration { expected: u64, received: u64 },
    /// Same-generation feedback forwarded to both state machines.
    Accepted {
        first_picture: FirstPictureAckResult,
        drain_pause_ms: Option<u64>,
    },
}

/// Combined per-poll decision for the encoder owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GatePollAction {
    pub abr: LiveAbrAction,
    pub first_picture: FirstPictureAction,
    /// ABR keyframe latch, a manual request, or a first-picture IDR deadline.
    pub force_keyframe: bool,
    /// Mirrors `abr.set_bitrate_kbps`.
    pub set_bitrate_kbps: Option<u32>,
    /// Mirrors `abr.fec_group_size`.
    pub fec_group_size: usize,
}

/// [`LiveVideoAbr`] + [`FirstPictureRecovery`] fenced by one `u64` stream generation epoch.
#[derive(Clone, Debug)]
pub struct GenerationFencedAbrGate {
    stream_generation: u64,
    min_kbps: u32,
    max_kbps: u32,
    abr: LiveVideoAbr,
    first_picture: FirstPictureRecovery,
    manual_keyframe_pending: bool,
    stale_generation_acks_ignored: u64,
}

impl GenerationFencedAbrGate {
    pub fn new(
        stream_generation: u64,
        initial_kbps: u32,
        min_kbps: u32,
        max_kbps: u32,
        recovery_cfg: FirstPictureRecoveryConfig,
    ) -> Self {
        Self {
            stream_generation,
            min_kbps,
            max_kbps,
            abr: LiveVideoAbr::new(
                wire_stream_gen(stream_generation),
                initial_kbps,
                min_kbps,
                max_kbps,
            ),
            first_picture: FirstPictureRecovery::new(stream_generation, recovery_cfg),
            manual_keyframe_pending: false,
            stale_generation_acks_ignored: 0,
        }
    }

    pub fn stream_generation(&self) -> u64 {
        self.stream_generation
    }

    pub fn wire_stream_gen(&self) -> u32 {
        wire_stream_gen(self.stream_generation)
    }

    pub fn current_kbps(&self) -> u32 {
        self.abr.current_kbps()
    }

    pub fn stale_generation_acks_ignored(&self) -> u64 {
        self.stale_generation_acks_ignored
    }

    pub fn first_picture_state(&self) -> FirstPictureState {
        self.first_picture.state()
    }

    pub fn is_first_picture_acknowledged(&self) -> bool {
        self.first_picture.is_acknowledged()
    }

    pub fn abr(&self) -> &LiveVideoAbr {
        &self.abr
    }

    pub fn has_manual_keyframe_pending(&self) -> bool {
        self.manual_keyframe_pending
    }

    pub fn set_quic_congestion_events(&mut self, ce: u64) {
        self.abr.set_quic_congestion_events(ce);
    }

    /// Explicit network path switch: re-anchor ABR `min_rtt` on the new path. Leaves the
    /// stream generation and first-picture state untouched.
    pub fn on_path_switch(&mut self, now_us: u64, new_baseline_rtt_ms: Option<f64>) {
        self.abr.on_path_switch(now_us, new_baseline_rtt_ms);
    }

    /// Force an IDR on the next poll and re-arm first-picture recovery if it backed off.
    pub fn request_manual_keyframe(&mut self) {
        self.manual_keyframe_pending = true;
        self.first_picture.rearm_if_unacknowledged();
    }

    /// Reset feedback sequencing and picture recovery on the same network path.
    pub fn advance_generation(&mut self, new_generation: u64) {
        self.stream_generation = new_generation;
        let min_rtt = self.abr.min_rtt_ms();
        self.abr = LiveVideoAbr::new(
            wire_stream_gen(new_generation),
            self.current_kbps(),
            self.min_kbps,
            self.max_kbps,
        );
        self.abr
            .seed_initial_rtt_ms(min_rtt, plugged_in_media::now_monotonic_us());
        self.first_picture.reset_for_generation(new_generation);
        self.manual_keyframe_pending = false;
    }

    /// Record a frame sent at `now_us`.
    pub fn note_frame_sent(&mut self, now_us: u64, frame_id: u32, is_keyframe: bool) {
        self.abr.note_frame_sent(now_us);
        if is_keyframe {
            self.abr.note_keyframe_sent(now_us, frame_id);
            self.first_picture.note_keyframe_emitted(now_us, frame_id);
        }
    }

    /// Ingest a `VACK` whose `u64` generation is known out of band.
    pub fn on_video_ack_for_generation(
        &mut self,
        now_us: u64,
        ack_generation: u64,
        ack: &VideoAckData,
    ) -> GateAckOutcome {
        if ack_generation != self.stream_generation {
            self.stale_generation_acks_ignored =
                self.stale_generation_acks_ignored.saturating_add(1);
            return GateAckOutcome::StaleGeneration {
                expected: self.stream_generation,
                received: ack_generation,
            };
        }
        if ack.stream_gen != self.wire_stream_gen() {
            self.stale_generation_acks_ignored =
                self.stale_generation_acks_ignored.saturating_add(1);
            return GateAckOutcome::StaleGeneration {
                expected: self.stream_generation,
                received: u64::from(ack.stream_gen),
            };
        }
        let first_picture = self.first_picture.on_viewer_ack(
            ack_generation,
            ack.last_decoded_frame,
            ack.last_presented_frame,
            ack.needs_keyframe,
        );
        let drain_pause_ms = self.abr.on_video_ack(
            now_us,
            ack.stream_gen,
            ack.ack_seq,
            ack.last_decoded_frame,
            ack.frames_fec_recovered,
            ack.frames_dropped,
            ack.needs_keyframe,
            ack.echo_probe_us,
            ack.receiver_hold_us,
        );
        GateAckOutcome::Accepted {
            first_picture,
            drain_pause_ms,
        }
    }

    /// Ingest a wire `VACK` datagram carrying only the 32-bit `stream_gen`.
    pub fn on_wire_video_ack(&mut self, now_us: u64, ack: &VideoAckData) -> GateAckOutcome {
        if ack.stream_gen != self.wire_stream_gen() {
            self.stale_generation_acks_ignored =
                self.stale_generation_acks_ignored.saturating_add(1);
            return GateAckOutcome::StaleGeneration {
                expected: self.stream_generation,
                received: u64::from(ack.stream_gen),
            };
        }
        self.on_video_ack_for_generation(now_us, self.stream_generation, ack)
    }

    /// Run ABR and first-picture evaluation at `now_us`.
    pub fn poll_action(&mut self, now_us: u64, is_desktop_idle: bool) -> GatePollAction {
        let abr = self.abr.poll_action(now_us, is_desktop_idle);
        let first_picture = self.first_picture.poll(now_us);
        let manual = std::mem::take(&mut self.manual_keyframe_pending);
        let force_keyframe = abr.force_keyframe
            || manual
            || matches!(first_picture, FirstPictureAction::EmitKeyframe { .. });
        let fec_group_size = if force_keyframe && abr.fec_group_size == 0 {
            self.abr.select_fec_group_size(now_us)
        } else {
            abr.fec_group_size
        };
        GatePollAction {
            abr,
            first_picture,
            force_keyframe,
            set_bitrate_kbps: abr.set_bitrate_kbps,
            fec_group_size,
        }
    }

    /// Return the active non-idle FEC group size for keyframes forced outside `poll_action`.
    #[inline]
    #[must_use]
    pub fn select_fec_group_size(&self, now_us: u64) -> usize {
        self.abr.select_fec_group_size(now_us)
    }
}

/// Minimum cooldown floor for congestion/backpressure-triggered forced IDRs (100 ms).
pub const FORCED_IDR_MIN_INTERVAL: Duration = Duration::from_millis(100);
/// Maximum cooldown ceiling for congestion/backpressure-triggered forced IDRs (400 ms).
pub const FORCED_IDR_MAX_INTERVAL: Duration = Duration::from_millis(400);
/// Safety margin added on top of smoothed RTT for forced-IDR cooldown (50 ms).
pub const FORCED_IDR_SRTT_MARGIN: Duration = Duration::from_millis(50);

/// Rate-limiter for congestion/backpressure-triggered forced IDRs.
///
/// Tracks whether a forced IDR is already requested or in flight and suppresses consecutive shed
/// frames from spawning back-to-back IDRs inside `(srtt + 50 ms).clamp(100 ms, 400 ms)`.
/// Re-arms cleanly once the cooldown expires or the viewer acknowledges the recovery IDR.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ForcedIdrThrottle {
    last_request_at: Option<Instant>,
    pending_request: bool,
    in_flight_idr_frame: Option<u32>,
}

impl ForcedIdrThrottle {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            last_request_at: None,
            pending_request: false,
            in_flight_idr_frame: None,
        }
    }

    /// Compute the minimum spacing between congestion-triggered forced IDRs for `srtt`.
    #[must_use]
    pub fn min_interval(srtt: Duration) -> Duration {
        srtt.saturating_add(FORCED_IDR_SRTT_MARGIN)
            .clamp(FORCED_IDR_MIN_INTERVAL, FORCED_IDR_MAX_INTERVAL)
    }

    /// Whether a forced recovery IDR is currently requested or in flight.
    #[must_use]
    pub const fn is_in_flight(&self) -> bool {
        self.pending_request || self.in_flight_idr_frame.is_some()
    }

    /// Timestamp of the last forced-IDR request or send, if armed.
    #[must_use]
    pub const fn last_request_at(&self) -> Option<Instant> {
        self.last_request_at
    }

    /// Returns `true` at most once per [`Self::min_interval`] while a forced IDR is in flight,
    /// suppressing consecutive backpressure drops from spawning an infinite IDR death spiral.
    pub fn allow_congested_idr(&mut self, now: Instant, srtt: Duration) -> bool {
        let interval = Self::min_interval(srtt);
        if self.is_in_flight()
            && let Some(last) = self.last_request_at
            && now.saturating_duration_since(last) < interval
        {
            return false;
        }
        self.last_request_at = Some(now);
        self.pending_request = true;
        self.in_flight_idr_frame = None;
        true
    }

    /// Record that an IDR actually finished sending on the wire at `now`, anchoring the
    /// in-flight cooldown window to the transmit timestamp and correlating future ACKs
    /// against `frame_id` under the same lock.
    pub fn on_idr_sent(&mut self, now: Instant, frame_id: u32) {
        self.last_request_at = Some(now);
        self.pending_request = false;
        self.in_flight_idr_frame = Some(frame_id);
    }

    /// Clear the in-flight latch once the viewer acknowledges `acked_frame_id >= in_flight_idr_frame`
    /// after the requested IDR has actually been sent (ignoring stale ACKs for older frames while
    /// a newly requested IDR is still encoding).
    pub fn on_idr_acked(&mut self, acked_frame_id: u32) {
        if !self.pending_request
            && acked_frame_id > 0
            && self
                .in_flight_idr_frame
                .is_some_and(|sent_id| acked_frame_id >= sent_id)
        {
            self.in_flight_idr_frame = None;
            self.last_request_at = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INITIAL_KBPS: u32 = 20_000;
    const MIN_KBPS: u32 = 750;
    const MAX_KBPS: u32 = 35_000;

    fn gate(generation: u64) -> GenerationFencedAbrGate {
        GenerationFencedAbrGate::new(
            generation,
            INITIAL_KBPS,
            MIN_KBPS,
            MAX_KBPS,
            FirstPictureRecoveryConfig::default(),
        )
    }

    fn vack(gate: &GenerationFencedAbrGate, ack_seq: u32, frame: u32) -> VideoAckData {
        VideoAckData {
            stream_gen: gate.wire_stream_gen(),
            ack_seq,
            last_decoded_frame: frame,
            last_presented_frame: frame,
            ..VideoAckData::default()
        }
    }

    #[test]
    fn static_screen_dropped_initial_idr_recovers_within_250ms_and_returns_to_zero_mbps_idle() {
        let mut g = gate(1);

        let first = g.poll_action(0, true);
        assert_eq!(
            first.first_picture,
            FirstPictureAction::EmitKeyframe { retry_index: 0 }
        );
        assert!(first.force_keyframe);
        // Frame #1 is emitted and lost on the wire: no ACK ever arrives.
        g.note_frame_sent(0, 1, true);

        let early = g.poll_action(50_000, true);
        assert_eq!(
            early.first_picture,
            FirstPictureAction::Wait {
                next_retry_in_us: 150_000
            }
        );
        assert!(!early.force_keyframe);
        let edge = g.poll_action(199_999, true);
        assert_eq!(
            edge.first_picture,
            FirstPictureAction::Wait {
                next_retry_in_us: 1
            }
        );
        assert!(!edge.force_keyframe);

        let retry = g.poll_action(200_000, true);
        assert_eq!(
            retry.first_picture,
            FirstPictureAction::EmitKeyframe { retry_index: 1 }
        );
        assert!(retry.force_keyframe);
        g.note_frame_sent(200_000, 2, true);

        let mut ack = vack(&g, 1, 2);
        ack.echo_probe_us = 200_000;
        ack.receiver_hold_us = 1_000;
        let outcome = g.on_wire_video_ack(215_000, &ack);
        assert!(matches!(
            outcome,
            GateAckOutcome::Accepted {
                first_picture: FirstPictureAckResult::FirstPictureConfirmed { frame_id: 2 },
                ..
            }
        ));
        assert_eq!(
            g.first_picture_state(),
            FirstPictureState::Acknowledged {
                acknowledged_frame_id: 2
            }
        );

        // Thousands of ms of static screen afterwards: idle stays allowed, no keyframes,
        // and the ABR bitrate does not collapse.
        for step in 0..100u64 {
            let now = 216_000 + step * 50_000;
            let act = g.poll_action(now, true);
            assert_eq!(act.first_picture, FirstPictureAction::IdleAllowed);
            assert!(!act.force_keyframe, "spurious keyframe at {now}");
            assert!(act.abr.drain_pause_ms.is_none());
        }
        assert!(g.current_kbps() >= INITIAL_KBPS);
        assert!(!g.abr().is_keyframe_pending());
    }

    #[test]
    fn static_screen_dropped_initial_ack_recovers_and_stops_retrying_once_ack_arrives() {
        let mut g = gate(1);

        assert!(g.poll_action(0, true).force_keyframe);
        g.note_frame_sent(0, 1, true);
        // Viewer decodes frame #1; its VACK #1 is dropped on the wire.

        let r1 = g.poll_action(200_000, true);
        assert_eq!(
            r1.first_picture,
            FirstPictureAction::EmitKeyframe { retry_index: 1 }
        );
        g.note_frame_sent(200_000, 2, true);

        assert!(!g.poll_action(300_000, true).force_keyframe);

        let r2 = g.poll_action(400_000, true);
        assert_eq!(
            r2.first_picture,
            FirstPictureAction::EmitKeyframe { retry_index: 2 }
        );
        g.note_frame_sent(400_000, 3, true);

        let outcome = g.on_wire_video_ack(410_000, &vack(&g, 2, 3));
        assert!(matches!(
            outcome,
            GateAckOutcome::Accepted {
                first_picture: FirstPictureAckResult::FirstPictureConfirmed { frame_id: 3 },
                ..
            }
        ));

        for step in 0..40u64 {
            let act = g.poll_action(410_000 + step * 50_000, true);
            assert_eq!(act.first_picture, FirstPictureAction::IdleAllowed);
            assert!(!act.force_keyframe);
        }

        // A later ACK for the same generation is a no-op confirmation.
        let again = g.on_wire_video_ack(3_000_000, &vack(&g, 3, 3));
        assert!(matches!(
            again,
            GateAckOutcome::Accepted {
                first_picture: FirstPictureAckResult::AlreadyAcknowledged,
                ..
            }
        ));
    }

    /// Drive a completely silent viewer until `IdleBackoff`; returns emission times and the
    /// next free frame ID.
    fn drive_silent_viewer(
        g: &mut GenerationFencedAbrGate,
        start_us: u64,
        mut next_frame: u32,
    ) -> (Vec<(u64, u32)>, u64, u32) {
        let mut emissions = Vec::new();
        let mut now = start_us;
        while now < start_us + 10_000_000 {
            let act = g.poll_action(now, true);
            if let FirstPictureAction::EmitKeyframe { retry_index } = act.first_picture {
                assert!(act.force_keyframe);
                emissions.push((now, retry_index));
                g.note_frame_sent(now, next_frame, true);
                next_frame += 1;
            }
            if act.first_picture == FirstPictureAction::IdleBackoff {
                assert!(!act.force_keyframe);
                return (emissions, now, next_frame);
            }
            now += 10_000;
        }
        panic!("never reached idle backoff");
    }

    #[test]
    fn bounded_retry_budget_enters_idle_backoff_and_rearms_on_explicit_keyframe_request() {
        let mut g = gate(1);
        let (emissions, backoff_at, next_frame) = drive_silent_viewer(&mut g, 0, 1);

        // Initial IDR + exactly max_retries bounded retries.
        let max = DEFAULT_FIRST_PICTURE_MAX_RETRIES;
        assert_eq!(emissions.len(), (max as usize) + 1);
        for (i, (_, retry_index)) in emissions.iter().enumerate() {
            assert_eq!(*retry_index, i as u32);
        }
        for pair in emissions.windows(2) {
            let gap = pair[1].0 - pair[0].0;
            assert!(gap <= MAX_FIRST_PICTURE_RETRY_CADENCE_US, "gap {gap} us");
        }
        assert_eq!(
            g.first_picture_state(),
            FirstPictureState::IdleBackoff { retries_sent: max }
        );

        // Bounded: no keyframes forever afterwards.
        for step in 1..=200u64 {
            let act = g.poll_action(backoff_at + step * 50_000, true);
            assert_eq!(act.first_picture, FirstPictureAction::IdleBackoff);
            assert!(!act.force_keyframe);
        }

        // Explicit VACK(needs_keyframe) re-arms recovery.
        let t = backoff_at + 20_000_000;
        let mut ack = vack(&g, 1, 0);
        ack.needs_keyframe = true;
        let outcome = g.on_wire_video_ack(t, &ack);
        assert!(matches!(
            outcome,
            GateAckOutcome::Accepted {
                first_picture: FirstPictureAckResult::NeedsKeyframe,
                ..
            }
        ));
        assert_eq!(
            g.first_picture_state(),
            FirstPictureState::AwaitingFirstPicture { retries_sent: 0 }
        );
        let rearmed = g.poll_action(t + 1_000, true);
        assert_eq!(
            rearmed.first_picture,
            FirstPictureAction::EmitKeyframe { retry_index: 0 }
        );
        assert!(rearmed.force_keyframe);
        g.note_frame_sent(t + 1_000, next_frame, true);
        let confirmed = g.on_wire_video_ack(t + 20_000, &vack(&g, 2, next_frame));
        assert!(matches!(
            confirmed,
            GateAckOutcome::Accepted {
                first_picture: FirstPictureAckResult::FirstPictureConfirmed { .. },
                ..
            }
        ));

        // Manual keyframe request re-arms a fresh backed-off gate too.
        let mut m = gate(2);
        let (_, backoff_m, _) = drive_silent_viewer(&mut m, 0, 1);
        m.request_manual_keyframe();
        assert_eq!(
            m.first_picture_state(),
            FirstPictureState::AwaitingFirstPicture { retries_sent: 0 }
        );
        let act = m.poll_action(backoff_m + 1_000_000, true);
        assert!(act.force_keyframe);
        assert_eq!(
            act.first_picture,
            FirstPictureAction::EmitKeyframe { retry_index: 0 }
        );
        // The manual flag is consumed by one poll.
        m.note_frame_sent(backoff_m + 1_000_000, 100, true);
        let after = m.poll_action(backoff_m + 1_010_000, true);
        assert!(!after.force_keyframe);
        assert!(matches!(
            after.first_picture,
            FirstPictureAction::Wait { .. }
        ));
    }

    #[test]
    fn warmup_frame_zero_does_not_satisfy_first_visible_picture() {
        let mut fp = FirstPictureRecovery::new(1, FirstPictureRecoveryConfig::default());
        fp.note_keyframe_emitted(0, 0);
        assert_eq!(fp.first_emitted_frame_id(), None);
        assert_eq!(
            fp.poll(500_000),
            FirstPictureAction::EmitKeyframe { retry_index: 0 }
        );
        assert_eq!(
            fp.on_viewer_ack(1, 0, 0, false),
            FirstPictureAckResult::PendingFirstPicture
        );
        assert_eq!(
            fp.state(),
            FirstPictureState::AwaitingFirstPicture { retries_sent: 0 }
        );

        fp.note_keyframe_emitted(600_000, 1);
        assert_eq!(fp.first_emitted_frame_id(), Some(1));
        assert_eq!(
            fp.poll(600_000),
            FirstPictureAction::Wait {
                next_retry_in_us: DEFAULT_FIRST_PICTURE_RETRY_CADENCE_US
            }
        );
        assert_eq!(
            fp.on_viewer_ack(1, 1, 0, false),
            FirstPictureAckResult::FirstPictureConfirmed { frame_id: 1 }
        );
        assert!(fp.is_acknowledged());

        // Same through the gate.
        let mut g = gate(3);
        g.note_frame_sent(10, 0, true);
        let out = g.on_wire_video_ack(20, &vack(&g, 1, 0));
        assert!(matches!(
            out,
            GateAckOutcome::Accepted {
                first_picture: FirstPictureAckResult::PendingFirstPicture,
                ..
            }
        ));
        assert!(!g.is_first_picture_acknowledged());
        assert!(g.poll_action(30, true).force_keyframe);
    }

    #[test]
    fn codec_heal_keeps_settled_rate_and_rtt() {
        let mut g = gate(1);
        // Model the controller after a cut from the 20 Mbps startup rate.
        g.abr = LiveVideoAbr::new(g.wire_stream_gen(), 2000, MIN_KBPS, MAX_KBPS);
        g.on_path_switch(100, Some(18.0));
        g.advance_generation(2);
        assert_eq!(g.current_kbps(), 2000);
        assert_eq!(g.abr().min_rtt_ms(), 18.0);
    }

    #[test]
    fn replacement_ack_requires_a_frame_from_this_generation() {
        let mut g = gate(1);
        g.note_frame_sent(1, 49, true);
        g.advance_generation(2);
        g.on_video_ack_for_generation(2, 2, &vack(&g, 1, 49));
        assert!(!g.is_first_picture_acknowledged());
        g.note_frame_sent(3, 50, true);
        g.on_video_ack_for_generation(4, 2, &vack(&g, 2, 49));
        assert!(!g.is_first_picture_acknowledged());
        g.on_video_ack_for_generation(5, 2, &vack(&g, 3, 50));
        assert!(g.is_first_picture_acknowledged());
    }

    fn assert_stale_feedback_ignored(old_gen: u64, new_gen: u64) {
        let mut g = gate(old_gen);
        let stale_wire = g.wire_stream_gen();
        g.advance_generation(new_gen);
        assert_eq!(g.stream_generation(), new_gen);
        assert_ne!(g.wire_stream_gen(), stale_wire);
        g.note_frame_sent(1_000_000, 1, true);
        let _ = g.poll_action(1_000_000, false);
        let kbps_before = g.current_kbps();
        let state_before = g.first_picture_state();

        let stale = VideoAckData {
            stream_gen: stale_wire,
            ack_seq: 99,
            last_decoded_frame: 100,
            last_presented_frame: 100,
            frames_fec_recovered: 10,
            frames_dropped: 50,
            needs_keyframe: true,
            echo_probe_us: 1_000_000,
            receiver_hold_us: 0,
            active_bitrate_kbps: 1,
        };
        // Huge RTT spike: arrives 900 ms after its probe.
        let out = g.on_video_ack_for_generation(1_900_000, old_gen, &stale);
        assert_eq!(
            out,
            GateAckOutcome::StaleGeneration {
                expected: new_gen,
                received: old_gen
            }
        );
        assert_eq!(g.stale_generation_acks_ignored(), 1);

        let out_wire = g.on_wire_video_ack(1_900_001, &stale);
        assert_eq!(
            out_wire,
            GateAckOutcome::StaleGeneration {
                expected: new_gen,
                received: u64::from(stale_wire)
            }
        );
        assert_eq!(g.stale_generation_acks_ignored(), 2);

        // Matching u64 tag but stale wire field is still fenced.
        let out_mixed = g.on_video_ack_for_generation(1_900_002, new_gen, &stale);
        assert!(matches!(out_mixed, GateAckOutcome::StaleGeneration { .. }));
        assert_eq!(g.stale_generation_acks_ignored(), 3);

        assert!(!g.is_first_picture_acknowledged());
        assert_eq!(g.first_picture_state(), state_before);
        assert!(!g.abr().is_keyframe_pending());
        assert_eq!(g.current_kbps(), kbps_before);

        let valid = vack(&g, 1, 1);
        let out_valid = g.on_video_ack_for_generation(1_010_000, new_gen, &valid);
        assert!(matches!(
            out_valid,
            GateAckOutcome::Accepted {
                first_picture: FirstPictureAckResult::FirstPictureConfirmed { frame_id: 1 },
                ..
            }
        ));
        assert!(g.is_first_picture_acknowledged());
        assert_eq!(g.stale_generation_acks_ignored(), 3);
    }

    #[test]
    fn stale_generation_vack_and_keyframe_feedback_ignored_cleanly() {
        assert_stale_feedback_ignored(1, 2);
        assert_stale_feedback_ignored((1u64 << 33) + 7, (1u64 << 33) + 8);
    }

    #[test]
    fn retry_cadence_clamped_to_250ms_ceiling() {
        let slow = FirstPictureRecoveryConfig {
            retry_cadence_us: 1_000_000,
            max_retries: 3,
        };
        let mut fp = FirstPictureRecovery::new(1, slow);
        assert_eq!(
            fp.config().retry_cadence_us,
            MAX_FIRST_PICTURE_RETRY_CADENCE_US
        );
        fp.note_keyframe_emitted(0, 1);
        assert_eq!(
            fp.poll(0),
            FirstPictureAction::Wait {
                next_retry_in_us: MAX_FIRST_PICTURE_RETRY_CADENCE_US
            }
        );
        assert_eq!(
            fp.poll(MAX_FIRST_PICTURE_RETRY_CADENCE_US),
            FirstPictureAction::EmitKeyframe { retry_index: 1 }
        );

        let zero = FirstPictureRecovery::new(
            1,
            FirstPictureRecoveryConfig {
                retry_cadence_us: 0,
                max_retries: 1,
            },
        );
        assert_eq!(zero.config().retry_cadence_us, 1);
    }

    #[test]
    fn path_switch_reanchors_min_rtt_without_touching_generation_or_first_picture() {
        let mut g = gate(5);
        let wire = g.wire_stream_gen();
        let step_us: u64 = 16_667;
        let mut seq: u32 = 0;
        let rtt_ack =
            |g: &GenerationFencedAbrGate, seq: u32, now_us: u64, rtt_us: u64| VideoAckData {
                echo_probe_us: now_us - rtt_us,
                ..vack(g, seq, seq)
            };

        // First picture confirmed on LAN (5 ms), ABR warmed up.
        g.note_frame_sent(step_us, 1, true);
        for tick in 1..=60u64 {
            let now_us = tick * step_us;
            seq += 1;
            let ack = rtt_ack(&g, seq, now_us, 5_000);
            assert!(matches!(
                g.on_wire_video_ack(now_us, &ack),
                GateAckOutcome::Accepted { .. }
            ));
            let _ = g.poll_action(now_us, false);
        }
        assert!(g.is_first_picture_acknowledged());
        assert!((g.abr().min_rtt_ms() - 5.0).abs() < 0.1);
        let fp_state = g.first_picture_state();
        let kbps = g.current_kbps();

        let switch_us = 60 * step_us + 8_000;
        g.on_path_switch(switch_us, Some(30.0));
        assert_eq!(g.abr().min_rtt_ms(), 30.0);
        assert_eq!(g.stream_generation(), 5);
        assert_eq!(g.wire_stream_gen(), wire);
        assert_eq!(g.first_picture_state(), fp_state);
        assert!(g.is_first_picture_acknowledged());
        assert_eq!(g.current_kbps(), kbps);

        // Tailscale (30 ms) ACKs on the same generation are accepted with no false cut.
        for tick in 61..=120u64 {
            let now_us = tick * step_us;
            seq += 1;
            let ack = rtt_ack(&g, seq, now_us, 30_000);
            assert!(matches!(
                g.on_wire_video_ack(now_us, &ack),
                GateAckOutcome::Accepted {
                    first_picture: FirstPictureAckResult::AlreadyAcknowledged,
                    drain_pause_ms: None,
                }
            ));
            let act = g.poll_action(now_us, false);
            assert!(act.abr.drain_pause_ms.is_none());
            assert!(!act.force_keyframe);
        }
        assert!((g.abr().min_rtt_ms() - 30.0).abs() < 0.1);
        assert!(g.current_kbps() >= kbps);
        assert_eq!(g.stale_generation_acks_ignored(), 0);
        assert!(g.is_first_picture_acknowledged());
    }

    #[test]
    fn stream_generation_helpers_are_non_zero_and_monotonic() {
        let a = next_stream_generation();
        let b = next_stream_generation();
        assert!(a >= 1);
        assert!(b > a);

        assert_eq!(wire_stream_gen(1), 1);
        assert_eq!(wire_stream_gen(u64::from(u32::MAX)), u32::MAX);
        assert_eq!(wire_stream_gen(u64::from(u32::MAX) + 1), 1);
        assert_ne!(wire_stream_gen(0), 0);
        assert_ne!(wire_stream_gen(u64::MAX), 0);
        assert_ne!(
            wire_stream_gen((1u64 << 33) + 7),
            wire_stream_gen((1u64 << 33) + 8)
        );
    }

    #[test]
    fn forced_idr_throttle_prevents_backpressure_death_spiral() {
        // Verify (srtt + 50 ms).clamp(100 ms, 400 ms) bounds.
        assert_eq!(
            ForcedIdrThrottle::min_interval(Duration::from_millis(1)),
            Duration::from_millis(100)
        );
        assert_eq!(
            ForcedIdrThrottle::min_interval(Duration::from_millis(50)),
            Duration::from_millis(100)
        );
        assert_eq!(
            ForcedIdrThrottle::min_interval(Duration::from_millis(80)),
            Duration::from_millis(130)
        );
        assert_eq!(
            ForcedIdrThrottle::min_interval(Duration::from_millis(200)),
            Duration::from_millis(250)
        );
        assert_eq!(
            ForcedIdrThrottle::min_interval(Duration::from_millis(500)),
            Duration::from_millis(400)
        );

        let mut throttle = ForcedIdrThrottle::new();
        let t0 = Instant::now();
        let srtt = Duration::from_millis(80); // min_interval = 130 ms

        assert!(!throttle.is_in_flight());
        assert_eq!(throttle.last_request_at(), None);

        // First congested drop requests exactly 1 IDR; consecutive drops inside 130 ms are suppressed.
        assert!(throttle.allow_congested_idr(t0, srtt));
        assert!(throttle.is_in_flight());
        for offset_ms in [0u64, 5, 16, 50, 100, 129] {
            assert!(
                !throttle.allow_congested_idr(t0 + Duration::from_millis(offset_ms), srtt),
                "drop at +{offset_ms} ms must be suppressed while IDR is in flight"
            );
        }

        // Cooldown expiry re-arms cleanly.
        let t_retry = t0 + Duration::from_millis(130);
        assert!(throttle.allow_congested_idr(t_retry, srtt));
        assert!(!throttle.allow_congested_idr(t_retry + Duration::from_millis(1), srtt));

        // A delayed ACK for an older frame while the requested IDR is still encoding must NOT
        // defeat the throttle.
        throttle.on_idr_acked(999);
        assert!(throttle.is_in_flight());
        assert!(!throttle.allow_congested_idr(t_retry + Duration::from_millis(5), srtt));

        // Sending the IDR anchors the cooldown to the wire transmit timestamp and frame ID.
        let t_sent = t_retry + Duration::from_millis(20);
        throttle.on_idr_sent(t_sent, 42);
        assert!(throttle.is_in_flight());
        assert_eq!(throttle.last_request_at(), Some(t_sent));
        assert!(!throttle.allow_congested_idr(t_sent + Duration::from_millis(129), srtt));

        // An ACK older than frame 42 does not clear the in-flight IDR.
        throttle.on_idr_acked(41);
        assert!(throttle.is_in_flight());
        assert!(!throttle.allow_congested_idr(t_sent + Duration::from_millis(10), srtt));

        // Viewer ACK for frame >= 42 re-arms immediately even inside the cooldown window.
        throttle.on_idr_acked(42);
        assert!(!throttle.is_in_flight());
        assert_eq!(throttle.last_request_at(), None);
        assert!(throttle.allow_congested_idr(t_sent + Duration::from_millis(10), srtt));
        assert!(!throttle.allow_congested_idr(t_sent + Duration::from_millis(20), srtt));
    }

    #[test]
    fn manual_keyframe_on_idle_wan_preserves_fec_group_size() {
        let mut g = gate(1);
        g.on_path_switch(1_000, Some(55.0));
        // Seed acknowledged first picture so `first_picture` is not forcing a keyframe.
        g.note_frame_sent(2_000, 1, true);
        let ack = vack(&g, 1, 1);
        let _ = g.on_wire_video_ack(57_500, &ack);
        assert_eq!(g.poll_action(60_000, true).fec_group_size, 0);

        g.request_manual_keyframe();
        let act = g.poll_action(65_000, true);
        assert!(act.force_keyframe);
        assert_eq!(act.fec_group_size, 16);
    }
}
