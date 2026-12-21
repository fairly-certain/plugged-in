//! Deadline queue for one authorised 48 kHz stereo track. Does not grant
//! capture or playback. The session owns the track generation and must
//! close it on revocation. No clock synchronisation between peers is assumed.

use std::collections::VecDeque;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicU64, Ordering};

/// Each packet covers exactly 5 ms, indexed from the start of this track.
pub const FRAMES: usize = 240;
pub const PERIOD_US: u64 = 5_000;
pub const SAMPLES: usize = 2 * FRAMES;
const HEADER: usize = 21;
pub const MAX_DATAGRAM: usize = HEADER + SAMPLES * 2;
const MAGIC: &[u8; 4] = b"PIA1";
const LIMIT: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Codec {
    PcmS16Le,
    Opus,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Track {
    pub generation: NonZeroU64,
    pub codec: Codec,
}

impl Track {
    fn valid(self, index: u64, len: usize) -> bool {
        index <= u64::MAX / FRAMES as u64
            && match self.codec {
                Codec::PcmS16Le => len == SAMPLES * 2,
                Codec::Opus => (1..=SAMPLES * 2).contains(&len),
            }
    }

    /// The caller must also respect the media leg's current datagram limit.
    pub fn packet(self, index: u64, data: &[u8]) -> Option<Vec<u8>> {
        if !self.valid(index, data.len()) {
            return None;
        }
        let mut bytes = Vec::with_capacity(HEADER + data.len());
        bytes.extend_from_slice(MAGIC);
        bytes.push(match self.codec {
            Codec::PcmS16Le => 0,
            Codec::Opus => 1,
        });
        bytes.extend_from_slice(&self.generation.get().to_le_bytes());
        bytes.extend_from_slice(&index.to_le_bytes());
        bytes.extend_from_slice(data);
        Some(bytes)
    }

    pub fn is_audio(bytes: &[u8]) -> bool {
        bytes.starts_with(MAGIC)
    }

    /// Validate framing before copying. The decoder must separately check
    /// that an Opus payload actually yields exactly FRAMES stereo frames.
    pub fn parse(self, bytes: &[u8]) -> Option<(u64, &[u8])> {
        let data = bytes.get(HEADER..)?;
        let codec = match bytes[4] {
            0 => Codec::PcmS16Le,
            1 => Codec::Opus,
            _ => return None,
        };
        let generation = u64::from_le_bytes(bytes[5..13].try_into().ok()?);
        let index = u64::from_le_bytes(bytes[13..HEADER].try_into().ok()?);
        (Self::is_audio(bytes)
            && generation == self.generation.get()
            && codec == self.codec
            && self.valid(index, data.len()))
        .then_some((index, data))
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    pub invalid: u64,
    pub duplicate: u64,
    pub late: u64,
    pub skipped: u64,
    pub missing: u64,
    pub rebuffered: u64,
    pub delivered: u64,
    pub peak: usize,
}

/// Lock-free hardware-clock playback counters collected on the receiver's
/// single monotonic clock (`crate::now_monotonic_us`). Priming waits,
/// intentional mute, and shutdown are accounted separately and never
/// increment `underruns`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DeviceClockStats {
    pub consumed_frames: u64,
    pub priming_pulls: u64,
    pub silenced_pulls: u64,
    pub underruns: u64,
    pub underrun_frames: u64,
    pub rejected_writes: u64,
    pub concealed_blocks: u64,
    pub device_restarts: u64,
    pub last_pull_us: u64,
    pub last_underrun_us: u64,
}

/// Wait-free atomic backing for [`DeviceClockStats`], safe to update from a
/// real-time audio render callback and read concurrently from any thread.
#[derive(Debug, Default)]
pub struct DeviceClockMetrics {
    consumed_frames: AtomicU64,
    priming_pulls: AtomicU64,
    silenced_pulls: AtomicU64,
    underruns: AtomicU64,
    underrun_frames: AtomicU64,
    rejected_writes: AtomicU64,
    concealed_blocks: AtomicU64,
    device_restarts: AtomicU64,
    last_pull_us: AtomicU64,
    last_underrun_us: AtomicU64,
}

impl DeviceClockMetrics {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn record_priming_pull(&self, now_us: u64) {
        self.priming_pulls.fetch_add(1, Ordering::Relaxed);
        self.last_pull_us.store(now_us, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_silenced_pull(&self, now_us: u64) {
        self.silenced_pulls.fetch_add(1, Ordering::Relaxed);
        self.last_pull_us.store(now_us, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_consumed(&self, frames: usize, now_us: u64) {
        self.consumed_frames
            .fetch_add(frames as u64, Ordering::Relaxed);
        self.last_pull_us.store(now_us, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_underrun(&self, consumed: usize, missing: usize, now_us: u64) {
        if consumed > 0 {
            self.consumed_frames
                .fetch_add(consumed as u64, Ordering::Relaxed);
        }
        self.underruns.fetch_add(1, Ordering::Relaxed);
        self.underrun_frames
            .fetch_add(missing as u64, Ordering::Relaxed);
        self.last_pull_us.store(now_us, Ordering::Relaxed);
        self.last_underrun_us.store(now_us, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_rejected_write(&self) {
        self.rejected_writes.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_concealed_block(&self) {
        self.concealed_blocks.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_device_restart(&self) {
        self.device_restarts.fetch_add(1, Ordering::Relaxed);
    }

    #[must_use]
    pub fn snapshot(&self) -> DeviceClockStats {
        DeviceClockStats {
            consumed_frames: self.consumed_frames.load(Ordering::Relaxed),
            priming_pulls: self.priming_pulls.load(Ordering::Relaxed),
            silenced_pulls: self.silenced_pulls.load(Ordering::Relaxed),
            underruns: self.underruns.load(Ordering::Relaxed),
            underrun_frames: self.underrun_frames.load(Ordering::Relaxed),
            rejected_writes: self.rejected_writes.load(Ordering::Relaxed),
            concealed_blocks: self.concealed_blocks.load(Ordering::Relaxed),
            device_restarts: self.device_restarts.load(Ordering::Relaxed),
            last_pull_us: self.last_pull_us.load(Ordering::Relaxed),
            last_underrun_us: self.last_underrun_us.load(Ordering::Relaxed),
        }
    }
}

/// Single-clock receiver telemetry separating channel discards, arrival gaps,
/// playout queue decisions, host-loss stale flushes, and device starvation.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AudioPlaybackTelemetry {
    pub packets_received: u64,
    pub channel_dropped_full: u64,
    pub channel_dropped_stale: u64,
    pub channel_dropped_muted: u64,
    pub arrival_gaps: u64,
    pub max_arrival_gap_us: u64,
    pub last_packet_us: u64,
    pub stale_flushes: u64,
    pub playout: Counts,
    pub device: DeviceClockStats,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Tick {
    Wait,
    /// Render exactly one period of concealment or silence.
    Gap(u64),
    Data(u64, Vec<u8>),
}

// Only populated after the device's old PCM has been discarded. The sender
// may have kept producing blocks through a network stall, or paused as well.
struct Recovery {
    last_us: u64,
    prior_next: u64,
    first_us: Option<u64>,
}

/// Use on a decoder worker, never on a hardware callback. All times are
/// microseconds from the same receiver-local monotonic clock.
pub struct Playout {
    track: Track,
    delay: u64,
    due: Option<u64>,
    next: u64,
    queue: VecDeque<(u64, Vec<u8>)>,
    recovery: Option<Recovery>,
    closed: bool,
    counts: Counts,
}

impl Playout {
    pub fn new(track: Track, delay_blocks: u8) -> Option<Self> {
        if usize::from(delay_blocks) >= LIMIT {
            return None;
        }
        Some(Self {
            track,
            delay: u64::from(delay_blocks) * PERIOD_US,
            due: None,
            next: 0,
            queue: VecDeque::with_capacity(LIMIT),
            recovery: None,
            closed: false,
            counts: Counts::default(),
        })
    }

    pub fn counts(&self) -> Counts {
        self.counts
    }
    pub fn deadline_us(&self) -> Option<u64> {
        self.due
    }

    /// Drop any queued stale audio while preserving the sequence high-water mark so
    /// delayed or reordered packets from before the flush cannot reprime the ring.
    pub fn flush_preserving_fence(&mut self) {
        self.flush_preserving_fence_at(0);
    }

    /// Drop queued stale audio and advance the sequence fence to at least `min_next`
    /// (covering validated packets discarded upstream before reaching `Playout`).
    pub fn flush_preserving_fence_at(&mut self, min_next: u64) {
        self.recovery = None;
        self.next = self.next.max(min_next);
        if let Some((last, _)) = self.queue.back() {
            self.next = self.next.max(last.saturating_add(1));
        }
        self.queue.clear();
        self.due = None;
    }

    /// After an active delivery outage, keep the same replay fence as a mute.
    /// Use the pre-outage queue position (never an upstream discard) to estimate
    /// the live edge. The device worker must use `pull_for_device_at`.
    pub fn flush_after_gap_at(&mut self, min_next: u64, last_us: u64) {
        self.flush_preserving_fence();
        self.recovery = Some(Recovery {
            last_us,
            prior_next: self.next,
            first_us: None,
        });
        self.next = self.next.max(min_next);
    }

    /// Irreversible. Create a new instance and generation for a new grant.
    pub fn close(&mut self) {
        self.closed = true;
        self.due = None;
        self.queue.clear();
    }

    pub fn push(&mut self, now: u64, bytes: &[u8]) -> bool {
        if self.closed {
            return false;
        }
        let Some((index, data)) = self.track.parse(bytes) else {
            self.counts.invalid += 1;
            return false;
        };
        if index < self.next {
            self.counts.late += 1;
            return false;
        }
        if self.due.is_none() {
            self.next = index;
            self.due = Some(now.saturating_add(self.delay));
        }
        if index - self.next >= LIMIT as u64 {
            // Recover from a stopped consumer without replaying the backlog.
            let resume = index - self.delay / PERIOD_US;
            self.skip_to(resume);
            self.due = Some(now);
        }
        let pos = self.queue.partition_point(|(seq, _)| *seq < index);
        if self.queue.get(pos).is_some_and(|(seq, _)| *seq == index) {
            self.counts.duplicate += 1;
            return false;
        }
        self.queue.insert(pos, (index, data.to_vec()));
        if let Some(recovery) = &mut self.recovery {
            recovery.first_us.get_or_insert(now);
        }
        self.counts.peak = self.counts.peak.max(self.queue.len());
        true
    }

    fn skip_to(&mut self, resume: u64) {
        self.counts.skipped = self.counts.skipped.saturating_add(resume - self.next);
        self.next = resume;
        while self.queue.front().is_some_and(|(i, _)| *i < resume) {
            self.queue.pop_front();
        }
    }

    /// A device-paced worker only needs a timer while holding packets.
    pub fn has_pending(&self) -> bool {
        !self.queue.is_empty()
    }

    /// A delayed burst can begin with hundreds of milliseconds of old packets.
    /// Coalesce only while behind the estimated live edge, for at most the
    /// configured priming delay. A paused source then resumes from actual data
    /// without advancing its sequence fence to an invented future index.
    pub fn pull_for_device_at(&mut self, buffered_frames: usize, now_us: u64) -> Tick {
        self.pull_for_device_at_with_target(buffered_frames, now_us, 0)
    }

    /// Variant of [`Self::pull_for_device_at`] that aligns the backlog ceiling
    /// and retention floor with the sink's active protected reserve target.
    pub fn pull_for_device_at_with_target(
        &mut self,
        buffered_frames: usize,
        now_us: u64,
        target_blocks: usize,
    ) -> Tick {
        if let Some(r) = &self.recovery
            && let Some(start) = r.first_us
            && let Some(&(last, _)) = self.queue.back()
        {
            let advance = last.saturating_sub(r.prior_next).saturating_add(1);
            let behind = now_us
                .saturating_sub(r.last_us)
                .saturating_sub(advance.saturating_mul(PERIOD_US));
            // Allow two blocks of arrival jitter beyond the priming reserve.
            // Waiting for exact alignment would needlessly extend the silence.
            if behind > self.delay + 2 * PERIOD_US && now_us.saturating_sub(start) < self.delay {
                return Tick::Wait;
            }
            self.recovery = None;
            let oldest = last.saturating_sub(self.delay / PERIOD_US);
            let pos = self.queue.partition_point(|(seq, _)| *seq < oldest);
            self.skip_to(self.queue[pos].0);
        }
        self.pull_for_device_with_target(buffered_frames, target_blocks)
    }

    /// Alternative to tick for hardware-clocked sinks. The device holds
    /// the jitter reserve. A late worker wake must not discard audio the
    /// device still needs, or invent loss when no successor has arrived.
    pub fn pull_for_device(&mut self, buffered_frames: usize) -> Tick {
        self.pull_for_device_with_target(buffered_frames, 0)
    }

    /// Variant of [`Self::pull_for_device`] that widens the `2 * target`
    /// backlog cap and `retain` floor when the sink raises its protected
    /// reserve target above `delay_blocks + 1`.
    pub fn pull_for_device_with_target(
        &mut self,
        buffered_frames: usize,
        target_blocks: usize,
    ) -> Tick {
        let Some(&(first, _)) = self.queue.front() else {
            return Tick::Wait;
        };
        let target = ((self.delay / PERIOD_US) as usize + 1).max(target_blocks.min(LIMIT));
        // Count both queues. Allow bursts up to twice the reserve, then
        // shed old encoded packets before decoding. Never replay a stall.
        let in_device = buffered_frames / FRAMES;
        if self.queue.len() + in_device > 2 * target {
            let retain = target.saturating_sub(in_device).max(1);
            self.skip_to(self.queue[self.queue.len() - retain].0);
        } else if first > self.next && buffered_frames >= 2 * FRAMES && self.queue.len() < target {
            // Leave time for reordering while the device has headroom.
            return Tick::Wait;
        }
        let first = self.queue[0].0;
        if first.saturating_sub(self.next) > self.delay / PERIOD_US {
            // A long outage should resume at live audio, not a PLC backlog.
            self.skip_to(first);
        }
        self.pop_next()
    }

    /// A delayed worker emits at most one current block. Never fill a
    /// device queue with all the periods that elapsed while it was asleep.
    pub fn tick(&mut self, now: u64) -> Tick {
        let Some(due) = self.due else {
            return Tick::Wait;
        };
        if now < due {
            return Tick::Wait;
        }
        let elapsed = (now - due) / PERIOD_US;
        // The source may have paused too. Never discard an arbitrary
        // number of *future* packets based only on our elapsed wall time.
        let limit = self.queue.back().map_or(self.next, |(seq, _)| seq + 1);
        self.skip_to(self.next.saturating_add(elapsed).min(limit));
        // A late burst after an underrun can permanently anchor the new
        // clock to the oldest packet of the burst. Shed excess whole blocks
        // once, at a tick boundary. Allow one packet of arrival jitter and
        // count actual buffered blocks, not sequence holes from reordering.
        let target = (self.delay / PERIOD_US) as usize + 1;
        if self.queue.len() > target + 1 {
            let resume = self.queue[self.queue.len() - target].0;
            self.skip_to(resume);
        }
        self.due = Some(now.saturating_add(PERIOD_US - (now - due) % PERIOD_US));
        self.pop_next()
    }

    fn pop_next(&mut self) -> Tick {
        let id = self.next;
        self.next = self.next.saturating_add(1);
        if let Some((_, data)) = self.queue.pop_front_if(|(i, _)| *i == id) {
            self.counts.delivered += 1;
            Tick::Data(id, data)
        } else {
            self.counts.missing += 1;
            if self.queue.is_empty() {
                // A sender clock that falls behind would otherwise stay
                // late forever. Preserve the sequence fence on restart.
                self.due = None;
                self.counts.rebuffered += 1;
            }
            Tick::Gap(id)
        }
    }
}

#[cfg(all(test, not(target_os = "macos")))]
#[path = "mac_audio.rs"]
mod mac_audio_portable_tests;

#[cfg(test)]
mod tests {
    use super::*;
    const TRACK: Track = Track {
        generation: NonZeroU64::MIN,
        codec: Codec::Opus,
    };
    fn packet(id: u64) -> Vec<u8> {
        TRACK.packet(id, &[id as u8]).unwrap()
    }

    #[test]
    fn outage_burst_restarts_at_live_audio_instead_of_decoding_oldest_packets() {
        let mut q = Playout::new(TRACK, 3).unwrap();
        assert!(q.push(0, &packet(10)));
        q.flush_after_gap_at(11, 0);
        for id in 11..=74 {
            assert!(q.push(350_000, &packet(id)));
            assert_eq!(q.pull_for_device_at(0, 350_000), Tick::Wait);
        }
        assert!(q.push(350_000, &packet(75)));
        assert_eq!(q.pull_for_device_at(0, 350_000), Tick::Data(72, vec![72]));
        assert!(!q.push(350_000, &packet(36)));
        assert_eq!(q.counts().missing, 0);
        assert!(q.counts().peak <= LIMIT);
    }

    #[test]
    fn fresh_audio_after_loss_bypasses_the_recovery_wait() {
        let mut q = Playout::new(TRACK, 3).unwrap();
        assert!(q.push(5_000, &packet(100)));
        q.flush_after_gap_at(160, 5_000);
        assert!(q.push(355_000, &packet(170)));
        assert_eq!(q.pull_for_device_at(0, 355_000), Tick::Data(170, vec![170]));
        assert_eq!(q.counts().missing, 0);
    }

    #[test]
    fn paused_source_releases_on_deadline_and_mute_cancels_recovery() {
        let mut q = Playout::new(TRACK, 3).unwrap();
        assert!(q.push(0, &packet(10)));
        q.flush_after_gap_at(13, 0);
        assert!(!q.push(350_000, &packet(12)));
        assert!(q.push(351_000, &packet(13)));
        assert_eq!(q.pull_for_device_at(0, 365_999), Tick::Wait);
        assert_eq!(q.pull_for_device_at(0, 366_000), Tick::Data(13, vec![13]));
        q.flush_after_gap_at(14, 351_000);
        assert!(q.push(701_000, &packet(14)));
        q.flush_preserving_fence();
        assert!(!q.push(702_000, &packet(14)));
        assert!(q.push(702_000, &packet(15)));
        assert_eq!(q.pull_for_device_at(0, 702_000), Tick::Data(15, vec![15]));
    }

    #[test]
    fn device_clock_preserves_late_bursts_without_synthesising_silence() {
        let mut q = Playout::new(TRACK, 3).unwrap();
        for id in 0..4 {
            q.push(0, &packet(id));
        }
        for id in 0..4 {
            assert_eq!(
                q.pull_for_device(id as usize * FRAMES),
                Tick::Data(id, vec![id as u8])
            );
        }
        assert_eq!(q.pull_for_device(0), Tick::Wait);
        q.push(40_000, &packet(5));
        assert_eq!(q.pull_for_device(2 * FRAMES), Tick::Wait);
        assert!(q.push(41_000, &packet(4)));
        assert_eq!(q.pull_for_device(FRAMES), Tick::Data(4, vec![4]));
        assert_eq!(q.pull_for_device(FRAMES), Tick::Data(5, vec![5]));
        assert_eq!(q.counts().missing, 0);
        assert_eq!(q.counts().skipped, 0);
        q.push(51_000, &packet(7));
        assert_eq!(q.pull_for_device(FRAMES), Tick::Gap(6));
        assert_eq!(q.pull_for_device(FRAMES), Tick::Data(7, vec![7]));
        q.push(95_000, &packet(16));
        assert_eq!(q.pull_for_device(0), Tick::Data(16, vec![16]));
        q.close();
        assert_eq!(q.pull_for_device(0), Tick::Wait);
    }

    #[test]
    fn device_reserve_bounds_backlog_across_both_queues() {
        let mut q = Playout::new(TRACK, 3).unwrap();
        for id in 0..7 {
            q.push(0, &packet(id));
        }
        assert_eq!(q.pull_for_device(FRAMES), Tick::Data(0, vec![0]));
        assert_eq!(q.pull_for_device(3 * FRAMES), Tick::Data(6, vec![6]));
        assert!(!q.has_pending());
        assert_eq!(q.counts().skipped, 5);
    }

    #[test]
    fn protected_reserve_target_avoids_skipping_until_twice_active_target() {
        let mut q = Playout::new(TRACK, 3).unwrap();
        // With Reserve protecting 6 blocks (30 ms) already in the device and
        // 3 packets queued (total = 9), the old hardcoded 2 * 4 = 8 cap would
        // skip packets and destroy the protected reserve.
        for id in 0..3 {
            assert!(q.push(0, &packet(id)));
        }
        assert_eq!(
            q.pull_for_device_with_target(6 * FRAMES, 6),
            Tick::Data(0, vec![0])
        );
        assert_eq!(q.counts().skipped, 0);
        assert_eq!(
            q.pull_for_device_with_target(6 * FRAMES, 6),
            Tick::Data(1, vec![1])
        );
        assert_eq!(
            q.pull_for_device_with_target(6 * FRAMES, 6),
            Tick::Data(2, vec![2])
        );
        assert_eq!(q.counts().skipped, 0);

        // Backlog above 2 * 6 = 12 still sheds stale queued packets cleanly
        // (6 in device + 7 queued = 13 > 12 -> retain 1 newest packet).
        for id in 3..10 {
            assert!(q.push(5_000, &packet(id)));
        }
        assert_eq!(
            q.pull_for_device_at_with_target(6 * FRAMES, 5_000, 6),
            Tick::Data(9, vec![9])
        );
        assert!(!q.has_pending());
        assert_eq!(q.counts().skipped, 6);

        // Steady-state target (3 <= default 4) keeps the original 2 * 4 = 8 cap.
        let mut steady = Playout::new(TRACK, 3).unwrap();
        for id in 0..3 {
            assert!(steady.push(0, &packet(id)));
        }
        assert_eq!(
            steady.pull_for_device_with_target(6 * FRAMES, 3),
            Tick::Data(2, vec![2])
        );
        assert_eq!(steady.counts().skipped, 2);
    }

    #[test]
    fn reorder_loss_late_and_stop() {
        let mut q = Playout::new(TRACK, 2).unwrap();
        for id in [0, 2, 1, 4] {
            assert!(q.push(50, &packet(id)));
        }
        assert!(!q.push(50, &packet(2)));
        assert_eq!(q.tick(10049), Tick::Wait);
        for id in 0..3 {
            assert_eq!(
                q.tick(10050 + id * PERIOD_US),
                Tick::Data(id, vec![id as u8])
            );
        }
        assert_eq!(q.tick(25050), Tick::Gap(3));
        assert!(!q.push(25051, &packet(3)));
        q.close();
        assert_eq!(q.tick(30050), Tick::Wait);
        assert!(!q.push(30051, &packet(5)));
        assert_eq!(
            (q.counts.duplicate, q.counts.missing, q.counts.late),
            (1, 1, 1)
        );
    }

    #[test]
    fn blocked_worker_stays_bounded_and_resumes_once() {
        let mut q = Playout::new(TRACK, 3).unwrap();
        for id in 0..=40 {
            assert!(q.push(id * PERIOD_US, &packet(id)));
        }
        assert_eq!(q.tick(200000), Tick::Data(37, vec![37]));
        assert_eq!(q.tick(200000), Tick::Wait);
        assert_eq!(q.counts.skipped, 37);
        assert!(q.counts.peak <= LIMIT);
        assert_eq!(q.tick(210001), Tick::Data(39, vec![39]));
        assert_eq!(q.deadline_us(), Some(215000));
    }

    #[test]
    fn source_pause_rebases_time_without_replaying_old_audio() {
        let mut q = Playout::new(TRACK, 3).unwrap();
        assert!(q.push(0, &packet(9)));
        assert_eq!(q.tick(15_000), Tick::Data(9, vec![9]));
        assert_eq!(q.tick(180_000), Tick::Gap(10));
        assert_eq!(q.tick(185_000), Tick::Wait);
        assert!(!q.push(190_000, &packet(10)));
        assert!(q.push(195_000, &packet(11)));
        assert_eq!(q.tick(209_999), Tick::Wait);
        assert_eq!(q.tick(210_000), Tick::Data(11, vec![11]));
        assert_eq!(q.counts.rebuffered, 1);
    }

    #[test]
    fn rebuffered_burst_does_not_leave_audio_permanently_behind() {
        let mut q = Playout::new(TRACK, 3).unwrap();
        q.push(0, &packet(0));
        assert_eq!(q.tick(15_000), Tick::Data(0, vec![0]));
        assert_eq!(q.tick(20_000), Tick::Gap(1));
        for id in 2..=10 {
            q.push(55_000, &packet(id));
        }
        for id in 11..=13 {
            q.push(55_000 + (id - 10) * PERIOD_US, &packet(id));
        }
        assert_eq!(q.tick(70_000), Tick::Data(10, vec![10]));
        assert_eq!(q.counts().skipped, 8);
        for id in 14..=80 {
            let now = 70_000 + (id - 13) * PERIOD_US;
            q.push(now, &packet(id));
            assert_eq!(q.tick(now), Tick::Data(id - 3, vec![(id - 3) as u8]));
        }
        assert_eq!(q.counts().skipped, 8);
    }

    #[test]
    fn isolated_future_packet_does_not_advance_the_playout_clock() {
        let mut q = Playout::new(TRACK, 3).unwrap();
        for id in [0, 1, 2, 3, 12] {
            q.push(0, &packet(id));
        }
        assert_eq!(q.tick(15_000), Tick::Data(0, vec![0]));
        assert_eq!(q.counts().skipped, 0);
    }

    #[test]
    fn reject_malformed_or_wrong_track_before_start() {
        let mut q = Playout::new(TRACK, 2).unwrap();
        let data = packet(0);
        for n in 0..data.len() {
            assert!(!q.push(0, &data[..n]));
        }
        for offset in [0, 4, 5] {
            let mut bad = data.clone();
            bad[offset] ^= 1;
            assert!(!q.push(0, &bad));
        }
        assert!(!q.push(0, &[0; MAX_DATAGRAM + 1]));
        assert_eq!(q.deadline_us(), None);
        assert!(Playout::new(TRACK, 16).is_none());
        let pcm = Track {
            codec: Codec::PcmS16Le,
            ..TRACK
        };
        assert!(pcm.packet(0, &[0; 959]).is_none());
        assert_eq!(pcm.packet(0, &[0; 960]).unwrap().len(), MAX_DATAGRAM);
        assert!(TRACK.packet(u64::MAX, &[1]).is_none());
    }
}
