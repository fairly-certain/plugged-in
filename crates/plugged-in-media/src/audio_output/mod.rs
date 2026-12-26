//! Platform-agnostic audio playback ring buffer, adaptive jitter reserve, and
//! output stall watchdog shared across macOS, Linux, and mobile backends.

pub mod mic_capture_ring;
pub mod mobile;
pub mod pcm;
pub mod reserve;
pub mod virtual_mic_ring;

pub use reserve::{CubicAsrc, Reserve, adjust};

#[cfg(test)]
use crate::audio::SAMPLES;
use crate::audio::{DeviceClockMetrics, FRAMES};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
};

// A single decoder publishes complete stereo blocks. A single device
// callback consumes any number of frames. No allocation, locks or codec
// work on the audio thread. Power-of-two indexing survives counter wrap.
// 4096 frames = 85.33 ms at 48 kHz so 1024-frame Bluetooth A2DP callbacks
// retain comfortable headroom above the 20 ms reprime floor.
pub const CAPACITY: usize = 4096;
pub struct Ring {
    frames: [AtomicU32; CAPACITY],
    head: AtomicUsize,
    tail: AtomicUsize,
    floor: AtomicUsize,
    flush_seq: AtomicU64,
    seen_flush_seq: AtomicU64,
    primed: AtomicBool,
    resume: AtomicBool,
    stopping: AtomicBool,
    silenced: Arc<AtomicBool>,
    metrics: Arc<DeviceClockMetrics>,
}

impl Ring {
    #[cfg(test)]
    fn new() -> Self {
        Self::with_controls(
            Arc::new(AtomicBool::new(false)),
            Arc::new(DeviceClockMetrics::new()),
        )
    }

    pub fn with_controls(silenced: Arc<AtomicBool>, metrics: Arc<DeviceClockMetrics>) -> Self {
        // Pre-warm the process-global monotonic clock before any real-time
        // audio callback runs.
        let _ = crate::now_monotonic_us();
        Self {
            frames: [const { AtomicU32::new(0) }; CAPACITY],
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            floor: AtomicUsize::new(0),
            flush_seq: AtomicU64::new(0),
            seen_flush_seq: AtomicU64::new(0),
            primed: AtomicBool::new(false),
            resume: AtomicBool::new(false),
            stopping: AtomicBool::new(false),
            silenced,
            metrics,
        }
    }

    pub fn silence_for_stop(&self) {
        self.stopping.store(true, Ordering::Release);
    }

    /// Discard queued PCM without stopping the AudioUnit or suspending
    /// Bluetooth A2DP. The consumer thread remains the sole writer of `tail`,
    /// advancing it to `floor` on its next pull when `flush_seq` advances.
    pub fn flush_silence(&self) {
        let head = self.head.load(Ordering::Relaxed);
        self.floor.store(head, Ordering::Release);
        self.flush_seq.fetch_add(1, Ordering::Release);
        self.primed.store(false, Ordering::Relaxed);
        self.resume.store(true, Ordering::Relaxed);
    }

    /// Return `(physical, logical)` buffered frame counts, where `logical`
    /// excludes frames already invalidated by a pending `flush_silence`.
    pub fn occupancy(&self) -> (usize, usize) {
        let seen = self.seen_flush_seq.load(Ordering::Acquire);
        let tail = self.tail.load(Ordering::Acquire);
        let seq = self.flush_seq.load(Ordering::Acquire);
        let floor = self.floor.load(Ordering::Acquire);
        let head = self.head.load(Ordering::Acquire);
        let physical = head.wrapping_sub(tail);
        let logical = if seq != seen {
            let drop_count = floor.wrapping_sub(tail);
            if drop_count <= physical {
                head.wrapping_sub(floor)
            } else {
                physical
            }
        } else {
            physical
        };
        (physical, logical)
    }

    pub fn running_frames(&self) -> Option<usize> {
        if !self.primed.load(Ordering::Acquire) {
            return None;
        }
        Some(self.occupancy().1)
    }

    pub fn push(&self, pcm: &[i16]) -> bool {
        let frames = pcm.len() / 2;
        debug_assert!(frames.abs_diff(FRAMES) <= 2 && pcm.len().is_multiple_of(2));
        let head = self.head.load(Ordering::Relaxed);
        if head.wrapping_sub(self.tail.load(Ordering::Acquire)) > CAPACITY - frames {
            self.metrics.record_rejected_write();
            return false;
        }
        for (i, &[l, r]) in pcm.as_chunks::<2>().0.iter().enumerate() {
            let frame = l as u16 as u32 | ((r as u32) << 16);
            self.frames[head.wrapping_add(i) % CAPACITY].store(frame, Ordering::Relaxed);
        }
        self.head
            .store(head.wrapping_add(frames), Ordering::Release);
        true
    }

    pub fn pull(&self, out: &mut [i16]) {
        self.pull_at(out, crate::now_monotonic_us());
    }

    pub fn pull_at(&self, out: &mut [i16], now_us: u64) {
        // Intentional mute or shutdown immediately outputs silence and never
        // counts as device starvation.
        if self.stopping.load(Ordering::Acquire) || self.silenced.load(Ordering::Acquire) {
            out.fill(0);
            self.primed.store(false, Ordering::Relaxed);
            self.resume.store(true, Ordering::Relaxed);
            self.metrics.record_silenced_pull(now_us);
            return;
        }
        let mut tail = self.tail.load(Ordering::Relaxed);
        // Load `flush_seq` (Acquire) before `floor` and `head` so a pending
        // flush only applies while `seq != seen_flush_seq`, preventing a stale
        // `floor` from aliasing valid frames after `usize` counter wrap.
        let mut seq = self.flush_seq.load(Ordering::Acquire);
        let seen_seq = self.seen_flush_seq.load(Ordering::Relaxed);
        let mut primed = self.primed.load(Ordering::Relaxed);
        let head = if seq != seen_seq {
            let floor = self.floor.load(Ordering::Acquire);
            let head = self.head.load(Ordering::Acquire);
            let drop_count = floor.wrapping_sub(tail);
            if drop_count != 0 && drop_count <= head.wrapping_sub(tail) {
                tail = floor;
                self.tail.store(tail, Ordering::Release);
            }
            self.seen_flush_seq.store(seq, Ordering::Release);
            self.primed.store(false, Ordering::Relaxed);
            self.resume.store(true, Ordering::Relaxed);
            primed = false;
            head
        } else {
            self.head.load(Ordering::Acquire)
        };
        let ready = head.wrapping_sub(tail);
        let wanted = out.len() / 2;
        // Rebuild 20 ms after a shortfall. Larger device pulls need at
        // least one full callback buffered, bounded by the producer limit.
        let threshold = wanted.clamp(4 * FRAMES, CAPACITY - FRAMES);
        if !primed && ready < threshold {
            out.fill(0);
            self.metrics.record_priming_pull(now_us);
            return;
        }
        let count = ready.min(wanted);
        for (i, pair) in out[..count * 2]
            .as_chunks_mut::<2>()
            .0
            .iter_mut()
            .enumerate()
        {
            let frame = self.frames[tail.wrapping_add(i) % CAPACITY].load(Ordering::Relaxed);
            *pair = [frame as i16, (frame >> 16) as i16];
        }
        // Only the callback touches resume. Taper at most 1 ms of real
        // samples around a hard outage, without adding a frame of delay.
        if count > 0 && self.resume.load(Ordering::Relaxed) {
            let n = count.min(48);
            for (i, pair) in out[..n * 2].as_chunks_mut::<2>().0.iter_mut().enumerate() {
                for sample in pair {
                    *sample = (i32::from(*sample) * i as i32 / n as i32) as i16;
                }
            }
        }
        if count < wanted {
            let n = count.min(48);
            for (i, pair) in out[(count - n) * 2..count * 2]
                .as_chunks_mut::<2>()
                .0
                .iter_mut()
                .rev()
                .enumerate()
            {
                for sample in pair {
                    *sample = (i32::from(*sample) * i as i32 / n as i32) as i16;
                }
            }
        }
        // Recheck the silence/stop/flush fence before committing PCM or starvation counters so a
        // concurrent mute(), flush_silence(), or Device::clear() racing this callback emits silence
        // without recording a spurious underrun. Once this callback returns, only frames already
        // inside Core Audio's active hardware IO buffer can still play before AudioOutputUnitStop
        // returns.
        if self.stopping.load(Ordering::Acquire) || self.silenced.load(Ordering::Acquire) {
            out.fill(0);
            self.primed.store(false, Ordering::Relaxed);
            self.resume.store(true, Ordering::Relaxed);
            self.metrics.record_silenced_pull(now_us);
            return;
        }
        let recheck_seq = self.flush_seq.load(Ordering::Acquire);
        if recheck_seq != seq {
            let recheck_floor = self.floor.load(Ordering::Acquire);
            let recheck_head = self.head.load(Ordering::Acquire);
            let recheck_drop = recheck_floor.wrapping_sub(tail);
            if recheck_drop != 0 && recheck_drop <= recheck_head.wrapping_sub(tail) {
                self.tail.store(recheck_floor, Ordering::Release);
            }
            seq = recheck_seq;
            self.seen_flush_seq.store(seq, Ordering::Release);
            out.fill(0);
            self.primed.store(false, Ordering::Relaxed);
            self.resume.store(true, Ordering::Relaxed);
            self.metrics.record_silenced_pull(now_us);
            return;
        }
        if count < wanted {
            self.metrics.record_underrun(count, wanted - count, now_us);
        } else {
            self.metrics.record_consumed(count, now_us);
        }
        self.resume.store(count < wanted, Ordering::Relaxed);
        out[count * 2..].fill(0);
        self.primed.store(count == wanted, Ordering::Relaxed);
        self.tail.store(tail.wrapping_add(count), Ordering::Release);
    }
}

// Bluetooth A2DP can take >100 ms to fire its first HAL render callback after
// AudioOutputUnitStart. Allow a 400 ms startup grace, require 250 ms full
// before restarting, and allow up to 3 restarts in 10 seconds before failing.
const STARTUP_GRACE_US: u64 = 400_000;
const STALL_THRESHOLD_US: u64 = 250_000;
const RESTART_WINDOW_US: u64 = 10_000_000;
const MAX_RESTARTS_IN_WINDOW: usize = 3;

#[derive(Default)]
pub struct OutputProgress {
    started_at: Option<u64>,
    full_since: Option<u64>,
    restarts: [Option<u64>; MAX_RESTARTS_IN_WINDOW],
}

impl OutputProgress {
    pub fn mark_started(&mut self, now_us: u64) {
        self.started_at = Some(now_us);
        self.full_since = None;
    }

    pub fn restart(&mut self, accepted: bool, now_us: u64) -> Result<bool, String> {
        if accepted {
            self.full_since = None;
            return Ok(false);
        }
        if self
            .started_at
            .is_some_and(|t| now_us.saturating_sub(t) < STARTUP_GRACE_US)
        {
            self.full_since = None;
            return Ok(false);
        }
        if now_us.saturating_sub(*self.full_since.get_or_insert(now_us)) < STALL_THRESHOLD_US {
            return Ok(false);
        }
        let recent = self
            .restarts
            .iter()
            .filter(|slot| slot.is_some_and(|t| now_us.saturating_sub(t) < RESTART_WINDOW_US))
            .count();
        if recent >= MAX_RESTARTS_IN_WINDOW {
            return Err("AudioUnit repeatedly stopped consuming samples".into());
        }
        if let Some(slot) = self
            .restarts
            .iter_mut()
            .find(|slot| slot.is_none_or(|t| now_us.saturating_sub(t) >= RESTART_WINDOW_US))
        {
            *slot = Some(now_us);
        }
        self.started_at = None;
        self.full_since = None;
        Ok(true)
    }
}

/// Advance playout sequence state for `Output::play`. Sequence gaps reset
/// the Opus decoder state only, keeping `Reserve` protection and its adaptive
/// jitter floor intact through delivery stalls.
pub fn play_transition(
    reserve: &mut Reserve,
    previous: &mut Option<u64>,
    id: u64,
    has_data: bool,
    running_frames: Option<usize>,
) -> (bool, Option<usize>) {
    let reset_decoder = previous.is_some_and(|last| last.checked_add(1) != Some(id));
    *previous = Some(id);
    if !has_data && reserve.covered_gap() {
        return (reset_decoder, None);
    }
    let frames = if has_data {
        let ready = running_frames.unwrap_or(3 * FRAMES);
        reserve.packet(ready)
    } else {
        FRAMES
    };
    (reset_decoder, Some(frames))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_pulls_cross_packets_reprime_after_silence_and_preserve_stereo() {
        let ring = Ring::new();
        let a: [i16; SAMPLES] = std::array::from_fn(|i| if i % 2 == 0 { -300 } else { 200 });
        let mut out = [9; 256];
        assert!(ring.push(&a));
        ring.pull(&mut out);
        assert_eq!(out, [0; 256]);
        assert!(ring.push(&[7; SAMPLES]));
        assert!(ring.push(&[7; SAMPLES]));
        assert!(ring.push(&[7; SAMPLES]));
        ring.pull(&mut out);
        assert_eq!(out, a[..256]);
        ring.pull(&mut out);
        assert_eq!(out[..224], a[256..]);
        assert_eq!(out[224..], [7; 32]);
        let mut end = [9; 1472];
        ring.pull(&mut end);
        assert_eq!(end[..1312], [7; 1312]);
        assert!(end[1312..1408].windows(2).all(|s| s[0] >= s[1]));
        assert_eq!(end[1406..1408], [0; 2]);
        assert_eq!(end[1408..], [0; 64]);
        assert!(ring.push(&a));
        assert!(ring.push(&a));
        assert!(ring.push(&a));
        ring.pull(&mut out);
        assert_eq!(out, [0; 256]);
        assert!(ring.push(&a));
        ring.pull(&mut out);
        assert_eq!(out[..2], [0, 0]);
        assert_eq!(out[48..50], [-150, 100]);
        assert_eq!(out[96..], a[96..256]);
    }

    #[test]
    fn empty_callback_and_one_frame_tail_recover_without_a_click() {
        let ring = Ring::new();
        for _ in 0..4 {
            assert!(ring.push(&[900; SAMPLES]));
        }
        ring.pull(&mut [0; 1918]);
        let mut out = [3; 256];
        ring.pull(&mut out);
        assert_eq!(out, [0; 256]);
        for _ in 0..4 {
            assert!(ring.push(&[900; SAMPLES]));
        }
        ring.pull(&mut out);
        assert_eq!(out[..2], [0; 2]);
        assert_eq!(out[96..], [900; 160]);
        ring.pull(&mut out);
        assert_eq!(out, [900; 256]);
    }

    #[test]
    fn variable_blocks_wrap_without_tearing_stereo() {
        let ring = Ring::new();
        for _ in 0..10 {
            for _ in 0..2 {
                assert!(ring.push(&[1; SAMPLES - 2]));
                assert!(ring.push(&[2; SAMPLES + 2]));
            }
            for _ in 0..2 {
                let mut out = [0; SAMPLES * 2];
                ring.pull(&mut out);
                assert_eq!(out[..SAMPLES - 2], [1; SAMPLES - 2]);
                assert_eq!(out[SAMPLES - 2..], [2; SAMPLES + 2]);
            }
        }
    }

    #[test]
    fn full_ring_never_overwrites_or_replays_on_wrap() {
        let ring = Ring::new();
        for _ in 0..10 {
            for i in 0..CAPACITY / FRAMES {
                assert!(ring.push(&[i as i16; SAMPLES]));
            }
            assert!(!ring.push(&[-1; SAMPLES]));
            for i in 0..CAPACITY / FRAMES {
                let mut out = [0; SAMPLES];
                ring.pull(&mut out);
                assert_eq!(out, [i as i16; SAMPLES]);
            }
        }
    }

    #[test]
    fn short_full_queue_recovers_but_repeated_stalls_fail_closed() {
        let mut p = OutputProgress::default();
        // Startup grace suppresses stall detection for 400 ms after device start.
        p.mark_started(0);
        assert!(!p.restart(false, 100_000).unwrap());
        assert!(!p.restart(false, 399_999).unwrap());
        // After startup grace, a full queue shorter than 250 ms recovers.
        assert!(!p.restart(false, 400_000).unwrap());
        assert!(!p.restart(false, 649_999).unwrap());
        assert!(!p.restart(true, 650_000).unwrap());
        // Up to 3 restarts in 10 s are allowed; the 4th fails closed.
        assert!(!p.restart(false, 700_000).unwrap());
        assert!(p.restart(false, 950_000).unwrap());
        assert!(!p.restart(false, 1_000_000).unwrap());
        assert!(p.restart(false, 1_250_000).unwrap());
        assert!(!p.restart(false, 2_000_000).unwrap());
        assert!(p.restart(false, 2_250_000).unwrap());
        assert!(!p.restart(false, 3_000_000).unwrap());
        assert!(p.restart(false, 3_250_000).is_err());
        // Once the earliest restart falls outside the 10 s window, recovery works again.
        let mut p2 = OutputProgress::default();
        assert!(!p2.restart(false, 700_000).unwrap());
        assert!(p2.restart(false, 950_000).unwrap());
        assert!(!p2.restart(false, 1_000_000).unwrap());
        assert!(p2.restart(false, 1_250_000).unwrap());
        assert!(!p2.restart(false, 2_000_000).unwrap());
        assert!(p2.restart(false, 2_250_000).unwrap());
        assert!(!p2.restart(false, 11_000_000).unwrap());
        assert!(p2.restart(false, 11_250_000).unwrap());
    }

    #[test]
    fn flush_silence_drops_queued_frames_without_stopping_or_counting_underruns() {
        let silenced = Arc::new(AtomicBool::new(false));
        let metrics = Arc::new(DeviceClockMetrics::new());
        let ring = Ring::with_controls(silenced, Arc::clone(&metrics));
        let old_tone = [500i16; SAMPLES];
        let new_tone = [900i16; SAMPLES];
        let mut out = [7i16; 256];

        // Prime with 4 blocks (960 frames) and pull once.
        for _ in 0..4 {
            assert!(ring.push(&old_tone));
        }
        ring.pull_at(&mut out, 1_000);
        assert_eq!(out, [500; 256]);
        assert_eq!(ring.occupancy(), (960 - 128, 960 - 128));

        // Flush without setting stopping/silenced: logical occupancy drops to 0
        // while physical frames remain untouched until the consumer advances tail.
        ring.flush_silence();
        assert_eq!(ring.occupancy(), (960 - 128, 0));

        // Consumer advances tail to floor, emits silence, and re-primes without underrun.
        out.fill(99);
        ring.pull_at(&mut out, 6_000);
        assert_eq!(out, [0; 256]);
        assert_eq!(ring.occupancy(), (0, 0));
        assert_eq!(metrics.snapshot().underruns, 0);
        assert_eq!(metrics.snapshot().priming_pulls, 1);

        // Push fresh audio after flush and verify it plays cleanly (old frames gone).
        for _ in 0..4 {
            assert!(ring.push(&new_tone));
        }
        ring.pull_at(&mut out, 11_000);
        assert_eq!(out[..2], [0, 0]);
        assert_eq!(out[96..], [900; 160]);
        assert_eq!(metrics.snapshot().underruns, 0);
    }

    #[test]
    fn intentional_mute_and_shutdown_silence_ring_without_counting_underruns() {
        let silenced = Arc::new(AtomicBool::new(false));
        let metrics = Arc::new(DeviceClockMetrics::new());
        let ring = Ring::with_controls(Arc::clone(&silenced), Arc::clone(&metrics));
        let tone = [600i16; SAMPLES];
        let mut out = [9i16; 256];

        // Initial priming wait is not an underrun.
        assert!(ring.push(&tone));
        ring.pull_at(&mut out, 1_000);
        assert_eq!(out, [0; 256]);
        assert_eq!(metrics.snapshot().priming_pulls, 1);
        assert_eq!(metrics.snapshot().underruns, 0);

        // Prime to 20 ms (4 blocks = 960 frames) and pull cleanly.
        for _ in 0..3 {
            assert!(ring.push(&tone));
        }
        ring.pull_at(&mut out, 6_000);
        assert_eq!(out, [600; 256]);
        assert_eq!(metrics.snapshot().consumed_frames, 128);
        assert_eq!(metrics.snapshot().underruns, 0);

        // Intentional mute immediately zeroes output even with buffered frames
        // and never increments underruns.
        silenced.store(true, Ordering::Release);
        out.fill(77);
        ring.pull_at(&mut out, 11_000);
        assert_eq!(out, [0; 256]);
        ring.pull_at(&mut out, 16_000);
        assert_eq!(out, [0; 256]);
        let snap = metrics.snapshot();
        assert_eq!(snap.silenced_pulls, 2);
        assert_eq!(snap.underruns, 0);
        assert_eq!(snap.underrun_frames, 0);
        assert_eq!(snap.consumed_frames, 128);
        assert_eq!(snap.last_pull_us, 16_000);
        assert_eq!(snap.last_underrun_us, 0);

        // Shutdown (silence_for_stop) keeps emitting silence even if external mute
        // flag is false, and never counts as an underrun.
        silenced.store(false, Ordering::Release);
        ring.silence_for_stop();
        out.fill(88);
        ring.pull_at(&mut out, 21_000);
        assert_eq!(out, [0; 256]);
        let snap = metrics.snapshot();
        assert_eq!(snap.silenced_pulls, 3);
        assert_eq!(snap.underruns, 0);
        assert_eq!(snap.underrun_frames, 0);
    }

    #[test]
    fn device_starvation_counts_once_per_outage_and_separates_priming_and_overflow() {
        let silenced = Arc::new(AtomicBool::new(false));
        let metrics = Arc::new(DeviceClockMetrics::new());
        let ring = Ring::with_controls(silenced, Arc::clone(&metrics));
        let tone = [400i16; SAMPLES];

        // Fill ring completely and trigger one overflow write rejection.
        for _ in 0..CAPACITY / FRAMES {
            assert!(ring.push(&tone));
        }
        assert!(!ring.push(&tone));
        assert_eq!(metrics.snapshot().rejected_writes, 1);
        assert_eq!(metrics.snapshot().underruns, 0);

        // Consume all buffered frames cleanly, then hit one partial starvation pull.
        let mut full = [0i16; SAMPLES];
        for i in 0..CAPACITY / FRAMES {
            ring.pull_at(&mut full, 10_000 + i as u64 * 5_000);
        }
        assert_eq!(metrics.snapshot().underruns, 0);
        assert_eq!(
            metrics.snapshot().consumed_frames,
            ((CAPACITY / FRAMES) * FRAMES) as u64
        );

        // Next pull while primed and empty is a real device starvation.
        let mut out = [5i16; 256];
        ring.pull_at(&mut out, 60_000);
        assert_eq!(out, [0; 256]);
        let snap = metrics.snapshot();
        assert_eq!(snap.underruns, 1);
        assert_eq!(snap.underrun_frames, 128);
        assert_eq!(snap.last_underrun_us, 60_000);

        // Subsequent empty callbacks while repriming count as priming_pulls,
        // not repeated underruns for the same outage.
        ring.pull_at(&mut out, 65_000);
        ring.pull_at(&mut out, 70_000);
        let snap = metrics.snapshot();
        assert_eq!(snap.underruns, 1);
        assert_eq!(snap.priming_pulls, 2);
        assert_eq!(snap.last_pull_us, 70_000);
    }

    #[test]
    fn flush_silence_does_not_alias_valid_frames_across_usize_wrap() {
        let ring = Ring::new();
        let start = usize::MAX - (FRAMES / 2);
        ring.head.store(start, Ordering::Release);
        ring.tail.store(start, Ordering::Release);
        ring.floor.store(start, Ordering::Release);

        // Push 1 block (wrapping head past usize::MAX -> 0), flush it, and consume the flush.
        let stale = [111i16; SAMPLES];
        assert!(ring.push(&stale));
        ring.flush_silence();
        let stale_floor = ring.floor.load(Ordering::Acquire);
        let mut out = [9i16; SAMPLES];
        ring.pull_at(&mut out, 1_000);
        assert_eq!(out, [0; SAMPLES]);
        assert_eq!(ring.occupancy(), (0, 0));

        // Simulate the ring advancing all the way around so tail..head brackets `stale_floor`
        // again while no new flush is pending: `flush_seq == seen_flush_seq`, so the old
        // `floor` value must NOT drop valid frames or skew occupancy().
        let bracket_tail = stale_floor.wrapping_sub(FRAMES);
        ring.tail.store(bracket_tail, Ordering::Release);
        ring.head.store(bracket_tail, Ordering::Release);
        let live = [777i16; SAMPLES];
        for _ in 0..4 {
            assert!(ring.push(&live));
        }
        assert_eq!(ring.occupancy(), (4 * FRAMES, 4 * FRAMES));
        ring.pull_at(&mut out, 6_000);
        // First 48 stereo frames (96 samples) ramp in via the 1 ms anti-click resume taper;
        // the remainder plays the uncorrupted live signal at full amplitude.
        assert!(out[96..].iter().all(|&v| v == 777));
        assert_eq!(ring.occupancy(), (3 * FRAMES, 3 * FRAMES));
    }
}

#[cfg(test)]
mod ring_alignment_tests {
    use super::*;

    #[test]
    fn ring_supports_4096_frames_and_1024_frame_bluetooth_callbacks() {
        assert_eq!(CAPACITY, 4096);
        let silenced = Arc::new(AtomicBool::new(false));
        let metrics = Arc::new(DeviceClockMetrics::new());
        let ring = Ring::with_controls(silenced, Arc::clone(&metrics));

        // 1024-frame callback waits while fewer than 1024 frames are buffered.
        for _ in 0..4 {
            assert!(ring.push(&[321; SAMPLES]));
        }
        let mut out = [9i16; 1024 * 2];
        ring.pull_at(&mut out, 1_000);
        assert_eq!(out, [0; 1024 * 2]);
        assert_eq!(metrics.snapshot().priming_pulls, 1);
        assert_eq!(metrics.snapshot().underruns, 0);

        // With 6 blocks (1440 frames = 30 ms protected reserve), one 1024-frame
        // callback pulls cleanly and leaves 416 frames (8.67 ms) buffered.
        for _ in 0..2 {
            assert!(ring.push(&[321; SAMPLES]));
        }
        ring.pull_at(&mut out, 6_000);
        assert_eq!(out, [321; 1024 * 2]);
        assert_eq!(ring.occupancy(), (1440 - 1024, 1440 - 1024));
        assert_eq!(metrics.snapshot().underruns, 0);

        // Sustain 1024-frame pulls across multiple 4096-frame wraparounds
        // without underflowing (5 blocks = 1200 frames > 1024 per pull,
        // or 4 blocks when headroom allows).
        for round in 0..8i16 {
            let sample = round + 10;
            let blocks = if ring.occupancy().1 + 4 * FRAMES >= 1024 {
                4
            } else {
                5
            };
            for _ in 0..blocks {
                assert!(ring.push(&[sample; SAMPLES]));
            }
            ring.pull_at(&mut out, 10_000 + round as u64 * 20_000);
            if round == 0 {
                assert_eq!(out[..416 * 2], [321; 416 * 2]);
            }
        }
        assert_eq!(metrics.snapshot().underruns, 0);
    }

    #[test]
    fn running_frames_reports_logical_frames_after_flush_silence() {
        let ring = Ring::new();
        for _ in 0..4 {
            assert!(ring.push(&[444; SAMPLES]));
        }
        let mut out = [0i16; 256];
        ring.pull_at(&mut out, 1_000);
        assert_eq!(ring.running_frames(), Some(4 * FRAMES - 128));

        // After flush_silence completes, running_frames reports None.
        ring.flush_silence();
        assert_eq!(ring.running_frames(), None);

        // Even if a concurrent reader observes primed == true while flush_seq
        // is pending, running_frames returns logical frames (excluding stale PCM).
        ring.primed.store(true, Ordering::Release);
        assert_eq!(ring.running_frames(), Some(0));
        assert!(ring.push(&[555; SAMPLES]));
        assert_eq!(ring.running_frames(), Some(FRAMES));
    }

    #[test]
    fn reserve_target_frames_matches_steady_state_and_protected_blocks() {
        let mut r = Reserve::default();
        assert_eq!(r.target_frames(), 3 * FRAMES);
        assert_eq!(r.target_blocks(), 3);
        r.observe_arrival_gap_us(15_000);
        assert_eq!(r.target_frames(), 4 * FRAMES);
        assert_eq!(r.target_blocks(), 4);
        r.observe_arrival_gap_us(25_000);
        assert_eq!(r.target_frames(), 5 * FRAMES);
        assert_eq!(r.target_blocks(), 5);
        assert!(r.bridge(FRAMES));
        assert_eq!(r.target_frames(), 6 * FRAMES);
        assert_eq!(r.target_blocks(), 6);
    }

    #[test]
    fn sequence_gap_in_output_play_preserves_reserve_protection_and_floor() {
        let mut r = Reserve::default();
        r.observe_arrival_gap_us(25_000);
        assert!(r.bridge(FRAMES));
        assert_eq!(r.target_frames(), 6 * FRAMES);
        let mut previous = Some(10);

        // Sequence jump (10 -> 15) resets Opus decoder state but must NOT wipe
        // Reserve's protection or adaptive jitter floor back to 15 ms.
        let (reset_decoder, frames) =
            play_transition(&mut r, &mut previous, 15, true, Some(2 * FRAMES));
        assert!(reset_decoder);
        assert!(frames.is_some());
        assert_eq!(previous, Some(15));
        assert_eq!(r.target_frames(), 6 * FRAMES);
        assert!(r.target_blocks() >= 5);
    }
}
