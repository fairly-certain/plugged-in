//! Lock-free single-producer / single-consumer mono PCM ring buffer for real-time
//! viewer microphone capture callbacks (Apple `VoiceProcessingIO` and Android `AAudio`).
//!
//! Design invariants:
//! - The real-time audio producer (`push`) performs zero allocations, zero blocking
//!   locks, and zero CAS loops. It publishes via two-phase `write_start` / `write_end`
//!   so a concurrent consumer detects any overlap with the read region before returning.
//! - The consumer worker (`pop`) is the sole writer of `read_idx` and drops the
//!   oldest samples on overflow so latency stays bounded at [`MIC_CAPTURE_RING_CAPACITY`].
//! - Backing storage is double the logical capacity so a concurrent consumer read
//!   can detect wraparound tears via a post-read `write_start` check and retry safely.
//! - `clear()` advances a monotonic `clear_floor` anchored at `write_start` so any
//!   in-flight or pre-clear sample is discarded across threads without blocking RT push.

use std::sync::atomic::{AtomicI16, AtomicU64, Ordering, fence};
use std::time::{Duration, Instant};

/// Backing power-of-two ring capacity in mono 48 kHz samples (~341.3 ms).
const RING_SLOTS: usize = 16_384;
const RING_MASK: usize = RING_SLOTS - 1;

/// Logical maximum queued depth in mono 48 kHz samples (~170.7 ms).
/// Kept at half of `RING_SLOTS` so concurrent reads have a full 170 ms wraparound
/// safety margin against producer overwrites.
pub const MIC_CAPTURE_RING_CAPACITY: usize = RING_SLOTS / 2;

/// Maximum retry iterations when producer wraparound or concurrent `clear()` races `pop()`.
const POP_MAX_RETRIES: usize = 8;

/// Bounded mono 48 kHz `i16` ring buffer with wait-free RT producer, two-phase
/// tear-free publication, monotonic cross-thread `clear()`, and drop-oldest overflow.
pub struct MicCaptureRing {
    slots: Box<[AtomicI16]>,
    slot_ts: Box<[AtomicU64]>,
    read_idx: AtomicU64,
    write_start: AtomicU64,
    write_end: AtomicU64,
    overruns: AtomicU64,
    clear_floor: AtomicU64,
}

impl Default for MicCaptureRing {
    fn default() -> Self {
        Self::new()
    }
}

impl MicCaptureRing {
    /// Allocate a zero-initialised capture ring on the heap.
    #[must_use]
    pub fn new() -> Self {
        let mut slots = Vec::with_capacity(RING_SLOTS);
        slots.resize_with(RING_SLOTS, || AtomicI16::new(0));
        let mut slot_ts = Vec::with_capacity(RING_SLOTS);
        slot_ts.resize_with(RING_SLOTS, || AtomicU64::new(0));
        Self {
            slots: slots.into_boxed_slice(),
            slot_ts: slot_ts.into_boxed_slice(),
            read_idx: AtomicU64::new(0),
            write_start: AtomicU64::new(0),
            write_end: AtomicU64::new(0),
            overruns: AtomicU64::new(0),
            clear_floor: AtomicU64::new(0),
        }
    }

    /// Logical capacity in mono samples before oldest samples are dropped.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        MIC_CAPTURE_RING_CAPACITY
    }

    /// Wait-free RT-safe push of mono `i16` PCM stamped with monotonic microseconds.
    ///
    /// Zero heap allocations, zero locks, zero CAS loops. Uses two-phase publication
    /// (`write_start` before slot writes, `write_end` after) so concurrent consumers
    /// never return torn slices during wraparound. If `pcm.len()` exceeds
    /// [`MIC_CAPTURE_RING_CAPACITY`], only the newest tail is written and the skipped
    /// prefix is counted in [`Self::overruns`].
    pub fn push(&self, pcm: &[i16], now_us: u64) {
        if pcm.is_empty() {
            return;
        }
        let (src, dropped_prefix) = if pcm.len() > MIC_CAPTURE_RING_CAPACITY {
            let skip = pcm.len() - MIC_CAPTURE_RING_CAPACITY;
            (&pcm[skip..], skip as u64)
        } else {
            (pcm, 0)
        };

        let start = self.write_start.load(Ordering::Relaxed);
        let r = self.read_idx.load(Ordering::Acquire);
        let n = src.len() as u64;
        let next = start.wrapping_add(n);
        let avail_after = start.saturating_sub(r).saturating_add(n);
        let overflow = dropped_prefix
            .saturating_add(avail_after.saturating_sub(MIC_CAPTURE_RING_CAPACITY as u64));
        if overflow > 0 {
            self.overruns.fetch_add(overflow, Ordering::Relaxed);
        }

        // Phase 1: announce `[start, next)` before mutating any backing slot.
        self.write_start.store(next, Ordering::Release);
        // Order `write_start` strictly before subsequent relaxed slot stores on weak ISAs (ARM64).
        fence(Ordering::Release);
        let len = src.len();
        for (i, &sample) in src.iter().enumerate() {
            let slot = (start.wrapping_add(i as u64) as usize) & RING_MASK;
            let rem = (len - 1 - i) as u128;
            let lag_us = (rem * 1_000_000u128) / 48_000u128;
            let sample_ts = now_us.saturating_sub(lag_us.min(u128::from(u64::MAX)) as u64);
            self.slots[slot].store(sample, Ordering::Relaxed);
            self.slot_ts[slot].store(sample_ts, Ordering::Relaxed);
        }
        // Phase 2: publish `[start, next)` as complete and readable.
        self.write_end.store(next, Ordering::Release);
    }

    /// Pop up to `out.len()` mono samples from the consumer thread.
    ///
    /// Returns `(count, chunk_end_us)` where `count` is the number of samples written
    /// to `out[..count]` and `chunk_end_us` is the estimated monotonic microsecond
    /// timestamp of the last sample returned (or `(0, 0)` when empty).
    ///
    /// On overflow (`avail > MIC_CAPTURE_RING_CAPACITY`), the oldest samples are
    /// dropped before copying. If the producer enters the read region or `clear()`
    /// advances `clear_floor` during the copy, the read is discarded and retried.
    pub fn pop(&self, out: &mut [i16]) -> (usize, u64) {
        if out.is_empty() {
            return (0, 0);
        }
        for _ in 0..POP_MAX_RETRIES {
            let w_end = self.write_end.load(Ordering::Acquire);
            let floor_before = self.clear_floor.load(Ordering::Acquire);
            let old_r = self.read_idx.load(Ordering::Relaxed);
            let mut r = old_r.max(floor_before);
            if r >= w_end {
                if r > old_r {
                    self.read_idx.store(r, Ordering::Release);
                }
                return (0, 0);
            }
            let mut avail = w_end - r;
            if avail > MIC_CAPTURE_RING_CAPACITY as u64 {
                let drop_count = avail - MIC_CAPTURE_RING_CAPACITY as u64;
                r = r.wrapping_add(drop_count);
                avail = MIC_CAPTURE_RING_CAPACITY as u64;
            }
            /// Maximum per-sample timestamp step considered part of one continuous callback (`1 ms`,
            /// compared to `20.83 us` normal spacing at 48 kHz). Any larger jump or backwards step
            /// splits `pop()` at the discontinuity boundary so stale blocks never inherit a newer chunk's
            /// timestamp.
            const MAX_CONTINUOUS_SAMPLE_STEP_US: u64 = 1_000;

            let max_take = (avail as usize).min(out.len());
            let mut take = 0usize;
            let mut prev_ts = 0u64;
            while take < max_take {
                let slot = (r.wrapping_add(take as u64) as usize) & RING_MASK;
                let cur_ts = self.slot_ts[slot].load(Ordering::Relaxed);
                if take > 0
                    && (cur_ts < prev_ts
                        || cur_ts.saturating_sub(prev_ts) > MAX_CONTINUOUS_SAMPLE_STEP_US)
                {
                    break;
                }
                out[take] = self.slots[slot].load(Ordering::Relaxed);
                prev_ts = cur_ts;
                take += 1;
            }
            let ts_us = prev_ts;
            fence(Ordering::Acquire);
            let w_start = self.write_start.load(Ordering::Acquire);
            if w_start.saturating_sub(r) > RING_SLOTS as u64 {
                // Producer entered the read region while copying; advance to latest coherent tail.
                let next_r = self
                    .write_end
                    .load(Ordering::Acquire)
                    .saturating_sub(MIC_CAPTURE_RING_CAPACITY as u64)
                    .max(self.clear_floor.load(Ordering::Acquire))
                    .max(r);
                self.read_idx.store(next_r, Ordering::Release);
                continue;
            }
            let floor_after = self.clear_floor.load(Ordering::Acquire);
            if floor_after > r {
                // `clear()` raced with this copy; discard and retry from the new floor.
                self.read_idx.store(floor_after.max(r), Ordering::Release);
                continue;
            }
            self.read_idx
                .store(r.wrapping_add(take as u64), Ordering::Release);
            return (take, ts_us);
        }
        (0, 0)
    }

    /// Discard all samples pushed or in-flight up to the moment `clear` runs without
    /// blocking the real-time producer thread.
    pub fn clear(&self) {
        let target = self.write_start.load(Ordering::Acquire);
        self.clear_floor.fetch_max(target, Ordering::AcqRel);
    }

    /// Approximate number of currently buffered samples.
    #[must_use]
    pub fn len(&self) -> usize {
        let r = self.read_idx.load(Ordering::Acquire);
        let floor = self.clear_floor.load(Ordering::Acquire);
        let w = self.write_end.load(Ordering::Acquire);
        let effective_r = r.max(floor);
        w.saturating_sub(effective_r)
            .min(MIC_CAPTURE_RING_CAPACITY as u64) as usize
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Total samples dropped due to producer overflow.
    #[must_use]
    pub fn overruns(&self) -> u64 {
        self.overruns.load(Ordering::Relaxed)
    }
}

/// Convert a monotonic microsecond timestamp (from [`crate::now_monotonic_us`]) into an
/// [`Instant`] clamped so it never precedes `origin_instant` or exceeds `now`.
#[must_use]
pub fn monotonic_us_to_instant(
    ts_us: u64,
    origin_us: u64,
    origin_instant: Instant,
    now: Instant,
) -> Instant {
    if ts_us == 0 {
        return now;
    }
    let delta = Duration::from_micros(ts_us.saturating_sub(origin_us));
    origin_instant
        .checked_add(delta)
        .map_or(now, |t| t.min(now))
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::thread;

    #[test]
    fn pop_timestamp_matches_exact_popped_chunk_despite_newer_concurrent_push() {
        let ring = MicCaptureRing::new();
        let chunk_a = [11i16; 240];
        let chunk_b = [22i16; 240];
        ring.push(&chunk_a, 10_000);
        ring.push(&chunk_b, 50_000);

        let mut out = [0i16; 240];
        let (n1, ts1) = ring.pop(&mut out);
        assert_eq!(n1, 240);
        assert_eq!(ts1, 10_000);
        assert!(out.iter().all(|&s| s == 11));

        let (n2, ts2) = ring.pop(&mut out);
        assert_eq!(n2, 240);
        assert_eq!(ts2, 50_000);
        assert!(out.iter().all(|&s| s == 22));
        assert!(ring.is_empty());
    }

    #[test]
    fn push_pop_preserves_order_and_timestamp() {
        let ring = MicCaptureRing::new();
        assert!(ring.is_empty());
        assert_eq!(ring.pop(&mut [0i16; 16]), (0, 0));

        let samples: Vec<i16> = (0..240).map(|i| i as i16 - 120).collect();
        ring.push(&samples, 10_000);
        assert_eq!(ring.len(), 240);
        assert_eq!(ring.overruns(), 0);

        let mut out = [0i16; 120];
        let (n1, ts1) = ring.pop(&mut out);
        assert_eq!(n1, 120);
        assert_eq!(&out[..], &samples[..120]);
        // 120 samples remaining at 48 kHz = 2500 us before 10_000 us.
        assert_eq!(ts1, 7_500);

        let (n2, ts2) = ring.pop(&mut out);
        assert_eq!(n2, 120);
        assert_eq!(&out[..], &samples[120..]);
        assert_eq!(ts2, 10_000);
        assert!(ring.is_empty());
    }

    #[test]
    fn overflow_drops_oldest_and_counts_overruns() {
        let ring = MicCaptureRing::new();
        let first_len = MIC_CAPTURE_RING_CAPACITY - 100;
        let first: Vec<i16> = vec![1; first_len];
        ring.push(&first, 200_000);

        // Pushing 300 contiguous samples (+6_250 us at 48 kHz) overflows by 200.
        let second: Vec<i16> = (1..=300).map(|i| i as i16 + 1000).collect();
        ring.push(&second, 206_250);
        assert_eq!(ring.len(), MIC_CAPTURE_RING_CAPACITY);
        assert_eq!(ring.overruns(), 200);

        let mut out = vec![0i16; MIC_CAPTURE_RING_CAPACITY];
        let (n, ts) = ring.pop(&mut out);
        assert_eq!(n, MIC_CAPTURE_RING_CAPACITY);
        assert_eq!(ts, 206_250);
        // Oldest 200 samples of `first` were dropped; remaining tail of `first` is `first_len - 200`.
        let kept_first = first_len - 200;
        assert!(out[..kept_first].iter().all(|&s| s == 1));
        assert_eq!(&out[kept_first..n], &second[..]);

        // Single push larger than capacity keeps only newest tail.
        let huge: Vec<i16> = (0..(MIC_CAPTURE_RING_CAPACITY + 50))
            .map(|i| (i % 10_000) as i16)
            .collect();
        ring.push(&huge, 500_000);
        assert_eq!(ring.overruns(), 250);
        let (n2, _) = ring.pop(&mut out);
        assert_eq!(n2, MIC_CAPTURE_RING_CAPACITY);
        assert_eq!(&out[..n2], &huge[50..]);
    }

    #[test]
    fn clear_discards_pre_clear_samples_and_keeps_post_clear_samples() {
        let ring = MicCaptureRing::new();
        ring.push(&[111i16; 240], 1_000);
        ring.clear();
        assert!(ring.is_empty());

        ring.push(&[222i16; 120], 2_000);
        let mut out = [0i16; 240];
        let (n, ts) = ring.pop(&mut out);
        assert_eq!(n, 120);
        assert_eq!(ts, 2_000);
        assert!(out[..n].iter().all(|&s| s == 222));
        assert!(ring.is_empty());

        // Clear on empty-after-pop drains nothing and stays empty.
        ring.push(&[333i16; 60], 3_000);
        ring.clear();
        assert_eq!(ring.pop(&mut out), (0, 0));
    }

    #[test]
    fn concurrent_producer_consumer_transfers_monotonic_samples() {
        let ring = Arc::new(MicCaptureRing::new());
        let prod_ring = Arc::clone(&ring);
        let total_samples: usize = 200_000;

        let producer = thread::spawn(move || {
            let mut next = 0usize;
            let mut chunk = [0i16; 240];
            while next < total_samples {
                let n = chunk.len().min(total_samples - next);
                for (i, slot) in chunk[..n].iter_mut().enumerate() {
                    *slot = ((next + i) & 0x7fff) as i16;
                }
                // Pace gently when consumer falls behind so this checks zero-corruption SPSC.
                while prod_ring.len() > MIC_CAPTURE_RING_CAPACITY / 2 {
                    thread::yield_now();
                }
                prod_ring.push(&chunk[..n], (next as u64) + 1);
                next += n;
            }
        });

        let mut received = 0usize;
        let mut out = [0i16; 192];
        while received < total_samples {
            let (n, _ts) = ring.pop(&mut out);
            if n == 0 {
                thread::yield_now();
                continue;
            }
            for &s in &out[..n] {
                assert_eq!(s, (received & 0x7fff) as i16);
                received += 1;
            }
        }
        producer.join().unwrap();
        assert_eq!(ring.overruns(), 0);
        assert!(ring.is_empty());
    }

    #[test]
    fn monotonic_us_to_instant_clamps_bounds() {
        let origin = Instant::now();
        let now = origin + Duration::from_millis(20);
        assert_eq!(monotonic_us_to_instant(0, 100, origin, now), now);
        assert_eq!(
            monotonic_us_to_instant(105_000, 100_000, origin, now),
            origin + Duration::from_millis(5)
        );
        // Never returns a future Instant beyond `now`.
        assert_eq!(monotonic_us_to_instant(150_000, 100_000, origin, now), now);
    }

    #[test]
    fn concurrent_overwrite_stress_has_no_torn_reads() {
        let ring = Arc::new(MicCaptureRing::new());
        let done = Arc::new(AtomicBool::new(false));
        let prod_ring = Arc::clone(&ring);
        let prod_done = Arc::clone(&done);

        // Unpaced producer wraps the backing ring many times while writing strictly
        // sequential values mod 0x8000 in non-power-of-two chunks.
        let producer = thread::spawn(move || {
            let mut next = 0u64;
            let mut chunk = [0i16; 257];
            for step in 0..8_000u64 {
                for slot in &mut chunk {
                    *slot = (next & 0x7fff) as i16;
                    next = next.wrapping_add(1);
                }
                prod_ring.push(&chunk, step + 1);
            }
            prod_done.store(true, Ordering::Release);
        });

        let mut out = [0i16; 513];
        let mut total_checked = 0usize;
        while !done.load(Ordering::Acquire) || !ring.is_empty() {
            let (n, _ts) = ring.pop(&mut out);
            if n == 0 {
                thread::yield_now();
                continue;
            }
            for pair in out[..n].windows(2) {
                let expected = ((pair[0] as i32 + 1) & 0x7fff) as i16;
                assert_eq!(
                    pair[1], expected,
                    "torn read detected after {total_checked} samples: {:?} -> {:?}",
                    pair[0], pair[1]
                );
            }
            total_checked += n;
        }
        producer.join().unwrap();
        assert!(total_checked > 0);
    }

    #[test]
    fn concurrent_clear_never_returns_pre_clear_samples() {
        use std::sync::atomic::AtomicUsize;

        for round in 0..200u64 {
            let ring = Arc::new(MicCaptureRing::new());
            let phase = Arc::new(AtomicUsize::new(0)); // 0 = pre-clear, 1 = post-clear, 2 = stop
            let clear_done = Arc::new(AtomicBool::new(false));
            let violations = Arc::new(AtomicUsize::new(0));

            let p_ring = Arc::clone(&ring);
            let p_phase = Arc::clone(&phase);
            let producer = thread::spawn(move || {
                let pre = [-1111i16; 240];
                let post = [2222i16; 240];
                let mut ts = round * 1000 + 1;
                loop {
                    match p_phase.load(Ordering::Acquire) {
                        0 => p_ring.push(&pre, ts),
                        1 => {
                            p_ring.push(&post, ts);
                            break;
                        }
                        _ => break,
                    }
                    ts += 1;
                }
                for _ in 0..8 {
                    p_ring.push(&post, ts);
                    ts += 1;
                }
            });

            let c_ring = Arc::clone(&ring);
            let c_phase = Arc::clone(&phase);
            let c_clear = Arc::clone(&clear_done);
            let c_viol = Arc::clone(&violations);
            let consumer = thread::spawn(move || {
                let mut out = [0i16; 256];
                while c_phase.load(Ordering::Acquire) != 2 || !c_ring.is_empty() {
                    let cleared = c_clear.load(Ordering::Acquire);
                    let (n, _ts) = c_ring.pop(&mut out);
                    if n == 0 {
                        if c_phase.load(Ordering::Acquire) == 2 {
                            break;
                        }
                        thread::yield_now();
                        continue;
                    }
                    if cleared && out[..n].contains(&-1111) {
                        c_viol.fetch_add(1, Ordering::AcqRel);
                    }
                }
            });

            // Let pre-clear pushes and pops race, then transition to post-clear and clear().
            thread::yield_now();
            phase.store(1, Ordering::Release);
            producer.join().unwrap();
            ring.clear();
            clear_done.store(true, Ordering::Release);

            // Push fresh post-clear samples after clear() completes.
            ring.push(&[3333i16; 120], round * 1000 + 999);
            phase.store(2, Ordering::Release);
            consumer.join().unwrap();
            assert_eq!(
                violations.load(Ordering::Acquire),
                0,
                "pre-clear sentinel leaked after clear() on round {round}"
            );
        }
    }

    #[test]
    fn pop_splits_at_timestamp_discontinuity_preserving_each_chunks_true_end_ts() {
        let ring = MicCaptureRing::new();
        // Push two 240-sample (5 ms) chunks separated by a 35 ms gap (ending at 10 ms and 50 ms).
        ring.push(&[100i16; 240], 10_000);
        ring.push(&[200i16; 240], 50_000);

        let mut out = [0i16; 1024];
        let (n1, ts1) = ring.pop(&mut out);
        assert_eq!(n1, 240);
        assert_eq!(ts1, 10_000);
        assert!(out[..n1].iter().all(|&s| s == 100));

        let (n2, ts2) = ring.pop(&mut out);
        assert_eq!(n2, 240);
        assert_eq!(ts2, 50_000);
        assert!(out[..n2].iter().all(|&s| s == 200));

        assert_eq!(ring.pop(&mut out), (0, 0));
    }
}
