//! Bounded lock-free mono `i16` ring buffer with a hard `40 ms` silence deadman.
//!
//! Shared across Linux (`pw-loopback` + `libpulse.so.0`) and macOS
//! (`PluggedInAudio.driver` CoreAudio HAL virtual microphone).
//!
//! Invariants:
//! - The real-time audio consumer (`pull_at`) is 100% lock-free and wait-free:
//!   it only reads atomics and never acquires a mutex.
//! - Producers (`push_at` / `push_at_if_gen`) and `clear()`/`revoke()` serialise
//!   via `producer_lock` so a stalled producer can never publish pre-clear PCM
//!   after an even->odd->even epoch transition.
//! - `NO_TIMESTAMP = u64::MAX` is reserved exclusively as the empty/cleared sentinel.
//! - If no fresh packet arrives within `40 ms` (`now_us - last_push_us >= 40_000`),
//!   every pull outputs pure zeros (`0i16`) and drains stale audio so it can never replay.

use crate::audio::MIC_SAMPLES;
use std::sync::atomic::{AtomicBool, AtomicI16, AtomicU64, Ordering, fence};
use std::sync::{Mutex, PoisonError};

/// Hard privacy deadman: if no fresh packet arrives within 40 ms (8 blocks of 5 ms),
/// output pure zeros and discard stale buffered samples.
pub const VIRTUAL_MIC_DEADMAN_US: u64 = 40_000;
/// Backing power-of-two ring capacity in mono samples (~170.7 ms at 48 kHz).
/// Kept at more than 2x [`VIRTUAL_MIC_RING_CAPACITY`] so concurrent RT reads
/// have a full wraparound safety margin against producer overwrites.
const RING_SLOTS: usize = 8192;
const RING_MASK: usize = RING_SLOTS - 1;
/// Logical max queued depth in mono samples (16 * 5 ms = 80 ms).
pub const VIRTUAL_MIC_RING_CAPACITY: usize = 16 * MIC_SAMPLES;

/// Sentinel indicating no PCM packet has ever been pushed or the ring was cleared/revoked.
const NO_TIMESTAMP: u64 = u64::MAX;

/// Bounded mono `i16` ring buffer with a hard `40 ms` silence deadman.
///
/// The real-time audio consumer (`pull_at`) is 100% lock-free and wait-free:
/// it only reads atomics and never acquires a mutex. Producers (`push_at`) use
/// two-phase `write_start` / `write_end` publication and serialise with
/// `clear()`/`revoke()` via `producer_lock` so a stalled producer can never
/// publish pre-clear PCM after an even->odd->even epoch transition and concurrent
/// overflow never yields torn samples.
pub struct VirtualMicRing {
    slots: Box<[AtomicI16]>,
    slot_ts_us: Box<[AtomicU64]>,
    read_idx: AtomicU64,
    write_start: AtomicU64,
    write_end: AtomicU64,
    last_push_us: AtomicU64,
    epoch: AtomicU64,
    clear_gen: AtomicU64,
    revoked: AtomicBool,
    producer_lock: Mutex<()>,
}

impl Default for VirtualMicRing {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtualMicRing {
    #[must_use]
    pub fn new() -> Self {
        let mut v = Vec::with_capacity(RING_SLOTS);
        v.resize_with(RING_SLOTS, || AtomicI16::new(0));
        let mut ts = Vec::with_capacity(RING_SLOTS);
        ts.resize_with(RING_SLOTS, || AtomicU64::new(NO_TIMESTAMP));
        Self {
            slots: v.into_boxed_slice(),
            slot_ts_us: ts.into_boxed_slice(),
            read_idx: AtomicU64::new(0),
            write_start: AtomicU64::new(0),
            write_end: AtomicU64::new(0),
            last_push_us: AtomicU64::new(NO_TIMESTAMP),
            epoch: AtomicU64::new(0),
            clear_gen: AtomicU64::new(0),
            revoked: AtomicBool::new(false),
            producer_lock: Mutex::new(()),
        }
    }

    /// Monotonic generation incremented atomically whenever `clear()` or `revoke()` runs.
    #[must_use]
    pub fn clear_gen(&self) -> u64 {
        self.clear_gen.load(Ordering::Acquire)
    }

    /// Push fresh mono PCM stamped with monotonic microseconds `now_us`.
    /// On overflow, drops the oldest samples so latency stays bounded at
    /// [`VIRTUAL_MIC_RING_CAPACITY`]. If existing buffered samples have already
    /// reached or passed the `40 ms` deadman, they are discarded before appending.
    /// Returns `false` if revoked or empty.
    pub fn push_at(&self, pcm: &[i16], now_us: u64) -> bool {
        self.push_at_inner(pcm, now_us, now_us, None)
    }

    /// Push mono PCM preserving its packet arrival timestamp `origin_ts_us` evaluated at `now_us`.
    /// Rejects already-expired packets (`now_us - origin_ts_us >= 40 ms`) and stamps each
    /// written sample slot with `origin_ts_us` so total ingress-to-pull age never exceeds 40 ms.
    pub fn push_at_with_origin(&self, pcm: &[i16], origin_ts_us: u64, now_us: u64) -> bool {
        self.push_at_inner(pcm, origin_ts_us, now_us, None)
    }

    /// Push fresh mono PCM stamped with monotonic microseconds `now_us` only if
    /// [`Self::clear_gen`] still equals `expected_gen` and the ring is not revoked.
    /// Returns `false` without writing any samples if `clear()` or `revoke()` ran.
    pub fn push_at_if_gen(&self, pcm: &[i16], now_us: u64, expected_gen: u64) -> bool {
        self.push_at_inner(pcm, now_us, now_us, Some(expected_gen))
    }

    /// Push mono PCM preserving packet arrival timestamp `origin_ts_us` evaluated at `now_us`,
    /// only if [`Self::clear_gen`] still equals `expected_gen` and the ring is not revoked.
    pub fn push_at_with_origin_if_gen(
        &self,
        pcm: &[i16],
        origin_ts_us: u64,
        now_us: u64,
        expected_gen: u64,
    ) -> bool {
        self.push_at_inner(pcm, origin_ts_us, now_us, Some(expected_gen))
    }

    /// Push fresh mono PCM stamped with [`crate::now_monotonic_us`] only if
    /// [`Self::clear_gen`] still equals `expected_gen` and the ring is not revoked.
    pub fn push_if_gen(&self, pcm: &[i16], expected_gen: u64) -> bool {
        self.push_at_if_gen(pcm, crate::now_monotonic_us(), expected_gen)
    }

    /// Push mono PCM preserving packet arrival timestamp `origin_ts_us` evaluated against
    /// [`crate::now_monotonic_us`], only if [`Self::clear_gen`] still equals `expected_gen`
    /// and the ring is not revoked.
    pub fn push_with_origin_if_gen(
        &self,
        pcm: &[i16],
        origin_ts_us: u64,
        expected_gen: u64,
    ) -> bool {
        self.push_at_with_origin_if_gen(pcm, origin_ts_us, crate::now_monotonic_us(), expected_gen)
    }

    fn push_at_inner(
        &self,
        pcm: &[i16],
        origin_ts_us: u64,
        now_us: u64,
        expected_gen: Option<u64>,
    ) -> bool {
        if pcm.is_empty() || self.revoked.load(Ordering::Acquire) || origin_ts_us == NO_TIMESTAMP {
            return false;
        }
        // Clamp future timestamps to `now_us` so callers can never stretch the 40 ms deadman.
        let stamp_us = origin_ts_us.min(now_us).min(NO_TIMESTAMP - 1);
        if now_us.saturating_sub(stamp_us) >= VIRTUAL_MIC_DEADMAN_US {
            return false;
        }
        if let Some(expected) = expected_gen
            && self.clear_gen.load(Ordering::Acquire) != expected
        {
            return false;
        }
        // Serialise with clear()/revoke() so no producer can stall across an
        // epoch bump and publish pre-clear PCM under a new even epoch.
        let _guard = self
            .producer_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self.revoked.load(Ordering::Acquire) {
            return false;
        }
        if let Some(expected) = expected_gen
            && self.clear_gen.load(Ordering::Acquire) != expected
        {
            return false;
        }
        // Discard stale buffered samples that already hit the 40 ms deadman before
        // appending fresh PCM so expired audio can never replay after a quiet gap.
        let mut last = self.last_push_us.load(Ordering::Acquire);
        if last != NO_TIMESTAMP && now_us.saturating_sub(last) >= VIRTUAL_MIC_DEADMAN_US {
            self.clear_under_lock();
            last = NO_TIMESTAMP;
        }
        // Only copy at most the newest VIRTUAL_MIC_RING_CAPACITY samples.
        let src = if pcm.len() > VIRTUAL_MIC_RING_CAPACITY {
            &pcm[pcm.len() - VIRTUAL_MIC_RING_CAPACITY..]
        } else {
            pcm
        };
        let ws = self.write_start.load(Ordering::Relaxed);
        let next_ws = ws.wrapping_add(src.len() as u64);
        // Phase 1: publish write_start before touching any slot so a concurrent RT
        // reader detects wraparound overlap with our write window. SeqCst fence
        // pairs with the reader's SeqCst fence on weak memory models (ARM64).
        self.write_start.store(next_ws, Ordering::Release);
        fence(Ordering::SeqCst);
        for (i, &sample) in src.iter().enumerate() {
            let idx = (ws.wrapping_add(i as u64) as usize) & RING_MASK;
            self.slots[idx].store(sample, Ordering::Relaxed);
            self.slot_ts_us[idx].store(stamp_us, Ordering::Relaxed);
        }
        // Phase 2: publish completed slots via write_end, then stamp freshest origin time.
        self.write_end.store(next_ws, Ordering::Release);
        let freshest = if last == NO_TIMESTAMP {
            stamp_us
        } else {
            last.max(stamp_us)
        };
        self.last_push_us.store(freshest, Ordering::Release);
        true
    }

    fn advance_read_idx(&self, target: u64) {
        let mut cur_r = self.read_idx.load(Ordering::Acquire);
        while target > cur_r {
            match self.read_idx.compare_exchange_weak(
                cur_r,
                target,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur_r = actual,
            }
        }
    }

    /// Push fresh mono PCM stamped with [`crate::now_monotonic_us`].
    pub fn push(&self, pcm: &[i16]) -> bool {
        self.push_at(pcm, crate::now_monotonic_us())
    }

    /// Pull mono PCM into `out` at monotonic time `now_us`.
    ///
    /// Lock-free and wait-free for the real-time audio callback.
    /// Returns the number of live samples copied. Whenever the ring is revoked,
    /// cleared, empty, or stale (`now_us - last_push_us >= 40 ms`), the remaining
    /// (or entire) output slice is filled with pure `0i16`. When the `40 ms`
    /// deadman trips, stale samples are drained so they can never replay later.
    /// Retries on producer wraparound so torn samples are never returned.
    pub fn pull_at(&self, out: &mut [i16], now_us: u64) -> usize {
        if out.is_empty() {
            return 0;
        }
        for _ in 0..4 {
            let e1 = self.epoch.load(Ordering::Acquire);
            if self.revoked.load(Ordering::Acquire) || (e1 & 1) != 0 {
                out.fill(0);
                return 0;
            }
            let last = self.last_push_us.load(Ordering::Acquire);
            let w_end = self.write_end.load(Ordering::Acquire);
            if last == NO_TIMESTAMP || now_us.saturating_sub(last) >= VIRTUAL_MIC_DEADMAN_US {
                // Hard deadman: drain stale samples only if epoch has not changed,
                // so a concurrent clear + fresh push cannot have its new samples drained.
                if self.epoch.load(Ordering::Acquire) == e1 {
                    let r = self.read_idx.load(Ordering::Acquire);
                    if r < w_end && self.epoch.load(Ordering::Acquire) == e1 {
                        let _ = self.read_idx.compare_exchange(
                            r,
                            w_end,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        );
                    }
                }
                out.fill(0);
                return 0;
            }
            let mut r = self.read_idx.load(Ordering::Acquire);
            if w_end > r && (w_end - r) > VIRTUAL_MIC_RING_CAPACITY as u64 {
                r = w_end - VIRTUAL_MIC_RING_CAPACITY as u64;
            }
            if r >= w_end {
                out.fill(0);
                return 0;
            }
            let r_orig = r;
            let mut scan = r_orig;
            let mut take = 0usize;
            while scan < w_end && take < out.len() {
                let idx = (scan as usize) & RING_MASK;
                let ts = self.slot_ts_us[idx].load(Ordering::Relaxed);
                let sample = self.slots[idx].load(Ordering::Relaxed);
                scan = scan.wrapping_add(1);
                if ts != NO_TIMESTAMP && now_us.saturating_sub(ts) < VIRTUAL_MIC_DEADMAN_US {
                    out[take] = sample;
                    take += 1;
                }
            }
            fence(Ordering::SeqCst);
            let w_start_after = self.write_start.load(Ordering::Acquire);
            let e2 = self.epoch.load(Ordering::Acquire);
            if e1 != e2 || self.revoked.load(Ordering::Acquire) {
                out.fill(0);
                return 0;
            }
            if w_start_after.saturating_sub(r_orig) > RING_SLOTS as u64 {
                let skip_to = w_start_after.saturating_sub(VIRTUAL_MIC_RING_CAPACITY as u64);
                self.advance_read_idx(skip_to);
                continue;
            }
            if take < out.len() {
                out[take..].fill(0);
            }
            self.advance_read_idx(scan);
            return take;
        }
        out.fill(0);
        0
    }

    /// Pull mono PCM using [`crate::now_monotonic_us`].
    pub fn pull(&self, out: &mut [i16]) -> usize {
        self.pull_at(out, crate::now_monotonic_us())
    }

    /// Current approximate buffered sample count (diagnostic/testing).
    #[must_use]
    pub fn len(&self) -> usize {
        let r = self.read_idx.load(Ordering::Acquire);
        let w = self.write_end.load(Ordering::Acquire);
        (w.saturating_sub(r) as usize).min(VIRTUAL_MIC_RING_CAPACITY)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }

    fn zero_and_drain(&self) {
        self.last_push_us.store(NO_TIMESTAMP, Ordering::Release);
        let w = self.write_start.load(Ordering::Acquire);
        self.advance_read_idx(w);
        for slot in &self.slots {
            slot.store(0, Ordering::Relaxed);
        }
    }

    fn clear_under_lock(&self) {
        self.epoch.fetch_add(1, Ordering::AcqRel);
        self.clear_gen.fetch_add(1, Ordering::AcqRel);
        self.zero_and_drain();
        self.epoch.fetch_add(1, Ordering::Release);
    }

    /// Zero and drain all buffered samples without permanently revoking the ring.
    pub fn clear(&self) {
        let _guard = self
            .producer_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.clear_under_lock();
    }

    /// Permanently revoke the ring, zeroing and draining all buffered samples.
    pub fn revoke(&self) {
        // Flip revoked first so the RT pull callback outputs zeros immediately
        // without waiting for any in-flight producer copy to finish.
        self.revoked.store(true, Ordering::Release);
        let _guard = self
            .producer_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.clear_under_lock();
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    #[test]
    fn ring_deadman_outputs_pure_zeros_after_40ms_and_never_replays() {
        let ring = VirtualMicRing::new();
        let tone = [12_345i16; MIC_SAMPLES];
        let t0 = 1_000_000u64;
        assert!(ring.push_at(&tone, t0));

        // Fresh pull strictly under 40 ms yields live audio.
        let mut out = [0i16; MIC_SAMPLES];
        assert_eq!(
            ring.pull_at(&mut out, t0 + VIRTUAL_MIC_DEADMAN_US - 1),
            MIC_SAMPLES
        );
        assert!(out.iter().all(|&s| s == 12_345));

        // Push another block and hit the exact 40 ms boundary: MUST output pure zeros and drain.
        assert!(ring.push_at(&tone, t0));
        out.fill(999);
        assert_eq!(ring.pull_at(&mut out, t0 + VIRTUAL_MIC_DEADMAN_US), 0);
        assert!(out.iter().all(|&s| s == 0));
        assert!(ring.is_empty());

        // Even if queried with an older timestamp later, drained stale audio cannot replay.
        out.fill(999);
        assert_eq!(ring.pull_at(&mut out, t0 + 1_000), 0);
        assert!(out.iter().all(|&s| s == 0));
    }

    #[test]
    fn ring_push_after_deadman_discards_stale_samples_without_replay() {
        let ring = VirtualMicRing::new();
        let stale_a = [1_111i16; MIC_SAMPLES];
        let fresh_b = [2_222i16; MIC_SAMPLES];
        // Push A at t = 0, wait 50 ms with no pull, push B.
        assert!(ring.push_at(&stale_a, 0));
        assert!(ring.push_at(&fresh_b, 50_000));
        let mut out = [999i16; MIC_SAMPLES];
        assert_eq!(ring.pull_at(&mut out, 50_000), MIC_SAMPLES);
        assert!(
            out.iter().all(|&s| s == 2_222),
            "stale sample A replayed instead of fresh B: {:?}",
            &out[..4]
        );
        // Nothing else remains buffered.
        assert!(ring.is_empty());
        out.fill(999);
        assert_eq!(ring.pull_at(&mut out, 50_000), 0);
        assert!(out.iter().all(|&s| s == 0));
    }

    #[test]
    fn ring_concurrent_push_clear_pull_never_leaks_pre_clear_sentinel() {
        const SENTINEL_PRE: i16 = 0x5555;
        const SENTINEL_POST: i16 = 0x1111;

        for round in 0..50u64 {
            let ring = Arc::new(VirtualMicRing::new());
            let stop_pre = Arc::new(AtomicBool::new(false));
            let cleared = Arc::new(AtomicBool::new(false));
            let stop_all = Arc::new(AtomicBool::new(false));
            let t_base = (round + 1) * 100_000;

            let p_ring = Arc::clone(&ring);
            let p_stop = Arc::clone(&stop_pre);
            let pre_producer = thread::spawn(move || {
                let pre = [SENTINEL_PRE; MIC_SAMPLES];
                let mut i = 0u64;
                while !p_stop.load(Ordering::Acquire) {
                    p_ring.push_at(&pre, t_base + i);
                    i = i.wrapping_add(1);
                }
            });

            let k_ring = Arc::clone(&ring);
            let k_stop = Arc::clone(&stop_pre);
            let clearer = thread::spawn(move || {
                while !k_stop.load(Ordering::Acquire) {
                    k_ring.clear();
                    thread::yield_now();
                }
            });

            let c_ring = Arc::clone(&ring);
            let c_cleared = Arc::clone(&cleared);
            let c_stop = Arc::clone(&stop_all);
            let consumer = thread::spawn(move || {
                let mut buf = [0i16; MIC_SAMPLES];
                while !c_stop.load(Ordering::Acquire) {
                    let is_after_clear = c_cleared.load(Ordering::Acquire);
                    let n = c_ring.pull_at(&mut buf, t_base + 5_000);
                    if is_after_clear {
                        assert!(
                            !buf[..n].contains(&SENTINEL_PRE),
                            "pre-clear sentinel leaked after clear() completed in round {round}"
                        );
                    }
                    for &s in &buf[..n] {
                        assert!(
                            s == SENTINEL_PRE || s == SENTINEL_POST,
                            "unexpected sample {s:#x} in round {round}"
                        );
                    }
                }
            });

            thread::sleep(Duration::from_micros(300));
            stop_pre.store(true, Ordering::Release);
            pre_producer.join().unwrap();
            clearer.join().unwrap();

            // Once pre-clear producers have exited and clear() completes, no
            // concurrent consumer may ever observe SENTINEL_PRE (even when new
            // SENTINEL_POST frames immediately begin publishing).
            ring.clear();
            cleared.store(true, Ordering::Release);
            let post = [SENTINEL_POST; MIC_SAMPLES];
            for j in 0..20u64 {
                assert!(ring.push_at(&post, t_base + 5_000 + j));
            }
            thread::sleep(Duration::from_micros(150));
            stop_all.store(true, Ordering::Release);
            consumer.join().unwrap();
        }
    }

    #[test]
    fn ring_push_if_gen_discards_pre_clear_pcm_after_clear_and_revoke() {
        let ring = VirtualMicRing::new();
        let pre_clear = [0x3333i16; MIC_SAMPLES];
        let post_clear = [0x4444i16; MIC_SAMPLES];

        let gen0 = ring.clear_gen();
        assert!(ring.push_at_if_gen(&pre_clear, 10_000, gen0));

        // Simulate mute clearing the ring while an in-flight decoder still holds gen0.
        ring.clear();
        let gen1 = ring.clear_gen();
        assert_ne!(gen0, gen1);
        assert!(!ring.push_at_if_gen(&pre_clear, 11_000, gen0));
        assert!(ring.is_empty());

        let mut out = [999i16; MIC_SAMPLES];
        assert_eq!(ring.pull_at(&mut out, 11_000), 0);
        assert!(out.iter().all(|&s| s == 0));

        // Fresh packet captured at gen1 publishes normally.
        assert!(ring.push_at_if_gen(&post_clear, 12_000, gen1));
        assert_eq!(ring.pull_at(&mut out, 12_000), MIC_SAMPLES);
        assert!(out.iter().all(|&s| s == 0x4444));

        // Revoke also bumps clear_gen and rejects both old and new gens.
        ring.revoke();
        let gen2 = ring.clear_gen();
        assert_ne!(gen1, gen2);
        assert!(!ring.push_at_if_gen(&post_clear, 13_000, gen1));
        assert!(!ring.push_at_if_gen(&post_clear, 13_000, gen2));
    }

    #[test]
    fn ring_timestamp_zero_hits_exact_40ms_deadman_boundary() {
        let ring = VirtualMicRing::new();
        let tone = [7_777i16; MIC_SAMPLES];
        let fresh = [8_888i16; MIC_SAMPLES];

        // At t = 0, pull at 39_999 us returns live audio; 40_000 us returns pure zeros.
        assert!(ring.push_at(&tone, 0));
        let mut out = [0i16; MIC_SAMPLES];
        assert_eq!(
            ring.pull_at(&mut out, VIRTUAL_MIC_DEADMAN_US - 1),
            MIC_SAMPLES
        );
        assert!(out.iter().all(|&s| s == 7_777));

        assert!(ring.push_at(&tone, 0));
        out.fill(999);
        assert_eq!(ring.pull_at(&mut out, VIRTUAL_MIC_DEADMAN_US), 0);
        assert!(out.iter().all(|&s| s == 0));
        assert!(ring.is_empty());

        // push_at(..., 0) followed by push_at(..., 40_000) must discard the t = 0 sample.
        assert!(ring.push_at(&tone, 0));
        assert!(ring.push_at(&fresh, VIRTUAL_MIC_DEADMAN_US));
        out.fill(999);
        assert_eq!(ring.pull_at(&mut out, VIRTUAL_MIC_DEADMAN_US), MIC_SAMPLES);
        assert!(out.iter().all(|&s| s == 8_888));
        assert!(ring.is_empty());
    }

    #[test]
    fn ring_clear_revoke_and_overflow_drop_oldest() {
        let ring = VirtualMicRing::new();
        let t0 = 5_000_000u64;
        let blocks = 20usize; // > 16-block capacity -> oldest 4 blocks dropped.
        for b in 0..blocks {
            let sample = (b as i16) + 1;
            assert!(ring.push_at(&[sample; MIC_SAMPLES], t0 + b as u64 * 100));
        }
        assert_eq!(ring.len(), VIRTUAL_MIC_RING_CAPACITY);
        let mut out = [0i16; MIC_SAMPLES];
        assert_eq!(ring.pull_at(&mut out, t0 + 2_000), MIC_SAMPLES);
        // First surviving block is index 4 -> sample value 5.
        assert!(out.iter().all(|&s| s == 5));

        ring.clear();
        assert!(ring.is_empty());
        out.fill(77);
        assert_eq!(ring.pull_at(&mut out, t0 + 2_000), 0);
        assert!(out.iter().all(|&s| s == 0));

        // Still usable after clear, permanently dead after revoke.
        assert!(ring.push_at(&[42i16; MIC_SAMPLES], t0 + 3_000));
        ring.revoke();
        assert!(ring.is_revoked());
        assert!(!ring.push_at(&[42i16; MIC_SAMPLES], t0 + 4_000));
        out.fill(77);
        assert_eq!(ring.pull_at(&mut out, t0 + 4_000), 0);
        assert!(out.iter().all(|&s| s == 0));
    }

    #[test]
    fn ring_concurrent_overflow_never_returns_torn_samples() {
        let ring = Arc::new(VirtualMicRing::new());
        let stop = Arc::new(AtomicBool::new(false));
        let started = std::time::Instant::now();
        let deadline = Duration::from_secs(5);

        let p_ring = Arc::clone(&ring);
        let p_stop = Arc::clone(&stop);
        let producer = thread::spawn(move || {
            let mut seq: i16 = 0;
            let mut block = [0i16; MIC_SAMPLES];
            let mut ts = 10_000u64;
            while !p_stop.load(Ordering::Acquire) && started.elapsed() < deadline {
                for s in &mut block {
                    *s = seq;
                    seq = seq.wrapping_add(1);
                }
                p_ring.push_at(&block, ts);
                ts = ts.wrapping_add(1);
            }
        });

        let c_ring = Arc::clone(&ring);
        let c_stop = Arc::clone(&stop);
        let consumer = thread::spawn(move || {
            let mut out = [0i16; MIC_SAMPLES * 2];
            let mut pulls = 0usize;
            while pulls < 200 && started.elapsed() < deadline {
                let n = c_ring.pull_at(&mut out, 10_000);
                if n > 0 {
                    pulls += 1;
                    for w in out[..n].windows(2) {
                        assert_eq!(
                            w[1],
                            w[0].wrapping_add(1),
                            "torn sample detected during overflow: {} followed by {}",
                            w[0],
                            w[1]
                        );
                    }
                    assert!(out[n..].iter().all(|&s| s == 0));
                } else {
                    thread::yield_now();
                }
            }
            c_stop.store(true, Ordering::Release);
            pulls
        });

        let pulls = consumer.join().unwrap();
        stop.store(true, Ordering::Release);
        producer.join().unwrap();
        assert!(
            pulls >= 200,
            "expected at least 200 coherent pulls before deadline, got {pulls}"
        );
    }

    #[test]
    fn ring_origin_timestamp_expires_34ms_queued_packet_10ms_later() {
        let ring = VirtualMicRing::new();
        let pkt = [4321i16; MIC_SAMPLES];
        // Packet arrived at t = 0 us, sat in queue for 34 ms, then pushed at t = 34_000 us.
        assert!(ring.push_at_with_origin(&pkt, 0, 34_000));
        // Already-expired packet at push time must be rejected outright.
        assert!(!ring.push_at_with_origin(&pkt, 0, 40_000));

        // Pulled 10 ms later (t = 44_000 us): total age is 44 ms >= 40 ms -> pure zeros.
        let mut out = [99i16; MIC_SAMPLES];
        assert_eq!(ring.pull_at(&mut out, 44_000), 0);
        assert!(out.iter().all(|&s| s == 0));
    }

    #[test]
    fn ring_per_slot_deadman_skips_expired_packet_even_after_fresh_push() {
        let ring = VirtualMicRing::new();
        let stale = [1111i16; MIC_SAMPLES];
        let fresh = [2222i16; MIC_SAMPLES];

        // Stale packet arrived at t = 0 us and was pushed at t = 34_000 us.
        assert!(ring.push_at_with_origin(&stale, 0, 34_000));
        // Fresh packet arrived at t = 39_000 us and was pushed at t = 39_000 us.
        assert!(ring.push_at_with_origin(&fresh, 39_000, 39_000));

        // At t = 44_000 us, stale is 44 ms old (>= 40 ms) while fresh is 5 ms old (< 40 ms).
        let mut out = [0i16; MIC_SAMPLES];
        let n = ring.pull_at(&mut out, 44_000);
        assert_eq!(n, MIC_SAMPLES);
        assert!(out.iter().all(|&s| s == 2222));
    }
}
