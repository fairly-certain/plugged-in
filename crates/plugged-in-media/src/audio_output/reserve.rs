//! Worker-side timing only. The render callback never estimates jitter.
use crate::audio::{FRAMES, SAMPLES};
use std::time::Duration;

const LOW: usize = FRAMES + FRAMES / 2;
// Six 5 ms blocks cover common delivery bursts. Stop predicting after
// 30 ms even when the device is still requesting more audio.
const MAX_BRIDGES: usize = 6;
const BASE_FLOOR_BLOCKS: usize = 3;
const MAX_FLOOR_BLOCKS: usize = 5;
const PROTECTION_HOLD: usize = 1000;
const PROTECTION_RAMP: usize = 400;
const GAP_WARN_US: u64 = 14_000;
const GAP_WARN_HOLD: u32 = 2000;
const GAP_BURST_US: u64 = 22_000;
const GAP_BURST_HOLD: u32 = 3000;
const GAP_DECAY_HOLD: u32 = 1000;

pub struct Reserve {
    bridges: usize,
    spent: usize,
    protection: usize,
    jitter_floor_blocks: usize,
    jitter_hold_packets: u32,
    average: Option<usize>,
}

impl Default for Reserve {
    fn default() -> Self {
        Self {
            bridges: 0,
            spent: 0,
            protection: 0,
            jitter_floor_blocks: BASE_FLOOR_BLOCKS,
            jitter_hold_packets: 0,
            average: None,
        }
    }
}

impl Reserve {
    pub fn target_frames(&self) -> usize {
        let base = self
            .jitter_floor_blocks
            .clamp(BASE_FLOOR_BLOCKS, MAX_FLOOR_BLOCKS)
            * FRAMES;
        let extra = self.protection.min(PROTECTION_RAMP) * (3 * FRAMES) / PROTECTION_RAMP;
        (base + extra).min(MAX_BRIDGES * FRAMES)
    }

    pub fn target_blocks(&self) -> usize {
        self.target_frames().div_ceil(FRAMES)
    }

    pub fn observe_arrival_gap_us(&mut self, gap_us: u64) {
        if gap_us >= GAP_BURST_US {
            self.jitter_floor_blocks = self.jitter_floor_blocks.max(MAX_FLOOR_BLOCKS);
            self.jitter_hold_packets = self.jitter_hold_packets.max(GAP_BURST_HOLD);
        } else if gap_us >= GAP_WARN_US {
            self.jitter_floor_blocks = self.jitter_floor_blocks.max(4);
            self.jitter_hold_packets = self.jitter_hold_packets.max(GAP_WARN_HOLD);
        }
    }

    // At 48 kHz, wake with about 7.5 ms left. A queued packet always
    // wakes recv_timeout first. Never poll an inactive or drained stream.
    pub fn wake(&self, ready: usize) -> Option<Duration> {
        if self.spent >= MAX_BRIDGES {
            return None;
        }
        let frames = ready.saturating_sub(LOW);
        Some(Duration::from_micros((frames as u64 * 1000 / 48).max(500)))
    }

    pub fn bridge(&mut self, ready: usize) -> bool {
        if ready > LOW || self.spent >= MAX_BRIDGES {
            return false;
        }
        self.bridges += 1;
        self.spent += 1;
        self.protection = PROTECTION_HOLD;
        self.average = None;
        true
    }

    // If the successor confirms loss, the decoder has already concealed
    // these blocks. Delayed real packets, however, are still worth playing.
    pub fn covered_gap(&mut self) -> bool {
        if self.bridges == 0 {
            return false;
        }
        self.bridges -= 1;
        true
    }

    pub fn packet(&mut self, ready: usize) -> usize {
        self.bridges = 0;
        self.spent = 0;
        if ready <= LOW {
            self.protection = PROTECTION_HOLD;
        }
        // Measure the reserve immediately before a packet is written.
        // Hold 30 ms for ~3 s after trouble, then ease towards the adaptive
        // floor (15 ms steady-state, 20-25 ms after jitter bursts) over ~2 s.
        // Smooth the hardware callback's sawtooth.
        let target = self.target_frames();
        let protecting = self.protection > 0;
        self.protection = self.protection.saturating_sub(1);
        if self.jitter_hold_packets > 0 {
            self.jitter_hold_packets -= 1;
        } else if self.jitter_floor_blocks > BASE_FLOOR_BLOCKS {
            self.jitter_floor_blocks -= 1;
            if self.jitter_floor_blocks > BASE_FLOOR_BLOCKS {
                self.jitter_hold_packets = GAP_DECAY_HOLD;
            }
        }
        let avg = self.average.get_or_insert(ready);
        *avg = (*avg * 15 + ready + 8) / 16;
        if *avg > target + FRAMES / 2 {
            FRAMES - 1
        } else if *avg + FRAMES / 2 < target {
            if protecting { FRAMES + 2 } else { FRAMES + 1 }
        } else {
            FRAMES
        }
    }

    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

// Correct at most two stereo frames per 5 ms (0.83% during protection climb,
// 0.42% steady-state). Crossfade adjacent frames across the block so neither
// endpoint nor stereo alignment jumps.
pub fn adjust(input: &[i16; SAMPLES], frames: usize, out: &mut [i16; SAMPLES + 4]) {
    let span = (frames - 1) as i32;
    for (i, dst) in out[..frames * 2]
        .as_chunks_mut::<2>()
        .0
        .iter_mut()
        .enumerate()
    {
        let phase = (i * (FRAMES - 1)) as i32;
        let pos = (phase / span) as usize;
        let part = phase % span;
        for (c, sample) in dst.iter_mut().enumerate() {
            let a = i32::from(input[pos * 2 + c]);
            let b = i32::from(input[(pos + 1).min(FRAMES - 1) * 2 + c]);
            *sample = ((a * (span - part) + b * part) / span) as i16;
        }
    }
}

#[inline]
fn catmull_rom(p0: f64, p1: f64, p2: f64, p3: f64, t: f64) -> f64 {
    let t2 = t * t;
    let t3 = t2 * t;
    0.5 * ((2.0 * p1)
        + (-p0 + p2) * t
        + (2.0 * p0 - 5.0 * p1 + 4.0 * p2 - p3) * t2
        + (-p0 + 3.0 * p1 - 3.0 * p2 + p3) * t3)
}

/// Stateful continuous-phase 4-point `f64` Catmull-Rom cubic block ASRC.
///
/// Preserves the trailing two stereo frames from the previous 5 ms block so
/// ±1..2 frame clock/reserve adjustments interpolate smoothly across block
/// boundaries without phase jumps or staircase aliasing, while passing through
/// bit-identically when `frames == FRAMES`.
#[derive(Clone, Copy, Debug, Default)]
pub struct CubicAsrc {
    prev2: [i16; 2],
    prev1: [i16; 2],
    has_prev: bool,
}

impl CubicAsrc {
    /// Reset cross-block history after flush, mute, or device hot-swap.
    pub fn reset(&mut self) {
        self.prev2 = [0; 2];
        self.prev1 = [0; 2];
        self.has_prev = false;
    }

    /// Resample one 5 ms stereo block (`FRAMES` frames) into `frames` output frames
    /// (`FRAMES - 1..=FRAMES + 2`) inside `out`, returning the populated slice.
    pub fn process<'a>(
        &mut self,
        input: &[i16; SAMPLES],
        frames: usize,
        out: &'a mut [i16; SAMPLES + 4],
    ) -> &'a [i16] {
        let frames = frames.clamp(1, FRAMES + 2);
        if frames == FRAMES {
            out[..SAMPLES].copy_from_slice(input);
        } else {
            let sample_at = |idx: isize, ch: usize| -> f64 {
                if idx == -2 {
                    if self.has_prev {
                        f64::from(self.prev2[ch])
                    } else {
                        f64::from(input[ch])
                    }
                } else if idx == -1 {
                    if self.has_prev {
                        f64::from(self.prev1[ch])
                    } else {
                        f64::from(input[ch])
                    }
                } else if idx >= 0 && (idx as usize) < FRAMES {
                    f64::from(input[idx as usize * 2 + ch])
                } else if idx >= FRAMES as isize {
                    // C1 linear extrapolation for the single right-edge lookahead tap.
                    let last = f64::from(input[(FRAMES - 1) * 2 + ch]);
                    let prev = f64::from(input[(FRAMES - 2) * 2 + ch]);
                    let extra = (idx - (FRAMES as isize - 1)) as f64;
                    last + (last - prev) * extra
                } else {
                    f64::from(input[ch])
                }
            };

            let step = (FRAMES as f64) / (frames as f64);
            for (i, dst) in out[..frames * 2]
                .as_chunks_mut::<2>()
                .0
                .iter_mut()
                .enumerate()
            {
                // Uniformly space `frames` samples across `(-1.0, FRAMES - 1]`,
                // landing exactly on `FRAMES - 1` at `i = frames - 1` so every
                // block boundary stays phase-continuous.
                let u = ((i + 1) as f64) * step - 1.0;
                let k = u.floor() as isize;
                let t = u - (k as f64);
                for (ch, slot) in dst.iter_mut().enumerate() {
                    let v = if t.abs() <= 1e-12 {
                        sample_at(k, ch)
                    } else {
                        catmull_rom(
                            sample_at(k - 1, ch),
                            sample_at(k, ch),
                            sample_at(k + 1, ch),
                            sample_at(k + 2, ch),
                            t,
                        )
                    };
                    *slot = v.round().clamp(f64::from(i16::MIN), f64::from(i16::MAX)) as i16;
                }
            }
        }

        self.prev2 = [input[(FRAMES - 2) * 2], input[(FRAMES - 2) * 2 + 1]];
        self.prev1 = [input[(FRAMES - 1) * 2], input[(FRAMES - 1) * 2 + 1]];
        self.has_prev = true;
        &out[..frames * 2]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concealment_stops_and_confirmed_loss_is_counted_once() {
        let mut r = Reserve::default();
        assert!(!r.bridge(LOW + 1));
        for _ in 0..6 {
            assert!(r.bridge(LOW));
        }
        assert!(!r.bridge(0));
        assert_eq!(r.wake(0), None);
        for _ in 0..6 {
            assert!(r.covered_gap());
        }
        assert!(!r.covered_gap());
        assert!(!r.bridge(0));
        assert_eq!(r.wake(0), None);
        r.packet(LOW);
        assert!(r.bridge(0));
        r.reset();
        assert!(!r.covered_gap());
    }

    #[test]
    fn jitter_increases_reserve_then_stable_audio_sheds_it_gradually() {
        let mut r = Reserve::default();
        assert_eq!(r.packet(3 * FRAMES), FRAMES);
        assert!(r.bridge(LOW));
        let mut level = 3 * FRAMES;
        for _ in 0..400 {
            level = level + r.packet(level) - FRAMES;
        }
        assert!(level >= 5 * FRAMES);
        for _ in 0..1800 {
            level = level + r.packet(level) - FRAMES;
        }
        assert!(level.abs_diff(3 * FRAMES) <= FRAMES / 2);
    }

    #[test]
    fn arrival_gap_lifts_floor_holds_and_decays_and_protection_reaches_30ms() {
        let mut r = Reserve::default();
        assert_eq!(r.target_frames(), 3 * FRAMES);
        assert_eq!(r.target_blocks(), 3);

        // Clean links (< 12 ms) leave floor at 15 ms (3 blocks).
        for _ in 0..20 {
            r.observe_arrival_gap_us(5_000);
            r.observe_arrival_gap_us(11_500);
        }
        assert_eq!(r.target_frames(), 3 * FRAMES);

        // 14 ms gap lifts floor to 4 blocks (20 ms) and holds for 2000 packets.
        r.observe_arrival_gap_us(14_000);
        assert_eq!(r.target_frames(), 4 * FRAMES);
        assert_eq!(r.target_blocks(), 4);

        // 25 ms gap lifts floor to 5 blocks (25 ms) and holds for 3000 packets.
        r.observe_arrival_gap_us(25_000);
        assert_eq!(r.target_frames(), 5 * FRAMES);
        assert_eq!(r.target_blocks(), 5);

        let mut level = 3 * FRAMES;
        for _ in 0..2500 {
            level = level + r.packet(level) - FRAMES;
        }
        assert_eq!(r.target_frames(), 5 * FRAMES);
        assert!(level.abs_diff(5 * FRAMES) <= FRAMES / 2);

        // After the 3000-packet hold expires, floor steps down 5 -> 4.
        for _ in 0..501 {
            level = level + r.packet(level) - FRAMES;
        }
        assert_eq!(r.target_frames(), 4 * FRAMES);

        // After the 1000-packet decay hold expires, floor steps down 4 -> 3.
        for _ in 0..1001 {
            level = level + r.packet(level) - FRAMES;
        }
        assert_eq!(r.target_frames(), 3 * FRAMES);
        for _ in 0..600 {
            level = level + r.packet(level) - FRAMES;
        }
        assert!(level.abs_diff(3 * FRAMES) <= FRAMES / 2);

        // Protection ramp reaches 6 * FRAMES (30 ms) cleanly with +2 frame step.
        assert!(r.bridge(LOW));
        assert_eq!(r.target_frames(), 6 * FRAMES);
        let mut ramp_level = 3 * FRAMES;
        let mut max_level = ramp_level;
        for _ in 0..600 {
            ramp_level = ramp_level + r.packet(ramp_level) - FRAMES;
            max_level = max_level.max(ramp_level);
        }
        assert!(max_level >= 6 * FRAMES - FRAMES / 2);
    }

    #[test]
    fn stable_stream_waits_for_the_low_water_mark() {
        let r = Reserve::default();
        assert_eq!(r.wake(3 * FRAMES), Some(Duration::from_micros(7500)));
        assert_eq!(r.wake(0), Some(Duration::from_micros(500)));
    }

    #[test]
    fn correction_preserves_stereo_endpoints_and_polarity() {
        let input = std::array::from_fn(|i| (i / 2) as i16 * if i % 2 == 0 { 100 } else { -100 });
        for frames in [FRAMES - 1, FRAMES + 1, FRAMES + 2] {
            let mut out = [0; SAMPLES + 4];
            adjust(&input, frames, &mut out);
            assert_eq!(out[..2], input[..2]);
            assert_eq!(out[frames * 2 - 2..frames * 2], input[SAMPLES - 2..]);
            assert!(
                out[..frames * 2]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .all(|p| p[0] == -p[1])
            );
        }
    }

    #[test]
    fn cubic_asrc_passthrough_and_continuous_dual_tone_snr_exceeds_75db() {
        use std::f64::consts::TAU;

        let mut asrc = CubicAsrc::default();
        let sr = 48_000.0_f64;

        // 1. Exact FRAMES passthrough is bit-identical.
        let mut block0 = [0i16; SAMPLES];
        for f in 0..FRAMES {
            let t = f as f64 / sr;
            let s = (0.3 * (TAU * 440.0 * t).sin() + 0.3 * (TAU * 1_000.0 * t).sin()) * 32_767.0;
            let v = s.round() as i16;
            block0[f * 2] = v;
            block0[f * 2 + 1] = -v;
        }
        let mut out = [0i16; SAMPLES + 4];
        let pass = asrc.process(&block0, FRAMES, &mut out);
        assert_eq!(pass, &block0[..]);

        // 2. Sustained +1 frame/block stretch (240 -> 241) across 40 consecutive blocks
        // stays phase-continuous across boundaries and achieves > 75 dB dual-tone SNR.
        let mut asrc = CubicAsrc::default();
        let target_frames = FRAMES + 1;
        let step = FRAMES as f64 / target_frames as f64;
        let mut sig_pow = 0.0_f64;
        let mut err_pow = 0.0_f64;
        for blk in 0..40usize {
            let mut input = [0i16; SAMPLES];
            for f in 0..FRAMES {
                let sample_idx = blk * FRAMES + f;
                let t = sample_idx as f64 / sr;
                let s =
                    (0.25 * (TAU * 440.0 * t).sin() + 0.25 * (TAU * 1_000.0 * t).sin()) * 32_767.0;
                let v = s.round() as i16;
                input[f * 2] = v;
                input[f * 2 + 1] = v;
            }
            let rendered = asrc.process(&input, target_frames, &mut out);
            assert_eq!(rendered.len(), target_frames * 2);
            if blk >= 2 {
                for i in 0..target_frames {
                    let exact_idx = (blk * FRAMES) as f64 + ((i + 1) as f64) * step - 1.0;
                    let t = exact_idx / sr;
                    let ideal = 0.25 * (TAU * 440.0 * t).sin() + 0.25 * (TAU * 1_000.0 * t).sin();
                    let got = f64::from(rendered[i * 2]) / 32_767.0;
                    sig_pow += ideal * ideal;
                    err_pow += (got - ideal) * (got - ideal);
                }
            }
        }
        let snr_db = 10.0 * (sig_pow / err_pow.max(1e-18)).log10();
        assert!(
            snr_db > 75.0,
            "expected CubicAsrc dual-tone SNR > 75 dB, got {snr_db:.2} dB"
        );
    }
}
