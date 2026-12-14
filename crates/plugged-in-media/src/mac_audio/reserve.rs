//! Worker-side timing only. The render callback never estimates jitter.
use super::{FRAMES, SAMPLES};
use std::time::Duration;

const LOW: usize = FRAMES + FRAMES / 2;
// Six 5 ms blocks cover common delivery bursts. Stop predicting after
// 30 ms even when the device is still requesting more audio.
const MAX_BRIDGES: usize = 6;

#[derive(Default)]
pub(super) struct Reserve {
    bridges: usize,
    spent: usize,
    protection: usize,
    average: Option<usize>,
}

impl Reserve {
    // At 48 kHz, wake with about 7.5 ms left. A queued packet always
    // wakes recv_timeout first. Never poll an inactive or drained stream.
    pub(super) fn wake(&self, ready: usize) -> Option<Duration> {
        if self.spent >= MAX_BRIDGES {
            return None;
        }
        let frames = ready.saturating_sub(LOW);
        Some(Duration::from_micros((frames as u64 * 1000 / 48).max(500)))
    }

    pub(super) fn bridge(&mut self, ready: usize) -> bool {
        if ready > LOW || self.spent >= MAX_BRIDGES {
            return false;
        }
        self.bridges += 1;
        self.spent += 1;
        self.protection = 600;
        self.average = None;
        true
    }

    // If the successor confirms loss, the decoder has already concealed
    // these blocks. Delayed real packets, however, are still worth playing.
    pub(super) fn covered_gap(&mut self) -> bool {
        if self.bridges == 0 {
            return false;
        }
        self.bridges -= 1;
        true
    }

    pub(super) fn packet(&mut self, ready: usize) -> usize {
        self.bridges = 0;
        self.spent = 0;
        if ready <= LOW {
            self.protection = 600;
        }
        // Measure the reserve immediately before a packet is written.
        // Hold 30 ms for a second after trouble, then ease towards 15 ms
        // over two seconds. Smooth the hardware callback's sawtooth.
        let extra = self.protection.min(400) * (3 * FRAMES) / 400;
        self.protection = self.protection.saturating_sub(1);
        let target = 3 * FRAMES + extra;
        let avg = self.average.get_or_insert(ready);
        *avg = (*avg * 15 + ready + 8) / 16;
        if *avg > target + FRAMES / 2 {
            FRAMES - 1
        } else if *avg + FRAMES / 2 < target {
            FRAMES + 1
        } else {
            FRAMES
        }
    }

    pub(super) fn reset(&mut self) {
        *self = Self::default();
    }
}

// Correct at most one stereo frame per 5 ms (0.42%). Crossfade adjacent
// frames across the block so neither endpoint nor stereo alignment jumps.
pub(super) fn adjust(input: &[i16; SAMPLES], frames: usize, out: &mut [i16; SAMPLES + 2]) {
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
        for _ in 0..300 {
            level = level + r.packet(level) - FRAMES;
        }
        assert!(level > 4 * FRAMES);
        for _ in 0..1000 {
            level = level + r.packet(level) - FRAMES;
        }
        assert!(level.abs_diff(3 * FRAMES) <= FRAMES / 2);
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
        for frames in [FRAMES - 1, FRAMES + 1] {
            let mut out = [0; SAMPLES + 2];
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
}
