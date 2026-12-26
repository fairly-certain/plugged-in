//! OS-agnostic audio capture packetisation, redundancy fallback, PCM block
//! assembly, and silence-cadence state machine.
#![forbid(unsafe_code)]

use crate::audio::AudioSource;
use plugged_in_media::audio::{PERIOD_US, SAMPLES, Track};
use std::time::{Duration, Instant};

pub struct PackedAudio {
    pub packet: Vec<u8>,
    pub fallback: Option<(Instant, Vec<u8>)>,
}

pub fn pack_audio_packet(
    track: Track,
    index: u64,
    captured: Instant,
    payload: &[u8],
    prev_opus: &mut Option<(u64, Instant, Vec<u8>)>,
    redundancy_enabled: bool,
) -> Option<PackedAudio> {
    let (framed, fallback) = if redundancy_enabled
        && let Some((prev_idx, prev_at, prev_data)) = prev_opus.as_ref()
        && prev_idx.checked_add(1) == Some(index)
        && captured.saturating_duration_since(*prev_at) <= Duration::from_millis(15)
    {
        let packet =
            track.packet_with_redundancy(index, payload, &[(*prev_idx, prev_data.as_slice())])?;
        let fb = if packet.starts_with(b"PIA2") {
            let pia1 = track.packet(index, payload)?;
            Some((*prev_at, pia1))
        } else {
            None
        };
        (Some(packet), fb)
    } else {
        (track.packet(index, payload), None)
    };
    let packet = framed?;
    debug_assert!(packet.len() <= plugged_in_media::audio::MAX_DATAGRAM);
    *prev_opus = Some((index, captured, payload.to_vec()));
    Some(PackedAudio { packet, fallback })
}

pub fn submit_packed(source: &AudioSource, packed: PackedAudio, captured: Instant) -> bool {
    match packed.fallback {
        Some((red_at, fb)) => source.submit_with_redundancy(packed.packet, captured, fb, red_at),
        None => source.submit(packed.packet, captured),
    }
}

/// Wait 50 ms without PipeWire output before treating capture as silent
/// (strictly above 1024-frame 21.33 ms and 2048-frame 42.67 ms PipeWire
/// quantums, while staying 20x below the 1000 ms playback lease).
pub const SILENCE_START: Duration = Duration::from_millis(50);
pub const SILENCE_PERIOD: Duration = Duration::from_micros(PERIOD_US);
/// Allow up to 6 blocks (30 ms) of normal PipeWire quantum jitter (e.g. 512-frame
/// 10.67 ms or 1024-frame 21.33 ms callbacks) without skipping indices; only
/// realign `index` once sustained sub-20 ms gaps accumulate >= 30 ms of deficit.
pub const DRIFT_REALIGN_BLOCKS: u64 = 6;
/// Reject partial blocks held longer than 25 ms (above 1024-frame 21.33 ms PipeWire
/// cadence, below `MAX_AGE = 35 ms` and `SILENCE_START = 50 ms`) so stale bytes
/// cannot be stamped fresh on completion.
pub const MAX_PARTIAL_AGE: Duration = Duration::from_millis(25);

/// Stateful PCM block assembler and silence-cadence tracker shared between the
/// live PipeWire reader loop and deterministic unit tests.
pub struct BlockAssembler {
    buf: [u8; SAMPLES * 2],
    filled: usize,
    partial_started_at: Option<Instant>,
    last_emitted_at: Option<Instant>,
    index: u64,
    stream_origin: Option<Instant>,
    last_real_audio: Instant,
    next_silence: Option<Instant>,
    pub read_gaps: u64,
    pub drift_realigns: u64,
}

impl BlockAssembler {
    pub fn new(now: Instant) -> Self {
        Self {
            buf: [0; SAMPLES * 2],
            filled: 0,
            partial_started_at: None,
            last_emitted_at: None,
            index: 0,
            stream_origin: None,
            last_real_audio: now,
            next_silence: None,
            read_gaps: 0,
            drift_realigns: 0,
        }
    }

    pub fn poll_silence(&mut self, now: Instant) -> Vec<u64> {
        if now.saturating_duration_since(self.last_real_audio) < SILENCE_START {
            return Vec::new();
        }
        let entering_silence = self.next_silence.is_none();
        self.filled = 0;
        self.partial_started_at = None;
        let blocks = silence_blocks_due(now, &mut self.next_silence, SILENCE_PERIOD);
        if blocks == 0 {
            return Vec::new();
        }
        if entering_silence {
            self.read_gaps = self.read_gaps.saturating_add(1);
        }
        let origin = *self.stream_origin.get_or_insert(now);
        let prev_index = self.index;
        self.index = advance_index_to_elapsed(self.index, origin, now, blocks);
        if self.index > prev_index {
            self.drift_realigns = self.drift_realigns.saturating_add(1);
        }
        self.last_emitted_at = Some(self.last_emitted_at.map_or(now, |last| last.max(now)));
        let mut out = Vec::with_capacity(blocks);
        for _ in 0..blocks {
            out.push(self.index);
            self.index += 1;
        }
        out
    }

    /// Discard any buffered partial PCM bytes (for example when hot-reattaching a
    /// PipeWire monitor to a newly selected sink) while preserving monotonic block
    /// indices, stream origin, and silence cadence.
    pub fn discard_partial(&mut self) {
        self.filled = 0;
        self.partial_started_at = None;
    }

    /// Discard buffered partial PCM if its earliest sample is already at least `max_age`
    /// old at processing time `now`. Prevents a delayed consumer from merging expired
    /// partial audio into a freshly captured chunk whose capture timestamp precedes `now`.
    pub fn drop_stale_partial(&mut self, now: Instant, max_age: Duration) -> bool {
        if self.filled > 0
            && self
                .partial_started_at
                .is_some_and(|started| now.saturating_duration_since(started) >= max_age)
        {
            self.filled = 0;
            self.partial_started_at = None;
            return true;
        }
        false
    }

    pub fn push(
        &mut self,
        mut bytes: &[u8],
        now: Instant,
    ) -> Vec<(u64, Instant, [u8; SAMPLES * 2])> {
        // Only discard partial pre-gap bytes after a genuine >= 50 ms pause
        // (strictly above 1024-frame 21.33 ms and 2048-frame 42.67 ms PipeWire callbacks).
        if now.saturating_duration_since(self.last_real_audio) >= SILENCE_START {
            if self.next_silence.is_none() {
                self.read_gaps = self.read_gaps.saturating_add(1);
            }
            if self.filled > 0 {
                self.filled = 0;
                self.partial_started_at = None;
            }
        } else if self.filled > 0
            && self
                .partial_started_at
                .is_some_and(|started| now.saturating_duration_since(started) >= MAX_PARTIAL_AGE)
        {
            // Drop stale partial samples before completion so 35-49 ms old bytes
            // are never stamped fresh at completion time.
            self.filled = 0;
            self.partial_started_at = None;
        }
        self.last_real_audio = now;
        self.next_silence = None;

        let mut ready = Vec::new();
        while !bytes.is_empty() {
            if self.filled == 0 {
                self.partial_started_at = Some(now);
            }
            let take = bytes.len().min(self.buf.len() - self.filled);
            self.buf[self.filled..self.filled + take].copy_from_slice(&bytes[..take]);
            self.filled += take;
            bytes = &bytes[take..];
            if self.filled == self.buf.len() {
                // Stamp relative to callback completion (`now` minus remaining buffered audio
                // capped at one block period) and clamp monotonically against `last_emitted_at`
                // so consecutive short socket reads can never regress timestamps.
                let raw_captured = now
                    .checked_sub(bytes_duration(bytes.len()).min(SILENCE_PERIOD))
                    .unwrap_or(now);
                let captured = match self.last_emitted_at {
                    Some(last) => raw_captured.max(last),
                    None => raw_captured,
                };
                self.last_emitted_at = Some(captured);
                let origin = *self.stream_origin.get_or_insert(captured);
                let elapsed = elapsed_blocks(origin, captured);
                if elapsed.saturating_sub(self.index) >= DRIFT_REALIGN_BLOCKS {
                    self.index = elapsed;
                    self.drift_realigns = self.drift_realigns.saturating_add(1);
                }
                let index = self.index;
                self.index += 1;
                self.filled = 0;
                self.partial_started_at = None;
                ready.push((index, captured, self.buf));
            }
        }
        ready
    }
}

fn bytes_duration(bytes: usize) -> Duration {
    let nanos = (bytes as u128 * u128::from(PERIOD_US) * 1_000) / (SAMPLES * 2) as u128;
    Duration::from_nanos(nanos.min(u128::from(u64::MAX)) as u64)
}

fn elapsed_blocks(origin: Instant, now: Instant) -> u64 {
    (now.saturating_duration_since(origin).as_micros() / u128::from(PERIOD_US))
        .min(u128::from(u64::MAX)) as u64
}

/// Align `index` to elapsed stream time (`(now - origin) / PERIOD_US`) so
/// entering or resuming from silence never accumulates sequence-progress deficit
/// on the viewer's clock, while still emitting at most `blocks` packets.
pub fn advance_index_to_elapsed(index: u64, origin: Instant, now: Instant, blocks: usize) -> u64 {
    let lead = (blocks as u64).saturating_sub(1);
    index.max(elapsed_blocks(origin, now).saturating_sub(lead))
}

/// Number of timed silence blocks due at `now` (bounded to at most 2 per wake
/// so the 2-slot `AudioSource` queue never overflows on a scheduling hiccup).
pub fn silence_blocks_due(now: Instant, next_due: &mut Option<Instant>, period: Duration) -> usize {
    let due = next_due.get_or_insert(now);
    let mut blocks = 0;
    while now >= *due && blocks < 2 {
        blocks += 1;
        *due += period;
    }
    if now >= *due {
        *due = now + period;
    }
    blocks
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugged_in_media::audio::Codec;
    use std::sync::Arc;

    #[test]
    fn silence_cadence_emits_steady_5ms_blocks_without_bursting() {
        let period = Duration::from_micros(PERIOD_US);
        let t0 = Instant::now();
        let mut next = None;
        assert_eq!(silence_blocks_due(t0, &mut next, period), 1);
        assert_eq!(
            silence_blocks_due(t0 + Duration::from_millis(4), &mut next, period),
            0
        );
        assert_eq!(
            silence_blocks_due(t0 + Duration::from_millis(5), &mut next, period),
            1
        );
        // A long scheduling stall caps catch-up to 2 blocks and rebases cleanly.
        assert_eq!(
            silence_blocks_due(t0 + Duration::from_millis(100), &mut next, period),
            2
        );
        assert_eq!(
            silence_blocks_due(t0 + Duration::from_millis(101), &mut next, period),
            0
        );
    }

    #[test]
    fn repeated_audio_silence_cycles_preserve_viewer_source_progress_clock() {
        use crate::audio::{AudioPlayback, AudioSink, SoundState};
        use std::num::NonZeroU64;

        struct NoopSink;
        impl AudioSink for NoopSink {
            fn packet(&self, _: &[u8]) {}
            fn mute(&self, _: bool) {}
            fn stop(&self) {}
        }

        let track = Track {
            codec: Codec::Opus,
            generation: NonZeroU64::MIN,
        };
        let mut viewer = AudioPlayback::new(track, Arc::new(NoopSink));
        viewer.mark_request_issued_for_test();
        let period = Duration::from_micros(PERIOD_US);
        let origin = Instant::now();
        let mut index = 0u64;

        // Simulate 100 cycles (10 seconds total) of 50 ms real audio followed by
        // 50 ms silence where silence blocks start after the 20 ms SILENCE_START
        // threshold. Without sequence alignment this would exhaust the 1 s lease
        // after ~6.7 s.
        for cycle in 0..100u64 {
            let cycle_start = origin + Duration::from_millis(cycle * 100);
            let mut next_silence = None;
            // 50 ms real audio (10 blocks at 5 ms).
            for step in 0..10u64 {
                let now = cycle_start + Duration::from_millis(step * 5);
                if step == 0 && cycle > 0 {
                    index = advance_index_to_elapsed(index, origin, now, 1);
                }
                let pkt = track.packet(index, &[1]).unwrap();
                viewer.receive(&pkt, now);
                index += 1;
            }
            // 50 ms silence: silent at 20 ms, then 5 ms cadence through 45 ms.
            for ms in (70..100u64).step_by(5) {
                let now = cycle_start + Duration::from_millis(ms);
                let blocks = silence_blocks_due(now, &mut next_silence, period);
                if blocks > 0 {
                    index = advance_index_to_elapsed(index, origin, now, blocks);
                    for _ in 0..blocks {
                        let pkt = track.packet(index, &[0]).unwrap();
                        viewer.receive(&pkt, now);
                        index += 1;
                    }
                }
            }
            assert_eq!(
                viewer.status.get(),
                SoundState::Receiving,
                "cycle {cycle} unexpectedly interrupted viewer playback"
            );
        }
    }

    #[test]
    fn partial_reads_and_512_frame_pipewire_callbacks_preserve_audio_and_alignment() {
        use crate::audio::{AudioPlayback, AudioSink, SoundState};
        use std::num::NonZeroU64;

        struct NoopSink;
        impl AudioSink for NoopSink {
            fn packet(&self, _: &[u8]) {}
            fn mute(&self, _: bool) {}
            fn stop(&self) {}
        }

        let track = Track {
            codec: Codec::Opus,
            generation: NonZeroU64::MIN,
        };

        // Case 1: Continuous 512-frame PipeWire callbacks (2048 bytes every 10.67 ms
        // at 48 kHz) must NOT discard any stereo frames or skip any sequence index.
        let origin = Instant::now();
        let mut continuous = BlockAssembler::new(origin);
        let mut expected_idx = 0u64;
        let mut total_blocks = 0usize;
        let mut next_sample = 0u16;
        for cb in 0..30u64 {
            let now = origin + Duration::from_micros(cb * 10_667);
            let mut chunk = vec![0u8; 512 * 4];
            for slot in chunk.as_chunks_mut::<2>().0 {
                *slot = next_sample.to_ne_bytes();
                next_sample = next_sample.wrapping_add(1);
            }
            for (idx, _first, block) in continuous.push(&chunk, now) {
                assert_eq!(
                    idx, expected_idx,
                    "continuous 512-frame capture skipped an index"
                );
                expected_idx += 1;
                total_blocks += 1;
                assert_eq!(block.len(), SAMPLES * 2);
            }
        }
        // 30 * 512 frames = 15_360 frames = exactly 64 full 240-frame blocks.
        assert_eq!(total_blocks, 64);

        // Case 2: Production BlockAssembler fed 512-byte (128-frame) partial reads
        // with mid-block 10 ms silence gaps across 200 cycles (10 seconds) stays
        // Receiving on AudioPlayback without exhausting the 1 s lease.
        let mut viewer = AudioPlayback::new(track, Arc::new(NoopSink));
        viewer.mark_request_issued_for_test();
        let mut gappy = BlockAssembler::new(origin);
        let partial = [0x11u8; 512]; // 128 stereo frames (does not divide 960 bytes evenly)
        for cycle in 0..200u64 {
            let cycle_start = origin + Duration::from_millis(cycle * 50);
            // 13 partial reads (~34.7 ms, ends mid-block!) followed by ~15 ms gap.
            for step in 0..13u64 {
                let now = cycle_start + Duration::from_micros(step * 2_667);
                for (idx, first, _block) in gappy.push(&partial, now) {
                    let pkt = track.packet(idx, &[1]).unwrap();
                    viewer.receive(&pkt, first);
                }
            }
            assert_eq!(
                viewer.status.get(),
                SoundState::Receiving,
                "cycle {cycle} unexpectedly interrupted viewer playback across mid-block gaps"
            );
        }

        // Case 3: Continuous 1024-frame PipeWire callbacks (4096 bytes every 21.33 ms
        // at 48 kHz) WITH intervening 5 ms poll_silence() ticks must emit zero false
        // silence blocks and preserve all 128 blocks byte-for-byte with consecutive indices.
        let mut q1024 = BlockAssembler::new(origin);
        let mut expected_1024_idx = 0u64;
        let mut produced_pcm = Vec::with_capacity(30 * 1024 * 4);
        let mut expected_pcm = Vec::with_capacity(30 * 1024 * 4);
        let mut sample_1024 = 1u16;
        for cb in 0..30u64 {
            let cb_now = origin + Duration::from_micros(cb * 21_333);
            if cb > 0 {
                let prev = origin + Duration::from_micros((cb - 1) * 21_333);
                for ms in [5u64, 10, 15, 20] {
                    let poll_at = prev + Duration::from_millis(ms);
                    if poll_at < cb_now {
                        assert!(
                            q1024.poll_silence(poll_at).is_empty(),
                            "continuous 1024-frame callback {cb} triggered false silence at +{ms} ms"
                        );
                    }
                }
            }
            let mut chunk = vec![0u8; 1024 * 4];
            for slot in chunk.as_chunks_mut::<2>().0 {
                *slot = sample_1024.to_ne_bytes();
                sample_1024 = sample_1024.wrapping_add(1);
            }
            expected_pcm.extend_from_slice(&chunk);
            for (idx, _first, block) in q1024.push(&chunk, cb_now) {
                assert_eq!(
                    idx, expected_1024_idx,
                    "continuous 1024-frame capture skipped an index"
                );
                expected_1024_idx += 1;
                produced_pcm.extend_from_slice(&block);
            }
        }
        assert_eq!(expected_1024_idx, 128);
        assert_eq!(produced_pcm, expected_pcm);

        // Case 4: Genuine >= 50 ms silence mid-block discards stale pre-gap bytes and
        // stamps the post-gap block with the post-gap timestamp.
        let mut mid = BlockAssembler::new(origin);
        let pre = [0xAAu8; 512];
        assert!(mid.push(&pre, origin).is_empty());
        let after_gap = origin + Duration::from_millis(55);
        let post = [0x55u8; SAMPLES * 2];
        let ready = mid.push(&post, after_gap);
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].1, after_gap);
        assert!(ready[0].2.iter().all(|&b| b == 0x55));
    }

    #[test]
    fn carryover_from_512_and_1024_frame_callbacks_stays_fresh_under_10ms() {
        use crate::audio::AudioSource;
        use std::num::NonZeroU64;

        let track = Track {
            codec: Codec::Opus,
            generation: NonZeroU64::MIN,
        };
        let (source, grant) = AudioSource::grant(track);
        let mut paq1 = [0u8; 13];
        paq1[..4].copy_from_slice(b"PAQ1");
        paq1[4] = 1;
        paq1[5..].copy_from_slice(&track.generation.get().to_le_bytes());
        grant.reader()(&paq1);

        for (frames, period_us) in [(512usize, 10_667u64), (1024usize, 21_333u64)] {
            let mut assembler = BlockAssembler::new(Instant::now());
            let mut total_blocks = 0usize;
            for cb in 0..20u64 {
                let cb_now = Instant::now();
                let chunk = vec![cb as u8; frames * 4];
                let blocks = assembler.push(&chunk, cb_now);
                for (idx, captured, _block) in blocks {
                    let age = cb_now.saturating_duration_since(captured);
                    assert!(
                        age < Duration::from_millis(10),
                        "{frames}-frame cb {cb} block {idx} had stale capture age {age:?} (period {period_us} us)"
                    );
                    let pkt = track.packet(idx, &[1]).unwrap();
                    assert!(
                        source.submit(pkt, captured),
                        "{frames}-frame cb {cb} block {idx} rejected/expired"
                    );
                    total_blocks += 1;
                }
            }
            assert!(total_blocks > 0);
        }
        assert_eq!(source.stats().expired, 0);
        assert_eq!(source.stats().rejected, 0);
    }

    #[test]
    fn consecutive_short_reads_keep_timestamps_monotonic() {
        let t0 = Instant::now();
        let mut assembler = BlockAssembler::new(t0);
        let one_block = [0x11u8; SAMPLES * 2]; // 960 bytes
        let two_blocks = [0x22u8; SAMPLES * 4]; // 1920 bytes

        let first = assembler.push(&one_block, t0);
        assert_eq!(first.len(), 1);
        let mut prev_ts = first[0].1;

        // 1 ms later, a 1920-byte read completes two blocks. Without clamping,
        // subtracting one 5 ms period for the remaining 960 bytes regresses
        // the first block's timestamp to t0 - 4 ms (< prev_ts).
        let second = assembler.push(&two_blocks, t0 + Duration::from_millis(1));
        assert_eq!(second.len(), 2);
        for (idx, ts, _) in second {
            assert!(
                ts >= prev_ts,
                "block {idx} timestamp regressed: {ts:?} < {prev_ts:?}"
            );
            prev_ts = ts;
        }
    }

    #[test]
    fn partial_block_held_35_to_49ms_is_dropped_instead_of_stamped_fresh() {
        let t0 = Instant::now();
        let mut assembler = BlockAssembler::new(t0);

        // First half (480 bytes) arrives at t0; remaining 480 bytes arrive 40 ms later
        // (past MAX_PARTIAL_AGE = 25 ms and MAX_AGE = 35 ms, but below SILENCE_START = 50 ms).
        let stale_half = [0xAAu8; SAMPLES];
        let fresh_half = [0x55u8; SAMPLES];
        assert!(assembler.push(&stale_half, t0).is_empty());

        let later = t0 + Duration::from_millis(40);
        assert!(
            assembler.push(&fresh_half, later).is_empty(),
            "stale partial block held 40 ms must be dropped rather than completed and stamped fresh"
        );
        // Completing with another 480 bytes immediately yields a fresh block made solely
        // from the two post-drop halves (0x55), never containing stale 0xAA bytes.
        let tail = [0x55u8; SAMPLES];
        let ready = assembler.push(&tail, later + Duration::from_millis(2));
        assert_eq!(ready.len(), 1);
        assert!(ready[0].2.iter().all(|&b| b == 0x55));
    }

    #[test]
    fn delayed_consumer_drops_expired_partial_before_merging_fresh_chunk() {
        let t0 = Instant::now();
        let mut assembler = BlockAssembler::new(t0);
        // 1024-frame callback at t0 = 4 complete 240-frame blocks + 64 partial frames (0x11).
        let first = vec![0x11u8; 1024 * 4];
        let ready1 = assembler.push(&first, t0);
        assert_eq!(ready1.len(), 4);
        assert_eq!(assembler.filled, 64 * 4);

        // Next callback captured at t0 + 21 ms (within 25 ms of t0) but processed at t0 + 40 ms
        // (so the 64 partial frames from t0 are now 40 ms >= 35 ms old).
        let captured2 = t0 + Duration::from_millis(21);
        let processed2 = t0 + Duration::from_millis(40);
        assert!(assembler.drop_stale_partial(processed2, Duration::from_millis(35)));
        assert_eq!(assembler.filled, 0);

        let second = vec![0x22u8; 1024 * 4];
        let ready2 = assembler.push(&second, captured2);
        assert_eq!(ready2.len(), 4);
        for (_, _, block) in ready2 {
            assert!(
                block.iter().all(|&b| b == 0x22),
                "expired partial bytes from t0 must not leak into blocks from captured2"
            );
        }
    }
}
