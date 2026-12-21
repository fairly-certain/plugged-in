//! Shared pure-Rust helpers for mobile audio playback backends (iOS `AudioToolbox`
//! and Android `AMediaCodec` + `AAudio`).
//!
//! Keeping these helpers platform-independent lets Linux/macOS hosts run unit tests
//! for `OpusHead` CSD builders, Apple `AudioStreamBasicDescription` constants/layout,
//! Opus packet validation, and uninitialised/unaligned PCM scratch filling.

use crate::audio::{FRAMES, PERIOD_US, SAMPLES};
use crate::audio_output::Ring;
use std::collections::VecDeque;
use std::ffi::c_void;
use std::ptr;
use std::sync::{Condvar, Mutex};

/// Canonical playback sample rate (Hz) shared across desktop and mobile.
pub const MOBILE_SAMPLE_RATE: u32 = 48_000;
/// Canonical stereo channel count shared across desktop and mobile.
pub const MOBILE_CHANNELS: u8 = 2;
/// Bytes per interleaved stereo S16LE frame (`2 channels * 2 bytes`).
pub const MOBILE_FRAME_BYTES: usize = 4;
/// Bytes per 5 ms interleaved stereo S16LE block (`240 frames * 4 bytes`).
pub const MOBILE_BLOCK_BYTES: usize = size_of::<[i16; SAMPLES]>();
/// Maximum valid single Opus packet payload accepted for a 5 ms block.
pub const MAX_OPUS_PACKET_BYTES: usize = SAMPLES * 2;
/// Default Android Opus seek pre-roll (80 ms in nanoseconds, RFC 7845 recommendation).
pub const OPUS_SEEK_PREROLL_NS: u64 = 80_000_000;
/// Maximum consecutive non-fatal decode failures tolerated before failing playback closed.
/// Reset to `0` on any successful decoded PCM block.
pub const MAX_CONSECUTIVE_DECODE_FAILURES: usize = 4;
/// Upper bound on a single Android `AMediaCodec_getOutputBuffer` read (120 ms of 48 kHz stereo
/// S16LE, the maximum RFC 6716 Opus packet duration).
pub const MAX_DECODED_BYTES: usize = 23_040;
/// Maximum number of decoded 5 ms PCM blocks retained in the Android backpressure queue.
pub const MAX_PENDING_DECODED_BLOCKS: usize = 2;
/// Maximum presentation-timestamp age retained in the Android backpressure queue (10 ms).
pub const MAX_PENDING_AGE_US: u64 = (MAX_PENDING_DECODED_BLOCKS as u64) * PERIOD_US;
/// Number of initial Opus packets allowed before the first decoded output arrives while a
/// hardware/platform codec warms up.
pub const WARMUP_PACKET_GRACE: usize = 2;

/// CoreAudio `AudioStreamBasicDescription` layout (40 bytes, 8-byte aligned).
/// Mirrors `<CoreAudioTypes/CoreAudioBaseTypes.h>`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AudioStreamBasicDescription {
    pub sample_rate: f64,
    pub format_id: u32,
    pub format_flags: u32,
    pub bytes_per_packet: u32,
    pub frames_per_packet: u32,
    pub bytes_per_frame: u32,
    pub channels_per_frame: u32,
    pub bits_per_channel: u32,
    pub reserved: u32,
}

/// CoreAudio `kAudioFormatLinearPCM` (`'lpcm'`).
pub const K_AUDIO_FORMAT_LINEAR_PCM: u32 = u32::from_be_bytes(*b"lpcm");
/// CoreAudio `kAudioFormatOpus` (`'opus'`).
pub const K_AUDIO_FORMAT_OPUS: u32 = u32::from_be_bytes(*b"opus");
/// `kAudioFormatFlagIsSignedInteger` (4) | `kAudioFormatFlagIsPacked` (8).
pub const K_AUDIO_FORMAT_FLAGS_S16_PACKED: u32 = 4 | 8;

/// 48 kHz interleaved stereo signed 16-bit packed PCM format descriptor.
#[must_use]
pub const fn asbd_pcm_s16le_48k_stereo() -> AudioStreamBasicDescription {
    AudioStreamBasicDescription {
        sample_rate: MOBILE_SAMPLE_RATE as f64,
        format_id: K_AUDIO_FORMAT_LINEAR_PCM,
        format_flags: K_AUDIO_FORMAT_FLAGS_S16_PACKED,
        bytes_per_packet: MOBILE_FRAME_BYTES as u32,
        frames_per_packet: 1,
        bytes_per_frame: MOBILE_FRAME_BYTES as u32,
        channels_per_frame: MOBILE_CHANNELS as u32,
        bits_per_channel: 16,
        reserved: 0,
    }
}

/// 48 kHz stereo Opus compressed format descriptor (`frames_per_packet` is `0` for
/// TOC-driven variable frame counts, or `FRAMES as u32` for fixed 5 ms blocks).
#[must_use]
pub const fn asbd_opus_48k_stereo(frames_per_packet: u32) -> AudioStreamBasicDescription {
    AudioStreamBasicDescription {
        sample_rate: MOBILE_SAMPLE_RATE as f64,
        format_id: K_AUDIO_FORMAT_OPUS,
        format_flags: 0,
        bytes_per_packet: 0,
        frames_per_packet,
        bytes_per_frame: 0,
        channels_per_frame: MOBILE_CHANNELS as u32,
        bits_per_channel: 0,
        reserved: 0,
    }
}

/// Build the 19-byte RFC 7845 `OpusHead` (`csd-0`) identification header required by
/// Android `AMediaCodec` (`audio/opus`).
///
/// Layout:
/// - `0..8`: magic `"OpusHead"`
/// - `8`: version (`1`)
/// - `9`: channel count (`2` for stereo)
/// - `10..12`: pre-skip in 48 kHz samples, little-endian `u16`
/// - `12..16`: input sample rate in Hz, little-endian `u32`
/// - `16..18`: output gain in Q7.8 dB, little-endian `i16` (`0`)
/// - `18`: channel mapping family (`0` = mono/stereo RTP)
#[must_use]
pub const fn opus_head_csd0(channels: u8, sample_rate: u32, pre_skip_samples: u16) -> [u8; 19] {
    let pre_skip = pre_skip_samples.to_le_bytes();
    let rate = sample_rate.to_le_bytes();
    [
        b'O',
        b'p',
        b'u',
        b's',
        b'H',
        b'e',
        b'a',
        b'd',
        1,
        channels,
        pre_skip[0],
        pre_skip[1],
        rate[0],
        rate[1],
        rate[2],
        rate[3],
        0,
        0,
        0,
    ]
}

/// Encode an 8-byte little-endian nanosecond duration for Android Opus `csd-1`
/// (pre-skip) or `csd-2` (seek pre-roll).
#[must_use]
pub const fn opus_csd_nanos(ns: u64) -> [u8; 8] {
    ns.to_le_bytes()
}

/// Validate that a raw Opus packet payload is non-empty and bounded to our 5 ms block limit.
#[must_use]
pub const fn validate_opus_packet(data: &[u8]) -> bool {
    !data.is_empty() && data.len() <= MAX_OPUS_PACKET_BYTES
}

/// Validate decoded Android Opus output format matches 48 kHz stereo signed 16-bit PCM.
/// Android `AudioFormat.ENCODING_PCM_16BIT` is `2`.
#[must_use]
pub const fn is_valid_android_pcm_format(sample_rate: i32, channels: i32, encoding: i32) -> bool {
    sample_rate == MOBILE_SAMPLE_RATE as i32 && channels == MOBILE_CHANNELS as i32 && encoding == 2
}

/// Decode a little-endian S16LE byte slice into `dst` without assuming pointer alignment.
/// Returns `true` iff `src.len() == dst.len() * 2`.
pub fn copy_pcm_s16le_bytes(src: &[u8], dst: &mut [i16]) -> bool {
    if src.len() != dst.len() * 2 {
        return false;
    }
    for (out, bytes) in dst.iter_mut().zip(src.as_chunks::<2>().0) {
        *out = i16::from_le_bytes(*bytes);
    }
    true
}

/// Validate Android `AMediaCodecBufferInfo.size` without relying on `out_size` or `info.offset`
/// (whose pointer-bounds semantics are not documented by `NdkMediaCodec.h` through API 35).
/// Returns `Some(len)` iff `size >= 0`, `size` is even (16-bit PCM), and `size <= MAX_DECODED_BYTES`.
#[must_use]
pub const fn validate_android_output_size(size: i32) -> Option<usize> {
    if size < 0 {
        return None;
    }
    let len = size as usize;
    if len.is_multiple_of(2) && len <= MAX_DECODED_BYTES {
        Some(len)
    } else {
        None
    }
}

/// Tracks consecutive non-fatal codec decode failures so a wedged decoder transitions to
/// `OutputFailed` instead of emitting infinite healthy silence.
#[derive(Debug, Clone)]
pub struct DecodeFailureTracker {
    consecutive_failures: usize,
    max_failures: usize,
}

impl DecodeFailureTracker {
    #[must_use]
    pub const fn new(max_failures: usize) -> Self {
        Self {
            consecutive_failures: 0,
            max_failures,
        }
    }

    pub fn record_success(&mut self) {
        self.consecutive_failures = 0;
    }

    pub fn reset(&mut self) {
        self.consecutive_failures = 0;
    }

    #[must_use]
    pub const fn consecutive_failures(&self) -> usize {
        self.consecutive_failures
    }

    /// Record one non-fatal failure; returns `Err` once `consecutive_failures > max_failures`.
    pub fn record_failure(&mut self, context: &str) -> Result<(), String> {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures > self.max_failures {
            return Err(format!(
                "{context}: {} consecutive decode failures (limit {})",
                self.consecutive_failures, self.max_failures
            ));
        }
        Ok(())
    }
}

impl Default for DecodeFailureTracker {
    fn default() -> Self {
        Self::new(MAX_CONSECUTIVE_DECODE_FAILURES)
    }
}

/// Bounded pending decoded PCM queue ordered by presentation timestamp so delayed Android
/// `AMediaCodec` outputs never accumulate unbounded latency.
#[derive(Debug)]
pub struct PendingPcmBuffer {
    blocks: VecDeque<(u64, [i16; SAMPLES])>,
    max_blocks: usize,
    max_age_us: u64,
    dropped_stale: u64,
}

impl PendingPcmBuffer {
    #[must_use]
    pub fn new(max_blocks: usize, max_age_us: u64) -> Self {
        Self {
            blocks: VecDeque::with_capacity(max_blocks.max(1)),
            max_blocks: max_blocks.max(1),
            max_age_us,
            dropped_stale: 0,
        }
    }

    pub fn push(&mut self, pts_us: u64, pcm: [i16; SAMPLES], latest_input_pts_us: u64) -> bool {
        let reference_pts = latest_input_pts_us.max(pts_us);
        while let Some(&(front_pts, _)) = self.blocks.front() {
            if reference_pts.saturating_sub(front_pts) > self.max_age_us {
                let _ = self.blocks.pop_front();
                self.dropped_stale = self.dropped_stale.saturating_add(1);
            } else {
                break;
            }
        }
        if reference_pts.saturating_sub(pts_us) > self.max_age_us {
            self.dropped_stale = self.dropped_stale.saturating_add(1);
            return false;
        }
        self.blocks.push_back((pts_us, pcm));
        while self.blocks.len() > self.max_blocks {
            let _ = self.blocks.pop_front();
            self.dropped_stale = self.dropped_stale.saturating_add(1);
        }
        true
    }

    pub fn pop_fresh(&mut self, latest_input_pts_us: u64) -> Option<[i16; SAMPLES]> {
        while let Some((pts_us, pcm)) = self.blocks.pop_front() {
            if latest_input_pts_us.saturating_sub(pts_us) > self.max_age_us {
                self.dropped_stale = self.dropped_stale.saturating_add(1);
                continue;
            }
            return Some(pcm);
        }
        None
    }

    pub fn clear(&mut self) {
        self.blocks.clear();
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    #[must_use]
    pub const fn dropped_stale(&self) -> u64 {
        self.dropped_stale
    }
}

impl Default for PendingPcmBuffer {
    fn default() -> Self {
        Self::new(MAX_PENDING_DECODED_BLOCKS, MAX_PENDING_AGE_US)
    }
}

/// Platform-independent lifecycle and backpressure state for Android's `AMediaCodec` Opus decoder.
#[derive(Debug)]
pub struct AndroidCodecLifecycle {
    pub has_started_output: bool,
    pub format_valid: bool,
    queued_without_output: usize,
    next_pts_us: u64,
    latest_input_pts_us: u64,
    recreate_count: u64,
    pub pending: PendingPcmBuffer,
    pub failures: DecodeFailureTracker,
}

impl AndroidCodecLifecycle {
    #[must_use]
    pub fn new() -> Self {
        Self {
            has_started_output: false,
            format_valid: true,
            queued_without_output: 0,
            next_pts_us: 0,
            latest_input_pts_us: 0,
            recreate_count: 0,
            pending: PendingPcmBuffer::default(),
            failures: DecodeFailureTracker::default(),
        }
    }

    /// Assign the next monotonically increasing input PTS and track codec warmup depth.
    pub fn record_queued_input(&mut self) -> u64 {
        let pts = self.next_pts_us;
        self.latest_input_pts_us = pts;
        self.next_pts_us = self.next_pts_us.saturating_add(PERIOD_US);
        self.queued_without_output = self.queued_without_output.saturating_add(1);
        pts
    }

    /// Record an `AMEDIACODEC_INFO_OUTPUT_FORMAT_CHANGED` event.
    pub fn record_format_changed(&mut self, valid: bool) {
        self.has_started_output = true;
        self.format_valid = valid;
    }

    /// Record one decoded 5 ms PCM block from `AMediaCodec_dequeueOutputBuffer`.
    /// Does not reset `failures` until `take_output_or_status` actually returns a fresh block.
    pub fn record_output_pcm(&mut self, pts_us: u64, pcm: [i16; SAMPLES]) {
        self.has_started_output = true;
        self.queued_without_output = 0;
        let _ = self.pending.push(pts_us, pcm, self.latest_input_pts_us);
    }

    /// Pop the next fresh PCM block, allow initial warmup grace for 1-2 queued packets before
    /// first output arrives, or count an empty/backpressure tick toward failure.
    pub fn take_output_or_status(
        &mut self,
        input_queued: bool,
    ) -> Result<Option<[i16; SAMPLES]>, String> {
        if let Some(block) = self.pending.pop_fresh(self.latest_input_pts_us) {
            self.failures.record_success();
            return Ok(Some(block));
        }
        if !self.has_started_output
            && input_queued
            && self.queued_without_output <= WARMUP_PACKET_GRACE
        {
            return Ok(None);
        }
        self.failures
            .record_failure("AMediaCodec produced no decoded output")?;
        Ok(None)
    }

    /// Returns `true` when `reset()` must recreate and reconfigure `AMediaCodec` with fresh
    /// `csd-0`/`csd-1`/`csd-2` instead of issuing a bare `AMediaCodec_flush`.
    #[must_use]
    pub const fn needs_recreate_on_reset(&self) -> bool {
        !self.has_started_output
    }

    /// Apply a decoder reset. Returns `true` if the caller must destroy and lazily recreate the
    /// underlying `AMediaCodec` instance so Opus CSD headers are re-supplied.
    pub fn on_reset(&mut self, clear_failures: bool) -> bool {
        self.pending.clear();
        self.queued_without_output = 0;
        if clear_failures {
            self.failures.reset();
        }
        if self.needs_recreate_on_reset() {
            self.has_started_output = false;
            self.format_valid = true;
            self.next_pts_us = 0;
            self.latest_input_pts_us = 0;
            self.recreate_count = self.recreate_count.saturating_add(1);
            true
        } else {
            self.format_valid = true;
            false
        }
    }

    #[must_use]
    pub const fn latest_input_pts_us(&self) -> u64 {
        self.latest_input_pts_us
    }

    #[must_use]
    pub const fn recreate_count(&self) -> u64 {
        self.recreate_count
    }

    #[must_use]
    pub const fn next_pts_us(&self) -> u64 {
        self.next_pts_us
    }
}

impl Default for AndroidCodecLifecycle {
    fn default() -> Self {
        Self::new()
    }
}

/// Active-call handle gate mirroring the Swift `PluggedInSessionCore` and Java
/// `PluggedInViewerSession` lifecycle gates: rejects new callers once stopping begins and blocks
/// teardown until every in-flight caller has returned.
pub struct HandleGate<T> {
    state: Mutex<HandleGateState<T>>,
    idle: Condvar,
}

struct HandleGateState<T> {
    handle: Option<T>,
    in_flight: usize,
    stopping: bool,
}

impl<T> HandleGate<T> {
    pub fn new(handle: Option<T>) -> Self {
        let stopping = handle.is_none();
        Self {
            state: Mutex::new(HandleGateState {
                handle,
                in_flight: 0,
                stopping,
            }),
            idle: Condvar::new(),
        }
    }

    pub fn install(&self, handle: T) {
        let mut st = self.state.lock().unwrap();
        st.handle = Some(handle);
        st.stopping = false;
    }

    pub fn with_active<R>(&self, f: impl FnOnce(&T) -> R) -> Option<R>
    where
        T: Copy,
    {
        let handle = {
            let mut st = self.state.lock().unwrap();
            if st.stopping {
                return None;
            }
            let h = st.handle?;
            st.in_flight += 1;
            h
        };
        struct Guard<'a, U> {
            gate: &'a HandleGate<U>,
        }
        impl<U> Drop for Guard<'_, U> {
            fn drop(&mut self) {
                let mut st = self.gate.state.lock().unwrap();
                st.in_flight -= 1;
                if st.in_flight == 0 {
                    self.gate.idle.notify_all();
                }
            }
        }
        let _guard = Guard { gate: self };
        Some(f(&handle))
    }

    pub fn stop_and_take(&self) -> Option<T> {
        let mut st = self.state.lock().unwrap();
        st.stopping = true;
        while st.in_flight > 0 {
            st = self.idle.wait(st).unwrap();
        }
        st.handle.take()
    }
}

/// Return the number of frames expected for a single mobile playback block.
#[must_use]
pub const fn block_frames() -> usize {
    FRAMES
}

/// Fill an OS audio output buffer from `ring` via an initialised stack scratch buffer so
/// render/data callbacks never construct `&mut [i16]` over uninitialised or misaligned OS memory.
///
/// `usable` is rounded down to a multiple of [`MOBILE_FRAME_BYTES`].
///
/// # Safety
/// `data_ptr` must be non-null and valid for writes of at least `usable` bytes for the duration
/// of this call, and must not alias `ring`.
pub unsafe fn fill_pcm_bytes_from_ring(ring: &Ring, data_ptr: *mut c_void, usable: usize) {
    let aligned_bytes = usable & !(MOBILE_FRAME_BYTES - 1);
    let mut dst = data_ptr.cast::<u8>();
    let mut left = aligned_bytes;
    let mut scratch = [0i16; 512];
    while left >= MOBILE_FRAME_BYTES {
        let chunk_samples = (left / 2).min(scratch.len()) & !1usize;
        let chunk_bytes = chunk_samples * 2;
        ring.pull(&mut scratch[..chunk_samples]);
        // SAFETY: `dst` stays inside `[data_ptr, data_ptr + aligned_bytes)` and never overlaps
        // the stack `scratch` buffer; writing raw bytes requires no prior initialisation or
        // `i16` alignment.
        unsafe {
            ptr::copy_nonoverlapping(scratch.as_ptr().cast::<u8>(), dst, chunk_bytes);
            dst = dst.add(chunk_bytes);
        }
        left -= chunk_bytes;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audio::DeviceClockMetrics;
    use std::mem::MaybeUninit;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    #[test]
    fn asbd_layouts_and_constants_match_coreaudio_abi() {
        assert_eq!(size_of::<AudioStreamBasicDescription>(), 40);
        assert_eq!(align_of::<AudioStreamBasicDescription>(), 8);

        let pcm = asbd_pcm_s16le_48k_stereo();
        assert_eq!(pcm.sample_rate, 48_000.0);
        assert_eq!(pcm.format_id, u32::from_be_bytes(*b"lpcm"));
        assert_eq!(pcm.format_flags, 12);
        assert_eq!(pcm.bytes_per_packet, 4);
        assert_eq!(pcm.frames_per_packet, 1);
        assert_eq!(pcm.bytes_per_frame, 4);
        assert_eq!(pcm.channels_per_frame, 2);
        assert_eq!(pcm.bits_per_channel, 16);
        assert_eq!(pcm.reserved, 0);

        let opus = asbd_opus_48k_stereo(0);
        assert_eq!(opus.sample_rate, 48_000.0);
        assert_eq!(opus.format_id, u32::from_be_bytes(*b"opus"));
        assert_eq!(opus.format_flags, 0);
        assert_eq!(opus.bytes_per_packet, 0);
        assert_eq!(opus.frames_per_packet, 0);
        assert_eq!(opus.bytes_per_frame, 0);
        assert_eq!(opus.channels_per_frame, 2);
        assert_eq!(opus.bits_per_channel, 0);
        assert_eq!(opus.reserved, 0);

        let opus_fixed = asbd_opus_48k_stereo(block_frames() as u32);
        assert_eq!(opus_fixed.frames_per_packet, 240);
    }

    #[test]
    fn opus_head_csd0_and_nanos_match_rfc_7845() {
        let csd0 = opus_head_csd0(MOBILE_CHANNELS, MOBILE_SAMPLE_RATE, 0);
        assert_eq!(csd0.len(), 19);
        assert_eq!(&csd0[..8], b"OpusHead");
        assert_eq!(csd0[8], 1); // version
        assert_eq!(csd0[9], 2); // stereo channels
        assert_eq!(u16::from_le_bytes([csd0[10], csd0[11]]), 0); // pre-skip
        assert_eq!(
            u32::from_le_bytes([csd0[12], csd0[13], csd0[14], csd0[15]]),
            48_000
        );
        assert_eq!(i16::from_le_bytes([csd0[16], csd0[17]]), 0); // output gain
        assert_eq!(csd0[18], 0); // mapping family 0

        let csd0_preskip = opus_head_csd0(2, 48_000, 312);
        assert_eq!(
            u16::from_le_bytes([csd0_preskip[10], csd0_preskip[11]]),
            312
        );

        let csd1 = opus_csd_nanos(0);
        assert_eq!(csd1, 0u64.to_le_bytes());

        let csd2 = opus_csd_nanos(OPUS_SEEK_PREROLL_NS);
        assert_eq!(u64::from_le_bytes(csd2), 80_000_000);
    }

    #[test]
    fn opus_packet_validation_and_android_format_checks() {
        assert!(!validate_opus_packet(&[]));
        assert!(validate_opus_packet(&[0xF8]));
        assert!(validate_opus_packet(&[0x01; MAX_OPUS_PACKET_BYTES]));
        assert!(!validate_opus_packet(&[0x01; MAX_OPUS_PACKET_BYTES + 1]));

        assert!(is_valid_android_pcm_format(48_000, 2, 2));
        assert!(!is_valid_android_pcm_format(44_100, 2, 2));
        assert!(!is_valid_android_pcm_format(48_000, 1, 2));
        assert!(!is_valid_android_pcm_format(48_000, 2, 4)); // float
    }

    #[test]
    fn fill_pcm_bytes_from_ring_handles_uninit_aligned_and_unaligned_buffers() {
        let silenced = Arc::new(AtomicBool::new(false));
        let metrics = Arc::new(DeviceClockMetrics::new());
        let ring = Ring::with_controls(silenced, metrics);
        for _ in 0..4 {
            assert!(ring.push(&[0x1357i16; SAMPLES]));
        }

        // Aligned uninitialised destination with exact block size.
        let mut aligned = vec![MaybeUninit::<u8>::uninit(); MOBILE_BLOCK_BYTES];
        // SAFETY: `aligned` owns `MOBILE_BLOCK_BYTES` writable bytes.
        unsafe { fill_pcm_bytes_from_ring(&ring, aligned.as_mut_ptr().cast(), MOBILE_BLOCK_BYTES) };
        let bytes: Vec<u8> = aligned
            .into_iter()
            // SAFETY: `fill_pcm_bytes_from_ring` initialised every byte.
            .map(|b| unsafe { b.assume_init() })
            .collect();
        for pair in bytes.as_chunks::<2>().0 {
            assert_eq!(i16::from_le_bytes(*pair), 0x1357);
        }

        // Unaligned uninitialised destination (odd address) with trailing odd bytes ignored.
        let mut raw = vec![MaybeUninit::<u8>::uninit(); MOBILE_BLOCK_BYTES + 3];
        // SAFETY: `raw[1..1 + MOBILE_BLOCK_BYTES + 2]` is writable; trailing 2 bytes are ignored
        // by rounding down to a multiple of `MOBILE_FRAME_BYTES` (4).
        unsafe {
            fill_pcm_bytes_from_ring(
                &ring,
                raw.as_mut_ptr().add(1).cast(),
                MOBILE_BLOCK_BYTES + 2,
            );
        }
        let unaligned: Vec<u8> = raw
            .into_iter()
            .skip(1)
            .take(MOBILE_BLOCK_BYTES)
            // SAFETY: `fill_pcm_bytes_from_ring` initialised `MOBILE_BLOCK_BYTES` bytes.
            .map(|b| unsafe { b.assume_init() })
            .collect();
        for pair in unaligned.as_chunks::<2>().0 {
            assert_eq!(i16::from_le_bytes(*pair), 0x1357);
        }
    }

    #[test]
    fn copy_pcm_s16le_bytes_checks_length_and_decodes_endianness() {
        let src = [0x01u8, 0x00, 0xFF, 0xFF, 0x00, 0x80, 0xFF, 0x7F];
        let mut dst = [0i16; 4];
        assert!(copy_pcm_s16le_bytes(&src, &mut dst));
        assert_eq!(dst, [1, -1, i16::MIN, i16::MAX]);
        assert!(!copy_pcm_s16le_bytes(&src[..6], &mut dst));
    }

    #[test]
    fn android_output_size_validation_ignores_offset_and_bounds_reads() {
        assert_eq!(validate_android_output_size(-1), None);
        assert_eq!(validate_android_output_size(0), Some(0));
        assert_eq!(validate_android_output_size(959), None); // odd byte count
        assert_eq!(
            validate_android_output_size(MOBILE_BLOCK_BYTES as i32),
            Some(MOBILE_BLOCK_BYTES)
        );
        assert_eq!(
            validate_android_output_size(MAX_DECODED_BYTES as i32),
            Some(MAX_DECODED_BYTES)
        );
        assert_eq!(
            validate_android_output_size(MAX_DECODED_BYTES as i32 + 2),
            None
        );
    }

    #[test]
    fn delayed_output_backpressure_drain_bounds_backlog_and_fails_persistent_errors() {
        let mut life = AndroidCodecLifecycle::new();

        // First 2 queued packets produce no output yet (codec warmup): no error, no failure count.
        let p0 = life.record_queued_input();
        let p1 = life.record_queued_input();
        assert_eq!((p0, p1), (0, PERIOD_US));
        assert!(life.take_output_or_status(true).unwrap().is_none());
        assert!(life.take_output_or_status(true).unwrap().is_none());
        assert_eq!(life.failures.consecutive_failures(), 0);

        // Input 2 queued (backpressure could reject subsequent inputs), then drain emits 3 blocks.
        let p2 = life.record_queued_input();
        assert_eq!(p2, 2 * PERIOD_US);
        life.record_output_pcm(p0, [100; SAMPLES]);
        life.record_output_pcm(p1, [200; SAMPLES]);
        life.record_output_pcm(p2, [300; SAMPLES]);
        // Queue is bounded to MAX_PENDING_DECODED_BLOCKS (2), dropping stale p0.
        assert_eq!(life.pending.len(), MAX_PENDING_DECODED_BLOCKS);
        assert_eq!(life.pending.dropped_stale(), 1);
        assert!(life.has_started_output);

        // Even when dequeueInputBuffer fails (input_queued == false), pending drained output plays.
        let out1 = life.take_output_or_status(false).unwrap().unwrap();
        let out2 = life.take_output_or_status(false).unwrap().unwrap();
        assert_eq!(out1[0], 200);
        assert_eq!(out2[0], 300);
        assert_eq!(life.failures.consecutive_failures(), 0);

        // Persistent empty/failed ticks tolerate up to MAX_CONSECUTIVE_DECODE_FAILURES then Err.
        for expected in 1..=MAX_CONSECUTIVE_DECODE_FAILURES {
            assert!(life.take_output_or_status(false).unwrap().is_none());
            assert_eq!(life.failures.consecutive_failures(), expected);
        }
        assert!(life.take_output_or_status(false).is_err());

        // A single valid decoded block resets the failure counter once returned fresh.
        let mut life2 = AndroidCodecLifecycle::new();
        life2.record_format_changed(true);
        for _ in 0..MAX_CONSECUTIVE_DECODE_FAILURES {
            assert!(life2.take_output_or_status(true).unwrap().is_none());
        }
        life2.record_output_pcm(0, [42; SAMPLES]);
        assert_eq!(life2.take_output_or_status(false).unwrap().unwrap()[0], 42);
        assert_eq!(life2.failures.consecutive_failures(), 0);
    }

    #[test]
    fn pre_input_drain_block_expiring_after_queue_still_counts_as_failure() {
        let mut life = AndroidCodecLifecycle::new();
        // Advance latest_input_pts_us to 10 ms (p2 = 10_000).
        let _p0 = life.record_queued_input(); // 0
        let _p1 = life.record_queued_input(); // 5_000
        let _p2 = life.record_queued_input(); // 10_000
        life.record_format_changed(true);

        // Repeat the exact pre-input drain -> queue -> pop_fresh sequence where each drained
        // block is exactly MAX_PENDING_AGE_US (10 ms) old before queuing, then becomes 15 ms old
        // once the next input is queued and is discarded by pop_fresh.
        for expected in 1..=MAX_CONSECUTIVE_DECODE_FAILURES {
            let boundary_pts = life
                .latest_input_pts_us()
                .saturating_sub(MAX_PENDING_AGE_US);
            life.record_output_pcm(boundary_pts, [11; SAMPLES]);
            let _ = life.record_queued_input();
            assert!(life.take_output_or_status(true).unwrap().is_none());
            assert_eq!(life.failures.consecutive_failures(), expected);
        }
        let boundary_pts = life
            .latest_input_pts_us()
            .saturating_sub(MAX_PENDING_AGE_US);
        life.record_output_pcm(boundary_pts, [11; SAMPLES]);
        let _ = life.record_queued_input();
        assert!(life.take_output_or_status(true).is_err());
    }

    #[test]
    fn backpressure_without_input_queued_fails_bounded_before_first_output() {
        for queued in 0..=WARMUP_PACKET_GRACE {
            let mut life = AndroidCodecLifecycle::new();
            for _ in 0..queued {
                let _ = life.record_queued_input();
                // Queued packet gets initial warmup grace.
                assert!(life.take_output_or_status(true).unwrap().is_none());
            }
            assert_eq!(life.failures.consecutive_failures(), 0);
            for expected in 1..=MAX_CONSECUTIVE_DECODE_FAILURES {
                assert!(life.take_output_or_status(false).unwrap().is_none());
                assert_eq!(life.failures.consecutive_failures(), expected);
            }
            assert!(life.take_output_or_status(false).is_err());
        }
    }

    #[test]
    fn pending_pcm_buffer_discards_stale_block_even_when_queue_is_empty() {
        let mut buf = PendingPcmBuffer::default();
        assert!(buf.is_empty());
        let latest_pts = MAX_PENDING_AGE_US + PERIOD_US;
        // Delayed block older than MAX_PENDING_AGE_US is rejected even into an empty queue.
        assert!(!buf.push(0, [99; SAMPLES], latest_pts));
        assert!(buf.is_empty());
        assert_eq!(buf.dropped_stale(), 1);
        assert!(buf.pop_fresh(latest_pts).is_none());

        // Block at exact boundary is accepted, then discarded by pop_fresh once latest advances.
        assert!(buf.push(PERIOD_US, [55; SAMPLES], latest_pts));
        assert_eq!(buf.len(), 1);
        assert!(buf.pop_fresh(latest_pts + PERIOD_US).is_none());
        assert_eq!(buf.dropped_stale(), 2);
    }

    #[test]
    fn cancel_before_first_audio_recreates_decoder_and_later_audio_flushes_cleanly() {
        let mut life = AndroidCodecLifecycle::new();
        // Queue a packet before any output or format change, then cancel/reset.
        assert_eq!(life.record_queued_input(), 0);
        assert!(life.on_reset(true));
        assert_eq!(life.recreate_count(), 1);
        assert_eq!(life.next_pts_us(), 0);
        assert!(!life.has_started_output);

        // Subsequent stream decodes cleanly after recreation.
        let pts = life.record_queued_input();
        assert_eq!(pts, 0);
        life.record_format_changed(true);
        life.record_output_pcm(pts, [777; SAMPLES]);
        assert_eq!(life.take_output_or_status(true).unwrap().unwrap()[0], 777);

        // Once output has started, reset flushes instead of recreating the codec.
        assert!(!life.on_reset(true));
        assert_eq!(life.recreate_count(), 1);
        assert!(life.pending.is_empty());
    }

    #[test]
    fn handle_gate_blocks_teardown_until_in_flight_calls_finish_and_rejects_new_callers() {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::thread;
        use std::time::Duration;

        let gate = std::sync::Arc::new(HandleGate::new(Some(99usize)));
        let entered = std::sync::Arc::new(Barrier::new(5));
        let release = std::sync::Arc::new(Barrier::new(5));
        let stopped_flag = std::sync::Arc::new(AtomicBool::new(false));
        let completed = std::sync::Arc::new(AtomicUsize::new(0));

        let mut workers = Vec::new();
        for _ in 0..4 {
            let g = std::sync::Arc::clone(&gate);
            let e = std::sync::Arc::clone(&entered);
            let r = std::sync::Arc::clone(&release);
            let sf = std::sync::Arc::clone(&stopped_flag);
            let c = std::sync::Arc::clone(&completed);
            workers.push(thread::spawn(move || {
                let res = g.with_active(|&h| {
                    assert_eq!(h, 99);
                    e.wait();
                    r.wait();
                    assert!(!sf.load(Ordering::Acquire));
                    c.fetch_add(1, Ordering::AcqRel);
                    h
                });
                assert_eq!(res, Some(99));
            }));
        }

        entered.wait();
        let g_stop = std::sync::Arc::clone(&gate);
        let sf_stop = std::sync::Arc::clone(&stopped_flag);
        let c_stop = std::sync::Arc::clone(&completed);
        let stopper = thread::spawn(move || {
            let h = g_stop.stop_and_take();
            sf_stop.store(true, Ordering::Release);
            assert_eq!(h, Some(99));
            assert_eq!(c_stop.load(Ordering::Acquire), 4);
        });

        // Give the stopper thread a moment to set `stopping = true` and park on Condvar.
        thread::sleep(Duration::from_millis(15));
        assert!(gate.with_active(|&h| h).is_none());
        assert!(!stopped_flag.load(Ordering::Acquire));

        release.wait();
        for w in workers {
            w.join().unwrap();
        }
        stopper.join().unwrap();
        assert!(stopped_flag.load(Ordering::Acquire));
        assert!(gate.with_active(|&h| h).is_none());
    }
}
