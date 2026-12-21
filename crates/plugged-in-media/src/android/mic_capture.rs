//! Android viewer microphone capture backed by `AAudio` (`minSdk = 30`) with
//! `AAUDIO_INPUT_PRESET_VOICE_COMMUNICATION` for platform hardware AEC, AGC,
//! noise suppression, and `privacySensitive` routing.

use super::audio_output::{
    AAudio_createStreamBuilder, AAudioStream, AAudioStream_close, AAudioStream_requestStart,
    AAudioStream_requestStop, AAudioStreamBuilder, AAudioStreamBuilder_delete,
    AAudioStreamBuilder_openStream, AAudioStreamBuilder_setChannelCount,
    AAudioStreamBuilder_setDataCallback, AAudioStreamBuilder_setDirection,
    AAudioStreamBuilder_setErrorCallback, AAudioStreamBuilder_setFormat,
    AAudioStreamBuilder_setPerformanceMode, AAudioStreamBuilder_setSampleRate,
    AAudioStreamBuilder_setSharingMode, AMEDIAFORMAT_KEY_CHANNEL_COUNT, AMEDIAFORMAT_KEY_MIME,
    AMEDIAFORMAT_KEY_SAMPLE_RATE, AMediaCodec, AMediaCodec_configure, AMediaCodec_delete,
    AMediaCodec_dequeueInputBuffer, AMediaCodec_dequeueOutputBuffer, AMediaCodec_flush,
    AMediaCodec_getInputBuffer, AMediaCodec_getOutputBuffer, AMediaCodec_queueInputBuffer,
    AMediaCodec_releaseOutputBuffer, AMediaCodec_start, AMediaCodec_stop, AMediaCodecBufferInfo,
    AMediaFormat, AMediaFormat_delete, AMediaFormat_new, AMediaFormat_setInt32,
    AMediaFormat_setString,
};
use crate::audio::{MIC_PCM_BYTES, MIC_SAMPLES};
use crate::audio_output::mic_capture_ring::{MicCaptureRing, monotonic_us_to_instant};
use crate::audio_output::mobile::{
    ANDROID_MIC_ENCODER_WARMUP_TICKS, AndroidOpusEncoderState, opus_toc_frame_samples_48k,
};
use std::collections::VecDeque;
use std::ffi::{CStr, c_char, c_void};
use std::ptr::{self, NonNull};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const SAMPLE_RATE: i32 = 48_000;
const CHANNELS: i32 = 1;
const FRAME_BYTES: usize = 2; // Mono signed 16-bit PCM.
const POP_BUF_LEN: usize = 1_024;
const STACK_SCRATCH_SAMPLES: usize = 512;

// `<aaudio/AAudio.h>` constants (verified against NDK 27.1 headers).
const AAUDIO_OK: i32 = 0;
const AAUDIO_DIRECTION_INPUT: i32 = 1;
const AAUDIO_FORMAT_PCM_I16: i32 = 1;
const AAUDIO_SHARING_MODE_SHARED: i32 = 1;
const AAUDIO_PERFORMANCE_MODE_LOW_LATENCY: i32 = 12;
const AAUDIO_INPUT_PRESET_VOICE_COMMUNICATION: i32 = 7;
const AAUDIO_CALLBACK_RESULT_CONTINUE: i32 = 0;
const AAUDIO_CALLBACK_RESULT_STOP: i32 = 1;

#[link(name = "aaudio")]
unsafe extern "C" {
    fn AAudioStreamBuilder_setInputPreset(builder: *mut AAudioStreamBuilder, preset: i32);
}

struct StreamBuilderGuard(NonNull<AAudioStreamBuilder>);

impl Drop for StreamBuilderGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` came from `AAudio_createStreamBuilder` and is deleted exactly once.
        unsafe {
            let _ = AAudioStreamBuilder_delete(self.0.as_ptr());
        }
    }
}

struct CallbackState {
    ring: Arc<MicCaptureRing>,
    device_failed: AtomicBool,
    last_error: AtomicI32,
}

unsafe extern "C" fn aaudio_input_data_cb(
    _stream: *mut AAudioStream,
    user_data: *mut c_void,
    audio_data: *mut c_void,
    num_frames: i32,
) -> i32 {
    if user_data.is_null() {
        return AAUDIO_CALLBACK_RESULT_STOP;
    }
    if audio_data.is_null() || num_frames <= 0 {
        return AAUDIO_CALLBACK_RESULT_CONTINUE;
    }
    // SAFETY: `user_data` is a live `Box<CallbackState>` owned by `AndroidMicCapture` until
    // after `AAudioStream_requestStop` and `AAudioStream_close` succeed.
    let state = unsafe { &*user_data.cast::<CallbackState>() };
    if state.device_failed.load(Ordering::Acquire) {
        return AAUDIO_CALLBACK_RESULT_STOP;
    }
    let now_us = crate::now_monotonic_us();
    let mut src = audio_data.cast::<u8>();
    let mut remaining = num_frames as usize;
    let mut scratch = [0i16; STACK_SCRATCH_SAMPLES];
    while remaining > 0 {
        let take = remaining.min(STACK_SCRATCH_SAMPLES);
        let byte_len = take * FRAME_BYTES;
        // SAFETY: AAudio guarantees `audio_data` is readable for `num_frames * FRAME_BYTES`
        // bytes for the callback duration. Copying into an initialised stack `[i16; 512]`
        // avoids creating `&[i16]` from potentially unaligned OS pointers.
        unsafe {
            ptr::copy_nonoverlapping(src, scratch.as_mut_ptr().cast::<u8>(), byte_len);
            src = src.add(byte_len);
        }
        let remaining_after = remaining - take;
        let slice_end_us =
            crate::audio_output::mobile::slice_end_timestamp_us(now_us, remaining_after);
        state.ring.push(&scratch[..take], slice_end_us);
        remaining = remaining_after;
    }
    AAUDIO_CALLBACK_RESULT_CONTINUE
}

unsafe extern "C" fn aaudio_input_error_cb(
    _stream: *mut AAudioStream,
    user_data: *mut c_void,
    error: i32,
) {
    if user_data.is_null() {
        return;
    }
    // SAFETY: `user_data` is a live `Box<CallbackState>` until after `AAudioStream_close`.
    // Only lock-free atomic stores run here (zero blocking AAudio calls).
    let state = unsafe { &*user_data.cast::<CallbackState>() };
    state.last_error.store(error, Ordering::Release);
    state.device_failed.store(true, Ordering::Release);
}

/// Live Android `AAudio` voice-communication microphone capture handle (`48 kHz` mono S16LE).
/// Dropping immediately calls `requestStop` + `close` so Android clears the mic privacy dot.
pub struct AndroidMicCapture {
    stream: *mut AAudioStream,
    callback_state: *mut CallbackState,
    ring: Arc<MicCaptureRing>,
    origin_us: u64,
    origin_instant: Instant,
    running: bool,
}

// SAFETY: Exclusively owned by a single capture worker thread. AAudio callbacks access only
// lock-free atomics inside `MicCaptureRing` and `CallbackState` until synchronous close.
unsafe impl Send for AndroidMicCapture {}

impl AndroidMicCapture {
    /// Open and start an `AAudio` input stream with `VOICE_COMMUNICATION` preset (hardware AEC).
    pub fn open() -> Result<Self, String> {
        let origin_us = crate::now_monotonic_us();
        let origin_instant = Instant::now();

        let mut raw_builder: *mut AAudioStreamBuilder = ptr::null_mut();
        // SAFETY: Create stream builder wrapped in RAII guard.
        let brc = unsafe { AAudio_createStreamBuilder(&mut raw_builder) };
        if brc != AAUDIO_OK {
            return Err(format!("AAudio_createStreamBuilder failed ({brc})"));
        }
        let builder = StreamBuilderGuard(
            NonNull::new(raw_builder)
                .ok_or_else(|| "AAudio_createStreamBuilder returned null".to_owned())?,
        );

        let ring = Arc::new(MicCaptureRing::new());
        let callback_state = Box::into_raw(Box::new(CallbackState {
            ring: Arc::clone(&ring),
            device_failed: AtomicBool::new(false),
            last_error: AtomicI32::new(0),
        }));

        let mut capture = Self {
            stream: ptr::null_mut(),
            callback_state,
            ring,
            origin_us,
            origin_instant,
            running: false,
        };

        // SAFETY: Configure 48 kHz mono S16LE low-latency shared VOICE_COMMUNICATION input.
        // Any early return runs `Drop`, freeing `callback_state` only when `stream` is null
        // or after `AAudioStream_close` succeeds.
        unsafe {
            AAudioStreamBuilder_setDirection(builder.0.as_ptr(), AAUDIO_DIRECTION_INPUT);
            AAudioStreamBuilder_setInputPreset(
                builder.0.as_ptr(),
                AAUDIO_INPUT_PRESET_VOICE_COMMUNICATION,
            );
            AAudioStreamBuilder_setSampleRate(builder.0.as_ptr(), SAMPLE_RATE);
            AAudioStreamBuilder_setChannelCount(builder.0.as_ptr(), CHANNELS);
            AAudioStreamBuilder_setFormat(builder.0.as_ptr(), AAUDIO_FORMAT_PCM_I16);
            AAudioStreamBuilder_setPerformanceMode(
                builder.0.as_ptr(),
                AAUDIO_PERFORMANCE_MODE_LOW_LATENCY,
            );
            AAudioStreamBuilder_setSharingMode(builder.0.as_ptr(), AAUDIO_SHARING_MODE_SHARED);
            AAudioStreamBuilder_setDataCallback(
                builder.0.as_ptr(),
                Some(aaudio_input_data_cb),
                capture.callback_state.cast(),
            );
            AAudioStreamBuilder_setErrorCallback(
                builder.0.as_ptr(),
                Some(aaudio_input_error_cb),
                capture.callback_state.cast(),
            );
            let open_rc = AAudioStreamBuilder_openStream(builder.0.as_ptr(), &mut capture.stream);
            if open_rc != AAUDIO_OK || capture.stream.is_null() {
                capture.stream = ptr::null_mut();
                return Err(format!(
                    "AAudioStreamBuilder_openStream(input) failed ({open_rc})"
                ));
            }
            let start_rc = AAudioStream_requestStart(capture.stream);
            if start_rc != AAUDIO_OK {
                return Err(format!(
                    "AAudioStream_requestStart(input) failed ({start_rc})"
                ));
            }
            capture.running = true;
        }
        Ok(capture)
    }

    /// Check whether the `AAudio` input stream remains healthy.
    pub fn check_healthy(&self) -> Result<(), String> {
        if self.callback_state.is_null() {
            return Err("AAudio mic capture state unavailable".into());
        }
        // SAFETY: `callback_state` stays live until after `AAudioStream_close` succeeds.
        let state = unsafe { &*self.callback_state };
        if state.device_failed.load(Ordering::Acquire) {
            let code = state.last_error.load(Ordering::Acquire);
            return Err(format!("AAudio input stream failed ({code})"));
        }
        Ok(())
    }

    /// Poll up to `timeout` for the next captured mono PCM chunk from the lock-free ring.
    pub fn poll_chunk(&mut self, timeout: Duration) -> Result<Option<(Vec<i16>, Instant)>, String> {
        self.check_healthy()?;
        let deadline = Instant::now() + timeout;
        let mut buf = [0i16; POP_BUF_LEN];
        loop {
            let (n, ts_us) = self.ring.pop(&mut buf);
            if n > 0 {
                let now = Instant::now();
                let captured_at =
                    monotonic_us_to_instant(ts_us, self.origin_us, self.origin_instant, now);
                return Ok(Some((buf[..n].to_vec(), captured_at)));
            }
            self.check_healthy()?;
            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            thread::sleep(Duration::from_millis(1).min(deadline.saturating_duration_since(now)));
        }
    }
}

impl Drop for AndroidMicCapture {
    fn drop(&mut self) {
        // SAFETY: Strict teardown order: `requestStop` -> `close` -> free `callback_state`.
        // If `AAudioStream_close` fails, leak `callback_state` so the OS can never dangle.
        unsafe {
            let close_rc = if !self.stream.is_null() {
                if self.running {
                    let _ = AAudioStream_requestStop(self.stream);
                    self.running = false;
                }
                let rc = AAudioStream_close(self.stream);
                self.stream = ptr::null_mut();
                rc
            } else {
                AAUDIO_OK
            };
            if close_rc == AAUDIO_OK && !self.callback_state.is_null() {
                drop(Box::from_raw(self.callback_state));
                self.callback_state = ptr::null_mut();
            }
        }
    }
}

// --- Optional Android NDK `AMediaCodec` mono 48 kHz Opus encoder ---

const AMEDIA_OK: i32 = 0;
const AMEDIACODEC_CONFIGURE_FLAG_ENCODE: u32 = 1;
const AMEDIACODEC_INFO_OUTPUT_BUFFERS_CHANGED: isize = -3;
const AMEDIACODEC_INFO_OUTPUT_FORMAT_CHANGED: isize = -2;
const AMEDIACODEC_INFO_TRY_AGAIN_LATER: isize = -1;
const MIME_OPUS: &CStr = c"audio/opus";
const INPUT_TIMEOUT_US: i64 = 2_000;
const OUTPUT_TIMEOUT_US: i64 = 2_000;
const MAX_DRAIN_ITERS: usize = 4;

#[link(name = "mediandk")]
unsafe extern "C" {
    static AMEDIAFORMAT_KEY_BIT_RATE: *const c_char;
    fn AMediaCodec_createEncoderByType(mime_type: *const c_char) -> *mut AMediaCodec;
}

struct MediaFormatGuard(NonNull<AMediaFormat>);

impl Drop for MediaFormatGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` was returned by `AMediaFormat_new`.
        unsafe {
            let _ = AMediaFormat_delete(self.0.as_ptr());
        }
    }
}

/// 48 kHz mono Opus encoder backed by Android NDK `AMediaCodec` (`audio/opus`).
/// Returns a clean error on devices whose MediaCodec build does not provide an Opus encoder.
pub struct AndroidMonoOpusEncoder {
    codec: Option<NonNull<AMediaCodec>>,
    started: bool,
    state: AndroidOpusEncoderState,
    ready_outputs: VecDeque<(Vec<u8>, Instant)>,
}

// SAFETY: Exclusively owned by a single capture worker thread.
unsafe impl Send for AndroidMonoOpusEncoder {}

impl AndroidMonoOpusEncoder {
    /// Create and start an `AMediaCodec` 48 kHz mono Opus encoder (32 kbps).
    pub fn new() -> Result<Self, String> {
        // SAFETY: Create platform `audio/opus` encoder via NDK `libmediandk`.
        let raw_codec = unsafe { AMediaCodec_createEncoderByType(MIME_OPUS.as_ptr()) };
        let codec = NonNull::new(raw_codec)
            .ok_or_else(|| "AMediaCodec audio/opus encoder unavailable".to_owned())?;
        let mut encoder = Self {
            codec: Some(codec),
            started: false,
            state: AndroidOpusEncoderState::new(),
            ready_outputs: VecDeque::new(),
        };
        // SAFETY: Configure 48 kHz mono 32 kbps Opus encoder with RAII format guard.
        let raw_fmt = unsafe { AMediaFormat_new() };
        let Some(fmt_nn) = NonNull::new(raw_fmt) else {
            encoder.destroy();
            return Err("AMediaFormat_new failed".to_owned());
        };
        let fmt = MediaFormatGuard(fmt_nn);
        // SAFETY: All NDK key statics are valid C strings.
        let init_res = unsafe {
            AMediaFormat_setString(fmt.0.as_ptr(), AMEDIAFORMAT_KEY_MIME, MIME_OPUS.as_ptr());
            AMediaFormat_setInt32(fmt.0.as_ptr(), AMEDIAFORMAT_KEY_SAMPLE_RATE, SAMPLE_RATE);
            AMediaFormat_setInt32(fmt.0.as_ptr(), AMEDIAFORMAT_KEY_CHANNEL_COUNT, CHANNELS);
            AMediaFormat_setInt32(fmt.0.as_ptr(), AMEDIAFORMAT_KEY_BIT_RATE, 32_000);
            let cfg_rc = AMediaCodec_configure(
                codec.as_ptr(),
                fmt.0.as_ptr(),
                ptr::null_mut(),
                ptr::null_mut(),
                AMEDIACODEC_CONFIGURE_FLAG_ENCODE,
            );
            if cfg_rc != AMEDIA_OK {
                Err(format!(
                    "AMediaCodec_configure(audio/opus encoder) failed ({cfg_rc})"
                ))
            } else {
                let start_rc = AMediaCodec_start(codec.as_ptr());
                if start_rc != AMEDIA_OK {
                    Err(format!(
                        "AMediaCodec_start(audio/opus encoder) failed ({start_rc})"
                    ))
                } else {
                    Ok(())
                }
            }
        };
        if let Err(err) = init_res {
            encoder.destroy();
            return Err(err);
        }
        encoder.started = true;
        Ok(encoder)
    }

    fn destroy(&mut self) {
        if let Some(codec) = self.codec.take() {
            // SAFETY: Sole owner stops (if started) and deletes `AMediaCodec`.
            unsafe {
                if self.started {
                    let _ = AMediaCodec_stop(codec.as_ptr());
                    self.started = false;
                }
                let _ = AMediaCodec_delete(codec.as_ptr());
            }
        } else {
            self.started = false;
        }
        self.ready_outputs.clear();
        self.state.reset();
    }

    /// Flush encoder state between mute/resume epochs.
    pub fn reset(&mut self) {
        if self.started
            && let Some(codec) = self.codec
        {
            // SAFETY: Sole owner flushes the live encoder.
            let _ = unsafe { AMediaCodec_flush(codec.as_ptr()) };
        }
        self.ready_outputs.clear();
        self.state.reset();
    }

    fn drain_available(&mut self, first_timeout_us: i64) -> Result<(), String> {
        let codec = self
            .codec
            .ok_or_else(|| "AMediaCodec audio/opus encoder closed".to_owned())?;
        for iter in 0..MAX_DRAIN_ITERS {
            let timeout_us = if iter == 0 { first_timeout_us } else { 0 };
            let mut info = AMediaCodecBufferInfo::default();
            // SAFETY: Drain encoded Opus output packet.
            let out_idx =
                unsafe { AMediaCodec_dequeueOutputBuffer(codec.as_ptr(), &mut info, timeout_us) };
            match out_idx {
                AMEDIACODEC_INFO_TRY_AGAIN_LATER => break,
                AMEDIACODEC_INFO_OUTPUT_FORMAT_CHANGED
                | AMEDIACODEC_INFO_OUTPUT_BUFFERS_CHANGED => continue,
                idx if idx < 0 => {
                    return Err(format!("AMediaCodec_dequeueOutputBuffer failed ({idx})"));
                }
                idx => {
                    let mut out_size = 0usize;
                    // SAFETY: `idx >= 0` is owned until `releaseOutputBuffer`.
                    let out_ptr = unsafe {
                        AMediaCodec_getOutputBuffer(codec.as_ptr(), idx as usize, &mut out_size)
                    };
                    let copy_res = if info.size < 0 {
                        Err(format!(
                            "AMediaCodec audio/opus encoder negative output size {}",
                            info.size
                        ))
                    } else if info.size as usize > MIC_PCM_BYTES {
                        Err(format!(
                            "AMediaCodec audio/opus encoder output {} exceeds limit {MIC_PCM_BYTES}",
                            info.size
                        ))
                    } else if out_ptr.is_null() && info.size > 0 {
                        Err("AMediaCodec_getOutputBuffer returned null".to_owned())
                    } else if info.size == 0 {
                        Ok(Vec::new())
                    } else {
                        let n = info.size as usize;
                        let mut buf = vec![0u8; n];
                        // SAFETY: `out_ptr` is valid for `n` bytes until `releaseOutputBuffer`.
                        unsafe {
                            ptr::copy_nonoverlapping(out_ptr, buf.as_mut_ptr(), n);
                        }
                        Ok(buf)
                    };
                    // SAFETY: Always release every dequeued output buffer before returning.
                    let _ = unsafe {
                        AMediaCodec_releaseOutputBuffer(codec.as_ptr(), idx as usize, false)
                    };
                    let payload = copy_res?;
                    if let Some((len, captured_at)) = self.state.process_output(
                        info.flags,
                        info.size,
                        info.presentation_time_us,
                        &payload,
                        MIC_PCM_BYTES,
                    )? {
                        self.ready_outputs
                            .push_back((payload[..len].to_vec(), captured_at));
                    }
                }
            }
        }
        Ok(())
    }

    fn take_ready(&mut self, out: &mut [u8; MIC_PCM_BYTES]) -> Option<(usize, Instant)> {
        let (pkt, captured_at) = self.ready_outputs.pop_front()?;
        out[..pkt.len()].copy_from_slice(&pkt);
        Some((pkt.len(), captured_at))
    }

    fn try_queue_input(
        &mut self,
        pcm: &[i16; MIC_SAMPLES],
        captured_at: Instant,
    ) -> Result<bool, String> {
        let codec = self
            .codec
            .ok_or_else(|| "AMediaCodec audio/opus encoder closed".to_owned())?;
        // SAFETY: `codec` is live and started.
        let in_idx = unsafe { AMediaCodec_dequeueInputBuffer(codec.as_ptr(), INPUT_TIMEOUT_US) };
        if in_idx == AMEDIACODEC_INFO_TRY_AGAIN_LATER {
            return Ok(false);
        }
        if in_idx < 0 {
            return Err(format!("AMediaCodec_dequeueInputBuffer failed ({in_idx})"));
        }
        let mut cap = 0usize;
        // SAFETY: `in_idx >= 0` came from `dequeueInputBuffer`.
        let in_buf =
            unsafe { AMediaCodec_getInputBuffer(codec.as_ptr(), in_idx as usize, &mut cap) };
        if in_buf.is_null() || cap < MIC_PCM_BYTES {
            // SAFETY: Release unused buffer cleanly before returning an explicit error.
            let _ = unsafe {
                AMediaCodec_queueInputBuffer(codec.as_ptr(), in_idx as usize, 0, 0, 0, 0)
            };
            return Err(format!(
                "AMediaCodec input buffer too small ({cap} < {MIC_PCM_BYTES})"
            ));
        }
        let mut raw = [0u8; MIC_PCM_BYTES];
        for (dst, &s) in raw.as_chunks_mut::<2>().0.iter_mut().zip(pcm.iter()) {
            *dst = s.to_le_bytes();
        }
        let pts = self.state.record_input(captured_at);
        // SAFETY: `in_buf` is writable for `cap >= MIC_PCM_BYTES` bytes.
        let qrc = unsafe {
            ptr::copy_nonoverlapping(raw.as_ptr(), in_buf, MIC_PCM_BYTES);
            AMediaCodec_queueInputBuffer(codec.as_ptr(), in_idx as usize, 0, MIC_PCM_BYTES, pts, 0)
        };
        if qrc != AMEDIA_OK {
            return Err(format!("AMediaCodec_queueInputBuffer failed ({qrc})"));
        }
        Ok(true)
    }

    /// Encode one 5 ms 48 kHz mono PCM block captured at `captured_at`.
    /// Drains available outputs both before and after queuing input, skips codec-config
    /// buffers, validates exact 240-sample (5 ms) Opus TOC duration, and preserves the
    /// input capture [`Instant`] matched by presentation timestamp.
    pub fn encode_timed(
        &mut self,
        pcm: &[i16; MIC_SAMPLES],
        captured_at: Instant,
        out: &mut [u8; MIC_PCM_BYTES],
    ) -> Result<Option<(usize, Instant)>, String> {
        // Drain before input so full output queues never deadlock dequeueInputBuffer.
        self.drain_available(0)?;

        let mut input_queued = self.try_queue_input(pcm, captured_at)?;
        if !input_queued {
            // Drain again and retry once when input backpressure clears.
            self.drain_available(OUTPUT_TIMEOUT_US)?;
            input_queued = self.try_queue_input(pcm, captured_at)?;
        }

        self.drain_available(OUTPUT_TIMEOUT_US)?;

        if let Some(ready) = self.take_ready(out) {
            return Ok(Some(ready));
        }
        self.state.record_no_output(input_queued)?;
        Ok(None)
    }

    /// Drain any additional encoded 5 ms Opus packets already buffered inside the encoder.
    pub fn drain_timed(
        &mut self,
        out: &mut [u8; MIC_PCM_BYTES],
    ) -> Result<Option<(usize, Instant)>, String> {
        if self.ready_outputs.is_empty() {
            self.drain_available(0)?;
        }
        Ok(self.take_ready(out))
    }

    /// Encode one 5 ms 48 kHz mono PCM block into `out`.
    pub fn encode(
        &mut self,
        pcm: &[i16; MIC_SAMPLES],
        out: &mut [u8; MIC_PCM_BYTES],
    ) -> Result<usize, String> {
        match self.encode_timed(pcm, Instant::now(), out)? {
            Some((len, _)) => Ok(len),
            None => Err("AMediaCodec audio/opus encoder produced no output".into()),
        }
    }
}

/// Probe whether Android's platform `AMediaCodec` `audio/opus` encoder emits valid
/// 240-sample (5 ms at 48 kHz) Opus packets. Returns `false` if unavailable, if encoding
/// fails, or if the encoder produces non-5 ms framing (signalling PCM fallback).
pub fn probe_5ms_opus_encoder() -> bool {
    let Ok(mut encoder) = AndroidMonoOpusEncoder::new() else {
        return false;
    };
    let silence = [0i16; MIC_SAMPLES];
    let mut out = [0u8; MIC_PCM_BYTES];
    let now = Instant::now();
    for _ in 0..(ANDROID_MIC_ENCODER_WARMUP_TICKS + 2) {
        match encoder.encode_timed(&silence, now, &mut out) {
            Ok(Some((len, _))) => {
                return opus_toc_frame_samples_48k(&out[..len]) == Some(MIC_SAMPLES);
            }
            Ok(None) => continue,
            Err(_) => return false,
        }
    }
    false
}

impl Drop for AndroidMonoOpusEncoder {
    fn drop(&mut self) {
        self.destroy();
    }
}
