//! Android stereo audio playback backed by official Android NDK APIs with zero bundled
//! `libopus`:
//! - `AMediaCodec` (`libmediandk.so`, MIME `audio/opus`) for 48 kHz stereo Opus decoding
//! - `AAudio` (`libaaudio.so`, stable since API 26, `minSdk = 30`) for low-latency output

use crate::audio::{Codec, DeviceClockMetrics, DeviceClockStats, FRAMES, SAMPLES, Tick};
pub use crate::audio_output::mobile::{
    AndroidCodecLifecycle, MOBILE_BLOCK_BYTES, MOBILE_CHANNELS, MOBILE_FRAME_BYTES,
    MOBILE_SAMPLE_RATE, OPUS_SEEK_PREROLL_NS, copy_pcm_s16le_bytes, fill_pcm_bytes_from_ring,
    is_valid_android_pcm_format, opus_csd_nanos, opus_head_csd0, validate_android_output_size,
    validate_opus_packet,
};
pub use crate::audio_output::{
    CAPACITY, CubicAsrc, OutputProgress, Reserve, Ring, adjust, play_transition,
};
use io_fabric_audio::codec::PacketLossConcealer;
use std::ffi::{CStr, c_char, c_long, c_void};
use std::ptr::{self, NonNull};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::Duration;

// `<media/NdkMediaCodec.h>` & `<media/NdkMediaError.h>` constants.
const AMEDIA_OK: i32 = 0;
const AMEDIACODEC_INFO_OUTPUT_BUFFERS_CHANGED: isize = -3;
const AMEDIACODEC_INFO_OUTPUT_FORMAT_CHANGED: isize = -2;
const AMEDIACODEC_INFO_TRY_AGAIN_LATER: isize = -1;
const MIME_OPUS: &CStr = c"audio/opus";
/// Android `AudioFormat.ENCODING_PCM_16BIT`.
const ENCODING_PCM_16BIT: i32 = 2;
/// Short non-blocking timeouts so audio decoding never stalls shutdown or video.
const INPUT_TIMEOUT_US: i64 = 2_000;
const OUTPUT_TIMEOUT_US: i64 = 2_000;
const MAX_DRAIN_ITERS: usize = 8;

// `<aaudio/AAudio.h>` constants (verified against NDK 27.1 header).
const AAUDIO_OK: i32 = 0;
const AAUDIO_DIRECTION_OUTPUT: i32 = 0;
const AAUDIO_FORMAT_PCM_I16: i32 = 1;
const AAUDIO_SHARING_MODE_SHARED: i32 = 1;
const AAUDIO_PERFORMANCE_MODE_LOW_LATENCY: i32 = 12;
const AAUDIO_USAGE_MEDIA: i32 = 1;
const AAUDIO_CALLBACK_RESULT_CONTINUE: i32 = 0;
const AAUDIO_CALLBACK_RESULT_STOP: i32 = 1;

#[repr(C)]
pub(super) struct AMediaCodec {
    _private: [u8; 0],
}

#[repr(C)]
pub(super) struct AMediaFormat {
    _private: [u8; 0],
}

#[repr(C)]
pub(super) struct AMediaCrypto {
    _private: [u8; 0],
}

#[repr(C)]
pub(super) struct ANativeWindow {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct AMediaCodecBufferInfo {
    pub(super) offset: i32,
    pub(super) size: i32,
    pub(super) presentation_time_us: i64,
    pub(super) flags: u32,
}

#[repr(C)]
pub(super) struct AAudioStreamBuilder {
    _private: [u8; 0],
}

#[repr(C)]
pub(super) struct AAudioStream {
    _private: [u8; 0],
}

pub(super) type AAudioDataCallback =
    unsafe extern "C" fn(*mut AAudioStream, *mut c_void, *mut c_void, i32) -> i32;
pub(super) type AAudioErrorCallback = unsafe extern "C" fn(*mut AAudioStream, *mut c_void, i32);

#[link(name = "mediandk")]
unsafe extern "C" {
    pub(super) static AMEDIAFORMAT_KEY_MIME: *const c_char;
    pub(super) static AMEDIAFORMAT_KEY_SAMPLE_RATE: *const c_char;
    pub(super) static AMEDIAFORMAT_KEY_CHANNEL_COUNT: *const c_char;
    static AMEDIAFORMAT_KEY_PCM_ENCODING: *const c_char;
    static AMEDIAFORMAT_KEY_CSD_0: *const c_char;
    static AMEDIAFORMAT_KEY_CSD_1: *const c_char;
    static AMEDIAFORMAT_KEY_CSD_2: *const c_char;

    fn AMediaCodec_createDecoderByType(mime_type: *const c_char) -> *mut AMediaCodec;
    pub(super) fn AMediaCodec_delete(codec: *mut AMediaCodec) -> i32;
    pub(super) fn AMediaCodec_configure(
        codec: *mut AMediaCodec,
        format: *const AMediaFormat,
        surface: *mut ANativeWindow,
        crypto: *mut AMediaCrypto,
        flags: u32,
    ) -> i32;
    pub(super) fn AMediaCodec_start(codec: *mut AMediaCodec) -> i32;
    pub(super) fn AMediaCodec_stop(codec: *mut AMediaCodec) -> i32;
    pub(super) fn AMediaCodec_flush(codec: *mut AMediaCodec) -> i32;
    pub(super) fn AMediaCodec_getInputBuffer(
        codec: *mut AMediaCodec,
        idx: usize,
        out_size: *mut usize,
    ) -> *mut u8;
    pub(super) fn AMediaCodec_dequeueInputBuffer(codec: *mut AMediaCodec, timeout_us: i64)
    -> isize;
    pub(super) fn AMediaCodec_queueInputBuffer(
        codec: *mut AMediaCodec,
        idx: usize,
        offset: c_long,
        size: usize,
        time: u64,
        flags: u32,
    ) -> i32;
    pub(super) fn AMediaCodec_dequeueOutputBuffer(
        codec: *mut AMediaCodec,
        info: *mut AMediaCodecBufferInfo,
        timeout_us: i64,
    ) -> isize;
    pub(super) fn AMediaCodec_getOutputBuffer(
        codec: *mut AMediaCodec,
        idx: usize,
        out_size: *mut usize,
    ) -> *mut u8;
    fn AMediaCodec_getOutputFormat(codec: *mut AMediaCodec) -> *mut AMediaFormat;
    pub(super) fn AMediaCodec_releaseOutputBuffer(
        codec: *mut AMediaCodec,
        idx: usize,
        render: bool,
    ) -> i32;

    pub(super) fn AMediaFormat_new() -> *mut AMediaFormat;
    pub(super) fn AMediaFormat_delete(format: *mut AMediaFormat) -> i32;
    pub(super) fn AMediaFormat_setInt32(format: *mut AMediaFormat, name: *const c_char, value: i32);
    pub(super) fn AMediaFormat_setString(
        format: *mut AMediaFormat,
        name: *const c_char,
        value: *const c_char,
    );
    fn AMediaFormat_setBuffer(
        format: *mut AMediaFormat,
        name: *const c_char,
        data: *const c_void,
        size: usize,
    );
    pub(super) fn AMediaFormat_getInt32(
        format: *mut AMediaFormat,
        name: *const c_char,
        out: *mut i32,
    ) -> bool;
}

#[link(name = "aaudio")]
unsafe extern "C" {
    pub(super) fn AAudio_createStreamBuilder(builder: *mut *mut AAudioStreamBuilder) -> i32;
    pub(super) fn AAudioStreamBuilder_delete(builder: *mut AAudioStreamBuilder) -> i32;
    pub(super) fn AAudioStreamBuilder_setDirection(
        builder: *mut AAudioStreamBuilder,
        direction: i32,
    );
    pub(super) fn AAudioStreamBuilder_setSampleRate(
        builder: *mut AAudioStreamBuilder,
        sample_rate: i32,
    );
    pub(super) fn AAudioStreamBuilder_setChannelCount(
        builder: *mut AAudioStreamBuilder,
        channel_count: i32,
    );
    pub(super) fn AAudioStreamBuilder_setFormat(builder: *mut AAudioStreamBuilder, format: i32);
    pub(super) fn AAudioStreamBuilder_setPerformanceMode(
        builder: *mut AAudioStreamBuilder,
        mode: i32,
    );
    pub(super) fn AAudioStreamBuilder_setSharingMode(builder: *mut AAudioStreamBuilder, mode: i32);
    fn AAudioStreamBuilder_setUsage(builder: *mut AAudioStreamBuilder, usage: i32);
    pub(super) fn AAudioStreamBuilder_setDataCallback(
        builder: *mut AAudioStreamBuilder,
        callback: Option<AAudioDataCallback>,
        user_data: *mut c_void,
    );
    pub(super) fn AAudioStreamBuilder_setErrorCallback(
        builder: *mut AAudioStreamBuilder,
        callback: Option<AAudioErrorCallback>,
        user_data: *mut c_void,
    );
    pub(super) fn AAudioStreamBuilder_openStream(
        builder: *mut AAudioStreamBuilder,
        stream: *mut *mut AAudioStream,
    ) -> i32;
    pub(super) fn AAudioStream_requestStart(stream: *mut AAudioStream) -> i32;
    pub(super) fn AAudioStream_requestStop(stream: *mut AAudioStream) -> i32;
    pub(super) fn AAudioStream_close(stream: *mut AAudioStream) -> i32;
}

struct MediaFormatGuard(NonNull<AMediaFormat>);

impl Drop for MediaFormatGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` was returned by `AMediaFormat_new` or `AMediaCodec_getOutputFormat`
        // and has not yet been deleted.
        unsafe {
            let _ = AMediaFormat_delete(self.0.as_ptr());
        }
    }
}

struct StreamBuilderGuard(NonNull<AAudioStreamBuilder>);

impl Drop for StreamBuilderGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` was returned by `AAudio_createStreamBuilder` and is deleted once on
        // both success and error paths.
        unsafe {
            let _ = AAudioStreamBuilder_delete(self.0.as_ptr());
        }
    }
}

/// 48 kHz stereo Opus decoder backed by Android's built-in `AMediaCodec` (`audio/opus`).
/// Initialised lazily on first `warm()` or `decode()` so optional audio startup never blocks video.
struct OpusDecoder {
    codec: Option<NonNull<AMediaCodec>>,
    started: bool,
    lifecycle: AndroidCodecLifecycle,
}

// SAFETY: `OpusDecoder` is owned exclusively by a single `Output` worker thread.
unsafe impl Send for OpusDecoder {}

impl OpusDecoder {
    fn new_lazy() -> Self {
        Self {
            codec: None,
            started: false,
            lifecycle: AndroidCodecLifecycle::new(),
        }
    }

    fn destroy_codec(&mut self) {
        if let Some(codec) = self.codec.take() {
            // SAFETY: Sole owner stops (if started) and deletes the live `AMediaCodec` handle.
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
    }

    fn ensure_open(&mut self) -> Result<NonNull<AMediaCodec>, String> {
        if self.started
            && let Some(codec) = self.codec
        {
            return Ok(codec);
        }
        self.destroy_codec();

        // SAFETY: Create platform `audio/opus` decoder from NDK `libmediandk`.
        let raw_codec = unsafe { AMediaCodec_createDecoderByType(MIME_OPUS.as_ptr()) };
        let codec = NonNull::new(raw_codec)
            .ok_or_else(|| "AMediaCodec audio/opus decoder unavailable".to_owned())?;
        self.codec = Some(codec);

        // SAFETY: Allocate `AMediaFormat` wrapped in RAII guard so every error path deletes it.
        let raw_fmt = unsafe { AMediaFormat_new() };
        let Some(fmt_nn) = NonNull::new(raw_fmt) else {
            self.destroy_codec();
            return Err("AMediaFormat_new failed".to_owned());
        };
        let fmt = MediaFormatGuard(fmt_nn);

        let csd0 = opus_head_csd0(MOBILE_CHANNELS, MOBILE_SAMPLE_RATE, 0);
        let csd1 = opus_csd_nanos(0);
        let csd2 = opus_csd_nanos(OPUS_SEEK_PREROLL_NS);

        // SAFETY: Configure `audio/opus` with mandatory RFC 7845 `csd-0` (`OpusHead`), `csd-1`
        // (pre-skip ns), and `csd-2` (seek pre-roll ns). All NDK key statics are valid C strings.
        let init_res = unsafe {
            AMediaFormat_setString(fmt.0.as_ptr(), AMEDIAFORMAT_KEY_MIME, MIME_OPUS.as_ptr());
            AMediaFormat_setInt32(
                fmt.0.as_ptr(),
                AMEDIAFORMAT_KEY_SAMPLE_RATE,
                MOBILE_SAMPLE_RATE as i32,
            );
            AMediaFormat_setInt32(
                fmt.0.as_ptr(),
                AMEDIAFORMAT_KEY_CHANNEL_COUNT,
                i32::from(MOBILE_CHANNELS),
            );
            AMediaFormat_setBuffer(
                fmt.0.as_ptr(),
                AMEDIAFORMAT_KEY_CSD_0,
                csd0.as_ptr().cast(),
                csd0.len(),
            );
            AMediaFormat_setBuffer(
                fmt.0.as_ptr(),
                AMEDIAFORMAT_KEY_CSD_1,
                csd1.as_ptr().cast(),
                csd1.len(),
            );
            AMediaFormat_setBuffer(
                fmt.0.as_ptr(),
                AMEDIAFORMAT_KEY_CSD_2,
                csd2.as_ptr().cast(),
                csd2.len(),
            );
            let cfg_rc = AMediaCodec_configure(
                codec.as_ptr(),
                fmt.0.as_ptr(),
                ptr::null_mut(),
                ptr::null_mut(),
                0,
            );
            if cfg_rc != AMEDIA_OK {
                Err(format!(
                    "AMediaCodec_configure(audio/opus) failed ({cfg_rc})"
                ))
            } else {
                let start_rc = AMediaCodec_start(codec.as_ptr());
                if start_rc != AMEDIA_OK {
                    Err(format!("AMediaCodec_start(audio/opus) failed ({start_rc})"))
                } else {
                    Ok(())
                }
            }
        };
        if let Err(err) = init_res {
            self.destroy_codec();
            return Err(err);
        }
        self.started = true;
        self.lifecycle.format_valid = true;
        Ok(codec)
    }

    fn reset_inner(&mut self, clear_failures: bool) {
        if self.lifecycle.on_reset(clear_failures) {
            // Recreate before the next decode so `csd-0`/`csd-1`/`csd-2` are re-supplied.
            self.destroy_codec();
        } else if self.started
            && let Some(codec) = self.codec
        {
            // SAFETY: Sole owning worker flushes the started decoder cleanly.
            let rc = unsafe { AMediaCodec_flush(codec.as_ptr()) };
            if rc != AMEDIA_OK {
                self.lifecycle.has_started_output = false;
                self.destroy_codec();
            }
        }
    }

    fn reset(&mut self) {
        self.reset_inner(false);
    }

    fn reset_and_clear_failures(&mut self) {
        self.reset_inner(true);
    }

    fn update_output_format(&mut self, codec: NonNull<AMediaCodec>) {
        // SAFETY: `codec` is live and started; returned `AMediaFormat*` is owned by us and
        // immediately wrapped in `MediaFormatGuard`.
        let raw_fmt = unsafe { AMediaCodec_getOutputFormat(codec.as_ptr()) };
        let Some(fmt) = NonNull::new(raw_fmt).map(MediaFormatGuard) else {
            self.lifecycle.record_format_changed(false);
            return;
        };
        let mut rate: i32 = 0;
        let mut channels: i32 = 0;
        let mut encoding: i32 = ENCODING_PCM_16BIT;
        // SAFETY: Format keys are valid NDK C string statics and output pointers are valid.
        let (has_rate, has_ch) = unsafe {
            let hr = AMediaFormat_getInt32(fmt.0.as_ptr(), AMEDIAFORMAT_KEY_SAMPLE_RATE, &mut rate);
            let hc = AMediaFormat_getInt32(
                fmt.0.as_ptr(),
                AMEDIAFORMAT_KEY_CHANNEL_COUNT,
                &mut channels,
            );
            let _ =
                AMediaFormat_getInt32(fmt.0.as_ptr(), AMEDIAFORMAT_KEY_PCM_ENCODING, &mut encoding);
            (hr, hc)
        };
        let valid = has_rate && has_ch && is_valid_android_pcm_format(rate, channels, encoding);
        self.lifecycle.record_format_changed(valid);
    }

    fn drain_outputs(
        &mut self,
        codec: NonNull<AMediaCodec>,
        initial_timeout_us: i64,
    ) -> Result<(), String> {
        for iter in 0..MAX_DRAIN_ITERS {
            let timeout_us = if iter == 0 { initial_timeout_us } else { 0 };
            let mut info = AMediaCodecBufferInfo::default();
            // SAFETY: Drain decoded PCM using short non-blocking timeout.
            let out_idx =
                unsafe { AMediaCodec_dequeueOutputBuffer(codec.as_ptr(), &mut info, timeout_us) };
            match out_idx {
                AMEDIACODEC_INFO_OUTPUT_FORMAT_CHANGED => {
                    self.update_output_format(codec);
                    if !self.lifecycle.format_valid {
                        return Err("AMediaCodec output format is not 48 kHz stereo S16LE".into());
                    }
                }
                AMEDIACODEC_INFO_OUTPUT_BUFFERS_CHANGED => {}
                AMEDIACODEC_INFO_TRY_AGAIN_LATER => break,
                idx if idx < 0 => {
                    return Err(format!("AMediaCodec_dequeueOutputBuffer failed ({idx})"));
                }
                idx => {
                    let mut out_size: usize = 0;
                    // SAFETY: `idx >= 0` was returned by `AMediaCodec_dequeueOutputBuffer` and is
                    // owned by us until `AMediaCodec_releaseOutputBuffer`.
                    let out_ptr = unsafe {
                        AMediaCodec_getOutputBuffer(codec.as_ptr(), idx as usize, &mut out_size)
                    };
                    if self.lifecycle.format_valid
                        && !out_ptr.is_null()
                        && let Some(len) = validate_android_output_size(info.size)
                        && len > 0
                    {
                        // SAFETY: NDK 27.1 `media/NdkMediaCodec.h` declares:
                        //   `uint8_t* AMediaCodec_getOutputBuffer(AMediaCodec*, size_t idx, size_t *out_size);`
                        //   "Get an output buffer. The specified buffer index must have been
                        //   previously obtained from dequeueOutputBuffer, and not yet queued."
                        // Through API 35 the header does not specify `out_size` or `info.offset`
                        // bounds semantics relative to the returned pointer, so soundness does NOT
                        // rely on `out_size` or `info.offset`. We validate `out_ptr` is non-null,
                        // `info.size >= 0`, even, and `<= MAX_DECODED_BYTES` (120 ms of 48 kHz
                        // stereo S16LE), then read exactly `info.size` bytes from `out_ptr`.
                        let slice = unsafe { std::slice::from_raw_parts(out_ptr, len) };
                        let base_pts = info.presentation_time_us.max(0) as u64;
                        for (chunk_idx, chunk) in
                            slice.as_chunks::<MOBILE_BLOCK_BYTES>().0.iter().enumerate()
                        {
                            let mut block = [0i16; SAMPLES];
                            if copy_pcm_s16le_bytes(chunk, &mut block) {
                                let pts = base_pts.saturating_add(
                                    (chunk_idx as u64).saturating_mul(crate::audio::PERIOD_US),
                                );
                                self.lifecycle.record_output_pcm(pts, block);
                            }
                        }
                    }
                    // SAFETY: Always release every dequeued output buffer back to `AMediaCodec`.
                    let rel_rc = unsafe {
                        AMediaCodec_releaseOutputBuffer(codec.as_ptr(), idx as usize, false)
                    };
                    if rel_rc != AMEDIA_OK {
                        return Err(format!("AMediaCodec_releaseOutputBuffer failed ({rel_rc})"));
                    }
                }
            }
        }
        Ok(())
    }

    fn decode(&mut self, data: &[u8], pcm: &mut [i16; SAMPLES]) -> Result<(), String> {
        pcm.fill(0);
        if !validate_opus_packet(data) {
            return self
                .lifecycle
                .failures
                .record_failure("invalid Opus packet");
        }
        let codec = self.ensure_open()?;

        // Always drain pending outputs BEFORE attempting input so codec backpressure never
        // permanently silences playback.
        self.drain_outputs(codec, 0)?;

        let mut input_queued = false;
        // SAFETY: Queue one Opus packet with a short timeout so we never block indefinitely.
        let in_idx = unsafe { AMediaCodec_dequeueInputBuffer(codec.as_ptr(), INPUT_TIMEOUT_US) };
        match in_idx {
            AMEDIACODEC_INFO_TRY_AGAIN_LATER => {}
            idx if idx < 0 => {
                return Err(format!("AMediaCodec_dequeueInputBuffer failed ({idx})"));
            }
            idx => {
                let mut cap: usize = 0;
                // SAFETY: `idx >= 0` came directly from `AMediaCodec_dequeueInputBuffer`.
                let in_buf =
                    unsafe { AMediaCodec_getInputBuffer(codec.as_ptr(), idx as usize, &mut cap) };
                if in_buf.is_null() || cap < data.len() {
                    // SAFETY: Return the unused input buffer with zero bytes so the codec never wedges.
                    let qrc = unsafe {
                        AMediaCodec_queueInputBuffer(codec.as_ptr(), idx as usize, 0, 0, 0, 0)
                    };
                    if qrc != AMEDIA_OK {
                        return Err(format!(
                            "AMediaCodec_queueInputBuffer(empty) failed ({qrc})"
                        ));
                    }
                } else {
                    let pts = self.lifecycle.record_queued_input();
                    // SAFETY: `in_buf` is valid for writes of at least `cap >= data.len()` bytes and
                    // does not overlap `data`.
                    let qrc = unsafe {
                        ptr::copy_nonoverlapping(data.as_ptr(), in_buf, data.len());
                        AMediaCodec_queueInputBuffer(
                            codec.as_ptr(),
                            idx as usize,
                            0,
                            data.len(),
                            pts,
                            0,
                        )
                    };
                    if qrc != AMEDIA_OK {
                        return Err(format!("AMediaCodec_queueInputBuffer failed ({qrc})"));
                    }
                    input_queued = true;
                }
            }
        }

        // Drain again after input attempt even when `dequeueInputBuffer` returned try-again.
        let post_timeout = if self.lifecycle.pending.is_empty() {
            OUTPUT_TIMEOUT_US
        } else {
            0
        };
        self.drain_outputs(codec, post_timeout)?;

        if let Some(block) = self.lifecycle.take_output_or_status(input_queued)? {
            *pcm = block;
        }
        Ok(())
    }

    /// Conceal one lost 5 ms block using pitch-preserving waveform-overlap PLC
    /// instead of hard zero-fill clicks.
    fn decode_loss(&mut self, plc: &mut PacketLossConcealer, pcm: &mut [i16; SAMPLES]) {
        plc.conceal_frame(pcm);
    }
}

impl Drop for OpusDecoder {
    fn drop(&mut self) {
        self.destroy_codec();
    }
}

struct CallbackState {
    ring: Arc<Ring>,
    device_failed: AtomicBool,
    last_error: AtomicI32,
}

unsafe extern "C" fn aaudio_data_cb(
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
    // SAFETY: `user_data` is a live `Box<CallbackState>` owned by `Device` until after
    // `AAudioStream_requestStop` and `AAudioStream_close` complete.
    let state = unsafe { &*user_data.cast::<CallbackState>() };
    if state.device_failed.load(Ordering::Acquire) {
        return AAUDIO_CALLBACK_RESULT_STOP;
    }
    let Some(usable) = (num_frames as usize).checked_mul(MOBILE_FRAME_BYTES) else {
        state.device_failed.store(true, Ordering::Release);
        return AAUDIO_CALLBACK_RESULT_STOP;
    };
    // SAFETY: AAudio guarantees `audio_data` is writable for `num_frames * MOBILE_FRAME_BYTES`
    // bytes for the duration of this callback; `fill_pcm_bytes_from_ring` never forms `&mut [i16]`
    // over uninitialised or misaligned OS memory.
    unsafe {
        fill_pcm_bytes_from_ring(&state.ring, audio_data, usable);
    }
    AAUDIO_CALLBACK_RESULT_CONTINUE
}

unsafe extern "C" fn aaudio_error_cb(
    _stream: *mut AAudioStream,
    user_data: *mut c_void,
    error: i32,
) {
    if user_data.is_null() {
        return;
    }
    // SAFETY: `user_data` is a live `Box<CallbackState>` owned by `Device` until after
    // `AAudioStream_close` completes. Only lock-free atomic stores run here (no blocking calls).
    let state = unsafe { &*user_data.cast::<CallbackState>() };
    state.last_error.store(error, Ordering::Release);
    state.device_failed.store(true, Ordering::Release);
}

struct Device {
    stream: *mut AAudioStream,
    callback_state: *mut CallbackState,
    ring: Arc<Ring>,
    running: bool,
}

// SAFETY: `Device` is exclusively owned by a single `Output` worker thread. AAudio callbacks
// access only lock-free atomics inside `Ring` and `CallbackState` until synchronous close.
unsafe impl Send for Device {}

impl Device {
    fn open(silenced: Arc<AtomicBool>, metrics: Arc<DeviceClockMetrics>) -> Result<Self, String> {
        let mut raw_builder: *mut AAudioStreamBuilder = ptr::null_mut();
        // SAFETY: Create stream builder wrapped in RAII guard so every path deletes it.
        let brc = unsafe { AAudio_createStreamBuilder(&mut raw_builder) };
        if brc != AAUDIO_OK {
            return Err(format!("AAudio_createStreamBuilder failed ({brc})"));
        }
        let builder = StreamBuilderGuard(
            NonNull::new(raw_builder)
                .ok_or_else(|| "AAudio_createStreamBuilder returned null".to_owned())?,
        );

        let ring = Arc::new(Ring::with_controls(silenced, metrics));
        let callback_state = Box::into_raw(Box::new(CallbackState {
            ring: Arc::clone(&ring),
            device_failed: AtomicBool::new(false),
            last_error: AtomicI32::new(0),
        }));

        let mut device = Self {
            stream: ptr::null_mut(),
            callback_state,
            ring,
            running: false,
        };

        // SAFETY: Configure output-only 48 kHz stereo S16LE low-latency shared stream with
        // media usage and lock-free data/error callbacks. On failure, `builder` is deleted by
        // `StreamBuilderGuard` and `device.drop` frees `callback_state` since `stream` is null.
        unsafe {
            AAudioStreamBuilder_setDirection(builder.0.as_ptr(), AAUDIO_DIRECTION_OUTPUT);
            AAudioStreamBuilder_setSampleRate(builder.0.as_ptr(), MOBILE_SAMPLE_RATE as i32);
            AAudioStreamBuilder_setChannelCount(builder.0.as_ptr(), i32::from(MOBILE_CHANNELS));
            AAudioStreamBuilder_setFormat(builder.0.as_ptr(), AAUDIO_FORMAT_PCM_I16);
            AAudioStreamBuilder_setPerformanceMode(
                builder.0.as_ptr(),
                AAUDIO_PERFORMANCE_MODE_LOW_LATENCY,
            );
            AAudioStreamBuilder_setSharingMode(builder.0.as_ptr(), AAUDIO_SHARING_MODE_SHARED);
            AAudioStreamBuilder_setUsage(builder.0.as_ptr(), AAUDIO_USAGE_MEDIA);
            AAudioStreamBuilder_setDataCallback(
                builder.0.as_ptr(),
                Some(aaudio_data_cb),
                device.callback_state.cast(),
            );
            AAudioStreamBuilder_setErrorCallback(
                builder.0.as_ptr(),
                Some(aaudio_error_cb),
                device.callback_state.cast(),
            );
            let open_rc = AAudioStreamBuilder_openStream(builder.0.as_ptr(), &mut device.stream);
            if open_rc != AAUDIO_OK || device.stream.is_null() {
                device.stream = ptr::null_mut();
                return Err(format!("AAudioStreamBuilder_openStream failed ({open_rc})"));
            }
        }
        Ok(device)
    }

    fn check_healthy(&self) -> Result<(), String> {
        if self.callback_state.is_null() {
            return Err("AAudio playback state unavailable".into());
        }
        // SAFETY: `callback_state` stays live until after `AAudioStream_close` succeeds in `Drop`.
        let state = unsafe { &*self.callback_state };
        if state.device_failed.load(Ordering::Acquire) {
            let code = state.last_error.load(Ordering::Acquire);
            return Err(format!("AAudio stream failed ({code})"));
        }
        Ok(())
    }

    fn clear(&mut self) -> Result<(), String> {
        self.ring.silence_for_stop();
        if self.running && !self.stream.is_null() {
            // SAFETY: Sole owning worker requests stop on a live stream.
            let rc = unsafe { AAudioStream_requestStop(self.stream) };
            self.running = false;
            if rc != AAUDIO_OK {
                return Err(format!("AAudioStream_requestStop failed ({rc})"));
            }
        }
        Ok(())
    }

    fn start(&mut self) -> Result<(), String> {
        self.check_healthy()?;
        if !self.running && !self.stream.is_null() {
            // SAFETY: Stream is open and `callback_state` is live.
            let rc = unsafe { AAudioStream_requestStart(self.stream) };
            if rc != AAUDIO_OK {
                if !self.callback_state.is_null() {
                    // SAFETY: `callback_state` is live until `Drop`.
                    let state = unsafe { &*self.callback_state };
                    state.last_error.store(rc, Ordering::Release);
                    state.device_failed.store(true, Ordering::Release);
                }
                return Err(format!("AAudioStream_requestStart failed ({rc})"));
            }
            self.running = true;
        }
        Ok(())
    }

    fn submit(&mut self, pcm: &[i16]) -> Result<bool, String> {
        self.check_healthy()?;
        if !self.ring.push(pcm) {
            return Ok(false);
        }
        self.start()?;
        Ok(true)
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        self.ring.silence_for_stop();
        // SAFETY: Strict teardown order guarantees no AAudio callback runs during or after
        // dropping `callback_state`: `requestStop` + `close`, then free `Box<CallbackState>`.
        // If `AAudioStream_close` fails, leak `callback_state` rather than risking UAF.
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

/// Android stereo viewer audio output pulling decoded PCM through the shared bounded ring.
pub struct Output {
    device: Option<Device>,
    opus: Option<OpusDecoder>,
    plc: PacketLossConcealer,
    asrc: CubicAsrc,
    last_was_pcm: bool,
    previous: Option<u64>,
    progress: OutputProgress,
    reserve: Reserve,
    silenced: Arc<AtomicBool>,
    metrics: Arc<DeviceClockMetrics>,
}

impl Output {
    /// Check codec availability before asking a peer for sound. Silent sessions never open
    /// `AAudio` or touch hardware.
    pub fn open(codec: Codec) -> Result<Self, String> {
        Self::open_with_controls(
            codec,
            Arc::new(AtomicBool::new(false)),
            Arc::new(DeviceClockMetrics::new()),
        )
    }

    /// Construct the output handle without allocating OS codec or hardware resources.
    /// Both `AMediaCodec` and `AAudio` open lazily on `warm()` or the first due block so
    /// optional audio startup never blocks video.
    pub fn open_with_controls(
        codec: Codec,
        silenced: Arc<AtomicBool>,
        metrics: Arc<DeviceClockMetrics>,
    ) -> Result<Self, String> {
        let _ = crate::now_monotonic_us();
        let opus = (codec == Codec::Opus).then(OpusDecoder::new_lazy);
        Ok(Self {
            device: None,
            opus,
            plc: PacketLossConcealer::new(48_000, 2, FRAMES),
            asrc: CubicAsrc::default(),
            last_was_pcm: false,
            previous: None,
            progress: OutputProgress::default(),
            reserve: Reserve::default(),
            silenced,
            metrics,
        })
    }

    #[must_use]
    pub fn is_open(&self) -> bool {
        self.device.is_some()
    }

    pub fn warm(&mut self) -> Result<(), String> {
        if let Some(dec) = &mut self.opus {
            dec.ensure_open()?;
        }
        if self.device.is_some() {
            return Ok(());
        }
        let mut device = Device::open(Arc::clone(&self.silenced), Arc::clone(&self.metrics))?;
        device.start()?;
        self.progress.mark_started(crate::now_monotonic_us());
        self.device = Some(device);
        Ok(())
    }

    #[must_use]
    pub fn telemetry(&self) -> DeviceClockStats {
        self.metrics.snapshot()
    }

    #[must_use]
    pub fn target_frames(&self) -> usize {
        self.reserve.target_frames()
    }

    #[must_use]
    pub fn target_blocks(&self) -> usize {
        self.reserve.target_blocks()
    }

    pub fn observe_arrival_gap_us(&mut self, gap_us: u64) {
        self.reserve.observe_arrival_gap_us(gap_us);
    }

    pub fn silence_buffer(&mut self) -> Result<(), String> {
        self.previous = None;
        if let Some(dec) = &mut self.opus {
            dec.reset_and_clear_failures();
        }
        self.plc.reset();
        self.asrc.reset();
        self.last_was_pcm = false;
        self.reserve.reset();
        if let Some(device) = &self.device {
            device.ring.flush_silence();
        }
        Ok(())
    }

    pub fn clear(&mut self) -> Result<(), String> {
        self.previous = None;
        if let Some(dec) = &mut self.opus {
            dec.reset_and_clear_failures();
        }
        self.plc.reset();
        self.asrc.reset();
        self.last_was_pcm = false;
        self.progress = OutputProgress::default();
        self.reserve.reset();
        if let Some(mut device) = self.device.take() {
            device.clear()?;
        }
        Ok(())
    }

    fn running_frames(&self) -> Option<usize> {
        self.device.as_ref()?.ring.running_frames()
    }

    pub fn concealment_wait(&self) -> Option<Duration> {
        self.opus.as_ref()?;
        self.reserve.wake(self.running_frames()?)
    }

    pub fn conceal_if_due(&mut self) -> Result<(), String> {
        if self.opus.is_some()
            && self
                .running_frames()
                .is_some_and(|n| self.reserve.bridge(n))
        {
            self.metrics.record_concealed_block();
            self.decode(None, self.last_was_pcm, FRAMES)?;
        }
        Ok(())
    }

    pub fn writable_reserve(&mut self) -> Result<Option<usize>, String> {
        if let Some(device) = &self.device
            && let Err(err) = device.check_healthy()
        {
            if let Some(mut failed) = self.device.take() {
                let _ = failed.clear();
            }
            self.reserve.reset();
            return Err(err);
        }
        let (physical, logical) = self
            .device
            .as_ref()
            .map_or((0, 0), |device| device.ring.occupancy());
        if physical > CAPACITY - (FRAMES + 2) {
            if self.progress.restart(false, crate::now_monotonic_us())? {
                self.metrics.record_device_restart();
                if let Some(mut device) = self.device.take() {
                    let _ = device.clear();
                }
                self.reserve.reset();
            }
            return Ok(None);
        }
        Ok(Some(logical))
    }

    pub fn play(&mut self, tick: Tick) -> Result<(), String> {
        let (id, data, is_pcm) = match tick {
            Tick::Wait => return Ok(()),
            Tick::Gap(id) => (id, None, self.last_was_pcm || self.opus.is_none()),
            Tick::Data(id, payload) => (id, Some(payload), self.opus.is_none()),
            Tick::Pcm(id, payload) => (id, Some(payload), true),
        };
        let running_frames = self.running_frames();
        let (reset_decoder, frames) = play_transition(
            &mut self.reserve,
            &mut self.previous,
            id,
            data.is_some(),
            running_frames,
        );
        if (reset_decoder || (self.last_was_pcm && !is_pcm))
            && let Some(dec) = &mut self.opus
        {
            dec.reset();
        }
        let Some(frames) = frames else {
            return Ok(());
        };
        self.decode(data, is_pcm, frames)
    }

    fn decode(&mut self, data: Option<Vec<u8>>, is_pcm: bool, frames: usize) -> Result<(), String> {
        let mut pcm = [0i16; SAMPLES];
        if !is_pcm && let Some(dec) = &mut self.opus {
            match data.as_deref() {
                Some(bytes) => {
                    if let Err(err) = dec.decode(bytes, &mut pcm) {
                        self.plc.reset();
                        return Err(err);
                    }
                    // Avoid contaminating PLC history with all-zero priming frames
                    // returned before AMediaCodec emits its first real PCM buffer.
                    if pcm.iter().any(|&s| s != 0) {
                        self.plc.feed_good_frame(&mut pcm);
                    }
                }
                None => dec.decode_loss(&mut self.plc, &mut pcm),
            }
            self.last_was_pcm = false;
        } else if let Some(bytes) = data.filter(|d| d.len() == MOBILE_BLOCK_BYTES) {
            let _ = copy_pcm_s16le_bytes(&bytes, &mut pcm);
            self.plc.feed_good_frame(&mut pcm);
            self.last_was_pcm = true;
        } else {
            self.plc.conceal_frame(&mut pcm);
        }
        // Keep 6 dB of headroom without changing system output volume.
        for sample in &mut pcm {
            *sample /= 2;
        }
        if self.device.is_none() {
            let device = Device::open(Arc::clone(&self.silenced), Arc::clone(&self.metrics))?;
            self.asrc.reset();
            self.device = Some(device);
        }
        let mut adjusted = [0i16; SAMPLES + 4];
        let samples = self.asrc.process(&pcm, frames, &mut adjusted);
        let was_running = self.device.as_ref().is_some_and(|d| d.running);
        let accepted = match self
            .device
            .as_mut()
            .expect("prepared device")
            .submit(samples)
        {
            Ok(accepted) => accepted,
            Err(err) => {
                if let Some(mut failed) = self.device.take() {
                    let _ = failed.clear();
                }
                self.reserve.reset();
                return Err(err);
            }
        };
        let now_us = crate::now_monotonic_us();
        if !was_running && self.device.as_ref().is_some_and(|d| d.running) {
            self.progress.mark_started(now_us);
        }
        if self.progress.restart(accepted, now_us)? {
            self.metrics.record_device_restart();
            if let Some(mut device) = self.device.take() {
                let _ = device.clear();
            }
            self.reserve.reset();
        }
        Ok(())
    }
}
