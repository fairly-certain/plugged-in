//! Android hardware H.264 / AVC uplink camera encoder backed by NDK `AMediaCodec` (`video/avc`).
//!
//! Mirrors `android/mic_capture.rs` and `android/audio_output.rs` safety patterns:
//! - Strict NV12 plane geometry validation and codec input stride/slice-height padding.
//! - Output draining both before and after input submission to avoid backpressure deadlock.
//! - Android API 30-35 safe output buffer bounds (`info.size` only; ignores `info.offset`/`out_size`).
//! - Strict PTS matching against tracked in-flight submissions (drops unmatched outputs).
//! - Unconditional RAII `AMediaCodec_releaseOutputBuffer` on every dequeued output buffer.
//! - Full `AMediaCodec_stop` + `AMediaCodec_delete` recreate on `reset()` (no undefined encoder `flush()`).

use std::collections::VecDeque;
use std::ffi::{CStr, c_char};
use std::ptr::{self, NonNull};

use super::audio_output::{
    AMEDIAFORMAT_KEY_MIME, AMediaCodec, AMediaCodec_configure, AMediaCodec_delete,
    AMediaCodec_dequeueInputBuffer, AMediaCodec_dequeueOutputBuffer, AMediaCodec_getInputBuffer,
    AMediaCodec_getOutputBuffer, AMediaCodec_queueInputBuffer, AMediaCodec_releaseOutputBuffer,
    AMediaCodec_start, AMediaCodec_stop, AMediaCodecBufferInfo, AMediaFormat, AMediaFormat_delete,
    AMediaFormat_getInt32, AMediaFormat_new, AMediaFormat_setInt32, AMediaFormat_setString,
};
use crate::camera::{
    ANDROID_COLOR_FORMAT_YUV420_SEMI_PLANAR, CameraEncodeConfig, CameraEncodedFrame,
    android_nv12_padded_footprint, contains_avc_idr, copy_nv12_into_padded_input,
    extract_annex_b_sps_pps, validate_android_avc_output_size, validate_android_pts_us,
    validate_nv12_plane_geometry,
};
use crate::types::MediaError;

const AMEDIA_OK: i32 = 0;
const AMEDIACODEC_CONFIGURE_FLAG_ENCODE: u32 = 1;
const AMEDIACODEC_BUFFER_FLAG_KEY_FRAME: u32 = 1;
const AMEDIACODEC_BUFFER_FLAG_CODEC_CONFIG: u32 = 2;
const AMEDIACODEC_INFO_OUTPUT_BUFFERS_CHANGED: isize = -3;
const AMEDIACODEC_INFO_OUTPUT_FORMAT_CHANGED: isize = -2;
const AMEDIACODEC_INFO_TRY_AGAIN_LATER: isize = -1;

const MIME_AVC: &CStr = c"video/avc";
const KEY_REQUEST_SYNC: &CStr = c"request-sync";
const KEY_VIDEO_BITRATE: &CStr = c"video-bitrate";
const KEY_COLOR_FORMAT: &CStr = c"color-format";
const KEY_STRIDE: &CStr = c"stride";
const KEY_SLICE_HEIGHT: &CStr = c"slice-height";
const INPUT_TIMEOUT_US: i64 = 5_000;
const OUTPUT_TIMEOUT_US: i64 = 5_000;
const MAX_DRAIN_ITERS: usize = 8;
const MAX_PENDING_PTS: usize = 32;

#[link(name = "mediandk")]
unsafe extern "C" {
    static AMEDIAFORMAT_KEY_WIDTH: *const c_char;
    static AMEDIAFORMAT_KEY_HEIGHT: *const c_char;
    static AMEDIAFORMAT_KEY_BIT_RATE: *const c_char;
    static AMEDIAFORMAT_KEY_FRAME_RATE: *const c_char;
    static AMEDIAFORMAT_KEY_I_FRAME_INTERVAL: *const c_char;
    static AMEDIAFORMAT_KEY_COLOR_FORMAT: *const c_char;
    static AMEDIAFORMAT_KEY_LATENCY: *const c_char;
    static AMEDIAFORMAT_KEY_PRIORITY: *const c_char;

    fn AMediaCodec_createEncoderByType(mime_type: *const c_char) -> *mut AMediaCodec;
    fn AMediaCodec_getInputFormat(codec: *mut AMediaCodec) -> *mut AMediaFormat;
    fn AMediaCodec_setParameters(codec: *mut AMediaCodec, params: *const AMediaFormat) -> i32;
}

struct MediaFormatGuard(NonNull<AMediaFormat>);

impl Drop for MediaFormatGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` was returned by `AMediaFormat_new` or `AMediaCodec_getInputFormat`
        // and is deleted exactly once.
        unsafe {
            let _ = AMediaFormat_delete(self.0.as_ptr());
        }
    }
}

struct OutputBufferGuard {
    codec: NonNull<AMediaCodec>,
    idx: usize,
}

impl Drop for OutputBufferGuard {
    fn drop(&mut self) {
        // SAFETY: Guarantees unconditional release of every dequeued output buffer.
        unsafe {
            let _ = AMediaCodec_releaseOutputBuffer(self.codec.as_ptr(), self.idx, false);
        }
    }
}

/// Real-time Android NDK `AMediaCodec` H.264 (`video/avc`) encoder for viewer uplink camera.
pub struct AndroidAvcEncoder {
    config: CameraEncodeConfig,
    codec: Option<NonNull<AMediaCodec>>,
    started: bool,
    input_stride: usize,
    input_slice_height: usize,
    cached_sps_pps: Vec<u8>,
    pending_pts: VecDeque<u64>,
    pending_outputs: VecDeque<CameraEncodedFrame>,
    need_initial_keyframe: bool,
}

// SAFETY: `AMediaCodec*` is exclusively owned by `self` and all operations require `&mut self`.
unsafe impl Send for AndroidAvcEncoder {}

impl AndroidAvcEncoder {
    /// Create, configure, and start a low-latency `video/avc` NV12 hardware encoder.
    pub fn new(config: CameraEncodeConfig) -> Result<Self, MediaError> {
        config.validate()?;
        let mut encoder = Self {
            config,
            codec: None,
            started: false,
            input_stride: config.width as usize,
            input_slice_height: config.height as usize,
            cached_sps_pps: Vec::new(),
            pending_pts: VecDeque::with_capacity(MAX_PENDING_PTS),
            pending_outputs: VecDeque::new(),
            need_initial_keyframe: true,
        };
        encoder.init_codec()?;
        Ok(encoder)
    }

    fn init_codec(&mut self) -> Result<(), MediaError> {
        self.destroy();

        // SAFETY: `MIME_AVC` is a static NUL-terminated C string `"video/avc"`.
        let raw_codec = unsafe { AMediaCodec_createEncoderByType(MIME_AVC.as_ptr()) };
        let codec = NonNull::new(raw_codec).ok_or_else(|| {
            MediaError::Unavailable("AMediaCodec video/avc encoder unavailable".into())
        })?;
        self.codec = Some(codec);

        // SAFETY: Allocates a fresh `AMediaFormat` with no preconditions.
        let raw_fmt = unsafe { AMediaFormat_new() };
        let Some(fmt_nn) = NonNull::new(raw_fmt) else {
            self.destroy();
            return Err(MediaError::Unavailable("AMediaFormat_new failed".into()));
        };
        let fmt = MediaFormatGuard(fmt_nn);

        let bitrate_bps = self
            .config
            .bitrate_kbps
            .saturating_mul(1000)
            .min(i32::MAX as u32) as i32;
        let fps = i32::from(self.config.fps);

        // SAFETY: `fmt` is a valid `AMediaFormat*` and all `AMEDIAFORMAT_KEY_*` externs are
        // standard Android NDK API 30+ symbols in `libmediandk.so`.
        let init_res = unsafe {
            AMediaFormat_setString(fmt.0.as_ptr(), AMEDIAFORMAT_KEY_MIME, MIME_AVC.as_ptr());
            AMediaFormat_setInt32(
                fmt.0.as_ptr(),
                AMEDIAFORMAT_KEY_WIDTH,
                self.config.width as i32,
            );
            AMediaFormat_setInt32(
                fmt.0.as_ptr(),
                AMEDIAFORMAT_KEY_HEIGHT,
                self.config.height as i32,
            );
            AMediaFormat_setInt32(fmt.0.as_ptr(), AMEDIAFORMAT_KEY_BIT_RATE, bitrate_bps);
            AMediaFormat_setInt32(fmt.0.as_ptr(), AMEDIAFORMAT_KEY_FRAME_RATE, fps);
            AMediaFormat_setInt32(fmt.0.as_ptr(), AMEDIAFORMAT_KEY_I_FRAME_INTERVAL, 2);
            AMediaFormat_setInt32(
                fmt.0.as_ptr(),
                AMEDIAFORMAT_KEY_COLOR_FORMAT,
                ANDROID_COLOR_FORMAT_YUV420_SEMI_PLANAR,
            );
            // Low-latency real-time hints (ignored gracefully by encoders that don't support them).
            AMediaFormat_setInt32(fmt.0.as_ptr(), AMEDIAFORMAT_KEY_LATENCY, 0);
            AMediaFormat_setInt32(fmt.0.as_ptr(), AMEDIAFORMAT_KEY_PRIORITY, 0);

            let cfg_rc = AMediaCodec_configure(
                codec.as_ptr(),
                fmt.0.as_ptr(),
                ptr::null_mut(),
                ptr::null_mut(),
                AMEDIACODEC_CONFIGURE_FLAG_ENCODE,
            );
            if cfg_rc != AMEDIA_OK {
                Err(MediaError::OsStatus {
                    context: "AMediaCodec_configure(video/avc encoder)",
                    status: cfg_rc,
                })
            } else {
                let start_rc = AMediaCodec_start(codec.as_ptr());
                if start_rc != AMEDIA_OK {
                    Err(MediaError::OsStatus {
                        context: "AMediaCodec_start(video/avc encoder)",
                        status: start_rc,
                    })
                } else {
                    Ok(())
                }
            }
        };

        if let Err(err) = init_res {
            self.destroy();
            return Err(err);
        }
        self.started = true;

        if let Err(err) = self.query_input_format(codec) {
            self.destroy();
            return Err(err);
        }
        self.need_initial_keyframe = true;
        Ok(())
    }

    fn query_input_format(&mut self, codec: NonNull<AMediaCodec>) -> Result<(), MediaError> {
        // SAFETY: `codec` is started and live; returned format is freed by `MediaFormatGuard`.
        let raw_in_fmt = unsafe { AMediaCodec_getInputFormat(codec.as_ptr()) };
        let in_fmt = MediaFormatGuard(NonNull::new(raw_in_fmt).ok_or_else(|| {
            MediaError::Unavailable("AMediaCodec_getInputFormat returned null".into())
        })?);

        let mut color_format: i32 = 0;
        let mut stride: i32 = 0;
        let mut slice_height: i32 = 0;
        // SAFETY: `in_fmt` is valid and all keys are static NUL-terminated C strings.
        let (has_color, has_stride, has_slice_height) = unsafe {
            (
                AMediaFormat_getInt32(
                    in_fmt.0.as_ptr(),
                    KEY_COLOR_FORMAT.as_ptr(),
                    &mut color_format,
                ),
                AMediaFormat_getInt32(in_fmt.0.as_ptr(), KEY_STRIDE.as_ptr(), &mut stride),
                AMediaFormat_getInt32(
                    in_fmt.0.as_ptr(),
                    KEY_SLICE_HEIGHT.as_ptr(),
                    &mut slice_height,
                ),
            )
        };

        if !has_color || color_format != ANDROID_COLOR_FORMAT_YUV420_SEMI_PLANAR {
            return Err(MediaError::Unavailable(format!(
                "unsupported Android encoder input color-format (present={has_color}, value={color_format:#x}; require COLOR_FormatYUV420SemiPlanar=0x15)"
            )));
        }

        let dst_stride = if has_stride {
            if stride < self.config.width as i32 {
                return Err(MediaError::InvalidBitstream(format!(
                    "Android encoder input stride {stride} < width {}",
                    self.config.width
                )));
            }
            stride as usize
        } else {
            self.config.width as usize
        };

        let dst_slice_height = if has_slice_height {
            if slice_height < self.config.height as i32 {
                return Err(MediaError::InvalidBitstream(format!(
                    "Android encoder input slice-height {slice_height} < height {}",
                    self.config.height
                )));
            }
            slice_height as usize
        } else {
            self.config.height as usize
        };

        let _ = android_nv12_padded_footprint(
            self.config.width,
            self.config.height,
            dst_stride,
            dst_slice_height,
        )?;
        self.input_stride = dst_stride;
        self.input_slice_height = dst_slice_height;
        Ok(())
    }

    /// Active encoder configuration.
    #[must_use]
    pub const fn config(&self) -> CameraEncodeConfig {
        self.config
    }

    /// Most recently captured Annex-B SPS/PPS bytes, if any.
    #[must_use]
    pub fn cached_sps_pps(&self) -> &[u8] {
        &self.cached_sps_pps
    }

    fn destroy(&mut self) {
        if let Some(codec) = self.codec.take() {
            if self.started {
                // SAFETY: Sole owner stops the started `AMediaCodec` before deletion.
                let _ = unsafe { AMediaCodec_stop(codec.as_ptr()) };
                self.started = false;
            }
            // SAFETY: Sole owner deletes the stopped `AMediaCodec` exactly once.
            let _ = unsafe { AMediaCodec_delete(codec.as_ptr()) };
        } else {
            self.started = false;
        }
        self.pending_pts.clear();
        self.pending_outputs.clear();
        self.cached_sps_pps.clear();
    }

    /// Request an immediate sync/IDR frame via `AMediaCodec_setParameters("request-sync" = 0)`.
    pub fn request_keyframe(&mut self) -> Result<(), MediaError> {
        let codec = self.codec.ok_or_else(|| {
            MediaError::Unavailable("AMediaCodec video/avc encoder closed".into())
        })?;
        // SAFETY: Allocates a parameter format bundle freed by `MediaFormatGuard`.
        let raw_params = unsafe { AMediaFormat_new() };
        let params = MediaFormatGuard(
            NonNull::new(raw_params)
                .ok_or_else(|| MediaError::Unavailable("AMediaFormat_new failed".into()))?,
        );
        // SAFETY: `codec` and `params` are valid; `KEY_REQUEST_SYNC` is a static C string.
        let rc = unsafe {
            AMediaFormat_setInt32(params.0.as_ptr(), KEY_REQUEST_SYNC.as_ptr(), 0);
            AMediaCodec_setParameters(codec.as_ptr(), params.0.as_ptr())
        };
        if rc != AMEDIA_OK {
            return Err(MediaError::OsStatus {
                context: "AMediaCodec_setParameters(request-sync)",
                status: rc,
            });
        }
        Ok(())
    }

    /// Dynamically adjust target encoding bitrate (kbps).
    pub fn set_bitrate_kbps(&mut self, bitrate_kbps: u32) -> Result<(), MediaError> {
        if bitrate_kbps == 0 {
            return Err(MediaError::InvalidBitstream(
                "bitrate_kbps must be >= 1".into(),
            ));
        }
        let clamped = bitrate_kbps.clamp(64, 50_000);
        self.config.bitrate_kbps = clamped;
        let codec = self.codec.ok_or_else(|| {
            MediaError::Unavailable("AMediaCodec video/avc encoder closed".into())
        })?;
        let bps = clamped.saturating_mul(1000).min(i32::MAX as u32) as i32;
        // SAFETY: Allocates a parameter format bundle freed by `MediaFormatGuard`.
        let raw_params = unsafe { AMediaFormat_new() };
        let params = MediaFormatGuard(
            NonNull::new(raw_params)
                .ok_or_else(|| MediaError::Unavailable("AMediaFormat_new failed".into()))?,
        );
        // SAFETY: `codec` and `params` are valid; `KEY_VIDEO_BITRATE` is a static C string.
        let rc = unsafe {
            AMediaFormat_setInt32(params.0.as_ptr(), KEY_VIDEO_BITRATE.as_ptr(), bps);
            AMediaCodec_setParameters(codec.as_ptr(), params.0.as_ptr())
        };
        if rc != AMEDIA_OK {
            return Err(MediaError::OsStatus {
                context: "AMediaCodec_setParameters(video-bitrate)",
                status: rc,
            });
        }
        Ok(())
    }

    /// Stop, delete, and recreate the `AMediaCodec` cleanly between epochs (avoids undefined
    /// encoder `flush()` behaviour and ensures no buffered frame leaks across transitions).
    pub fn reset(&mut self) {
        self.destroy();
        self.need_initial_keyframe = true;
        let _ = self.init_codec();
    }

    fn drain_available(&mut self, first_timeout_us: i64) -> Result<(), MediaError> {
        let codec = self.codec.ok_or_else(|| {
            MediaError::Unavailable("AMediaCodec video/avc encoder closed".into())
        })?;
        for iter in 0..MAX_DRAIN_ITERS {
            let timeout_us = if iter == 0 { first_timeout_us } else { 0 };
            let mut info = AMediaCodecBufferInfo::default();
            // SAFETY: `codec` is live and started; `info` is valid for writes.
            let out_idx =
                unsafe { AMediaCodec_dequeueOutputBuffer(codec.as_ptr(), &mut info, timeout_us) };
            match out_idx {
                AMEDIACODEC_INFO_TRY_AGAIN_LATER => break,
                AMEDIACODEC_INFO_OUTPUT_FORMAT_CHANGED
                | AMEDIACODEC_INFO_OUTPUT_BUFFERS_CHANGED => continue,
                idx if idx < 0 => {
                    return Err(MediaError::OsStatus {
                        context: "AMediaCodec_dequeueOutputBuffer(video/avc)",
                        status: idx as i32,
                    });
                }
                idx => {
                    let _release_guard = OutputBufferGuard {
                        codec,
                        idx: idx as usize,
                    };
                    if info.size == 0 {
                        continue;
                    }
                    let mut out_size = 0usize;
                    // SAFETY: `idx >= 0` is a valid dequeued output buffer owned until
                    // `_release_guard` drops.
                    let out_ptr = unsafe {
                        AMediaCodec_getOutputBuffer(codec.as_ptr(), idx as usize, &mut out_size)
                    };
                    // API 30-35 contract: ignore `info.offset` and `out_size`; validate `info.size`
                    // directly and read from `out_ptr`.
                    let len = validate_android_avc_output_size(info.size)?;
                    let pts_us = validate_android_pts_us(info.presentation_time_us)?;
                    if out_ptr.is_null() {
                        return Err(MediaError::InvalidBitstream(
                            "AMediaCodec_getOutputBuffer returned null".into(),
                        ));
                    }
                    let mut bytes = vec![0u8; len];
                    // SAFETY: `out_ptr` is non-null and backed by the dequeued output buffer;
                    // `len` is validated `1..=CAMERA_MAX_FRAME_BYTES`. Through API 35 NDK does
                    // not specify `out_size` or `info.offset` relative to `out_ptr`, so we copy
                    // directly from `out_ptr` and release unconditionally via `_release_guard`.
                    unsafe {
                        ptr::copy_nonoverlapping(out_ptr, bytes.as_mut_ptr(), len);
                    }
                    drop(_release_guard);

                    if (info.flags & AMEDIACODEC_BUFFER_FLAG_CODEC_CONFIG) != 0 {
                        if let Some(sps_pps) = extract_annex_b_sps_pps(&bytes) {
                            self.cached_sps_pps = sps_pps;
                        }
                        continue;
                    }
                    let Some(pos) = self.pending_pts.iter().position(|&p| p == pts_us) else {
                        // Drop any output whose PTS does not match a tracked submission.
                        continue;
                    };
                    self.pending_pts.drain(..=pos);

                    if let Some(sps_pps) = extract_annex_b_sps_pps(&bytes) {
                        self.cached_sps_pps = sps_pps;
                    }
                    let is_keyframe = (info.flags & AMEDIACODEC_BUFFER_FLAG_KEY_FRAME) != 0
                        || contains_avc_idr(&bytes);
                    self.pending_outputs.push_back(CameraEncodedFrame {
                        data: bytes,
                        sps_pps: self.cached_sps_pps.clone(),
                        is_keyframe,
                        capture_ts_us: pts_us,
                        width: self.config.width as u16,
                        height: self.config.height as u16,
                    });
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn try_queue_nv12(
        &mut self,
        y: &[u8],
        uv: &[u8],
        width: u32,
        height: u32,
        y_stride: usize,
        uv_stride: usize,
        capture_ts_us: u64,
    ) -> Result<bool, MediaError> {
        let codec = self.codec.ok_or_else(|| {
            MediaError::Unavailable("AMediaCodec video/avc encoder closed".into())
        })?;
        // SAFETY: `codec` is live and started.
        let in_idx = unsafe { AMediaCodec_dequeueInputBuffer(codec.as_ptr(), INPUT_TIMEOUT_US) };
        if in_idx == AMEDIACODEC_INFO_TRY_AGAIN_LATER {
            return Ok(false);
        }
        if in_idx < 0 {
            return Err(MediaError::OsStatus {
                context: "AMediaCodec_dequeueInputBuffer(video/avc)",
                status: in_idx as i32,
            });
        }
        let mut cap = 0usize;
        // SAFETY: `in_idx >= 0` was just returned by `dequeueInputBuffer`.
        let in_buf =
            unsafe { AMediaCodec_getInputBuffer(codec.as_ptr(), in_idx as usize, &mut cap) };
        let (_, padded_footprint) = android_nv12_padded_footprint(
            width,
            height,
            self.input_stride,
            self.input_slice_height,
        )?;
        if in_buf.is_null() || cap < padded_footprint {
            // SAFETY: Return the unused input buffer with size 0 so it never leaks.
            let _ = unsafe {
                AMediaCodec_queueInputBuffer(codec.as_ptr(), in_idx as usize, 0, 0, 0, 0)
            };
            return Err(MediaError::InvalidBitstream(format!(
                "AMediaCodec input buffer too small (cap={cap}, needed={padded_footprint})"
            )));
        }

        // SAFETY: `in_buf` is non-null, exclusively owned until `queueInputBuffer`, and
        // `padded_footprint <= cap` and `<= isize::MAX`.
        let dst = unsafe { std::slice::from_raw_parts_mut(in_buf, padded_footprint) };
        let written = copy_nv12_into_padded_input(
            y,
            uv,
            width,
            height,
            y_stride,
            uv_stride,
            dst,
            self.input_stride,
            self.input_slice_height,
        )?;

        // Clamp PTS to non-negative `i64` range so `validate_android_pts_us` matches on output.
        let safe_pts = capture_ts_us.min(i64::MAX as u64);
        // SAFETY: `in_idx >= 0` is filled with `written` padded NV12 bytes.
        let qrc = unsafe {
            AMediaCodec_queueInputBuffer(codec.as_ptr(), in_idx as usize, 0, written, safe_pts, 0)
        };
        if qrc != AMEDIA_OK {
            return Err(MediaError::OsStatus {
                context: "AMediaCodec_queueInputBuffer(video/avc)",
                status: qrc,
            });
        }
        if self.pending_pts.len() >= MAX_PENDING_PTS {
            self.pending_pts.pop_front();
        }
        self.pending_pts.push_back(safe_pts);
        Ok(true)
    }

    /// Validate NV12 planes, drain pending output, queue input, and drain again.
    /// Returns `Ok(None)` during encoder warmup or transient backpressure.
    #[allow(clippy::too_many_arguments)]
    pub fn encode_nv12(
        &mut self,
        y: &[u8],
        uv: &[u8],
        width: u32,
        height: u32,
        y_stride: usize,
        uv_stride: usize,
        capture_ts_us: u64,
        force_keyframe: bool,
    ) -> Result<Option<CameraEncodedFrame>, MediaError> {
        validate_nv12_plane_geometry(y, uv, width, height, y_stride, uv_stride)?;
        if width != self.config.width || height != self.config.height {
            return Err(MediaError::InvalidDimensions { width, height });
        }
        if self.codec.is_none() || !self.started {
            self.init_codec()?;
        }

        // Always drain before queuing input to prevent backpressure deadlock.
        self.drain_available(0)?;

        if force_keyframe || self.need_initial_keyframe {
            self.request_keyframe()?;
            self.need_initial_keyframe = false;
        }

        let mut queued =
            self.try_queue_nv12(y, uv, width, height, y_stride, uv_stride, capture_ts_us)?;
        if !queued {
            self.drain_available(OUTPUT_TIMEOUT_US)?;
            queued =
                self.try_queue_nv12(y, uv, width, height, y_stride, uv_stride, capture_ts_us)?;
        }
        let _ = queued;

        self.drain_available(OUTPUT_TIMEOUT_US)?;
        Ok(self.pending_outputs.pop_front())
    }
}

impl Drop for AndroidAvcEncoder {
    fn drop(&mut self) {
        self.destroy();
    }
}
