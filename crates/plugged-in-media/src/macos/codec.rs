//! macOS hardware HEVC (`VideoToolbox`) low-latency encoder, re-exporting shared Apple
//! `IOSurface`-backed [`MacPixelBuffer`] and [`MacHevcDecoder`] from [`crate::apple::codec`].

use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};

pub use crate::apple::codec::{
    AppleHevcDecoder, ApplePixelBuffer, MacHevcDecoder, MacPixelBuffer,
    probe_apple_hevc_decode_chroma, video_chroma_capabilities_from_hw_probe,
};
use crate::apple::codec::{
    CfGuard, cf_number_f64, cf_number_i32, cf_number_i64, cv_pixel_format_for, new_cf_dict,
};
use crate::bounded_native::{
    CALLBACK_WAIT_BUDGET, CallbackFence, CallbackRegistry, CallbackWaitError, TEARDOWN_BUDGET,
    run_bounded_teardown,
};
use crate::macos::ffi;
use crate::now_monotonic_us;
use crate::types::{
    EncodedFrame, EncoderConfig, HevcParamSets, MediaError, PixelFormat, VideoCodec,
};

/// `WX-02b`: Sliding window duration (seconds) for `kVTCompressionPropertyKey_DataRateLimits`.
/// Derived strictly from official Apple `VideoToolbox/VTCompressionProperties.h` and QA1958.
pub const VT_DATA_RATE_LIMIT_WINDOW_SECS: f64 = 1.0;

/// Compute the 1-second byte ceiling (`headroom_mult × bps / 8`) for
/// `kVTCompressionPropertyKey_DataRateLimits` (`[CFNumber(SInt64: bytes), CFNumber(Float64: 1.0)]`).
#[inline]
#[must_use]
pub fn vt_data_rate_limit_bytes_for_bps(bps: u32, headroom_mult: f64) -> i64 {
    let mult = if headroom_mult.is_finite() && headroom_mult > 0.0 {
        headroom_mult
    } else {
        1.0
    };
    let bytes = ((f64::from(bps) * mult) / 8.0).round();
    if !bytes.is_finite() || bytes < 1.0 {
        1
    } else {
        bytes as i64
    }
}

/// Apply `kVTCompressionPropertyKey_DataRateLimits` as `[bytes_limit_i64, window_secs_f64]`
/// per official Apple `VideoToolbox/VTCompressionProperties.h` and QA1958.
unsafe fn apply_vt_data_rate_limits(
    session: ffi::VTCompressionSessionRef,
    bps: u32,
    headroom_mult: f64,
) -> ffi::OSStatus {
    let bytes_limit = vt_data_rate_limit_bytes_for_bps(bps, headroom_mult);
    let bytes_num = cf_number_i64(bytes_limit);
    let _bytes_guard = CfGuard(bytes_num.cast());
    let secs_num = cf_number_f64(VT_DATA_RATE_LIMIT_WINDOW_SECS);
    let _secs_guard = CfGuard(secs_num.cast());
    let values: [*const c_void; 2] = [bytes_num.cast(), secs_num.cast()];
    // SAFETY: `values` holds two valid `CFNumberRef` pointers; `kCFTypeArrayCallBacks` retains them.
    let limits_arr = unsafe {
        ffi::CFArrayCreate(
            ptr::null(),
            values.as_ptr(),
            2,
            &raw const ffi::kCFTypeArrayCallBacks,
        )
    };
    let _arr_guard = CfGuard(limits_arr.cast());
    // SAFETY: `session` is live and `limits_arr` is a valid CFArray of 2 CFNumbers `[bytes, secs]`.
    unsafe {
        ffi::VTSessionSetProperty(
            session.cast(),
            ffi::kVTCompressionPropertyKey_DataRateLimits,
            limits_arr.cast(),
        )
    }
}

struct EncodeContext {
    /// Single in-flight frame slot. The ticket it issues is the `sourceFrameRefCon`.
    fence: CallbackFence<EncodeFrameTag, Result<EncodedFrame, MediaError>>,
    width: u32,
    height: u32,
    dropped_frames: AtomicU64,
}

/// Live encoder callback contexts keyed by session token. The token is the
/// `outputCallbackRefCon`, so `VideoToolbox` never holds a pointer into Rust-owned memory.
static ENCODE_CONTEXTS: CallbackRegistry<EncodeContext> = CallbackRegistry::new();

struct EncodeFrameTag {
    frame_id: u32,
    capture_seq: u64,
    capture_ts_us: u64,
    source_pts_us: u64,
    last_injected_input_seq: u64,
}

/// `VTCompressionOutputCallback`.
///
/// Both refcons are opaque integers issued by [`ENCODE_CONTEXTS`] (session token) and
/// [`CallbackFence::begin`] (frame ticket). A callback for a retired session or for a frame whose
/// wait already timed out resolves to nothing and returns without touching any encoder state.
unsafe extern "C" fn vt_encode_callback(
    output_callback_ref_con: *mut c_void,
    source_frame_ref_con: *mut c_void,
    status: ffi::OSStatus,
    info_flags: ffi::VTEncodeInfoFlags,
    sample_buffer: ffi::CMSampleBufferRef,
) {
    let Some(ctx) = ENCODE_CONTEXTS.resolve(output_callback_ref_con.addr()) else {
        return;
    };
    let ticket = source_frame_ref_con.addr();
    let Some(tag) = ctx.fence.claim(ticket) else {
        return;
    };
    // SAFETY: `sample_buffer` is the (possibly null) sample VideoToolbox passed to this callback
    // and stays valid until the callback returns.
    let result =
        unsafe { encoded_frame_from_sample(&ctx, &tag, status, info_flags, sample_buffer) };
    let _ = ctx.fence.deliver(ticket, result);
}

/// Convert one `VTCompressionOutputCallback` delivery into an [`EncodedFrame`].
///
/// # Safety
///
/// `sample_buffer` must be null or a `CMSampleBufferRef` that is valid for the whole call.
unsafe fn encoded_frame_from_sample(
    ctx: &EncodeContext,
    tag: &EncodeFrameTag,
    status: ffi::OSStatus,
    info_flags: ffi::VTEncodeInfoFlags,
    sample_buffer: ffi::CMSampleBufferRef,
) -> Result<EncodedFrame, MediaError> {
    if (info_flags & ffi::kVTEncodeInfo_FrameDropped) != 0 {
        ctx.dropped_frames.fetch_add(1, Ordering::Relaxed);
        return Err(MediaError::FrameDropped(format!(
            "VideoToolbox encoder dropped frame_id={} capture_seq={} (status={status}, info_flags={info_flags:#x})",
            tag.frame_id, tag.capture_seq
        )));
    }

    if status != 0 || sample_buffer.is_null() {
        return Err(MediaError::OsStatus {
            context: "VTCompressionOutputCallback",
            status,
        });
    }

    let encode_done_us = now_monotonic_us();

    // Determine whether this sample is a sync (IDR/key) frame.
    let mut is_keyframe = true;
    // SAFETY: `sample_buffer` is a valid `CMSampleBufferRef` delivered by VideoToolbox.
    let attachments = unsafe { ffi::CMSampleBufferGetSampleAttachmentsArray(sample_buffer, 0) };
    if !attachments.is_null() {
        // SAFETY: `attachments` is a non-null `CFArrayRef`.
        let count = unsafe { ffi::CFArrayGetCount(attachments) };
        if count > 0 {
            // SAFETY: Index 0 is in bounds.
            let dict = unsafe { ffi::CFArrayGetValueAtIndex(attachments, 0) }.cast::<c_void>();
            if !dict.is_null() {
                // SAFETY: `dict` is a `CFDictionaryRef` entry from the sample attachments array.
                let not_sync = unsafe {
                    ffi::CFDictionaryGetValue(dict, ffi::kCMSampleAttachmentKey_NotSync.cast())
                };
                if !not_sync.is_null() {
                    // SAFETY: Compare against `kCFBooleanTrue`.
                    let is_true = unsafe { not_sync == ffi::kCFBooleanTrue.cast() };
                    if is_true {
                        is_keyframe = false;
                    }
                }
            }
        }
    }

    // Extract VPS/SPS/PPS on keyframes so any newly joined or RFI-reset decoder can start immediately.
    let param_sets = if is_keyframe {
        // SAFETY: `sample_buffer` is valid.
        let desc = unsafe { ffi::CMSampleBufferGetFormatDescription(sample_buffer) };
        extract_hevc_param_sets(desc)
    } else {
        None
    };

    // Copy HVCC length-prefixed NALU payload out of the `CMBlockBuffer`.
    // SAFETY: `sample_buffer` is valid.
    let block = unsafe { ffi::CMSampleBufferGetDataBuffer(sample_buffer) };
    if block.is_null() {
        return Err(MediaError::InvalidBitstream(
            "VideoToolbox sample had null CMBlockBuffer".into(),
        ));
    }
    // SAFETY: `block` is a non-null `CMBlockBufferRef`.
    let data_len = unsafe { ffi::CMBlockBufferGetDataLength(block) };
    let mut hvcc_payload = vec![0u8; data_len];
    // SAFETY: `hvcc_payload` has exact capacity `data_len`.
    let copy_status = unsafe {
        ffi::CMBlockBufferCopyDataBytes(
            block,
            0,
            data_len,
            hvcc_payload.as_mut_ptr().cast::<c_void>(),
        )
    };
    if copy_status != 0 {
        return Err(MediaError::OsStatus {
            context: "CMBlockBufferCopyDataBytes",
            status: copy_status,
        });
    }

    Ok(EncodedFrame {
        frame_id: tag.frame_id,
        capture_seq: tag.capture_seq,
        capture_ts_us: tag.capture_ts_us,
        source_pts_us: tag.source_pts_us,
        encode_done_us,
        last_injected_input_seq: tag.last_injected_input_seq,
        send_ts_us: 0,
        first_slice_rx_us: 0,
        fec_recovered: false,
        width: ctx.width,
        height: ctx.height,
        codec: VideoCodec::Hevc,
        is_keyframe,
        param_sets,
        hvcc_payload,
    })
}

/// Owned `VTCompressionSessionRef` handed to the bounded teardown worker.
struct RetiredCompressionSession(ffi::VTCompressionSessionRef);

// SAFETY: The session's callback token is retired before this value is built, the encoder never
// touches the session again, and `VTCompressionSessionInvalidate` / `CFRelease` may be called
// from any thread.
unsafe impl Send for RetiredCompressionSession {}

impl RetiredCompressionSession {
    fn invalidate_and_release(self) {
        // SAFETY: `self.0` is a live session owned exclusively by this value.
        unsafe {
            ffi::VTCompressionSessionInvalidate(self.0);
            ffi::CFRelease(self.0.cast());
        }
    }
}

fn extract_hevc_param_sets(desc: ffi::CMFormatDescriptionRef) -> Option<HevcParamSets> {
    if desc.is_null() {
        return None;
    }
    let mut count: usize = 0;
    // SAFETY: Query parameter set count from valid `CMFormatDescriptionRef`.
    let st = unsafe {
        ffi::CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(
            desc,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut count,
            ptr::null_mut(),
        )
    };
    if st != 0 || count < 3 {
        return None;
    }

    let read_ps = |index: usize| -> Option<Vec<u8>> {
        let mut p: *const u8 = ptr::null();
        let mut sz: usize = 0;
        // SAFETY: `index < count` for valid `desc`.
        let r = unsafe {
            ffi::CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(
                desc,
                index,
                &mut p,
                &mut sz,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if r != 0 || p.is_null() || sz == 0 {
            return None;
        }
        // SAFETY: CoreMedia guarantees `p` is valid for `sz` bytes while `desc` is alive.
        Some(unsafe { std::slice::from_raw_parts(p, sz) }.to_vec())
    };

    Some(HevcParamSets {
        vps: read_ps(0)?,
        sps: read_ps(1)?,
        pps: read_ps(2)?,
    })
}

/// Apple Silicon low-latency hardware HEVC encoder (`VideoToolbox`).
pub struct MacHevcEncoder {
    session: ffi::VTCompressionSessionRef,
    ctx: Arc<EncodeContext>,
    /// Session token registered in [`ENCODE_CONTEXTS`] and passed as `outputCallbackRefCon`.
    callback_token: usize,
    config: EncoderConfig,
    frame_counter: i64,
    quality_preset: plugged_in_protocol::QualityPreset,
    data_rate_limits_active: bool,
    data_rate_limits_initial_status: Option<ffi::OSStatus>,
    data_rate_limits_last_status: Option<ffi::OSStatus>,
}

// SAFETY: `VTCompressionSessionRef` is accessed exclusively under `&mut self` and its shared
// `EncodeContext` is internally synchronized; moving an idle encoder between threads (e.g. from
// the one-shot prewarm thread to the dedicated host encoder thread after frame #0 completes) has
// no concurrent access.
unsafe impl Send for MacHevcEncoder {}

impl MacHevcEncoder {
    pub fn new(config: EncoderConfig) -> Result<Self, MediaError> {
        if config.width == 0
            || config.height == 0
            || !config.width.is_multiple_of(2)
            || !config.height.is_multiple_of(2)
        {
            return Err(MediaError::InvalidDimensions {
                width: config.width,
                height: config.height,
            });
        }

        let ctx = Arc::new(EncodeContext {
            fence: CallbackFence::new(),
            width: config.width,
            height: config.height,
            dropped_frames: AtomicU64::new(0),
        });
        // The refcon is an integer token, not a pointer: a callback that outlives this encoder
        // resolves to nothing instead of dereferencing freed memory.
        let callback_token = ENCODE_CONTEXTS.register(Arc::clone(&ctx));
        let ctx_ptr: *mut c_void = ptr::without_provenance_mut(callback_token);

        // Request Apple Silicon hardware-accelerated HEVC encoder explicitly.
        // Empirical M3 Pro finding: do NOT set `EnableLowLatencyRateControl` on macOS 26/27,
        // as it silently drops `UsingHardwareAcceleratedVideoEncoder` to `false` and rejects
        // `PrioritizeEncodingSpeedOverQuality` with `kVTPropertyNotSupportedErr (-12900)`.
        let enc_spec = new_cf_dict(2);
        let _enc_spec_guard = CfGuard(enc_spec.cast());
        // SAFETY: Setting SDK constant key/value on valid mutable dictionary.
        unsafe {
            ffi::CFDictionarySetValue(
                enc_spec,
                ffi::kVTVideoEncoderSpecification_RequireHardwareAcceleratedVideoEncoder.cast(),
                ffi::kCFBooleanTrue.cast(),
            );
        }

        // Provide explicit NV12 IOSurface + Metal source buffer attributes so VideoToolbox
        // avoids implicit pixel-transfer negotiation on the hot path.
        let src_attrs = new_cf_dict(3);
        let _src_attrs_guard = CfGuard(src_attrs.cast());
        let src_ios_props = new_cf_dict(0);
        let _src_ios_guard = CfGuard(src_ios_props.cast());
        let src_pix_fmt =
            cf_number_i32(cv_pixel_format_for(config.pixel_format, config.matrix) as i32);
        let _src_pix_guard = CfGuard(src_pix_fmt.cast());
        // SAFETY: Setting standard CoreVideo dictionary keys with valid CF values.
        unsafe {
            ffi::CFDictionarySetValue(
                src_attrs,
                ffi::kCVPixelBufferPixelFormatTypeKey.cast(),
                src_pix_fmt.cast(),
            );
            ffi::CFDictionarySetValue(
                src_attrs,
                ffi::kCVPixelBufferIOSurfacePropertiesKey.cast(),
                src_ios_props.cast(),
            );
            ffi::CFDictionarySetValue(
                src_attrs,
                ffi::kCVPixelBufferMetalCompatibilityKey.cast(),
                ffi::kCFBooleanTrue.cast(),
            );
        }

        let mut session: ffi::VTCompressionSessionRef = ptr::null_mut();
        // SAFETY: Valid arguments; `ctx_ptr` is an opaque registry token that is never dereferenced.
        let status = unsafe {
            ffi::VTCompressionSessionCreate(
                ptr::null(),
                config.width as i32,
                config.height as i32,
                ffi::kCMVideoCodecType_HEVC,
                enc_spec.cast(),
                src_attrs.cast(),
                ptr::null(),
                Some(vt_encode_callback),
                ctx_ptr,
                &mut session,
            )
        };
        if status != 0 || session.is_null() {
            ENCODE_CONTEXTS.retire(callback_token);
            return Err(MediaError::OsStatus {
                context: "VTCompressionSessionCreate",
                status,
            });
        }

        // Configure sub-frame low-latency encoding: 0 B-frames, speed priority, true infinite GOP.
        // Empirical M3 Pro finding: `RealTime = false` + `MaximizePowerEfficiency = false` +
        // `PrioritizeEncodingSpeedOverQuality = true` runs the hardware Media Engine at full
        // burst clock (6.04ms P50 / 6.66ms P95) instead of pacing down to save power.
        let clamped_bps = config.target_bitrate_bps.clamp(750_000, 120_000_000);
        let bitrate_num = cf_number_i32(clamped_bps as i32);
        let _bitrate_guard = CfGuard(bitrate_num.cast());
        let fps_num = cf_number_i32(config.fps as i32);
        let _fps_guard = CfGuard(fps_num.cast());
        let max_gop_num = cf_number_i32(i32::MAX);
        let _gop_guard = CfGuard(max_gop_num.cast());

        // SAFETY: `session` is a live `VTCompressionSessionRef` and property values are valid CF objects.
        unsafe {
            let _ = ffi::VTSessionSetProperty(
                session.cast(),
                ffi::kVTCompressionPropertyKey_RealTime,
                ffi::kCFBooleanFalse,
            );
            let _ = ffi::VTSessionSetProperty(
                session.cast(),
                ffi::kVTCompressionPropertyKey_MaximizePowerEfficiency,
                ffi::kCFBooleanFalse,
            );
            let _ = ffi::VTSessionSetProperty(
                session.cast(),
                ffi::kVTCompressionPropertyKey_AllowFrameReordering,
                ffi::kCFBooleanFalse,
            );
            let _ = ffi::VTSessionSetProperty(
                session.cast(),
                ffi::kVTCompressionPropertyKey_PrioritizeEncodingSpeedOverQuality,
                ffi::kCFBooleanTrue,
            );
            let mut owned_profile_guard: Option<CfGuard> = None;
            let profile_level = match config.pixel_format {
                PixelFormat::Nv12 => ffi::kVTProfileLevel_HEVC_Main_AutoLevel,
                PixelFormat::P010 => ffi::kVTProfileLevel_HEVC_Main10_AutoLevel,
                PixelFormat::P422_10 => ffi::kVTProfileLevel_HEVC_Main42210_AutoLevel,
                PixelFormat::P444_8 => {
                    // `kVTProfileLevel_HEVC_Main444_AutoLevel` is advertised at runtime by Apple
                    // Silicon `ave.hevc` as `"HEVC_Main444_AutoLevel"` without a C linker symbol.
                    let s = ffi::CFStringCreateWithCString(
                        ptr::null(),
                        c"HEVC_Main444_AutoLevel".as_ptr(),
                        ffi::kCFStringEncodingUTF8,
                    );
                    if s.is_null() {
                        ffi::kVTProfileLevel_HEVC_Main_AutoLevel
                    } else {
                        owned_profile_guard = Some(CfGuard(s));
                        s
                    }
                }
            };
            let _ = ffi::VTSessionSetProperty(
                session.cast(),
                ffi::kVTCompressionPropertyKey_ProfileLevel,
                profile_level,
            );
            drop(owned_profile_guard);
            let _ = ffi::VTSessionSetProperty(
                session.cast(),
                ffi::kVTCompressionPropertyKey_AverageBitRate,
                bitrate_num.cast(),
            );
            let _ = ffi::VTSessionSetProperty(
                session.cast(),
                ffi::kVTCompressionPropertyKey_ExpectedFrameRate,
                fps_num.cast(),
            );
            let _ = ffi::VTSessionSetProperty(
                session.cast(),
                ffi::kVTCompressionPropertyKey_MaxKeyFrameInterval,
                max_gop_num.cast(),
            );
        }

        // `WX-02b`: Configurable `kVTCompressionPropertyKey_DataRateLimits` ALONE.
        // Never touch `MaxFrameDelayCount` or `EnableLowLatencyRateControl`.
        // Explicitly falls back to unconstrained if `VTSessionSetProperty` returns `OSStatus != 0`.
        let (data_rate_limits_initial_status, data_rate_limits_active) = if let Some(mult) = config
            .data_rate_limit_multiplier
            .filter(|m| m.is_finite() && *m > 0.0)
        {
            // SAFETY: `session` is a live `VTCompressionSessionRef`.
            let st = unsafe { apply_vt_data_rate_limits(session, clamped_bps, mult) };
            (Some(st), st == 0)
        } else {
            (None, false)
        };

        // SAFETY: `session` is a live `VTCompressionSessionRef`.
        unsafe {
            let _ = ffi::VTCompressionSessionPrepareToEncodeFrames(session);
        }

        Ok(Self {
            session,
            ctx,
            callback_token,
            config,
            frame_counter: 0,
            quality_preset: plugged_in_protocol::QualityPreset::Auto,
            data_rate_limits_active,
            data_rate_limits_initial_status,
            data_rate_limits_last_status: data_rate_limits_initial_status,
        })
    }

    /// Apply a live viewer-selected [`plugged_in_protocol::QualityPreset`] on the active
    /// `VTCompressionSession` without recreating it or modifying `DataRateLimits` / bitrate:
    /// - `CrispText`: `PrioritizeEncodingSpeedOverQuality = false`
    /// - `Auto` / `LowLatencyMotion`: `PrioritizeEncodingSpeedOverQuality = true`
    pub fn set_quality_preset(
        &mut self,
        preset: plugged_in_protocol::QualityPreset,
    ) -> Result<(), MediaError> {
        if preset == self.quality_preset {
            return Ok(());
        }
        // SAFETY: `self.session` is live and both key/value are SDK constants.
        let st = unsafe {
            let speed_over_quality = match preset {
                plugged_in_protocol::QualityPreset::CrispText => ffi::kCFBooleanFalse,
                plugged_in_protocol::QualityPreset::Auto
                | plugged_in_protocol::QualityPreset::LowLatencyMotion => ffi::kCFBooleanTrue,
            };
            ffi::VTSessionSetProperty(
                self.session.cast(),
                ffi::kVTCompressionPropertyKey_PrioritizeEncodingSpeedOverQuality,
                speed_over_quality,
            )
        };
        if st != 0 {
            return Err(MediaError::OsStatus {
                context: "VTSessionSetProperty(PrioritizeEncodingSpeedOverQuality)",
                status: st,
            });
        }
        self.quality_preset = preset;
        Ok(())
    }

    /// Returns `true` when VideoToolbox selected Apple Silicon's hardware Media Engine.
    pub fn is_hardware_accelerated(&self) -> bool {
        let mut hw_val: ffi::CFTypeRef = ptr::null();
        // SAFETY: `self.session` is live; query read-only hardware-acceleration boolean.
        let st = unsafe {
            ffi::VTSessionCopyProperty(
                self.session.cast(),
                ffi::kVTCompressionPropertyKey_UsingHardwareAcceleratedVideoEncoder,
                ptr::null(),
                &mut hw_val,
            )
        };
        if st != 0 || hw_val.is_null() {
            return false;
        }
        // SAFETY: Compare against `kCFBooleanTrue` and release the copied property value.
        unsafe {
            let v = hw_val == ffi::kCFBooleanTrue;
            ffi::CFRelease(hw_val);
            v
        }
    }

    /// Dynamically adjust target HEVC encoder bitrate in kbps without recreating the
    /// `VTCompressionSession` (driven by live `VirtualAbrV4` + `VideoAck` feedback).
    pub fn set_bitrate_kbps(&mut self, kbps: u32) -> Result<(), MediaError> {
        let clamped_kbps = kbps.clamp(750, 120_000);
        let bps = clamped_kbps.saturating_mul(1_000);
        let bitrate_num = cf_number_i32(bps as i32);
        let _bitrate_guard = CfGuard(bitrate_num.cast());
        // SAFETY: `self.session` is live and `bitrate_num` is a valid CFNumber.
        let st = unsafe {
            ffi::VTSessionSetProperty(
                self.session.cast(),
                ffi::kVTCompressionPropertyKey_AverageBitRate,
                bitrate_num.cast(),
            )
        };
        if st != 0 {
            return Err(MediaError::OsStatus {
                context: "VTSessionSetProperty(AverageBitRate)",
                status: st,
            });
        }
        self.config.target_bitrate_bps = bps;
        // Coherently update `kVTCompressionPropertyKey_DataRateLimits` whenever ABR moves
        // `AverageBitRate` so ABR ramp-up/ramp-down never leaves a stale burst ceiling.
        // Falls back cleanly to unconstrained if VideoToolbox returns `OSStatus != 0`.
        if self.data_rate_limits_active
            && let Some(mult) = self
                .config
                .data_rate_limit_multiplier
                .filter(|m| m.is_finite() && *m > 0.0)
        {
            // SAFETY: `self.session` is live.
            let drl_st = unsafe { apply_vt_data_rate_limits(self.session, bps, mult) };
            self.data_rate_limits_last_status = Some(drl_st);
            if drl_st != 0 {
                self.data_rate_limits_active = false;
            }
        }
        Ok(())
    }

    /// Whether `kVTCompressionPropertyKey_DataRateLimits` is currently active on this session
    /// (`false` when unconfigured or after fallback on non-zero `OSStatus`).
    #[must_use]
    pub fn data_rate_limits_active(&self) -> bool {
        self.data_rate_limits_active
    }

    /// Configured `DataRateLimits` headroom multiplier (`None` when disabled).
    #[must_use]
    pub fn data_rate_limit_multiplier(&self) -> Option<f64> {
        self.config
            .data_rate_limit_multiplier
            .filter(|m| m.is_finite() && *m > 0.0)
    }

    /// Exact `OSStatus` returned by `VTSessionSetProperty(kVTCompressionPropertyKey_DataRateLimits)`
    /// at session creation (`None` when `data_rate_limit_multiplier` is `None`).
    #[must_use]
    pub fn data_rate_limits_initial_status(&self) -> Option<i32> {
        self.data_rate_limits_initial_status
    }

    /// Exact `OSStatus` returned by the most recent `VTSessionSetProperty(DataRateLimits)` call
    /// (session creation or dynamic [`Self::set_bitrate_kbps`]; `None` when disabled).
    #[must_use]
    pub fn data_rate_limits_last_status(&self) -> Option<i32> {
        self.data_rate_limits_last_status
    }

    /// Query `VTSessionCopyProperty(kVTCompressionPropertyKey_DataRateLimits)` and decode any
    /// `[bytes_i64, window_secs_f64, ...]` pairs currently active on the `VTCompressionSession`.
    pub fn data_rate_limits_readback(&self) -> Result<Option<Vec<(i64, f64)>>, i32> {
        let mut val: ffi::CFTypeRef = ptr::null();
        // SAFETY: `self.session` is live; `VTSessionCopyProperty` allocates/retains `val` on success.
        let st = unsafe {
            ffi::VTSessionCopyProperty(
                self.session.cast(),
                ffi::kVTCompressionPropertyKey_DataRateLimits,
                ptr::null(),
                &mut val,
            )
        };
        if st != 0 {
            return Err(st);
        }
        if val.is_null() {
            return Ok(None);
        }
        let _guard = CfGuard(val);
        // SAFETY: `val` is a `CFArrayRef` of alternating `CFNumber` `(bytes, seconds)` pairs.
        let count = unsafe { ffi::CFArrayGetCount(val) };
        if count <= 0 {
            return Ok(None);
        }
        let mut pairs = Vec::with_capacity((count / 2) as usize);
        let mut idx: ffi::CFIndex = 0;
        while idx + 1 < count {
            // SAFETY: `idx` is in bounds of `val`.
            let bytes_ref = unsafe { ffi::CFArrayGetValueAtIndex(val, idx) };
            // SAFETY: `idx + 1` is in bounds of `val`.
            let secs_ref = unsafe { ffi::CFArrayGetValueAtIndex(val, idx + 1) };
            let mut bytes_val: i64 = 0;
            let mut secs_val: f64 = 0.0;
            if !bytes_ref.is_null() && !secs_ref.is_null() {
                // SAFETY: `bytes_ref` is a `CFNumberRef` per `VTCompressionProperties.h`.
                let ok_b = unsafe {
                    ffi::CFNumberGetValue(
                        bytes_ref,
                        ffi::kCFNumberSInt64Type,
                        (&raw mut bytes_val).cast::<c_void>(),
                    )
                };
                // SAFETY: `secs_ref` is a `CFNumberRef` per `VTCompressionProperties.h`.
                let ok_s = unsafe {
                    ffi::CFNumberGetValue(
                        secs_ref,
                        ffi::kCFNumberFloat64Type,
                        (&raw mut secs_val).cast::<c_void>(),
                    )
                };
                if ok_b != 0 && ok_s != 0 {
                    pairs.push((bytes_val, secs_val));
                }
            }
            idx += 2;
        }
        Ok(Some(pairs))
    }

    /// Cumulative count of frames dropped by VideoToolbox (`kVTEncodeInfo_FrameDropped`).
    pub fn dropped_frames(&self) -> u64 {
        self.ctx.dropped_frames.load(Ordering::Relaxed)
    }

    /// Cumulative count of encodes whose completion callback did not arrive within
    /// [`CALLBACK_WAIT_BUDGET`].
    pub fn callback_timeouts(&self) -> u64 {
        self.ctx.fence.timeouts()
    }

    /// Cumulative count of completion callbacks that arrived after their frame had already timed
    /// out (or failed synchronously) and were discarded.
    pub fn late_callbacks(&self) -> u64 {
        self.ctx.fence.late_callbacks()
    }

    /// Encode an `IOSurface`-backed [`MacPixelBuffer`] into a low-latency HEVC [`EncodedFrame`].
    pub fn encode_pixel_buffer(
        &mut self,
        buffer: &MacPixelBuffer,
        frame_id: u32,
        capture_ts_us: u64,
        force_keyframe: bool,
    ) -> Result<EncodedFrame, MediaError> {
        self.encode_pixel_buffer_with_meta(
            buffer,
            frame_id,
            0,
            capture_ts_us,
            capture_ts_us,
            0,
            force_keyframe,
        )
    }

    /// Encode an `IOSurface`-backed [`MacPixelBuffer`] with explicit capture sequence, OS source
    /// presentation timestamp, and latest host-injected input sequence metadata.
    #[allow(clippy::too_many_arguments)]
    pub fn encode_pixel_buffer_with_meta(
        &mut self,
        buffer: &MacPixelBuffer,
        frame_id: u32,
        capture_seq: u64,
        capture_ts_us: u64,
        source_pts_us: u64,
        last_injected_input_seq: u64,
        force_keyframe: bool,
    ) -> Result<EncodedFrame, MediaError> {
        let pts = ffi::CMTime::new(self.frame_counter, self.config.fps as i32);
        let dur = ffi::CMTime::new(1, self.config.fps as i32);
        self.frame_counter += 1;

        let frame_props_guard;
        let frame_props: ffi::CFDictionaryRef = if force_keyframe {
            let dict = new_cf_dict(1);
            // SAFETY: Valid dictionary + SDK key/value constants.
            unsafe {
                ffi::CFDictionarySetValue(
                    dict,
                    ffi::kVTEncodeFrameOptionKey_ForceKeyFrame.cast(),
                    ffi::kCFBooleanTrue.cast(),
                );
            }
            frame_props_guard = Some(CfGuard(dict.cast()));
            dict.cast()
        } else {
            frame_props_guard = None;
            ptr::null()
        };
        let _ = &frame_props_guard;

        // The frame metadata stays in Rust-owned memory. VideoToolbox only carries the ticket, so
        // neither a timeout nor a synchronous error can free something a callback still uses.
        let ticket = self.ctx.fence.begin(EncodeFrameTag {
            frame_id,
            capture_seq,
            capture_ts_us,
            source_pts_us,
            last_injected_input_seq,
        });

        let mut encode_info_flags: ffi::VTEncodeInfoFlags = 0;
        // SAFETY: `self.session` and `buffer.raw_pixel_buffer()` are live; the frame refcon is an
        // opaque ticket that is never dereferenced.
        let status = unsafe {
            ffi::VTCompressionSessionEncodeFrame(
                self.session,
                buffer.raw_pixel_buffer(),
                pts,
                dur,
                frame_props,
                ptr::without_provenance_mut(ticket),
                &mut encode_info_flags,
            )
        };
        if status != 0 {
            // Fence the ticket. If VideoToolbox still invokes the callback it is discarded.
            self.ctx.fence.cancel(ticket);
            if (encode_info_flags & ffi::kVTEncodeInfo_FrameDropped) != 0 {
                self.ctx.dropped_frames.fetch_add(1, Ordering::Relaxed);
                return Err(MediaError::FrameDropped(format!(
                    "VTCompressionSessionEncodeFrame dropped frame_id={frame_id} capture_seq={capture_seq} (status={status})"
                )));
            }
            return Err(MediaError::OsStatus {
                context: "VTCompressionSessionEncodeFrame",
                status,
            });
        }

        // With `AllowFrameReordering = false`, Apple Silicon's hardware Media Engine invokes
        // `vt_encode_callback` immediately upon frame completion without needing a full
        // `VTCompressionSessionCompleteFrames` pipeline drain. The wait is bounded: a wedged
        // encoder service fails this frame instead of hanging the capture thread, and the late
        // completion (if it ever arrives) is discarded by the fence.
        match self.ctx.fence.wait(ticket, CALLBACK_WAIT_BUDGET) {
            Ok(result) => result,
            Err(CallbackWaitError::TimedOut { waited }) => Err(MediaError::Unavailable(format!(
                "VideoToolbox encoder callback timed out after {} ms (frame_id={frame_id} capture_seq={capture_seq})",
                waited.as_millis()
            ))),
            Err(CallbackWaitError::Superseded) => Err(MediaError::Unavailable(format!(
                "VideoToolbox encoder frame_id={frame_id} was superseded before completion"
            ))),
        }
    }
}

impl Drop for MacHevcEncoder {
    fn drop(&mut self) {
        // Fence first: from here on every callback of this session resolves to nothing, so no
        // ordering between `VTCompressionSessionInvalidate` and a late callback can reach freed
        // state.
        ENCODE_CONTEXTS.retire(self.callback_token);
        self.ctx.fence.invalidate();
        if !self.session.is_null() {
            let session = RetiredCompressionSession(self.session);
            self.session = ptr::null_mut();
            // A wedged encoder service must not hang session shutdown. Past the deadline the
            // invalidate call is abandoned and reported via `abandoned_native_workers()`.
            let _ = run_bounded_teardown("vt-encoder-invalidate", TEARDOWN_BUDGET, move || {
                session.invalidate_and_release();
            });
        }
    }
}

enum PrewarmEncState<E = MacHevcEncoder> {
    NotStarted,
    InProgress,
    Ready(Option<E>),
}

struct PrewarmSlot<E = MacHevcEncoder> {
    state: Mutex<PrewarmEncState<E>>,
    cv: Condvar,
}

impl<E> PrewarmSlot<E> {
    fn new() -> Self {
        Self {
            state: Mutex::new(PrewarmEncState::NotStarted),
            cv: Condvar::new(),
        }
    }

    /// Claim the slot for initial one-shot warmup (transitions `NotStarted -> InProgress`).
    fn begin_initial(&self) -> bool {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !matches!(*guard, PrewarmEncState::NotStarted) {
            return false;
        }
        *guard = PrewarmEncState::InProgress;
        true
    }

    /// Transition `Ready(None) -> NotStarted` and claim `NotStarted -> InProgress` atomically
    /// so at most one warm encoder is ever in flight or cached at a time.
    fn begin_rearm(&self) -> bool {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if matches!(*guard, PrewarmEncState::Ready(None)) {
            *guard = PrewarmEncState::NotStarted;
        }
        if !matches!(*guard, PrewarmEncState::NotStarted) {
            return false;
        }
        *guard = PrewarmEncState::InProgress;
        true
    }

    /// Roll back an `InProgress` claim if spawning the background prewarm thread fails.
    fn abort_in_progress(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if matches!(*guard, PrewarmEncState::InProgress) {
            *guard = PrewarmEncState::NotStarted;
            self.cv.notify_all();
        }
    }

    fn finish(&self, warmed: Option<E>) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = PrewarmEncState::Ready(warmed);
        self.cv.notify_all();
    }

    fn take_matching(
        &self,
        wait_timeout: std::time::Duration,
        matches: impl FnOnce(&E) -> bool,
    ) -> Option<E> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if matches!(*guard, PrewarmEncState::InProgress) {
            let (g, _) = self
                .cv
                .wait_timeout_while(guard, wait_timeout, |s| {
                    matches!(*s, PrewarmEncState::InProgress)
                })
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard = g;
        }
        match &mut *guard {
            PrewarmEncState::Ready(slot) => {
                if slot.as_ref().is_some_and(matches) {
                    slot.take()
                } else {
                    None
                }
            }
            _ => None,
        }
    }
}

struct PrewarmFinishGuard<'a, E> {
    slot: &'a PrewarmSlot<E>,
    finished: bool,
}

impl<'a, E> PrewarmFinishGuard<'a, E> {
    fn new(slot: &'a PrewarmSlot<E>) -> Self {
        Self {
            slot,
            finished: false,
        }
    }

    fn complete(mut self, warmed: Option<E>) {
        self.finished = true;
        self.slot.finish(warmed);
    }
}

impl<E> Drop for PrewarmFinishGuard<'_, E> {
    fn drop(&mut self) {
        if !self.finished {
            self.slot.finish(None);
        }
    }
}

fn prewarm_enc_slot() -> &'static PrewarmSlot<MacHevcEncoder> {
    static SLOT: OnceLock<PrewarmSlot<MacHevcEncoder>> = OnceLock::new();
    SLOT.get_or_init(PrewarmSlot::new)
}

fn build_prewarmed_hevc_encoder() -> Option<MacHevcEncoder> {
    let cfg = EncoderConfig {
        width: 1920,
        height: 1080,
        fps: 60,
        target_bitrate_bps: 20_000_000,
        codec: VideoCodec::Hevc,
        pixel_format: PixelFormat::Nv12,
        matrix: crate::types::ColorMatrix::Bt709Full,
        data_rate_limit_multiplier: EncoderConfig::default_vt_data_rate_limit_multiplier(),
    };
    match (
        MacHevcEncoder::new(cfg),
        MacPixelBuffer::new_nv12(1920, 1080, crate::types::ColorMatrix::Bt709Full),
    ) {
        (Ok(mut enc), Ok(pb)) => {
            if enc.encode_pixel_buffer(&pb, 0, 0, true).is_ok() {
                Some(enc)
            } else {
                None
            }
        }
        _ => None,
    }
}

impl MacHevcEncoder {
    /// Take the ready-to-encode 1080p session warmed by [`prewarm_hevc_encoder_service`] or
    /// [`rearm_hevc_encoder_prewarm`] if its stream geometry/format/rate-limit config matches
    /// `config` (reusing across fps changes such as `60 -> 120` by updating `ExpectedFrameRate`),
    /// avoiding a duplicate `VTCompressionSessionCreate` and cold Frame #1 IDR on TTFF;
    /// otherwise create a fresh one.
    pub fn take_prewarmed_or_new(config: EncoderConfig) -> Result<Self, MediaError> {
        let taken = prewarm_enc_slot().take_matching(std::time::Duration::from_secs(2), |enc| {
            enc.config.width == config.width
                && enc.config.height == config.height
                && enc.config.codec == config.codec
                && enc.config.pixel_format == config.pixel_format
                && enc.config.matrix == config.matrix
                && enc.config.data_rate_limit_multiplier == config.data_rate_limit_multiplier
        });
        if let Some(mut enc) = taken {
            let mut reconfigured = true;
            let fps = config.fps.max(1);
            if enc.config.fps != fps {
                let fps_num = cf_number_i32(fps as i32);
                let _fps_guard = CfGuard(fps_num.cast());
                // SAFETY: `enc.session` is live and `fps_num` is a valid CFNumber.
                let status = unsafe {
                    ffi::VTSessionSetProperty(
                        enc.session.cast(),
                        ffi::kVTCompressionPropertyKey_ExpectedFrameRate,
                        fps_num.cast(),
                    )
                };
                if status == 0 {
                    enc.config.fps = fps;
                } else {
                    reconfigured = false;
                }
            }
            if reconfigured {
                let target_kbps = (config.target_bitrate_bps / 1_000).clamp(750, 120_000);
                if enc.config.target_bitrate_bps != target_kbps.saturating_mul(1_000)
                    && enc.set_bitrate_kbps(target_kbps).is_err()
                {
                    reconfigured = false;
                }
            }
            if reconfigured {
                return Ok(enc);
            }
            drop(enc);
        }
        Self::new(config)
    }
}

/// Runtime probe for VideoToolbox hardware HEVC Main 10 (`P010`) encoder support.
///
/// Cached once per process via [`std::sync::OnceLock`]. Attempts to construct a small
/// `256x256` Main 10 `MacHevcEncoder` and immediately drops it, failing closed (`false`)
/// if the session cannot be created on hardware.
#[must_use]
pub fn probe_videotoolbox_p010_support() -> bool {
    static SUPPORTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SUPPORTED.get_or_init(|| {
        let cfg = EncoderConfig {
            width: 256,
            height: 256,
            fps: 30,
            target_bitrate_bps: 1_000_000,
            codec: VideoCodec::Hevc,
            pixel_format: PixelFormat::P010,
            matrix: crate::ColorMatrix::Bt709Full,
            data_rate_limit_multiplier: None,
        };
        MacHevcEncoder::new(cfg).is_ok_and(|enc| enc.is_hardware_accelerated())
    })
}

/// Pre-warm Apple's `VTEncoderXPCService` / hardware HEVC encode service once per process.
///
/// The first `VTCompressionSessionCreate` + Frame #1 IDR encode in a macOS process pays ~220 ms
/// launching `VTEncoderXPCService` and warming the hardware Media Engine. Warming a `1920x1080`
/// session asynchronously during QUIC handshake/rendezvous and stashing it for
/// [`MacHevcEncoder::take_prewarmed_or_new`] eliminates both the duplicate session creation and
/// the cold 1080p Frame #1 IDR penalty off the TTFF critical path.
pub fn prewarm_hevc_encoder_service() {
    let slot = prewarm_enc_slot();
    if !slot.begin_initial() {
        return;
    }
    let guard = PrewarmFinishGuard::new(slot);
    guard.complete(build_prewarmed_hevc_encoder());
}

/// Re-arm the cached 1080p60 `VideoToolbox` HEVC prewarm slot for subsequent sessions in a
/// long-lived host process.
///
/// Transitions an already-consumed `Ready(None)` slot back through `NotStarted -> InProgress`
/// (or starts an unstarted slot) while keeping at most one warm session in flight or cached,
/// then warms a fresh `VTCompressionSession` on a background QoS-elevated thread.
pub fn rearm_hevc_encoder_prewarm() {
    let slot = prewarm_enc_slot();
    if !slot.begin_rearm() {
        return;
    }
    if std::thread::Builder::new()
        .name("pi-vt-enc-prewarm".into())
        .spawn(|| {
            crate::apple::elevate_media_thread_qos();
            let guard = PrewarmFinishGuard::new(prewarm_enc_slot());
            guard.complete(build_prewarmed_hevc_encoder());
        })
        .is_err()
    {
        slot.abort_in_progress();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pattern::{
        generate_test_card, generate_test_card_with_format, nv12_to_rgba_bt709_full,
        verify_rendered_rgba,
    };
    use crate::types::ColorMatrix;

    #[test]
    fn macos_videotoolbox_hevc_roundtrip_passes_barcode_and_color_oracle() {
        let width = 1280;
        let height = 720;
        let cfg = EncoderConfig {
            width,
            height,
            fps: 60,
            target_bitrate_bps: 20_000_000,
            codec: VideoCodec::Hevc,
            pixel_format: PixelFormat::Nv12,
            matrix: ColorMatrix::Bt709Full,
            data_rate_limit_multiplier: None,
        };
        let mut enc = MacHevcEncoder::new(cfg).expect("create VT HEVC encoder");
        let mut dec = MacHevcDecoder::new(ColorMatrix::Bt709Full);
        let mut src_pb = MacPixelBuffer::new_nv12(width, height, ColorMatrix::Bt709Full)
            .expect("create IOSurface CVPixelBuffer");
        assert!(
            src_pb.has_iosurface(),
            "source buffer must be IOSurface-backed"
        );

        for frame_id in 1..=5u32 {
            let (nv12, ref_rgba) = generate_test_card(width, height, frame_id);
            src_pb.copy_from_nv12(nv12.planes()).unwrap();
            let encoded = enc
                .encode_pixel_buffer(&src_pb, frame_id, frame_id as u64 * 16_666, frame_id == 1)
                .expect("encode HEVC frame");
            assert!(!encoded.hvcc_payload.is_empty());
            if frame_id == 1 {
                assert!(encoded.is_keyframe);
                assert!(encoded.param_sets.as_ref().is_some_and(|p| !p.is_empty()));
            }

            let decoded = dec.decode(&encoded).expect("decode HEVC frame");
            assert!(
                decoded.is_gpu_backed(),
                "decoded frame must be IOSurface-backed"
            );

            let decoded_rgba = decoded
                .with_nv12_planes(nv12_to_rgba_bt709_full)
                .expect("read decoded NV12 planes");
            let report = verify_rendered_rgba(&ref_rgba, &decoded_rgba, width, height, frame_id);
            assert!(
                report.barcode_ok,
                "frame {frame_id} barcode mismatch: {report:?}"
            );
            assert!(
                report.psnr_db >= 30.0,
                "frame {frame_id} PSNR too low: {:.2} dB",
                report.psnr_db
            );
            assert!(
                report.max_colorbar_err <= 20,
                "frame {frame_id} color bar err too high: {}",
                report.max_colorbar_err
            );
        }
        // Exercise live ABR bitrate step-down & step-up + verify VTDecompressionSession is
        // created exactly once across frame #0 warm-up and active frames #1..=3.
        assert_eq!(
            dec.session_creates(),
            1,
            "VT session must not recreate on unchanged stream"
        );
        enc.set_bitrate_kbps(6_000).expect("live step-down bitrate");
        let f4 = enc
            .encode_pixel_buffer(&src_pb, 4, 4 * 16_666, false)
            .expect("encode after bitrate down");
        assert!(!f4.hvcc_payload.is_empty());
        let _ = dec.decode(&f4).expect("decode after bitrate down");
        enc.set_bitrate_kbps(20_000).expect("live step-up bitrate");
        let f5 = enc
            .encode_pixel_buffer(&src_pb, 5, 5 * 16_666, true)
            .expect("encode recovery IDR after bitrate up");
        assert!(f5.is_keyframe);
        let _ = dec.decode(&f5).expect("decode recovery IDR");
        assert_eq!(
            dec.session_creates(),
            1,
            "live bitrate change + forced IDR must reuse warm VT session"
        );
    }

    #[test]
    fn macos_videotoolbox_hevc_444_8bit_roundtrip_passes_oracle() {
        let width = 1280;
        let height = 720;
        let cfg = EncoderConfig {
            width,
            height,
            fps: 120,
            target_bitrate_bps: 20_000_000,
            codec: VideoCodec::Hevc,
            pixel_format: PixelFormat::P444_8,
            matrix: ColorMatrix::Bt709Full,
            data_rate_limit_multiplier: None,
        };
        let mut enc = MacHevcEncoder::new(cfg).expect("create VT HEVC Main444 encoder");
        assert!(
            enc.is_hardware_accelerated(),
            "HEVC Main444 8-bit must run on Apple Silicon Media Engine hardware"
        );
        let mut dec = MacHevcDecoder::with_format(PixelFormat::P444_8, ColorMatrix::Bt709Full);
        let mut src_pb = MacPixelBuffer::new_with_format(
            width,
            height,
            PixelFormat::P444_8,
            ColorMatrix::Bt709Full,
        )
        .expect("create 444f IOSurface CVPixelBuffer");

        for frame_id in 1..=3u32 {
            let (yuv, ref_rgba) =
                generate_test_card_with_format(width, height, frame_id, PixelFormat::P444_8);
            src_pb.copy_from_nv12(yuv.planes()).unwrap();
            let encoded = enc
                .encode_pixel_buffer(&src_pb, frame_id, frame_id as u64 * 8_333, frame_id == 1)
                .expect("encode HEVC Main444 frame");
            let decoded = dec.decode(&encoded).expect("decode HEVC Main444 frame");
            assert!(decoded.is_gpu_backed());
            let decoded_rgba = decoded
                .with_nv12_planes(nv12_to_rgba_bt709_full)
                .expect("read decoded P444_8 planes");
            let report = verify_rendered_rgba(&ref_rgba, &decoded_rgba, width, height, frame_id);
            assert!(
                report.barcode_ok,
                "4:4:4 barcode mismatch on frame {frame_id}: {report:?}"
            );
            assert!(
                report.psnr_db > 38.0,
                "4:4:4 PSNR too low on frame {frame_id}: {:.2} dB",
                report.psnr_db
            );
        }
    }

    #[test]
    fn macos_videotoolbox_hevc_422_10bit_roundtrip_passes_oracle() {
        let width = 1280;
        let height = 720;
        let cfg = EncoderConfig {
            width,
            height,
            fps: 60,
            target_bitrate_bps: 25_000_000,
            codec: VideoCodec::Hevc,
            pixel_format: PixelFormat::P422_10,
            matrix: ColorMatrix::Bt709Full,
            data_rate_limit_multiplier: None,
        };
        let mut enc = MacHevcEncoder::new(cfg).expect("create VT HEVC Main42210 encoder");
        assert!(
            enc.is_hardware_accelerated(),
            "HEVC Main42210 must run on Apple Silicon Media Engine hardware"
        );
        let mut dec = MacHevcDecoder::with_format(PixelFormat::P422_10, ColorMatrix::Bt709Full);
        let mut src_pb = MacPixelBuffer::new_with_format(
            width,
            height,
            PixelFormat::P422_10,
            ColorMatrix::Bt709Full,
        )
        .expect("create xf22 IOSurface CVPixelBuffer");

        for frame_id in 1..=3u32 {
            let (yuv, ref_rgba) =
                generate_test_card_with_format(width, height, frame_id, PixelFormat::P422_10);
            src_pb.copy_from_nv12(yuv.planes()).unwrap();
            let encoded = enc
                .encode_pixel_buffer(&src_pb, frame_id, frame_id as u64 * 16_666, frame_id == 1)
                .expect("encode HEVC Main42210 frame");
            let decoded = dec.decode(&encoded).expect("decode HEVC Main42210 frame");
            assert!(decoded.is_gpu_backed());
            let decoded_rgba = decoded
                .with_nv12_planes(nv12_to_rgba_bt709_full)
                .expect("read decoded P422_10 planes");
            let report = verify_rendered_rgba(&ref_rgba, &decoded_rgba, width, height, frame_id);
            assert!(
                report.barcode_ok,
                "422-10b frame {frame_id} barcode failed: {report:?}"
            );
            assert!(
                report.psnr_db >= 35.0,
                "422-10b frame {frame_id} PSNR too low: {:.2} dB",
                report.psnr_db
            );
            assert!(
                report.max_colorbar_err <= 8,
                "422-10b frame {frame_id} color bar err too high: {}",
                report.max_colorbar_err
            );
        }
    }

    #[test]
    fn macos_videotoolbox_hevc_p010_gradient_roundtrip_and_preset() {
        use plugged_in_protocol::QualityPreset;

        let width = 1280u32;
        let height = 720u32;
        let cfg = EncoderConfig {
            width,
            height,
            fps: 60,
            target_bitrate_bps: 20_000_000,
            codec: VideoCodec::Hevc,
            pixel_format: PixelFormat::P010,
            matrix: ColorMatrix::Bt709Full,
            data_rate_limit_multiplier: EncoderConfig::default_vt_data_rate_limit_multiplier(),
        };
        let mut enc = MacHevcEncoder::new(cfg).expect("create VT HEVC Main10 P010 encoder");
        assert!(
            enc.is_hardware_accelerated(),
            "HEVC Main10 P010 must run on Apple Silicon Media Engine hardware"
        );
        let limits_before = enc.data_rate_limits_active();
        enc.set_quality_preset(QualityPreset::CrispText)
            .expect("set CrispText on VTCompressionSession");
        assert_eq!(
            enc.data_rate_limits_active(),
            limits_before,
            "quality preset must never disturb DataRateLimits"
        );
        enc.set_quality_preset(QualityPreset::LowLatencyMotion)
            .expect("set LowLatencyMotion on VTCompressionSession");
        enc.set_quality_preset(QualityPreset::Auto)
            .expect("restore Auto on VTCompressionSession");

        let mut dec = MacHevcDecoder::with_format(PixelFormat::P010, ColorMatrix::Bt709Full);
        let mut src_pb = MacPixelBuffer::new_with_format(
            width,
            height,
            PixelFormat::P010,
            ColorMatrix::Bt709Full,
        )
        .expect("create xf20 IOSurface CVPixelBuffer");

        // Encode 10-bit gradient ramp + test card frames and verify Main10 decode produces P010.
        for frame_id in 1..=3u32 {
            let (yuv, ref_rgba) =
                generate_test_card_with_format(width, height, frame_id, PixelFormat::P010);
            src_pb.copy_from_nv12(yuv.planes()).unwrap();
            let encoded = enc
                .encode_pixel_buffer(&src_pb, frame_id, frame_id as u64 * 16_666, frame_id == 1)
                .expect("encode HEVC Main10 P010 frame");
            let decoded = dec.decode(&encoded).expect("decode HEVC Main10 P010 frame");
            assert!(decoded.is_gpu_backed());
            assert_eq!(decoded.pixel_format, PixelFormat::P010);
            let decoded_rgba = decoded
                .with_nv12_planes(nv12_to_rgba_bt709_full)
                .expect("read decoded P010 planes");
            let report = verify_rendered_rgba(&ref_rgba, &decoded_rgba, width, height, frame_id);
            assert!(
                report.barcode_ok,
                "P010 frame {frame_id} barcode failed: {report:?}"
            );
            // Apple M6 / macOS 26 VideoToolbox Main10 measures ~34.99 dB on frame 1.
            assert!(
                report.psnr_db >= 34.5,
                "P010 frame {frame_id} PSNR too low: {:.2} dB",
                report.psnr_db
            );
            assert!(
                report.max_colorbar_err <= 8,
                "P010 frame {frame_id} color bar err too high: {}",
                report.max_colorbar_err
            );
        }
    }

    #[test]
    #[ignore]
    fn vt_encode_ab_probe() {
        let width = 1920u32;
        let height = 1080u32;
        let (nv12, _) = generate_test_card(width, height, 1);

        // (label, codec, rt, max_power_false, speed, pass_src_attrs, sleep_ms)
        let variants: [(&str, ffi::CMVideoCodecType, bool, bool, bool, bool, u64); 7] = [
            (
                "HEVC RT=true  (paced 10ms)",
                ffi::kCMVideoCodecType_HEVC,
                true,
                false,
                true,
                false,
                10,
            ),
            (
                "HEVC RT=false (paced 10ms)",
                ffi::kCMVideoCodecType_HEVC,
                false,
                true,
                true,
                false,
                10,
            ),
            (
                "HEVC RT=true  MaxPwr=false",
                ffi::kCMVideoCodecType_HEVC,
                true,
                true,
                true,
                false,
                10,
            ),
            (
                "HEVC RT=true  srcAttrs",
                ffi::kCMVideoCodecType_HEVC,
                true,
                false,
                true,
                true,
                10,
            ),
            (
                "HEVC RT=false burst 0ms",
                ffi::kCMVideoCodecType_HEVC,
                false,
                true,
                true,
                true,
                0,
            ),
            (
                "H264 RT=true  (paced 10ms)",
                ffi::kCMVideoCodecType_H264,
                true,
                false,
                true,
                true,
                10,
            ),
            (
                "H264 RT=false (paced 10ms)",
                ffi::kCMVideoCodecType_H264,
                false,
                true,
                true,
                true,
                10,
            ),
        ];

        for (label, codec, rt, max_pwr_false, speed, pass_src_attrs, sleep_ms) in variants {
            let ctx = Arc::new(EncodeContext {
                fence: CallbackFence::new(),
                width,
                height,
                dropped_frames: AtomicU64::new(0),
            });
            let callback_token = ENCODE_CONTEXTS.register(Arc::clone(&ctx));
            let ctx_ptr: *mut c_void = ptr::without_provenance_mut(callback_token);

            let enc_spec = new_cf_dict(2);
            let _g1 = CfGuard(enc_spec.cast());
            // SAFETY: Valid dictionary + SDK constants.
            unsafe {
                ffi::CFDictionarySetValue(
                    enc_spec,
                    ffi::kVTVideoEncoderSpecification_RequireHardwareAcceleratedVideoEncoder.cast(),
                    ffi::kCFBooleanTrue.cast(),
                );
            }

            let src_attrs_guard;
            let src_attrs: ffi::CFDictionaryRef = if pass_src_attrs {
                let d = new_cf_dict(3);
                let ios = new_cf_dict(0);
                let pf = cf_number_i32(ffi::kCVPixelFormatType_420YpCbCr8BiPlanarFullRange as i32);
                // SAFETY: Valid dictionary + SDK constants.
                unsafe {
                    ffi::CFDictionarySetValue(
                        d,
                        ffi::kCVPixelBufferPixelFormatTypeKey.cast(),
                        pf.cast(),
                    );
                    ffi::CFDictionarySetValue(
                        d,
                        ffi::kCVPixelBufferIOSurfacePropertiesKey.cast(),
                        ios.cast(),
                    );
                    ffi::CFDictionarySetValue(
                        d,
                        ffi::kCVPixelBufferMetalCompatibilityKey.cast(),
                        ffi::kCFBooleanTrue.cast(),
                    );
                    ffi::CFRelease(ios.cast());
                    ffi::CFRelease(pf.cast());
                }
                src_attrs_guard = Some(CfGuard(d.cast()));
                d.cast()
            } else {
                src_attrs_guard = None;
                ptr::null()
            };
            let _ = &src_attrs_guard;

            let mut session: ffi::VTCompressionSessionRef = ptr::null_mut();
            // SAFETY: Valid VTCompressionSessionCreate args.
            let st = unsafe {
                ffi::VTCompressionSessionCreate(
                    ptr::null(),
                    width as i32,
                    height as i32,
                    codec,
                    enc_spec.cast(),
                    src_attrs,
                    ptr::null(),
                    Some(vt_encode_callback),
                    ctx_ptr,
                    &mut session,
                )
            };
            assert_eq!(st, 0, "{label}: create failed {st}");

            let br = cf_number_i32(25_000_000);
            let _g2 = CfGuard(br.cast());
            let fps = cf_number_i32(60);
            let _g3 = CfGuard(fps.cast());
            let max_gop = cf_number_i32(i32::MAX);
            let _g4 = CfGuard(max_gop.cast());
            // SAFETY: Set test properties.
            unsafe {
                let _ = ffi::VTSessionSetProperty(
                    session.cast(),
                    ffi::kVTCompressionPropertyKey_RealTime,
                    if rt {
                        ffi::kCFBooleanTrue
                    } else {
                        ffi::kCFBooleanFalse
                    },
                );
                if max_pwr_false {
                    let _ = ffi::VTSessionSetProperty(
                        session.cast(),
                        ffi::kVTCompressionPropertyKey_MaximizePowerEfficiency,
                        ffi::kCFBooleanFalse,
                    );
                }
                let _ = ffi::VTSessionSetProperty(
                    session.cast(),
                    ffi::kVTCompressionPropertyKey_AllowFrameReordering,
                    ffi::kCFBooleanFalse,
                );
                if speed {
                    let _ = ffi::VTSessionSetProperty(
                        session.cast(),
                        ffi::kVTCompressionPropertyKey_PrioritizeEncodingSpeedOverQuality,
                        ffi::kCFBooleanTrue,
                    );
                }
                let _ = ffi::VTSessionSetProperty(
                    session.cast(),
                    ffi::kVTCompressionPropertyKey_AverageBitRate,
                    br.cast(),
                );
                let _ = ffi::VTSessionSetProperty(
                    session.cast(),
                    ffi::kVTCompressionPropertyKey_ExpectedFrameRate,
                    fps.cast(),
                );
                let _ = ffi::VTSessionSetProperty(
                    session.cast(),
                    ffi::kVTCompressionPropertyKey_MaxKeyFrameInterval,
                    max_gop.cast(),
                );
                let _ = ffi::VTCompressionSessionPrepareToEncodeFrames(session);
            }

            let mut pb = MacPixelBuffer::new_nv12(width, height, ColorMatrix::Bt709Full).unwrap();
            pb.copy_from_nv12(nv12.planes()).unwrap();

            let mut times_us = Vec::new();
            for f in 0..35u32 {
                let t0 = now_monotonic_us();
                let ticket = ctx.fence.begin(EncodeFrameTag {
                    frame_id: f,
                    capture_seq: u64::from(f),
                    capture_ts_us: t0,
                    source_pts_us: t0,
                    last_injected_input_seq: 0,
                });
                let pts = ffi::CMTime::new(f as i64, 60);
                let dur = ffi::CMTime::new(1, 60);
                // SAFETY: Valid session and pixel buffer.
                let est = unsafe {
                    ffi::VTCompressionSessionEncodeFrame(
                        session,
                        pb.raw_pixel_buffer(),
                        pts,
                        dur,
                        ptr::null(),
                        ptr::without_provenance_mut(ticket),
                        ptr::null_mut(),
                    )
                };
                assert_eq!(est, 0, "{label}: encode failed {est}");
                let ef = ctx
                    .fence
                    .wait(ticket, std::time::Duration::from_secs(5))
                    .unwrap()
                    .unwrap();
                assert_eq!(ef.frame_id, f, "{label}: callback matched the wrong frame");
                if f >= 5 {
                    times_us.push(ef.encode_done_us.saturating_sub(t0));
                }
                if sleep_ms > 0 {
                    std::thread::sleep(std::time::Duration::from_millis(sleep_ms));
                }
            }
            times_us.sort_unstable();
            let p50 = times_us[times_us.len() / 2] as f64 / 1000.0;
            let p95 = times_us[(times_us.len() * 95) / 100] as f64 / 1000.0;
            println!("  {label:<28} P50={p50:.2}ms  P95={p95:.2}ms");

            ENCODE_CONTEXTS.retire(callback_token);
            // SAFETY: `session` is live and owned by this test; its callback token is retired.
            unsafe {
                ffi::VTCompressionSessionInvalidate(session);
                ffi::CFRelease(session.cast());
            }
        }
    }

    #[test]
    fn macos_videotoolbox_data_rate_limits_os_status_readback_and_headroom_sweep() {
        use crate::pattern::generate_high_entropy_test_card_with_format;

        let width = 1920u32;
        let height = 1080u32;
        let fps = 60u32;
        let target_bps = 20_000_000u32;
        let multipliers: [Option<f64>; 4] = [None, Some(1.5), Some(1.75), Some(2.0)];

        // 1. Verify OSStatus == noErr, hardware acceleration intact, and coherent readback across
        //    session creation + dynamic ABR step-down & step-up for every headroom multiplier.
        for mult in [1.5_f64, 1.75_f64, 2.0_f64] {
            let on_cfg = EncoderConfig {
                width,
                height,
                fps,
                target_bitrate_bps: target_bps,
                codec: VideoCodec::Hevc,
                pixel_format: PixelFormat::Nv12,
                matrix: ColorMatrix::Bt709Full,
                data_rate_limit_multiplier: Some(mult),
            };
            let mut enc =
                MacHevcEncoder::new(on_cfg).expect("create VT encoder with DataRateLimits");
            assert!(enc.data_rate_limits_active());
            assert_eq!(
                enc.data_rate_limits_initial_status(),
                Some(0),
                "VTSessionSetProperty(DataRateLimits {mult}x) must return noErr (0)"
            );
            assert!(
                enc.is_hardware_accelerated(),
                "DataRateLimits {mult}x must keep Apple Silicon hardware Media Engine active"
            );
            let rb_init = enc
                .data_rate_limits_readback()
                .expect("VTSessionCopyProperty(DataRateLimits) initial readback");
            let expected_init = vt_data_rate_limit_bytes_for_bps(target_bps, mult);
            assert_eq!(
                rb_init,
                Some(vec![(expected_init, VT_DATA_RATE_LIMIT_WINDOW_SECS)]),
                "initial DataRateLimits {mult}x readback mismatch"
            );

            enc.set_bitrate_kbps(10_000)
                .expect("dynamic bitrate step-down with DataRateLimits");
            assert_eq!(
                enc.data_rate_limits_last_status(),
                Some(0),
                "dynamic DataRateLimits {mult}x update on step-down must return noErr"
            );
            assert!(enc.is_hardware_accelerated());
            let rb_down = enc
                .data_rate_limits_readback()
                .expect("readback after step-down");
            assert_eq!(
                rb_down,
                Some(vec![(
                    vt_data_rate_limit_bytes_for_bps(10_000_000, mult),
                    VT_DATA_RATE_LIMIT_WINDOW_SECS
                )])
            );

            enc.set_bitrate_kbps(20_000)
                .expect("dynamic bitrate restore with DataRateLimits");
            assert_eq!(enc.data_rate_limits_last_status(), Some(0));
            assert!(enc.is_hardware_accelerated());
            let rb_up = enc
                .data_rate_limits_readback()
                .expect("readback after restore");
            assert_eq!(
                rb_up,
                Some(vec![(expected_init, VT_DATA_RATE_LIMIT_WINDOW_SECS)])
            );
        }

        // 2. High-entropy 1080p60 20 Mbps headroom sweep (120 frames = 2.0 s, IDR at frame 1 and 61)
        //    measuring encode time P50/P95, AverageBitRate delivery, 1s/100ms peaks, and decoded PSNR.
        let mut pb = MacPixelBuffer::new_nv12(width, height, ColorMatrix::Bt709Full)
            .expect("create 1080p IOSurface pixel buffer");
        let total_frames = 120u32;
        let frames: Vec<(crate::Nv12Buffer, Vec<u8>)> = (1..=total_frames)
            .map(|f| {
                generate_high_entropy_test_card_with_format(width, height, f, PixelFormat::Nv12)
            })
            .collect();

        let avg_mbps = |sizes: &[usize]| -> f64 {
            let bytes: usize = sizes.iter().sum();
            let secs = sizes.len() as f64 / f64::from(fps);
            (bytes as f64 * 8.0) / (secs * 1_000_000.0)
        };
        let peak_window_mbps = |sizes: &[usize], win_frames: usize| -> f64 {
            let win = win_frames.min(sizes.len()).max(1);
            let mut sum: usize = sizes[..win].iter().sum();
            let mut best = sum;
            for i in win..sizes.len() {
                sum = sum + sizes[i] - sizes[i - win];
                best = best.max(sum);
            }
            let secs = win as f64 / f64::from(fps);
            (best as f64 * 8.0) / (secs * 1_000_000.0)
        };

        println!(
            "[WX-02b headroom sweep] 1080p60 high-entropy target={:.1}Mbps ({total_frames} frames)",
            f64::from(target_bps) / 1_000_000.0
        );
        for mult in multipliers {
            let cfg = EncoderConfig {
                width,
                height,
                fps,
                target_bitrate_bps: target_bps,
                codec: VideoCodec::Hevc,
                pixel_format: PixelFormat::Nv12,
                matrix: ColorMatrix::Bt709Full,
                data_rate_limit_multiplier: mult,
            };
            let mut enc = MacHevcEncoder::new(cfg).expect("create sweep VT encoder");
            let mut dec = MacHevcDecoder::new(ColorMatrix::Bt709Full);
            assert!(enc.is_hardware_accelerated());
            if mult.is_some() {
                assert_eq!(enc.data_rate_limits_initial_status(), Some(0));
            } else {
                assert_eq!(enc.data_rate_limits_initial_status(), None);
            }

            let mut sizes = Vec::with_capacity(total_frames as usize);
            let mut enc_us = Vec::with_capacity(total_frames as usize);
            let mut idr_max = 0usize;
            let mut p_max = 0usize;
            let mut last_psnr = 0.0_f64;

            for (idx, (nv12, ref_rgba)) in frames.iter().enumerate() {
                let f = (idx + 1) as u32;
                pb.copy_from_nv12(nv12.planes()).unwrap();
                let force_idr = f == 1 || f == 61;
                let t0 = now_monotonic_us();
                let ef = enc
                    .encode_pixel_buffer(&pb, f, t0, force_idr)
                    .expect("encode high-entropy frame");
                let dt_us = ef.encode_done_us.saturating_sub(t0);
                if f > 5 {
                    enc_us.push(dt_us);
                }
                let sz = ef.hvcc_payload.len();
                sizes.push(sz);
                if ef.is_keyframe {
                    idr_max = idr_max.max(sz);
                } else {
                    p_max = p_max.max(sz);
                }
                let decoded = dec.decode(&ef).expect("decode high-entropy frame");
                if f == total_frames {
                    let dec_rgba = decoded
                        .with_nv12_planes(nv12_to_rgba_bt709_full)
                        .expect("readback final frame");
                    last_psnr = verify_rendered_rgba(ref_rgba, &dec_rgba, width, height, f).psnr_db;
                }
            }

            enc_us.sort_unstable();
            let p50_ms = enc_us[enc_us.len() / 2] as f64 / 1000.0;
            let p95_ms = enc_us[(enc_us.len() * 95) / 100] as f64 / 1000.0;
            let label = match mult {
                None => "OFF  ".to_owned(),
                Some(m) => format!("{m:.2}x"),
            };
            println!(
                "[WX-02b headroom] {label} | enc P50={p50_ms:.2}ms P95={p95_ms:.2}ms | avg={:.2}Mbps peak1s={:.2}Mbps peak100ms={:.2}Mbps | max_idr={idr_max}B max_p={p_max}B | psnr={last_psnr:.2}dB | drops={}",
                avg_mbps(&sizes),
                peak_window_mbps(&sizes, 60),
                peak_window_mbps(&sizes, 6),
                enc.dropped_frames(),
            );
            assert_eq!(
                enc.dropped_frames(),
                0,
                "DataRateLimits {label} must not drop frames"
            );
            assert!(enc.is_hardware_accelerated());
        }
    }

    #[test]
    fn vt_prewarm_rearms_after_take() {
        let slot = std::sync::Arc::new(PrewarmSlot::<u32>::new());

        // Initial one-shot prewarm claims NotStarted -> InProgress; duplicates are rejected.
        assert!(slot.begin_initial());
        assert!(!slot.begin_initial());
        assert!(!slot.begin_rearm());

        // Completing prewarm stores Ready(Some(1)); re-arm must NOT overwrite or leak it.
        slot.finish(Some(1));
        assert!(!slot.begin_rearm());

        // A config mismatch leaves Ready(Some(1)) intact and still prevents duplicate prewarm.
        assert_eq!(
            slot.take_matching(std::time::Duration::from_millis(50), |v| *v == 999),
            None
        );
        assert!(!slot.begin_rearm());

        // Taking the matching warm session transitions the slot to Ready(None).
        assert_eq!(
            slot.take_matching(std::time::Duration::from_millis(50), |v| *v == 1),
            Some(1)
        );
        assert!(!slot.begin_initial());

        // Re-arm transitions Ready(None) -> NotStarted -> InProgress (at most one in flight).
        assert!(slot.begin_rearm());
        assert!(!slot.begin_rearm());

        // A concurrent waiter blocks on the condvar and receives the freshly re-armed session.
        let slot_bg = std::sync::Arc::clone(&slot);
        let producer = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(10));
            let guard = PrewarmFinishGuard::new(slot_bg.as_ref());
            guard.complete(Some(2));
        });
        assert_eq!(
            slot.take_matching(std::time::Duration::from_secs(1), |v| *v == 2),
            Some(2)
        );
        producer.join().unwrap();

        // Spawn-failure rollback restores NotStarted so a subsequent re-arm succeeds.
        assert!(slot.begin_rearm());
        slot.abort_in_progress();
        assert!(slot.begin_rearm());
        slot.finish(None);
        assert!(slot.begin_rearm());
        slot.finish(Some(3));
        assert_eq!(
            slot.take_matching(std::time::Duration::from_millis(50), |v| *v == 3),
            Some(3)
        );
    }
}
