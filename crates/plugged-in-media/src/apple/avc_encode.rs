//! Shared Apple hardware H.264 / AVC uplink camera encoder (`VTCompressionSession`,
//! `kCMVideoCodecType_H264`) for both macOS and iPadOS/iOS.
//!
//! Emits uniform Annex-B SPS/PPS (`CVCF`) and Annex-B access units (`CVSL`) via the shared
//! helpers in [`crate::camera`]. Supports both zero-copy [`MacPixelBuffer`] submission and
//! CPU NV12 upload backed by an `IOSurface`-backed `CVPixelBufferPool`.

use std::ffi::c_void;
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::apple::codec::{CfGuard, MacPixelBuffer, cf_number_i32, new_cf_dict};
use crate::apple::ffi;
use crate::bounded_native::{
    CallbackFence, CallbackRegistry, CallbackWaitError, TEARDOWN_BUDGET, run_bounded_teardown,
};
use crate::camera::{
    CameraEncodeConfig, CameraEncodedFrame, avcc_to_annex_b, validate_nv12_plane_geometry,
};
use crate::types::MediaError;

/// Bounded hot-path callback wait budget (no blocking `VTCompressionSessionCompleteFrames`).
const AVC_CALLBACK_WAIT_BUDGET: Duration = Duration::from_millis(100);

struct AvcEncodeFrameTag {
    capture_ts_us: u64,
    width: u16,
    height: u16,
    reset_gen: u64,
}

struct AvcEncodeContext {
    fence: CallbackFence<AvcEncodeFrameTag, Result<CameraEncodedFrame, MediaError>>,
    reset_gen: AtomicU64,
}

/// Live encoder callback contexts keyed by opaque session token so `VideoToolbox` never holds
/// a raw pointer into Rust-owned memory.
static AVC_ENCODE_CONTEXTS: CallbackRegistry<AvcEncodeContext> = CallbackRegistry::new();

/// Extract canonical 4-byte-start-code Annex-B SPS + PPS parameter sets from a VideoToolbox
/// H.264 `CMFormatDescriptionRef`.
///
/// # Safety
/// `desc` must be null or a valid `CMFormatDescriptionRef` for the duration of this call.
unsafe fn extract_h264_sps_pps_annex_b(desc: ffi::CMFormatDescriptionRef) -> Option<Vec<u8>> {
    if desc.is_null() {
        return None;
    }
    let mut count: usize = 0;
    let mut nal_hdr_len: i32 = 0;
    let mut first_ptr: *const u8 = ptr::null();
    let mut first_size: usize = 0;
    // SAFETY: Caller guarantees `desc` is a live `CMFormatDescriptionRef`.
    let st = unsafe {
        ffi::CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
            desc,
            0,
            &mut first_ptr,
            &mut first_size,
            &mut count,
            &mut nal_hdr_len,
        )
    };
    if st != 0 || count < 2 || nal_hdr_len != 4 {
        return None;
    }
    let mut out = Vec::with_capacity(64);
    for idx in 0..count {
        let mut p: *const u8 = ptr::null();
        let mut sz: usize = 0;
        // SAFETY: `idx < count` on the live `CMFormatDescriptionRef`.
        let pst = unsafe {
            ffi::CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                desc,
                idx,
                &mut p,
                &mut sz,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if pst != 0 || p.is_null() || sz == 0 {
            return None;
        }
        out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        // SAFETY: VideoToolbox guarantees `p` is readable for `sz` bytes while `desc` is valid.
        let slice = unsafe { std::slice::from_raw_parts(p, sz) };
        out.extend_from_slice(slice);
    }
    Some(out)
}

unsafe extern "C" fn vt_avc_encode_callback(
    output_callback_ref_con: *mut c_void,
    source_frame_ref_con: *mut c_void,
    status: ffi::OSStatus,
    info_flags: ffi::VTEncodeInfoFlags,
    sample_buffer: ffi::CMSampleBufferRef,
) {
    let Some(ctx) = AVC_ENCODE_CONTEXTS.resolve(output_callback_ref_con.addr()) else {
        return;
    };
    let ticket = source_frame_ref_con.addr();
    let Some(tag) = ctx.fence.claim(ticket) else {
        return;
    };
    if tag.reset_gen != ctx.reset_gen.load(Ordering::Acquire) {
        return;
    }
    // SAFETY: `sample_buffer` is null or valid for the entire callback invocation.
    let result = unsafe { avc_frame_from_sample(&tag, status, info_flags, sample_buffer) };
    let _ = ctx.fence.deliver(ticket, result);
}

/// # Safety
/// `sample_buffer` must be null or a valid `CMSampleBufferRef` for the duration of this call.
unsafe fn avc_frame_from_sample(
    tag: &AvcEncodeFrameTag,
    status: ffi::OSStatus,
    info_flags: ffi::VTEncodeInfoFlags,
    sample_buffer: ffi::CMSampleBufferRef,
) -> Result<CameraEncodedFrame, MediaError> {
    if (info_flags & ffi::kVTEncodeInfo_FrameDropped) != 0 {
        return Err(MediaError::FrameDropped(format!(
            "VideoToolbox H.264 encoder dropped frame (status={status}, info_flags={info_flags:#x})"
        )));
    }
    if status != 0 || sample_buffer.is_null() {
        return Err(MediaError::OsStatus {
            context: "VTCompressionOutputCallback(H264)",
            status,
        });
    }

    let mut is_keyframe = true;
    // SAFETY: `sample_buffer` is non-null and valid for this callback.
    let attachments = unsafe { ffi::CMSampleBufferGetSampleAttachmentsArray(sample_buffer, 0) };
    if !attachments.is_null() {
        // SAFETY: `attachments` is a non-null `CFArrayRef`.
        let count = unsafe { ffi::CFArrayGetCount(attachments) };
        if count > 0 {
            // SAFETY: Index `0` is in bounds because `count > 0`.
            let dict = unsafe { ffi::CFArrayGetValueAtIndex(attachments, 0) }.cast::<c_void>();
            if !dict.is_null() {
                // SAFETY: `dict` is a valid `CFDictionaryRef` entry from the attachments array.
                let not_sync = unsafe {
                    ffi::CFDictionaryGetValue(dict, ffi::kCMSampleAttachmentKey_NotSync.cast())
                };
                if !not_sync.is_null() {
                    // SAFETY: Comparing CFBoolean identity against `kCFBooleanTrue`.
                    let is_true = unsafe { not_sync == ffi::kCFBooleanTrue.cast() };
                    if is_true {
                        is_keyframe = false;
                    }
                }
            }
        }
    }

    // Extract SPS/PPS on keyframes (or when present in format description).
    let sps_pps = if is_keyframe {
        // SAFETY: `sample_buffer` is valid; `desc` borrows from `sample_buffer`.
        let desc = unsafe { ffi::CMSampleBufferGetFormatDescription(sample_buffer) };
        // SAFETY: `desc` is null or valid for this call.
        unsafe { extract_h264_sps_pps_annex_b(desc) }.unwrap_or_default()
    } else {
        Vec::new()
    };

    // SAFETY: `sample_buffer` is valid; `block` borrows from `sample_buffer`.
    let block = unsafe { ffi::CMSampleBufferGetDataBuffer(sample_buffer) };
    if block.is_null() {
        return Err(MediaError::InvalidBitstream(
            "VideoToolbox H.264 sample had null CMBlockBuffer".into(),
        ));
    }
    // SAFETY: `block` is a non-null `CMBlockBufferRef`.
    let data_len = unsafe { ffi::CMBlockBufferGetDataLength(block) };
    if data_len == 0 {
        return Err(MediaError::InvalidBitstream(
            "VideoToolbox H.264 sample had empty CMBlockBuffer".into(),
        ));
    }
    let mut avcc = vec![0u8; data_len];
    // SAFETY: `avcc` has exact writable capacity `data_len`.
    let copy_st = unsafe {
        ffi::CMBlockBufferCopyDataBytes(block, 0, data_len, avcc.as_mut_ptr().cast::<c_void>())
    };
    if copy_st != 0 {
        return Err(MediaError::OsStatus {
            context: "CMBlockBufferCopyDataBytes(H264)",
            status: copy_st,
        });
    }

    let prefix = if is_keyframe && !sps_pps.is_empty() {
        Some(sps_pps.as_slice())
    } else {
        None
    };
    let data = avcc_to_annex_b(&avcc, prefix)?;

    Ok(CameraEncodedFrame {
        data,
        sps_pps,
        is_keyframe,
        capture_ts_us: tag.capture_ts_us,
        width: tag.width,
        height: tag.height,
    })
}

struct RetiredAvcCompressionSession(ffi::VTCompressionSessionRef);

// SAFETY: Exclusively owned after fencing and token retirement; `CompleteFrames`, `Invalidate`,
// and `CFRelease` are safe to run on the bounded teardown worker thread.
unsafe impl Send for RetiredAvcCompressionSession {}

impl RetiredAvcCompressionSession {
    fn complete_invalidate_and_release(self) {
        // SAFETY: `self.0` is a live `VTCompressionSessionRef` owned exclusively by `self`.
        unsafe {
            let _ = ffi::VTCompressionSessionCompleteFrames(self.0, ffi::CMTime::INVALID);
            ffi::VTCompressionSessionInvalidate(self.0);
            ffi::CFRelease(self.0.cast());
        }
    }
}

struct WriteLockGuard(ffi::CVPixelBufferRef);

impl Drop for WriteLockGuard {
    fn drop(&mut self) {
        // SAFETY: Constructed only after a successful write lock on `self.0`.
        unsafe {
            let _ = ffi::CVPixelBufferUnlockBaseAddress(self.0, 0);
        }
    }
}

/// Real-time Apple `VTCompressionSession` H.264 encoder for viewer uplink camera streaming
/// on both macOS and iPadOS/iOS.
pub struct AppleAvcEncoder {
    config: CameraEncodeConfig,
    session: Option<ffi::VTCompressionSessionRef>,
    pool: Option<ffi::CVPixelBufferPoolRef>,
    ctx: Arc<AvcEncodeContext>,
    callback_token: usize,
    cached_sps_pps: Vec<u8>,
    frame_index: i64,
    need_initial_keyframe: bool,
}

// SAFETY: `VTCompressionSessionRef` and `CVPixelBufferPoolRef` are exclusively owned by `self`
// (all mutating operations take `&mut self`). Output callbacks reach `AvcEncodeContext` strictly
// via its `CallbackRegistry` token, which is retired on `Drop`.
unsafe impl Send for AppleAvcEncoder {}

impl AppleAvcEncoder {
    /// Create and prepare a real-time H.264 `VTCompressionSession` and NV12 `CVPixelBufferPool`.
    pub fn new(config: CameraEncodeConfig) -> Result<Self, MediaError> {
        config.validate()?;
        let ctx = Arc::new(AvcEncodeContext {
            fence: CallbackFence::new(),
            reset_gen: AtomicU64::new(0),
        });
        let callback_token = AVC_ENCODE_CONTEXTS.register(Arc::clone(&ctx));
        let mut enc = Self {
            config,
            session: None,
            pool: None,
            ctx,
            callback_token,
            cached_sps_pps: Vec::new(),
            frame_index: 0,
            need_initial_keyframe: true,
        };
        if let Err(err) = enc.init_session_and_pool() {
            AVC_ENCODE_CONTEXTS.retire(enc.callback_token);
            return Err(err);
        }
        Ok(enc)
    }

    /// Active encoder configuration.
    #[must_use]
    pub const fn config(&self) -> CameraEncodeConfig {
        self.config
    }

    /// Most recently extracted Annex-B SPS/PPS bytes, if any.
    #[must_use]
    pub fn cached_sps_pps(&self) -> &[u8] {
        &self.cached_sps_pps
    }

    fn init_session_and_pool(&mut self) -> Result<(), MediaError> {
        self.teardown_session_only();

        let encoder_spec = new_cf_dict(2);
        let _spec_guard = CfGuard(encoder_spec.cast());
        // SAFETY: Setting standard VideoToolbox encoder specification constants.
        unsafe {
            ffi::CFDictionarySetValue(
                encoder_spec,
                ffi::kVTVideoEncoderSpecification_EnableLowLatencyRateControl.cast(),
                ffi::kCFBooleanTrue.cast(),
            );
            #[cfg(target_os = "macos")]
            ffi::CFDictionarySetValue(
                encoder_spec,
                ffi::kVTVideoEncoderSpecification_RequireHardwareAcceleratedVideoEncoder.cast(),
                ffi::kCFBooleanTrue.cast(),
            );
        }

        let src_attrs = new_cf_dict(4);
        let _src_guard = CfGuard(src_attrs.cast());
        let iosurface_props = new_cf_dict(0);
        let _ios_guard = CfGuard(iosurface_props.cast());
        let pix_fmt = cf_number_i32(ffi::kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange as i32);
        let _pix_guard = CfGuard(pix_fmt.cast());
        let w_num = cf_number_i32(self.config.width as i32);
        let _w_guard = CfGuard(w_num.cast());
        let h_num = cf_number_i32(self.config.height as i32);
        let _h_guard = CfGuard(h_num.cast());

        // SAFETY: Populating CoreVideo pixel buffer attributes with valid CF objects.
        unsafe {
            ffi::CFDictionarySetValue(
                src_attrs,
                ffi::kCVPixelBufferPixelFormatTypeKey.cast(),
                pix_fmt.cast(),
            );
            ffi::CFDictionarySetValue(src_attrs, ffi::kCVPixelBufferWidthKey.cast(), w_num.cast());
            ffi::CFDictionarySetValue(src_attrs, ffi::kCVPixelBufferHeightKey.cast(), h_num.cast());
            ffi::CFDictionarySetValue(
                src_attrs,
                ffi::kCVPixelBufferIOSurfacePropertiesKey.cast(),
                iosurface_props.cast(),
            );
        }

        let mut session: ffi::VTCompressionSessionRef = ptr::null_mut();
        // SAFETY: All dictionaries are valid CF objects; `callback_token` is an opaque integer
        // token never dereferenced by the callback.
        let status = unsafe {
            ffi::VTCompressionSessionCreate(
                ptr::null(),
                self.config.width as i32,
                self.config.height as i32,
                ffi::kCMVideoCodecType_H264,
                encoder_spec.cast(),
                src_attrs.cast(),
                ptr::null(),
                Some(vt_avc_encode_callback),
                ptr::without_provenance_mut(self.callback_token),
                &mut session,
            )
        };
        if status != 0 || session.is_null() {
            return Err(MediaError::OsStatus {
                context: "VTCompressionSessionCreate(H264)",
                status,
            });
        }

        let bitrate_bps = self
            .config
            .bitrate_kbps
            .saturating_mul(1000)
            .min(i32::MAX as u32) as i32;
        let bitrate_num = cf_number_i32(bitrate_bps);
        let _br_guard = CfGuard(bitrate_num.cast());
        let fps_num = cf_number_i32(i32::from(self.config.fps));
        let _fps_guard = CfGuard(fps_num.cast());
        let gop_num = cf_number_i32(i32::from(self.config.fps) * 2);
        let _gop_guard = CfGuard(gop_num.cast());
        let delay_num = cf_number_i32(0);
        let _delay_guard = CfGuard(delay_num.cast());

        // SAFETY: `session` is live; all property keys and CF values are valid SDK constants or
        // guarded CFNumbers.
        unsafe {
            let _ = ffi::VTSessionSetProperty(
                session.cast(),
                ffi::kVTCompressionPropertyKey_RealTime,
                ffi::kCFBooleanTrue,
            );
            let _ = ffi::VTSessionSetProperty(
                session.cast(),
                ffi::kVTCompressionPropertyKey_AllowFrameReordering,
                ffi::kCFBooleanFalse,
            );
            let _ = ffi::VTSessionSetProperty(
                session.cast(),
                ffi::kVTCompressionPropertyKey_MaximizePowerEfficiency,
                ffi::kCFBooleanFalse,
            );
            let _ = ffi::VTSessionSetProperty(
                session.cast(),
                ffi::kVTCompressionPropertyKey_ProfileLevel,
                ffi::kVTProfileLevel_H264_High_AutoLevel,
            );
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
                gop_num.cast(),
            );
            let _ = ffi::VTSessionSetProperty(
                session.cast(),
                ffi::kVTCompressionPropertyKey_MaxFrameDelayCount,
                delay_num.cast(),
            );
        }

        // SAFETY: `session` is configured and ready to prepare.
        let prep_st = unsafe { ffi::VTCompressionSessionPrepareToEncodeFrames(session) };
        if prep_st != 0 {
            let retired = RetiredAvcCompressionSession(session);
            retired.complete_invalidate_and_release();
            return Err(MediaError::OsStatus {
                context: "VTCompressionSessionPrepareToEncodeFrames(H264)",
                status: prep_st,
            });
        }

        let mut pool: ffi::CVPixelBufferPoolRef = ptr::null_mut();
        // SAFETY: `src_attrs` includes `kCVPixelBufferIOSurfacePropertiesKey` so all pooled
        // buffers are IOSurface-backed NV12 buffers matching encoder input.
        let pool_st = unsafe {
            ffi::CVPixelBufferPoolCreate(ptr::null(), ptr::null(), src_attrs.cast(), &mut pool)
        };
        if pool_st != ffi::kCVReturnSuccess || pool.is_null() {
            let retired = RetiredAvcCompressionSession(session);
            retired.complete_invalidate_and_release();
            return Err(MediaError::OsStatus {
                context: "CVPixelBufferPoolCreate(H264)",
                status: pool_st,
            });
        }

        self.session = Some(session);
        self.pool = Some(pool);
        self.need_initial_keyframe = true;
        Ok(())
    }

    fn teardown_session_only(&mut self) {
        self.ctx.fence.invalidate();
        if let Some(session) = self.session.take() {
            let retired = RetiredAvcCompressionSession(session);
            let _ = run_bounded_teardown("vt-avc-encoder-invalidate", TEARDOWN_BUDGET, move || {
                retired.complete_invalidate_and_release();
            });
        }
        if let Some(pool) = self.pool.take() {
            // SAFETY: `pool` is an owned `CVPixelBufferPoolRef` created by `CVPixelBufferPoolCreate`.
            unsafe { ffi::CFRelease(pool.cast()) };
        }
    }

    /// Update average encoding bitrate (kbps) dynamically without tearing down the session.
    pub fn set_bitrate_kbps(&mut self, bitrate_kbps: u32) -> Result<(), MediaError> {
        if bitrate_kbps == 0 {
            return Err(MediaError::InvalidBitstream(
                "bitrate_kbps must be >= 1".into(),
            ));
        }
        let clamped = bitrate_kbps.clamp(64, 50_000);
        self.config.bitrate_kbps = clamped;
        let Some(session) = self.session else {
            return Ok(());
        };
        let bitrate_bps = clamped.saturating_mul(1000).min(i32::MAX as u32) as i32;
        let num = cf_number_i32(bitrate_bps);
        let _guard = CfGuard(num.cast());
        // SAFETY: `session` is live and `num` is a valid CFNumber for `AverageBitRate`.
        let st = unsafe {
            ffi::VTSessionSetProperty(
                session.cast(),
                ffi::kVTCompressionPropertyKey_AverageBitRate,
                num.cast(),
            )
        };
        if st != 0 {
            return Err(MediaError::OsStatus {
                context: "VTSessionSetProperty(AverageBitRate)",
                status: st,
            });
        }
        Ok(())
    }

    /// Reset encoder state so the next frame starts cleanly with a fresh IDR keyframe.
    /// Keeps `frame_index` strictly monotonic on the live `VTCompressionSession` and fences
    /// any queued pre-reset output via a monotonic `reset_gen`.
    pub fn reset(&mut self) {
        self.ctx.reset_gen.fetch_add(1, Ordering::AcqRel);
        self.ctx.fence.invalidate();
        self.cached_sps_pps.clear();
        self.need_initial_keyframe = true;
    }

    /// Zero-copy encode of an existing [`MacPixelBuffer`] (`CVPixelBufferRef`).
    pub fn encode_pixel_buffer(
        &mut self,
        pb: &MacPixelBuffer,
        capture_ts_us: u64,
        force_keyframe: bool,
    ) -> Result<CameraEncodedFrame, MediaError> {
        if pb.width() != self.config.width || pb.height() != self.config.height {
            return Err(MediaError::InvalidDimensions {
                width: pb.width(),
                height: pb.height(),
            });
        }
        self.encode_raw_pixel_buffer(pb.raw_pixel_buffer(), capture_ts_us, force_keyframe)
    }

    /// Validate CPU NV12 planes, upload into a pooled `IOSurface`-backed `CVPixelBuffer`, and
    /// encode synchronously to an Annex-B H.264 [`CameraEncodedFrame`].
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
    ) -> Result<CameraEncodedFrame, MediaError> {
        validate_nv12_plane_geometry(y, uv, width, height, y_stride, uv_stride)?;
        if width != self.config.width || height != self.config.height {
            return Err(MediaError::InvalidDimensions { width, height });
        }
        if self.session.is_none() || self.pool.is_none() {
            self.init_session_and_pool()?;
        }
        let pool = self.pool.ok_or_else(|| {
            MediaError::Unavailable("AppleAvcEncoder pixel buffer pool missing".into())
        })?;

        let mut raw_pb: ffi::CVPixelBufferRef = ptr::null_mut();
        // SAFETY: `pool` is a live `CVPixelBufferPoolRef` owned by `self`.
        let st = unsafe { ffi::CVPixelBufferPoolCreatePixelBuffer(ptr::null(), pool, &mut raw_pb) };
        if st != ffi::kCVReturnSuccess || raw_pb.is_null() {
            return Err(MediaError::OsStatus {
                context: "CVPixelBufferPoolCreatePixelBuffer",
                status: st,
            });
        }
        let _pb_guard = CfGuard(raw_pb.cast());

        // Tag explicit BT.709 color attachments so VideoToolbox emits accurate VUI headers.
        // SAFETY: `raw_pb` is a valid newly allocated `CVPixelBufferRef`.
        unsafe {
            ffi::CVBufferSetAttachment(
                raw_pb,
                ffi::kCVImageBufferColorPrimariesKey,
                ffi::kCVImageBufferColorPrimaries_ITU_R_709_2,
                ffi::kCVAttachmentMode_ShouldPropagate,
            );
            ffi::CVBufferSetAttachment(
                raw_pb,
                ffi::kCVImageBufferTransferFunctionKey,
                ffi::kCVImageBufferTransferFunction_ITU_R_709_2,
                ffi::kCVAttachmentMode_ShouldPropagate,
            );
            ffi::CVBufferSetAttachment(
                raw_pb,
                ffi::kCVImageBufferYCbCrMatrixKey,
                ffi::kCVImageBufferYCbCrMatrix_ITU_R_709_2,
                ffi::kCVAttachmentMode_ShouldPropagate,
            );
        }

        // SAFETY: Locking newly created owned `raw_pb` exclusively for CPU write.
        let lock_st = unsafe { ffi::CVPixelBufferLockBaseAddress(raw_pb, 0) };
        if lock_st != ffi::kCVReturnSuccess {
            return Err(MediaError::OsStatus {
                context: "CVPixelBufferLockBaseAddress(write)",
                status: lock_st,
            });
        }
        {
            let _unlock = WriteLockGuard(raw_pb);
            let w = width as usize;
            let h = height as usize;
            let uv_h = h / 2;
            // SAFETY: `raw_pb` is write-locked and NV12 bi-planar (`plane 0 = Y`, `plane 1 = UV`).
            let (y_dst, y_bpr, uv_dst, uv_bpr) = unsafe {
                (
                    ffi::CVPixelBufferGetBaseAddressOfPlane(raw_pb, 0).cast::<u8>(),
                    ffi::CVPixelBufferGetBytesPerRowOfPlane(raw_pb, 0),
                    ffi::CVPixelBufferGetBaseAddressOfPlane(raw_pb, 1).cast::<u8>(),
                    ffi::CVPixelBufferGetBytesPerRowOfPlane(raw_pb, 1),
                )
            };
            if y_dst.is_null() || uv_dst.is_null() || y_bpr < w || uv_bpr < w {
                return Err(MediaError::InvalidBitstream(
                    "pooled CVPixelBuffer plane geometry invalid".into(),
                ));
            }
            for row in 0..h {
                let src_off = row * y_stride;
                let dst_off = row * y_bpr;
                // SAFETY: `validate_nv12_plane_geometry` verified `y` bounds and `y_bpr >= w`.
                unsafe {
                    ptr::copy_nonoverlapping(y.as_ptr().add(src_off), y_dst.add(dst_off), w);
                }
            }
            for row in 0..uv_h {
                let src_off = row * uv_stride;
                let dst_off = row * uv_bpr;
                // SAFETY: `validate_nv12_plane_geometry` verified `uv` bounds and `uv_bpr >= w`.
                unsafe {
                    ptr::copy_nonoverlapping(uv.as_ptr().add(src_off), uv_dst.add(dst_off), w);
                }
            }
        }

        self.encode_raw_pixel_buffer(raw_pb, capture_ts_us, force_keyframe)
    }

    fn encode_raw_pixel_buffer(
        &mut self,
        raw_pb: ffi::CVPixelBufferRef,
        capture_ts_us: u64,
        force_keyframe: bool,
    ) -> Result<CameraEncodedFrame, MediaError> {
        if self.session.is_none() {
            self.init_session_and_pool()?;
        }
        let session = self
            .session
            .ok_or_else(|| MediaError::Unavailable("AppleAvcEncoder session missing".into()))?;

        let must_keyframe = force_keyframe || self.need_initial_keyframe;
        let frame_props_guard = if must_keyframe {
            let props = new_cf_dict(1);
            // SAFETY: Setting `kVTEncodeFrameOptionKey_ForceKeyFrame = true` on valid dict.
            unsafe {
                ffi::CFDictionarySetValue(
                    props,
                    ffi::kVTEncodeFrameOptionKey_ForceKeyFrame.cast(),
                    ffi::kCFBooleanTrue.cast(),
                );
            }
            Some(CfGuard(props.cast()))
        } else {
            None
        };
        let frame_props: ffi::CFDictionaryRef =
            frame_props_guard.as_ref().map_or(ptr::null(), |g| g.0);

        let tag = AvcEncodeFrameTag {
            capture_ts_us,
            width: self.config.width as u16,
            height: self.config.height as u16,
            reset_gen: self.ctx.reset_gen.load(Ordering::Acquire),
        };
        let ticket = self.ctx.fence.begin(tag);

        let pts = ffi::CMTime::new(self.frame_index, i32::from(self.config.fps));
        let duration = ffi::CMTime::new(1, i32::from(self.config.fps));
        self.frame_index = self.frame_index.wrapping_add(1);

        let mut info_flags: ffi::VTEncodeInfoFlags = 0;
        // SAFETY: `session` and `raw_pb` are live; `ticket` is an opaque integer token never
        // dereferenced by `vt_avc_encode_callback`.
        let st = unsafe {
            ffi::VTCompressionSessionEncodeFrame(
                session,
                raw_pb,
                pts,
                duration,
                frame_props,
                ptr::without_provenance_mut(ticket),
                &mut info_flags,
            )
        };
        if st != 0 {
            self.ctx.fence.cancel(ticket);
            return Err(MediaError::OsStatus {
                context: "VTCompressionSessionEncodeFrame(H264)",
                status: st,
            });
        }

        // With `RealTime = true`, `AllowFrameReordering = false`, and `MaxFrameDelayCount = 0`,
        // wait on the bounded callback deadline without blocking in `CompleteFrames` on the hot
        // capture path. `VTCompressionSessionCompleteFrames` is reserved for `Drop` teardown.
        let mut frame = match self.ctx.fence.wait(ticket, AVC_CALLBACK_WAIT_BUDGET) {
            Ok(res) => res?,
            Err(CallbackWaitError::TimedOut { waited }) => {
                return Err(MediaError::FrameDropped(format!(
                    "AppleAvcEncoder timed out waiting for VT callback after {waited:?}"
                )));
            }
            Err(CallbackWaitError::Superseded) => {
                return Err(MediaError::FrameDropped(
                    "AppleAvcEncoder frame superseded".into(),
                ));
            }
        };

        self.need_initial_keyframe = false;
        if !frame.sps_pps.is_empty() {
            self.cached_sps_pps = frame.sps_pps.clone();
        } else if !self.cached_sps_pps.is_empty() {
            frame.sps_pps = self.cached_sps_pps.clone();
        }
        Ok(frame)
    }
}

impl Drop for AppleAvcEncoder {
    fn drop(&mut self) {
        self.teardown_session_only();
        AVC_ENCODE_CONTEXTS.retire(self.callback_token);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apple::AppleAvcDecoder;
    use crate::avc::parse_avc_annex_b;
    use crate::camera::{contains_avc_idr, extract_annex_b_sps_pps};
    use crate::types::ColorMatrix;

    #[test]
    fn apple_avc_encoder_round_trips_three_frames_through_apple_avc_decoder() {
        let w = 640u32;
        let h = 360u32;
        let cfg = CameraEncodeConfig {
            width: w,
            height: h,
            fps: 30,
            bitrate_kbps: 1500,
        };
        let mut enc = AppleAvcEncoder::new(cfg).expect("create AppleAvcEncoder");
        let mut dec = AppleAvcDecoder::new(ColorMatrix::Bt709Video);

        for idx in 0..3u64 {
            let y_val = 40u8.saturating_add((idx * 50) as u8);
            let y = vec![y_val; (w * h) as usize];
            let uv = vec![128u8; (w * h / 2) as usize];
            let force_idr = idx == 2;
            let frame = enc
                .encode_nv12(
                    &y,
                    &uv,
                    w,
                    h,
                    w as usize,
                    w as usize,
                    100_000 + idx * 33_333,
                    force_idr,
                )
                .expect("encode frame");

            assert_eq!(frame.width, w as u16);
            assert_eq!(frame.height, h as u16);
            assert_eq!(frame.capture_ts_us, 100_000 + idx * 33_333);

            if idx == 0 || idx == 2 {
                assert!(frame.is_keyframe, "frame {idx} must be IDR");
                assert!(contains_avc_idr(&frame.data), "frame {idx} needs IDR NALU");
                assert!(
                    extract_annex_b_sps_pps(&frame.sps_pps).is_some(),
                    "frame {idx} must carry valid Annex-B SPS/PPS"
                );
                assert!(
                    extract_annex_b_sps_pps(&frame.data).is_some(),
                    "keyframe {idx} AU must include Annex-B SPS/PPS"
                );
            }

            let au = parse_avc_annex_b(&frame.data).expect("parse encoded Annex-B AU");
            let decoded = dec
                .decode_au(&au, idx as u32, frame.capture_ts_us)
                .expect("decode round-trip via AppleAvcDecoder");
            assert_eq!(decoded.width, w);
            assert_eq!(decoded.height, h);
        }

        // Verify reset keeps PTS strictly monotonic and forces a fresh IDR + SPS/PPS.
        let pre_reset_index = enc.frame_index;
        enc.reset();
        assert_eq!(enc.frame_index, pre_reset_index);
        let y = vec![120u8; (w * h) as usize];
        let uv = vec![128u8; (w * h / 2) as usize];
        let post = enc
            .encode_nv12(&y, &uv, w, h, w as usize, w as usize, 300_000, false)
            .expect("encode post-reset frame");
        assert!(post.is_keyframe, "first frame after reset must be IDR");
        assert!(contains_avc_idr(&post.data));
        assert!(extract_annex_b_sps_pps(&post.sps_pps).is_some());
        assert!(enc.frame_index > pre_reset_index);
    }
}
