//! macOS hardware HEVC (`VideoToolbox`) low-latency encoder & decoder with
//! Metal-compatible `IOSurface`-backed `CVPixelBuffer`s.

use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;

use crate::now_monotonic_us;

use crate::macos::ffi;
use crate::types::{
    ColorMatrix, EncodedFrame, EncoderConfig, FrameBacking, HevcParamSets, MediaError,
    Nv12PlanesRef, PixelFormat, VideoCodec, VideoFrame,
};

/// RAII guard for owned `CoreFoundation` objects.
struct CfGuard(ffi::CFTypeRef);

impl Drop for CfGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an owned CF object created/retained by this guard.
            unsafe { ffi::CFRelease(self.0) };
        }
    }
}

fn new_cf_dict(cap: isize) -> ffi::CFMutableDictionaryRef {
    // SAFETY: Standard CoreFoundation mutable dictionary creation with type callbacks.
    unsafe {
        ffi::CFDictionaryCreateMutable(
            ptr::null(),
            cap,
            &raw const ffi::kCFTypeDictionaryKeyCallBacks,
            &raw const ffi::kCFTypeDictionaryValueCallBacks,
        )
    }
}

fn cf_number_i32(val: i32) -> ffi::CFNumberRef {
    // SAFETY: `val` is valid for the duration of `CFNumberCreate`, which copies the scalar.
    unsafe {
        ffi::CFNumberCreate(
            ptr::null(),
            ffi::kCFNumberSInt32Type,
            (&raw const val).cast::<c_void>(),
        )
    }
}

fn cv_pixel_format_for(pixel_format: PixelFormat, matrix: ColorMatrix) -> ffi::OSType {
    match (pixel_format, matrix) {
        (PixelFormat::Nv12, ColorMatrix::Bt709Full) => {
            ffi::kCVPixelFormatType_420YpCbCr8BiPlanarFullRange
        }
        (PixelFormat::Nv12, ColorMatrix::Bt709Video) => {
            ffi::kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange
        }
        (PixelFormat::P422_10, ColorMatrix::Bt709Full) => {
            ffi::kCVPixelFormatType_422YpCbCr10BiPlanarFullRange
        }
        (PixelFormat::P422_10, ColorMatrix::Bt709Video) => {
            ffi::kCVPixelFormatType_422YpCbCr10BiPlanarVideoRange
        }
    }
}

/// Safe RAII owner of a macOS `CVPixelBufferRef` (backed by a Metal-compatible `IOSurface`).
pub struct MacPixelBuffer {
    raw: ffi::CVPixelBufferRef,
    width: u32,
    height: u32,
}

// SAFETY: `CVPixelBufferRef` is reference-counted and thread-safe for read/retain/release across
// threads when base-address locking is paired properly (enforced by our methods).
unsafe impl Send for MacPixelBuffer {}
// SAFETY: Shared references only expose immutable read locks and `IOSurface` handle lookup.
unsafe impl Sync for MacPixelBuffer {}

impl Clone for MacPixelBuffer {
    fn clone(&self) -> Self {
        // SAFETY: `self.raw` is a live `CVPixelBufferRef`; retaining increments its refcount.
        unsafe { ffi::CFRetain(self.raw.cast::<c_void>()) };
        Self {
            raw: self.raw,
            width: self.width,
            height: self.height,
        }
    }
}

impl Drop for MacPixelBuffer {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: Balances our owned retain/create count.
            unsafe { ffi::CFRelease(self.raw.cast::<c_void>()) };
        }
    }
}

impl MacPixelBuffer {
    /// Allocate a new Metal-compatible, `IOSurface`-backed NV12 `CVPixelBuffer` tagged BT.709.
    pub fn new_nv12(width: u32, height: u32, matrix: ColorMatrix) -> Result<Self, MediaError> {
        Self::new_with_format(width, height, PixelFormat::Nv12, matrix)
    }

    /// Allocate a new Metal-compatible, `IOSurface`-backed `CVPixelBuffer` (`Nv12` or `P422_10`).
    pub fn new_with_format(
        width: u32,
        height: u32,
        pixel_format: PixelFormat,
        matrix: ColorMatrix,
    ) -> Result<Self, MediaError> {
        if width == 0 || height == 0 || !width.is_multiple_of(2) || !height.is_multiple_of(2) {
            return Err(MediaError::InvalidDimensions { width, height });
        }

        let attrs = new_cf_dict(4);
        let _attrs_guard = CfGuard(attrs.cast());
        let iosurface_props = new_cf_dict(0);
        let _ios_guard = CfGuard(iosurface_props.cast());

        // SAFETY: Setting standard CoreVideo dictionary keys with valid CF values.
        unsafe {
            ffi::CFDictionarySetValue(
                attrs,
                ffi::kCVPixelBufferIOSurfacePropertiesKey.cast(),
                iosurface_props.cast(),
            );
            ffi::CFDictionarySetValue(
                attrs,
                ffi::kCVPixelBufferMetalCompatibilityKey.cast(),
                ffi::kCFBooleanTrue.cast(),
            );
        }

        let mut raw: ffi::CVPixelBufferRef = ptr::null_mut();
        // SAFETY: `attrs` is a valid CFDictionary and `raw` receives the owned pixel buffer.
        let status = unsafe {
            ffi::CVPixelBufferCreate(
                ptr::null(),
                width as usize,
                height as usize,
                cv_pixel_format_for(pixel_format, matrix),
                attrs.cast(),
                &mut raw,
            )
        };
        if status != ffi::kCVReturnSuccess || raw.is_null() {
            return Err(MediaError::OsStatus {
                context: "CVPixelBufferCreate",
                status,
            });
        }

        // Tag explicit BT.709 color attachments so VideoToolbox emits BT.709 VUI headers.
        // SAFETY: `raw` is a newly created valid `CVPixelBufferRef` and keys/values are SDK constants.
        unsafe {
            ffi::CVBufferSetAttachment(
                raw,
                ffi::kCVImageBufferColorPrimariesKey,
                ffi::kCVImageBufferColorPrimaries_ITU_R_709_2,
                ffi::kCVAttachmentMode_ShouldPropagate,
            );
            ffi::CVBufferSetAttachment(
                raw,
                ffi::kCVImageBufferTransferFunctionKey,
                ffi::kCVImageBufferTransferFunction_ITU_R_709_2,
                ffi::kCVAttachmentMode_ShouldPropagate,
            );
            ffi::CVBufferSetAttachment(
                raw,
                ffi::kCVImageBufferYCbCrMatrixKey,
                ffi::kCVImageBufferYCbCrMatrix_ITU_R_709_2,
                ffi::kCVAttachmentMode_ShouldPropagate,
            );
        }

        Ok(Self { raw, width, height })
    }

    /// Retain an existing non-null `CVPixelBufferRef` (used from VideoToolbox / ScreenCaptureKit).
    ///
    /// # Safety
    /// `raw` must be a valid, non-null `CVPixelBufferRef`.
    pub(crate) unsafe fn from_retained(raw: ffi::CVPixelBufferRef) -> Self {
        // SAFETY: Caller guarantees `raw` is a valid `CVPixelBufferRef`.
        unsafe { ffi::CFRetain(raw.cast()) };
        // SAFETY: `raw` is now retained by `self`.
        let width = unsafe { ffi::CVPixelBufferGetWidth(raw) } as u32;
        // SAFETY: `raw` is now retained by `self`.
        let height = unsafe { ffi::CVPixelBufferGetHeight(raw) } as u32;
        Self { raw, width, height }
    }

    /// Populate this `IOSurface`-backed `CVPixelBuffer` from CPU NV12 planes.
    pub fn copy_from_nv12(&mut self, src: Nv12PlanesRef<'_>) -> Result<(), MediaError> {
        if src.width != self.width || src.height != self.height {
            return Err(MediaError::InvalidDimensions {
                width: src.width,
                height: src.height,
            });
        }

        // SAFETY: Exclusive `&mut self` lock for writing base addresses.
        let lock = unsafe { ffi::CVPixelBufferLockBaseAddress(self.raw, 0) };
        if lock != ffi::kCVReturnSuccess {
            return Err(MediaError::OsStatus {
                context: "CVPixelBufferLockBaseAddress(write)",
                status: lock,
            });
        }

        // SAFETY: Buffer is locked; plane 0 is Y (`height` rows), plane 1 is UV (`height/div` rows).
        unsafe {
            let y_dst = ffi::CVPixelBufferGetBaseAddressOfPlane(self.raw, 0).cast::<u8>();
            let y_bpr = ffi::CVPixelBufferGetBytesPerRowOfPlane(self.raw, 0);
            let uv_dst = ffi::CVPixelBufferGetBaseAddressOfPlane(self.raw, 1).cast::<u8>();
            let uv_bpr = ffi::CVPixelBufferGetBytesPerRowOfPlane(self.raw, 1);

            let row_bytes = self.width as usize * src.pixel_format.bytes_per_component();
            let h = self.height as usize;
            let uv_rows = h / src.pixel_format.chroma_height_div() as usize;

            for row in 0..h {
                ptr::copy_nonoverlapping(
                    src.y_plane.as_ptr().add(row * src.y_stride),
                    y_dst.add(row * y_bpr),
                    row_bytes,
                );
            }
            for row in 0..uv_rows {
                ptr::copy_nonoverlapping(
                    src.uv_plane.as_ptr().add(row * src.uv_stride),
                    uv_dst.add(row * uv_bpr),
                    row_bytes,
                );
            }

            ffi::CVPixelBufferUnlockBaseAddress(self.raw, 0);
        }

        Ok(())
    }

    /// Read-only access to the Y and UV planes inside a scoped `CVPixelBufferLockBaseAddress`.
    pub fn with_nv12_read<R>(
        &self,
        pixel_format: PixelFormat,
        matrix: ColorMatrix,
        f: impl FnOnce(Nv12PlanesRef<'_>) -> R,
    ) -> Result<R, MediaError> {
        // SAFETY: Read-only lock on a live `CVPixelBufferRef`.
        let lock =
            unsafe { ffi::CVPixelBufferLockBaseAddress(self.raw, ffi::kCVPixelBufferLock_ReadOnly) };
        if lock != ffi::kCVReturnSuccess {
            return Err(MediaError::OsStatus {
                context: "CVPixelBufferLockBaseAddress(read)",
                status: lock,
            });
        }

        // SAFETY: Buffer is locked read-only; plane slices are strictly bounded by `bpr * rows`
        // and dropped before unlocking immediately below.
        let out = unsafe {
            let y_ptr = ffi::CVPixelBufferGetBaseAddressOfPlane(self.raw, 0).cast::<u8>();
            let y_bpr = ffi::CVPixelBufferGetBytesPerRowOfPlane(self.raw, 0);
            let uv_ptr = ffi::CVPixelBufferGetBaseAddressOfPlane(self.raw, 1).cast::<u8>();
            let uv_bpr = ffi::CVPixelBufferGetBytesPerRowOfPlane(self.raw, 1);
            let uv_rows = self.height as usize / pixel_format.chroma_height_div() as usize;

            let y_slice = std::slice::from_raw_parts(y_ptr, y_bpr * self.height as usize);
            let uv_slice = std::slice::from_raw_parts(uv_ptr, uv_bpr * uv_rows);

            let res = f(Nv12PlanesRef {
                width: self.width,
                height: self.height,
                y_plane: y_slice,
                y_stride: y_bpr,
                uv_plane: uv_slice,
                uv_stride: uv_bpr,
                pixel_format,
                matrix,
            });
            ffi::CVPixelBufferUnlockBaseAddress(self.raw, ffi::kCVPixelBufferLock_ReadOnly);
            res
        };

        Ok(out)
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn raw_pixel_buffer(&self) -> ffi::CVPixelBufferRef {
        self.raw
    }

    /// Underlying `IOSurfaceRef` for zero-copy Metal / `wgpu` import (null if not IOSurface-backed).
    pub fn iosurface_ptr(&self) -> *mut c_void {
        // SAFETY: `self.raw` is a live `CVPixelBufferRef`.
        unsafe { ffi::CVPixelBufferGetIOSurface(self.raw) }
    }

    pub fn has_iosurface(&self) -> bool {
        !self.iosurface_ptr().is_null()
    }
}

struct EncodeContext {
    tx: mpsc::Sender<Result<EncodedFrame, MediaError>>,
    width: u32,
    height: u32,
    dropped_frames: AtomicU64,
}

struct EncodeFrameTag {
    frame_id: u32,
    capture_seq: u64,
    capture_ts_us: u64,
    source_pts_us: u64,
    last_injected_input_seq: u64,
}

unsafe extern "C" fn vt_encode_callback(
    output_callback_ref_con: *mut c_void,
    source_frame_ref_con: *mut c_void,
    status: ffi::OSStatus,
    info_flags: ffi::VTEncodeInfoFlags,
    sample_buffer: ffi::CMSampleBufferRef,
) {
    let tag = if source_frame_ref_con.is_null() {
        EncodeFrameTag {
            frame_id: 0,
            capture_seq: 0,
            capture_ts_us: 0,
            source_pts_us: 0,
            last_injected_input_seq: 0,
        }
    } else {
        // SAFETY: `source_frame_ref_con` was allocated via `Box::into_raw` in `encode_pixel_buffer_with_meta`.
        let boxed = unsafe { Box::from_raw(source_frame_ref_con.cast::<EncodeFrameTag>()) };
        *boxed
    };

    if output_callback_ref_con.is_null() {
        return;
    }
    // SAFETY: `output_callback_ref_con` points to the pinned `EncodeContext` owned by `MacHevcEncoder`,
    // which invalidates & flushes the session before dropping the box.
    let ctx = unsafe { &*output_callback_ref_con.cast::<EncodeContext>() };

    if (info_flags & ffi::kVTEncodeInfo_FrameDropped) != 0 {
        ctx.dropped_frames.fetch_add(1, Ordering::Relaxed);
        let _ = ctx.tx.send(Err(MediaError::FrameDropped(format!(
            "VideoToolbox encoder dropped frame_id={} capture_seq={} (status={status}, info_flags={info_flags:#x})",
            tag.frame_id, tag.capture_seq
        ))));
        return;
    }

    if status != 0 || sample_buffer.is_null() {
        let _ = ctx.tx.send(Err(MediaError::OsStatus {
            context: "VTCompressionOutputCallback",
            status,
        }));
        return;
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
        let _ = ctx.tx.send(Err(MediaError::InvalidBitstream(
            "VideoToolbox sample had null CMBlockBuffer".into(),
        )));
        return;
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
        let _ = ctx.tx.send(Err(MediaError::OsStatus {
            context: "CMBlockBufferCopyDataBytes",
            status: copy_status,
        }));
        return;
    }

    let _ = ctx.tx.send(Ok(EncodedFrame {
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
    }));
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
    rx: mpsc::Receiver<Result<EncodedFrame, MediaError>>,
    _ctx: Box<EncodeContext>,
    config: EncoderConfig,
    frame_counter: i64,
}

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

        let (tx, rx) = mpsc::channel();
        let mut ctx = Box::new(EncodeContext {
            tx,
            width: config.width,
            height: config.height,
            dropped_frames: AtomicU64::new(0),
        });
        let ctx_ptr: *mut c_void = (&raw mut *ctx).cast::<c_void>();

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
        let src_pix_fmt = cf_number_i32(cv_pixel_format_for(config.pixel_format, config.matrix) as i32);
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
        // SAFETY: Valid arguments and stable boxed `ctx_ptr` (dropped only after session invalidation).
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
            let profile_level = match config.pixel_format {
                PixelFormat::Nv12 => ffi::kVTProfileLevel_HEVC_Main_AutoLevel,
                PixelFormat::P422_10 => ffi::kVTProfileLevel_HEVC_Main42210_AutoLevel,
            };
            let _ = ffi::VTSessionSetProperty(
                session.cast(),
                ffi::kVTCompressionPropertyKey_ProfileLevel,
                profile_level,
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
                max_gop_num.cast(),
            );
            let _ = ffi::VTCompressionSessionPrepareToEncodeFrames(session);
        }

        Ok(Self {
            session,
            rx,
            _ctx: ctx,
            config,
            frame_counter: 0,
        })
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
        Ok(())
    }

    /// Cumulative count of frames dropped by VideoToolbox (`kVTEncodeInfo_FrameDropped`).
    pub fn dropped_frames(&self) -> u64 {
        self._ctx.dropped_frames.load(Ordering::Relaxed)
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

        let tag = Box::into_raw(Box::new(EncodeFrameTag {
            frame_id,
            capture_seq,
            capture_ts_us,
            source_pts_us,
            last_injected_input_seq,
        }));

        let mut encode_info_flags: ffi::VTEncodeInfoFlags = 0;
        // SAFETY: `self.session` and `buffer.raw_pixel_buffer()` are live; `tag` is freed inside
        // `vt_encode_callback` (or below if `EncodeFrame` fails synchronously).
        let status = unsafe {
            ffi::VTCompressionSessionEncodeFrame(
                self.session,
                buffer.raw_pixel_buffer(),
                pts,
                dur,
                frame_props,
                tag.cast::<c_void>(),
                &mut encode_info_flags,
            )
        };
        if status != 0 {
            // SAFETY: Callback will not run on synchronous error, so reclaim `tag` here.
            unsafe { drop(Box::from_raw(tag)) };
            if (encode_info_flags & ffi::kVTEncodeInfo_FrameDropped) != 0 {
                self._ctx.dropped_frames.fetch_add(1, Ordering::Relaxed);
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
        // `VTCompressionSessionCompleteFrames` pipeline drain.
        self.rx
            .recv()
            .map_err(|_| MediaError::InvalidBitstream("encoder callback channel closed".into()))?
    }
}

impl Drop for MacHevcEncoder {
    fn drop(&mut self) {
        if !self.session.is_null() {
            // SAFETY: Invalidate before releasing and before `_ctx` drops.
            unsafe {
                ffi::VTCompressionSessionInvalidate(self.session);
                ffi::CFRelease(self.session.cast());
            }
        }
    }
}

struct DecodeContext {
    last_frame: std::sync::Mutex<Option<Result<MacPixelBuffer, MediaError>>>,
}

unsafe extern "C" fn vt_decode_callback(
    decompression_output_ref_con: *mut c_void,
    _source_frame_ref_con: *mut c_void,
    status: ffi::OSStatus,
    info_flags: ffi::VTDecodeInfoFlags,
    image_buffer: ffi::CVImageBufferRef,
    _pts: ffi::CMTime,
    _duration: ffi::CMTime,
) {
    if decompression_output_ref_con.is_null() {
        return;
    }
    // SAFETY: `decompression_output_ref_con` points to the pinned `DecodeContext` owned by
    // `MacHevcDecoder`, which invalidates the session before dropping the box.
    let ctx = unsafe { &*decompression_output_ref_con.cast::<DecodeContext>() };
    let res = if (info_flags & ffi::kVTDecodeInfo_FrameDropped) != 0 {
        Err(MediaError::FrameDropped(format!(
            "VideoToolbox decoder dropped frame (status={status}, info_flags={info_flags:#x})"
        )))
    } else if status != 0 || image_buffer.is_null() {
        Err(MediaError::OsStatus {
            context: "VTDecompressionOutputCallback",
            status,
        })
    } else {
        // SAFETY: `image_buffer` is a valid non-null `CVPixelBufferRef` for the callback's duration;
        // explicitly tag BT.709 matrix & transfer so downstream viewers (e.g. Rune `NativeSurface`)
        // never guess BT.601 on <=576p resolutions.
        unsafe {
            ffi::CVBufferSetAttachment(
                image_buffer,
                ffi::kCVImageBufferYCbCrMatrixKey,
                ffi::kCVImageBufferYCbCrMatrix_ITU_R_709_2,
                ffi::kCVAttachmentMode_ShouldPropagate,
            );
            ffi::CVBufferSetAttachment(
                image_buffer,
                ffi::kCVImageBufferTransferFunctionKey,
                ffi::kCVImageBufferTransferFunction_ITU_R_709_2,
                ffi::kCVAttachmentMode_ShouldPropagate,
            );
            Ok(MacPixelBuffer::from_retained(image_buffer))
        }
    };
    if let Ok(mut guard) = ctx.last_frame.lock() {
        *guard = Some(res);
    }
}

/// Apple Silicon low-latency hardware HEVC decoder (`VTDecompressionSession`) outputting
/// Metal-compatible `IOSurface`-backed [`MacPixelBuffer`]s.
pub struct MacHevcDecoder {
    session: Option<ffi::VTDecompressionSessionRef>,
    format_desc: Option<ffi::CMFormatDescriptionRef>,
    last_param_sets: Option<HevcParamSets>,
    session_creates: u64,
    ctx: Box<DecodeContext>,
    pixel_format: PixelFormat,
    matrix: ColorMatrix,
}

// SAFETY: `VTDecompressionSessionRef` and `CMFormatDescriptionRef` are exclusively owned by
// `MacHevcDecoder` (all decode/reconfigure operations require `&mut self`, callbacks synchronize
// via `Mutex`, and `Drop` invalidates the session before releasing `ctx`).
unsafe impl Send for MacHevcDecoder {}

impl MacHevcDecoder {
    pub fn new(matrix: ColorMatrix) -> Self {
        Self::with_format(PixelFormat::Nv12, matrix)
    }

    pub fn with_format(pixel_format: PixelFormat, matrix: ColorMatrix) -> Self {
        Self {
            session: None,
            format_desc: None,
            last_param_sets: None,
            session_creates: 0,
            ctx: Box::new(DecodeContext {
                last_frame: std::sync::Mutex::new(None),
            }),
            pixel_format,
            matrix,
        }
    }

    /// Number of times `VTDecompressionSessionCreate` has been called on this decoder.
    /// After a real-AU warm-up frame 0, active frame #1 MUST observe zero additional creates.
    pub fn session_creates(&self) -> u64 {
        self.session_creates
    }

    fn teardown_session(&mut self) {
        if let Some(session) = self.session.take() {
            // SAFETY: Invalidate & release existing VideoToolbox decompression session.
            unsafe {
                ffi::VTDecompressionSessionInvalidate(session);
                ffi::CFRelease(session.cast());
            }
        }
        if let Some(desc) = self.format_desc.take() {
            // SAFETY: Release owned format description.
            unsafe { ffi::CFRelease(desc.cast()) };
        }
    }

    fn init_with_param_sets(&mut self, ps: &HevcParamSets) -> Result<(), MediaError> {
        if ps.is_empty() {
            return Err(MediaError::InvalidBitstream("empty HEVC parameter sets".into()));
        }
        if self.last_param_sets.as_ref() == Some(ps) && self.session.is_some() {
            return Ok(());
        }

        self.teardown_session();

        let ptrs: [*const u8; 3] = [ps.vps.as_ptr(), ps.sps.as_ptr(), ps.pps.as_ptr()];
        let sizes: [usize; 3] = [ps.vps.len(), ps.sps.len(), ps.pps.len()];
        let mut format_desc: ffi::CMFormatDescriptionRef = ptr::null();

        // SAFETY: `ptrs` and `sizes` have 3 valid parameter set buffers; NAL length field is 4 bytes (HVCC).
        let st = unsafe {
            ffi::CMVideoFormatDescriptionCreateFromHEVCParameterSets(
                ptr::null(),
                3,
                ptrs.as_ptr(),
                sizes.as_ptr(),
                4,
                ptr::null(),
                &mut format_desc,
            )
        };
        if st != 0 || format_desc.is_null() {
            return Err(MediaError::OsStatus {
                context: "CMVideoFormatDescriptionCreateFromHEVCParameterSets",
                status: st,
            });
        }

        // Request Metal-compatible, IOSurface-backed NV12 output buffers directly from VideoToolbox.
        let dst_attrs = new_cf_dict(4);
        let _dst_guard = CfGuard(dst_attrs.cast());
        let iosurface_props = new_cf_dict(0);
        let _ios_guard = CfGuard(iosurface_props.cast());
        let pix_fmt = cf_number_i32(cv_pixel_format_for(self.pixel_format, self.matrix) as i32);
        let _pix_guard = CfGuard(pix_fmt.cast());

        // SAFETY: Setting standard CoreVideo destination buffer keys.
        unsafe {
            ffi::CFDictionarySetValue(
                dst_attrs,
                ffi::kCVPixelBufferPixelFormatTypeKey.cast(),
                pix_fmt.cast(),
            );
            ffi::CFDictionarySetValue(
                dst_attrs,
                ffi::kCVPixelBufferIOSurfacePropertiesKey.cast(),
                iosurface_props.cast(),
            );
            ffi::CFDictionarySetValue(
                dst_attrs,
                ffi::kCVPixelBufferMetalCompatibilityKey.cast(),
                ffi::kCFBooleanTrue.cast(),
            );
        }

        let cb_rec = ffi::VTDecompressionOutputCallbackRecord {
            decompression_output_callback: Some(vt_decode_callback),
            decompression_output_ref_con: (&raw mut *self.ctx).cast::<c_void>(),
        };

        let mut session: ffi::VTDecompressionSessionRef = ptr::null_mut();
        // SAFETY: Valid format description, destination attributes, and pinned `ctx` callback refcon.
        let status = unsafe {
            ffi::VTDecompressionSessionCreate(
                ptr::null(),
                format_desc,
                ptr::null(),
                dst_attrs.cast(),
                &raw const cb_rec,
                &mut session,
            )
        };
        if status != 0 || session.is_null() {
            // SAFETY: Release `format_desc` on failure.
            unsafe { ffi::CFRelease(format_desc.cast()) };
            return Err(MediaError::OsStatus {
                context: "VTDecompressionSessionCreate",
                status,
            });
        }

        // Explicitly request real-time QoS on the VideoToolbox decompression session.
        // SAFETY: `session` is a live `VTDecompressionSessionRef` and key/value are SDK constants.
        unsafe {
            let _ = ffi::VTSessionSetProperty(
                session.cast(),
                ffi::kVTDecompressionPropertyKey_RealTime,
                ffi::kCFBooleanTrue,
            );
        }

        self.format_desc = Some(format_desc);
        self.session = Some(session);
        self.last_param_sets = Some(ps.clone());
        self.session_creates += 1;
        Ok(())
    }

    /// Decode an [`EncodedFrame`] synchronously into a GPU-resident `IOSurface`-backed [`VideoFrame`].
    pub fn decode(&mut self, frame: &EncodedFrame) -> Result<VideoFrame, MediaError> {
        if let Some(ps) = &frame.param_sets
            && !ps.is_empty()
        {
            self.init_with_param_sets(ps)?;
        }

        let (Some(session), Some(format_desc)) = (self.session, self.format_desc) else {
            return Err(MediaError::AwaitingKeyframe);
        };

        let len = frame.hvcc_payload.len();
        if len == 0 {
            return Err(MediaError::InvalidBitstream("empty HEVC payload".into()));
        }

        let mut block: ffi::CMBlockBufferRef = ptr::null_mut();
        // SAFETY: Allocates CoreMedia-owned block buffer of exact length `len`.
        let st = unsafe {
            ffi::CMBlockBufferCreateWithMemoryBlock(
                ptr::null(),
                ptr::null_mut(),
                len,
                ptr::null(),
                ptr::null(),
                0,
                len,
                ffi::kCMBlockBufferAssureMemoryNowFlag,
                &mut block,
            )
        };
        if st != 0 || block.is_null() {
            return Err(MediaError::OsStatus {
                context: "CMBlockBufferCreateWithMemoryBlock",
                status: st,
            });
        }
        let _block_guard = CfGuard(block.cast());

        // SAFETY: `block` has assured memory of length `len`, matching `frame.hvcc_payload`.
        let rep = unsafe {
            ffi::CMBlockBufferReplaceDataBytes(
                frame.hvcc_payload.as_ptr().cast::<c_void>(),
                block,
                0,
                len,
            )
        };
        if rep != 0 {
            return Err(MediaError::OsStatus {
                context: "CMBlockBufferReplaceDataBytes",
                status: rep,
            });
        }

        let timing = ffi::CMSampleTimingInfo {
            duration: ffi::CMTime::INVALID,
            presentation_time_stamp: ffi::CMTime::new(frame.frame_id as i64, 1000),
            decode_time_stamp: ffi::CMTime::INVALID,
        };
        let sample_size = len;
        let mut sample: ffi::CMSampleBufferRef = ptr::null_mut();

        // SAFETY: All pointers (`block`, `format_desc`, `timing`, `sample_size`) are valid.
        let s_st = unsafe {
            ffi::CMSampleBufferCreateReady(
                ptr::null(),
                block,
                format_desc,
                1,
                1,
                &raw const timing,
                1,
                &raw const sample_size,
                &mut sample,
            )
        };
        if s_st != 0 || sample.is_null() {
            return Err(MediaError::OsStatus {
                context: "CMSampleBufferCreateReady",
                status: s_st,
            });
        }
        let _sample_guard = CfGuard(sample.cast());

        if let Ok(mut g) = self.ctx.last_frame.lock() {
            *g = None;
        }

        // `decode_flags = 0` performs synchronous low-latency decode so callback completes before return.
        // SAFETY: `session` and `sample` are valid; callback writes result into `self.ctx.last_frame`.
        let d_st = unsafe {
            ffi::VTDecompressionSessionDecodeFrame(
                session,
                sample,
                0,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if d_st != 0 {
            return Err(MediaError::OsStatus {
                context: "VTDecompressionSessionDecodeFrame",
                status: d_st,
            });
        }

        let decode_done_us = now_monotonic_us();
        let pb = self
            .ctx
            .last_frame
            .lock()
            .ok()
            .and_then(|mut g| g.take())
            .ok_or_else(|| {
                MediaError::InvalidBitstream("VideoToolbox decoder produced no output frame".into())
            })??;

        Ok(VideoFrame {
            frame_id: frame.frame_id,
            width: pb.width(),
            height: pb.height(),
            pixel_format: self.pixel_format,
            matrix: self.matrix,
            is_keyframe: frame.is_keyframe,
            capture_ts_us: frame.capture_ts_us,
            decode_done_us,
            backing: FrameBacking::MacPixelBuffer(pb),
        })
    }
}

impl Drop for MacHevcDecoder {
    fn drop(&mut self) {
        self.teardown_session();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pattern::{
        generate_test_card, generate_test_card_with_format, nv12_to_rgba_bt709_full,
        verify_rendered_rgba,
    };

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
        };
        let mut enc = MacHevcEncoder::new(cfg).expect("create VT HEVC encoder");
        let mut dec = MacHevcDecoder::new(ColorMatrix::Bt709Full);
        let mut src_pb = MacPixelBuffer::new_nv12(width, height, ColorMatrix::Bt709Full)
            .expect("create IOSurface CVPixelBuffer");
        assert!(src_pb.has_iosurface(), "source buffer must be IOSurface-backed");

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
            assert!(decoded.is_gpu_backed(), "decoded frame must be IOSurface-backed");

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
        assert_eq!(dec.session_creates(), 1, "VT session must not recreate on unchanged stream");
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
    #[ignore]
    fn vt_encode_ab_probe() {
        let width = 1920u32;
        let height = 1080u32;
        let (nv12, _) = generate_test_card(width, height, 1);

        // (label, codec, rt, max_power_false, speed, pass_src_attrs, sleep_ms)
        let variants: [(&str, ffi::CMVideoCodecType, bool, bool, bool, bool, u64); 7] = [
            ("HEVC RT=true  (paced 10ms)", ffi::kCMVideoCodecType_HEVC, true, false, true, false, 10),
            ("HEVC RT=false (paced 10ms)", ffi::kCMVideoCodecType_HEVC, false, true, true, false, 10),
            ("HEVC RT=true  MaxPwr=false", ffi::kCMVideoCodecType_HEVC, true, true, true, false, 10),
            ("HEVC RT=true  srcAttrs",     ffi::kCMVideoCodecType_HEVC, true, false, true, true, 10),
            ("HEVC RT=false burst 0ms",    ffi::kCMVideoCodecType_HEVC, false, true, true, true, 0),
            ("H264 RT=true  (paced 10ms)", ffi::kCMVideoCodecType_H264, true, false, true, true, 10),
            ("H264 RT=false (paced 10ms)", ffi::kCMVideoCodecType_H264, false, true, true, true, 10),
        ];

        for (label, codec, rt, max_pwr_false, speed, pass_src_attrs, sleep_ms) in variants {
            let (tx, rx) = mpsc::channel();
            let mut ctx = Box::new(EncodeContext {
                tx,
                width,
                height,
                dropped_frames: AtomicU64::new(0),
            });
            let ctx_ptr: *mut c_void = (&raw mut *ctx).cast::<c_void>();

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
                    ffi::CFDictionarySetValue(d, ffi::kCVPixelBufferPixelFormatTypeKey.cast(), pf.cast());
                    ffi::CFDictionarySetValue(d, ffi::kCVPixelBufferIOSurfacePropertiesKey.cast(), ios.cast());
                    ffi::CFDictionarySetValue(d, ffi::kCVPixelBufferMetalCompatibilityKey.cast(), ffi::kCFBooleanTrue.cast());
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
                    if rt { ffi::kCFBooleanTrue } else { ffi::kCFBooleanFalse },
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
                let tag = Box::into_raw(Box::new(EncodeFrameTag {
                    frame_id: f,
                    capture_seq: u64::from(f),
                    capture_ts_us: t0,
                    source_pts_us: t0,
                    last_injected_input_seq: 0,
                }));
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
                        tag.cast(),
                        ptr::null_mut(),
                    )
                };
                assert_eq!(est, 0, "{label}: encode failed {est}");
                let ef = rx.recv().unwrap().unwrap();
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

            // SAFETY: Invalidate before dropping `ctx`.
            unsafe {
                ffi::VTCompressionSessionInvalidate(session);
                ffi::CFRelease(session.cast());
            }
        }
    }
}
