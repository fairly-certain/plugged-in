//! Shared Apple hardware HEVC decoder (`VideoToolbox`) and Metal-compatible
//! `IOSurface`-backed `CVPixelBuffer` wrapper for macOS and iPadOS/iOS.

use std::ffi::c_void;
use std::ptr;

use crate::apple::ffi;
use crate::now_monotonic_us;
use crate::types::{
    ColorMatrix, EncodedFrame, FrameBacking, HevcParamSets, MediaError, Nv12PlanesRef, PixelFormat,
    VideoFrame,
};

/// RAII guard for owned `CoreFoundation` objects.
pub(crate) struct CfGuard(pub(crate) ffi::CFTypeRef);

impl Drop for CfGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an owned CF object created/retained by this guard.
            unsafe { ffi::CFRelease(self.0) };
        }
    }
}

pub(crate) fn new_cf_dict(cap: isize) -> ffi::CFMutableDictionaryRef {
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

pub(crate) fn cf_number_i32(val: i32) -> ffi::CFNumberRef {
    // SAFETY: `val` is valid for the duration of `CFNumberCreate`, which copies the scalar.
    unsafe {
        ffi::CFNumberCreate(
            ptr::null(),
            ffi::kCFNumberSInt32Type,
            (&raw const val).cast::<c_void>(),
        )
    }
}

pub(crate) fn cf_number_i64(val: i64) -> ffi::CFNumberRef {
    // SAFETY: `val` is valid for the duration of `CFNumberCreate`, which copies the scalar.
    unsafe {
        ffi::CFNumberCreate(
            ptr::null(),
            ffi::kCFNumberSInt64Type,
            (&raw const val).cast::<c_void>(),
        )
    }
}

pub(crate) fn cf_number_f64(val: f64) -> ffi::CFNumberRef {
    // SAFETY: `val` is valid for the duration of `CFNumberCreate`, which copies the scalar.
    unsafe {
        ffi::CFNumberCreate(
            ptr::null(),
            ffi::kCFNumberFloat64Type,
            (&raw const val).cast::<c_void>(),
        )
    }
}

pub(crate) fn cv_pixel_format_for(pixel_format: PixelFormat, matrix: ColorMatrix) -> ffi::OSType {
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

/// Safe RAII owner of an Apple `CVPixelBufferRef` (backed by a Metal-compatible `IOSurface`),
/// shared across macOS and iPadOS/iOS.
pub struct MacPixelBuffer {
    raw: ffi::CVPixelBufferRef,
    width: u32,
    height: u32,
}

/// Cross-Apple alias for [`MacPixelBuffer`] used by shared macOS + iPadOS/iOS code.
pub type ApplePixelBuffer = MacPixelBuffer;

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

    /// Borrowed `IOSurfaceRef` for zero-copy Metal / `wgpu` import (null if not IOSurface-backed).
    pub fn iosurface_ptr(&self) -> *mut c_void {
        // SAFETY: `self.raw` is a live `CVPixelBufferRef`.
        unsafe { ffi::CVPixelBufferGetIOSurface(self.raw) }
    }

    /// Return a `+1` CoreFoundation-retained `IOSurfaceRef` for zero-copy handoff across C/Swift
    /// FFI (e.g. `MTLDevice.makeTexture(descriptor:iosurface:plane:)`), or null if this pixel
    /// buffer is not backed by an `IOSurface`.
    ///
    /// The caller assumes ownership of the +1 retain count and MUST balance it with `CFRelease`
    /// (or Swift `Unmanaged<IOSurfaceRef>.fromOpaque(ptr).takeRetainedValue()`).
    pub fn iosurface_retained_ptr(&self) -> *mut c_void {
        let surface = self.iosurface_ptr();
        if surface.is_null() {
            return ptr::null_mut();
        }
        // SAFETY: `surface` is a live non-null `IOSurfaceRef` (a CoreFoundation-bridged type on
        // macOS and iOS) obtained from `self.raw`; `CFRetain` increments its retain count by +1
        // so the surface remains valid after `self` is dropped.
        unsafe { ffi::CFRetain(surface.cast()) };
        surface
    }

    pub fn has_iosurface(&self) -> bool {
        !self.iosurface_ptr().is_null()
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
        // explicitly tag BT.709 matrix & transfer so downstream viewers never guess BT.601 on
        // <=576p resolutions.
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

/// Apple Silicon / A-series low-latency hardware HEVC decoder (`VTDecompressionSession`) outputting
/// Metal-compatible `IOSurface`-backed [`MacPixelBuffer`]s on both macOS and iPadOS/iOS.
pub struct MacHevcDecoder {
    session: Option<ffi::VTDecompressionSessionRef>,
    format_desc: Option<ffi::CMFormatDescriptionRef>,
    last_param_sets: Option<HevcParamSets>,
    session_creates: u64,
    ctx: Box<DecodeContext>,
    pixel_format: PixelFormat,
    matrix: ColorMatrix,
}

/// Cross-Apple alias for [`MacHevcDecoder`] used by shared macOS + iPadOS/iOS code.
pub type AppleHevcDecoder = MacHevcDecoder;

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

/// Pre-warm Apple's `VTDecoderXPCService` / hardware HEVC decode service once per process.
///
/// The very first `VTDecompressionSessionCreate` call in a macOS/iOS process pays ~80–195 ms to
/// launch and connect to `VTDecoderXPCService`, whereas subsequent sessions take ~5 ms. Calling
/// this asynchronously while the QUIC handshake and remote encoder initialize hides that entire
/// cold-start off the TTFF critical path.
pub fn prewarm_hevc_decoder_service() {
    static PREWARMED: std::sync::Once = std::sync::Once::new();
    PREWARMED.call_once(|| {
        // Minimal 64x64 HEVC Main-profile IDR (VPS/SPS/PPS + 113-byte HVCC AU) so both
        // `VTDecoderXPCService` launch AND the hardware HEVC decode block warm completely before
        // Frame #1 arrives.
        const VPS: &[u8] = &[
            0x40, 0x01, 0x0c, 0x01, 0xff, 0xff, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00, 0xb0, 0x00,
            0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x1e, 0x15, 0xc0, 0x90,
        ];
        const SPS: &[u8] = &[
            0x42, 0x01, 0x01, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00, 0xb0, 0x00, 0x00, 0x03, 0x00,
            0x00, 0x03, 0x00, 0x1e, 0xa0, 0x14, 0x20, 0x41, 0xc1, 0x8f, 0x88, 0x15, 0xee, 0x45,
            0x95, 0x4d, 0xc0, 0x80, 0x80, 0x80, 0x20,
        ];
        const PPS: &[u8] = &[0x44, 0x01, 0xc0, 0x2c, 0xbd, 0x14, 0xd9];
        const HVCC_IDR: &[u8] = &[
            0x00, 0x00, 0x00, 0x3b, 0x4e, 0x01, 0x05, 0x32, 0x47, 0x56, 0x4a, 0xdc, 0x5c, 0x4c,
            0x43, 0x3f, 0x94, 0xef, 0xc5, 0x11, 0x3c, 0xd1, 0x43, 0xa8, 0x01, 0x00, 0x00, 0x03,
            0x00, 0x01, 0x03, 0x00, 0x00, 0x03, 0x00, 0x01, 0x02, 0x00, 0x00, 0x87, 0x00, 0x0b,
            0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x48, 0x08, 0x0c, 0x03, 0x91, 0x2b,
            0x01, 0x0d, 0xff, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x2e, 0x28, 0x01, 0xaf,
            0x32, 0x2f, 0xa0, 0xea, 0x6b, 0x13, 0x7f, 0xff, 0x85, 0x6d, 0x2f, 0xfb, 0x42, 0x43,
            0xff, 0x4d, 0xc2, 0xc9, 0x97, 0x04, 0xdf, 0xa1, 0x2f, 0x0b, 0xd5, 0x07, 0xcb, 0xc5,
            0xa1, 0x05, 0x1d, 0xda, 0x91, 0xda, 0x91, 0x09, 0x15, 0x7f, 0x82, 0x31, 0xbe, 0x6c,
            0xf0,
        ];

        let mut dec = MacHevcDecoder::with_format(PixelFormat::Nv12, ColorMatrix::Bt709Full);
        let ps = HevcParamSets {
            vps: VPS.to_vec(),
            sps: SPS.to_vec(),
            pps: PPS.to_vec(),
        };
        let frame = EncodedFrame {
            frame_id: 0,
            capture_seq: 0,
            capture_ts_us: 0,
            source_pts_us: 0,
            send_ts_us: 0,
            first_slice_rx_us: 0,
            encode_done_us: 0,
            last_injected_input_seq: 0,
            width: 64,
            height: 64,
            codec: crate::types::VideoCodec::Hevc,
            is_keyframe: true,
            fec_recovered: false,
            param_sets: Some(ps),
            hvcc_payload: HVCC_IDR.to_vec(),
        };
        let _ = dec.decode(&frame);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apple_pixel_buffer_iosurface_retained_ptr_is_non_null_and_releasable() {
        let pb = MacPixelBuffer::new_nv12(320, 240, ColorMatrix::Bt709Full)
            .expect("create IOSurface-backed CVPixelBuffer");
        assert!(pb.has_iosurface());
        let retained = pb.iosurface_retained_ptr();
        assert!(!retained.is_null(), "expected non-null retained IOSurfaceRef");
        assert_eq!(retained, pb.iosurface_ptr());
        // SAFETY: Balances the +1 CFRetain returned by `iosurface_retained_ptr()`.
        unsafe { ffi::CFRelease(retained.cast()) };
        // Original pixel buffer must remain valid and backed after releasing our extra retain.
        assert!(pb.has_iosurface());
    }
}
