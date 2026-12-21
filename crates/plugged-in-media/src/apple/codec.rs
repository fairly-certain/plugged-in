//! Shared Apple hardware HEVC decoder (`VideoToolbox`) and Metal-compatible
//! `IOSurface`-backed `CVPixelBuffer` wrapper for macOS and iPadOS/iOS.

use std::ffi::c_void;
use std::ptr;

use crate::apple::ffi;
use crate::avc::{AvcAccessUnit, AvcParamSets};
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

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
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

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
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
        (PixelFormat::P010, ColorMatrix::Bt709Full) => {
            ffi::kCVPixelFormatType_420YpCbCr10BiPlanarFullRange
        }
        (PixelFormat::P010, ColorMatrix::Bt709Video) => {
            ffi::kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange
        }
        (PixelFormat::P422_10, ColorMatrix::Bt709Full) => {
            ffi::kCVPixelFormatType_422YpCbCr10BiPlanarFullRange
        }
        (PixelFormat::P422_10, ColorMatrix::Bt709Video) => {
            ffi::kCVPixelFormatType_422YpCbCr10BiPlanarVideoRange
        }
        (PixelFormat::P444_8, ColorMatrix::Bt709Full) => {
            ffi::kCVPixelFormatType_444YpCbCr8BiPlanarFullRange
        }
        (PixelFormat::P444_8, ColorMatrix::Bt709Video) => {
            ffi::kCVPixelFormatType_444YpCbCr8BiPlanarVideoRange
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

    /// Populate this `IOSurface`-backed `CVPixelBuffer` from CPU biplanar YUV planes.
    ///
    /// Validates source dimensions/strides/slice lengths (with checked arithmetic) and the
    /// destination `CVPixelBuffer`'s actual pixel format, plane count, plane dimensions,
    /// non-null base addresses, and row strides before touching any memory.
    pub fn copy_from_nv12(&mut self, src: Nv12PlanesRef<'_>) -> Result<(), MediaError> {
        if src.width != self.width || src.height != self.height || src.width == 0 || src.height == 0
        {
            return Err(MediaError::InvalidDimensions {
                width: src.width,
                height: src.height,
            });
        }

        let w_div = src.pixel_format.chroma_width_div();
        let h_div = src.pixel_format.chroma_height_div();
        if !src.width.is_multiple_of(w_div) || !src.height.is_multiple_of(h_div) {
            return Err(MediaError::InvalidDimensions {
                width: src.width,
                height: src.height,
            });
        }

        let w = src.width as usize;
        let h = src.height as usize;
        let uv_width = w / w_div as usize;
        let uv_height = h / h_div as usize;
        let bpc = src.pixel_format.bytes_per_component();

        let y_row_bytes = w
            .checked_mul(bpc)
            .ok_or_else(|| MediaError::InvalidBitstream("Y row byte count overflow".into()))?;
        let uv_row_bytes = uv_width
            .checked_mul(2)
            .and_then(|v| v.checked_mul(bpc))
            .ok_or_else(|| MediaError::InvalidBitstream("UV row byte count overflow".into()))?;

        if src.y_stride < y_row_bytes || src.uv_stride < uv_row_bytes {
            return Err(MediaError::InvalidBitstream(format!(
                "source {:?} stride too short (y_stride={} < {}, uv_stride={} < {})",
                src.pixel_format, src.y_stride, y_row_bytes, src.uv_stride, uv_row_bytes
            )));
        }

        let y_min_len = (h - 1)
            .checked_mul(src.y_stride)
            .and_then(|v| v.checked_add(y_row_bytes))
            .ok_or_else(|| MediaError::InvalidBitstream("Y plane length overflow".into()))?;
        let uv_min_len = (uv_height - 1)
            .checked_mul(src.uv_stride)
            .and_then(|v| v.checked_add(uv_row_bytes))
            .ok_or_else(|| MediaError::InvalidBitstream("UV plane length overflow".into()))?;

        if src.y_plane.len() < y_min_len || src.uv_plane.len() < uv_min_len {
            return Err(MediaError::InvalidBitstream(format!(
                "truncated {:?} source planes (y={} < {}, uv={} < {})",
                src.pixel_format,
                src.y_plane.len(),
                y_min_len,
                src.uv_plane.len(),
                uv_min_len
            )));
        }

        // SAFETY: Exclusive `&mut self` lock for writing base addresses.
        let lock = unsafe { ffi::CVPixelBufferLockBaseAddress(self.raw, 0) };
        if lock != ffi::kCVReturnSuccess {
            return Err(MediaError::OsStatus {
                context: "CVPixelBufferLockBaseAddress(write)",
                status: lock,
            });
        }

        struct WriteLock(ffi::CVPixelBufferRef);
        impl Drop for WriteLock {
            fn drop(&mut self) {
                // SAFETY: Created only after a successful write lock.
                unsafe {
                    ffi::CVPixelBufferUnlockBaseAddress(self.0, 0);
                }
            }
        }
        let _lock = WriteLock(self.raw);

        unsafe extern "C" {
            fn CVPixelBufferGetPixelFormatType(buffer: ffi::CVPixelBufferRef) -> ffi::OSType;
            fn CVPixelBufferGetPlaneCount(buffer: ffi::CVPixelBufferRef) -> usize;
            fn CVPixelBufferGetWidthOfPlane(buffer: ffi::CVPixelBufferRef, plane: usize) -> usize;
            fn CVPixelBufferGetHeightOfPlane(buffer: ffi::CVPixelBufferRef, plane: usize) -> usize;
        }

        let invalid_dst = |msg: &str| MediaError::InvalidBitstream(msg.into());

        // SAFETY: Buffer is live and write-locked.
        let (actual_fmt, plane_count) = unsafe {
            (
                CVPixelBufferGetPixelFormatType(self.raw),
                CVPixelBufferGetPlaneCount(self.raw),
            )
        };
        let matches_format = actual_fmt
            == cv_pixel_format_for(src.pixel_format, ColorMatrix::Bt709Full)
            || actual_fmt == cv_pixel_format_for(src.pixel_format, ColorMatrix::Bt709Video)
            || (src.pixel_format == PixelFormat::P422_10
                && actual_fmt == u32::from_be_bytes(*b"p422"));
        if !matches_format || plane_count != 2 {
            return Err(invalid_dst(&format!(
                "CVPixelBuffer destination format/plane mismatch (fmt={actual_fmt:#x}, planes={plane_count}, expected={:?})",
                src.pixel_format
            )));
        }

        // SAFETY: Plane indices 0 and 1 exist (`plane_count == 2`) and buffer is write-locked.
        let (y_dst, y_bpr, dst_y_w, dst_y_h, uv_dst, uv_bpr, dst_uv_w, dst_uv_h) = unsafe {
            (
                ffi::CVPixelBufferGetBaseAddressOfPlane(self.raw, 0).cast::<u8>(),
                ffi::CVPixelBufferGetBytesPerRowOfPlane(self.raw, 0),
                CVPixelBufferGetWidthOfPlane(self.raw, 0),
                CVPixelBufferGetHeightOfPlane(self.raw, 0),
                ffi::CVPixelBufferGetBaseAddressOfPlane(self.raw, 1).cast::<u8>(),
                ffi::CVPixelBufferGetBytesPerRowOfPlane(self.raw, 1),
                CVPixelBufferGetWidthOfPlane(self.raw, 1),
                CVPixelBufferGetHeightOfPlane(self.raw, 1),
            )
        };

        if y_dst.is_null()
            || uv_dst.is_null()
            || dst_y_w != w
            || dst_y_h != h
            || dst_uv_w != uv_width
            || dst_uv_h != uv_height
            || y_bpr < y_row_bytes
            || uv_bpr < uv_row_bytes
        {
            return Err(invalid_dst(
                "CVPixelBuffer destination plane geometry or stride mismatch",
            ));
        }

        let dst_y_span = (h - 1)
            .checked_mul(y_bpr)
            .and_then(|v| v.checked_add(y_row_bytes))
            .filter(|&n| n <= isize::MAX as usize)
            .ok_or_else(|| invalid_dst("CVPixelBuffer Y destination span overflow"))?;
        let dst_uv_span = (uv_height - 1)
            .checked_mul(uv_bpr)
            .and_then(|v| v.checked_add(uv_row_bytes))
            .filter(|&n| n <= isize::MAX as usize)
            .ok_or_else(|| invalid_dst("CVPixelBuffer UV destination span overflow"))?;
        let _ = (dst_y_span, dst_uv_span);

        // SAFETY: Both source slices and destination planes were validated for format,
        // dimensions, non-null pointers, row byte counts, and checked spans above.
        unsafe {
            for row in 0..h {
                ptr::copy_nonoverlapping(
                    src.y_plane.as_ptr().add(row * src.y_stride),
                    y_dst.add(row * y_bpr),
                    y_row_bytes,
                );
            }
            for row in 0..uv_height {
                ptr::copy_nonoverlapping(
                    src.uv_plane.as_ptr().add(row * src.uv_stride),
                    uv_dst.add(row * uv_bpr),
                    uv_row_bytes,
                );
            }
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
        let lock = unsafe {
            ffi::CVPixelBufferLockBaseAddress(self.raw, ffi::kCVPixelBufferLock_ReadOnly)
        };
        if lock != ffi::kCVReturnSuccess {
            return Err(MediaError::OsStatus {
                context: "CVPixelBufferLockBaseAddress(read)",
                status: lock,
            });
        }

        struct ReadLock(ffi::CVPixelBufferRef);
        impl Drop for ReadLock {
            fn drop(&mut self) {
                // SAFETY: Created only after a successful read lock.
                unsafe {
                    ffi::CVPixelBufferUnlockBaseAddress(self.0, ffi::kCVPixelBufferLock_ReadOnly);
                }
            }
        }
        let _lock = ReadLock(self.raw);
        unsafe extern "C" {
            fn CVPixelBufferGetPixelFormatType(buffer: ffi::CVPixelBufferRef) -> ffi::OSType;
            fn CVPixelBufferGetPlaneCount(buffer: ffi::CVPixelBufferRef) -> usize;
            fn CVPixelBufferGetHeightOfPlane(buffer: ffi::CVPixelBufferRef, plane: usize) -> usize;
            fn CVPixelBufferGetWidthOfPlane(buffer: ffi::CVPixelBufferRef, plane: usize) -> usize;
        }
        let invalid = || {
            MediaError::InvalidBitstream("CVPixelBuffer format or plane geometry mismatch".into())
        };
        let w = self.width as usize;
        let h = self.height as usize;
        let div = pixel_format.chroma_height_div() as usize;
        // SAFETY: The buffer is live and locked. Check plane count before indexing.
        let (actual, count) = unsafe {
            (
                CVPixelBufferGetPixelFormatType(self.raw),
                CVPixelBufferGetPlaneCount(self.raw),
            )
        };
        let matches_format = actual == cv_pixel_format_for(pixel_format, ColorMatrix::Bt709Full)
            || actual == cv_pixel_format_for(pixel_format, ColorMatrix::Bt709Video)
            || (pixel_format == PixelFormat::P422_10 && actual == u32::from_be_bytes(*b"p422"));
        if !matches_format
            || count < 2
            || w == 0
            || h == 0
            || !w.is_multiple_of(2)
            || !h.is_multiple_of(div)
        {
            return Err(invalid());
        }
        let y_row_bytes = w
            .checked_mul(pixel_format.bytes_per_component())
            .ok_or_else(invalid)?;
        let uv_row_bytes = pixel_format.uv_row_bytes(self.width);
        let uv_width = w / pixel_format.chroma_width_div() as usize;
        let plane = |index, width, rows, min_stride| {
            // SAFETY: Only indices 0 and 1 are queried, both present above.
            let (ptr, stride, cols, height) = unsafe {
                (
                    ffi::CVPixelBufferGetBaseAddressOfPlane(self.raw, index).cast::<u8>(),
                    ffi::CVPixelBufferGetBytesPerRowOfPlane(self.raw, index),
                    CVPixelBufferGetWidthOfPlane(self.raw, index),
                    CVPixelBufferGetHeightOfPlane(self.raw, index),
                )
            };
            if ptr.is_null() || cols != width || height != rows || stride < min_stride {
                return Err(invalid());
            }
            let len = stride
                .checked_mul(rows)
                .filter(|&n| n <= isize::MAX as usize)
                .ok_or_else(invalid)?;
            Ok((ptr, stride, len))
        };
        let (y, y_stride, y_len) = plane(0, w, h, y_row_bytes)?;
        let (uv, uv_stride, uv_len) = plane(1, uv_width, h / div, uv_row_bytes)?;
        // SAFETY: Both planes match the requested layout and their checked lengths
        // cover only CoreVideo's locked rows. The callback cannot retain the slices.
        let (y_plane, uv_plane) = unsafe {
            (
                std::slice::from_raw_parts(y, y_len),
                std::slice::from_raw_parts(uv, uv_len),
            )
        };
        Ok(f(Nv12PlanesRef {
            width: self.width,
            height: self.height,
            y_plane,
            y_stride,
            uv_plane,
            uv_stride,
            pixel_format,
            matrix,
        }))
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

use crate::bounded_native::{
    CallbackFence, CallbackRegistry, TEARDOWN_BUDGET, run_bounded_teardown,
};

struct DecodeContext {
    /// Single in-flight frame slot. The ticket it issues is the `sourceFrameRefCon`.
    fence: CallbackFence<(), Result<MacPixelBuffer, MediaError>>,
}

/// Live decoder callback contexts keyed by decoder token. The token is the
/// `decompressionOutputRefCon`, so `VideoToolbox` never holds a pointer into Rust-owned memory.
static DECODE_CONTEXTS: CallbackRegistry<DecodeContext> = CallbackRegistry::new();

/// `VTDecompressionOutputCallback`.
///
/// Both refcons are opaque integers issued by [`DECODE_CONTEXTS`] (decoder token) and
/// [`CallbackFence::begin`] (frame ticket). A callback for a dropped decoder, a torn-down
/// session, or an abandoned frame resolves to nothing and returns without retaining
/// `image_buffer` or touching any decoder state.
unsafe extern "C" fn vt_decode_callback(
    decompression_output_ref_con: *mut c_void,
    source_frame_ref_con: *mut c_void,
    status: ffi::OSStatus,
    info_flags: ffi::VTDecodeInfoFlags,
    image_buffer: ffi::CVImageBufferRef,
    _pts: ffi::CMTime,
    _duration: ffi::CMTime,
) {
    let Some(ctx) = DECODE_CONTEXTS.resolve(decompression_output_ref_con.addr()) else {
        return;
    };
    let ticket = source_frame_ref_con.addr();
    if ctx.fence.claim(ticket).is_none() {
        return;
    }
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
    // A stale ticket drops `res` here, which releases the retained pixel buffer.
    let _ = ctx.fence.deliver(ticket, res);
}

/// Owned `VTDecompressionSessionRef` handed to the bounded teardown worker.
struct RetiredDecompressionSession(ffi::VTDecompressionSessionRef);

// SAFETY: The session's in-flight frame is fenced before this value is built, the decoder never
// touches the session again, and `VTDecompressionSessionInvalidate` / `CFRelease` may be called
// from any thread.
unsafe impl Send for RetiredDecompressionSession {}

impl RetiredDecompressionSession {
    fn invalidate_and_release(self) {
        // SAFETY: `self.0` is a live session owned exclusively by this value.
        unsafe {
            ffi::VTDecompressionSessionInvalidate(self.0);
            ffi::CFRelease(self.0.cast());
        }
    }
}

/// Apple Silicon / A-series low-latency hardware HEVC decoder (`VTDecompressionSession`) outputting
/// Metal-compatible `IOSurface`-backed [`MacPixelBuffer`]s on both macOS and iPadOS/iOS.
pub struct MacHevcDecoder {
    session: Option<ffi::VTDecompressionSessionRef>,
    format_desc: Option<ffi::CMFormatDescriptionRef>,
    last_param_sets: Option<HevcParamSets>,
    awaiting_live_param_sets: bool,
    session_creates: u64,
    ctx: std::sync::Arc<DecodeContext>,
    /// Decoder token registered in [`DECODE_CONTEXTS`] and passed as
    /// `decompressionOutputRefCon`.
    callback_token: usize,
    pixel_format: PixelFormat,
    matrix: ColorMatrix,
}

/// Cross-Apple alias for [`MacHevcDecoder`] used by shared macOS + iPadOS/iOS code.
pub type AppleHevcDecoder = MacHevcDecoder;

// SAFETY: `VTDecompressionSessionRef` and `CMFormatDescriptionRef` are exclusively owned by
// `MacHevcDecoder` (all decode/reconfigure operations require `&mut self`, callbacks reach the
// shared `DecodeContext` only through its registry token, and `Drop` retires that token).
unsafe impl Send for MacHevcDecoder {}

#[link(name = "VideoToolbox", kind = "framework")]
unsafe extern "C" {
    #[allow(non_upper_case_globals)]
    static kVTDecompressionPropertyKey_MaximizePowerEfficiency: ffi::CFStringRef;
}

impl MacHevcDecoder {
    pub fn new(matrix: ColorMatrix) -> Self {
        Self::with_format(PixelFormat::Nv12, matrix)
    }

    pub fn with_format(pixel_format: PixelFormat, matrix: ColorMatrix) -> Self {
        let ctx = std::sync::Arc::new(DecodeContext {
            fence: CallbackFence::new(),
        });
        let callback_token = DECODE_CONTEXTS.register(std::sync::Arc::clone(&ctx));
        Self {
            session: None,
            format_desc: None,
            last_param_sets: None,
            awaiting_live_param_sets: false,
            session_creates: 0,
            ctx,
            callback_token,
            pixel_format,
            matrix,
        }
    }

    /// Number of times `VTDecompressionSessionCreate` has been called on this decoder.
    /// After a real-AU warm-up frame 0, active frame #1 MUST observe zero additional creates.
    pub fn session_creates(&self) -> u64 {
        self.session_creates
    }

    /// Cumulative count of output callbacks that arrived for a frame or session that was already
    /// abandoned and were discarded.
    pub fn late_callbacks(&self) -> u64 {
        self.ctx.fence.late_callbacks()
    }

    fn teardown_session(&mut self) {
        // Fence any in-flight frame first so a callback racing the invalidate is discarded.
        self.ctx.fence.invalidate();
        if let Some(session) = self.session.take() {
            let session = RetiredDecompressionSession(session);
            // A wedged decoder service must not hang viewer shutdown. Past the deadline the
            // invalidate call is abandoned and reported via `abandoned_native_workers()`.
            let _ = run_bounded_teardown("vt-decoder-invalidate", TEARDOWN_BUDGET, move || {
                session.invalidate_and_release();
            });
        }
        if let Some(desc) = self.format_desc.take() {
            // SAFETY: Release owned format description.
            unsafe { ffi::CFRelease(desc.cast()) };
        }
    }

    fn init_with_param_sets(&mut self, ps: &HevcParamSets) -> Result<(), MediaError> {
        if ps.is_empty() {
            return Err(MediaError::InvalidBitstream(
                "empty HEVC parameter sets".into(),
            ));
        }
        if self.last_param_sets.as_ref() == Some(ps) && self.session.is_some() {
            return Ok(());
        }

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

        // Reuse the live VideoToolbox session when only non-structural parameters (such as HRD
        // bitrate/CPB fields inside VPS/SPS) changed, avoiding XPC teardown/recreation churn.
        if let Some(existing_session) = self.session {
            // SAFETY: `existing_session` is a live `VTDecompressionSessionRef` owned by `self`
            // and `format_desc` is a valid newly created `CMFormatDescriptionRef`.
            let can_accept = unsafe {
                ffi::VTDecompressionSessionCanAcceptFormatDescription(existing_session, format_desc)
                    != 0
            };
            if can_accept {
                if let Some(old_desc) = self.format_desc.replace(format_desc) {
                    // SAFETY: Releases the replaced owned `CMFormatDescriptionRef`.
                    unsafe { ffi::CFRelease(old_desc.cast()) };
                }
                self.last_param_sets = Some(ps.clone());
                return Ok(());
            }
        }

        self.teardown_session();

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
            decompression_output_ref_con: ptr::without_provenance_mut(self.callback_token),
        };

        let mut session: ffi::VTDecompressionSessionRef = ptr::null_mut();
        // SAFETY: Valid format description and destination attributes; the callback refcon is an
        // opaque registry token that is never dereferenced.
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

        // Explicitly request real-time QoS and disable power-efficiency downclocking on the
        // VideoToolbox decompression session so Apple Silicon's Media Engine stays at low-latency
        // clock between frames (matching `MacHevcEncoder::new`).
        // SAFETY: `session` is a live `VTDecompressionSessionRef` and key/value are SDK constants.
        unsafe {
            let _ = ffi::VTSessionSetProperty(
                session.cast(),
                ffi::kVTDecompressionPropertyKey_RealTime,
                ffi::kCFBooleanTrue,
            );
            let _ = ffi::VTSessionSetProperty(
                session.cast(),
                kVTDecompressionPropertyKey_MaximizePowerEfficiency,
                ffi::kCFBooleanFalse,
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
        if self.awaiting_live_param_sets {
            if !frame.is_keyframe {
                return Err(MediaError::AwaitingKeyframe);
            }
            let Some(ps) = frame.param_sets.as_ref().filter(|ps| !ps.is_empty()) else {
                return Err(MediaError::AwaitingKeyframe);
            };
            self.init_with_param_sets(ps)?;
        } else if let Some(ps) = &frame.param_sets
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

        // Opening a new ticket fences every earlier frame of this decoder.
        let ticket = self.ctx.fence.begin(());

        // `decode_flags = 0` performs synchronous low-latency decode so callback completes before return.
        // SAFETY: `session` and `sample` are valid; the frame refcon is an opaque ticket that is
        // never dereferenced, and the callback publishes its result through `self.ctx.fence`.
        let d_st = unsafe {
            ffi::VTDecompressionSessionDecodeFrame(
                session,
                sample,
                0,
                ptr::without_provenance_mut(ticket),
                ptr::null_mut(),
            )
        };
        if d_st != 0 {
            // Fence the ticket. A callback that already ran had its output dropped here, and one
            // that still arrives is discarded.
            self.ctx.fence.cancel(ticket);
            return Err(MediaError::OsStatus {
                context: "VTDecompressionSessionDecodeFrame",
                status: d_st,
            });
        }

        let decode_done_us = now_monotonic_us();
        // Synchronous decode has already run the callback, so this never blocks. If no output was
        // published the ticket is fenced and a late callback cannot reach a newer frame.
        let pb = self
            .ctx
            .fence
            .wait(ticket, std::time::Duration::ZERO)
            .map_err(|_| {
                MediaError::InvalidBitstream("VideoToolbox decoder produced no output frame".into())
            })??;
        self.awaiting_live_param_sets = false;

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
        // Retire the token first: from here on every callback of this decoder resolves to nothing.
        DECODE_CONTEXTS.retire(self.callback_token);
        self.teardown_session();
    }
}

/// Apple Silicon / A-series low-latency hardware H.264 / AVC decoder (`VTDecompressionSession`,
/// `kCMVideoCodecType_H264`) outputting Metal-compatible `IOSurface`-backed [`MacPixelBuffer`]s
/// on both macOS and iPadOS/iOS.
pub struct MacAvcDecoder {
    session: Option<ffi::VTDecompressionSessionRef>,
    format_desc: Option<ffi::CMFormatDescriptionRef>,
    last_param_sets: Option<AvcParamSets>,
    session_creates: u64,
    ctx: std::sync::Arc<DecodeContext>,
    callback_token: usize,
    matrix: ColorMatrix,
}

/// Cross-Apple alias for [`MacAvcDecoder`] used by shared macOS + iPadOS/iOS code.
pub type AppleAvcDecoder = MacAvcDecoder;

// SAFETY: `VTDecompressionSessionRef` and `CMFormatDescriptionRef` are exclusively owned by
// `MacAvcDecoder` (all decode/reconfigure operations require `&mut self`, callbacks reach the
// shared `DecodeContext` only through its registry token, and `Drop` retires that token).
unsafe impl Send for MacAvcDecoder {}

impl MacAvcDecoder {
    /// Construct a new VideoToolbox H.264 decoder (lazily creates `VTDecompressionSession` on
    /// the first access unit carrying SPS + PPS).
    pub fn new(matrix: ColorMatrix) -> Self {
        let ctx = std::sync::Arc::new(DecodeContext {
            fence: CallbackFence::new(),
        });
        let callback_token = DECODE_CONTEXTS.register(std::sync::Arc::clone(&ctx));
        Self {
            session: None,
            format_desc: None,
            last_param_sets: None,
            session_creates: 0,
            ctx,
            callback_token,
            matrix,
        }
    }

    /// Number of times `VTDecompressionSessionCreate` has been called on this decoder.
    pub fn session_creates(&self) -> u64 {
        self.session_creates
    }

    /// Cumulative count of late/abandoned output callbacks discarded by this decoder.
    pub fn late_callbacks(&self) -> u64 {
        self.ctx.fence.late_callbacks()
    }

    fn teardown_session(&mut self) {
        self.ctx.fence.invalidate();
        if let Some(session) = self.session.take() {
            let session = RetiredDecompressionSession(session);
            let _ = run_bounded_teardown("vt-avc-decoder-invalidate", TEARDOWN_BUDGET, move || {
                session.invalidate_and_release();
            });
        }
        if let Some(desc) = self.format_desc.take() {
            // SAFETY: Releases owned `CMFormatDescriptionRef`.
            unsafe { ffi::CFRelease(desc.cast()) };
        }
    }

    fn init_with_param_sets(&mut self, ps: &AvcParamSets) -> Result<(), MediaError> {
        if ps.is_empty() {
            return Err(MediaError::InvalidBitstream(
                "empty H.264 parameter sets".into(),
            ));
        }
        if self.last_param_sets.as_ref() == Some(ps) && self.session.is_some() {
            return Ok(());
        }

        let ptrs: [*const u8; 2] = [ps.sps.as_ptr(), ps.pps.as_ptr()];
        let sizes: [usize; 2] = [ps.sps.len(), ps.pps.len()];
        let mut format_desc: ffi::CMFormatDescriptionRef = ptr::null();

        // SAFETY: `ptrs` and `sizes` hold 2 valid H.264 parameter sets (SPS, PPS);
        // NAL unit length header size is 4 bytes (AVCC).
        let st = unsafe {
            ffi::CMVideoFormatDescriptionCreateFromH264ParameterSets(
                ptr::null(),
                2,
                ptrs.as_ptr(),
                sizes.as_ptr(),
                4,
                &mut format_desc,
            )
        };
        if st != 0 || format_desc.is_null() {
            return Err(MediaError::OsStatus {
                context: "CMVideoFormatDescriptionCreateFromH264ParameterSets",
                status: st,
            });
        }

        // Reuse the live VideoToolbox session when only non-structural parameters (such as HRD
        // bitrate/CPB fields inside SPS) changed, avoiding XPC teardown/recreation churn.
        if let Some(existing_session) = self.session {
            // SAFETY: `existing_session` is a live `VTDecompressionSessionRef` owned by `self`
            // and `format_desc` is a valid newly created `CMFormatDescriptionRef`.
            let can_accept = unsafe {
                ffi::VTDecompressionSessionCanAcceptFormatDescription(existing_session, format_desc)
                    != 0
            };
            if can_accept {
                if let Some(old_desc) = self.format_desc.replace(format_desc) {
                    // SAFETY: Releases the replaced owned `CMFormatDescriptionRef`.
                    unsafe { ffi::CFRelease(old_desc.cast()) };
                }
                self.last_param_sets = Some(ps.clone());
                return Ok(());
            }
        }

        self.teardown_session();

        let dst_attrs = new_cf_dict(4);
        let _dst_guard = CfGuard(dst_attrs.cast());
        let iosurface_props = new_cf_dict(0);
        let _ios_guard = CfGuard(iosurface_props.cast());
        let pix_fmt = cf_number_i32(cv_pixel_format_for(PixelFormat::Nv12, self.matrix) as i32);
        let _pix_guard = CfGuard(pix_fmt.cast());

        // SAFETY: Setting standard CoreVideo destination buffer keys with valid CF values.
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

        #[cfg(target_os = "macos")]
        let decoder_spec = new_cf_dict(2);
        #[cfg(target_os = "macos")]
        let _decoder_spec_guard = CfGuard(decoder_spec.cast());
        #[cfg(target_os = "macos")]
        // SAFETY: Setting VideoToolbox SDK hardware decoder specification constants on a valid
        // mutable CFDictionary. On iOS/iPadOS these keys are unavailable and hardware decode is
        // selected by default.
        unsafe {
            ffi::CFDictionarySetValue(
                decoder_spec,
                ffi::kVTVideoDecoderSpecification_EnableHardwareAcceleratedVideoDecoder.cast(),
                ffi::kCFBooleanTrue.cast(),
            );
            ffi::CFDictionarySetValue(
                decoder_spec,
                ffi::kVTVideoDecoderSpecification_RequireHardwareAcceleratedVideoDecoder.cast(),
                ffi::kCFBooleanTrue.cast(),
            );
        }
        #[cfg(target_os = "macos")]
        let decoder_spec_ref: ffi::CFDictionaryRef = decoder_spec.cast();
        #[cfg(not(target_os = "macos"))]
        let decoder_spec_ref: ffi::CFDictionaryRef = ptr::null();

        let cb_rec = ffi::VTDecompressionOutputCallbackRecord {
            decompression_output_callback: Some(vt_decode_callback),
            decompression_output_ref_con: ptr::without_provenance_mut(self.callback_token),
        };

        let mut session: ffi::VTDecompressionSessionRef = ptr::null_mut();
        // SAFETY: Valid `format_desc`, `decoder_spec_ref`, and destination attributes; callback
        // refcon is an opaque registry token that is never dereferenced.
        let status = unsafe {
            ffi::VTDecompressionSessionCreate(
                ptr::null(),
                format_desc,
                decoder_spec_ref,
                dst_attrs.cast(),
                &raw const cb_rec,
                &mut session,
            )
        };
        if status != 0 || session.is_null() {
            // SAFETY: Balance `format_desc` created above on failure.
            unsafe { ffi::CFRelease(format_desc.cast()) };
            return Err(MediaError::OsStatus {
                context: "VTDecompressionSessionCreate(H264)",
                status,
            });
        }

        // Request real-time low-latency decoding and disable power-efficiency downclocking.
        // SAFETY: `session` is a live `VTDecompressionSessionRef` and keys/values are SDK constants.
        unsafe {
            let _ = ffi::VTSessionSetProperty(
                session.cast(),
                ffi::kVTDecompressionPropertyKey_RealTime,
                ffi::kCFBooleanTrue,
            );
            let _ = ffi::VTSessionSetProperty(
                session.cast(),
                kVTDecompressionPropertyKey_MaximizePowerEfficiency,
                ffi::kCFBooleanFalse,
            );
        }

        self.format_desc = Some(format_desc);
        self.session = Some(session);
        self.last_param_sets = Some(ps.clone());
        self.session_creates += 1;
        Ok(())
    }

    /// Decode a parsed H.264 / AVC [`AvcAccessUnit`] synchronously into a GPU-resident
    /// `IOSurface`-backed [`VideoFrame`].
    pub fn decode_au(
        &mut self,
        au: &AvcAccessUnit,
        frame_id: u32,
        capture_ts_us: u64,
    ) -> Result<VideoFrame, MediaError> {
        if let Some(ps) = &au.param_sets
            && !ps.is_empty()
        {
            self.init_with_param_sets(ps)?;
        }

        let (Some(session), Some(format_desc)) = (self.session, self.format_desc) else {
            return Err(MediaError::AwaitingKeyframe);
        };

        let len = au.avcc_payload.len();
        if len == 0 {
            return Err(MediaError::InvalidBitstream(
                "empty H.264 AVCC payload".into(),
            ));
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
                context: "CMBlockBufferCreateWithMemoryBlock(H264)",
                status: st,
            });
        }
        let _block_guard = CfGuard(block.cast());

        // SAFETY: `block` has assured memory of length `len`, matching `au.avcc_payload`.
        let rep = unsafe {
            ffi::CMBlockBufferReplaceDataBytes(
                au.avcc_payload.as_ptr().cast::<c_void>(),
                block,
                0,
                len,
            )
        };
        if rep != 0 {
            return Err(MediaError::OsStatus {
                context: "CMBlockBufferReplaceDataBytes(H264)",
                status: rep,
            });
        }

        let timing = ffi::CMSampleTimingInfo {
            duration: ffi::CMTime::INVALID,
            presentation_time_stamp: ffi::CMTime::new(frame_id as i64, 1000),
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
                context: "CMSampleBufferCreateReady(H264)",
                status: s_st,
            });
        }
        let _sample_guard = CfGuard(sample.cast());

        let ticket = self.ctx.fence.begin(());
        // SAFETY: `session` and `sample` are valid; `ticket` is an opaque token never dereferenced.
        let d_st = unsafe {
            ffi::VTDecompressionSessionDecodeFrame(
                session,
                sample,
                0,
                ptr::without_provenance_mut(ticket),
                ptr::null_mut(),
            )
        };
        if d_st != 0 {
            self.ctx.fence.cancel(ticket);
            return Err(MediaError::OsStatus {
                context: "VTDecompressionSessionDecodeFrame(H264)",
                status: d_st,
            });
        }

        let decode_done_us = now_monotonic_us();
        let pb = self
            .ctx
            .fence
            .wait(ticket, std::time::Duration::ZERO)
            .map_err(|_| {
                MediaError::InvalidBitstream(
                    "VideoToolbox H.264 decoder produced no output frame".into(),
                )
            })??;

        Ok(VideoFrame {
            frame_id,
            width: pb.width(),
            height: pb.height(),
            pixel_format: PixelFormat::Nv12,
            matrix: self.matrix,
            is_keyframe: au.is_keyframe,
            capture_ts_us,
            decode_done_us,
            backing: FrameBacking::MacPixelBuffer(pb),
        })
    }
}

impl Drop for MacAvcDecoder {
    fn drop(&mut self) {
        DECODE_CONTEXTS.retire(self.callback_token);
        self.teardown_session();
    }
}

/// Minimal 1920×1080 HEVC Main-profile IDR (VPS/SPS/PPS + 833-byte HVCC AU) used by
/// [`prewarm_hevc_decoder_service`] so both `VTDecoderXPCService` launch AND the 1080p hardware
/// `IOSurface` pool warm completely before Frame #1 arrives.
const PREWARM_1080P_VPS: &[u8] = &[
    0x40, 0x01, 0x0c, 0x01, 0xff, 0xff, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00, 0xb0, 0x00, 0x00, 0x03,
    0x00, 0x00, 0x03, 0x00, 0x7b, 0x17, 0x02, 0x40,
];
const PREWARM_1080P_SPS: &[u8] = &[
    0x42, 0x01, 0x01, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00, 0xb0, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03,
    0x00, 0x7b, 0xa0, 0x03, 0xc0, 0x80, 0x11, 0x07, 0xcb, 0x88, 0x17, 0xb9, 0x16, 0x45, 0x2f, 0xfc,
    0xb9, 0xfc, 0x4f, 0xea, 0x6e, 0x04, 0x04, 0x04, 0x01,
];
const PREWARM_1080P_PPS: &[u8] = &[0x44, 0x01, 0xc0, 0x72, 0xf0, 0x53, 0x24];
const PREWARM_1080P_HVCC_IDR: &[u8] = &[
    0x00, 0x00, 0x00, 0x3b, 0x4e, 0x01, 0x05, 0x32, 0x47, 0x56, 0x4a, 0xdc, 0x5c, 0x4c, 0x43, 0x3f,
    0x94, 0xef, 0xc5, 0x11, 0x3c, 0xd1, 0x43, 0xa8, 0x01, 0x00, 0x00, 0x03, 0x00, 0x01, 0x03, 0x00,
    0x00, 0x03, 0x00, 0x05, 0x02, 0x00, 0x0b, 0x71, 0xb0, 0x0b, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03,
    0x00, 0x00, 0x4b, 0xd2, 0x0c, 0x03, 0x91, 0x2b, 0x01, 0x0d, 0xff, 0xff, 0xff, 0xff, 0x80, 0x00,
    0x00, 0x02, 0xfe, 0x28, 0x01, 0xaf, 0x0d, 0x02, 0x23, 0x4c, 0xcb, 0x0b, 0xac, 0xaa, 0x89, 0xa4,
    0x8a, 0x28, 0xa0, 0x79, 0xe7, 0x9e, 0x79, 0xe7, 0x9c, 0x71, 0xc7, 0x1c, 0x71, 0xc7, 0x1c, 0x71,
    0xc7, 0x1d, 0xf7, 0x3a, 0x92, 0x3b, 0xff, 0xf4, 0x11, 0xaf, 0xfc, 0xd9, 0x53, 0xfd, 0x7a, 0x7e,
    0xe4, 0x77, 0x37, 0x09, 0xae, 0xfc, 0xc8, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03,
    0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x01, 0x35, 0x9f, 0xb5, 0x88, 0xfa, 0xe0, 0x09, 0x7a,
    0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00,
    0x00, 0x11, 0x10, 0x9e, 0x6b, 0xbf, 0x2d, 0xde, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00,
    0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x03, 0x9e, 0x05, 0x34, 0xdc, 0x00,
    0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00,
    0x03, 0x00, 0x27, 0x60, 0x08, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00,
    0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x56, 0x40, 0x00, 0x00, 0x03, 0x00, 0x00,
    0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x44,
    0x40, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03,
    0x00, 0x00, 0x03, 0x00, 0x16, 0x90, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00,
    0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x02, 0xb2, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03,
    0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x2e, 0xa0, 0x00, 0x00, 0x03,
    0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x02, 0x36, 0x00,
    0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x0f,
    0x58, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03,
    0x00, 0x52, 0x40, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00,
    0x00, 0x03, 0x01, 0x61, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03,
    0x00, 0x00, 0x04, 0x4c, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03,
    0x00, 0x00, 0x0c, 0x18, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03,
    0x00, 0x00, 0x19, 0x90, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03,
    0x00, 0x00, 0x34, 0x20, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03,
    0x00, 0x00, 0x58, 0x40, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03,
    0x00, 0x00, 0x8a, 0x80, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03,
    0x00, 0x00, 0xcc, 0x80, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03,
    0x00, 0x01, 0x15, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00,
    0x01, 0x6d, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x01,
    0xc3, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x02, 0x1a,
    0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x02, 0x6e, 0x00,
    0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x02, 0xda, 0x00, 0x00,
    0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x03, 0x32, 0x00, 0x00, 0x03,
    0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x03, 0x7e, 0x00, 0x00, 0x03, 0x00,
    0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x03, 0xb6, 0x00, 0x00, 0x03, 0x00, 0x00,
    0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x03, 0xe6, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03,
    0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x03, 0xfc, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00,
    0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x04, 0x2c, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00,
    0x03, 0x00, 0x00, 0x03, 0x00, 0x04, 0x3c, 0xed, 0xbd, 0x80, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03,
    0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00,
    0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00,
    0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03,
    0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00,
    0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00,
    0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03,
    0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00,
    0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x01,
    0x9d,
];

fn make_prewarm_1080p_idr() -> EncodedFrame {
    EncodedFrame {
        frame_id: 0,
        capture_seq: 0,
        capture_ts_us: 0,
        source_pts_us: 0,
        send_ts_us: 0,
        first_slice_rx_us: 0,
        encode_done_us: 0,
        last_injected_input_seq: 0,
        width: 1920,
        height: 1080,
        codec: crate::types::VideoCodec::Hevc,
        is_keyframe: true,
        fec_recovered: false,
        param_sets: Some(HevcParamSets {
            vps: PREWARM_1080P_VPS.to_vec(),
            sps: PREWARM_1080P_SPS.to_vec(),
            pps: PREWARM_1080P_PPS.to_vec(),
        }),
        hvcc_payload: PREWARM_1080P_HVCC_IDR.to_vec(),
    }
}

static PREWARMED_HEVC_DECODER: crate::decoder::PrewarmSlot<MacHevcDecoder> =
    crate::decoder::PrewarmSlot::new();

/// Claim permission to run a background prewarm and populate [`PREWARMED_HEVC_DECODER`].
pub(crate) fn begin_hevc_decoder_prewarm() -> Option<crate::decoder::PrewarmGuard<'static>> {
    PREWARMED_HEVC_DECODER.begin_prewarm()
}

/// Take the single-use prewarmed [`MacHevcDecoder`] if one is stashed and matches the requested
/// `(pixel_format, matrix)`. Leaves a mismatched decoder intact for a later matching caller.
pub(crate) fn take_prewarmed_hevc_decoder(
    pixel_format: PixelFormat,
    matrix: ColorMatrix,
) -> Option<MacHevcDecoder> {
    let mut dec = PREWARMED_HEVC_DECODER.take_matching(pixel_format, matrix)?;
    dec.awaiting_live_param_sets = true;
    Some(dec)
}

/// Run the 1080p IDR warm-up and stash the live [`MacHevcDecoder`] in [`PREWARMED_HEVC_DECODER`].
/// Caller must hold a [`crate::decoder::PrewarmGuard`] from [`begin_hevc_decoder_prewarm`].
pub(crate) fn populate_prewarmed_hevc_decoder() {
    let mut dec = MacHevcDecoder::with_format(PixelFormat::Nv12, ColorMatrix::Bt709Full);
    let frame = make_prewarm_1080p_idr();
    if dec.decode(&frame).is_ok() && dec.session.is_some() {
        // Keep `session`, `format_desc`, and `last_param_sets` intact so `init_with_param_sets()`
        // can reuse the live session via `VTDecompressionSessionCanAcceptFormatDescription`.
        // Synchronous `decode()` has already retired its ticket on `ctx.fence`.
        let (pixel_format, matrix) = (dec.pixel_format, dec.matrix);
        PREWARMED_HEVC_DECODER.store_if_empty(dec, pixel_format, matrix);
    }
}

/// Pre-warm Apple's `VTDecoderXPCService` / hardware HEVC decode service and stash the warm
/// 1080p [`MacHevcDecoder`] for single-use handoff to the next [`crate::decoder::VideoDecoder`].
///
/// The very first `VTDecompressionSessionCreate` call in a macOS/iOS process pays ~80–195 ms to
/// launch and connect to `VTDecoderXPCService`, and warming at `1920x1080` pre-warms the 1080p
/// `IOSurface` decoder pool so Frame #1 avoids ~15–25 ms of cold 1080p pool allocation. Calling
/// this asynchronously while the QUIC handshake and remote encoder initialize hides that entire
/// cold-start off the TTFF critical path. Safe to call repeatedly: no-ops when a warm decoder
/// is already stashed or another prewarm is already in flight.
pub fn prewarm_hevc_decoder_service() {
    if let Some(_guard) = begin_hevc_decoder_prewarm() {
        populate_prewarmed_hevc_decoder();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn copy_from_nv12_rejects_format_mismatch_truncation_and_short_stride() {
        let matrix = ColorMatrix::Bt709Full;
        let width = 32u32;
        let height = 16u32;
        let mut nv12_pb = MacPixelBuffer::new_nv12(width, height, matrix).expect("allocate NV12");
        let p010_src =
            crate::types::Nv12Buffer::with_format(width, height, PixelFormat::P010, matrix);

        // P010 -> NV12 destination pixel format mismatch must fail cleanly without writing.
        assert!(matches!(
            nv12_pb.copy_from_nv12(p010_src.planes()),
            Err(MediaError::InvalidBitstream(_))
        ));

        // Truncated Y or UV source planes must fail cleanly.
        let nv12_src = crate::types::Nv12Buffer::new(width, height, matrix);
        let trunc_y = Nv12PlanesRef {
            y_plane: &nv12_src.y_plane[..nv12_src.y_plane.len() - 1],
            ..nv12_src.planes()
        };
        assert!(matches!(
            nv12_pb.copy_from_nv12(trunc_y),
            Err(MediaError::InvalidBitstream(_))
        ));
        let trunc_uv = Nv12PlanesRef {
            uv_plane: &nv12_src.uv_plane[..nv12_src.uv_plane.len() - 1],
            ..nv12_src.planes()
        };
        assert!(matches!(
            nv12_pb.copy_from_nv12(trunc_uv),
            Err(MediaError::InvalidBitstream(_))
        ));

        // Short Y or UV source strides must fail cleanly.
        let short_y_stride = Nv12PlanesRef {
            y_stride: nv12_src.y_stride - 1,
            ..nv12_src.planes()
        };
        assert!(matches!(
            nv12_pb.copy_from_nv12(short_y_stride),
            Err(MediaError::InvalidBitstream(_))
        ));
        let short_uv_stride = Nv12PlanesRef {
            uv_stride: nv12_src.uv_stride - 1,
            ..nv12_src.planes()
        };
        assert!(matches!(
            nv12_pb.copy_from_nv12(short_uv_stride),
            Err(MediaError::InvalidBitstream(_))
        ));

        // Matching NV12 copy still succeeds cleanly afterwards.
        nv12_pb
            .copy_from_nv12(nv12_src.planes())
            .expect("matching NV12 copy succeeds");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn nv12_buffer_rejects_mislabelled_422_before_callback() {
        let matrix = ColorMatrix::Bt709Full;
        let pb = MacPixelBuffer::new_nv12(320, 240, matrix).expect("allocate NV12");
        let mut frame = VideoFrame {
            frame_id: 1,
            width: 320,
            height: 240,
            pixel_format: PixelFormat::P422_10,
            matrix,
            is_keyframe: true,
            capture_ts_us: 0,
            decode_done_us: 0,
            backing: FrameBacking::MacPixelBuffer(pb),
        };
        assert!(matches!(
            frame.with_nv12_planes(|_| panic!("invalid planes exposed")),
            Err(MediaError::InvalidBitstream(_))
        ));
        frame.pixel_format = PixelFormat::Nv12;
        frame
            .with_nv12_planes(|p| {
                assert_eq!(p.y_plane.len(), 240 * p.y_stride);
                assert_eq!(p.uv_plane.len(), 120 * p.uv_stride);
            })
            .expect("matching NV12 after rejected read");
    }

    #[test]
    fn apple_pixel_buffer_iosurface_retained_ptr_is_non_null_and_releasable() {
        let pb = MacPixelBuffer::new_nv12(320, 240, ColorMatrix::Bt709Full)
            .expect("create IOSurface-backed CVPixelBuffer");
        assert!(pb.has_iosurface());
        let retained = pb.iosurface_retained_ptr();
        assert!(
            !retained.is_null(),
            "expected non-null retained IOSurfaceRef"
        );
        assert_eq!(retained, pb.iosurface_ptr());
        // SAFETY: Balances the +1 CFRetain returned by `iosurface_retained_ptr()`.
        unsafe { ffi::CFRelease(retained.cast()) };
        // Original pixel buffer must remain valid and backed after releasing our extra retain.
        assert!(pb.has_iosurface());
    }

    #[test]
    fn prewarm_1080p_idr_decodes_to_gpu_backed_1080p_frame() {
        let mut dec = MacHevcDecoder::with_format(PixelFormat::Nv12, ColorMatrix::Bt709Full);
        let frame = make_prewarm_1080p_idr();
        let decoded = dec
            .decode(&frame)
            .expect("1080p prewarm IDR must decode cleanly");
        assert_eq!((decoded.width, decoded.height), (1920, 1080));
        assert!(decoded.is_gpu_backed());
    }

    #[test]
    fn prewarm_slot_hands_off_single_use_matching_decoder() {
        prewarm_hevc_decoder_service();
        assert!(
            take_prewarmed_hevc_decoder(PixelFormat::P422_10, ColorMatrix::Bt709Full).is_none(),
            "mismatched pixel format must not consume prewarmed NV12 decoder"
        );
        assert!(
            take_prewarmed_hevc_decoder(PixelFormat::Nv12, ColorMatrix::Bt709Video).is_none(),
            "mismatched color matrix must not consume prewarmed Bt709Full decoder"
        );
        let mut dec = take_prewarmed_hevc_decoder(PixelFormat::Nv12, ColorMatrix::Bt709Full)
            .expect("expected prewarmed NV12 Bt709Full decoder");
        assert!(dec.session.is_some());
        assert!(dec.awaiting_live_param_sets);
        let before = dec.session_creates();
        let mut p_frame = make_prewarm_1080p_idr();
        p_frame.frame_id = 1;
        p_frame.is_keyframe = false;
        p_frame.param_sets = None;
        assert!(
            matches!(dec.decode(&p_frame), Err(MediaError::AwaitingKeyframe)),
            "prewarmed decoder must reject a parameter-less first live frame"
        );
        assert!(dec.awaiting_live_param_sets);
        let frame = make_prewarm_1080p_idr();
        let decoded = dec
            .decode(&frame)
            .expect("warmed decoder must decode 1080p IDR");
        assert!(!dec.awaiting_live_param_sets);
        assert_eq!((decoded.width, decoded.height), (1920, 1080));
        assert_eq!(
            dec.session_creates(),
            before,
            "warmed decoder must reuse its VTDecompressionSession"
        );
        assert_eq!(dec.session_creates(), 1);
        assert!(
            take_prewarmed_hevc_decoder(PixelFormat::Nv12, ColorMatrix::Bt709Full).is_none(),
            "prewarm slot must be single-use"
        );
    }
}
