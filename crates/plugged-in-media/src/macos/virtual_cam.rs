//! macOS CoreMediaIO sink feeder targeting the `"Plugged-In Camera"` `CMIOExtension`.
//!
//! Architecture:
//! - Discovers ONLY the `"Plugged-In Camera"` CoreMediaIO device by `kCMIODevicePropertyDeviceUID`
//!   ([`PLUGGED_IN_CAM_DEVICE_UID`]) and strict equality on `kCMIOObjectPropertyManufacturer`
//!   ([`PLUGGED_IN_CAM_MANUFACTURER`]), then selects its output/sink stream
//!   (`kCMIOStreamPropertyDirection == 0` per `CMIOHardwareStream.h`, where `0` is an output
//!   stream the feeder writes into and `1` is an input/source stream meeting apps read from).
//!   Fails cleanly when the extension is absent and never touches any other camera.
//! - Copies the sink `CMSimpleQueueRef` via `CMIOStreamCopyBufferQueue`, starts the stream with
//!   `CMIODeviceStartStream`, and enqueues `IOSurface`-backed NV12 `CVPixelBuffer`s wrapped in
//!   `CMSampleBuffer`s (zero-copy for `MacPixelBuffer` from `AppleAvcDecoder`, or lifetime-aware
//!   `CVPixelBufferPool` allocation for CPU NV12 planes after strict geometry validation).
//! - Shared host clock: both Rust and Swift encode `CMSampleBuffer` presentation timestamps on
//!   `clock_gettime_nsec_np(CLOCK_UPTIME_RAW)` / `CMClockGetHostTimeClock()` nanoseconds
//!   (timescale `1_000_000_000`) so the original ingress age transfers across processes without
//!   clock discontinuity.
//! - `CMSimpleQueue` ownership contract: `CMSimpleQueueEnqueue` does NOT retain its element
//!   pointer. Each `CMSampleBufferRef` is created with +1 retain count; on successful enqueue
//!   ownership transfers to the queue (on enqueue failure we call `CFRelease` immediately).
//!   During normal streaming CoreMediaIO's consumer dequeues and releases each element. During
//!   `revoke()` / `Drop`, any remaining queued `CMSampleBufferRef`s are drained via
//!   `CMSimpleQueueDequeue` + `CFRelease` ONLY after `CMIODeviceStopStream` returns success
//!   (preventing concurrent dequeue/double-free if stop fails).
//! - Privacy invariants: enforces `clear_gen: AtomicU64`, `revoked: AtomicBool`, and
//!   `< 250 ms` `origin_ts_us` freshness immediately before `CMSimpleQueueEnqueue`. On
//!   `clear()` / `revoke()`, advances `clear_gen`, sends an out-of-band invalidation property
//!   (`'picl'` / `4cc_picl_glob_0000`) via `CMIOObjectSetPropertyData` so the extension clears
//!   live state and emits BT.709 black even if the sink queue is full, and also attempts a
//!   best-effort BT.709 black NV12 (`Y=16, UV=128`) flush enqueue.

use crate::apple::codec::{CfGuard, MacPixelBuffer, cf_number_i64, new_cf_dict};
use crate::apple::ffi::{
    CFAllocatorRef, CFDictionaryRef, CFDictionarySetValue, CFRelease, CFStringRef, CFTypeRef,
    CMFormatDescriptionRef, CMSampleBufferRef, CMSampleTimingInfo, CMTime, CVBufferSetAttachment,
    CVImageBufferRef, CVPixelBufferGetBaseAddressOfPlane, CVPixelBufferGetBytesPerRowOfPlane,
    CVPixelBufferLockBaseAddress, CVPixelBufferRef, CVPixelBufferUnlockBaseAddress, CVReturn,
    OSStatus, kCFBooleanTrue, kCFStringEncodingUTF8, kCVAttachmentMode_ShouldPropagate,
    kCVImageBufferColorPrimaries_ITU_R_709_2, kCVImageBufferColorPrimariesKey,
    kCVImageBufferTransferFunction_ITU_R_709_2, kCVImageBufferTransferFunctionKey,
    kCVImageBufferYCbCrMatrix_ITU_R_709_2, kCVImageBufferYCbCrMatrixKey, kCVPixelBufferHeightKey,
    kCVPixelBufferIOSurfacePropertiesKey, kCVPixelBufferMetalCompatibilityKey,
    kCVPixelBufferPixelFormatTypeKey, kCVPixelBufferWidthKey,
    kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange, kCVReturnSuccess,
};
use crate::camera::CAMERA_MAX_AGE_US;
use crate::now_monotonic_us;
use crate::types::{ColorMatrix, Nv12PlanesRef, PixelFormat};
use std::ffi::{CStr, c_char, c_void};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

/// Public CoreMediaIO camera name exposed by `PluggedInCameraExtension`.
pub const PLUGGED_IN_CAM_NAME: &str = "Plugged-In Camera";
/// Model string exposed by `Plugged-In Camera`.
pub const PLUGGED_IN_CAM_MODEL: &str = "Plugged-In Virtual Camera";
/// Manufacturer string exposed by `Plugged-In Camera`.
pub const PLUGGED_IN_CAM_MANUFACTURER: &str = "Fairly Certain";
/// Stable CoreMediaIO device UID (`kCMIODevicePropertyDeviceUID`).
pub const PLUGGED_IN_CAM_DEVICE_UID: &str = "dev.fairlycertain.plugged-in.camera";
/// Hard privacy/freshness ceiling (`250 ms`).
pub const VIRTUAL_CAM_DEADMAN_US: u64 = CAMERA_MAX_AGE_US;
/// BT.709 video-range black luma level.
pub const BT709_BLACK_Y: u8 = 16;
/// BT.709 video-range black chroma level.
pub const BT709_BLACK_UV: u8 = 128;

const DEFAULT_CAM_WIDTH: u32 = 1280;
const DEFAULT_CAM_HEIGHT: u32 = 720;
const MIN_POOL_BUFFER_COUNT: i64 = 3;
const HOST_TIME_TIMESCALE: i32 = 1_000_000_000;
/// `CLOCK_UPTIME_RAW` from macOS SDK `<_time.h>` (matches `CMClockGetHostTimeClock()`).
const CLOCK_UPTIME_RAW: u32 = 8;

type CMIOObjectID = u32;
type CMIODeviceID = CMIOObjectID;
type CMIOStreamID = CMIOObjectID;
type CMSimpleQueueRef = *mut c_void;
type CVPixelBufferPoolRef = *mut c_void;

// CoreMediaIO constants verified against macOS 27.3 SDK headers.
const K_CMIO_OBJECT_SYSTEM_OBJECT: CMIOObjectID = 1;
const K_CMIO_OBJECT_PROPERTY_SCOPE_GLOBAL: u32 = u32::from_be_bytes(*b"glob");
const K_CMIO_OBJECT_PROPERTY_ELEMENT_MAIN: u32 = 0;
const K_CMIO_HARDWARE_PROPERTY_DEVICES: u32 = u32::from_be_bytes(*b"dev#");
const K_CMIO_DEVICE_PROPERTY_DEVICE_UID: u32 = u32::from_be_bytes(*b"uid ");
const K_CMIO_OBJECT_PROPERTY_MANUFACTURER: u32 = u32::from_be_bytes(*b"lmak");
const K_CMIO_DEVICE_PROPERTY_STREAMS: u32 = u32::from_be_bytes(*b"stm#");
const K_CMIO_STREAM_PROPERTY_DIRECTION: u32 = u32::from_be_bytes(*b"sdir");
/// Custom out-of-band clear generation property (`"4cc_picl_glob_0000"` in `CMIOExtension`).
const K_CMIO_PROPERTY_CLEAR_GEN: u32 = u32::from_be_bytes(*b"picl");
/// In `CMIOHardwareStream.h`, `kCMIOStreamPropertyDirection == 0` is an **output** stream
/// (the `CMIOExtensionStreamDirection.sink` stream our feeder writes into), while `1` is an
/// **input** stream (the `CMIOExtensionStreamDirection.source` stream meeting apps read from).
const K_CMIO_STREAM_DIRECTION_OUTPUT: u32 = 0;
const K_CMIO_HARDWARE_NO_ERROR: OSStatus = 0;
const K_CV_PIXEL_BUFFER_POOL_FLUSH_EXCESS_BUFFERS: u64 = 1;

#[repr(C)]
struct CMIOObjectPropertyAddress {
    selector: u32,
    scope: u32,
    element: u32,
}

#[link(name = "CoreMediaIO", kind = "framework")]
unsafe extern "C" {
    fn CMIOObjectGetPropertyDataSize(
        object_id: CMIOObjectID,
        address: *const CMIOObjectPropertyAddress,
        qualifier_data_size: u32,
        qualifier_data: *const c_void,
        data_size: *mut u32,
    ) -> OSStatus;

    fn CMIOObjectGetPropertyData(
        object_id: CMIOObjectID,
        address: *const CMIOObjectPropertyAddress,
        qualifier_data_size: u32,
        qualifier_data: *const c_void,
        data_size: u32,
        data_used: *mut u32,
        data: *mut c_void,
    ) -> OSStatus;

    fn CMIOObjectSetPropertyData(
        object_id: CMIOObjectID,
        address: *const CMIOObjectPropertyAddress,
        qualifier_data_size: u32,
        qualifier_data: *const c_void,
        data_size: u32,
        data: *const c_void,
    ) -> OSStatus;

    fn CMIOStreamCopyBufferQueue(
        stream_id: CMIOStreamID,
        queue_altered_proc: Option<unsafe extern "C" fn(CMIOStreamID, *mut c_void, *mut c_void)>,
        queue_altered_ref_con: *mut c_void,
        queue: *mut CMSimpleQueueRef,
    ) -> OSStatus;

    fn CMIODeviceStartStream(device_id: CMIODeviceID, stream_id: CMIOStreamID) -> OSStatus;
    fn CMIODeviceStopStream(device_id: CMIODeviceID, stream_id: CMIOStreamID) -> OSStatus;
}

#[link(name = "CoreMedia", kind = "framework")]
unsafe extern "C" {
    fn CMVideoFormatDescriptionCreateForImageBuffer(
        allocator: CFAllocatorRef,
        image_buffer: CVImageBufferRef,
        format_description_out: *mut CMFormatDescriptionRef,
    ) -> OSStatus;

    fn CMSampleBufferCreateReadyWithImageBuffer(
        allocator: CFAllocatorRef,
        image_buffer: CVImageBufferRef,
        format_description: CMFormatDescriptionRef,
        sample_timing: *const CMSampleTimingInfo,
        sample_buffer_out: *mut CMSampleBufferRef,
    ) -> OSStatus;

    fn CMSimpleQueueEnqueue(queue: CMSimpleQueueRef, element: *const c_void) -> OSStatus;
    fn CMSimpleQueueDequeue(queue: CMSimpleQueueRef) -> *const c_void;
}

#[link(name = "CoreVideo", kind = "framework")]
unsafe extern "C" {
    static kCVPixelBufferPoolMinimumBufferCountKey: CFStringRef;

    fn CVPixelBufferPoolCreate(
        allocator: CFAllocatorRef,
        pool_attributes: CFDictionaryRef,
        pixel_buffer_attributes: CFDictionaryRef,
        pool_out: *mut CVPixelBufferPoolRef,
    ) -> CVReturn;

    fn CVPixelBufferPoolCreatePixelBuffer(
        allocator: CFAllocatorRef,
        pixel_buffer_pool: CVPixelBufferPoolRef,
        pixel_buffer_out: *mut CVPixelBufferRef,
    ) -> CVReturn;

    fn CVPixelBufferPoolFlush(pixel_buffer_pool: CVPixelBufferPoolRef, options: u64);
    fn CVPixelBufferPoolRelease(pixel_buffer_pool: CVPixelBufferPoolRef);
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFStringGetLength(the_string: CFStringRef) -> isize;
    fn CFStringGetMaximumSizeForEncoding(length: isize, encoding: u32) -> isize;
    fn CFStringGetCString(
        the_string: CFStringRef,
        buffer: *mut c_char,
        buffer_size: isize,
        encoding: u32,
    ) -> u8;
}

unsafe extern "C" {
    fn clock_gettime_nsec_np(clock_id: u32) -> u64;
}

#[inline]
#[must_use]
fn now_host_uptime_ns() -> u64 {
    // SAFETY: `CLOCK_UPTIME_RAW` (8) is a valid macOS clock ID matching `CMClockGetHostTimeClock()`.
    unsafe { clock_gettime_nsec_np(CLOCK_UPTIME_RAW) }
}

#[inline]
#[must_use]
fn is_origin_fresh(origin_ts_us: u64, now_us: u64) -> bool {
    origin_ts_us <= now_us && now_us.saturating_sub(origin_ts_us) < VIRTUAL_CAM_DEADMAN_US
}

#[inline]
#[must_use]
fn origin_host_uptime_ns(origin_ts_us: u64, now_mono_us: u64, now_host_ns: u64) -> Option<u64> {
    if !is_origin_fresh(origin_ts_us, now_mono_us) {
        return None;
    }
    let age_us = now_mono_us.saturating_sub(origin_ts_us);
    Some(now_host_ns.saturating_sub(age_us.saturating_mul(1_000)))
}

#[inline]
#[must_use]
fn matches_device_identity(uid: Option<&str>, manufacturer: Option<&str>) -> bool {
    uid == Some(PLUGGED_IN_CAM_DEVICE_UID) && manufacturer == Some(PLUGGED_IN_CAM_MANUFACTURER)
}

/// Strictly validate CPU NV12 4:2:0 plane geometry with checked arithmetic before any copy.
fn validate_nv12_plane_geometry(
    y_plane_len: usize,
    uv_plane_len: usize,
    width: u32,
    height: u32,
    y_stride: usize,
    uv_stride: usize,
) -> Result<(), String> {
    if width == 0 || height == 0 || !width.is_multiple_of(2) || !height.is_multiple_of(2) {
        return Err(format!(
            "invalid NV12 dimensions {width}x{height} (must be positive and even)"
        ));
    }
    let w = usize::try_from(width).map_err(|_| "NV12 width overflows usize".to_string())?;
    let h = usize::try_from(height).map_err(|_| "NV12 height overflows usize".to_string())?;
    if y_stride < w {
        return Err(format!("invalid NV12 y_stride {y_stride} < width {w}"));
    }
    if uv_stride < w {
        return Err(format!("invalid NV12 uv_stride {uv_stride} < width {w}"));
    }
    let required_y = (h - 1)
        .checked_mul(y_stride)
        .and_then(|v| v.checked_add(w))
        .ok_or_else(|| "NV12 y_plane size calculation overflow".to_string())?;
    if y_plane_len < required_y {
        return Err(format!(
            "NV12 y_plane under-sized: len={y_plane_len} < required={required_y}"
        ));
    }
    let uv_rows = h / 2;
    let required_uv = (uv_rows - 1)
        .checked_mul(uv_stride)
        .and_then(|v| v.checked_add(w))
        .ok_or_else(|| "NV12 uv_plane size calculation overflow".to_string())?;
    if uv_plane_len < required_uv {
        return Err(format!(
            "NV12 uv_plane under-sized: len={uv_plane_len} < required={required_uv}"
        ));
    }
    Ok(())
}

/// Lifetime-aware CoreVideo `CVPixelBufferPool` so CoreVideo never reuses an in-flight
/// `IOSurface` still held by CoreMediaIO.
struct PixelBufferPool {
    raw: CVPixelBufferPoolRef,
    width: u32,
    height: u32,
}

// SAFETY: `CVPixelBufferPoolRef` is thread-safe and refcounted by CoreVideo.
unsafe impl Send for PixelBufferPool {}

impl PixelBufferPool {
    fn new_nv12_bt709_video(width: u32, height: u32) -> Result<Self, String> {
        if width == 0 || height == 0 || !width.is_multiple_of(2) || !height.is_multiple_of(2) {
            return Err(format!(
                "invalid pool dimensions {width}x{height} (must be positive and even)"
            ));
        }
        let pool_attrs = new_cf_dict(1);
        let _pool_attrs_guard = CfGuard(pool_attrs.cast());
        let min_count = cf_number_i64(MIN_POOL_BUFFER_COUNT);
        let _min_count_guard = CfGuard(min_count.cast());

        let pb_attrs = new_cf_dict(5);
        let _pb_attrs_guard = CfGuard(pb_attrs.cast());
        let w_num = cf_number_i64(i64::from(width));
        let _w_guard = CfGuard(w_num.cast());
        let h_num = cf_number_i64(i64::from(height));
        let _h_guard = CfGuard(h_num.cast());
        let fmt_num = cf_number_i64(i64::from(kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange));
        let _fmt_guard = CfGuard(fmt_num.cast());
        let iosurface_props = new_cf_dict(0);
        let _ios_guard = CfGuard(iosurface_props.cast());

        // SAFETY: Valid CoreFoundation dictionaries, keys, and scalar CFNumber values.
        unsafe {
            CFDictionarySetValue(
                pool_attrs,
                kCVPixelBufferPoolMinimumBufferCountKey.cast(),
                min_count.cast(),
            );
            CFDictionarySetValue(
                pb_attrs,
                kCVPixelBufferPixelFormatTypeKey.cast(),
                fmt_num.cast(),
            );
            CFDictionarySetValue(pb_attrs, kCVPixelBufferWidthKey.cast(), w_num.cast());
            CFDictionarySetValue(pb_attrs, kCVPixelBufferHeightKey.cast(), h_num.cast());
            CFDictionarySetValue(
                pb_attrs,
                kCVPixelBufferIOSurfacePropertiesKey.cast(),
                iosurface_props.cast(),
            );
            CFDictionarySetValue(
                pb_attrs,
                kCVPixelBufferMetalCompatibilityKey.cast(),
                kCFBooleanTrue.cast(),
            );
        }

        let mut pool: CVPixelBufferPoolRef = ptr::null_mut();
        // SAFETY: All attribute dicts are live; `pool` receives a +1 retained pool handle.
        let status =
            unsafe { CVPixelBufferPoolCreate(ptr::null(), pool_attrs, pb_attrs, &mut pool) };
        if status != kCVReturnSuccess || pool.is_null() {
            return Err(format!("CVPixelBufferPoolCreate failed ({status})"));
        }
        Ok(Self {
            raw: pool,
            width,
            height,
        })
    }

    fn alloc(&self) -> Result<MacPixelBuffer, String> {
        let mut raw_pb: CVPixelBufferRef = ptr::null_mut();
        // SAFETY: `self.raw` is a live `CVPixelBufferPoolRef`; CoreVideo returns an owned +1
        // `CVPixelBufferRef` whose `IOSurface` will not be reused until all retainers release it.
        let status =
            unsafe { CVPixelBufferPoolCreatePixelBuffer(ptr::null(), self.raw, &mut raw_pb) };
        if status != kCVReturnSuccess || raw_pb.is_null() {
            return Err(format!(
                "CVPixelBufferPoolCreatePixelBuffer failed ({status})"
            ));
        }
        // SAFETY: Tag explicit BT.709 color attachments on the newly acquired buffer.
        unsafe {
            CVBufferSetAttachment(
                raw_pb,
                kCVImageBufferColorPrimariesKey,
                kCVImageBufferColorPrimaries_ITU_R_709_2,
                kCVAttachmentMode_ShouldPropagate,
            );
            CVBufferSetAttachment(
                raw_pb,
                kCVImageBufferTransferFunctionKey,
                kCVImageBufferTransferFunction_ITU_R_709_2,
                kCVAttachmentMode_ShouldPropagate,
            );
            CVBufferSetAttachment(
                raw_pb,
                kCVImageBufferYCbCrMatrixKey,
                kCVImageBufferYCbCrMatrix_ITU_R_709_2,
                kCVAttachmentMode_ShouldPropagate,
            );
        }
        // `MacPixelBuffer::from_retained` takes an extra retain, so release the initial create ref.
        // SAFETY: `raw_pb` is non-null and owned with +1 retain count from pool creation above.
        let pb = unsafe { MacPixelBuffer::from_retained(raw_pb) };
        // SAFETY: Balances the +1 returned by `CVPixelBufferPoolCreatePixelBuffer`.
        unsafe { CFRelease(raw_pb.cast()) };
        Ok(pb)
    }
}

impl Drop for PixelBufferPool {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: Flush unused buffers and balance `CVPixelBufferPoolCreate`.
            // Any in-flight `CVPixelBuffer` stays alive via its own retain count until released.
            unsafe {
                CVPixelBufferPoolFlush(self.raw, K_CV_PIXEL_BUFFER_POOL_FLUSH_EXCESS_BUFFERS);
                CVPixelBufferPoolRelease(self.raw);
            }
            self.raw = ptr::null_mut();
        }
    }
}

/// Drain and `CFRelease` every remaining retained `CMSampleBufferRef` in `queue`.
///
/// # Safety
/// Caller MUST ensure no other consumer is concurrently dequeuing from `queue`
/// (e.g. after `CMIODeviceStopStream` has succeeded).
unsafe fn drain_simple_queue(queue: CMSimpleQueueRef) -> usize {
    if queue.is_null() {
        return 0;
    }
    let mut drained = 0usize;
    loop {
        // SAFETY: Caller guarantees exclusive drain after stream stop.
        let elem = unsafe { CMSimpleQueueDequeue(queue) };
        if elem.is_null() {
            break;
        }
        // SAFETY: Every element enqueued by `enqueue_sample` transfers a +1 `CFTypeRef` retain.
        unsafe { CFRelease(elem) };
        drained += 1;
    }
    drained
}

#[inline]
fn cfstring_to_rust(s: CFStringRef) -> Option<String> {
    if s.is_null() {
        return None;
    }
    // SAFETY: `s` is a live `CFStringRef`; compute worst-case UTF-8 byte length including NUL.
    let len = unsafe { CFStringGetLength(s) };
    // SAFETY: `len` is the UTF-16 length returned for `s` above.
    let cap =
        unsafe { CFStringGetMaximumSizeForEncoding(len, kCFStringEncodingUTF8) }.checked_add(1)?;
    if cap <= 0 {
        return None;
    }
    let mut buf = vec![0u8; cap as usize];
    // SAFETY: `buf` holds `cap` writable bytes for `CFStringGetCString`.
    let ok = unsafe { CFStringGetCString(s, buf.as_mut_ptr().cast(), cap, kCFStringEncodingUTF8) };
    if ok == 0 {
        return None;
    }
    // SAFETY: `CFStringGetCString` guarantees NUL termination on success.
    let cstr = unsafe { CStr::from_ptr(buf.as_ptr().cast()) };
    Some(cstr.to_string_lossy().into_owned())
}

fn read_cmio_string(object_id: CMIOObjectID, selector: u32) -> Option<String> {
    let addr = CMIOObjectPropertyAddress {
        selector,
        scope: K_CMIO_OBJECT_PROPERTY_SCOPE_GLOBAL,
        element: K_CMIO_OBJECT_PROPERTY_ELEMENT_MAIN,
    };
    let mut cf_str: CFStringRef = ptr::null();
    let mut data_used: u32 = 0;
    let size = u32::try_from(size_of::<CFStringRef>()).ok()?;
    // SAFETY: `cf_str` has room for one `CFStringRef`; CMIO retains any returned string.
    let st = unsafe {
        CMIOObjectGetPropertyData(
            object_id,
            &raw const addr,
            0,
            ptr::null(),
            size,
            &mut data_used,
            (&raw mut cf_str).cast(),
        )
    };
    if st != K_CMIO_HARDWARE_NO_ERROR || cf_str.is_null() {
        return None;
    }
    let _guard = CfGuard(cf_str as CFTypeRef);
    cfstring_to_rust(cf_str)
}

fn read_cmio_u32(object_id: CMIOObjectID, selector: u32) -> Option<u32> {
    let addr = CMIOObjectPropertyAddress {
        selector,
        scope: K_CMIO_OBJECT_PROPERTY_SCOPE_GLOBAL,
        element: K_CMIO_OBJECT_PROPERTY_ELEMENT_MAIN,
    };
    let mut val: u32 = 0;
    let mut data_used: u32 = 0;
    let size = u32::try_from(size_of::<u32>()).ok()?;
    // SAFETY: `val` is a valid stack `u32` matching `size`.
    let st = unsafe {
        CMIOObjectGetPropertyData(
            object_id,
            &raw const addr,
            0,
            ptr::null(),
            size,
            &mut data_used,
            (&raw mut val).cast(),
        )
    };
    if st == K_CMIO_HARDWARE_NO_ERROR && data_used >= size {
        Some(val)
    } else {
        None
    }
}

fn read_cmio_id_list(object_id: CMIOObjectID, selector: u32) -> Result<Vec<CMIOObjectID>, String> {
    let addr = CMIOObjectPropertyAddress {
        selector,
        scope: K_CMIO_OBJECT_PROPERTY_SCOPE_GLOBAL,
        element: K_CMIO_OBJECT_PROPERTY_ELEMENT_MAIN,
    };
    let mut size: u32 = 0;
    // SAFETY: Querying required byte size for a list of `CMIOObjectID` values.
    let st = unsafe {
        CMIOObjectGetPropertyDataSize(object_id, &raw const addr, 0, ptr::null(), &mut size)
    };
    if st != K_CMIO_HARDWARE_NO_ERROR {
        return Err(format!("CMIOObjectGetPropertyDataSize failed ({st})"));
    }
    let count = (size as usize) / size_of::<CMIOObjectID>();
    if count == 0 {
        return Ok(Vec::new());
    }
    let mut ids = vec![0u32; count];
    let mut used: u32 = 0;
    // SAFETY: `ids` holds `count * size_of::<CMIOObjectID>()` writable bytes.
    let st = unsafe {
        CMIOObjectGetPropertyData(
            object_id,
            &raw const addr,
            0,
            ptr::null(),
            size,
            &mut used,
            ids.as_mut_ptr().cast(),
        )
    };
    if st != K_CMIO_HARDWARE_NO_ERROR {
        return Err(format!("CMIOObjectGetPropertyData failed ({st})"));
    }
    ids.truncate((used as usize) / size_of::<CMIOObjectID>());
    Ok(ids)
}

fn discover_plugged_in_sink() -> Result<(CMIODeviceID, CMIOStreamID), String> {
    let devices = read_cmio_id_list(
        K_CMIO_OBJECT_SYSTEM_OBJECT,
        K_CMIO_HARDWARE_PROPERTY_DEVICES,
    )
    .map_err(|e| format!("{PLUGGED_IN_CAM_NAME} extension not installed/activated: {e}"))?;
    for device_id in devices {
        let uid = read_cmio_string(device_id, K_CMIO_DEVICE_PROPERTY_DEVICE_UID);
        let manufacturer = read_cmio_string(device_id, K_CMIO_OBJECT_PROPERTY_MANUFACTURER);
        if !matches_device_identity(uid.as_deref(), manufacturer.as_deref()) {
            continue;
        }
        let streams = read_cmio_id_list(device_id, K_CMIO_DEVICE_PROPERTY_STREAMS)?;
        for stream_id in streams {
            // DAL direction 0 = output stream (sink stream feeder writes into).
            if read_cmio_u32(stream_id, K_CMIO_STREAM_PROPERTY_DIRECTION)
                == Some(K_CMIO_STREAM_DIRECTION_OUTPUT)
            {
                return Ok((device_id, stream_id));
            }
        }
        return Err(format!(
            "{PLUGGED_IN_CAM_NAME} device found (uid={PLUGGED_IN_CAM_DEVICE_UID}) without a sink stream"
        ));
    }
    Err(format!(
        "{PLUGGED_IN_CAM_NAME} extension not installed/activated (uid {PLUGGED_IN_CAM_DEVICE_UID} not found)"
    ))
}

/// Allocate an `IOSurface`-backed BT.709 video-range black NV12 `CVPixelBuffer` (`Y=16, UV=128`).
pub fn create_bt709_black_nv12_pixel_buffer(
    width: u32,
    height: u32,
) -> Result<MacPixelBuffer, String> {
    let pb = MacPixelBuffer::new_nv12(width, height, ColorMatrix::Bt709Video)
        .map_err(|e| format!("failed to allocate black NV12 CVPixelBuffer: {e}"))?;
    let raw = pb.raw_pixel_buffer();
    // SAFETY: Exclusive write lock on the newly allocated `CVPixelBufferRef`.
    let lock = unsafe { CVPixelBufferLockBaseAddress(raw, 0) };
    if lock != kCVReturnSuccess {
        return Err(format!(
            "CVPixelBufferLockBaseAddress(black) failed ({lock})"
        ));
    }
    struct WriteUnlock(CVPixelBufferRef);
    impl Drop for WriteUnlock {
        fn drop(&mut self) {
            // SAFETY: Matches the successful lock above.
            unsafe {
                CVPixelBufferUnlockBaseAddress(self.0, 0);
            }
        }
    }
    let _unlock = WriteUnlock(raw);

    let w = width as usize;
    let h = height as usize;
    // SAFETY: Plane 0 is Y (`h` rows) and plane 1 is UV (`h / 2` rows) on a locked NV12 buffer.
    let y_ptr = unsafe { CVPixelBufferGetBaseAddressOfPlane(raw, 0).cast::<u8>() };
    // SAFETY: Buffer is locked and plane 0 exists.
    let y_bpr = unsafe { CVPixelBufferGetBytesPerRowOfPlane(raw, 0) };
    // SAFETY: Buffer is locked and plane 1 exists.
    let uv_ptr = unsafe { CVPixelBufferGetBaseAddressOfPlane(raw, 1).cast::<u8>() };
    // SAFETY: Buffer is locked and plane 1 exists.
    let uv_bpr = unsafe { CVPixelBufferGetBytesPerRowOfPlane(raw, 1) };
    if y_ptr.is_null() || uv_ptr.is_null() || y_bpr < w || uv_bpr < w {
        return Err("invalid NV12 plane geometry for black CVPixelBuffer".into());
    }
    for row in 0..h {
        // SAFETY: `y_ptr + row * y_bpr` covers at least `w` writable bytes.
        unsafe { ptr::write_bytes(y_ptr.add(row * y_bpr), BT709_BLACK_Y, w) };
    }
    for row in 0..(h / 2) {
        // SAFETY: `uv_ptr + row * uv_bpr` covers at least `w` writable bytes.
        unsafe { ptr::write_bytes(uv_ptr.add(row * uv_bpr), BT709_BLACK_UV, w) };
    }
    Ok(pb)
}

fn wrap_pixel_buffer_as_sample(
    pb: &MacPixelBuffer,
    host_time_ns: u64,
) -> Result<CMSampleBufferRef, String> {
    let raw_pb = pb.raw_pixel_buffer();
    let mut format_desc: CMFormatDescriptionRef = ptr::null();
    // SAFETY: `raw_pb` is a live `CVPixelBufferRef` owned by `pb`.
    let fmt_st = unsafe {
        CMVideoFormatDescriptionCreateForImageBuffer(ptr::null(), raw_pb, &mut format_desc)
    };
    if fmt_st != 0 || format_desc.is_null() {
        return Err(format!(
            "CMVideoFormatDescriptionCreateForImageBuffer failed ({fmt_st})"
        ));
    }
    let _fmt_guard = CfGuard(format_desc as CFTypeRef);
    let pts_value = i64::try_from(host_time_ns).unwrap_or(i64::MAX);
    let timing = CMSampleTimingInfo {
        duration: CMTime::new(1, 30),
        presentation_time_stamp: CMTime::new(pts_value, HOST_TIME_TIMESCALE),
        decode_time_stamp: CMTime::INVALID,
    };
    let mut sample: CMSampleBufferRef = ptr::null_mut();
    // SAFETY: `raw_pb`, `format_desc`, and `timing` are valid for the call.
    // Returns a +1 retained `CMSampleBufferRef` (which retains `raw_pb`).
    let sb_st = unsafe {
        CMSampleBufferCreateReadyWithImageBuffer(
            ptr::null(),
            raw_pb,
            format_desc,
            &raw const timing,
            &mut sample,
        )
    };
    if sb_st != 0 || sample.is_null() {
        return Err(format!(
            "CMSampleBufferCreateReadyWithImageBuffer failed ({sb_st})"
        ));
    }
    Ok(sample)
}

fn send_oob_invalidation_to_stream(
    sink_stream: CMIOStreamID,
    clear_gen: u64,
) -> Result<(), String> {
    if sink_stream == 0 {
        return Ok(());
    }
    let addr = CMIOObjectPropertyAddress {
        selector: K_CMIO_PROPERTY_CLEAR_GEN,
        scope: K_CMIO_OBJECT_PROPERTY_SCOPE_GLOBAL,
        element: K_CMIO_OBJECT_PROPERTY_ELEMENT_MAIN,
    };
    let gen_num = cf_number_i64(i64::try_from(clear_gen).unwrap_or(i64::MAX));
    let _guard = CfGuard(gen_num.cast());
    let size =
        u32::try_from(size_of::<CFTypeRef>()).map_err(|_| "CFTypeRef size overflow".to_string())?;
    let value_ref: CFTypeRef = gen_num.cast();
    // SAFETY: Passing pointer to a valid `CFNumberRef` matching `size`.
    // Out-of-band signal to clear extension state immediately even if the sink FIFO is full.
    let st = unsafe {
        CMIOObjectSetPropertyData(
            sink_stream,
            &raw const addr,
            0,
            ptr::null(),
            size,
            (&raw const value_ref).cast(),
        )
    };
    if st != K_CMIO_HARDWARE_NO_ERROR {
        return Err(format!("CMIOObjectSetPropertyData('picl') failed ({st})"));
    }
    Ok(())
}

struct StreamStopState {
    started: bool,
    stop_succeeded: bool,
    drained: bool,
}

fn stop_cmio_stream_once(
    device_id: CMIODeviceID,
    sink_stream: CMIOStreamID,
    stop_state: &Mutex<StreamStopState>,
) -> bool {
    let mut st = stop_state.lock().unwrap_or_else(PoisonError::into_inner);
    if st.started && device_id != 0 && sink_stream != 0 {
        st.started = false;
        // SAFETY: `device_id` and `sink_stream` were started by `MacVirtualCam::open()`.
        // Holding `stop_state` serialises concurrent teardown so `Drop` always waits until
        // `CMIODeviceStopStream` finishes and publishes `stop_succeeded` before draining.
        let stop_st = unsafe { CMIODeviceStopStream(device_id, sink_stream) };
        if stop_st == K_CMIO_HARDWARE_NO_ERROR {
            st.stop_succeeded = true;
            return true;
        }
        eprintln!("[plugged-in] CMIODeviceStopStream failed for {PLUGGED_IN_CAM_NAME} ({stop_st})");
        return false;
    }
    st.stop_succeeded
}

/// Cloneable invalidation handle shared between [`MacVirtualCam`] and control threads so
/// `clear()` / `revoke()` immediately gate `CMSimpleQueueEnqueue` AND push out-of-band `'picl'`
/// invalidation directly to the CoreMediaIO extension without waiting for the decoder worker.
#[derive(Clone)]
pub struct MacVirtualCamGate {
    clear_gen: Arc<AtomicU64>,
    revoked: Arc<AtomicBool>,
    failed: Arc<AtomicBool>,
    device_id: Arc<AtomicU32>,
    sink_stream: Arc<AtomicU32>,
    stop_state: Arc<Mutex<StreamStopState>>,
}

impl MacVirtualCamGate {
    #[inline]
    #[must_use]
    pub fn new(initial_gen: u64) -> Self {
        Self::with_stream(initial_gen, 0, 0, false)
    }

    fn with_stream(
        initial_gen: u64,
        device_id: CMIODeviceID,
        sink_stream: CMIOStreamID,
        started: bool,
    ) -> Self {
        Self {
            clear_gen: Arc::new(AtomicU64::new(initial_gen)),
            revoked: Arc::new(AtomicBool::new(false)),
            failed: Arc::new(AtomicBool::new(false)),
            device_id: Arc::new(AtomicU32::new(device_id)),
            sink_stream: Arc::new(AtomicU32::new(sink_stream)),
            stop_state: Arc::new(Mutex::new(StreamStopState {
                started,
                stop_succeeded: false,
                drained: false,
            })),
        }
    }

    #[inline]
    #[must_use]
    pub fn clear_gen(&self) -> u64 {
        self.clear_gen.load(Ordering::Acquire)
    }

    #[inline]
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }

    #[inline]
    #[must_use]
    pub fn has_failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    /// Advance `clear_gen` and immediately push out-of-band `'picl'` invalidation to the
    /// CoreMediaIO sink stream (when attached). If `'picl'` fails, stops the stream immediately,
    /// marks the gate revoked and failed, and returns `Err`.
    pub fn clear(&self) -> Result<(), String> {
        let next_gen = self.clear_gen.fetch_add(1, Ordering::AcqRel) + 1;
        let sid = self.sink_stream.load(Ordering::Acquire);
        if let Err(err) = send_oob_invalidation_to_stream(sid, next_gen) {
            self.revoked.store(true, Ordering::Release);
            self.failed.store(true, Ordering::Release);
            let dev_id = self.device_id.load(Ordering::Acquire);
            let _ = stop_cmio_stream_once(dev_id, sid, &self.stop_state);
            return Err(err);
        }
        Ok(())
    }

    /// Permanently revoke camera publication, immediately push out-of-band `'picl'` invalidation,
    /// and stop the attached CoreMediaIO sink stream without waiting for the decoder worker.
    pub fn revoke(&self) {
        self.revoked.store(true, Ordering::Release);
        let next_gen = self.clear_gen.fetch_add(1, Ordering::AcqRel) + 1;
        let sid = self.sink_stream.load(Ordering::Acquire);
        if let Err(err) = send_oob_invalidation_to_stream(sid, next_gen) {
            self.failed.store(true, Ordering::Release);
            eprintln!("[plugged-in] virtual camera OOB invalidation failed during revoke: {err}");
        }
        let dev_id = self.device_id.load(Ordering::Acquire);
        let _ = stop_cmio_stream_once(dev_id, sid, &self.stop_state);
    }
}

/// CoreMediaIO sink stream feeder for `"Plugged-In Camera"`.
pub struct MacVirtualCam {
    queue: CMSimpleQueueRef,
    gate: MacVirtualCamGate,
    black_pb: MacPixelBuffer,
    upload_pool: Option<PixelBufferPool>,
}

// SAFETY: CoreMediaIO queue and CoreFoundation objects are thread-safe to transfer ownership;
// mutable upload pool operations require `&mut self`, and `clear`/`revoke` coordinate through
// atomics.
unsafe impl Send for MacVirtualCam {}

impl MacVirtualCam {
    /// Discover `"Plugged-In Camera"` and open its CoreMediaIO sink stream queue.
    pub fn open() -> Result<Self, String> {
        let (device_id, sink_stream) = discover_plugged_in_sink()?;
        let mut queue: CMSimpleQueueRef = ptr::null_mut();
        // SAFETY: `sink_stream` is a validated output/sink `CMIOStreamID`; no callback registered.
        let copy_st =
            unsafe { CMIOStreamCopyBufferQueue(sink_stream, None, ptr::null_mut(), &mut queue) };
        if copy_st != K_CMIO_HARDWARE_NO_ERROR || queue.is_null() {
            return Err(format!(
                "CMIOStreamCopyBufferQueue failed for {PLUGGED_IN_CAM_NAME} ({copy_st})"
            ));
        }
        // SAFETY: `device_id` and `sink_stream` were returned by CoreMediaIO discovery above.
        let start_st = unsafe { CMIODeviceStartStream(device_id, sink_stream) };
        if start_st != K_CMIO_HARDWARE_NO_ERROR {
            // SAFETY: Release owned `CMSimpleQueueRef` on start failure.
            unsafe { CFRelease(queue.cast()) };
            return Err(format!(
                "CMIODeviceStartStream failed for {PLUGGED_IN_CAM_NAME} ({start_st})"
            ));
        }
        let black_pb =
            match create_bt709_black_nv12_pixel_buffer(DEFAULT_CAM_WIDTH, DEFAULT_CAM_HEIGHT) {
                Ok(pb) => pb,
                Err(err) => {
                    // SAFETY: Balance `CMIODeviceStartStream` and `CMIOStreamCopyBufferQueue`.
                    unsafe {
                        if CMIODeviceStopStream(device_id, sink_stream) == K_CMIO_HARDWARE_NO_ERROR
                        {
                            let _ = drain_simple_queue(queue);
                        }
                        CFRelease(queue.cast());
                    }
                    return Err(err);
                }
            };
        Ok(Self {
            queue,
            gate: MacVirtualCamGate::with_stream(1, device_id, sink_stream, true),
            black_pb,
            upload_pool: None,
        })
    }

    /// Return a cloneable handle sharing this feeder's exact `clear_gen` and `revoked` atomics.
    #[inline]
    #[must_use]
    pub fn gate(&self) -> MacVirtualCamGate {
        self.gate.clone()
    }

    #[inline]
    #[must_use]
    pub fn clear_gen(&self) -> u64 {
        self.gate.clear_gen()
    }

    #[inline]
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.gate.is_revoked()
    }

    #[inline]
    #[must_use]
    pub fn can_publish(&self, origin_ts_us: u64, expected_gen: u64, now_us: u64) -> bool {
        !self.gate.is_revoked()
            && self.gate.clear_gen() == expected_gen
            && is_origin_fresh(origin_ts_us, now_us)
    }

    /// Enqueue a +1 retained `CMSampleBufferRef`.
    ///
    /// Ownership contract: `CMSimpleQueueEnqueue` does NOT retain its element pointer. On success
    /// the +1 retain transfers to the queue (to be released by CoreMediaIO's consumer or by
    /// `drain_simple_queue` after `CMIODeviceStopStream` succeeds). On failure we call
    /// `CFRelease` immediately.
    fn enqueue_sample(&self, sample: CMSampleBufferRef) -> Result<(), String> {
        if self.queue.is_null() {
            // SAFETY: Balance caller-owned `CMSampleBufferRef`.
            unsafe { CFRelease(sample.cast()) };
            return Err("CoreMediaIO sink queue unavailable".into());
        }
        // SAFETY: `self.queue` is a live `CMSimpleQueueRef` and `sample` is a non-null +1 retained
        // `CMSampleBufferRef`. Ownership transfers to the queue on success; on error we release.
        let st = unsafe { CMSimpleQueueEnqueue(self.queue, sample.cast()) };
        if st != 0 {
            // SAFETY: Enqueue failed so the caller still owns `sample`.
            unsafe { CFRelease(sample.cast()) };
            return Err(format!("CMSimpleQueueEnqueue failed ({st})"));
        }
        Ok(())
    }

    fn enqueue_black_flush(&self) -> Result<(), String> {
        let sample = wrap_pixel_buffer_as_sample(&self.black_pb, now_host_uptime_ns())?;
        self.enqueue_sample(sample)
    }

    /// Zero-copy enqueue of an `IOSurface`-backed NV12 `MacPixelBuffer` (e.g. directly from
    /// `AppleAvcDecoder`) if not revoked, `clear_gen == expected_gen`, and frame age `< 250 ms`.
    ///
    /// Encodes the original ingress timestamp in `CLOCK_UPTIME_RAW` / `CMClockGetHostTimeClock()`
    /// nanoseconds on the `CMSampleBuffer` PTS so the extension enforces the exact same deadline.
    pub fn push_pixel_buffer_if_gen(
        &self,
        pb: &MacPixelBuffer,
        origin_ts_us: u64,
        expected_gen: u64,
    ) -> Result<bool, String> {
        // Sample host uptime BEFORE monotonic_us so any preemption between the two clock reads
        // increases `age_us` and makes `sample_origin_host_ns` EARLIER (strictly conservative;
        // preemption can never extend the 250 ms privacy deadline).
        let now_host_ns = now_host_uptime_ns();
        let now_us = now_monotonic_us();
        let Some(sample_origin_host_ns) = origin_host_uptime_ns(origin_ts_us, now_us, now_host_ns)
        else {
            return Ok(false);
        };
        if !self.can_publish(origin_ts_us, expected_gen, now_us) {
            return Ok(false);
        }
        if !pb.has_iosurface() {
            return Err("CVPixelBuffer is not IOSurface-backed".into());
        }
        let sample = wrap_pixel_buffer_as_sample(pb, sample_origin_host_ns)?;
        // Re-check privacy invariants immediately before `CMSimpleQueueEnqueue`.
        let enqueue_now_us = now_monotonic_us();
        if !self.can_publish(origin_ts_us, expected_gen, enqueue_now_us) {
            // SAFETY: Balance owned `sample` before returning without enqueueing.
            unsafe { CFRelease(sample.cast()) };
            return Ok(false);
        }
        self.enqueue_sample(sample)?;
        Ok(true)
    }

    /// Upload CPU NV12 planes into a lifetime-aware `CVPixelBufferPool` `IOSurface`-backed
    /// `CVPixelBuffer` and enqueue it if not revoked, `clear_gen == expected_gen`, and frame
    /// age `< 250 ms`.
    #[allow(clippy::too_many_arguments)]
    pub fn push_nv12_at_origin_if_gen(
        &mut self,
        y_plane: &[u8],
        uv_plane: &[u8],
        width: u32,
        height: u32,
        y_stride: usize,
        uv_stride: usize,
        origin_ts_us: u64,
        expected_gen: u64,
    ) -> Result<bool, String> {
        validate_nv12_plane_geometry(
            y_plane.len(),
            uv_plane.len(),
            width,
            height,
            y_stride,
            uv_stride,
        )?;
        let now_us = now_monotonic_us();
        if !self.can_publish(origin_ts_us, expected_gen, now_us) {
            return Ok(false);
        }
        let need_new_pool = self
            .upload_pool
            .as_ref()
            .is_none_or(|p| p.width != width || p.height != height);
        if need_new_pool {
            self.upload_pool = Some(PixelBufferPool::new_nv12_bt709_video(width, height)?);
        }
        let mut pb = self
            .upload_pool
            .as_ref()
            .ok_or_else(|| "CVPixelBufferPool missing".to_string())?
            .alloc()?;
        pb.copy_from_nv12(Nv12PlanesRef {
            width,
            height,
            y_plane,
            y_stride,
            uv_plane,
            uv_stride,
            pixel_format: PixelFormat::Nv12,
            matrix: ColorMatrix::Bt709Video,
        })
        .map_err(|e| format!("failed to copy NV12 into CVPixelBuffer: {e}"))?;
        self.push_pixel_buffer_if_gen(&pb, origin_ts_us, expected_gen)
    }

    /// Advance `clear_gen`, send an out-of-band `'picl'` invalidation property so the extension
    /// blanks immediately even if the sink queue is full, and attempt a best-effort BT.709 black
    /// flush. If `'picl'` fails, stops the stream, revokes the gate, and returns `Err` so the
    /// caller surfaces the failure instead of silently leaving queued frames live.
    pub fn clear(&self) -> Result<(), String> {
        if let Err(err) = self.gate.clear() {
            self.drain_if_stopped();
            return Err(err);
        }
        let started = self
            .gate
            .stop_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .started;
        if started {
            let _ = self.enqueue_black_flush();
        }
        Ok(())
    }

    fn drain_if_stopped(&self) {
        if self.queue.is_null() {
            return;
        }
        let should_drain = {
            let mut st = self
                .gate
                .stop_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if st.stop_succeeded && !st.drained {
                st.drained = true;
                true
            } else {
                false
            }
        };
        if should_drain {
            // SAFETY: `CMIODeviceStopStream` succeeded and `stop_state` serialised teardown,
            // so the consumer is no longer dequeuing and we drain at most once.
            unsafe {
                let _ = drain_simple_queue(self.queue);
            }
        }
    }

    /// Permanently revoke this camera feeder, send out-of-band `'picl'` invalidation,
    /// stop the sink stream, and drain any remaining queued `CMSampleBufferRef`s ONLY if
    /// `CMIODeviceStopStream` succeeded.
    pub fn revoke(&self) {
        self.gate.revoke();
        self.drain_if_stopped();
    }
}

impl Drop for MacVirtualCam {
    fn drop(&mut self) {
        self.revoke();
        self.upload_pool = None;
        if !self.queue.is_null() {
            let queue = self.queue;
            self.queue = ptr::null_mut();
            // SAFETY: Balances `CMIOStreamCopyBufferQueue` in `open()`.
            unsafe { CFRelease(queue.cast()) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" {
        fn CMSimpleQueueCreate(
            allocator: CFAllocatorRef,
            capacity: i32,
            queue_out: *mut CMSimpleQueueRef,
        ) -> OSStatus;
        fn CFGetRetainCount(cf: CFTypeRef) -> isize;
    }

    fn test_privacy_gate_check(
        revoked: &AtomicBool,
        clear_gen: &AtomicU64,
        origin_ts_us: u64,
        expected_gen: u64,
        now_us: u64,
    ) -> bool {
        !revoked.load(Ordering::Acquire)
            && clear_gen.load(Ordering::Acquire) == expected_gen
            && is_origin_fresh(origin_ts_us, now_us)
    }

    #[test]
    fn missing_extension_returns_descriptive_error() {
        // When the CMIOExtension is not activated on the host, open() must return a clean
        // descriptive error without panicking or touching any physical camera.
        match MacVirtualCam::open() {
            Ok(cam) => {
                // If an extension happens to be installed on the test machine, clean up safely.
                cam.revoke();
            }
            Err(err) => {
                assert!(
                    err.contains(PLUGGED_IN_CAM_NAME),
                    "expected error mentioning {PLUGGED_IN_CAM_NAME}, got: {err}"
                );
            }
        }
    }

    #[test]
    fn dal_stream_direction_constant_is_output_zero() {
        // Per CMIOHardwareStream.h, kCMIOStreamPropertyDirection == 0 is output (sink feeder
        // writes into) and 1 is input (source stream meeting apps read from).
        assert_eq!(K_CMIO_STREAM_DIRECTION_OUTPUT, 0);
    }

    #[test]
    fn device_identity_requires_strict_manufacturer_equality() {
        assert!(matches_device_identity(
            Some(PLUGGED_IN_CAM_DEVICE_UID),
            Some(PLUGGED_IN_CAM_MANUFACTURER)
        ));
        assert!(!matches_device_identity(
            Some(PLUGGED_IN_CAM_DEVICE_UID),
            None
        ));
        assert!(!matches_device_identity(
            Some(PLUGGED_IN_CAM_DEVICE_UID),
            Some("")
        ));
        assert!(!matches_device_identity(
            Some(PLUGGED_IN_CAM_DEVICE_UID),
            Some("Other Vendor")
        ));
        assert!(!matches_device_identity(
            Some("other.uid"),
            Some(PLUGGED_IN_CAM_MANUFACTURER)
        ));
        assert!(!matches_device_identity(
            None,
            Some(PLUGGED_IN_CAM_MANUFACTURER)
        ));
    }

    #[test]
    fn nv12_plane_geometry_validation_rejects_invalid_and_overflow_inputs() {
        // Exact packed 64x48 passes.
        assert!(validate_nv12_plane_geometry(64 * 48, 64 * 24, 64, 48, 64, 64).is_ok());
        // Padded stride passes when buffer covers `(rows - 1) * stride + width`.
        assert!(validate_nv12_plane_geometry(47 * 80 + 64, 23 * 80 + 64, 64, 48, 80, 80).is_ok());
        // Under-sized y_plane rejected.
        assert!(validate_nv12_plane_geometry(47 * 80 + 63, 23 * 80 + 64, 64, 48, 80, 80).is_err());
        // Under-sized uv_plane rejected.
        assert!(validate_nv12_plane_geometry(47 * 80 + 64, 23 * 80 + 63, 64, 48, 80, 80).is_err());
        // Stride smaller than width rejected.
        assert!(validate_nv12_plane_geometry(64 * 48, 64 * 24, 64, 48, 63, 64).is_err());
        assert!(validate_nv12_plane_geometry(64 * 48, 64 * 24, 64, 48, 64, 62).is_err());
        // Odd and zero dimensions rejected.
        assert!(validate_nv12_plane_geometry(65 * 48, 65 * 24, 65, 48, 65, 65).is_err());
        assert!(validate_nv12_plane_geometry(64 * 49, 64 * 25, 64, 49, 64, 64).is_err());
        assert!(validate_nv12_plane_geometry(0, 0, 0, 48, 0, 0).is_err());
        assert!(validate_nv12_plane_geometry(0, 0, 64, 0, 64, 64).is_err());
        // Overflow strides rejected without panic.
        assert!(
            validate_nv12_plane_geometry(usize::MAX, usize::MAX, 64, 48, usize::MAX, 64).is_err()
        );
        assert!(
            validate_nv12_plane_geometry(usize::MAX, usize::MAX, 64, 48, 64, usize::MAX).is_err()
        );
    }

    #[test]
    fn shared_host_clock_encodes_ingress_age() {
        let now_ns = now_host_uptime_ns();
        assert!(now_ns > 0);
        // 50 ms old ingress frame yields PTS exactly 50 ms earlier on host uptime clock.
        assert_eq!(
            origin_host_uptime_ns(1_000_000, 1_050_000, 9_000_000_000),
            Some(8_950_000_000)
        );
        // At or past 250 ms deadman returns None.
        assert_eq!(
            origin_host_uptime_ns(1_000_000, 1_250_000, 9_000_000_000),
            None
        );
        // Future origin returns None.
        assert_eq!(
            origin_host_uptime_ns(1_050_001, 1_050_000, 9_000_000_000),
            None
        );
    }

    #[test]
    fn pixel_buffer_pool_and_simple_queue_ownership_lifecycle() {
        let pool = PixelBufferPool::new_nv12_bt709_video(64, 48).expect("create pool");
        let mut queue: CMSimpleQueueRef = ptr::null_mut();
        // SAFETY: Create a small in-process CMSimpleQueue for ownership lifecycle verification.
        let st = unsafe { CMSimpleQueueCreate(ptr::null(), 4, &mut queue) };
        assert_eq!(st, 0);
        assert!(!queue.is_null());

        let pb1 = pool.alloc().expect("alloc pb1");
        let pb2 = pool.alloc().expect("alloc pb2");
        assert!(pb1.has_iosurface());
        assert!(pb2.has_iosurface());

        let host_ns = now_host_uptime_ns();
        let s1 = wrap_pixel_buffer_as_sample(&pb1, host_ns).expect("wrap s1");
        let s2 = wrap_pixel_buffer_as_sample(&pb2, host_ns).expect("wrap s2");

        // Newly created sample buffers have retain count == 1.
        // SAFETY: `s1` is a live +1 retained `CMSampleBufferRef`.
        assert_eq!(unsafe { CFGetRetainCount(s1.cast()) }, 1);
        // SAFETY: `s2` is a live +1 retained `CMSampleBufferRef`.
        assert_eq!(unsafe { CFGetRetainCount(s2.cast()) }, 1);

        // Enqueue transfers ownership without CMSimpleQueue retaining the element.
        // SAFETY: `queue` has capacity 4; `s1` is a non-null +1 retained pointer.
        assert_eq!(unsafe { CMSimpleQueueEnqueue(queue, s1.cast()) }, 0);
        // SAFETY: `queue` has capacity 4; `s2` is a non-null +1 retained pointer.
        assert_eq!(unsafe { CMSimpleQueueEnqueue(queue, s2.cast()) }, 0);
        // SAFETY: `s1` is still live inside `queue` (single-threaded test, no consumer).
        assert_eq!(unsafe { CFGetRetainCount(s1.cast()) }, 1);
        // SAFETY: `s2` is still live inside `queue` (single-threaded test, no consumer).
        assert_eq!(unsafe { CFGetRetainCount(s2.cast()) }, 1);

        // Simulate consumer dequeueing and releasing the first element.
        // SAFETY: `queue` is exclusively owned by this test.
        let d1 = unsafe { CMSimpleQueueDequeue(queue) };
        assert_eq!(d1, s1.cast());
        // SAFETY: Balances the +1 retain transferred to the queue.
        unsafe { CFRelease(d1) };

        // Simulate shutdown drain releasing the remaining element (`s2`).
        // SAFETY: No concurrent consumer exists in this test.
        let drained = unsafe { drain_simple_queue(queue) };
        assert_eq!(drained, 1);
        // SAFETY: Queue is now empty.
        assert!(unsafe { CMSimpleQueueDequeue(queue) }.is_null());

        // Release queue and verify pool dimension replacement doesn't crash or leak.
        // SAFETY: Balances `CMSimpleQueueCreate`.
        unsafe { CFRelease(queue.cast()) };
        drop(pool);
        let pool2 = PixelBufferPool::new_nv12_bt709_video(128, 72).expect("create pool2");
        let pb3 = pool2.alloc().expect("alloc pb3");
        assert_eq!((pb3.width(), pb3.height()), (128, 72));
    }

    #[test]
    fn black_nv12_pixel_buffer_is_iosurface_backed_and_bt709_video_black() {
        let w = 64u32;
        let h = 48u32;
        let pb = create_bt709_black_nv12_pixel_buffer(w, h).expect("create black NV12");
        assert!(pb.has_iosurface());
        assert_eq!((pb.width(), pb.height()), (w, h));
        pb.with_nv12_read(PixelFormat::Nv12, ColorMatrix::Bt709Video, |planes| {
            for row in 0..h as usize {
                let start = row * planes.y_stride;
                assert!(
                    planes.y_plane[start..start + w as usize]
                        .iter()
                        .all(|&v| v == BT709_BLACK_Y)
                );
            }
            for row in 0..(h as usize / 2) {
                let start = row * planes.uv_stride;
                assert!(
                    planes.uv_plane[start..start + w as usize]
                        .iter()
                        .all(|&v| v == BT709_BLACK_UV)
                );
            }
        })
        .expect("read back NV12 planes");
    }

    #[test]
    fn clear_gen_deadman_and_revoke_gate_frame_publication() {
        let revoked = AtomicBool::new(false);
        let clear_gen = AtomicU64::new(1);

        // Fresh frame with matching generation allowed.
        assert!(test_privacy_gate_check(
            &revoked, &clear_gen, 1_000, 1, 1_000
        ));
        assert!(test_privacy_gate_check(
            &revoked,
            &clear_gen,
            1_000,
            1,
            1_000 + VIRTUAL_CAM_DEADMAN_US - 1
        ));

        // Frame at or past 250 ms deadman rejected.
        assert!(!test_privacy_gate_check(
            &revoked,
            &clear_gen,
            1_000,
            1,
            1_000 + VIRTUAL_CAM_DEADMAN_US
        ));
        // Future origin timestamp rejected.
        assert!(!test_privacy_gate_check(
            &revoked, &clear_gen, 2_000, 1, 1_000
        ));

        // Advancing clear_gen rejects stale generation and accepts new generation.
        let next = clear_gen.fetch_add(1, Ordering::AcqRel) + 1;
        assert!(!test_privacy_gate_check(
            &revoked, &clear_gen, 1_000, 1, 1_000
        ));
        assert!(test_privacy_gate_check(
            &revoked, &clear_gen, 1_000, next, 1_000
        ));

        // Revoke permanently rejects all generations.
        revoked.store(true, Ordering::Release);
        clear_gen.fetch_add(1, Ordering::AcqRel);
        assert!(!test_privacy_gate_check(
            &revoked, &clear_gen, 1_000, next, 1_000
        ));
        assert!(!test_privacy_gate_check(
            &revoked,
            &clear_gen,
            1_000,
            next + 1,
            1_000
        ));
    }
}
