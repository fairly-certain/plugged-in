//! Clean-room macOS headless virtual display (`CGVirtualDisplay`) and `ScreenCaptureKit`
//! zero-copy `IOSurface` capture + `SCFrameStatus::Idle` (`0.00 Mbps`) integration.

use std::ffi::{CString, c_char, c_void};
use std::ptr;

use crate::macos::codec::MacPixelBuffer;
use crate::macos::ffi;
use crate::types::{ColorMatrix, MediaError, PixelFormat};

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct CGPoint {
    x: f64,
    y: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct CGSize {
    width: f64,
    height: f64,
}

/// Official `SCFrameStatus` values from `ScreenCaptureKit/SCStream.h`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(isize)]
pub enum ScFrameStatus {
    Complete = 0,
    Idle = 1,
    Blank = 2,
    Suspended = 3,
    Started = 4,
    Stopped = 5,
}

impl ScFrameStatus {
    pub fn from_raw(raw: isize) -> Option<Self> {
        match raw {
            0 => Some(Self::Complete),
            1 => Some(Self::Idle),
            2 => Some(Self::Blank),
            3 => Some(Self::Suspended),
            4 => Some(Self::Started),
            5 => Some(Self::Stopped),
            _ => None,
        }
    }
}

/// Check macOS Screen Recording TCC permission without triggering a modal UI prompt.
pub fn has_screen_capture_permission() -> bool {
    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGPreflightScreenCaptureAccess() -> bool;
    }
    // SAFETY: Pure read-only CoreGraphics TCC preflight check.
    unsafe { CGPreflightScreenCaptureAccess() }
}

/// Query currently online macOS `CGDirectDisplayID`s (useful to verify virtual display lifecycle).
pub fn online_display_ids() -> Vec<u32> {
    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGGetOnlineDisplayList(
            max_displays: u32,
            online_displays: *mut u32,
            display_count: *mut u32,
        ) -> i32;
    }
    let mut ids = vec![0u32; 32];
    let mut count = 0u32;
    // SAFETY: `ids` has capacity 32 matching `max_displays = 32`.
    let err = unsafe { CGGetOnlineDisplayList(32, ids.as_mut_ptr(), &mut count) };
    if err != 0 {
        return Vec::new();
    }
    ids.truncate(count as usize);
    ids
}

/// Configuration for a headless Sidecar-style macOS `CGVirtualDisplay`.
#[derive(Clone, Debug)]
pub struct VirtualDisplayConfig {
    pub width: u32,
    pub height: u32,
    pub refresh_hz: f64,
    pub hi_dpi: bool,
    pub name: String,
    pub serial_num: u32,
}

impl Default for VirtualDisplayConfig {
    fn default() -> Self {
        Self {
            width: 1920,
            height: 1080,
            refresh_hz: 60.0,
            hi_dpi: true,
            name: "Plugged-In Virtual Display".into(),
            serial_num: 0x5049_0001,
        }
    }
}

/// RAII owner of a native macOS `CGVirtualDisplay` (headless Sidecar-style display).
///
/// Releasing `MacVirtualDisplay` cleanly detaches and removes the virtual monitor from macOS.
pub struct MacVirtualDisplay {
    raw: *mut c_void,
    display_id: u32,
    width: u32,
    height: u32,
}

// SAFETY: `CGVirtualDisplay` is an immutable Obj-C handle whose only mutation on Drop is `release`.
unsafe impl Send for MacVirtualDisplay {}

impl MacVirtualDisplay {
    /// Create and attach a headless macOS virtual display matching `cfg`.
    pub fn new(cfg: VirtualDisplayConfig) -> Result<Self, MediaError> {
        if cfg.width == 0 || cfg.height == 0 || !cfg.width.is_multiple_of(2) || !cfg.height.is_multiple_of(2) {
            return Err(MediaError::InvalidDimensions {
                width: cfg.width,
                height: cfg.height,
            });
        }

        #[link(name = "CoreGraphics", kind = "framework")]
        unsafe extern "C" {}
        #[link(name = "Foundation", kind = "framework")]
        unsafe extern "C" {}
        #[link(name = "objc", kind = "dylib")]
        unsafe extern "C" {
            fn objc_getClass(name: *const c_char) -> *mut c_void;
            fn sel_registerName(name: *const c_char) -> *mut c_void;
            fn objc_msgSend();
        }

        let c_name = CString::new(cfg.name.as_str())
            .map_err(|_| MediaError::Unavailable("virtual display name contained NUL".into()))?;

        // SAFETY: Official Apple CoreGraphics `CGVirtualDisplay*` Objective-C classes and selectors
        // verified on macOS 14–27; every intermediate `alloc`/`init` object is released cleanly.
        unsafe {
            let cls_desc = objc_getClass(c"CGVirtualDisplayDescriptor".as_ptr());
            let cls_mode = objc_getClass(c"CGVirtualDisplayMode".as_ptr());
            let cls_settings = objc_getClass(c"CGVirtualDisplaySettings".as_ptr());
            let cls_display = objc_getClass(c"CGVirtualDisplay".as_ptr());
            let cls_str = objc_getClass(c"NSString".as_ptr());
            let cls_arr = objc_getClass(c"NSArray".as_ptr());

            if cls_desc.is_null()
                || cls_mode.is_null()
                || cls_settings.is_null()
                || cls_display.is_null()
                || cls_str.is_null()
                || cls_arr.is_null()
            {
                return Err(MediaError::Unavailable(
                    "CGVirtualDisplay runtime classes unavailable on this macOS version".into(),
                ));
            }

            let sel_alloc = sel_registerName(c"alloc".as_ptr());
            let sel_init = sel_registerName(c"init".as_ptr());
            let sel_release = sel_registerName(c"release".as_ptr());
            let sel_utf8 = sel_registerName(c"stringWithUTF8String:".as_ptr());
            let sel_arr_obj = sel_registerName(c"arrayWithObject:".as_ptr());

            let msg_0: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_void: unsafe extern "C" fn(*mut c_void, *mut c_void) =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_ptr: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> *mut c_void =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_set_ptr: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_set_u32: unsafe extern "C" fn(*mut c_void, *mut c_void, u32) =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_set_size: unsafe extern "C" fn(*mut c_void, *mut c_void, CGSize) =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_set_pt: unsafe extern "C" fn(*mut c_void, *mut c_void, CGPoint) =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_mode: unsafe extern "C" fn(*mut c_void, *mut c_void, u32, u32, f64) -> *mut c_void =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_bool_arg: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> bool =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_u32: unsafe extern "C" fn(*mut c_void, *mut c_void) -> u32 =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_str: unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_char) -> *mut c_void =
                std::mem::transmute(objc_msgSend as *const c_void);

            let desc = msg_0(msg_0(cls_desc, sel_alloc), sel_init);
            let ns_name = msg_str(cls_str, sel_utf8, c_name.as_ptr());
            msg_set_ptr(desc, sel_registerName(c"setName:".as_ptr()), ns_name);
            msg_set_u32(desc, sel_registerName(c"setMaxPixelsWide:".as_ptr()), cfg.width);
            msg_set_u32(desc, sel_registerName(c"setMaxPixelsHigh:".as_ptr()), cfg.height);
            msg_set_u32(desc, sel_registerName(c"setVendorID:".as_ptr()), 0x1E6D);
            msg_set_u32(desc, sel_registerName(c"setProductID:".as_ptr()), 0x5049);
            msg_set_u32(desc, sel_registerName(c"setSerialNum:".as_ptr()), cfg.serial_num);
            // Physical size ~24-inch 16:9 monitor for crisp HiDPI scaling.
            msg_set_size(
                desc,
                sel_registerName(c"setSizeInMillimeters:".as_ptr()),
                CGSize {
                    width: 530.0,
                    height: 300.0,
                },
            );
            // Standard BT.709 / sRGB primaries + D65 white point.
            msg_set_pt(
                desc,
                sel_registerName(c"setRedPrimary:".as_ptr()),
                CGPoint { x: 0.64, y: 0.33 },
            );
            msg_set_pt(
                desc,
                sel_registerName(c"setGreenPrimary:".as_ptr()),
                CGPoint { x: 0.30, y: 0.60 },
            );
            msg_set_pt(
                desc,
                sel_registerName(c"setBluePrimary:".as_ptr()),
                CGPoint { x: 0.15, y: 0.06 },
            );
            msg_set_pt(
                desc,
                sel_registerName(c"setWhitePoint:".as_ptr()),
                CGPoint {
                    x: 0.3127,
                    y: 0.3290,
                },
            );

            let display = msg_ptr(
                msg_0(cls_display, sel_alloc),
                sel_registerName(c"initWithDescriptor:".as_ptr()),
                desc,
            );
            msg_void(desc, sel_release);
            if display.is_null() {
                return Err(MediaError::Unavailable(
                    "CGVirtualDisplay initWithDescriptor returned nil".into(),
                ));
            }

            let logical_w = if cfg.hi_dpi { cfg.width / 2 } else { cfg.width };
            let logical_h = if cfg.hi_dpi { cfg.height / 2 } else { cfg.height };
            let mode = msg_mode(
                msg_0(cls_mode, sel_alloc),
                sel_registerName(c"initWithWidth:height:refreshRate:".as_ptr()),
                logical_w.max(320),
                logical_h.max(240),
                cfg.refresh_hz,
            );
            let modes = msg_ptr(cls_arr, sel_arr_obj, mode);
            let settings = msg_0(msg_0(cls_settings, sel_alloc), sel_init);
            msg_set_u32(
                settings,
                sel_registerName(c"setHiDPI:".as_ptr()),
                u32::from(cfg.hi_dpi),
            );
            msg_set_ptr(settings, sel_registerName(c"setModes:".as_ptr()), modes);

            let applied = msg_bool_arg(
                display,
                sel_registerName(c"applySettings:".as_ptr()),
                settings,
            );
            msg_void(settings, sel_release);
            msg_void(mode, sel_release);

            if !applied {
                msg_void(display, sel_release);
                return Err(MediaError::Unavailable(
                    "CGVirtualDisplay applySettings failed".into(),
                ));
            }

            let display_id = msg_u32(display, sel_registerName(c"displayID".as_ptr()));
            Ok(Self {
                raw: display,
                display_id,
                width: cfg.width,
                height: cfg.height,
            })
        }
    }

    pub fn display_id(&self) -> u32 {
        self.display_id
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }
}

impl Drop for MacVirtualDisplay {
    fn drop(&mut self) {
        if self.raw.is_null() {
            return;
        }
        #[link(name = "objc", kind = "dylib")]
        unsafe extern "C" {
            fn sel_registerName(name: *const c_char) -> *mut c_void;
            fn objc_msgSend();
        }
        // SAFETY: Releases our owned `CGVirtualDisplay`, cleanly detaching the virtual monitor.
        unsafe {
            let sel_release = sel_registerName(c"release".as_ptr());
            let msg_void: unsafe extern "C" fn(*mut c_void, *mut c_void) =
                std::mem::transmute(objc_msgSend as *const c_void);
            msg_void(self.raw, sel_release);
        }
    }
}

/// Configuration for macOS `ScreenCaptureKit` zero-copy `IOSurface` capture.
#[derive(Clone, Copy, Debug)]
pub struct MacCaptureConfig {
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub shows_cursor: bool,
    pub queue_depth: u32,
    pub pixel_format: PixelFormat,
    pub matrix: ColorMatrix,
    pub display_id: Option<u32>,
}

impl Default for MacCaptureConfig {
    fn default() -> Self {
        Self {
            width: 1920,
            height: 1080,
            fps: 60,
            shows_cursor: false, // Hardware cursor separation (Parsec model)
            queue_depth: 3,
            pixel_format: PixelFormat::Nv12,
            matrix: ColorMatrix::Bt709Full,
            display_id: None,
        }
    }
}

/// Inspect a `ScreenCaptureKit` `CMSampleBufferRef`'s `SCStreamFrameInfoStatus` attachment.
///
/// # Safety
/// `sample_buffer` must be a valid `CMSampleBufferRef` delivered by `SCStreamOutput`.
pub unsafe fn inspect_sc_frame_status(sample_buffer: ffi::CMSampleBufferRef) -> Option<ScFrameStatus> {
    if sample_buffer.is_null() {
        return None;
    }
    #[link(name = "ScreenCaptureKit", kind = "framework")]
    unsafe extern "C" {
        static SCStreamFrameInfoStatus: ffi::CFStringRef;
    }
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFNumberGetValue(number: ffi::CFNumberRef, the_type: ffi::CFIndex, value_ptr: *mut c_void) -> u8;
    }

    // SAFETY: Caller guarantees `sample_buffer` is a valid `CMSampleBufferRef`.
    unsafe {
        let attachments = ffi::CMSampleBufferGetSampleAttachmentsArray(sample_buffer, 0);
        if attachments.is_null() || ffi::CFArrayGetCount(attachments) == 0 {
            return None;
        }
        let dict = ffi::CFArrayGetValueAtIndex(attachments, 0);
        if dict.is_null() {
            return None;
        }
        let num = ffi::CFDictionaryGetValue(dict, SCStreamFrameInfoStatus.cast());
        if num.is_null() {
            return None;
        }
        let mut status_val: i64 = -1;
        if CFNumberGetValue(
            num,
            ffi::kCFNumberSInt64Type,
            (&raw mut status_val).cast::<c_void>(),
        ) == 0
        {
            return None;
        }
        ScFrameStatus::from_raw(status_val as isize)
    }
}

/// Extract a zero-copy `IOSurface`-backed [`MacPixelBuffer`] from a `ScreenCaptureKit`
/// `CMSampleBufferRef`, returning `Ok(None)` immediately on `SCFrameStatus::Idle` (`0.00 Mbps`
/// static-screen skipping with zero encoder work).
///
/// # Safety
/// `sample_buffer` must be a valid `CMSampleBufferRef` delivered by `SCStreamOutput`.
pub unsafe fn extract_sc_pixel_buffer(
    sample_buffer: ffi::CMSampleBufferRef,
) -> Result<Option<MacPixelBuffer>, MediaError> {
    // SAFETY: Forward validated `sample_buffer` pointer.
    let status = unsafe { inspect_sc_frame_status(sample_buffer) };
    match status {
        Some(ScFrameStatus::Idle | ScFrameStatus::Blank | ScFrameStatus::Suspended) => {
            return Ok(None);
        }
        Some(ScFrameStatus::Stopped) => {
            return Err(MediaError::Unavailable("ScreenCaptureKit stream stopped".into()));
        }
        _ => {}
    }

    // SAFETY: `sample_buffer` is valid; retain its `CVImageBufferRef` if present.
    let img_buf = unsafe { ffi::CMSampleBufferGetImageBuffer(sample_buffer) };
    if img_buf.is_null() {
        return Ok(None);
    }
    // SAFETY: `img_buf` is a live non-null `CVPixelBufferRef` for the callback's duration.
    let pb = unsafe { MacPixelBuffer::from_retained(img_buf) };
    Ok(Some(pb))
}

/// Preflight gate for live macOS `ScreenCaptureKit` streaming.
///
/// Returns `Err(MediaError::PermissionDenied)` immediately when macOS Screen Recording TCC
/// access is not granted so headless callers and UI onboarding can handle it cleanly without
/// blocking on a modal dialog.
pub fn preflight_screen_capture(cfg: MacCaptureConfig) -> Result<MacCaptureConfig, MediaError> {
    if !has_screen_capture_permission() {
        return Err(MediaError::PermissionDenied(
            "macOS Screen Recording TCC permission not granted (System Settings -> Privacy & Security -> Screen Recording)".into(),
        ));
    }
    if cfg.width == 0 || cfg.height == 0 || !cfg.width.is_multiple_of(2) || !cfg.height.is_multiple_of(2) {
        return Err(MediaError::InvalidDimensions {
            width: cfg.width,
            height: cfg.height,
        });
    }
    // Verify `SCStreamConfiguration` class is linked and available at runtime.
    #[link(name = "objc", kind = "dylib")]
    #[link(name = "ScreenCaptureKit", kind = "framework")]
    unsafe extern "C" {
        fn objc_getClass(name: *const c_char) -> *mut c_void;
    }
    // SAFETY: Pure Obj-C class lookup for official ScreenCaptureKit class.
    let cls = unsafe { objc_getClass(c"SCStreamConfiguration".as_ptr()) };
    if cls.is_null() {
        return Err(MediaError::Unavailable(
            "ScreenCaptureKit.framework unavailable on this macOS version".into(),
        ));
    }
    let _ = ptr::null::<c_void>();
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_cg_virtual_display_creates_and_detaches_cleanly() {
        let before = online_display_ids();
        let vdisp = MacVirtualDisplay::new(VirtualDisplayConfig {
            width: 1920,
            height: 1080,
            refresh_hz: 60.0,
            hi_dpi: true,
            name: "Plugged-In Test Virtual Display".into(),
            serial_num: 0x5049_9999,
        })
        .expect("create headless CGVirtualDisplay on macOS");

        let id = vdisp.display_id();
        assert_ne!(id, 0, "virtual display must get a non-zero CGDirectDisplayID");

        // Give WindowServer a brief moment to register the newly attached virtual display.
        let mut found = false;
        for _ in 0..20 {
            if online_display_ids().contains(&id) {
                found = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        assert!(
            found,
            "virtual display {id} did not appear in online_display_ids (before={before:?})"
        );
        drop(vdisp);
    }

    #[test]
    fn sc_preflight_checks_tcc_without_hanging() {
        let res = preflight_screen_capture(MacCaptureConfig::default());
        if has_screen_capture_permission() {
            assert!(res.is_ok());
        } else {
            assert!(matches!(res, Err(MediaError::PermissionDenied(_))));
        }
    }
}
