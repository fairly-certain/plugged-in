//! Clean-room macOS headless virtual display (`CGVirtualDisplay`) and `ScreenCaptureKit`
//! zero-copy `IOSurface` capture + `SCFrameStatus::Idle` (`0.00 Mbps`) integration.

use std::ffi::{CString, c_char, c_void};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, mpsc};
use std::time::{Duration, Instant};

use block2::RcBlock;
use objc2::runtime::{AnyClass, AnyObject, ClassBuilder, Sel};

use crate::macos::codec::MacPixelBuffer;
use crate::macos::ffi;
use crate::now_monotonic_us;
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

/// Default backing pixel ceiling registered on `CGVirtualDisplayDescriptor` so
/// [`MacVirtualDisplay::apply_settings`] can dynamically upsize up to 6K Pro Display XDR without
/// tearing down the virtual monitor or scrambling windows.
pub const DEFAULT_VIRTUAL_DISPLAY_MAX_WIDTH: u32 = 6016;
pub const DEFAULT_VIRTUAL_DISPLAY_MAX_HEIGHT: u32 = 3384;

type DisplayCallback = Arc<dyn Fn() + Send + Sync>;

/// Outcome of [`MacVirtualDisplay::reconfigure_in_place_or_recreate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VirtualDisplayUpdate {
    /// Existing display stayed attached with the same `CGDirectDisplayID` via `apply_settings`.
    ReusedInPlace { display_id: u32 },
    /// A new virtual display was created (slot was empty, terminated, or `apply_settings` failed).
    Recreated { display_id: u32 },
}

impl VirtualDisplayUpdate {
    /// Returns the active `CGDirectDisplayID`.
    pub const fn display_id(self) -> u32 {
        match self {
            Self::ReusedInPlace { display_id } | Self::Recreated { display_id } => display_id,
        }
    }

    /// Returns `true` when the display ID stayed anchored in place without recreation.
    pub const fn reused_in_place(self) -> bool {
        matches!(self, Self::ReusedInPlace { .. })
    }
}

/// RAII owner of a native macOS `CGVirtualDisplay` (headless Sidecar-style display).
///
/// Releasing `MacVirtualDisplay` cleanly detaches and removes the virtual monitor from macOS.
pub struct MacVirtualDisplay {
    raw: *mut c_void,
    dispatch_queue: *mut c_void,
    display_id: u32,
    width: u32,
    height: u32,
    max_width: u32,
    max_height: u32,
    refresh_hz: f64,
    hi_dpi: bool,
    terminated: Arc<AtomicBool>,
    on_terminated: Arc<Mutex<Option<DisplayCallback>>>,
}

// SAFETY: `CGVirtualDisplay` and its serial `dispatch_queue_t` are owned exclusively by
// `MacVirtualDisplay` and mutated only behind `&mut self` (or released once on `Drop`).
unsafe impl Send for MacVirtualDisplay {}

impl MacVirtualDisplay {
    /// Create and attach a headless macOS virtual display matching `cfg`, registering a high
    /// backing ceiling (`max(width, 6016) × max(height, 3384)`) so [`Self::apply_settings`] can
    /// dynamically resize or switch refresh rates up to 120 Hz in place.
    pub fn new(cfg: VirtualDisplayConfig) -> Result<Self, MediaError> {
        if cfg.width == 0
            || cfg.height == 0
            || !cfg.width.is_multiple_of(2)
            || !cfg.height.is_multiple_of(2)
        {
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
        unsafe extern "C" {
            fn dispatch_queue_create(label: *const c_char, attr: *const c_void) -> *mut c_void;
            fn dispatch_release(object: *mut c_void);
        }

        let c_name = CString::new(cfg.name.as_str())
            .map_err(|_| MediaError::Unavailable("virtual display name contained NUL".into()))?;
        let max_width = cfg.width.max(DEFAULT_VIRTUAL_DISPLAY_MAX_WIDTH);
        let max_height = cfg.height.max(DEFAULT_VIRTUAL_DISPLAY_MAX_HEIGHT);
        let terminated = Arc::new(AtomicBool::new(false));
        let terminated_cb = Arc::clone(&terminated);
        let on_terminated: Arc<Mutex<Option<DisplayCallback>>> = Arc::new(Mutex::new(None));
        let on_terminated_cb = Arc::clone(&on_terminated);

        // SAFETY: Official Apple CoreGraphics `CGVirtualDisplay*` Objective-C classes and selectors
        // verified on macOS 14–27; every intermediate `alloc`/`init` object is released cleanly.
        unsafe {
            let cls_desc = objc_getClass(c"CGVirtualDisplayDescriptor".as_ptr());
            let cls_display = objc_getClass(c"CGVirtualDisplay".as_ptr());
            let cls_str = objc_getClass(c"NSString".as_ptr());

            if cls_desc.is_null() || cls_display.is_null() || cls_str.is_null() {
                return Err(MediaError::Unavailable(
                    "CGVirtualDisplay runtime classes unavailable on this macOS version".into(),
                ));
            }

            let sel_alloc = sel_registerName(c"alloc".as_ptr());
            let sel_init = sel_registerName(c"init".as_ptr());
            let sel_release = sel_registerName(c"release".as_ptr());
            let sel_utf8 = sel_registerName(c"stringWithUTF8String:".as_ptr());

            let msg_0: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_void: unsafe extern "C" fn(*mut c_void, *mut c_void) =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_ptr: unsafe extern "C" fn(
                *mut c_void,
                *mut c_void,
                *mut c_void,
            ) -> *mut c_void = std::mem::transmute(objc_msgSend as *const c_void);
            let msg_set_ptr: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_set_u32: unsafe extern "C" fn(*mut c_void, *mut c_void, u32) =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_set_size: unsafe extern "C" fn(*mut c_void, *mut c_void, CGSize) =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_set_pt: unsafe extern "C" fn(*mut c_void, *mut c_void, CGPoint) =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_u32: unsafe extern "C" fn(*mut c_void, *mut c_void) -> u32 =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_str: unsafe extern "C" fn(
                *mut c_void,
                *mut c_void,
                *const c_char,
            ) -> *mut c_void = std::mem::transmute(objc_msgSend as *const c_void);

            let dispatch_queue = dispatch_queue_create(
                c"dev.fairlycertain.plugged-in.vdisplay".as_ptr(),
                ptr::null(),
            );
            let term_block = RcBlock::new(move |_display: *mut c_void, _error: *mut c_void| {
                terminated_cb.store(true, Ordering::Release);
                let cb = on_terminated_cb
                    .lock()
                    .ok()
                    .and_then(|mut guard| guard.take());
                if let Some(cb) = cb {
                    cb();
                }
            });

            let desc = msg_0(msg_0(cls_desc, sel_alloc), sel_init);
            let ns_name = msg_str(cls_str, sel_utf8, c_name.as_ptr());
            msg_set_ptr(desc, sel_registerName(c"setName:".as_ptr()), ns_name);
            msg_set_u32(
                desc,
                sel_registerName(c"setMaxPixelsWide:".as_ptr()),
                max_width,
            );
            msg_set_u32(
                desc,
                sel_registerName(c"setMaxPixelsHigh:".as_ptr()),
                max_height,
            );
            msg_set_u32(desc, sel_registerName(c"setVendorID:".as_ptr()), 0x1E6D);
            msg_set_u32(desc, sel_registerName(c"setProductID:".as_ptr()), 0x5049);
            msg_set_u32(
                desc,
                sel_registerName(c"setSerialNum:".as_ptr()),
                cfg.serial_num,
            );
            if !dispatch_queue.is_null() {
                msg_set_ptr(
                    desc,
                    sel_registerName(c"setQueue:".as_ptr()),
                    dispatch_queue,
                );
            }
            msg_set_ptr(
                desc,
                sel_registerName(c"setTerminationHandler:".as_ptr()),
                RcBlock::as_ptr(&term_block).cast::<c_void>(),
            );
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
            drop(term_block);
            if display.is_null() {
                if !dispatch_queue.is_null() {
                    dispatch_release(dispatch_queue);
                }
                return Err(MediaError::Unavailable(
                    "CGVirtualDisplay initWithDescriptor returned nil".into(),
                ));
            }

            let display_id = msg_u32(display, sel_registerName(c"displayID".as_ptr()));
            let mut this = Self {
                raw: display,
                dispatch_queue,
                display_id,
                width: cfg.width,
                height: cfg.height,
                max_width,
                max_height,
                refresh_hz: cfg.refresh_hz,
                hi_dpi: cfg.hi_dpi,
                terminated,
                on_terminated,
            };
            this.apply_settings(cfg.width, cfg.height, cfg.refresh_hz, cfg.hi_dpi)?;
            Ok(this)
        }
    }

    /// Resize or change refresh/HiDPI settings in place on `slot` via [`Self::apply_settings`],
    /// keeping macOS windows anchored on the same `CGDirectDisplayID`.
    ///
    /// Recreates the virtual display only when `slot` is empty, [`Self::is_terminated`] is true,
    /// or `apply_settings` fails on a live display (for example exceeding its backing ceiling).
    /// Invalid dimensions or refresh rates are rejected without tearing down a healthy display.
    pub fn reconfigure_in_place_or_recreate(
        slot: &mut Option<Self>,
        cfg: VirtualDisplayConfig,
    ) -> Result<VirtualDisplayUpdate, MediaError> {
        if cfg.width == 0
            || cfg.height == 0
            || !cfg.width.is_multiple_of(2)
            || !cfg.height.is_multiple_of(2)
        {
            return Err(MediaError::InvalidDimensions {
                width: cfg.width,
                height: cfg.height,
            });
        }
        if !cfg.refresh_hz.is_finite() || !(1.0..=240.0).contains(&cfg.refresh_hz) {
            return Err(MediaError::Unavailable(format!(
                "invalid virtual display refresh rate: {}",
                cfg.refresh_hz
            )));
        }

        if let Some(existing) = slot.as_mut()
            && !existing.is_terminated()
            && existing
                .apply_settings(cfg.width, cfg.height, cfg.refresh_hz, cfg.hi_dpi)
                .is_ok()
        {
            return Ok(VirtualDisplayUpdate::ReusedInPlace {
                display_id: existing.display_id(),
            });
        }

        *slot = None;
        let created = Self::new(cfg)?;
        let display_id = created.display_id();
        *slot = Some(created);
        Ok(VirtualDisplayUpdate::Recreated { display_id })
    }

    /// Dynamically update resolution, refresh rate, and HiDPI mode in place via
    /// `-[CGVirtualDisplay applySettings:]` without destroying the virtual monitor.
    pub fn apply_settings(
        &mut self,
        width: u32,
        height: u32,
        refresh_hz: f64,
        hi_dpi: bool,
    ) -> Result<(), MediaError> {
        if self.is_terminated() {
            return Err(MediaError::Unavailable(
                "CGVirtualDisplay was terminated by WindowServer".into(),
            ));
        }
        if width == 0
            || height == 0
            || !width.is_multiple_of(2)
            || !height.is_multiple_of(2)
            || width > self.max_width
            || height > self.max_height
        {
            return Err(MediaError::InvalidDimensions { width, height });
        }
        if !refresh_hz.is_finite() || !(1.0..=240.0).contains(&refresh_hz) {
            return Err(MediaError::Unavailable(format!(
                "invalid virtual display refresh rate: {refresh_hz}"
            )));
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

        // SAFETY: `self.raw` is a live owned `CGVirtualDisplay` instance; all temporary ObjC
        // mode/settings instances are released before returning.
        unsafe {
            let cls_mode = objc_getClass(c"CGVirtualDisplayMode".as_ptr());
            let cls_settings = objc_getClass(c"CGVirtualDisplaySettings".as_ptr());
            let cls_arr = objc_getClass(c"NSArray".as_ptr());
            if cls_mode.is_null() || cls_settings.is_null() || cls_arr.is_null() {
                return Err(MediaError::Unavailable(
                    "CGVirtualDisplaySettings runtime classes unavailable".into(),
                ));
            }
            let sel_alloc = sel_registerName(c"alloc".as_ptr());
            let sel_init = sel_registerName(c"init".as_ptr());
            let sel_release = sel_registerName(c"release".as_ptr());
            let sel_arr_obj = sel_registerName(c"arrayWithObject:".as_ptr());

            let msg_0: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_void: unsafe extern "C" fn(*mut c_void, *mut c_void) =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_ptr: unsafe extern "C" fn(
                *mut c_void,
                *mut c_void,
                *mut c_void,
            ) -> *mut c_void = std::mem::transmute(objc_msgSend as *const c_void);
            let msg_set_ptr: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_set_u32: unsafe extern "C" fn(*mut c_void, *mut c_void, u32) =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_mode: unsafe extern "C" fn(
                *mut c_void,
                *mut c_void,
                u32,
                u32,
                f64,
            ) -> *mut c_void = std::mem::transmute(objc_msgSend as *const c_void);
            let msg_bool_arg: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> bool =
                std::mem::transmute(objc_msgSend as *const c_void);

            let logical_w = if hi_dpi { width / 2 } else { width };
            let logical_h = if hi_dpi { height / 2 } else { height };
            let mode = msg_mode(
                msg_0(cls_mode, sel_alloc),
                sel_registerName(c"initWithWidth:height:refreshRate:".as_ptr()),
                logical_w.max(320),
                logical_h.max(240),
                refresh_hz,
            );
            let modes = msg_ptr(cls_arr, sel_arr_obj, mode);
            let settings = msg_0(msg_0(cls_settings, sel_alloc), sel_init);
            msg_set_u32(
                settings,
                sel_registerName(c"setHiDPI:".as_ptr()),
                u32::from(hi_dpi),
            );
            msg_set_ptr(settings, sel_registerName(c"setModes:".as_ptr()), modes);

            let applied = msg_bool_arg(
                self.raw,
                sel_registerName(c"applySettings:".as_ptr()),
                settings,
            );
            msg_void(settings, sel_release);
            msg_void(mode, sel_release);
            if !applied {
                return Err(MediaError::Unavailable(
                    "CGVirtualDisplay applySettings failed".into(),
                ));
            }
        }

        self.width = width;
        self.height = height;
        self.refresh_hz = refresh_hz;
        self.hi_dpi = hi_dpi;
        Ok(())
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

    pub fn max_width(&self) -> u32 {
        self.max_width
    }

    pub fn max_height(&self) -> u32 {
        self.max_height
    }

    pub fn refresh_hz(&self) -> f64 {
        self.refresh_hz
    }

    pub fn hi_dpi(&self) -> bool {
        self.hi_dpi
    }

    /// Returns `true` if WindowServer terminated this virtual display asynchronously.
    pub fn is_terminated(&self) -> bool {
        self.terminated.load(Ordering::Acquire)
    }

    /// Shared termination flag set asynchronously when WindowServer terminates this display.
    pub fn termination_signal(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.terminated)
    }

    /// Register a one-shot callback invoked if WindowServer terminates this virtual display.
    /// Fires immediately if the display is already terminated.
    pub fn set_termination_callback(&self, cb: Option<DisplayCallback>) {
        if let Ok(mut guard) = self.on_terminated.lock() {
            *guard = cb;
        }
        if self.is_terminated()
            && let Some(cb) = self.on_terminated.lock().ok().and_then(|mut g| g.take())
        {
            cb();
        }
    }
}

impl Drop for MacVirtualDisplay {
    fn drop(&mut self) {
        #[link(name = "objc", kind = "dylib")]
        unsafe extern "C" {
            fn sel_registerName(name: *const c_char) -> *mut c_void;
            fn objc_msgSend();
        }
        unsafe extern "C" {
            fn dispatch_release(object: *mut c_void);
        }
        if !self.raw.is_null() {
            // SAFETY: Releases our owned `CGVirtualDisplay`, cleanly detaching the virtual monitor.
            unsafe {
                let sel_release = sel_registerName(c"release".as_ptr());
                let msg_void: unsafe extern "C" fn(*mut c_void, *mut c_void) =
                    std::mem::transmute(objc_msgSend as *const c_void);
                msg_void(self.raw, sel_release);
            }
        }
        if !self.dispatch_queue.is_null() {
            // SAFETY: Balances `dispatch_queue_create` from `MacVirtualDisplay::new`.
            unsafe { dispatch_release(self.dispatch_queue) };
        }
    }
}

/// Configuration for macOS `ScreenCaptureKit` zero-copy `IOSurface` capture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
            queue_depth: 5, // 5 surfaces prevents SCK pool starvation while retaining last-complete frame
            pixel_format: PixelFormat::Nv12,
            matrix: ColorMatrix::Bt709Full,
            display_id: None,
        }
    }
}

/// Cached `(numer, denom)` from `mach_timebase_info` for converting `mach_absolute_time` ticks
/// into nanoseconds/microseconds.
fn mach_timebase() -> (u64, u64) {
    #[repr(C)]
    struct MachTimebaseInfo {
        numer: u32,
        denom: u32,
    }
    unsafe extern "C" {
        fn mach_timebase_info(info: *mut MachTimebaseInfo) -> i32;
    }
    static TB: OnceLock<(u64, u64)> = OnceLock::new();
    *TB.get_or_init(|| {
        let mut info = MachTimebaseInfo { numer: 1, denom: 1 };
        // SAFETY: Standard macOS Mach kernel query writing into valid stack struct.
        let rc = unsafe { mach_timebase_info(&mut info) };
        if rc == 0 && info.numer > 0 && info.denom > 0 {
            (u64::from(info.numer), u64::from(info.denom))
        } else {
            (1, 1)
        }
    })
}

/// Convert a `mach_absolute_time` display timestamp into the [`now_monotonic_us`] clock domain
/// using the current `(now_mach, now_us)` anchor and `(numer, denom)` timebase.
fn mach_ticks_to_monotonic_us(
    display_time_mach: u64,
    now_mach: u64,
    now_us: u64,
    numer: u64,
    denom: u64,
) -> u64 {
    if display_time_mach == 0 || denom == 0 {
        return now_us;
    }
    let denom_us = u128::from(denom).saturating_mul(1_000);
    if display_time_mach <= now_mach {
        let delta_ticks = u128::from(now_mach - display_time_mach);
        let age_us = ((delta_ticks.saturating_mul(u128::from(numer))) / denom_us) as u64;
        // Guard against bogus/uninitialized timestamps (> 10 s stale).
        if age_us <= 10_000_000 {
            now_us.saturating_sub(age_us)
        } else {
            now_us
        }
    } else {
        let delta_ticks = u128::from(display_time_mach - now_mach);
        let ahead_us = ((delta_ticks.saturating_mul(u128::from(numer))) / denom_us) as u64;
        if ahead_us <= 1_000_000 {
            now_us.saturating_add(ahead_us)
        } else {
            now_us
        }
    }
}

/// Extract the true WindowServer display time (`SCStreamFrameInfoDisplayTime`, in `mach_absolute_time`
/// ticks) from a `ScreenCaptureKit` `CMSampleBufferRef` and convert it into the [`now_monotonic_us`]
/// clock domain.
///
/// # Safety
/// `sample_buffer` must be a valid `CMSampleBufferRef` delivered by `SCStreamOutput`.
pub unsafe fn inspect_sc_display_time_us(
    sample_buffer: ffi::CMSampleBufferRef,
    now_us: u64,
) -> Option<u64> {
    if sample_buffer.is_null() {
        return None;
    }
    #[link(name = "ScreenCaptureKit", kind = "framework")]
    unsafe extern "C" {
        static SCStreamFrameInfoDisplayTime: ffi::CFStringRef;
    }
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFNumberGetValue(
            number: ffi::CFNumberRef,
            the_type: ffi::CFIndex,
            value_ptr: *mut c_void,
        ) -> u8;
    }
    unsafe extern "C" {
        fn mach_absolute_time() -> u64;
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
        let num = ffi::CFDictionaryGetValue(dict, SCStreamFrameInfoDisplayTime.cast());
        if num.is_null() {
            return None;
        }
        let mut raw_ticks: i64 = 0;
        if CFNumberGetValue(
            num,
            ffi::kCFNumberSInt64Type,
            (&raw mut raw_ticks).cast::<c_void>(),
        ) == 0
        {
            return None;
        }
        let display_mach = raw_ticks as u64;
        if display_mach == 0 {
            return None;
        }
        let now_mach = mach_absolute_time();
        let (numer, denom) = mach_timebase();
        Some(mach_ticks_to_monotonic_us(
            display_mach,
            now_mach,
            now_us,
            numer,
            denom,
        ))
    }
}

/// Inspect a `ScreenCaptureKit` `CMSampleBufferRef`'s `SCStreamFrameInfoStatus` attachment.
///
/// # Safety
/// `sample_buffer` must be a valid `CMSampleBufferRef` delivered by `SCStreamOutput`.
pub unsafe fn inspect_sc_frame_status(
    sample_buffer: ffi::CMSampleBufferRef,
) -> Option<ScFrameStatus> {
    if sample_buffer.is_null() {
        return None;
    }
    #[link(name = "ScreenCaptureKit", kind = "framework")]
    unsafe extern "C" {
        static SCStreamFrameInfoStatus: ffi::CFStringRef;
    }
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFNumberGetValue(
            number: ffi::CFNumberRef,
            the_type: ffi::CFIndex,
            value_ptr: *mut c_void,
        ) -> u8;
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
            return Err(MediaError::Unavailable(
                "ScreenCaptureKit stream stopped".into(),
            ));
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
    if cfg.width == 0
        || cfg.height == 0
        || !cfg.width.is_multiple_of(2)
        || !cfg.height.is_multiple_of(2)
    {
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

/// Captured live frame delivered by [`MacScreenCapturer`] (`ScreenCaptureKit` zero-copy `IOSurface`).
pub struct CapturedMacFrame {
    pub pixel_buffer: MacPixelBuffer,
    /// Monotonic source capture sequence counter (incremented on every non-idle SCK callback,
    /// before latest-wins slot overwrite, so overwrites surface cleanly in conservation checks).
    pub capture_seq: u64,
    /// True capture timestamp in the [`now_monotonic_us`] domain (`SCStreamFrameInfoDisplayTime`
    /// when available, falling back to callback ingress time).
    pub capture_ts_us: u64,
    /// True OS WindowServer display timestamp (`SCStreamFrameInfoDisplayTime` converted to
    /// [`now_monotonic_us`] domain).
    pub source_pts_us: u64,
    pub width: u32,
    pub height: u32,
}

/// Live capture telemetry counters for [`MacScreenCapturer`].
#[derive(Clone, Copy, Debug, Default)]
pub struct MacCaptureStats {
    pub frames_captured: u64,
    pub idle_frames_skipped: u64,
    pub frames_overwritten: u64,
    pub stopped: bool,
}

struct ScStreamSharedState {
    stopping: AtomicBool,
    stopped: AtomicBool,
    capture_seq: AtomicU64,
    frames_captured: AtomicU64,
    idle_frames_skipped: AtomicU64,
    frames_overwritten: AtomicU64,
    latest: Mutex<Option<CapturedMacFrame>>,
    last_complete: Mutex<Option<MacPixelBuffer>>,
    notify_cv: Condvar,
    stop_error: Mutex<Option<MediaError>>,
    stop_reason_ready: Condvar,
    virtual_display_terminated: Mutex<Option<Arc<AtomicBool>>>,
    on_frame: Mutex<Option<DisplayCallback>>,
}

impl ScStreamSharedState {
    fn is_virtual_display_terminated(&self) -> bool {
        self.virtual_display_terminated
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(|flag| flag.load(Ordering::Acquire)))
            .unwrap_or(false)
    }

    fn sync_virtual_display_termination(&self) {
        if !self.is_virtual_display_terminated() {
            return;
        }
        let mut slot = self
            .stop_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let set_reason = slot.is_none();
        if set_reason {
            *slot = Some(MediaError::Unavailable(
                "CGVirtualDisplay was terminated by WindowServer".into(),
            ));
        }
        let was_stopped = self.stopped.swap(true, Ordering::AcqRel);
        drop(slot);
        if set_reason || !was_stopped {
            self.stop_reason_ready.notify_all();
            self.notify_cv.notify_all();
        }
    }

    fn stop(&self, cause: MediaError) {
        let mut slot = self
            .stop_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !matches!(*slot, Some(MediaError::PermissionDenied(_))) {
            *slot = Some(cause);
        }
        self.stopped.store(true, Ordering::Release);
        self.stop_reason_ready.notify_all();
        self.notify_cv.notify_all();
    }

    fn new(on_frame: Option<DisplayCallback>) -> Self {
        Self {
            stopping: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            capture_seq: AtomicU64::new(0),
            frames_captured: AtomicU64::new(0),
            idle_frames_skipped: AtomicU64::new(0),
            frames_overwritten: AtomicU64::new(0),
            latest: Mutex::new(None),
            last_complete: Mutex::new(None),
            notify_cv: Condvar::new(),
            stop_error: Mutex::new(None),
            stop_reason_ready: Condvar::new(),
            virtual_display_terminated: Mutex::new(None),
            on_frame: Mutex::new(on_frame),
        }
    }
}

unsafe extern "C" fn sc_output_did_output_sample(
    this: *mut AnyObject,
    _cmd: Sel,
    _stream: *mut c_void,
    sample_buffer: ffi::CMSampleBufferRef,
    output_type: isize,
) {
    // SCStreamOutputTypeScreen == 0; ignore audio callbacks.
    if output_type != 0 || this.is_null() || sample_buffer.is_null() {
        return;
    }
    // SAFETY: `this` is a live `PluggedInScStreamOutput` whose `_state` ivar points to the
    // live `Arc<ScStreamSharedState>` until after `dispatch_sync_f` in Drop.
    let state_ptr = unsafe {
        let obj = &*this;
        let ivar = obj
            .class()
            .instance_variable(c"_state")
            .expect("_state ivar exists");
        *ivar.load::<*mut c_void>(obj)
    };
    if state_ptr.is_null() {
        return;
    }
    // SAFETY: Borrowed reference to live `ScStreamSharedState` owned by `MacScreenCapturer`.
    let state = unsafe { &*(state_ptr as *const ScStreamSharedState) };
    if state.stopping.load(Ordering::Relaxed) {
        return;
    }

    // SAFETY: `sample_buffer` is a valid `CMSampleBufferRef` for the duration of this callback.
    match unsafe { extract_sc_pixel_buffer(sample_buffer) } {
        Ok(Some(pb)) => {
            let now_us = now_monotonic_us();
            // SAFETY: `sample_buffer` is a valid `CMSampleBufferRef` for this callback's duration.
            let source_pts_us =
                unsafe { inspect_sc_display_time_us(sample_buffer, now_us) }.unwrap_or(now_us);
            let capture_seq = state.capture_seq.fetch_add(1, Ordering::Relaxed) + 1;
            let frame = CapturedMacFrame {
                width: pb.width(),
                height: pb.height(),
                pixel_buffer: pb.clone(),
                capture_seq,
                capture_ts_us: now_us,
                source_pts_us,
            };
            if let Ok(mut lc) = state.last_complete.lock() {
                *lc = Some(pb);
            }
            if let Ok(mut slot) = state.latest.lock() {
                if slot.is_some() {
                    state.frames_overwritten.fetch_add(1, Ordering::Relaxed);
                }
                *slot = Some(frame);
                state.frames_captured.fetch_add(1, Ordering::Relaxed);
                state.notify_cv.notify_one();
            }
            let wake = state
                .on_frame
                .lock()
                .ok()
                .and_then(|cb_guard| cb_guard.clone());
            if let Some(wake) = wake {
                wake();
            }
        }
        Ok(None) => {
            state.idle_frames_skipped.fetch_add(1, Ordering::Relaxed);
        }
        Err(_) => {
            // The output queue may beat the delegate. Fence frames immediately,
            // but let the delegate provide the authoritative NSError.
            state.stopped.store(true, Ordering::Release);
            state.notify_cv.notify_all();
        }
    }
}

unsafe fn sc_error(error: *mut c_void) -> MediaError {
    // SAFETY: ScreenCaptureKit supplies a borrowed NSError for this callback.
    let code = unsafe { error.cast::<AnyObject>().as_ref() }.map(|object| {
        // SAFETY: NSError.code returns NSInteger, pointer-sized on macOS.
        unsafe { objc2::msg_send![object, code] }
    });
    crate::decoder::screen_capture_stop(code, has_screen_capture_permission())
}

unsafe extern "C" fn sc_delegate_did_stop(
    this: *mut AnyObject,
    _cmd: Sel,
    _stream: *mut c_void,
    error: *mut c_void,
) {
    if this.is_null() {
        return;
    }
    // SAFETY: `this` is a live `PluggedInScStreamOutput` whose `_state` ivar points to `ScStreamSharedState`.
    let state_ptr = unsafe {
        let obj = &*this;
        let ivar = obj
            .class()
            .instance_variable(c"_state")
            .expect("_state ivar exists");
        *ivar.load::<*mut c_void>(obj)
    };
    if state_ptr.is_null() {
        return;
    }
    // SAFETY: Borrowed reference to live `ScStreamSharedState`.
    let state = unsafe { &*(state_ptr as *const ScStreamSharedState) };
    // SAFETY: The delegate receives a live NSError or nil.
    state.stop(unsafe { sc_error(error) });
}

unsafe extern "C" fn sc_output_dealloc(this: *mut AnyObject, _cmd: Sel) {
    if this.is_null() {
        return;
    }
    #[repr(C)]
    struct ObjcSuper {
        receiver: *mut c_void,
        super_class: *const c_void,
    }
    #[link(name = "objc", kind = "dylib")]
    unsafe extern "C" {
        fn sel_registerName(name: *const c_char) -> *mut c_void;
        fn objc_msgSendSuper();
    }
    // SAFETY: Reclaims the `Arc<ScStreamSharedState>` owned by this Obj-C instance exactly once
    // when Obj-C refcount hits 0 (after every GCD/SCK callback finishes), then invokes `[super dealloc]`.
    unsafe {
        let obj = &mut *this;
        let ivar = obj
            .class()
            .instance_variable(c"_state")
            .expect("_state ivar exists");
        let slot = ivar.load_mut::<*mut c_void>(obj);
        let state_ptr = *slot;
        *slot = ptr::null_mut();
        if !state_ptr.is_null() {
            drop(Arc::from_raw(state_ptr as *const ScStreamSharedState));
        }
        let super_cls = AnyClass::get(c"NSObject").expect("NSObject class");
        let mut sup = ObjcSuper {
            receiver: this.cast(),
            super_class: (super_cls as *const AnyClass).cast(),
        };
        let msg_super: unsafe extern "C" fn(*mut ObjcSuper, *mut c_void) =
            std::mem::transmute(objc_msgSendSuper as *const c_void);
        msg_super(&mut sup, sel_registerName(c"dealloc".as_ptr()));
    }
}

fn sc_output_class() -> &'static AnyClass {
    static CLS: OnceLock<&'static AnyClass> = OnceLock::new();
    CLS.get_or_init(|| {
        let super_cls = AnyClass::get(c"NSObject").expect("NSObject class");
        let mut builder =
            ClassBuilder::new(c"PluggedInScStreamOutput", super_cls).expect("unique Obj-C class");
        builder.add_ivar::<*mut c_void>(c"_state");
        // SAFETY: Method signatures match `SCStreamOutput`, `SCStreamDelegate`, and `NSObject::dealloc`.
        unsafe {
            builder.add_method(
                Sel::register(c"stream:didOutputSampleBuffer:ofType:"),
                sc_output_did_output_sample
                    as unsafe extern "C" fn(
                        *mut AnyObject,
                        Sel,
                        *mut c_void,
                        ffi::CMSampleBufferRef,
                        isize,
                    ),
            );
            builder.add_method(
                Sel::register(c"stream:didStopWithError:"),
                sc_delegate_did_stop
                    as unsafe extern "C" fn(*mut AnyObject, Sel, *mut c_void, *mut c_void),
            );
            builder.add_method(
                Sel::register(c"dealloc"),
                sc_output_dealloc as unsafe extern "C" fn(*mut AnyObject, Sel),
            );
        }
        builder.register()
    })
}

/// Full live macOS `ScreenCaptureKit` (`SCStream`) zero-copy `IOSurface` capturer.
///
/// Delivers latest-wins `420f`/`420v` `MacPixelBuffer`s directly from WindowServer while
/// skipping `SCFrameStatus::Idle` frames (`0.00 Mbps` on static screens). The Obj-C delegate
/// owns its own `Arc<ScStreamSharedState>` reclaimed in `dealloc`, preventing use-after-free
/// even if macOS delivers a late callback or `stopCapture` times out.
pub struct MacScreenCapturer {
    stream: *mut c_void,
    output_obj: *mut c_void,
    queue: *mut c_void,
    state: Arc<ScStreamSharedState>,
    cfg: MacCaptureConfig,
}

// SAFETY: Owns retained Obj-C `SCStream` + delegate + serial GCD queue; callbacks synchronize
// exclusively through `Arc<ScStreamSharedState>` and drain via `dispatch_sync_f` in `Drop`.
unsafe impl Send for MacScreenCapturer {}

impl MacScreenCapturer {
    /// Start a live `ScreenCaptureKit` `SCStream` targeting `cfg.display_id` (or main display).
    pub fn start(
        cfg: MacCaptureConfig,
        on_frame: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Result<Self, MediaError> {
        objc2::rc::autoreleasepool(|_| Self::start_inner(cfg, on_frame))
    }

    fn start_inner(
        cfg: MacCaptureConfig,
        on_frame: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Result<Self, MediaError> {
        let cfg = preflight_screen_capture(cfg)?;

        #[link(name = "CoreGraphics", kind = "framework")]
        unsafe extern "C" {
            fn CGMainDisplayID() -> u32;
            static kCGColorSpaceSRGB: ffi::CFStringRef;
        }
        #[link(name = "ScreenCaptureKit", kind = "framework")]
        unsafe extern "C" {}
        #[link(name = "Foundation", kind = "framework")]
        unsafe extern "C" {}
        #[link(name = "objc", kind = "dylib")]
        unsafe extern "C" {
            fn objc_getClass(name: *const c_char) -> *mut c_void;
            fn sel_registerName(name: *const c_char) -> *mut c_void;
            fn objc_msgSend();
        }
        unsafe extern "C" {
            fn dispatch_queue_create(label: *const c_char, attr: *const c_void) -> *mut c_void;
            fn dispatch_release(obj: *mut c_void);
        }

        // Ensure headless/CLI processes initialize a CoreGraphics connection before `SCShareableContent`.
        // SAFETY: Read-only CoreGraphics display ID query.
        let main_display_id = unsafe { CGMainDisplayID() };
        let target_display_id = cfg.display_id.unwrap_or(main_display_id);

        // SAFETY: Official ScreenCaptureKit + Foundation + libdispatch runtime calls with exact
        // arm64 integer widths (`usize` for width/height, `isize` for queueDepth/outputType, `u32`
        // for OSType pixelFormat, `bool` for showsCursor, `CMTime` by value).
        unsafe {
            let sel_alloc = sel_registerName(c"alloc".as_ptr());
            let sel_init = sel_registerName(c"init".as_ptr());
            let sel_retain = sel_registerName(c"retain".as_ptr());
            let sel_release = sel_registerName(c"release".as_ptr());

            let msg_0: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_void: unsafe extern "C" fn(*mut c_void, *mut c_void) =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_u32: unsafe extern "C" fn(*mut c_void, *mut c_void) -> u32 =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_usize: unsafe extern "C" fn(*mut c_void, *mut c_void) -> usize =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_idx: unsafe extern "C" fn(*mut c_void, *mut c_void, usize) -> *mut c_void =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_set_usize: unsafe extern "C" fn(*mut c_void, *mut c_void, usize) =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_set_isize: unsafe extern "C" fn(*mut c_void, *mut c_void, isize) =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_set_u32: unsafe extern "C" fn(*mut c_void, *mut c_void, u32) =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_set_bool: unsafe extern "C" fn(*mut c_void, *mut c_void, bool) =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_set_ptr: unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_void) =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_set_cmtime: unsafe extern "C" fn(*mut c_void, *mut c_void, ffi::CMTime) =
                std::mem::transmute(objc_msgSend as *const c_void);

            let cls_content = objc_getClass(c"SCShareableContent".as_ptr());
            let cls_filter = objc_getClass(c"SCContentFilter".as_ptr());
            let cls_sc_cfg = objc_getClass(c"SCStreamConfiguration".as_ptr());
            let cls_stream = objc_getClass(c"SCStream".as_ptr());
            let cls_array = objc_getClass(c"NSArray".as_ptr());
            if cls_content.is_null()
                || cls_filter.is_null()
                || cls_sc_cfg.is_null()
                || cls_stream.is_null()
                || cls_array.is_null()
            {
                return Err(MediaError::Unavailable(
                    "ScreenCaptureKit runtime classes unavailable".into(),
                ));
            }

            // Retry up to ~1s so a freshly attached `MacVirtualDisplay` appears in `SCShareableContent`.
            let deadline = Instant::now() + Duration::from_millis(1200);
            let sc_display: *mut c_void = loop {
                let (tx, rx) = mpsc::sync_channel::<Result<usize, MediaError>>(1);
                let block = RcBlock::new(move |content: *mut c_void, error: *mut c_void| {
                    if !error.is_null() || content.is_null() {
                        let _ = tx.send(Err(sc_error(error)));
                        return;
                    }
                    let displays = msg_0(content, sel_registerName(c"displays".as_ptr()));
                    let count = if displays.is_null() {
                        0
                    } else {
                        msg_usize(displays, sel_registerName(c"count".as_ptr()))
                    };
                    let mut chosen: *mut c_void = ptr::null_mut();
                    for idx in 0..count {
                        let d =
                            msg_idx(displays, sel_registerName(c"objectAtIndex:".as_ptr()), idx);
                        if d.is_null() {
                            continue;
                        }
                        let did = msg_u32(d, sel_registerName(c"displayID".as_ptr()));
                        if did == target_display_id {
                            chosen = d;
                            break;
                        }
                        if chosen.is_null() && cfg.display_id.is_none() {
                            chosen = d;
                        }
                    }
                    if !chosen.is_null() {
                        let _ = msg_0(chosen, sel_retain);
                    }
                    if tx.send(Ok(chosen as usize)).is_err() && !chosen.is_null() {
                        msg_void(chosen, sel_release);
                    }
                });

                let msg_get_content: unsafe extern "C" fn(
                    *mut c_void,
                    *mut c_void,
                    bool,
                    bool,
                    *const c_void,
                ) = std::mem::transmute(objc_msgSend as *const c_void);
                msg_get_content(
                    cls_content,
                    sel_registerName(
                        c"getShareableContentExcludingDesktopWindows:onScreenWindowsOnly:completionHandler:"
                            .as_ptr(),
                    ),
                    // We only enumerate `displays` (`initWithDisplay:excludingWindows:[]` is
                    // unaffected), so excluding desktop windows avoids extra WindowServer work.
                    true,
                    true,
                    (&*block as *const block2::Block<_>).cast::<c_void>(),
                );

                match rx.recv_timeout(Duration::from_secs(5)) {
                    Ok(Ok(ptr_val)) if ptr_val != 0 => {
                        break ptr_val as *mut c_void;
                    }
                    Ok(Ok(_)) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(40));
                    }
                    Ok(Ok(_)) => {
                        return Err(MediaError::Unavailable(format!(
                            "SCDisplay not found for display_id={target_display_id}"
                        )));
                    }
                    Ok(Err(e)) => return Err(e),
                    Err(_) => {
                        return Err(MediaError::Unavailable(
                            "SCShareableContent timed out after 5s".into(),
                        ));
                    }
                }
            };

            let empty_arr = msg_0(cls_array, sel_registerName(c"array".as_ptr()));
            let msg_init_filter: unsafe extern "C" fn(
                *mut c_void,
                *mut c_void,
                *mut c_void,
                *mut c_void,
            ) -> *mut c_void = std::mem::transmute(objc_msgSend as *const c_void);
            let filter = msg_init_filter(
                msg_0(cls_filter, sel_alloc),
                sel_registerName(c"initWithDisplay:excludingWindows:".as_ptr()),
                sc_display,
                empty_arr,
            );
            msg_void(sc_display, sel_release);
            if filter.is_null() {
                return Err(MediaError::Unavailable(
                    "SCContentFilter initWithDisplay failed".into(),
                ));
            }

            let sc_cfg = msg_0(msg_0(cls_sc_cfg, sel_alloc), sel_init);
            let pix_fmt = crate::apple::codec::cv_pixel_format_for(cfg.pixel_format, cfg.matrix);
            msg_set_usize(
                sc_cfg,
                sel_registerName(c"setWidth:".as_ptr()),
                cfg.width as usize,
            );
            msg_set_usize(
                sc_cfg,
                sel_registerName(c"setHeight:".as_ptr()),
                cfg.height as usize,
            );
            msg_set_u32(
                sc_cfg,
                sel_registerName(c"setPixelFormat:".as_ptr()),
                pix_fmt,
            );
            msg_set_bool(
                sc_cfg,
                sel_registerName(c"setShowsCursor:".as_ptr()),
                cfg.shows_cursor,
            );
            msg_set_isize(
                sc_cfg,
                sel_registerName(c"setQueueDepth:".as_ptr()),
                cfg.queue_depth.clamp(3, 8) as isize,
            );
            msg_set_cmtime(
                sc_cfg,
                sel_registerName(c"setMinimumFrameInterval:".as_ptr()),
                ffi::CMTime::new(1, cfg.fps.clamp(1, 120) as i32),
            );
            msg_set_ptr(
                sc_cfg,
                sel_registerName(c"setColorMatrix:".as_ptr()),
                ffi::kCVImageBufferYCbCrMatrix_ITU_R_709_2,
            );
            msg_set_ptr(
                sc_cfg,
                sel_registerName(c"setColorSpaceName:".as_ptr()),
                kCGColorSpaceSRGB,
            );

            let state = Arc::new(ScStreamSharedState::new(on_frame));
            let state_raw = Arc::into_raw(Arc::clone(&state));

            let out_cls = sc_output_class();
            let output_obj = msg_0(
                msg_0((out_cls as *const AnyClass).cast_mut().cast(), sel_alloc),
                sel_init,
            );
            let ivar = out_cls
                .instance_variable(c"_state")
                .expect("_state ivar exists");
            *ivar.load_mut::<*mut c_void>(&mut *output_obj.cast::<AnyObject>()) =
                state_raw as *mut c_void;

            let msg_init_stream: unsafe extern "C" fn(
                *mut c_void,
                *mut c_void,
                *mut c_void,
                *mut c_void,
                *mut c_void,
            ) -> *mut c_void = std::mem::transmute(objc_msgSend as *const c_void);
            let stream = msg_init_stream(
                msg_0(cls_stream, sel_alloc),
                sel_registerName(c"initWithFilter:configuration:delegate:".as_ptr()),
                filter,
                sc_cfg,
                output_obj,
            );
            msg_void(filter, sel_release);
            msg_void(sc_cfg, sel_release);
            if stream.is_null() {
                msg_void(output_obj, sel_release);
                return Err(MediaError::Unavailable("SCStream init failed".into()));
            }

            let queue =
                dispatch_queue_create(c"com.fairlycertain.pluggedin.sck".as_ptr(), ptr::null());
            let mut ns_err: *mut c_void = ptr::null_mut();
            let msg_add_out: unsafe extern "C" fn(
                *mut c_void,
                *mut c_void,
                *mut c_void,
                isize,
                *mut c_void,
                *mut *mut c_void,
            ) -> bool = std::mem::transmute(objc_msgSend as *const c_void);
            let added = msg_add_out(
                stream,
                sel_registerName(c"addStreamOutput:type:sampleHandlerQueue:error:".as_ptr()),
                output_obj,
                0, // SCStreamOutputTypeScreen
                queue,
                &mut ns_err,
            );
            if !added {
                dispatch_release(queue);
                msg_void(stream, sel_release);
                msg_void(output_obj, sel_release);
                return Err(MediaError::Unavailable(
                    "SCStream addStreamOutput failed".into(),
                ));
            }

            let (start_tx, start_rx) = mpsc::sync_channel::<Result<(), MediaError>>(1);
            let start_block = RcBlock::new(move |err: *mut c_void| {
                if err.is_null() {
                    let _ = start_tx.send(Ok(()));
                } else {
                    let _ = start_tx.send(Err(sc_error(err)));
                }
            });
            let msg_start: unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_void) =
                std::mem::transmute(objc_msgSend as *const c_void);
            msg_start(
                stream,
                sel_registerName(c"startCaptureWithCompletionHandler:".as_ptr()),
                (&*start_block as *const block2::Block<_>).cast::<c_void>(),
            );

            match start_rx.recv_timeout(Duration::from_secs(5)) {
                Ok(Ok(())) => Ok(Self {
                    stream,
                    output_obj,
                    queue,
                    state,
                    cfg,
                }),
                Ok(Err(e)) => {
                    // `output_obj`'s `dealloc` owns `state_raw`; releasing `stream` + `output_obj`
                    // after setting `stopping` guarantees zero UAF even if a late callback fires.
                    let capturer = Self {
                        stream,
                        output_obj,
                        queue,
                        state,
                        cfg,
                    };
                    drop(capturer);
                    Err(e)
                }
                Err(_) => {
                    let capturer = Self {
                        stream,
                        output_obj,
                        queue,
                        state,
                        cfg,
                    };
                    drop(capturer);
                    Err(MediaError::Unavailable(
                        "SCStream startCapture timed out after 5s".into(),
                    ))
                }
            }
        }
    }

    /// Link a [`MacVirtualDisplay`] to this capturer's health path so an unexpected
    /// WindowServer termination wakes [`Self::recv_timeout`] immediately and surfaces via
    /// [`Self::stop_cause`] as a recoverable `MediaError::Unavailable`.
    pub fn attach_virtual_display(&self, display: &MacVirtualDisplay) {
        if let Ok(mut guard) = self.state.virtual_display_terminated.lock() {
            *guard = Some(display.termination_signal());
        }
        let weak_state = Arc::downgrade(&self.state);
        display.set_termination_callback(Some(Arc::new(move || {
            if let Some(state) = weak_state.upgrade() {
                state.stop(MediaError::Unavailable(
                    "CGVirtualDisplay was terminated by WindowServer".into(),
                ));
            }
        })));
        self.state.sync_virtual_display_termination();
    }

    /// Take the latest captured zero-copy `IOSurface` frame (non-blocking, latest-wins).
    pub fn try_recv(&self) -> Option<CapturedMacFrame> {
        self.state.sync_virtual_display_termination();
        if self.state.is_virtual_display_terminated() {
            return None;
        }
        self.state.latest.lock().ok()?.take()
    }

    /// Wait up to `timeout` for the next non-idle captured frame (spurious-wakeup safe).
    pub fn recv_timeout(&self, timeout: Duration) -> Option<CapturedMacFrame> {
        let deadline = Instant::now() + timeout;
        let mut guard = self.state.latest.lock().ok()?;
        loop {
            self.state.sync_virtual_display_termination();
            if self.state.is_virtual_display_terminated() {
                return None;
            }
            if let Some(frame) = guard.take() {
                return Some(frame);
            }
            if self.state.stopped.load(Ordering::Acquire) {
                return None;
            }
            let rem = deadline.checked_duration_since(Instant::now())?;
            let (next_guard, res) = self.state.notify_cv.wait_timeout(guard, rem).ok()?;
            guard = next_guard;
            if res.timed_out() {
                self.state.sync_virtual_display_termination();
                if self.state.is_virtual_display_terminated() {
                    return None;
                }
                return guard.take();
            }
        }
    }

    /// Clone the last complete `MacPixelBuffer` so a late joiner or IDR request can re-encode
    /// immediately even while the screen is static (`SCFrameStatus::Idle`).
    pub fn last_complete_frame(&self) -> Option<MacPixelBuffer> {
        self.state.last_complete.lock().ok()?.clone()
    }

    pub fn stats(&self) -> MacCaptureStats {
        MacCaptureStats {
            frames_captured: self.state.frames_captured.load(Ordering::Relaxed),
            idle_frames_skipped: self.state.idle_frames_skipped.load(Ordering::Relaxed),
            frames_overwritten: self.state.frames_overwritten.load(Ordering::Relaxed),
            stopped: self.state.stopped.load(Ordering::Acquire)
                || self.state.is_virtual_display_terminated(),
        }
    }

    /// Cumulative number of captured frames overwritten in the latest-wins slot before the
    /// encoder thread could dequeue them (pre-`frame_id` drops).
    pub fn frames_overwritten(&self) -> u64 {
        self.state.frames_overwritten.load(Ordering::Relaxed)
    }

    pub fn config(&self) -> MacCaptureConfig {
        self.cfg
    }

    /// Returns the last ScreenCaptureKit stop error message if the stream stopped abnormally.
    pub fn stop_error(&self) -> Option<String> {
        self.stop_cause().map(|cause| cause.to_string())
    }

    /// Check before consuming a queued frame, including a cached idle refresh.
    pub fn stop_cause(&self) -> Option<MediaError> {
        self.state.sync_virtual_display_termination();
        if !self.state.stopped.load(Ordering::Acquire) {
            return None;
        }
        let guard = self
            .state
            .stop_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Never block a delegate callback. Wait only on the capture consumer,
        // and fail closed if a bare Stopped sample has no matching delegate.
        let (guard, _) = self
            .state
            .stop_reason_ready
            .wait_timeout_while(guard, Duration::from_millis(40), |reason| reason.is_none())
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let authorised = has_screen_capture_permission();
        Some(match guard.as_ref() {
            Some(MediaError::Unavailable(reason)) if authorised => {
                MediaError::Unavailable(reason.clone())
            }
            Some(MediaError::PermissionDenied(reason)) => {
                MediaError::PermissionDenied(reason.clone())
            }
            _ => crate::decoder::screen_capture_stop(None, authorised),
        })
    }
}

impl Drop for MacScreenCapturer {
    fn drop(&mut self) {
        self.state.stopping.store(true, Ordering::SeqCst);

        #[link(name = "objc", kind = "dylib")]
        unsafe extern "C" {
            fn sel_registerName(name: *const c_char) -> *mut c_void;
            fn objc_msgSend();
        }
        unsafe extern "C" {
            fn dispatch_release(obj: *mut c_void);
        }

        objc2::rc::autoreleasepool(|_| {
            // SAFETY: Stop the stream, remove output, and release our retained Obj-C + dispatch
            // handles. `output_obj`'s `dealloc` reclaims the `Arc<ScStreamSharedState>` only once
            // SCK/GCD drop their final reference — zero UAF and zero deadlock even if dropped from
            // inside `on_frame`.
            unsafe {
                let sel_release = sel_registerName(c"release".as_ptr());
                let msg_void: unsafe extern "C" fn(*mut c_void, *mut c_void) =
                    std::mem::transmute(objc_msgSend as *const c_void);

                if !self.stream.is_null() {
                    let (stop_tx, stop_rx) = mpsc::sync_channel::<()>(1);
                    let stop_block = RcBlock::new(move |_err: *mut c_void| {
                        let _ = stop_tx.send(());
                    });
                    let msg_stop: unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_void) =
                        std::mem::transmute(objc_msgSend as *const c_void);
                    msg_stop(
                        self.stream,
                        sel_registerName(c"stopCaptureWithCompletionHandler:".as_ptr()),
                        (&*stop_block as *const block2::Block<_>).cast::<c_void>(),
                    );
                    let _ = stop_rx.recv_timeout(Duration::from_secs(2));

                    let mut ns_err: *mut c_void = ptr::null_mut();
                    let msg_rem: unsafe extern "C" fn(
                        *mut c_void,
                        *mut c_void,
                        *mut c_void,
                        isize,
                        *mut *mut c_void,
                    ) -> bool = std::mem::transmute(objc_msgSend as *const c_void);
                    let _ = msg_rem(
                        self.stream,
                        sel_registerName(c"removeStreamOutput:type:error:".as_ptr()),
                        self.output_obj,
                        0,
                        &mut ns_err,
                    );
                }

                if !self.queue.is_null() {
                    dispatch_release(self.queue);
                }
                if !self.stream.is_null() {
                    msg_void(self.stream, sel_release);
                }
                if !self.output_obj.is_null() {
                    msg_void(self.output_obj, sel_release);
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delegate_stop_is_terminal_even_if_an_interruption_arrives_later() {
        let state = ScStreamSharedState::new(None);
        state.stop(crate::decoder::screen_capture_stop(Some(-3817), true));
        state.stop(crate::decoder::screen_capture_stop(Some(-3811), true));
        assert!(state.stopped.load(Ordering::Acquire));
        let error = state.stop_error.lock().expect("stop cause");
        assert!(
            matches!(error.as_ref(), Some(MediaError::PermissionDenied(reason)) if reason.contains("-3817"))
        );
    }

    #[test]
    fn virtual_display_termination_surfaces_as_recoverable_unavailable_error() {
        let state = ScStreamSharedState::new(None);
        let terminated = Arc::new(AtomicBool::new(false));
        *state
            .virtual_display_terminated
            .lock()
            .expect("vdisp term lock") = Some(Arc::clone(&terminated));
        assert!(!state.is_virtual_display_terminated());
        state.sync_virtual_display_termination();
        assert!(!state.stopped.load(Ordering::Acquire));

        terminated.store(true, Ordering::Release);
        assert!(state.is_virtual_display_terminated());
        state.sync_virtual_display_termination();
        assert!(state.stopped.load(Ordering::Acquire));
        let error = state.stop_error.lock().expect("stop cause");
        assert!(
            matches!(error.as_ref(), Some(MediaError::Unavailable(reason)) if reason.contains("terminated"))
        );
    }

    #[test]
    fn virtual_display_termination_does_not_overwrite_permission_denied() {
        let state = ScStreamSharedState::new(None);
        let terminated = Arc::new(AtomicBool::new(true));
        *state
            .virtual_display_terminated
            .lock()
            .expect("vdisp term lock") = Some(terminated);
        state.stop(crate::decoder::screen_capture_stop(Some(-3817), true));
        state.sync_virtual_display_termination();
        let error = state.stop_error.lock().expect("stop cause");
        assert!(matches!(
            error.as_ref(),
            Some(MediaError::PermissionDenied(_))
        ));
    }

    #[test]
    fn macos_cg_virtual_display_creates_and_detaches_cleanly() {
        let before = online_display_ids();
        let mut slot = Some(
            MacVirtualDisplay::new(VirtualDisplayConfig {
                width: 1920,
                height: 1080,
                refresh_hz: 60.0,
                hi_dpi: true,
                name: "Plugged-In Test Virtual Display".into(),
                serial_num: 0x5049_9999,
            })
            .expect("create headless CGVirtualDisplay on macOS"),
        );

        let id = slot.as_ref().expect("vdisp").display_id();
        assert_ne!(
            id, 0,
            "virtual display must get a non-zero CGDirectDisplayID"
        );
        assert!(!slot.as_ref().expect("vdisp").is_terminated());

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

        // Live resize keeps the same CGDirectDisplayID in place via apply_settings.
        let update = MacVirtualDisplay::reconfigure_in_place_or_recreate(
            &mut slot,
            VirtualDisplayConfig {
                width: 2560,
                height: 1440,
                refresh_hz: 60.0,
                hi_dpi: true,
                name: "Plugged-In Test Virtual Display".into(),
                serial_num: 0x5049_9999,
            },
        )
        .expect("in-place resize of live CGVirtualDisplay");
        assert_eq!(
            update,
            VirtualDisplayUpdate::ReusedInPlace { display_id: id }
        );
        assert!(update.reused_in_place());
        assert_eq!(update.display_id(), id);

        drop(slot);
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

    #[test]
    fn sc_capturer_respects_tcc_or_captures_cleanly() {
        let res = MacScreenCapturer::start(MacCaptureConfig::default(), None);
        if has_screen_capture_permission() {
            let cap = res.expect("start SCStream when Screen Recording TCC is granted");
            let _ = cap.recv_timeout(Duration::from_millis(500));
            drop(cap);
        } else {
            assert!(matches!(res, Err(MediaError::PermissionDenied(_))));
        }
    }

    #[test]
    fn mach_ticks_conversion_maps_apple_silicon_24mhz_and_1ghz_timebases() {
        // Apple Silicon timebase: numer = 125, denom = 3 (~41.6667 ns/tick, 24 MHz).
        // 24_000 ticks == 1_000 us == 1 ms.
        let now_mach = 10_000_000u64;
        let now_us = 500_000u64;
        let past_2ms_mach = now_mach - 48_000;
        let converted = mach_ticks_to_monotonic_us(past_2ms_mach, now_mach, now_us, 125, 3);
        assert_eq!(converted, now_us - 2_000);

        // Intel 1 GHz timebase: numer = 1, denom = 1 (1 ns/tick).
        let past_3ms_ns = now_mach - 3_000_000;
        let converted_x86 = mach_ticks_to_monotonic_us(past_3ms_ns, now_mach, now_us, 1, 1);
        assert_eq!(converted_x86, now_us - 3_000);

        // Zero timestamp falls back safely to now_us.
        assert_eq!(
            mach_ticks_to_monotonic_us(0, now_mach, now_us, 125, 3),
            now_us
        );
    }

    #[test]
    fn sc_pixel_format_maps_p010_and_nv12_for_full_and_video_ranges() {
        assert_eq!(
            crate::apple::codec::cv_pixel_format_for(PixelFormat::P010, ColorMatrix::Bt709Full),
            ffi::kCVPixelFormatType_420YpCbCr10BiPlanarFullRange
        );
        assert_eq!(
            crate::apple::codec::cv_pixel_format_for(PixelFormat::P010, ColorMatrix::Bt709Video),
            ffi::kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange
        );
        assert_eq!(
            crate::apple::codec::cv_pixel_format_for(PixelFormat::Nv12, ColorMatrix::Bt709Full),
            ffi::kCVPixelFormatType_420YpCbCr8BiPlanarFullRange
        );
        assert_eq!(
            crate::apple::codec::cv_pixel_format_for(PixelFormat::Nv12, ColorMatrix::Bt709Video),
            ffi::kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange
        );
        assert_eq!(
            crate::apple::codec::cv_pixel_format_for(PixelFormat::P422_10, ColorMatrix::Bt709Full),
            ffi::kCVPixelFormatType_422YpCbCr10BiPlanarFullRange
        );
        assert_eq!(
            crate::apple::codec::cv_pixel_format_for(PixelFormat::P422_10, ColorMatrix::Bt709Video),
            ffi::kCVPixelFormatType_422YpCbCr10BiPlanarVideoRange
        );
        assert_eq!(
            crate::apple::codec::cv_pixel_format_for(PixelFormat::P444_8, ColorMatrix::Bt709Full),
            ffi::kCVPixelFormatType_444YpCbCr8BiPlanarFullRange
        );
        assert_eq!(
            crate::apple::codec::cv_pixel_format_for(PixelFormat::P444_8, ColorMatrix::Bt709Video),
            ffi::kCVPixelFormatType_444YpCbCr8BiPlanarVideoRange
        );
    }
}
