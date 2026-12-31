//! Minimal, clean-room FFI bindings to Apple Quartz (`CoreGraphics`), `CoreFoundation`,
//! and `ApplicationServices` derived strictly from Apple's official SDK headers.

#![allow(non_camel_case_types, non_upper_case_globals, dead_code)]

use std::ffi::{CString, c_void};

pub type CFTypeRef = *const c_void;
pub type CFAllocatorRef = *const c_void;
pub type CFMachPortRef = *mut c_void;
pub type CFRunLoopSourceRef = *mut c_void;
pub type CFRunLoopRef = *mut c_void;
pub type CFStringRef = *const c_void;

pub type CGEventRef = *mut c_void;
pub type CGEventSourceRef = *mut c_void;
pub type CGEventTapProxy = *mut c_void;
pub type CGDirectDisplayID = u32;
pub type CGError = i32;
pub type CGKeyCode = u16;
pub type CGEventFlags = u64;
pub type CGEventMask = u64;
pub type CGDisplayModeRef = *mut c_void;

/// Raw CoreFoundation pointer type that can be null-checked and passed to `CFRelease`.
pub trait CfPointer: Copy {
    fn is_null_ptr(self) -> bool;
    fn as_cf_type_ref(self) -> CFTypeRef;
}

impl CfPointer for CFTypeRef {
    fn is_null_ptr(self) -> bool {
        self.is_null()
    }

    fn as_cf_type_ref(self) -> CFTypeRef {
        self
    }
}

/// Owned CoreFoundation object (`Create`/`Copy` +1 reference), `CFRelease`d on drop.
pub struct CfOwned<T: CfPointer>(pub T);

impl<T: CfPointer> CfOwned<T> {
    /// Wrap a +1 owned CoreFoundation pointer, returning `None` when it is null.
    ///
    /// # Safety
    ///
    /// If `ptr` is non-null, it must be a +1 owned CoreFoundation object that is not
    /// aliased by another owner; this wrapper releases it on drop.
    pub unsafe fn new(ptr: T) -> Option<Self> {
        if ptr.is_null_ptr() {
            None
        } else {
            Some(Self(ptr))
        }
    }
}

impl<T: CfPointer> Drop for CfOwned<T> {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a non-null CF object we own via a `Create`/`Copy` call.
        unsafe { CFRelease(self.0.as_cf_type_ref()) };
    }
}

/// Owned `CFStringRef` created from UTF-8, released on drop.
pub struct CfString(CfOwned<CFStringRef>);

impl CfString {
    /// Create a UTF-8 `CFString` from `s` (interior NUL bytes stripped), or `None` on failure.
    pub fn new(s: &str) -> Option<Self> {
        let c = CString::new(s.replace('\0', "")).ok()?;
        // SAFETY: `c` is a valid NUL-terminated UTF-8 C string for the duration of the call.
        let r = unsafe {
            CFStringCreateWithCString(std::ptr::null(), c.as_ptr(), kCFStringEncodingUTF8)
        };
        // SAFETY: `CFStringCreateWithCString` returns a +1 owned CFString (or null) with no
        // other owner.
        unsafe { CfOwned::new(r) }.map(Self)
    }

    /// Borrow the underlying `CFStringRef`.
    pub fn as_raw(&self) -> CFStringRef {
        self.0.0
    }
}

/// Owned `CGDisplayModeRef` (+1 from `CGDisplayCopyDisplayMode`), released on drop.
pub struct CgDisplayMode(pub CGDisplayModeRef);

impl CgDisplayMode {
    /// Wrap a +1 display mode, returning `None` when it is null.
    ///
    /// # Safety
    ///
    /// If `ptr` is non-null, it must be a +1 owned `CGDisplayModeRef` not aliased by another
    /// owner; this wrapper releases it on drop.
    pub unsafe fn new(ptr: CGDisplayModeRef) -> Option<Self> {
        if ptr.is_null() { None } else { Some(Self(ptr)) }
    }
}

impl Drop for CgDisplayMode {
    fn drop(&mut self) {
        // SAFETY: `CGDisplayModeRelease` accepts the mode we own from `CGDisplayCopyDisplayMode`.
        unsafe { CGDisplayModeRelease(self.0) };
    }
}

/// Owned `CFMachPortRef` (+1 from `CGEventTapCreate`), invalidated and released on drop.
pub struct CfMachPort(CFMachPortRef);

impl CfMachPort {
    /// Wrap a +1 event tap port, returning `None` when it is null.
    ///
    /// # Safety
    ///
    /// If `ptr` is non-null, it must be a +1 owned `CFMachPortRef` not aliased by another
    /// owner; this wrapper invalidates and releases it on drop.
    pub unsafe fn new(ptr: CFMachPortRef) -> Option<Self> {
        if ptr.is_null() { None } else { Some(Self(ptr)) }
    }

    /// Borrow the underlying `CFMachPortRef`.
    pub fn as_raw(&self) -> CFMachPortRef {
        self.0
    }

    /// Invalidate the port so it stops delivering events (drop invalidates again, harmlessly).
    pub fn invalidate(&self) {
        // SAFETY: `self.0` is a non-null `CFMachPortRef` owned by this wrapper.
        unsafe { CFMachPortInvalidate(self.0) };
    }
}

impl Drop for CfMachPort {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a non-null `CFMachPortRef` we own via `CGEventTapCreate`.
        unsafe {
            CFMachPortInvalidate(self.0);
            CFRelease(self.0.cast());
        }
    }
}

/// Owned `CFRunLoopSourceRef` (+1 from `CFMachPortCreateRunLoopSource`), released on drop.
pub struct CfRunLoopSource(CFRunLoopSourceRef);

impl CfRunLoopSource {
    /// Wrap a +1 run-loop source, returning `None` when it is null.
    ///
    /// # Safety
    ///
    /// If `ptr` is non-null, it must be a +1 owned `CFRunLoopSourceRef` not aliased by another
    /// owner; this wrapper releases it on drop.
    pub unsafe fn new(ptr: CFRunLoopSourceRef) -> Option<Self> {
        if ptr.is_null() { None } else { Some(Self(ptr)) }
    }

    /// Borrow the underlying `CFRunLoopSourceRef`.
    pub fn as_raw(&self) -> CFRunLoopSourceRef {
        self.0
    }
}

impl Drop for CfRunLoopSource {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a non-null CF object we own via `CFMachPortCreateRunLoopSource`.
        unsafe { CFRelease(self.0.cast()) };
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct CGPoint {
    pub x: f64,
    pub y: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct CGSize {
    pub width: f64,
    pub height: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct CGRect {
    pub origin: CGPoint,
    pub size: CGSize,
}

pub type CGEventTapCallBack = unsafe extern "C" fn(
    proxy: CGEventTapProxy,
    event_type: u32,
    event: CGEventRef,
    user_info: *mut c_void,
) -> CGEventRef;

// CGEventTapLocation / Placement / Options
pub const kCGHIDEventTap: u32 = 0;
pub const kCGHeadInsertEventTap: u32 = 0;
pub const kCGEventTapOptionDefault: u32 = 0;

// CGEventSourceStateID
pub const kCGEventSourceStateHIDSystemState: i32 = 1;

// CGEventType
pub const kCGEventLeftMouseDown: u32 = 1;
pub const kCGEventLeftMouseUp: u32 = 2;
pub const kCGEventRightMouseDown: u32 = 3;
pub const kCGEventRightMouseUp: u32 = 4;
pub const kCGEventMouseMoved: u32 = 5;
pub const kCGEventLeftMouseDragged: u32 = 6;
pub const kCGEventRightMouseDragged: u32 = 7;
pub const kCGEventKeyDown: u32 = 10;
pub const kCGEventKeyUp: u32 = 11;
pub const kCGEventFlagsChanged: u32 = 12;
pub const kCGEventScrollWheel: u32 = 22;
pub const kCGEventOtherMouseDown: u32 = 25;
pub const kCGEventOtherMouseUp: u32 = 26;
pub const kCGEventOtherMouseDragged: u32 = 27;
pub const kCGEventTapDisabledByTimeout: u32 = 0xFFFF_FFFE;
pub const kCGEventTapDisabledByUserInput: u32 = 0xFFFF_FFFF;

// CGMouseButton
pub const kCGMouseButtonLeft: u32 = 0;
pub const kCGMouseButtonRight: u32 = 1;
pub const kCGMouseButtonCenter: u32 = 2;

// CGScrollEventUnit
pub const kCGScrollEventUnitPixel: u32 = 0;
pub const kCGScrollEventUnitLine: u32 = 1;

// CGEventField
pub const kCGMouseEventNumber: u32 = 0;
pub const kCGMouseEventClickState: u32 = 1;
pub const kCGMouseEventButtonNumber: u32 = 3;
pub const kCGMouseEventDeltaX: u32 = 4;
pub const kCGMouseEventDeltaY: u32 = 5;
pub const kCGKeyboardEventKeycode: u32 = 9;
pub const kCGScrollWheelEventDeltaAxis1: u32 = 11;
pub const kCGScrollWheelEventDeltaAxis2: u32 = 12;
pub const kCGScrollWheelEventIsContinuous: u32 = 88;
pub const kCGScrollWheelEventPointDeltaAxis1: u32 = 96;
pub const kCGScrollWheelEventPointDeltaAxis2: u32 = 97;
pub const kCGScrollWheelEventScrollPhase: u32 = 99;
pub const kCGScrollWheelEventMomentumPhase: u32 = 123;
pub const kCGEventSourceUserData: u32 = 42;

// CGScrollPhase (CF_OPTIONS bitmask from <CoreGraphics/CGEventTypes.h>)
pub const kCGScrollPhaseBegan: i64 = 1;
pub const kCGScrollPhaseChanged: i64 = 2;
pub const kCGScrollPhaseEnded: i64 = 4;
pub const kCGScrollPhaseCancelled: i64 = 8;
pub const kCGScrollPhaseMayBegin: i64 = 128;

// CGMomentumScrollPhase (<CoreGraphics/CGEventTypes.h>)
pub const kCGMomentumScrollPhaseNone: i64 = 0;
pub const kCGMomentumScrollPhaseBegin: i64 = 1;
pub const kCGMomentumScrollPhaseContinue: i64 = 2;
pub const kCGMomentumScrollPhaseEnd: i64 = 3;

// CGEventFlags (device-independent + device-dependent left/right masks from IOLLEvent.h)
pub const kCGEventFlagMaskAlphaShift: u64 = 0x0001_0000;
pub const kCGEventFlagMaskShift: u64 = 0x0002_0000;
pub const kCGEventFlagMaskControl: u64 = 0x0004_0000;
pub const kCGEventFlagMaskAlternate: u64 = 0x0008_0000;
pub const kCGEventFlagMaskCommand: u64 = 0x0010_0000;

pub const NX_DEVICELCTLKEYMASK: u64 = 0x0000_0001;
pub const NX_DEVICELSHIFTKEYMASK: u64 = 0x0000_0002;
pub const NX_DEVICERSHIFTKEYMASK: u64 = 0x0000_0004;
pub const NX_DEVICELCMDKEYMASK: u64 = 0x0000_0008;
pub const NX_DEVICERCMDKEYMASK: u64 = 0x0000_0010;
pub const NX_DEVICELALTKEYMASK: u64 = 0x0000_0020;
pub const NX_DEVICERALTKEYMASK: u64 = 0x0000_0040;
pub const NX_DEVICERCTLKEYMASK: u64 = 0x0000_2000;

pub type CGDisplayReconfigurationCallBack =
    unsafe extern "C" fn(display: CGDirectDisplayID, flags: u32, user_info: *mut c_void);

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    pub fn CGMainDisplayID() -> CGDirectDisplayID;
    /// Apple `<CoreGraphics/CGDisplayConfiguration.h>`: non-zero when the display is asleep.
    pub fn CGDisplayIsAsleep(display: CGDirectDisplayID) -> u32;
    /// Apple `<CoreGraphics/CGSession.h>`: +1 `CFDictionaryRef` describing the current GUI
    /// login session, or null when the caller has no window-server session.
    pub fn CGSessionCopyCurrentDictionary() -> CFTypeRef;
    pub fn CGGetOnlineDisplayList(
        max_displays: u32,
        online_displays: *mut CGDirectDisplayID,
        display_count: *mut u32,
    ) -> CGError;
    pub fn CGDisplayBounds(display: CGDirectDisplayID) -> CGRect;
    /// Apple `<CoreGraphics/CGDirectDisplay.h>`: EDID vendor number for `display`.
    pub fn CGDisplayVendorNumber(display: CGDirectDisplayID) -> u32;
    /// Apple `<CoreGraphics/CGDirectDisplay.h>`: EDID model/product number for `display`.
    pub fn CGDisplayModelNumber(display: CGDirectDisplayID) -> u32;
    /// Apple `<CoreGraphics/CGDisplayConfiguration.h>`: clockwise rotation in degrees.
    pub fn CGDisplayRotation(display: CGDirectDisplayID) -> f64;
    /// Apple `<CoreGraphics/CGDirectDisplay.h>`: returns a +1 mode (or null); release with
    /// [`CGDisplayModeRelease`].
    pub fn CGDisplayCopyDisplayMode(display: CGDirectDisplayID) -> CGDisplayModeRef;
    pub fn CGDisplayModeRelease(mode: CGDisplayModeRef);
    /// Logical width in points.
    pub fn CGDisplayModeGetWidth(mode: CGDisplayModeRef) -> usize;
    /// Logical height in points.
    pub fn CGDisplayModeGetHeight(mode: CGDisplayModeRef) -> usize;
    /// Backing width in pixels.
    pub fn CGDisplayModeGetPixelWidth(mode: CGDisplayModeRef) -> usize;
    /// Backing height in pixels.
    pub fn CGDisplayModeGetPixelHeight(mode: CGDisplayModeRef) -> usize;
    pub fn CGDisplayHideCursor(display: CGDirectDisplayID) -> CGError;
    pub fn CGDisplayShowCursor(display: CGDirectDisplayID) -> CGError;
    pub fn CGCursorIsVisible() -> u32;
    pub fn CGWarpMouseCursorPosition(new_cursor_position: CGPoint) -> CGError;
    /// Apple `<CoreGraphics/CGRemoteOperation.h>`: takes 32-bit `boolean_t` (`u32`), not `bool`.
    pub fn CGAssociateMouseAndMouseCursorPosition(connected: u32) -> CGError;
    pub fn CGDisplayRegisterReconfigurationCallback(
        callback: CGDisplayReconfigurationCallBack,
        user_info: *mut c_void,
    ) -> CGError;
    pub fn CGDisplayRemoveReconfigurationCallback(
        callback: CGDisplayReconfigurationCallBack,
        user_info: *mut c_void,
    ) -> CGError;

    pub fn CGEventSourceCreate(state_id: i32) -> CGEventSourceRef;
    pub fn CGEventSourceSetLocalEventsSuppressionInterval(source: CGEventSourceRef, seconds: f64);
    pub fn CGEventCreate(source: CGEventSourceRef) -> CGEventRef;
    pub fn CGEventCreateMouseEvent(
        source: CGEventSourceRef,
        mouse_type: u32,
        mouse_cursor_position: CGPoint,
        mouse_button: u32,
    ) -> CGEventRef;
    pub fn CGEventCreateKeyboardEvent(
        source: CGEventSourceRef,
        virtual_key: CGKeyCode,
        key_down: bool,
    ) -> CGEventRef;
    pub fn CGEventCreateScrollWheelEvent(
        source: CGEventSourceRef,
        units: u32,
        wheel_count: u32,
        wheel1: i32,
        wheel2: i32,
    ) -> CGEventRef;

    pub fn CGEventPost(tap: u32, event: CGEventRef);
    pub fn CGEventGetLocation(event: CGEventRef) -> CGPoint;
    pub fn CGEventGetFlags(event: CGEventRef) -> CGEventFlags;
    pub fn CGEventSetFlags(event: CGEventRef, flags: CGEventFlags);
    pub fn CGEventGetIntegerValueField(event: CGEventRef, field: u32) -> i64;
    pub fn CGEventSetIntegerValueField(event: CGEventRef, field: u32, value: i64);
    pub fn CGEventKeyboardSetUnicodeString(
        event: CGEventRef,
        string_length: usize,
        unicode_string: *const u16,
    );

    pub fn CGEventTapCreate(
        tap: u32,
        place: u32,
        options: u32,
        events_of_interest: CGEventMask,
        callback: CGEventTapCallBack,
        user_info: *mut c_void,
    ) -> CFMachPortRef;
    pub fn CGEventTapEnable(tap: CFMachPortRef, enable: bool);
    pub fn CGPreflightScreenCaptureAccess() -> bool;
    pub fn CGRequestScreenCaptureAccess() -> bool;
    pub fn CGPreflightPostEventAccess() -> bool;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    pub static kCFRunLoopCommonModes: CFStringRef;
    pub static kCFRunLoopDefaultMode: CFStringRef;
    pub static kCFBooleanTrue: CFTypeRef;
    pub static kCFTypeDictionaryKeyCallBacks: c_void;
    pub static kCFTypeDictionaryValueCallBacks: c_void;
    pub fn CFRelease(cf: CFTypeRef);
    pub fn CFDictionaryGetValue(dict: CFTypeRef, key: *const c_void) -> CFTypeRef;
    pub fn CFDictionaryCreate(
        allocator: CFAllocatorRef,
        keys: *const *const c_void,
        values: *const *const c_void,
        num_values: isize,
        key_callbacks: *const c_void,
        value_callbacks: *const c_void,
    ) -> CFTypeRef;
    pub fn CFStringCreateWithCString(
        alloc: CFAllocatorRef,
        c_str: *const libc::c_char,
        encoding: u32,
    ) -> CFStringRef;
    pub fn CFMachPortCreateRunLoopSource(
        allocator: CFAllocatorRef,
        port: CFMachPortRef,
        order: isize,
    ) -> CFRunLoopSourceRef;
    pub fn CFMachPortInvalidate(port: CFMachPortRef);
    pub fn CFRunLoopGetCurrent() -> CFRunLoopRef;
    pub fn CFRunLoopGetMain() -> CFRunLoopRef;
    pub fn CFRunLoopAddSource(rl: CFRunLoopRef, source: CFRunLoopSourceRef, mode: CFStringRef);
    pub fn CFRunLoopRemoveSource(rl: CFRunLoopRef, source: CFRunLoopSourceRef, mode: CFStringRef);
    pub fn CFRunLoopRun();
    pub fn CFRunLoopRunInMode(
        mode: CFStringRef,
        seconds: f64,
        return_after_source_handled: bool,
    ) -> i32;
    pub fn CFRunLoopStop(rl: CFRunLoopRef);
    pub fn CFRunLoopWakeUp(rl: CFRunLoopRef);
}

pub const kCFStringEncodingUTF8: u32 = 0x0800_0100;

#[link(name = "ApplicationServices", kind = "framework")]
unsafe extern "C" {
    pub static kAXTrustedCheckOptionPrompt: CFStringRef;
    pub fn AXIsProcessTrusted() -> bool;
    pub fn AXIsProcessTrustedWithOptions(options: CFTypeRef) -> bool;
}

/// Apple `<sys/qos.h>` `QOS_CLASS_USER_INTERACTIVE`.
pub const QOS_CLASS_USER_INTERACTIVE: u32 = 0x21;

unsafe extern "C" {
    /// Apple `<pthread/qos.h>`: elevate the calling thread to real-time interactive QoS.
    pub fn pthread_set_qos_class_self_np(qos_class: u32, relative_priority: i32) -> i32;
}

/// Elevate the calling thread to Apple `QOS_CLASS_USER_INTERACTIVE` (P-core scheduling).
pub fn elevate_current_thread_interactive() {
    // SAFETY: Pure pthread QoS hint for the calling thread.
    unsafe {
        let _ = pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
    }
}

/// Returns `true` when Apple WindowServer currently considers the system cursor visible.
pub fn is_cursor_visible() -> bool {
    // SAFETY: Read-only CoreGraphics cursor visibility query.
    unsafe { CGCursorIsVisible() != 0 }
}

/// Enable background cursor hiding (`SetsCursorInBackground = true`) on our WindowServer
/// connection so `CGDisplayHideCursor` actually hides the hardware cursor even when
/// running as a non-foreground daemon or CLI process.
///
/// Resolved dynamically via `dlsym(RTLD_DEFAULT, ...)` so builds never hard-link private
/// SkyLight symbols and degrade gracefully if unavailable.
pub fn enable_background_cursor_control() -> bool {
    type DefaultConnFn = unsafe extern "C" fn() -> i32;
    type SetConnPropFn =
        unsafe extern "C" fn(cid: i32, target: i32, key: CFStringRef, val: CFTypeRef) -> CGError;

    // SAFETY: Dynamic lookup of WindowServer CGS connection property functions in already-loaded
    // ApplicationServices/SkyLight frameworks; all pointers are null-checked before calling.
    unsafe {
        let conn_sym = libc::dlsym(libc::RTLD_DEFAULT, c"_CGSDefaultConnection".as_ptr());
        let set_sym = libc::dlsym(libc::RTLD_DEFAULT, c"CGSSetConnectionProperty".as_ptr());
        if conn_sym.is_null() || set_sym.is_null() {
            return false;
        }
        let get_conn: DefaultConnFn = std::mem::transmute(conn_sym);
        let set_prop: SetConnPropFn = std::mem::transmute(set_sym);
        let cid = get_conn();
        if cid == 0 {
            return false;
        }
        let key = CFStringCreateWithCString(
            std::ptr::null(),
            c"SetsCursorInBackground".as_ptr(),
            kCFStringEncodingUTF8,
        );
        if key.is_null() {
            return false;
        }
        let err = set_prop(cid, cid, key, kCFBooleanTrue);
        CFRelease(key.cast());
        err == 0
    }
}

/// Returns the WindowServer cursor-change seed (`CGSCurrentCursorSeed`), which increments every
/// time the system cursor image changes. `None` when the symbol is unavailable.
///
/// Resolved once via `dlsym(RTLD_DEFAULT, ...)` (same dynamic pattern as
/// [`enable_background_cursor_control`]) so builds never hard-link private symbols.
pub fn current_cursor_seed() -> Option<i32> {
    type SeedFn = unsafe extern "C" fn() -> i32;
    static SEED_FN: std::sync::OnceLock<Option<SeedFn>> = std::sync::OnceLock::new();

    let f = SEED_FN.get_or_init(|| {
        // SAFETY: Read-only symbol lookup in the already-loaded process image; the returned
        // pointer is null-checked before being reinterpreted as a no-argument `int` function.
        unsafe {
            let sym = libc::dlsym(libc::RTLD_DEFAULT, c"CGSCurrentCursorSeed".as_ptr());
            if sym.is_null() {
                None
            } else {
                Some(std::mem::transmute::<*mut c_void, SeedFn>(sym))
            }
        }
    });
    // SAFETY: `f` is a resolved, non-null `int (void)` function with no preconditions.
    f.map(|f| unsafe { f() })
}

/// Returns `true` when any macOS application currently holds Secure Keyboard Entry
/// (`EnableSecureEventInput`, e.g. password prompts, `sudo`, Terminal Secure Keyboard Entry).
///
/// While active, `CGEventTap` on the viewer side is blinded to keyboard events and user-space
/// `CGEventPost` injection on the host side may be dropped by `SecurityAgent`.
pub fn is_secure_event_input_enabled() -> bool {
    #[link(name = "Carbon", kind = "framework")]
    unsafe extern "C" {
        fn IsSecureEventInputEnabled() -> u8;
    }
    // SAFETY: Pure read-only public Carbon HIToolbox query with no preconditions.
    unsafe { IsSecureEventInputEnabled() != 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_pointers_produce_none_without_releasing() {
        // SAFETY: Null pointers are never dereferenced or released.
        unsafe {
            assert!(CfOwned::<CFTypeRef>::new(std::ptr::null()).is_none());
            assert!(CgDisplayMode::new(std::ptr::null_mut()).is_none());
            assert!(CfMachPort::new(std::ptr::null_mut()).is_none());
            assert!(CfRunLoopSource::new(std::ptr::null_mut()).is_none());
        }
    }
}
