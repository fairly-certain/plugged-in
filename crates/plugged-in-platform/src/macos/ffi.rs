//! Minimal, clean-room FFI bindings to Apple Quartz (`CoreGraphics`), `CoreFoundation`,
//! and `ApplicationServices` derived strictly from Apple's official SDK headers.

#![allow(non_camel_case_types, non_upper_case_globals, dead_code)]

use std::ffi::c_void;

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
pub const kCGMouseEventButtonNumber: u32 = 3;
pub const kCGMouseEventDeltaX: u32 = 4;
pub const kCGMouseEventDeltaY: u32 = 5;
pub const kCGKeyboardEventKeycode: u32 = 9;
pub const kCGScrollWheelEventDeltaAxis1: u32 = 11;
pub const kCGScrollWheelEventDeltaAxis2: u32 = 12;
pub const kCGScrollWheelEventIsContinuous: u32 = 88;
pub const kCGScrollWheelEventPointDeltaAxis1: u32 = 96;
pub const kCGScrollWheelEventPointDeltaAxis2: u32 = 97;
pub const kCGEventSourceUserData: u32 = 42;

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

pub type CGDisplayReconfigurationCallBack = unsafe extern "C" fn(
    display: CGDirectDisplayID,
    flags: u32,
    user_info: *mut c_void,
);

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    pub fn CGMainDisplayID() -> CGDirectDisplayID;
    pub fn CGGetOnlineDisplayList(
        max_displays: u32,
        online_displays: *mut CGDirectDisplayID,
        display_count: *mut u32,
    ) -> CGError;
    pub fn CGDisplayBounds(display: CGDirectDisplayID) -> CGRect;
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
    pub fn CGEventSourceSetLocalEventsSuppressionInterval(
        source: CGEventSourceRef,
        seconds: f64,
    );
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
    pub fn CFRunLoopGetCurrent() -> CFRunLoopRef;
    pub fn CFRunLoopGetMain() -> CFRunLoopRef;
    pub fn CFRunLoopAddSource(rl: CFRunLoopRef, source: CFRunLoopSourceRef, mode: CFStringRef);
    pub fn CFRunLoopRun();
    pub fn CFRunLoopRunInMode(
        mode: CFStringRef,
        seconds: f64,
        return_after_source_handled: bool,
    ) -> i32;
    pub fn CFRunLoopStop(rl: CFRunLoopRef);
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

/// RAII guard holding an `NSProcessInfo` `NSActivityUserInitiatedAllowingIdleSystemSleep |
/// NSActivityLatencyCritical` token to prevent macOS App Nap and E-core timer coalescing
/// while still allowing idle system sleep when the user is away.
pub struct LatencyCriticalGuard {
    token: *mut c_void,
}

// SAFETY: `NSProcessInfo` activity tokens are opaque Objective-C objects safe to retain
// across threads and release via `endActivity:` on drop.
unsafe impl Send for LatencyCriticalGuard {}
// SAFETY: `LatencyCriticalGuard` exposes no interior mutation; only `Drop` releases it.
unsafe impl Sync for LatencyCriticalGuard {}

impl LatencyCriticalGuard {
    pub fn acquire() -> Option<Self> {
        #[link(name = "Foundation", kind = "framework")]
        unsafe extern "C" {}
        #[link(name = "objc", kind = "dylib")]
        unsafe extern "C" {
            fn objc_getClass(name: *const libc::c_char) -> *mut c_void;
            fn sel_registerName(name: *const libc::c_char) -> *mut c_void;
            fn objc_msgSend();
        }

        // Apple `NSProcessInfo.h`:
        // NSActivityUserInitiatedAllowingIdleSystemSleep (0x00FFFFFF) |
        // NSActivityLatencyCritical (0xFF00000000)
        const OPTIONS: u64 = 0x00FF_00FF_FFFF;

        // SAFETY: Standard Objective-C message sends to Foundation `NSProcessInfo` / `NSString`,
        // matching exact Apple arm64/x86_64 calling conventions with null checks.
        unsafe {
            let ns_proc_cls = objc_getClass(c"NSProcessInfo".as_ptr());
            let ns_str_cls = objc_getClass(c"NSString".as_ptr());
            if ns_proc_cls.is_null() || ns_str_cls.is_null() {
                return None;
            }
            let sel_proc = sel_registerName(c"processInfo".as_ptr());
            let sel_str = sel_registerName(c"stringWithUTF8String:".as_ptr());
            let sel_begin = sel_registerName(c"beginActivityWithOptions:reason:".as_ptr());
            let sel_retain = sel_registerName(c"retain".as_ptr());

            let msg_0: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
                std::mem::transmute(objc_msgSend as *const ());
            let msg_cstr: unsafe extern "C" fn(
                *mut c_void,
                *mut c_void,
                *const libc::c_char,
            ) -> *mut c_void = std::mem::transmute(objc_msgSend as *const ());
            let msg_begin: unsafe extern "C" fn(
                *mut c_void,
                *mut c_void,
                u64,
                *mut c_void,
            ) -> *mut c_void = std::mem::transmute(objc_msgSend as *const ());

            let proc_info = msg_0(ns_proc_cls, sel_proc);
            let reason = msg_cstr(
                ns_str_cls,
                sel_str,
                c"plugged-in real-time KVM input".as_ptr(),
            );
            if proc_info.is_null() || reason.is_null() {
                return None;
            }
            let token = msg_begin(proc_info, sel_begin, OPTIONS, reason);
            if token.is_null() {
                return None;
            }
            let retained = msg_0(token, sel_retain);
            Some(Self { token: retained })
        }
    }
}

impl Drop for LatencyCriticalGuard {
    fn drop(&mut self) {
        if self.token.is_null() {
            return;
        }
        #[link(name = "objc", kind = "dylib")]
        unsafe extern "C" {
            fn objc_getClass(name: *const libc::c_char) -> *mut c_void;
            fn sel_registerName(name: *const libc::c_char) -> *mut c_void;
            fn objc_msgSend();
        }
        // SAFETY: Ends the retained `NSProcessInfo` activity token and releases it once.
        unsafe {
            let ns_proc_cls = objc_getClass(c"NSProcessInfo".as_ptr());
            if !ns_proc_cls.is_null() {
                let sel_proc = sel_registerName(c"processInfo".as_ptr());
                let sel_end = sel_registerName(c"endActivity:".as_ptr());
                let sel_release = sel_registerName(c"release".as_ptr());
                let msg_0: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
                    std::mem::transmute(objc_msgSend as *const ());
                let msg_void_1: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) =
                    std::mem::transmute(objc_msgSend as *const ());
                let proc_info = msg_0(ns_proc_cls, sel_proc);
                if !proc_info.is_null() {
                    msg_void_1(proc_info, sel_end, self.token);
                }
                let _ = msg_0(self.token, sel_release);
            }
            self.token = std::ptr::null_mut();
        }
    }
}
