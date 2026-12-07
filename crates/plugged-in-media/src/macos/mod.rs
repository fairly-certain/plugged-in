//! macOS hardware media backends (`VideoToolbox`, `CoreVideo`, `IOSurface`, `CGVirtualDisplay`, `ScreenCaptureKit`).

pub mod capture;
pub mod codec;
pub mod ffi;

pub use capture::{
    CapturedMacFrame, MacCaptureConfig, MacCaptureStats, MacScreenCapturer, MacVirtualDisplay,
    ScFrameStatus, VirtualDisplayConfig, extract_sc_pixel_buffer, has_screen_capture_permission,
    inspect_sc_display_time_us, inspect_sc_frame_status, online_display_ids,
    preflight_screen_capture,
};
pub use codec::{MacHevcDecoder, MacHevcEncoder, MacPixelBuffer};

use std::ffi::{c_char, c_void};

/// Convert an Apple `CACurrentMediaTime()` / `CAMetalDrawable.presentedTime` timestamp (seconds
/// on the Mach monotonic clock) into [`crate::now_monotonic_us`] microseconds so compositor
/// presentation callbacks align cleanly with viewer-domain telemetry.
#[must_use]
pub fn ca_media_time_to_monotonic_us(ca_time_secs: f64) -> u64 {
    #[repr(C)]
    struct MachTimebaseInfo {
        numer: u32,
        denom: u32,
    }
    unsafe extern "C" {
        fn mach_absolute_time() -> u64;
        fn mach_timebase_info(info: *mut MachTimebaseInfo) -> i32;
    }
    let now_us = crate::now_monotonic_us();
    if !ca_time_secs.is_finite() || ca_time_secs <= 0.0 {
        return now_us;
    }
    // SAFETY: Standard read-only Mach kernel monotonic clock queries.
    let now_mach_secs = unsafe {
        let mut tb = MachTimebaseInfo { numer: 1, denom: 1 };
        if mach_timebase_info(&mut tb) != 0 || tb.denom == 0 {
            return now_us;
        }
        let ticks = mach_absolute_time() as u128;
        let ns = (ticks * tb.numer as u128) / tb.denom as u128;
        ns as f64 / 1_000_000_000.0
    };
    let delta_us = ((ca_time_secs - now_mach_secs) * 1_000_000.0).round();
    if delta_us >= 0.0 {
        now_us.saturating_add(delta_us as u64)
    } else {
        now_us.saturating_sub((-delta_us) as u64)
    }
}

/// Elevate the calling thread to `QOS_CLASS_USER_INTERACTIVE` (P-cores, lowest wakeup jitter)
/// matching `plugged-in`'s real-time input capture thread invariant.
pub fn elevate_media_thread_qos() {
    const QOS_CLASS_USER_INTERACTIVE: u32 = 0x21;
    unsafe extern "C" {
        fn pthread_set_qos_class_self_np(qos_class: u32, relative_priority: i32) -> i32;
    }
    // SAFETY: Standard macOS libpthread QoS hint for the current thread.
    let _ = unsafe { pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0) };
}

/// Pin the calling media thread to macOS Mach `THREAD_TIME_CONSTRAINT_POLICY` (real-time P-core
/// scheduling, matching CoreAudio/AVFoundation) so low-duty-cycle 60–120Hz frame loops are never
/// demoted to Efficiency cores mid-stream.
pub fn elevate_media_thread_realtime() {
    #[repr(C)]
    struct MachTimebaseInfo {
        numer: u32,
        denom: u32,
    }
    #[repr(C)]
    struct ThreadTimeConstraintPolicy {
        period: u32,
        computation: u32,
        constraint: u32,
        preemptible: i32,
    }

    const THREAD_TIME_CONSTRAINT_POLICY: u32 = 2;
    const THREAD_TIME_CONSTRAINT_POLICY_COUNT: u32 = 4;

    unsafe extern "C" {
        fn mach_thread_self() -> u32;
        fn mach_timebase_info(info: *mut MachTimebaseInfo) -> i32;
        fn thread_policy_set(
            thread: u32,
            flavor: u32,
            policy_info: *const ThreadTimeConstraintPolicy,
            count: u32,
        ) -> i32;
    }

    // SAFETY: Standard macOS Mach kernel calls on the current thread with valid stack structs.
    unsafe {
        let mut tb = MachTimebaseInfo { numer: 1, denom: 1 };
        if mach_timebase_info(&mut tb) != 0 || tb.numer == 0 {
            return;
        }
        let ns_to_abs = |ns: u64| -> u32 { ((ns * tb.denom as u64) / tb.numer as u64) as u32 };
        let policy = ThreadTimeConstraintPolicy {
            period: ns_to_abs(8_333_333),      // 120Hz frame period
            computation: ns_to_abs(2_000_000), // 2.0ms typical CPU work per frame
            constraint: ns_to_abs(4_000_000),  // 4.0ms scheduling deadline
            preemptible: 1,
        };
        let _ = thread_policy_set(
            mach_thread_self(),
            THREAD_TIME_CONSTRAINT_POLICY,
            &raw const policy,
            THREAD_TIME_CONSTRAINT_POLICY_COUNT,
        );
    }
}

/// RAII guard holding a macOS `NSProcessInfo` `NSActivityUserInitiated | NSActivityLatencyCritical`
/// assertion so macOS does not demote active low-latency video streaming threads or VideoToolbox
/// XPC work onto Efficiency cores / App Nap mid-stream.
pub struct LatencyCriticalGuard {
    process_info: *mut c_void,
    token: *mut c_void,
}

// SAFETY: The retained Obj-C `NSProcessInfo` and activity token are thread-safe to end on Drop.
unsafe impl Send for LatencyCriticalGuard {}

impl LatencyCriticalGuard {
    pub fn acquire() -> Self {
        // NSActivityUserInitiated (0x00FFFFFF) | NSActivityLatencyCritical (0xFF00000000)
        const NS_ACTIVITY_USER_INITIATED_LATENCY_CRITICAL: u64 = 0x00FF_00FF_FFFF;

        #[link(name = "objc", kind = "dylib")]
        #[link(name = "Foundation", kind = "framework")]
        unsafe extern "C" {
            fn objc_getClass(name: *const c_char) -> *mut c_void;
            fn sel_registerName(name: *const c_char) -> *mut c_void;
            fn objc_msgSend();
        }

        // SAFETY: Standard Objective-C runtime calls to `NSProcessInfo.processInfo` and
        // `beginActivityWithOptions:reason:` using official Foundation SDK selectors.
        unsafe {
            let cls_pi = objc_getClass(c"NSProcessInfo".as_ptr());
            let cls_str = objc_getClass(c"NSString".as_ptr());
            if cls_pi.is_null() || cls_str.is_null() {
                return Self {
                    process_info: std::ptr::null_mut(),
                    token: std::ptr::null_mut(),
                };
            }

            let sel_pi = sel_registerName(c"processInfo".as_ptr());
            let sel_utf8 = sel_registerName(c"stringWithUTF8String:".as_ptr());
            let sel_begin = sel_registerName(c"beginActivityWithOptions:reason:".as_ptr());
            let sel_retain = sel_registerName(c"retain".as_ptr());

            let msg_0: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_str: unsafe extern "C" fn(
                *mut c_void,
                *mut c_void,
                *const c_char,
            ) -> *mut c_void = std::mem::transmute(objc_msgSend as *const c_void);
            let msg_begin: unsafe extern "C" fn(
                *mut c_void,
                *mut c_void,
                u64,
                *mut c_void,
            ) -> *mut c_void = std::mem::transmute(objc_msgSend as *const c_void);

            let pi = msg_0(cls_pi, sel_pi);
            let reason = msg_str(cls_str, sel_utf8, c"plugged-in low-latency video stream".as_ptr());
            let token = msg_begin(pi, sel_begin, NS_ACTIVITY_USER_INITIATED_LATENCY_CRITICAL, reason);
            if !token.is_null() {
                let _ = msg_0(token, sel_retain);
            }
            Self {
                process_info: pi,
                token,
            }
        }
    }
}

impl Drop for LatencyCriticalGuard {
    fn drop(&mut self) {
        if self.process_info.is_null() || self.token.is_null() {
            return;
        }
        #[link(name = "objc", kind = "dylib")]
        unsafe extern "C" {
            fn sel_registerName(name: *const c_char) -> *mut c_void;
            fn objc_msgSend();
        }
        // SAFETY: Balances `beginActivityWithOptions:reason:` and our explicit `retain`.
        unsafe {
            let sel_end = sel_registerName(c"endActivity:".as_ptr());
            let sel_release = sel_registerName(c"release".as_ptr());
            let msg_end: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_rel: unsafe extern "C" fn(*mut c_void, *mut c_void) =
                std::mem::transmute(objc_msgSend as *const c_void);
            msg_end(self.process_info, sel_end, self.token);
            msg_rel(self.token, sel_release);
        }
    }
}
