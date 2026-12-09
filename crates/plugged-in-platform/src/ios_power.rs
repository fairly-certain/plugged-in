//! Native iOS/iPadOS [`PowerBackend`] backed by `Foundation`'s `NSProcessInfo`
//! (`NSActivityUserInitiatedAllowingIdleSystemSleep | NSActivityLatencyCritical`) so real-time
//! decode, presentation, and input threads schedule on Apple Silicon performance cores without
//! timer coalescing or App Nap throttling.
//!
//! Clean-room, derived strictly from Apple `Foundation/NSProcessInfo.h`.

use std::ffi::{CString, c_void};
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::power::{PowerBackend, PowerEventSink};
use crate::traits::PlatformError;

/// `NSProcessInfo.h`: `NSActivityUserInitiatedAllowingIdleSystemSleep (0x00FFFFFF) |
/// NSActivityLatencyCritical (0xFF00000000)`.
pub const LATENCY_CRITICAL_ACTIVITY_OPTIONS: u64 = 0x00FF_FFFF | 0xFF_0000_0000;

#[link(name = "Foundation", kind = "framework")]
unsafe extern "C" {}

#[link(name = "objc", kind = "dylib")]
unsafe extern "C" {
    fn objc_getClass(name: *const libc::c_char) -> *mut c_void;
    fn sel_registerName(name: *const libc::c_char) -> *mut c_void;
    fn objc_msgSend();
    fn objc_autoreleasePoolPush() -> *mut c_void;
    fn objc_autoreleasePoolPop(pool: *mut c_void);
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn begin_process_activity(options: u64, reason: &str) -> Option<usize> {
    let reason_c = CString::new(reason.replace('\0', "")).ok()?;
    // SAFETY: Standard Objective-C runtime message sends to `NSProcessInfo` / `NSString` with
    // exact arm64 `objc_msgSend` signatures; every returned object is null-checked and the token
    // is explicitly retained before the local autorelease pool drains.
    unsafe {
        let pool = objc_autoreleasePoolPush();
        let result = (|| {
            let proc_cls = objc_getClass(c"NSProcessInfo".as_ptr());
            let str_cls = objc_getClass(c"NSString".as_ptr());
            if proc_cls.is_null() || str_cls.is_null() {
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

            let proc_info = msg_0(proc_cls, sel_proc);
            let reason_ns = msg_cstr(str_cls, sel_str, reason_c.as_ptr());
            if proc_info.is_null() || reason_ns.is_null() {
                return None;
            }
            let token = msg_begin(proc_info, sel_begin, options, reason_ns);
            if token.is_null() {
                return None;
            }
            let retained = msg_0(token, sel_retain);
            (!retained.is_null()).then_some(retained as usize)
        })();
        objc_autoreleasePoolPop(pool);
        result
    }
}

fn end_process_activity(token: usize) {
    if token == 0 {
        return;
    }
    let token = token as *mut c_void;
    // SAFETY: `token` is the retained activity object returned by `begin_process_activity`; it is
    // ended via `-[NSProcessInfo endActivity:]` and released once.
    unsafe {
        let pool = objc_autoreleasePoolPush();
        let proc_cls = objc_getClass(c"NSProcessInfo".as_ptr());
        let sel_release = sel_registerName(c"release".as_ptr());
        let msg_0: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
            std::mem::transmute(objc_msgSend as *const ());
        if !proc_cls.is_null() {
            let sel_proc = sel_registerName(c"processInfo".as_ptr());
            let sel_end = sel_registerName(c"endActivity:".as_ptr());
            let msg_void_1: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) =
                std::mem::transmute(objc_msgSend as *const ());
            let proc_info = msg_0(proc_cls, sel_proc);
            if !proc_info.is_null() {
                msg_void_1(proc_info, sel_end, token);
            }
        }
        let _ = msg_0(token, sel_release);
        objc_autoreleasePoolPop(pool);
    }
}

/// Native iOS/iPadOS [`PowerBackend`] holding an `NSProcessInfo` latency-critical activity token.
pub struct IosPowerBackend {
    activity_token: Mutex<Option<usize>>,
}

impl Default for IosPowerBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl IosPowerBackend {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            activity_token: Mutex::new(None),
        }
    }
}

impl PowerBackend for IosPowerBackend {
    fn begin_latency_critical(&self) -> Result<(), PlatformError> {
        let mut slot = lock(&self.activity_token);
        if slot.is_some() {
            return Ok(());
        }
        let token = begin_process_activity(
            LATENCY_CRITICAL_ACTIVITY_OPTIONS,
            "Plugged-In real-time iPadOS low-latency screen streaming",
        )
        .ok_or_else(|| {
            PlatformError::Unavailable("NSProcessInfo beginActivityWithOptions failed".into())
        })?;
        *slot = Some(token);
        Ok(())
    }

    fn end_latency_critical(&self) {
        if let Some(token) = lock(&self.activity_token).take() {
            end_process_activity(token);
        }
    }

    fn create_display_sleep_assertion(&self, _reason: &str) -> Result<(), PlatformError> {
        // iPadOS display idle prevention is owned by `UIApplication.shared.isIdleTimerDisabled`.
        Ok(())
    }

    fn release_display_sleep_assertion(&self) {}

    fn declare_user_activity(&self, _reason: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unavailable(
            "physical display wake is not supported on iOS/iPadOS".into(),
        ))
    }

    fn start_monitor(&self, _sink: PowerEventSink) -> Result<(), PlatformError> {
        Err(PlatformError::Unavailable(
            "IOKit sleep/wake monitor is not supported on iOS/iPadOS".into(),
        ))
    }
}

impl Drop for IosPowerBackend {
    fn drop(&mut self) {
        self.end_latency_critical();
    }
}
