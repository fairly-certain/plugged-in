//! Native macOS [`PowerBackend`]: `IOPMLib` assertions, `NSProcessInfo` latency-critical activity,
//! and `IORegisterForSystemPower` sleep/wake notifications on a dedicated `CFRunLoop` thread.
//!
//! Clean-room, derived strictly from Apple `IOKit/pwr_mgt/IOPMLib.h`, `IOKit/IOMessage.h`,
//! `IOKit/IOKitLib.h` and `Foundation/NSProcessInfo.h`.

#![allow(non_upper_case_globals, non_camel_case_types)]

use std::ffi::{CString, c_void};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::macos::ffi::{
    CFRelease, CFRunLoopAddSource, CFRunLoopGetCurrent, CFRunLoopRef, CFRunLoopRunInMode,
    CFRunLoopSourceRef, CFRunLoopStop, CFStringCreateWithCString, CFStringRef,
    kCFRunLoopDefaultMode, kCFStringEncodingUTF8,
};
use crate::power::{PowerBackend, PowerEventSink};
use crate::traits::PlatformError;

type IOReturn = i32;
type IOPMAssertionID = u32;
type io_object_t = u32;
type io_connect_t = u32;
type io_service_t = u32;
type IONotificationPortRef = *mut c_void;
type IOServiceInterestCallback = unsafe extern "C" fn(
    refcon: *mut c_void,
    service: io_service_t,
    message_type: u32,
    message_argument: *mut c_void,
);

const kIOReturnSuccess: IOReturn = 0;
/// `IOPMLib.h` `kIOPMNullAssertionID`.
const kIOPMNullAssertionID: IOPMAssertionID = 0;
/// `IOPMLib.h` `kIOPMAssertionLevelOn`.
const kIOPMAssertionLevelOn: u32 = 255;
/// `IOPMLib.h` `IOPMUserActiveType::kIOPMUserActiveLocal`.
const kIOPMUserActiveLocal: u32 = 0;

/// `IOMessage.h`: `iokit_common_msg(0x270)` (`sys_iokit = 0xE0000000`, `sub_iokit_common = 0`).
pub const kIOMessageCanSystemSleep: u32 = 0xE000_0270;
/// `IOMessage.h`: `iokit_common_msg(0x280)`.
pub const kIOMessageSystemWillSleep: u32 = 0xE000_0280;
/// `IOMessage.h`: `iokit_common_msg(0x300)`.
pub const kIOMessageSystemHasPoweredOn: u32 = 0xE000_0300;

/// `NSProcessInfo.h`: `NSActivityUserInitiatedAllowingIdleSystemSleep (0x00FFFFFF) |
/// NSActivityLatencyCritical (0xFF00000000)`.
pub const LATENCY_CRITICAL_ACTIVITY_OPTIONS: u64 = 0x00FF_FFFF | 0xFF_0000_0000;

#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IOPMAssertionCreateWithName(
        assertion_type: CFStringRef,
        assertion_level: u32,
        assertion_name: CFStringRef,
        assertion_id: *mut IOPMAssertionID,
    ) -> IOReturn;
    fn IOPMAssertionRelease(assertion_id: IOPMAssertionID) -> IOReturn;
    fn IOPMAssertionDeclareUserActivity(
        assertion_name: CFStringRef,
        user_type: u32,
        assertion_id: *mut IOPMAssertionID,
    ) -> IOReturn;
    fn IORegisterForSystemPower(
        refcon: *mut c_void,
        the_port_ref: *mut IONotificationPortRef,
        callback: IOServiceInterestCallback,
        notifier: *mut io_object_t,
    ) -> io_connect_t;
    fn IODeregisterForSystemPower(notifier: *mut io_object_t) -> IOReturn;
    fn IOAllowPowerChange(kernel_port: io_connect_t, notification_id: isize) -> IOReturn;
    fn IONotificationPortGetRunLoopSource(notify: IONotificationPortRef) -> CFRunLoopSourceRef;
    fn IONotificationPortDestroy(notify: IONotificationPortRef);
    fn IOServiceClose(connect: io_connect_t) -> IOReturn;
}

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

/// Owned `CFStringRef`, released on drop.
struct CfString(CFStringRef);

impl CfString {
    fn new(s: &str) -> Option<Self> {
        let c = CString::new(s.replace('\0', "")).ok()?;
        // SAFETY: `c` is a valid NUL-terminated UTF-8 C string for the duration of the call.
        let r = unsafe {
            CFStringCreateWithCString(std::ptr::null(), c.as_ptr(), kCFStringEncodingUTF8)
        };
        (!r.is_null()).then_some(Self(r))
    }
}

impl Drop for CfString {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a non-null CFString we own via a `Create` call.
        unsafe { CFRelease(self.0) };
    }
}

/// Truncate to Apple's documented 128-character assertion-name limit.
fn assertion_name(reason: &str) -> String {
    let trimmed = reason.trim();
    let base = if trimmed.is_empty() {
        "plugged-in"
    } else {
        trimmed
    };
    base.chars().take(128).collect()
}

// ---- NSProcessInfo latency-critical activity -----------------------------------------------

/// Begin an `NSProcessInfo` activity, returning the retained activity token (as an address).
fn begin_process_activity(options: u64, reason: &str) -> Option<usize> {
    let reason_c = CString::new(reason.replace('\0', "")).ok()?;
    // SAFETY: Standard Objective-C runtime message sends to `NSProcessInfo` / `NSString` with
    // the exact Apple arm64/x86_64 `objc_msgSend` signatures for each selector; every returned
    // object is null-checked. A local autorelease pool drains the autoreleased reason string
    // and token after we explicitly `retain` the token.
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

/// End an activity started by [`begin_process_activity`] and release our retain.
fn end_process_activity(token: usize) {
    if token == 0 {
        return;
    }
    let token = token as *mut c_void;
    // SAFETY: `token` is the retained activity object from `begin_process_activity`; it is ended
    // via `-[NSProcessInfo endActivity:]` and released exactly once.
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

// ---- Sleep/wake monitor ----------------------------------------------------------------------

struct MonitorShared {
    /// `io_connect_t` root-domain port; zeroed before `IOServiceClose` so late `SleepAck`s
    /// never message a recycled port name.
    root_port: AtomicU32,
}

struct MonitorContext {
    sink: PowerEventSink,
    shared: Arc<MonitorShared>,
}

fn allow_power_change(shared: &MonitorShared, notification_id: isize) {
    let port = shared.root_port.load(Ordering::Acquire);
    if port != 0 {
        // SAFETY: `port` is the live root-domain connection from `IORegisterForSystemPower` and
        // `notification_id` is the unmodified message argument IOKit delivered.
        let _ = unsafe { IOAllowPowerChange(port, notification_id) };
    }
}

unsafe extern "C" fn system_power_callback(
    refcon: *mut c_void,
    _service: io_service_t,
    message_type: u32,
    message_argument: *mut c_void,
) {
    if refcon.is_null() {
        return;
    }
    // SAFETY: `refcon` is the `Box<MonitorContext>` pointer registered by the monitor thread; it
    // stays alive until after `IODeregisterForSystemPower` + `IONotificationPortDestroy`, and
    // callbacks are only delivered on that same thread's run loop.
    let ctx = unsafe { &*refcon.cast::<MonitorContext>() };
    let notification_id = message_argument as isize;
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match message_type {
        kIOMessageCanSystemSleep => allow_power_change(&ctx.shared, notification_id),
        kIOMessageSystemWillSleep => {
            let shared = Arc::clone(&ctx.shared);
            ctx.sink
                .system_will_sleep(move || allow_power_change(&shared, notification_id));
        }
        kIOMessageSystemHasPoweredOn => {
            ctx.sink.system_did_wake();
        }
        _ => {}
    }));
}

struct MacPowerMonitor {
    run_loop: usize,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MacPowerMonitor {
    fn start(sink: PowerEventSink) -> Result<Self, PlatformError> {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let (tx, rx) = std::sync::mpsc::channel::<Result<usize, PlatformError>>();
        let handle = std::thread::Builder::new()
            .name("plugged-in-macos-power".into())
            .spawn(move || run_power_thread(sink, &stop_thread, &tx))
            .map_err(PlatformError::Io)?;
        match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(run_loop)) => Ok(Self {
                run_loop,
                stop,
                handle: Some(handle),
            }),
            Ok(Err(e)) => {
                let _ = handle.join();
                Err(e)
            }
            Err(_) => {
                stop.store(true, Ordering::Release);
                Err(PlatformError::Unavailable(
                    "IORegisterForSystemPower monitor did not start".into(),
                ))
            }
        }
    }
}

impl Drop for MacPowerMonitor {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if self.run_loop != 0 {
            // SAFETY: `CFRunLoopStop` is thread-safe; the run loop belongs to the still-running
            // monitor thread (joined below).
            unsafe { CFRunLoopStop(self.run_loop as CFRunLoopRef) };
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn run_power_thread(
    sink: PowerEventSink,
    stop: &AtomicBool,
    ready: &std::sync::mpsc::Sender<Result<usize, PlatformError>>,
) {
    let shared = Arc::new(MonitorShared {
        root_port: AtomicU32::new(0),
    });
    let ctx = Box::into_raw(Box::new(MonitorContext {
        sink,
        shared: Arc::clone(&shared),
    }));
    let mut port_ref: IONotificationPortRef = std::ptr::null_mut();
    let mut notifier: io_object_t = 0;

    // SAFETY: Registers for root-domain power notifications with valid out-pointers. `ctx` stays
    // alive (leaked Box) until after deregistration and port destruction below.
    let root = unsafe {
        IORegisterForSystemPower(
            ctx.cast(),
            &raw mut port_ref,
            system_power_callback,
            &raw mut notifier,
        )
    };
    if root == 0 || port_ref.is_null() {
        // SAFETY: Registration failed, so IOKit holds no reference to `ctx`; reclaim the Box.
        drop(unsafe { Box::from_raw(ctx) });
        let _ = ready.send(Err(PlatformError::Unavailable(
            "IORegisterForSystemPower failed".into(),
        )));
        return;
    }
    shared.root_port.store(root, Ordering::Release);

    // SAFETY: `port_ref` is the live notification port; its run-loop source is owned by the port
    // and added to this thread's current run loop.
    let run_loop = unsafe {
        let source = IONotificationPortGetRunLoopSource(port_ref);
        let rl = CFRunLoopGetCurrent();
        if !source.is_null() {
            CFRunLoopAddSource(rl, source, kCFRunLoopDefaultMode);
        }
        rl
    };
    let _ = ready.send(Ok(run_loop as usize));

    while !stop.load(Ordering::Acquire) {
        // SAFETY: Pumps this thread's own run loop in 500 ms slices so a missed `CFRunLoopStop`
        // still observes `stop` promptly.
        unsafe {
            let _ = CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.5, false);
        }
    }

    // SAFETY: Apple-documented teardown order: deregister the notifier, destroy the port (which
    // also removes its run-loop source), then close the root-domain connection. After this no
    // callback can observe `ctx`, so it is reclaimed.
    unsafe {
        let _ = IODeregisterForSystemPower(&raw mut notifier);
        IONotificationPortDestroy(port_ref);
        shared.root_port.store(0, Ordering::Release);
        let _ = IOServiceClose(root);
        drop(Box::from_raw(ctx));
    }
}

// ---- Backend -------------------------------------------------------------------------------

/// Native macOS power backend. Holds at most one activity token, one display-sleep assertion,
/// and one reusable user-activity assertion; all are released on drop.
pub struct MacPowerBackend {
    activity_token: Mutex<usize>,
    display_assertion: Mutex<IOPMAssertionID>,
    user_activity_assertion: Mutex<IOPMAssertionID>,
    monitor: Mutex<Option<MacPowerMonitor>>,
}

impl MacPowerBackend {
    #[must_use]
    pub fn new() -> Self {
        Self {
            activity_token: Mutex::new(0),
            display_assertion: Mutex::new(kIOPMNullAssertionID),
            user_activity_assertion: Mutex::new(kIOPMNullAssertionID),
            monitor: Mutex::new(None),
        }
    }
}

impl Default for MacPowerBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl PowerBackend for MacPowerBackend {
    fn begin_latency_critical(&self) -> Result<(), PlatformError> {
        let mut token = lock(&self.activity_token);
        if *token != 0 {
            return Ok(());
        }
        *token = begin_process_activity(
            LATENCY_CRITICAL_ACTIVITY_OPTIONS,
            "plugged-in real-time KVM input",
        )
        .ok_or_else(|| {
            PlatformError::Unavailable("NSProcessInfo beginActivityWithOptions failed".into())
        })?;
        Ok(())
    }

    fn end_latency_critical(&self) {
        let token = std::mem::take(&mut *lock(&self.activity_token));
        end_process_activity(token);
    }

    fn create_display_sleep_assertion(&self, reason: &str) -> Result<(), PlatformError> {
        let mut id = lock(&self.display_assertion);
        if *id != kIOPMNullAssertionID {
            return Ok(());
        }
        let kind = CfString::new("PreventUserIdleDisplaySleep")
            .ok_or_else(|| PlatformError::Unavailable("CFString allocation failed".into()))?;
        let name = CfString::new(&assertion_name(reason))
            .ok_or_else(|| PlatformError::Unavailable("CFString allocation failed".into()))?;
        let mut new_id = kIOPMNullAssertionID;
        // SAFETY: Valid CFStrings and a valid out-pointer for the new assertion ID.
        let rc = unsafe {
            IOPMAssertionCreateWithName(kind.0, kIOPMAssertionLevelOn, name.0, &raw mut new_id)
        };
        if rc != kIOReturnSuccess || new_id == kIOPMNullAssertionID {
            return Err(PlatformError::Unavailable(format!(
                "IOPMAssertionCreateWithName(PreventUserIdleDisplaySleep) failed: {rc:#x}"
            )));
        }
        *id = new_id;
        Ok(())
    }

    fn release_display_sleep_assertion(&self) {
        let id = std::mem::replace(&mut *lock(&self.display_assertion), kIOPMNullAssertionID);
        if id != kIOPMNullAssertionID {
            // SAFETY: `id` is an assertion this backend created and has not yet released.
            let _ = unsafe { IOPMAssertionRelease(id) };
        }
    }

    fn declare_user_activity(&self, reason: &str) -> Result<(), PlatformError> {
        let name = CfString::new(&assertion_name(reason))
            .ok_or_else(|| PlatformError::Unavailable("CFString allocation failed".into()))?;
        // Per `IOPMLib.h`, pass the previously returned ID back on every call so repeated
        // declarations update one assertion instead of leaking new ones.
        let mut id = lock(&self.user_activity_assertion);
        let mut in_out = *id;
        // SAFETY: Valid CFString name and a valid in/out assertion-ID pointer.
        let rc = unsafe {
            IOPMAssertionDeclareUserActivity(name.0, kIOPMUserActiveLocal, &raw mut in_out)
        };
        if rc != kIOReturnSuccess {
            return Err(PlatformError::Unavailable(format!(
                "IOPMAssertionDeclareUserActivity failed: {rc:#x}"
            )));
        }
        if *id != kIOPMNullAssertionID && in_out != *id {
            // SAFETY: The superseded ID was returned by an earlier declaration and is released once.
            let _ = unsafe { IOPMAssertionRelease(*id) };
        }
        *id = in_out;
        Ok(())
    }

    fn start_monitor(&self, sink: PowerEventSink) -> Result<(), PlatformError> {
        let mut monitor = lock(&self.monitor);
        if monitor.is_none() {
            *monitor = Some(MacPowerMonitor::start(sink)?);
        }
        Ok(())
    }

    fn stop_monitor(&self) {
        let monitor = lock(&self.monitor).take();
        drop(monitor);
    }
}

impl Drop for MacPowerBackend {
    fn drop(&mut self) {
        self.stop_monitor();
        self.release_display_sleep_assertion();
        let id = std::mem::replace(
            &mut *lock(&self.user_activity_assertion),
            kIOPMNullAssertionID,
        );
        if id != kIOPMNullAssertionID {
            // SAFETY: `id` is the user-activity assertion this backend owns; released once.
            let _ = unsafe { IOPMAssertionRelease(id) };
        }
        self.end_latency_critical();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_message_constants_match_iokit_common_msg() {
        const SYS_IOKIT: u32 = (0x38 & 0x3f) << 26;
        assert_eq!(SYS_IOKIT, 0xE000_0000);
        assert_eq!(kIOMessageCanSystemSleep, SYS_IOKIT | 0x270);
        assert_eq!(kIOMessageSystemWillSleep, SYS_IOKIT | 0x280);
        assert_eq!(kIOMessageSystemHasPoweredOn, SYS_IOKIT | 0x300);
        assert_eq!(LATENCY_CRITICAL_ACTIVITY_OPTIONS, 0x00FF_00FF_FFFF);
    }

    #[test]
    fn assertion_names_are_bounded() {
        assert_eq!(assertion_name("  "), "plugged-in");
        assert_eq!(assertion_name(&"x".repeat(300)).chars().count(), 128);
    }

    #[test]
    fn native_latency_activity_and_display_assertion_round_trip() {
        let backend = MacPowerBackend::new();
        backend.begin_latency_critical().unwrap();
        assert_ne!(*lock(&backend.activity_token), 0);
        backend.end_latency_critical();
        assert_eq!(*lock(&backend.activity_token), 0);

        backend
            .create_display_sleep_assertion("plugged-in test assertion")
            .unwrap();
        assert_ne!(*lock(&backend.display_assertion), kIOPMNullAssertionID);
        backend.release_display_sleep_assertion();
        assert_eq!(*lock(&backend.display_assertion), kIOPMNullAssertionID);
    }

    #[test]
    fn native_monitor_starts_and_stops_cleanly() {
        let backend = MacPowerBackend::new();
        backend.start_monitor(PowerEventSink::detached()).unwrap();
        assert!(lock(&backend.monitor).is_some());
        backend.stop_monitor();
        assert!(lock(&backend.monitor).is_none());
    }
}
