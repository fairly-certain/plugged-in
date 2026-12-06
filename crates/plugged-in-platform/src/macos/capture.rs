//! Dedicated RT `CGEventTap` capture thread on macOS.
//!
//! Zero heap allocations inside the callback: pushes 32-byte `InputEvent`s directly
//! into a wait-free `rtrb::Producer<InputEvent>`, ignores self-injected events via
//! `PLUGGED_IN_SELF_TAG`, and auto-recovers from `kCGEventTapDisabledByTimeout`.

use std::ffi::c_void;
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use plugged_in_protocol::{
    Edge, EdgeBarrier, EdgeBarrierConfig, InputEvent, InputKind, MouseAccumulator, hid,
};
use rtrb::Producer;

use crate::keymap::macos_to_hid;
use crate::macos::ffi::*;
use crate::macos::inject::{has_accessibility_permission, main_display_bounds};
use crate::traits::{DisplayBounds, PLUGGED_IN_SELF_TAG, PlatformError};

/// Shared control flags between the engine thread and the macOS RT `CGEventTap` thread.
pub struct CaptureControl {
    /// When `true`, local mouse/keyboard events are swallowed and forwarded to the remote peer.
    pub streaming_remote: AtomicBool,
    /// Set to `true` by the tap when the user crosses the configured edge barrier.
    pub edge_crossed_norm_bits: AtomicU64,
    /// Set to `true` if `CGEventTapDisabledByTimeout` occurred (signals `ReleaseAll`).
    pub tap_timeout_triggered: AtomicBool,
    /// Suppresses synthetic `CGWarpMouseCursorPosition` delta spikes for 60ms after a warp.
    warp_suppress_epoch_ms: AtomicU64,
    /// Prevents instant re-crossing the edge for 180ms after returning to local.
    reentry_cooldown_epoch_ms: AtomicU64,
    /// Optional zero-alloc wake hook invoked on every pushed event / focus transition
    /// (replaces 2ms polling loops with ~15us event-driven waking).
    on_wake: Option<Arc<dyn Fn() + Send + Sync>>,
}

fn now_epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl CaptureControl {
    pub fn new(on_wake: Option<Arc<dyn Fn() + Send + Sync>>) -> Arc<Self> {
        Arc::new(Self {
            streaming_remote: AtomicBool::new(false),
            edge_crossed_norm_bits: AtomicU64::new(0),
            tap_timeout_triggered: AtomicBool::new(false),
            warp_suppress_epoch_ms: AtomicU64::new(0),
            reentry_cooldown_epoch_ms: AtomicU64::new(0),
            on_wake,
        })
    }

    #[inline]
    pub fn wake(&self) {
        if let Some(ref f) = self.on_wake {
            f();
        }
    }

    pub fn set_streaming_remote(&self, active: bool) {
        let was_active = self.streaming_remote.swap(active, Ordering::SeqCst);
        // SAFETY: `CGMainDisplayID` is a pure read-only CoreGraphics query.
        let main_id = unsafe { CGMainDisplayID() };
        if active && !was_active {
            // Suppress synthetic delta from our own `CGWarpMouseCursorPosition`!
            self.warp_suppress_epoch_ms
                .store(now_epoch_ms() + 60, Ordering::SeqCst);
            // Tuck Mac cursor cleanly into the bottom-right corner of the rightmost online
            // display (guaranteed valid coordinates inside a real display, never void space!).
            // SAFETY: CoreGraphics display/cursor APIs taking value types.
            unsafe {
                let mut ids = [0u32; 16];
                let mut count = 0u32;
                let mut park = {
                    let r = CGDisplayBounds(main_id);
                    CGPoint {
                        x: r.origin.x + r.size.width - 1.0,
                        y: r.origin.y + r.size.height - 1.0,
                    }
                };
                if CGGetOnlineDisplayList(16, ids.as_mut_ptr(), &mut count) == 0 && count > 0 {
                    let mut best_right = f64::NEG_INFINITY;
                    for &id in &ids[..(count as usize).min(16)] {
                        let r = CGDisplayBounds(id);
                        let right = r.origin.x + r.size.width;
                        if right > best_right {
                            best_right = right;
                            park = CGPoint {
                                x: right - 1.0,
                                y: r.origin.y + r.size.height - 1.0,
                            };
                        }
                    }
                }
                CGAssociateMouseAndMouseCursorPosition(false);
                CGWarpMouseCursorPosition(park);
                CGDisplayHideCursor(main_id);
            }
        } else if !active && was_active {
            self.reentry_cooldown_epoch_ms
                .store(now_epoch_ms() + 180, Ordering::SeqCst);
            // Restore cursor association and visibility when returning to Mac.
            // SAFETY: CoreGraphics display/cursor APIs taking value types.
            unsafe {
                CGAssociateMouseAndMouseCursorPosition(true);
                CGDisplayShowCursor(main_id);
            }
        }
    }

    /// Return control to Mac and warp the local cursor just inside `edge` at `norm` (`[0.0, 1.0]`).
    pub fn return_to_local(&self, edge: Edge, norm: f64) {
        let b = main_display_bounds();
        let t = norm.clamp(0.05, 0.95);
        let pt = match edge {
            Edge::Left => CGPoint {
                x: b.x + 24.0,
                y: b.y + t * (b.height - 1.0),
            },
            Edge::Right => CGPoint {
                x: b.x + b.width - 25.0,
                y: b.y + t * (b.height - 1.0),
            },
            Edge::Top => CGPoint {
                x: b.x + t * (b.width - 1.0),
                y: b.y + 24.0,
            },
            Edge::Bottom => CGPoint {
                x: b.x + t * (b.width - 1.0),
                y: b.y + b.height - 25.0,
            },
        };
        self.set_streaming_remote(false);
        // SAFETY: Warps cursor to the exact return entry point on Mac.
        unsafe {
            CGWarpMouseCursorPosition(pt);
        }
    }
}

struct TapContext {
    producer: Producer<InputEvent>,
    control: Arc<CaptureControl>,
    tap_port: CFMachPortRef,
    origin: Instant,
    seq: u64,
    bounds: DisplayBounds,
    trigger_edge: Edge,
    barrier: EdgeBarrier,
    prev_flags: u64,
    mouse_acc: MouseAccumulator,
}

impl TapContext {
    #[inline]
    fn push(&mut self, kind: InputKind, code: u16, val_a: i32, val_b: i32) {
        self.seq = self.seq.wrapping_add(1);
        let ts_us = self.origin.elapsed().as_micros() as u64;
        let _ = self
            .producer
            .push(InputEvent::new(self.seq, ts_us, kind, code, val_a, val_b));
        self.control.wake();
    }

    fn emit_modifier_diff(&mut self, new_flags: u64) {
        const MODS: &[(u64, u8)] = &[
            (NX_DEVICELSHIFTKEYMASK, hid::KEY_LEFT_SHIFT),
            (NX_DEVICERSHIFTKEYMASK, hid::KEY_RIGHT_SHIFT),
            (NX_DEVICELCTLKEYMASK, hid::KEY_LEFT_CTRL),
            (NX_DEVICERCTLKEYMASK, hid::KEY_RIGHT_CTRL),
            (NX_DEVICELALTKEYMASK, hid::KEY_LEFT_ALT),
            (NX_DEVICERALTKEYMASK, hid::KEY_RIGHT_ALT),
            (NX_DEVICELCMDKEYMASK, hid::KEY_LEFT_GUI),
            (NX_DEVICERCMDKEYMASK, hid::KEY_RIGHT_GUI),
            (kCGEventFlagMaskAlphaShift, hid::KEY_CAPS_LOCK),
        ];
        let diff = self.prev_flags ^ new_flags;
        self.prev_flags = new_flags;
        for &(mask, hid_key) in MODS {
            if (diff & mask) != 0 {
                let kind = if (new_flags & mask) != 0 {
                    InputKind::KeyDown
                } else {
                    InputKind::KeyUp
                };
                self.push(kind, hid_key as u16, 0, 0);
            }
        }
    }
}

#[allow(non_upper_case_globals)]
unsafe extern "C" fn event_tap_callback(
    _proxy: CGEventTapProxy,
    event_type: u32,
    event: CGEventRef,
    user_info: *mut c_void,
) -> CGEventRef {
    if user_info.is_null() {
        return event;
    }
    // SAFETY: `user_info` points to the pinned `Box<TapContext>` owned by the runloop thread
    // for the entire lifetime of the tap.
    let ctx = unsafe { &mut *(user_info as *mut TapContext) };

    if event_type == kCGEventTapDisabledByTimeout || event_type == kCGEventTapDisabledByUserInput {
        if !ctx.tap_timeout_triggered() {
            ctx.control.tap_timeout_triggered.store(true, Ordering::SeqCst);
            ctx.control.wake();
        }
        // SAFETY: Re-enables our own non-null `CFMachPortRef` immediately.
        unsafe {
            CGEventTapEnable(ctx.tap_port, true);
        }
        return event;
    }

    // Ignore events injected by `plugged-in` itself to prevent feedback loops.
    // SAFETY: `event` is a valid non-null `CGEventRef` supplied by CoreGraphics.
    let tag = unsafe { CGEventGetIntegerValueField(event, kCGEventSourceUserData) };
    if tag == PLUGGED_IN_SELF_TAG {
        return event;
    }

    let streaming = ctx.control.streaming_remote.load(Ordering::Relaxed);

    if !streaming {
        // Hotkey toggle: Ctrl+Opt+Shift+S (kVK_ANSI_S = 0x01) immediately starts streaming to remote.
        if event_type == kCGEventKeyDown {
            // SAFETY: `event` is valid.
            let (vk, flags) = unsafe {
                (
                    CGEventGetIntegerValueField(event, kCGKeyboardEventKeycode) as u16,
                    CGEventGetFlags(event),
                )
            };
            if vk == 0x01
                && (flags & kCGEventFlagMaskControl) != 0
                && (flags & kCGEventFlagMaskAlternate) != 0
                && (flags & kCGEventFlagMaskShift) != 0
            {
                ctx.control
                    .edge_crossed_norm_bits
                    .store(0.5f64.to_bits(), Ordering::SeqCst);
                ctx.control.set_streaming_remote(true);
                ctx.control.wake();
                return ptr::null_mut();
            }
        }
        // Watch only for edge-barrier breakouts when cursor is local (0 syscalls in steady state).
        let cooldown = ctx.control.reentry_cooldown_epoch_ms.load(Ordering::Relaxed);
        let cooldown_active = if cooldown == 0 {
            false
        } else if now_epoch_ms() >= cooldown {
            ctx.control.reentry_cooldown_epoch_ms.store(0, Ordering::Relaxed);
            false
        } else {
            true
        };
        if !cooldown_active
            && (event_type == kCGEventMouseMoved
                || event_type == kCGEventLeftMouseDragged
                || event_type == kCGEventRightMouseDragged)
        {
            // SAFETY: `event` is valid; reads pointer location and delta.
            let (loc, dx, dy) = unsafe {
                (
                    CGEventGetLocation(event),
                    CGEventGetIntegerValueField(event, kCGMouseEventDeltaX) as f64,
                    CGEventGetIntegerValueField(event, kCGMouseEventDeltaY) as f64,
                )
            };
            let b = ctx.bounds;
            let (at_edge, outward, pos, len) = match ctx.trigger_edge {
                Edge::Right => (loc.x >= b.x + b.width - 2.0, dx, loc.y - b.y, b.height),
                Edge::Left => (loc.x <= b.x + 2.0, -dx, loc.y - b.y, b.height),
                Edge::Top => (loc.y <= b.y + 2.0, -dy, loc.x - b.x, b.width),
                Edge::Bottom => (loc.y >= b.y + b.height - 2.0, dy, loc.x - b.x, b.width),
            };
            if at_edge && outward > 0.0 {
                let now_us = ctx.origin.elapsed().as_micros() as u64;
                if let Some(norm_t) = ctx.barrier.push(outward, pos, len, now_us) {
                    ctx.control
                        .edge_crossed_norm_bits
                        .store(norm_t.to_bits(), Ordering::SeqCst);
                    ctx.control.set_streaming_remote(true);
                    ctx.control.wake();
                    return ptr::null_mut();
                }
            }
        }
        return event;
    }

    // Streaming to remote peer: translate event onto wait-free ring and swallow locally.
    match event_type {
        kCGEventMouseMoved
        | kCGEventLeftMouseDragged
        | kCGEventRightMouseDragged
        | kCGEventOtherMouseDragged => {
            // Fast-path check: 0 syscalls in steady state once warp_suppress_epoch_ms == 0.
            let sup = ctx.control.warp_suppress_epoch_ms.load(Ordering::Relaxed);
            if sup != 0 {
                if now_epoch_ms() < sup {
                    return ptr::null_mut();
                }
                ctx.control.warp_suppress_epoch_ms.store(0, Ordering::Relaxed);
            }
            // SAFETY: `event` is valid.
            let (dx, dy) = unsafe {
                (
                    CGEventGetIntegerValueField(event, kCGMouseEventDeltaX) as i32,
                    CGEventGetIntegerValueField(event, kCGMouseEventDeltaY) as i32,
                )
            };
            // Sanity guard against any huge synthetic OS warp delta (>400px in a single event).
            if dx.abs() > 400 || dy.abs() > 400 {
                return ptr::null_mut();
            }
            if dx != 0 || dy != 0 {
                let (ax, ay) = ctx.mouse_acc.push_delta(dx, dy);
                ctx.push(InputKind::MouseAccum, 0, ax, ay);
            }
        }
        kCGEventLeftMouseDown => ctx.push(InputKind::MouseButton, 0, 1, 0),
        kCGEventLeftMouseUp => ctx.push(InputKind::MouseButton, 0, 0, 0),
        kCGEventRightMouseDown => ctx.push(InputKind::MouseButton, 1, 1, 0),
        kCGEventRightMouseUp => ctx.push(InputKind::MouseButton, 1, 0, 0),
        kCGEventOtherMouseDown | kCGEventOtherMouseUp => {
            // SAFETY: `event` is valid.
            let btn = unsafe { CGEventGetIntegerValueField(event, kCGMouseEventButtonNumber) as u16 };
            let pressed = if event_type == kCGEventOtherMouseDown { 1 } else { 0 };
            ctx.push(InputKind::MouseButton, btn, pressed, 0);
        }
        kCGEventKeyDown | kCGEventKeyUp => {
            // SAFETY: `event` is valid.
            let (vk, flags) = unsafe {
                (
                    CGEventGetIntegerValueField(event, kCGKeyboardEventKeycode) as u16,
                    CGEventGetFlags(event),
                )
            };
            // Emergency local-release escape hatch: Ctrl+Alt+Shift+Esc always returns control to Mac.
            if event_type == kCGEventKeyDown
                && vk == 0x35
                && (flags & kCGEventFlagMaskControl) != 0
                && (flags & kCGEventFlagMaskAlternate) != 0
                && (flags & kCGEventFlagMaskShift) != 0
            {
                ctx.control.set_streaming_remote(false);
                ctx.control.wake();
                return ptr::null_mut();
            }
            if let Some(hid_key) = macos_to_hid(vk) {
                let kind = if event_type == kCGEventKeyDown {
                    InputKind::KeyDown
                } else {
                    InputKind::KeyUp
                };
                ctx.push(kind, hid_key as u16, 0, 0);
            }
        }
        kCGEventFlagsChanged => {
            // SAFETY: `event` is valid.
            let flags = unsafe { CGEventGetFlags(event) };
            ctx.emit_modifier_diff(flags);
        }
        kCGEventScrollWheel => {
            // SAFETY: `event` is valid.
            let (is_cont, dx, dy) = unsafe {
                let cont = CGEventGetIntegerValueField(event, kCGScrollWheelEventIsContinuous) != 0;
                if cont {
                    (
                        true,
                        CGEventGetIntegerValueField(event, kCGScrollWheelEventPointDeltaAxis2) as i32,
                        CGEventGetIntegerValueField(event, kCGScrollWheelEventPointDeltaAxis1) as i32,
                    )
                } else {
                    (
                        false,
                        CGEventGetIntegerValueField(event, kCGScrollWheelEventDeltaAxis2) as i32,
                        CGEventGetIntegerValueField(event, kCGScrollWheelEventDeltaAxis1) as i32,
                    )
                }
            };
            if is_cont {
                ctx.push(InputKind::ScrollContinuous, 0, dx * 256, dy * 256);
            } else {
                ctx.push(InputKind::ScrollDiscrete, 0, dx * 120, dy * 120);
            }
        }
        _ => {}
    }

    ptr::null_mut()
}

impl TapContext {
    fn tap_timeout_triggered(&self) -> bool {
        self.control.tap_timeout_triggered.load(Ordering::Relaxed)
    }
}

pub struct MacInputCapture {
    pub control: Arc<CaptureControl>,
    run_loop: usize,
    handle: Option<JoinHandle<()>>,
}

impl MacInputCapture {
    pub fn start(
        producer: Producer<InputEvent>,
        trigger_edge: Edge,
        barrier_cfg: EdgeBarrierConfig,
        on_wake: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Result<Self, PlatformError> {
        if !has_accessibility_permission() {
            return Err(PlatformError::PermissionDenied(
                "macOS Accessibility permission required for CGEventTap".into(),
            ));
        }

        let control = CaptureControl::new(on_wake);
        let control_thread = control.clone();
        let (tx, rx) = std::sync::mpsc::channel::<Result<usize, PlatformError>>();

        let handle = thread::Builder::new()
            .name("plugged-in-macos-tap".into())
            .spawn(move || {
                let mut ctx = Box::new(TapContext {
                    producer,
                    control: control_thread,
                    tap_port: ptr::null_mut(),
                    origin: Instant::now(),
                    seq: 0,
                    bounds: main_display_bounds(),
                    trigger_edge,
                    barrier: EdgeBarrier::new(barrier_cfg),
                    prev_flags: 0,
                    mouse_acc: MouseAccumulator::new(),
                });

                let mask: CGEventMask = (1 << kCGEventLeftMouseDown)
                    | (1 << kCGEventLeftMouseUp)
                    | (1 << kCGEventRightMouseDown)
                    | (1 << kCGEventRightMouseUp)
                    | (1 << kCGEventMouseMoved)
                    | (1 << kCGEventLeftMouseDragged)
                    | (1 << kCGEventRightMouseDragged)
                    | (1 << kCGEventOtherMouseDown)
                    | (1 << kCGEventOtherMouseUp)
                    | (1 << kCGEventOtherMouseDragged)
                    | (1 << kCGEventKeyDown)
                    | (1 << kCGEventKeyUp)
                    | (1 << kCGEventFlagsChanged)
                    | (1 << kCGEventScrollWheel);

                let ctx_ptr: *mut c_void = (&mut *ctx as *mut TapContext).cast();
                // SAFETY: `ctx_ptr` remains valid for the entire `CFRunLoopRun` lifetime.
                let port = unsafe {
                    CGEventTapCreate(
                        kCGHIDEventTap,
                        kCGHeadInsertEventTap,
                        kCGEventTapOptionDefault,
                        mask,
                        event_tap_callback,
                        ctx_ptr,
                    )
                };
                if port.is_null() {
                    let _ = tx.send(Err(PlatformError::PermissionDenied(
                        "CGEventTapCreate returned null (grant Accessibility permission)".into(),
                    )));
                    return;
                }
                ctx.tap_port = port;

                // SAFETY: `port` is non-null; attach to current thread's `CFRunLoop` and run.
                unsafe {
                    let src = CFMachPortCreateRunLoopSource(ptr::null(), port, 0);
                    let rl = CFRunLoopGetCurrent();
                    CFRunLoopAddSource(rl, src, kCFRunLoopCommonModes);
                    CGEventTapEnable(port, true);
                    let _ = tx.send(Ok(rl as usize));
                    CFRunLoopRun();
                    CGAssociateMouseAndMouseCursorPosition(true);
                    CGDisplayShowCursor(CGMainDisplayID());
                    CFRelease(src.cast());
                    CFRelease(port.cast());
                }
                drop(ctx);
            })
            .map_err(PlatformError::Io)?;

        let run_loop = rx
            .recv()
            .map_err(|_| PlatformError::Unavailable("capture thread exited early".into()))??;

        Ok(Self {
            control,
            run_loop,
            handle: Some(handle),
        })
    }
}

impl Drop for MacInputCapture {
    fn drop(&mut self) {
        self.control.set_streaming_remote(false);
        if self.run_loop != 0 {
            // SAFETY: `CFRunLoopStop` is thread-safe per Apple documentation.
            unsafe {
                CFRunLoopStop(self.run_loop as CFRunLoopRef);
            }
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}
