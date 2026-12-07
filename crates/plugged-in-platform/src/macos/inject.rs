//! macOS Quartz (`CGEventPost`) input injector with self-injection tagging.

use std::ptr;

use plugged_in_protocol::{InputEvent, InputKind, MouseAccumulator, hid};

use crate::keymap::{ModifierPolicy, hid_to_macos};
use crate::macos::ffi::*;
use crate::traits::{DisplayBounds, InputInjector, PLUGGED_IN_SELF_TAG, PlatformError};

/// Returns `true` if this process currently has macOS Accessibility (TCC) trust.
/// Checks both `AXIsProcessTrusted()` and `CGPreflightPostEventAccess()` so live TCC toggles in
/// System Settings take effect immediately without waiting on an `HIServices` cache refresh.
pub fn has_accessibility_permission() -> bool {
    // SAFETY: Both functions are pure read-only macOS TCC status queries.
    unsafe { AXIsProcessTrusted() || CGPreflightPostEventAccess() }
}

/// Queries the real OS cursor location in logical desktop points via CoreGraphics.
pub fn current_cursor_pos() -> Option<(f64, f64)> {
    // SAFETY: `CGEventCreate` with null source returns a fresh event containing current cursor pos.
    let ev = unsafe { CGEventCreate(ptr::null_mut()) };
    if ev.is_null() {
        return None;
    }
    // SAFETY: `ev` is non-null; release immediately after reading location.
    let pt = unsafe {
        let p = CGEventGetLocation(ev);
        CFRelease(ev.cast());
        p
    };
    Some((pt.x, pt.y))
}

/// Returns the union logical desktop bounds across all online macOS displays
/// (so multi-monitor setups detect the true outer Left/Right/Top/Bottom edges).
pub fn main_display_bounds() -> DisplayBounds {
    let mut ids = [0u32; 16];
    let mut count = 0u32;
    // SAFETY: `ids` has capacity 16 and `count` is a valid out-pointer.
    let err = unsafe { CGGetOnlineDisplayList(16, ids.as_mut_ptr(), &mut count) };
    if err == 0 && count > 0 {
        let mut min_x = f64::INFINITY;
        let mut min_y = f64::INFINITY;
        let mut max_x = f64::NEG_INFINITY;
        let mut max_y = f64::NEG_INFINITY;
        for &id in &ids[..(count as usize).min(16)] {
            // SAFETY: `id` is a valid online `CGDirectDisplayID`.
            let r = unsafe { CGDisplayBounds(id) };
            min_x = min_x.min(r.origin.x);
            min_y = min_y.min(r.origin.y);
            max_x = max_x.max(r.origin.x + r.size.width);
            max_y = max_y.max(r.origin.y + r.size.height);
        }
        return DisplayBounds {
            x: min_x,
            y: min_y,
            width: (max_x - min_x).max(1.0),
            height: (max_y - min_y).max(1.0),
        };
    }
    // SAFETY: `CGMainDisplayID` and `CGDisplayBounds` take value types and return a POD `CGRect`.
    let rect = unsafe { CGDisplayBounds(CGMainDisplayID()) };
    DisplayBounds {
        x: rect.origin.x,
        y: rect.origin.y,
        width: rect.size.width.max(1.0),
        height: rect.size.height.max(1.0),
    }
}

pub struct MacInputInjector {
    source: CGEventSourceRef,
    policy: ModifierPolicy,
    cursor: CGPoint,
    bounds: DisplayBounds,
    active_flags: CGEventFlags,
    buttons_down: u16,
    mouse_acc: MouseAccumulator,
}

// SAFETY: `CGEventSourceRef` is an immutable CoreFoundation reference owned exclusively
// by `MacInputInjector` and only accessed via `&mut self` on the dedicated inject thread.
unsafe impl Send for MacInputInjector {}

impl Drop for MacInputInjector {
    fn drop(&mut self) {
        if !self.source.is_null() {
            // SAFETY: `self.source` was created via `CGEventSourceCreate` and is non-null.
            unsafe { CFRelease(self.source.cast()) };
        }
    }
}

impl MacInputInjector {
    pub fn new(policy: ModifierPolicy) -> Result<Self, PlatformError> {
        if !has_accessibility_permission() {
            return Err(PlatformError::PermissionDenied(
                "macOS Accessibility permission required (System Settings -> Privacy & Security -> Accessibility)".into(),
            ));
        }
        // SAFETY: `CGEventSourceCreate` returns a retained `CGEventSourceRef` or null.
        let source = unsafe { CGEventSourceCreate(kCGEventSourceStateHIDSystemState) };
        if source.is_null() {
            return Err(PlatformError::Unavailable(
                "CGEventSourceCreate returned null".into(),
            ));
        }
        // SAFETY: Disables Apple's default 0.25s post-event local suppression interval on our source.
        unsafe {
            CGEventSourceSetLocalEventsSuppressionInterval(source, 0.0);
        }
        let bounds = main_display_bounds();
        // Query current cursor location via an empty `CGEventCreate`.
        let cursor = {
            // SAFETY: `CGEventCreate` with null source returns a fresh event containing current cursor pos.
            let ev = unsafe { CGEventCreate(ptr::null_mut()) };
            if ev.is_null() {
                CGPoint {
                    x: bounds.x + bounds.width / 2.0,
                    y: bounds.y + bounds.height / 2.0,
                }
            } else {
                // SAFETY: `ev` is non-null; release immediately after reading location.
                unsafe {
                    let p = CGEventGetLocation(ev);
                    CFRelease(ev.cast());
                    p
                }
            }
        };
        Ok(Self {
            source,
            policy,
            cursor,
            bounds,
            active_flags: 0,
            buttons_down: 0,
            mouse_acc: MouseAccumulator::new(),
        })
    }

    fn post_tagged(&self, ev: CGEventRef) {
        if ev.is_null() {
            return;
        }
        // SAFETY: `ev` is a valid non-null `CGEventRef` created by CoreGraphics; tag & release it.
        unsafe {
            CGEventSetIntegerValueField(ev, kCGEventSourceUserData, PLUGGED_IN_SELF_TAG);
            CGEventPost(kCGHIDEventTap, ev);
            CFRelease(ev.cast());
        }
    }

    fn update_modifier_flags(&mut self, mapped_hid: u8, down: bool) {
        let mask = match mapped_hid {
            hid::KEY_LEFT_SHIFT => kCGEventFlagMaskShift | NX_DEVICELSHIFTKEYMASK,
            hid::KEY_RIGHT_SHIFT => kCGEventFlagMaskShift | NX_DEVICERSHIFTKEYMASK,
            hid::KEY_LEFT_CTRL => kCGEventFlagMaskControl | NX_DEVICELCTLKEYMASK,
            hid::KEY_RIGHT_CTRL => kCGEventFlagMaskControl | NX_DEVICERCTLKEYMASK,
            hid::KEY_LEFT_ALT => kCGEventFlagMaskAlternate | NX_DEVICELALTKEYMASK,
            hid::KEY_RIGHT_ALT => kCGEventFlagMaskAlternate | NX_DEVICERALTKEYMASK,
            hid::KEY_LEFT_GUI => kCGEventFlagMaskCommand | NX_DEVICELCMDKEYMASK,
            hid::KEY_RIGHT_GUI => kCGEventFlagMaskCommand | NX_DEVICERCMDKEYMASK,
            hid::KEY_CAPS_LOCK => kCGEventFlagMaskAlphaShift,
            _ => 0,
        };
        if mask == 0 {
            return;
        }
        if down {
            self.active_flags |= mask;
        } else {
            self.active_flags &= !mask;
        }
    }
}

impl InputInjector for MacInputInjector {
    fn inject(&mut self, event: &InputEvent) -> Result<(), PlatformError> {
        match event.kind {
            InputKind::MouseAbs => {
                let nx = (event.val_a as f64 / 65_535.0).clamp(0.0, 1.0);
                let ny = (event.val_b as f64 / 65_535.0).clamp(0.0, 1.0);
                let next_x = self.bounds.x + nx * (self.bounds.width - 1.0);
                let next_y = self.bounds.y + ny * (self.bounds.height - 1.0);
                let dx = (next_x - self.cursor.x).round() as i64;
                let dy = (next_y - self.cursor.y).round() as i64;
                self.cursor.x = next_x;
                self.cursor.y = next_y;

                let ev_type = if (self.buttons_down & 1) != 0 {
                    kCGEventLeftMouseDragged
                } else if (self.buttons_down & 2) != 0 {
                    kCGEventRightMouseDragged
                } else if self.buttons_down != 0 {
                    kCGEventOtherMouseDragged
                } else {
                    kCGEventMouseMoved
                };
                // SAFETY: `self.source` is valid; creates and posts a tagged absolute mouse move.
                unsafe {
                    let ev = CGEventCreateMouseEvent(
                        self.source,
                        ev_type,
                        self.cursor,
                        kCGMouseButtonLeft,
                    );
                    if !ev.is_null() {
                        CGEventSetIntegerValueField(ev, kCGMouseEventDeltaX, dx);
                        CGEventSetIntegerValueField(ev, kCGMouseEventDeltaY, dy);
                        self.post_tagged(ev);
                    }
                }
            }
            InputKind::MouseAccum => {
                let Some((dx, dy)) = self.mouse_acc.apply_remote(event.seq, event.val_a, event.val_b) else {
                    return Ok(());
                };
                self.cursor.x = (self.cursor.x + dx as f64)
                    .clamp(self.bounds.x, self.bounds.x + self.bounds.width - 1.0);
                self.cursor.y = (self.cursor.y + dy as f64)
                    .clamp(self.bounds.y, self.bounds.y + self.bounds.height - 1.0);

                let ev_type = if (self.buttons_down & 1) != 0 {
                    kCGEventLeftMouseDragged
                } else if (self.buttons_down & 2) != 0 {
                    kCGEventRightMouseDragged
                } else if self.buttons_down != 0 {
                    kCGEventOtherMouseDragged
                } else {
                    kCGEventMouseMoved
                };

                // SAFETY: `self.source` is valid; creates and posts a tagged mouse move/drag event.
                unsafe {
                    let ev = CGEventCreateMouseEvent(
                        self.source,
                        ev_type,
                        self.cursor,
                        kCGMouseButtonLeft,
                    );
                    if !ev.is_null() {
                        CGEventSetIntegerValueField(ev, kCGMouseEventDeltaX, dx as i64);
                        CGEventSetIntegerValueField(ev, kCGMouseEventDeltaY, dy as i64);
                        self.post_tagged(ev);
                    }
                }
            }
            InputKind::MouseButton => {
                let down = event.val_a != 0;
                let btn_bit = 1u16.checked_shl(event.code as u32).unwrap_or(0);
                if down {
                    self.buttons_down |= btn_bit;
                } else {
                    self.buttons_down &= !btn_bit;
                }
                let (ev_type, btn) = match (event.code, down) {
                    (0, true) => (kCGEventLeftMouseDown, kCGMouseButtonLeft),
                    (0, false) => (kCGEventLeftMouseUp, kCGMouseButtonLeft),
                    (1, true) => (kCGEventRightMouseDown, kCGMouseButtonRight),
                    (1, false) => (kCGEventRightMouseUp, kCGMouseButtonRight),
                    (_, true) => (kCGEventOtherMouseDown, kCGMouseButtonCenter),
                    (_, false) => (kCGEventOtherMouseUp, kCGMouseButtonCenter),
                };
                // SAFETY: `self.source` is valid; creates and posts a tagged button event.
                unsafe {
                    let ev = CGEventCreateMouseEvent(self.source, ev_type, self.cursor, btn);
                    if !ev.is_null() {
                        CGEventSetIntegerValueField(ev, kCGMouseEventButtonNumber, event.code as i64);
                        CGEventSetFlags(ev, self.active_flags);
                        self.post_tagged(ev);
                    }
                }
            }
            InputKind::KeyDown | InputKind::KeyUp => {
                let down = event.kind == InputKind::KeyDown;
                let mapped = self.policy.map_hid(event.code as u8);
                self.update_modifier_flags(mapped, down);
                if let Some(vk) = hid_to_macos(mapped) {
                    // SAFETY: `self.source` is valid; creates and posts a tagged keyboard event.
                    unsafe {
                        let ev = CGEventCreateKeyboardEvent(self.source, vk, down);
                        if !ev.is_null() {
                            CGEventSetFlags(ev, self.active_flags);
                            self.post_tagged(ev);
                        }
                    }
                }
            }
            InputKind::ScrollContinuous => {
                // Wire units are 1/256 px -> convert back to integer pixel delta.
                let dy_px = event.val_b / 256;
                let dx_px = event.val_a / 256;
                // SAFETY: `self.source` is valid; creates and posts a tagged pixel scroll event.
                unsafe {
                    let ev = CGEventCreateScrollWheelEvent(
                        self.source,
                        kCGScrollEventUnitPixel,
                        2,
                        dy_px,
                        dx_px,
                    );
                    self.post_tagged(ev);
                }
            }
            InputKind::ScrollDiscrete => {
                // Wire units are v120 (120 = 1 detent).
                let dy_lines = event.val_b / 120;
                let dx_lines = event.val_a / 120;
                // SAFETY: `self.source` is valid; creates and posts a tagged line scroll event.
                unsafe {
                    let ev = CGEventCreateScrollWheelEvent(
                        self.source,
                        kCGScrollEventUnitLine,
                        2,
                        dy_lines,
                        dx_lines,
                    );
                    self.post_tagged(ev);
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn warp_normalized(&mut self, norm_x: f64, norm_y: f64) -> Result<(), PlatformError> {
        self.cursor = CGPoint {
            x: self.bounds.x + norm_x.clamp(0.0, 1.0) * (self.bounds.width - 1.0),
            y: self.bounds.y + norm_y.clamp(0.0, 1.0) * (self.bounds.height - 1.0),
        };
        // SAFETY: `CGWarpMouseCursorPosition` takes a POD `CGPoint`.
        unsafe {
            CGWarpMouseCursorPosition(self.cursor);
        }
        Ok(())
    }

    fn reset_mouse_accumulator(&mut self) {
        self.mouse_acc.reset();
    }
}
