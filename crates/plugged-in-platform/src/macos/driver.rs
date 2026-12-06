//! Real OS-level macOS synthetic mouse & keyboard driver (`CGEventPost` with `PLUGGED_IN_PROBE_TAG`).
//!
//! Posts authentic Quartz HID events into `kCGHIDEventTap` so `MacInputCapture`'s `CGEventTap`
//! exercises the exact same OS capture, edge barrier, cursor parking, warp-spike suppression,
//! `rtrb` wakeup, and QUIC pipeline as a physical mouse—while preserving instant human takeover.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use plugged_in_protocol::hid;

use crate::keymap::hid_to_macos;
use crate::macos::capture::CaptureControl;
use crate::macos::ffi::*;
use crate::macos::inject::{current_cursor_pos, has_accessibility_permission, main_display_bounds};
use crate::now_monotonic_us;
use crate::traits::{
    DisplayBounds, PLUGGED_IN_PROBE_TAG, PlatformError, SyntheticMouseDriver,
};

pub struct MacSyntheticDriver {
    source: CGEventSourceRef,
    bounds: DisplayBounds,
    cursor: CGPoint,
    active_flags: CGEventFlags,
    buttons_down: u16,
    held_keys: [bool; 256],
    last_post_us: u64,
    restore_cursor_on_drop: bool,
    capture_control: Option<Arc<CaptureControl>>,
}

// SAFETY: `CGEventSourceRef` is an immutable CoreFoundation reference owned exclusively
// by `MacSyntheticDriver` and only accessed via `&mut self`.
unsafe impl Send for MacSyntheticDriver {}

impl Drop for MacSyntheticDriver {
    fn drop(&mut self) {
        let _ = self.release_all();
        if let Some(ref ctrl) = self.capture_control {
            ctrl.probe_mode.store(false, Ordering::SeqCst);
            ctrl.set_streaming_remote(false);
        } else if self.restore_cursor_on_drop {
            // SAFETY: Safety-net restore of local cursor association & visibility on drop.
            unsafe {
                CGAssociateMouseAndMouseCursorPosition(1);
                CGDisplayShowCursor(CGMainDisplayID());
            }
        }
        if !self.source.is_null() {
            // SAFETY: `self.source` was created via `CGEventSourceCreate` and is non-null.
            unsafe { CFRelease(self.source.cast()) };
        }
    }
}

impl MacSyntheticDriver {
    pub fn new() -> Result<Self, PlatformError> {
        if !has_accessibility_permission() {
            return Err(PlatformError::PermissionDenied(
                "macOS Accessibility permission required for synthetic HID driver".into(),
            ));
        }
        // SAFETY: `CGEventSourceCreate` returns a retained `CGEventSourceRef` or null.
        let source = unsafe { CGEventSourceCreate(kCGEventSourceStateHIDSystemState) };
        if source.is_null() {
            return Err(PlatformError::Unavailable(
                "CGEventSourceCreate returned null".into(),
            ));
        }
        // SAFETY: Prevents synthetic probe events from triggering Quartz's 0.25s local suppression.
        unsafe {
            CGEventSourceSetLocalEventsSuppressionInterval(source, 0.0);
        }
        let bounds = main_display_bounds();
        let (x, y) = current_cursor_pos()
            .unwrap_or((bounds.x + bounds.width * 0.5, bounds.y + bounds.height * 0.5));
        Ok(Self {
            source,
            bounds,
            cursor: CGPoint { x, y },
            active_flags: 0,
            buttons_down: 0,
            held_keys: [false; 256],
            last_post_us: 0,
            restore_cursor_on_drop: true,
            capture_control: None,
        })
    }

    /// Attach an active [`CaptureControl`] to enable exact `CGEventPost -> CGEventTap`
    /// overhead timing and instant human-takeover abort on physical input.
    pub fn attach_capture_control(&mut self, control: Arc<CaptureControl>) {
        control.human_override.store(false, Ordering::SeqCst);
        control.probe_mode.store(true, Ordering::SeqCst);
        self.capture_control = Some(control);
    }

    /// Returns `true` if a physical human input event aborted this probe run.
    pub fn human_override_triggered(&self) -> bool {
        self.capture_control
            .as_ref()
            .is_some_and(|c| c.human_override.load(Ordering::Relaxed))
    }

    /// Sync internal cursor tracker with the real macOS cursor position.
    pub fn sync_cursor(&mut self) {
        if let Some((x, y)) = current_cursor_pos() {
            self.cursor = CGPoint { x, y };
        }
    }

    fn check_human_override(&self) -> Result<(), PlatformError> {
        if self.human_override_triggered() {
            let info = self
                .capture_control
                .as_ref()
                .map(|c| c.human_override_info.load(Ordering::Relaxed))
                .unwrap_or(0);
            let ev_type = (info >> 32) as u32;
            let tag_lo = (info & 0xFFFF_FFFF) as u32;
            return Err(PlatformError::Unavailable(format!(
                "synthetic probe aborted: physical human input detected (cg_event_type={ev_type}, tag_lo=0x{tag_lo:08x})"
            )));
        }
        Ok(())
    }

    fn post_probe(&mut self, ev: CGEventRef) -> Result<(), PlatformError> {
        self.check_human_override()?;
        if ev.is_null() {
            return Ok(());
        }
        let now = now_monotonic_us();
        self.last_post_us = now;
        if let Some(ref ctrl) = self.capture_control {
            ctrl.probe_post_us.store(now, Ordering::Relaxed);
        }
        // SAFETY: `ev` is a valid non-null `CGEventRef`; tag with `PLUGGED_IN_PROBE_TAG` and post.
        unsafe {
            CGEventSetIntegerValueField(ev, kCGEventSourceUserData, PLUGGED_IN_PROBE_TAG);
            CGEventPost(kCGHIDEventTap, ev);
            CFRelease(ev.cast());
        }
        Ok(())
    }

    fn update_modifier_flags(&mut self, hid_code: u8, down: bool) {
        let mask = match hid_code {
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

impl SyntheticMouseDriver for MacSyntheticDriver {
    fn display_bounds(&self) -> DisplayBounds {
        self.bounds
    }

    fn cursor_pos(&self) -> Option<(f64, f64)> {
        current_cursor_pos()
    }

    fn warp_abs(&mut self, x: f64, y: f64) -> Result<(), PlatformError> {
        self.check_human_override()?;
        self.cursor = CGPoint {
            x: x.clamp(self.bounds.x, self.bounds.x + self.bounds.width - 1.0),
            y: y.clamp(self.bounds.y, self.bounds.y + self.bounds.height - 1.0),
        };
        if let Some(ref ctrl) = self.capture_control {
            ctrl.suppress_warp_for_ms(50);
        }
        self.last_post_us = now_monotonic_us();
        // SAFETY: `CGWarpMouseCursorPosition` takes a POD `CGPoint`.
        unsafe {
            CGWarpMouseCursorPosition(self.cursor);
        }
        Ok(())
    }

    fn move_rel(&mut self, dx: i32, dy: i32) -> Result<(), PlatformError> {
        self.check_human_override()?;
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

        // SAFETY: `self.source` is valid; constructs mouse event with explicit HID deltas.
        let ev = unsafe {
            let e = CGEventCreateMouseEvent(
                self.source,
                ev_type,
                self.cursor,
                kCGMouseButtonLeft,
            );
            if !e.is_null() {
                CGEventSetIntegerValueField(e, kCGMouseEventDeltaX, dx as i64);
                CGEventSetIntegerValueField(e, kCGMouseEventDeltaY, dy as i64);
            }
            e
        };
        self.post_probe(ev)
    }

    fn mouse_button(&mut self, button: u16, down: bool) -> Result<(), PlatformError> {
        self.check_human_override()?;
        let bit = 1u16.checked_shl(button as u32).unwrap_or(0);
        if down {
            self.buttons_down |= bit;
        } else {
            self.buttons_down &= !bit;
        }
        let (ev_type, cg_btn) = match (button, down) {
            (0, true) => (kCGEventLeftMouseDown, kCGMouseButtonLeft),
            (0, false) => (kCGEventLeftMouseUp, kCGMouseButtonLeft),
            (1, true) => (kCGEventRightMouseDown, kCGMouseButtonRight),
            (1, false) => (kCGEventRightMouseUp, kCGMouseButtonRight),
            (_, true) => (kCGEventOtherMouseDown, kCGMouseButtonCenter),
            (_, false) => (kCGEventOtherMouseUp, kCGMouseButtonCenter),
        };
        // SAFETY: `self.source` is valid; constructs button event with active modifier flags.
        let ev = unsafe {
            let e = CGEventCreateMouseEvent(self.source, ev_type, self.cursor, cg_btn);
            if !e.is_null() {
                CGEventSetIntegerValueField(e, kCGMouseEventButtonNumber, button as i64);
                CGEventSetFlags(e, self.active_flags);
            }
            e
        };
        self.post_probe(ev)
    }

    fn key(&mut self, hid_code: u8, down: bool) -> Result<(), PlatformError> {
        self.check_human_override()?;
        self.held_keys[hid_code as usize] = down;
        self.update_modifier_flags(hid_code, down);
        if let Some(vk) = hid_to_macos(hid_code) {
            // SAFETY: `self.source` is valid; constructs keyboard event with active modifier flags.
            let ev = unsafe {
                let e = CGEventCreateKeyboardEvent(self.source, vk, down);
                if !e.is_null() {
                    CGEventSetFlags(e, self.active_flags);
                }
                e
            };
            self.post_probe(ev)?;
        }
        Ok(())
    }

    fn scroll_continuous(&mut self, dx_px: i32, dy_px: i32) -> Result<(), PlatformError> {
        self.check_human_override()?;
        // SAFETY: `self.source` is valid; constructs pixel-unit scroll wheel event.
        let ev = unsafe {
            CGEventCreateScrollWheelEvent(self.source, kCGScrollEventUnitPixel, 2, dy_px, dx_px)
        };
        self.post_probe(ev)
    }

    fn scroll_discrete(&mut self, dx_lines: i32, dy_lines: i32) -> Result<(), PlatformError> {
        self.check_human_override()?;
        // SAFETY: `self.source` is valid; constructs line-unit scroll wheel event.
        let ev = unsafe {
            CGEventCreateScrollWheelEvent(
                self.source,
                kCGScrollEventUnitLine,
                2,
                dy_lines,
                dx_lines,
            )
        };
        self.post_probe(ev)
    }

    fn last_post_us(&self) -> u64 {
        self.last_post_us
    }

    fn release_all(&mut self) -> Result<(), PlatformError> {
        // Bypass human_override check during cleanup so held inputs are always released.
        for code in 0..=255u8 {
            if self.held_keys[code as usize] {
                self.held_keys[code as usize] = false;
                self.update_modifier_flags(code, false);
                if let Some(vk) = hid_to_macos(code) {
                    // SAFETY: Releases synthetic key even during drop/abort cleanup.
                    unsafe {
                        let e = CGEventCreateKeyboardEvent(self.source, vk, false);
                        if !e.is_null() {
                            CGEventSetFlags(e, self.active_flags);
                            CGEventSetIntegerValueField(
                                e,
                                kCGEventSourceUserData,
                                PLUGGED_IN_PROBE_TAG,
                            );
                            CGEventPost(kCGHIDEventTap, e);
                            CFRelease(e.cast());
                        }
                    }
                }
            }
        }
        let buttons = self.buttons_down;
        self.buttons_down = 0;
        for btn in 0..8u16 {
            if (buttons & (1 << btn)) != 0 {
                let (ev_type, cg_btn) = match btn {
                    0 => (kCGEventLeftMouseUp, kCGMouseButtonLeft),
                    1 => (kCGEventRightMouseUp, kCGMouseButtonRight),
                    _ => (kCGEventOtherMouseUp, kCGMouseButtonCenter),
                };
                // SAFETY: Releases synthetic mouse button during cleanup.
                unsafe {
                    let e = CGEventCreateMouseEvent(self.source, ev_type, self.cursor, cg_btn);
                    if !e.is_null() {
                        CGEventSetIntegerValueField(
                            e,
                            kCGEventSourceUserData,
                            PLUGGED_IN_PROBE_TAG,
                        );
                        CGEventPost(kCGHIDEventTap, e);
                        CFRelease(e.cast());
                    }
                }
            }
        }
        Ok(())
    }

    fn set_restore_cursor_on_drop(&mut self, restore: bool) {
        self.restore_cursor_on_drop = restore;
    }
}
