//! macOS Quartz (`CGEventPost`) input injector with self-injection tagging.

use std::ptr;
use std::time::Instant;

use plugged_in_protocol::key_state::MacModifierFlagsState;
use plugged_in_protocol::{InputEvent, InputKind, MouseAccumulator, ScrollPhase};

use crate::click_state::MouseClickStateTracker;
use crate::keymap::{ModifierPolicy, plan_macos_key_event};
use crate::macos::ffi::*;
use crate::text_commit::{MacTextStep, plan_macos_text_steps};
use crate::traits::{
    CapturedDisplayGeometry, DisplayBounds, InputInjector, PLUGGED_IN_SELF_TAG, PlatformError,
};

/// Convert protocol [`ScrollPhase`] to Apple `kCGScrollWheelEventScrollPhase` bitmask.
pub(crate) const fn protocol_scroll_phase_to_cg(phase: ScrollPhase) -> i64 {
    match phase {
        ScrollPhase::None => 0,
        ScrollPhase::MayBegin => kCGScrollPhaseMayBegin,
        ScrollPhase::Began => kCGScrollPhaseBegan,
        ScrollPhase::Changed => kCGScrollPhaseChanged,
        ScrollPhase::Ended => kCGScrollPhaseEnded,
        ScrollPhase::Cancelled => kCGScrollPhaseCancelled,
    }
}

/// Convert protocol [`ScrollPhase`] to Apple `kCGScrollWheelEventMomentumPhase` enum value.
pub(crate) const fn protocol_momentum_phase_to_cg(phase: ScrollPhase) -> i64 {
    match phase {
        ScrollPhase::Began => kCGMomentumScrollPhaseBegin,
        ScrollPhase::Changed => kCGMomentumScrollPhaseContinue,
        ScrollPhase::Ended => kCGMomentumScrollPhaseEnd,
        ScrollPhase::None | ScrollPhase::MayBegin | ScrollPhase::Cancelled => {
            kCGMomentumScrollPhaseNone
        }
    }
}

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

/// Query a display's backing pixel dimensions via `CGDisplayCopyDisplayMode`.
/// Uses `CGMainDisplayID()` when `display_id` is `None` or `Some(0)`, falling back to logical
/// dimensions if CoreGraphics reports `0` backing pixels.
pub fn query_display_pixel_size(display_id: Option<u32>) -> Option<(u32, u32)> {
    let id = match display_id {
        Some(id) if id != 0 => id,
        _ => {
            // SAFETY: `CGMainDisplayID` is a pure read-only CoreGraphics query.
            unsafe { CGMainDisplayID() }
        }
    };
    if id == 0 {
        return None;
    }
    // SAFETY: Returns a +1 `CGDisplayModeRef` (or null), always released via `CGDisplayModeRelease`.
    let mode = unsafe { CGDisplayCopyDisplayMode(id) };
    if mode.is_null() {
        return None;
    }
    // SAFETY: `mode` is non-null; read its dimensions and release immediately.
    let (logical_w, logical_h, pixel_w, pixel_h) = unsafe {
        let lw = CGDisplayModeGetWidth(mode);
        let lh = CGDisplayModeGetHeight(mode);
        let pw = CGDisplayModeGetPixelWidth(mode);
        let ph = CGDisplayModeGetPixelHeight(mode);
        CGDisplayModeRelease(mode);
        (lw, lh, pw, ph)
    };
    let (w, h) = if pixel_w > 0 && pixel_h > 0 {
        (pixel_w, pixel_h)
    } else if logical_w > 0 && logical_h > 0 {
        (logical_w, logical_h)
    } else {
        return None;
    };
    Some((
        u32::try_from(w).unwrap_or(u32::MAX),
        u32::try_from(h).unwrap_or(u32::MAX),
    ))
}

/// Query a display's logical dimensions and HiDPI scale factor via `CGDisplayCopyDisplayMode`.
/// Uses `CGMainDisplayID()` when `display_id` is `None` or `Some(0)`.
pub fn query_display_geometry(display_id: Option<u32>) -> Option<CapturedDisplayGeometry> {
    let id = match display_id {
        Some(id) if id != 0 => id,
        _ => {
            // SAFETY: `CGMainDisplayID` is a pure read-only CoreGraphics query.
            unsafe { CGMainDisplayID() }
        }
    };
    if id == 0 {
        return None;
    }
    // SAFETY: Returns a +1 `CGDisplayModeRef` (or null), always released via `CGDisplayModeRelease`.
    let mode = unsafe { CGDisplayCopyDisplayMode(id) };
    if mode.is_null() {
        return None;
    }
    // SAFETY: `mode` is non-null; read its dimensions and release immediately.
    let (logical_w, logical_h, pixel_w) = unsafe {
        let lw = CGDisplayModeGetWidth(mode);
        let lh = CGDisplayModeGetHeight(mode);
        let pw = CGDisplayModeGetPixelWidth(mode);
        let _ph = CGDisplayModeGetPixelHeight(mode);
        CGDisplayModeRelease(mode);
        (lw, lh, pw)
    };
    if logical_w == 0 || logical_h == 0 {
        return None;
    }
    let scale_milli = if pixel_w > 0 {
        (((pixel_w as u64) * 1000 + (logical_w as u64) / 2) / (logical_w as u64)).clamp(500, 4000)
            as u32
    } else {
        1000
    };
    Some(CapturedDisplayGeometry {
        display_id: id,
        logical_w: u32::try_from(logical_w).unwrap_or(u32::MAX),
        logical_h: u32::try_from(logical_h).unwrap_or(u32::MAX),
        scale_milli,
    })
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
    modifier_state: MacModifierFlagsState,
    buttons_down: u16,
    mouse_acc: MouseAccumulator,
    click_state: MouseClickStateTracker,
    epoch: Instant,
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
            modifier_state: MacModifierFlagsState::new(),
            buttons_down: 0,
            mouse_acc: MouseAccumulator::new(),
            click_state: MouseClickStateTracker::default(),
            epoch: Instant::now(),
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
}

impl InputInjector for MacInputInjector {
    fn inject(&mut self, event: &InputEvent) -> Result<(), PlatformError> {
        match event.kind {
            InputKind::MouseAbs => {
                let nx = (event.val_a as f64 / 65_535.0).clamp(0.0, 1.0);
                let ny = (event.val_b as f64 / 65_535.0).clamp(0.0, 1.0);
                let next_cursor = CGPoint {
                    x: self.bounds.x + nx * (self.bounds.width - 1.0),
                    y: self.bounds.y + ny * (self.bounds.height - 1.0),
                };
                let dx = (next_cursor.x - self.cursor.x).round() as i64;
                let dy = (next_cursor.y - self.cursor.y).round() as i64;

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
                        next_cursor,
                        kCGMouseButtonLeft,
                    );
                    if ev.is_null() {
                        return Err(PlatformError::Unavailable(
                            "CGEventCreateMouseEvent returned null for MouseAbs".into(),
                        ));
                    }
                    CGEventSetIntegerValueField(ev, kCGMouseEventDeltaX, dx);
                    CGEventSetIntegerValueField(ev, kCGMouseEventDeltaY, dy);
                    if self.buttons_down != 0 {
                        let drag_btn = if (self.buttons_down & 1) != 0 {
                            0
                        } else if (self.buttons_down & 2) != 0 {
                            1
                        } else {
                            2
                        };
                        CGEventSetIntegerValueField(
                            ev,
                            kCGMouseEventClickState,
                            self.click_state.current_click_state(drag_btn),
                        );
                    }
                    self.post_tagged(ev);
                }
                self.cursor = next_cursor;
            }
            InputKind::MouseAccum => {
                let Some((dx, dy)) =
                    self.mouse_acc
                        .apply_remote(event.seq, event.val_a, event.val_b)
                else {
                    return Ok(());
                };
                let next_cursor = CGPoint {
                    x: (self.cursor.x + dx as f64)
                        .clamp(self.bounds.x, self.bounds.x + self.bounds.width - 1.0),
                    y: (self.cursor.y + dy as f64)
                        .clamp(self.bounds.y, self.bounds.y + self.bounds.height - 1.0),
                };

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
                        next_cursor,
                        kCGMouseButtonLeft,
                    );
                    if ev.is_null() {
                        return Err(PlatformError::Unavailable(
                            "CGEventCreateMouseEvent returned null for MouseAccum".into(),
                        ));
                    }
                    CGEventSetIntegerValueField(ev, kCGMouseEventDeltaX, dx as i64);
                    CGEventSetIntegerValueField(ev, kCGMouseEventDeltaY, dy as i64);
                    if self.buttons_down != 0 {
                        let drag_btn = if (self.buttons_down & 1) != 0 {
                            0
                        } else if (self.buttons_down & 2) != 0 {
                            1
                        } else {
                            2
                        };
                        CGEventSetIntegerValueField(
                            ev,
                            kCGMouseEventClickState,
                            self.click_state.current_click_state(drag_btn),
                        );
                    }
                    self.post_tagged(ev);
                }
                self.cursor = next_cursor;
            }
            InputKind::MouseButton => {
                let down = event.val_a != 0;
                let btn_bit = 1u16.checked_shl(event.code as u32).unwrap_or(0);
                let (ev_type, btn) = match (event.code, down) {
                    (0, true) => (kCGEventLeftMouseDown, kCGMouseButtonLeft),
                    (0, false) => (kCGEventLeftMouseUp, kCGMouseButtonLeft),
                    (1, true) => (kCGEventRightMouseDown, kCGMouseButtonRight),
                    (1, false) => (kCGEventRightMouseUp, kCGMouseButtonRight),
                    (_, true) => (kCGEventOtherMouseDown, kCGMouseButtonCenter),
                    (_, false) => (kCGEventOtherMouseUp, kCGMouseButtonCenter),
                };
                let now_us = self.epoch.elapsed().as_micros() as u64;
                let click_count = if down {
                    self.click_state
                        .preview_down(event.code, self.cursor.x, self.cursor.y, now_us)
                } else {
                    self.click_state.current_click_state(event.code)
                };
                // SAFETY: `self.source` is valid; creates and posts a tagged button event
                // before committing local `click_state` and `buttons_down` (OS-before-logical).
                unsafe {
                    let ev = CGEventCreateMouseEvent(self.source, ev_type, self.cursor, btn);
                    if ev.is_null() {
                        return Err(PlatformError::Unavailable(
                            "CGEventCreateMouseEvent returned null".into(),
                        ));
                    }
                    CGEventSetIntegerValueField(ev, kCGMouseEventClickState, click_count);
                    CGEventSetIntegerValueField(ev, kCGMouseEventButtonNumber, event.code as i64);
                    CGEventSetFlags(ev, self.modifier_state.cg_event_flags());
                    self.post_tagged(ev);
                }
                if down {
                    self.click_state.commit_down(
                        event.code,
                        self.cursor.x,
                        self.cursor.y,
                        now_us,
                        click_count,
                    );
                    self.buttons_down |= btn_bit;
                } else {
                    let _ = self.click_state.on_up(event.code);
                    self.buttons_down &= !btn_bit;
                }
            }
            InputKind::KeyDown | InputKind::KeyUp => {
                let down = event.kind == InputKind::KeyDown;
                if let Some(plan) =
                    plan_macos_key_event(self.modifier_state, self.policy, event.code as u8, down)
                {
                    // SAFETY: `self.source` is valid; creates and posts a tagged keyboard event
                    // before committing `modifier_state` (OS-before-logical).
                    unsafe {
                        let ev = CGEventCreateKeyboardEvent(self.source, plan.virtual_key, down);
                        if ev.is_null() {
                            return Err(PlatformError::Unavailable(
                                "CGEventCreateKeyboardEvent returned null".into(),
                            ));
                        }
                        CGEventSetFlags(ev, plan.cg_flags);
                        self.post_tagged(ev);
                    }
                    self.modifier_state = plan.next_modifiers;
                }
            }
            InputKind::ScrollContinuous => {
                // Wire units are 1/256 px -> convert back to integer pixel delta.
                let dy_px = event.val_b / 256;
                let dx_px = event.val_a / 256;
                let (scroll_phase, momentum_phase) = ScrollPhase::unpack(event.code);
                let cg_scroll_phase = protocol_scroll_phase_to_cg(scroll_phase);
                let cg_momentum_phase = protocol_momentum_phase_to_cg(momentum_phase);
                // SAFETY: `self.source` is valid; creates and posts a tagged pixel scroll event
                // preserving continuous scroll and momentum phases for native macOS rubber-banding.
                unsafe {
                    let ev = CGEventCreateScrollWheelEvent(
                        self.source,
                        kCGScrollEventUnitPixel,
                        2,
                        dy_px,
                        dx_px,
                    );
                    if ev.is_null() {
                        return Err(PlatformError::Unavailable(
                            "CGEventCreateScrollWheelEvent returned null for ScrollContinuous"
                                .into(),
                        ));
                    }
                    CGEventSetIntegerValueField(ev, kCGScrollWheelEventIsContinuous, 1);
                    if cg_scroll_phase != 0 {
                        CGEventSetIntegerValueField(
                            ev,
                            kCGScrollWheelEventScrollPhase,
                            cg_scroll_phase,
                        );
                    }
                    if cg_momentum_phase != 0 {
                        CGEventSetIntegerValueField(
                            ev,
                            kCGScrollWheelEventMomentumPhase,
                            cg_momentum_phase,
                        );
                    }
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
                    if ev.is_null() {
                        return Err(PlatformError::Unavailable(
                            "CGEventCreateScrollWheelEvent returned null for ScrollDiscrete".into(),
                        ));
                    }
                    self.post_tagged(ev);
                }
            }
            InputKind::ReleaseAll => {
                self.modifier_state.clear();
                self.buttons_down = 0;
                self.click_state.reset();
            }
            InputKind::GesturePinch | InputKind::GestureSwipe => {
                return Err(PlatformError::Unavailable(format!(
                    "{:?} injection is not supported on macOS",
                    event.kind
                )));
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

    fn supports_text_commit(&self) -> bool {
        true
    }

    fn inject_text(&mut self, text: &str) -> Result<bool, PlatformError> {
        const KVK_RETURN: CGKeyCode = 0x24;
        const KVK_TAB: CGKeyCode = 0x30;
        const KVK_DELETE: CGKeyCode = 0x33;
        const KVK_FORWARD_DELETE: CGKeyCode = 0x75;

        let steps = plan_macos_text_steps(text);
        if steps.is_empty() {
            return Ok(true);
        }

        let post_virtual_key = |vk: CGKeyCode| -> Result<(), PlatformError> {
            for down in [true, false] {
                // SAFETY: `self.source` is valid; creates and posts a tagged keyboard event.
                unsafe {
                    let ev = CGEventCreateKeyboardEvent(self.source, vk, down);
                    if ev.is_null() {
                        return Err(PlatformError::Unavailable(
                            "CGEventCreateKeyboardEvent returned null during inject_text".into(),
                        ));
                    }
                    CGEventSetFlags(ev, 0);
                    self.post_tagged(ev);
                }
            }
            Ok(())
        };

        for step in steps {
            match step {
                MacTextStep::Return => post_virtual_key(KVK_RETURN)?,
                MacTextStep::Tab => post_virtual_key(KVK_TAB)?,
                MacTextStep::Backspace => post_virtual_key(KVK_DELETE)?,
                MacTextStep::ForwardDelete => post_virtual_key(KVK_FORWARD_DELETE)?,
                MacTextStep::UnicodeChunk(units) => {
                    for down in [true, false] {
                        // SAFETY: `self.source` is valid and `units` remains alive across
                        // `CGEventKeyboardSetUnicodeString`.
                        unsafe {
                            let ev = CGEventCreateKeyboardEvent(self.source, 0, down);
                            if ev.is_null() {
                                return Err(PlatformError::Unavailable(
                                    "CGEventCreateKeyboardEvent returned null during inject_text"
                                        .into(),
                                ));
                            }
                            CGEventSetFlags(ev, 0);
                            CGEventKeyboardSetUnicodeString(ev, units.len(), units.as_ptr());
                            self.post_tagged(ev);
                        }
                    }
                }
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugged_in_protocol::hid;

    #[test]
    fn mac_modifier_flags_constants_match_quartz_ffi_and_preserve_opposite_side() {
        assert_eq!(
            MacModifierFlagsState::CG_FLAG_ALPHA_SHIFT,
            kCGEventFlagMaskAlphaShift
        );
        assert_eq!(MacModifierFlagsState::CG_FLAG_SHIFT, kCGEventFlagMaskShift);
        assert_eq!(
            MacModifierFlagsState::CG_FLAG_CONTROL,
            kCGEventFlagMaskControl
        );
        assert_eq!(
            MacModifierFlagsState::CG_FLAG_ALTERNATE,
            kCGEventFlagMaskAlternate
        );
        assert_eq!(
            MacModifierFlagsState::CG_FLAG_COMMAND,
            kCGEventFlagMaskCommand
        );
        assert_eq!(MacModifierFlagsState::NX_DEVICE_LCTL, NX_DEVICELCTLKEYMASK);
        assert_eq!(MacModifierFlagsState::NX_DEVICE_RCTL, NX_DEVICERCTLKEYMASK);
        assert_eq!(
            MacModifierFlagsState::NX_DEVICE_LSHIFT,
            NX_DEVICELSHIFTKEYMASK
        );
        assert_eq!(
            MacModifierFlagsState::NX_DEVICE_RSHIFT,
            NX_DEVICERSHIFTKEYMASK
        );
        assert_eq!(MacModifierFlagsState::NX_DEVICE_LALT, NX_DEVICELALTKEYMASK);
        assert_eq!(MacModifierFlagsState::NX_DEVICE_RALT, NX_DEVICERALTKEYMASK);
        assert_eq!(MacModifierFlagsState::NX_DEVICE_LCMD, NX_DEVICELCMDKEYMASK);
        assert_eq!(MacModifierFlagsState::NX_DEVICE_RCMD, NX_DEVICERCMDKEYMASK);

        let mut st = MacModifierFlagsState::new();
        st = st.preview(hid::KEY_LEFT_SHIFT, true);
        st = st.preview(hid::KEY_RIGHT_SHIFT, true);
        st = st.preview(hid::KEY_LEFT_SHIFT, false);
        assert_eq!(
            st.cg_event_flags(),
            kCGEventFlagMaskShift | NX_DEVICERSHIFTKEYMASK
        );
        st.clear();
        assert_eq!(st.cg_event_flags(), 0);
    }

    #[test]
    fn mac_ctrl_arrow_plan_preserves_numeric_pad_and_secondary_fn() {
        use crate::keymap::{MACOS_CG_FLAG_NUMERIC_PAD, MACOS_CG_FLAG_SECONDARY_FN};

        let mut mods = MacModifierFlagsState::new();
        let ctrl_down =
            plan_macos_key_event(mods, ModifierPolicy::Physical, hid::KEY_LEFT_CTRL, true).unwrap();
        assert_eq!(
            ctrl_down.cg_flags,
            kCGEventFlagMaskControl | NX_DEVICELCTLKEYMASK
        );
        mods = ctrl_down.next_modifiers;

        for &(arrow_hid, expected_vk) in &[
            (hid::KEY_LEFT_ARROW, 123u16),
            (hid::KEY_RIGHT_ARROW, 124u16),
            (hid::KEY_DOWN_ARROW, 125u16),
            (hid::KEY_UP_ARROW, 126u16),
        ] {
            let down =
                plan_macos_key_event(mods, ModifierPolicy::Physical, arrow_hid, true).unwrap();
            assert_eq!(down.virtual_key, expected_vk);
            assert_eq!(
                down.cg_flags,
                kCGEventFlagMaskControl
                    | NX_DEVICELCTLKEYMASK
                    | MACOS_CG_FLAG_NUMERIC_PAD
                    | MACOS_CG_FLAG_SECONDARY_FN
            );
            let up =
                plan_macos_key_event(mods, ModifierPolicy::Physical, arrow_hid, false).unwrap();
            assert_eq!(up.cg_flags, down.cg_flags);
        }

        let ctrl_c =
            plan_macos_key_event(mods, ModifierPolicy::Physical, hid::KEY_C, true).unwrap();
        assert_eq!(
            ctrl_c.cg_flags,
            kCGEventFlagMaskControl | NX_DEVICELCTLKEYMASK
        );
    }

    #[test]
    fn scroll_and_momentum_phase_conversion_round_trips_with_viewer_tap() {
        use crate::macos::viewer_tap::{
            cg_momentum_phase_to_protocol, cg_scroll_phase_to_protocol,
        };

        for phase in [
            ScrollPhase::None,
            ScrollPhase::MayBegin,
            ScrollPhase::Began,
            ScrollPhase::Changed,
            ScrollPhase::Ended,
            ScrollPhase::Cancelled,
        ] {
            let cg = protocol_scroll_phase_to_cg(phase);
            assert_eq!(cg_scroll_phase_to_protocol(cg), phase);
        }

        for phase in [
            ScrollPhase::None,
            ScrollPhase::Began,
            ScrollPhase::Changed,
            ScrollPhase::Ended,
        ] {
            let cg = protocol_momentum_phase_to_cg(phase);
            assert_eq!(cg_momentum_phase_to_protocol(cg), phase);
        }
        assert_eq!(
            protocol_momentum_phase_to_cg(ScrollPhase::Cancelled),
            kCGMomentumScrollPhaseNone
        );
        assert_eq!(
            protocol_momentum_phase_to_cg(ScrollPhase::MayBegin),
            kCGMomentumScrollPhaseNone
        );
    }

    #[test]
    fn secure_event_input_query_succeeds() {
        let _active = is_secure_event_input_enabled();
    }
}
