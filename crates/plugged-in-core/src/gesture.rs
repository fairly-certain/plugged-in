//! Pure-Rust, zero-allocation multi-touch and trackpad gesture engine (`#![forbid(unsafe_code)]`).
//!
//! Translates raw normalized multi-touch pointer updates (`TouchPoint`, `TouchPhase`) into
//! fixed-size 32-byte wire [`InputEvent`]s (`MouseAbs`, `MouseButton`, `ScrollContinuous`)
//! without heap allocation on the hot path:
//! - Single-finger quick tap (`< 220 ms`, `< 1.5%` travel) -> Left `MouseButton` down + up.
//! - Two-finger quick tap (`< 250 ms`, `< 1.5%` travel) -> Right `MouseButton` down + up.
//! - Single-finger drag (`Direct` absolute OR `Trackpad` relative with velocity curve) -> `MouseAbs` (`0..=65535`).
//! - Two-finger vertical/horizontal drag -> `ScrollContinuous` (`Began` / `Changed` / `Ended` / `Cancelled`).
//! - Clean `Cancel` and all-fingers-up state reset guaranteeing zero stuck mouse buttons.

use plugged_in_protocol::{InputEvent, InputKind, ScrollPhase};

/// Maximum simultaneous active fingers tracked on the stack (zero heap allocation).
pub const MAX_TOUCH_FINGERS: usize = 5;

/// Maximum number of [`InputEvent`]s emitted by a single gesture transition.
pub const MAX_GESTURE_EVENTS: usize = 8;

/// Wire button index for primary/left mouse button.
pub const MOUSE_BUTTON_LEFT: u16 = 0;

/// Wire button index for secondary/right mouse button.
pub const MOUSE_BUTTON_RIGHT: u16 = 1;

/// Default maximum duration for a single-finger left-click tap (`220 ms`).
pub const DEFAULT_SINGLE_TAP_MAX_US: u64 = 220_000;

/// Default maximum duration for a two-finger right-click tap (`250 ms`).
pub const DEFAULT_TWO_FINGER_TAP_MAX_US: u64 = 250_000;

/// Default maximum normalized Euclidean travel (`1.5%` of surface) before a tap becomes a drag.
pub const DEFAULT_TAP_MAX_TRAVEL_NORM: f32 = 0.015;

/// Phase of an incoming pointer event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TouchPhase {
    Down,
    Move,
    Up,
    Cancel,
}

/// One normalized touch contact (`norm_x`, `norm_y` in `[0.0, 1.0]`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TouchPoint {
    pub id: u32,
    pub norm_x: f32,
    pub norm_y: f32,
}

impl TouchPoint {
    #[inline]
    #[must_use]
    pub const fn new(id: u32, norm_x: f32, norm_y: f32) -> Self {
        Self { id, norm_x, norm_y }
    }
}

/// Pointer mapping mode for single-finger movement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum TouchMode {
    /// Direct touchscreen mapping: finger position maps 1:1 to normalized desktop coordinates.
    #[default]
    Direct,
    /// Relative trackpad mapping: finger deltas move the virtual cursor with velocity acceleration.
    Trackpad,
}

/// Tunable thresholds and sensitivity curves for [`TouchGestureEngine`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TouchGestureConfig {
    pub mode: TouchMode,
    /// Single-finger tap maximum duration in microseconds (default `220_000` = `220 ms`).
    pub single_tap_max_us: u64,
    /// Two-finger tap maximum duration in microseconds (default `250_000` = `250 ms`).
    pub two_finger_tap_max_us: u64,
    /// Maximum normalized travel distance for a contact to still qualify as a tap (default `0.015`).
    pub tap_max_travel_norm: f32,
    /// Base linear multiplier for relative movement in [`TouchMode::Trackpad`].
    pub trackpad_gain: f32,
    /// Maximum velocity acceleration multiplier in [`TouchMode::Trackpad`] (`>= 1.0`).
    pub trackpad_accel_max: f32,
    /// Logical scroll pixels per full-surface normalized two-finger drag (`1.0` travel).
    pub scroll_scale_px: f32,
    /// If `true`, scroll deltas follow finger direction (natural scrolling); otherwise inverted.
    pub natural_scroll: bool,
    /// If `true`, single-finger drag holds the left mouse button down until lift/cancel.
    pub drag_holds_left_button: bool,
}

impl Default for TouchGestureConfig {
    fn default() -> Self {
        Self {
            mode: TouchMode::Direct,
            single_tap_max_us: DEFAULT_SINGLE_TAP_MAX_US,
            two_finger_tap_max_us: DEFAULT_TWO_FINGER_TAP_MAX_US,
            tap_max_travel_norm: DEFAULT_TAP_MAX_TRAVEL_NORM,
            trackpad_gain: 1.2,
            trackpad_accel_max: 2.8,
            scroll_scale_px: 900.0,
            natural_scroll: true,
            drag_holds_left_button: false,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct ActiveFinger {
    id: u32,
    start_x: f32,
    start_y: f32,
    last_x: f32,
    last_y: f32,
    last_ts_us: u64,
    max_travel: f32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
enum GestureState {
    #[default]
    Idle,
    SinglePending,
    SingleDrag,
    TwoFingerPending,
    TwoFingerScroll,
    /// Gesture already completed (e.g. scroll ended or >2 fingers); wait until all fingers lift.
    Consumed,
}

struct EventSink<'a> {
    out: &'a mut [InputEvent; MAX_GESTURE_EVENTS],
    len: usize,
}

impl<'a> EventSink<'a> {
    #[inline]
    fn new(out: &'a mut [InputEvent; MAX_GESTURE_EVENTS]) -> Self {
        Self { out, len: 0 }
    }

    #[inline]
    fn push(&mut self, ev: InputEvent) {
        if self.len < MAX_GESTURE_EVENTS {
            self.out[self.len] = ev;
            self.len += 1;
        }
    }
}

/// Zero-allocation stack-resident multi-touch / trackpad gesture recognizer.
#[derive(Clone, Debug)]
pub struct TouchGestureEngine {
    config: TouchGestureConfig,
    fingers: [Option<ActiveFinger>; MAX_TOUCH_FINGERS],
    state: GestureState,
    gesture_start_ts_us: u64,
    max_fingers_in_gesture: u8,
    max_travel_in_gesture: f32,
    two_finger_start_centroid: (f32, f32),
    two_finger_last_centroid: (f32, f32),
    cursor_x: f32,
    cursor_y: f32,
    held_buttons_mask: u16,
    next_seq: u64,
}

impl Default for TouchGestureEngine {
    fn default() -> Self {
        Self::new(TouchGestureConfig::default())
    }
}

impl TouchGestureEngine {
    /// Construct a new gesture engine with the given configuration.
    #[must_use]
    pub const fn new(config: TouchGestureConfig) -> Self {
        Self {
            config,
            fingers: [None; MAX_TOUCH_FINGERS],
            state: GestureState::Idle,
            gesture_start_ts_us: 0,
            max_fingers_in_gesture: 0,
            max_travel_in_gesture: 0.0,
            two_finger_start_centroid: (0.0, 0.0),
            two_finger_last_centroid: (0.0, 0.0),
            cursor_x: 0.5,
            cursor_y: 0.5,
            held_buttons_mask: 0,
            next_seq: 0,
        }
    }

    /// Current configuration.
    #[inline]
    #[must_use]
    pub const fn config(&self) -> TouchGestureConfig {
        self.config
    }

    /// Switch pointer mode (`Direct` vs `Trackpad`) at runtime, cancelling any active gesture
    /// cleanly (matching [`crate::viewport::ViewportTouchEngine::set_mode`]).
    /// Callers that need the emitted release/cancel wire events should call [`Self::cancel_all`]
    /// first.
    #[inline]
    pub fn set_mode(&mut self, mode: TouchMode) {
        if self.config.mode == mode {
            return;
        }
        self.held_buttons_mask = 0;
        self.fingers = [None; MAX_TOUCH_FINGERS];
        self.reset_gesture_tracking();
        self.config.mode = mode;
    }

    /// Current pointer mode.
    #[inline]
    #[must_use]
    pub const fn mode(&self) -> TouchMode {
        self.config.mode
    }

    /// Current virtual cursor position normalized to `[0.0, 1.0]`.
    #[inline]
    #[must_use]
    pub const fn cursor_norm(&self) -> (f32, f32) {
        (self.cursor_x, self.cursor_y)
    }

    /// Current bitmask of logically held mouse buttons (must be `0` whenever idle/cancelled).
    #[inline]
    #[must_use]
    pub const fn held_buttons_mask(&self) -> u16 {
        self.held_buttons_mask
    }

    /// Current count of active finger contacts (`0..=MAX_TOUCH_FINGERS`).
    #[inline]
    #[must_use]
    pub fn active_finger_count(&self) -> usize {
        self.fingers.iter().filter(|slot| slot.is_some()).count()
    }

    /// Last emitted sequence number.
    #[inline]
    #[must_use]
    pub const fn last_seq(&self) -> u64 {
        self.next_seq
    }

    /// Seed the monotonic event sequence counter (for sharing a sequence space with other inputs).
    #[inline]
    pub fn set_seq(&mut self, seq: u64) {
        self.next_seq = seq;
    }

    /// Process a single pointer contact update, writing up to [`MAX_GESTURE_EVENTS`] events into
    /// `out` and returning the number of events written (`0..=MAX_GESTURE_EVENTS`).
    ///
    /// Performs zero heap allocations.
    pub fn process_touch(
        &mut self,
        point: TouchPoint,
        phase: TouchPhase,
        ts_us: u64,
        out: &mut [InputEvent; MAX_GESTURE_EVENTS],
    ) -> usize {
        let mut sink = EventSink::new(out);
        let nx = sanitize_norm(point.norm_x);
        let ny = sanitize_norm(point.norm_y);

        match phase {
            TouchPhase::Down => {
                self.handle_down(point.id, nx, ny, ts_us, &mut sink);
            }
            TouchPhase::Move => {
                self.handle_move(point.id, nx, ny, ts_us, &mut sink);
            }
            TouchPhase::Up => {
                self.handle_up(point.id, nx, ny, ts_us, &mut sink);
            }
            TouchPhase::Cancel => {
                self.cancel_all_into(ts_us, &mut sink);
            }
        }

        sink.len
    }

    /// Cancel all active contacts, end any active scroll, release every held mouse button, and
    /// return the engine cleanly to `Idle`.
    pub fn cancel_all(&mut self, ts_us: u64, out: &mut [InputEvent; MAX_GESTURE_EVENTS]) -> usize {
        let mut sink = EventSink::new(out);
        self.cancel_all_into(ts_us, &mut sink);
        sink.len
    }

    fn handle_down(&mut self, id: u32, nx: f32, ny: f32, ts_us: u64, sink: &mut EventSink<'_>) {
        let prev_active = self.active_finger_count();
        self.upsert_finger(ActiveFinger {
            id,
            start_x: nx,
            start_y: ny,
            last_x: nx,
            last_y: ny,
            last_ts_us: ts_us,
            max_travel: 0.0,
        });
        let active = self.active_finger_count();
        if prev_active == 0 {
            self.gesture_start_ts_us = ts_us;
            self.max_fingers_in_gesture = 1;
            self.max_travel_in_gesture = 0.0;
        } else {
            self.max_fingers_in_gesture = self.max_fingers_in_gesture.max(active as u8);
        }

        match active {
            1 => {
                self.state = GestureState::SinglePending;
                if self.config.mode == TouchMode::Direct {
                    self.cursor_x = nx;
                    self.cursor_y = ny;
                    self.push_mouse_abs(ts_us, sink);
                }
            }
            2 => {
                // Transition from 1-finger to 2-finger gesture: release any held drag button first.
                self.release_all_buttons(ts_us, sink);
                if let Some(centroid) = self.two_finger_centroid() {
                    self.two_finger_start_centroid = centroid;
                    self.two_finger_last_centroid = centroid;
                }
                if self.state != GestureState::TwoFingerScroll {
                    self.state = GestureState::TwoFingerPending;
                }
            }
            _ => {
                // 3+ fingers: cleanly end scroll / release buttons and consume gesture.
                if self.state == GestureState::TwoFingerScroll {
                    self.push_scroll(ts_us, ScrollPhase::Ended, 0, 0, sink);
                }
                self.release_all_buttons(ts_us, sink);
                self.state = GestureState::Consumed;
            }
        }
    }

    fn handle_move(&mut self, id: u32, nx: f32, ny: f32, ts_us: u64, sink: &mut EventSink<'_>) {
        let Some(slot_idx) = self.find_finger(id) else {
            return;
        };
        let Some(finger) = self.fingers[slot_idx].as_mut() else {
            return;
        };

        let dx = nx - finger.last_x;
        let dy = ny - finger.last_y;
        let dt_us = ts_us.saturating_sub(finger.last_ts_us).max(1_000);
        finger.last_x = nx;
        finger.last_y = ny;
        finger.last_ts_us = ts_us;

        let travel = hypot2(nx - finger.start_x, ny - finger.start_y);
        if travel > finger.max_travel {
            finger.max_travel = travel;
        }
        if travel > self.max_travel_in_gesture {
            self.max_travel_in_gesture = travel;
        }

        let active = self.active_finger_count();
        match (active, self.state) {
            (1, GestureState::SinglePending | GestureState::SingleDrag) => {
                let exceeded_tap = travel >= self.config.tap_max_travel_norm;
                if self.state == GestureState::SinglePending && exceeded_tap {
                    self.state = GestureState::SingleDrag;
                    if self.config.drag_holds_left_button {
                        self.press_button(MOUSE_BUTTON_LEFT, ts_us, sink);
                    }
                }

                match self.config.mode {
                    TouchMode::Direct => {
                        self.cursor_x = nx;
                        self.cursor_y = ny;
                        if self.state == GestureState::SingleDrag
                            || dx.abs() > 1e-6
                            || dy.abs() > 1e-6
                        {
                            self.push_mouse_abs(ts_us, sink);
                        }
                    }
                    TouchMode::Trackpad => {
                        if self.state == GestureState::SingleDrag
                            && (dx.abs() > 1e-6 || dy.abs() > 1e-6)
                        {
                            let accel = self.trackpad_accel(dx, dy, dt_us);
                            let gain = self.config.trackpad_gain.max(0.05);
                            self.cursor_x = (self.cursor_x + dx * gain * accel).clamp(0.0, 1.0);
                            self.cursor_y = (self.cursor_y + dy * gain * accel).clamp(0.0, 1.0);
                            self.push_mouse_abs(ts_us, sink);
                        }
                    }
                }
            }
            (2, GestureState::TwoFingerPending | GestureState::TwoFingerScroll) => {
                let Some((cx, cy)) = self.two_finger_centroid() else {
                    return;
                };
                let (last_cx, last_cy) = self.two_finger_last_centroid;
                let (start_cx, start_cy) = self.two_finger_start_centroid;
                let dcx = cx - last_cx;
                let dcy = cy - last_cy;
                let centroid_travel = hypot2(cx - start_cx, cy - start_cy);
                self.two_finger_last_centroid = (cx, cy);

                let (sx, sy) = self.scale_scroll_fixed(dcx, dcy);
                if self.state == GestureState::TwoFingerPending {
                    if centroid_travel >= self.config.tap_max_travel_norm {
                        self.state = GestureState::TwoFingerScroll;
                        let (total_sx, total_sy) =
                            self.scale_scroll_fixed(cx - start_cx, cy - start_cy);
                        self.push_scroll(ts_us, ScrollPhase::Began, total_sx, total_sy, sink);
                    }
                } else if sx != 0 || sy != 0 {
                    self.push_scroll(ts_us, ScrollPhase::Changed, sx, sy, sink);
                }
            }
            _ => {}
        }
    }

    fn handle_up(&mut self, id: u32, nx: f32, ny: f32, ts_us: u64, sink: &mut EventSink<'_>) {
        if let Some(slot_idx) = self.find_finger(id) {
            if let Some(finger) = self.fingers[slot_idx] {
                let travel =
                    hypot2(nx - finger.start_x, ny - finger.start_y).max(finger.max_travel);
                if travel > self.max_travel_in_gesture {
                    self.max_travel_in_gesture = travel;
                }
            }
            self.fingers[slot_idx] = None;
        }

        let remaining = self.active_finger_count();
        if self.state == GestureState::TwoFingerScroll && remaining < 2 {
            self.push_scroll(ts_us, ScrollPhase::Ended, 0, 0, sink);
            self.state = GestureState::Consumed;
        }

        if remaining == 0 {
            let elapsed_us = ts_us.saturating_sub(self.gesture_start_ts_us);
            match self.state {
                GestureState::SinglePending
                    if self.max_fingers_in_gesture == 1
                        && elapsed_us < self.config.single_tap_max_us
                        && self.max_travel_in_gesture < self.config.tap_max_travel_norm =>
                {
                    if self.config.mode == TouchMode::Direct {
                        self.cursor_x = nx;
                        self.cursor_y = ny;
                    }
                    self.push_button_click(MOUSE_BUTTON_LEFT, ts_us, sink);
                }
                GestureState::TwoFingerPending
                    if self.max_fingers_in_gesture == 2
                        && elapsed_us < self.config.two_finger_tap_max_us
                        && self.max_travel_in_gesture < self.config.tap_max_travel_norm =>
                {
                    self.push_button_click(MOUSE_BUTTON_RIGHT, ts_us, sink);
                }
                _ => {}
            }

            // Invariant: releasing the last finger ALWAYS clears any held buttons and resets state.
            self.release_all_buttons(ts_us, sink);
            self.reset_gesture_tracking();
        }
    }

    fn cancel_all_into(&mut self, ts_us: u64, sink: &mut EventSink<'_>) {
        if self.state == GestureState::TwoFingerScroll {
            self.push_scroll(ts_us, ScrollPhase::Cancelled, 0, 0, sink);
        }
        self.release_all_buttons(ts_us, sink);
        self.fingers = [None; MAX_TOUCH_FINGERS];
        self.reset_gesture_tracking();
    }

    #[inline]
    fn reset_gesture_tracking(&mut self) {
        self.state = GestureState::Idle;
        self.gesture_start_ts_us = 0;
        self.max_fingers_in_gesture = 0;
        self.max_travel_in_gesture = 0.0;
        self.two_finger_start_centroid = (0.0, 0.0);
        self.two_finger_last_centroid = (0.0, 0.0);
    }

    #[inline]
    fn find_finger(&self, id: u32) -> Option<usize> {
        self.fingers
            .iter()
            .position(|slot| slot.is_some_and(|f| f.id == id))
    }

    fn upsert_finger(&mut self, finger: ActiveFinger) {
        if let Some(idx) = self.find_finger(finger.id) {
            self.fingers[idx] = Some(finger);
            return;
        }
        if let Some(empty) = self.fingers.iter_mut().find(|slot| slot.is_none()) {
            *empty = Some(finger);
        }
    }

    fn two_finger_centroid(&self) -> Option<(f32, f32)> {
        let mut sum_x = 0.0f32;
        let mut sum_y = 0.0f32;
        let mut n = 0u32;
        for finger in self.fingers.iter().flatten() {
            sum_x += finger.last_x;
            sum_y += finger.last_y;
            n += 1;
            if n == 2 {
                break;
            }
        }
        if n == 2 {
            Some((sum_x * 0.5, sum_y * 0.5))
        } else {
            None
        }
    }

    #[inline]
    fn trackpad_accel(&self, dx: f32, dy: f32, dt_us: u64) -> f32 {
        let dist = hypot2(dx, dy);
        let dt_s = (dt_us as f32) * 1e-6;
        let velocity = if dt_s > 0.0 { dist / dt_s } else { 0.0 };
        let max_mult = self.config.trackpad_accel_max.max(1.0);
        let curve = (velocity / (velocity + 0.6)).clamp(0.0, 1.0);
        1.0 + curve * (max_mult - 1.0)
    }

    #[inline]
    fn scale_scroll_fixed(&self, dcx: f32, dcy: f32) -> (i32, i32) {
        let sign = if self.config.natural_scroll {
            1.0f32
        } else {
            -1.0f32
        };
        let scale = self.config.scroll_scale_px * 256.0 * sign;
        let sx = (dcx * scale).round().clamp(-1_000_000.0, 1_000_000.0) as i32;
        let sy = (dcy * scale).round().clamp(-1_000_000.0, 1_000_000.0) as i32;
        (sx, sy)
    }

    #[inline]
    fn alloc_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.wrapping_add(1);
        self.next_seq
    }

    #[inline]
    fn push_event(
        &mut self,
        sink: &mut EventSink<'_>,
        kind: InputKind,
        code: u16,
        val_a: i32,
        val_b: i32,
        ts_us: u64,
    ) {
        let seq = self.alloc_seq();
        sink.push(InputEvent::new(seq, ts_us, kind, code, val_a, val_b));
    }

    #[inline]
    fn push_mouse_abs(&mut self, ts_us: u64, sink: &mut EventSink<'_>) {
        let abs_x = norm_to_abs(self.cursor_x);
        let abs_y = norm_to_abs(self.cursor_y);
        self.push_event(sink, InputKind::MouseAbs, 0, abs_x, abs_y, ts_us);
    }

    #[inline]
    fn push_button_click(&mut self, button: u16, ts_us: u64, sink: &mut EventSink<'_>) {
        self.push_event(sink, InputKind::MouseButton, button, 1, 0, ts_us);
        self.push_event(sink, InputKind::MouseButton, button, 0, 0, ts_us);
    }

    #[inline]
    fn press_button(&mut self, button: u16, ts_us: u64, sink: &mut EventSink<'_>) {
        if button < 16 {
            let bit = 1u16 << button;
            if (self.held_buttons_mask & bit) == 0 {
                self.held_buttons_mask |= bit;
                self.push_event(sink, InputKind::MouseButton, button, 1, 0, ts_us);
            }
        }
    }

    fn release_all_buttons(&mut self, ts_us: u64, sink: &mut EventSink<'_>) {
        let mut mask = self.held_buttons_mask;
        self.held_buttons_mask = 0;
        while mask != 0 {
            let btn = mask.trailing_zeros() as u16;
            mask &= !(1u16 << btn);
            self.push_event(sink, InputKind::MouseButton, btn, 0, 0, ts_us);
        }
    }

    #[inline]
    fn push_scroll(
        &mut self,
        ts_us: u64,
        phase: ScrollPhase,
        dx_fixed: i32,
        dy_fixed: i32,
        sink: &mut EventSink<'_>,
    ) {
        let code = u16::from(phase as u8);
        self.push_event(
            sink,
            InputKind::ScrollContinuous,
            code,
            dx_fixed,
            dy_fixed,
            ts_us,
        );
    }
}

/// Scratch buffer initializer for callers calling [`TouchGestureEngine::process_touch`] on the stack.
#[inline]
#[must_use]
pub const fn empty_gesture_event_buf() -> [InputEvent; MAX_GESTURE_EVENTS] {
    [InputEvent::new(0, 0, InputKind::MouseAbs, 0, 0, 0); MAX_GESTURE_EVENTS]
}

#[inline]
fn sanitize_norm(v: f32) -> f32 {
    if v.is_finite() {
        v.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

#[inline]
fn norm_to_abs(v: f32) -> i32 {
    (sanitize_norm(v) * 65535.0).round() as i32
}

#[inline]
fn hypot2(dx: f32, dy: f32) -> f32 {
    (dx * dx + dy * dy).sqrt()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_finger_quick_tap_emits_left_click_down_and_up() {
        let mut engine = TouchGestureEngine::default();
        let mut out = empty_gesture_event_buf();

        let n_down = engine.process_touch(
            TouchPoint::new(1, 0.25, 0.75),
            TouchPhase::Down,
            1_000,
            &mut out,
        );
        assert_eq!(n_down, 1);
        assert_eq!(out[0].kind, InputKind::MouseAbs);
        assert_eq!(out[0].val_a, (0.25f32 * 65535.0).round() as i32);
        assert_eq!(out[0].val_b, (0.75f32 * 65535.0).round() as i32);

        // Small jitter (< 1.5% travel) within 220 ms still qualifies as a tap.
        let _ = engine.process_touch(
            TouchPoint::new(1, 0.255, 0.754),
            TouchPhase::Move,
            60_000,
            &mut out,
        );

        let n_up = engine.process_touch(
            TouchPoint::new(1, 0.255, 0.754),
            TouchPhase::Up,
            120_000,
            &mut out,
        );
        assert_eq!(n_up, 2);
        assert_eq!(out[0].kind, InputKind::MouseButton);
        assert_eq!(out[0].code, MOUSE_BUTTON_LEFT);
        assert_eq!(out[0].val_a, 1);
        assert_eq!(out[1].kind, InputKind::MouseButton);
        assert_eq!(out[1].code, MOUSE_BUTTON_LEFT);
        assert_eq!(out[1].val_a, 0);
        assert_eq!(engine.held_buttons_mask(), 0);
        assert_eq!(engine.active_finger_count(), 0);
    }

    #[test]
    fn single_finger_long_press_does_not_fire_quick_tap() {
        let mut engine = TouchGestureEngine::default();
        let mut out = empty_gesture_event_buf();

        let _ = engine.process_touch(
            TouchPoint::new(1, 0.5, 0.5),
            TouchPhase::Down,
            10_000,
            &mut out,
        );
        let n_up = engine.process_touch(
            TouchPoint::new(1, 0.5, 0.5),
            TouchPhase::Up,
            260_000,
            &mut out,
        );
        assert_eq!(n_up, 0);
        assert_eq!(engine.held_buttons_mask(), 0);
    }

    #[test]
    fn two_finger_quick_tap_emits_right_click_down_and_up() {
        let mut engine = TouchGestureEngine::default();
        let mut out = empty_gesture_event_buf();

        let _ = engine.process_touch(
            TouchPoint::new(1, 0.40, 0.50),
            TouchPhase::Down,
            10_000,
            &mut out,
        );
        let _ = engine.process_touch(
            TouchPoint::new(2, 0.60, 0.50),
            TouchPhase::Down,
            25_000,
            &mut out,
        );
        assert_eq!(engine.active_finger_count(), 2);

        let n_up1 = engine.process_touch(
            TouchPoint::new(1, 0.402, 0.501),
            TouchPhase::Up,
            140_000,
            &mut out,
        );
        assert_eq!(n_up1, 0);

        let n_up2 = engine.process_touch(
            TouchPoint::new(2, 0.601, 0.502),
            TouchPhase::Up,
            160_000,
            &mut out,
        );
        assert_eq!(n_up2, 2);
        assert_eq!(out[0].kind, InputKind::MouseButton);
        assert_eq!(out[0].code, MOUSE_BUTTON_RIGHT);
        assert_eq!(out[0].val_a, 1);
        assert_eq!(out[1].kind, InputKind::MouseButton);
        assert_eq!(out[1].code, MOUSE_BUTTON_RIGHT);
        assert_eq!(out[1].val_a, 0);
        assert_eq!(engine.held_buttons_mask(), 0);
        assert_eq!(engine.active_finger_count(), 0);
    }

    #[test]
    fn direct_drag_clamps_mouse_abs_and_suppresses_tap() {
        let mut engine = TouchGestureEngine::default();
        let mut out = empty_gesture_event_buf();

        let _ = engine.process_touch(
            TouchPoint::new(1, 0.1, 0.1),
            TouchPhase::Down,
            1_000,
            &mut out,
        );
        let n_mv = engine.process_touch(
            TouchPoint::new(1, 1.5, -0.25),
            TouchPhase::Move,
            20_000,
            &mut out,
        );
        assert_eq!(n_mv, 1);
        assert_eq!(out[0].kind, InputKind::MouseAbs);
        assert_eq!(out[0].val_a, 65535);
        assert_eq!(out[0].val_b, 0);

        // Lifting after a drag (> 1.5% travel) must NOT synthesize a click.
        let n_up = engine.process_touch(
            TouchPoint::new(1, 1.5, -0.25),
            TouchPhase::Up,
            40_000,
            &mut out,
        );
        assert_eq!(n_up, 0);
        assert_eq!(engine.held_buttons_mask(), 0);
    }

    #[test]
    fn trackpad_mode_uses_relative_velocity_curve_and_clamps_cursor() {
        let cfg = TouchGestureConfig {
            mode: TouchMode::Trackpad,
            ..TouchGestureConfig::default()
        };
        let mut slow_engine = TouchGestureEngine::new(cfg);
        let mut fast_engine = TouchGestureEngine::new(cfg);
        let mut out = empty_gesture_event_buf();

        // Down in trackpad mode does not warp cursor from (0.5, 0.5).
        let n0 =
            slow_engine.process_touch(TouchPoint::new(1, 0.1, 0.1), TouchPhase::Down, 0, &mut out);
        assert_eq!(n0, 0);
        assert_eq!(slow_engine.cursor_norm(), (0.5, 0.5));
        let _ =
            fast_engine.process_touch(TouchPoint::new(1, 0.1, 0.1), TouchPhase::Down, 0, &mut out);

        // Same normalized delta (+0.05), slow (250 ms) vs fast (10 ms) -> fast moves further.
        let n_slow = slow_engine.process_touch(
            TouchPoint::new(1, 0.15, 0.1),
            TouchPhase::Move,
            250_000,
            &mut out,
        );
        assert_eq!(n_slow, 1);
        let slow_x = out[0].val_a;

        let n_fast = fast_engine.process_touch(
            TouchPoint::new(1, 0.15, 0.1),
            TouchPhase::Move,
            10_000,
            &mut out,
        );
        assert_eq!(n_fast, 1);
        let fast_x = out[0].val_a;

        assert!(
            fast_x > slow_x,
            "expected velocity curve fast_x ({fast_x}) > slow_x ({slow_x})"
        );
        assert!((0..=65535).contains(&fast_x));

        // Huge swipe clamps cleanly to 65535 without NaN or overflow.
        let n_clamp = fast_engine.process_touch(
            TouchPoint::new(1, 1.0, 1.0),
            TouchPhase::Move,
            15_000,
            &mut out,
        );
        assert_eq!(n_clamp, 1);
        assert_eq!(out[0].val_a, 65535);
        assert_eq!(out[0].val_b, 65535);
    }

    #[test]
    fn two_finger_drag_emits_continuous_scroll_began_changed_ended() {
        let mut engine = TouchGestureEngine::default();
        let mut out = empty_gesture_event_buf();

        let _ = engine.process_touch(
            TouchPoint::new(1, 0.40, 0.50),
            TouchPhase::Down,
            1_000,
            &mut out,
        );
        let _ = engine.process_touch(
            TouchPoint::new(2, 0.60, 0.50),
            TouchPhase::Down,
            2_000,
            &mut out,
        );

        // Move finger 1 past the 1.5% centroid threshold -> ScrollPhase::Began.
        let n_began = engine.process_touch(
            TouchPoint::new(1, 0.43, 0.45),
            TouchPhase::Move,
            16_000,
            &mut out,
        );
        assert_eq!(n_began, 1);
        let began_ev = out[0];
        assert_eq!(began_ev.kind, InputKind::ScrollContinuous);
        assert_eq!(began_ev.code, u16::from(ScrollPhase::Began as u8));
        assert!(began_ev.val_a > 0, "expected positive horizontal scroll dx");
        assert!(began_ev.val_b < 0, "expected negative vertical scroll dy");

        // Follow-up finger 2 move -> ScrollPhase::Changed.
        let n_f2 = engine.process_touch(
            TouchPoint::new(2, 0.63, 0.45),
            TouchPhase::Move,
            16_000,
            &mut out,
        );
        assert_eq!(n_f2, 1);
        assert_eq!(out[0].kind, InputKind::ScrollContinuous);
        assert_eq!(out[0].code, u16::from(ScrollPhase::Changed as u8));
        assert!(out[0].val_a > 0);
        assert!(out[0].val_b < 0);

        // Continued drag emits Changed.
        let n_chg = engine.process_touch(
            TouchPoint::new(1, 0.43, 0.41),
            TouchPhase::Move,
            32_000,
            &mut out,
        );
        assert_eq!(n_chg, 1);
        assert_eq!(out[0].kind, InputKind::ScrollContinuous);
        assert_eq!(out[0].code, u16::from(ScrollPhase::Changed as u8));
        assert!(out[0].val_b < 0);

        // Lifting first finger emits Ended; lifting second finger must NOT emit right-click.
        let n_up1 = engine.process_touch(
            TouchPoint::new(1, 0.43, 0.41),
            TouchPhase::Up,
            48_000,
            &mut out,
        );
        assert_eq!(n_up1, 1);
        assert_eq!(out[0].kind, InputKind::ScrollContinuous);
        assert_eq!(out[0].code, u16::from(ScrollPhase::Ended as u8));

        let n_up2 = engine.process_touch(
            TouchPoint::new(2, 0.63, 0.45),
            TouchPhase::Up,
            64_000,
            &mut out,
        );
        assert_eq!(n_up2, 0);
        assert_eq!(engine.held_buttons_mask(), 0);
    }

    #[test]
    fn cancel_and_drag_release_never_leave_buttons_stuck() {
        let mut engine = TouchGestureEngine::new(TouchGestureConfig {
            drag_holds_left_button: true,
            ..TouchGestureConfig::default()
        });
        let mut out = empty_gesture_event_buf();

        let _ = engine.process_touch(
            TouchPoint::new(1, 0.2, 0.2),
            TouchPhase::Down,
            1_000,
            &mut out,
        );
        let n_drag = engine.process_touch(
            TouchPoint::new(1, 0.35, 0.35),
            TouchPhase::Move,
            20_000,
            &mut out,
        );
        assert_eq!(n_drag, 2);
        assert_eq!(out[0].kind, InputKind::MouseButton);
        assert_eq!(out[0].val_a, 1);
        assert_eq!(out[1].kind, InputKind::MouseAbs);
        assert_ne!(engine.held_buttons_mask(), 0);

        // Cancel must release the held mouse button and clear active fingers.
        let n_cancel = engine.process_touch(
            TouchPoint::new(1, 0.35, 0.35),
            TouchPhase::Cancel,
            30_000,
            &mut out,
        );
        assert_eq!(n_cancel, 1);
        assert_eq!(out[0].kind, InputKind::MouseButton);
        assert_eq!(out[0].code, MOUSE_BUTTON_LEFT);
        assert_eq!(out[0].val_a, 0);
        assert_eq!(engine.held_buttons_mask(), 0);
        assert_eq!(engine.active_finger_count(), 0);

        // Also test normal finger-up after drag releases held button cleanly.
        let _ = engine.process_touch(
            TouchPoint::new(2, 0.2, 0.2),
            TouchPhase::Down,
            40_000,
            &mut out,
        );
        let _ = engine.process_touch(
            TouchPoint::new(2, 0.4, 0.4),
            TouchPhase::Move,
            50_000,
            &mut out,
        );
        assert_ne!(engine.held_buttons_mask(), 0);
        let n_up = engine.process_touch(
            TouchPoint::new(2, 0.4, 0.4),
            TouchPhase::Up,
            60_000,
            &mut out,
        );
        assert_eq!(n_up, 1);
        assert_eq!(out[0].kind, InputKind::MouseButton);
        assert_eq!(out[0].val_a, 0);
        assert_eq!(engine.held_buttons_mask(), 0);

        // Cancel during active two-finger scroll emits Cancelled and resets cleanly.
        let _ = engine.process_touch(
            TouchPoint::new(1, 0.4, 0.5),
            TouchPhase::Down,
            70_000,
            &mut out,
        );
        let _ = engine.process_touch(
            TouchPoint::new(2, 0.6, 0.5),
            TouchPhase::Down,
            71_000,
            &mut out,
        );
        let _ = engine.process_touch(
            TouchPoint::new(1, 0.4, 0.4),
            TouchPhase::Move,
            80_000,
            &mut out,
        );
        let n_sc = engine.cancel_all(90_000, &mut out);
        assert_eq!(n_sc, 1);
        assert_eq!(out[0].kind, InputKind::ScrollContinuous);
        assert_eq!(out[0].code, u16::from(ScrollPhase::Cancelled as u8));
        assert_eq!(engine.held_buttons_mask(), 0);
        assert_eq!(engine.active_finger_count(), 0);
    }

    #[test]
    fn non_finite_coordinates_are_sanitized() {
        let mut engine = TouchGestureEngine::default();
        let mut out = empty_gesture_event_buf();
        let n = engine.process_touch(
            TouchPoint::new(1, f32::NAN, f32::INFINITY),
            TouchPhase::Down,
            1_000,
            &mut out,
        );
        assert_eq!(n, 1);
        assert_eq!(out[0].kind, InputKind::MouseAbs);
        assert_eq!(out[0].val_a, 0);
        assert_eq!(out[0].val_b, 0);
    }

    #[test]
    fn set_mode_cancels_active_gesture_cleanly() {
        let mut engine = TouchGestureEngine::new(TouchGestureConfig {
            mode: TouchMode::Direct,
            drag_holds_left_button: true,
            ..TouchGestureConfig::default()
        });
        let mut out = empty_gesture_event_buf();
        let _ = engine.process_touch(
            TouchPoint::new(1, 0.2, 0.2),
            TouchPhase::Down,
            1_000,
            &mut out,
        );
        let _ = engine.process_touch(
            TouchPoint::new(1, 0.5, 0.5),
            TouchPhase::Move,
            20_000,
            &mut out,
        );
        assert_ne!(engine.held_buttons_mask(), 0);
        assert_eq!(engine.active_finger_count(), 1);

        // No-op when switching to the same mode.
        engine.set_mode(TouchMode::Direct);
        assert_ne!(engine.held_buttons_mask(), 0);

        // Switching modes cancels active gesture cleanly.
        engine.set_mode(TouchMode::Trackpad);
        assert_eq!(engine.mode(), TouchMode::Trackpad);
        assert_eq!(engine.held_buttons_mask(), 0);
        assert_eq!(engine.active_finger_count(), 0);
        assert_eq!(engine.state, GestureState::Idle);
    }
}
