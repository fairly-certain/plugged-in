//! Protocol primitives for portal rects and zero-allocation direct input routing.

use serde::{Deserialize, Serialize};

use crate::input::{InputEvent, InputKind};
use crate::wire::{ByteReader, ByteWriter};

/// Maximum number of concurrent portal streams tracked by [`PortalInputRouter`].
pub const MAX_PORTAL_STREAMS: usize = 8;

/// Minimum valid portal stream identifier (inclusive).
pub const PORTAL_STREAM_ID_MIN: u8 = 1;

/// Maximum valid portal stream identifier (inclusive).
pub const PORTAL_STREAM_ID_MAX: u8 = 15;

/// Capability opt-in magic tag for portal stream negotiation.
pub const MAGIC_PRTL: [u8; 4] = *b"PRTL";

/// Datagram prefix for [`PortalRect`] control updates.
pub const MAGIC_PRCT: [u8; 4] = *b"PRCT";

/// Datagram prefix for [`PortalRect`] layout acknowledgements:
/// `PRCA(4) + stream_id(1) + generation(4 LE)`.
pub const MAGIC_PRCA: [u8; 4] = *b"PRCA";

/// Exact wire byte length of a `PRCA` portal layout acknowledgement datagram.
pub const PORTAL_RECT_ACK_WIRE_LEN: usize = 9;

/// Datagram prefix for portal HEVC video slices: `PVID(4) + stream_id(1) + PIVD(...)`.
pub const MAGIC_PVID: [u8; 4] = *b"PVID";

/// Datagram prefix for portal keyframe requests: `PKFR(4) + stream_id(1) + stream_gen(4 LE)`.
pub const MAGIC_PKFR: [u8; 4] = *b"PKFR";

/// Exact wire byte length of a `PKFR` portal keyframe request datagram.
pub const PORTAL_KEYFRAME_REQUEST_WIRE_LEN: usize = 9;

/// Normalized portal display region within the primary host display (`[0.0, 1.0]`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PortalRect {
    /// Portal stream identifier in `1..=15`.
    pub stream_id: u8,
    /// Left edge normalized to `[0.0, 1.0]` inside the primary host display.
    pub norm_x: f32,
    /// Top edge normalized to `[0.0, 1.0]` inside the primary host display.
    pub norm_y: f32,
    /// Width normalized inside the primary host display.
    pub norm_w: f32,
    /// Height normalized inside the primary host display.
    pub norm_h: f32,
    /// Stacking order used during pointer hit-testing (higher wins).
    pub z_order: i32,
    /// Whether this portal is currently visible and eligible for hit-testing.
    pub visible: bool,
    /// Monotonic update generation for stale-update fencing.
    pub generation: u32,
}

impl PortalRect {
    /// Returns `true` when `stream_id` is in `1..=15`, all coordinates are finite,
    /// `norm_x >= 0.0`, `norm_y >= 0.0`, and visible rects have positive dimensions
    /// fitting within `1.0001` on both axes.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        if !(PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX).contains(&self.stream_id) {
            return false;
        }
        if !self.norm_x.is_finite()
            || !self.norm_y.is_finite()
            || !self.norm_w.is_finite()
            || !self.norm_h.is_finite()
        {
            return false;
        }
        if self.norm_x < 0.0 || self.norm_y < 0.0 {
            return false;
        }
        if self.visible {
            self.norm_w > 0.0
                && self.norm_h > 0.0
                && (self.norm_x + self.norm_w) <= 1.0001
                && (self.norm_y + self.norm_h) <= 1.0001
        } else {
            true
        }
    }

    /// Returns portal-local coordinates in `[0.0, 1.0]` iff this rect is visible and valid
    /// and `(norm_x, norm_y)` falls within `[norm_x, norm_x + norm_w] x [norm_y, norm_y + norm_h]`.
    #[must_use]
    pub fn contains_and_remap(&self, norm_x: f32, norm_y: f32) -> Option<(f32, f32)> {
        if !self.visible || !self.is_valid() || !norm_x.is_finite() || !norm_y.is_finite() {
            return None;
        }
        let max_x = self.norm_x + self.norm_w;
        let max_y = self.norm_y + self.norm_h;
        if norm_x < self.norm_x || norm_x > max_x || norm_y < self.norm_y || norm_y > max_y {
            return None;
        }
        Some(self.remap_clamped(norm_x, norm_y))
    }

    #[inline]
    fn remap_clamped(&self, norm_x: f32, norm_y: f32) -> (f32, f32) {
        let local_x = ((norm_x - self.norm_x) / self.norm_w).clamp(0.0, 1.0);
        let local_y = ((norm_y - self.norm_y) / self.norm_h).clamp(0.0, 1.0);
        (local_x, local_y)
    }
}

/// Destination host for a routed input event or text commit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum InputTarget {
    /// Route to the primary host desktop.
    #[default]
    PrimaryHost,
    /// Route directly to the portal with the given `stream_id`.
    Portal(u8),
}

/// Zero-allocation routing decision returned by [`PortalInputRouter::route_input`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortalRouteDecision {
    /// Destination that must receive `remapped_event`.
    pub target: InputTarget,
    /// Event to forward (`MouseAbs` coordinates remapped for portals; all other events unchanged).
    pub remapped_event: InputEvent,
    /// Previous focus target that must receive `ReleaseAll` before `remapped_event`.
    pub release_previous: Option<InputTarget>,
    /// Current monotonic focus epoch after applying any transition.
    pub new_epoch: u32,
}

/// Fixed-size, zero-allocation router directing input across the primary host and active portals.
#[derive(Clone, Copy, Debug)]
pub struct PortalInputRouter {
    rects: [Option<PortalRect>; MAX_PORTAL_STREAMS],
    active_target: InputTarget,
    pending_release: Option<InputTarget>,
    buttons_down: u16,
    focus_epoch: u32,
}

impl Default for PortalInputRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl PortalInputRouter {
    /// Creates an empty router focused on [`InputTarget::PrimaryHost`] at epoch `0`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            rects: [None; MAX_PORTAL_STREAMS],
            active_target: InputTarget::PrimaryHost,
            pending_release: None,
            buttons_down: 0,
            focus_epoch: 0,
        }
    }

    /// Inserts or replaces a portal rect if it is valid and not stale (`generation >= existing`).
    ///
    /// If the currently focused portal becomes invisible, focus returns to
    /// [`InputTarget::PrimaryHost`], held drag buttons clear, `focus_epoch` advances, and a
    /// pending release is recorded for the next [`Self::route_input`] call.
    pub fn upsert_rect(&mut self, rect: PortalRect) -> bool {
        if !rect.is_valid() {
            return false;
        }
        let mut empty_slot: Option<usize> = None;
        for (idx, slot) in self.rects.iter_mut().enumerate() {
            match slot {
                Some(existing) if existing.stream_id == rect.stream_id => {
                    if rect.generation < existing.generation {
                        return false;
                    }
                    *existing = rect;
                    if !rect.visible && self.active_target == InputTarget::Portal(rect.stream_id) {
                        self.release_active_portal(rect.stream_id, true);
                    }
                    return true;
                }
                None if empty_slot.is_none() => empty_slot = Some(idx),
                _ => {}
            }
        }
        let Some(idx) = empty_slot else {
            return false;
        };
        self.rects[idx] = Some(rect);
        true
    }

    /// Removes the portal with `stream_id`.
    ///
    /// Returns `Some(InputTarget::Portal(stream_id))` if that portal held focus (or had a pending
    /// release) so the caller emits `ReleaseAll` to it immediately.
    pub fn remove_rect(&mut self, stream_id: u8) -> Option<InputTarget> {
        for slot in &mut self.rects {
            if let Some(existing) = slot
                && existing.stream_id == stream_id
            {
                *slot = None;
                break;
            }
        }
        let target = InputTarget::Portal(stream_id);
        if self.active_target == target {
            self.release_active_portal(stream_id, false);
            return Some(target);
        }
        if self.pending_release == Some(target) {
            self.pending_release = None;
            return Some(target);
        }
        None
    }

    /// Returns the currently focused input target.
    #[inline]
    #[must_use]
    pub const fn active_target(&self) -> InputTarget {
        self.active_target
    }

    /// Synchronises the router's drag-lock button bitmask with an authoritative `PIKS` snapshot
    /// without heap allocation.
    #[inline]
    pub fn sync_held_buttons(&mut self, held_buttons: u16) {
        self.buttons_down = held_buttons;
    }

    /// Returns the currently tracked drag-lock mouse button bitmask.
    #[inline]
    #[must_use]
    pub const fn held_buttons(&self) -> u16 {
        self.buttons_down
    }

    /// Returns the current monotonic focus epoch.
    #[inline]
    #[must_use]
    pub const fn focus_epoch(&self) -> u32 {
        self.focus_epoch
    }

    /// Returns the target that should receive `PITX` UTF-8 text commits.
    #[inline]
    #[must_use]
    pub const fn route_text_commit_target(&self) -> InputTarget {
        self.active_target
    }

    /// Consumes and returns any pending `ReleaseAll` target recorded when a focused portal was
    /// hidden via [`Self::upsert_rect`], allowing callers to release held keys immediately without
    /// waiting for the next input event.
    #[inline]
    #[must_use]
    pub fn take_pending_release(&mut self) -> Option<InputTarget> {
        self.pending_release.take()
    }

    /// Routes an input event without heap allocation.
    ///
    /// `MouseAbs` events hit-test visible portals ordered by descending `z_order` (tie-break:
    /// higher `stream_id`) only when no mouse button is currently held; while dragging, events
    /// stay locked to `active_target` until all buttons release.
    pub fn route_input(&mut self, event: InputEvent) -> PortalRouteDecision {
        match event.kind {
            InputKind::MouseAbs => self.route_mouse_abs(event),
            InputKind::MouseButton => {
                if event.code < 16 {
                    let mask = 1u16 << event.code;
                    if event.val_a != 0 {
                        self.buttons_down |= mask;
                    } else {
                        self.buttons_down &= !mask;
                    }
                }
                self.route_to_active(event)
            }
            InputKind::ReleaseAll => {
                self.buttons_down = 0;
                self.route_to_active(event)
            }
            _ => self.route_to_active(event),
        }
    }

    fn route_mouse_abs(&mut self, event: InputEvent) -> PortalRouteDecision {
        let norm_x = (event.val_a.clamp(0, 65_535) as f32) / 65_535.0;
        let norm_y = (event.val_b.clamp(0, 65_535) as f32) / 65_535.0;

        if self.buttons_down != 0 {
            let remapped_event = match self.active_target {
                InputTarget::Portal(stream_id) => self
                    .visible_rect(stream_id)
                    .map(|rect| remap_mouse_abs(event, rect.remap_clamped(norm_x, norm_y)))
                    .unwrap_or(event),
                InputTarget::PrimaryHost => event,
            };
            return self.route_to_active(remapped_event);
        }

        let (next_target, remapped_event) = match self.hit_test(norm_x, norm_y) {
            Some((stream_id, local)) => (
                InputTarget::Portal(stream_id),
                remap_mouse_abs(event, local),
            ),
            None => (InputTarget::PrimaryHost, event),
        };

        let release_previous = if next_target != self.active_target {
            let prev = self.active_target;
            self.active_target = next_target;
            self.focus_epoch = self.focus_epoch.wrapping_add(1);
            self.pending_release.take().or(Some(prev))
        } else {
            self.pending_release.take()
        };

        PortalRouteDecision {
            target: self.active_target,
            remapped_event,
            release_previous,
            new_epoch: self.focus_epoch,
        }
    }

    #[inline]
    fn route_to_active(&mut self, remapped_event: InputEvent) -> PortalRouteDecision {
        PortalRouteDecision {
            target: self.active_target,
            remapped_event,
            release_previous: self.pending_release.take(),
            new_epoch: self.focus_epoch,
        }
    }

    fn release_active_portal(&mut self, stream_id: u8, record_pending: bool) {
        self.active_target = InputTarget::PrimaryHost;
        self.buttons_down = 0;
        self.focus_epoch = self.focus_epoch.wrapping_add(1);
        let released = InputTarget::Portal(stream_id);
        if record_pending {
            self.pending_release = Some(released);
        } else if self.pending_release == Some(released) {
            self.pending_release = None;
        }
    }

    fn visible_rect(&self, stream_id: u8) -> Option<PortalRect> {
        self.rects
            .iter()
            .copied()
            .flatten()
            .find(|rect| rect.stream_id == stream_id && rect.visible && rect.is_valid())
    }

    fn hit_test(&self, norm_x: f32, norm_y: f32) -> Option<(u8, (f32, f32))> {
        let mut best: Option<(i32, u8, (f32, f32))> = None;
        for rect in self.rects.iter().copied().flatten() {
            if let Some(local) = rect.contains_and_remap(norm_x, norm_y) {
                let candidate_key = (rect.z_order, rect.stream_id);
                let replace = match best {
                    None => true,
                    Some((best_z, best_id, _)) => candidate_key > (best_z, best_id),
                };
                if replace {
                    best = Some((rect.z_order, rect.stream_id, local));
                }
            }
        }
        best.map(|(_, stream_id, local)| (stream_id, local))
    }
}

#[inline]
fn remap_mouse_abs(mut event: InputEvent, local: (f32, f32)) -> InputEvent {
    event.val_a = (local.0 * 65_535.0).round().clamp(0.0, 65_535.0) as i32;
    event.val_b = (local.1 * 65_535.0).round().clamp(0.0, 65_535.0) as i32;
    event
}

/// Encodes a 9-byte `PKFR` portal keyframe request datagram on the stack.
#[inline]
#[must_use]
pub fn encode_portal_keyframe_request(stream_id: u8, stream_gen: u32) -> [u8; 9] {
    let mut w = ByteWriter::<PORTAL_KEYFRAME_REQUEST_WIRE_LEN>::new();
    let _ = w.write_magic(MAGIC_PKFR);
    let _ = w.write_u8(stream_id);
    let _ = w.write_u32_le(stream_gen);
    w.into_array()
}

/// Decodes a `PKFR` portal keyframe request datagram, validating exact length, magic, and
/// `stream_id` bounds (`1..=15`).
#[inline]
#[must_use]
pub fn decode_portal_keyframe_request(buf: &[u8]) -> Option<(u8, u32)> {
    let mut r = ByteReader::new(buf);
    r.expect_len(PORTAL_KEYFRAME_REQUEST_WIRE_LEN)?;
    r.expect_magic(MAGIC_PKFR)?;
    let stream_id = r.read_u8()?;
    if !(PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX).contains(&stream_id) {
        return None;
    }
    let stream_gen = r.read_u32_le()?;
    Some((stream_id, stream_gen))
}

/// Encodes a 9-byte `PRCA` portal layout acknowledgement datagram on the stack.
#[inline]
#[must_use]
pub fn encode_portal_rect_ack(stream_id: u8, generation: u32) -> [u8; PORTAL_RECT_ACK_WIRE_LEN] {
    let mut w = ByteWriter::<PORTAL_RECT_ACK_WIRE_LEN>::new();
    let _ = w.write_magic(MAGIC_PRCA);
    let _ = w.write_u8(stream_id);
    let _ = w.write_u32_le(generation);
    w.into_array()
}

/// Decodes a `PRCA` portal layout acknowledgement datagram, validating exact length, magic, and
/// `stream_id` bounds (`1..=15`).
#[inline]
#[must_use]
pub fn decode_portal_rect_ack(buf: &[u8]) -> Option<(u8, u32)> {
    let mut r = ByteReader::new(buf);
    r.expect_len(PORTAL_RECT_ACK_WIRE_LEN)?;
    r.expect_magic(MAGIC_PRCA)?;
    let stream_id = r.read_u8()?;
    if !(PORTAL_STREAM_ID_MIN..=PORTAL_STREAM_ID_MAX).contains(&stream_id) {
        return None;
    }
    let generation = r.read_u32_le()?;
    Some((stream_id, generation))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::ScrollPhase;

    fn rect(stream_id: u8, bounds: [f32; 4], z: i32, visible: bool, generation: u32) -> PortalRect {
        let [norm_x, norm_y, norm_w, norm_h] = bounds;
        PortalRect {
            stream_id,
            norm_x,
            norm_y,
            norm_w,
            norm_h,
            z_order: z,
            visible,
            generation,
        }
    }

    fn mouse_abs(seq: u64, x_norm: f32, y_norm: f32) -> InputEvent {
        InputEvent::new(
            seq,
            seq * 1000,
            InputKind::MouseAbs,
            0,
            (x_norm * 65_535.0).round() as i32,
            (y_norm * 65_535.0).round() as i32,
        )
    }

    #[test]
    fn portal_rect_validation_and_remap() {
        let valid = rect(1, [0.25, 0.25, 0.5, 0.5], 0, true, 1);
        assert!(valid.is_valid());

        assert!(!rect(0, [0.0, 0.0, 0.5, 0.5], 0, true, 1).is_valid());
        assert!(!rect(16, [0.0, 0.0, 0.5, 0.5], 0, true, 1).is_valid());
        assert!(!rect(1, [f32::NAN, 0.0, 0.5, 0.5], 0, true, 1).is_valid());
        assert!(!rect(1, [0.0, f32::INFINITY, 0.5, 0.5], 0, true, 1).is_valid());
        assert!(!rect(1, [-0.01, 0.0, 0.5, 0.5], 0, true, 1).is_valid());
        assert!(!rect(1, [0.0, -0.01, 0.5, 0.5], 0, true, 1).is_valid());
        assert!(!rect(1, [0.0, 0.0, 0.0, 0.5], 0, true, 1).is_valid());
        assert!(!rect(1, [0.0, 0.0, 0.5, 0.0], 0, true, 1).is_valid());
        assert!(!rect(1, [0.6, 0.0, 0.5, 0.5], 0, true, 1).is_valid());
        assert!(!rect(1, [0.0, 0.6, 0.5, 0.5], 0, true, 1).is_valid());

        // Hidden rect may have zero dimensions.
        let hidden = rect(2, [0.0, 0.0, 0.0, 0.0], 0, false, 1);
        assert!(hidden.is_valid());
        assert_eq!(hidden.contains_and_remap(0.0, 0.0), None);

        // Edge tolerance up to 1.0001 is allowed.
        assert!(rect(3, [0.5, 0.5, 0.50005, 0.50005], 0, true, 1).is_valid());

        // Remapping accuracy.
        let (lx, ly) = valid.contains_and_remap(0.5, 0.75).unwrap();
        assert!((lx - 0.5).abs() < 1e-6);
        assert!((ly - 1.0).abs() < 1e-6);
        assert_eq!(valid.contains_and_remap(0.24, 0.5), None);
        assert_eq!(valid.contains_and_remap(0.5, 0.76), None);
        assert_eq!(valid.contains_and_remap(f32::NAN, 0.5), None);
    }

    #[test]
    fn z_order_and_stream_id_tie_breaking() {
        let mut router = PortalInputRouter::new();
        assert!(router.upsert_rect(rect(2, [0.2, 0.2, 0.6, 0.6], 10, true, 1)));
        assert!(router.upsert_rect(rect(5, [0.2, 0.2, 0.6, 0.6], 10, true, 1)));
        assert!(router.upsert_rect(rect(1, [0.2, 0.2, 0.6, 0.6], 20, true, 1)));

        let d1 = router.route_input(mouse_abs(1, 0.5, 0.5));
        assert_eq!(d1.target, InputTarget::Portal(1));
        assert_eq!(d1.release_previous, Some(InputTarget::PrimaryHost));
        assert_eq!(d1.new_epoch, 1);

        // Hide z=20 portal; next move falls through to z=10 tie-break (stream 5 > stream 2).
        assert!(router.upsert_rect(rect(1, [0.2, 0.2, 0.6, 0.6], 20, false, 2)));
        assert_eq!(router.active_target(), InputTarget::PrimaryHost);
        assert_eq!(router.focus_epoch(), 2);

        let d2 = router.route_input(mouse_abs(2, 0.5, 0.5));
        assert_eq!(d2.target, InputTarget::Portal(5));
        assert_eq!(d2.release_previous, Some(InputTarget::Portal(1)));
        assert_eq!(d2.new_epoch, 3);
    }

    #[test]
    fn drag_locks_target_until_all_buttons_release() {
        let mut router = PortalInputRouter::new();
        assert!(router.upsert_rect(rect(3, [0.25, 0.25, 0.5, 0.5], 1, true, 1)));

        let enter = router.route_input(mouse_abs(1, 0.5, 0.5));
        assert_eq!(enter.target, InputTarget::Portal(3));
        assert_eq!(enter.new_epoch, 1);
        assert!((enter.remapped_event.val_a - 32_768).abs() <= 1);
        assert!((enter.remapped_event.val_b - 32_768).abs() <= 1);

        // Hold two buttons down.
        let b0_down = InputEvent::new(2, 2000, InputKind::MouseButton, 0, 1, 0);
        let b1_down = InputEvent::new(3, 3000, InputKind::MouseButton, 1, 1, 0);
        assert_eq!(router.route_input(b0_down).remapped_event, b0_down);
        assert_eq!(router.route_input(b1_down).remapped_event, b1_down);

        // Dragging outside the portal stays locked on Portal(3) with clamped coords.
        let outside = router.route_input(mouse_abs(4, 0.05, 0.95));
        assert_eq!(outside.target, InputTarget::Portal(3));
        assert_eq!(outside.release_previous, None);
        assert_eq!(outside.new_epoch, 1);
        assert_eq!(outside.remapped_event.val_a, 0);
        assert_eq!(outside.remapped_event.val_b, 65_535);

        // Releasing only button 0 keeps drag lock.
        let b0_up = InputEvent::new(5, 5000, InputKind::MouseButton, 0, 0, 0);
        let _ = router.route_input(b0_up);
        let still_drag = router.route_input(mouse_abs(6, 0.05, 0.05));
        assert_eq!(still_drag.target, InputTarget::Portal(3));

        // Releasing final button allows next pointer move to switch to PrimaryHost.
        let b1_up = InputEvent::new(7, 7000, InputKind::MouseButton, 1, 0, 0);
        let _ = router.route_input(b1_up);
        let exit = router.route_input(mouse_abs(8, 0.05, 0.05));
        assert_eq!(exit.target, InputTarget::PrimaryHost);
        assert_eq!(exit.release_previous, Some(InputTarget::Portal(3)));
        assert_eq!(exit.new_epoch, 2);
        assert_eq!(
            exit.remapped_event.val_a,
            (0.05_f32 * 65_535.0).round() as i32
        );
    }

    #[test]
    fn non_abs_events_and_pitx_follow_active_target_unchanged() {
        let mut router = PortalInputRouter::new();
        assert!(router.upsert_rect(rect(4, [0.1, 0.1, 0.5, 0.5], 1, true, 1)));
        assert_eq!(router.route_text_commit_target(), InputTarget::PrimaryHost);

        let _ = router.route_input(mouse_abs(1, 0.3, 0.3));
        assert_eq!(router.route_text_commit_target(), InputTarget::Portal(4));

        for ev in [
            InputEvent::new(2, 200, InputKind::KeyDown, 0x04, 1, 0),
            InputEvent::new(3, 300, InputKind::KeyUp, 0x04, 0, 0),
            InputEvent::new(4, 400, InputKind::MouseAccum, 0, 12, -4),
            InputEvent::new(
                5,
                500,
                InputKind::ScrollContinuous,
                ScrollPhase::pack(ScrollPhase::Changed, ScrollPhase::None),
                0,
                256,
            ),
            InputEvent::new(6, 600, InputKind::ScrollDiscrete, 0, 0, 120),
            InputEvent::gesture_pinch(7, 700, ScrollPhase::Changed, 65_536, 0),
            InputEvent::gesture_swipe(8, 800, ScrollPhase::Changed, 3, 20, -10),
        ] {
            let d = router.route_input(ev);
            assert_eq!(d.target, InputTarget::Portal(4));
            assert_eq!(d.remapped_event, ev);
            assert_eq!(d.release_previous, None);
            assert_eq!(d.new_epoch, 1);
        }
    }

    #[test]
    fn upsert_generation_capacity_remove_and_hide_release_focus() {
        let mut router = PortalInputRouter::new();
        assert!(!router.upsert_rect(rect(0, [0.0, 0.0, 0.5, 0.5], 0, true, 1)));
        assert!(router.upsert_rect(rect(1, [0.0, 0.0, 0.5, 0.5], 1, true, 5)));
        // Stale generation rejected.
        assert!(!router.upsert_rect(rect(1, [0.0, 0.0, 0.5, 0.5], 1, false, 4)));
        // Equal generation replaces.
        assert!(router.upsert_rect(rect(1, [0.0, 0.0, 0.5, 0.5], 1, true, 5)));

        // Focus portal 1, hold a button, then hide it -> pending release emitted on next input.
        let _ = router.route_input(mouse_abs(1, 0.25, 0.25));
        let _ = router.route_input(InputEvent::new(2, 200, InputKind::MouseButton, 0, 1, 0));
        assert!(router.upsert_rect(rect(1, [0.0, 0.0, 0.5, 0.5], 1, false, 6)));
        assert_eq!(router.active_target(), InputTarget::PrimaryHost);
        assert_eq!(router.route_text_commit_target(), InputTarget::PrimaryHost);

        let key = InputEvent::new(3, 300, InputKind::KeyDown, 0x04, 1, 0);
        let d = router.route_input(key);
        assert_eq!(d.target, InputTarget::PrimaryHost);
        assert_eq!(d.release_previous, Some(InputTarget::Portal(1)));

        // Remove active portal returns Some(Portal(id)) immediately.
        assert!(router.upsert_rect(rect(1, [0.0, 0.0, 0.5, 0.5], 1, true, 7)));
        let _ = router.route_input(mouse_abs(4, 0.25, 0.25));
        assert_eq!(router.active_target(), InputTarget::Portal(1));
        assert_eq!(router.remove_rect(1), Some(InputTarget::Portal(1)));
        assert_eq!(router.active_target(), InputTarget::PrimaryHost);
        assert_eq!(router.remove_rect(1), None);

        // ReleaseAll resets held buttons and delivers any pending release.
        assert!(router.upsert_rect(rect(1, [0.0, 0.0, 0.5, 0.5], 1, true, 8)));
        let _ = router.route_input(mouse_abs(5, 0.25, 0.25));
        let _ = router.route_input(InputEvent::new(6, 600, InputKind::MouseButton, 0, 1, 0));
        assert!(router.upsert_rect(rect(1, [0.0, 0.0, 0.5, 0.5], 1, false, 9)));
        let rel = InputEvent::new(7, 700, InputKind::ReleaseAll, 0, 0, 0);
        let d_rel = router.route_input(rel);
        assert_eq!(d_rel.target, InputTarget::PrimaryHost);
        assert_eq!(d_rel.release_previous, Some(InputTarget::Portal(1)));

        // Fixed capacity MAX_PORTAL_STREAMS (8).
        let mut full = PortalInputRouter::new();
        for id in 1..=(MAX_PORTAL_STREAMS as u8) {
            assert!(full.upsert_rect(rect(id, [0.0, 0.0, 0.5, 0.5], 0, true, 1)));
        }
        assert!(!full.upsert_rect(rect(
            (MAX_PORTAL_STREAMS as u8) + 1,
            [0.0, 0.0, 0.5, 0.5],
            0,
            true,
            1
        )));
    }

    #[test]
    fn copy_types_and_pkfr_round_trip() {
        fn assert_copy<T: Copy>() {}
        assert_copy::<PortalRect>();
        assert_copy::<InputTarget>();
        assert_copy::<PortalRouteDecision>();
        assert_copy::<PortalInputRouter>();

        assert_eq!(MAGIC_PRTL, *b"PRTL");
        assert_eq!(MAGIC_PRCT, *b"PRCT");
        assert_eq!(MAGIC_PVID, *b"PVID");
        assert_eq!(MAGIC_PKFR, *b"PKFR");

        let wire = encode_portal_keyframe_request(7, 0x1234_5678);
        assert_eq!(&wire[0..4], &MAGIC_PKFR);
        assert_eq!(
            decode_portal_keyframe_request(&wire),
            Some((7, 0x1234_5678))
        );
        assert_eq!(decode_portal_keyframe_request(&wire[..8]), None);
        let mut bad_magic = wire;
        bad_magic[0] = b'X';
        assert_eq!(decode_portal_keyframe_request(&bad_magic), None);
        assert_eq!(
            decode_portal_keyframe_request(&encode_portal_keyframe_request(0, 1)),
            None
        );
        assert_eq!(
            decode_portal_keyframe_request(&encode_portal_keyframe_request(16, 1)),
            None
        );

        assert_eq!(MAGIC_PRCA, *b"PRCA");
        assert_eq!(PORTAL_RECT_ACK_WIRE_LEN, 9);
        let ack_wire = encode_portal_rect_ack(4, 0x89AB_CDEF);
        assert_eq!(&ack_wire[0..4], &MAGIC_PRCA);
        assert_eq!(decode_portal_rect_ack(&ack_wire), Some((4, 0x89AB_CDEF)));
        assert_eq!(decode_portal_rect_ack(&ack_wire[..8]), None);
        let mut bad_ack = ack_wire;
        bad_ack[0] = b'Z';
        assert_eq!(decode_portal_rect_ack(&bad_ack), None);
        assert_eq!(decode_portal_rect_ack(&encode_portal_rect_ack(0, 1)), None);
        assert_eq!(decode_portal_rect_ack(&encode_portal_rect_ack(16, 1)), None);
    }

    #[test]
    fn sync_held_buttons_updates_drag_lock_state() {
        let mut router = PortalInputRouter::new();
        assert!(router.upsert_rect(rect(2, [0.25, 0.25, 0.5, 0.5], 1, true, 1)));
        let _ = router.route_input(mouse_abs(1, 0.5, 0.5));
        assert_eq!(router.active_target(), InputTarget::Portal(2));

        // Authoritative PIKS marks button 0 held even if button-down was lost.
        router.sync_held_buttons(1);
        assert_eq!(router.held_buttons(), 1);
        let drag_out = router.route_input(mouse_abs(2, 0.05, 0.05));
        assert_eq!(drag_out.target, InputTarget::Portal(2));

        // Empty PIKS clears drag lock so pointer exit switches back to PrimaryHost.
        router.sync_held_buttons(0);
        assert_eq!(router.held_buttons(), 0);
        let exit = router.route_input(mouse_abs(3, 0.05, 0.05));
        assert_eq!(exit.target, InputTarget::PrimaryHost);
        assert_eq!(exit.release_previous, Some(InputTarget::Portal(2)));
    }
}
