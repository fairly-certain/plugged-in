//! Fixed-size, zero-allocation real-time input events.

/// Exact wire byte length of a serialized [`InputEvent`].
pub const INPUT_EVENT_WIRE_LEN: usize = 32;

/// Input event discriminant on the wire.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputKind {
    /// Relative mouse motion carrying cumulative `(acc_x, acc_y)` in `val_a`/`val_b`
    /// so dropped unreliable datagrams self-heal on the very next packet.
    MouseAccum = 1,
    /// Absolute normalized pointer coordinate `(x, y)` scaled to `0..=65535`.
    MouseAbs = 2,
    /// Mouse button press/release: `code` = button index (0..15), `val_a` = 1 (down) | 0 (up).
    MouseButton = 3,
    /// Continuous trackpad scroll: `val_a` = dx (fixed-point 1/256 px), `val_b` = dy (1/256 px),
    /// `code` packs `(scroll_phase | (momentum_phase << 8))`.
    ScrollContinuous = 4,
    /// Discrete notched wheel scroll in v120 units (`120` = 1 detent).
    ScrollDiscrete = 5,
    /// Physical key pressed: `code` = USB HID Usage Page 0x07 scancode.
    KeyDown = 6,
    /// Physical key released: `code` = USB HID Usage Page 0x07 scancode.
    KeyUp = 7,
    /// Emergency release-all signal (sent on timeout, focus loss, or panic hotkey).
    ReleaseAll = 8,
    /// Keepalive / latency probe ping.
    Ping = 9,
    /// Latency probe pong echoing sender's `ts_us`.
    Pong = 10,
    /// Fast-path 0-RTT border crossing datagram carrying `val_a = (edge_norm * 1_000_000.0) as i32`
    /// so focus handoff rides in the same packet as the crossing overflow `MouseAccum` delta.
    FocusEnter = 11,
    /// Proximity pre-warm datagram sent when approaching within 240px of the trigger edge
    /// to wake radios, CPU C-states, and QUIC pacing before crossing (zero UI side effects).
    PreWarm = 12,
    /// Fast-path symmetric focus-leave datagram carrying `val_a = (edge_norm * 1_000_000.0) as i32`
    /// and `val_b = applied_acc` (or packed carry hint), fenced by `epoch`.
    FocusLeave = 13,
    /// Fast-path acknowledgment confirming peer committed `epoch` (stops bundle pinning).
    FocusAck = 14,
    /// Two-finger trackpad pinch/magnify gesture:
    /// `code` = `ScrollPhase::pack(phase, ScrollPhase::None)`,
    /// `val_a` = signed Q16 scale/magnification delta (`65536` = `1.0`; positive = spread/zoom in,
    /// negative = pinch/zoom out), `val_b` = optional signed Q16 rotation delta (`0` if unused).
    GesturePinch = 15,
    /// Multi-finger (3- or 4-finger) parallel trackpad swipe gesture:
    /// `code` = [`pack_gesture_code`]`(phase, finger_count)`,
    /// `val_a` / `val_b` = signed swipe delta `(dx, dy)` in trackpad logical units
    /// (`1 unit = 0.1 mm` on the `120 × 80 mm` Precision Touchpad coordinate space).
    GestureSwipe = 16,
}

impl InputKind {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::MouseAccum),
            2 => Some(Self::MouseAbs),
            3 => Some(Self::MouseButton),
            4 => Some(Self::ScrollContinuous),
            5 => Some(Self::ScrollDiscrete),
            6 => Some(Self::KeyDown),
            7 => Some(Self::KeyUp),
            8 => Some(Self::ReleaseAll),
            9 => Some(Self::Ping),
            10 => Some(Self::Pong),
            11 => Some(Self::FocusEnter),
            12 => Some(Self::PreWarm),
            13 => Some(Self::FocusLeave),
            14 => Some(Self::FocusAck),
            15 => Some(Self::GesturePinch),
            16 => Some(Self::GestureSwipe),
            _ => None,
        }
    }
}

/// Native trackpad scroll gesture phase (matches macOS/Wayland scroll phases).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ScrollPhase {
    #[default]
    None = 0,
    MayBegin = 1,
    Began = 2,
    Changed = 3,
    Ended = 4,
    Cancelled = 5,
}

impl ScrollPhase {
    /// Decode a wire scroll-phase byte, falling back to [`Self::None`] for unknown values.
    #[inline]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::MayBegin,
            2 => Self::Began,
            3 => Self::Changed,
            4 => Self::Ended,
            5 => Self::Cancelled,
            _ => Self::None,
        }
    }

    /// Pack finger-contact `scroll_phase` into the low byte and inertial `momentum_phase`
    /// into the high byte of [`InputEvent::code`] for [`InputKind::ScrollContinuous`].
    #[inline]
    pub const fn pack(scroll_phase: Self, momentum_phase: Self) -> u16 {
        (scroll_phase as u16) | ((momentum_phase as u16) << 8)
    }

    /// Unpack [`InputEvent::code`] into `(scroll_phase, momentum_phase)`.
    #[inline]
    pub const fn unpack(code: u16) -> (Self, Self) {
        (
            Self::from_u8((code & 0x00FF) as u8),
            Self::from_u8((code >> 8) as u8),
        )
    }
}

/// Maximum finger count encoded for [`InputKind::GestureSwipe`].
pub const MAX_GESTURE_SWIPE_FINGERS: u8 = 4;

/// Pack a gesture [`ScrollPhase`] into the low byte and `finger_count` (clamped to
/// `0..=`[`MAX_GESTURE_SWIPE_FINGERS`]) into the high byte of [`InputEvent::code`].
#[inline]
#[must_use]
pub const fn pack_gesture_code(phase: ScrollPhase, finger_count: u8) -> u16 {
    let clamped = if finger_count > MAX_GESTURE_SWIPE_FINGERS {
        MAX_GESTURE_SWIPE_FINGERS
    } else {
        finger_count
    };
    ((clamped as u16) << 8) | (phase as u16)
}

/// Unpack [`InputEvent::code`] into `(phase, finger_count)`, falling back to
/// [`ScrollPhase::None`] for unknown phase bytes and clamping `finger_count` to
/// `0..=`[`MAX_GESTURE_SWIPE_FINGERS`].
#[inline]
#[must_use]
pub const fn unpack_gesture_code(code: u16) -> (ScrollPhase, u8) {
    let phase = ScrollPhase::from_u8((code & 0x00FF) as u8);
    let raw_fingers = (code >> 8) as u8;
    let fingers = if raw_fingers > MAX_GESTURE_SWIPE_FINGERS {
        MAX_GESTURE_SWIPE_FINGERS
    } else {
        raw_fingers
    };
    (phase, fingers)
}

/// 32-byte cache-line-friendly, zero-allocation input event.
/// Two events fit in a single 64-byte CPU cache line.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InputEvent {
    /// Monotonic sequence number for reordering & loss detection.
    pub seq: u64,
    /// Capture monotonic timestamp in microseconds.
    pub ts_us: u64,
    /// Event kind.
    pub kind: InputKind,
    /// Reserved flags (must be 0 in v1).
    pub flags: u8,
    /// Compact 16-bit code (USB HID scancode, button index, or packed scroll phases).
    pub code: u16,
    /// Primary signed payload (acc_x / abs_x / down / dx / norm_micros).
    pub val_a: i32,
    /// Secondary signed payload (acc_y / abs_y / modifiers / dy).
    pub val_b: i32,
    /// Monotonic focus epoch fencing all motion/key/button events to their owning transition
    /// (occupies bytes 28..32 so wire size stays exactly 32B with zero heap allocations).
    pub epoch: u32,
}

const _: () = assert!(core::mem::size_of::<InputEvent>() == INPUT_EVENT_WIRE_LEN);

impl InputEvent {
    #[inline]
    pub const fn new(
        seq: u64,
        ts_us: u64,
        kind: InputKind,
        code: u16,
        val_a: i32,
        val_b: i32,
    ) -> Self {
        Self {
            seq,
            ts_us,
            kind,
            flags: 0,
            code,
            val_a,
            val_b,
            epoch: 0,
        }
    }

    #[inline]
    pub const fn new_in_epoch(
        seq: u64,
        ts_us: u64,
        epoch: u32,
        kind: InputKind,
        code: u16,
        val_a: i32,
        val_b: i32,
    ) -> Self {
        Self {
            seq,
            ts_us,
            kind,
            flags: 0,
            code,
            val_a,
            val_b,
            epoch,
        }
    }

    #[inline]
    pub const fn with_epoch(mut self, epoch: u32) -> Self {
        self.epoch = epoch;
        self
    }

    /// Construct a [`InputKind::GesturePinch`] event.
    ///
    /// `scale_delta_q16` is signed Q16 magnification delta (`65536` = `1.0`, positive = zoom in /
    /// fingers spread, negative = zoom out / fingers pinch). `rotation_q16` is optional signed Q16
    /// rotation delta (`0` if unused).
    #[inline]
    #[must_use]
    pub const fn gesture_pinch(
        seq: u64,
        ts_us: u64,
        phase: ScrollPhase,
        scale_delta_q16: i32,
        rotation_q16: i32,
    ) -> Self {
        Self::new(
            seq,
            ts_us,
            InputKind::GesturePinch,
            ScrollPhase::pack(phase, ScrollPhase::None),
            scale_delta_q16,
            rotation_q16,
        )
    }

    /// Construct a [`InputKind::GestureSwipe`] event.
    ///
    /// `finger_count` is clamped to `0..=`[`MAX_GESTURE_SWIPE_FINGERS`]; `dx` and `dy` are signed
    /// deltas in trackpad logical units (`1 unit = 0.1 mm` on the `120 × 80 mm` pad).
    #[inline]
    #[must_use]
    pub const fn gesture_swipe(
        seq: u64,
        ts_us: u64,
        phase: ScrollPhase,
        finger_count: u8,
        dx: i32,
        dy: i32,
    ) -> Self {
        Self::new(
            seq,
            ts_us,
            InputKind::GestureSwipe,
            pack_gesture_code(phase, finger_count),
            dx,
            dy,
        )
    }

    /// Encode directly into a 32-byte little-endian stack buffer (zero allocations).
    #[inline]
    pub fn encode(&self, out: &mut [u8; INPUT_EVENT_WIRE_LEN]) {
        out[0..8].copy_from_slice(&self.seq.to_le_bytes());
        out[8..16].copy_from_slice(&self.ts_us.to_le_bytes());
        out[16] = self.kind as u8;
        out[17] = self.flags;
        out[18..20].copy_from_slice(&self.code.to_le_bytes());
        out[20..24].copy_from_slice(&self.val_a.to_le_bytes());
        out[24..28].copy_from_slice(&self.val_b.to_le_bytes());
        out[28..32].copy_from_slice(&self.epoch.to_le_bytes());
    }

    /// Decode from a 32-byte slice with zero heap allocations.
    #[inline]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < INPUT_EVENT_WIRE_LEN {
            return None;
        }
        let kind = InputKind::from_u8(bytes[16])?;
        Some(Self {
            seq: u64::from_le_bytes(bytes[0..8].try_into().ok()?),
            ts_us: u64::from_le_bytes(bytes[8..16].try_into().ok()?),
            kind,
            flags: bytes[17],
            code: u16::from_le_bytes(bytes[18..20].try_into().ok()?),
            val_a: i32::from_le_bytes(bytes[20..24].try_into().ok()?),
            val_b: i32::from_le_bytes(bytes[24..28].try_into().ok()?),
            epoch: u32::from_le_bytes(bytes[28..32].try_into().ok()?),
        })
    }
}

/// Cumulative virtual mouse accumulator so unreliable datagram loss self-heals
/// on the very next packet with zero permanent cursor drift.
#[derive(Clone, Copy, Debug, Default)]
pub struct MouseAccumulator {
    acc_x: i32,
    acc_y: i32,
    last_seq: u64,
    initialized: bool,
}

impl MouseAccumulator {
    pub const fn new() -> Self {
        Self {
            acc_x: 0,
            acc_y: 0,
            last_seq: 0,
            initialized: false,
        }
    }

    /// Sender-side: fold a relative `(dx, dy)` delta and return the new cumulative pair.
    #[inline]
    pub fn push_delta(&mut self, dx: i32, dy: i32) -> (i32, i32) {
        self.acc_x = self.acc_x.wrapping_add(dx);
        self.acc_y = self.acc_y.wrapping_add(dy);
        (self.acc_x, self.acc_y)
    }

    /// Receiver-side: apply an incoming cumulative `(acc_x, acc_y)` with sequence `seq`.
    /// Drops out-of-order stale packets and returns the exact `(dx, dy)` delta to inject
    /// (automatically recovering any dropped intermediate packets).
    #[inline]
    pub fn apply_remote(
        &mut self,
        seq: u64,
        remote_acc_x: i32,
        remote_acc_y: i32,
    ) -> Option<(i32, i32)> {
        if self.initialized && seq <= self.last_seq {
            return None;
        }
        let (dx, dy) = if self.initialized {
            (
                remote_acc_x.wrapping_sub(self.acc_x),
                remote_acc_y.wrapping_sub(self.acc_y),
            )
        } else {
            (remote_acc_x, remote_acc_y)
        };
        self.acc_x = remote_acc_x;
        self.acc_y = remote_acc_y;
        self.last_seq = seq;
        self.initialized = true;
        Some((dx, dy))
    }

    /// Reset accumulator on focus exit / session restart.
    #[inline]
    pub fn reset(&mut self) {
        *self = Self::new();
    }
}

/// Zero-allocation 256-sequence sliding deduplication window (32 bytes on stack).
/// Returns `true` from [`mark_seen`](Self::mark_seen) iff `seq` has not been processed yet.
#[derive(Clone, Copy, Debug, Default)]
pub struct SeqWindow {
    max_seq: u64,
    bits: [u64; 4],
    initialized: bool,
}

impl SeqWindow {
    pub const fn new() -> Self {
        Self {
            max_seq: 0,
            bits: [0; 4],
            initialized: false,
        }
    }

    #[inline]
    pub fn mark_seen(&mut self, seq: u64) -> bool {
        if !self.initialized {
            self.max_seq = seq;
            self.bits = [1, 0, 0, 0];
            self.initialized = true;
            return true;
        }
        if seq > self.max_seq {
            let shift = (seq - self.max_seq) as usize;
            if shift >= 256 {
                self.bits = [1, 0, 0, 0];
            } else {
                self.shift_left(shift);
                self.bits[0] |= 1;
            }
            self.max_seq = seq;
            return true;
        }
        let age = (self.max_seq - seq) as usize;
        if age >= 256 {
            return false; // too old, treat as already seen / expired
        }
        let word = age >> 6;
        let bit = age & 63;
        let mask = 1u64 << bit;
        if (self.bits[word] & mask) != 0 {
            false
        } else {
            self.bits[word] |= mask;
            true
        }
    }

    #[inline]
    fn shift_left(&mut self, shift: usize) {
        let word_shift = shift >> 6;
        let bit_shift = shift & 63;
        let mut next = [0u64; 4];
        for (i, slot) in next.iter_mut().enumerate() {
            if i >= word_shift {
                let src = i - word_shift;
                *slot = self.bits[src] << bit_shift;
                if bit_shift > 0 && src > 0 {
                    *slot |= self.bits[src - 1] >> (64 - bit_shift);
                }
            }
        }
        self.bits = next;
    }
}

/// Per-session ordering for discrete controls. A sequence window removes duplicates,
/// but still admits a delayed press after a newer release of the same control.
/// Independent keys and accumulated motion must not block each other.
pub struct TransitionOrder {
    keys: [u64; 256],
    buttons: [u64; 16],
    last_gesture_seq: u64,
    released_through: u64,
    gesture_released_through: u64,
    highest_seen_seq: u64,
    require_gesture_began: bool,
}

impl Default for TransitionOrder {
    fn default() -> Self {
        Self {
            keys: [0; 256],
            buttons: [0; 16],
            last_gesture_seq: 0,
            released_through: 0,
            gesture_released_through: 0,
            highest_seen_seq: 0,
            require_gesture_began: false,
        }
    }
}

impl TransitionOrder {
    /// Fence all keys and mouse buttons up through `seq` after applying an empty
    /// `KeyStateSnapshot` (`PIKS`). Unlike an emergency [`InputKind::ReleaseAll`], an empty
    /// key/button snapshot does not disturb active trackpad gestures and never overshoots
    /// `seq` to an unrelated higher sequence number (such as a newer mouse-motion packet).
    pub fn fence_empty_key_snapshot(&mut self, seq: u64) {
        if seq > 0 {
            self.released_through = self.released_through.max(seq);
        }
    }

    /// Call once per distinct event, before changing key state. Sequence zero is
    /// unsequenced (including the pinned viewer's unconditional release burst).
    /// Emergency `ReleaseAll` with `seq == 0` fences all events up through the
    /// highest observed sequence number; sequenced `ReleaseAll` (`seq > 0`) fences
    /// strictly through `ev.seq`. Both require a fresh `Began` before accepting
    /// further active gesture events.
    /// For gesture events, sequence zero is accepted only for terminal phases
    /// (`Ended | Cancelled`) so unsequenced packets cannot reactivate contacts.
    pub fn accept(&mut self, ev: &InputEvent) -> bool {
        if ev.seq > 0 {
            self.highest_seen_seq = self.highest_seen_seq.max(ev.seq);
        }
        if ev.kind == InputKind::ReleaseAll {
            let fence = if ev.seq == 0 {
                self.highest_seen_seq
            } else {
                ev.seq
            };
            self.released_through = self.released_through.max(fence);
            self.gesture_released_through = self.gesture_released_through.max(fence);
            self.require_gesture_began = true;
            return true;
        }
        if matches!(ev.kind, InputKind::GesturePinch | InputKind::GestureSwipe) {
            let phase = match ev.kind {
                InputKind::GesturePinch => ScrollPhase::unpack(ev.code).0,
                InputKind::GestureSwipe => unpack_gesture_code(ev.code).0,
                _ => unreachable!(),
            };
            if ev.seq == 0 {
                return matches!(phase, ScrollPhase::Ended | ScrollPhase::Cancelled);
            }
            if ev.seq <= self.last_gesture_seq.max(self.gesture_released_through) {
                return false;
            }
            if self.require_gesture_began {
                if phase == ScrollPhase::Began {
                    self.require_gesture_began = false;
                } else if matches!(
                    phase,
                    ScrollPhase::Changed | ScrollPhase::None | ScrollPhase::MayBegin
                ) {
                    return false;
                }
            }
            self.last_gesture_seq = ev.seq;
            return true;
        }
        if ev.seq == 0 {
            return true;
        }
        let code = usize::from(ev.code);
        let last = match ev.kind {
            InputKind::KeyDown | InputKind::KeyUp => self.keys.get_mut(code),
            InputKind::MouseButton => self.buttons.get_mut(code),
            _ => return true,
        };
        let Some(last) = last else { return false };
        if ev.seq <= (*last).max(self.released_through) {
            return false;
        }
        *last = ev.seq;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delayed_press_cannot_undo_a_release_or_block_an_independent_control() {
        let mut order = TransitionOrder::default();
        let event = |seq, kind, code, down| InputEvent::new(seq, 1, kind, code, down, 0);
        use InputKind::{KeyDown, KeyUp, MouseAccum, MouseButton, ReleaseAll};
        assert!(order.accept(&event(8, MouseButton, 0, 0)));
        assert!(!order.accept(&event(7, MouseButton, 0, 1)));
        assert!(order.accept(&event(6, MouseButton, 1, 1)));
        assert!(order.accept(&event(5, KeyUp, 4, 0)));
        assert!(!order.accept(&event(4, KeyDown, 4, 1)));
        assert!(order.accept(&event(10, ReleaseAll, 0, 0)));
        assert!(!order.accept(&event(9, KeyDown, 5, 1)));
        assert!(order.accept(&event(3, MouseAccum, 0, 1)));
        assert!(order.accept(&event(11, KeyDown, 5, 1)));
        assert!(order.accept(&event(0, ReleaseAll, 0, 0)));
    }

    #[test]
    fn round_trip_encode_decode() {
        let ev = InputEvent::new(42, 123_456, InputKind::KeyDown, 0x04, 1, 0);
        let mut buf = [0u8; INPUT_EVENT_WIRE_LEN];
        ev.encode(&mut buf);
        assert_eq!(InputEvent::decode(&buf), Some(ev));
    }

    #[test]
    fn mouse_accumulator_self_heals_dropped_and_reordered_datagrams() {
        let mut sender = MouseAccumulator::new();
        let mut receiver = MouseAccumulator::new();

        // Packet 1: +10, -5
        let (x1, y1) = sender.push_delta(10, -5);
        // Packet 2 (DROPPED!): +20, +3
        let (_x2, _y2) = sender.push_delta(20, 3);
        // Packet 3: +5, +2
        let (x3, y3) = sender.push_delta(5, 2);

        // Receiver gets packet 1, misses packet 2, gets packet 3.
        let mut total = (0i32, 0i32);
        let d1 = receiver.apply_remote(1, x1, y1).unwrap();
        total.0 += d1.0;
        total.1 += d1.1;

        let d3 = receiver.apply_remote(3, x3, y3).unwrap();
        total.0 += d3.0;
        total.1 += d3.1;

        // Stale packet 2 arrives late -> ignored.
        assert_eq!(receiver.apply_remote(2, 30, -2), None);

        // Total injected motion matches exact sum (10+20+5, -5+3+2) = (35, 0)!
        assert_eq!(total, (35, 0));
    }

    #[test]
    fn scroll_phase_pack_unpack_roundtrips_and_unknown_falls_back_to_none() {
        const ALL: [ScrollPhase; 6] = [
            ScrollPhase::None,
            ScrollPhase::MayBegin,
            ScrollPhase::Began,
            ScrollPhase::Changed,
            ScrollPhase::Ended,
            ScrollPhase::Cancelled,
        ];

        for &scroll in &ALL {
            for &momentum in &ALL {
                let packed = ScrollPhase::pack(scroll, momentum);
                assert_eq!(packed & 0x00FF, u16::from(scroll as u8));
                assert_eq!(packed >> 8, u16::from(momentum as u8));
                assert_eq!(ScrollPhase::unpack(packed), (scroll, momentum));
            }
        }

        // Unknown bytes in either half decode safely to `ScrollPhase::None`.
        assert_eq!(ScrollPhase::from_u8(0), ScrollPhase::None);
        assert_eq!(ScrollPhase::from_u8(6), ScrollPhase::None);
        assert_eq!(ScrollPhase::from_u8(u8::MAX), ScrollPhase::None);
        assert_eq!(
            ScrollPhase::unpack(0xFFFF),
            (ScrollPhase::None, ScrollPhase::None)
        );
        assert_eq!(
            ScrollPhase::unpack(0xFF04),
            (ScrollPhase::Ended, ScrollPhase::None)
        );
        assert_eq!(
            ScrollPhase::unpack(0x0399),
            (ScrollPhase::None, ScrollPhase::Changed)
        );
    }

    #[test]
    fn gesture_variants_preserve_wire_size_existing_discriminants_and_round_trip() {
        assert_eq!(INPUT_EVENT_WIRE_LEN, 32);
        assert_eq!(core::mem::size_of::<InputEvent>(), 32);

        // Existing discriminants 1..=14 must stay stable.
        assert_eq!(InputKind::MouseAccum as u8, 1);
        assert_eq!(InputKind::MouseAbs as u8, 2);
        assert_eq!(InputKind::MouseButton as u8, 3);
        assert_eq!(InputKind::ScrollContinuous as u8, 4);
        assert_eq!(InputKind::ScrollDiscrete as u8, 5);
        assert_eq!(InputKind::KeyDown as u8, 6);
        assert_eq!(InputKind::KeyUp as u8, 7);
        assert_eq!(InputKind::ReleaseAll as u8, 8);
        assert_eq!(InputKind::Ping as u8, 9);
        assert_eq!(InputKind::Pong as u8, 10);
        assert_eq!(InputKind::FocusEnter as u8, 11);
        assert_eq!(InputKind::PreWarm as u8, 12);
        assert_eq!(InputKind::FocusLeave as u8, 13);
        assert_eq!(InputKind::FocusAck as u8, 14);
        assert_eq!(InputKind::GesturePinch as u8, 15);
        assert_eq!(InputKind::GestureSwipe as u8, 16);
        assert_eq!(InputKind::from_u8(15), Some(InputKind::GesturePinch));
        assert_eq!(InputKind::from_u8(16), Some(InputKind::GestureSwipe));
        assert_eq!(InputKind::from_u8(17), None);

        // Gesture code pack/unpack round-trips and clamps safely.
        assert_eq!(
            unpack_gesture_code(pack_gesture_code(ScrollPhase::Began, 3)),
            (ScrollPhase::Began, 3)
        );
        assert_eq!(
            unpack_gesture_code(pack_gesture_code(ScrollPhase::Changed, 4)),
            (ScrollPhase::Changed, 4)
        );
        assert_eq!(
            unpack_gesture_code(pack_gesture_code(ScrollPhase::Ended, 9)),
            (ScrollPhase::Ended, MAX_GESTURE_SWIPE_FINGERS)
        );
        assert_eq!(
            unpack_gesture_code(0xFF99),
            (ScrollPhase::None, MAX_GESTURE_SWIPE_FINGERS)
        );

        // Pinch wire round-trip.
        let pinch = InputEvent::gesture_pinch(12, 345_678, ScrollPhase::Changed, 65_536, -16_384)
            .with_epoch(7);
        let mut buf = [0u8; INPUT_EVENT_WIRE_LEN];
        pinch.encode(&mut buf);
        let decoded_pinch = InputEvent::decode(&buf).expect("decode GesturePinch");
        assert_eq!(decoded_pinch, pinch);
        assert_eq!(decoded_pinch.seq, 12);
        assert_eq!(decoded_pinch.ts_us, 345_678);
        assert_eq!(
            ScrollPhase::unpack(decoded_pinch.code),
            (ScrollPhase::Changed, ScrollPhase::None)
        );
        assert_eq!(decoded_pinch.val_a, 65_536);
        assert_eq!(decoded_pinch.val_b, -16_384);
        assert_eq!(decoded_pinch.epoch, 7);

        // Swipe wire round-trip.
        let swipe =
            InputEvent::gesture_swipe(13, 345_999, ScrollPhase::Changed, 3, -45, 120).with_epoch(9);
        swipe.encode(&mut buf);
        let decoded_swipe = InputEvent::decode(&buf).expect("decode GestureSwipe");
        assert_eq!(decoded_swipe, swipe);
        assert_eq!(decoded_swipe.seq, 13);
        assert_eq!(decoded_swipe.ts_us, 345_999);
        assert_eq!(
            unpack_gesture_code(decoded_swipe.code),
            (ScrollPhase::Changed, 3)
        );
        assert_eq!(decoded_swipe.val_a, -45);
        assert_eq!(decoded_swipe.val_b, 120);
        assert_eq!(decoded_swipe.epoch, 9);
    }

    #[test]
    fn gesture_transition_order_fences_delayed_and_unsequenced_activation() {
        let mut order = TransitionOrder::default();

        // Unsequenced non-terminal pinch/swipe packets must be rejected so they cannot
        // reactivate contacts; unsequenced terminal lifts remain allowed.
        for phase in [
            ScrollPhase::None,
            ScrollPhase::MayBegin,
            ScrollPhase::Began,
            ScrollPhase::Changed,
        ] {
            assert!(!order.accept(&InputEvent::gesture_pinch(0, 1, phase, 100, 0)));
            assert!(!order.accept(&InputEvent::gesture_swipe(0, 1, phase, 3, 10, 0)));
        }
        assert!(order.accept(&InputEvent::gesture_pinch(0, 2, ScrollPhase::Ended, 0, 0)));
        assert!(order.accept(&InputEvent::gesture_pinch(
            0,
            3,
            ScrollPhase::Cancelled,
            0,
            0
        )));
        assert!(order.accept(&InputEvent::gesture_swipe(
            0,
            4,
            ScrollPhase::Ended,
            3,
            0,
            0
        )));
        assert!(order.accept(&InputEvent::gesture_swipe(
            0,
            5,
            ScrollPhase::Cancelled,
            3,
            0,
            0
        )));

        // Delayed Changed after Ended is rejected.
        assert!(order.accept(&InputEvent::gesture_pinch(10, 10, ScrollPhase::Ended, 0, 0)));
        assert!(!order.accept(&InputEvent::gesture_pinch(
            9,
            11,
            ScrollPhase::Changed,
            500,
            0
        )));
        assert!(!order.accept(&InputEvent::gesture_pinch(
            10,
            12,
            ScrollPhase::Changed,
            500,
            0
        )));

        // Delayed swipe Changed after pinch Cancelled is rejected (shared gesture sequence).
        assert!(order.accept(&InputEvent::gesture_pinch(
            15,
            15,
            ScrollPhase::Cancelled,
            0,
            0
        )));
        assert!(!order.accept(&InputEvent::gesture_swipe(
            14,
            16,
            ScrollPhase::Changed,
            3,
            20,
            0
        )));

        // Delayed pinch/swipe after sequenced ReleaseAll is rejected; strictly newer succeeds.
        assert!(order.accept(&InputEvent::new(20, 20, InputKind::ReleaseAll, 0, 0, 0)));
        assert!(!order.accept(&InputEvent::gesture_pinch(19, 21, ScrollPhase::Began, 0, 0)));
        assert!(!order.accept(&InputEvent::gesture_swipe(
            20,
            22,
            ScrollPhase::Changed,
            3,
            10,
            0
        )));
        assert!(order.accept(&InputEvent::gesture_swipe(
            21,
            23,
            ScrollPhase::Began,
            3,
            0,
            0
        )));
    }

    #[test]
    fn emergency_release_all_seq_zero_fences_older_and_unseen_changed_until_fresh_began() {
        let mut order = TransitionOrder::default();

        // Active pinch followed by a higher-sequence non-gesture event (mouse move).
        assert!(order.accept(&InputEvent::gesture_pinch(10, 10, ScrollPhase::Began, 0, 0)));
        assert!(order.accept(&InputEvent::new(25, 25, InputKind::MouseAccum, 0, 4, -2)));

        // Emergency unsequenced ReleaseAll fences through highest_seen_seq (25) and requires Began.
        assert!(order.accept(&InputEvent::new(0, 26, InputKind::ReleaseAll, 0, 0, 0)));

        // Delayed GesturePinch(Changed) with older seq is rejected.
        assert!(!order.accept(&InputEvent::gesture_pinch(
            12,
            27,
            ScrollPhase::Changed,
            128,
            0
        )));
        assert!(!order.accept(&InputEvent::gesture_pinch(
            25,
            28,
            ScrollPhase::Changed,
            128,
            0
        )));
        // Delayed key press older than highest_seen_seq (25) is also fenced.
        assert!(!order.accept(&InputEvent::new(24, 29, InputKind::KeyDown, 4, 1, 0)));

        // Unseen GesturePinch(Changed / None / MayBegin) with strictly higher seq are STILL rejected.
        assert!(!order.accept(&InputEvent::gesture_pinch(
            26,
            30,
            ScrollPhase::Changed,
            256,
            0
        )));
        assert!(!order.accept(&InputEvent::gesture_pinch(
            27,
            31,
            ScrollPhase::None,
            256,
            0
        )));
        assert!(!order.accept(&InputEvent::gesture_pinch(
            28,
            32,
            ScrollPhase::MayBegin,
            0,
            0
        )));

        // Terminal Ended / Cancelled pass harmlessly and do NOT clear require_gesture_began.
        assert!(order.accept(&InputEvent::gesture_pinch(29, 33, ScrollPhase::Ended, 0, 0)));
        assert!(!order.accept(&InputEvent::gesture_pinch(
            30,
            34,
            ScrollPhase::Changed,
            256,
            0
        )));

        // A fresh GesturePinch(Began) clears require_gesture_began and allows subsequent Changed.
        assert!(order.accept(&InputEvent::gesture_pinch(31, 35, ScrollPhase::Began, 0, 0)));
        assert!(order.accept(&InputEvent::gesture_pinch(
            32,
            36,
            ScrollPhase::Changed,
            512,
            0
        )));
    }

    #[test]
    fn empty_key_snapshot_fencing_preserves_active_gestures_and_does_not_overshoot() {
        // Sequence 1: Empty snapshot 10 -> pinch Began(11) -> repeated empty snapshot 10
        // -> pinch Changed(12) MUST be accepted.
        let mut order = TransitionOrder::default();
        order.fence_empty_key_snapshot(10);
        assert!(order.accept(&InputEvent::gesture_pinch(
            11,
            100,
            ScrollPhase::Began,
            0,
            0
        )));
        order.fence_empty_key_snapshot(10);
        assert!(order.accept(&InputEvent::gesture_pinch(
            12,
            110,
            ScrollPhase::Changed,
            1024,
            0
        )));

        // Sequence 2: Mouse motion 12 -> delayed empty snapshot 10 -> valid KeyDown(11)
        // MUST be accepted, while stale KeyDown(10) is fenced.
        let mut order2 = TransitionOrder::default();
        assert!(order2.accept(&InputEvent::new(12, 200, InputKind::MouseAccum, 0, 4, -2)));
        order2.fence_empty_key_snapshot(10);
        assert!(!order2.accept(&InputEvent::new(10, 210, InputKind::KeyDown, 4, 1, 0)));
        assert!(order2.accept(&InputEvent::new(11, 220, InputKind::KeyDown, 4, 1, 0)));
    }
}
