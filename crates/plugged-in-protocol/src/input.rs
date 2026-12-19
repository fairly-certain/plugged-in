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
    released_through: u64,
}

impl Default for TransitionOrder {
    fn default() -> Self {
        Self {
            keys: [0; 256],
            buttons: [0; 16],
            released_through: 0,
        }
    }
}

impl TransitionOrder {
    /// Call once per distinct event, before changing key state. Sequence zero is
    /// unsequenced (including the pinned viewer's unconditional release burst).
    pub fn accept(&mut self, ev: &InputEvent) -> bool {
        if ev.seq == 0 {
            return true;
        }
        let code = usize::from(ev.code);
        let last = match ev.kind {
            InputKind::KeyDown | InputKind::KeyUp => self.keys.get_mut(code),
            InputKind::MouseButton => self.buttons.get_mut(code),
            InputKind::ReleaseAll => {
                self.released_through = self.released_through.max(ev.seq);
                return true;
            }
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
}
