//! Fixed-size, zero-allocation real-time input events.

/// Exact wire byte length of a serialized [`InputEvent`].
pub const INPUT_EVENT_WIRE_LEN: usize = 32;

/// [`InputEvent::flags`] bit: [`InputEvent::epoch`] carries a viewer-monotonic discrete
/// transition order epoch (`!= 0`), letting [`TransitionOrder`] reject delayed or duplicate
/// unsequenced (`seq == 0`) releases and stale stamped `ReleaseAll` frames that reorder behind
/// newer presses.
pub const INPUT_FLAG_DISCRETE_ORDER_EPOCH: u8 = 0x01;

/// [`InputEvent::flags`] bit: synthetic portal focus-exit / hide / watchdog `ReleaseAll`
/// emitted by an intermediate portal bridge rather than directly by the viewer.
///
/// Unlike a viewer-originated `ReleaseAll`, a synthetic focus-exit release:
/// - never advances the upstream host's authoritative viewer discrete `PIKS` sequence watermark
///   with an unrelated pointer `MouseAbs` sequence, and
/// - may share the exact `order_epoch` of the last discrete press before focus exited, fencing
///   every event at or below that epoch while still rejecting delayed copies whenever a strictly
///   newer epoch has already arrived.
pub const INPUT_FLAG_FOCUS_EXIT_FENCE: u8 = 0x02;

/// [`InputEvent::flags`] bit: the sending leg has already negotiated `MAGIC_PIKE` (50-byte
/// epoch-tagged `PIKS`), so the receiving host can immediately reject delayed pre-negotiation
/// 46-byte legacy `PIKS` snapshots even before the first 50-byte snapshot arrives.
pub const INPUT_FLAG_PIKS_EPOCH_ACTIVE: u8 = 0x04;

/// [`InputEvent::flags`] bit: on a targeted synthetic focus-exit `MouseButton(up)` retry
/// (`INPUT_FLAG_FOCUS_EXIT_FENCE`, `val_a == 0`), `val_b as u32` carries an unsigned 32-bit
/// sequence delta (`0..=u32::MAX`) relative to `ev.seq` witnessing a 46-byte `PIKS` heartbeat
/// (`witness_seq = ev.seq.wrapping_add(u64::from(ev.val_b as u32))`). When this flag is clear
/// and `val_b != 0`, `val_b as u32` carries the full untruncated 32-bit 50-byte `PIKS` epoch
/// witness (`1..=u32::MAX`, including `0x8000_0000+`).
pub const INPUT_FLAG_LEAK_WITNESS_SEQ: u8 = 0x08;

/// Pack a monotonic host/bridge transition sequence number (`u64`) into `(ev.val_a, ev.val_b)`
/// for a synthetic `ReleaseAll` carrying [`INPUT_FLAG_FOCUS_EXIT_FENCE`], distinguishing repeated
/// copies of the same focus exit from a later focus exit sharing the same viewer `order_epoch`
/// without growing the 32-byte [`InputEvent`] wire format.
#[inline]
pub const fn pack_focus_exit_transition_seq(ev: &mut InputEvent, transition_seq: u64) {
    ev.val_a = (transition_seq & 0xFFFF_FFFF) as i32;
    ev.val_b = (transition_seq >> 32) as i32;
}

/// Unpack the transition sequence number previously packed by
/// [`pack_focus_exit_transition_seq`] (`0` if absent / legacy unstamped focus exit).
#[inline]
#[must_use]
pub const fn unpack_focus_exit_transition_seq(ev: &InputEvent) -> u64 {
    ((ev.val_a as u32) as u64) | (((ev.val_b as u32) as u64) << 32)
}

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

    /// Read-only check matching [`Self::mark_seen`] without advancing the window or recording
    /// `seq`. Used so events rejected by downstream ordering checks never slide the dedup window.
    #[inline]
    #[must_use]
    pub const fn would_accept(&self, seq: u64) -> bool {
        if !self.initialized || seq > self.max_seq {
            return true;
        }
        let age = (self.max_seq - seq) as usize;
        if age >= 256 {
            return false;
        }
        let word = age >> 6;
        let bit = age & 63;
        (self.bits[word] & (1u64 << bit)) == 0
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
    active_gesture_seq: u64,
    active_gesture_kind: u8,
    active_gesture_order_epoch: u32,
    released_through: u64,
    gesture_released_through: u64,
    highest_seen_seq: u64,
    require_gesture_began: bool,
    gesture_fence_on_next_pointer_reentry: bool,
    last_focus_exit_order_epoch: u32,
    last_focus_exit_seq: u64,
    last_focus_exit_transition_seq: u64,
    key_order_epochs: [u32; 256],
    button_order_epochs: [u32; 16],
    key_held_release_floor_epochs: [u32; 256],
    button_held_release_floor_epochs: [u32; 16],
    key_held_release_floor_seqs: [u64; 256],
    button_held_release_floor_seqs: [u64; 16],
    button_snapshot_restored_floor_epochs: [u32; 16],
    button_snapshot_restored_floor_seqs: [u64; 16],
    released_order_epoch: u32,
    last_release_all_order_epoch: u32,
    highest_discrete_input_order_epoch: u32,
    highest_seen_order_epoch: u32,
}

impl Default for TransitionOrder {
    fn default() -> Self {
        Self {
            keys: [0; 256],
            buttons: [0; 16],
            last_gesture_seq: 0,
            active_gesture_seq: 0,
            active_gesture_kind: 0,
            active_gesture_order_epoch: 0,
            released_through: 0,
            gesture_released_through: 0,
            highest_seen_seq: 0,
            require_gesture_began: false,
            gesture_fence_on_next_pointer_reentry: false,
            last_focus_exit_order_epoch: 0,
            last_focus_exit_seq: 0,
            last_focus_exit_transition_seq: 0,
            key_order_epochs: [0; 256],
            button_order_epochs: [0; 16],
            key_held_release_floor_epochs: [0; 256],
            button_held_release_floor_epochs: [0; 16],
            key_held_release_floor_seqs: [0; 256],
            button_held_release_floor_seqs: [0; 16],
            button_snapshot_restored_floor_epochs: [0; 16],
            button_snapshot_restored_floor_seqs: [0; 16],
            released_order_epoch: 0,
            last_release_all_order_epoch: 0,
            highest_discrete_input_order_epoch: 0,
            highest_seen_order_epoch: 0,
        }
    }
}

#[inline]
const fn order_epoch_is_strictly_newer(candidate: u32, baseline: u32) -> bool {
    candidate != 0 && (baseline == 0 || (candidate.wrapping_sub(baseline) as i32) > 0)
}

#[inline]
const fn seq_is_strictly_newer_u64(candidate: u64, baseline: u64) -> bool {
    candidate != 0 && (baseline == 0 || (candidate.wrapping_sub(baseline) as i64) > 0)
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
        self.clear_all_held_and_restored_release_floors();
    }

    /// Returns `true` when an active trackpad gesture (`Began`) is in progress and has NOT been
    /// invalidated by a newer release or focus exit, so older focus-exit releases preserve OS
    /// touchpad contacts instead of invoking full injector `release_all` (R31 M5).
    #[must_use]
    pub const fn has_active_preserved_gesture(&self) -> bool {
        self.active_gesture_seq != 0 && !self.require_gesture_began
    }

    /// Latest accepted sequence number for USB HID key `hid` (`0` if never sequenced).
    #[must_use]
    pub fn key_seq(&self, hid: u8) -> u64 {
        self.keys[usize::from(hid)]
    }

    /// Viewer `order_epoch` of the latest accepted ordinary (non-focus-exit) `ReleaseAll` (`0` if
    /// none).
    #[must_use]
    pub const fn last_release_all_order_epoch(&self) -> u32 {
        self.last_release_all_order_epoch
    }

    /// Record `epoch` as an accepted ordinary `ReleaseAll` order epoch when applying a delayed
    /// ordinary stamped `ReleaseAll` selectively, preventing duplicate replays at or below `epoch`.
    pub fn record_ordinary_release_all_epoch(&mut self, epoch: u32) {
        if epoch != 0
            && (self.last_release_all_order_epoch == 0
                || order_epoch_is_strictly_newer(epoch, self.last_release_all_order_epoch))
        {
            self.last_release_all_order_epoch = epoch;
        }
    }

    /// Latest accepted sequence number for mouse button `btn` (`0` if never sequenced).
    #[must_use]
    pub fn button_seq(&self, btn: u8) -> u64 {
        self.buttons.get(usize::from(btn)).copied().unwrap_or(0)
    }

    /// Highest accepted sequence number across keys, buttons, gestures, pointer events, and
    /// `ReleaseAll` (`0` if none).
    #[must_use]
    pub const fn highest_seen_seq(&self) -> u64 {
        self.highest_seen_seq
    }

    /// Fence active gestures on a portal focus boundary (entry or exit) so `Changed`/`None`/
    /// `MayBegin` events cannot cross focus transitions without a fresh `Began`.
    pub fn fence_gesture_focus_exit(&mut self, transition_seq: u64) {
        self.require_gesture_began = true;
        self.gesture_released_through = self
            .gesture_released_through
            .max(transition_seq)
            .max(self.last_gesture_seq);
    }

    /// Advance `gesture_released_through` on pointer re-entry after a legacy focus exit without
    /// a packed `transition_seq`, fencing delayed pre-exit `Began` packets while clearing the
    /// armed flag once applied.
    pub fn note_pointer_reentry(&mut self, seq: u64) {
        if self.gesture_fence_on_next_pointer_reentry && seq != 0 {
            self.gesture_released_through = self.gesture_released_through.max(seq);
            self.gesture_fence_on_next_pointer_reentry = false;
        }
    }

    #[inline]
    const fn is_duplicate_focus_exit(
        &self,
        has_order_epoch: bool,
        exit_epoch: u32,
        exit_seq: u64,
        exit_tx_seq: u64,
    ) -> bool {
        if exit_tx_seq != 0 {
            exit_tx_seq <= self.last_focus_exit_transition_seq
        } else if has_order_epoch {
            self.last_focus_exit_order_epoch != 0
                && !order_epoch_is_strictly_newer(exit_epoch, self.last_focus_exit_order_epoch)
                && (exit_seq == 0 || exit_seq <= self.last_focus_exit_seq)
        } else {
            exit_seq != 0 && exit_seq <= self.last_focus_exit_seq
        }
    }

    #[inline]
    fn record_focus_exit(
        &mut self,
        has_order_epoch: bool,
        exit_epoch: u32,
        exit_seq: u64,
        exit_tx_seq: u64,
    ) {
        if exit_tx_seq != 0 {
            self.last_focus_exit_transition_seq =
                self.last_focus_exit_transition_seq.max(exit_tx_seq);
        }
        if has_order_epoch {
            if order_epoch_is_strictly_newer(exit_epoch, self.last_focus_exit_order_epoch) {
                self.last_focus_exit_order_epoch = exit_epoch;
                self.last_focus_exit_seq = exit_seq;
            } else if exit_epoch == self.last_focus_exit_order_epoch {
                self.last_focus_exit_seq = self.last_focus_exit_seq.max(exit_seq);
            }
        } else {
            self.last_focus_exit_seq = self.last_focus_exit_seq.max(exit_seq);
        }
    }

    /// Latest accepted viewer discrete order epoch for USB HID key `hid` (`0` if never stamped).
    #[must_use]
    pub fn key_order_epoch(&self, hid: u8) -> u32 {
        self.key_order_epochs[usize::from(hid)]
    }

    /// Latest accepted viewer discrete order epoch for mouse button `btn` (`0` if never stamped).
    #[must_use]
    pub fn button_order_epoch(&self, btn: u8) -> u32 {
        self.button_order_epochs
            .get(usize::from(btn))
            .copied()
            .unwrap_or(0)
    }

    /// Highest accepted viewer discrete order epoch across keys, buttons, and `ReleaseAll`
    /// (`0` if no stamped event has been accepted).
    #[must_use]
    pub fn highest_seen_order_epoch(&self) -> u32 {
        self.highest_seen_order_epoch
    }

    /// Viewer discrete order epoch of the newest accepted `ReleaseAll` or empty `PIKS` fence
    /// (`0` if none).
    #[must_use]
    pub fn released_order_epoch(&self) -> u32 {
        self.released_order_epoch
    }

    /// Record an observed viewer discrete `order_epoch` (e.g. from an accepted epoch-tagged
    /// `PIKS` snapshot) without altering per-control or release fences, so delayed older stamped
    /// `ReleaseAll` datagrams cannot clear fresher state.
    pub fn note_order_epoch(&mut self, order_epoch: u32) {
        if order_epoch_is_strictly_newer(order_epoch, self.highest_seen_order_epoch) {
            self.highest_seen_order_epoch = order_epoch;
        }
    }

    /// Advance `released_order_epoch` and `last_release_all_order_epoch` up through `exit_epoch`
    /// and selectively fence older active gestures for a delayed ordinary (non-focus-exit)
    /// stamped `ReleaseAll` without polluting focus-exit deduplication state (R37 M4).
    pub fn apply_selective_ordinary_release_epoch(&mut self, exit_epoch: u32, exit_seq: u64) {
        if exit_epoch == 0 {
            return;
        }
        self.record_ordinary_release_all_epoch(exit_epoch);
        if order_epoch_is_strictly_newer(exit_epoch, self.released_order_epoch) {
            self.released_order_epoch = exit_epoch;
        }
        if exit_seq != 0 {
            self.gesture_released_through = self.gesture_released_through.max(exit_seq);
        }
        if !self.require_gesture_began && self.active_gesture_seq != 0 {
            let should_cancel = (exit_seq != 0 && self.active_gesture_seq <= exit_seq)
                || (exit_seq == 0
                    && (self.active_gesture_order_epoch == 0
                        || !order_epoch_is_strictly_newer(
                            self.active_gesture_order_epoch,
                            exit_epoch,
                        )));
            if should_cancel {
                self.require_gesture_began = true;
                self.gesture_released_through =
                    self.gesture_released_through.max(self.last_gesture_seq);
            }
        }
    }

    /// Advance `released_order_epoch` up through `exit_epoch` without altering
    /// `highest_seen_order_epoch`, used when a delayed synthetic portal focus-exit release
    /// (`INPUT_FLAG_FOCUS_EXIT_FENCE`) or stale empty `PIKS` arrives after a strictly newer
    /// post-re-entry press (`highest_seen_order_epoch > exit_epoch`).
    ///
    /// Pass `gesture_exit = Some((exit_seq, exit_tx_seq))` only for `ReleaseAll(FOCUS_EXIT)` so
    /// ordinary key-only empty `PIKS` snapshots never disrupt active gestures.
    pub fn apply_selective_focus_exit_epoch(
        &mut self,
        exit_epoch: u32,
        gesture_exit: Option<(u64, u64)>,
    ) {
        if exit_epoch == 0 {
            return;
        }
        if order_epoch_is_strictly_newer(exit_epoch, self.released_order_epoch) {
            self.released_order_epoch = exit_epoch;
        }
        if let Some((exit_seq, exit_tx_seq)) = gesture_exit {
            if self.is_duplicate_focus_exit(true, exit_epoch, exit_seq, exit_tx_seq) {
                return;
            }
            self.record_focus_exit(true, exit_epoch, exit_seq, exit_tx_seq);
            let fence = if exit_tx_seq != 0 {
                exit_tx_seq
            } else {
                exit_seq
            };
            self.gesture_released_through = self.gesture_released_through.max(fence);
            if !self.require_gesture_began {
                let should_cancel = (exit_tx_seq != 0 && self.active_gesture_seq <= exit_tx_seq)
                    || (exit_tx_seq == 0
                        && (self.active_gesture_order_epoch == 0
                            || !order_epoch_is_strictly_newer(
                                self.active_gesture_order_epoch,
                                exit_epoch,
                            )));
                if should_cancel {
                    self.require_gesture_began = true;
                    self.gesture_released_through =
                        self.gesture_released_through.max(self.last_gesture_seq);
                }
            }
        }
    }

    /// Advance `released_through` up through `exit_seq` and selectively fence older active
    /// gestures for a delayed unstamped baseline `ReleaseAll(FOCUS_EXIT)`.
    pub fn apply_selective_focus_exit_seq(&mut self, exit_seq: u64, exit_tx_seq: u64) {
        if exit_seq == 0 {
            return;
        }
        self.released_through = self.released_through.max(exit_seq);
        if self.is_duplicate_focus_exit(false, 0, exit_seq, exit_tx_seq) {
            return;
        }
        self.record_focus_exit(false, 0, exit_seq, exit_tx_seq);
        let fence = if exit_tx_seq != 0 {
            exit_tx_seq
        } else {
            exit_seq
        };
        self.gesture_released_through = self.gesture_released_through.max(fence);
        if !self.require_gesture_began && self.active_gesture_seq <= fence {
            self.require_gesture_began = true;
            self.gesture_released_through =
                self.gesture_released_through.max(self.last_gesture_seq);
        }
    }

    /// Fence all keys and mouse buttons in viewer `order_epoch` space up through `order_epoch`
    /// after accepting an empty epoch-tagged `PIKS` snapshot.
    pub fn fence_empty_key_snapshot_epoch(&mut self, order_epoch: u32) {
        if order_epoch == 0 {
            return;
        }
        if order_epoch_is_strictly_newer(order_epoch, self.released_order_epoch) {
            self.released_order_epoch = order_epoch;
        }
        self.note_order_epoch(order_epoch);
        self.clear_all_held_and_restored_release_floors();
    }

    /// Fence a single key or mouse button absent from an authoritative epoch-tagged `PIKS`
    /// snapshot at `order_epoch` without disturbing any control that already has a strictly newer
    /// accepted `order_epoch`.
    pub fn fence_absent_control_epoch(&mut self, kind: InputKind, code: u16, order_epoch: u32) {
        if order_epoch == 0 {
            return;
        }
        let slot = match kind {
            InputKind::KeyDown | InputKind::KeyUp => {
                self.key_order_epochs.get_mut(usize::from(code))
            }
            InputKind::MouseButton => self.button_order_epochs.get_mut(usize::from(code)),
            _ => None,
        };
        if let Some(slot) = slot
            && order_epoch_is_strictly_newer(order_epoch, *slot)
        {
            *slot = order_epoch;
        }
        self.note_order_epoch(order_epoch);
    }

    /// Fence **releases only** (`KeyUp` / `MouseButton(up)`) strictly older than a held control's
    /// snapshot `order_epoch` (`prev_order_epoch = snap_order_epoch - 1`) without suppressing
    /// delayed legitimate **presses** (`KeyDown` / `MouseButton(down)`) belonging to an active
    /// chord (e.g. `Ctrl(ep=1) + C(ep=2)` arriving after `PIKS(ep=2, held=[Ctrl, C])`).
    pub fn fence_held_control_release_epoch(
        &mut self,
        kind: InputKind,
        code: u16,
        prev_order_epoch: u32,
    ) {
        if prev_order_epoch == 0 {
            return;
        }
        let slot = match kind {
            InputKind::KeyDown | InputKind::KeyUp => self
                .key_held_release_floor_epochs
                .get_mut(usize::from(code)),
            InputKind::MouseButton => self
                .button_held_release_floor_epochs
                .get_mut(usize::from(code)),
            _ => None,
        };
        if let Some(slot) = slot
            && order_epoch_is_strictly_newer(prev_order_epoch, *slot)
        {
            *slot = prev_order_epoch;
        }
    }

    /// Fence ordinary **releases only** (`KeyUp` / `MouseButton(up)` with `!is_focus_exit`)
    /// through `seq` for a control confirmed held in an accepted `PIKS` snapshot, without blocking
    /// reordered presses (`KeyDown` / `MouseButton(down)`) belonging to an active click or chord
    /// (R48 H2, R48 H3).
    pub fn fence_held_control_release_seq(&mut self, kind: InputKind, code: u16, seq: u64) {
        if seq == 0 {
            return;
        }
        let slot = match kind {
            InputKind::KeyDown | InputKind::KeyUp => {
                self.key_held_release_floor_seqs.get_mut(usize::from(code))
            }
            InputKind::MouseButton => self
                .button_held_release_floor_seqs
                .get_mut(usize::from(code)),
            _ => None,
        };
        if let Some(slot) = slot
            && seq_is_strictly_newer_u64(seq, *slot)
        {
            *slot = seq;
        }
    }

    /// Clear all held and snapshot-restored release floors for a single key or button once a
    /// snapshot, release, or watchdog confirms that control is up (R48 M5).
    pub fn clear_held_and_restored_release_floors(&mut self, kind: InputKind, code: u16) {
        let idx = usize::from(code);
        match kind {
            InputKind::KeyDown | InputKind::KeyUp => {
                if let Some(slot) = self.key_held_release_floor_epochs.get_mut(idx) {
                    *slot = 0;
                }
                if let Some(slot) = self.key_held_release_floor_seqs.get_mut(idx) {
                    *slot = 0;
                }
            }
            InputKind::MouseButton => {
                if let Some(slot) = self.button_held_release_floor_epochs.get_mut(idx) {
                    *slot = 0;
                }
                if let Some(slot) = self.button_held_release_floor_seqs.get_mut(idx) {
                    *slot = 0;
                }
                if let Some(slot) = self.button_snapshot_restored_floor_epochs.get_mut(idx) {
                    *slot = 0;
                }
                if let Some(slot) = self.button_snapshot_restored_floor_seqs.get_mut(idx) {
                    *slot = 0;
                }
            }
            _ => {}
        }
    }

    /// Clear every held and snapshot-restored release floor across all keys and buttons after an
    /// empty `PIKS` snapshot or `ReleaseAll` (R48 M5).
    pub fn clear_all_held_and_restored_release_floors(&mut self) {
        self.key_held_release_floor_epochs = [0; 256];
        self.button_held_release_floor_epochs = [0; 16];
        self.key_held_release_floor_seqs = [0; 256];
        self.button_held_release_floor_seqs = [0; 16];
        self.button_snapshot_restored_floor_epochs = [0; 16];
        self.button_snapshot_restored_floor_seqs = [0; 16];
    }

    /// Fence a button whose drag-lock was restored from a strictly newer epoch-tagged `PIKS`
    /// snapshot while absent locally so delayed focus-exit `MouseButton(up)` retries at or below
    /// `prev_order_epoch` cannot clear the restored drag-lock, without blocking leaked pre-exit
    /// buttons or keys that were already held locally before the snapshot arrived (R40 #3, R41 H1).
    pub fn fence_snapshot_restored_button_release_epoch(
        &mut self,
        code: u16,
        prev_order_epoch: u32,
    ) {
        if prev_order_epoch == 0 {
            return;
        }
        if let Some(slot) = self
            .button_snapshot_restored_floor_epochs
            .get_mut(usize::from(code))
            && order_epoch_is_strictly_newer(prev_order_epoch, *slot)
        {
            *slot = prev_order_epoch;
        }
    }

    /// Fence a button whose drag-lock was restored from a `PIKS` snapshot at `seq` while absent
    /// locally so delayed focus-exit `MouseButton(up)` retries older than `seq` cannot clear the
    /// restored drag-lock (R46 H1).
    pub fn fence_snapshot_restored_button_release_seq(&mut self, code: u16, seq: u64) {
        if seq == 0 {
            return;
        }
        if let Some(slot) = self
            .button_snapshot_restored_floor_seqs
            .get_mut(usize::from(code))
            && seq_is_strictly_newer_u64(seq, *slot)
        {
            *slot = seq;
        }
    }

    /// Clear the snapshot-restored button floor (both epoch and sequence) when a live focus-exit
    /// leak witness or genuine button event confirms the button is released (R42 #1, R46 H1).
    pub fn clear_snapshot_restored_button_release_epoch(&mut self, code: u16) {
        if let Some(slot) = self
            .button_snapshot_restored_floor_epochs
            .get_mut(usize::from(code))
        {
            *slot = 0;
        }
        if let Some(slot) = self
            .button_snapshot_restored_floor_seqs
            .get_mut(usize::from(code))
        {
            *slot = 0;
        }
    }

    /// Returns `true` when button `code` currently carries an active snapshot-restored release
    /// floor (epoch or sequence), so subsequent confirming snapshots can advance that floor until
    /// an authoritative discrete button event arrives (R47 H1).
    #[must_use]
    pub fn has_snapshot_restored_button_floor(&self, code: u16) -> bool {
        let idx = usize::from(code);
        self.button_snapshot_restored_floor_epochs
            .get(idx)
            .copied()
            .unwrap_or(0)
            != 0
            || self
                .button_snapshot_restored_floor_seqs
                .get(idx)
                .copied()
                .unwrap_or(0)
                != 0
    }

    /// Call once per distinct event, before changing key state. Sequence zero is
    /// unsequenced (including unstamped emergency `ReleaseAll` bursts).
    /// Stamped `ReleaseAll` (`INPUT_FLAG_DISCRETE_ORDER_EPOCH` with `epoch != 0`) is rejected if
    /// its order epoch is not strictly newer than `highest_seen_order_epoch`, preventing delayed
    /// or duplicate `ReleaseAll` copies from wiping fresher presses.
    /// Emergency unstamped `ReleaseAll` with `seq == 0` fences all events up through the
    /// highest accepted sequence number and order epoch; sequenced `ReleaseAll` (`seq > 0`)
    /// fences strictly through `ev.seq`. Both require a fresh `Began` before accepting
    /// further active gesture events.
    /// For gesture events, sequence zero is accepted only for terminal phases
    /// (`Ended | Cancelled`) so unsequenced packets cannot reactivate contacts.
    pub fn accept(&mut self, ev: &InputEvent) -> bool {
        let has_order_epoch = (ev.flags & INPUT_FLAG_DISCRETE_ORDER_EPOCH) != 0 && ev.epoch != 0;
        let is_focus_exit = (ev.flags & INPUT_FLAG_FOCUS_EXIT_FENCE) != 0;
        if ev.kind == InputKind::ReleaseAll {
            let exit_tx_seq = if is_focus_exit {
                unpack_focus_exit_transition_seq(ev)
            } else {
                0
            };
            if is_focus_exit
                && self.is_duplicate_focus_exit(has_order_epoch, ev.epoch, ev.seq, exit_tx_seq)
            {
                return false;
            }
            if !has_order_epoch
                && ev.seq > 0
                && self.highest_seen_seq != 0
                && ev.seq < self.highest_seen_seq
            {
                return false;
            }
            if is_focus_exit && !has_order_epoch && self.highest_seen_order_epoch != 0 {
                return false;
            }
            if has_order_epoch {
                if !is_focus_exit
                    && self.last_release_all_order_epoch != 0
                    && !order_epoch_is_strictly_newer(ev.epoch, self.last_release_all_order_epoch)
                {
                    return false;
                }
                if self.highest_seen_order_epoch != 0
                    && order_epoch_is_strictly_newer(self.highest_seen_order_epoch, ev.epoch)
                {
                    return false;
                }
                if !is_focus_exit
                    && self.highest_discrete_input_order_epoch != 0
                    && self.highest_discrete_input_order_epoch == ev.epoch
                {
                    return false;
                }
            }
            if is_focus_exit {
                self.record_focus_exit(has_order_epoch, ev.epoch, ev.seq, exit_tx_seq);
                let fence = if exit_tx_seq != 0 {
                    exit_tx_seq
                } else {
                    ev.seq
                };
                self.gesture_released_through = self.gesture_released_through.max(fence);
                if exit_tx_seq == 0 {
                    self.gesture_fence_on_next_pointer_reentry = true;
                }
            }
            if is_focus_exit && has_order_epoch {
                // Synthetic portal focus-exit release stamped with viewer `order_epoch`: fence
                // strictly in epoch space so pointer `MouseAbs` sequence numbers never pollute
                // discrete sequence watermarks.
            } else if ev.seq > 0 {
                self.highest_seen_seq = self.highest_seen_seq.max(ev.seq);
                self.released_through = self.released_through.max(ev.seq);
                if !is_focus_exit {
                    self.gesture_released_through = self.gesture_released_through.max(ev.seq);
                }
            } else if !has_order_epoch {
                let fence = self.highest_seen_seq;
                self.released_through = self.released_through.max(fence);
                self.gesture_released_through = self.gesture_released_through.max(fence);
            } else {
                // Viewer-stamped `ReleaseAll` with `seq == 0` fences discrete controls strictly in
                // viewer `order_epoch` space rather than borrowing `highest_seen_seq` from an
                // unrelated pointer `MouseAbs` stream, so a newer press (`seq=8, epoch=3`) after
                // `MouseAbs(9)` is never rejected.
                self.gesture_released_through =
                    self.gesture_released_through.max(self.last_gesture_seq);
            }
            if has_order_epoch {
                if !is_focus_exit {
                    self.last_release_all_order_epoch = ev.epoch;
                }
                if order_epoch_is_strictly_newer(ev.epoch, self.highest_seen_order_epoch) {
                    self.highest_seen_order_epoch = ev.epoch;
                }
                if order_epoch_is_strictly_newer(ev.epoch, self.released_order_epoch) {
                    self.released_order_epoch = ev.epoch;
                }
            } else if ev.seq == 0
                && order_epoch_is_strictly_newer(
                    self.highest_seen_order_epoch,
                    self.released_order_epoch,
                )
            {
                self.released_order_epoch = self.highest_seen_order_epoch;
            }
            if is_focus_exit {
                if exit_tx_seq == 0 || self.active_gesture_seq <= exit_tx_seq {
                    self.require_gesture_began = true;
                    self.gesture_released_through =
                        self.gesture_released_through.max(self.last_gesture_seq);
                }
            } else if ev.seq == 0
                || (self.active_gesture_seq != 0 && self.active_gesture_seq <= ev.seq)
                || ev.seq >= self.last_gesture_seq
            {
                self.require_gesture_began = true;
            }
            self.clear_all_held_and_restored_release_floors();
            return true;
        }
        if matches!(ev.kind, InputKind::GesturePinch | InputKind::GestureSwipe) {
            let (phase, kind_tag) = match ev.kind {
                InputKind::GesturePinch => (ScrollPhase::unpack(ev.code).0, 1u8),
                InputKind::GestureSwipe => (unpack_gesture_code(ev.code).0, 2u8),
                _ => unreachable!(),
            };
            if ev.seq == 0 {
                if matches!(phase, ScrollPhase::Ended | ScrollPhase::Cancelled) {
                    if self.active_gesture_kind == kind_tag {
                        self.active_gesture_seq = 0;
                        self.active_gesture_kind = 0;
                    }
                    return true;
                }
                return false;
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
            if phase == ScrollPhase::Began {
                self.active_gesture_seq = ev.seq;
                self.active_gesture_kind = kind_tag;
                self.active_gesture_order_epoch = self.highest_seen_order_epoch;
                self.gesture_fence_on_next_pointer_reentry = false;
            } else if matches!(phase, ScrollPhase::Ended | ScrollPhase::Cancelled) {
                if self.active_gesture_kind == kind_tag {
                    self.active_gesture_seq = 0;
                    self.active_gesture_kind = 0;
                }
            } else if phase == ScrollPhase::MayBegin {
                // `MayBegin` is a pre-gesture hint (e.g. a no-op in Linux UHID): never overwrite
                // an already-active gesture of a different kind, and only establish active
                // ordering state when no gesture is currently active (R34 M6).
                if self.active_gesture_seq == 0 {
                    self.active_gesture_seq = ev.seq;
                    self.active_gesture_kind = kind_tag;
                    self.active_gesture_order_epoch = self.highest_seen_order_epoch;
                    self.gesture_fence_on_next_pointer_reentry = false;
                }
            } else if self.active_gesture_seq == 0 || self.active_gesture_kind != kind_tag {
                // Lost `Began`: an accepted non-terminal gesture event (`Changed` / `None`) starts
                // OS gesture activity, so establish active ordering state so selective focus exits
                // still cancel it (R33 M6).
                self.active_gesture_seq = ev.seq;
                self.active_gesture_kind = kind_tag;
                self.active_gesture_order_epoch = self.highest_seen_order_epoch;
                self.gesture_fence_on_next_pointer_reentry = false;
            }
            self.last_gesture_seq = ev.seq;
            self.highest_seen_seq = self.highest_seen_seq.max(ev.seq);
            return true;
        }
        let code = usize::from(ev.code);
        let is_release =
            ev.kind == InputKind::KeyUp || (ev.kind == InputKind::MouseButton && ev.val_a == 0);
        let is_leak_witness_seq = (ev.flags & INPUT_FLAG_LEAK_WITNESS_SEQ) != 0;
        if ev.seq == 0 && !has_order_epoch {
            if is_release && ev.kind == InputKind::MouseButton {
                let restored_btn_floor = self
                    .button_snapshot_restored_floor_epochs
                    .get(code)
                    .copied()
                    .unwrap_or(0);
                let restored_btn_seq = self
                    .button_snapshot_restored_floor_seqs
                    .get(code)
                    .copied()
                    .unwrap_or(0);
                if is_focus_exit {
                    if restored_btn_floor != 0 {
                        if is_leak_witness_seq
                            || ev.val_b == 0
                            || !order_epoch_is_strictly_newer(ev.val_b as u32, restored_btn_floor)
                        {
                            return false;
                        }
                    } else if restored_btn_seq != 0 {
                        let wseq = if is_leak_witness_seq {
                            ev.seq.wrapping_add(u64::from(ev.val_b as u32))
                        } else {
                            ev.seq
                        };
                        if wseq == 0 || seq_is_strictly_newer_u64(restored_btn_seq, wseq) {
                            return false;
                        }
                    }
                } else if restored_btn_floor != 0 || restored_btn_seq != 0 {
                    // R47 H2: Unstamped unsequenced ordinary release cannot clear a newer
                    // snapshot-restored button hold.
                    return false;
                }
            }
            if !is_focus_exit && is_release {
                self.clear_held_and_restored_release_floors(ev.kind, ev.code);
            }
            return true;
        }
        let is_focus_exit_release = is_focus_exit && is_release && has_order_epoch;
        let (
            last_seq,
            last_epoch,
            held_release_floor,
            held_release_seq,
            restored_btn_floor,
            restored_btn_seq,
        ) = match ev.kind {
            InputKind::KeyDown | InputKind::KeyUp => (
                self.keys.get_mut(code),
                self.key_order_epochs.get_mut(code),
                self.key_held_release_floor_epochs.get(code).copied(),
                self.key_held_release_floor_seqs.get(code).copied(),
                Some(0u32),
                Some(0u64),
            ),
            InputKind::MouseButton => (
                self.buttons.get_mut(code),
                self.button_order_epochs.get_mut(code),
                self.button_held_release_floor_epochs.get(code).copied(),
                self.button_held_release_floor_seqs.get(code).copied(),
                self.button_snapshot_restored_floor_epochs
                    .get(code)
                    .copied(),
                self.button_snapshot_restored_floor_seqs.get(code).copied(),
            ),
            _ => {
                if ev.seq > 0 {
                    self.highest_seen_seq = self.highest_seen_seq.max(ev.seq);
                }
                return true;
            }
        };
        let (
            Some(last_seq),
            Some(last_epoch),
            Some(held_release_floor),
            Some(held_release_seq),
            Some(restored_btn_floor),
            Some(restored_btn_seq),
        ) = (
            last_seq,
            last_epoch,
            held_release_floor,
            held_release_seq,
            restored_btn_floor,
            restored_btn_seq,
        )
        else {
            return false;
        };
        let is_seq_witness_retry = is_focus_exit
            && is_release
            && (!has_order_epoch
                || (ev.kind == InputKind::MouseButton && (is_leak_witness_seq || ev.val_b != 0)));
        if ev.seq != 0
            && if is_seq_witness_retry {
                ev.seq < *last_seq || ev.seq <= self.released_through
            } else {
                ev.seq <= (*last_seq).max(self.released_through)
            }
        {
            return false;
        }
        if is_seq_witness_retry && !has_order_epoch && *last_epoch != 0 {
            return false;
        }
        if is_release && ev.kind == InputKind::KeyUp && !is_focus_exit {
            // R48 H2: Ordinary delayed sequenced KeyUp cannot terminate a key confirmed held by a
            // newer `PIKS` snapshot.
            if held_release_seq != 0
                && ev.seq != 0
                && !seq_is_strictly_newer_u64(ev.seq, held_release_seq)
            {
                return false;
            }
        }
        if is_release && ev.kind == InputKind::MouseButton {
            if is_focus_exit {
                if restored_btn_floor != 0 {
                    let witness_clears_floor = !is_leak_witness_seq
                        && ev.val_b != 0
                        && order_epoch_is_strictly_newer(ev.val_b as u32, restored_btn_floor);
                    let epoch_clears_floor = has_order_epoch
                        && order_epoch_is_strictly_newer(ev.epoch, restored_btn_floor);
                    if !witness_clears_floor && !epoch_clears_floor {
                        return false;
                    }
                } else if restored_btn_seq != 0 {
                    let wseq = if is_leak_witness_seq {
                        ev.seq.wrapping_add(u64::from(ev.val_b as u32))
                    } else {
                        ev.seq
                    };
                    if wseq == 0 || seq_is_strictly_newer_u64(restored_btn_seq, wseq) {
                        return false;
                    }
                }
            } else {
                // R47 H2 / R48 H1 / R48 H2: Ordinary delayed releases (`!is_focus_exit`) must
                // respect both snapshot-restored and snapshot-confirmed held button release floors
                // (epoch and sequence), even if an earlier reordered press arrived in between.
                let effective_ep_floor = if restored_btn_floor != 0
                    && order_epoch_is_strictly_newer(restored_btn_floor, held_release_floor)
                {
                    restored_btn_floor
                } else {
                    held_release_floor
                };
                let effective_seq_floor = if restored_btn_seq != 0
                    && seq_is_strictly_newer_u64(restored_btn_seq, held_release_seq)
                {
                    restored_btn_seq
                } else {
                    held_release_seq
                };
                if effective_ep_floor != 0 {
                    let epoch_clears_floor = has_order_epoch
                        && order_epoch_is_strictly_newer(ev.epoch, effective_ep_floor)
                        && (ev.seq == 0
                            || effective_seq_floor == 0
                            || seq_is_strictly_newer_u64(ev.seq, effective_seq_floor));
                    let seq_clears_floor = !has_order_epoch
                        && effective_seq_floor != 0
                        && ev.seq != 0
                        && seq_is_strictly_newer_u64(ev.seq, effective_seq_floor);
                    if !epoch_clears_floor && !seq_clears_floor {
                        return false;
                    }
                } else if effective_seq_floor != 0 {
                    let unseq_stamped = ev.seq == 0 && has_order_epoch;
                    if !unseq_stamped
                        && (ev.seq == 0 || !seq_is_strictly_newer_u64(ev.seq, effective_seq_floor))
                    {
                        return false;
                    }
                }
            }
        }
        if has_order_epoch {
            if is_focus_exit_release {
                // Targeted focus-exit release shares the exited control's epoch (`ev.epoch ==
                // *last_epoch`): accept equal or newer epochs while still rejecting strictly older
                // ones, and leave `*last_seq` / `highest_seen_seq` untouched so pointer transition
                // sequence numbers never pollute discrete key watermarks.
                if *last_epoch != 0 && order_epoch_is_strictly_newer(*last_epoch, ev.epoch) {
                    return false;
                }
            } else if *last_epoch != 0 && !order_epoch_is_strictly_newer(ev.epoch, *last_epoch) {
                return false;
            }
            if self.released_order_epoch != 0
                && if is_focus_exit_release {
                    order_epoch_is_strictly_newer(self.released_order_epoch, ev.epoch)
                } else {
                    !order_epoch_is_strictly_newer(ev.epoch, self.released_order_epoch)
                }
            {
                return false;
            }
            // Ordinary releases respect `held_release_floor` (`snap_epoch - 1`). Targeted
            // focus-exit `KeyUp` bypasses `held_release_floor` because snapshots never press keys
            // (a genuine re-press advances `*last_epoch`, already checked above), so a reordered
            // heartbeat arriving before synthetic `Ctrl↑(ep=1)` never strands leaked keys (R41 H1).
            // Targeted focus-exit `MouseButton(up)` checks only `restored_btn_floor` (buttons
            // whose drag-lock was restored from a newer snapshot while absent locally, R40 #3).
            let effective_release_floor = if is_focus_exit_release {
                restored_btn_floor
            } else {
                held_release_floor
            };
            // On a targeted focus-exit `MouseButton(up)` heartbeat retry without
            // `INPUT_FLAG_LEAK_WITNESS_SEQ`, non-zero `ev.val_b as u32` carries the full
            // untruncated 32-bit 50-byte heartbeat snapshot epoch (including `0x8000_0000+`)
            // witnessing that the button is still an exited leak on the intermediate bridge
            // (R42 #1, R44 H4); when `INPUT_FLAG_LEAK_WITNESS_SEQ` is set, `ev.val_b as u32` is a
            // 46-byte sequence delta and must never be interpreted as an epoch. Use
            // `max(ev.epoch, witness_ep)` ONLY against `restored_btn_floor` (`*last_epoch` was
            // already checked strictly against `ev.epoch` above so genuine re-presses stay
            // protected).
            let floor_check_epoch = if is_focus_exit_release
                && ev.kind == InputKind::MouseButton
                && !is_leak_witness_seq
                && ev.val_b != 0
            {
                let witness_ep = ev.val_b as u32;
                if order_epoch_is_strictly_newer(witness_ep, ev.epoch) {
                    witness_ep
                } else {
                    ev.epoch
                }
            } else {
                ev.epoch
            };
            if is_release
                && effective_release_floor != 0
                && !order_epoch_is_strictly_newer(floor_check_epoch, effective_release_floor)
            {
                return false;
            }
        }
        if ev.seq != 0 && !is_focus_exit_release {
            *last_seq = ev.seq;
            self.highest_seen_seq = self.highest_seen_seq.max(ev.seq);
        }
        if has_order_epoch {
            if order_epoch_is_strictly_newer(ev.epoch, *last_epoch) {
                *last_epoch = ev.epoch;
            }
            if order_epoch_is_strictly_newer(ev.epoch, self.highest_discrete_input_order_epoch) {
                self.highest_discrete_input_order_epoch = ev.epoch;
            }
            if order_epoch_is_strictly_newer(ev.epoch, self.highest_seen_order_epoch) {
                self.highest_seen_order_epoch = ev.epoch;
            }
        }
        // Only clear held / snapshot-restored release floors on an authoritative RELEASE
        // (`is_release`), never on a press (which may be a delayed reordered press older than the
        // confirming snapshot, R48 H1 / R48 H3).
        if !is_focus_exit && is_release {
            self.clear_held_and_restored_release_floors(ev.kind, ev.code);
        }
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
