//! Zero-stuck-keys state machine using a 256-bit `PressedKeys` bitset.

use serde::{Deserialize, Serialize};

use crate::hid::HidKey;
use crate::wire::{ByteReader, ByteWriter};

/// 256-bit pressed key bitset covering all USB HID Usage Page 0x07 scancodes (0..=255).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PressedKeys(pub [u64; 4]);

impl PressedKeys {
    pub const EMPTY: Self = Self([0; 4]);

    #[inline]
    pub const fn is_empty(&self) -> bool {
        (self.0[0] | self.0[1] | self.0[2] | self.0[3]) == 0
    }

    #[inline]
    pub const fn count(&self) -> u32 {
        self.0[0].count_ones()
            + self.0[1].count_ones()
            + self.0[2].count_ones()
            + self.0[3].count_ones()
    }

    #[inline]
    pub const fn contains(&self, key: HidKey) -> bool {
        let word = (key >> 6) as usize;
        let bit = key & 63;
        (self.0[word] & (1u64 << bit)) != 0
    }

    /// Returns `true` if the bit transitioned from 0 -> 1.
    #[inline]
    pub fn insert(&mut self, key: HidKey) -> bool {
        let word = (key >> 6) as usize;
        let bit = key & 63;
        let mask = 1u64 << bit;
        let was_set = (self.0[word] & mask) != 0;
        self.0[word] |= mask;
        !was_set
    }

    /// Returns `true` if the bit transitioned from 1 -> 0.
    #[inline]
    pub fn remove(&mut self, key: HidKey) -> bool {
        let word = (key >> 6) as usize;
        let bit = key & 63;
        let mask = 1u64 << bit;
        let was_set = (self.0[word] & mask) != 0;
        self.0[word] &= !mask;
        was_set
    }

    #[inline]
    pub fn clear(&mut self) {
        self.0 = [0; 4];
    }

    /// Iterate over all currently pressed scancodes without allocating.
    pub fn for_each_set(&self, mut f: impl FnMut(HidKey)) {
        for (word_idx, &word) in self.0.iter().enumerate() {
            let mut bits = word;
            while bits != 0 {
                let tz = bits.trailing_zeros() as u8;
                f(((word_idx as u8) << 6) | tz);
                bits &= bits - 1;
            }
        }
    }

    /// Encode into a little-endian 32-byte (256-bit) HID usage bitmap covering keys `0..=255`.
    #[inline]
    pub fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, word) in self.0.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    /// Decode from a little-endian 32-byte (256-bit) HID usage bitmap covering keys `0..=255`.
    #[inline]
    pub fn from_le_bytes(bytes: &[u8; 32]) -> Self {
        let mut words = [0u64; 4];
        for (i, word) in words.iter_mut().enumerate() {
            let start = i * 8;
            let chunk = [
                bytes[start],
                bytes[start + 1],
                bytes[start + 2],
                bytes[start + 3],
                bytes[start + 4],
                bytes[start + 5],
                bytes[start + 6],
                bytes[start + 7],
            ];
            *word = u64::from_le_bytes(chunk);
        }
        Self(words)
    }
}

/// 4-byte wire magic prefix for authoritative viewer -> host key-state snapshot datagrams on `VO`.
pub const MAGIC_PIKS: [u8; 4] = *b"PIKS";

/// 4-byte control-leg capability magic advertising support for 50-byte epoch-tagged `MAGIC_PIKS`
/// datagrams (`"PIKE"`). Legacy hosts ignore `MAGIC_PIKE` and continue receiving 46-byte `PIKS`.
pub const MAGIC_PIKE: [u8; 4] = *b"PIKE";

/// Exact wire byte length of a serialized [`KeyStateSnapshot`] payload (`seq: u64` + 256-bit
/// `held_keys` bitmap + `held_buttons: u16`).
pub const KEY_STATE_SNAPSHOT_WIRE_LEN: usize = 42;

/// Exact wire byte length of a tagged `PIKS` datagram (`MAGIC_PIKS` + [`KeyStateSnapshot`]).
pub const KEY_STATE_SNAPSHOT_DATAGRAM_LEN: usize = 4 + KEY_STATE_SNAPSHOT_WIRE_LEN;

/// Exact wire byte length of an epoch-tagged `PIKS` datagram (`MAGIC_PIKS` +
/// [`KeyStateSnapshot`] + trailing little-endian `order_epoch: u32`).
pub const KEY_STATE_SNAPSHOT_EPOCH_DATAGRAM_LEN: usize = KEY_STATE_SNAPSHOT_DATAGRAM_LEN + 4;

/// Authoritative viewer-to-host pressed key/button snapshot (`PIKS`).
///
/// Sent periodically while any key or button is held (confirming input liveness past the host's
/// input-only deadman timeout) and redundantly immediately after `KeyUp`, `ButtonUp`, or
/// `ReleaseAll` (healing dropped release datagrams in <1 RTT via release-only reconciliation).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyStateSnapshot {
    /// Monotonic sequence number sharing the viewer's input sequence space (`0` is invalid /
    /// unsequenced and ignored by the host).
    pub seq: u64,
    /// 256-bit USB HID Usage Page 0x07 bitmap of keys currently held on the viewer.
    pub held_keys: PressedKeys,
    /// 16-bit mouse button bitmask (`0..16`) currently held on the viewer.
    pub held_buttons: u16,
}

impl KeyStateSnapshot {
    #[inline]
    pub const fn new(seq: u64, held_keys: PressedKeys, held_buttons: u16) -> Self {
        Self {
            seq,
            held_keys,
            held_buttons,
        }
    }

    #[inline]
    pub const fn has_held_inputs(&self) -> bool {
        !self.held_keys.is_empty() || self.held_buttons != 0
    }

    /// Encode directly into a 42-byte little-endian stack buffer (zero allocations).
    #[inline]
    pub fn encode(&self, out: &mut [u8; KEY_STATE_SNAPSHOT_WIRE_LEN]) {
        let mut w = ByteWriter::<KEY_STATE_SNAPSHOT_WIRE_LEN>::new();
        let _ = w.write_u64_le(self.seq);
        let _ = w.write_bytes(&self.held_keys.to_le_bytes());
        let _ = w.write_u16_le(self.held_buttons);
        *out = w.into_array();
    }

    /// Decode from an exact 42-byte slice with zero heap allocations.
    #[inline]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = ByteReader::new(bytes);
        r.expect_len(KEY_STATE_SNAPSHOT_WIRE_LEN)?;
        let seq = r.read_u64_le()?;
        let key_bytes: [u8; 32] = r.read_bytes(32)?.try_into().ok()?;
        let held_buttons = r.read_u16_le()?;
        if !r.is_empty() {
            return None;
        }
        Some(Self {
            seq,
            held_keys: PressedKeys::from_le_bytes(&key_bytes),
            held_buttons,
        })
    }

    /// Encode a complete 46-byte `PIKS` datagram (`MAGIC_PIKS` + payload) on the stack.
    #[inline]
    pub fn encode_datagram(&self, out: &mut [u8; KEY_STATE_SNAPSHOT_DATAGRAM_LEN]) {
        let mut body = [0u8; KEY_STATE_SNAPSHOT_WIRE_LEN];
        self.encode(&mut body);
        let mut w = ByteWriter::<KEY_STATE_SNAPSHOT_DATAGRAM_LEN>::new();
        let _ = w.write_magic(MAGIC_PIKS);
        let _ = w.write_bytes(&body);
        *out = w.into_array();
    }

    /// Encode a 50-byte epoch-tagged `PIKS` datagram (`MAGIC_PIKS` + payload + non-zero
    /// `order_epoch: u32 LE`) on the stack.
    #[inline]
    pub fn encode_datagram_with_epoch(
        &self,
        order_epoch: u32,
        out: &mut [u8; KEY_STATE_SNAPSHOT_EPOCH_DATAGRAM_LEN],
    ) {
        let mut body = [0u8; KEY_STATE_SNAPSHOT_WIRE_LEN];
        self.encode(&mut body);
        let mut w = ByteWriter::<KEY_STATE_SNAPSHOT_EPOCH_DATAGRAM_LEN>::new();
        let _ = w.write_magic(MAGIC_PIKS);
        let _ = w.write_bytes(&body);
        let _ = w.write_u32_le(order_epoch);
        *out = w.into_array();
    }

    /// Decode a tagged 46-byte or 50-byte `PIKS` datagram, returning `(snapshot, order_epoch)`
    /// (`order_epoch == 0` for legacy 46-byte frames; `0` is rejected on 50-byte frames).
    #[inline]
    pub fn decode_datagram_with_epoch(dgram: &[u8]) -> Option<(Self, u32)> {
        let len = dgram.len();
        if len != KEY_STATE_SNAPSHOT_DATAGRAM_LEN && len != KEY_STATE_SNAPSHOT_EPOCH_DATAGRAM_LEN {
            return None;
        }
        let mut r = ByteReader::new(dgram);
        r.expect_magic(MAGIC_PIKS)?;
        let payload = r.read_bytes(KEY_STATE_SNAPSHOT_WIRE_LEN)?;
        let order_epoch = if len == KEY_STATE_SNAPSHOT_EPOCH_DATAGRAM_LEN {
            let epoch = r.read_u32_le()?;
            if epoch == 0 {
                return None;
            }
            epoch
        } else {
            0
        };
        if !r.is_empty() {
            return None;
        }
        let snap = Self::decode(payload)?;
        Some((snap, order_epoch))
    }

    /// Decode a tagged 46-byte or 50-byte `PIKS` datagram (`None` if magic or length does not
    /// match).
    #[inline]
    pub fn decode_datagram(dgram: &[u8]) -> Option<Self> {
        Self::decode_datagram_with_epoch(dgram).map(|(snap, _)| snap)
    }
}

/// Synthesized transition emitted by [`ReceiverKeyState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyTransition {
    KeyDown(HidKey),
    KeyUp(HidKey),
    ButtonDown(u8),
    ButtonUp(u8),
}

/// Result of a fallible OS-before-logical release pass on [`ReceiverKeyState`].
#[derive(Debug, PartialEq, Eq)]
pub struct ReleaseResult<E> {
    /// Number of key/button releases confirmed by OS injection.
    pub released: u32,
    /// First OS injection error encountered, if any key/button remained dirty/held for retry.
    pub first_error: Option<E>,
}

/// Serial-number ordering over non-zero `u64` sequences (`candidate >= baseline` modulo `2^64`).
///
/// `seq == 0` is reserved for unsequenced/watchdog synthetic events and is never treated as a
/// valid monotonic sequence.
#[inline]
const fn seq_is_not_older(candidate: u64, baseline: u64) -> bool {
    candidate != 0 && (baseline == 0 || (candidate.wrapping_sub(baseline) as i64) >= 0)
}

/// Strict serial-number ordering over non-zero `u64` sequences (`candidate > baseline` modulo `2^64`).
///
/// Used after an unsequenced `release_all` / failed release so delayed pre-release `PIKS`
/// heartbeats carrying `seq == last_input_seq` can never clear dirty release retries.
#[inline]
const fn seq_is_strictly_newer(candidate: u64, baseline: u64) -> bool {
    candidate != 0 && (baseline == 0 || (candidate.wrapping_sub(baseline) as i64) > 0)
}

/// Side-specific modifier tracker for macOS Quartz (`CGEventFlags`) injection.
///
/// Tracks each left/right modifier key independently so releasing one side (e.g. Left Shift)
/// never clears the shared device-independent flag (`kCGEventFlagMaskShift`) while the opposite
/// side (Right Shift) is still held.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MacModifierFlagsState {
    held: u16,
}

impl MacModifierFlagsState {
    const LEFT_SHIFT: u16 = 1 << 0;
    const RIGHT_SHIFT: u16 = 1 << 1;
    const LEFT_CTRL: u16 = 1 << 2;
    const RIGHT_CTRL: u16 = 1 << 3;
    const LEFT_ALT: u16 = 1 << 4;
    const RIGHT_ALT: u16 = 1 << 5;
    const LEFT_GUI: u16 = 1 << 6;
    const RIGHT_GUI: u16 = 1 << 7;
    const CAPS_LOCK: u16 = 1 << 8;

    // Apple Quartz `CGEventFlags` / `IOLLEvent.h` constants.
    pub const CG_FLAG_ALPHA_SHIFT: u64 = 0x0001_0000;
    pub const CG_FLAG_SHIFT: u64 = 0x0002_0000;
    pub const CG_FLAG_CONTROL: u64 = 0x0004_0000;
    pub const CG_FLAG_ALTERNATE: u64 = 0x0008_0000;
    pub const CG_FLAG_COMMAND: u64 = 0x0010_0000;
    pub const NX_DEVICE_LCTL: u64 = 0x0000_0001;
    pub const NX_DEVICE_LSHIFT: u64 = 0x0000_0002;
    pub const NX_DEVICE_RSHIFT: u64 = 0x0000_0004;
    pub const NX_DEVICE_LCMD: u64 = 0x0000_0008;
    pub const NX_DEVICE_RCMD: u64 = 0x0000_0010;
    pub const NX_DEVICE_LALT: u64 = 0x0000_0020;
    pub const NX_DEVICE_RALT: u64 = 0x0000_0040;
    pub const NX_DEVICE_RCTL: u64 = 0x0000_2000;

    #[inline]
    pub const fn new() -> Self {
        Self { held: 0 }
    }

    #[inline]
    const fn bit_for_hid(hid: HidKey) -> u16 {
        use crate::hid;
        match hid {
            hid::KEY_LEFT_SHIFT => Self::LEFT_SHIFT,
            hid::KEY_RIGHT_SHIFT => Self::RIGHT_SHIFT,
            hid::KEY_LEFT_CTRL => Self::LEFT_CTRL,
            hid::KEY_RIGHT_CTRL => Self::RIGHT_CTRL,
            hid::KEY_LEFT_ALT => Self::LEFT_ALT,
            hid::KEY_RIGHT_ALT => Self::RIGHT_ALT,
            hid::KEY_LEFT_GUI => Self::LEFT_GUI,
            hid::KEY_RIGHT_GUI => Self::RIGHT_GUI,
            hid::KEY_CAPS_LOCK => Self::CAPS_LOCK,
            _ => 0,
        }
    }

    /// Compute the next side-specific modifier state for a key press/release without mutating
    /// `self` (preserving OS-before-logical commit when posting the Quartz event).
    #[inline]
    pub const fn preview(self, hid: HidKey, down: bool) -> Self {
        let bit = Self::bit_for_hid(hid);
        if bit == 0 {
            return self;
        }
        let held = if down {
            self.held | bit
        } else {
            self.held & !bit
        };
        Self { held }
    }

    /// Clear all held side-specific modifier bits (used on `ReleaseAll`).
    #[inline]
    pub fn clear(&mut self) {
        self.held = 0;
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.held == 0
    }

    /// Recompute the combined Quartz `CGEventFlags` from all remaining held side-specific keys.
    #[inline]
    pub const fn cg_event_flags(self) -> u64 {
        let mut flags = 0u64;
        if (self.held & Self::LEFT_SHIFT) != 0 {
            flags |= Self::CG_FLAG_SHIFT | Self::NX_DEVICE_LSHIFT;
        }
        if (self.held & Self::RIGHT_SHIFT) != 0 {
            flags |= Self::CG_FLAG_SHIFT | Self::NX_DEVICE_RSHIFT;
        }
        if (self.held & Self::LEFT_CTRL) != 0 {
            flags |= Self::CG_FLAG_CONTROL | Self::NX_DEVICE_LCTL;
        }
        if (self.held & Self::RIGHT_CTRL) != 0 {
            flags |= Self::CG_FLAG_CONTROL | Self::NX_DEVICE_RCTL;
        }
        if (self.held & Self::LEFT_ALT) != 0 {
            flags |= Self::CG_FLAG_ALTERNATE | Self::NX_DEVICE_LALT;
        }
        if (self.held & Self::RIGHT_ALT) != 0 {
            flags |= Self::CG_FLAG_ALTERNATE | Self::NX_DEVICE_RALT;
        }
        if (self.held & Self::LEFT_GUI) != 0 {
            flags |= Self::CG_FLAG_COMMAND | Self::NX_DEVICE_LCMD;
        }
        if (self.held & Self::RIGHT_GUI) != 0 {
            flags |= Self::CG_FLAG_COMMAND | Self::NX_DEVICE_RCMD;
        }
        if (self.held & Self::CAPS_LOCK) != 0 {
            flags |= Self::CG_FLAG_ALPHA_SHIFT;
        }
        flags
    }
}

/// Receiver-side pressed key/button tracker enforcing the zero-stuck-keys invariant.
#[derive(Clone, Copy, Debug, Default)]
pub struct ReceiverKeyState {
    keys: PressedKeys,
    buttons: u16,
    /// Held keys whose OS release failed and must be retried until OS injection succeeds.
    dirty_release_keys: PressedKeys,
    /// Held mouse buttons whose OS release failed and must be retried until OS injection succeeds.
    dirty_release_buttons: u16,
    last_activity_us: u64,
    /// Highest non-zero monotonic sequence observed on an accepted key/button input event.
    last_input_seq: u64,
    /// Highest non-zero monotonic sequence accepted from a `PIKS` snapshot.
    last_snapshot_seq: u64,
    /// Monotonic sequence floor raised on `release_all` / failed OS releases: any `PIKS`
    /// snapshot with `seq <= release_all_seq_floor` is from before that release boundary and
    /// MUST be rejected so a delayed pre-release heartbeat cannot cancel dirty release retries.
    release_all_seq_floor: u64,
}

impl ReceiverKeyState {
    pub const fn new() -> Self {
        Self {
            keys: PressedKeys::EMPTY,
            buttons: 0,
            dirty_release_keys: PressedKeys::EMPTY,
            dirty_release_buttons: 0,
            last_activity_us: 0,
            last_input_seq: 0,
            last_snapshot_seq: 0,
            release_all_seq_floor: 0,
        }
    }

    #[inline]
    pub const fn pressed_keys(&self) -> PressedKeys {
        self.keys
    }

    #[inline]
    pub const fn pressed_buttons(&self) -> u16 {
        self.buttons
    }

    /// Keys that failed OS release and are still pending retry.
    #[inline]
    pub const fn dirty_release_keys(&self) -> PressedKeys {
        self.dirty_release_keys
    }

    /// Mouse buttons that failed OS release and are still pending retry.
    #[inline]
    pub const fn dirty_release_buttons(&self) -> u16 {
        self.dirty_release_buttons
    }

    #[inline]
    pub const fn has_held_inputs(&self) -> bool {
        !self.keys.is_empty() || self.buttons != 0
    }

    #[inline]
    pub const fn has_dirty_releases(&self) -> bool {
        !self.dirty_release_keys.is_empty() || self.dirty_release_buttons != 0
    }

    #[inline]
    pub const fn last_input_seq(&self) -> u64 {
        self.last_input_seq
    }

    #[inline]
    pub const fn last_snapshot_seq(&self) -> u64 {
        self.last_snapshot_seq
    }

    /// Record the monotonic sequence number of a genuinely accepted discrete key/button event.
    ///
    /// `seq == 0` (unsequenced / watchdog synthetic releases) is ignored so it never perturbs
    /// monotonic snapshot ordering.
    #[inline]
    pub fn note_input_seq(&mut self, seq: u64) {
        if seq_is_not_older(seq, self.last_input_seq) {
            self.last_input_seq = seq;
        }
    }

    #[inline]
    fn advance_release_all_floor(&mut self) {
        let mut floor = self.release_all_seq_floor;
        if seq_is_not_older(self.last_input_seq, floor) {
            floor = self.last_input_seq;
        }
        if seq_is_not_older(self.last_snapshot_seq, floor) {
            floor = self.last_snapshot_seq;
        }
        self.release_all_seq_floor = floor;
    }

    /// Process a remote `KeyDown`. Filters duplicate auto-repeat so the receiver OS
    /// generates key repeat natively without runaway repeats under jitter.
    #[inline]
    pub fn on_key_down(&mut self, key: HidKey, now_us: u64) -> Option<KeyTransition> {
        self.last_activity_us = now_us;
        self.dirty_release_keys.remove(key);
        if self.keys.insert(key) {
            Some(KeyTransition::KeyDown(key))
        } else {
            None
        }
    }

    /// OS-before-logical `KeyDown`: invokes `inject` BEFORE marking `key` held.
    ///
    /// If `inject` fails, `key` is NOT marked held. Duplicate presses while `key` is already held
    /// clear any pending dirty release for `key` and refresh the input deadman timestamp without
    /// re-injecting auto-repeat.
    #[inline]
    pub fn try_key_down<E>(
        &mut self,
        key: HidKey,
        now_us: u64,
        inject: impl FnOnce(KeyTransition) -> Result<(), E>,
    ) -> Result<Option<KeyTransition>, E> {
        if self.keys.contains(key) {
            self.dirty_release_keys.remove(key);
            self.last_activity_us = now_us;
            return Ok(None);
        }
        inject(KeyTransition::KeyDown(key))?;
        self.keys.insert(key);
        self.dirty_release_keys.remove(key);
        self.last_activity_us = now_us;
        Ok(Some(KeyTransition::KeyDown(key)))
    }

    /// Process a remote `KeyUp`.
    #[inline]
    pub fn on_key_up(&mut self, key: HidKey, now_us: u64) -> Option<KeyTransition> {
        self.last_activity_us = now_us;
        self.dirty_release_keys.remove(key);
        if self.keys.remove(key) {
            Some(KeyTransition::KeyUp(key))
        } else {
            None
        }
    }

    /// OS-before-logical `KeyUp`: invokes `inject` BEFORE clearing `key` from logical state.
    ///
    /// If `inject` fails, `key` remains held AND marked dirty so subsequent ticks, snapshots,
    /// or `release_all` calls retry releasing it until OS injection succeeds.
    #[inline]
    pub fn try_key_up<E>(
        &mut self,
        key: HidKey,
        now_us: u64,
        inject: impl FnOnce(KeyTransition) -> Result<(), E>,
    ) -> Result<Option<KeyTransition>, E> {
        if !self.keys.contains(key) {
            self.dirty_release_keys.remove(key);
            self.last_activity_us = now_us;
            return Ok(None);
        }
        match inject(KeyTransition::KeyUp(key)) {
            Ok(()) => {
                self.keys.remove(key);
                self.dirty_release_keys.remove(key);
                self.last_activity_us = now_us;
                Ok(Some(KeyTransition::KeyUp(key)))
            }
            Err(e) => {
                self.dirty_release_keys.insert(key);
                self.advance_release_all_floor();
                Err(e)
            }
        }
    }

    /// Process a remote mouse button press/release (button 0..15).
    #[inline]
    pub fn on_button(&mut self, button: u8, down: bool, now_us: u64) -> Option<KeyTransition> {
        if button >= 16 {
            return None;
        }
        self.last_activity_us = now_us;
        let mask = 1u16 << button;
        self.dirty_release_buttons &= !mask;
        if down {
            if (self.buttons & mask) == 0 {
                self.buttons |= mask;
                return Some(KeyTransition::ButtonDown(button));
            }
        } else if (self.buttons & mask) != 0 {
            self.buttons &= !mask;
            return Some(KeyTransition::ButtonUp(button));
        }
        None
    }

    /// OS-before-logical mouse button transition (`button` in `0..16`).
    ///
    /// On a failed button release, the button remains held and marked dirty for retry.
    #[inline]
    pub fn try_button<E>(
        &mut self,
        button: u8,
        down: bool,
        now_us: u64,
        inject: impl FnOnce(KeyTransition) -> Result<(), E>,
    ) -> Result<Option<KeyTransition>, E> {
        if button >= 16 {
            return Ok(None);
        }
        let mask = 1u16 << button;
        if down {
            if (self.buttons & mask) != 0 {
                self.dirty_release_buttons &= !mask;
                self.last_activity_us = now_us;
                return Ok(None);
            }
            inject(KeyTransition::ButtonDown(button))?;
            self.buttons |= mask;
            self.dirty_release_buttons &= !mask;
            self.last_activity_us = now_us;
            Ok(Some(KeyTransition::ButtonDown(button)))
        } else {
            if (self.buttons & mask) == 0 {
                self.dirty_release_buttons &= !mask;
                self.last_activity_us = now_us;
                return Ok(None);
            }
            match inject(KeyTransition::ButtonUp(button)) {
                Ok(()) => {
                    self.buttons &= !mask;
                    self.dirty_release_buttons &= !mask;
                    self.last_activity_us = now_us;
                    Ok(Some(KeyTransition::ButtonUp(button)))
                }
                Err(e) => {
                    self.dirty_release_buttons |= mask;
                    self.advance_release_all_floor();
                    Err(e)
                }
            }
        }
    }

    /// Touch keepalive timestamp on genuinely accepted input or valid key-state snapshots.
    #[inline]
    pub fn on_keepalive(&mut self, now_us: u64) {
        self.last_activity_us = now_us;
    }

    fn release_subset<E>(
        &mut self,
        keys_to_release: PressedKeys,
        buttons_to_release: u16,
        mut inject: impl FnMut(KeyTransition) -> Result<(), E>,
    ) -> ReleaseResult<E> {
        let mut released = 0u32;
        let mut first_error: Option<E> = None;

        keys_to_release.for_each_set(|k| match inject(KeyTransition::KeyUp(k)) {
            Ok(()) => {
                self.keys.remove(k);
                self.dirty_release_keys.remove(k);
                released += 1;
            }
            Err(e) => {
                self.keys.insert(k);
                self.dirty_release_keys.insert(k);
                if first_error.is_none() {
                    first_error = Some(e);
                }
            }
        });

        if buttons_to_release != 0 {
            for b in 0..16u8 {
                let mask = 1u16 << b;
                if (buttons_to_release & mask) != 0 {
                    match inject(KeyTransition::ButtonUp(b)) {
                        Ok(()) => {
                            self.buttons &= !mask;
                            self.dirty_release_buttons &= !mask;
                            released += 1;
                        }
                        Err(e) => {
                            self.buttons |= mask;
                            self.dirty_release_buttons |= mask;
                            if first_error.is_none() {
                                first_error = Some(e);
                            }
                        }
                    }
                }
            }
        }

        ReleaseResult {
            released,
            first_error,
        }
    }

    /// Retry OS release for any keys/buttons that previously failed OS injection.
    pub fn retry_dirty_releases<E>(
        &mut self,
        inject: impl FnMut(KeyTransition) -> Result<(), E>,
    ) -> ReleaseResult<E> {
        if !self.has_dirty_releases() {
            return ReleaseResult {
                released: 0,
                first_error: None,
            };
        }
        self.release_subset(self.dirty_release_keys, self.dirty_release_buttons, inject)
    }

    /// Reconcile receiver state against an authoritative `KeyStateSync` bitset
    /// (zero allocations — invokes `emit` for each needed transition).
    pub fn reconcile(
        &mut self,
        authoritative_keys: PressedKeys,
        authoritative_buttons: u16,
        now_us: u64,
        mut emit: impl FnMut(KeyTransition),
    ) {
        self.last_activity_us = now_us;
        // Release keys held locally that are no longer held on sender.
        let to_release = PressedKeys([
            self.keys.0[0] & !authoritative_keys.0[0],
            self.keys.0[1] & !authoritative_keys.0[1],
            self.keys.0[2] & !authoritative_keys.0[2],
            self.keys.0[3] & !authoritative_keys.0[3],
        ]);
        to_release.for_each_set(|k| {
            self.keys.remove(k);
            self.dirty_release_keys.remove(k);
            emit(KeyTransition::KeyUp(k));
        });

        // Press keys held on sender that were missed due to packet loss.
        let to_press = PressedKeys([
            authoritative_keys.0[0] & !self.keys.0[0],
            authoritative_keys.0[1] & !self.keys.0[1],
            authoritative_keys.0[2] & !self.keys.0[2],
            authoritative_keys.0[3] & !self.keys.0[3],
        ]);
        to_press.for_each_set(|k| {
            self.keys.insert(k);
            self.dirty_release_keys.remove(k);
            emit(KeyTransition::KeyDown(k));
        });

        // Reconcile mouse buttons.
        let diff_buttons = self.buttons ^ authoritative_buttons;
        if diff_buttons != 0 {
            for b in 0..16u8 {
                let mask = 1u16 << b;
                if (diff_buttons & mask) != 0 {
                    self.dirty_release_buttons &= !mask;
                    if (authoritative_buttons & mask) != 0 {
                        self.buttons |= mask;
                        emit(KeyTransition::ButtonDown(b));
                    } else {
                        self.buttons &= !mask;
                        emit(KeyTransition::ButtonUp(b));
                    }
                }
            }
        }
    }

    /// OS-before-logical **release-only** reconciliation against an authoritative bitset:
    /// refreshes `last_activity_us`, releases every locally held/dirty key or button absent from
    /// `authoritative_*`, and NEVER phantom-presses keys/buttons or cancels pending dirty releases.
    pub fn try_reconcile_releases<E>(
        &mut self,
        authoritative_keys: PressedKeys,
        authoritative_buttons: u16,
        now_us: u64,
        inject: impl FnMut(KeyTransition) -> Result<(), E>,
    ) -> ReleaseResult<E> {
        self.last_activity_us = now_us;
        self.try_reconcile_releases_preserving_activity(
            authoritative_keys,
            authoritative_buttons,
            inject,
        )
    }

    /// OS-before-logical **release-only** reconciliation against an authoritative bitset without
    /// modifying `last_activity_us`, so selective stale empty snapshots never postpone the deadman
    /// watchdog for newer held controls.
    pub fn try_reconcile_releases_preserving_activity<E>(
        &mut self,
        authoritative_keys: PressedKeys,
        authoritative_buttons: u16,
        inject: impl FnMut(KeyTransition) -> Result<(), E>,
    ) -> ReleaseResult<E> {
        let keys_to_release = PressedKeys([
            (self.keys.0[0] | self.dirty_release_keys.0[0]) & !authoritative_keys.0[0],
            (self.keys.0[1] | self.dirty_release_keys.0[1]) & !authoritative_keys.0[1],
            (self.keys.0[2] | self.dirty_release_keys.0[2]) & !authoritative_keys.0[2],
            (self.keys.0[3] | self.dirty_release_keys.0[3]) & !authoritative_keys.0[3],
        ]);
        let buttons_to_release =
            (self.buttons | self.dirty_release_buttons) & !authoritative_buttons;

        self.release_subset(keys_to_release, buttons_to_release, inject)
    }

    /// Apply a sequenced authoritative `PIKS` snapshot using release-only OS-before-logical
    /// reconciliation.
    ///
    /// Returns `None` without touching key state or the deadman timer when `snapshot.seq == 0`
    /// or `snapshot.seq` is older than either `last_input_seq` or `last_snapshot_seq`.
    pub fn try_apply_snapshot<E>(
        &mut self,
        snapshot: &KeyStateSnapshot,
        now_us: u64,
        inject: impl FnMut(KeyTransition) -> Result<(), E>,
    ) -> Option<ReleaseResult<E>> {
        self.try_apply_snapshot_inner(snapshot, now_us, false, inject)
    }

    /// Like [`Self::try_apply_snapshot`], for epoch-tagged `PIKS` snapshots whose viewer discrete
    /// `order_epoch` is strictly newer than the last `release_all` on this host. Because the
    /// snapshot is proven to be post-`release_all`, an equal `snapshot.seq == release_all_seq_floor`
    /// (produced by post-release unsequenced events) is still accepted rather than rejected.
    pub fn try_apply_snapshot_post_release_all<E>(
        &mut self,
        snapshot: &KeyStateSnapshot,
        now_us: u64,
        inject: impl FnMut(KeyTransition) -> Result<(), E>,
    ) -> Option<ReleaseResult<E>> {
        self.try_apply_snapshot_inner(snapshot, now_us, true, inject)
    }

    /// Apply an epoch-tagged unsequenced (`snapshot.seq == 0`) `PIKS` snapshot after the caller
    /// has already validated its `order_epoch` monotonicity against prior snapshots, sequenced
    /// discrete inputs, and `release_all` floors. Reconciles releases and refreshes `last_activity_us`
    /// without altering `last_snapshot_seq`.
    pub fn try_apply_snapshot_epoch_unsequenced<E>(
        &mut self,
        snapshot: &KeyStateSnapshot,
        now_us: u64,
        inject: impl FnMut(KeyTransition) -> Result<(), E>,
    ) -> ReleaseResult<E> {
        self.try_reconcile_releases(snapshot.held_keys, snapshot.held_buttons, now_us, inject)
    }

    fn try_apply_snapshot_inner<E>(
        &mut self,
        snapshot: &KeyStateSnapshot,
        now_us: u64,
        allow_equal_release_all_floor: bool,
        inject: impl FnMut(KeyTransition) -> Result<(), E>,
    ) -> Option<ReleaseResult<E>> {
        if snapshot.seq == 0 {
            return None;
        }
        if self.last_input_seq != 0 && !seq_is_not_older(snapshot.seq, self.last_input_seq) {
            return None;
        }
        if self.last_snapshot_seq != 0 && !seq_is_not_older(snapshot.seq, self.last_snapshot_seq) {
            return None;
        }
        if !allow_equal_release_all_floor
            && self.release_all_seq_floor != 0
            && !seq_is_strictly_newer(snapshot.seq, self.release_all_seq_floor)
        {
            return None;
        }
        self.last_snapshot_seq = snapshot.seq;
        Some(self.try_reconcile_releases(snapshot.held_keys, snapshot.held_buttons, now_us, inject))
    }

    /// Release every currently held key and button (called on disconnect, focus exit,
    /// `CGEventTapDisabledByTimeout`, or deadman watchdog timeout). Zero allocations.
    pub fn release_all(&mut self, mut emit: impl FnMut(KeyTransition)) {
        self.advance_release_all_floor();
        let held_keys = PressedKeys([
            self.keys.0[0] | self.dirty_release_keys.0[0],
            self.keys.0[1] | self.dirty_release_keys.0[1],
            self.keys.0[2] | self.dirty_release_keys.0[2],
            self.keys.0[3] | self.dirty_release_keys.0[3],
        ]);
        self.keys.clear();
        self.dirty_release_keys.clear();
        held_keys.for_each_set(|k| emit(KeyTransition::KeyUp(k)));

        let held_buttons = self.buttons | self.dirty_release_buttons;
        self.buttons = 0;
        self.dirty_release_buttons = 0;
        if held_buttons != 0 {
            for b in 0..16u8 {
                if (held_buttons & (1u16 << b)) != 0 {
                    emit(KeyTransition::ButtonUp(b));
                }
            }
        }
    }

    /// OS-before-logical `release_all`: invokes `inject` for every held or dirty key/button and
    /// clears each bit ONLY after OS injection succeeds. Failed releases stay held + dirty.
    pub fn try_release_all<E>(
        &mut self,
        inject: impl FnMut(KeyTransition) -> Result<(), E>,
    ) -> ReleaseResult<E> {
        self.advance_release_all_floor();
        let keys_to_release = PressedKeys([
            self.keys.0[0] | self.dirty_release_keys.0[0],
            self.keys.0[1] | self.dirty_release_keys.0[1],
            self.keys.0[2] | self.dirty_release_keys.0[2],
            self.keys.0[3] | self.dirty_release_keys.0[3],
        ]);
        let buttons_to_release = self.buttons | self.dirty_release_buttons;
        self.release_subset(keys_to_release, buttons_to_release, inject)
    }

    /// Check deadman watchdog: if inputs are held and no packet arrived within `timeout_us`,
    /// release everything immediately. Returns `true` if a release storm fired.
    pub fn check_deadman(
        &mut self,
        now_us: u64,
        timeout_us: u64,
        emit: impl FnMut(KeyTransition),
    ) -> bool {
        if self.has_held_inputs() && now_us.saturating_sub(self.last_activity_us) >= timeout_us {
            self.release_all(emit);
            return true;
        }
        false
    }

    /// OS-before-logical deadman watchdog: if inputs are held and no accepted input or valid
    /// `PIKS` snapshot arrived within `timeout_us`, attempts OS release of every held input.
    ///
    /// Any input whose OS release fails stays held + dirty for retry on subsequent ticks.
    pub fn try_check_deadman<E>(
        &mut self,
        now_us: u64,
        timeout_us: u64,
        inject: impl FnMut(KeyTransition) -> Result<(), E>,
    ) -> (bool, ReleaseResult<E>) {
        if self.has_held_inputs() && now_us.saturating_sub(self.last_activity_us) >= timeout_us {
            let res = self.try_release_all(inject);
            return (true, res);
        }
        (
            false,
            ReleaseResult {
                released: 0,
                first_error: None,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hid::{KEY_A, KEY_B, KEY_LEFT_CTRL};

    #[test]
    fn duplicate_key_down_is_filtered_and_deadman_releases() {
        let mut state = ReceiverKeyState::new();
        assert_eq!(
            state.on_key_down(KEY_LEFT_CTRL, 100),
            Some(KeyTransition::KeyDown(KEY_LEFT_CTRL))
        );
        assert_eq!(state.on_key_down(KEY_LEFT_CTRL, 150), None); // auto-repeat filtered
        assert_eq!(
            state.on_key_down(KEY_A, 200),
            Some(KeyTransition::KeyDown(KEY_A))
        );

        let mut released = Vec::new();
        assert!(!state.check_deadman(400_000, 500_000, |t| released.push(t)));
        assert!(state.check_deadman(600_000, 500_000, |t| released.push(t)));
        assert_eq!(
            released,
            vec![
                KeyTransition::KeyUp(KEY_A),
                KeyTransition::KeyUp(KEY_LEFT_CTRL)
            ]
        );
        assert!(!state.has_held_inputs());
    }

    #[test]
    fn key_state_snapshot_wire_round_trip_and_validation() {
        let mut keys = PressedKeys::EMPTY;
        keys.insert(0);
        keys.insert(KEY_A);
        keys.insert(KEY_LEFT_CTRL);
        keys.insert(255);
        let snap = KeyStateSnapshot::new(0x0123_4567_89AB_CDEF, keys, 0b1010_0101);

        let mut wire = [0u8; KEY_STATE_SNAPSHOT_WIRE_LEN];
        snap.encode(&mut wire);
        assert_eq!(KeyStateSnapshot::decode(&wire), Some(snap));
        assert_eq!(KeyStateSnapshot::decode(&wire[..wire.len() - 1]), None);

        let mut dgram = [0u8; KEY_STATE_SNAPSHOT_DATAGRAM_LEN];
        snap.encode_datagram(&mut dgram);
        assert_eq!(&dgram[0..4], &MAGIC_PIKS);
        assert_eq!(KeyStateSnapshot::decode_datagram(&dgram), Some(snap));

        dgram[0] = b'X';
        assert_eq!(KeyStateSnapshot::decode_datagram(&dgram), None);
    }

    #[test]
    fn os_before_logical_failed_key_down_and_dirty_release_retry() {
        let mut state = ReceiverKeyState::new();

        // Failed OS KeyDown must NOT mark key held.
        assert_eq!(
            state.try_key_down(KEY_A, 100, |_| Err("os-down-fail")),
            Err("os-down-fail")
        );
        assert!(!state.has_held_inputs());
        assert!(!state.has_dirty_releases());

        // Succeeding OS KeyDown + ButtonDown commit logically.
        assert_eq!(
            state.try_key_down(KEY_A, 200, |_| Ok::<(), &str>(())),
            Ok(Some(KeyTransition::KeyDown(KEY_A)))
        );
        assert_eq!(
            state.try_button(0, true, 250, |_| Ok::<(), &str>(())),
            Ok(Some(KeyTransition::ButtonDown(0)))
        );
        assert!(state.pressed_keys().contains(KEY_A));
        assert_eq!(state.pressed_buttons(), 1);

        // First OS KeyUp fails: KEY_A MUST remain held AND marked dirty.
        assert_eq!(
            state.try_key_up(KEY_A, 300, |_| Err("os-up-fail")),
            Err("os-up-fail")
        );
        assert!(state.pressed_keys().contains(KEY_A));
        assert!(state.dirty_release_keys().contains(KEY_A));
        assert!(state.has_held_inputs());
        assert!(state.has_dirty_releases());

        // First retry still fails -> still dirty/held; second retry succeeds -> cleared.
        let mut attempts = 0u32;
        let r1 = state.retry_dirty_releases(|tr| {
            attempts += 1;
            assert_eq!(tr, KeyTransition::KeyUp(KEY_A));
            Err("still-busy")
        });
        assert_eq!(r1.released, 0);
        assert_eq!(r1.first_error, Some("still-busy"));
        assert!(state.pressed_keys().contains(KEY_A));
        assert!(state.dirty_release_keys().contains(KEY_A));

        let r2 = state.retry_dirty_releases(|tr| {
            attempts += 1;
            assert_eq!(tr, KeyTransition::KeyUp(KEY_A));
            Ok::<(), &str>(())
        });
        assert_eq!(r2.released, 1);
        assert_eq!(r2.first_error, None);
        assert_eq!(attempts, 2);
        assert!(!state.pressed_keys().contains(KEY_A));
        assert!(!state.has_dirty_releases());

        // Button 0 was not dirty and remains held until explicitly released.
        assert_eq!(state.pressed_buttons(), 1);
        assert_eq!(
            state.try_button(0, false, 400, |_| Err("btn-up-fail")),
            Err("btn-up-fail")
        );
        assert_eq!(state.pressed_buttons(), 1);
        assert_eq!(state.dirty_release_buttons(), 1);
        let r3 = state.retry_dirty_releases(|tr| {
            assert_eq!(tr, KeyTransition::ButtonUp(0));
            Ok::<(), &str>(())
        });
        assert_eq!(r3.released, 1);
        assert!(!state.has_held_inputs());
        assert!(!state.has_dirty_releases());
    }

    #[test]
    fn try_release_all_keeps_failed_keys_dirty_while_clearing_succeeded_keys() {
        let mut state = ReceiverKeyState::new();
        assert!(
            state
                .try_key_down(KEY_A, 10, |_| Ok::<(), &str>(()))
                .is_ok()
        );
        assert!(
            state
                .try_key_down(KEY_B, 20, |_| Ok::<(), &str>(()))
                .is_ok()
        );

        // Fail KEY_A release, succeed KEY_B release.
        let res = state.try_release_all(|tr| match tr {
            KeyTransition::KeyUp(KEY_A) => Err("key-a-busy"),
            KeyTransition::KeyUp(KEY_B) => Ok(()),
            other => panic!("unexpected transition: {other:?}"),
        });
        assert_eq!(res.released, 1);
        assert_eq!(res.first_error, Some("key-a-busy"));
        assert!(state.pressed_keys().contains(KEY_A));
        assert!(state.dirty_release_keys().contains(KEY_A));
        assert!(!state.pressed_keys().contains(KEY_B));
        assert!(!state.dirty_release_keys().contains(KEY_B));

        // Subsequent retry only releases KEY_A (never double-releases KEY_B).
        let mut retried = Vec::new();
        let res2 = state.retry_dirty_releases(|tr| {
            retried.push(tr);
            Ok::<(), &str>(())
        });
        assert_eq!(res2.released, 1);
        assert_eq!(retried, vec![KeyTransition::KeyUp(KEY_A)]);
        assert!(!state.has_held_inputs());
        assert!(!state.has_dirty_releases());
    }

    #[test]
    fn snapshot_release_only_never_phantom_presses_and_rejects_stale_or_zero_seq() {
        let mut state = ReceiverKeyState::new();
        state.note_input_seq(1);
        assert!(
            state
                .try_key_down(KEY_A, 1_000, |_| Ok::<(), ()>(()))
                .is_ok()
        );

        // seq == 0 snapshot is rejected and does not release KEY_A or refresh deadman.
        let zero_snap = KeyStateSnapshot::new(0, PressedKeys::EMPTY, 0);
        assert!(
            state
                .try_apply_snapshot(&zero_snap, 500_000, |_| Ok::<(), ()>(()))
                .is_none()
        );
        assert!(state.pressed_keys().contains(KEY_A));

        // Snapshot with KEY_B held (not locally held) and KEY_A released:
        // releases KEY_A, NEVER phantom-presses KEY_B!
        let mut snap_keys = PressedKeys::EMPTY;
        snap_keys.insert(KEY_B);
        let snap2 = KeyStateSnapshot::new(2, snap_keys, 0b10);
        let mut transitions = Vec::new();
        let res = state
            .try_apply_snapshot(&snap2, 200_000, |tr| {
                transitions.push(tr);
                Ok::<(), ()>(())
            })
            .expect("seq 2 snapshot accepted");
        assert_eq!(res.released, 1);
        assert_eq!(transitions, vec![KeyTransition::KeyUp(KEY_A)]);
        assert!(!state.has_held_inputs());

        // Reordered stale snapshot (seq 1 with KEY_A held) is rejected and never resurrects KEY_A.
        let mut stale_keys = PressedKeys::EMPTY;
        stale_keys.insert(KEY_A);
        let stale_snap = KeyStateSnapshot::new(1, stale_keys, 0);
        assert!(
            state
                .try_apply_snapshot(&stale_snap, 300_000, |_| Ok::<(), ()>(()))
                .is_none()
        );
        assert!(!state.has_held_inputs());

        // Newly pressed KEY_A at seq 3 cannot be falsely cleared by a delayed seq 2 empty snapshot.
        state.note_input_seq(3);
        assert!(
            state
                .try_key_down(KEY_A, 400_000, |_| Ok::<(), ()>(()))
                .is_ok()
        );
        let delayed_empty = KeyStateSnapshot::new(2, PressedKeys::EMPTY, 0);
        assert!(
            state
                .try_apply_snapshot(&delayed_empty, 450_000, |_| Ok::<(), ()>(()))
                .is_none()
        );
        assert!(state.pressed_keys().contains(KEY_A));
    }

    #[test]
    fn snapshot_keeps_valid_hold_past_750ms_and_handles_u64_wrap() {
        let mut state = ReceiverKeyState::new();
        let mut held = PressedKeys::EMPTY;
        held.insert(KEY_A);

        state.note_input_seq(u64::MAX);
        assert!(state.try_key_down(KEY_A, 0, |_| Ok::<(), ()>(())).is_ok());

        // Live PIKS every 200 ms keeps KEY_A held past 750 ms (up to 1,200 ms).
        for t_ms in [200u64, 400, 600, 800, 1_000, 1_200] {
            let now_us = t_ms * 1_000;
            let snap = KeyStateSnapshot::new(u64::MAX, held, 0);
            let res = state
                .try_apply_snapshot(&snap, now_us, |_| Ok::<(), ()>(()))
                .expect("periodic same-seq snapshot accepted");
            assert_eq!(res.released, 0);
            let (fired, _) = state.try_check_deadman(now_us, 750_000, |_| Ok::<(), ()>(()));
            assert!(!fired, "deadman must not fire while PIKS confirms hold");
            assert!(state.pressed_keys().contains(KEY_A));
        }

        // Wrapped sequence u64::MAX -> 1 with 0 held keys releases KEY_A immediately.
        let wrapped_release = KeyStateSnapshot::new(1, PressedKeys::EMPTY, 0);
        let mut emitted = Vec::new();
        let res = state
            .try_apply_snapshot(&wrapped_release, 1_250_000, |tr| {
                emitted.push(tr);
                Ok::<(), ()>(())
            })
            .expect("wrapped seq 1 after u64::MAX accepted");
        assert_eq!(res.released, 1);
        assert_eq!(emitted, vec![KeyTransition::KeyUp(KEY_A)]);
        assert!(!state.has_held_inputs());

        // Pre-wrap seq u64::MAX is now stale relative to wrapped seq 1.
        let pre_wrap_stale = KeyStateSnapshot::new(u64::MAX, held, 0);
        assert!(
            state
                .try_apply_snapshot(&pre_wrap_stale, 1_300_000, |_| Ok::<(), ()>(()))
                .is_none()
        );
    }

    #[test]
    fn delayed_pre_release_piks_cannot_cancel_dirty_release_while_newer_repress_does() {
        let mut held_a = PressedKeys::EMPTY;
        held_a.insert(KEY_A);

        // (a) Delayed pre-release PIKS(5, {A}) after failed unsequenced ReleaseAll must NOT
        // clear the dirty bit; the subsequent retry releases KEY_A.
        let mut state = ReceiverKeyState::new();
        state.note_input_seq(5);
        assert!(
            state
                .try_key_down(KEY_A, 10_000, |_| Ok::<(), &str>(()))
                .is_ok()
        );
        let failed = state.try_release_all(|_| Err("transient-os-fail"));
        assert_eq!(failed.released, 0);
        assert_eq!(failed.first_error, Some("transient-os-fail"));
        assert!(state.pressed_keys().contains(KEY_A));
        assert!(state.dirty_release_keys().contains(KEY_A));

        let delayed_heartbeat = KeyStateSnapshot::new(5, held_a, 0);
        assert!(
            state
                .try_apply_snapshot(&delayed_heartbeat, 20_000, |_| Ok::<(), &str>(()))
                .is_none(),
            "delayed pre-release PIKS(5, {{A}}) must be rejected after ReleaseAll"
        );
        // Even a higher-seq pre-release snapshot (e.g. lost B-down(6) before unsequenced ReleaseAll)
        // must NEVER cancel A's pending dirty release retry.
        let mut held_ab = held_a;
        held_ab.insert(KEY_B);
        let delayed_higher = KeyStateSnapshot::new(6, held_ab, 0);
        let _ = state.try_apply_snapshot(&delayed_higher, 25_000, |_| Ok::<(), &str>(()));
        assert!(
            state.dirty_release_keys().contains(KEY_A),
            "dirty release bit must survive delayed pre-release PIKS (even with higher seq)"
        );

        let mut retried = Vec::new();
        let retry_res = state.retry_dirty_releases(|tr| {
            retried.push(tr);
            Ok::<(), &str>(())
        });
        assert_eq!(retry_res.released, 1);
        assert_eq!(retried, vec![KeyTransition::KeyUp(KEY_A)]);
        assert!(!state.has_held_inputs());
        assert!(!state.has_dirty_releases());

        // (b) Genuine newer re-press KeyDown(6, A) after failed ReleaseAll cancels pending dirty
        // release without double-injecting, and a newer PIKS(6, {A}) is accepted.
        let mut state2 = ReceiverKeyState::new();
        state2.note_input_seq(5);
        assert!(
            state2
                .try_key_down(KEY_A, 10_000, |_| Ok::<(), &str>(()))
                .is_ok()
        );
        let failed2 = state2.try_release_all(|_| Err("transient-os-fail"));
        assert_eq!(failed2.first_error, Some("transient-os-fail"));
        assert!(state2.dirty_release_keys().contains(KEY_A));

        state2.note_input_seq(6);
        let mut repress_injected = false;
        let repress = state2
            .try_key_down(KEY_A, 30_000, |_| {
                repress_injected = true;
                Ok::<(), &str>(())
            })
            .expect("re-press succeeds without OS call since key remained held");
        assert_eq!(repress, None);
        assert!(!repress_injected);
        assert!(state2.pressed_keys().contains(KEY_A));
        assert!(
            !state2.has_dirty_releases(),
            "genuine newer KeyDown(6, A) must cancel pending dirty release"
        );

        let newer_snap = KeyStateSnapshot::new(6, held_a, 0);
        let snap_res = state2
            .try_apply_snapshot(&newer_snap, 40_000, |_| Ok::<(), &str>(()))
            .expect("strictly newer PIKS(6, {A}) accepted after ReleaseAll");
        assert_eq!(snap_res.released, 0);
        assert!(state2.pressed_keys().contains(KEY_A));
    }

    #[test]
    fn mac_modifier_flags_state_preserves_shared_bits_across_both_release_orders() {
        use crate::hid::{
            KEY_CAPS_LOCK, KEY_LEFT_ALT, KEY_LEFT_CTRL, KEY_LEFT_GUI, KEY_LEFT_SHIFT,
            KEY_RIGHT_ALT, KEY_RIGHT_CTRL, KEY_RIGHT_GUI, KEY_RIGHT_SHIFT,
        };

        let pairs = [
            (
                KEY_LEFT_SHIFT,
                KEY_RIGHT_SHIFT,
                MacModifierFlagsState::CG_FLAG_SHIFT,
                MacModifierFlagsState::NX_DEVICE_LSHIFT,
                MacModifierFlagsState::NX_DEVICE_RSHIFT,
            ),
            (
                KEY_LEFT_CTRL,
                KEY_RIGHT_CTRL,
                MacModifierFlagsState::CG_FLAG_CONTROL,
                MacModifierFlagsState::NX_DEVICE_LCTL,
                MacModifierFlagsState::NX_DEVICE_RCTL,
            ),
            (
                KEY_LEFT_ALT,
                KEY_RIGHT_ALT,
                MacModifierFlagsState::CG_FLAG_ALTERNATE,
                MacModifierFlagsState::NX_DEVICE_LALT,
                MacModifierFlagsState::NX_DEVICE_RALT,
            ),
            (
                KEY_LEFT_GUI,
                KEY_RIGHT_GUI,
                MacModifierFlagsState::CG_FLAG_COMMAND,
                MacModifierFlagsState::NX_DEVICE_LCMD,
                MacModifierFlagsState::NX_DEVICE_RCMD,
            ),
        ];

        for (left, right, shared, l_dev, r_dev) in pairs {
            // Order 1: press Left, press Right, release Left (shared + Right MUST remain set),
            // release Right (all clear).
            let mut st = MacModifierFlagsState::new();
            st = st.preview(left, true);
            assert_eq!(st.cg_event_flags(), shared | l_dev);
            st = st.preview(right, true);
            assert_eq!(st.cg_event_flags(), shared | l_dev | r_dev);
            st = st.preview(left, false);
            assert_eq!(
                st.cg_event_flags(),
                shared | r_dev,
                "releasing left modifier must preserve shared flag while right is held"
            );
            st = st.preview(right, false);
            assert_eq!(st.cg_event_flags(), 0);
            assert!(st.is_empty());

            // Order 2: press Right, press Left, release Right (shared + Left MUST remain set),
            // release Left (all clear).
            let mut st2 = MacModifierFlagsState::new();
            st2 = st2.preview(right, true);
            assert_eq!(st2.cg_event_flags(), shared | r_dev);
            st2 = st2.preview(left, true);
            assert_eq!(st2.cg_event_flags(), shared | l_dev | r_dev);
            st2 = st2.preview(right, false);
            assert_eq!(
                st2.cg_event_flags(),
                shared | l_dev,
                "releasing right modifier must preserve shared flag while left is held"
            );
            st2 = st2.preview(left, false);
            assert_eq!(st2.cg_event_flags(), 0);
            assert!(st2.is_empty());
        }

        // ReleaseAll (`clear`) clears all side-specific modifiers including CapsLock.
        let mut all = MacModifierFlagsState::new();
        all = all
            .preview(KEY_LEFT_SHIFT, true)
            .preview(KEY_RIGHT_GUI, true)
            .preview(KEY_CAPS_LOCK, true);
        assert_ne!(all.cg_event_flags(), 0);
        all.clear();
        assert_eq!(all.cg_event_flags(), 0);
        assert!(all.is_empty());
    }

    #[test]
    fn piks_epoch_datagram_roundtrips_and_validates_legacy_and_epoch_zero() {
        let mut keys = PressedKeys::default();
        keys.insert(0x04);
        keys.insert(0xe1);
        let snap = KeyStateSnapshot::new(42, keys, 0b101);

        // Legacy 46-byte datagram decodes with epoch 0.
        let mut legacy = [0u8; KEY_STATE_SNAPSHOT_DATAGRAM_LEN];
        snap.encode_datagram(&mut legacy);
        assert_eq!(
            KeyStateSnapshot::decode_datagram_with_epoch(&legacy),
            Some((snap, 0))
        );
        assert_eq!(KeyStateSnapshot::decode_datagram(&legacy), Some(snap));

        // 50-byte epoch-tagged datagram round-trips non-zero epoch.
        let mut tagged = [0u8; KEY_STATE_SNAPSHOT_EPOCH_DATAGRAM_LEN];
        snap.encode_datagram_with_epoch(77, &mut tagged);
        assert_eq!(
            KeyStateSnapshot::decode_datagram_with_epoch(&tagged),
            Some((snap, 77))
        );
        assert_eq!(KeyStateSnapshot::decode_datagram(&tagged), Some(snap));

        // 50-byte frame with epoch == 0 is rejected.
        let mut zero_epoch = [0u8; KEY_STATE_SNAPSHOT_EPOCH_DATAGRAM_LEN];
        snap.encode_datagram_with_epoch(0, &mut zero_epoch);
        assert_eq!(
            KeyStateSnapshot::decode_datagram_with_epoch(&zero_epoch),
            None
        );
        assert_eq!(KeyStateSnapshot::decode_datagram(&zero_epoch), None);

        // Truncated or bad-magic frames are rejected.
        assert_eq!(
            KeyStateSnapshot::decode_datagram_with_epoch(&tagged[..49]),
            None
        );
        tagged[0] = b'X';
        assert_eq!(KeyStateSnapshot::decode_datagram_with_epoch(&tagged), None);
    }
}
