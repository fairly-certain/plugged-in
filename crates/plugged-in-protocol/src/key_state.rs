//! Zero-stuck-keys state machine using a 256-bit `PressedKeys` bitset.

use serde::{Deserialize, Serialize};

use crate::hid::HidKey;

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
}

/// Synthesized transition emitted by [`ReceiverKeyState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyTransition {
    KeyDown(HidKey),
    KeyUp(HidKey),
    ButtonDown(u8),
    ButtonUp(u8),
}

/// Receiver-side pressed key/button tracker enforcing the zero-stuck-keys invariant.
#[derive(Clone, Copy, Debug, Default)]
pub struct ReceiverKeyState {
    keys: PressedKeys,
    buttons: u16,
    last_activity_us: u64,
}

impl ReceiverKeyState {
    pub const fn new() -> Self {
        Self {
            keys: PressedKeys::EMPTY,
            buttons: 0,
            last_activity_us: 0,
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

    #[inline]
    pub const fn has_held_inputs(&self) -> bool {
        !self.keys.is_empty() || self.buttons != 0
    }

    /// Process a remote `KeyDown`. Filters duplicate auto-repeat so the receiver OS
    /// generates key repeat natively without runaway repeats under jitter.
    #[inline]
    pub fn on_key_down(&mut self, key: HidKey, now_us: u64) -> Option<KeyTransition> {
        self.last_activity_us = now_us;
        if self.keys.insert(key) {
            Some(KeyTransition::KeyDown(key))
        } else {
            None
        }
    }

    /// Process a remote `KeyUp`.
    #[inline]
    pub fn on_key_up(&mut self, key: HidKey, now_us: u64) -> Option<KeyTransition> {
        self.last_activity_us = now_us;
        if self.keys.remove(key) {
            Some(KeyTransition::KeyUp(key))
        } else {
            None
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

    /// Touch keepalive timestamp while keys are held.
    #[inline]
    pub fn on_keepalive(&mut self, now_us: u64) {
        self.last_activity_us = now_us;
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
            emit(KeyTransition::KeyDown(k));
        });

        // Reconcile mouse buttons.
        let diff_buttons = self.buttons ^ authoritative_buttons;
        if diff_buttons != 0 {
            for b in 0..16u8 {
                let mask = 1u16 << b;
                if (diff_buttons & mask) != 0 {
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

    /// Release every currently held key and button (called on disconnect, focus exit,
    /// `CGEventTapDisabledByTimeout`, or deadman watchdog timeout). Zero allocations.
    pub fn release_all(&mut self, mut emit: impl FnMut(KeyTransition)) {
        let held_keys = self.keys;
        self.keys.clear();
        held_keys.for_each_set(|k| emit(KeyTransition::KeyUp(k)));

        let held_buttons = self.buttons;
        self.buttons = 0;
        if held_buttons != 0 {
            for b in 0..16u8 {
                if (held_buttons & (1u16 << b)) != 0 {
                    emit(KeyTransition::ButtonUp(b));
                }
            }
        }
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hid::{KEY_A, KEY_LEFT_CTRL};

    #[test]
    fn duplicate_key_down_is_filtered_and_deadman_releases() {
        let mut state = ReceiverKeyState::new();
        assert_eq!(state.on_key_down(KEY_LEFT_CTRL, 100), Some(KeyTransition::KeyDown(KEY_LEFT_CTRL)));
        assert_eq!(state.on_key_down(KEY_LEFT_CTRL, 150), None); // auto-repeat filtered
        assert_eq!(state.on_key_down(KEY_A, 200), Some(KeyTransition::KeyDown(KEY_A)));

        let mut released = Vec::new();
        assert!(!state.check_deadman(400_000, 500_000, |t| released.push(t)));
        assert!(state.check_deadman(600_000, 500_000, |t| released.push(t)));
        assert_eq!(released, vec![KeyTransition::KeyUp(KEY_A), KeyTransition::KeyUp(KEY_LEFT_CTRL)]);
        assert!(!state.has_held_inputs());
    }
}
