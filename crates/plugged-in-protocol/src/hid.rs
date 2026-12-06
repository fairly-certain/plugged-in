//! Clean-room USB HID Usage Page 0x07 (Keyboard/Keypad) constants.
//! Derived from the public USB-IF HID Usage Tables (HUT 1.4).

/// Canonical wire keycode (USB HID Usage Page 0x07, 0..=255).
pub type HidKey = u8;

pub const KEY_NONE: HidKey = 0x00;
pub const KEY_A: HidKey = 0x04;
pub const KEY_B: HidKey = 0x05;
pub const KEY_C: HidKey = 0x06;
pub const KEY_D: HidKey = 0x07;
pub const KEY_E: HidKey = 0x08;
pub const KEY_F: HidKey = 0x09;
pub const KEY_G: HidKey = 0x0A;
pub const KEY_H: HidKey = 0x0B;
pub const KEY_I: HidKey = 0x0C;
pub const KEY_J: HidKey = 0x0D;
pub const KEY_K: HidKey = 0x0E;
pub const KEY_L: HidKey = 0x0F;
pub const KEY_M: HidKey = 0x10;
pub const KEY_N: HidKey = 0x11;
pub const KEY_O: HidKey = 0x12;
pub const KEY_P: HidKey = 0x13;
pub const KEY_Q: HidKey = 0x14;
pub const KEY_R: HidKey = 0x15;
pub const KEY_S: HidKey = 0x16;
pub const KEY_T: HidKey = 0x17;
pub const KEY_U: HidKey = 0x18;
pub const KEY_V: HidKey = 0x19;
pub const KEY_W: HidKey = 0x1A;
pub const KEY_X: HidKey = 0x1B;
pub const KEY_Y: HidKey = 0x1C;
pub const KEY_Z: HidKey = 0x1D;

pub const KEY_ENTER: HidKey = 0x28;
pub const KEY_ESCAPE: HidKey = 0x29;
pub const KEY_BACKSPACE: HidKey = 0x2A;
pub const KEY_TAB: HidKey = 0x2B;
pub const KEY_SPACE: HidKey = 0x2C;
pub const KEY_CAPS_LOCK: HidKey = 0x39;

pub const KEY_LEFT_CTRL: HidKey = 0xE0;
pub const KEY_LEFT_SHIFT: HidKey = 0xE1;
pub const KEY_LEFT_ALT: HidKey = 0xE2;
pub const KEY_LEFT_GUI: HidKey = 0xE3;
pub const KEY_RIGHT_CTRL: HidKey = 0xE4;
pub const KEY_RIGHT_SHIFT: HidKey = 0xE5;
pub const KEY_RIGHT_ALT: HidKey = 0xE6;
pub const KEY_RIGHT_GUI: HidKey = 0xE7;
