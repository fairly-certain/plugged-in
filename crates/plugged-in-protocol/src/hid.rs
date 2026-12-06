//! Clean-room USB HID Usage Page 0x07 (Keyboard/Keypad) constants.
//! Derived solely from the public USB-IF HID Usage Tables (HUT 1.4, Section 10).

/// Canonical wire keycode (USB HID Usage Page 0x07, 0..=255).
pub type HidKey = u8;

pub const KEY_NONE: HidKey = 0x00;

// Letters A-Z (0x04..=0x1D)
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

// Digits 1-9, 0 (0x1E..=0x27)
pub const KEY_1: HidKey = 0x1E;
pub const KEY_2: HidKey = 0x1F;
pub const KEY_3: HidKey = 0x20;
pub const KEY_4: HidKey = 0x21;
pub const KEY_5: HidKey = 0x22;
pub const KEY_6: HidKey = 0x23;
pub const KEY_7: HidKey = 0x24;
pub const KEY_8: HidKey = 0x25;
pub const KEY_9: HidKey = 0x26;
pub const KEY_0: HidKey = 0x27;

// Control & punctuation (0x28..=0x38)
pub const KEY_ENTER: HidKey = 0x28;
pub const KEY_ESCAPE: HidKey = 0x29;
pub const KEY_BACKSPACE: HidKey = 0x2A;
pub const KEY_TAB: HidKey = 0x2B;
pub const KEY_SPACE: HidKey = 0x2C;
pub const KEY_MINUS: HidKey = 0x2D;
pub const KEY_EQUAL: HidKey = 0x2E;
pub const KEY_LEFT_BRACKET: HidKey = 0x2F;
pub const KEY_RIGHT_BRACKET: HidKey = 0x30;
pub const KEY_BACKSLASH: HidKey = 0x31;
pub const KEY_SEMICOLON: HidKey = 0x33;
pub const KEY_APOSTROPHE: HidKey = 0x34;
pub const KEY_GRAVE: HidKey = 0x35;
pub const KEY_COMMA: HidKey = 0x36;
pub const KEY_PERIOD: HidKey = 0x37;
pub const KEY_SLASH: HidKey = 0x38;
pub const KEY_CAPS_LOCK: HidKey = 0x39;

// Function keys F1-F12 (0x3A..=0x45)
pub const KEY_F1: HidKey = 0x3A;
pub const KEY_F2: HidKey = 0x3B;
pub const KEY_F3: HidKey = 0x3C;
pub const KEY_F4: HidKey = 0x3D;
pub const KEY_F5: HidKey = 0x3E;
pub const KEY_F6: HidKey = 0x3F;
pub const KEY_F7: HidKey = 0x40;
pub const KEY_F8: HidKey = 0x41;
pub const KEY_F9: HidKey = 0x42;
pub const KEY_F10: HidKey = 0x43;
pub const KEY_F11: HidKey = 0x44;
pub const KEY_F12: HidKey = 0x45;

// Navigation cluster (0x49..=0x52)
pub const KEY_INSERT: HidKey = 0x49;
pub const KEY_HOME: HidKey = 0x4A;
pub const KEY_PAGE_UP: HidKey = 0x4B;
pub const KEY_DELETE: HidKey = 0x4C;
pub const KEY_END: HidKey = 0x4D;
pub const KEY_PAGE_DOWN: HidKey = 0x4E;
pub const KEY_RIGHT_ARROW: HidKey = 0x4F;
pub const KEY_LEFT_ARROW: HidKey = 0x50;
pub const KEY_DOWN_ARROW: HidKey = 0x51;
pub const KEY_UP_ARROW: HidKey = 0x52;

// ISO non-US backslash (0x64)
pub const KEY_NON_US_BACKSLASH: HidKey = 0x64;

// Modifiers (0xE0..=0xE7)
pub const KEY_LEFT_CTRL: HidKey = 0xE0;
pub const KEY_LEFT_SHIFT: HidKey = 0xE1;
pub const KEY_LEFT_ALT: HidKey = 0xE2;
pub const KEY_LEFT_GUI: HidKey = 0xE3;
pub const KEY_RIGHT_CTRL: HidKey = 0xE4;
pub const KEY_RIGHT_SHIFT: HidKey = 0xE5;
pub const KEY_RIGHT_ALT: HidKey = 0xE6;
pub const KEY_RIGHT_GUI: HidKey = 0xE7;
