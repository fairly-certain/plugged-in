//! Clean-room bidirectional keycode translation between:
//! - Canonical wire keycodes: USB-IF HID Usage Page 0x07 (`HidKey`)
//! - macOS Quartz/Carbon virtual keycodes (`kVK_*` from Apple `HIToolbox/Events.h`)
//! - Linux `evdev` keycodes (`KEY_*` from `linux/input-event-codes.h`)

use plugged_in_protocol::hid::*;

/// Single mapping row across all three public hardware/OS specifications.
#[derive(Clone, Copy, Debug)]
struct KeyRow {
    hid: HidKey,
    macos: u16,
    evdev: u16,
}

/// Complete ANSI + ISO + modifier table derived from USB HUT 1.4, Apple `Events.h`,
/// and Linux `input-event-codes.h`.
const KEY_TABLE: &[KeyRow] = &[
    // Letters A-Z
    KeyRow { hid: KEY_A, macos: 0x00, evdev: 30 },
    KeyRow { hid: KEY_B, macos: 0x0B, evdev: 48 },
    KeyRow { hid: KEY_C, macos: 0x08, evdev: 46 },
    KeyRow { hid: KEY_D, macos: 0x02, evdev: 32 },
    KeyRow { hid: KEY_E, macos: 0x0E, evdev: 18 },
    KeyRow { hid: KEY_F, macos: 0x03, evdev: 33 },
    KeyRow { hid: KEY_G, macos: 0x05, evdev: 34 },
    KeyRow { hid: KEY_H, macos: 0x04, evdev: 35 },
    KeyRow { hid: KEY_I, macos: 0x22, evdev: 23 },
    KeyRow { hid: KEY_J, macos: 0x26, evdev: 36 },
    KeyRow { hid: KEY_K, macos: 0x28, evdev: 37 },
    KeyRow { hid: KEY_L, macos: 0x25, evdev: 38 },
    KeyRow { hid: KEY_M, macos: 0x2E, evdev: 50 },
    KeyRow { hid: KEY_N, macos: 0x2D, evdev: 49 },
    KeyRow { hid: KEY_O, macos: 0x1F, evdev: 24 },
    KeyRow { hid: KEY_P, macos: 0x23, evdev: 25 },
    KeyRow { hid: KEY_Q, macos: 0x0C, evdev: 16 },
    KeyRow { hid: KEY_R, macos: 0x0F, evdev: 19 },
    KeyRow { hid: KEY_S, macos: 0x01, evdev: 31 },
    KeyRow { hid: KEY_T, macos: 0x11, evdev: 20 },
    KeyRow { hid: KEY_U, macos: 0x20, evdev: 22 },
    KeyRow { hid: KEY_V, macos: 0x09, evdev: 47 },
    KeyRow { hid: KEY_W, macos: 0x0D, evdev: 17 },
    KeyRow { hid: KEY_X, macos: 0x07, evdev: 45 },
    KeyRow { hid: KEY_Y, macos: 0x10, evdev: 21 },
    KeyRow { hid: KEY_Z, macos: 0x06, evdev: 44 },
    // Digits 1-9, 0
    KeyRow { hid: KEY_1, macos: 0x12, evdev: 2 },
    KeyRow { hid: KEY_2, macos: 0x13, evdev: 3 },
    KeyRow { hid: KEY_3, macos: 0x14, evdev: 4 },
    KeyRow { hid: KEY_4, macos: 0x15, evdev: 5 },
    KeyRow { hid: KEY_5, macos: 0x17, evdev: 6 },
    KeyRow { hid: KEY_6, macos: 0x16, evdev: 7 },
    KeyRow { hid: KEY_7, macos: 0x1A, evdev: 8 },
    KeyRow { hid: KEY_8, macos: 0x1C, evdev: 9 },
    KeyRow { hid: KEY_9, macos: 0x19, evdev: 10 },
    KeyRow { hid: KEY_0, macos: 0x1D, evdev: 11 },
    // Control & punctuation
    KeyRow { hid: KEY_ENTER, macos: 0x24, evdev: 28 },
    KeyRow { hid: KEY_ESCAPE, macos: 0x35, evdev: 1 },
    KeyRow { hid: KEY_BACKSPACE, macos: 0x33, evdev: 14 },
    KeyRow { hid: KEY_TAB, macos: 0x30, evdev: 15 },
    KeyRow { hid: KEY_SPACE, macos: 0x31, evdev: 57 },
    KeyRow { hid: KEY_MINUS, macos: 0x1B, evdev: 12 },
    KeyRow { hid: KEY_EQUAL, macos: 0x18, evdev: 13 },
    KeyRow { hid: KEY_LEFT_BRACKET, macos: 0x21, evdev: 26 },
    KeyRow { hid: KEY_RIGHT_BRACKET, macos: 0x1E, evdev: 27 },
    KeyRow { hid: KEY_BACKSLASH, macos: 0x2A, evdev: 43 },
    KeyRow { hid: KEY_SEMICOLON, macos: 0x29, evdev: 39 },
    KeyRow { hid: KEY_APOSTROPHE, macos: 0x27, evdev: 40 },
    KeyRow { hid: KEY_GRAVE, macos: 0x32, evdev: 41 },
    KeyRow { hid: KEY_COMMA, macos: 0x2B, evdev: 51 },
    KeyRow { hid: KEY_PERIOD, macos: 0x2F, evdev: 52 },
    KeyRow { hid: KEY_SLASH, macos: 0x2C, evdev: 53 },
    KeyRow { hid: KEY_CAPS_LOCK, macos: 0x39, evdev: 58 },
    // Function keys F1-F12
    KeyRow { hid: KEY_F1, macos: 0x7A, evdev: 59 },
    KeyRow { hid: KEY_F2, macos: 0x78, evdev: 60 },
    KeyRow { hid: KEY_F3, macos: 0x63, evdev: 61 },
    KeyRow { hid: KEY_F4, macos: 0x76, evdev: 62 },
    KeyRow { hid: KEY_F5, macos: 0x60, evdev: 63 },
    KeyRow { hid: KEY_F6, macos: 0x61, evdev: 64 },
    KeyRow { hid: KEY_F7, macos: 0x62, evdev: 65 },
    KeyRow { hid: KEY_F8, macos: 0x64, evdev: 66 },
    KeyRow { hid: KEY_F9, macos: 0x65, evdev: 67 },
    KeyRow { hid: KEY_F10, macos: 0x6D, evdev: 68 },
    KeyRow { hid: KEY_F11, macos: 0x67, evdev: 87 },
    KeyRow { hid: KEY_F12, macos: 0x6F, evdev: 88 },
    // Navigation cluster
    KeyRow { hid: KEY_INSERT, macos: 0x72, evdev: 110 }, // macOS Help/Insert
    KeyRow { hid: KEY_HOME, macos: 0x73, evdev: 102 },
    KeyRow { hid: KEY_PAGE_UP, macos: 0x74, evdev: 104 },
    KeyRow { hid: KEY_DELETE, macos: 0x75, evdev: 111 }, // Forward delete
    KeyRow { hid: KEY_END, macos: 0x77, evdev: 107 },
    KeyRow { hid: KEY_PAGE_DOWN, macos: 0x79, evdev: 109 },
    KeyRow { hid: KEY_RIGHT_ARROW, macos: 0x7C, evdev: 106 },
    KeyRow { hid: KEY_LEFT_ARROW, macos: 0x7B, evdev: 105 },
    KeyRow { hid: KEY_DOWN_ARROW, macos: 0x7D, evdev: 108 },
    KeyRow { hid: KEY_UP_ARROW, macos: 0x7E, evdev: 103 },
    // ISO section/non-US backslash
    KeyRow { hid: KEY_NON_US_BACKSLASH, macos: 0x0A, evdev: 86 },
    // Exact Left / Right Modifiers
    KeyRow { hid: KEY_LEFT_CTRL, macos: 0x3B, evdev: 29 },
    KeyRow { hid: KEY_LEFT_SHIFT, macos: 0x38, evdev: 42 },
    KeyRow { hid: KEY_LEFT_ALT, macos: 0x3A, evdev: 56 },
    KeyRow { hid: KEY_LEFT_GUI, macos: 0x37, evdev: 125 },
    KeyRow { hid: KEY_RIGHT_CTRL, macos: 0x3E, evdev: 97 },
    KeyRow { hid: KEY_RIGHT_SHIFT, macos: 0x3C, evdev: 54 },
    KeyRow { hid: KEY_RIGHT_ALT, macos: 0x3D, evdev: 100 },
    KeyRow { hid: KEY_RIGHT_GUI, macos: 0x36, evdev: 126 },
];

/// O(1)-friendly lookup: macOS `CGKeyCode` (`kVK_*`) -> canonical `HidKey`.
pub fn macos_to_hid(vk: u16) -> Option<HidKey> {
    KEY_TABLE.iter().find(|r| r.macos == vk).map(|r| r.hid)
}

/// Canonical `HidKey` -> macOS `CGKeyCode` (`kVK_*`).
pub fn hid_to_macos(hid: HidKey) -> Option<u16> {
    KEY_TABLE.iter().find(|r| r.hid == hid).map(|r| r.macos)
}

/// Linux `evdev` `KEY_*` -> canonical `HidKey`.
pub fn evdev_to_hid(evdev: u16) -> Option<HidKey> {
    KEY_TABLE.iter().find(|r| r.evdev == evdev).map(|r| r.hid)
}

/// Canonical `HidKey` -> Linux `evdev` `KEY_*`.
pub fn hid_to_evdev(hid: HidKey) -> Option<u16> {
    KEY_TABLE.iter().find(|r| r.hid == hid).map(|r| r.evdev)
}

/// Optional ergonomic modifier remap policy (e.g., macOS Cmd <-> Linux Ctrl).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ModifierPolicy {
    /// 1:1 physical mapping (Cmd <-> Super, Ctrl <-> Ctrl).
    #[default]
    Physical,
    /// Swap GUI (Cmd/Super) and Ctrl for cross-OS copy/paste muscle memory.
    SwapGuiCtrl,
}

impl ModifierPolicy {
    pub const fn map_hid(self, hid: HidKey) -> HidKey {
        match self {
            Self::Physical => hid,
            Self::SwapGuiCtrl => match hid {
                KEY_LEFT_GUI => KEY_LEFT_CTRL,
                KEY_LEFT_CTRL => KEY_LEFT_GUI,
                KEY_RIGHT_GUI => KEY_RIGHT_CTRL,
                KEY_RIGHT_CTRL => KEY_RIGHT_GUI,
                other => other,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn keymap_is_strict_bijection_across_hid_macos_evdev() {
        let mut hids = HashSet::new();
        let mut macs = HashSet::new();
        let mut evdevs = HashSet::new();

        for row in KEY_TABLE {
            assert!(hids.insert(row.hid), "duplicate HID key {:#x}", row.hid);
            assert!(macs.insert(row.macos), "duplicate macOS vk {:#x}", row.macos);
            assert!(evdevs.insert(row.evdev), "duplicate evdev key {}", row.evdev);

            assert_eq!(macos_to_hid(row.macos), Some(row.hid));
            assert_eq!(hid_to_macos(row.hid), Some(row.macos));
            assert_eq!(evdev_to_hid(row.evdev), Some(row.hid));
            assert_eq!(hid_to_evdev(row.hid), Some(row.evdev));
        }
    }

    #[test]
    fn swap_gui_ctrl_policy_is_involution() {
        for &k in &[
            KEY_LEFT_GUI,
            KEY_LEFT_CTRL,
            KEY_RIGHT_GUI,
            KEY_RIGHT_CTRL,
            KEY_A,
        ] {
            let mapped = ModifierPolicy::SwapGuiCtrl.map_hid(k);
            assert_eq!(ModifierPolicy::SwapGuiCtrl.map_hid(mapped), k);
        }
    }
}
