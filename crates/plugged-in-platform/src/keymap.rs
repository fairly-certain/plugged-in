//! Clean-room bidirectional keycode translation between:
//! - Canonical wire keycodes: USB-IF HID Usage Page 0x07 (`HidKey`)
//! - macOS Quartz/Carbon virtual keycodes (`kVK_*` from Apple `HIToolbox/Events.h`)
//! - Linux `evdev` keycodes (`KEY_*` from `linux/input-event-codes.h`)

use plugged_in_protocol::hid::*;
use plugged_in_protocol::key_state::MacModifierFlagsState;

/// Apple `kCGEventFlagMaskNumericPad` (`NX_NUMERICPADMASK`, `<IOKit/hidsystem/IOLLEvent.h>`).
pub const MACOS_CG_FLAG_NUMERIC_PAD: u64 = 0x0020_0000;
/// Apple `kCGEventFlagMaskHelp` (`NX_HELPMASK`, `<IOKit/hidsystem/IOLLEvent.h>`).
pub const MACOS_CG_FLAG_HELP: u64 = 0x0040_0000;
/// Apple `kCGEventFlagMaskSecondaryFn` (`NX_SECONDARYFNMASK`, `<IOKit/hidsystem/IOLLEvent.h>`).
pub const MACOS_CG_FLAG_SECONDARY_FN: u64 = 0x0080_0000;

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
    KeyRow {
        hid: KEY_A,
        macos: 0x00,
        evdev: 30,
    },
    KeyRow {
        hid: KEY_B,
        macos: 0x0B,
        evdev: 48,
    },
    KeyRow {
        hid: KEY_C,
        macos: 0x08,
        evdev: 46,
    },
    KeyRow {
        hid: KEY_D,
        macos: 0x02,
        evdev: 32,
    },
    KeyRow {
        hid: KEY_E,
        macos: 0x0E,
        evdev: 18,
    },
    KeyRow {
        hid: KEY_F,
        macos: 0x03,
        evdev: 33,
    },
    KeyRow {
        hid: KEY_G,
        macos: 0x05,
        evdev: 34,
    },
    KeyRow {
        hid: KEY_H,
        macos: 0x04,
        evdev: 35,
    },
    KeyRow {
        hid: KEY_I,
        macos: 0x22,
        evdev: 23,
    },
    KeyRow {
        hid: KEY_J,
        macos: 0x26,
        evdev: 36,
    },
    KeyRow {
        hid: KEY_K,
        macos: 0x28,
        evdev: 37,
    },
    KeyRow {
        hid: KEY_L,
        macos: 0x25,
        evdev: 38,
    },
    KeyRow {
        hid: KEY_M,
        macos: 0x2E,
        evdev: 50,
    },
    KeyRow {
        hid: KEY_N,
        macos: 0x2D,
        evdev: 49,
    },
    KeyRow {
        hid: KEY_O,
        macos: 0x1F,
        evdev: 24,
    },
    KeyRow {
        hid: KEY_P,
        macos: 0x23,
        evdev: 25,
    },
    KeyRow {
        hid: KEY_Q,
        macos: 0x0C,
        evdev: 16,
    },
    KeyRow {
        hid: KEY_R,
        macos: 0x0F,
        evdev: 19,
    },
    KeyRow {
        hid: KEY_S,
        macos: 0x01,
        evdev: 31,
    },
    KeyRow {
        hid: KEY_T,
        macos: 0x11,
        evdev: 20,
    },
    KeyRow {
        hid: KEY_U,
        macos: 0x20,
        evdev: 22,
    },
    KeyRow {
        hid: KEY_V,
        macos: 0x09,
        evdev: 47,
    },
    KeyRow {
        hid: KEY_W,
        macos: 0x0D,
        evdev: 17,
    },
    KeyRow {
        hid: KEY_X,
        macos: 0x07,
        evdev: 45,
    },
    KeyRow {
        hid: KEY_Y,
        macos: 0x10,
        evdev: 21,
    },
    KeyRow {
        hid: KEY_Z,
        macos: 0x06,
        evdev: 44,
    },
    // Digits 1-9, 0
    KeyRow {
        hid: KEY_1,
        macos: 0x12,
        evdev: 2,
    },
    KeyRow {
        hid: KEY_2,
        macos: 0x13,
        evdev: 3,
    },
    KeyRow {
        hid: KEY_3,
        macos: 0x14,
        evdev: 4,
    },
    KeyRow {
        hid: KEY_4,
        macos: 0x15,
        evdev: 5,
    },
    KeyRow {
        hid: KEY_5,
        macos: 0x17,
        evdev: 6,
    },
    KeyRow {
        hid: KEY_6,
        macos: 0x16,
        evdev: 7,
    },
    KeyRow {
        hid: KEY_7,
        macos: 0x1A,
        evdev: 8,
    },
    KeyRow {
        hid: KEY_8,
        macos: 0x1C,
        evdev: 9,
    },
    KeyRow {
        hid: KEY_9,
        macos: 0x19,
        evdev: 10,
    },
    KeyRow {
        hid: KEY_0,
        macos: 0x1D,
        evdev: 11,
    },
    // Control & punctuation
    KeyRow {
        hid: KEY_ENTER,
        macos: 0x24,
        evdev: 28,
    },
    KeyRow {
        hid: KEY_ESCAPE,
        macos: 0x35,
        evdev: 1,
    },
    KeyRow {
        hid: KEY_BACKSPACE,
        macos: 0x33,
        evdev: 14,
    },
    KeyRow {
        hid: KEY_TAB,
        macos: 0x30,
        evdev: 15,
    },
    KeyRow {
        hid: KEY_SPACE,
        macos: 0x31,
        evdev: 57,
    },
    KeyRow {
        hid: KEY_MINUS,
        macos: 0x1B,
        evdev: 12,
    },
    KeyRow {
        hid: KEY_EQUAL,
        macos: 0x18,
        evdev: 13,
    },
    KeyRow {
        hid: KEY_LEFT_BRACKET,
        macos: 0x21,
        evdev: 26,
    },
    KeyRow {
        hid: KEY_RIGHT_BRACKET,
        macos: 0x1E,
        evdev: 27,
    },
    KeyRow {
        hid: KEY_BACKSLASH,
        macos: 0x2A,
        evdev: 43,
    },
    KeyRow {
        hid: KEY_SEMICOLON,
        macos: 0x29,
        evdev: 39,
    },
    KeyRow {
        hid: KEY_APOSTROPHE,
        macos: 0x27,
        evdev: 40,
    },
    KeyRow {
        hid: KEY_GRAVE,
        macos: 0x32,
        evdev: 41,
    },
    KeyRow {
        hid: KEY_COMMA,
        macos: 0x2B,
        evdev: 51,
    },
    KeyRow {
        hid: KEY_PERIOD,
        macos: 0x2F,
        evdev: 52,
    },
    KeyRow {
        hid: KEY_SLASH,
        macos: 0x2C,
        evdev: 53,
    },
    KeyRow {
        hid: KEY_CAPS_LOCK,
        macos: 0x39,
        evdev: 58,
    },
    // Function keys F1-F12
    KeyRow {
        hid: KEY_F1,
        macos: 0x7A,
        evdev: 59,
    },
    KeyRow {
        hid: KEY_F2,
        macos: 0x78,
        evdev: 60,
    },
    KeyRow {
        hid: KEY_F3,
        macos: 0x63,
        evdev: 61,
    },
    KeyRow {
        hid: KEY_F4,
        macos: 0x76,
        evdev: 62,
    },
    KeyRow {
        hid: KEY_F5,
        macos: 0x60,
        evdev: 63,
    },
    KeyRow {
        hid: KEY_F6,
        macos: 0x61,
        evdev: 64,
    },
    KeyRow {
        hid: KEY_F7,
        macos: 0x62,
        evdev: 65,
    },
    KeyRow {
        hid: KEY_F8,
        macos: 0x64,
        evdev: 66,
    },
    KeyRow {
        hid: KEY_F9,
        macos: 0x65,
        evdev: 67,
    },
    KeyRow {
        hid: KEY_F10,
        macos: 0x6D,
        evdev: 68,
    },
    KeyRow {
        hid: KEY_F11,
        macos: 0x67,
        evdev: 87,
    },
    KeyRow {
        hid: KEY_F12,
        macos: 0x6F,
        evdev: 88,
    },
    // Navigation cluster
    KeyRow {
        hid: KEY_INSERT,
        macos: 0x72,
        evdev: 110,
    }, // macOS Help/Insert
    KeyRow {
        hid: KEY_HOME,
        macos: 0x73,
        evdev: 102,
    },
    KeyRow {
        hid: KEY_PAGE_UP,
        macos: 0x74,
        evdev: 104,
    },
    KeyRow {
        hid: KEY_DELETE,
        macos: 0x75,
        evdev: 111,
    }, // Forward delete
    KeyRow {
        hid: KEY_END,
        macos: 0x77,
        evdev: 107,
    },
    KeyRow {
        hid: KEY_PAGE_DOWN,
        macos: 0x79,
        evdev: 109,
    },
    KeyRow {
        hid: KEY_RIGHT_ARROW,
        macos: 0x7C,
        evdev: 106,
    },
    KeyRow {
        hid: KEY_LEFT_ARROW,
        macos: 0x7B,
        evdev: 105,
    },
    KeyRow {
        hid: KEY_DOWN_ARROW,
        macos: 0x7D,
        evdev: 108,
    },
    KeyRow {
        hid: KEY_UP_ARROW,
        macos: 0x7E,
        evdev: 103,
    },
    // ISO section/non-US backslash
    KeyRow {
        hid: KEY_NON_US_BACKSLASH,
        macos: 0x0A,
        evdev: 86,
    },
    // Exact Left / Right Modifiers
    KeyRow {
        hid: KEY_LEFT_CTRL,
        macos: 0x3B,
        evdev: 29,
    },
    KeyRow {
        hid: KEY_LEFT_SHIFT,
        macos: 0x38,
        evdev: 42,
    },
    KeyRow {
        hid: KEY_LEFT_ALT,
        macos: 0x3A,
        evdev: 56,
    },
    KeyRow {
        hid: KEY_LEFT_GUI,
        macos: 0x37,
        evdev: 125,
    },
    KeyRow {
        hid: KEY_RIGHT_CTRL,
        macos: 0x3E,
        evdev: 97,
    },
    KeyRow {
        hid: KEY_RIGHT_SHIFT,
        macos: 0x3C,
        evdev: 54,
    },
    KeyRow {
        hid: KEY_RIGHT_ALT,
        macos: 0x3D,
        evdev: 100,
    },
    KeyRow {
        hid: KEY_RIGHT_GUI,
        macos: 0x36,
        evdev: 126,
    },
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

/// Returns the intrinsic macOS Quartz `CGEventFlags` bitmask that Apple CoreGraphics
/// attaches to hardware keyboard events for `vk` (both key-down and key-up), derived from
/// Apple `<CoreGraphics/CGEventTypes.h>`, `<IOKit/hidsystem/IOLLEvent.h>`, and
/// `<HIToolbox/Events.h>`.
///
/// Arrow keys (`kVK_LeftArrow`..=`kVK_UpArrow`, `0x7B`..=`0x7E` / `123`..=`126`) carry
/// `kCGEventFlagMaskNumericPad | kCGEventFlagMaskSecondaryFn`. Omitting these flags when
/// calling `CGEventSetFlags` breaks macOS Mission Control / Spaces (`Ctrl+Arrow`) and
/// Cocoa key-equivalent matching.
#[inline]
pub const fn macos_key_intrinsic_flags(vk: u16) -> u64 {
    match vk {
        // Arrow keys: Left (123 / 0x7B), Right (124 / 0x7C), Down (125 / 0x7D), Up (126 / 0x7E).
        0x7B..=0x7E => MACOS_CG_FLAG_NUMERIC_PAD | MACOS_CG_FLAG_SECONDARY_FN,
        // Help / Insert (114 / 0x72).
        0x72 => MACOS_CG_FLAG_HELP | MACOS_CG_FLAG_SECONDARY_FN,
        // Navigation cluster (Home 0x73, PageUp 0x74, ForwardDelete 0x75, End 0x77, PageDown 0x79),
        // Function keys (F1..F19), and KeypadClear (0x47).
        0x40
        | 0x47
        | 0x4F..=0x50
        | 0x60..=0x65
        | 0x67
        | 0x69..=0x6B
        | 0x6D
        | 0x6F
        | 0x71
        | 0x73..=0x7A => MACOS_CG_FLAG_SECONDARY_FN,
        // ANSI Numeric Keypad keys (Decimal, Multiply, Plus, Divide, Enter, Minus, Equals, 0..9).
        0x41 | 0x43 | 0x45 | 0x4B..=0x4C | 0x4E | 0x51..=0x59 | 0x5B..=0x5C => {
            MACOS_CG_FLAG_NUMERIC_PAD
        }
        _ => 0,
    }
}

/// Compute the complete macOS Quartz `CGEventFlags` bitmask for a single keyboard event
/// (`vk`) from active synthetic modifier state plus `vk`'s intrinsic key-class flags.
///
/// Key-intrinsic flags (`NumericPad`, `SecondaryFn`, `Help`) are never written back into
/// `modifiers`, so they cannot leak onto subsequent non-arrow keys or mouse events.
#[inline]
pub const fn macos_keyboard_event_flags(modifiers: MacModifierFlagsState, vk: u16) -> u64 {
    modifiers.cg_event_flags() | macos_key_intrinsic_flags(vk)
}

/// Pure plan for a single macOS Quartz keyboard event (`KeyDown` or `KeyUp`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MacKeyEventPlan {
    /// macOS virtual keycode (`kVK_*`) for `CGEventCreateKeyboardEvent`.
    pub virtual_key: u16,
    /// Exact `CGEventFlags` bitmask for `CGEventSetFlags` (held modifiers + intrinsic key flags).
    pub cg_flags: u64,
    /// Next modifier state to commit ONLY after the OS event posts (OS-before-logical).
    pub next_modifiers: MacModifierFlagsState,
}

/// Pure, cross-platform planner for macOS Quartz keyboard injection.
///
/// Maps `hid_code` through `policy`, previews the next synthetic modifier state without
/// mutating the caller's state, resolves the macOS virtual keycode, and combines active
/// synthetic modifier flags with [`macos_key_intrinsic_flags`]. Because `CGEventSetFlags`
/// sets the full flag mask from `cg_flags`, ambient host CapsLock/Fn flags from
/// `kCGEventSourceStateHIDSystemState` cannot leak onto injected events.
pub fn plan_macos_key_event(
    modifier_state: MacModifierFlagsState,
    policy: ModifierPolicy,
    hid_code: HidKey,
    down: bool,
) -> Option<MacKeyEventPlan> {
    let mapped = policy.map_hid(hid_code);
    let vk = hid_to_macos(mapped)?;
    let next_modifiers = modifier_state.preview(mapped, down);
    let cg_flags = macos_keyboard_event_flags(next_modifiers, vk);
    Some(MacKeyEventPlan {
        virtual_key: vk,
        cg_flags,
        next_modifiers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugged_in_protocol::{KeyTransition, ReceiverKeyState};
    use std::collections::HashSet;

    #[test]
    fn keymap_is_strict_bijection_across_hid_macos_evdev() {
        let mut hids = HashSet::new();
        let mut macs = HashSet::new();
        let mut evdevs = HashSet::new();

        for row in KEY_TABLE {
            assert!(hids.insert(row.hid), "duplicate HID key {:#x}", row.hid);
            assert!(
                macs.insert(row.macos),
                "duplicate macOS vk {:#x}",
                row.macos
            );
            assert!(
                evdevs.insert(row.evdev),
                "duplicate evdev key {}",
                row.evdev
            );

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

    const ARROW_KEYS: &[(HidKey, u16)] = &[
        (KEY_LEFT_ARROW, 123),
        (KEY_RIGHT_ARROW, 124),
        (KEY_DOWN_ARROW, 125),
        (KEY_UP_ARROW, 126),
    ];

    const ARROW_INTRINSIC_FLAGS: u64 = MACOS_CG_FLAG_NUMERIC_PAD | MACOS_CG_FLAG_SECONDARY_FN;

    #[test]
    fn macos_ctrl_arrow_sets_control_numeric_pad_and_secondary_fn() {
        for &(ctrl_hid, ctrl_dev_mask) in &[
            (KEY_LEFT_CTRL, MacModifierFlagsState::NX_DEVICE_LCTL),
            (KEY_RIGHT_CTRL, MacModifierFlagsState::NX_DEVICE_RCTL),
        ] {
            let mut mods = MacModifierFlagsState::new();
            let ctrl_down =
                plan_macos_key_event(mods, ModifierPolicy::Physical, ctrl_hid, true).unwrap();
            assert_eq!(
                ctrl_down.cg_flags,
                MacModifierFlagsState::CG_FLAG_CONTROL | ctrl_dev_mask
            );
            mods = ctrl_down.next_modifiers;

            for &(arrow_hid, expected_vk) in ARROW_KEYS {
                let down =
                    plan_macos_key_event(mods, ModifierPolicy::Physical, arrow_hid, true).unwrap();
                assert_eq!(down.virtual_key, expected_vk);
                assert_eq!(
                    down.cg_flags,
                    MacModifierFlagsState::CG_FLAG_CONTROL | ctrl_dev_mask | ARROW_INTRINSIC_FLAGS
                );
                assert_eq!(down.next_modifiers, mods);
                assert_eq!(
                    down.next_modifiers.cg_event_flags(),
                    MacModifierFlagsState::CG_FLAG_CONTROL | ctrl_dev_mask
                );

                let up =
                    plan_macos_key_event(mods, ModifierPolicy::Physical, arrow_hid, false).unwrap();
                assert_eq!(up.virtual_key, expected_vk);
                assert_eq!(up.cg_flags, down.cg_flags);
                assert_eq!(up.next_modifiers, mods);
            }

            let ctrl_up =
                plan_macos_key_event(mods, ModifierPolicy::Physical, ctrl_hid, false).unwrap();
            assert_eq!(ctrl_up.cg_flags, 0);
            assert!(ctrl_up.next_modifiers.is_empty());
        }

        // SwapGuiCtrl maps remote GUI -> macOS Control and remote Ctrl -> macOS Command.
        let mut swapped = MacModifierFlagsState::new();
        let gui_down =
            plan_macos_key_event(swapped, ModifierPolicy::SwapGuiCtrl, KEY_LEFT_GUI, true).unwrap();
        swapped = gui_down.next_modifiers;
        let left_down =
            plan_macos_key_event(swapped, ModifierPolicy::SwapGuiCtrl, KEY_LEFT_ARROW, true)
                .unwrap();
        assert_eq!(left_down.virtual_key, 123);
        assert_eq!(
            left_down.cg_flags,
            MacModifierFlagsState::CG_FLAG_CONTROL
                | MacModifierFlagsState::NX_DEVICE_LCTL
                | ARROW_INTRINSIC_FLAGS
        );
    }

    #[test]
    fn macos_arrow_modifiers_plain_shift_option_command() {
        let cases: &[(Option<HidKey>, u64)] = &[
            (None, 0),
            (
                Some(KEY_LEFT_SHIFT),
                MacModifierFlagsState::CG_FLAG_SHIFT | MacModifierFlagsState::NX_DEVICE_LSHIFT,
            ),
            (
                Some(KEY_RIGHT_SHIFT),
                MacModifierFlagsState::CG_FLAG_SHIFT | MacModifierFlagsState::NX_DEVICE_RSHIFT,
            ),
            (
                Some(KEY_LEFT_ALT),
                MacModifierFlagsState::CG_FLAG_ALTERNATE | MacModifierFlagsState::NX_DEVICE_LALT,
            ),
            (
                Some(KEY_RIGHT_ALT),
                MacModifierFlagsState::CG_FLAG_ALTERNATE | MacModifierFlagsState::NX_DEVICE_RALT,
            ),
            (
                Some(KEY_LEFT_GUI),
                MacModifierFlagsState::CG_FLAG_COMMAND | MacModifierFlagsState::NX_DEVICE_LCMD,
            ),
            (
                Some(KEY_RIGHT_GUI),
                MacModifierFlagsState::CG_FLAG_COMMAND | MacModifierFlagsState::NX_DEVICE_RCMD,
            ),
        ];

        for &(mod_hid, expected_mod_flags) in cases {
            let mut mods = MacModifierFlagsState::new();
            if let Some(m) = mod_hid {
                mods = plan_macos_key_event(mods, ModifierPolicy::Physical, m, true)
                    .unwrap()
                    .next_modifiers;
            }
            for &(arrow_hid, expected_vk) in ARROW_KEYS {
                let down =
                    plan_macos_key_event(mods, ModifierPolicy::Physical, arrow_hid, true).unwrap();
                assert_eq!(down.virtual_key, expected_vk);
                assert_eq!(down.cg_flags, expected_mod_flags | ARROW_INTRINSIC_FLAGS);
                assert_eq!(
                    down.cg_flags & MacModifierFlagsState::CG_FLAG_ALPHA_SHIFT,
                    0
                );
            }
        }

        // Opposite-side control stays active when only one Control key is released.
        let mut mods = MacModifierFlagsState::new();
        mods = plan_macos_key_event(mods, ModifierPolicy::Physical, KEY_LEFT_CTRL, true)
            .unwrap()
            .next_modifiers;
        mods = plan_macos_key_event(mods, ModifierPolicy::Physical, KEY_RIGHT_CTRL, true)
            .unwrap()
            .next_modifiers;
        mods = plan_macos_key_event(mods, ModifierPolicy::Physical, KEY_LEFT_CTRL, false)
            .unwrap()
            .next_modifiers;
        let up_arrow =
            plan_macos_key_event(mods, ModifierPolicy::Physical, KEY_UP_ARROW, true).unwrap();
        assert_eq!(up_arrow.virtual_key, 126);
        assert_eq!(
            up_arrow.cg_flags,
            MacModifierFlagsState::CG_FLAG_CONTROL
                | MacModifierFlagsState::NX_DEVICE_RCTL
                | ARROW_INTRINSIC_FLAGS
        );
    }

    #[test]
    fn macos_arrow_flags_do_not_leak_onto_non_arrow_keys() {
        let mut mods = MacModifierFlagsState::new();

        // Hold Left Control, press and release Left Arrow, then press Ctrl+C while Ctrl stays held.
        mods = plan_macos_key_event(mods, ModifierPolicy::Physical, KEY_LEFT_CTRL, true)
            .unwrap()
            .next_modifiers;
        let arrow_down =
            plan_macos_key_event(mods, ModifierPolicy::Physical, KEY_LEFT_ARROW, true).unwrap();
        assert_ne!(arrow_down.cg_flags & ARROW_INTRINSIC_FLAGS, 0);
        mods = arrow_down.next_modifiers;

        let arrow_up =
            plan_macos_key_event(mods, ModifierPolicy::Physical, KEY_LEFT_ARROW, false).unwrap();
        mods = arrow_up.next_modifiers;

        let ctrl_c_down =
            plan_macos_key_event(mods, ModifierPolicy::Physical, KEY_C, true).unwrap();
        assert_eq!(ctrl_c_down.virtual_key, 0x08);
        assert_eq!(
            ctrl_c_down.cg_flags,
            MacModifierFlagsState::CG_FLAG_CONTROL | MacModifierFlagsState::NX_DEVICE_LCTL
        );
        assert_eq!(
            ctrl_c_down.cg_flags & (ARROW_INTRINSIC_FLAGS | MACOS_CG_FLAG_HELP),
            0
        );

        let ctrl_c_up = plan_macos_key_event(mods, ModifierPolicy::Physical, KEY_C, false).unwrap();
        assert_eq!(ctrl_c_up.cg_flags, ctrl_c_down.cg_flags);

        mods = plan_macos_key_event(mods, ModifierPolicy::Physical, KEY_LEFT_CTRL, false)
            .unwrap()
            .next_modifiers;
        let plain_a = plan_macos_key_event(mods, ModifierPolicy::Physical, KEY_A, true).unwrap();
        assert_eq!(plain_a.cg_flags, 0);

        // No letter, digit, or standard punctuation key should carry arrow/fn/keypad flags.
        for hid in (KEY_A..=KEY_Z).chain(KEY_1..=KEY_0).chain([
            KEY_ENTER,
            KEY_ESCAPE,
            KEY_BACKSPACE,
            KEY_TAB,
            KEY_SPACE,
        ]) {
            let vk = hid_to_macos(hid).expect("mapped key");
            assert_eq!(
                macos_key_intrinsic_flags(vk),
                0,
                "unexpected intrinsic flags for HID {hid:#x} (vk {vk:#x})"
            );
        }
    }

    #[test]
    fn macos_navigation_help_and_function_key_intrinsic_flags() {
        for &hid in &[
            KEY_HOME,
            KEY_PAGE_UP,
            KEY_DELETE,
            KEY_END,
            KEY_PAGE_DOWN,
            KEY_F1,
            KEY_F2,
            KEY_F3,
            KEY_F4,
            KEY_F5,
            KEY_F6,
            KEY_F7,
            KEY_F8,
            KEY_F9,
            KEY_F10,
            KEY_F11,
            KEY_F12,
        ] {
            let plan = plan_macos_key_event(
                MacModifierFlagsState::new(),
                ModifierPolicy::Physical,
                hid,
                true,
            )
            .unwrap();
            assert_eq!(
                plan.cg_flags, MACOS_CG_FLAG_SECONDARY_FN,
                "HID {hid:#x} should carry SecondaryFn only"
            );
        }

        let insert_plan = plan_macos_key_event(
            MacModifierFlagsState::new(),
            ModifierPolicy::Physical,
            KEY_INSERT,
            true,
        )
        .unwrap();
        assert_eq!(insert_plan.virtual_key, 0x72);
        assert_eq!(
            insert_plan.cg_flags,
            MACOS_CG_FLAG_HELP | MACOS_CG_FLAG_SECONDARY_FN
        );
    }

    #[test]
    fn macos_arrow_key_up_down_consistency_and_release_all_safety() {
        // 1. Releasing Ctrl before releasing Right Arrow drops Control on Arrow key-up
        //    while preserving NumericPad | SecondaryFn.
        let mut mods = MacModifierFlagsState::new();
        mods = plan_macos_key_event(mods, ModifierPolicy::Physical, KEY_LEFT_CTRL, true)
            .unwrap()
            .next_modifiers;
        let down =
            plan_macos_key_event(mods, ModifierPolicy::Physical, KEY_RIGHT_ARROW, true).unwrap();
        assert_eq!(
            down.cg_flags,
            MacModifierFlagsState::CG_FLAG_CONTROL
                | MacModifierFlagsState::NX_DEVICE_LCTL
                | ARROW_INTRINSIC_FLAGS
        );
        mods = plan_macos_key_event(mods, ModifierPolicy::Physical, KEY_LEFT_CTRL, false)
            .unwrap()
            .next_modifiers;
        let up_after_ctrl_release =
            plan_macos_key_event(mods, ModifierPolicy::Physical, KEY_RIGHT_ARROW, false).unwrap();
        assert_eq!(up_after_ctrl_release.cg_flags, ARROW_INTRINSIC_FLAGS);
        assert!(up_after_ctrl_release.next_modifiers.is_empty());

        // 2. ReceiverKeyState::try_release_all unwinds held Ctrl+Shift+CapsLock+Left cleanly.
        let mut key_state = ReceiverKeyState::new();
        let mut mods = MacModifierFlagsState::new();
        for &k in &[KEY_CAPS_LOCK, KEY_LEFT_CTRL, KEY_LEFT_SHIFT, KEY_LEFT_ARROW] {
            assert!(key_state.on_key_down(k, 1).is_some());
            mods = plan_macos_key_event(mods, ModifierPolicy::Physical, k, true)
                .unwrap()
                .next_modifiers;
        }
        assert!(!mods.is_empty());

        let mut released_plans = Vec::new();
        let res = key_state.try_release_all(|tr| -> Result<(), ()> {
            if let KeyTransition::KeyUp(hid) = tr {
                let plan =
                    plan_macos_key_event(mods, ModifierPolicy::Physical, hid, false).unwrap();
                mods = plan.next_modifiers;
                released_plans.push((hid, plan));
            }
            Ok(())
        });
        assert_eq!(res.first_error, None);
        assert_eq!(res.released, 4);
        assert!(mods.is_empty());
        assert_eq!(mods.cg_event_flags(), 0);

        // Arrow KeyUp during release_all still carried its intrinsic flags.
        let arrow_release = released_plans
            .iter()
            .find(|(hid, _)| *hid == KEY_LEFT_ARROW)
            .map(|(_, plan)| *plan)
            .expect("Left Arrow must be released");
        assert_eq!(
            arrow_release.cg_flags & ARROW_INTRINSIC_FLAGS,
            ARROW_INTRINSIC_FLAGS
        );

        // Subsequent Ctrl+Down after release_all has zero stale Shift or CapsLock leakage.
        let ctrl_down =
            plan_macos_key_event(mods, ModifierPolicy::Physical, KEY_LEFT_CTRL, true).unwrap();
        mods = ctrl_down.next_modifiers;
        let down_arrow =
            plan_macos_key_event(mods, ModifierPolicy::Physical, KEY_DOWN_ARROW, true).unwrap();
        assert_eq!(
            down_arrow.cg_flags,
            MacModifierFlagsState::CG_FLAG_CONTROL
                | MacModifierFlagsState::NX_DEVICE_LCTL
                | ARROW_INTRINSIC_FLAGS
        );

        // 3. Direct ReleaseAll clear drops all held synthetic modifiers immediately.
        mods.clear();
        assert_eq!(mods.cg_event_flags(), 0);
        let plain_left =
            plan_macos_key_event(mods, ModifierPolicy::Physical, KEY_LEFT_ARROW, true).unwrap();
        assert_eq!(plain_left.cg_flags, ARROW_INTRINSIC_FLAGS);
        let plain_c = plan_macos_key_event(mods, ModifierPolicy::Physical, KEY_C, true).unwrap();
        assert_eq!(plain_c.cg_flags, 0);
    }
}
