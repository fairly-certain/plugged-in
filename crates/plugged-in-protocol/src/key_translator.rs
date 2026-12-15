//! Pure-Rust stateful client-side keyboard shortcut translator.
//!
//! Runs on the viewer **before** forwarding `KeyDown`/`KeyUp` events (and before
//! `ViewerKeyTracker` records `PIKS` state) so the remote host can stay strictly
//! `ModifierPolicy::Physical` and `PIKS` reconciliation remains authoritative
//! across live profile switches.
//!
//! All hot-path key translations (`on_key`, `send_super_tap`) are 100% safe Rust
//! with zero heap allocations.

use core::fmt;
use core::iter::FusedIterator;
use core::ops::Deref;

use serde::{Deserialize, Serialize};

use crate::hid::{self, HidKey};
use crate::key_state::PressedKeys;

/// Active client-side keyboard translation profile.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KeyboardProfile {
    /// Default macOS viewer -> Linux host mapping.
    ///
    /// Physical `Ctrl` stays `Ctrl` (`SIGINT`, Vim, tmux); `Cmd` translates to
    /// Linux shortcuts (`Ctrl+<key>`, `Home`/`End`, `Alt+Tab` switcher, `Super`
    /// via `Cmd+Space`); `Opt+Arrow/Backspace/Delete` translates to word
    /// navigation/deletion (`Ctrl+...`); `Cmd+Opt+C/V` translates to terminal
    /// copy/paste (`Ctrl+Shift+C/V`).
    #[default]
    MacToLinux,
    /// Like [`KeyboardProfile::MacToLinux`], except plain `Cmd+C` and `Cmd+V`
    /// (without `Shift` or `Alt`) emit `Ctrl+Shift+C` / `Ctrl+Shift+V` for
    /// Linux terminals while physical `Ctrl+C` still emits `SIGINT`.
    MacToLinuxTerminalCopy,
    /// Strict 1:1 physical HID passthrough (gaming / native Linux).
    Physical,
}

/// Single translated remote key transition to emit on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeyAction {
    /// USB HID Usage Page 0x07 scancode (`0..=255`).
    pub hid: HidKey,
    /// `true` for `KeyDown`, `false` for `KeyUp`.
    pub pressed: bool,
}

impl KeyAction {
    /// Construct a `KeyDown` action.
    #[inline]
    pub const fn down(hid: HidKey) -> Self {
        Self { hid, pressed: true }
    }

    /// Construct a `KeyUp` action.
    #[inline]
    pub const fn up(hid: HidKey) -> Self {
        Self {
            hid,
            pressed: false,
        }
    }
}

/// Fixed-capacity, zero-allocation inline buffer of [`KeyAction`] transitions
/// returned by hot-path translator methods (`on_key`, `send_super_tap`).
///
/// Capacity 12 exceeds the mathematical worst case for a single physical key
/// transition (at most 6 managed modifier flips + 1 key transition = 7).
#[derive(Clone, Copy)]
pub struct TranslatedKeys {
    buf: [KeyAction; Self::CAPACITY],
    len: u8,
}

impl TranslatedKeys {
    /// Maximum number of inline actions held without heap allocation.
    pub const CAPACITY: usize = 12;

    /// Empty action buffer.
    pub const EMPTY: Self = Self {
        buf: [KeyAction::up(hid::KEY_NONE); Self::CAPACITY],
        len: 0,
    };

    /// Create an empty `TranslatedKeys` buffer.
    #[inline]
    pub const fn new() -> Self {
        Self::EMPTY
    }

    /// Push a single action into the inline buffer.
    #[inline]
    fn push(&mut self, action: KeyAction) {
        let idx = self.len as usize;
        debug_assert!(idx < Self::CAPACITY, "TranslatedKeys capacity exceeded");
        if idx < Self::CAPACITY {
            self.buf[idx] = action;
            self.len += 1;
        }
    }

    /// View the populated actions as a slice.
    #[inline]
    pub fn as_slice(&self) -> &[KeyAction] {
        &self.buf[..self.len as usize]
    }

    /// Number of emitted actions.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Returns `true` when no actions were emitted.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Iterate over emitted actions by reference.
    #[inline]
    pub fn iter(&self) -> core::slice::Iter<'_, KeyAction> {
        self.as_slice().iter()
    }
}

impl Default for TranslatedKeys {
    #[inline]
    fn default() -> Self {
        Self::EMPTY
    }
}

impl Deref for TranslatedKeys {
    type Target = [KeyAction];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl AsRef<[KeyAction]> for TranslatedKeys {
    #[inline]
    fn as_ref(&self) -> &[KeyAction] {
        self.as_slice()
    }
}

impl PartialEq for TranslatedKeys {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for TranslatedKeys {}

impl PartialEq<[KeyAction]> for TranslatedKeys {
    #[inline]
    fn eq(&self, other: &[KeyAction]) -> bool {
        self.as_slice() == other
    }
}

impl PartialEq<&[KeyAction]> for TranslatedKeys {
    #[inline]
    fn eq(&self, other: &&[KeyAction]) -> bool {
        self.as_slice() == *other
    }
}

impl<const N: usize> PartialEq<[KeyAction; N]> for TranslatedKeys {
    #[inline]
    fn eq(&self, other: &[KeyAction; N]) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl fmt::Debug for TranslatedKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.as_slice()).finish()
    }
}

/// By-value iterator over [`TranslatedKeys`].
#[derive(Clone, Debug)]
pub struct TranslatedKeysIter {
    buf: [KeyAction; TranslatedKeys::CAPACITY],
    idx: u8,
    len: u8,
}

impl Iterator for TranslatedKeysIter {
    type Item = KeyAction;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.idx < self.len {
            let item = self.buf[self.idx as usize];
            self.idx += 1;
            Some(item)
        } else {
            None
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let rem = (self.len - self.idx) as usize;
        (rem, Some(rem))
    }
}

impl ExactSizeIterator for TranslatedKeysIter {}
impl FusedIterator for TranslatedKeysIter {}

impl IntoIterator for TranslatedKeys {
    type Item = KeyAction;
    type IntoIter = TranslatedKeysIter;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        TranslatedKeysIter {
            buf: self.buf,
            idx: 0,
            len: self.len,
        }
    }
}

impl<'a> IntoIterator for &'a TranslatedKeys {
    type Item = &'a KeyAction;
    type IntoIter = core::slice::Iter<'a, KeyAction>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

// Modifier bitmask helpers covering the 6 managed non-GUI HID modifiers
// (`0xE0..=0xE2`, `0xE4..=0xE6`).
const MOD_LEFT_CTRL: u8 = 1 << 0;
const MOD_LEFT_SHIFT: u8 = 1 << 1;
const MOD_LEFT_ALT: u8 = 1 << 2;
const MOD_RIGHT_CTRL: u8 = 1 << 4;
const MOD_RIGHT_SHIFT: u8 = 1 << 5;
const MOD_RIGHT_ALT: u8 = 1 << 6;
const MOD_BOTH_ALT: u8 = MOD_LEFT_ALT | MOD_RIGHT_ALT;

/// Ordered list of the 6 managed non-GUI modifier HID codes and their bitmasks.
const MANAGED_MODIFIERS: [(HidKey, u8); 6] = [
    (hid::KEY_LEFT_CTRL, MOD_LEFT_CTRL),
    (hid::KEY_RIGHT_CTRL, MOD_RIGHT_CTRL),
    (hid::KEY_LEFT_SHIFT, MOD_LEFT_SHIFT),
    (hid::KEY_RIGHT_SHIFT, MOD_RIGHT_SHIFT),
    (hid::KEY_LEFT_ALT, MOD_LEFT_ALT),
    (hid::KEY_RIGHT_ALT, MOD_RIGHT_ALT),
];

#[inline]
const fn is_hid_modifier(hid: HidKey) -> bool {
    hid >= hid::KEY_LEFT_CTRL && hid <= hid::KEY_RIGHT_GUI
}

#[inline]
const fn is_cmd_key(hid: HidKey) -> bool {
    hid == hid::KEY_LEFT_GUI || hid == hid::KEY_RIGHT_GUI
}

#[inline]
const fn managed_mod_bit(hid: HidKey) -> u8 {
    match hid {
        hid::KEY_LEFT_CTRL => MOD_LEFT_CTRL,
        hid::KEY_LEFT_SHIFT => MOD_LEFT_SHIFT,
        hid::KEY_LEFT_ALT => MOD_LEFT_ALT,
        hid::KEY_RIGHT_CTRL => MOD_RIGHT_CTRL,
        hid::KEY_RIGHT_SHIFT => MOD_RIGHT_SHIFT,
        hid::KEY_RIGHT_ALT => MOD_RIGHT_ALT,
        _ => 0,
    }
}

/// Active virtual modifier role currently owned by a held physical `Cmd` key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum CmdMode {
    /// `Cmd` is not held, bare `Cmd` has not triggered a chord yet, or a chord
    /// (`Cmd+Left/Right`, `Cmd+Space`) intentionally cleared virtual `Ctrl`/`Alt`.
    #[default]
    Pending,
    /// `Cmd` holds virtual `LeftCtrl` (`Cmd+C`, `Cmd+Up`, `Cmd+Q`, etc.).
    VirtualCtrl,
    /// `Cmd` holds virtual `LeftAlt` for window switching (`Cmd+Tab`, ``Cmd+` ``).
    AltSwitcher,
}

/// Per-physical-key latch record indexed by physical HID scancode (`0..=255`).
///
/// Guarantees releasing physical key `P` always undoes the exact translated
/// target key and any virtual modifier override acquired when `P` was pressed,
/// regardless of release order or mid-hold profile switches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LatchedKey {
    /// Emitted key target (either 1:1 passthrough or remapped chord target),
    /// plus optional temporary virtual modifier overrides while held.
    Key {
        target: HidKey,
        /// Managed virtual modifiers asserted while this key is held
        /// (e.g. `LeftCtrl` for `Opt+Arrow`, `LeftShift` for terminal copy/paste).
        assert_mods: u8,
        /// Managed physical modifiers suppressed while this key is held
        /// (e.g. `LeftAlt | RightAlt` for `Opt+Arrow` or `Cmd+Opt+C/V`).
        suppress_mods: u8,
        /// When `true`, `assert_mods` is owned by `Cmd` and cleared immediately
        /// if `Cmd` releases before this key releases.
        cmd_owned_assert: bool,
    },
    /// Physical `Ctrl`, `Shift`, or `Alt` key in `MacToLinux*` mode.
    PhysicalMod(HidKey),
    /// Physical `LeftGui` or `RightGui` in `MacToLinux*` mode (drives `CmdMode`).
    MacCmd,
}

/// Pure-Rust stateful client-side keyboard shortcut translator.
///
/// Enforces two strict invariants across every transition:
/// 1. **Exact virtual state tracking:** every emitted `KeyAction::down(k)` sets
///    `k` in `virtual_held`, every emitted `KeyAction::up(k)` clears `k` in
///    `virtual_held`, and duplicate downs or orphan ups are never emitted.
/// 2. **Zero stuck keys:** once all held physical keys have been released (in
///    any order, even across mid-hold `set_profile` switches), `virtual_held`
///    is guaranteed empty.
#[derive(Clone, Debug)]
pub struct KeyTranslator {
    profile: KeyboardProfile,
    physical_held: PressedKeys,
    virtual_held: PressedKeys,
    origin_latch: [Option<LatchedKey>; 256],
    /// Reference counts for non-managed emitted targets (handles overlapping
    /// physical keys mapping to the same target, e.g. `Cmd+Left` + `Cmd+Up` -> `Home`).
    target_refs: [u8; 256],
    cmd_mode: CmdMode,
}

impl Default for KeyTranslator {
    #[inline]
    fn default() -> Self {
        Self::new(KeyboardProfile::default())
    }
}

impl KeyTranslator {
    /// Construct a new translator with the requested [`KeyboardProfile`].
    pub const fn new(profile: KeyboardProfile) -> Self {
        Self {
            profile,
            physical_held: PressedKeys::EMPTY,
            virtual_held: PressedKeys::EMPTY,
            origin_latch: [None; 256],
            target_refs: [0; 256],
            cmd_mode: CmdMode::Pending,
        }
    }

    /// Return the currently active [`KeyboardProfile`].
    #[inline]
    pub const fn profile(&self) -> KeyboardProfile {
        self.profile
    }

    /// Return the exact set of translated remote HID keys currently held down.
    #[inline]
    pub const fn virtual_held(&self) -> &PressedKeys {
        &self.virtual_held
    }

    /// Return the exact set of physical HID keys currently held down.
    #[inline]
    pub const fn physical_held(&self) -> &PressedKeys {
        &self.physical_held
    }

    /// Translate a physical HID key press (`pressed == true`) or release
    /// (`pressed == false`) into zero or more remote [`KeyAction`] events.
    ///
    /// Zero heap allocations. Duplicate physical presses (auto-repeat) and
    /// releases for unheld physical keys return an empty [`TranslatedKeys`].
    pub fn on_key(&mut self, hid: HidKey, pressed: bool) -> TranslatedKeys {
        let mut out = TranslatedKeys::EMPTY;
        if hid == hid::KEY_NONE {
            return out;
        }

        if pressed {
            if !self.physical_held.insert(hid) {
                return out;
            }
            self.handle_key_down(hid, &mut out);
        } else {
            if !self.physical_held.remove(hid) {
                return out;
            }
            self.handle_key_up(hid, &mut out);
        }

        out
    }

    /// Emit a single `LeftGui` (`Super`) tap (`KeyDown` + `KeyUp`) for the
    /// toolbar "Activities (`Super`)" button when `LeftGui` is not already held.
    ///
    /// Zero heap allocations.
    pub fn send_super_tap(&mut self) -> TranslatedKeys {
        let mut out = TranslatedKeys::EMPTY;
        if !self.virtual_held.contains(hid::KEY_LEFT_GUI) {
            self.emit_down(&mut out, hid::KEY_LEFT_GUI);
            self.emit_up(&mut out, hid::KEY_LEFT_GUI);
        }
        out
    }

    /// Switch to `next` [`KeyboardProfile`].
    ///
    /// When `next != self.profile`, emits `KeyUp` for every key currently held
    /// in `virtual_held` (non-modifiers first, then modifiers), clears all
    /// latches and virtual modifier state, and activates `next`. Currently held
    /// physical keys remain tracked in `physical_held` so releasing them later
    /// emits nothing and cannot leave stuck keys or orphan releases.
    pub fn set_profile(&mut self, next: KeyboardProfile) -> Vec<KeyAction> {
        if next == self.profile {
            return Vec::new();
        }

        let mut releases = Vec::with_capacity(self.virtual_held.count() as usize);
        let held = self.virtual_held;
        held.for_each_set(|k| {
            if !is_hid_modifier(k) {
                releases.push(KeyAction::up(k));
            }
        });
        held.for_each_set(|k| {
            if is_hid_modifier(k) {
                releases.push(KeyAction::up(k));
            }
        });

        self.virtual_held.clear();
        self.origin_latch = [None; 256];
        self.target_refs = [0; 256];
        self.cmd_mode = CmdMode::Pending;
        self.profile = next;
        releases
    }

    /// Clear all internal held/latched state while preserving [`Self::profile`].
    ///
    /// Call immediately after emitting a wire `ReleaseAll` (e.g. on disconnect,
    /// focus loss, or capture release).
    pub fn reset(&mut self) {
        self.physical_held.clear();
        self.virtual_held.clear();
        self.origin_latch = [None; 256];
        self.target_refs = [0; 256];
        self.cmd_mode = CmdMode::Pending;
    }

    #[inline]
    fn emit_down(&mut self, out: &mut TranslatedKeys, hid: HidKey) {
        if self.virtual_held.insert(hid) {
            out.push(KeyAction::down(hid));
        }
    }

    #[inline]
    fn emit_up(&mut self, out: &mut TranslatedKeys, hid: HidKey) {
        if self.virtual_held.remove(hid) {
            out.push(KeyAction::up(hid));
        }
    }

    #[inline]
    fn press_target(&mut self, out: &mut TranslatedKeys, target: HidKey) {
        let idx = target as usize;
        let prev = self.target_refs[idx];
        self.target_refs[idx] = prev.saturating_add(1);
        if prev == 0 {
            self.emit_down(out, target);
        }
    }

    #[inline]
    fn release_target(&mut self, out: &mut TranslatedKeys, target: HidKey) {
        let idx = target as usize;
        let next = self.target_refs[idx].saturating_sub(1);
        self.target_refs[idx] = next;
        if next == 0 {
            self.emit_up(out, target);
        }
    }

    #[inline]
    fn is_cmd_active(&self) -> bool {
        matches!(
            self.origin_latch[hid::KEY_LEFT_GUI as usize],
            Some(LatchedKey::MacCmd)
        ) || matches!(
            self.origin_latch[hid::KEY_RIGHT_GUI as usize],
            Some(LatchedKey::MacCmd)
        )
    }

    #[inline]
    fn is_shift_active(&self) -> bool {
        matches!(
            self.origin_latch[hid::KEY_LEFT_SHIFT as usize],
            Some(LatchedKey::PhysicalMod(_))
        ) || matches!(
            self.origin_latch[hid::KEY_RIGHT_SHIFT as usize],
            Some(LatchedKey::PhysicalMod(_))
        )
    }

    #[inline]
    fn is_alt_active(&self) -> bool {
        matches!(
            self.origin_latch[hid::KEY_LEFT_ALT as usize],
            Some(LatchedKey::PhysicalMod(_))
        ) || matches!(
            self.origin_latch[hid::KEY_RIGHT_ALT as usize],
            Some(LatchedKey::PhysicalMod(_))
        )
    }

    /// Compute the desired bitmask of the 6 managed non-GUI modifiers from the
    /// currently active latches and `CmdMode`.
    fn desired_modifiers(&self) -> u8 {
        let mut phys_mods = 0u8;
        let mut key_assert = 0u8;
        let mut key_suppress = 0u8;

        for slot in &self.origin_latch {
            match *slot {
                Some(LatchedKey::PhysicalMod(hid)) => {
                    phys_mods |= managed_mod_bit(hid);
                }
                Some(LatchedKey::Key {
                    assert_mods,
                    suppress_mods,
                    ..
                }) => {
                    key_assert |= assert_mods;
                    key_suppress |= suppress_mods;
                }
                Some(LatchedKey::MacCmd) | None => {}
            }
        }

        let cmd_assert = if self.is_cmd_active() {
            match self.cmd_mode {
                CmdMode::Pending => 0,
                CmdMode::VirtualCtrl => MOD_LEFT_CTRL,
                CmdMode::AltSwitcher => MOD_LEFT_ALT,
            }
        } else {
            0
        };

        // Physical Alt may be suppressed temporarily by Opt+Arrow/Backspace/Delete
        // or Cmd+Opt+C/V; physical Ctrl and physical Shift are never suppressed.
        let active_phys = phys_mods & !key_suppress;
        active_phys | cmd_assert | key_assert
    }

    /// Synchronise the 6 managed virtual modifiers with [`Self::desired_modifiers`],
    /// always emitting releases before presses to avoid transient conflicting chords.
    fn sync_modifiers(&mut self, out: &mut TranslatedKeys) {
        let desired = self.desired_modifiers();

        for (hid, bit) in MANAGED_MODIFIERS {
            if (desired & bit) == 0 && self.virtual_held.contains(hid) {
                self.emit_up(out, hid);
            }
        }
        for (hid, bit) in MANAGED_MODIFIERS {
            if (desired & bit) != 0 && !self.virtual_held.contains(hid) {
                self.emit_down(out, hid);
            }
        }
    }

    fn handle_key_down(&mut self, hid: HidKey, out: &mut TranslatedKeys) {
        if self.profile == KeyboardProfile::Physical {
            self.origin_latch[hid as usize] = Some(LatchedKey::Key {
                target: hid,
                assert_mods: 0,
                suppress_mods: 0,
                cmd_owned_assert: false,
            });
            self.press_target(out, hid);
            return;
        }

        // MacToLinux / MacToLinuxTerminalCopy modifier handling.
        if is_cmd_key(hid) {
            self.origin_latch[hid as usize] = Some(LatchedKey::MacCmd);
            // Bare Cmd press emits zero remote events.
            return;
        }
        if is_hid_modifier(hid) {
            self.origin_latch[hid as usize] = Some(LatchedKey::PhysicalMod(hid));
            self.sync_modifiers(out);
            return;
        }

        // Non-modifier key press in MacToLinux / MacToLinuxTerminalCopy.
        if self.is_cmd_active() {
            self.handle_cmd_chord_down(hid, out);
        } else if self.is_alt_active()
            && matches!(
                hid,
                hid::KEY_LEFT_ARROW
                    | hid::KEY_RIGHT_ARROW
                    | hid::KEY_BACKSPACE
                    | hid::KEY_DELETE
            )
        {
            self.origin_latch[hid as usize] = Some(LatchedKey::Key {
                target: hid,
                assert_mods: MOD_LEFT_CTRL,
                suppress_mods: MOD_BOTH_ALT,
                cmd_owned_assert: false,
            });
            self.sync_modifiers(out);
            self.press_target(out, hid);
        } else {
            self.origin_latch[hid as usize] = Some(LatchedKey::Key {
                target: hid,
                assert_mods: 0,
                suppress_mods: 0,
                cmd_owned_assert: false,
            });
            self.press_target(out, hid);
        }
    }

    fn handle_cmd_chord_down(&mut self, hid: HidKey, out: &mut TranslatedKeys) {
        let shift = self.is_shift_active();
        let alt = self.is_alt_active();

        match hid {
            // 1. Cmd + Tab / Cmd + ` -> latched Alt + Tab / Alt + ` switcher.
            hid::KEY_TAB | hid::KEY_GRAVE => {
                self.cmd_mode = CmdMode::AltSwitcher;
                self.origin_latch[hid as usize] = Some(LatchedKey::Key {
                    target: hid,
                    assert_mods: 0,
                    suppress_mods: 0,
                    cmd_owned_assert: false,
                });
                self.sync_modifiers(out);
                self.press_target(out, hid);
            }

            // 2. Cmd + Space -> LeftGui (Super) tap without sending Space.
            hid::KEY_SPACE => {
                self.cmd_mode = CmdMode::Pending;
                self.origin_latch[hid as usize] = Some(LatchedKey::Key {
                    target: hid::KEY_LEFT_GUI,
                    assert_mods: 0,
                    suppress_mods: 0,
                    cmd_owned_assert: false,
                });
                self.sync_modifiers(out);
                self.press_target(out, hid::KEY_LEFT_GUI);
            }

            // 3. Cmd + Left / Right -> temporarily lift virtual LeftCtrl and emit Home / End.
            hid::KEY_LEFT_ARROW | hid::KEY_RIGHT_ARROW => {
                let target = if hid == hid::KEY_LEFT_ARROW {
                    hid::KEY_HOME
                } else {
                    hid::KEY_END
                };
                self.cmd_mode = CmdMode::Pending;
                self.origin_latch[hid as usize] = Some(LatchedKey::Key {
                    target,
                    assert_mods: 0,
                    suppress_mods: 0,
                    cmd_owned_assert: false,
                });
                self.sync_modifiers(out);
                self.press_target(out, target);
            }

            // 4. Cmd + Up / Down -> Ctrl + Home / End.
            hid::KEY_UP_ARROW | hid::KEY_DOWN_ARROW => {
                let target = if hid == hid::KEY_UP_ARROW {
                    hid::KEY_HOME
                } else {
                    hid::KEY_END
                };
                self.cmd_mode = CmdMode::VirtualCtrl;
                self.origin_latch[hid as usize] = Some(LatchedKey::Key {
                    target,
                    assert_mods: 0,
                    suppress_mods: 0,
                    cmd_owned_assert: false,
                });
                self.sync_modifiers(out);
                self.press_target(out, target);
            }

            // 5. Terminal copy/paste chords:
            //    - Cmd + Opt + C/V (when !Shift): lift Alt, assert Ctrl + Shift, emit C/V.
            //    - MacToLinuxTerminalCopy plain Cmd + C/V (when !Shift && !Alt):
            //      assert Ctrl + Shift, emit C/V.
            hid::KEY_C | hid::KEY_V if alt && !shift => {
                self.cmd_mode = CmdMode::VirtualCtrl;
                self.origin_latch[hid as usize] = Some(LatchedKey::Key {
                    target: hid,
                    assert_mods: MOD_LEFT_SHIFT,
                    suppress_mods: MOD_BOTH_ALT,
                    cmd_owned_assert: true,
                });
                self.sync_modifiers(out);
                self.press_target(out, hid);
            }
            hid::KEY_C | hid::KEY_V
                if self.profile == KeyboardProfile::MacToLinuxTerminalCopy && !shift && !alt =>
            {
                self.cmd_mode = CmdMode::VirtualCtrl;
                self.origin_latch[hid as usize] = Some(LatchedKey::Key {
                    target: hid,
                    assert_mods: MOD_LEFT_SHIFT,
                    suppress_mods: 0,
                    cmd_owned_assert: true,
                });
                self.sync_modifiers(out);
                self.press_target(out, hid);
            }

            // 6. All other Cmd + <key> -> Ctrl + <key> (preserving Shift and Alt).
            _ => {
                self.cmd_mode = CmdMode::VirtualCtrl;
                self.origin_latch[hid as usize] = Some(LatchedKey::Key {
                    target: hid,
                    assert_mods: 0,
                    suppress_mods: 0,
                    cmd_owned_assert: false,
                });
                self.sync_modifiers(out);
                self.press_target(out, hid);
            }
        }
    }

    fn handle_key_up(&mut self, hid: HidKey, out: &mut TranslatedKeys) {
        let Some(latched) = self.origin_latch[hid as usize].take() else {
            return;
        };

        if self.profile == KeyboardProfile::Physical {
            if let LatchedKey::Key { target, .. } = latched {
                self.release_target(out, target);
            }
            return;
        }

        match latched {
            LatchedKey::Key { target, .. } => {
                // Always release the key BEFORE restoring/dropping modifiers.
                self.release_target(out, target);
                self.sync_modifiers(out);
            }
            LatchedKey::PhysicalMod(_) => {
                self.sync_modifiers(out);
            }
            LatchedKey::MacCmd => {
                if !self.is_cmd_active() {
                    self.cmd_mode = CmdMode::Pending;
                    // Drop any Cmd-owned virtual modifier assertions (e.g. virtual
                    // LeftShift from Cmd+Opt+C or TerminalCopy Cmd+C) while keeping
                    // any still-held non-modifier keys latched to their targets.
                    for slot in &mut self.origin_latch {
                        if let Some(LatchedKey::Key {
                            assert_mods,
                            cmd_owned_assert,
                            ..
                        }) = slot
                            && *cmd_owned_assert
                        {
                            *assert_mods = 0;
                            *cmd_owned_assert = false;
                        }
                    }
                    self.sync_modifiers(out);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apply_and_verify(
        tr: &mut KeyTranslator,
        mirror: &mut PressedKeys,
        hid: HidKey,
        pressed: bool,
    ) -> TranslatedKeys {
        let actions = tr.on_key(hid, pressed);
        for action in &actions {
            if action.pressed {
                assert!(
                    mirror.insert(action.hid),
                    "duplicate KeyDown emitted for hid 0x{:02X} (profile={:?})",
                    action.hid,
                    tr.profile()
                );
            } else {
                assert!(
                    mirror.remove(action.hid),
                    "orphan KeyUp emitted for hid 0x{:02X} (profile={:?})",
                    action.hid,
                    tr.profile()
                );
            }
        }
        assert_eq!(
            *mirror,
            *tr.virtual_held(),
            "mirror diverged from translator.virtual_held()"
        );
        actions
    }

    fn switch_and_verify(
        tr: &mut KeyTranslator,
        mirror: &mut PressedKeys,
        next: KeyboardProfile,
    ) -> Vec<KeyAction> {
        let actions = tr.set_profile(next);
        for &action in &actions {
            assert!(
                !action.pressed,
                "set_profile must only emit KeyUp actions, got {action:?}"
            );
            assert!(
                mirror.remove(action.hid),
                "orphan KeyUp from set_profile for hid 0x{:02X}",
                action.hid
            );
        }
        assert_eq!(*mirror, *tr.virtual_held());
        actions
    }

    #[test]
    fn bare_cmd_tap_emits_nothing() {
        let mut tr = KeyTranslator::new(KeyboardProfile::MacToLinux);
        let mut mirror = PressedKeys::EMPTY;

        assert!(apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_GUI, true).is_empty());
        assert!(apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_GUI, false).is_empty());
        assert!(apply_and_verify(&mut tr, &mut mirror, hid::KEY_RIGHT_GUI, true).is_empty());
        assert!(apply_and_verify(&mut tr, &mut mirror, hid::KEY_RIGHT_GUI, false).is_empty());
        assert!(mirror.is_empty());
    }

    #[test]
    fn cmd_basic_chords_c_v_x_z_shift_z_q() {
        let mut tr = KeyTranslator::new(KeyboardProfile::MacToLinux);
        let mut mirror = PressedKeys::EMPTY;

        for key in [hid::KEY_C, hid::KEY_V, hid::KEY_X, hid::KEY_Z, hid::KEY_Q] {
            assert!(apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_GUI, true).is_empty());
            assert_eq!(
                apply_and_verify(&mut tr, &mut mirror, key, true),
                [KeyAction::down(hid::KEY_LEFT_CTRL), KeyAction::down(key)]
            );
            assert_eq!(
                apply_and_verify(&mut tr, &mut mirror, key, false),
                [KeyAction::up(key)]
            );
            assert_eq!(
                apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_GUI, false),
                [KeyAction::up(hid::KEY_LEFT_CTRL)]
            );
            assert!(mirror.is_empty());
        }

        // Cmd + Shift + Z -> Ctrl + Shift + Z
        assert!(apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_GUI, true).is_empty());
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_SHIFT, true),
            [KeyAction::down(hid::KEY_LEFT_SHIFT)]
        );
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_Z, true),
            [
                KeyAction::down(hid::KEY_LEFT_CTRL),
                KeyAction::down(hid::KEY_Z)
            ]
        );
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_Z, false),
            [KeyAction::up(hid::KEY_Z)]
        );
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_SHIFT, false),
            [KeyAction::up(hid::KEY_LEFT_SHIFT)]
        );
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_GUI, false),
            [KeyAction::up(hid::KEY_LEFT_CTRL)]
        );
        assert!(mirror.is_empty());
    }

    #[test]
    fn physical_ctrl_c_stays_sigint_in_both_mac_profiles() {
        for profile in [
            KeyboardProfile::MacToLinux,
            KeyboardProfile::MacToLinuxTerminalCopy,
        ] {
            let mut tr = KeyTranslator::new(profile);
            let mut mirror = PressedKeys::EMPTY;

            assert_eq!(
                apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_CTRL, true),
                [KeyAction::down(hid::KEY_LEFT_CTRL)]
            );
            assert_eq!(
                apply_and_verify(&mut tr, &mut mirror, hid::KEY_C, true),
                [KeyAction::down(hid::KEY_C)]
            );
            assert_eq!(
                apply_and_verify(&mut tr, &mut mirror, hid::KEY_C, false),
                [KeyAction::up(hid::KEY_C)]
            );
            assert_eq!(
                apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_CTRL, false),
                [KeyAction::up(hid::KEY_LEFT_CTRL)]
            );
            assert!(mirror.is_empty());
        }
    }

    #[test]
    fn terminal_copy_paste_chords_mac_to_linux_and_terminal_copy_mode() {
        // MacToLinux: Cmd + Opt + C / V -> Ctrl + Shift + C / V (lifting Alt cleanly)
        let mut tr = KeyTranslator::new(KeyboardProfile::MacToLinux);
        let mut mirror = PressedKeys::EMPTY;

        for key in [hid::KEY_C, hid::KEY_V] {
            assert!(apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_GUI, true).is_empty());
            assert_eq!(
                apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_ALT, true),
                [KeyAction::down(hid::KEY_LEFT_ALT)]
            );
            assert_eq!(
                apply_and_verify(&mut tr, &mut mirror, key, true),
                [
                    KeyAction::up(hid::KEY_LEFT_ALT),
                    KeyAction::down(hid::KEY_LEFT_CTRL),
                    KeyAction::down(hid::KEY_LEFT_SHIFT),
                    KeyAction::down(key),
                ]
            );
            assert_eq!(
                apply_and_verify(&mut tr, &mut mirror, key, false),
                [
                    KeyAction::up(key),
                    KeyAction::up(hid::KEY_LEFT_SHIFT),
                    KeyAction::down(hid::KEY_LEFT_ALT),
                ]
            );
            assert_eq!(
                apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_ALT, false),
                [KeyAction::up(hid::KEY_LEFT_ALT)]
            );
            assert_eq!(
                apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_GUI, false),
                [KeyAction::up(hid::KEY_LEFT_CTRL)]
            );
            assert!(mirror.is_empty());
        }

        // MacToLinuxTerminalCopy: plain Cmd + C / V -> Ctrl + Shift + C / V,
        // and follow-up Cmd + F while Cmd stays held drops Shift cleanly.
        let mut tr = KeyTranslator::new(KeyboardProfile::MacToLinuxTerminalCopy);
        let mut mirror = PressedKeys::EMPTY;

        assert!(apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_GUI, true).is_empty());
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_C, true),
            [
                KeyAction::down(hid::KEY_LEFT_CTRL),
                KeyAction::down(hid::KEY_LEFT_SHIFT),
                KeyAction::down(hid::KEY_C),
            ]
        );
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_C, false),
            [
                KeyAction::up(hid::KEY_C),
                KeyAction::up(hid::KEY_LEFT_SHIFT),
            ]
        );
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_V, true),
            [
                KeyAction::down(hid::KEY_LEFT_SHIFT),
                KeyAction::down(hid::KEY_V),
            ]
        );
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_V, false),
            [
                KeyAction::up(hid::KEY_V),
                KeyAction::up(hid::KEY_LEFT_SHIFT),
            ]
        );
        // Follow-up Cmd + F without releasing Cmd must be plain Ctrl + F (no Shift!).
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_F, true),
            [KeyAction::down(hid::KEY_F)]
        );
        assert!(!mirror.contains(hid::KEY_LEFT_SHIFT));
        assert!(mirror.contains(hid::KEY_LEFT_CTRL));
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_F, false),
            [KeyAction::up(hid::KEY_F)]
        );
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_GUI, false),
            [KeyAction::up(hid::KEY_LEFT_CTRL)]
        );
        assert!(mirror.is_empty());
    }

    #[test]
    fn shift_cmd_left_followed_by_cmd_c_and_reverse_order() {
        let mut tr = KeyTranslator::new(KeyboardProfile::MacToLinux);
        let mut mirror = PressedKeys::EMPTY;

        // Shift + Cmd + Left -> Shift + Home (no LeftCtrl), then Cmd + C without releasing Cmd.
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_SHIFT, true),
            [KeyAction::down(hid::KEY_LEFT_SHIFT)]
        );
        assert!(apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_GUI, true).is_empty());
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_ARROW, true),
            [KeyAction::down(hid::KEY_HOME)]
        );
        assert!(!mirror.contains(hid::KEY_LEFT_CTRL));
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_ARROW, false),
            [KeyAction::up(hid::KEY_HOME)]
        );
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_SHIFT, false),
            [KeyAction::up(hid::KEY_LEFT_SHIFT)]
        );
        // Immediately press C while Cmd is still held -> re-asserts LeftCtrl!
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_C, true),
            [
                KeyAction::down(hid::KEY_LEFT_CTRL),
                KeyAction::down(hid::KEY_C),
            ]
        );
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_C, false),
            [KeyAction::up(hid::KEY_C)]
        );
        // Now Cmd + Right while Cmd is STILL held -> temporarily lifts virtual LeftCtrl!
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_RIGHT_ARROW, true),
            [
                KeyAction::up(hid::KEY_LEFT_CTRL),
                KeyAction::down(hid::KEY_END),
            ]
        );
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_RIGHT_ARROW, false),
            [KeyAction::up(hid::KEY_END)]
        );
        // Follow-up Cmd + V re-asserts LeftCtrl again!
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_V, true),
            [
                KeyAction::down(hid::KEY_LEFT_CTRL),
                KeyAction::down(hid::KEY_V),
            ]
        );
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_V, false),
            [KeyAction::up(hid::KEY_V)]
        );
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_GUI, false),
            [KeyAction::up(hid::KEY_LEFT_CTRL)]
        );
        assert!(mirror.is_empty());
    }

    #[test]
    fn cmd_left_never_lifts_physical_left_ctrl() {
        let mut tr = KeyTranslator::new(KeyboardProfile::MacToLinux);
        let mut mirror = PressedKeys::EMPTY;

        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_CTRL, true),
            [KeyAction::down(hid::KEY_LEFT_CTRL)]
        );
        assert!(apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_GUI, true).is_empty());
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_ARROW, true),
            [KeyAction::down(hid::KEY_HOME)]
        );
        assert!(mirror.contains(hid::KEY_LEFT_CTRL));
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_ARROW, false),
            [KeyAction::up(hid::KEY_HOME)]
        );
        assert!(apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_GUI, false).is_empty());
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_CTRL, false),
            [KeyAction::up(hid::KEY_LEFT_CTRL)]
        );
        assert!(mirror.is_empty());
    }

    #[test]
    fn cmd_up_down_map_to_ctrl_home_end() {
        let mut tr = KeyTranslator::new(KeyboardProfile::MacToLinux);
        let mut mirror = PressedKeys::EMPTY;

        assert!(apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_GUI, true).is_empty());
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_UP_ARROW, true),
            [
                KeyAction::down(hid::KEY_LEFT_CTRL),
                KeyAction::down(hid::KEY_HOME),
            ]
        );
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_UP_ARROW, false),
            [KeyAction::up(hid::KEY_HOME)]
        );
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_DOWN_ARROW, true),
            [KeyAction::down(hid::KEY_END)]
        );
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_DOWN_ARROW, false),
            [KeyAction::up(hid::KEY_END)]
        );
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_GUI, false),
            [KeyAction::up(hid::KEY_LEFT_CTRL)]
        );
        assert!(mirror.is_empty());
    }

    #[test]
    fn multi_tap_cmd_tab_and_grave_keep_left_alt_held_until_cmd_up() {
        let mut tr = KeyTranslator::new(KeyboardProfile::MacToLinux);
        let mut mirror = PressedKeys::EMPTY;

        assert!(apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_GUI, true).is_empty());
        // First Tab asserts LeftAlt.
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_TAB, true),
            [
                KeyAction::down(hid::KEY_LEFT_ALT),
                KeyAction::down(hid::KEY_TAB),
            ]
        );
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_TAB, false),
            [KeyAction::up(hid::KEY_TAB)]
        );
        assert!(mirror.contains(hid::KEY_LEFT_ALT));

        // Second Tab keeps LeftAlt held without re-emitting it.
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_TAB, true),
            [KeyAction::down(hid::KEY_TAB)]
        );
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_TAB, false),
            [KeyAction::up(hid::KEY_TAB)]
        );

        // Switching to Cmd + ` in the same hold keeps LeftAlt held.
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_GRAVE, true),
            [KeyAction::down(hid::KEY_GRAVE)]
        );
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_GRAVE, false),
            [KeyAction::up(hid::KEY_GRAVE)]
        );

        // Releasing Cmd releases LeftAlt.
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_GUI, false),
            [KeyAction::up(hid::KEY_LEFT_ALT)]
        );
        assert!(mirror.is_empty());
    }

    #[test]
    fn cmd_tab_keeps_left_alt_down_if_physical_left_alt_also_held() {
        let mut tr = KeyTranslator::new(KeyboardProfile::MacToLinux);
        let mut mirror = PressedKeys::EMPTY;

        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_ALT, true),
            [KeyAction::down(hid::KEY_LEFT_ALT)]
        );
        assert!(apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_GUI, true).is_empty());
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_TAB, true),
            [KeyAction::down(hid::KEY_TAB)]
        );
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_TAB, false),
            [KeyAction::up(hid::KEY_TAB)]
        );
        assert!(apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_GUI, false).is_empty());
        assert!(mirror.contains(hid::KEY_LEFT_ALT));
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_ALT, false),
            [KeyAction::up(hid::KEY_LEFT_ALT)]
        );
        assert!(mirror.is_empty());
    }

    #[test]
    fn cmd_space_taps_left_gui_without_space() {
        let mut tr = KeyTranslator::new(KeyboardProfile::MacToLinux);
        let mut mirror = PressedKeys::EMPTY;

        assert!(apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_GUI, true).is_empty());
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_SPACE, true),
            [KeyAction::down(hid::KEY_LEFT_GUI)]
        );
        assert!(!mirror.contains(hid::KEY_SPACE));
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_SPACE, false),
            [KeyAction::up(hid::KEY_LEFT_GUI)]
        );
        assert!(apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_GUI, false).is_empty());
        assert!(mirror.is_empty());

        // Toolbar Activities (Super) helper.
        assert_eq!(
            tr.send_super_tap(),
            [
                KeyAction::down(hid::KEY_LEFT_GUI),
                KeyAction::up(hid::KEY_LEFT_GUI),
            ]
        );
        assert!(tr.virtual_held().is_empty());
    }

    #[test]
    fn opt_word_navigation_and_deletion() {
        let mut tr = KeyTranslator::new(KeyboardProfile::MacToLinux);
        let mut mirror = PressedKeys::EMPTY;

        for key in [
            hid::KEY_LEFT_ARROW,
            hid::KEY_RIGHT_ARROW,
            hid::KEY_BACKSPACE,
            hid::KEY_DELETE,
        ] {
            assert_eq!(
                apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_ALT, true),
                [KeyAction::down(hid::KEY_LEFT_ALT)]
            );
            assert_eq!(
                apply_and_verify(&mut tr, &mut mirror, key, true),
                [
                    KeyAction::up(hid::KEY_LEFT_ALT),
                    KeyAction::down(hid::KEY_LEFT_CTRL),
                    KeyAction::down(key),
                ]
            );
            assert_eq!(
                apply_and_verify(&mut tr, &mut mirror, key, false),
                [
                    KeyAction::up(key),
                    KeyAction::up(hid::KEY_LEFT_CTRL),
                    KeyAction::down(hid::KEY_LEFT_ALT),
                ]
            );
            assert_eq!(
                apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_ALT, false),
                [KeyAction::up(hid::KEY_LEFT_ALT)]
            );
            assert!(mirror.is_empty());
        }

        // Shift + Opt + LeftArrow preserves Shift for word selection.
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_SHIFT, true),
            [KeyAction::down(hid::KEY_LEFT_SHIFT)]
        );
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_ALT, true),
            [KeyAction::down(hid::KEY_LEFT_ALT)]
        );
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_ARROW, true),
            [
                KeyAction::up(hid::KEY_LEFT_ALT),
                KeyAction::down(hid::KEY_LEFT_CTRL),
                KeyAction::down(hid::KEY_LEFT_ARROW),
            ]
        );
        assert!(mirror.contains(hid::KEY_LEFT_SHIFT));
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_ARROW, false),
            [
                KeyAction::up(hid::KEY_LEFT_ARROW),
                KeyAction::up(hid::KEY_LEFT_CTRL),
                KeyAction::down(hid::KEY_LEFT_ALT),
            ]
        );
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_ALT, false),
            [KeyAction::up(hid::KEY_LEFT_ALT)]
        );
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_SHIFT, false),
            [KeyAction::up(hid::KEY_LEFT_SHIFT)]
        );
        assert!(mirror.is_empty());
    }

    #[test]
    fn physical_mode_is_strict_one_to_one() {
        let mut tr = KeyTranslator::new(KeyboardProfile::Physical);
        let mut mirror = PressedKeys::EMPTY;

        for key in [
            hid::KEY_LEFT_GUI,
            hid::KEY_LEFT_ALT,
            hid::KEY_LEFT_CTRL,
            hid::KEY_LEFT_SHIFT,
            hid::KEY_C,
            hid::KEY_TAB,
            hid::KEY_SPACE,
            hid::KEY_LEFT_ARROW,
        ] {
            assert_eq!(
                apply_and_verify(&mut tr, &mut mirror, key, true),
                [KeyAction::down(key)]
            );
        }
        for key in [
            hid::KEY_LEFT_ARROW,
            hid::KEY_SPACE,
            hid::KEY_TAB,
            hid::KEY_C,
            hid::KEY_LEFT_SHIFT,
            hid::KEY_LEFT_CTRL,
            hid::KEY_LEFT_ALT,
            hid::KEY_LEFT_GUI,
        ] {
            assert_eq!(
                apply_and_verify(&mut tr, &mut mirror, key, false),
                [KeyAction::up(key)]
            );
        }
        assert!(mirror.is_empty());
    }

    #[test]
    fn mid_hold_profile_switch_and_rollover_never_stick_keys() {
        let mut tr = KeyTranslator::new(KeyboardProfile::MacToLinux);
        let mut mirror = PressedKeys::EMPTY;

        assert!(apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_GUI, true).is_empty());
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_C, true),
            [
                KeyAction::down(hid::KEY_LEFT_CTRL),
                KeyAction::down(hid::KEY_C),
            ]
        );

        // Switch profile mid-hold -> flushes both C and LeftCtrl.
        let flushed = switch_and_verify(&mut tr, &mut mirror, KeyboardProfile::Physical);
        assert_eq!(
            flushed,
            vec![
                KeyAction::up(hid::KEY_C),
                KeyAction::up(hid::KEY_LEFT_CTRL),
            ]
        );
        assert!(mirror.is_empty());

        // Releasing previously held keys emits nothing.
        assert!(apply_and_verify(&mut tr, &mut mirror, hid::KEY_C, false).is_empty());
        assert!(apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_GUI, false).is_empty());
        assert!(mirror.is_empty());

        // Rollover: Cmd+C then Cmd released BEFORE C.
        switch_and_verify(&mut tr, &mut mirror, KeyboardProfile::MacToLinux);
        assert!(apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_GUI, true).is_empty());
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_C, true),
            [
                KeyAction::down(hid::KEY_LEFT_CTRL),
                KeyAction::down(hid::KEY_C),
            ]
        );
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_GUI, false),
            [KeyAction::up(hid::KEY_LEFT_CTRL)]
        );
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_C, false),
            [KeyAction::up(hid::KEY_C)]
        );
        assert!(mirror.is_empty());

        // Idempotent set_profile with same profile does not disturb held keys.
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_A, true),
            [KeyAction::down(hid::KEY_A)]
        );
        assert!(switch_and_verify(&mut tr, &mut mirror, KeyboardProfile::MacToLinux).is_empty());
        assert!(mirror.contains(hid::KEY_A));
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_A, false),
            [KeyAction::up(hid::KEY_A)]
        );
        assert!(mirror.is_empty());
    }

    #[test]
    fn set_profile_flushes_twenty_held_keys_without_truncation() {
        let mut tr = KeyTranslator::new(KeyboardProfile::Physical);
        let mut mirror = PressedKeys::EMPTY;

        for hid in hid::KEY_A..(hid::KEY_A + 20) {
            assert_eq!(
                apply_and_verify(&mut tr, &mut mirror, hid, true),
                [KeyAction::down(hid)]
            );
        }
        assert_eq!(tr.virtual_held().count(), 20);

        let flushed = switch_and_verify(&mut tr, &mut mirror, KeyboardProfile::MacToLinux);
        assert_eq!(flushed.len(), 20);
        assert!(mirror.is_empty());
        assert!(tr.virtual_held().is_empty());

        for hid in hid::KEY_A..(hid::KEY_A + 20) {
            assert!(apply_and_verify(&mut tr, &mut mirror, hid, false).is_empty());
        }
        assert!(tr.physical_held().is_empty());
    }

    #[test]
    fn overlapping_targets_and_dual_cmd_keys_refcount_cleanly() {
        let mut tr = KeyTranslator::new(KeyboardProfile::MacToLinux);
        let mut mirror = PressedKeys::EMPTY;

        // Hold both LeftGui and RightGui; releasing LeftGui keeps Cmd active.
        assert!(apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_GUI, true).is_empty());
        assert!(apply_and_verify(&mut tr, &mut mirror, hid::KEY_RIGHT_GUI, true).is_empty());
        // Cmd+Up -> Ctrl+Home, then Cmd+Left -> lifts Ctrl, also targets Home (no duplicate down).
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_UP_ARROW, true),
            [
                KeyAction::down(hid::KEY_LEFT_CTRL),
                KeyAction::down(hid::KEY_HOME),
            ]
        );
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_ARROW, true),
            [KeyAction::up(hid::KEY_LEFT_CTRL)]
        );
        // Releasing UpArrow keeps Home down while LeftArrow is still held.
        assert!(apply_and_verify(&mut tr, &mut mirror, hid::KEY_UP_ARROW, false).is_empty());
        assert!(mirror.contains(hid::KEY_HOME));
        // Releasing LeftArrow finally releases Home.
        assert_eq!(
            apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_ARROW, false),
            [KeyAction::up(hid::KEY_HOME)]
        );
        assert!(apply_and_verify(&mut tr, &mut mirror, hid::KEY_LEFT_GUI, false).is_empty());
        assert!(apply_and_verify(&mut tr, &mut mirror, hid::KEY_RIGHT_GUI, false).is_empty());
        assert!(mirror.is_empty());
    }

    #[test]
    fn translated_keys_into_iter_and_deref() {
        let mut tr = KeyTranslator::new(KeyboardProfile::MacToLinux);
        let _ = tr.on_key(hid::KEY_LEFT_GUI, true);
        let actions = tr.on_key(hid::KEY_C, true);
        assert_eq!(actions.len(), 2);
        assert!(!actions.is_empty());
        assert_eq!(actions[0], KeyAction::down(hid::KEY_LEFT_CTRL));
        assert_eq!(actions[1], KeyAction::down(hid::KEY_C));
        let owned: Vec<KeyAction> = actions.into_iter().collect();
        assert_eq!(owned, actions.as_slice());
    }

    /// Deterministic xorshift64 PRNG (zero external crate dependencies).
    struct Xorshift64(u64);

    impl Xorshift64 {
        const fn new(seed: u64) -> Self {
            Self(seed)
        }

        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn next_usize(&mut self, bound: usize) -> usize {
            (self.next_u64() as usize) % bound
        }
    }

    #[test]
    fn property_10000_steps_randomized_zero_stuck_keys_and_exact_mirror() {
        const KEY_POOL: &[HidKey] = &[
            hid::KEY_LEFT_CTRL,
            hid::KEY_RIGHT_CTRL,
            hid::KEY_LEFT_SHIFT,
            hid::KEY_RIGHT_SHIFT,
            hid::KEY_LEFT_ALT,
            hid::KEY_RIGHT_ALT,
            hid::KEY_LEFT_GUI,
            hid::KEY_RIGHT_GUI,
            hid::KEY_A,
            hid::KEY_C,
            hid::KEY_F,
            hid::KEY_Q,
            hid::KEY_V,
            hid::KEY_W,
            hid::KEY_Z,
            hid::KEY_TAB,
            hid::KEY_GRAVE,
            hid::KEY_SPACE,
            hid::KEY_BACKSPACE,
            hid::KEY_DELETE,
            hid::KEY_HOME,
            hid::KEY_END,
            hid::KEY_LEFT_ARROW,
            hid::KEY_RIGHT_ARROW,
            hid::KEY_UP_ARROW,
            hid::KEY_DOWN_ARROW,
        ];
        const PROFILES: &[KeyboardProfile] = &[
            KeyboardProfile::MacToLinux,
            KeyboardProfile::MacToLinuxTerminalCopy,
            KeyboardProfile::Physical,
        ];

        let mut rng = Xorshift64::new(0x5EED_CAFE_BEEF_1234);
        let mut tr = KeyTranslator::new(KeyboardProfile::MacToLinux);
        let mut mirror = PressedKeys::EMPTY;
        let mut physical_sim = PressedKeys::EMPTY;

        // 100 batches x 100 steps = 10,000 randomized operations with end-of-batch
        // physical release-all invariant verification on every batch.
        for _batch in 0..100 {
            for _step in 0..100 {
                let op = rng.next_usize(100);
                if op < 86 {
                    // KeyDown or KeyUp (including intentional duplicates/strays).
                    let key = KEY_POOL[rng.next_usize(KEY_POOL.len())];
                    let pressed = (rng.next_u64() & 1) == 0;
                    if pressed {
                        physical_sim.insert(key);
                    } else {
                        physical_sim.remove(key);
                    }
                    let _ = apply_and_verify(&mut tr, &mut mirror, key, pressed);
                    assert_eq!(physical_sim, *tr.physical_held());
                } else if op < 93 {
                    // Mid-hold profile toggle.
                    let next = PROFILES[rng.next_usize(PROFILES.len())];
                    let _ = switch_and_verify(&mut tr, &mut mirror, next);
                    assert_eq!(physical_sim, *tr.physical_held());
                } else if op < 97 {
                    // Toolbar Super tap.
                    let actions = tr.send_super_tap();
                    for action in &actions {
                        if action.pressed {
                            assert!(mirror.insert(action.hid));
                        } else {
                            assert!(mirror.remove(action.hid));
                        }
                    }
                    assert_eq!(mirror, *tr.virtual_held());
                } else {
                    // Simulated wire ReleaseAll + translator.reset().
                    tr.reset();
                    mirror.clear();
                    physical_sim.clear();
                    assert!(tr.virtual_held().is_empty());
                    assert!(tr.physical_held().is_empty());
                }
            }

            // Release all remaining physical keys in pseudo-random order.
            let mut remaining = Vec::new();
            physical_sim.for_each_set(|k| remaining.push(k));
            for i in (1..remaining.len()).rev() {
                let j = rng.next_usize(i + 1);
                remaining.swap(i, j);
            }
            for key in remaining {
                physical_sim.remove(key);
                let _ = apply_and_verify(&mut tr, &mut mirror, key, false);
            }

            assert!(
                physical_sim.is_empty(),
                "simulated physical keys should be empty"
            );
            assert!(
                tr.physical_held().is_empty(),
                "translator physical_held should be empty after releasing all keys"
            );
            assert!(
                mirror.is_empty(),
                "mirror has stuck virtual keys after releasing all physical keys: {:?}",
                mirror
            );
            assert!(
                tr.virtual_held().is_empty(),
                "translator virtual_held has stuck keys after releasing all physical keys"
            );
        }
    }
}
