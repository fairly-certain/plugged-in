//! Safe, viewer-scoped macOS `CGEventTap` for Tier 2 OS-chord capture and Tier 3 FPS pointer lock.
//!
//! All `unsafe` Quartz/CoreFoundation/Accessibility FFI is isolated inside this module so desktop
//! shells (`plugged-in-desktop`, `somewhere-desktop`, which enforce `#![forbid(unsafe_code)]`)
//! drive the tap through a 100% safe, lock-free API.
//!
//! # Real-Time Safety Invariants
//! - Starts disabled (`mode = Disabled`, `window_is_key = false`, `CGEventTapEnable(port, false)`).
//! - Hard safety gate: if `mode == Disabled || !window_is_key`, every event immediately passes
//!   through untouched.
//! - Emergency release chord (`⌃⌥Esc` / `⌃⌥⇧Esc`) is handled directly inside the RT callback via
//!   atomics (flipping `mode = Disabled` before invoking `on_event`), so a stalled UI thread can
//!   never trap the user's keyboard or mouse.
//! - `⌘⌥Esc` (macOS Force Quit) is never swallowed.
//! - Zero heap allocations, zero blocking locks, and zero WindowServer IPC calls on the normal
//!   event hot path.

use std::ffi::c_void;
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use plugged_in_protocol::{ScrollPhase, hid};

use crate::keymap::macos_to_hid;
use crate::macos::ffi::*;
use crate::macos::inject::has_accessibility_permission;
use crate::power::LatencyCriticalGuard;
use crate::traits::{PLUGGED_IN_PROBE_TAG, PLUGGED_IN_SELF_TAG, PlatformError};

/// Operating mode of [`MacViewerInputTap`].
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MacViewerTapMode {
    /// Pass every event through untouched.
    #[default]
    Disabled = 0,
    /// Tier 2: intercept only OS-eaten macOS system chords (`Cmd+Tab`, `Cmd+Space`, `Cmd+H`,
    /// `Cmd+M`, `Ctrl+Arrows`) while passing all other keys, IME, mouse, and scroll events through
    /// untouched to Rune.
    KeyboardSystemChordsOnly = 1,
    /// Tier 3 (FPS pointer lock): intercept raw uncoalesced mouse deltas, mouse buttons, scroll
    /// wheel events, and OS-eaten keyboard system chords while letting normal keys and plain
    /// `Escape` pass through to Rune's single keyboard funnel.
    FullPointerAndKeyboard = 2,
}

impl MacViewerTapMode {
    #[inline]
    pub(crate) const fn from_u8(value: u8) -> Self {
        match value {
            1 => Self::KeyboardSystemChordsOnly,
            2 => Self::FullPointerAndKeyboard,
            _ => Self::Disabled,
        }
    }
}

/// Safe, copyable event emitted by [`MacViewerInputTap`] on its real-time callback thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MacViewerTapEvent {
    /// Intercepted OS-eaten keyboard chord key transition (USB HID Usage Page 0x07).
    Key { hid: u8, pressed: bool },
    /// Raw uncoalesced `kCGMouseEventDeltaX/Y` relative motion (Tier 3).
    MouseRelative { dx: i32, dy: i32 },
    /// Mouse button transition (`0=left, 1=right, 2=middle, 3=back, 4=forward`, Tier 3).
    MouseButton { button: u16, pressed: bool },
    /// Continuous trackpad scroll in Q24.8 fixed-point (`1/256 px`) with `ScrollPhase::pack` code.
    ScrollContinuous { packed_code: u16, dx: i32, dy: i32 },
    /// Discrete notched mouse wheel scroll in v120 units (`120` = 1 detent).
    ScrollDiscrete { dx: i32, dy: i32 },
    /// RT callback detected `⌃⌥Esc` or `⌃⌥⇧Esc` and already atomically disabled itself.
    ReleaseChordTriggered,
    /// macOS timed out or disabled the active tap; viewer should send `ReleaseAll`.
    TapDisabledByTimeout,
}

/// Non-prompting check for macOS Accessibility (TCC) trust (`AXIsProcessTrusted` +
/// `CGPreflightPostEventAccess`). Never shows a system dialog.
#[must_use]
pub fn macos_accessibility_trusted() -> bool {
    has_accessibility_permission()
}

/// Explicitly prompt macOS Accessibility (TCC) trust via `AXIsProcessTrustedWithOptions` with
/// `{ kAXTrustedCheckOptionPrompt: kCFBooleanTrue }`.
///
/// Call ONLY in direct response to an explicit user button click, never on app launch.
#[must_use]
pub fn prompt_macos_accessibility_trust() -> bool {
    // SAFETY: Builds a 1-entry CFDictionary `{ kAXTrustedCheckOptionPrompt: kCFBooleanTrue }`,
    // calls Apple's `AXIsProcessTrustedWithOptions`, and immediately releases the dictionary.
    unsafe {
        let key = kAXTrustedCheckOptionPrompt.cast::<c_void>();
        let val = kCFBooleanTrue;
        let keys = [key];
        let vals = [val];
        let dict = CFDictionaryCreate(
            ptr::null(),
            keys.as_ptr(),
            vals.as_ptr(),
            1,
            &raw const kCFTypeDictionaryKeyCallBacks,
            &raw const kCFTypeDictionaryValueCallBacks,
        );
        if dict.is_null() {
            return macos_accessibility_trusted();
        }
        let trusted = AXIsProcessTrustedWithOptions(dict);
        CFRelease(dict);
        trusted
    }
}

/// Returns `true` iff `(hid, ctrl, alt, cmd, shift)` is a macOS system chord that WindowServer /
/// Dock / Spotlight intercepts before Rune's window ever receives `keyDown:`.
///
/// Intercepted chords:
/// - `Cmd + Tab` (with or without `Shift`, without `Ctrl`/`Alt`)
/// - `Cmd + Space` (without `Ctrl`/`Alt`/`Shift`)
/// - `Cmd + H` (without `Ctrl`/`Alt`/`Shift`)
/// - `Cmd + M` (without `Ctrl`/`Alt`/`Shift`)
/// - `Ctrl + ArrowLeft / ArrowRight / ArrowUp / ArrowDown` (without `Cmd`)
///
/// `⌘⌥Esc` (Force Quit), normal typing, IME, `Escape`, and ordinary app shortcuts (`Cmd+C/V/W/Q`)
/// return `false` so they pass straight through without double-delivery.
#[inline]
#[must_use]
pub const fn is_macos_system_chord(hid: u8, ctrl: bool, alt: bool, cmd: bool, shift: bool) -> bool {
    match hid {
        hid::KEY_TAB => cmd && !ctrl && !alt,
        hid::KEY_SPACE | hid::KEY_H | hid::KEY_M => cmd && !ctrl && !alt && !shift,
        hid::KEY_LEFT_ARROW | hid::KEY_RIGHT_ARROW | hid::KEY_UP_ARROW | hid::KEY_DOWN_ARROW => {
            ctrl && !cmd
        }
        _ => false,
    }
}

/// Modifier flags relevant to chord and emergency-release classification.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct TapModifiers {
    pub ctrl: bool,
    pub alt: bool,
    pub cmd: bool,
    pub shift: bool,
}

impl TapModifiers {
    #[inline]
    pub(crate) const fn from_cg_flags(flags: CGEventFlags) -> Self {
        Self {
            ctrl: (flags & kCGEventFlagMaskControl) != 0,
            alt: (flags & kCGEventFlagMaskAlternate) != 0,
            cmd: (flags & kCGEventFlagMaskCommand) != 0,
            shift: (flags & kCGEventFlagMaskShift) != 0,
        }
    }
}

/// Pure, OS-independent input event fed into [`ViewerTapLogic`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TapInput {
    Key {
        hid: u8,
        pressed: bool,
        mods: TapModifiers,
    },
    FlagsChanged,
    MouseMove {
        dx: i32,
        dy: i32,
    },
    MouseButton {
        button: u16,
        pressed: bool,
    },
    ScrollContinuous {
        packed_code: u16,
        dx: i32,
        dy: i32,
    },
    ScrollDiscrete {
        dx: i32,
        dy: i32,
    },
    TapDisabled,
}

/// Pure decision returned by [`ViewerTapLogic::handle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TapDecision {
    /// When `true`, the OS callback returns `null` (swallows the event).
    pub swallow: bool,
    /// Optional event emitted to the viewer callback.
    pub emit: Option<MacViewerTapEvent>,
    /// When `true`, the callback must atomically set `mode = Disabled`.
    pub disable_mode: bool,
}

impl TapDecision {
    #[inline]
    const fn pass_through() -> Self {
        Self {
            swallow: false,
            emit: None,
            disable_mode: false,
        }
    }

    #[inline]
    const fn swallow_emit(event: MacViewerTapEvent) -> Self {
        Self {
            swallow: true,
            emit: Some(event),
            disable_mode: false,
        }
    }
}

/// Returns `true` iff `(hid, mods)` matches the universal emergency release chord
/// `⌃⌥Esc` or `⌃⌥⇧Esc` (explicitly excluding `⌘⌥Esc` Force Quit).
#[inline]
const fn is_release_chord(hid: u8, mods: TapModifiers) -> bool {
    hid == hid::KEY_ESCAPE && mods.ctrl && mods.alt && !mods.cmd
}

/// Pure, allocation-free decision state machine executed inside the RT `CGEventTap` callback.
///
/// Extracted from CoreGraphics FFI so every capture mode, release chord, `swallowed_keys` pair,
/// and timeout transition is unit-tested without requiring macOS Accessibility TCC.
pub(crate) struct ViewerTapLogic {
    swallowed_keys: [bool; 256],
    swallowed_count: u16,
}

impl Default for ViewerTapLogic {
    fn default() -> Self {
        Self::new()
    }
}

impl ViewerTapLogic {
    #[inline]
    pub(crate) const fn new() -> Self {
        Self {
            swallowed_keys: [false; 256],
            swallowed_count: 0,
        }
    }

    #[inline]
    fn clear_swallowed_keys(&mut self) {
        if self.swallowed_count != 0 {
            self.swallowed_keys = [false; 256];
            self.swallowed_count = 0;
        }
    }

    #[inline]
    fn is_swallowed(&self, hid: u8) -> bool {
        self.swallowed_keys[usize::from(hid)]
    }

    #[inline]
    fn mark_swallowed(&mut self, hid: u8) {
        let slot = &mut self.swallowed_keys[usize::from(hid)];
        if !*slot {
            *slot = true;
            self.swallowed_count = self.swallowed_count.saturating_add(1);
        }
    }

    #[inline]
    fn take_swallowed(&mut self, hid: u8) -> bool {
        let slot = &mut self.swallowed_keys[usize::from(hid)];
        if *slot {
            *slot = false;
            self.swallowed_count = self.swallowed_count.saturating_sub(1);
            true
        } else {
            false
        }
    }

    /// Evaluate one event against the current atomic `(mode, window_is_key)` snapshot.
    pub(crate) fn handle(
        &mut self,
        mode: MacViewerTapMode,
        window_is_key: bool,
        input: TapInput,
    ) -> TapDecision {
        let active = mode != MacViewerTapMode::Disabled && window_is_key;

        if matches!(input, TapInput::TapDisabled) {
            self.clear_swallowed_keys();
            return TapDecision {
                swallow: false,
                emit: active.then_some(MacViewerTapEvent::TapDisabledByTimeout),
                disable_mode: false,
            };
        }

        // Hard safety gate: disabled or unfocused viewer ALWAYS passes through untouched.
        if !active {
            self.clear_swallowed_keys();
            return TapDecision::pass_through();
        }

        match input {
            TapInput::Key { hid, pressed, mods } => {
                if pressed && is_release_chord(hid, mods) {
                    self.clear_swallowed_keys();
                    return TapDecision {
                        swallow: true,
                        emit: Some(MacViewerTapEvent::ReleaseChordTriggered),
                        disable_mode: true,
                    };
                }
                if pressed {
                    if is_macos_system_chord(hid, mods.ctrl, mods.alt, mods.cmd, mods.shift)
                        || self.is_swallowed(hid)
                    {
                        self.mark_swallowed(hid);
                        TapDecision::swallow_emit(MacViewerTapEvent::Key { hid, pressed: true })
                    } else {
                        TapDecision::pass_through()
                    }
                } else if self.take_swallowed(hid) {
                    TapDecision::swallow_emit(MacViewerTapEvent::Key {
                        hid,
                        pressed: false,
                    })
                } else {
                    TapDecision::pass_through()
                }
            }
            TapInput::FlagsChanged => TapDecision::pass_through(),
            TapInput::MouseMove { dx, dy } => {
                if mode == MacViewerTapMode::FullPointerAndKeyboard {
                    if dx == 0 && dy == 0 {
                        TapDecision {
                            swallow: true,
                            emit: None,
                            disable_mode: false,
                        }
                    } else {
                        TapDecision::swallow_emit(MacViewerTapEvent::MouseRelative { dx, dy })
                    }
                } else {
                    TapDecision::pass_through()
                }
            }
            TapInput::MouseButton { button, pressed } => {
                if mode == MacViewerTapMode::FullPointerAndKeyboard {
                    TapDecision::swallow_emit(MacViewerTapEvent::MouseButton { button, pressed })
                } else {
                    TapDecision::pass_through()
                }
            }
            TapInput::ScrollContinuous {
                packed_code,
                dx,
                dy,
            } => {
                if mode == MacViewerTapMode::FullPointerAndKeyboard {
                    TapDecision::swallow_emit(MacViewerTapEvent::ScrollContinuous {
                        packed_code,
                        dx,
                        dy,
                    })
                } else {
                    TapDecision::pass_through()
                }
            }
            TapInput::ScrollDiscrete { dx, dy } => {
                if mode == MacViewerTapMode::FullPointerAndKeyboard {
                    TapDecision::swallow_emit(MacViewerTapEvent::ScrollDiscrete { dx, dy })
                } else {
                    TapDecision::pass_through()
                }
            }
            TapInput::TapDisabled => TapDecision::pass_through(),
        }
    }
}

/// Convert Apple `kCGScrollWheelEventScrollPhase` bitmask into protocol [`ScrollPhase`].
#[inline]
pub(crate) const fn cg_scroll_phase_to_protocol(raw: i64) -> ScrollPhase {
    if (raw & kCGScrollPhaseCancelled) != 0 {
        ScrollPhase::Cancelled
    } else if (raw & kCGScrollPhaseEnded) != 0 {
        ScrollPhase::Ended
    } else if (raw & kCGScrollPhaseBegan) != 0 {
        ScrollPhase::Began
    } else if (raw & kCGScrollPhaseChanged) != 0 {
        ScrollPhase::Changed
    } else if (raw & kCGScrollPhaseMayBegin) != 0 {
        ScrollPhase::MayBegin
    } else {
        ScrollPhase::None
    }
}

/// Convert Apple `kCGScrollWheelEventMomentumPhase` enum value into protocol [`ScrollPhase`].
#[inline]
#[allow(non_upper_case_globals)]
pub(crate) const fn cg_momentum_phase_to_protocol(raw: i64) -> ScrollPhase {
    match raw {
        kCGMomentumScrollPhaseBegin => ScrollPhase::Began,
        kCGMomentumScrollPhaseContinue => ScrollPhase::Changed,
        kCGMomentumScrollPhaseEnd => ScrollPhase::Ended,
        _ => ScrollPhase::None,
    }
}

#[inline]
fn clamp_i64_to_i32(v: i64) -> i32 {
    v.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
}

struct TapSharedState {
    mode: AtomicU8,
    window_is_key: AtomicBool,
    os_tap_enabled: AtomicBool,
    stopping: AtomicBool,
    /// Live `(run_loop_raw, tap_port_raw)` handles published by the tap thread and cleared before
    /// it releases `port`/`source`, so `Drop` never touches destroyed CoreFoundation objects.
    live_handles: Mutex<Option<(usize, usize)>>,
}

impl TapSharedState {
    fn new() -> Self {
        Self {
            mode: AtomicU8::new(MacViewerTapMode::Disabled as u8),
            window_is_key: AtomicBool::new(false),
            os_tap_enabled: AtomicBool::new(false),
            stopping: AtomicBool::new(false),
            live_handles: Mutex::new(None),
        }
    }

    #[inline]
    fn mode(&self) -> MacViewerTapMode {
        MacViewerTapMode::from_u8(self.mode.load(Ordering::Acquire))
    }

    #[inline]
    fn window_is_key(&self) -> bool {
        self.window_is_key.load(Ordering::Acquire)
    }

    #[inline]
    fn is_active(&self) -> bool {
        self.mode() != MacViewerTapMode::Disabled && self.window_is_key()
    }
}

type EventCallback = Box<dyn Fn(MacViewerTapEvent) + Send + Sync + 'static>;

struct ViewerTapContext {
    shared: Arc<TapSharedState>,
    tap_port: CFMachPortRef,
    logic: ViewerTapLogic,
    on_event: EventCallback,
}

#[allow(non_upper_case_globals)]
unsafe extern "C" fn viewer_tap_callback(
    _proxy: CGEventTapProxy,
    event_type: u32,
    event: CGEventRef,
    user_info: *mut c_void,
) -> CGEventRef {
    if user_info.is_null() {
        return event;
    }
    // SAFETY: `user_info` points to the pinned `Box<ViewerTapContext>` owned by the
    // `plugged-in-viewer-tap` thread for the entire lifetime of the `CFRunLoop`.
    let ctx = unsafe { &mut *(user_info as *mut ViewerTapContext) };

    if event_type == kCGEventTapDisabledByTimeout || event_type == kCGEventTapDisabledByUserInput {
        let mode = ctx.shared.mode();
        let window_is_key = ctx.shared.window_is_key();
        let active = mode != MacViewerTapMode::Disabled && window_is_key;
        let decision = ctx.logic.handle(mode, window_is_key, TapInput::TapDisabled);

        if active && !ctx.shared.stopping.load(Ordering::Acquire) {
            ctx.shared.os_tap_enabled.store(true, Ordering::Release);
            // SAFETY: Re-enables our own non-null `CFMachPortRef` because capture is active.
            unsafe {
                CGEventTapEnable(ctx.tap_port, true);
            }
        } else {
            ctx.shared.os_tap_enabled.store(false, Ordering::Release);
        }

        if let Some(ev) = decision.emit {
            let _ = catch_unwind(AssertUnwindSafe(|| (ctx.on_event)(ev)));
        }
        return event;
    }

    if event.is_null() {
        return event;
    }

    // Ignore events injected by `plugged-in` itself or synthetic probes to prevent feedback loops.
    // SAFETY: `event` is a valid non-null `CGEventRef` supplied by CoreGraphics.
    let tag = unsafe { CGEventGetIntegerValueField(event, kCGEventSourceUserData) };
    if tag == PLUGGED_IN_SELF_TAG || tag == PLUGGED_IN_PROBE_TAG {
        return event;
    }

    let mode = ctx.shared.mode();
    let window_is_key = ctx.shared.window_is_key();
    if mode == MacViewerTapMode::Disabled || !window_is_key {
        ctx.logic.clear_swallowed_keys();
        return event;
    }

    let input = match event_type {
        kCGEventKeyDown | kCGEventKeyUp => {
            // SAFETY: `event` is valid; reads virtual keycode and modifier flags.
            let (vk, flags) = unsafe {
                (
                    CGEventGetIntegerValueField(event, kCGKeyboardEventKeycode) as u16,
                    CGEventGetFlags(event),
                )
            };
            let Some(hid) = macos_to_hid(vk) else {
                return event;
            };
            TapInput::Key {
                hid,
                pressed: event_type == kCGEventKeyDown,
                mods: TapModifiers::from_cg_flags(flags),
            }
        }
        kCGEventFlagsChanged => TapInput::FlagsChanged,
        kCGEventMouseMoved
        | kCGEventLeftMouseDragged
        | kCGEventRightMouseDragged
        | kCGEventOtherMouseDragged => {
            if mode != MacViewerTapMode::FullPointerAndKeyboard {
                return event;
            }
            // SAFETY: `event` is valid; reads uncoalesced raw relative mouse deltas.
            let (dx, dy) = unsafe {
                (
                    clamp_i64_to_i32(CGEventGetIntegerValueField(event, kCGMouseEventDeltaX)),
                    clamp_i64_to_i32(CGEventGetIntegerValueField(event, kCGMouseEventDeltaY)),
                )
            };
            TapInput::MouseMove { dx, dy }
        }
        kCGEventLeftMouseDown => TapInput::MouseButton {
            button: 0,
            pressed: true,
        },
        kCGEventLeftMouseUp => TapInput::MouseButton {
            button: 0,
            pressed: false,
        },
        kCGEventRightMouseDown => TapInput::MouseButton {
            button: 1,
            pressed: true,
        },
        kCGEventRightMouseUp => TapInput::MouseButton {
            button: 1,
            pressed: false,
        },
        kCGEventOtherMouseDown | kCGEventOtherMouseUp => {
            if mode != MacViewerTapMode::FullPointerAndKeyboard {
                return event;
            }
            // SAFETY: `event` is valid; reads 0-based mouse button index (2=middle, 3=back, 4=fwd).
            let raw_btn = unsafe { CGEventGetIntegerValueField(event, kCGMouseEventButtonNumber) };
            let Ok(button) = u16::try_from(raw_btn) else {
                return ptr::null_mut();
            };
            TapInput::MouseButton {
                button,
                pressed: event_type == kCGEventOtherMouseDown,
            }
        }
        kCGEventScrollWheel => {
            if mode != MacViewerTapMode::FullPointerAndKeyboard {
                return event;
            }
            // SAFETY: `event` is valid; reads scroll continuity, deltas, and macOS gesture phases.
            let is_continuous =
                unsafe { CGEventGetIntegerValueField(event, kCGScrollWheelEventIsContinuous) != 0 };
            if is_continuous {
                // SAFETY: `event` is valid.
                let (dx_pt, dy_pt, raw_scroll, raw_momentum) = unsafe {
                    (
                        clamp_i64_to_i32(CGEventGetIntegerValueField(
                            event,
                            kCGScrollWheelEventPointDeltaAxis2,
                        )),
                        clamp_i64_to_i32(CGEventGetIntegerValueField(
                            event,
                            kCGScrollWheelEventPointDeltaAxis1,
                        )),
                        CGEventGetIntegerValueField(event, kCGScrollWheelEventScrollPhase),
                        CGEventGetIntegerValueField(event, kCGScrollWheelEventMomentumPhase),
                    )
                };
                let packed_code = ScrollPhase::pack(
                    cg_scroll_phase_to_protocol(raw_scroll),
                    cg_momentum_phase_to_protocol(raw_momentum),
                );
                TapInput::ScrollContinuous {
                    packed_code,
                    dx: dx_pt.saturating_mul(256),
                    dy: dy_pt.saturating_mul(256),
                }
            } else {
                // SAFETY: `event` is valid.
                let (dx_lines, dy_lines) = unsafe {
                    (
                        clamp_i64_to_i32(CGEventGetIntegerValueField(
                            event,
                            kCGScrollWheelEventDeltaAxis2,
                        )),
                        clamp_i64_to_i32(CGEventGetIntegerValueField(
                            event,
                            kCGScrollWheelEventDeltaAxis1,
                        )),
                    )
                };
                TapInput::ScrollDiscrete {
                    dx: dx_lines.saturating_mul(120),
                    dy: dy_lines.saturating_mul(120),
                }
            }
        }
        _ => return event,
    };

    let decision = ctx.logic.handle(mode, window_is_key, input);
    if decision.disable_mode {
        ctx.shared
            .mode
            .store(MacViewerTapMode::Disabled as u8, Ordering::Release);
    }
    if let Some(ev) = decision.emit {
        let _ = catch_unwind(AssertUnwindSafe(|| (ctx.on_event)(ev)));
    }
    if decision.swallow {
        ptr::null_mut()
    } else {
        event
    }
}

/// Safe, viewer-scoped macOS `CGEventTap` controller running on a dedicated
/// `QOS_CLASS_USER_INTERACTIVE` runloop thread (`plugged-in-viewer-tap`).
pub struct MacViewerInputTap {
    shared: Arc<TapSharedState>,
    tap_port: usize,
    /// Serializes rare OS `CGEventTapEnable` transitions on control threads; NEVER touched by the
    /// RT callback thread.
    tap_enable_lock: Mutex<()>,
    _latency_guard: LatencyCriticalGuard,
    handle: Option<JoinHandle<()>>,
}

impl fmt::Debug for MacViewerInputTap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MacViewerInputTap")
            .field("mode", &self.mode())
            .field("window_is_key", &self.window_is_key())
            .field("is_active", &self.is_active())
            .finish()
    }
}

impl MacViewerInputTap {
    /// Spawn the viewer-scoped macOS `CGEventTap` thread in the disabled state.
    ///
    /// Requires macOS Accessibility trust ([`macos_accessibility_trusted`]); returns
    /// [`PlatformError::PermissionDenied`] without prompting if not granted.
    pub fn start<F>(on_event: F) -> Result<Self, PlatformError>
    where
        F: Fn(MacViewerTapEvent) + Send + Sync + 'static,
    {
        if !macos_accessibility_trusted() {
            return Err(PlatformError::PermissionDenied(
                "macOS Accessibility permission required for MacViewerInputTap".into(),
            ));
        }

        let shared = Arc::new(TapSharedState::new());
        let shared_thread = Arc::clone(&shared);
        let latency_guard = LatencyCriticalGuard::acquire();
        let (tx, rx) = std::sync::mpsc::channel::<Result<usize, PlatformError>>();

        let handle = thread::Builder::new()
            .name("plugged-in-viewer-tap".into())
            .spawn(move || {
                elevate_current_thread_interactive();

                let mut ctx = Box::new(ViewerTapContext {
                    shared: Arc::clone(&shared_thread),
                    tap_port: ptr::null_mut(),
                    logic: ViewerTapLogic::new(),
                    on_event: Box::new(on_event),
                });

                let mask: CGEventMask = (1 << kCGEventLeftMouseDown)
                    | (1 << kCGEventLeftMouseUp)
                    | (1 << kCGEventRightMouseDown)
                    | (1 << kCGEventRightMouseUp)
                    | (1 << kCGEventMouseMoved)
                    | (1 << kCGEventLeftMouseDragged)
                    | (1 << kCGEventRightMouseDragged)
                    | (1 << kCGEventOtherMouseDown)
                    | (1 << kCGEventOtherMouseUp)
                    | (1 << kCGEventOtherMouseDragged)
                    | (1 << kCGEventKeyDown)
                    | (1 << kCGEventKeyUp)
                    | (1 << kCGEventFlagsChanged)
                    | (1 << kCGEventScrollWheel);

                let ctx_ptr: *mut c_void = (&mut *ctx as *mut ViewerTapContext).cast();
                // SAFETY: `ctx_ptr` points to our pinned `Box<ViewerTapContext>` which outlives
                // the `CFRunLoop` and `CFMachPort` dropped below, and `CGEventTapCreate` returns
                // a +1 owned `CFMachPortRef` (or null) with no other owner.
                let Some(port) = (unsafe {
                    CfMachPort::new(CGEventTapCreate(
                        kCGHIDEventTap,
                        kCGHeadInsertEventTap,
                        kCGEventTapOptionDefault,
                        mask,
                        viewer_tap_callback,
                        ctx_ptr,
                    ))
                }) else {
                    let _ = tx.send(Err(PlatformError::PermissionDenied(
                        "CGEventTapCreate returned null (grant Accessibility permission)".into(),
                    )));
                    return;
                };
                ctx.tap_port = port.as_raw();

                // SAFETY: `port` is non-null; `CFMachPortCreateRunLoopSource` returns a +1 owned
                // run-loop source (or null) with no other owner.
                let Some(source) = (unsafe {
                    CfRunLoopSource::new(CFMachPortCreateRunLoopSource(
                        ptr::null(),
                        port.as_raw(),
                        0,
                    ))
                }) else {
                    let _ = tx.send(Err(PlatformError::Unavailable(
                        "CFMachPortCreateRunLoopSource returned null".into(),
                    )));
                    return;
                };

                // SAFETY: `port` and `source` are non-null; keep the tap initially disabled
                // until the viewer activates capture, then service the runloop until `Drop`
                // sets `stopping` and calls `CFRunLoopStop`.
                let rl = unsafe {
                    let rl = CFRunLoopGetCurrent();
                    CFRunLoopAddSource(rl, source.as_raw(), kCFRunLoopCommonModes);
                    CGEventTapEnable(port.as_raw(), false);
                    rl
                };
                // Publish live handles before signalling startup, while both `port` and `rl` are
                // guaranteed alive. `Drop` reads them under this lock before stopping the runloop.
                *shared_thread
                    .live_handles
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) =
                    Some((rl as usize, port.as_raw() as usize));
                let _ = tx.send(Ok(port.as_raw() as usize));
                while !shared_thread.stopping.load(Ordering::Acquire) {
                    // SAFETY: Services the current thread's run loop for a bounded interval.
                    let _ = unsafe { CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.25, false) };
                }

                // Clear the published handles under the lock before touching `port`/`source` so
                // `Drop` cannot race with their destruction.
                {
                    let mut live = shared_thread
                        .live_handles
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    *live = None;
                }

                // SAFETY: `port` and `source` are still live; detach from the run loop before
                // invalidating and releasing in the original order.
                unsafe {
                    CGEventTapEnable(port.as_raw(), false);
                    CFRunLoopRemoveSource(rl, source.as_raw(), kCFRunLoopCommonModes);
                }
                port.invalidate();
                drop(source);
                drop(port);
                drop(ctx);
            })
            .map_err(PlatformError::Io)?;

        let tap_port = rx
            .recv()
            .map_err(|_| PlatformError::Unavailable("viewer tap thread exited early".into()))??;

        Ok(Self {
            shared,
            tap_port,
            tap_enable_lock: Mutex::new(()),
            _latency_guard: latency_guard,
            handle: Some(handle),
        })
    }

    /// Update the tap operating mode via a lock-free atomic store (`Ordering::Release`).
    pub fn set_mode(&self, mode: MacViewerTapMode) {
        self.shared.mode.store(mode as u8, Ordering::Release);
        self.sync_os_tap_enabled();
    }

    /// Read the current tap operating mode via a lock-free atomic load (`Ordering::Acquire`).
    #[inline]
    #[must_use]
    pub fn mode(&self) -> MacViewerTapMode {
        self.shared.mode()
    }

    /// Update whether the viewer window is currently the key (focused) window via a lock-free
    /// atomic store (`Ordering::Release`).
    ///
    /// Setting `false` immediately stops swallowing any events on the RT thread.
    pub fn set_window_is_key(&self, is_key: bool) {
        self.shared.window_is_key.store(is_key, Ordering::Release);
        self.sync_os_tap_enabled();
    }

    /// Returns whether the viewer window is currently marked key.
    #[inline]
    #[must_use]
    pub fn window_is_key(&self) -> bool {
        self.shared.window_is_key()
    }

    /// Returns `true` iff `mode() != MacViewerTapMode::Disabled && window_is_key()`.
    #[inline]
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.shared.is_active()
    }

    fn sync_os_tap_enabled(&self) {
        let want = self.shared.is_active();
        if self.shared.os_tap_enabled.load(Ordering::Acquire) == want {
            return;
        }
        let _guard = self
            .tap_enable_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let want = self.shared.is_active();
        if self.shared.os_tap_enabled.swap(want, Ordering::AcqRel) != want && self.tap_port != 0 {
            // SAFETY: `&self` cannot overlap `Drop(&mut self)`, and the tap worker thread only
            // drops `port` after observing `stopping == true` (set in `Drop`), so `self.tap_port`
            // is still alive here.
            unsafe {
                CGEventTapEnable(self.tap_port as CFMachPortRef, want);
            }
        }
    }
}

impl Drop for MacViewerInputTap {
    fn drop(&mut self) {
        self.shared
            .mode
            .store(MacViewerTapMode::Disabled as u8, Ordering::Release);
        self.shared.window_is_key.store(false, Ordering::Release);
        {
            let live = self
                .shared
                .live_handles
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            self.shared.stopping.store(true, Ordering::Release);
            if let Some((rl_raw, port_raw)) = *live {
                self.shared.os_tap_enabled.store(false, Ordering::Release);
                // SAFETY: The tap worker cannot clear `live_handles` or drop `port`/`source`
                // until it acquires this lock, so both handles remain alive while held. The lock
                // is released before `handle.join()` below.
                unsafe {
                    if port_raw != 0 {
                        CGEventTapEnable(port_raw as CFMachPortRef, false);
                    }
                    if rl_raw != 0 {
                        let rl = rl_raw as CFRunLoopRef;
                        CFRunLoopStop(rl);
                        CFRunLoopWakeUp(rl);
                    }
                }
            }
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

const _: fn() = || {
    fn assert_send_sync_debug<T: Send + Sync + fmt::Debug>() {}
    assert_send_sync_debug::<MacViewerInputTap>();
};

#[cfg(test)]
mod tests {
    use super::*;

    const fn mods(ctrl: bool, alt: bool, cmd: bool, shift: bool) -> TapModifiers {
        TapModifiers {
            ctrl,
            alt,
            cmd,
            shift,
        }
    }

    const NO_MODS: TapModifiers = mods(false, false, false, false);
    const CMD: TapModifiers = mods(false, false, true, false);
    const CMD_SHIFT: TapModifiers = mods(false, false, true, true);
    const CTRL: TapModifiers = mods(true, false, false, false);
    const CTRL_ALT: TapModifiers = mods(true, true, false, false);
    const CTRL_ALT_SHIFT: TapModifiers = mods(true, true, false, true);
    const CMD_ALT: TapModifiers = mods(false, true, true, false);

    #[test]
    fn disabled_mode_and_unfocused_window_pass_everything_through() {
        let mut logic = ViewerTapLogic::new();
        let inputs = [
            TapInput::Key {
                hid: hid::KEY_TAB,
                pressed: true,
                mods: CMD,
            },
            TapInput::Key {
                hid: hid::KEY_ESCAPE,
                pressed: true,
                mods: CTRL_ALT,
            },
            TapInput::MouseMove { dx: 15, dy: -8 },
            TapInput::MouseButton {
                button: 0,
                pressed: true,
            },
            TapInput::ScrollContinuous {
                packed_code: ScrollPhase::pack(ScrollPhase::Changed, ScrollPhase::None),
                dx: 256,
                dy: -512,
            },
            TapInput::ScrollDiscrete { dx: 0, dy: 120 },
        ];

        for &(mode, key) in &[
            (MacViewerTapMode::Disabled, true),
            (MacViewerTapMode::Disabled, false),
            (MacViewerTapMode::KeyboardSystemChordsOnly, false),
            (MacViewerTapMode::FullPointerAndKeyboard, false),
        ] {
            for input in inputs {
                let d = logic.handle(mode, key, input);
                assert_eq!(d, TapDecision::pass_through(), "mode={mode:?}, key={key}");
            }
        }
    }

    #[test]
    fn emergency_release_chord_disables_tap_and_swallows_escape() {
        for mode in [
            MacViewerTapMode::KeyboardSystemChordsOnly,
            MacViewerTapMode::FullPointerAndKeyboard,
        ] {
            for release_mods in [CTRL_ALT, CTRL_ALT_SHIFT] {
                let mut logic = ViewerTapLogic::new();
                // Pre-swallow a key to ensure release chord also clears `swallowed_keys`.
                let d_down = logic.handle(
                    mode,
                    true,
                    TapInput::Key {
                        hid: hid::KEY_TAB,
                        pressed: true,
                        mods: CMD,
                    },
                );
                assert!(d_down.swallow);

                let d = logic.handle(
                    mode,
                    true,
                    TapInput::Key {
                        hid: hid::KEY_ESCAPE,
                        pressed: true,
                        mods: release_mods,
                    },
                );
                assert_eq!(
                    d,
                    TapDecision {
                        swallow: true,
                        emit: Some(MacViewerTapEvent::ReleaseChordTriggered),
                        disable_mode: true,
                    }
                );

                // KeyUp of Escape does not re-trigger release.
                let d_up = logic.handle(
                    MacViewerTapMode::Disabled,
                    true,
                    TapInput::Key {
                        hid: hid::KEY_ESCAPE,
                        pressed: false,
                        mods: release_mods,
                    },
                );
                assert_eq!(d_up, TapDecision::pass_through());

                // Previously swallowed Tab was cleared on release, so a later KeyUp passes through.
                let d_tab_up = logic.handle(
                    mode,
                    true,
                    TapInput::Key {
                        hid: hid::KEY_TAB,
                        pressed: false,
                        mods: NO_MODS,
                    },
                );
                assert_eq!(d_tab_up, TapDecision::pass_through());
            }
        }
    }

    #[test]
    fn cmd_opt_esc_force_quit_is_never_swallowed() {
        let mut logic = ViewerTapLogic::new();
        for mode in [
            MacViewerTapMode::KeyboardSystemChordsOnly,
            MacViewerTapMode::FullPointerAndKeyboard,
        ] {
            for fq_mods in [
                CMD_ALT,
                mods(false, true, true, true), // Cmd+Opt+Shift+Esc
                mods(true, true, true, false), // Ctrl+Cmd+Opt+Esc
            ] {
                let d = logic.handle(
                    mode,
                    true,
                    TapInput::Key {
                        hid: hid::KEY_ESCAPE,
                        pressed: true,
                        mods: fq_mods,
                    },
                );
                assert_eq!(
                    d,
                    TapDecision::pass_through(),
                    "Force Quit chord must pass through in {mode:?} ({fq_mods:?})"
                );
            }
        }
    }

    #[test]
    fn keyboard_system_chords_only_intercepts_os_chords_and_passes_normal_input() {
        let mut logic = ViewerTapLogic::new();
        let mode = MacViewerTapMode::KeyboardSystemChordsOnly;

        let os_chords = [
            (hid::KEY_TAB, CMD),
            (hid::KEY_TAB, CMD_SHIFT),
            (hid::KEY_SPACE, CMD),
            (hid::KEY_H, CMD),
            (hid::KEY_M, CMD),
            (hid::KEY_LEFT_ARROW, CTRL),
            (hid::KEY_RIGHT_ARROW, CTRL),
            (hid::KEY_UP_ARROW, CTRL),
            (hid::KEY_DOWN_ARROW, CTRL),
            (hid::KEY_RIGHT_ARROW, mods(true, false, false, true)),
        ];

        for (key, m) in os_chords {
            assert!(is_macos_system_chord(key, m.ctrl, m.alt, m.cmd, m.shift));
            let down = logic.handle(
                mode,
                true,
                TapInput::Key {
                    hid: key,
                    pressed: true,
                    mods: m,
                },
            );
            assert_eq!(
                down,
                TapDecision::swallow_emit(MacViewerTapEvent::Key {
                    hid: key,
                    pressed: true,
                })
            );
            let up = logic.handle(
                mode,
                true,
                TapInput::Key {
                    hid: key,
                    pressed: false,
                    mods: m,
                },
            );
            assert_eq!(
                up,
                TapDecision::swallow_emit(MacViewerTapEvent::Key {
                    hid: key,
                    pressed: false,
                })
            );
        }

        // Normal keys, ordinary app chords, and mouse/scroll events pass through untouched.
        let passthrough = [
            TapInput::Key {
                hid: hid::KEY_C,
                pressed: true,
                mods: CMD,
            },
            TapInput::Key {
                hid: hid::KEY_V,
                pressed: true,
                mods: CMD,
            },
            TapInput::Key {
                hid: hid::KEY_Q,
                pressed: true,
                mods: CMD,
            },
            TapInput::Key {
                hid: hid::KEY_A,
                pressed: true,
                mods: NO_MODS,
            },
            TapInput::Key {
                hid: hid::KEY_ESCAPE,
                pressed: true,
                mods: NO_MODS,
            },
            TapInput::Key {
                hid: hid::KEY_H,
                pressed: true,
                mods: CMD_SHIFT,
            },
            TapInput::Key {
                hid: hid::KEY_M,
                pressed: true,
                mods: CMD_SHIFT,
            },
            TapInput::Key {
                hid: hid::KEY_SPACE,
                pressed: true,
                mods: mods(true, false, true, false),
            },
            TapInput::Key {
                hid: hid::KEY_LEFT_ARROW,
                pressed: true,
                mods: mods(true, false, true, false),
            },
            TapInput::FlagsChanged,
            TapInput::MouseMove { dx: 10, dy: 20 },
            TapInput::MouseButton {
                button: 0,
                pressed: true,
            },
            TapInput::ScrollContinuous {
                packed_code: 0,
                dx: 0,
                dy: 256,
            },
            TapInput::ScrollDiscrete { dx: 0, dy: -120 },
        ];
        for input in passthrough {
            assert_eq!(
                logic.handle(mode, true, input),
                TapDecision::pass_through(),
                "expected pass-through for {input:?}"
            );
        }
    }

    #[test]
    fn swallowed_keys_tracks_modifier_first_release_and_avoids_mismatched_key_up() {
        let mut logic = ViewerTapLogic::new();
        let mode = MacViewerTapMode::KeyboardSystemChordsOnly;

        // 1. User holds Cmd, presses Tab -> swallowed.
        assert_eq!(
            logic.handle(
                mode,
                true,
                TapInput::Key {
                    hid: hid::KEY_TAB,
                    pressed: true,
                    mods: CMD,
                },
            ),
            TapDecision::swallow_emit(MacViewerTapEvent::Key {
                hid: hid::KEY_TAB,
                pressed: true,
            })
        );
        // 2. User releases Cmd BEFORE releasing Tab.
        assert_eq!(
            logic.handle(mode, true, TapInput::FlagsChanged),
            TapDecision::pass_through()
        );
        // 3. Auto-repeat KeyDown(Tab) before Tab release stays swallowed without breaking count.
        assert_eq!(
            logic.handle(
                mode,
                true,
                TapInput::Key {
                    hid: hid::KEY_TAB,
                    pressed: true,
                    mods: NO_MODS,
                },
            ),
            TapDecision::swallow_emit(MacViewerTapEvent::Key {
                hid: hid::KEY_TAB,
                pressed: true,
            })
        );
        // 4. User releases Tab with NO_MODS -> STILL swallowed and emitted!
        assert_eq!(
            logic.handle(
                mode,
                true,
                TapInput::Key {
                    hid: hid::KEY_TAB,
                    pressed: false,
                    mods: NO_MODS,
                },
            ),
            TapDecision::swallow_emit(MacViewerTapEvent::Key {
                hid: hid::KEY_TAB,
                pressed: false,
            })
        );
        // 5. Next plain Tab press/release passes straight through to Rune.
        assert_eq!(
            logic.handle(
                mode,
                true,
                TapInput::Key {
                    hid: hid::KEY_TAB,
                    pressed: true,
                    mods: NO_MODS,
                },
            ),
            TapDecision::pass_through()
        );
        // Even if user presses Cmd before releasing plain Tab, KeyUp must pass through to Rune!
        assert_eq!(
            logic.handle(
                mode,
                true,
                TapInput::Key {
                    hid: hid::KEY_TAB,
                    pressed: false,
                    mods: CMD,
                },
            ),
            TapDecision::pass_through()
        );
    }

    #[test]
    fn full_pointer_and_keyboard_intercepts_mouse_scroll_and_system_chords_only() {
        let mut logic = ViewerTapLogic::new();
        let mode = MacViewerTapMode::FullPointerAndKeyboard;

        assert_eq!(
            logic.handle(mode, true, TapInput::MouseMove { dx: -14, dy: 9 }),
            TapDecision::swallow_emit(MacViewerTapEvent::MouseRelative { dx: -14, dy: 9 })
        );
        assert_eq!(
            logic.handle(mode, true, TapInput::MouseMove { dx: 0, dy: 0 }),
            TapDecision {
                swallow: true,
                emit: None,
                disable_mode: false,
            }
        );

        for button in 0..=4u16 {
            for pressed in [true, false] {
                assert_eq!(
                    logic.handle(mode, true, TapInput::MouseButton { button, pressed }),
                    TapDecision::swallow_emit(MacViewerTapEvent::MouseButton { button, pressed })
                );
            }
        }

        let packed_code = ScrollPhase::pack(ScrollPhase::Changed, ScrollPhase::None);
        assert_eq!(
            logic.handle(
                mode,
                true,
                TapInput::ScrollContinuous {
                    packed_code,
                    dx: 512,
                    dy: -768,
                },
            ),
            TapDecision::swallow_emit(MacViewerTapEvent::ScrollContinuous {
                packed_code,
                dx: 512,
                dy: -768,
            })
        );
        assert_eq!(
            logic.handle(mode, true, TapInput::ScrollDiscrete { dx: 0, dy: 120 }),
            TapDecision::swallow_emit(MacViewerTapEvent::ScrollDiscrete { dx: 0, dy: 120 })
        );

        // OS-eaten chord still swallowed in Mode 2 so Cmd+Tab doesn't yank you out of a game.
        assert_eq!(
            logic.handle(
                mode,
                true,
                TapInput::Key {
                    hid: hid::KEY_TAB,
                    pressed: true,
                    mods: CMD,
                },
            ),
            TapDecision::swallow_emit(MacViewerTapEvent::Key {
                hid: hid::KEY_TAB,
                pressed: true,
            })
        );

        // Normal keys and plain Escape pass through cleanly to Rune (zero double-delivery).
        for key in [hid::KEY_W, hid::KEY_A, hid::KEY_ESCAPE] {
            assert_eq!(
                logic.handle(
                    mode,
                    true,
                    TapInput::Key {
                        hid: key,
                        pressed: true,
                        mods: NO_MODS,
                    },
                ),
                TapDecision::pass_through()
            );
        }
    }

    #[test]
    fn tap_disabled_by_timeout_emits_only_when_active_and_clears_swallowed_keys() {
        let mut logic = ViewerTapLogic::new();

        // Swallow Cmd+Space, then simulate OS timeout while active.
        assert!(
            logic
                .handle(
                    MacViewerTapMode::KeyboardSystemChordsOnly,
                    true,
                    TapInput::Key {
                        hid: hid::KEY_SPACE,
                        pressed: true,
                        mods: CMD,
                    },
                )
                .swallow
        );
        assert_eq!(
            logic.handle(
                MacViewerTapMode::KeyboardSystemChordsOnly,
                true,
                TapInput::TapDisabled,
            ),
            TapDecision {
                swallow: false,
                emit: Some(MacViewerTapEvent::TapDisabledByTimeout),
                disable_mode: false,
            }
        );
        // Swallowed key state was cleared by timeout.
        assert_eq!(
            logic.handle(
                MacViewerTapMode::KeyboardSystemChordsOnly,
                true,
                TapInput::Key {
                    hid: hid::KEY_SPACE,
                    pressed: false,
                    mods: NO_MODS,
                },
            ),
            TapDecision::pass_through()
        );

        // Timeout while inactive (Disabled or unfocused) emits nothing.
        for &(mode, key) in &[
            (MacViewerTapMode::Disabled, true),
            (MacViewerTapMode::FullPointerAndKeyboard, false),
        ] {
            assert_eq!(
                logic.handle(mode, key, TapInput::TapDisabled),
                TapDecision::pass_through()
            );
        }
    }

    #[test]
    fn cg_scroll_and_momentum_phase_conversion_matches_protocol() {
        assert_eq!(cg_scroll_phase_to_protocol(0), ScrollPhase::None);
        assert_eq!(
            cg_scroll_phase_to_protocol(kCGScrollPhaseMayBegin),
            ScrollPhase::MayBegin
        );
        assert_eq!(
            cg_scroll_phase_to_protocol(kCGScrollPhaseBegan),
            ScrollPhase::Began
        );
        assert_eq!(
            cg_scroll_phase_to_protocol(kCGScrollPhaseChanged),
            ScrollPhase::Changed
        );
        assert_eq!(
            cg_scroll_phase_to_protocol(kCGScrollPhaseEnded),
            ScrollPhase::Ended
        );
        assert_eq!(
            cg_scroll_phase_to_protocol(kCGScrollPhaseCancelled),
            ScrollPhase::Cancelled
        );

        assert_eq!(
            cg_momentum_phase_to_protocol(kCGMomentumScrollPhaseNone),
            ScrollPhase::None
        );
        assert_eq!(
            cg_momentum_phase_to_protocol(kCGMomentumScrollPhaseBegin),
            ScrollPhase::Began
        );
        assert_eq!(
            cg_momentum_phase_to_protocol(kCGMomentumScrollPhaseContinue),
            ScrollPhase::Changed
        );
        assert_eq!(
            cg_momentum_phase_to_protocol(kCGMomentumScrollPhaseEnd),
            ScrollPhase::Ended
        );

        let packed = ScrollPhase::pack(
            cg_scroll_phase_to_protocol(kCGScrollPhaseEnded),
            cg_momentum_phase_to_protocol(kCGMomentumScrollPhaseBegin),
        );
        assert_eq!(
            ScrollPhase::unpack(packed),
            (ScrollPhase::Ended, ScrollPhase::Began)
        );
    }

    #[test]
    fn mode_u8_roundtrip_and_invalid_fallback() {
        assert_eq!(MacViewerTapMode::from_u8(0), MacViewerTapMode::Disabled);
        assert_eq!(
            MacViewerTapMode::from_u8(1),
            MacViewerTapMode::KeyboardSystemChordsOnly
        );
        assert_eq!(
            MacViewerTapMode::from_u8(2),
            MacViewerTapMode::FullPointerAndKeyboard
        );
        assert_eq!(MacViewerTapMode::from_u8(3), MacViewerTapMode::Disabled);
        assert_eq!(
            MacViewerTapMode::from_u8(u8::MAX),
            MacViewerTapMode::Disabled
        );
    }
}
