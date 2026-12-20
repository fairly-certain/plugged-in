//! Clean-room Linux `/dev/uinput` dual-device virtual input injector:
//! 1. Pure relative mouse + keyboard (`EV_REL` + `EV_KEY`) so GNOME Mutter / Wayland
//!    ALWAYS displays the visible hardware pointer sprite and smooth native motion.
//! 2. Dedicated absolute warp device (`EV_ABS` + `INPUT_PROP_POINTER`) used solely on
//!    `FocusEnter` to snap the cursor to the exact entry edge coordinate, followed by a
//!    1px relative nudge on the relative device to guarantee cursor visibility.
//!
//! Derived strictly from public Linux kernel UAPI headers (`linux/uinput.h`, `linux/input-event-codes.h`).

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;

use plugged_in_protocol::{
    InputEvent, InputKind, KeyTransition, MouseAccumulator, ReceiverKeyState, ScrollPhase, hid,
};

use crate::keymap::{ModifierPolicy, hid_to_evdev};
use crate::linux::uhid::LinuxUhidScrollSink;
use crate::traits::{InputInjector, PlatformError};

// Linux UAPI constants (`linux/input-event-codes.h` & `linux/uinput.h`)
const EV_SYN: u16 = 0x00;
const EV_KEY: u16 = 0x01;
const EV_REL: u16 = 0x02;
const EV_ABS: u16 = 0x03;

const SYN_REPORT: u16 = 0x00;

const REL_X: u16 = 0x00;
const REL_Y: u16 = 0x01;
const REL_HWHEEL: u16 = 0x06;
const REL_WHEEL: u16 = 0x08;
const REL_WHEEL_HI_RES: u16 = 0x0b;
const REL_HWHEEL_HI_RES: u16 = 0x0c;

const ABS_X: u16 = 0x00;
const ABS_Y: u16 = 0x01;

const BTN_LEFT: u16 = 0x110;
const BTN_RIGHT: u16 = 0x111;
const BTN_MIDDLE: u16 = 0x112;
const BTN_SIDE: u16 = 0x113;
const BTN_EXTRA: u16 = 0x114;

const BUS_VIRTUAL: u16 = 0x06;
const ABS_MAX: i32 = 65_535;
const INPUT_PROP_POINTER: libc::c_int = 0x00;

// Linux `_IO` / `_IOW` ioctl request codes for `UINPUT_IOCTL_BASE = 'U'` (0x55)
const UI_DEV_CREATE: libc::c_ulong = 0x5501;
const UI_DEV_DESTROY: libc::c_ulong = 0x5502;
const UI_DEV_SETUP: libc::c_ulong = 0x405c_5503; // _IOW('U', 3, struct uinput_setup [92B])
const UI_ABS_SETUP: libc::c_ulong = 0x401c_5504; // _IOW('U', 4, struct uinput_abs_setup [28B])
const UI_SET_EVBIT: libc::c_ulong = 0x4004_5564; // _IOW('U', 100, int)
const UI_SET_KEYBIT: libc::c_ulong = 0x4004_5565; // _IOW('U', 101, int)
const UI_SET_RELBIT: libc::c_ulong = 0x4004_5566; // _IOW('U', 102, int)
const UI_SET_ABSBIT: libc::c_ulong = 0x4004_5567; // _IOW('U', 103, int)
const UI_SET_PROPBIT: libc::c_ulong = 0x4004_556e; // _IOW('U', 110, int)

#[repr(C)]
struct InputId {
    bustype: u16,
    vendor: u16,
    product: u16,
    version: u16,
}

#[repr(C)]
struct UinputSetup {
    id: InputId,
    name: [u8; 80],
    ff_effects_max: u32,
}

#[repr(C)]
struct InputAbsInfo {
    value: i32,
    minimum: i32,
    maximum: i32,
    fuzz: i32,
    flat: i32,
    resolution: i32,
}

#[repr(C)]
struct UinputAbsSetup {
    code: u16,
    _pad: u16,
    absinfo: InputAbsInfo,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct LinuxInputEvent {
    tv_sec: libc::time_t,
    tv_usec: libc::suseconds_t,
    type_: u16,
    code: u16,
    value: i32,
}

fn open_uinput() -> Result<File, PlatformError> {
    OpenOptions::new()
        .write(true)
        .open("/dev/uinput")
        .map_err(|e| {
            PlatformError::PermissionDenied(format!(
                "cannot open /dev/uinput ({e}); ensure user is in `input` group or udev rule allows /dev/uinput"
            ))
        })
}

fn emit_batch(file: &mut File, events: &[LinuxInputEvent]) -> Result<(), PlatformError> {
    // SAFETY: `LinuxInputEvent` is a plain `#[repr(C)]` POD struct; writes all events +
    // `SYN_REPORT` in a single `write()` syscall (2.3x faster than per-event writes).
    let bytes = unsafe {
        std::slice::from_raw_parts(events.as_ptr().cast::<u8>(), std::mem::size_of_val(events))
    };
    file.write_all(bytes)?;
    Ok(())
}

#[inline]
const fn mk_ev(type_: u16, code: u16, value: i32) -> LinuxInputEvent {
    LinuxInputEvent {
        tv_sec: 0,
        tv_usec: 0,
        type_,
        code,
        value,
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct UinputScrollOutput {
    hi_x: i32,
    hi_y: i32,
    detent_x: i32,
    detent_y: i32,
}

impl UinputScrollOutput {
    #[inline]
    const fn is_empty(self) -> bool {
        self.hi_x == 0 && self.hi_y == 0 && self.detent_x == 0 && self.detent_y == 0
    }
}

/// Pure scroll accumulation and post-lift momentum-suppression state machine for Linux `uinput`.
#[derive(Clone, Copy, Debug, Default)]
struct UinputScrollState {
    scroll_hi_rem_x: i32,
    scroll_hi_rem_y: i32,
    scroll_detent_acc_x: i32,
    scroll_detent_acc_y: i32,
    held_mods_mask: u8,
    mods_at_lift: Option<u8>,
    in_momentum: bool,
    momentum_suppressed: bool,
}

impl UinputScrollState {
    const MOD_LEFT_CTRL: u8 = 1 << 0;
    const MOD_RIGHT_CTRL: u8 = 1 << 1;
    const MOD_LEFT_ALT: u8 = 1 << 2;
    const MOD_RIGHT_ALT: u8 = 1 << 3;
    const MOD_LEFT_GUI: u8 = 1 << 4;
    const MOD_RIGHT_GUI: u8 = 1 << 5;

    #[inline]
    const fn modifier_bit(hid_code: u8) -> u8 {
        match hid_code {
            hid::KEY_LEFT_CTRL => Self::MOD_LEFT_CTRL,
            hid::KEY_RIGHT_CTRL => Self::MOD_RIGHT_CTRL,
            hid::KEY_LEFT_ALT => Self::MOD_LEFT_ALT,
            hid::KEY_RIGHT_ALT => Self::MOD_RIGHT_ALT,
            hid::KEY_LEFT_GUI => Self::MOD_LEFT_GUI,
            hid::KEY_RIGHT_GUI => Self::MOD_RIGHT_GUI,
            _ => 0,
        }
    }

    #[inline]
    fn reset_remainders(&mut self) {
        self.scroll_hi_rem_x = 0;
        self.scroll_hi_rem_y = 0;
        self.scroll_detent_acc_x = 0;
        self.scroll_detent_acc_y = 0;
    }

    fn on_key(&mut self, mapped_hid: u8, down: bool) {
        let bit = Self::modifier_bit(mapped_hid);
        if bit == 0 {
            return;
        }
        let prev = self.held_mods_mask;
        if down {
            self.held_mods_mask |= bit;
        } else {
            self.held_mods_mask &= !bit;
        }
        if self.held_mods_mask != prev && (self.mods_at_lift.is_some() || self.in_momentum) {
            self.momentum_suppressed = true;
            self.reset_remainders();
        }
    }

    fn reset(&mut self) {
        self.held_mods_mask = 0;
        self.mods_at_lift = None;
        self.in_momentum = false;
        self.momentum_suppressed = false;
        self.reset_remainders();
    }

    fn accum_continuous_axis(&mut self, delta_q8: i64, is_x: bool) -> (i32, i32) {
        let (hi_rem, detent_acc) = if is_x {
            (&mut self.scroll_hi_rem_x, &mut self.scroll_detent_acc_x)
        } else {
            (&mut self.scroll_hi_rem_y, &mut self.scroll_detent_acc_y)
        };
        let num = delta_q8
            .saturating_mul(8)
            .saturating_add(i64::from(*hi_rem));
        let hi = (num / 256).clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
        *hi_rem = (num % 256) as i32;

        let acc = i64::from(*detent_acc).saturating_add(i64::from(hi));
        let detent = (acc / 120).clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
        *detent_acc = (acc % 120) as i32;
        (hi, detent)
    }

    fn apply_continuous(&mut self, code: u16, val_a: i32, val_b: i32) -> UinputScrollOutput {
        let (scroll_phase, momentum_phase) = ScrollPhase::unpack(code);

        if momentum_phase != ScrollPhase::None {
            if self.momentum_suppressed
                || self.mods_at_lift.is_some_and(|m| m != self.held_mods_mask)
            {
                self.momentum_suppressed = true;
                self.reset_remainders();
                if matches!(momentum_phase, ScrollPhase::Ended | ScrollPhase::Cancelled) {
                    self.in_momentum = false;
                    self.mods_at_lift = None;
                }
                return UinputScrollOutput::default();
            }
            self.in_momentum = true;
        } else if matches!(
            scroll_phase,
            ScrollPhase::MayBegin | ScrollPhase::Began | ScrollPhase::Changed | ScrollPhase::None
        ) {
            self.momentum_suppressed = false;
            self.in_momentum = false;
            self.mods_at_lift = None;
        }

        let (hi_x, detent_x) = self.accum_continuous_axis(-i64::from(val_a), true);
        let (hi_y, detent_y) = self.accum_continuous_axis(i64::from(val_b), false);

        if matches!(scroll_phase, ScrollPhase::Ended | ScrollPhase::Cancelled) {
            self.reset_remainders();
            self.in_momentum = false;
            if scroll_phase == ScrollPhase::Cancelled {
                self.mods_at_lift = None;
                self.momentum_suppressed = true;
            } else {
                self.mods_at_lift = Some(self.held_mods_mask);
                self.momentum_suppressed = false;
            }
        } else if matches!(momentum_phase, ScrollPhase::Ended | ScrollPhase::Cancelled) {
            self.reset_remainders();
            self.in_momentum = false;
            self.mods_at_lift = None;
        }

        UinputScrollOutput {
            hi_x,
            hi_y,
            detent_x,
            detent_y,
        }
    }

    fn apply_discrete(&mut self, val_a: i32, val_b: i32) -> UinputScrollOutput {
        let hi_x = val_a.saturating_neg();
        let hi_y = val_b;

        let acc_x = i64::from(self.scroll_detent_acc_x).saturating_add(i64::from(hi_x));
        let detent_x = (acc_x / 120).clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
        self.scroll_detent_acc_x = (acc_x % 120) as i32;

        let acc_y = i64::from(self.scroll_detent_acc_y).saturating_add(i64::from(hi_y));
        let detent_y = (acc_y / 120).clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
        self.scroll_detent_acc_y = (acc_y % 120) as i32;

        UinputScrollOutput {
            hi_x,
            hi_y,
            detent_x,
            detent_y,
        }
    }
}

pub struct LinuxUinputInjector {
    rel_file: File,
    abs_file: File,
    policy: ModifierPolicy,
    mouse_acc: MouseAccumulator,
    scroll_state: UinputScrollState,
    uhid_scroll: LinuxUhidScrollSink,
}

impl LinuxUinputInjector {
    pub fn new(policy: ModifierPolicy) -> Result<Self, PlatformError> {
        let rel_file = Self::create_rel_mouse_kbd()?;
        let abs_file = Self::create_abs_warp_device()?;
        Ok(Self {
            rel_file,
            abs_file,
            policy,
            mouse_acc: MouseAccumulator::new(),
            scroll_state: UinputScrollState::default(),
            uhid_scroll: LinuxUhidScrollSink::from_env(),
        })
    }

    fn create_rel_mouse_kbd() -> Result<File, PlatformError> {
        let file = open_uinput()?;
        let fd = file.as_raw_fd();
        // SAFETY: Standard Linux `uinput` ioctl setup for a pure relative mouse + keyboard.
        unsafe {
            let ioctl_int = |req: libc::c_ulong, val: libc::c_int| -> Result<(), PlatformError> {
                if libc::ioctl(fd, req, val) < 0 {
                    return Err(PlatformError::Io(std::io::Error::last_os_error()));
                }
                Ok(())
            };
            ioctl_int(UI_SET_EVBIT, EV_KEY as i32)?;
            ioctl_int(UI_SET_EVBIT, EV_REL as i32)?;
            ioctl_int(UI_SET_EVBIT, EV_SYN as i32)?;

            for code in 1..=248 {
                ioctl_int(UI_SET_KEYBIT, code)?;
            }
            for &btn in &[BTN_LEFT, BTN_RIGHT, BTN_MIDDLE, BTN_SIDE, BTN_EXTRA] {
                ioctl_int(UI_SET_KEYBIT, btn as i32)?;
            }
            for &rel in &[
                REL_X,
                REL_Y,
                REL_WHEEL,
                REL_HWHEEL,
                REL_WHEEL_HI_RES,
                REL_HWHEEL_HI_RES,
            ] {
                ioctl_int(UI_SET_RELBIT, rel as i32)?;
            }

            let mut name = [0u8; 80];
            let label = b"plugged-in virtual mouse+kbd";
            name[..label.len()].copy_from_slice(label);
            let setup = UinputSetup {
                id: InputId {
                    bustype: BUS_VIRTUAL,
                    vendor: 0x1d6b,
                    product: 0x5049,
                    version: 3,
                },
                name,
                ff_effects_max: 0,
            };
            if libc::ioctl(fd, UI_DEV_SETUP, &setup as *const UinputSetup) < 0 {
                return Err(PlatformError::Io(std::io::Error::last_os_error()));
            }
            if libc::ioctl(fd, UI_DEV_CREATE) < 0 {
                return Err(PlatformError::Io(std::io::Error::last_os_error()));
            }
        }
        Ok(file)
    }

    fn create_abs_warp_device() -> Result<File, PlatformError> {
        let file = open_uinput()?;
        let fd = file.as_raw_fd();
        // SAFETY: Standard Linux `uinput` ioctl setup for an absolute entry-warp pointer.
        unsafe {
            let ioctl_int = |req: libc::c_ulong, val: libc::c_int| -> Result<(), PlatformError> {
                if libc::ioctl(fd, req, val) < 0 {
                    return Err(PlatformError::Io(std::io::Error::last_os_error()));
                }
                Ok(())
            };
            ioctl_int(UI_SET_EVBIT, EV_KEY as i32)?;
            ioctl_int(UI_SET_EVBIT, EV_ABS as i32)?;
            ioctl_int(UI_SET_EVBIT, EV_SYN as i32)?;
            ioctl_int(UI_SET_KEYBIT, BTN_LEFT as i32)?;
            ioctl_int(UI_SET_PROPBIT, INPUT_PROP_POINTER)?;

            for &abs in &[ABS_X, ABS_Y] {
                ioctl_int(UI_SET_ABSBIT, abs as i32)?;
                let abs_setup = UinputAbsSetup {
                    code: abs,
                    _pad: 0,
                    absinfo: InputAbsInfo {
                        value: ABS_MAX / 2,
                        minimum: 0,
                        maximum: ABS_MAX,
                        fuzz: 0,
                        flat: 0,
                        resolution: 0,
                    },
                };
                if libc::ioctl(fd, UI_ABS_SETUP, &abs_setup as *const UinputAbsSetup) < 0 {
                    return Err(PlatformError::Io(std::io::Error::last_os_error()));
                }
            }

            let mut name = [0u8; 80];
            let label = b"plugged-in virtual warp";
            name[..label.len()].copy_from_slice(label);
            let setup = UinputSetup {
                id: InputId {
                    bustype: BUS_VIRTUAL,
                    vendor: 0x1d6b,
                    product: 0x504A,
                    version: 3,
                },
                name,
                ff_effects_max: 0,
            };
            if libc::ioctl(fd, UI_DEV_SETUP, &setup as *const UinputSetup) < 0 {
                return Err(PlatformError::Io(std::io::Error::last_os_error()));
            }
            if libc::ioctl(fd, UI_DEV_CREATE) < 0 {
                return Err(PlatformError::Io(std::io::Error::last_os_error()));
            }
        }
        Ok(file)
    }

    fn emit_rel_batch(&mut self, events: &[LinuxInputEvent]) -> Result<(), PlatformError> {
        emit_batch(&mut self.rel_file, events)
    }

    fn emit_scroll_output(&mut self, out: UinputScrollOutput) -> Result<(), PlatformError> {
        if out.is_empty() {
            return Ok(());
        }
        let mut buf = [mk_ev(EV_SYN, SYN_REPORT, 0); 5];
        let mut n = 0;
        if out.detent_y != 0 {
            buf[n] = mk_ev(EV_REL, REL_WHEEL, out.detent_y);
            n += 1;
        }
        if out.hi_y != 0 {
            buf[n] = mk_ev(EV_REL, REL_WHEEL_HI_RES, out.hi_y);
            n += 1;
        }
        if out.detent_x != 0 {
            buf[n] = mk_ev(EV_REL, REL_HWHEEL, out.detent_x);
            n += 1;
        }
        if out.hi_x != 0 {
            buf[n] = mk_ev(EV_REL, REL_HWHEEL_HI_RES, out.hi_x);
            n += 1;
        }
        if n > 0 {
            buf[n] = mk_ev(EV_SYN, SYN_REPORT, 0);
            self.emit_rel_batch(&buf[..=n])?;
        }
        Ok(())
    }
}

impl Drop for LinuxUinputInjector {
    fn drop(&mut self) {
        self.uhid_scroll.release_all();
        let rel_fd = self.rel_file.as_raw_fd();
        let abs_fd = self.abs_file.as_raw_fd();
        // SAFETY: Destroys both uinput virtual devices we created before closing their fds.
        unsafe {
            let _ = libc::ioctl(rel_fd, UI_DEV_DESTROY);
            let _ = libc::ioctl(abs_fd, UI_DEV_DESTROY);
        }
    }
}

impl InputInjector for LinuxUinputInjector {
    fn inject(&mut self, event: &InputEvent) -> Result<(), PlatformError> {
        match event.kind {
            InputKind::MouseAbs => {
                let ax = event.val_a.clamp(0, ABS_MAX);
                let ay = event.val_b.clamp(0, ABS_MAX);
                let batch = [
                    mk_ev(EV_ABS, ABS_X, ax),
                    mk_ev(EV_ABS, ABS_Y, ay),
                    mk_ev(EV_SYN, SYN_REPORT, 0),
                ];
                emit_batch(&mut self.abs_file, &batch)?;
            }
            InputKind::MouseAccum => {
                let Some((dx, dy)) =
                    self.mouse_acc
                        .apply_remote(event.seq, event.val_a, event.val_b)
                else {
                    return Ok(());
                };
                if dx != 0 && dy != 0 {
                    let batch = [
                        mk_ev(EV_REL, REL_X, dx),
                        mk_ev(EV_REL, REL_Y, dy),
                        mk_ev(EV_SYN, SYN_REPORT, 0),
                    ];
                    self.emit_rel_batch(&batch)?;
                } else if dx != 0 {
                    let batch = [mk_ev(EV_REL, REL_X, dx), mk_ev(EV_SYN, SYN_REPORT, 0)];
                    self.emit_rel_batch(&batch)?;
                } else if dy != 0 {
                    let batch = [mk_ev(EV_REL, REL_Y, dy), mk_ev(EV_SYN, SYN_REPORT, 0)];
                    self.emit_rel_batch(&batch)?;
                }
            }
            InputKind::MouseButton => {
                let val = i32::from(event.val_a != 0);
                let btn = match event.code {
                    0 => BTN_LEFT,
                    1 => BTN_RIGHT,
                    2 => BTN_MIDDLE,
                    3 => BTN_SIDE,
                    _ => BTN_EXTRA,
                };
                let batch = [mk_ev(EV_KEY, btn, val), mk_ev(EV_SYN, SYN_REPORT, 0)];
                self.emit_rel_batch(&batch)?;
            }
            InputKind::KeyDown | InputKind::KeyUp => {
                let down = event.kind == InputKind::KeyDown;
                let val = i32::from(down);
                let mapped = self.policy.map_hid(event.code as u8);
                if let Some(evdev) = hid_to_evdev(mapped) {
                    let batch = [mk_ev(EV_KEY, evdev, val), mk_ev(EV_SYN, SYN_REPORT, 0)];
                    self.emit_rel_batch(&batch)?;
                    self.scroll_state.on_key(mapped, down);
                }
            }
            InputKind::ReleaseAll => {
                self.uhid_scroll.release_all();
                self.scroll_state.reset();
            }
            InputKind::ScrollContinuous => {
                if !self
                    .uhid_scroll
                    .try_handle_continuous(event.code, event.val_a, event.val_b)
                {
                    let out =
                        self.scroll_state
                            .apply_continuous(event.code, event.val_a, event.val_b);
                    self.emit_scroll_output(out)?;
                }
            }
            InputKind::ScrollDiscrete => {
                let out = self.scroll_state.apply_discrete(event.val_a, event.val_b);
                self.emit_scroll_output(out)?;
            }
            InputKind::GesturePinch => {
                let (phase, _) = plugged_in_protocol::ScrollPhase::unpack(event.code);
                if !self.uhid_scroll.is_enabled() {
                    return Err(PlatformError::Unavailable(
                        "GesturePinch requires PLUGGED_IN_LINUX_UHID_TOUCHPAD=1".into(),
                    ));
                }
                if !self.uhid_scroll.try_handle_pinch(phase, event.val_a)
                    && phase != ScrollPhase::MayBegin
                {
                    return Err(PlatformError::Unavailable(
                        "GesturePinch rejected: virtual /dev/uhid touchpad unavailable".into(),
                    ));
                }
            }
            InputKind::GestureSwipe => {
                let (phase, fingers) = plugged_in_protocol::unpack_gesture_code(event.code);
                if !self.uhid_scroll.is_enabled() {
                    return Err(PlatformError::Unavailable(
                        "GestureSwipe requires PLUGGED_IN_LINUX_UHID_TOUCHPAD=1".into(),
                    ));
                }
                if !self
                    .uhid_scroll
                    .try_handle_swipe(phase, fingers, event.val_a, event.val_b)
                    && phase != ScrollPhase::MayBegin
                {
                    return Err(PlatformError::Unavailable(
                        "GestureSwipe rejected: virtual /dev/uhid touchpad unavailable".into(),
                    ));
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn warp_normalized(&mut self, norm_x: f64, norm_y: f64) -> Result<(), PlatformError> {
        let ax = (norm_x.clamp(0.0, 1.0) * ABS_MAX as f64).round() as i32;
        let ay = (norm_y.clamp(0.0, 1.0) * ABS_MAX as f64).round() as i32;
        let abs_batch = [
            mk_ev(EV_ABS, ABS_X, ax),
            mk_ev(EV_ABS, ABS_Y, ay),
            mk_ev(EV_SYN, SYN_REPORT, 0),
        ];
        emit_batch(&mut self.abs_file, &abs_batch)?;
        // Follow immediately with a 1px relative nudge on the pure relative mouse device
        // so GNOME Mutter unhides and renders the visible hardware pointer sprite!
        let rel_batch = [mk_ev(EV_REL, REL_X, -1), mk_ev(EV_SYN, SYN_REPORT, 0)];
        self.emit_rel_batch(&rel_batch)
    }

    fn reset_mouse_accumulator(&mut self) {
        self.mouse_acc.reset();
    }

    fn poll_inactivity(&mut self) {
        let _ = self.uhid_scroll.release_if_stale(std::time::Instant::now());
    }

    fn release_all(&mut self, key_state: &mut ReceiverKeyState) -> Result<(), PlatformError> {
        let res = key_state.try_release_all(|tr| {
            let ev = match tr {
                KeyTransition::KeyUp(hid) => {
                    InputEvent::new(0, 0, InputKind::KeyUp, u16::from(hid), 0, 0)
                }
                KeyTransition::ButtonUp(btn) => {
                    InputEvent::new(0, 0, InputKind::MouseButton, u16::from(btn), 0, 0)
                }
                KeyTransition::KeyDown(_) | KeyTransition::ButtonDown(_) => return Ok(()),
            };
            self.inject(&ev)
        });
        self.uhid_scroll.release_all();
        self.scroll_state.reset();
        if let Some(e) = res.first_error {
            return Err(e);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uinput_continuous_subpixel_accumulates_without_truncation_and_crosses_detents() {
        let mut st = UinputScrollState::default();
        let changed = ScrollPhase::pack(ScrollPhase::Changed, ScrollPhase::None);

        // 16 packets of `val_b = 16` (0.0625 pt each) would previously truncate to 0 every time;
        // exact remainder accumulation produces total `hi_y = 8`.
        let mut sum_hi = 0i32;
        for _ in 0..16 {
            let out = st.apply_continuous(changed, 0, 16);
            sum_hi += out.hi_y;
            assert_eq!(out.detent_y, 0);
        }
        assert_eq!(sum_hi, 8);

        // Continue to 240 total packets (`240 * 16 * 8 / 256 = 120` v120 -> exactly +1 detent).
        let mut detents = 0i32;
        for _ in 16..240 {
            let out = st.apply_continuous(changed, 0, 16);
            sum_hi += out.hi_y;
            detents += out.detent_y;
        }
        assert_eq!(sum_hi, 120);
        assert_eq!(detents, 1);

        // Reset remainders on `Ended`.
        let _ = st.apply_continuous(
            ScrollPhase::pack(ScrollPhase::Changed, ScrollPhase::None),
            0,
            16,
        );
        let _ = st.apply_continuous(
            ScrollPhase::pack(ScrollPhase::Ended, ScrollPhase::None),
            0,
            0,
        );
        assert_eq!(st.scroll_hi_rem_y, 0);
        assert_eq!(st.scroll_detent_acc_y, 0);
    }

    #[test]
    fn uinput_continuous_negative_deltas_accumulate_symmetrically() {
        let mut st = UinputScrollState::default();
        let changed = ScrollPhase::pack(ScrollPhase::Changed, ScrollPhase::None);

        let mut sum_hi_y = 0i32;
        let mut sum_detent_y = 0i32;
        let mut sum_hi_x = 0i32;
        let mut sum_detent_x = 0i32;
        for _ in 0..240 {
            // Positive `val_a = 16` negates to `-16` on X, matching `val_b = -16` on Y.
            let out = st.apply_continuous(changed, 16, -16);
            sum_hi_x += out.hi_x;
            sum_detent_x += out.detent_x;
            sum_hi_y += out.hi_y;
            sum_detent_y += out.detent_y;
        }
        assert_eq!(sum_hi_y, -120);
        assert_eq!(sum_detent_y, -1);
        assert_eq!(sum_hi_x, -120);
        assert_eq!(sum_detent_x, -1);
        assert_eq!(st.scroll_hi_rem_x, 0);
        assert_eq!(st.scroll_hi_rem_y, 0);
        assert_eq!(st.scroll_detent_acc_x, 0);
        assert_eq!(st.scroll_detent_acc_y, 0);
    }

    #[test]
    fn uinput_discrete_accumulates_sub_detent_ticks_into_rel_wheel() {
        let mut st = UinputScrollState::default();

        // Two half-detent positive vertical ticks emit hi-res each time and `REL_WHEEL = +1` on the second.
        let first = st.apply_discrete(0, 60);
        assert_eq!(
            first,
            UinputScrollOutput {
                hi_x: 0,
                hi_y: 60,
                detent_x: 0,
                detent_y: 0,
            }
        );
        let second = st.apply_discrete(0, 60);
        assert_eq!(
            second,
            UinputScrollOutput {
                hi_x: 0,
                hi_y: 60,
                detent_x: 0,
                detent_y: 1,
            }
        );

        // Two negative half-detent horizontal ticks (positive `val_a = 60` -> `hi_x = -60`).
        let h1 = st.apply_discrete(60, 0);
        assert_eq!(h1.hi_x, -60);
        assert_eq!(h1.detent_x, 0);
        let h2 = st.apply_discrete(60, 0);
        assert_eq!(h2.hi_x, -60);
        assert_eq!(h2.detent_x, -1);
    }

    #[test]
    fn uinput_suppresses_momentum_after_post_lift_left_ctrl_press() {
        let mut st = UinputScrollState::default();

        // Active finger flick followed by finger lift (`Ended`).
        let move_out = st.apply_continuous(
            ScrollPhase::pack(ScrollPhase::Changed, ScrollPhase::None),
            0,
            256,
        );
        assert_eq!(move_out.hi_y, 8);
        let _ = st.apply_continuous(
            ScrollPhase::pack(ScrollPhase::Ended, ScrollPhase::None),
            0,
            0,
        );

        // User presses `LeftCtrl` after lifting fingers (e.g. `Ctrl+C` right after flick).
        st.on_key(hid::KEY_LEFT_CTRL, true);

        // Subsequent momentum packets must be suppressed so browsers do not zoom.
        let mom_began = st.apply_continuous(
            ScrollPhase::pack(ScrollPhase::None, ScrollPhase::Began),
            0,
            512,
        );
        let mom_changed = st.apply_continuous(
            ScrollPhase::pack(ScrollPhase::None, ScrollPhase::Changed),
            0,
            512,
        );
        assert!(mom_began.is_empty());
        assert!(mom_changed.is_empty());

        // Releasing `LeftCtrl` keeps the stale momentum tail suppressed.
        st.on_key(hid::KEY_LEFT_CTRL, false);
        let mom_tail = st.apply_continuous(
            ScrollPhase::pack(ScrollPhase::None, ScrollPhase::Changed),
            0,
            512,
        );
        assert!(mom_tail.is_empty());

        // Starting a fresh finger gesture (`Began`, no momentum) restores scrolling.
        let fresh = st.apply_continuous(
            ScrollPhase::pack(ScrollPhase::Began, ScrollPhase::None),
            0,
            256,
        );
        assert_eq!(fresh.hi_y, 8);
    }

    fn make_pipe_writer() -> (File, File) {
        use std::os::fd::FromRawFd;
        let mut fds = [0i32; 2];
        // SAFETY: `fds` is a valid 2-element array for `pipe(2)`.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // SAFETY: `pipe(2)` returned two freshly opened owned file descriptors.
        unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) }
    }

    #[test]
    fn uinput_release_all_clears_uhid_and_modifiers_even_without_held_keys_and_preserves_dirty() {
        let (_rel_r, rel_w) = make_pipe_writer();
        let (_abs_r, abs_w) = make_pipe_writer();
        let mut injector = LinuxUinputInjector {
            rel_file: rel_w,
            abs_file: abs_w,
            policy: ModifierPolicy::default(),
            mouse_acc: MouseAccumulator::new(),
            scroll_state: UinputScrollState::default(),
            uhid_scroll: LinuxUhidScrollSink::disabled(),
        };
        let mut key_state = ReceiverKeyState::new();

        // Zero held keys/buttons: release_all still clears held scroll modifiers and UHID state.
        injector.scroll_state.on_key(hid::KEY_LEFT_CTRL, true);
        assert_ne!(injector.scroll_state.held_mods_mask, 0);
        assert!(injector.release_all(&mut key_state).is_ok());
        assert_eq!(injector.scroll_state.held_mods_mask, 0);
        assert!(!injector.uhid_scroll.has_active_contacts());

        // When a key release fails on write (closed pipe -> EPIPE), release_all preserves dirty
        // tracking and returns first_error while STILL clearing scroll modifiers and UHID contacts.
        let (dead_r, dead_w) = make_pipe_writer();
        drop(dead_r);
        injector.rel_file = dead_w;
        injector.scroll_state.on_key(hid::KEY_LEFT_CTRL, true);
        key_state.on_key_down(hid::KEY_A, 100);
        let err = injector
            .release_all(&mut key_state)
            .expect_err("failed KeyUp write must propagate error");
        assert!(matches!(err, PlatformError::Io(_)));
        assert!(key_state.pressed_keys().contains(hid::KEY_A));
        assert!(key_state.dirty_release_keys().contains(hid::KEY_A));
        assert_eq!(injector.scroll_state.held_mods_mask, 0);
        assert!(!injector.uhid_scroll.has_active_contacts());
    }

    #[test]
    fn uinput_scroll_state_reset_clears_remainders_and_momentum_without_held_mods() {
        let mut st = UinputScrollState::default();
        // Accumulate sub-pixel remainders and detent state with no modifiers held.
        let _ = st.apply_continuous(
            ScrollPhase::pack(ScrollPhase::Changed, ScrollPhase::None),
            16,
            16,
        );
        let _ = st.apply_continuous(
            ScrollPhase::pack(ScrollPhase::Changed, ScrollPhase::None),
            16,
            16,
        );
        let _ = st.apply_continuous(
            ScrollPhase::pack(ScrollPhase::None, ScrollPhase::Began),
            16,
            16,
        );
        st.mods_at_lift = Some(UinputScrollState::MOD_LEFT_CTRL);
        st.momentum_suppressed = true;
        assert_eq!(st.held_mods_mask, 0);
        assert!(st.in_momentum);
        assert!(st.momentum_suppressed);
        assert!(st.mods_at_lift.is_some());
        assert_ne!(st.scroll_hi_rem_x, 0);
        assert_ne!(st.scroll_hi_rem_y, 0);
        assert_ne!(st.scroll_detent_acc_x, 0);
        assert_ne!(st.scroll_detent_acc_y, 0);

        st.reset();
        assert_eq!(st.held_mods_mask, 0);
        assert_eq!(st.mods_at_lift, None);
        assert!(!st.in_momentum);
        assert!(!st.momentum_suppressed);
        assert_eq!(st.scroll_hi_rem_x, 0);
        assert_eq!(st.scroll_hi_rem_y, 0);
        assert_eq!(st.scroll_detent_acc_x, 0);
        assert_eq!(st.scroll_detent_acc_y, 0);
    }

    #[test]
    fn uinput_gesture_returns_unavailable_when_uhid_disabled() {
        let (_rel_r, rel_w) = make_pipe_writer();
        let (_abs_r, abs_w) = make_pipe_writer();
        let mut injector = LinuxUinputInjector {
            rel_file: rel_w,
            abs_file: abs_w,
            policy: ModifierPolicy::default(),
            mouse_acc: MouseAccumulator::new(),
            scroll_state: UinputScrollState::default(),
            uhid_scroll: LinuxUhidScrollSink::disabled(),
        };

        let pinch = InputEvent::gesture_pinch(1, 1, ScrollPhase::Began, 1024, 0);
        let swipe = InputEvent::gesture_swipe(2, 2, ScrollPhase::Began, 3, 10, 0);
        assert!(matches!(
            injector.inject(&pinch),
            Err(PlatformError::Unavailable(_))
        ));
        assert!(matches!(
            injector.inject(&swipe),
            Err(PlatformError::Unavailable(_))
        ));
    }

    #[test]
    fn uinput_poll_inactivity_releases_stale_contacts_after_timeout() {
        use crate::linux::uhid::{GESTURE_INACTIVITY_TIMEOUT, LinuxUhidTouchpad};
        if !LinuxUhidTouchpad::is_available() {
            return;
        }
        let (_rel_r, rel_w) = make_pipe_writer();
        let (_abs_r, abs_w) = make_pipe_writer();
        let mut injector = LinuxUinputInjector {
            rel_file: rel_w,
            abs_file: abs_w,
            policy: ModifierPolicy::default(),
            mouse_acc: MouseAccumulator::new(),
            scroll_state: UinputScrollState::default(),
            uhid_scroll: LinuxUhidScrollSink::with_enabled(true),
        };

        injector
            .inject(&InputEvent::gesture_pinch(1, 1, ScrollPhase::Began, 0, 0))
            .expect("pinch begin should succeed on live /dev/uhid");
        assert!(injector.uhid_scroll.has_active_contacts());

        // Immediately polling must keep active contacts alive.
        injector.poll_inactivity();
        assert!(injector.uhid_scroll.has_active_contacts());

        // After the inactivity timeout elapses, polling releases stale contacts.
        std::thread::sleep(GESTURE_INACTIVITY_TIMEOUT + std::time::Duration::from_millis(20));
        injector.poll_inactivity();
        assert!(!injector.uhid_scroll.has_active_contacts());
    }
}
