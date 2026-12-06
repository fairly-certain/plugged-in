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

use plugged_in_protocol::{InputEvent, InputKind, MouseAccumulator};

use crate::keymap::{ModifierPolicy, hid_to_evdev};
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

fn emit_to(file: &mut File, type_: u16, code: u16, value: i32) -> Result<(), PlatformError> {
    let ev = LinuxInputEvent {
        tv_sec: 0,
        tv_usec: 0,
        type_,
        code,
        value,
    };
    // SAFETY: `LinuxInputEvent` is a plain `#[repr(C)]` POD struct with no padding invariants.
    let bytes = unsafe {
        std::slice::from_raw_parts(
            (&ev as *const LinuxInputEvent).cast::<u8>(),
            std::mem::size_of::<LinuxInputEvent>(),
        )
    };
    file.write_all(bytes)?;
    Ok(())
}

pub struct LinuxUinputInjector {
    rel_file: File,
    abs_file: File,
    policy: ModifierPolicy,
    mouse_acc: MouseAccumulator,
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

    fn emit_rel(&mut self, type_: u16, code: u16, value: i32) -> Result<(), PlatformError> {
        emit_to(&mut self.rel_file, type_, code, value)
    }

    fn sync_rel(&mut self) -> Result<(), PlatformError> {
        emit_to(&mut self.rel_file, EV_SYN, SYN_REPORT, 0)
    }
}

impl Drop for LinuxUinputInjector {
    fn drop(&mut self) {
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
                emit_to(&mut self.abs_file, EV_ABS, ABS_X, ax)?;
                emit_to(&mut self.abs_file, EV_ABS, ABS_Y, ay)?;
                emit_to(&mut self.abs_file, EV_SYN, SYN_REPORT, 0)?;
            }
            InputKind::MouseAccum => {
                let Some((dx, dy)) = self.mouse_acc.apply_remote(event.seq, event.val_a, event.val_b) else {
                    return Ok(());
                };
                if dx != 0 {
                    self.emit_rel(EV_REL, REL_X, dx)?;
                }
                if dy != 0 {
                    self.emit_rel(EV_REL, REL_Y, dy)?;
                }
                if dx != 0 || dy != 0 {
                    self.sync_rel()?;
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
                self.emit_rel(EV_KEY, btn, val)?;
                self.sync_rel()?;
            }
            InputKind::KeyDown | InputKind::KeyUp => {
                let val = i32::from(event.kind == InputKind::KeyDown);
                let mapped = self.policy.map_hid(event.code as u8);
                if let Some(evdev) = hid_to_evdev(mapped) {
                    self.emit_rel(EV_KEY, evdev, val)?;
                    self.sync_rel()?;
                }
            }
            InputKind::ScrollContinuous => {
                let dy = (event.val_b * 8) / 256;
                let dx = (-event.val_a * 8) / 256;
                if dy != 0 {
                    self.emit_rel(EV_REL, REL_WHEEL_HI_RES, dy)?;
                }
                if dx != 0 {
                    self.emit_rel(EV_REL, REL_HWHEEL_HI_RES, dx)?;
                }
                if dx != 0 || dy != 0 {
                    self.sync_rel()?;
                }
            }
            InputKind::ScrollDiscrete => {
                if event.val_b != 0 {
                    self.emit_rel(EV_REL, REL_WHEEL, event.val_b / 120)?;
                    self.emit_rel(EV_REL, REL_WHEEL_HI_RES, event.val_b)?;
                }
                if event.val_a != 0 {
                    self.emit_rel(EV_REL, REL_HWHEEL, -event.val_a / 120)?;
                    self.emit_rel(EV_REL, REL_HWHEEL_HI_RES, -event.val_a)?;
                }
                if event.val_a != 0 || event.val_b != 0 {
                    self.sync_rel()?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn warp_normalized(&mut self, norm_x: f64, norm_y: f64) -> Result<(), PlatformError> {
        let ax = (norm_x.clamp(0.0, 1.0) * ABS_MAX as f64).round() as i32;
        let ay = (norm_y.clamp(0.0, 1.0) * ABS_MAX as f64).round() as i32;
        emit_to(&mut self.abs_file, EV_ABS, ABS_X, ax)?;
        emit_to(&mut self.abs_file, EV_ABS, ABS_Y, ay)?;
        emit_to(&mut self.abs_file, EV_SYN, SYN_REPORT, 0)?;
        // Follow immediately with a 1px relative nudge on the pure relative mouse device
        // so GNOME Mutter unhides and renders the visible hardware pointer sprite!
        self.emit_rel(EV_REL, REL_X, -1)?;
        self.sync_rel()
    }
}
