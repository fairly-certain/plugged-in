//! Real OS-level Linux synthetic mouse & keyboard driver via `/dev/uinput`.
//!
//! Creates a dedicated virtual HID relative mouse+keyboard device and an absolute warp device
//! so Wayland compositors (`Mutter`, `wlroots`, `xdg-desktop-portal` `InputCapture`) see
//! authentic kernel input events for closed-loop E2E testing and latency hill-climbing.
//!
//! Derived strictly from public Linux kernel UAPI headers (`linux/uinput.h`, `linux/input-event-codes.h`).

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;

use crate::keymap::hid_to_evdev;
use crate::now_monotonic_us;
use crate::traits::{DisplayBounds, PlatformError, SyntheticMouseDriver};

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

const UI_DEV_CREATE: libc::c_ulong = 0x5501;
const UI_DEV_DESTROY: libc::c_ulong = 0x5502;
const UI_DEV_SETUP: libc::c_ulong = 0x405c_5503;
const UI_ABS_SETUP: libc::c_ulong = 0x401c_5504;
const UI_SET_EVBIT: libc::c_ulong = 0x4004_5564;
const UI_SET_KEYBIT: libc::c_ulong = 0x4004_5565;
const UI_SET_RELBIT: libc::c_ulong = 0x4004_5566;
const UI_SET_ABSBIT: libc::c_ulong = 0x4004_5567;
const UI_SET_PROPBIT: libc::c_ulong = 0x4004_556e;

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

fn emit_batch(file: &mut File, events: &[LinuxInputEvent]) -> Result<(), PlatformError> {
    // SAFETY: `LinuxInputEvent` is a plain `#[repr(C)]` POD struct; writes batch in 1 syscall.
    let bytes = unsafe {
        std::slice::from_raw_parts(
            events.as_ptr().cast::<u8>(),
            std::mem::size_of_val(events),
        )
    };
    file.write_all(bytes)?;
    Ok(())
}

fn open_uinput() -> Result<File, PlatformError> {
    OpenOptions::new()
        .write(true)
        .open("/dev/uinput")
        .map_err(|e| {
            PlatformError::PermissionDenied(format!(
                "cannot open /dev/uinput ({e}); ensure user is in `input` group"
            ))
        })
}

pub struct LinuxSyntheticDriver {
    rel_file: File,
    abs_file: File,
    bounds: DisplayBounds,
    cursor_x: f64,
    cursor_y: f64,
    buttons_down: u16,
    held_keys: [bool; 256],
    last_post_us: u64,
}

impl LinuxSyntheticDriver {
    pub fn new() -> Result<Self, PlatformError> {
        let w = std::env::var("PLUGGED_IN_SCREEN_W")
            .ok()
            .and_then(|s| s.parse::<f64>().ok())
            .unwrap_or(1920.0);
        let h = std::env::var("PLUGGED_IN_SCREEN_H")
            .ok()
            .and_then(|s| s.parse::<f64>().ok())
            .unwrap_or(1080.0);
        Self::with_bounds(DisplayBounds {
            x: 0.0,
            y: 0.0,
            width: w,
            height: h,
        })
    }

    pub fn with_bounds(bounds: DisplayBounds) -> Result<Self, PlatformError> {
        let rel_file = Self::create_rel_device()?;
        let abs_file = Self::create_abs_device()?;
        // Give udev / libinput / compositor a brief window to bind the new kernel devices.
        std::thread::sleep(std::time::Duration::from_millis(80));
        Ok(Self {
            rel_file,
            abs_file,
            bounds,
            cursor_x: bounds.x + bounds.width * 0.5,
            cursor_y: bounds.y + bounds.height * 0.5,
            buttons_down: 0,
            held_keys: [false; 256],
            last_post_us: 0,
        })
    }

    fn create_rel_device() -> Result<File, PlatformError> {
        let file = open_uinput()?;
        let fd = file.as_raw_fd();
        // SAFETY: Standard Linux `uinput` ioctl setup for a pure relative probe mouse+kbd.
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
            let label = b"plugged-in probe mouse+kbd";
            name[..label.len()].copy_from_slice(label);
            let setup = UinputSetup {
                id: InputId {
                    bustype: BUS_VIRTUAL,
                    vendor: 0x1d6b,
                    product: 0x504b,
                    version: 1,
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

    fn create_abs_device() -> Result<File, PlatformError> {
        let file = open_uinput()?;
        let fd = file.as_raw_fd();
        // SAFETY: Standard Linux `uinput` ioctl setup for absolute pointer positioning.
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
            ioctl_int(UI_SET_ABSBIT, ABS_X as i32)?;
            ioctl_int(UI_SET_ABSBIT, ABS_Y as i32)?;
            ioctl_int(UI_SET_PROPBIT, INPUT_PROP_POINTER)?;

            for axis in [ABS_X, ABS_Y] {
                let abs = UinputAbsSetup {
                    code: axis,
                    _pad: 0,
                    absinfo: InputAbsInfo {
                        value: 0,
                        minimum: 0,
                        maximum: ABS_MAX,
                        fuzz: 0,
                        flat: 0,
                        resolution: 0,
                    },
                };
                if libc::ioctl(fd, UI_ABS_SETUP, &abs as *const UinputAbsSetup) < 0 {
                    return Err(PlatformError::Io(std::io::Error::last_os_error()));
                }
            }
            let mut name = [0u8; 80];
            let label = b"plugged-in probe warp";
            name[..label.len()].copy_from_slice(label);
            let setup = UinputSetup {
                id: InputId {
                    bustype: BUS_VIRTUAL,
                    vendor: 0x1d6b,
                    product: 0x504c,
                    version: 1,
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
}

impl Drop for LinuxSyntheticDriver {
    fn drop(&mut self) {
        let _ = self.release_all();
        // SAFETY: Best-effort `UI_DEV_DESTROY` on valid open uinput fds.
        unsafe {
            let _ = libc::ioctl(self.rel_file.as_raw_fd(), UI_DEV_DESTROY);
            let _ = libc::ioctl(self.abs_file.as_raw_fd(), UI_DEV_DESTROY);
        }
    }
}

impl SyntheticMouseDriver for LinuxSyntheticDriver {
    fn display_bounds(&self) -> DisplayBounds {
        self.bounds
    }

    fn cursor_pos(&self) -> Option<(f64, f64)> {
        Some((self.cursor_x, self.cursor_y))
    }

    fn warp_abs(&mut self, x: f64, y: f64) -> Result<(), PlatformError> {
        self.cursor_x = x.clamp(self.bounds.x, self.bounds.x + self.bounds.width - 1.0);
        self.cursor_y = y.clamp(self.bounds.y, self.bounds.y + self.bounds.height - 1.0);
        let nx = ((self.cursor_x - self.bounds.x) / (self.bounds.width - 1.0).max(1.0))
            .clamp(0.0, 1.0);
        let ny = ((self.cursor_y - self.bounds.y) / (self.bounds.height - 1.0).max(1.0))
            .clamp(0.0, 1.0);
        let ax = (nx * ABS_MAX as f64).round() as i32;
        let ay = (ny * ABS_MAX as f64).round() as i32;
        self.last_post_us = now_monotonic_us();
        emit_batch(
            &mut self.abs_file,
            &[
                mk_ev(EV_ABS, ABS_X, ax),
                mk_ev(EV_ABS, ABS_Y, ay),
                mk_ev(EV_SYN, SYN_REPORT, 0),
            ],
        )?;
        // 1px relative nudge guarantees visible GNOME/Wayland sprite update.
        emit_batch(
            &mut self.rel_file,
            &[mk_ev(EV_REL, REL_X, 1), mk_ev(EV_SYN, SYN_REPORT, 0)],
        )
    }

    fn move_rel(&mut self, dx: i32, dy: i32) -> Result<(), PlatformError> {
        self.cursor_x = (self.cursor_x + dx as f64)
            .clamp(self.bounds.x, self.bounds.x + self.bounds.width - 1.0);
        self.cursor_y = (self.cursor_y + dy as f64)
            .clamp(self.bounds.y, self.bounds.y + self.bounds.height - 1.0);
        self.last_post_us = now_monotonic_us();
        let mut batch = [mk_ev(EV_SYN, SYN_REPORT, 0); 3];
        let mut n = 0usize;
        if dx != 0 {
            batch[n] = mk_ev(EV_REL, REL_X, dx);
            n += 1;
        }
        if dy != 0 {
            batch[n] = mk_ev(EV_REL, REL_Y, dy);
            n += 1;
        }
        if n > 0 {
            batch[n] = mk_ev(EV_SYN, SYN_REPORT, 0);
            emit_batch(&mut self.rel_file, &batch[..=n])?;
        }
        Ok(())
    }

    fn mouse_button(&mut self, button: u16, down: bool) -> Result<(), PlatformError> {
        let bit = 1u16.checked_shl(button as u32).unwrap_or(0);
        if down {
            self.buttons_down |= bit;
        } else {
            self.buttons_down &= !bit;
        }
        let code = match button {
            0 => BTN_LEFT,
            1 => BTN_RIGHT,
            2 => BTN_MIDDLE,
            3 => BTN_SIDE,
            _ => BTN_EXTRA,
        };
        self.last_post_us = now_monotonic_us();
        emit_batch(
            &mut self.rel_file,
            &[
                mk_ev(EV_KEY, code, i32::from(down)),
                mk_ev(EV_SYN, SYN_REPORT, 0),
            ],
        )
    }

    fn key(&mut self, hid_code: u8, down: bool) -> Result<(), PlatformError> {
        self.held_keys[hid_code as usize] = down;
        if let Some(evdev) = hid_to_evdev(hid_code) {
            self.last_post_us = now_monotonic_us();
            emit_batch(
                &mut self.rel_file,
                &[
                    mk_ev(EV_KEY, evdev, i32::from(down)),
                    mk_ev(EV_SYN, SYN_REPORT, 0),
                ],
            )?;
        }
        Ok(())
    }

    fn scroll_continuous(&mut self, dx_px: i32, dy_px: i32) -> Result<(), PlatformError> {
        self.last_post_us = now_monotonic_us();
        let mut batch = [mk_ev(EV_SYN, SYN_REPORT, 0); 3];
        let mut n = 0usize;
        if dy_px != 0 {
            batch[n] = mk_ev(EV_REL, REL_WHEEL_HI_RES, dy_px * 15);
            n += 1;
        }
        if dx_px != 0 {
            batch[n] = mk_ev(EV_REL, REL_HWHEEL_HI_RES, dx_px * 15);
            n += 1;
        }
        if n > 0 {
            batch[n] = mk_ev(EV_SYN, SYN_REPORT, 0);
            emit_batch(&mut self.rel_file, &batch[..=n])?;
        }
        Ok(())
    }

    fn scroll_discrete(&mut self, dx_lines: i32, dy_lines: i32) -> Result<(), PlatformError> {
        self.last_post_us = now_monotonic_us();
        let mut batch = [mk_ev(EV_SYN, SYN_REPORT, 0); 5];
        let mut n = 0usize;
        if dy_lines != 0 {
            batch[n] = mk_ev(EV_REL, REL_WHEEL_HI_RES, dy_lines * 120);
            n += 1;
            batch[n] = mk_ev(EV_REL, REL_WHEEL, dy_lines);
            n += 1;
        }
        if dx_lines != 0 {
            batch[n] = mk_ev(EV_REL, REL_HWHEEL_HI_RES, dx_lines * 120);
            n += 1;
            batch[n] = mk_ev(EV_REL, REL_HWHEEL, dx_lines);
            n += 1;
        }
        if n > 0 {
            batch[n] = mk_ev(EV_SYN, SYN_REPORT, 0);
            emit_batch(&mut self.rel_file, &batch[..=n])?;
        }
        Ok(())
    }

    fn last_post_us(&self) -> u64 {
        self.last_post_us
    }

    fn release_all(&mut self) -> Result<(), PlatformError> {
        for code in 0..=255u8 {
            if self.held_keys[code as usize] {
                self.held_keys[code as usize] = false;
                if let Some(evdev) = hid_to_evdev(code) {
                    let _ = emit_batch(
                        &mut self.rel_file,
                        &[mk_ev(EV_KEY, evdev, 0), mk_ev(EV_SYN, SYN_REPORT, 0)],
                    );
                }
            }
        }
        let buttons = self.buttons_down;
        self.buttons_down = 0;
        for btn in 0..5u16 {
            if (buttons & (1 << btn)) != 0 {
                let code = match btn {
                    0 => BTN_LEFT,
                    1 => BTN_RIGHT,
                    2 => BTN_MIDDLE,
                    3 => BTN_SIDE,
                    _ => BTN_EXTRA,
                };
                let _ = emit_batch(
                    &mut self.rel_file,
                    &[mk_ev(EV_KEY, code, 0), mk_ev(EV_SYN, SYN_REPORT, 0)],
                );
            }
        }
        Ok(())
    }
}
