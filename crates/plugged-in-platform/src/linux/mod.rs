//! Native Linux backend (`/dev/uinput` injector, Wayland `ashpd`+`reis` capture, Wayland/X11 clipboard).

pub mod capture;
pub mod clipboard;
pub mod uinput;

pub use capture::{LinuxCaptureControl, run_wayland_capture};
pub use clipboard::LinuxClipboard;
pub use uinput::LinuxUinputInjector;
