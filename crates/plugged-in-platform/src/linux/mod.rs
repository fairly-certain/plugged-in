//! Native Linux backend (`/dev/uinput` virtual input injector + Wayland/X11 clipboard).

pub mod clipboard;
pub mod uinput;

pub use clipboard::LinuxClipboard;
pub use uinput::LinuxUinputInjector;
