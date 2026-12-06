//! Native macOS backend (`CGEventTap` capture, `CGEventPost` inject, lazy clipboard).

pub mod capture;
pub mod clipboard;
mod ffi;
pub mod inject;

pub use capture::{CaptureControl, MacInputCapture};
pub use clipboard::MacClipboard;
pub use inject::{MacInputInjector, has_accessibility_permission, main_display_bounds};
