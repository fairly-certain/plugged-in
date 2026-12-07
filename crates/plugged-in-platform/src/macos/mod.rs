//! Native macOS backend (`CGEventTap` capture, serialized `CursorActor`, `CGEventPost` inject, synthetic probe driver, lazy clipboard).

pub mod capture;
pub mod clipboard;
pub mod cursor_actor;
pub mod driver;
pub(crate) mod ffi;
pub mod inject;

pub use capture::{CaptureControl, MacInputCapture, edge_display_bounds, online_display_rects};
pub use clipboard::MacClipboard;
pub use cursor_actor::{CursorActor, CursorBackend, CursorReturnResult};
pub use driver::MacSyntheticDriver;
pub use ffi::{
    LatencyCriticalGuard, elevate_current_thread_interactive, enable_background_cursor_control,
    is_cursor_visible,
};
pub use inject::{
    MacInputInjector, current_cursor_pos, has_accessibility_permission, main_display_bounds,
};
