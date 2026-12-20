//! Native macOS backend (`CGEventTap` capture, serialized `CursorActor`, `CGEventPost` inject, synthetic probe driver, lazy clipboard).

pub mod capture;
pub mod clipboard;
pub mod cursor;
pub mod cursor_actor;
pub mod display_mode;
pub mod drag_drop;
pub mod driver;
pub(crate) mod ffi;
pub mod inject;
pub mod power;
pub mod viewer_tap;

pub use crate::power::LatencyCriticalGuard;
pub use capture::{CaptureControl, MacInputCapture, edge_display_bounds, online_display_rects};
pub use clipboard::MacClipboard;
pub use cursor::{
    MacCursorSampler, display_backing_scale, display_geometry_for_id, online_display_ids,
};
pub use cursor_actor::{CursorActor, CursorBackend, CursorReturnResult};
pub use display_mode::{
    MacDisplayModeBackend, display_id_for_uuid, display_uuid_for_id, online_display_uuids,
};
pub use drag_drop::{
    FilePromiseDescriptor, MacLoopbackNfsMount, build_file_promise_descriptors, infer_uti_for_path,
    publish_lazy_file_urls_to_clipboard, read_drag_pasteboard_file_urls,
    read_general_pasteboard_file_urls,
};
pub use driver::MacSyntheticDriver;
pub use ffi::{
    current_cursor_seed, elevate_current_thread_interactive, enable_background_cursor_control,
    is_cursor_visible, is_secure_event_input_enabled,
};
pub use inject::{
    MacInputInjector, current_cursor_pos, has_accessibility_permission, main_display_bounds,
};
pub use power::MacPowerBackend;
pub use viewer_tap::{
    MacViewerInputTap, MacViewerTapEvent, MacViewerTapMode, is_macos_system_chord,
    macos_accessibility_trusted, prompt_macos_accessibility_trust,
};
