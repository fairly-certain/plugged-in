//! Native Linux backend (`/dev/uinput` injector & synthetic driver, Wayland `RemoteDesktop` EIS injector, Wayland `ashpd`+`reis` capture, Wayland/X11 clipboard).

pub mod capture;
pub mod clipboard;
mod cursor;
pub mod display_mode;
pub mod driver;
pub mod power;
pub mod remote_desktop;
pub mod screencast;
pub mod uinput;

pub use capture::{LinuxCaptureControl, run_wayland_capture};
pub use clipboard::LinuxClipboard;
pub use display_mode::LinuxDisplayModeBackend;
pub use driver::LinuxSyntheticDriver;
pub use power::LinuxPowerBackend;
pub use remote_desktop::{
    LinuxRemoteDesktopInjector, has_persisted_remote_desktop_token, query_mutter_displays,
    try_query_mutter_displays,
};
pub use screencast::{
    LinuxScreenCastSession, PendingLinuxScreenCast, PipeWireStreamInfo, ScreenCastMode,
    has_persisted_screencast_token, has_persisted_screencast_token_for,
};
pub use uinput::LinuxUinputInjector;

// Each portal worker owns a short-lived Tokio runtime. ashpd's default proxy
// caches a process-wide connection whose reader stops when that runtime exits.
// Keep the bus and its driver on the same worker for the whole session.
async fn portal_connection() -> Result<ashpd::zbus::Connection, ashpd::zbus::Error> {
    ashpd::zbus::Connection::session().await
}
