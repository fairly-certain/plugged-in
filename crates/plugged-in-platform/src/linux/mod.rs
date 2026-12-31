//! Native Linux backend (`/dev/uinput` injector & synthetic driver, Wayland `RemoteDesktop` EIS injector, Wayland `ashpd`+`reis` capture, Wayland/X11 clipboard).

pub mod capture;
pub mod clipboard;
mod cursor;
pub mod display_mode;
pub mod drag_drop;
pub mod driver;
pub mod fuse_mount;
pub mod headless_wayland;
pub mod power;
pub mod remote_desktop;
pub mod screencast;
pub mod uhid;
pub mod uhid_touchpad;
pub mod uinput;
mod uri_list;

pub use capture::{LinuxCaptureControl, run_wayland_capture};
pub use clipboard::LinuxClipboard;
pub use display_mode::LinuxDisplayModeBackend;
pub use drag_drop::{
    decode_uri_list, encode_uri_list, publish_file_uris_to_clipboard, read_file_uris_from_clipboard,
};
pub use driver::LinuxSyntheticDriver;
pub use fuse_mount::{LinuxFuseMount, LinuxFuseMountConfig};
pub use headless_wayland::{
    CompositorLaunchPlan, HeadlessDisplaySpec, HeadlessWaylandCompositor, HeadlessWaylandProbe,
    HeadlessWaylandSession, build_launch_plan, probe_headless_wayland_backends, sway_mode_command,
};
pub use power::LinuxPowerBackend;
pub use remote_desktop::{
    LinuxRemoteDesktopInjector, has_persisted_remote_desktop_token, query_mutter_displays,
    try_query_mutter_displays,
};
pub use screencast::{
    LinuxScreenCastSession, PendingLinuxScreenCast, PipeWireStreamInfo, ScreenCastMode,
    has_persisted_screencast_token, has_persisted_screencast_token_for,
};
pub use uhid::{
    LinuxUhidScrollSink, LinuxUhidTouchpad, PLUGGED_IN_UHID_TOUCHPAD_ENV, PTP_HEIGHT_UNITS,
    PTP_INPUT_REPORT_LEN, PTP_MAX_CONTACTS, PTP_WIDTH_UNITS, PtpContact, PtpGestureFrame,
    PtpScrollFrames, PtpTwoFingerScrollTranslator, encode_ptp_input_report, ptp_report_descriptor,
    uhid_touchpad_env_enabled, uhid_touchpad_opt_in_enabled,
};
pub use uhid_touchpad::{TouchpadContact, is_uhid_available};
pub use uinput::LinuxUinputInjector;

// Each portal worker owns a short-lived Tokio runtime. ashpd's default proxy
// caches a process-wide connection whose reader stops when that runtime exits.
// Keep the bus and its driver on the same worker for the whole session.
async fn portal_connection() -> Result<ashpd::zbus::Connection, ashpd::zbus::Error> {
    ashpd::zbus::Connection::session().await
}

/// Ensure an output monitor cannot outlive the thread that launched it.
/// The caller keeps that thread alive for the lifetime of the child.
pub fn kill_on_parent_exit(command: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;
    let parent = std::process::id();
    // SAFETY: only async-signal-safe syscalls and raw errno values after fork.
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // The parent could have died between fork and prctl.
            if libc::getppid() as u32 != parent {
                return Err(std::io::Error::from_raw_os_error(libc::ECHILD));
            }
            Ok(())
        });
    }
}

#[test]
fn recorder_dies_when_launching_thread_exits() {
    use std::os::unix::process::ExitStatusExt;
    let mut child = std::thread::spawn(|| {
        let mut command = std::process::Command::new("/bin/sleep");
        kill_on_parent_exit(&mut command);
        command.arg("10").spawn().unwrap()
    })
    .join()
    .unwrap();
    for _ in 0..200 {
        if let Some(status) = child.try_wait().unwrap() {
            assert_eq!(status.signal(), Some(libc::SIGKILL));
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("orphaned recorder");
}

/// Set permissions on the socket we inspected, even if its name is replaced.
pub fn restrict_socket(
    path: &std::path::Path,
    expected: &std::fs::Metadata,
) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    let handle = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(path)?;
    let actual = handle.metadata()?;
    if !actual.file_type().is_socket()
        || actual.dev() != expected.dev()
        || actual.ino() != expected.ino()
    {
        return Err(std::io::Error::other("socket replaced"));
    }
    std::fs::set_permissions(
        format!("/proc/self/fd/{}", handle.as_raw_fd()),
        std::fs::Permissions::from_mode(0o600),
    )
}

#[test]
fn restrict_socket_refuses_replaced_path() {
    use std::os::unix::{fs::MetadataExt, net::UnixListener};
    let path = std::env::temp_dir().join(format!("pi-socket-test-{}", std::process::id()));
    let _listener = UnixListener::bind(&path).unwrap();
    let expected = path.symlink_metadata().unwrap();
    restrict_socket(&path, &expected).unwrap();
    assert_eq!(path.symlink_metadata().unwrap().mode() & 0o777, 0o600);
    std::fs::remove_file(&path).unwrap();
    let _other = UnixListener::bind(&path).unwrap();
    let before = path.symlink_metadata().unwrap().mode();
    assert!(restrict_socket(&path, &expected).is_err());
    assert_eq!(path.symlink_metadata().unwrap().mode(), before);
    std::fs::remove_file(path).unwrap();
}
