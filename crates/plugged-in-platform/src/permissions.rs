//! Cross-platform OS permission probing, native registration prompts, System Settings deep-links,
//! Finder bundle reveal, and app relaunch helpers.
//!
//! All `unsafe` OS FFI lives strictly here (or in `crate::macos::ffi`), so desktop shells stay
//! `#![forbid(unsafe_code)]` while sharing one extensible [`PermissionKind`] model.

use std::path::PathBuf;

pub use plugged_in_protocol::{
    PermissionEntry, PermissionKind, PermissionReport, PermissionStatus,
};

use crate::traits::PlatformError;

/// Walk `current_exe()` ancestors to find the enclosing macOS `.app` bundle path, if any.
#[must_use]
pub fn current_app_bundle_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    for ancestor in exe.ancestors() {
        if ancestor
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
        {
            return Some(ancestor.to_path_buf());
        }
    }
    None
}

/// Identify the app name macOS System Settings displays for this process's TCC identity:
/// - Inside a `.app` bundle -> e.g. `Somewhere.app` or `Plugged-In.app`
/// - Inside a terminal/IDE CLI -> e.g. `Ghostty`, `Terminal`, `iTerm2`, `Visual Studio Code`
#[must_use]
pub fn detect_responsible_app() -> String {
    if let Some(bundle) = current_app_bundle_path()
        && let Some(name) = bundle.file_name().and_then(|n| n.to_str())
    {
        return name.to_owned();
    }
    if let Ok(term) = std::env::var("TERM_PROGRAM") {
        let trimmed = term.trim();
        if !trimmed.is_empty() {
            return match trimmed {
                "Apple_Terminal" => "Terminal.app".into(),
                "iTerm.app" => "iTerm2".into(),
                "vscode" => "Visual Studio Code".into(),
                "ghostty" => "Ghostty".into(),
                other => other.to_owned(),
            };
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(name) = exe.file_name().and_then(|n| n.to_str())
    {
        return name.to_owned();
    }
    "Plugged-In".into()
}

/// Query live status for a single [`PermissionKind`].
#[must_use]
pub fn check_permission(kind: PermissionKind) -> PermissionStatus {
    #[cfg(target_os = "macos")]
    {
        match kind {
            PermissionKind::Accessibility => {
                if crate::macos::has_accessibility_permission() {
                    PermissionStatus::Granted
                } else {
                    PermissionStatus::Missing
                }
            }
            PermissionKind::ScreenRecording => {
                // SAFETY: `CGPreflightScreenCaptureAccess` is a read-only macOS TCC query.
                let granted = unsafe { crate::macos::ffi::CGPreflightScreenCaptureAccess() };
                if granted {
                    PermissionStatus::Granted
                } else {
                    PermissionStatus::Missing
                }
            }
            PermissionKind::FullDiskAccess => probe_macos_full_disk_access(),
        }
    }
    #[cfg(target_os = "linux")]
    {
        match kind {
            PermissionKind::Accessibility => {
                let uinput_ok = std::fs::OpenOptions::new()
                    .write(true)
                    .open("/dev/uinput")
                    .is_ok();
                let portal_ok = crate::linux::has_persisted_remote_desktop_token();
                if uinput_ok || portal_ok {
                    PermissionStatus::Granted
                } else {
                    PermissionStatus::Missing
                }
            }
            PermissionKind::ScreenRecording => {
                let monitor_ok = crate::linux::has_persisted_screencast_token_for(
                    crate::linux::ScreenCastMode::Monitor,
                );
                let virt_ok = crate::linux::has_persisted_screencast_token_for(
                    crate::linux::ScreenCastMode::Virtual,
                );
                if monitor_ok || virt_ok {
                    PermissionStatus::Granted
                } else {
                    PermissionStatus::Missing
                }
            }
            PermissionKind::FullDiskAccess => PermissionStatus::NotApplicable,
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = kind;
        PermissionStatus::NotApplicable
    }
}

#[cfg(target_os = "macos")]
fn probe_macos_full_disk_access() -> PermissionStatus {
    // Non-destructive read check of macOS TCC-gated user paths: `Ok` => Full Disk Access granted;
    // `PermissionDenied` => Missing. Never modifies any file.
    let mut candidates = Vec::new();
    if let Ok(home) = std::env::var("HOME") {
        let h = PathBuf::from(home);
        candidates.push(h.join("Library/Application Support/com.apple.TCC/TCC.db"));
        candidates.push(h.join("Library/Safari/Bookmarks.plist"));
        candidates.push(h.join("Library/Mail"));
    }
    candidates.push(PathBuf::from(
        "/Library/Application Support/com.apple.TCC/TCC.db",
    ));

    let mut saw_denied = false;
    for path in candidates {
        match std::fs::metadata(&path) {
            Ok(meta) => {
                let res = if meta.is_dir() {
                    std::fs::read_dir(&path).map(|_| ())
                } else {
                    std::fs::File::open(&path).map(|_| ())
                };
                match res {
                    Ok(()) => return PermissionStatus::Granted,
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                        saw_denied = true;
                    }
                    Err(_) => {}
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                saw_denied = true;
            }
            Err(_) => {}
        }
    }
    let _ = saw_denied;
    PermissionStatus::Missing
}

/// Probe all declared [`PermissionKind`] entries and return a complete [`PermissionReport`].
#[must_use]
pub fn probe_permissions() -> PermissionReport {
    let app_bundle_path = current_app_bundle_path().map(|p| p.display().to_string());
    let responsible_app = detect_responsible_app();

    #[cfg(target_os = "macos")]
    let os_label = "macOS (TCC Privacy & Security)".to_owned();
    #[cfg(target_os = "linux")]
    let os_label = "Linux (Wayland Portals + uinput/VA-API)".to_owned();
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let os_label = "Unsupported OS".to_owned();

    let entries = PermissionKind::ALL
        .iter()
        .map(|&kind| {
            let status = check_permission(kind);
            let detail = build_detail(kind, status, &responsible_app);
            PermissionEntry {
                kind,
                status,
                requires_relaunch: cfg!(target_os = "macos") && kind.requires_relaunch_on_macos(),
                auto_registers_in_settings: cfg!(target_os = "macos")
                    && kind.auto_registers_on_macos(),
                detail,
            }
        })
        .collect();

    PermissionReport {
        os_label,
        app_bundle_path,
        responsible_app,
        entries,
    }
}

fn build_detail(kind: PermissionKind, status: PermissionStatus, responsible_app: &str) -> String {
    #[cfg(target_os = "macos")]
    {
        match (kind, status) {
            (PermissionKind::Accessibility, PermissionStatus::Granted) => {
                format!("Granted for {responsible_app} (CGEventTap & CGEventPost ready).")
            }
            (PermissionKind::Accessibility, PermissionStatus::Missing) => {
                format!(
                    "Enable {responsible_app} in System Settings -> Accessibility (takes effect immediately; if already checked after a rebuild, toggle OFF then ON)."
                )
            }
            (PermissionKind::ScreenRecording, PermissionStatus::Granted) => {
                format!("Granted for {responsible_app} (ScreenCaptureKit capture ready).")
            }
            (PermissionKind::ScreenRecording, PermissionStatus::Missing) => {
                format!(
                    "Enable {responsible_app} in System Settings -> Screen & System Audio Recording, then click Relaunch."
                )
            }
            (PermissionKind::FullDiskAccess, PermissionStatus::Granted) => {
                format!("Granted for {responsible_app} (protected paths & VM disks accessible).")
            }
            (PermissionKind::FullDiskAccess, PermissionStatus::Missing) => {
                format!(
                    "Optional for now (prepared for VM disk images & backups). Click Reveal in Finder and drag {responsible_app} into System Settings -> Full Disk Access."
                )
            }
            (_, PermissionStatus::NotApplicable) => kind.reason().to_owned(),
        }
    }
    #[cfg(target_os = "linux")]
    {
        let _ = responsible_app;
        match (kind, status) {
            (PermissionKind::Accessibility, PermissionStatus::Granted) => {
                "Ready via /dev/uinput or persisted GNOME RemoteDesktop EIS token.".into()
            }
            (PermissionKind::Accessibility, PermissionStatus::Missing) => {
                "Add user to the 'input' group (for /dev/uinput) or approve GNOME RemoteDesktop portal."
                    .into()
            }
            (PermissionKind::ScreenRecording, PermissionStatus::Granted) => {
                "Persisted GNOME ScreenCast portal restore token ready for silent reconnect.".into()
            }
            (PermissionKind::ScreenRecording, PermissionStatus::Missing) => {
                "Approve the one-time GNOME ScreenCast dialog when starting screen sharing; token is saved automatically."
                    .into()
            }
            (PermissionKind::FullDiskAccess, _) => {
                "Standard Linux filesystem permissions apply (no macOS TCC Full Disk Access gate)."
                    .into()
            }
            (_, PermissionStatus::NotApplicable) => kind.reason().to_owned(),
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (status, responsible_app);
        kind.reason().to_owned()
    }
}

/// Trigger Apple's native TCC registration API (so the app appears in System Settings without
/// hunting via `+`) and open the exact macOS System Settings privacy pane.
pub fn request_and_open_settings(kind: PermissionKind) -> Result<(), PlatformError> {
    #[cfg(target_os = "macos")]
    {
        match kind {
            PermissionKind::Accessibility => {
                prompt_macos_accessibility();
            }
            PermissionKind::ScreenRecording => {
                // SAFETY: `CGRequestScreenCaptureAccess` registers the app in Screen Recording TCC.
                let _ = unsafe { crate::macos::ffi::CGRequestScreenCaptureAccess() };
            }
            PermissionKind::FullDiskAccess => {
                // Apple provides no programmatic registration API for Full Disk Access;
                // deep-linking to the pane (paired with Reveal in Finder) is the supported path.
            }
        }
        open_permission_settings(kind)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = kind;
        Err(PlatformError::Unavailable(
            "System Settings deep-links are macOS-only".into(),
        ))
    }
}

#[cfg(target_os = "macos")]
fn prompt_macos_accessibility() {
    use crate::macos::ffi::*;
    // SAFETY: Builds a 1-entry CFDictionary `{ kAXTrustedCheckOptionPrompt: kCFBooleanTrue }`,
    // calls `AXIsProcessTrustedWithOptions` (which registers the app in System Settings ->
    // Accessibility and shows macOS's prompt), and releases the CFDictionary immediately.
    unsafe {
        let key = kAXTrustedCheckOptionPrompt.cast::<std::ffi::c_void>();
        let val = kCFBooleanTrue;
        let keys = [key];
        let vals = [val];
        let dict = CFDictionaryCreate(
            std::ptr::null(),
            keys.as_ptr(),
            vals.as_ptr(),
            1,
            &raw const kCFTypeDictionaryKeyCallBacks,
            &raw const kCFTypeDictionaryValueCallBacks,
        );
        if !dict.is_null() {
            let _ = AXIsProcessTrustedWithOptions(dict);
            CFRelease(dict);
        }
    }
}

/// Open the exact macOS System Settings privacy pane for `kind`.
pub fn open_permission_settings(kind: PermissionKind) -> Result<(), PlatformError> {
    #[cfg(target_os = "macos")]
    {
        let status = std::process::Command::new("/usr/bin/open")
            .arg(kind.macos_settings_url())
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(PlatformError::Unavailable(format!(
                "/usr/bin/open exited with status {status}"
            )))
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = kind;
        Err(PlatformError::Unavailable(
            "System Settings deep-links are macOS-only".into(),
        ))
    }
}

/// Open Finder with the currently running `.app` bundle (or executable) selected so the user
/// can drag it straight onto System Settings (especially for Full Disk Access).
pub fn reveal_current_app_in_finder() -> Result<(), PlatformError> {
    #[cfg(target_os = "macos")]
    {
        let target = current_app_bundle_path()
            .or_else(|| std::env::current_exe().ok())
            .ok_or_else(|| PlatformError::Unavailable("could not resolve current app path".into()))?;
        let status = std::process::Command::new("/usr/bin/open")
            .arg("-R")
            .arg(&target)
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(PlatformError::Unavailable(format!(
                "/usr/bin/open -R exited with status {status}"
            )))
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err(PlatformError::Unavailable(
            "Reveal in Finder is macOS-only".into(),
        ))
    }
}

/// Spawn a detached relaunch of the current macOS `.app` bundle and exit the current process so
/// permissions requiring restart (Screen Recording, Full Disk Access) take effect cleanly.
pub fn relaunch_current_app() -> Result<(), PlatformError> {
    #[cfg(target_os = "macos")]
    {
        let bundle = current_app_bundle_path().ok_or_else(|| {
            PlatformError::Unavailable(
                "relaunch is only available when running from a .app bundle (e.g. /Applications/Somewhere.app)".into(),
            )
        })?;
        std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("sleep 0.45 && /usr/bin/open -n \"$1\"")
            .arg("_")
            .arg(&bundle)
            .spawn()?;
        std::process::exit(0);
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err(PlatformError::Unavailable(
            "bundle relaunch is macOS-only".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_permissions_returns_all_declared_kinds_without_panicking() {
        let report = probe_permissions();
        assert_eq!(report.entries.len(), PermissionKind::ALL.len());
        assert!(!report.responsible_app.is_empty());
        for &kind in PermissionKind::ALL {
            assert!(report.entry(kind).is_some(), "missing entry for {kind:?}");
        }
    }
}
