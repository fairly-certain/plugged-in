//! Safe, user-private persistence for `xdg-desktop-portal` `restore_token` files.
//!
//! Enforces:
//! - No shared `/tmp` fallback: persistence is disabled when neither `XDG_STATE_HOME`
//!   nor `HOME` resolves to an absolute user directory.
//! - User-owned `0o700` application directory (rejects symlinks; repairs mode only after
//!   verifying `uid == geteuid()`).
//! - Exclusive (`O_CREAT | O_EXCL`) unique `0o600` temp file + `sync_all` + atomic rename.
//! - Symlink and foreign-owner rejection on read, write, and removal.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn current_euid() -> u32 {
    // SAFETY: `libc::geteuid` takes no pointers or shared state and is always safe to call.
    unsafe { libc::geteuid() }
}

/// Resolve the user-private `plugged-in` state directory from `XDG_STATE_HOME` or `HOME`.
/// Returns `None` when neither environment variable yields an absolute directory path
/// (never falls back to `/tmp`).
pub(crate) fn token_state_dir() -> Option<PathBuf> {
    token_state_dir_from(
        std::env::var_os("XDG_STATE_HOME").map(PathBuf::from),
        std::env::var_os("HOME").map(PathBuf::from),
    )
}

fn token_state_dir_from(xdg_state_home: Option<PathBuf>, home: Option<PathBuf>) -> Option<PathBuf> {
    if let Some(state) = xdg_state_home
        && state.is_absolute()
        && state != Path::new("/tmp")
    {
        return Some(state.join("plugged-in"));
    }
    if let Some(home) = home
        && home.is_absolute()
        && home != Path::new("/tmp")
    {
        return Some(home.join(".local").join("state").join("plugged-in"));
    }
    None
}

/// Resolve the full path for a named portal token file inside the user-private state dir.
pub(crate) fn token_path(filename: &str) -> Option<PathBuf> {
    token_state_dir().map(|dir| dir.join(filename))
}

fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    if dir == Path::new("/tmp") || dir == Path::new("/") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "refusing to use shared system directory for portal tokens",
        ));
    }
    if !dir.exists() {
        DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "portal token state path is not a regular directory",
        ));
    }
    let euid = current_euid();
    if meta.uid() != euid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "portal token state directory is not owned by the current user",
        ));
    }
    if (meta.mode() & 0o777) != 0o700 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Read a non-empty persisted portal token if present, opening once with `O_NOFOLLOW`
/// and verifying file type, owner, and strict `0o600` (no group/other bits) on the open fd.
pub(crate) fn read_token_at(path: &Path) -> Option<String> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.uid() != current_euid() || (meta.mode() & 0o077) != 0 {
        return None;
    }
    let mut buf = String::new();
    file.read_to_string(&mut buf).ok()?;
    let trimmed = buf.trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

/// Read a named portal token from the user-private state directory.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn read_token(filename: &str) -> Option<String> {
    let path = token_path(filename)?;
    read_token_at(&path)
}

/// Returns `true` if a valid non-empty persisted token exists for `filename`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn has_token(filename: &str) -> bool {
    read_token(filename).is_some()
}

/// Remove a persisted token file if present (rejecting symlinks).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn remove_token(filename: &str) {
    let Some(path) = token_path(filename) else {
        return;
    };
    if let Ok(meta) = fs::symlink_metadata(&path)
        && !meta.file_type().is_symlink()
        && meta.uid() == current_euid()
    {
        let _ = fs::remove_file(&path);
    }
}

/// Atomically persist `token` to `path` inside a verified `0o700` user-owned directory,
/// using an exclusively created unique `0o600` temp file.
pub(crate) fn write_token_at(path: &Path, token: &str) -> std::io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "portal token path has no parent directory",
        )
    })?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid filename"))?;

    ensure_private_dir(parent)?;

    if let Ok(existing) = fs::symlink_metadata(path)
        && (existing.file_type().is_symlink()
            || !existing.is_file()
            || existing.uid() != current_euid())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "refusing to overwrite symlink or non-owned token file",
        ));
    }

    let pid = std::process::id();
    let mut last_err = None;
    for _ in 0..16 {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".{name}.tmp.{pid}.{seq}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
        {
            Ok(mut file) => {
                let res = (|| -> std::io::Result<()> {
                    file.write_all(token.as_bytes())?;
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "home(files): durable portal token persistence"
                    )]
                    file.sync_all()?;
                    drop(file);
                    fs::rename(&tmp, path)?;
                    Ok(())
                })();
                if res.is_err() {
                    let _ = fs::remove_file(&tmp);
                }
                return res;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "could not allocate unique temp file for portal token",
        )
    }))
}

/// Persist a named portal token inside the user-private state directory.
/// Silently no-ops when no trusted user state directory is configured.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn write_token(filename: &str, token: &str) {
    if let Some(path) = token_path(filename) {
        let _ = write_token_at(&path, token);
    }
}

/// Outcome class of a failed `xdg-desktop-portal` request, used to decide whether the
/// persisted `restore_token` must be forgotten.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortalFailure {
    /// The portal answered with an explicit `org.freedesktop.portal.Request::Response`
    /// code (`1` = user cancelled / denied, `2` = interaction ended otherwise).
    ResponseCode(u32),
    /// Anything else: D-Bus timeouts, portal service restarts, stream disconnects, transient
    /// compositor errors. The persisted token stays valid and MUST be kept.
    Transient,
}

/// Delete the persisted restore token ONLY on explicit user denial / cancellation response
/// codes `1` or `2`; never on transient D-Bus or stream failures.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[must_use]
pub const fn portal_failure_forgets_token(failure: PortalFailure) -> bool {
    matches!(failure, PortalFailure::ResponseCode(1 | 2))
}

/// Unattended guard: when `PLUGGED_IN_UNATTENDED=1` and no restore token is persisted, fail
/// fast with `needs_consent` instead of waiting 30 s on an invisible consent dialog.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn unattended_requires_token() -> bool {
    std::env::var("PLUGGED_IN_UNATTENDED").is_ok_and(|v| matches!(v.trim(), "1" | "true" | "yes"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn token_is_forgotten_only_on_denial_codes_1_and_2() {
        assert!(portal_failure_forgets_token(PortalFailure::ResponseCode(1)));
        assert!(portal_failure_forgets_token(PortalFailure::ResponseCode(2)));
        assert!(!portal_failure_forgets_token(PortalFailure::ResponseCode(
            0
        )));
        assert!(!portal_failure_forgets_token(PortalFailure::ResponseCode(
            3
        )));
        assert!(!portal_failure_forgets_token(PortalFailure::Transient));
    }

    #[test]
    fn transient_failure_preserves_persisted_token_file_but_denial_removes_it() {
        let dir = unique_test_dir("portal-failure");
        let path = dir.join("screencast_virtual_token.txt");
        write_token_at(&path, "restore-abc").expect("write token");
        // Transient D-Bus timeout / service restart / stream disconnect: keep.
        if portal_failure_forgets_token(PortalFailure::Transient) {
            let _ = std::fs::remove_file(&path);
        }
        assert_eq!(read_token_at(&path).as_deref(), Some("restore-abc"));
        // Explicit user denial (code 1): forget.
        if portal_failure_forgets_token(PortalFailure::ResponseCode(1)) {
            let _ = std::fs::remove_file(&path);
        }
        assert_eq!(read_token_at(&path), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    use super::*;
    use std::os::unix::fs::symlink;

    fn unique_test_dir(label: &str) -> PathBuf {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "plugged-in-portal-token-test-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn no_tmp_fallback_when_home_and_xdg_missing() {
        assert_eq!(token_state_dir_from(None, None), None);
        assert_eq!(
            token_state_dir_from(Some(PathBuf::from("relative/path")), None),
            None
        );
        assert_eq!(
            token_state_dir_from(Some(PathBuf::from("/tmp")), Some(PathBuf::from("/tmp"))),
            None
        );
    }

    #[test]
    fn write_and_read_enforce_private_modes_and_repair_dir_mode() {
        let root = unique_test_dir("modes");
        let app_dir = root.join("plugged-in");
        fs::create_dir(&app_dir).unwrap();
        fs::set_permissions(&app_dir, fs::Permissions::from_mode(0o755)).unwrap();

        let token_file = app_dir.join("remote_desktop_token.txt");
        write_token_at(&token_file, "secret-restore-token\n").unwrap();

        let dir_mode = fs::symlink_metadata(&app_dir).unwrap().mode() & 0o777;
        let file_mode = fs::symlink_metadata(&token_file).unwrap().mode() & 0o777;
        assert_eq!(
            dir_mode, 0o700,
            "state directory mode must be repaired to 0700"
        );
        assert_eq!(file_mode, 0o600, "token file mode must be 0600");
        assert_eq!(
            read_token_at(&token_file).as_deref(),
            Some("secret-restore-token")
        );

        // Legacy group/world-readable token files must be rejected on read.
        fs::set_permissions(&token_file, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            read_token_at(&token_file),
            None,
            "must reject world/group-readable portal token files"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_symlink_directory_and_symlink_target_file() {
        let root = unique_test_dir("symlinks");
        let real_dir = root.join("real");
        fs::create_dir(&real_dir).unwrap();
        let sym_dir = root.join("link-dir");
        symlink(&real_dir, &sym_dir).unwrap();

        assert!(
            write_token_at(&sym_dir.join("tok.txt"), "abc").is_err(),
            "must reject symlinked state directory"
        );

        let app_dir = root.join("plugged-in");
        fs::create_dir(&app_dir).unwrap();
        let decoy = root.join("decoy.txt");
        fs::write(&decoy, "original").unwrap();
        let sym_file = app_dir.join("tok.txt");
        symlink(&decoy, &sym_file).unwrap();

        assert!(
            write_token_at(&sym_file, "overwrite").is_err(),
            "must reject symlinked token target file"
        );
        assert_eq!(
            read_token_at(&sym_file),
            None,
            "must refuse reading through symlinked token file"
        );
        assert_eq!(fs::read_to_string(&decoy).unwrap(), "original");

        let _ = fs::remove_dir_all(&root);
    }
}
