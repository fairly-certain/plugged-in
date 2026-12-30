//! User-private POSIX custody for durable identity secrets (ADR-005 §2 `FileIdentityStore` seam).
//!
//! Mirrors the hardened `portal_token.rs` pattern, but fails loudly instead of silently:
//! - No shared `/tmp` fallback: the default directory is disabled when `HOME` (and, on Linux,
//!   `XDG_STATE_HOME`) does not resolve to an absolute user directory.
//! - User-owned `0o700` identity directory (rejects symlinks, non-directories and foreign owners;
//!   repairs the mode only after verifying `uid == geteuid()`).
//! - Reads open the secret once with `O_NOFOLLOW` and verify regular-file type, owner and
//!   `0o600` (no group/other bits) on the open fd. Unsafe files are an `Err`, never `Ok(None)`.
//! - Writes use an exclusive (`O_CREAT | O_EXCL`) unique `0o600` temp file + `sync_all` + atomic
//!   rename. Secret bytes read back are held in [`Zeroizing`] buffers.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use zeroize::Zeroizing;

use crate::traits::PlatformError;

/// Upper bound on a secret file's size (an `ML-DSA-65` PKCS#8 key is ~4 KiB).
pub const MAX_SECRET_FILE_BYTES: u64 = 64 * 1024;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn current_euid() -> u32 {
    // SAFETY: `libc::geteuid` takes no pointers or shared state and is always safe to call.
    unsafe { libc::geteuid() }
}

fn denied(msg: impl Into<String>) -> PlatformError {
    PlatformError::Io(io::Error::new(io::ErrorKind::PermissionDenied, msg.into()))
}

fn invalid(msg: impl Into<String>) -> PlatformError {
    PlatformError::Io(io::Error::new(io::ErrorKind::InvalidInput, msg.into()))
}

/// Shared or root locations that must never hold identity secrets (or serve as `HOME`).
fn is_shared_system_dir(path: &Path) -> bool {
    ["/", "/tmp", "/private/tmp", "/var/tmp"]
        .iter()
        .any(|shared| path == Path::new(shared))
}

fn usable_base(path: Option<PathBuf>) -> Option<PathBuf> {
    path.filter(|p| p.is_absolute() && !is_shared_system_dir(p))
}

/// Per-OS default identity directory layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IdentityDirLayout {
    /// `$HOME/Library/Application Support/plugged-in/identity`.
    MacOs,
    /// `$XDG_STATE_HOME/plugged-in/identity`, else `$HOME/.local/state/plugged-in/identity`.
    Xdg,
}

impl IdentityDirLayout {
    const fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::MacOs
        } else {
            Self::Xdg
        }
    }
}

/// Resolve the user-private `plugged-in` identity directory for the current OS.
///
/// Returns `None` when no trusted absolute user directory is configured (never falls back to `/tmp`).
#[must_use]
pub fn default_identity_dir() -> Option<PathBuf> {
    default_identity_dir_from(
        IdentityDirLayout::current(),
        std::env::var_os("XDG_STATE_HOME").map(PathBuf::from),
        std::env::var_os("HOME").map(PathBuf::from),
    )
}

fn default_identity_dir_from(
    layout: IdentityDirLayout,
    xdg_state_home: Option<PathBuf>,
    home: Option<PathBuf>,
) -> Option<PathBuf> {
    match layout {
        IdentityDirLayout::MacOs => usable_base(home).map(|home| {
            home.join("Library")
                .join("Application Support")
                .join("plugged-in")
                .join("identity")
        }),
        IdentityDirLayout::Xdg => usable_base(xdg_state_home)
            .map(|state| state.join("plugged-in").join("identity"))
            .or_else(|| {
                usable_base(home).map(|home| {
                    home.join(".local")
                        .join("state")
                        .join("plugged-in")
                        .join("identity")
                })
            }),
    }
}

/// Create (`0o700`) or verify a user-private identity directory, repairing its mode if needed.
///
/// # Errors
/// Rejects shared system directories (`/`, `/tmp`), symlinks, non-directories, and directories not
/// owned by the effective UID.
pub fn ensure_private_identity_dir(dir: &Path) -> Result<(), PlatformError> {
    if is_shared_system_dir(dir) {
        return Err(denied(format!(
            "refusing to use shared system directory {} for identity secrets",
            dir.display()
        )));
    }
    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
            fs::symlink_metadata(dir)?
        }
        Err(e) => return Err(e.into()),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(invalid(format!(
            "identity directory {} is not a regular directory",
            dir.display()
        )));
    }
    if meta.uid() != current_euid() {
        return Err(denied(format!(
            "identity directory {} is not owned by the current user",
            dir.display()
        )));
    }
    if (meta.mode() & 0o777) != 0o700 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn parent_dir(path: &Path) -> Result<&Path, PlatformError> {
    match path.parent() {
        Some(p) if p.as_os_str().is_empty() => Ok(Path::new(".")),
        Some(p) => Ok(p),
        None => Err(invalid(format!(
            "secret path {} has no parent directory",
            path.display()
        ))),
    }
}

/// Read a secret file created by [`write_private_secret_file`].
///
/// Returns `Ok(None)` only when the file (or its directory) does not exist.
///
/// # Errors
/// Fails closed when the parent directory is a symlink, not a directory, foreign-owned, or has
/// group/other mode bits; when the file is a symlink, not a regular file, foreign-owned, has any
/// group/other mode bits (e.g. `0o644`), exceeds [`MAX_SECRET_FILE_BYTES`], or changes size mid-read.
pub fn read_private_secret_file(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, PlatformError> {
    let parent = parent_dir(path)?;
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(denied(format!(
                    "identity directory {} is a symlink or not a directory",
                    parent.display()
                )));
            }
            if meta.uid() != current_euid() {
                return Err(denied(format!(
                    "identity directory {} is not owned by the current user",
                    parent.display()
                )));
            }
            if (meta.mode() & 0o077) != 0 {
                return Err(denied(format!(
                    "identity directory {} is accessible to group/other (mode {:o})",
                    parent.display(),
                    meta.mode() & 0o777
                )));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    }

    // `O_NONBLOCK` keeps a planted FIFO from blocking the open; it has no effect on regular files.
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(denied(format!(
                "refusing to follow symlinked secret file {}",
                path.display()
            )));
        }
        Err(e) => return Err(e.into()),
    };

    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(denied(format!(
            "secret file {} is not a regular file",
            path.display()
        )));
    }
    if meta.uid() != current_euid() {
        return Err(denied(format!(
            "secret file {} is not owned by the current user",
            path.display()
        )));
    }
    if (meta.mode() & 0o077) != 0 {
        return Err(denied(format!(
            "secret file {} is accessible to group/other (mode {:o})",
            path.display(),
            meta.mode() & 0o777
        )));
    }
    if meta.len() > MAX_SECRET_FILE_BYTES {
        return Err(invalid(format!(
            "secret file {} exceeds {MAX_SECRET_FILE_BYTES} bytes",
            path.display()
        )));
    }

    // Exact-size buffer so the secret is never reallocated (leaving unzeroed copies behind).
    let len = usize::try_from(meta.len()).map_err(|_| invalid("secret file length overflow"))?;
    let mut buf = Zeroizing::new(vec![0u8; len]);
    file.read_exact(&mut buf)?;
    let mut probe = [0u8; 1];
    if file.read(&mut probe)? != 0 {
        return Err(invalid(format!(
            "secret file {} changed size while being read",
            path.display()
        )));
    }
    Ok(Some(buf))
}

/// Atomically write `secret` to `path` inside a verified `0o700` user-owned directory, using an
/// exclusively created unique `0o600` temp file, `sync_all`, and `rename`.
///
/// # Errors
/// Rejects unsafe parent directories (see [`ensure_private_identity_dir`]) and an existing target
/// that is a symlink, not a regular file, or foreign-owned.
pub fn write_private_secret_file(path: &Path, secret: &[u8]) -> Result<(), PlatformError> {
    let parent = parent_dir(path)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| invalid(format!("invalid secret filename in {}", path.display())))?;

    ensure_private_identity_dir(parent)?;

    match fs::symlink_metadata(path) {
        Ok(existing) => {
            if existing.file_type().is_symlink()
                || !existing.is_file()
                || existing.uid() != current_euid()
            {
                return Err(denied(format!(
                    "refusing to overwrite symlink, non-regular, or foreign-owned secret file {}",
                    path.display()
                )));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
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
                let res = (|| -> io::Result<()> {
                    file.write_all(secret)?;
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "home(files): durable identity secret persistence"
                    )]
                    file.sync_all()?;
                    drop(file);
                    fs::rename(&tmp, path)?;
                    Ok(())
                })();
                if let Err(e) = res {
                    let _ = fs::remove_file(&tmp);
                    return Err(e.into());
                }
                // Best-effort durability of the rename itself.
                if let Ok(dir) = File::open(parent) {
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "home(files): best-effort parent directory fsync after atomic rename"
                    )]
                    let _ = dir.sync_all();
                }
                return Ok(());
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => last_err = Some(e),
            Err(e) => return Err(e.into()),
        }
    }
    Err(last_err
        .unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "could not allocate unique temp file for identity secret",
            )
        })
        .into())
}

/// Remove a secret file if present.
///
/// # Errors
/// Rejects symlinks, non-regular files, and foreign-owned files. A missing file is `Ok(())`.
pub fn remove_private_secret_file(path: &Path) -> Result<(), PlatformError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.uid() != current_euid() {
        return Err(denied(format!(
            "refusing to remove symlink, non-regular, or foreign-owned secret file {}",
            path.display()
        )));
    }
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn unique_test_dir(label: &str) -> PathBuf {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "plugged-in-identity-store-test-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn mode_of(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().mode() & 0o777
    }

    fn is_permission_denied(err: &PlatformError) -> bool {
        matches!(err, PlatformError::Io(e) if e.kind() == io::ErrorKind::PermissionDenied)
    }

    #[test]
    fn default_dir_layouts_never_fall_back_to_tmp() {
        use IdentityDirLayout::{MacOs, Xdg};
        let home = || Some(PathBuf::from("/Users/alice"));

        assert_eq!(
            default_identity_dir_from(MacOs, None, home()),
            Some(PathBuf::from(
                "/Users/alice/Library/Application Support/plugged-in/identity"
            ))
        );
        assert_eq!(
            default_identity_dir_from(MacOs, Some(PathBuf::from("/state")), None),
            None,
            "macOS ignores XDG_STATE_HOME and needs HOME"
        );
        assert_eq!(
            default_identity_dir_from(MacOs, None, Some(PathBuf::from("/tmp"))),
            None
        );
        assert_eq!(
            default_identity_dir_from(MacOs, None, Some(PathBuf::from("rel"))),
            None
        );

        assert_eq!(
            default_identity_dir_from(Xdg, Some(PathBuf::from("/home/a/.state")), home()),
            Some(PathBuf::from("/home/a/.state/plugged-in/identity"))
        );
        assert_eq!(
            default_identity_dir_from(Xdg, Some(PathBuf::from("/tmp")), home()),
            Some(PathBuf::from(
                "/Users/alice/.local/state/plugged-in/identity"
            ))
        );
        assert_eq!(
            default_identity_dir_from(Xdg, Some(PathBuf::from("relative")), home()),
            Some(PathBuf::from(
                "/Users/alice/.local/state/plugged-in/identity"
            ))
        );
        for layout in [MacOs, Xdg] {
            assert_eq!(default_identity_dir_from(layout, None, None), None);
            assert_eq!(
                default_identity_dir_from(
                    layout,
                    Some(PathBuf::from("/tmp/")),
                    Some(PathBuf::from("/tmp"))
                ),
                None
            );
            assert_eq!(
                default_identity_dir_from(layout, None, Some(PathBuf::from("/"))),
                None
            );
        }
        if let Some(dir) = default_identity_dir() {
            assert!(dir.is_absolute());
            assert!(dir.ends_with("plugged-in/identity"));
            assert!(!dir.starts_with("/tmp"));
        }
    }

    #[test]
    fn ensure_dir_creates_0700_and_repairs_mode() {
        let root = unique_test_dir("ensure");
        let created = root.join("a").join("identity");
        ensure_private_identity_dir(&created).unwrap();
        assert_eq!(mode_of(&created), 0o700);

        let loose = root.join("loose");
        fs::create_dir(&loose).unwrap();
        fs::set_permissions(&loose, fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_identity_dir(&loose).unwrap();
        assert_eq!(mode_of(&loose), 0o700, "mode must be repaired to 0700");

        assert!(ensure_private_identity_dir(Path::new("/tmp")).is_err());
        assert!(ensure_private_identity_dir(Path::new("/")).is_err());

        let file = root.join("not-a-dir");
        fs::write(&file, b"x").unwrap();
        assert!(ensure_private_identity_dir(&file).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn write_read_overwrite_and_remove_roundtrip() {
        let root = unique_test_dir("roundtrip");
        let dir = root.join("identity");
        let secret = dir.join("device.pk8");

        assert!(
            read_private_secret_file(&secret).unwrap().is_none(),
            "missing dir"
        );
        write_private_secret_file(&secret, b"first-secret").unwrap();
        assert_eq!(mode_of(&dir), 0o700);
        assert_eq!(mode_of(&secret), 0o600);
        assert_eq!(
            read_private_secret_file(&secret)
                .unwrap()
                .as_deref()
                .map(Vec::as_slice),
            Some(&b"first-secret"[..])
        );

        write_private_secret_file(&secret, b"second").unwrap();
        assert_eq!(mode_of(&secret), 0o600);
        assert_eq!(
            read_private_secret_file(&secret)
                .unwrap()
                .as_deref()
                .map(Vec::as_slice),
            Some(&b"second"[..])
        );
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "temp files must not linger");

        remove_private_secret_file(&secret).unwrap();
        assert!(read_private_secret_file(&secret).unwrap().is_none());
        remove_private_secret_file(&secret).unwrap();

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_group_or_world_readable_secret_and_parent() {
        let root = unique_test_dir("modes");
        let dir = root.join("identity");
        let secret = dir.join("device.pk8");
        write_private_secret_file(&secret, b"secret").unwrap();

        fs::set_permissions(&secret, fs::Permissions::from_mode(0o644)).unwrap();
        let err = read_private_secret_file(&secret).unwrap_err();
        assert!(
            is_permission_denied(&err),
            "0644 secret must be Err, got {err}"
        );
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(read_private_secret_file(&secret).is_err());
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_private_secret_file(&secret).unwrap().is_some());

        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        let err = read_private_secret_file(&secret).unwrap_err();
        assert!(
            is_permission_denied(&err),
            "0755 parent must be Err, got {err}"
        );
        // A write repairs the parent back to 0700.
        write_private_secret_file(&secret, b"secret").unwrap();
        assert_eq!(mode_of(&dir), 0o700);
        assert!(read_private_secret_file(&secret).unwrap().is_some());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_symlinked_directory() {
        let root = unique_test_dir("symdir");
        let real = root.join("real");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(real.join("device.pk8"), b"secret").unwrap();
        fs::set_permissions(real.join("device.pk8"), fs::Permissions::from_mode(0o600)).unwrap();
        let link = root.join("link");
        symlink(&real, &link).unwrap();

        assert!(ensure_private_identity_dir(&link).is_err());
        assert!(write_private_secret_file(&link.join("device.pk8"), b"x").is_err());
        let err = read_private_secret_file(&link.join("device.pk8")).unwrap_err();
        assert!(is_permission_denied(&err), "{err}");
        assert_eq!(fs::read(real.join("device.pk8")).unwrap(), b"secret");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_symlinked_secret_file_on_read_write_and_remove() {
        let root = unique_test_dir("symfile");
        let dir = root.join("identity");
        ensure_private_identity_dir(&dir).unwrap();
        let decoy = root.join("decoy.pk8");
        fs::write(&decoy, b"original").unwrap();
        fs::set_permissions(&decoy, fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.join("device.pk8");
        symlink(&decoy, &link).unwrap();

        let err = read_private_secret_file(&link).unwrap_err();
        assert!(
            is_permission_denied(&err),
            "symlink read must be Err, got {err}"
        );
        assert!(write_private_secret_file(&link, b"overwrite").is_err());
        assert!(remove_private_secret_file(&link).is_err());
        assert_eq!(fs::read(&decoy).unwrap(), b"original");
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );

        // Dangling symlinks are rejected too, never reported as missing.
        let dangling = dir.join("dangling.pk8");
        symlink(root.join("nope"), &dangling).unwrap();
        assert!(read_private_secret_file(&dangling).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_non_regular_and_oversized_secrets() {
        let root = unique_test_dir("nonregular");
        let dir = root.join("identity");
        ensure_private_identity_dir(&dir).unwrap();

        let subdir = dir.join("device.pk8");
        fs::create_dir(&subdir).unwrap();
        fs::set_permissions(&subdir, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(read_private_secret_file(&subdir).is_err());
        assert!(write_private_secret_file(&subdir, b"x").is_err());
        assert!(remove_private_secret_file(&subdir).is_err());

        let big = dir.join("big.pk8");
        let oversized = vec![0u8; usize::try_from(MAX_SECRET_FILE_BYTES).unwrap() + 1];
        write_private_secret_file(&big, &oversized).unwrap();
        assert!(read_private_secret_file(&big).is_err());

        let _ = fs::remove_dir_all(&root);
    }
}
