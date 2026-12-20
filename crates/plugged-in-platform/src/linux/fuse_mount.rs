//! Unprivileged Linux FUSE3 lazy virtual mount backed by [`LazyRemoteFs`].
//!
//! Uses a clean-room implementation of the Linux kernel FUSE ABI `7.31` (derived from the UAPI
//! `<linux/fuse.h>`, Apache-2.0 compatible) over `/dev/fuse` obtained via `fusermount3` and
//! `_FUSE_COMMFD` (`AF_UNIX` `SOCK_SEQPACKET` + `SCM_RIGHTS`). Requires zero external FUSE C
//! headers or new Cargo dependencies.

use std::collections::VecDeque;
use std::ffi::CString;
use std::fs::DirBuilder;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::lazy_fs::{LAZY_FS_ROOT_HANDLE, LazyFsEntry, LazyFsError, LazyRemoteFs};

// Linux kernel FUSE ABI 7.31 constants (clean-room from <linux/fuse.h>).
const FUSE_KERNEL_VERSION: u32 = 7;
const FUSE_KERNEL_MINOR_VERSION: u32 = 31;

const FUSE_IN_HEADER_LEN: usize = 40;
const FUSE_OUT_HEADER_LEN: usize = 16;
const FUSE_MIN_READ_BUFFER: usize = 8192;
const FUSE_DIRENT_HEADER_LEN: usize = 24;
const FUSE_ENTRY_OUT_LEN: usize = 128;
const FUSE_ATTR_OUT_LEN: usize = 104;
const FUSE_OPEN_OUT_LEN: usize = 16;
const FUSE_STATFS_OUT_LEN: usize = 80;
const FUSE_INIT_OUT_LEN: usize = 64;
const FUSE_INIT_IN_MIN_LEN: usize = 16;
const FUSE_READ_IN_LEN: usize = 40;
const FUSE_OPEN_IN_LEN: usize = 8;
const FUSE_ACCESS_IN_LEN: usize = 8;
const FUSE_BATCH_FORGET_IN_LEN: usize = 8;
const FUSE_FORGET_ONE_LEN: usize = 16;

// FUSE opcodes.
const FUSE_LOOKUP: u32 = 1;
const FUSE_FORGET: u32 = 2;
const FUSE_GETATTR: u32 = 3;
const FUSE_SETATTR: u32 = 4;
const FUSE_SYMLINK: u32 = 6;
const FUSE_MKNOD: u32 = 8;
const FUSE_MKDIR: u32 = 9;
const FUSE_UNLINK: u32 = 10;
const FUSE_RMDIR: u32 = 11;
const FUSE_RENAME: u32 = 12;
const FUSE_LINK: u32 = 13;
const FUSE_OPEN: u32 = 14;
const FUSE_READ: u32 = 15;
const FUSE_WRITE: u32 = 16;
const FUSE_STATFS: u32 = 17;
const FUSE_RELEASE: u32 = 18;
const FUSE_SETXATTR: u32 = 21;
const FUSE_REMOVEXATTR: u32 = 24;
const FUSE_FLUSH: u32 = 25;
const FUSE_INIT: u32 = 26;
const FUSE_OPENDIR: u32 = 27;
const FUSE_READDIR: u32 = 28;
const FUSE_RELEASEDIR: u32 = 29;
const FUSE_ACCESS: u32 = 34;
const FUSE_CREATE: u32 = 35;
const FUSE_INTERRUPT: u32 = 36;
const FUSE_DESTROY: u32 = 38;
const FUSE_BATCH_FORGET: u32 = 42;
const FUSE_FALLOCATE: u32 = 43;
const FUSE_RENAME2: u32 = 45;
const FUSE_COPY_FILE_RANGE: u32 = 47;
const FUSE_TMPFILE: u32 = 51;
const FUSE_COPY_FILE_RANGE_64: u32 = 53;

// FUSE init & open flags.
const FUSE_ASYNC_READ: u32 = 1 << 0;
const FUSE_BIG_WRITES: u32 = 1 << 5;
const FUSE_MAX_PAGES: u32 = 1 << 22;
const FOPEN_DIRECT_IO: u32 = 1 << 0;

// Linux directory entry types (`<dirent.h>`).
const DT_DIR: u32 = 4;
const DT_REG: u32 = 8;

const DEFAULT_FS_NAME: &str = "plugged-in-fs";
const DEFAULT_MAX_READAHEAD: u32 = 128 * 1024;
const MAX_SINGLE_READ_BYTES: usize = 1024 * 1024;
const MAX_FS_NAME_LEN: usize = 64;
const FUSE_PAGE_SIZE: u32 = 4096;
const FUSE_COMMFD_TIMEOUT: Duration = Duration::from_secs(5);
const FUSERMOUNT_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const WORKER_LAZY_JOIN_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_ATTR_CACHE_SECS: u64 = 1;
const FUSE_DEV_PATH: &str = "/dev/fuse";
const FUSE_WORKER_THREADS: usize = 16;
const FUSE_QUEUE_CAPACITY: usize = 32;

/// Configuration for an unprivileged Linux FUSE3 lazy virtual mount.
#[derive(Debug, Clone)]
pub struct LinuxFuseMountConfig {
    /// Directory where the virtual filesystem will be mounted.
    pub mount_point: PathBuf,
    /// Filesystem source name passed via `fsname=` (sanitised before invoking `fusermount3`).
    pub fs_name: String,
    /// Maximum kernel read-ahead in bytes (default `128 KiB`).
    pub max_readahead: u32,
    /// When `true`, sets `FOPEN_DIRECT_IO` on opened files to bypass the kernel page cache.
    /// Defaults to `false` (buffered page cache is faster for sequential reads and avoids
    /// splitting unaligned user buffers).
    pub direct_io: bool,
}

impl LinuxFuseMountConfig {
    /// Create a default configuration targeting `mount_point`.
    #[must_use]
    pub fn new(mount_point: impl Into<PathBuf>) -> Self {
        Self {
            mount_point: mount_point.into(),
            fs_name: DEFAULT_FS_NAME.to_string(),
            max_readahead: DEFAULT_MAX_READAHEAD,
            direct_io: false,
        }
    }
}

/// Active unprivileged FUSE3 mount backed by a [`LazyRemoteFs`].
///
/// Unmounts cleanly on [`Self::unmount`] or [`Drop`].
pub struct LinuxFuseMount {
    mount_point: PathBuf,
    shutdown: Arc<AtomicBool>,
    wake_fd: Arc<OwnedFd>,
    done: Arc<(Mutex<bool>, Condvar)>,
    worker: Option<JoinHandle<()>>,
    unmounted: bool,
}

impl std::fmt::Debug for LinuxFuseMount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinuxFuseMount")
            .field("mount_point", &self.mount_point)
            .field("unmounted", &self.unmounted)
            .finish()
    }
}

impl LinuxFuseMount {
    /// Return `true` if `/dev/fuse` is readable and writable and `fusermount3` is available on
    /// `PATH`.
    #[must_use]
    pub fn is_available() -> bool {
        let dev_fuse = c"/dev/fuse";
        // SAFETY: `dev_fuse` is a static NUL-terminated string literal passed to `access(2)`.
        let dev_ok = unsafe { libc::access(dev_fuse.as_ptr(), libc::R_OK | libc::W_OK) } == 0;
        dev_ok && find_fusermount3().is_some()
    }

    /// Safely unmount a stale or crashed FUSE mount at `mount_point` via `fusermount3 -uz`.
    ///
    /// Returns `Ok(())` if `mount_point` is not currently mounted or if lazy unmount succeeds.
    pub fn cleanup_stale_mount(mount_point: &Path) -> Result<(), String> {
        validate_mount_path_syntax(mount_point)?;
        if !is_mount_point_active(mount_point) {
            return Ok(());
        }
        let fusermount =
            find_fusermount3().ok_or_else(|| "fusermount3 not found on PATH".to_string())?;
        run_fusermount_unmount(&fusermount, mount_point, true)
    }

    /// Mount `backend` read-only at `cfg.mount_point` using unprivileged `fusermount3`.
    pub fn mount(
        cfg: LinuxFuseMountConfig,
        backend: Arc<dyn LazyRemoteFs>,
    ) -> Result<Self, String> {
        validate_mount_path_syntax(&cfg.mount_point)?;
        let fusermount =
            find_fusermount3().ok_or_else(|| "fusermount3 not found on PATH".to_string())?;
        let dev_fuse = c"/dev/fuse";
        // SAFETY: `dev_fuse` is a static NUL-terminated string literal passed to `access(2)`.
        if unsafe { libc::access(dev_fuse.as_ptr(), libc::R_OK | libc::W_OK) } != 0 {
            return Err(format!(
                "{FUSE_DEV_PATH} is not accessible for read/write: {}",
                io::Error::last_os_error()
            ));
        }

        // SAFETY: `geteuid`/`getegid` are thread-safe, infallible queries.
        let uid = unsafe { libc::geteuid() };
        // SAFETY: `getegid` is a thread-safe, infallible query.
        let gid = unsafe { libc::getegid() };

        ensure_mount_point_dir(&cfg.mount_point, uid)?;
        // Canonicalise after directory verification (leaf is guaranteed non-symlink dir) so
        // `/proc/self/mountinfo` checks never miss relative paths or parent symlinks (e.g.
        // `/var/run` vs `/run`).
        let mount_point = std::fs::canonicalize(&cfg.mount_point).map_err(|e| {
            format!(
                "failed to canonicalise mount point {}: {e}",
                cfg.mount_point.display()
            )
        })?;
        validate_mount_path_syntax(&mount_point)?;
        if is_mount_point_active(&mount_point) {
            return Err(format!(
                "mount point {} already has an active mount",
                mount_point.display()
            ));
        }

        let wake_fd = Arc::new(create_shutdown_eventfd()?);
        let sanitized_fs_name = sanitize_fs_name(&cfg.fs_name);
        let max_readahead = cfg
            .max_readahead
            .clamp(FUSE_PAGE_SIZE, MAX_SINGLE_READ_BYTES as u32);
        let fuse_fd = spawn_fusermount3(&fusermount, &mount_point, &sanitized_fs_name)?;
        // Make `/dev/fuse` non-blocking so `poll()` wakeups can never race into a blocking read.
        let _ = set_nonblocking(fuse_fd.as_raw_fd());

        let shutdown = Arc::new(AtomicBool::new(false));
        let done = Arc::new((Mutex::new(false), Condvar::new()));
        let worker_shutdown = Arc::clone(&shutdown);
        let worker_wake_fd = Arc::clone(&wake_fd);
        let worker_done = Arc::clone(&done);
        let worker_cfg = WorkerConfig {
            uid,
            gid,
            max_readahead,
            direct_io: cfg.direct_io,
        };

        let spawn_res = std::thread::Builder::new()
            .name("plugged-in-fuse".to_string())
            .spawn(move || {
                run_fuse_loop(
                    fuse_fd,
                    backend,
                    worker_cfg,
                    worker_shutdown,
                    worker_wake_fd,
                );
                let (lock, cv) = &*worker_done;
                if let Ok(mut finished) = lock.lock() {
                    *finished = true;
                    cv.notify_all();
                }
            });

        let worker = match spawn_res {
            Ok(handle) => handle,
            Err(err) => {
                // Best-effort cleanup so we never leave an orphaned mount if thread spawn fails.
                let _ = run_fusermount_unmount(&fusermount, &mount_point, false)
                    .or_else(|_| run_fusermount_unmount(&fusermount, &mount_point, true));
                return Err(format!("failed to spawn plugged-in-fuse worker: {err}"));
            }
        };

        Ok(Self {
            mount_point,
            shutdown,
            wake_fd,
            done,
            worker: Some(worker),
            unmounted: false,
        })
    }

    /// Return the mounted directory path.
    #[must_use]
    pub fn mount_point(&self) -> &Path {
        &self.mount_point
    }

    /// Unmount cleanly and join the background FUSE reader thread within a bounded deadline.
    pub fn unmount(mut self) -> Result<(), String> {
        self.teardown()
    }

    /// Attempt to unmount cleanly while preserving retryable state on failure.
    ///
    /// If `fusermount3` is missing or both `-u` and `-uz` fail while the mount is still active,
    /// leaves `self.unmounted == false` and keeps the worker alive so callers can retry later.
    pub fn try_unmount(&mut self) -> Result<(), String> {
        if self.unmounted {
            return Ok(());
        }
        if is_mount_point_active(&self.mount_point) {
            let Some(fusermount) = find_fusermount3() else {
                return Err("fusermount3 not found on PATH during unmount".to_string());
            };
            if let Err(normal_err) = run_fusermount_unmount(&fusermount, &self.mount_point, false)
                && let Err(lazy_err) = run_fusermount_unmount(&fusermount, &self.mount_point, true)
            {
                return Err(format!(
                    "fusermount3 -u failed ({normal_err}); -uz failed ({lazy_err})"
                ));
            }
        }
        self.unmounted = true;
        self.shutdown.store(true, Ordering::Release);
        signal_shutdown_eventfd(self.wake_fd.as_raw_fd());
        self.join_worker_bounded();
        Ok(())
    }

    fn join_worker_bounded(&mut self) {
        if let Some(handle) = self.worker.take() {
            let (lock, cv) = &*self.done;
            let deadline = Instant::now() + WORKER_LAZY_JOIN_TIMEOUT;
            let is_done = if let Ok(mut finished) = lock.lock() {
                loop {
                    if *finished {
                        break true;
                    }
                    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                        break false;
                    };
                    match cv.wait_timeout(finished, remaining) {
                        Ok((guard, _)) => finished = guard,
                        Err(_) => break false,
                    }
                }
            } else {
                false
            };
            if is_done {
                let _ = handle.join();
            }
        }
    }

    fn teardown(&mut self) -> Result<(), String> {
        if self.unmounted {
            return Ok(());
        }
        self.unmounted = true;

        let mut unmount_err = None;
        if let Some(fusermount) = find_fusermount3() {
            if is_mount_point_active(&self.mount_point)
                && let Err(normal_err) =
                    run_fusermount_unmount(&fusermount, &self.mount_point, false)
                && let Err(lazy_err) = run_fusermount_unmount(&fusermount, &self.mount_point, true)
            {
                unmount_err = Some(format!(
                    "fusermount3 -u failed ({normal_err}); -uz failed ({lazy_err})"
                ));
            }
        } else if is_mount_point_active(&self.mount_point) {
            unmount_err = Some("fusermount3 not found on PATH during unmount".to_string());
        }

        // Always wake the worker immediately so it exits even if unmount failed or the mount
        // was already inactive.
        self.shutdown.store(true, Ordering::Release);
        signal_shutdown_eventfd(self.wake_fd.as_raw_fd());

        // Never call an unconditional blocking `join()`. Always wait up to the bounded deadline.
        self.join_worker_bounded();

        match unmount_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

impl Drop for LinuxFuseMount {
    fn drop(&mut self) {
        let _ = self.teardown();
    }
}

#[derive(Debug, Clone, Copy)]
struct WorkerConfig {
    uid: u32,
    gid: u32,
    max_readahead: u32,
    direct_io: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FuseInHeader {
    len: u32,
    opcode: u32,
    unique: u64,
    nodeid: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DirentRecord<'a> {
    ino: u64,
    file_type: u32,
    name: &'a [u8],
}

/// Sanitise a filesystem name before embedding it inside `fusermount3 -o fsname=...`.
///
/// Only ASCII alphanumerics, `.`, `_`, and `-` are retained so commas, whitespace, `=`, slashes,
/// or control bytes can never inject extra mount options.
#[must_use]
fn sanitize_fs_name(raw: &str) -> String {
    let sanitized: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(MAX_FS_NAME_LEN)
        .collect();
    if sanitized.is_empty() {
        DEFAULT_FS_NAME.to_string()
    } else {
        sanitized
    }
}

/// Map a [`LazyFsError`] to a positive POSIX `errno` value.
#[must_use]
fn lazy_fs_error_to_errno(err: &LazyFsError) -> i32 {
    match err {
        LazyFsError::NotFound => libc::ENOENT,
        LazyFsError::NotADirectory => libc::ENOTDIR,
        LazyFsError::IsADirectory => libc::EISDIR,
        LazyFsError::PermissionDenied => libc::EACCES,
        LazyFsError::OutOfBounds => libc::EINVAL,
        LazyFsError::Io(_) => libc::EIO,
        LazyFsError::Revoked => libc::ESTALE,
    }
}

/// Return `true` if `opcode` attempts to mutate the read-only virtual filesystem.
#[must_use]
fn is_mutating_opcode(opcode: u32) -> bool {
    matches!(
        opcode,
        FUSE_SETATTR
            | FUSE_SYMLINK
            | FUSE_MKNOD
            | FUSE_MKDIR
            | FUSE_UNLINK
            | FUSE_RMDIR
            | FUSE_RENAME
            | FUSE_LINK
            | FUSE_WRITE
            | FUSE_SETXATTR
            | FUSE_REMOVEXATTR
            | FUSE_CREATE
            | FUSE_FALLOCATE
            | FUSE_RENAME2
            | FUSE_COPY_FILE_RANGE
            | FUSE_TMPFILE
            | FUSE_COPY_FILE_RANGE_64
    )
}

/// Align `n` up to an 8-byte boundary as required by `FUSE_DIRENT_ALIGN`.
#[must_use]
fn align8(n: usize) -> usize {
    (n + 7) & !7
}

/// Encode a single page of `struct fuse_dirent` records starting after `offset`.
///
/// Each record uses 1-based offset numbering (`index + 1`) so resuming with the last returned
/// `dirent.off` skips already-delivered entries cleanly.
#[must_use]
fn encode_readdir_page(entries: &[DirentRecord<'_>], offset: u64, max_size: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let start_idx = usize::try_from(offset).unwrap_or(usize::MAX);
    if start_idx >= entries.len() || max_size == 0 {
        return out;
    }

    for (idx, rec) in entries.iter().enumerate().skip(start_idx) {
        let Some(unaligned_len) = FUSE_DIRENT_HEADER_LEN.checked_add(rec.name.len()) else {
            break;
        };
        let rec_len = align8(unaligned_len);
        if out.len().saturating_add(rec_len) > max_size {
            break;
        }
        let next_off = (idx as u64).saturating_add(1);
        let namelen = match u32::try_from(rec.name.len()) {
            Ok(len) => len,
            Err(_) => break,
        };
        let start = out.len();
        out.resize(start + rec_len, 0);
        write_u64_le(&mut out[start..start + 8], rec.ino);
        write_u64_le(&mut out[start + 8..start + 16], next_off);
        write_u32_le(&mut out[start + 16..start + 20], namelen);
        write_u32_le(&mut out[start + 20..start + 24], rec.file_type);
        out[start + FUSE_DIRENT_HEADER_LEN..start + FUSE_DIRENT_HEADER_LEN + rec.name.len()]
            .copy_from_slice(rec.name);
    }

    out
}

fn validate_mount_path_syntax(path: &Path) -> Result<(), String> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() {
        return Err("mount point path must not be empty".to_string());
    }
    if bytes.contains(&0) || bytes.contains(&b'\n') || bytes.contains(&b'\r') {
        return Err("mount point path contains disallowed control bytes".to_string());
    }
    Ok(())
}

fn ensure_mount_point_dir(path: &Path, expected_uid: u32) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("refusing to mount onto symlink {}", path.display()));
            }
            if !meta.file_type().is_dir() {
                return Err(format!("mount point {} is not a directory", path.display()));
            }
            if meta.uid() != expected_uid {
                return Err(format!(
                    "mount point {} is not owned by current uid {expected_uid}",
                    path.display()
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(path)
                .map_err(|e| format!("failed to create mount point {}: {e}", path.display()))?;
            let meta = std::fs::symlink_metadata(path).map_err(|e| {
                format!(
                    "failed to inspect created mount point {}: {e}",
                    path.display()
                )
            })?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "created mount point {} is not a real directory",
                    path.display()
                ));
            }
            if meta.uid() != expected_uid {
                return Err(format!(
                    "created mount point {} is not owned by current uid {expected_uid}",
                    path.display()
                ));
            }
            Ok(())
        }
        Err(err) if err.raw_os_error() == Some(libc::ENOTCONN) => Err(format!(
            "stale FUSE mount at {} (call cleanup_stale_mount first)",
            path.display()
        )),
        Err(err) => Err(format!(
            "failed to inspect mount point {}: {err}",
            path.display()
        )),
    }
}

fn find_fusermount3() -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join("fusermount3");
        let Ok(cstr) = CString::new(candidate.as_os_str().as_bytes()) else {
            continue;
        };
        // SAFETY: `cstr` is a valid NUL-terminated path passed to `access(2)`.
        if unsafe { libc::access(cstr.as_ptr(), libc::X_OK) } == 0 {
            return Some(candidate);
        }
    }
    None
}

fn unescape_mountinfo_field(field: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(field.len());
    let mut i = 0;
    while i < field.len() {
        if field[i] == b'\\' && i + 3 < field.len() {
            let d0 = field[i + 1];
            let d1 = field[i + 2];
            let d2 = field[i + 3];
            if (b'0'..=b'7').contains(&d0)
                && (b'0'..=b'7').contains(&d1)
                && (b'0'..=b'7').contains(&d2)
            {
                let val = (d0 - b'0') * 64 + (d1 - b'0') * 8 + (d2 - b'0');
                out.push(val);
                i += 4;
                continue;
            }
        }
        out.push(field[i]);
        i += 1;
    }
    out
}

fn canonicalize_mount_target_parent(path: &Path) -> Option<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let parent = abs.parent()?;
    let name = abs.file_name()?;
    if parent.as_os_str().is_empty() {
        return None;
    }
    let canon_parent = std::fs::canonicalize(parent).ok()?;
    Some(canon_parent.join(name))
}

fn is_mount_point_active(mount_point: &Path) -> bool {
    let Ok(bytes) = std::fs::read("/proc/self/mountinfo") else {
        return false;
    };
    let mut targets = vec![normalize_mount_target(mount_point)];
    if let Some(canon) = canonicalize_mount_target_parent(mount_point) {
        let norm = normalize_mount_target(&canon);
        if !targets.contains(&norm) {
            targets.push(norm);
        }
    }
    for line in bytes.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split(|&b| b == b' ');
        let Some(field) = fields.nth(4) else {
            continue;
        };
        let unescaped = unescape_mountinfo_field(field);
        if targets.iter().any(|t| t == &unescaped) {
            return true;
        }
    }
    false
}

fn normalize_mount_target(path: &Path) -> Vec<u8> {
    let raw = path.as_os_str().as_bytes();
    let mut trimmed = raw;
    while trimmed.len() > 1 && trimmed.ends_with(b"/") {
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    trimmed.to_vec()
}

fn run_fusermount_unmount(fusermount: &Path, mount_point: &Path, lazy: bool) -> Result<(), String> {
    let mut cmd = Command::new(fusermount);
    cmd.arg(if lazy { "-uz" } else { "-u" })
        .arg("--")
        .arg(mount_point)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to execute fusermount3: {e}"))?;
    let status = wait_child_bounded(&mut child, FUSERMOUNT_WAIT_TIMEOUT)?;
    let stderr = read_child_stderr(&mut child);
    if status.success() {
        return Ok(());
    }
    if stderr.contains("not found") || stderr.contains("not mounted") {
        return Ok(());
    }
    Err(if stderr.is_empty() {
        format!("exit status {status}")
    } else {
        stderr
    })
}

fn create_shutdown_eventfd() -> Result<OwnedFd, String> {
    // SAFETY: `eventfd(2)` takes integer flags and returns a new owned descriptor or `-1`.
    let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    if fd < 0 {
        return Err(format!("eventfd failed: {}", io::Error::last_os_error()));
    }
    // SAFETY: `eventfd` returned a newly allocated open file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn signal_shutdown_eventfd(fd: RawFd) {
    let one: [u8; 8] = 1u64.to_ne_bytes();
    // SAFETY: `fd` is a live `eventfd` kept open via `Arc<OwnedFd>` and `one` is 8 live bytes.
    let _ = unsafe { libc::write(fd, one.as_ptr().cast(), one.len()) };
}

fn set_nonblocking(fd: RawFd) -> Result<(), String> {
    // SAFETY: `fd` is a valid open file descriptor.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(format!(
            "fcntl(F_GETFL) failed: {}",
            io::Error::last_os_error()
        ));
    }
    // SAFETY: `fd` is a valid open file descriptor and we preserve existing status flags.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(format!(
            "fcntl(F_SETFL, O_NONBLOCK) failed: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn create_comm_socketpair() -> Result<(OwnedFd, OwnedFd), String> {
    let mut fds = [-1 as RawFd; 2];
    // SAFETY: `fds` is a valid 2-element `c_int` array written by `socketpair(2)`.
    let rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return Err(format!(
            "socketpair(AF_UNIX, SOCK_SEQPACKET) failed: {}",
            io::Error::last_os_error()
        ));
    }
    // SAFETY: `socketpair` returned two newly allocated, distinct open file descriptors.
    let parent_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    // SAFETY: `socketpair` returned two newly allocated, distinct open file descriptors.
    let child_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    Ok((parent_fd, child_fd))
}

fn set_recv_timeout(fd: RawFd, timeout: Duration) -> Result<(), String> {
    let tv = libc::timeval {
        tv_sec: timeout.as_secs() as libc::time_t,
        tv_usec: timeout.subsec_micros() as libc::suseconds_t,
    };
    // SAFETY: `fd` is an open socket and `tv` is an initialized `timeval` of size `size_of_val`.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&tv as *const libc::timeval).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(format!(
            "setsockopt(SO_RCVTIMEO) failed: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn set_cloexec(fd: RawFd) -> Result<(), String> {
    // SAFETY: `fd` is a valid open file descriptor.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(format!(
            "fcntl(F_GETFD) failed: {}",
            io::Error::last_os_error()
        ));
    }
    // SAFETY: `fd` is a valid open file descriptor and we preserve existing descriptor flags.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return Err(format!(
            "fcntl(F_SETFD, FD_CLOEXEC) failed: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn recv_fuse_fd(comm_fd: RawFd) -> Result<OwnedFd, String> {
    let mut data = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr().cast(),
        iov_len: data.len(),
    };
    // CMSG_SPACE(size_of::<RawFd>()) is small (24 bytes on x86_64 Linux); use a u64-aligned buffer.
    let mut ctrl = [0u64; 8];
    let mut msg: libc::msghdr = {
        // SAFETY: `libc::msghdr` is a plain C struct where all-zeros is a valid initial state.
        unsafe { std::mem::zeroed() }
    };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl.as_mut_ptr().cast();
    msg.msg_controllen = std::mem::size_of_val(&ctrl);

    let n = loop {
        // SAFETY: `comm_fd` is a valid open AF_UNIX socket, and `msg` points to live aligned
        // `iov` and `ctrl` buffers for the duration of `recvmsg(2)`.
        let rc = unsafe { libc::recvmsg(comm_fd, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(format!("recvmsg(_FUSE_COMMFD) failed: {err}"));
        }
        break rc;
    };

    if n == 0 {
        return Err("fusermount3 closed _FUSE_COMMFD without sending /dev/fuse".to_string());
    }
    if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
        return Err("SCM_RIGHTS control message truncated".to_string());
    }

    let mut received: Option<OwnedFd> = None;
    let mut unexpected_count = 0usize;

    // SAFETY: `msg` was just populated by `recvmsg(2)` and `ctrl` remains live and aligned.
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    while !cmsg.is_null() {
        // SAFETY: `cmsg` is a valid non-null header pointer returned by `CMSG_FIRSTHDR`/`CMSG_NXTHDR`.
        let (level, ty, len) = unsafe { ((*cmsg).cmsg_level, (*cmsg).cmsg_type, (*cmsg).cmsg_len) };
        if level == libc::SOL_SOCKET && ty == libc::SCM_RIGHTS {
            // SAFETY: `CMSG_LEN(0)` computes the header offset of the control message payload.
            let hdr_len = unsafe { libc::CMSG_LEN(0) } as usize;
            if len >= hdr_len {
                let payload_len = len - hdr_len;
                let fd_count = payload_len / std::mem::size_of::<RawFd>();
                // SAFETY: `cmsg` is a valid `SCM_RIGHTS` header with `payload_len` bytes of data.
                let data_ptr = unsafe { libc::CMSG_DATA(cmsg) };
                for idx in 0..fd_count {
                    let fd_ptr = data_ptr.wrapping_add(idx * std::mem::size_of::<RawFd>());
                    // SAFETY: `fd_ptr` lies within the `payload_len` bytes returned by the kernel.
                    let raw_fd = unsafe { std::ptr::read_unaligned(fd_ptr.cast::<RawFd>()) };
                    // SAFETY: `SCM_RIGHTS` transferred ownership of a fresh descriptor to us.
                    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
                    if received.is_none() {
                        received = Some(owned);
                    } else {
                        unexpected_count += 1;
                    }
                }
            }
        }
        // SAFETY: `cmsg` is a valid header inside `msg.msg_control`.
        cmsg = unsafe { libc::CMSG_NXTHDR(&msg, cmsg) };
    }

    if unexpected_count > 0 {
        return Err(format!(
            "fusermount3 sent {} unexpected extra file descriptors",
            unexpected_count
        ));
    }
    let fuse_fd = received
        .ok_or_else(|| "fusermount3 did not pass a /dev/fuse file descriptor".to_string())?;
    // Ensure FD_CLOEXEC even if MSG_CMSG_CLOEXEC was unsupported.
    set_cloexec(fuse_fd.as_raw_fd())?;
    Ok(fuse_fd)
}

fn spawn_fusermount3(
    fusermount: &Path,
    mount_point: &Path,
    sanitized_fs_name: &str,
) -> Result<OwnedFd, String> {
    let (parent_comm, child_comm) = create_comm_socketpair()?;
    set_recv_timeout(parent_comm.as_raw_fd(), FUSE_COMMFD_TIMEOUT)?;
    let child_raw_fd = child_comm.as_raw_fd();

    let mount_opts = format!("ro,nosuid,nodev,fsname={sanitized_fs_name},subtype=plugged-in");
    let mut cmd = Command::new(fusermount);
    cmd.arg("-o")
        .arg(&mount_opts)
        .arg("--")
        .arg(mount_point)
        .env("_FUSE_COMMFD", child_raw_fd.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // SAFETY: `pre_exec` runs only async-signal-safe `fcntl(2)` calls to clear `FD_CLOEXEC`
    // exclusively on `child_raw_fd` while leaving `parent_comm` and all other FDs `CLOEXEC`.
    unsafe {
        cmd.pre_exec(move || {
            let flags = libc::fcntl(child_raw_fd, libc::F_GETFD);
            if flags < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(child_raw_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn fusermount3: {e}"))?;
    // Drop the child's end in the parent immediately so recvmsg detects early exit.
    drop(child_comm);

    let fuse_fd_res = recv_fuse_fd(parent_comm.as_raw_fd());
    drop(parent_comm);

    let status = wait_child_bounded(&mut child, FUSERMOUNT_WAIT_TIMEOUT);
    let stderr_msg = read_child_stderr(&mut child);

    match (fuse_fd_res, status) {
        (Ok(fuse_fd), Ok(exit)) if exit.success() => Ok(fuse_fd),
        (Ok(_), Ok(exit)) => Err(format!(
            "fusermount3 exited with {exit}{}",
            format_stderr_suffix(&stderr_msg)
        )),
        (Ok(_), Err(wait_err)) => Err(format!(
            "failed waiting for fusermount3: {wait_err}{}",
            format_stderr_suffix(&stderr_msg)
        )),
        (Err(recv_err), Ok(exit)) => Err(format!(
            "{recv_err} (fusermount3 exited with {exit}){}",
            format_stderr_suffix(&stderr_msg)
        )),
        (Err(recv_err), Err(wait_err)) => Err(format!(
            "{recv_err} (wait error: {wait_err}){}",
            format_stderr_suffix(&stderr_msg)
        )),
    }
}

fn wait_child_bounded(
    child: &mut std::process::Child,
    timeout: Duration,
) -> Result<std::process::ExitStatus, String> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("timed out waiting for fusermount3".to_string());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => return Err(err.to_string()),
        }
    }
}

fn read_child_stderr(child: &mut std::process::Child) -> String {
    use std::io::Read;
    let Some(mut stderr) = child.stderr.take() else {
        return String::new();
    };
    let mut buf = Vec::new();
    let _ = stderr.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).trim().to_string()
}

fn format_stderr_suffix(stderr: &str) -> String {
    if stderr.is_empty() {
        String::new()
    } else {
        format!(": {stderr}")
    }
}

struct FuseJob {
    hdr: FuseInHeader,
    body: Vec<u8>,
}

struct FuseQueueState {
    jobs: VecDeque<FuseJob>,
    closing: bool,
}

struct FuseWorkQueue {
    state: Mutex<FuseQueueState>,
    not_empty: Condvar,
    not_full: Condvar,
}

impl FuseWorkQueue {
    fn new() -> Self {
        Self {
            state: Mutex::new(FuseQueueState {
                jobs: VecDeque::with_capacity(FUSE_QUEUE_CAPACITY),
                closing: false,
            }),
            not_empty: Condvar::new(),
            not_full: Condvar::new(),
        }
    }

    fn push(&self, job: FuseJob, shutdown: &AtomicBool) -> bool {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while guard.jobs.len() >= FUSE_QUEUE_CAPACITY && !guard.closing {
            if shutdown.load(Ordering::Acquire) {
                return false;
            }
            let (g, _) = self
                .not_full
                .wait_timeout(guard, Duration::from_millis(50))
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard = g;
        }
        if guard.closing || shutdown.load(Ordering::Acquire) {
            return false;
        }
        guard.jobs.push_back(job);
        self.not_empty.notify_one();
        true
    }

    fn pop(&self) -> Option<FuseJob> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if let Some(job) = guard.jobs.pop_front() {
                self.not_full.notify_one();
                return Some(job);
            }
            if guard.closing {
                return None;
            }
            guard = self
                .not_empty
                .wait(guard)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    fn close(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.closing = true;
        self.not_empty.notify_all();
        self.not_full.notify_all();
    }
}

fn run_fuse_loop(
    fuse_fd: OwnedFd,
    backend: Arc<dyn LazyRemoteFs>,
    cfg: WorkerConfig,
    shutdown: Arc<AtomicBool>,
    wake_fd: Arc<OwnedFd>,
) {
    let raw_fuse_fd = fuse_fd.as_raw_fd();
    let read_buf_len = (cfg.max_readahead as usize)
        .max(FUSE_MIN_READ_BUFFER)
        .saturating_add(4096);
    let mut read_buf = vec![0u8; read_buf_len];
    let mut sync_reply_buf = Vec::with_capacity(FUSE_OUT_HEADER_LEN + 256);

    let queue = Arc::new(FuseWorkQueue::new());
    let write_lock = Arc::new(Mutex::new(()));

    std::thread::scope(|scope| {
        struct QueueCloseGuard<'a>(&'a FuseWorkQueue);
        impl Drop for QueueCloseGuard<'_> {
            fn drop(&mut self) {
                self.0.close();
            }
        }
        // Ensure `queue.close()` runs on normal exit, early return, and panic unwind before
        // `scope` joins any already-spawned worker threads.
        let _close_guard = QueueCloseGuard(&queue);

        let mut workers = Vec::with_capacity(FUSE_WORKER_THREADS);
        for i in 0..FUSE_WORKER_THREADS {
            let q = Arc::clone(&queue);
            let be = Arc::clone(&backend);
            let wl = Arc::clone(&write_lock);
            let sd = Arc::clone(&shutdown);
            let wf = Arc::clone(&wake_fd);
            let Ok(handle) = std::thread::Builder::new()
                .name(format!("plugged-in-fuse-{i}"))
                .spawn_scoped(scope, move || {
                    let mut reply_buf = Vec::with_capacity(FUSE_OUT_HEADER_LEN + 256);
                    while let Some(job) = q.pop() {
                        match dispatch_request(
                            &job.hdr,
                            &job.body,
                            be.as_ref(),
                            cfg,
                            &mut reply_buf,
                        ) {
                            DispatchOutcome::NoReply => {}
                            DispatchOutcome::Reply => {
                                let res = {
                                    let _guard = wl
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                    write_fuse_reply(raw_fuse_fd, &reply_buf)
                                };
                                if let Err(err) = res
                                    && matches!(
                                        err.raw_os_error(),
                                        Some(libc::ENODEV | libc::EBADF)
                                    )
                                {
                                    sd.store(true, Ordering::Release);
                                    signal_shutdown_eventfd(wf.as_raw_fd());
                                    break;
                                }
                            }
                            DispatchOutcome::Destroy => {
                                let _guard =
                                    wl.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                                let _ = write_fuse_reply(raw_fuse_fd, &reply_buf);
                                sd.store(true, Ordering::Release);
                                signal_shutdown_eventfd(wf.as_raw_fd());
                                break;
                            }
                        }
                    }
                })
            else {
                break;
            };
            workers.push(handle);
        }

        loop {
            if shutdown.load(Ordering::Acquire) {
                break;
            }
            let mut pollfds = [
                libc::pollfd {
                    fd: raw_fuse_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: wake_fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            // SAFETY: `pollfds` is a valid 2-element array of open FDs owned/kept alive for this loop.
            let rc = unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, -1) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
            if (pollfds[1].revents
                & (libc::POLLIN | libc::POLLERR | libc::POLLHUP | libc::POLLNVAL))
                != 0
                || shutdown.load(Ordering::Acquire)
            {
                break;
            }
            if (pollfds[0].revents & libc::POLLIN) == 0 {
                if (pollfds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                    break;
                }
                continue;
            }

            let nread = match read_fuse_request(raw_fuse_fd, &mut read_buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) => match err.raw_os_error() {
                    Some(libc::EINTR | libc::ENOENT | libc::EAGAIN) => continue,
                    Some(libc::ENODEV | libc::EBADF) => break,
                    _ => break,
                },
            };

            let Some(hdr) = parse_in_header(&read_buf[..nread]) else {
                continue;
            };
            let total_len = hdr.len as usize;
            if total_len < FUSE_IN_HEADER_LEN || total_len > nread {
                continue;
            }
            let body = &read_buf[FUSE_IN_HEADER_LEN..total_len];

            // Keep INIT, DESTROY, and no-reply opcodes synchronous on the reader loop.
            match hdr.opcode {
                FUSE_FORGET | FUSE_BATCH_FORGET | FUSE_INTERRUPT => continue,
                FUSE_INIT => {
                    let _ =
                        dispatch_request(&hdr, body, backend.as_ref(), cfg, &mut sync_reply_buf);
                    let res = {
                        let _guard = write_lock
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        write_fuse_reply(raw_fuse_fd, &sync_reply_buf)
                    };
                    if let Err(err) = res
                        && matches!(err.raw_os_error(), Some(libc::ENODEV | libc::EBADF))
                    {
                        break;
                    }
                }
                FUSE_DESTROY => {
                    queue.close();
                    for w in workers.drain(..) {
                        let _ = w.join();
                    }
                    let _ =
                        dispatch_request(&hdr, body, backend.as_ref(), cfg, &mut sync_reply_buf);
                    let _ = write_fuse_reply(raw_fuse_fd, &sync_reply_buf);
                    break;
                }
                _ => {
                    if workers.is_empty() {
                        // Fallback to inline serial dispatch when no worker threads could spawn.
                        match dispatch_request(
                            &hdr,
                            body,
                            backend.as_ref(),
                            cfg,
                            &mut sync_reply_buf,
                        ) {
                            DispatchOutcome::NoReply => {}
                            DispatchOutcome::Reply => {
                                let res = {
                                    let _guard = write_lock
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                    write_fuse_reply(raw_fuse_fd, &sync_reply_buf)
                                };
                                if let Err(err) = res
                                    && matches!(
                                        err.raw_os_error(),
                                        Some(libc::ENODEV | libc::EBADF)
                                    )
                                {
                                    break;
                                }
                            }
                            DispatchOutcome::Destroy => {
                                let _guard = write_lock
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                let _ = write_fuse_reply(raw_fuse_fd, &sync_reply_buf);
                                shutdown.store(true, Ordering::Release);
                                signal_shutdown_eventfd(wake_fd.as_raw_fd());
                                break;
                            }
                        }
                    } else {
                        let job = FuseJob {
                            hdr,
                            body: body.to_vec(),
                        };
                        if !queue.push(job, &shutdown) {
                            break;
                        }
                    }
                }
            }
        }

        queue.close();
        for w in workers {
            let _ = w.join();
        }
    });
}

fn read_fuse_request(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: `fd` is owned exclusively by this worker thread and `buf` is a live writable slice.
    let rc = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc as usize)
    }
}

fn write_fuse_reply(fd: RawFd, buf: &[u8]) -> io::Result<()> {
    // Linux `/dev/fuse` expects each complete FUSE reply (header + body) in one `write(2)` call.
    // SAFETY: `fd` is owned exclusively by this worker thread and `buf` is a live readable slice.
    let rc = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            // Request was interrupted by the kernel before we wrote the reply.
            return Ok(());
        }
        return Err(err);
    }
    Ok(())
}

enum DispatchOutcome {
    NoReply,
    Reply,
    Destroy,
}

fn dispatch_request(
    hdr: &FuseInHeader,
    body: &[u8],
    backend: &dyn LazyRemoteFs,
    cfg: WorkerConfig,
    reply_buf: &mut Vec<u8>,
) -> DispatchOutcome {
    if is_mutating_opcode(hdr.opcode) {
        encode_error_reply(reply_buf, hdr.unique, libc::EROFS);
        return DispatchOutcome::Reply;
    }

    match hdr.opcode {
        FUSE_FORGET => DispatchOutcome::NoReply,
        FUSE_BATCH_FORGET => {
            if let Some(count) = body
                .get(..FUSE_BATCH_FORGET_IN_LEN)
                .map(|b| read_u32_le(&b[0..4]) as usize)
            {
                let needed = count
                    .checked_mul(FUSE_FORGET_ONE_LEN)
                    .and_then(|n| n.checked_add(FUSE_BATCH_FORGET_IN_LEN));
                let _ = needed.is_some_and(|n| body.len() >= n);
            }
            DispatchOutcome::NoReply
        }
        FUSE_INTERRUPT => DispatchOutcome::NoReply,
        FUSE_DESTROY => {
            encode_ok_empty(reply_buf, hdr.unique);
            DispatchOutcome::Destroy
        }
        FUSE_INIT => {
            if body.len() < FUSE_INIT_IN_MIN_LEN {
                encode_error_reply(reply_buf, hdr.unique, libc::EINVAL);
                return DispatchOutcome::Reply;
            }
            let major = read_u32_le(&body[0..4]);
            let minor = read_u32_le(&body[4..8]);
            let req_max_readahead = read_u32_le(&body[8..12]);
            let req_flags = read_u32_le(&body[12..16]);

            if major < FUSE_KERNEL_VERSION {
                encode_error_reply(reply_buf, hdr.unique, libc::EPROTO);
                return DispatchOutcome::Reply;
            }
            let negotiated_minor = if major > FUSE_KERNEL_VERSION {
                FUSE_KERNEL_MINOR_VERSION
            } else {
                minor.min(FUSE_KERNEL_MINOR_VERSION)
            };
            let max_readahead = req_max_readahead.min(cfg.max_readahead).max(FUSE_PAGE_SIZE);
            let out_flags = req_flags & (FUSE_ASYNC_READ | FUSE_BIG_WRITES | FUSE_MAX_PAGES);
            let max_pages = max_readahead.div_ceil(FUSE_PAGE_SIZE).clamp(1, 256) as u16;

            let payload = begin_ok_payload(reply_buf, hdr.unique, FUSE_INIT_OUT_LEN);
            write_u32_le(&mut payload[0..4], FUSE_KERNEL_VERSION);
            write_u32_le(&mut payload[4..8], negotiated_minor);
            write_u32_le(&mut payload[8..12], max_readahead);
            write_u32_le(&mut payload[12..16], out_flags);
            write_u16_le(&mut payload[16..18], 16); // max_background
            write_u16_le(&mut payload[18..20], 12); // congestion_threshold
            write_u32_le(&mut payload[20..24], cfg.max_readahead); // max_write
            write_u32_le(&mut payload[24..28], 1); // time_gran (1 ns)
            write_u16_le(&mut payload[28..30], max_pages);
            DispatchOutcome::Reply
        }
        FUSE_LOOKUP => {
            let Some(name) = parse_lookup_name(body) else {
                encode_error_reply(reply_buf, hdr.unique, libc::ENOENT);
                return DispatchOutcome::Reply;
            };
            match backend.lookup(hdr.nodeid, name) {
                Ok(entry) => {
                    let payload = begin_ok_payload(reply_buf, hdr.unique, FUSE_ENTRY_OUT_LEN);
                    write_entry_out(payload, &entry, cfg.uid, cfg.gid);
                }
                Err(err) => {
                    encode_error_reply(reply_buf, hdr.unique, lazy_fs_error_to_errno(&err));
                }
            }
            DispatchOutcome::Reply
        }
        FUSE_GETATTR => {
            match backend.stat(hdr.nodeid) {
                Ok(entry) => {
                    let payload = begin_ok_payload(reply_buf, hdr.unique, FUSE_ATTR_OUT_LEN);
                    write_attr_out(payload, &entry, cfg.uid, cfg.gid);
                }
                Err(err) => {
                    encode_error_reply(reply_buf, hdr.unique, lazy_fs_error_to_errno(&err));
                }
            }
            DispatchOutcome::Reply
        }
        FUSE_ACCESS => {
            if body.len() < FUSE_ACCESS_IN_LEN {
                encode_error_reply(reply_buf, hdr.unique, libc::EINVAL);
                return DispatchOutcome::Reply;
            }
            let mask = read_u32_le(&body[0..4]);
            if let Err(err) = backend.stat(hdr.nodeid) {
                encode_error_reply(reply_buf, hdr.unique, lazy_fs_error_to_errno(&err));
                return DispatchOutcome::Reply;
            }
            if (mask & (libc::W_OK as u32)) != 0 {
                encode_error_reply(reply_buf, hdr.unique, libc::EROFS);
            } else {
                encode_ok_empty(reply_buf, hdr.unique);
            }
            DispatchOutcome::Reply
        }
        FUSE_OPEN => {
            if body.len() < FUSE_OPEN_IN_LEN {
                encode_error_reply(reply_buf, hdr.unique, libc::EINVAL);
                return DispatchOutcome::Reply;
            }
            let flags = read_u32_le(&body[0..4]) as i32;
            if (flags & libc::O_ACCMODE) != libc::O_RDONLY
                || (flags & (libc::O_TRUNC | libc::O_CREAT)) != 0
            {
                encode_error_reply(reply_buf, hdr.unique, libc::EROFS);
                return DispatchOutcome::Reply;
            }
            match backend.stat(hdr.nodeid) {
                Ok(entry) if entry.is_dir => {
                    encode_error_reply(reply_buf, hdr.unique, libc::EISDIR);
                }
                Ok(entry) => {
                    let open_flags = if cfg.direct_io { FOPEN_DIRECT_IO } else { 0 };
                    let payload = begin_ok_payload(reply_buf, hdr.unique, FUSE_OPEN_OUT_LEN);
                    write_u64_le(&mut payload[0..8], entry.handle);
                    write_u32_le(&mut payload[8..12], open_flags);
                }
                Err(err) => {
                    encode_error_reply(reply_buf, hdr.unique, lazy_fs_error_to_errno(&err));
                }
            }
            DispatchOutcome::Reply
        }
        FUSE_READ => {
            if body.len() < FUSE_READ_IN_LEN {
                encode_error_reply(reply_buf, hdr.unique, libc::EINVAL);
                return DispatchOutcome::Reply;
            }
            let offset = read_u64_le(&body[8..16]);
            let req_size = read_u32_le(&body[16..20]);
            let clamped = (req_size as usize).min(MAX_SINGLE_READ_BYTES) as u32;
            match backend.read_range(hdr.nodeid, offset, clamped) {
                Ok(mut bytes) => {
                    if bytes.len() > clamped as usize {
                        bytes.truncate(clamped as usize);
                    }
                    let payload = begin_ok_payload(reply_buf, hdr.unique, bytes.len());
                    payload.copy_from_slice(&bytes);
                }
                Err(err) => {
                    encode_error_reply(reply_buf, hdr.unique, lazy_fs_error_to_errno(&err));
                }
            }
            DispatchOutcome::Reply
        }
        FUSE_RELEASE | FUSE_RELEASEDIR | FUSE_FLUSH => {
            encode_ok_empty(reply_buf, hdr.unique);
            DispatchOutcome::Reply
        }
        FUSE_OPENDIR => {
            match backend.stat(hdr.nodeid) {
                Ok(entry) if !entry.is_dir => {
                    encode_error_reply(reply_buf, hdr.unique, libc::ENOTDIR);
                }
                Ok(entry) => {
                    let payload = begin_ok_payload(reply_buf, hdr.unique, FUSE_OPEN_OUT_LEN);
                    write_u64_le(&mut payload[0..8], entry.handle);
                }
                Err(err) => {
                    encode_error_reply(reply_buf, hdr.unique, lazy_fs_error_to_errno(&err));
                }
            }
            DispatchOutcome::Reply
        }
        FUSE_READDIR => {
            if body.len() < FUSE_READ_IN_LEN {
                encode_error_reply(reply_buf, hdr.unique, libc::EINVAL);
                return DispatchOutcome::Reply;
            }
            let offset = read_u64_le(&body[8..16]);
            let req_size = (read_u32_le(&body[16..20]) as usize).min(MAX_SINGLE_READ_BYTES);
            let dir_entry = match backend.stat(hdr.nodeid) {
                Ok(entry) if entry.is_dir => entry,
                Ok(_) => {
                    encode_error_reply(reply_buf, hdr.unique, libc::ENOTDIR);
                    return DispatchOutcome::Reply;
                }
                Err(err) => {
                    encode_error_reply(reply_buf, hdr.unique, lazy_fs_error_to_errno(&err));
                    return DispatchOutcome::Reply;
                }
            };
            let children = match backend.readdir(hdr.nodeid) {
                Ok(items) => items,
                Err(err) => {
                    encode_error_reply(reply_buf, hdr.unique, lazy_fs_error_to_errno(&err));
                    return DispatchOutcome::Reply;
                }
            };
            let parent_ino = if dir_entry.handle == LAZY_FS_ROOT_HANDLE {
                LAZY_FS_ROOT_HANDLE
            } else {
                dir_entry.parent_handle
            };
            let mut records = Vec::with_capacity(children.len() + 2);
            records.push(DirentRecord {
                ino: dir_entry.handle,
                file_type: DT_DIR,
                name: b".",
            });
            records.push(DirentRecord {
                ino: parent_ino,
                file_type: DT_DIR,
                name: b"..",
            });
            for child in &children {
                records.push(DirentRecord {
                    ino: child.handle,
                    file_type: if child.is_dir { DT_DIR } else { DT_REG },
                    name: child.name.as_bytes(),
                });
            }
            let encoded = encode_readdir_page(&records, offset, req_size);
            let payload = begin_ok_payload(reply_buf, hdr.unique, encoded.len());
            payload.copy_from_slice(&encoded);
            DispatchOutcome::Reply
        }
        FUSE_STATFS => {
            let payload = begin_ok_payload(reply_buf, hdr.unique, FUSE_STATFS_OUT_LEN);
            write_u32_le(&mut payload[40..44], FUSE_PAGE_SIZE); // bsize
            write_u32_le(&mut payload[44..48], 255); // namelen
            write_u32_le(&mut payload[48..52], FUSE_PAGE_SIZE); // frsize
            DispatchOutcome::Reply
        }
        _ => {
            encode_error_reply(reply_buf, hdr.unique, libc::ENOSYS);
            DispatchOutcome::Reply
        }
    }
}

fn parse_in_header(buf: &[u8]) -> Option<FuseInHeader> {
    if buf.len() < FUSE_IN_HEADER_LEN {
        return None;
    }
    Some(FuseInHeader {
        len: read_u32_le(&buf[0..4]),
        opcode: read_u32_le(&buf[4..8]),
        unique: read_u64_le(&buf[8..16]),
        nodeid: read_u64_le(&buf[16..24]),
    })
}

fn parse_lookup_name(body: &[u8]) -> Option<&str> {
    let trimmed = match body.iter().position(|&b| b == 0) {
        Some(idx) => &body[..idx],
        None => body,
    };
    if trimmed.is_empty() || trimmed == b"." || trimmed == b".." || trimmed.contains(&b'/') {
        return None;
    }
    std::str::from_utf8(trimmed).ok()
}

fn write_entry_out(dst: &mut [u8], entry: &LazyFsEntry, uid: u32, gid: u32) {
    write_u64_le(&mut dst[0..8], entry.handle); // nodeid
    write_u64_le(&mut dst[8..16], 1); // generation
    write_u64_le(&mut dst[16..24], DEFAULT_ATTR_CACHE_SECS); // entry_valid
    write_u64_le(&mut dst[24..32], DEFAULT_ATTR_CACHE_SECS); // attr_valid
    write_fuse_attr(&mut dst[40..128], entry, uid, gid);
}

fn write_attr_out(dst: &mut [u8], entry: &LazyFsEntry, uid: u32, gid: u32) {
    write_u64_le(&mut dst[0..8], DEFAULT_ATTR_CACHE_SECS); // attr_valid
    write_fuse_attr(&mut dst[16..104], entry, uid, gid);
}

fn write_fuse_attr(dst: &mut [u8], entry: &LazyFsEntry, uid: u32, gid: u32) {
    let (size, blocks, mode, nlink) = if entry.is_dir {
        (0u64, 0u64, libc::S_IFDIR | 0o500, 2u32)
    } else {
        (
            entry.size_bytes,
            entry.size_bytes.div_ceil(512),
            libc::S_IFREG | 0o400,
            1u32,
        )
    };
    write_u64_le(&mut dst[0..8], entry.handle); // ino
    write_u64_le(&mut dst[8..16], size);
    write_u64_le(&mut dst[16..24], blocks);
    write_u64_le(&mut dst[24..32], entry.mtime_unix_s); // atime
    write_u64_le(&mut dst[32..40], entry.mtime_unix_s); // mtime
    write_u64_le(&mut dst[40..48], entry.mtime_unix_s); // ctime
    write_u32_le(&mut dst[60..64], mode);
    write_u32_le(&mut dst[64..68], nlink);
    write_u32_le(&mut dst[68..72], uid);
    write_u32_le(&mut dst[72..76], gid);
    write_u32_le(&mut dst[80..84], FUSE_PAGE_SIZE); // blksize
}

fn encode_error_reply(buf: &mut Vec<u8>, unique: u64, errno: i32) {
    buf.clear();
    buf.resize(FUSE_OUT_HEADER_LEN, 0);
    write_u32_le(&mut buf[0..4], FUSE_OUT_HEADER_LEN as u32);
    write_i32_le(&mut buf[4..8], -errno.abs());
    write_u64_le(&mut buf[8..16], unique);
}

fn encode_ok_empty(buf: &mut Vec<u8>, unique: u64) {
    let _ = begin_ok_payload(buf, unique, 0);
}

fn begin_ok_payload(buf: &mut Vec<u8>, unique: u64, payload_len: usize) -> &mut [u8] {
    let total = FUSE_OUT_HEADER_LEN + payload_len;
    buf.clear();
    buf.resize(total, 0);
    write_u32_le(&mut buf[0..4], total as u32);
    write_i32_le(&mut buf[4..8], 0);
    write_u64_le(&mut buf[8..16], unique);
    &mut buf[FUSE_OUT_HEADER_LEN..total]
}

#[inline]
fn read_u32_le(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

#[inline]
fn read_u64_le(bytes: &[u8]) -> u64 {
    u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

#[inline]
fn write_u16_le(dst: &mut [u8], value: u16) {
    dst[..2].copy_from_slice(&value.to_le_bytes());
}

#[inline]
fn write_u32_le(dst: &mut [u8], value: u32) {
    dst[..4].copy_from_slice(&value.to_le_bytes());
}

#[inline]
fn write_i32_le(dst: &mut [u8], value: i32) {
    dst[..4].copy_from_slice(&value.to_le_bytes());
}

#[inline]
fn write_u64_le(dst: &mut [u8], value: u64) {
    dst[..8].copy_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lazy_fs::MemoryLazyFs;
    use std::fs::{self, File, OpenOptions};
    use std::os::unix::fs::FileExt;
    use std::sync::atomic::AtomicU64;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let pid = std::process::id();
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let path = std::env::temp_dir().join(format!("{prefix}-{pid}-{nanos}"));
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&path)
                .expect("create temp dir");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = LinuxFuseMount::cleanup_stale_mount(&self.0);
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn fs_name_sanitization_blocks_mount_option_injection() {
        assert_eq!(sanitize_fs_name("plugged-in_1.0"), "plugged-in_1.0");
        assert_eq!(
            sanitize_fs_name("peer,allow_other,suid dev/name;bad=1\n"),
            "peerallow_othersuiddevnamebad1"
        );
        assert_eq!(sanitize_fs_name(",,,   ///"), DEFAULT_FS_NAME);
        let long = "a".repeat(200);
        assert_eq!(sanitize_fs_name(&long).len(), MAX_FS_NAME_LEN);
    }

    #[test]
    fn errno_mapping_covers_all_lazy_fs_errors() {
        assert_eq!(lazy_fs_error_to_errno(&LazyFsError::NotFound), libc::ENOENT);
        assert_eq!(
            lazy_fs_error_to_errno(&LazyFsError::NotADirectory),
            libc::ENOTDIR
        );
        assert_eq!(
            lazy_fs_error_to_errno(&LazyFsError::IsADirectory),
            libc::EISDIR
        );
        assert_eq!(
            lazy_fs_error_to_errno(&LazyFsError::PermissionDenied),
            libc::EACCES
        );
        assert_eq!(
            lazy_fs_error_to_errno(&LazyFsError::OutOfBounds),
            libc::EINVAL
        );
        assert_eq!(
            lazy_fs_error_to_errno(&LazyFsError::Io("boom".into())),
            libc::EIO
        );
        assert_eq!(lazy_fs_error_to_errno(&LazyFsError::Revoked), libc::ESTALE);
    }

    #[test]
    fn dirent_encoding_aligns_to_8_bytes_and_paginates_by_offset() {
        let entries = [
            DirentRecord {
                ino: 1,
                file_type: DT_DIR,
                name: b".",
            },
            DirentRecord {
                ino: 1,
                file_type: DT_DIR,
                name: b"..",
            },
            DirentRecord {
                ino: 2,
                file_type: DT_REG,
                name: b"a",
            },
            DirentRecord {
                ino: 3,
                file_type: DT_REG,
                name: b"hello-world.txt",
            },
        ];

        let mut collected = Vec::new();
        let mut offset = 0u64;
        loop {
            // Force pagination across multiple calls (40 bytes fits only one 32-byte record).
            let page = encode_readdir_page(&entries, offset, 48);
            if page.is_empty() {
                break;
            }
            let mut pos = 0usize;
            while pos < page.len() {
                let ino = read_u64_le(&page[pos..pos + 8]);
                let next_off = read_u64_le(&page[pos + 8..pos + 16]);
                let namelen = read_u32_le(&page[pos + 16..pos + 20]) as usize;
                let file_type = read_u32_le(&page[pos + 20..pos + 24]);
                let rec_len = align8(FUSE_DIRENT_HEADER_LEN + namelen);
                assert_eq!(rec_len % 8, 0);
                assert!(pos + rec_len <= page.len());
                let name = page[pos + 24..pos + 24 + namelen].to_vec();
                collected.push((ino, file_type, name, next_off));
                offset = next_off;
                pos += rec_len;
            }
        }

        assert_eq!(collected.len(), entries.len());
        for (idx, (ino, file_type, name, next_off)) in collected.iter().enumerate() {
            assert_eq!(*ino, entries[idx].ino);
            assert_eq!(*file_type, entries[idx].file_type);
            assert_eq!(name.as_slice(), entries[idx].name);
            assert_eq!(*next_off, (idx + 1) as u64);
        }
    }

    #[test]
    fn mutating_opcodes_return_erofs() {
        let fs = MemoryLazyFs::new();
        let cfg = WorkerConfig {
            uid: 1000,
            gid: 1000,
            max_readahead: DEFAULT_MAX_READAHEAD,
            direct_io: false,
        };
        let mut reply = Vec::new();
        let mutating = [
            FUSE_WRITE,
            FUSE_CREATE,
            FUSE_UNLINK,
            FUSE_MKDIR,
            FUSE_RMDIR,
            FUSE_RENAME,
            FUSE_RENAME2,
            FUSE_SETATTR,
            FUSE_SYMLINK,
            FUSE_LINK,
            FUSE_MKNOD,
        ];
        for (idx, opcode) in mutating.into_iter().enumerate() {
            let hdr = FuseInHeader {
                len: FUSE_IN_HEADER_LEN as u32,
                opcode,
                unique: (idx as u64) + 100,
                nodeid: LAZY_FS_ROOT_HANDLE,
            };
            let outcome = dispatch_request(&hdr, &[], &fs, cfg, &mut reply);
            assert!(matches!(outcome, DispatchOutcome::Reply));
            assert_eq!(reply.len(), FUSE_OUT_HEADER_LEN);
            assert_eq!(read_u32_le(&reply[0..4]), FUSE_OUT_HEADER_LEN as u32);
            let err = i32::from_le_bytes([reply[4], reply[5], reply[6], reply[7]]);
            assert_eq!(err, -libc::EROFS, "opcode {opcode} must return -EROFS");
            assert_eq!(read_u64_le(&reply[8..16]), hdr.unique);
        }
    }

    #[test]
    fn mount_refuses_symlink_target() {
        let tmp = TempDirGuard::new("pi-fuse-symlink");
        let real_dir = tmp.path().join("real");
        let link = tmp.path().join("link");
        fs::create_dir(&real_dir).unwrap();
        std::os::unix::fs::symlink(&real_dir, &link).unwrap();

        let err = ensure_mount_point_dir(&link, unsafe {
            // SAFETY: `geteuid` is a thread-safe, infallible query.
            libc::geteuid()
        })
        .unwrap_err();
        assert!(err.contains("symlink"), "unexpected error: {err}");
    }

    const ONE_GIB: u64 = 1024 * 1024 * 1024;
    const BIG_FILE_HANDLE: u64 = 2;
    const SUBDIR_HANDLE: u64 = 3;
    const NESTED_FILE_HANDLE: u64 = 4;

    fn expected_byte(offset: u64) -> u8 {
        let mixed = offset.wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(17) ^ (offset >> 12);
        (mixed & 0xFF) as u8
    }

    struct SyntheticLazy1GiBFs {
        read_calls: AtomicU64,
        bytes_served: AtomicU64,
    }

    impl SyntheticLazy1GiBFs {
        fn new() -> Self {
            Self {
                read_calls: AtomicU64::new(0),
                bytes_served: AtomicU64::new(0),
            }
        }
    }

    impl LazyRemoteFs for SyntheticLazy1GiBFs {
        fn stat(&self, handle: u64) -> Result<LazyFsEntry, LazyFsError> {
            match handle {
                LAZY_FS_ROOT_HANDLE => Ok(LazyFsEntry {
                    handle: LAZY_FS_ROOT_HANDLE,
                    parent_handle: LAZY_FS_ROOT_HANDLE,
                    name: String::new(),
                    size_bytes: 0,
                    is_dir: true,
                    mtime_unix_s: 1_700_000_000,
                }),
                BIG_FILE_HANDLE => Ok(LazyFsEntry {
                    handle: BIG_FILE_HANDLE,
                    parent_handle: LAZY_FS_ROOT_HANDLE,
                    name: "demo-1gib.bin".to_string(),
                    size_bytes: ONE_GIB,
                    is_dir: false,
                    mtime_unix_s: 1_700_000_001,
                }),
                SUBDIR_HANDLE => Ok(LazyFsEntry {
                    handle: SUBDIR_HANDLE,
                    parent_handle: LAZY_FS_ROOT_HANDLE,
                    name: "nested".to_string(),
                    size_bytes: 0,
                    is_dir: true,
                    mtime_unix_s: 1_700_000_002,
                }),
                NESTED_FILE_HANDLE => Ok(LazyFsEntry {
                    handle: NESTED_FILE_HANDLE,
                    parent_handle: SUBDIR_HANDLE,
                    name: "note.txt".to_string(),
                    size_bytes: 18,
                    is_dir: false,
                    mtime_unix_s: 1_700_000_003,
                }),
                _ => Err(LazyFsError::NotFound),
            }
        }

        fn lookup(&self, parent_handle: u64, name: &str) -> Result<LazyFsEntry, LazyFsError> {
            match (parent_handle, name) {
                (LAZY_FS_ROOT_HANDLE, "demo-1gib.bin") => self.stat(BIG_FILE_HANDLE),
                (LAZY_FS_ROOT_HANDLE, "nested") => self.stat(SUBDIR_HANDLE),
                (SUBDIR_HANDLE, "note.txt") => self.stat(NESTED_FILE_HANDLE),
                (LAZY_FS_ROOT_HANDLE, _) | (SUBDIR_HANDLE, _) => Err(LazyFsError::NotFound),
                _ => Err(LazyFsError::NotADirectory),
            }
        }

        fn readdir(&self, dir_handle: u64) -> Result<Vec<LazyFsEntry>, LazyFsError> {
            match dir_handle {
                LAZY_FS_ROOT_HANDLE => {
                    Ok(vec![self.stat(BIG_FILE_HANDLE)?, self.stat(SUBDIR_HANDLE)?])
                }
                SUBDIR_HANDLE => Ok(vec![self.stat(NESTED_FILE_HANDLE)?]),
                BIG_FILE_HANDLE | NESTED_FILE_HANDLE => Err(LazyFsError::NotADirectory),
                _ => Err(LazyFsError::NotFound),
            }
        }

        fn read_range(&self, handle: u64, offset: u64, len: u32) -> Result<Vec<u8>, LazyFsError> {
            self.read_calls.fetch_add(1, Ordering::Relaxed);
            match handle {
                BIG_FILE_HANDLE => {
                    if offset >= ONE_GIB {
                        return Ok(Vec::new());
                    }
                    let count = (len as u64).min(ONE_GIB - offset) as usize;
                    let data: Vec<u8> = (0..count)
                        .map(|i| expected_byte(offset + i as u64))
                        .collect();
                    self.bytes_served
                        .fetch_add(data.len() as u64, Ordering::Relaxed);
                    Ok(data)
                }
                NESTED_FILE_HANDLE => {
                    let msg = b"hello from fuse3!\n";
                    let start = usize::try_from(offset).unwrap_or(usize::MAX);
                    if start >= msg.len() {
                        return Ok(Vec::new());
                    }
                    let end = start.saturating_add(len as usize).min(msg.len());
                    let data = msg[start..end].to_vec();
                    self.bytes_served
                        .fetch_add(data.len() as u64, Ordering::Relaxed);
                    Ok(data)
                }
                _ => Err(LazyFsError::NotFound),
            }
        }
    }

    #[test]
    fn live_fuse_mount_serves_lazy_1gib_file_and_unmounts_cleanly() {
        if !LinuxFuseMount::is_available() {
            eprintln!("skipping live FUSE3 test: /dev/fuse or fusermount3 unavailable");
            return;
        }

        let tmp = TempDirGuard::new("pi-fuse-live");
        let mount_dir = tmp.path().join("mnt");
        let backend = Arc::new(SyntheticLazy1GiBFs::new());
        let cfg = LinuxFuseMountConfig::new(&mount_dir);
        let mount = LinuxFuseMount::mount(cfg, Arc::clone(&backend) as Arc<dyn LazyRemoteFs>)
            .expect("mount unprivileged FUSE3");

        assert!(is_mount_point_active(&mount_dir));

        // 1. stat + open must trigger zero read_range calls.
        let big_path = mount_dir.join("demo-1gib.bin");
        let meta = fs::metadata(&big_path).expect("stat 1 GiB virtual file");
        assert_eq!(meta.len(), ONE_GIB);
        let file = File::open(&big_path).expect("open 1 GiB virtual file");
        assert_eq!(
            backend.read_calls.load(Ordering::Relaxed),
            0,
            "stat and open must not fetch file bytes"
        );
        assert_eq!(backend.bytes_served.load(Ordering::Relaxed), 0);

        // 2. readdir lists root and nested directory entries.
        let mut root_names: Vec<String> = fs::read_dir(&mount_dir)
            .expect("readdir root")
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        root_names.sort();
        assert_eq!(root_names, vec!["demo-1gib.bin", "nested"]);

        let nested_content = fs::read(mount_dir.join("nested/note.txt")).expect("read nested file");
        assert_eq!(nested_content, b"hello from fuse3!\n");

        let reads_before_big = backend.read_calls.load(Ordering::Relaxed);
        let bytes_before_big = backend.bytes_served.load(Ordering::Relaxed);

        // 3. Verify exact 4 KiB preads at 0, 512 MiB, and 1 GiB - 4 KiB.
        let offsets = [0u64, 512 * 1024 * 1024, ONE_GIB - 4096];
        let mut buf = vec![0u8; 4096];
        for &off in &offsets {
            file.read_exact_at(&mut buf, off)
                .unwrap_or_else(|e| panic!("pread failed at offset {off}: {e}"));
            for (idx, &byte) in buf.iter().enumerate() {
                assert_eq!(
                    byte,
                    expected_byte(off + idx as u64),
                    "byte mismatch at offset {}",
                    off + idx as u64
                );
            }
        }
        drop(file);

        let big_reads = backend.read_calls.load(Ordering::Relaxed) - reads_before_big;
        let big_bytes = backend.bytes_served.load(Ordering::Relaxed) - bytes_before_big;
        assert!(
            big_reads <= 6,
            "expected only a handful of range reads, got {big_reads}"
        );
        assert!(
            big_bytes <= 256 * 1024,
            "expected tiny range fetch for 3x4KiB reads, got {big_bytes} bytes"
        );

        // 4. Write attempts must fail with EROFS or EACCES.
        let write_err = OpenOptions::new()
            .write(true)
            .open(&big_path)
            .expect_err("write open on read-only mount must fail");
        assert!(
            matches!(write_err.raw_os_error(), Some(libc::EROFS | libc::EACCES)),
            "unexpected write error: {write_err:?}"
        );

        let create_err = File::create(mount_dir.join("evil.txt"))
            .expect_err("create on read-only mount must fail");
        assert!(
            matches!(create_err.raw_os_error(), Some(libc::EROFS | libc::EACCES)),
            "unexpected create error: {create_err:?}"
        );

        // 5. Explicit unmount leaves zero active mounts behind.
        mount.unmount().expect("clean unmount");
        assert!(
            !is_mount_point_active(&mount_dir),
            "mount point still active after unmount"
        );
    }

    fn relative_path_from_cwd(target: &Path) -> PathBuf {
        let cwd = std::env::current_dir().expect("read cwd");
        let canon_cwd = fs::canonicalize(&cwd).expect("canonicalize cwd");
        let canon_target = fs::canonicalize(target).expect("canonicalize target");
        let mut rel = PathBuf::new();
        for component in canon_cwd.components() {
            if matches!(component, std::path::Component::Normal(_)) {
                rel.push("..");
            }
        }
        for component in canon_target.components() {
            if matches!(component, std::path::Component::Normal(_)) {
                rel.push(component.as_os_str());
            }
        }
        assert!(
            rel.is_relative(),
            "constructed path must be relative: {}",
            rel.display()
        );
        rel
    }

    #[test]
    fn live_fuse_mount_relative_path_canonicalises_and_tears_down_bounded() {
        if !LinuxFuseMount::is_available() {
            eprintln!(
                "skipping live FUSE3 relative-path test: /dev/fuse or fusermount3 unavailable"
            );
            return;
        }

        let tmp = TempDirGuard::new("pi-fuse-rel");
        let abs_mount_dir = tmp.path().join("mnt");
        fs::create_dir(&abs_mount_dir).expect("create mount dir");
        let rel_mount_dir = relative_path_from_cwd(&abs_mount_dir);
        let canon_mount_dir = fs::canonicalize(&abs_mount_dir).expect("canonical mount dir");

        let backend = Arc::new(SyntheticLazy1GiBFs::new());
        let mount = LinuxFuseMount::mount(
            LinuxFuseMountConfig::new(&rel_mount_dir),
            backend as Arc<dyn LazyRemoteFs>,
        )
        .expect("mount via relative path");

        assert!(mount.mount_point().is_absolute());
        assert_eq!(mount.mount_point(), canon_mount_dir.as_path());
        assert!(is_mount_point_active(&rel_mount_dir));
        assert!(is_mount_point_active(&canon_mount_dir));

        let nested = fs::read(mount.mount_point().join("nested/note.txt"))
            .expect("read nested file from relative mount");
        assert_eq!(nested, b"hello from fuse3!\n");

        let started = Instant::now();
        mount
            .unmount()
            .expect("clean unmount via canonicalised path");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "unmount took too long: {:?}",
            started.elapsed()
        );
        assert!(!is_mount_point_active(&rel_mount_dir));
        assert!(!is_mount_point_active(&canon_mount_dir));
    }

    #[test]
    fn fuse_loop_dispatches_concurrent_reads_in_parallel() {
        struct BarrierFs {
            barrier: std::sync::Barrier,
        }

        impl LazyRemoteFs for BarrierFs {
            fn stat(&self, handle: u64) -> Result<LazyFsEntry, LazyFsError> {
                Ok(LazyFsEntry {
                    handle,
                    parent_handle: LAZY_FS_ROOT_HANDLE,
                    name: "f".to_string(),
                    size_bytes: 4096,
                    is_dir: handle == LAZY_FS_ROOT_HANDLE,
                    mtime_unix_s: 0,
                })
            }

            fn lookup(&self, _parent: u64, _name: &str) -> Result<LazyFsEntry, LazyFsError> {
                Err(LazyFsError::NotFound)
            }

            fn readdir(&self, _dir: u64) -> Result<Vec<LazyFsEntry>, LazyFsError> {
                Ok(Vec::new())
            }

            fn read_range(
                &self,
                _handle: u64,
                offset: u64,
                len: u32,
            ) -> Result<Vec<u8>, LazyFsError> {
                // Only succeeds if all 4 FUSE_READ requests execute concurrently!
                self.barrier.wait();
                Ok(vec![(offset & 0xFF) as u8; len as usize])
            }
        }

        let (server_fd, client_fd) = create_comm_socketpair().expect("socketpair");
        let _ = set_nonblocking(server_fd.as_raw_fd());
        let wake_fd = Arc::new(create_shutdown_eventfd().expect("eventfd"));
        let shutdown = Arc::new(AtomicBool::new(false));
        let backend: Arc<dyn LazyRemoteFs> = Arc::new(BarrierFs {
            barrier: std::sync::Barrier::new(4),
        });
        let cfg = WorkerConfig {
            uid: 1000,
            gid: 1000,
            max_readahead: DEFAULT_MAX_READAHEAD,
            direct_io: false,
        };

        let loop_shutdown = Arc::clone(&shutdown);
        let loop_wake = Arc::clone(&wake_fd);
        let loop_thread = std::thread::spawn(move || {
            run_fuse_loop(server_fd, backend, cfg, loop_shutdown, loop_wake);
        });

        let client_raw = client_fd.as_raw_fd();
        set_recv_timeout(client_raw, Duration::from_secs(3)).expect("recv timeout");

        for i in 0u64..4 {
            let total = (FUSE_IN_HEADER_LEN + FUSE_READ_IN_LEN) as u32;
            let mut req = vec![0u8; total as usize];
            write_u32_le(&mut req[0..4], total);
            write_u32_le(&mut req[4..8], FUSE_READ);
            write_u64_le(&mut req[8..16], 100 + i); // unique
            write_u64_le(&mut req[16..24], 2); // nodeid
            // FUSE_READ body: fh(0..8), offset(8..16), size(16..20)
            let body = &mut req[FUSE_IN_HEADER_LEN..];
            write_u64_le(&mut body[0..8], 2);
            write_u64_le(&mut body[8..16], i);
            write_u32_le(&mut body[16..20], 16);
            write_fuse_reply(client_raw, &req).expect("send FUSE_READ");
        }

        let mut seen = std::collections::HashSet::new();
        let mut resp = vec![0u8; 256];
        for _ in 0..4 {
            let n = read_fuse_request(client_raw, &mut resp).expect("recv FUSE_READ reply");
            assert_eq!(n, FUSE_OUT_HEADER_LEN + 16);
            let err = i32::from_le_bytes([resp[4], resp[5], resp[6], resp[7]]);
            assert_eq!(err, 0);
            let unique = read_u64_le(&resp[8..16]);
            let expected_fill = (unique - 100) as u8;
            assert!(
                resp[FUSE_OUT_HEADER_LEN..n]
                    .iter()
                    .all(|&b| b == expected_fill)
            );
            seen.insert(unique);
        }
        assert_eq!(seen.len(), 4);

        shutdown.store(true, Ordering::Release);
        signal_shutdown_eventfd(wake_fd.as_raw_fd());
        loop_thread.join().expect("fuse loop exits cleanly");
    }
}
