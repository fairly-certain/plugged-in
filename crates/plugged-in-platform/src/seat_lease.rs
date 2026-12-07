//! Kernel-backed single-owner graphical seat lease (`flock(LOCK_EX | LOCK_NB)`),
//! private runtime directory (`0o700`), peer-UID verification for Unix control sockets,
//! systemd socket activation (`LISTEN_FDS`), and stale `plugged-in-bench` cleanup.
//!
//! All `unsafe` OS calls (`flock`, `getpeereid`/`SO_PEERCRED`, `geteuid`, `from_raw_fd`)
//! live strictly here so `plugged-in-seat`, `plugged-in-seat-client`, and `plugged-in-agent`
//! remain `#![forbid(unsafe_code)]`.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::traits::PlatformError;

#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

/// Diagnostic metadata stored inside the locked `seat.lock` inode.
///
/// The kernel `flock` — NOT the file body — is the source of truth for ownership.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeatHolderInfo {
    pub pid: u32,
    pub exe: String,
    pub host_kind: String,
    pub generation: u64,
    pub started_at_unix_s: u64,
}

#[derive(Debug, Error)]
pub enum SeatLockError {
    #[error("seat is already owned by another process ({holder_summary})")]
    AlreadyHeld {
        holder: Option<SeatHolderInfo>,
        holder_summary: String,
    },
    #[error("platform error: {0}")]
    Platform(#[from] PlatformError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Resolve the user-private runtime directory holding `seat.lock` and `seat.sock`.
///
/// Respects `PLUGGED_IN_SEAT_DIR` (used for isolated tests); otherwise uses
/// `$XDG_RUNTIME_DIR/plugged-in` on Linux (falling back to `$HOME/.local/state/plugged-in/run`)
/// and `$HOME/Library/Application Support/plugged-in/run` on macOS.
pub fn seat_runtime_dir() -> Result<PathBuf, PlatformError> {
    if let Ok(explicit) = std::env::var("PLUGGED_IN_SEAT_DIR") {
        let p = PathBuf::from(explicit.trim());
        if p.is_absolute() {
            return Ok(p);
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            let h = PathBuf::from(home);
            if h.is_absolute() {
                return Ok(h.join("Library/Application Support/plugged-in/run"));
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
            let p = PathBuf::from(xdg);
            if p.is_absolute() && p != Path::new("/tmp") {
                return Ok(p.join("plugged-in"));
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            let h = PathBuf::from(home);
            if h.is_absolute() {
                return Ok(h.join(".local/state/plugged-in/run"));
            }
        }
    }
    Err(PlatformError::Unavailable(
        "could not resolve private user runtime directory (set HOME or XDG_RUNTIME_DIR)".into(),
    ))
}

/// Path to the stable `seat.lock` inode (never unlinked while in use).
pub fn seat_lock_path() -> Result<PathBuf, PlatformError> {
    Ok(seat_runtime_dir()?.join("seat.lock"))
}

/// Path to the user-private Unix domain control socket (`0o600`).
pub fn seat_socket_path() -> Result<PathBuf, PlatformError> {
    Ok(seat_runtime_dir()?.join("seat.sock"))
}

#[cfg(unix)]
fn current_euid() -> u32 {
    // SAFETY: `libc::geteuid` takes no pointers or shared state and is always safe to call.
    unsafe { libc::geteuid() }
}

/// Create and validate a user-owned `0o700` directory, rejecting symlinks and foreign owners.
pub fn ensure_private_dir(dir: &Path) -> Result<(), PlatformError> {
    #[cfg(unix)]
    {
        if !dir.exists() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
        }
        let meta = fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(PlatformError::PermissionDenied(format!(
                "refusing non-directory or symlink seat runtime path {}",
                dir.display()
            )));
        }
        let euid = current_euid();
        if meta.uid() != euid {
            return Err(PlatformError::PermissionDenied(format!(
                "seat runtime dir {} owned by uid {}, expected {euid}",
                dir.display(),
                meta.uid()
            )));
        }
        if (meta.mode() & 0o777) != 0o700 {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)?;
        Ok(())
    }
}

/// Kernel-backed exclusive seat ownership token. Dropping this releases the `flock` lock.
#[derive(Debug)]
pub struct SeatLease {
    #[cfg(unix)]
    _lock_file: File,
    runtime_dir: PathBuf,
    socket_path: PathBuf,
    holder: SeatHolderInfo,
}

impl SeatLease {
    /// Acquire the single-owner graphical seat lease in the default runtime directory.
    pub fn acquire(host_kind: &str) -> Result<Self, SeatLockError> {
        let dir = seat_runtime_dir()?;
        Self::acquire_in(&dir, host_kind)
    }

    /// Acquire the single-owner graphical seat lease inside `runtime_dir` (never unlinks `seat.lock`).
    pub fn acquire_in(runtime_dir: &Path, host_kind: &str) -> Result<Self, SeatLockError> {
        ensure_private_dir(runtime_dir)?;
        let lock_path = runtime_dir.join("seat.lock");
        let socket_path = runtime_dir.join("seat.sock");

        #[cfg(unix)]
        {
            if let Ok(meta) = fs::symlink_metadata(&lock_path)
                && meta.file_type().is_symlink()
            {
                return Err(SeatLockError::Platform(PlatformError::PermissionDenied(
                    format!("refusing symlink seat lock {}", lock_path.display()),
                )));
            }
            let mut file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&lock_path)?;

            // SAFETY: `file.as_raw_fd()` is a valid open file descriptor owned by `file`.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.raw_os_error() == Some(libc::EWOULDBLOCK)
                    || err.raw_os_error() == Some(libc::EAGAIN)
                {
                    let holder = read_holder_from_file(&mut file);
                    let holder_summary = match &holder {
                        Some(h) => format!(
                            "pid={} host={} gen={} exe={}",
                            h.pid, h.host_kind, h.generation, h.exe
                        ),
                        None => "unknown active holder".into(),
                    };
                    return Err(SeatLockError::AlreadyHeld {
                        holder,
                        holder_summary,
                    });
                }
                return Err(SeatLockError::Io(err));
            }

            let prev_gen = read_holder_from_file(&mut file).map_or(0, |h| h.generation);
            let generation = prev_gen.saturating_add(1);
            let exe = std::env::current_exe()
                .ok()
                .map_or_else(|| "unknown".into(), |p| p.display().to_string());
            let started_at_unix_s = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let holder = SeatHolderInfo {
                pid: std::process::id(),
                exe,
                host_kind: host_kind.to_owned(),
                generation,
                started_at_unix_s,
            };

            let encoded = serde_json::to_vec_pretty(&holder).unwrap_or_default();
            file.set_len(0)?;
            file.seek(SeekFrom::Start(0))?;
            file.write_all(&encoded)?;
            file.sync_all()?;

            Ok(Self {
                _lock_file: file,
                runtime_dir: runtime_dir.to_path_buf(),
                socket_path,
                holder,
            })
        }
        #[cfg(not(unix))]
        {
            let _ = (lock_path, host_kind);
            Err(SeatLockError::Platform(PlatformError::Unavailable(
                "SeatLease requires Unix flock".into(),
            )))
        }
    }

    /// Read diagnostic holder metadata from the default `seat.lock` file without taking the lock.
    #[must_use]
    pub fn read_holder() -> Option<SeatHolderInfo> {
        let lock_path = seat_lock_path().ok()?;
        let mut f = File::open(lock_path).ok()?;
        read_holder_from_file(&mut f)
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.holder.generation
    }

    #[must_use]
    pub const fn holder(&self) -> &SeatHolderInfo {
        &self.holder
    }

    #[must_use]
    pub fn runtime_dir(&self) -> &Path {
        &self.runtime_dir
    }

    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }
}

fn read_holder_from_file(file: &mut File) -> Option<SeatHolderInfo> {
    let _ = file.seek(SeekFrom::Start(0));
    let mut raw = String::new();
    file.read_to_string(&mut raw).ok()?;
    serde_json::from_str::<SeatHolderInfo>(raw.trim()).ok()
}

/// Verify that the peer connected to a Unix domain socket runs as our own effective UID
/// and return `(euid, Option<pid>)`.
#[cfg(unix)]
pub fn verify_unix_peer_credentials(
    stream_fd: std::os::fd::RawFd,
) -> Result<(u32, Option<u32>), PlatformError> {
    let expected = current_euid();
    #[cfg(target_os = "macos")]
    {
        let mut euid: libc::uid_t = 0;
        let mut egid: libc::gid_t = 0;
        // SAFETY: `getpeereid` writes into valid stack-allocated uid/gid pointers for `stream_fd`.
        let rc = unsafe { libc::getpeereid(stream_fd, &mut euid, &mut egid) };
        if rc != 0 {
            return Err(PlatformError::Io(std::io::Error::last_os_error()));
        }
        if euid != expected {
            return Err(PlatformError::PermissionDenied(format!(
                "Unix peer uid {euid} does not match expected uid {expected}"
            )));
        }
        const SOL_LOCAL: libc::c_int = 0;
        const LOCAL_PEERPID: libc::c_int = 0x002;
        let mut pid: libc::pid_t = 0;
        let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        // SAFETY: `getsockopt(SOL_LOCAL, LOCAL_PEERPID)` writes a `pid_t` into `pid`.
        let pid_rc = unsafe {
            libc::getsockopt(
                stream_fd,
                SOL_LOCAL,
                LOCAL_PEERPID,
                (&mut pid as *mut libc::pid_t).cast::<libc::c_void>(),
                &mut len,
            )
        };
        let peer_pid = if pid_rc == 0 && pid > 0 {
            Some(pid as u32)
        } else {
            None
        };
        Ok((euid, peer_pid))
    }
    #[cfg(target_os = "linux")]
    {
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: `getsockopt(SO_PEERCRED)` writes a `libc::ucred` of `len` bytes into `cred`.
        let rc = unsafe {
            libc::getsockopt(
                stream_fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(PlatformError::Io(std::io::Error::last_os_error()));
        }
        if cred.uid != expected {
            return Err(PlatformError::PermissionDenied(format!(
                "Unix peer uid {} does not match expected uid {expected}",
                cred.uid
            )));
        }
        let peer_pid = if cred.pid > 0 {
            Some(cred.pid as u32)
        } else {
            None
        };
        Ok((cred.uid, peer_pid))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (stream_fd, expected);
        Err(PlatformError::Unavailable(
            "peer UID verification unsupported on this OS".into(),
        ))
    }
}

/// Verify that the peer connected to a Unix domain socket runs as our own effective UID.
#[cfg(unix)]
pub fn verify_unix_peer_uid(stream_fd: std::os::fd::RawFd) -> Result<u32, PlatformError> {
    verify_unix_peer_credentials(stream_fd).map(|(uid, _)| uid)
}

#[cfg(target_os = "macos")]
fn pid_executable_path(pid: u32) -> Option<PathBuf> {
    unsafe extern "C" {
        fn proc_pidpath(
            pid: libc::c_int,
            buffer: *mut libc::c_void,
            buffersize: u32,
        ) -> libc::c_int;
    }
    let mut buf = vec![0u8; 4096];
    // SAFETY: `proc_pidpath` writes at most `buf.len()` bytes into `buf` and returns byte length.
    let len = unsafe {
        proc_pidpath(
            pid as libc::c_int,
            buf.as_mut_ptr().cast::<libc::c_void>(),
            buf.len() as u32,
        )
    };
    if len <= 0 {
        return None;
    }
    buf.truncate(len as usize);
    String::from_utf8(buf).ok().map(PathBuf::from)
}

#[cfg(target_os = "linux")]
fn pid_executable_path(pid: u32) -> Option<PathBuf> {
    fs::read_link(format!("/proc/{pid}/exe")).ok()
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn pid_executable_path(_pid: u32) -> Option<PathBuf> {
    None
}

/// Verify that a same-UID Unix socket peer is an authorized local controller (`swd`, `Somewhere.app`,
/// `Plugged-In.app`, or `plugged-in-agent`) when the agent is running from an installed location,
/// preventing untrusted same-UID processes from borrowing the agent's Accessibility/uinput grant.
#[cfg(unix)]
pub fn verify_unix_peer_authorized(
    stream_fd: std::os::fd::RawFd,
    enforce_binary_allowlist: bool,
) -> Result<(u32, Option<PathBuf>), PlatformError> {
    let (uid, peer_pid) = verify_unix_peer_credentials(stream_fd)?;
    let peer_exe = peer_pid
        .and_then(pid_executable_path)
        .map(|p| fs::canonicalize(&p).unwrap_or(p));
    if !enforce_binary_allowlist || std::env::var("PLUGGED_IN_SEAT_ALLOW_SAME_UID").ok().as_deref() == Some("1") {
        return Ok((uid, peer_exe));
    }
    let Some(ref exe) = peer_exe else {
        return Err(PlatformError::PermissionDenied(
            "could not verify Unix peer executable path".into(),
        ));
    };
    if is_trusted_seat_client_exe(exe) {
        Ok((uid, peer_exe))
    } else {
        Err(PlatformError::PermissionDenied(format!(
            "unauthorized seat.sock client executable: {}",
            exe.display()
        )))
    }
}

#[cfg(unix)]
fn is_trusted_seat_client_exe(exe: &Path) -> bool {
    if let Ok(self_exe) = std::env::current_exe()
        && let Ok(self_canon) = fs::canonicalize(&self_exe)
        && exe == self_canon
    {
        return true;
    }
    #[cfg(target_os = "macos")]
    {
        let s = exe.to_string_lossy();
        if s.starts_with("/Applications/Somewhere.app/")
            || s.starts_with("/Applications/Plugged-In.app/")
            || s.starts_with("/Applications/Plugged-In Agent.app/")
        {
            return true;
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let h = PathBuf::from(home);
        let sw_releases = h.join(".local/share/somewhere/releases");
        let sw_releases = fs::canonicalize(&sw_releases).unwrap_or(sw_releases);
        if exe.starts_with(&sw_releases)
            && exe.file_name().and_then(|n| n.to_str()) == Some("swd")
        {
            return true;
        }
        let local_bin = h.join(".local/bin");
        let local_bin = fs::canonicalize(&local_bin).unwrap_or(local_bin);
        if exe.starts_with(&local_bin)
            && matches!(
                exe.file_name().and_then(|n| n.to_str()),
                Some("swd" | "plugged-in-agent" | "somewhere-desktop" | "plugged-in-desktop")
            )
        {
            return true;
        }
    }
    false
}

/// Bind a user-private (`0o600`) Unix listener at `path`, removing any stale socket only
/// when called by the active [`SeatLease`] holder and no live activation socket is listening.
#[cfg(unix)]
pub fn bind_private_unix_listener(
    lease: &SeatLease,
) -> Result<std::os::unix::net::UnixListener, PlatformError> {
    let sock_path = lease.socket_path();
    ensure_private_dir(lease.runtime_dir())?;
    if let Ok(meta) = fs::symlink_metadata(sock_path) {
        if meta.file_type().is_symlink() {
            return Err(PlatformError::PermissionDenied(format!(
                "refusing symlink socket path {}",
                sock_path.display()
            )));
        }
        // Never unlink a socket that another manager (e.g., systemd socket unit) is actively
        // listening on. A dead stale socket yields ECONNREFUSED and is safe to unlink.
        if std::os::unix::net::UnixStream::connect(sock_path).is_ok() {
            return Err(PlatformError::Unavailable(format!(
                "refusing to unlink active listener socket {} (use systemctl --user restart under systemd)",
                sock_path.display()
            )));
        }
        let _ = fs::remove_file(sock_path);
    }
    let listener = std::os::unix::net::UnixListener::bind(sock_path)?;
    fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Take a systemd socket-activated Unix listener (`LISTEN_PID` + `LISTEN_FDS >= 1`, fd 3) on Linux.
#[cfg(target_os = "linux")]
pub fn take_systemd_unix_listener() -> Option<std::os::unix::net::UnixListener> {
    use std::os::fd::FromRawFd;

    let listen_pid: u32 = std::env::var("LISTEN_PID").ok()?.trim().parse().ok()?;
    if listen_pid != std::process::id() {
        return None;
    }
    let listen_fds: u32 = std::env::var("LISTEN_FDS").ok()?.trim().parse().ok()?;
    if listen_fds < 1 {
        return None;
    }
    const SD_LISTEN_FDS_START: std::os::fd::RawFd = 3;
    // Verify fd 3 is a listening AF_UNIX socket and mark FD_CLOEXEC before adopting it.
    let mut acceptconn: libc::c_int = 0;
    let mut opt_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `getsockopt(SO_ACCEPTCONN)` inspects fd 3 without transferring ownership.
    let ok_listen = unsafe {
        libc::getsockopt(
            SD_LISTEN_FDS_START,
            libc::SOL_SOCKET,
            libc::SO_ACCEPTCONN,
            (&mut acceptconn as *mut libc::c_int).cast::<libc::c_void>(),
            &mut opt_len,
        )
    };
    if ok_listen != 0 || acceptconn == 0 {
        return None;
    }
    // SAFETY: `libc::sockaddr_storage` is a plain C POD struct valid for zero-initialization.
    let mut addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut addr_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: `getsockname` populates `addr` with the socket family of fd 3.
    let ok_name = unsafe {
        libc::getsockname(
            SD_LISTEN_FDS_START,
            (&mut addr as *mut libc::sockaddr_storage).cast::<libc::sockaddr>(),
            &mut addr_len,
        )
    };
    if ok_name != 0 || i32::from(addr.ss_family) != libc::AF_UNIX {
        return None;
    }
    // SAFETY: Set FD_CLOEXEC so child helpers cannot inherit the systemd listening socket.
    unsafe {
        let flags = libc::fcntl(SD_LISTEN_FDS_START, libc::F_GETFD);
        if flags >= 0 {
            let _ = libc::fcntl(SD_LISTEN_FDS_START, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
    }
    // SAFETY: Verified listening AF_UNIX fd owned by this process via LISTEN_PID/LISTEN_FDS.
    let listener = unsafe { std::os::unix::net::UnixListener::from_raw_fd(SD_LISTEN_FDS_START) };
    Some(listener)
}

#[cfg(not(target_os = "linux"))]
pub fn take_systemd_unix_listener() -> Option<std::os::unix::net::UnixListener> {
    None
}

/// Detect and terminate stale pre-lease `plugged-in-bench` processes (`kvm-recv`, `kvm-send`,
/// `video-serve`) running under our own UID so they cannot collide with the single-owner agent.
pub fn cleanup_stale_bench_processes() -> usize {
    #[cfg(unix)]
    {
        let my_pid = std::process::id();
        let my_uid = current_euid();
        let output = std::process::Command::new("/bin/ps")
            .args(["-o", "pid=,uid=,args=", "-ax"])
            .output();
        let Ok(out) = output else {
            return 0;
        };
        if !out.status.success() {
            return 0;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let mut killed = 0usize;
        for line in stdout.lines() {
            let trimmed = line.trim();
            let mut parts = trimmed.split_whitespace();
            let Some(pid_s) = parts.next() else { continue };
            let Some(uid_s) = parts.next() else { continue };
            let Ok(pid) = pid_s.parse::<u32>() else {
                continue;
            };
            let Ok(uid) = uid_s.parse::<u32>() else {
                continue;
            };
            if pid == my_pid || uid != my_uid {
                continue;
            }
            let Some(argv0) = parts.next() else { continue };
            let Some(argv1) = parts.next() else { continue };
            let base = Path::new(argv0)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            let is_stale_bench = base == "plugged-in-bench"
                && matches!(argv1, "kvm-recv" | "kvm-send" | "video-serve");
            if is_stale_bench {
                // SAFETY: sending SIGTERM to a verified same-UID stale bench process PID.
                let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
                if rc == 0 {
                    killed += 1;
                }
            }
        }
        killed
    }
    #[cfg(not(unix))]
    {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seat_lease_enforces_single_owner_and_increments_generation() {
        let dir = std::env::temp_dir().join(format!(
            "plugged-in-seat-lease-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);

        let lease1 = SeatLease::acquire_in(&dir, "test-agent-1").expect("first lease must succeed");
        assert_eq!(lease1.generation(), 1);
        assert_eq!(lease1.holder().host_kind, "test-agent-1");

        let err = SeatLease::acquire_in(&dir, "test-agent-2")
            .expect_err("second concurrent lease must fail");
        match err {
            SeatLockError::AlreadyHeld { holder, .. } => {
                let h = holder.expect("holder metadata present");
                assert_eq!(h.pid, std::process::id());
                assert_eq!(h.generation, 1);
            }
            other => panic!("expected AlreadyHeld, got {other:?}"),
        }

        drop(lease1);

        let lease2 = SeatLease::acquire_in(&dir, "test-agent-2")
            .expect("re-acquire after drop must succeed");
        assert_eq!(lease2.generation(), 2);
        drop(lease2);
        let _ = fs::remove_dir_all(&dir);
    }
}
