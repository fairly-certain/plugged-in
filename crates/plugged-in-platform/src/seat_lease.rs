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

// ---------------------------------------------------------------------------------------------
// Unix peer authentication
// ---------------------------------------------------------------------------------------------
//
// macOS: the peer is identified by the kernel `audit_token_t` returned by
// `getsockopt(SOL_LOCAL, LOCAL_PEERTOKEN)`. Unlike a bare PID, an audit token carries the PID
// *version*, so Security.framework can resolve it to the exact process that connected even if
// the PID is later reused. Authorization in release mode is decided by Apple's code-signing
// machinery (`SecCodeCopyGuestWithAttributes` + `SecCodeCheckValidityWithErrors` against a
// compiled `SecRequirement`), never by executable path prefixes.
//
// Linux: `SO_PEERCRED` same-UID plus the installed-binary location policy.

/// Darwin kernel audit token (`audit_token_t` from `<bsm/audit.h>`: `unsigned int val[8]`).
///
/// Defined on every platform so policy code and tests stay portable; only macOS produces one.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AuditToken(pub [u32; 8]);

/// Code-signing identity of a peer process as reported by Security.framework.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerCodeIdentity {
    /// `kSecCodeInfoIdentifier` (bundle identifier or linker-assigned identifier).
    pub signing_identifier: String,
    /// `kSecCodeInfoTeamIdentifier` (absent for ad-hoc and unsigned code).
    pub team_identifier: Option<String>,
    /// `kSecCodeInfoFlags` (`SecCodeSignatureFlags`).
    pub code_flags: u32,
    /// `code_flags & kSecCodeSignatureAdhoc != 0`.
    pub is_adhoc: bool,
    /// `SecCodeCheckValidityWithErrors` succeeded (against the release requirement when one was
    /// supplied). `false` when the check failed or was not performed.
    pub validity_ok: bool,
}

/// How `seat.sock` peers are authorized.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum SeatAuthPolicy {
    /// Installed/release agent.
    ///
    /// macOS: same UID **and** a valid, non-ad-hoc Apple-anchored signature from `team_id` whose
    /// signing identifier is in [`ALLOWED_MACOS_SEAT_IDENTIFIERS`]. An empty or malformed
    /// `team_id` always fails closed.
    ///
    /// Linux: same UID **and** an installed client binary location (`team_id` is unused because
    /// Linux has no platform code-signing identity).
    Release { team_id: String },
    /// Local development: same UID only (ad-hoc and unsigned peers are accepted).
    DevSameUid,
}

impl SeatAuthPolicy {
    /// `true` when this policy restricts peers beyond same-UID.
    #[must_use]
    pub const fn enforces_client_allowlist(&self) -> bool {
        matches!(self, Self::Release { .. })
    }
}

impl std::fmt::Display for SeatAuthPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Release { team_id } if team_id.is_empty() => {
                f.write_str("Release { team_id: <unavailable> }")
            }
            Self::Release { team_id } => write!(f, "Release {{ team_id: {team_id} }}"),
            Self::DevSameUid => f.write_str("DevSameUid"),
        }
    }
}

/// A peer that passed same-UID verification and the requested [`SeatAuthPolicy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedUnixPeer {
    pub uid: u32,
    pub pid: Option<u32>,
    pub signing_identifier: Option<String>,
    pub team_identifier: Option<String>,
    /// Diagnostic only; never used for authorization on macOS.
    pub exe_path: Option<PathBuf>,
}

/// Signing identifiers of the four first-party `seat.sock` clients:
/// `swd`, `Somewhere.app`, `Plugged-In.app`, and `Plugged-In Agent.app`.
pub const ALLOWED_MACOS_SEAT_IDENTIFIERS: &[&str] = &[
    // swd (tools/mk/go.mk signs `swd` as `dev.fairlycertain.somewhere.swd`)
    "swd",
    "dev.fairlycertain.swd",
    "dev.fairlycertain.somewhere.swd",
    // Somewhere.app
    "dev.fairlycertain.somewhere",
    "somewhere-desktop",
    // Plugged-In.app
    "dev.fairlycertain.plugged-in",
    "plugged-in-desktop",
    // Plugged-In Agent.app
    "dev.fairlycertain.plugged-in-agent",
    "plugged-in-agent",
];

/// `kSecCodeSignatureAdhoc` from `<Security/CSCommon.h>`.
pub const SEC_CODE_SIGNATURE_ADHOC: u32 = 0x0002;

/// Exact-match lookup in [`ALLOWED_MACOS_SEAT_IDENTIFIERS`].
#[must_use]
pub fn is_allowed_macos_seat_identifier(id: &str) -> bool {
    ALLOWED_MACOS_SEAT_IDENTIFIERS.contains(&id)
}

/// Apple Team IDs are short upper-case alphanumerics. Restricting the alphabet also guarantees
/// the value cannot break out of the quoted string in the requirement language.
fn is_well_formed_team_id(team_id: &str) -> bool {
    !team_id.is_empty() && team_id.len() <= 20 && team_id.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Code Signing Requirement Language text enforced for release peers: Apple-anchored chain,
/// leaf certificate issued to `team_id`, and one of the allowlisted signing identifiers.
pub fn macos_release_requirement_text(team_id: &str) -> Result<String, PlatformError> {
    if !is_well_formed_team_id(team_id) {
        return Err(PlatformError::PermissionDenied(format!(
            "release seat policy has no valid Team ID ({team_id:?}); refusing peer (fail closed)"
        )));
    }
    let identifiers = ALLOWED_MACOS_SEAT_IDENTIFIERS
        .iter()
        .map(|id| format!("identifier \"{id}\""))
        .collect::<Vec<_>>()
        .join(" or ");
    Ok(format!(
        "anchor apple generic and certificate leaf[subject.OU] = \"{team_id}\" and ({identifiers})"
    ))
}

/// Pure policy decision for a macOS peer's code-signing identity (same-UID is checked separately).
pub fn evaluate_macos_seat_auth_policy(
    policy: &SeatAuthPolicy,
    identity: Option<&PeerCodeIdentity>,
) -> Result<(), PlatformError> {
    let team_id = match policy {
        SeatAuthPolicy::DevSameUid => return Ok(()),
        SeatAuthPolicy::Release { team_id } => team_id,
    };
    if !is_well_formed_team_id(team_id) {
        return Err(PlatformError::PermissionDenied(format!(
            "release seat policy has no valid Team ID ({team_id:?}); refusing peer (fail closed)"
        )));
    }
    let Some(identity) = identity else {
        return Err(PlatformError::PermissionDenied(
            "seat.sock peer is unsigned or its signing identity could not be read".into(),
        ));
    };
    let id = &identity.signing_identifier;
    if !identity.validity_ok {
        return Err(PlatformError::PermissionDenied(format!(
            "seat.sock peer {id:?} failed code-signature validation"
        )));
    }
    if identity.is_adhoc || identity.code_flags & SEC_CODE_SIGNATURE_ADHOC != 0 {
        return Err(PlatformError::PermissionDenied(format!(
            "seat.sock peer {id:?} is ad-hoc signed"
        )));
    }
    if identity.team_identifier.as_deref() != Some(team_id.as_str()) {
        return Err(PlatformError::PermissionDenied(format!(
            "seat.sock peer {id:?} has Team ID {:?}, expected {team_id:?}",
            identity.team_identifier
        )));
    }
    if !is_allowed_macos_seat_identifier(id) {
        return Err(PlatformError::PermissionDenied(format!(
            "seat.sock peer signing identifier {id:?} is not an allowed client"
        )));
    }
    Ok(())
}

/// Pure same-UID decision: the kernel-reported UID must match ours, and the independent
/// cross-check (`getpeereid`) must agree with it when available.
fn evaluate_same_uid(
    kernel_uid: u32,
    cross_check_uid: Option<u32>,
    expected: u32,
) -> Result<(), PlatformError> {
    if let Some(cross) = cross_check_uid
        && cross != kernel_uid
    {
        return Err(PlatformError::PermissionDenied(format!(
            "Unix peer uid disagreement: audit token {kernel_uid}, getpeereid {cross}"
        )));
    }
    if kernel_uid != expected {
        return Err(PlatformError::PermissionDenied(format!(
            "Unix peer uid {kernel_uid} does not match expected uid {expected}"
        )));
    }
    Ok(())
}

/// Inputs to [`resolve_auth_policy_from`], split out so policy resolution is testable without
/// mutating process environment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AgentAuthPolicyInputs<'a> {
    /// `PLUGGED_IN_SEAT_ALLOW_SAME_UID`.
    pub allow_same_uid_env: Option<&'a str>,
    /// `PLUGGED_IN_SEAT_TEAM_ID`.
    pub team_id_env: Option<&'a str>,
    /// Team ID of this process's own valid, non-ad-hoc signature (macOS `SecCodeCopySelf`).
    pub self_team_id: Option<&'a str>,
    /// The agent runs from an installed location (`/Applications/Plugged-In Agent.app` or
    /// `~/.local/bin/plugged-in-agent`).
    pub installed_location: bool,
}

/// Pure policy resolution:
/// 1. `PLUGGED_IN_SEAT_ALLOW_SAME_UID=1` -> `DevSameUid`.
/// 2. non-empty `PLUGGED_IN_SEAT_TEAM_ID` -> `Release` with that Team ID (validated at check time).
/// 3. own verified Team ID -> `Release` with it.
/// 4. installed location without a Team ID -> `Release` with an empty Team ID, which fails
///    closed on macOS (and applies the install-location allowlist on Linux).
/// 5. otherwise (dev build) -> `DevSameUid`.
#[must_use]
pub fn resolve_auth_policy_from(inputs: &AgentAuthPolicyInputs<'_>) -> SeatAuthPolicy {
    if inputs.allow_same_uid_env.map(str::trim) == Some("1") {
        return SeatAuthPolicy::DevSameUid;
    }
    if let Some(team) = inputs.team_id_env.map(str::trim).filter(|t| !t.is_empty()) {
        return SeatAuthPolicy::Release {
            team_id: team.to_owned(),
        };
    }
    if let Some(team) = inputs.self_team_id.filter(|t| is_well_formed_team_id(t)) {
        return SeatAuthPolicy::Release {
            team_id: team.to_owned(),
        };
    }
    if inputs.installed_location {
        return SeatAuthPolicy::Release {
            team_id: String::new(),
        };
    }
    SeatAuthPolicy::DevSameUid
}

fn agent_runs_from_installed_location() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let s = exe.to_string_lossy();
    s.starts_with("/Applications/Plugged-In Agent.app/")
        || s.ends_with("/.local/bin/plugged-in-agent")
}

/// Resolve the `seat.sock` auth policy for this agent process from its environment and its own
/// code-signing identity. See [`resolve_auth_policy_from`] for the precedence rules.
#[must_use]
pub fn resolve_agent_auth_policy() -> SeatAuthPolicy {
    let allow = std::env::var("PLUGGED_IN_SEAT_ALLOW_SAME_UID").ok();
    let team_env = std::env::var("PLUGGED_IN_SEAT_TEAM_ID").ok();
    let self_team = current_process_team_identifier();
    resolve_auth_policy_from(&AgentAuthPolicyInputs {
        allow_same_uid_env: allow.as_deref(),
        team_id_env: team_env.as_deref(),
        self_team_id: self_team.as_deref(),
        installed_location: agent_runs_from_installed_location(),
    })
}

/// Pure form of [`resolve_auth_policy_for_allowlist`], testable without touching the environment.
///
/// - `!enforce_binary_allowlist` or `allow_same_uid_env == "1"` -> [`SeatAuthPolicy::DevSameUid`].
/// - otherwise [`SeatAuthPolicy::Release`] with the first non-empty of `team_id_env` and
///   `self_team_id`, else an empty Team ID (which fails closed on macOS).
#[must_use]
pub fn resolve_auth_policy_for_allowlist_from(
    enforce_binary_allowlist: bool,
    allow_same_uid_env: Option<&str>,
    team_id_env: Option<&str>,
    self_team_id: Option<&str>,
) -> SeatAuthPolicy {
    if !enforce_binary_allowlist || allow_same_uid_env.map(str::trim) == Some("1") {
        return SeatAuthPolicy::DevSameUid;
    }
    let team_id = team_id_env
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .or_else(|| self_team_id.map(str::trim).filter(|t| !t.is_empty()))
        .unwrap_or_default()
        .to_owned();
    SeatAuthPolicy::Release { team_id }
}

/// Resolve the `seat.sock` auth policy **once at startup** for a caller that knows whether the
/// client binary allowlist is enforced, so per-connection checks can use
/// [`verify_unix_peer_with_policy`] without re-reading the environment.
///
/// - `!enforce_binary_allowlist` or `PLUGGED_IN_SEAT_ALLOW_SAME_UID=1` -> `DevSameUid`.
/// - otherwise `Release { team_id }` from `PLUGGED_IN_SEAT_TEAM_ID`, else this process's own
///   verified Team ID, else `""` (which fails closed on macOS).
#[must_use]
pub fn resolve_auth_policy_for_allowlist(enforce_binary_allowlist: bool) -> SeatAuthPolicy {
    let allow = std::env::var("PLUGGED_IN_SEAT_ALLOW_SAME_UID").ok();
    let team_env = std::env::var("PLUGGED_IN_SEAT_TEAM_ID").ok();
    let self_team = if enforce_binary_allowlist {
        current_process_team_identifier()
    } else {
        None
    };
    resolve_auth_policy_for_allowlist_from(
        enforce_binary_allowlist,
        allow.as_deref(),
        team_env.as_deref(),
        self_team.as_deref(),
    )
}

/// Team ID of the current process's own valid, non-ad-hoc code signature (cached).
#[cfg(target_os = "macos")]
#[must_use]
pub fn current_process_team_identifier() -> Option<String> {
    static SELF_TEAM: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    SELF_TEAM
        .get_or_init(|| {
            let identity = darwin_codesign::copy_self_identity().ok()??;
            if !identity.validity_ok || identity.is_adhoc {
                return None;
            }
            identity
                .team_identifier
                .filter(|t| is_well_formed_team_id(t))
        })
        .clone()
}

/// Team ID of the current process's own code signature (always `None` off macOS).
#[cfg(not(target_os = "macos"))]
#[must_use]
pub fn current_process_team_identifier() -> Option<String> {
    None
}

#[cfg(target_os = "macos")]
impl AuditToken {
    /// Effective UID recorded in the token (`audit_token_to_euid`).
    #[must_use]
    pub fn euid(&self) -> u32 {
        // SAFETY: `audit_token_to_euid` is a pure libbsm accessor that reads the by-value
        // `audit_token_t` copy it is handed; no pointers or global state are involved.
        unsafe { darwin_bsm::audit_token_to_euid(*self) }
    }

    /// PID recorded in the token (`audit_token_to_pid`).
    #[must_use]
    pub fn pid(&self) -> i32 {
        // SAFETY: `audit_token_to_pid` is a pure libbsm accessor that reads the by-value
        // `audit_token_t` copy it is handed; no pointers or global state are involved.
        unsafe { darwin_bsm::audit_token_to_pid(*self) }
    }
}

#[cfg(target_os = "macos")]
mod darwin_bsm {
    use super::AuditToken;

    // Clean-room declarations from Apple's `<bsm/libbsm.h>`:
    //   uid_t audit_token_to_euid(audit_token_t atoken);
    //   pid_t audit_token_to_pid(audit_token_t atoken);
    // `AuditToken` is `#[repr(C)]` around `[u32; 8]`, matching `audit_token_t { unsigned int val[8]; }`.
    #[link(name = "bsm")]
    unsafe extern "C" {
        pub(super) fn audit_token_to_euid(atoken: AuditToken) -> libc::uid_t;
        pub(super) fn audit_token_to_pid(atoken: AuditToken) -> libc::pid_t;
    }
}

/// Read the kernel audit token of the peer connected to `stream_fd`
/// (`getsockopt(SOL_LOCAL, LOCAL_PEERTOKEN)` from `<sys/un.h>`).
#[cfg(target_os = "macos")]
pub fn query_peer_audit_token(stream_fd: std::os::fd::RawFd) -> Result<AuditToken, PlatformError> {
    const SOL_LOCAL: libc::c_int = 0;
    const LOCAL_PEERTOKEN: libc::c_int = 0x006;
    let mut token = AuditToken::default();
    let mut len = std::mem::size_of::<AuditToken>() as libc::socklen_t;
    // SAFETY: `token` is a live, writable `#[repr(C)]` 32-byte buffer and `len` holds exactly its
    // size, so the kernel writes at most `len` bytes into it. `stream_fd` is only inspected; an
    // invalid fd makes the call fail with EBADF/ENOTSOCK rather than touching memory.
    let rc = unsafe {
        libc::getsockopt(
            stream_fd,
            SOL_LOCAL,
            LOCAL_PEERTOKEN,
            (&raw mut token).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(PlatformError::Io(std::io::Error::last_os_error()));
    }
    if len as usize != std::mem::size_of::<AuditToken>() {
        return Err(PlatformError::PermissionDenied(format!(
            "LOCAL_PEERTOKEN returned {len} bytes, expected {}",
            std::mem::size_of::<AuditToken>()
        )));
    }
    Ok(token)
}

/// Same-UID verification on macOS: UID from the kernel audit token, cross-checked with
/// `getpeereid`. Returns `(uid, pid, token)`.
#[cfg(target_os = "macos")]
fn macos_verified_peer_token(
    stream_fd: std::os::fd::RawFd,
) -> Result<(u32, u32, AuditToken), PlatformError> {
    let token = query_peer_audit_token(stream_fd)?;
    let token_euid = token.euid();
    let mut pe_euid: libc::uid_t = 0;
    let mut pe_egid: libc::gid_t = 0;
    // SAFETY: `getpeereid` writes one `uid_t` and one `gid_t` into the valid, writable stack
    // locals passed by `&mut`; `stream_fd` is only inspected.
    let rc = unsafe { libc::getpeereid(stream_fd, &mut pe_euid, &mut pe_egid) };
    if rc != 0 {
        return Err(PlatformError::Io(std::io::Error::last_os_error()));
    }
    evaluate_same_uid(token_euid, Some(pe_euid), current_euid())?;
    let pid = token.pid();
    if pid <= 0 {
        return Err(PlatformError::PermissionDenied(format!(
            "LOCAL_PEERTOKEN reported invalid peer pid {pid}"
        )));
    }
    Ok((token_euid, pid as u32, token))
}

/// Inspect the code-signing identity of the process named by `token` via
/// `SecCodeCopyGuestWithAttributes(kSecGuestAttributeAudit)` and a baseline
/// `SecCodeCheckValidityWithErrors` (no requirement). `Ok(None)` means the process is unsigned.
#[cfg(target_os = "macos")]
pub fn inspect_peer_code_identity(
    token: &AuditToken,
) -> Result<Option<PeerCodeIdentity>, PlatformError> {
    darwin_codesign::inspect_guest(token, darwin_codesign::Validity::Baseline).map(|g| g.identity)
}

/// Verify a Unix socket peer: same UID (always) plus `policy`.
#[cfg(unix)]
pub fn verify_unix_peer_with_policy(
    stream_fd: std::os::fd::RawFd,
    policy: &SeatAuthPolicy,
) -> Result<VerifiedUnixPeer, PlatformError> {
    #[cfg(target_os = "macos")]
    {
        let (uid, pid, token) = macos_verified_peer_token(stream_fd)?;
        let guest = match policy {
            // Diagnostics only: identity is best effort and never gates dev peers.
            SeatAuthPolicy::DevSameUid => {
                darwin_codesign::inspect_guest(&token, darwin_codesign::Validity::Skip)
                    .unwrap_or_default()
            }
            SeatAuthPolicy::Release { team_id } => {
                let requirement = macos_release_requirement_text(team_id)?;
                darwin_codesign::inspect_guest(
                    &token,
                    darwin_codesign::Validity::Requirement(&requirement),
                )?
            }
        };
        evaluate_macos_seat_auth_policy(policy, guest.identity.as_ref())?;
        let (signing_identifier, team_identifier) = guest.identity.map_or((None, None), |i| {
            (Some(i.signing_identifier), i.team_identifier)
        });
        Ok(VerifiedUnixPeer {
            uid,
            pid: Some(pid),
            signing_identifier,
            team_identifier,
            exe_path: guest.exe_path,
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        let (uid, pid) = verify_unix_peer_credentials(stream_fd)?;
        let exe_path = pid
            .and_then(pid_executable_path)
            .map(|p| fs::canonicalize(&p).unwrap_or(p));
        if policy.enforces_client_allowlist() {
            let Some(exe) = exe_path.as_deref() else {
                return Err(PlatformError::PermissionDenied(
                    "could not verify Unix peer executable path".into(),
                ));
            };
            if !is_trusted_seat_client_exe(exe) {
                return Err(PlatformError::PermissionDenied(format!(
                    "unauthorized seat.sock client executable: {}",
                    exe.display()
                )));
            }
        }
        Ok(VerifiedUnixPeer {
            uid,
            pid,
            signing_identifier: None,
            team_identifier: None,
            exe_path,
        })
    }
}

/// Verify that the peer connected to a Unix domain socket runs as our own effective UID
/// and return `(euid, Option<pid>)`.
///
/// macOS reads the kernel `audit_token_t` (`LOCAL_PEERTOKEN`) and cross-checks `getpeereid`;
/// Linux uses `SO_PEERCRED`.
#[cfg(unix)]
pub fn verify_unix_peer_credentials(
    stream_fd: std::os::fd::RawFd,
) -> Result<(u32, Option<u32>), PlatformError> {
    #[cfg(target_os = "macos")]
    {
        let (uid, pid, _token) = macos_verified_peer_token(stream_fd)?;
        Ok((uid, Some(pid)))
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
        evaluate_same_uid(cred.uid, None, current_euid())?;
        let peer_pid = if cred.pid > 0 {
            Some(cred.pid as u32)
        } else {
            None
        };
        Ok((cred.uid, peer_pid))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = stream_fd;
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

#[cfg(target_os = "linux")]
fn pid_executable_path(pid: u32) -> Option<PathBuf> {
    fs::read_link(format!("/proc/{pid}/exe")).ok()
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn pid_executable_path(_pid: u32) -> Option<PathBuf> {
    None
}

/// Resolve the release policy used when the caller asks for allowlist enforcement.
#[cfg(unix)]
fn release_policy_for_enforcement() -> Result<SeatAuthPolicy, PlatformError> {
    #[cfg(target_os = "macos")]
    {
        let team_env = std::env::var("PLUGGED_IN_SEAT_TEAM_ID").ok();
        let team = team_env
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_owned)
            .or_else(current_process_team_identifier);
        match team {
            Some(team_id) => Ok(SeatAuthPolicy::Release { team_id }),
            None => Err(PlatformError::PermissionDenied(
                "seat.sock client allowlist enforced but no Team ID is available \
                 (set PLUGGED_IN_SEAT_TEAM_ID or run a Developer ID signed agent); failing closed"
                    .into(),
            )),
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(SeatAuthPolicy::Release {
            team_id: String::new(),
        })
    }
}

/// Verify that a same-UID Unix socket peer is an authorized local controller (`swd`,
/// `Somewhere.app`, `Plugged-In.app`, or `Plugged-In Agent.app`), preventing untrusted same-UID
/// processes from borrowing the agent's Accessibility/uinput grant.
///
/// - `!enforce_binary_allowlist` or `PLUGGED_IN_SEAT_ALLOW_SAME_UID=1` -> [`SeatAuthPolicy::DevSameUid`].
/// - macOS enforcement -> [`SeatAuthPolicy::Release`] with `PLUGGED_IN_SEAT_TEAM_ID` or this
///   process's own verified Team ID; with neither, the peer is rejected (fail closed).
/// - Linux enforcement -> same UID plus the installed-binary location policy.
#[cfg(unix)]
pub fn verify_unix_peer_authorized(
    stream_fd: std::os::fd::RawFd,
    enforce_binary_allowlist: bool,
) -> Result<(u32, Option<PathBuf>), PlatformError> {
    let allow_same_uid = std::env::var("PLUGGED_IN_SEAT_ALLOW_SAME_UID")
        .ok()
        .as_deref()
        .map(str::trim)
        == Some("1");
    let policy = if !enforce_binary_allowlist || allow_same_uid {
        SeatAuthPolicy::DevSameUid
    } else {
        release_policy_for_enforcement()?
    };
    let peer = verify_unix_peer_with_policy(stream_fd, &policy)?;
    Ok((peer.uid, peer.exe_path))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn is_trusted_seat_client_exe(exe: &Path) -> bool {
    if let Ok(self_exe) = std::env::current_exe()
        && let Ok(self_canon) = fs::canonicalize(&self_exe)
        && exe == self_canon
    {
        return true;
    }
    if let Ok(home) = std::env::var("HOME") {
        let h = PathBuf::from(home);
        if is_installed_daemon(&h, exe) {
            return true;
        }
        let sw_releases = h.join(".local/share/somewhere/releases");
        let sw_releases = fs::canonicalize(&sw_releases).unwrap_or(sw_releases);
        if exe.starts_with(&sw_releases) && exe.file_name().and_then(|n| n.to_str()) == Some("swd")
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

/// Standalone daemon installs point ~/.local/bin/swd at daemons/<build>/swd.
/// Match only the selected build, never an arbitrary executable under daemons.
#[cfg(all(unix, not(target_os = "macos")))]
fn is_installed_daemon(home: &Path, exe: &Path) -> bool {
    if exe.file_name().and_then(|n| n.to_str()) != Some("swd") {
        return false;
    }
    let Ok(root) = fs::canonicalize(home.join(".local/share/somewhere/daemons")) else {
        return false;
    };
    exe.parent().and_then(Path::parent) == Some(root.as_path())
        && fs::canonicalize(home.join(".local/bin/swd")).is_ok_and(|active| active == exe)
}

/// Clean-room CoreFoundation + Security.framework bindings (from Apple's public SDK headers
/// `CFBase.h`, `CFData.h`, `CFDictionary.h`, `CFString.h`, `CFNumber.h`, `CFURL.h`,
/// `SecCode.h`, `SecStaticCode.h`, `SecRequirement.h`, `CSCommon.h`) and the guest-inspection
/// logic built on them. Every retained object lives in a [`CfOwned`] guard.
#[cfg(target_os = "macos")]
mod darwin_codesign {
    use std::ffi::c_void;
    use std::path::PathBuf;

    use super::{AuditToken, PeerCodeIdentity, SEC_CODE_SIGNATURE_ADHOC};
    use crate::traits::PlatformError;

    type CFTypeRef = *const c_void;
    type CFAllocatorRef = *const c_void;
    type CFIndex = isize;
    type CFTypeID = usize;
    type Boolean = u8;
    type OSStatus = i32;
    type SecCSFlags = u32;

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const K_CF_NUMBER_SINT64_TYPE: CFIndex = 4;
    const K_SEC_CS_DEFAULT_FLAGS: SecCSFlags = 0;
    const K_SEC_CS_SIGNING_INFORMATION: SecCSFlags = 1 << 1;
    const ERR_SEC_SUCCESS: OSStatus = 0;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFTypeDictionaryKeyCallBacks: c_void;
        static kCFTypeDictionaryValueCallBacks: c_void;
        fn CFRelease(cf: CFTypeRef);
        fn CFGetTypeID(cf: CFTypeRef) -> CFTypeID;
        fn CFStringGetTypeID() -> CFTypeID;
        fn CFNumberGetTypeID() -> CFTypeID;
        fn CFDataCreate(allocator: CFAllocatorRef, bytes: *const u8, length: CFIndex) -> CFTypeRef;
        fn CFDictionaryCreate(
            allocator: CFAllocatorRef,
            keys: *const CFTypeRef,
            values: *const CFTypeRef,
            num_values: CFIndex,
            key_callbacks: *const c_void,
            value_callbacks: *const c_void,
        ) -> CFTypeRef;
        fn CFDictionaryGetValue(dict: CFTypeRef, key: CFTypeRef) -> CFTypeRef;
        fn CFStringCreateWithBytes(
            allocator: CFAllocatorRef,
            bytes: *const u8,
            num_bytes: CFIndex,
            encoding: u32,
            is_external_representation: Boolean,
        ) -> CFTypeRef;
        fn CFStringGetLength(s: CFTypeRef) -> CFIndex;
        fn CFStringGetMaximumSizeForEncoding(length: CFIndex, encoding: u32) -> CFIndex;
        fn CFStringGetCString(
            s: CFTypeRef,
            buffer: *mut libc::c_char,
            buffer_size: CFIndex,
            encoding: u32,
        ) -> Boolean;
        fn CFNumberGetValue(
            number: CFTypeRef,
            the_type: CFIndex,
            value_ptr: *mut c_void,
        ) -> Boolean;
        fn CFURLGetFileSystemRepresentation(
            url: CFTypeRef,
            resolve_against_base: Boolean,
            buffer: *mut u8,
            max_buf_len: CFIndex,
        ) -> Boolean;
    }

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        static kSecGuestAttributeAudit: CFTypeRef;
        static kSecCodeInfoIdentifier: CFTypeRef;
        static kSecCodeInfoTeamIdentifier: CFTypeRef;
        static kSecCodeInfoFlags: CFTypeRef;
        fn SecCodeCopySelf(flags: SecCSFlags, self_code: *mut CFTypeRef) -> OSStatus;
        fn SecCodeCopyGuestWithAttributes(
            host: CFTypeRef,
            attributes: CFTypeRef,
            flags: SecCSFlags,
            guest: *mut CFTypeRef,
        ) -> OSStatus;
        fn SecCodeCheckValidityWithErrors(
            code: CFTypeRef,
            flags: SecCSFlags,
            requirement: CFTypeRef,
            errors: *mut CFTypeRef,
        ) -> OSStatus;
        fn SecCodeCopySigningInformation(
            code: CFTypeRef,
            flags: SecCSFlags,
            information: *mut CFTypeRef,
        ) -> OSStatus;
        fn SecRequirementCreateWithString(
            text: CFTypeRef,
            flags: SecCSFlags,
            requirement: *mut CFTypeRef,
        ) -> OSStatus;
        fn SecCodeCopyPath(
            static_code: CFTypeRef,
            flags: SecCSFlags,
            path: *mut CFTypeRef,
        ) -> OSStatus;
    }

    /// Owned (+1 retained) CoreFoundation/Security object, released exactly once on drop.
    pub(super) struct CfOwned(CFTypeRef);

    impl CfOwned {
        /// Take ownership of a +1 reference returned by a `Create`/`Copy` function.
        fn adopt(ptr: CFTypeRef) -> Option<Self> {
            // Lazy `then`: building `Self(null)` eagerly would `CFRelease(NULL)` on drop.
            (!ptr.is_null()).then(|| Self(ptr))
        }

        const fn as_ptr(&self) -> CFTypeRef {
            self.0
        }
    }

    impl Drop for CfOwned {
        fn drop(&mut self) {
            // SAFETY: `self.0` is non-null (checked in `adopt`) and is a +1 reference this guard
            // owns exclusively; it is released exactly once here and never used afterwards.
            unsafe { CFRelease(self.0) };
        }
    }

    /// Which `SecCodeCheckValidityWithErrors` call to run on the guest.
    pub(super) enum Validity<'a> {
        /// Skip validation (`validity_ok` is reported as `false`).
        Skip,
        /// Signature validity only (no requirement).
        Baseline,
        /// Signature validity plus a compiled requirement.
        Requirement(&'a str),
    }

    #[derive(Default)]
    pub(super) struct GuestInspection {
        pub(super) identity: Option<PeerCodeIdentity>,
        pub(super) exe_path: Option<PathBuf>,
    }

    fn os_err(what: &str, status: OSStatus) -> PlatformError {
        PlatformError::PermissionDenied(format!("{what} failed (OSStatus {status})"))
    }

    fn cfstring_from_str(s: &str) -> Result<CfOwned, PlatformError> {
        let len = CFIndex::try_from(s.len())
            .map_err(|_| PlatformError::PermissionDenied("string too long for CFString".into()))?;
        // SAFETY: `s.as_ptr()` is valid for `s.len()` initialized UTF-8 bytes for the duration of
        // the call; CF copies them. A null allocator selects the default allocator.
        let raw = unsafe {
            CFStringCreateWithBytes(
                std::ptr::null(),
                s.as_ptr(),
                len,
                K_CF_STRING_ENCODING_UTF8,
                0,
            )
        };
        CfOwned::adopt(raw).ok_or_else(|| {
            PlatformError::Unavailable("CFStringCreateWithBytes returned NULL".into())
        })
    }

    /// Copy a borrowed `CFStringRef` into a Rust `String` (type-checked; `None` on mismatch).
    fn string_from_borrowed_cf(value: CFTypeRef) -> Option<String> {
        if value.is_null() {
            return None;
        }
        // SAFETY: `value` is a non-null CF object borrowed from a dictionary we hold a +1
        // reference to; `CFGetTypeID`/`CFStringGetTypeID` only read its type.
        if unsafe { CFGetTypeID(value) != CFStringGetTypeID() } {
            return None;
        }
        // SAFETY: `value` was just verified to be a live `CFString`.
        let utf16_len = unsafe { CFStringGetLength(value) };
        // SAFETY: Pure size computation with no pointers.
        let max =
            unsafe { CFStringGetMaximumSizeForEncoding(utf16_len, K_CF_STRING_ENCODING_UTF8) };
        if max < 0 {
            return None;
        }
        let cap = usize::try_from(max).ok()?.checked_add(1)?;
        let mut buf = vec![0u8; cap];
        // SAFETY: `buf` is a writable buffer of exactly `cap` bytes and we pass `cap` as its size,
        // so CF writes at most `cap` bytes including the NUL terminator.
        let ok = unsafe {
            CFStringGetCString(
                value,
                buf.as_mut_ptr().cast::<libc::c_char>(),
                cap as CFIndex,
                K_CF_STRING_ENCODING_UTF8,
            )
        };
        if ok == 0 {
            return None;
        }
        let end = buf.iter().position(|&b| b == 0)?;
        buf.truncate(end);
        String::from_utf8(buf).ok()
    }

    /// Copy a borrowed `CFNumberRef` into `u32` (type-checked; `None` on mismatch/overflow).
    fn u32_from_borrowed_cf_number(value: CFTypeRef) -> Option<u32> {
        if value.is_null() {
            return None;
        }
        // SAFETY: `value` is a non-null borrowed CF object; we only read its type ID.
        if unsafe { CFGetTypeID(value) != CFNumberGetTypeID() } {
            return None;
        }
        let mut out: i64 = 0;
        // SAFETY: `value` is a live `CFNumber` and `out` is a writable `i64`, matching
        // `kCFNumberSInt64Type`.
        let ok = unsafe {
            CFNumberGetValue(
                value,
                K_CF_NUMBER_SINT64_TYPE,
                (&raw mut out).cast::<c_void>(),
            )
        };
        if ok == 0 {
            return None;
        }
        u32::try_from(out).ok()
    }

    fn copy_guest_for_audit_token(token: &AuditToken) -> Result<CfOwned, PlatformError> {
        let bytes = std::mem::size_of::<AuditToken>() as CFIndex;
        // SAFETY: `token.0` is a live `[u32; 8]` (32 bytes) borrowed for the call; CF copies it.
        let data = CfOwned::adopt(unsafe {
            CFDataCreate(std::ptr::null(), token.0.as_ptr().cast::<u8>(), bytes)
        })
        .ok_or_else(|| PlatformError::Unavailable("CFDataCreate returned NULL".into()))?;
        // SAFETY: `kSecGuestAttributeAudit` is an immutable `CFStringRef` constant exported by
        // Security.framework, initialized before any Rust code runs; reading it is a plain load.
        let key = unsafe { kSecGuestAttributeAudit };
        let keys = [key];
        let values = [data.as_ptr()];
        // SAFETY: `keys`/`values` are 1-element arrays of valid CF objects alive across the call;
        // the callback tables are Apple's exported `kCFTypeDictionary*CallBacks`, so the
        // dictionary retains its own references to the key and value.
        let attrs = CfOwned::adopt(unsafe {
            CFDictionaryCreate(
                std::ptr::null(),
                keys.as_ptr(),
                values.as_ptr(),
                1,
                &raw const kCFTypeDictionaryKeyCallBacks,
                &raw const kCFTypeDictionaryValueCallBacks,
            )
        })
        .ok_or_else(|| PlatformError::Unavailable("CFDictionaryCreate returned NULL".into()))?;
        let mut guest: CFTypeRef = std::ptr::null();
        // SAFETY: A null `host` asks the kernel (root of trust) to resolve the guest by audit
        // token; `attrs` is a valid dictionary and `guest` is a writable out-pointer that receives
        // a +1 `SecCodeRef` on success, adopted immediately below.
        let status = unsafe {
            SecCodeCopyGuestWithAttributes(
                std::ptr::null(),
                attrs.as_ptr(),
                K_SEC_CS_DEFAULT_FLAGS,
                &mut guest,
            )
        };
        let guest = CfOwned::adopt(guest);
        if status != ERR_SEC_SUCCESS {
            return Err(os_err(
                "SecCodeCopyGuestWithAttributes(kSecGuestAttributeAudit)",
                status,
            ));
        }
        guest.ok_or_else(|| {
            PlatformError::Unavailable("SecCodeCopyGuestWithAttributes returned NULL".into())
        })
    }

    fn check_validity(code: &CfOwned, requirement: Option<&CfOwned>) -> Result<(), OSStatus> {
        let mut cf_error: CFTypeRef = std::ptr::null();
        // SAFETY: `code` is a live `SecCodeRef`; `requirement` is a live `SecRequirementRef` or
        // null (no requirement); `cf_error` is a writable out-pointer that receives a +1
        // `CFErrorRef` on failure, adopted immediately so it is always released.
        let status = unsafe {
            SecCodeCheckValidityWithErrors(
                code.as_ptr(),
                K_SEC_CS_DEFAULT_FLAGS,
                requirement.map_or(std::ptr::null(), CfOwned::as_ptr),
                &mut cf_error,
            )
        };
        drop(CfOwned::adopt(cf_error));
        if status == ERR_SEC_SUCCESS {
            Ok(())
        } else {
            Err(status)
        }
    }

    pub(super) fn create_requirement(text: &str) -> Result<CfOwned, PlatformError> {
        let cf_text = cfstring_from_str(text)?;
        let mut req: CFTypeRef = std::ptr::null();
        // SAFETY: `cf_text` is a live `CFString`; `req` is a writable out-pointer that receives a
        // +1 `SecRequirementRef` on success, adopted immediately below.
        let status = unsafe {
            SecRequirementCreateWithString(cf_text.as_ptr(), K_SEC_CS_DEFAULT_FLAGS, &mut req)
        };
        let req = CfOwned::adopt(req);
        if status != ERR_SEC_SUCCESS {
            return Err(os_err("SecRequirementCreateWithString", status));
        }
        req.ok_or_else(|| {
            PlatformError::Unavailable("SecRequirementCreateWithString returned NULL".into())
        })
    }

    fn copy_identity(
        code: &CfOwned,
        validity_ok: bool,
    ) -> Result<Option<PeerCodeIdentity>, PlatformError> {
        let mut info: CFTypeRef = std::ptr::null();
        // SAFETY: `code` is a live `SecCodeRef` (accepted wherever a `SecStaticCodeRef` is);
        // `info` is a writable out-pointer receiving a +1 `CFDictionaryRef`, adopted below.
        let status = unsafe {
            SecCodeCopySigningInformation(code.as_ptr(), K_SEC_CS_SIGNING_INFORMATION, &mut info)
        };
        let info = CfOwned::adopt(info);
        if status != ERR_SEC_SUCCESS {
            return Err(os_err("SecCodeCopySigningInformation", status));
        }
        let Some(info) = info else {
            return Ok(None);
        };
        let get = |key: CFTypeRef| {
            // SAFETY: `info` is a live `CFDictionary` held by this frame and `key` is a Security
            // framework `CFString` constant; the returned value is borrowed (+0) and only read
            // while `info` is alive.
            unsafe { CFDictionaryGetValue(info.as_ptr(), key) }
        };
        // SAFETY: These are immutable `CFStringRef` constants exported by Security.framework;
        // reading them is a plain load of initialized statics.
        let (k_id, k_team, k_flags) = unsafe {
            (
                kSecCodeInfoIdentifier,
                kSecCodeInfoTeamIdentifier,
                kSecCodeInfoFlags,
            )
        };
        let Some(signing_identifier) = string_from_borrowed_cf(get(k_id)) else {
            return Ok(None);
        };
        let team_identifier = string_from_borrowed_cf(get(k_team));
        let code_flags = u32_from_borrowed_cf_number(get(k_flags)).unwrap_or(0);
        Ok(Some(PeerCodeIdentity {
            signing_identifier,
            team_identifier,
            code_flags,
            is_adhoc: code_flags & SEC_CODE_SIGNATURE_ADHOC != 0,
            validity_ok,
        }))
    }

    fn copy_path(code: &CfOwned) -> Option<PathBuf> {
        use std::os::unix::ffi::OsStrExt;
        let mut url: CFTypeRef = std::ptr::null();
        // SAFETY: `code` is a live `SecCodeRef`; `url` is a writable out-pointer receiving a +1
        // `CFURLRef`, adopted immediately below.
        let status = unsafe { SecCodeCopyPath(code.as_ptr(), K_SEC_CS_DEFAULT_FLAGS, &mut url) };
        let url = CfOwned::adopt(url)?;
        if status != ERR_SEC_SUCCESS {
            return None;
        }
        let mut buf = vec![0u8; libc::PATH_MAX as usize + 1];
        // SAFETY: `url` is a live `CFURL`; `buf` is writable for `buf.len()` bytes, which is the
        // maximum length we report, so CF never writes past it.
        let ok = unsafe {
            CFURLGetFileSystemRepresentation(
                url.as_ptr(),
                1,
                buf.as_mut_ptr(),
                buf.len() as CFIndex,
            )
        };
        if ok == 0 {
            return None;
        }
        let end = buf.iter().position(|&b| b == 0)?;
        Some(PathBuf::from(std::ffi::OsStr::from_bytes(&buf[..end])))
    }

    /// Resolve the guest for `token` and read its signing identity under `validity`.
    pub(super) fn inspect_guest(
        token: &AuditToken,
        validity: Validity<'_>,
    ) -> Result<GuestInspection, PlatformError> {
        let code = copy_guest_for_audit_token(token)?;
        let validity_ok = match validity {
            Validity::Skip => false,
            Validity::Baseline => check_validity(&code, None).is_ok(),
            Validity::Requirement(text) => {
                let requirement = create_requirement(text)?;
                // Validating against a requirement also validates the signature itself.
                check_validity(&code, Some(&requirement)).is_ok()
            }
        };
        Ok(GuestInspection {
            identity: copy_identity(&code, validity_ok)?,
            exe_path: copy_path(&code),
        })
    }

    /// Signing identity of the current process (`SecCodeCopySelf`) with baseline validation.
    pub(super) fn copy_self_identity() -> Result<Option<PeerCodeIdentity>, PlatformError> {
        let mut me: CFTypeRef = std::ptr::null();
        // SAFETY: `me` is a writable out-pointer receiving a +1 `SecCodeRef` for this process,
        // adopted immediately below.
        let status = unsafe { SecCodeCopySelf(K_SEC_CS_DEFAULT_FLAGS, &mut me) };
        let me = CfOwned::adopt(me);
        if status != ERR_SEC_SUCCESS {
            return Err(os_err("SecCodeCopySelf", status));
        }
        let me =
            me.ok_or_else(|| PlatformError::Unavailable("SecCodeCopySelf returned NULL".into()))?;
        let validity_ok = check_validity(&me, None).is_ok();
        copy_identity(&me, validity_ok)
    }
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

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn standalone_daemon_requires_the_active_install_and_exact_layout() {
        use std::os::unix::fs::symlink;
        let home = std::env::temp_dir().join(format!("pi-swd-{}", std::process::id()));
        fs::create_dir(&home).unwrap();
        let home = home.canonicalize().unwrap();
        let link = home.join(".local/bin/swd");
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        let root = home.join(".local/share/somewhere/daemons");
        for (path, allowed) in [
            ("build/swd", true),
            ("build/nested/swd", false),
            ("build/sw", false),
            ("swd", false),
            ("../other/build/swd", false),
        ] {
            let file = root.join(path);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(&file, []).unwrap();
            let exe = file.canonicalize().unwrap();
            assert!(!is_installed_daemon(&home, &exe));
            symlink(&exe, &link).unwrap();
            assert_eq!(is_installed_daemon(&home, &exe), allowed);
            assert!(!is_installed_daemon(&home, &root.join("inactive/swd")));
            fs::remove_file(&link).unwrap();
        }
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn allowlist_policy_resolution_precedence() {
        assert_eq!(
            resolve_auth_policy_for_allowlist_from(false, None, Some("ABCDE12345"), None),
            SeatAuthPolicy::DevSameUid
        );
        assert_eq!(
            resolve_auth_policy_for_allowlist_from(true, Some(" 1 "), Some("ABCDE12345"), None),
            SeatAuthPolicy::DevSameUid
        );
        assert_eq!(
            resolve_auth_policy_for_allowlist_from(
                true,
                Some("0"),
                Some(" ABCDE12345 "),
                Some("ZZZZZ99999")
            ),
            SeatAuthPolicy::Release {
                team_id: "ABCDE12345".into()
            }
        );
        assert_eq!(
            resolve_auth_policy_for_allowlist_from(true, None, Some("  "), Some("ZZZZZ99999")),
            SeatAuthPolicy::Release {
                team_id: "ZZZZZ99999".into()
            }
        );
        let fail_closed = resolve_auth_policy_for_allowlist_from(true, None, None, None);
        assert_eq!(
            fail_closed,
            SeatAuthPolicy::Release {
                team_id: String::new()
            }
        );
        assert!(fail_closed.enforces_client_allowlist());
        assert_eq!(
            resolve_auth_policy_for_allowlist(false),
            SeatAuthPolicy::DevSameUid
        );
    }

    #[test]
    fn seat_lease_enforces_single_owner_and_increments_generation() {
        let dir =
            std::env::temp_dir().join(format!("plugged-in-seat-lease-test-{}", std::process::id()));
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

    // ---- Pure policy tests ------------------------------------------------------------------

    const TEAM: &str = "ABCDE12345";

    fn release() -> SeatAuthPolicy {
        SeatAuthPolicy::Release {
            team_id: TEAM.into(),
        }
    }

    fn signed(id: &str, team: Option<&str>) -> PeerCodeIdentity {
        PeerCodeIdentity {
            signing_identifier: id.into(),
            team_identifier: team.map(str::to_owned),
            code_flags: 0x0001_0000, // kSecCodeSignatureRuntime (hardened runtime), not ad-hoc
            is_adhoc: false,
            validity_ok: true,
        }
    }

    fn assert_denied(r: Result<(), PlatformError>, why: &str) {
        match r {
            Err(PlatformError::PermissionDenied(_)) => {}
            other => panic!("{why}: expected PermissionDenied, got {other:?}"),
        }
    }

    #[test]
    fn allowlist_names_all_four_clients_exactly() {
        for id in [
            "swd",
            "dev.fairlycertain.swd",
            "dev.fairlycertain.somewhere.swd",
            "dev.fairlycertain.somewhere",
            "somewhere-desktop",
            "dev.fairlycertain.plugged-in",
            "plugged-in-desktop",
            "dev.fairlycertain.plugged-in-agent",
            "plugged-in-agent",
        ] {
            assert!(is_allowed_macos_seat_identifier(id), "{id} must be allowed");
        }
        assert_eq!(ALLOWED_MACOS_SEAT_IDENTIFIERS.len(), 9);
        for id in [
            "",
            "SWD",
            "swd ",
            "dev.fairlycertain",
            "dev.fairlycertain.swd.evil",
            "com.apple.Terminal",
        ] {
            assert!(
                !is_allowed_macos_seat_identifier(id),
                "{id:?} must be rejected"
            );
        }
    }

    #[test]
    fn release_allows_every_allowlisted_product_with_matching_team() {
        for id in ALLOWED_MACOS_SEAT_IDENTIFIERS {
            evaluate_macos_seat_auth_policy(&release(), Some(&signed(id, Some(TEAM))))
                .unwrap_or_else(|e| panic!("{id} should be allowed: {e}"));
        }
    }

    #[test]
    fn release_rejects_adhoc_even_with_matching_identity() {
        let mut id = signed("swd", Some(TEAM));
        id.is_adhoc = true;
        id.code_flags |= SEC_CODE_SIGNATURE_ADHOC;
        assert_denied(
            evaluate_macos_seat_auth_policy(&release(), Some(&id)),
            "adhoc",
        );

        // Flags alone must also trip the check even if `is_adhoc` was mis-derived.
        let mut flags_only = signed("swd", Some(TEAM));
        flags_only.code_flags = SEC_CODE_SIGNATURE_ADHOC;
        assert_denied(
            evaluate_macos_seat_auth_policy(&release(), Some(&flags_only)),
            "adhoc flag",
        );
    }

    #[test]
    fn release_rejects_unsigned_and_invalid_signatures() {
        assert_denied(
            evaluate_macos_seat_auth_policy(&release(), None),
            "unsigned",
        );
        let mut invalid = signed("dev.fairlycertain.plugged-in", Some(TEAM));
        invalid.validity_ok = false;
        assert_denied(
            evaluate_macos_seat_auth_policy(&release(), Some(&invalid)),
            "invalid",
        );
    }

    #[test]
    fn release_rejects_wrong_or_missing_team() {
        assert_denied(
            evaluate_macos_seat_auth_policy(&release(), Some(&signed("swd", Some("ZZZZZ99999")))),
            "wrong team",
        );
        assert_denied(
            evaluate_macos_seat_auth_policy(&release(), Some(&signed("swd", None))),
            "no team",
        );
    }

    #[test]
    fn release_rejects_unlisted_identifier_with_matching_team() {
        assert_denied(
            evaluate_macos_seat_auth_policy(
                &release(),
                Some(&signed("dev.fairlycertain.unrelated-tool", Some(TEAM))),
            ),
            "unlisted identifier",
        );
    }

    #[test]
    fn release_with_missing_or_malformed_team_fails_closed() {
        for bad in ["", "ABC\" or anchor apple", "team id", "ÅBCDE12345"] {
            let policy = SeatAuthPolicy::Release {
                team_id: bad.into(),
            };
            assert_denied(
                evaluate_macos_seat_auth_policy(&policy, Some(&signed("swd", Some(bad)))),
                "malformed team",
            );
            assert!(macos_release_requirement_text(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn release_requirement_text_pins_anchor_team_and_identifiers() {
        let text = macos_release_requirement_text(TEAM).unwrap();
        assert!(text.starts_with("anchor apple generic and "));
        assert!(text.contains(&format!("certificate leaf[subject.OU] = \"{TEAM}\"")));
        for id in ALLOWED_MACOS_SEAT_IDENTIFIERS {
            assert!(text.contains(&format!("identifier \"{id}\"")), "{id}");
        }
    }

    #[test]
    fn dev_same_uid_allows_adhoc_and_unsigned_but_rejects_uid_mismatch() {
        let mut adhoc = signed("plugged_in_platform-0123456789abcdef", None);
        adhoc.is_adhoc = true;
        adhoc.code_flags = SEC_CODE_SIGNATURE_ADHOC;
        evaluate_macos_seat_auth_policy(&SeatAuthPolicy::DevSameUid, Some(&adhoc)).unwrap();
        evaluate_macos_seat_auth_policy(&SeatAuthPolicy::DevSameUid, None).unwrap();

        evaluate_same_uid(501, Some(501), 501).unwrap();
        evaluate_same_uid(501, None, 501).unwrap();
        assert_denied(evaluate_same_uid(502, Some(502), 501), "uid mismatch");
        assert_denied(
            evaluate_same_uid(501, Some(0), 501),
            "cross-check disagreement",
        );
        assert_denied(evaluate_same_uid(0, None, 501), "root peer");
    }

    #[test]
    fn policy_resolution_precedence() {
        let base = AgentAuthPolicyInputs::default();
        assert_eq!(resolve_auth_policy_from(&base), SeatAuthPolicy::DevSameUid);

        let allow = AgentAuthPolicyInputs {
            allow_same_uid_env: Some("1"),
            team_id_env: Some(TEAM),
            self_team_id: Some(TEAM),
            installed_location: true,
        };
        assert_eq!(resolve_auth_policy_from(&allow), SeatAuthPolicy::DevSameUid);

        let env_team = AgentAuthPolicyInputs {
            allow_same_uid_env: Some("0"),
            team_id_env: Some(" ENVTEAM01 "),
            self_team_id: Some(TEAM),
            ..base
        };
        assert_eq!(
            resolve_auth_policy_from(&env_team),
            SeatAuthPolicy::Release {
                team_id: "ENVTEAM01".into()
            }
        );

        let self_team = AgentAuthPolicyInputs {
            team_id_env: Some("  "),
            self_team_id: Some(TEAM),
            ..base
        };
        assert_eq!(resolve_auth_policy_from(&self_team), release());

        let installed_no_team = AgentAuthPolicyInputs {
            installed_location: true,
            ..base
        };
        let p = resolve_auth_policy_from(&installed_no_team);
        assert!(p.enforces_client_allowlist());
        assert_denied(
            evaluate_macos_seat_auth_policy(&p, Some(&signed("swd", Some(TEAM)))),
            "installed without team must fail closed",
        );
        assert_eq!(p.to_string(), "Release { team_id: <unavailable> }");
    }

    // ---- Real macOS Unix-socket integration tests -------------------------------------------

    #[cfg(target_os = "macos")]
    struct LiveSocket {
        dir: PathBuf,
        _lease: SeatLease,
        _listener: std::os::unix::net::UnixListener,
        _client: std::os::unix::net::UnixStream,
        server: std::os::unix::net::UnixStream,
    }

    #[cfg(target_os = "macos")]
    impl Drop for LiveSocket {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    /// Private `0o700` dir + `0o600` socket via `SeatLease`, with one connected client.
    /// The returned `server` end's peer is this test process.
    #[cfg(target_os = "macos")]
    fn live_socket(tag: &str) -> LiveSocket {
        // Keep short: macOS `sun_path` is limited to 104 bytes.
        let dir = std::env::temp_dir().join(format!("pi-sl-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let lease = SeatLease::acquire_in(&dir, "seat-lease-test").expect("lease");
        let listener = bind_private_unix_listener(&lease).expect("bind");
        let dir_mode = fs::symlink_metadata(&dir).unwrap().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "runtime dir must be 0o700");
        let sock_meta = fs::symlink_metadata(lease.socket_path()).unwrap();
        assert_eq!(sock_meta.mode() & 0o777, 0o600, "socket must be 0o600");
        assert_eq!(sock_meta.uid(), current_euid());
        let client = std::os::unix::net::UnixStream::connect(lease.socket_path()).expect("connect");
        let (server, _) = listener.accept().expect("accept");
        LiveSocket {
            dir,
            _lease: lease,
            _listener: listener,
            _client: client,
            server,
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn live_local_peertoken_reports_our_euid_and_pid() {
        let s = live_socket("tok");
        let token = query_peer_audit_token(s.server.as_raw_fd()).expect("LOCAL_PEERTOKEN");
        assert_ne!(token, AuditToken::default());
        assert_eq!(token.euid(), current_euid());
        assert_eq!(token.pid(), std::process::id() as i32);

        let (uid, pid) = verify_unix_peer_credentials(s.server.as_raw_fd()).unwrap();
        assert_eq!(uid, current_euid());
        assert_eq!(pid, Some(std::process::id()));
        assert_eq!(
            verify_unix_peer_uid(s.server.as_raw_fd()).unwrap(),
            current_euid()
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn live_seccode_guest_inspects_this_test_process() {
        let s = live_socket("sec");
        let token = query_peer_audit_token(s.server.as_raw_fd()).unwrap();
        let identity = inspect_peer_code_identity(&token).expect("SecCodeCopyGuestWithAttributes");
        // Cargo test binaries are linker-signed ad-hoc (or unsigned): never a team signature.
        eprintln!("peer identity: {identity:?}");
        if let Some(id) = &identity {
            assert!(!id.signing_identifier.is_empty());
            assert!(id.is_adhoc || id.team_identifier.is_none(), "{id:?}");
            assert_eq!(id.is_adhoc, id.code_flags & SEC_CODE_SIGNATURE_ADHOC != 0);
        }
        let guest =
            darwin_codesign::inspect_guest(&token, darwin_codesign::Validity::Skip).unwrap();
        let path = guest.exe_path.expect("SecCodeCopyPath");
        let me = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
        assert_eq!(fs::canonicalize(&path).unwrap_or(path), me);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn live_release_requirement_compiles_in_security_framework() {
        let text = macos_release_requirement_text("TESTTEAM99").unwrap();
        assert!(text.contains("identifier \"dev.fairlycertain.somewhere.swd\""));
        darwin_codesign::create_requirement(&text).expect("SecRequirementCreateWithString");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn live_dev_policy_accepts_and_release_policy_rejects_test_binary() {
        let s = live_socket("pol");
        let fd = s.server.as_raw_fd();

        let peer =
            verify_unix_peer_with_policy(fd, &SeatAuthPolicy::DevSameUid).expect("dev same-uid");
        assert_eq!(peer.uid, current_euid());
        assert_eq!(peer.pid, Some(std::process::id()));

        let err = verify_unix_peer_with_policy(
            fd,
            &SeatAuthPolicy::Release {
                team_id: "TESTTEAM99".into(),
            },
        )
        .expect_err("ad-hoc test binary must not satisfy release policy");
        // Rejected by the code-signing policy itself, not by a guest lookup failure.
        let PlatformError::PermissionDenied(msg) = &err else {
            panic!("expected PermissionDenied, got {err:?}");
        };
        assert!(!msg.contains("OSStatus"), "{msg}");
        eprintln!("release rejection: {msg}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn live_authorized_with_enforcement_fails_closed_for_test_binary() {
        if std::env::var("PLUGGED_IN_SEAT_ALLOW_SAME_UID")
            .ok()
            .as_deref()
            == Some("1")
        {
            eprintln!("skipping: PLUGGED_IN_SEAT_ALLOW_SAME_UID=1 is set");
            return;
        }
        let s = live_socket("enf");
        let fd = s.server.as_raw_fd();
        // With no Team ID this fails closed; with PLUGGED_IN_SEAT_TEAM_ID set the ad-hoc test
        // binary still fails the release requirement. Either way: PermissionDenied.
        let err = verify_unix_peer_authorized(fd, true).expect_err("must fail closed");
        assert!(matches!(err, PlatformError::PermissionDenied(_)), "{err:?}");
        let (uid, _) = verify_unix_peer_authorized(fd, false).expect("dev path");
        assert_eq!(uid, current_euid());
    }
}
