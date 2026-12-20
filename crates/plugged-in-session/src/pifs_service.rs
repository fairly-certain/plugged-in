//! Phase 2 + Phase 3 `PIFS` v1 session orchestration:
//! - Rung 1 push/drop-to-staging (`send_file_offer_eager`, `receive_file_offer_eager`)
//! - Rung 2 lazy range-read virtual filesystem (`serve_lazy_catalog`, [`PifsRemoteLazyFs`])
//! - Live pinned-session host acceptor ([`run_host_pifs_acceptor`])
//!
//! Security invariants enforced on BOTH sides (host never trusts viewer claims):
//! - Policy check via [`evaluate_file_transfer_policy`] (`ViewOnly` -> `HardNoRelay` -> `QuotaExceeded`).
//! - Strict entry count ([`PIFS_MAX_ENTRIES_PER_OFFER`]) and recursion depth ([`PIFS_MAX_RECURSION_DEPTH`]).
//! - Local scanning uses `symlink_metadata` exclusively; symlinks and special files (FIFOs,
//!   sockets, block/char devices) are rejected so a dropped folder cannot escape its root.
//! - Host staging uses `0o700` directories and atomic `0o600` `create_new` temp files under
//!   `staging_root/<transfer_id>/`, verifying canonicalised targets stay strictly inside the
//!   staging directory and enforcing exact declared `size_bytes` and `max_quota_bytes`.
//! - All code is 100% safe Rust (`#![forbid(unsafe_code)]`) with zero new dependencies.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
#[cfg(not(unix))]
use std::io::{Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(test)]
use std::sync::mpsc as std_mpsc;
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant, UNIX_EPOCH};

use plugged_in_platform::{LAZY_FS_ROOT_HANDLE, LazyFsEntry, LazyFsError, LazyRemoteFs};
use plugged_in_protocol::{
    CarrierTier, DropOrigin, DropTargetHint, FileAccept, FileCancel, FileChunk, FileComplete,
    FileEntryMeta, FileOffer, FileReject, FileRejectReason, FsError, FsErrorCode, FsReadDirReq,
    FsReadDirResp, FsReadRangeReq, FsReadRangeResp, FsStatReq, FsStatResp, PIFS_MAX_CHUNK_BYTES,
    PIFS_MAX_ENTRIES_PER_OFFER, PIFS_MAX_MOUNT_FAIL_REASON_BYTES, PIFS_MAX_MOUNT_LABEL_BYTES,
    PIFS_MAX_NAME_BYTES, PIFS_MAX_READDIR_ENTRIES, PifsCapabilities, PifsMessage, TransferMode,
    evaluate_file_transfer_policy, is_valid_mount_label, validate_safe_basename,
    validate_safe_rel_path,
};
use plugged_in_transport::{PeerSession, PifsChannel, PifsReceiver, PifsSender, TransportError};
use tokio::sync::{Semaphore, mpsc, oneshot, watch};

use crate::pinned::PinnedHostStats;
use crate::relay_clamp::RelayClampGovernor;

/// Maximum directory recursion depth when building a [`PifsOfferCatalog`].
pub const PIFS_MAX_RECURSION_DEPTH: usize = 16;

/// Maximum number of concurrent `PIFS` transfers admitted on a single session.
pub const PIFS_MAX_CONCURRENT_TRANSFERS: usize = 4;

/// Maximum number of concurrently active Rung 2 lazy mounts tracked separately from the
/// 4-slot transfer concurrency limit.
pub const PIFS_MAX_ACTIVE_LAZY_MOUNTS: usize = 16;

/// Default maximum total bytes permitted per offer (1 GiB).
pub const PIFS_DEFAULT_MAX_QUOTA_BYTES: u64 = 1024 * 1024 * 1024;

/// Default timeout for each synchronous [`LazyRemoteFs`] RPC round trip.
pub const PIFS_DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(10);

/// Default timeout for waiting for `FileAccept` / `FileReject` after sending `FileOffer`.
pub const PIFS_DEFAULT_OFFER_TIMEOUT: Duration = Duration::from_secs(10);

/// Default bounded wait for the host's post-mount `FileMountReady` / `FileMountFailed` ack
/// after `FileAccept(LazyMount)`. N-1 hosts that never send the ack gracefully fall back to
/// `mount_confirmed: false` once this deadline elapses.
pub const PIFS_DEFAULT_MOUNT_ACK_TIMEOUT: Duration = Duration::from_secs(2);

/// Default per-chunk payload cap used by [`PifsChunkPacer`] when streaming eager drops.
/// Kept strictly below [`PIFS_MAX_CHUNK_BYTES`] (256 KiB) so Quinn send queues stay shallow
/// and `+10` control / `VO` datagrams remain low-latency during concurrent bulk transfers.
pub const PIFS_DEFAULT_PACED_CHUNK_BYTES: usize = 64 * 1024;

/// Default eager streaming rate ceiling (`48 MiB/s` -> 16 MiB in ~650 ms) for [`PifsChunkPacer`].
pub const PIFS_DEFAULT_MAX_BYTES_PER_SEC: u64 = 48 * 1024 * 1024;

/// Default token-bucket burst allowance (`64 KiB`, single chunk) for [`PifsChunkPacer`].
pub const PIFS_DEFAULT_BURST_BYTES: u64 = 64 * 1024;

/// Default minimum interval between throttled [`PifsTransferProgress`] snapshots.
pub const PIFS_DEFAULT_PROGRESS_INTERVAL: Duration = Duration::from_millis(50);

/// Default display label sent in `PifsMessage::FileMountReady` after a kernel lazy mount succeeds.
const DEFAULT_MOUNT_LABEL: &str = "Plugged-In Share";

/// Maximum number of collision disambiguation attempts (`stem (2).ext`, ...) during eager
/// non-clobbering finalisation.
const MAX_EAGER_COLLISION_RETRIES: usize = 1000;

/// Bounded wait for an in-flight clipboard publication during teardown or lazy unmount
/// (safely exceeds the 3 second timeout used by `linux/drag_drop.rs` plus path resolution and
/// child cleanup).
const PIFS_CLIPBOARD_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Bounded capacity of the internal [`PifsRemoteLazyFs`] driver request queue.
const LAZY_RPC_QUEUE_CAP: usize = 64;

/// Maximum number of pipelined `FsReadRangeReq`s allowed in flight on a single lazy channel.
const LAZY_MAX_INFLIGHT_RPCS: usize = 32;

/// Maximum number of concurrent blocking `FsReadRangeReq` workers on the sender side.
const LAZY_MAX_CONCURRENT_SERVER_READS: usize = 32;

/// Maximum number of queued lazy server requests waiting for concurrency or outbound capacity.
const LAZY_MAX_PENDING_SERVER_REQS: usize = 64;

/// Maximum number of open read-only file descriptors cached per active lazy offer.
const LAZY_FD_CACHE_CAPACITY: usize = 32;

/// Bounded queue depth for the dedicated blocking eager-staging writer task.
const EAGER_WRITER_QUEUE_CAP: usize = 64;

/// Bounded wait when sending best-effort `FileCancel` before resetting a stalled stream.
const PIFS_CANCEL_SEND_TIMEOUT: Duration = Duration::from_millis(250);

/// Maximum number of abandoned multi-slice `req_id`s remembered to safely discard late replies.
const LAZY_MAX_ABANDONED_REQ_IDS: usize = 1024;

/// First handle reserved for offered files/directories (`1` is [`LAZY_FS_ROOT_HANDLE`]).
const FIRST_ENTRY_HANDLE: u64 = 2;

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(target_arch = "aarch64", target_arch = "arm")
))]
const UNIX_O_NOFOLLOW: i32 = 0o100_000;
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0o400_000;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;

#[cfg(any(target_os = "linux", target_os = "android"))]
const UNIX_ELOOP: i32 = 40;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
const UNIX_ELOOP: i32 = 62;

static NEXT_TRANSFER_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_STAGING_SEQ: AtomicU64 = AtomicU64::new(1);
static NEXT_MOUNT_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_transfer_id() -> u64 {
    NEXT_TRANSFER_ID.fetch_add(1, Ordering::Relaxed)
}

/// Allocate a process-unique non-zero `PIFS` transfer identifier.
#[must_use]
pub fn next_pifs_transfer_id() -> u64 {
    let seq = next_transfer_id();
    let ts_part = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u64, |d| d.as_nanos() as u64 & 0xFFFF_FFFF_0000_0000);
    (ts_part ^ seq ^ 0x5049_4653_0000_0000).max(1)
}

/// Direction of a `PIFS` v1 file transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PifsDirection {
    /// Viewer initiated the offer towards the remote host.
    ViewerToHost,
    /// Host initiated the offer towards the local viewer.
    HostToViewer,
}

/// Live throttled progress snapshot for an outgoing `PIFS` transfer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PifsTransferProgress {
    pub transfer_id: u64,
    pub direction: PifsDirection,
    pub files_completed: u32,
    pub total_files: u32,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub bytes_per_sec: u64,
}

impl PifsTransferProgress {
    #[must_use]
    pub const fn initial(transfer_id: u64, direction: PifsDirection) -> Self {
        Self {
            transfer_id,
            direction,
            files_completed: 0,
            total_files: 0,
            bytes_transferred: 0,
            total_bytes: 0,
            bytes_per_sec: 0,
        }
    }
}

/// Summary of an active sender-originated Rung 2 lazy mount for desktop mount-manager UIs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveLazyMountSummary {
    pub transfer_id: u64,
    pub total_entries: u32,
    pub total_bytes: u64,
    pub mount_confirmed: bool,
    pub mount_label: Option<String>,
}

/// Pacing parameters controlling chunk size and token-bucket smoothing for eager `PIFS` drops.
///
/// Bounding each `FileChunk` frame below [`PIFS_MAX_CHUNK_BYTES`] and pacing consecutive writes
/// prevents loopback/LAN congestion windows from ballooning and starving `+10` control / `VO`
/// datagrams.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PifsPacingConfig {
    /// Maximum raw file bytes per `FileChunk` frame (clamped to `[1, PIFS_MAX_CHUNK_BYTES]`).
    pub max_chunk_bytes: usize,
    /// Token-bucket sustained rate ceiling in bytes/sec (`0` = unthrottled).
    pub max_bytes_per_sec: u64,
    /// Token-bucket maximum burst in bytes (floored at `max_chunk_bytes`).
    pub burst_bytes: u64,
    /// Call `tokio::task::yield_now()` after every N sent chunks (`0` = disabled).
    pub yield_every_chunks: u32,
}

impl Default for PifsPacingConfig {
    fn default() -> Self {
        Self {
            max_chunk_bytes: PIFS_DEFAULT_PACED_CHUNK_BYTES,
            max_bytes_per_sec: PIFS_DEFAULT_MAX_BYTES_PER_SEC,
            burst_bytes: PIFS_DEFAULT_BURST_BYTES,
            yield_every_chunks: 1,
        }
    }
}

impl PifsPacingConfig {
    /// Unpaced full-frame config (`PIFS_MAX_CHUNK_BYTES`, no rate cap or micro-yields).
    #[must_use]
    pub const fn unpaced() -> Self {
        Self {
            max_chunk_bytes: PIFS_MAX_CHUNK_BYTES,
            max_bytes_per_sec: 0,
            burst_bytes: PIFS_MAX_CHUNK_BYTES as u64,
            yield_every_chunks: 0,
        }
    }

    /// Effective per-chunk byte limit clamped to valid protocol bounds.
    #[must_use]
    pub fn effective_chunk_bytes(&self) -> usize {
        self.max_chunk_bytes.clamp(1, PIFS_MAX_CHUNK_BYTES)
    }
}

/// Sender-side `PIFS` configuration controlling eager chunk pacing and timeouts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientPifsConfig {
    /// Eager chunk sizing and token-bucket pacing configuration.
    pub pacing: PifsPacingConfig,
    /// Shared deadline across `open_pifs_channel`, `FileOffer`, and `FileAccept`/`FileReject`.
    pub offer_timeout: Duration,
    /// Bounded wait for `FileMountReady`/`FileMountFailed` after `FileAccept(LazyMount)`.
    pub mount_ack_timeout: Duration,
}

impl Default for ClientPifsConfig {
    fn default() -> Self {
        Self {
            pacing: PifsPacingConfig::default(),
            offer_timeout: PIFS_DEFAULT_OFFER_TIMEOUT,
            mount_ack_timeout: PIFS_DEFAULT_MOUNT_ACK_TIMEOUT,
        }
    }
}

/// Whether eager pacing may lift the default rate cap on `DirectLan` paths.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PifsPacingPolicy {
    /// Automatic pacing (`PifsPacingConfig::default()` with `DirectLan` boost enabled).
    Auto,
    /// Caller-supplied pacing override respected verbatim even if field values match default.
    Explicit(PifsPacingConfig),
}

/// Resolve effective eager pacing for `session`.
///
/// Explicit caller configs ([`PifsPacingPolicy::Explicit`]) are respected verbatim even when
/// their field values match [`PifsPacingConfig::default`]. Automatic pacing lifts the artificial
/// `48 MiB/s` rate cap strictly on [`CarrierTier::DirectLan`] while keeping `64 KiB` chunks and
/// cooperative yields so Quinn send queues stay shallow for `VO` control datagrams.
fn resolve_eager_pacing(policy: PifsPacingPolicy, session: &PeerSession) -> PifsPacingConfig {
    let config = match policy {
        PifsPacingPolicy::Explicit(config) => return config,
        PifsPacingPolicy::Auto => PifsPacingConfig::default(),
    };
    if matches!(
        session.stats().effective_carrier_tier(),
        CarrierTier::DirectLan
    ) {
        PifsPacingConfig {
            max_bytes_per_sec: 0,
            ..config
        }
    } else {
        config
    }
}

/// Lightweight token-bucket chunk pacer for `stream_eager_catalog`.
struct PifsChunkPacer {
    config: PifsPacingConfig,
    chunk_bytes: usize,
    burst_cap: f64,
    available_tokens: f64,
    last_refill: tokio::time::Instant,
    chunks_since_yield: u32,
}

impl PifsChunkPacer {
    fn new(config: PifsPacingConfig) -> Self {
        let chunk_bytes = config.effective_chunk_bytes();
        let burst_cap = config.burst_bytes.max(chunk_bytes as u64) as f64;
        Self {
            config,
            chunk_bytes,
            burst_cap,
            available_tokens: burst_cap,
            last_refill: tokio::time::Instant::now(),
            chunks_since_yield: 0,
        }
    }

    const fn chunk_bytes(&self) -> usize {
        self.chunk_bytes
    }

    fn refill(&mut self) {
        if self.config.max_bytes_per_sec == 0 {
            return;
        }
        let now = tokio::time::Instant::now();
        let elapsed = now.saturating_duration_since(self.last_refill);
        self.last_refill = now;
        let added = elapsed.as_secs_f64() * self.config.max_bytes_per_sec as f64;
        self.available_tokens = (self.available_tokens + added).min(self.burst_cap);
    }

    async fn wait_before_send(
        &mut self,
        bytes: usize,
        cancel_rx: &mut Option<watch::Receiver<bool>>,
        rx: &mut PifsReceiver,
    ) -> Result<(), PifsError> {
        if bytes > 0 && self.config.max_bytes_per_sec > 0 {
            let need = bytes as f64;
            loop {
                self.refill();
                if self.available_tokens >= need {
                    self.available_tokens -= need;
                    break;
                }
                let deficit = need - self.available_tokens;
                let wait_secs = deficit / self.config.max_bytes_per_sec as f64;
                let wait = Duration::from_secs_f64(wait_secs.max(0.000_05));
                tokio::select! {
                    biased;
                    () = wait_revoked(cancel_rx) => {
                        return Err(PifsError::Revoked);
                    }
                    incoming = rx.recv() => {
                        match incoming {
                            Ok(Some(PifsMessage::FileCancel(c))) => {
                                return Err(PifsError::Cancelled(c.reason));
                            }
                            Ok(Some(PifsMessage::FileReject(r))) => {
                                return Err(PifsError::Rejected(r.reason));
                            }
                            Ok(None) => {
                                return Err(PifsError::Cancelled("peer closed PIFS stream".into()));
                            }
                            Ok(Some(_)) => {}
                            Err(e) => return Err(PifsError::Transport(e)),
                        }
                    }
                    () = tokio::time::sleep(wait) => {}
                }
            }
        }
        if self.config.yield_every_chunks > 0 {
            self.chunks_since_yield = self.chunks_since_yield.saturating_add(1);
            if self.chunks_since_yield >= self.config.yield_every_chunks {
                self.chunks_since_yield = 0;
                tokio::task::yield_now().await;
            }
        }
        Ok(())
    }
}

/// Transfer admission policy enforced independently on both viewer and host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PifsPolicy {
    /// `true` iff the session grants `ScreenPermission::Interactive`.
    pub allow_input: bool,
    /// `true` while the session is on a capped/relayed path (`HardNoRelay`).
    pub is_capped_relay: bool,
    /// Maximum aggregate regular-file bytes permitted for a single offer.
    pub max_quota_bytes: u64,
}

impl PifsPolicy {
    /// Evaluate [`evaluate_file_transfer_policy`] for `total_bytes`.
    pub fn evaluate(&self, total_bytes: u64) -> Result<(), FileRejectReason> {
        evaluate_file_transfer_policy(
            self.allow_input,
            self.is_capped_relay,
            total_bytes,
            self.max_quota_bytes,
        )
    }
}

/// Errors produced by `PIFS` catalog scanning, eager staging, or lazy-FS RPC orchestration.
#[derive(Debug)]
pub enum PifsError {
    Rejected(FileRejectReason),
    Cancelled(String),
    Revoked,
    SymlinkRejected(PathBuf),
    SpecialFileRejected(PathBuf),
    TooManyEntries {
        count: usize,
        max: usize,
    },
    MaxDepthExceeded {
        path: PathBuf,
        max_depth: usize,
    },
    DuplicatePath(String),
    DuplicateHandle(u64),
    InvalidHandle(u64),
    SizeMismatch {
        handle: u64,
        expected: u64,
        actual: u64,
    },
    UnexpectedOffset {
        handle: u64,
        expected: u64,
        actual: u64,
    },
    QuotaExceeded {
        total: u64,
        max: u64,
    },
    MissingCompletion(u64),
    Timeout(String),
    Protocol(String),
    Transport(TransportError),
    Io(std::io::Error),
}

impl fmt::Display for PifsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(r) => write!(f, "PIFS transfer rejected: {r}"),
            Self::Cancelled(reason) => write!(f, "PIFS transfer cancelled: {reason}"),
            Self::Revoked => f.write_str("PIFS transfer or lazy mount revoked"),
            Self::SymlinkRejected(p) => write!(f, "symlink rejected: {}", p.display()),
            Self::SpecialFileRejected(p) => {
                write!(
                    f,
                    "non-regular/non-directory file rejected: {}",
                    p.display()
                )
            }
            Self::TooManyEntries { count, max } => {
                write!(f, "offer entry count {count} exceeds limit {max}")
            }
            Self::MaxDepthExceeded { path, max_depth } => {
                write!(
                    f,
                    "directory depth exceeds {max_depth} at {}",
                    path.display()
                )
            }
            Self::DuplicatePath(p) => write!(f, "duplicate relative path in offer: {p}"),
            Self::DuplicateHandle(h) => write!(f, "duplicate handle in offer: {h}"),
            Self::InvalidHandle(h) => write!(f, "invalid handle in offer: {h}"),
            Self::SizeMismatch {
                handle,
                expected,
                actual,
            } => write!(
                f,
                "size mismatch for handle {handle} (expected {expected} bytes, got {actual})"
            ),
            Self::UnexpectedOffset {
                handle,
                expected,
                actual,
            } => write!(
                f,
                "unexpected offset for handle {handle} (expected {expected}, got {actual})"
            ),
            Self::QuotaExceeded { total, max } => {
                write!(f, "transfer size {total} bytes exceeds quota {max} bytes")
            }
            Self::MissingCompletion(h) => {
                write!(f, "stream ended without FileComplete for handle {h}")
            }
            Self::Timeout(msg) => write!(f, "PIFS timeout: {msg}"),
            Self::Protocol(msg) => write!(f, "PIFS protocol error: {msg}"),
            Self::Transport(err) => write!(f, "PIFS transport error: {err}"),
            Self::Io(err) => write!(f, "PIFS I/O error: {err}"),
        }
    }
}

impl std::error::Error for PifsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(err) => Some(err),
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<TransportError> for PifsError {
    fn from(err: TransportError) -> Self {
        Self::Transport(err)
    }
}

impl From<std::io::Error> for PifsError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

fn mtime_unix_s(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs())
}

fn mtime_unix_ns(meta: &fs::Metadata) -> u128 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileSnapshot {
    size_bytes: u64,
    mtime_unix_ns: u128,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime_unix_ns: i128,
}

impl FileSnapshot {
    fn from_metadata(meta: &fs::Metadata, size_bytes: u64) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let ctime_unix_ns = i128::from(meta.ctime())
                .saturating_mul(1_000_000_000)
                .saturating_add(i128::from(meta.ctime_nsec()));
            Self {
                size_bytes,
                mtime_unix_ns: mtime_unix_ns(meta),
                dev: meta.dev(),
                ino: meta.ino(),
                ctime_unix_ns,
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                size_bytes,
                mtime_unix_ns: mtime_unix_ns(meta),
            }
        }
    }

    fn matches_metadata(&self, meta: &fs::Metadata) -> bool {
        meta.is_file() && Self::from_metadata(meta, meta.len()) == *self
    }
}

fn basename_string(path: &Path) -> Result<String, PifsError> {
    let raw = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or(PifsError::Rejected(FileRejectReason::UnsafePath))?;
    validate_safe_basename(raw).map_err(PifsError::Rejected)
}

/// Validated sender-side catalog mapping wire handles (`>= 2`) to local paths.
///
/// Built strictly with `symlink_metadata`, rejecting symlinks, special files (FIFOs,
/// sockets, devices), excessive recursion depth, excessive entry count, and quota overflow.
#[derive(Clone, Debug)]
pub struct PifsOfferCatalog {
    offer: FileOffer,
    handles: HashMap<u64, PathBuf>,
    meta_by_handle: HashMap<u64, FileEntryMeta>,
    snapshot_by_handle: HashMap<u64, FileSnapshot>,
    children: HashMap<u64, Vec<u64>>,
    total_bytes: u64,
}

impl PifsOfferCatalog {
    /// Scan `paths` into a validated [`FileOffer`] using default options
    /// (`DropOrigin::CanvasDrop`, `lazy_supported = true`).
    pub fn from_paths(paths: &[PathBuf], max_quota_bytes: u64) -> Result<Self, PifsError> {
        Self::from_paths_with_options(
            paths,
            next_transfer_id(),
            DropOrigin::CanvasDrop,
            None,
            max_quota_bytes,
            true,
        )
    }

    /// Clone this catalog for an automatic Rung 1 eager fallback retry with a fresh
    /// `transfer_id` and `lazy_supported = false` (without re-scanning disk).
    #[must_use]
    pub fn for_eager_fallback(&self) -> Self {
        let mut cloned = self.clone();
        let mut id = next_transfer_id();
        if id == self.offer.transfer_id {
            id = (self.offer.transfer_id ^ (1u64 << 47)).max(1);
        }
        cloned.offer.transfer_id = id;
        cloned.offer.lazy_supported = false;
        cloned
    }

    /// Scan `paths` into a validated [`FileOffer`] with explicit offer metadata.
    pub fn from_paths_with_options(
        paths: &[PathBuf],
        transfer_id: u64,
        origin: DropOrigin,
        target: Option<DropTargetHint>,
        max_quota_bytes: u64,
        lazy_supported: bool,
    ) -> Result<Self, PifsError> {
        let mut builder = CatalogBuilder {
            entries: Vec::new(),
            handles: HashMap::new(),
            meta_by_handle: HashMap::new(),
            snapshot_by_handle: HashMap::new(),
            children: HashMap::new(),
            seen_rel_paths: HashSet::new(),
            next_handle: FIRST_ENTRY_HANDLE,
            total_bytes: 0,
            max_quota_bytes,
        };
        builder.children.insert(LAZY_FS_ROOT_HANDLE, Vec::new());

        for path in paths {
            let name = basename_string(path)?;
            builder.scan_path(path, LAZY_FS_ROOT_HANDLE, &name, &name, 0)?;
        }

        // Keep directory listings deterministic across filesystems.
        for kids in builder.children.values_mut() {
            kids.sort_by(|a, b| {
                let na = builder.meta_by_handle.get(a).map(|m| m.name.as_str());
                let nb = builder.meta_by_handle.get(b).map(|m| m.name.as_str());
                na.cmp(&nb)
            });
        }

        let offer = FileOffer {
            transfer_id,
            origin,
            target,
            entries: builder.entries,
            lazy_supported,
        };

        Ok(Self {
            offer,
            handles: builder.handles,
            meta_by_handle: builder.meta_by_handle,
            snapshot_by_handle: builder.snapshot_by_handle,
            children: builder.children,
            total_bytes: builder.total_bytes,
        })
    }

    #[must_use]
    pub fn offer(&self) -> &FileOffer {
        &self.offer
    }

    pub fn offer_mut(&mut self) -> &mut FileOffer {
        &mut self.offer
    }

    #[must_use]
    pub fn handles(&self) -> &HashMap<u64, PathBuf> {
        &self.handles
    }

    #[must_use]
    pub fn meta(&self, handle: u64) -> Option<&FileEntryMeta> {
        self.meta_by_handle.get(&handle)
    }

    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }
}

struct CatalogBuilder {
    entries: Vec<FileEntryMeta>,
    handles: HashMap<u64, PathBuf>,
    meta_by_handle: HashMap<u64, FileEntryMeta>,
    snapshot_by_handle: HashMap<u64, FileSnapshot>,
    children: HashMap<u64, Vec<u64>>,
    seen_rel_paths: HashSet<String>,
    next_handle: u64,
    total_bytes: u64,
    max_quota_bytes: u64,
}

impl CatalogBuilder {
    fn alloc_handle(&mut self) -> u64 {
        let h = self.next_handle;
        self.next_handle = self.next_handle.saturating_add(1);
        h
    }

    fn scan_path(
        &mut self,
        path: &Path,
        parent_handle: u64,
        name: &str,
        rel_path: &str,
        depth: usize,
    ) -> Result<(), PifsError> {
        if depth > PIFS_MAX_RECURSION_DEPTH {
            return Err(PifsError::MaxDepthExceeded {
                path: path.to_path_buf(),
                max_depth: PIFS_MAX_RECURSION_DEPTH,
            });
        }
        if self.entries.len() >= PIFS_MAX_ENTRIES_PER_OFFER {
            return Err(PifsError::TooManyEntries {
                count: self.entries.len() + 1,
                max: PIFS_MAX_ENTRIES_PER_OFFER,
            });
        }

        let meta = fs::symlink_metadata(path)?;
        let ftype = meta.file_type();
        if ftype.is_symlink() {
            return Err(PifsError::SymlinkRejected(path.to_path_buf()));
        }
        let is_dir = ftype.is_dir();
        if !is_dir && !ftype.is_file() {
            return Err(PifsError::SpecialFileRejected(path.to_path_buf()));
        }

        let clean_name = validate_safe_basename(name).map_err(PifsError::Rejected)?;
        let clean_rel = validate_safe_rel_path(rel_path).map_err(PifsError::Rejected)?;
        if !self.seen_rel_paths.insert(clean_rel.clone()) {
            return Err(PifsError::DuplicatePath(clean_rel));
        }

        let size_bytes = if is_dir { 0 } else { meta.len() };
        if !is_dir {
            let new_total = self
                .total_bytes
                .checked_add(size_bytes)
                .ok_or(PifsError::Rejected(FileRejectReason::QuotaExceeded))?;
            if new_total > self.max_quota_bytes {
                return Err(PifsError::QuotaExceeded {
                    total: new_total,
                    max: self.max_quota_bytes,
                });
            }
            self.total_bytes = new_total;
        }

        let handle = self.alloc_handle();
        let entry = FileEntryMeta {
            handle,
            name: clean_name,
            rel_path: clean_rel.clone(),
            size_bytes,
            is_dir,
            mtime_unix_s: mtime_unix_s(&meta),
            mime_hint: None,
        };
        entry.validate().map_err(PifsError::Rejected)?;

        self.entries.push(entry.clone());
        self.handles.insert(handle, path.to_path_buf());
        self.meta_by_handle.insert(handle, entry);
        if !is_dir {
            self.snapshot_by_handle
                .insert(handle, FileSnapshot::from_metadata(&meta, size_bytes));
        }
        self.children.entry(parent_handle).or_default().push(handle);

        if is_dir {
            self.children.entry(handle).or_default();
            let mut dir_entries = Vec::new();
            for item in fs::read_dir(path)? {
                let item = item?;
                dir_entries.push(item.path());
            }
            dir_entries.sort();
            for child_path in dir_entries {
                let child_name = basename_string(&child_path)?;
                let child_rel = format!("{clean_rel}/{child_name}");
                self.scan_path(&child_path, handle, &child_name, &child_rel, depth + 1)?;
            }
        }

        Ok(())
    }
}

/// One staged regular file or directory created by Rung 1 eager transfer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedFile {
    pub handle: u64,
    pub name: String,
    pub rel_path: String,
    pub staged_path: PathBuf,
    pub size_bytes: u64,
    pub is_dir: bool,
    pub mtime_unix_s: u64,
}

/// Completed Rung 1 push/drop transfer staged on the host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedFileDrop {
    pub transfer_id: u64,
    pub origin: DropOrigin,
    pub target: Option<DropTargetHint>,
    pub staging_dir: PathBuf,
    pub files: Vec<StagedFile>,
}

/// Event emitted by a receiver-side [`HostPifsManager`] / [`PifsReceiverManager`] so desktop
/// UIs can show toasts, open/paste received files, or update mount status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IncomingPifsEvent {
    /// Completed Rung 1 eager drop staged in the receiver's private staging directory.
    EagerReceived {
        transfer_id: u64,
        files: Vec<StagedFile>,
        total_bytes: u64,
    },
    /// Rung 2 lazy mount succeeded and registered with the receiver manager.
    LazyMounted {
        transfer_id: u64,
        mount_dir: PathBuf,
        mount_label: String,
    },
    /// Rung 2 lazy mount was cleanly unmounted (revoke, explicit unmount, or teardown).
    LazyUnmounted { transfer_id: u64 },
    /// Incoming transfer or lazy kernel mount failed.
    Failed { transfer_id: u64, error: String },
}

/// Result of handling an incoming `PIFS` channel on the host or viewer.
pub enum IncomingPifsOutcome {
    Eager(StagedFileDrop),
    Lazy {
        transfer_id: u64,
        origin: DropOrigin,
        target: Option<DropTargetHint>,
        fs: Arc<PifsRemoteLazyFs>,
    },
}

impl fmt::Debug for IncomingPifsOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Eager(drop) => f.debug_tuple("Eager").field(drop).finish(),
            Self::Lazy {
                transfer_id,
                origin,
                target,
                fs,
            } => f
                .debug_struct("Lazy")
                .field("transfer_id", transfer_id)
                .field("origin", origin)
                .field("target", target)
                .field("revoked", &fs.is_revoked())
                .finish(),
        }
    }
}

/// Terminal reason a live Rung 2 lazy offer stopped serving.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LazyOfferClosure {
    /// Host cleanly closed or unmounted the lazy `PIFS` stream.
    HostClosed,
    /// Caller (viewer shutdown, relay clamp, or explicit revoke) revoked the lazy offer.
    Revoked,
    /// Peer cancelled the lazy offer with a reason.
    Cancelled(String),
    /// Transport or protocol error terminated the lazy server.
    Failed(String),
}

/// Select only top-level staged entries (entries whose `rel_path` has exactly 1 path component:
/// top-level files AND top-level directories, including empty directories), using their actual
/// final `staged_path`, so folder structure is preserved when publishing to the clipboard.
#[must_use]
pub fn top_level_staged_paths(staged: &StagedFileDrop) -> Vec<PathBuf> {
    staged
        .files
        .iter()
        .filter(|entry| Path::new(&entry.rel_path).components().count() == 1)
        .map(|entry| entry.staged_path.clone())
        .collect()
}

/// Build top-level paths under `mount_point` from root `readdir` entries for clipboard publish.
#[must_use]
pub fn lazy_mount_top_level_paths(mount_point: &Path, entries: &[LazyFsEntry]) -> Vec<PathBuf> {
    entries
        .iter()
        .map(|entry| mount_point.join(&entry.name))
        .collect()
}

/// Live host-side kernel mount acknowledgement state for a Rung 2 lazy offer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LazyMountState {
    /// Host sent `FileAccept(LazyMount)` but has not yet confirmed the kernel mount.
    PendingMount,
    /// Host confirmed the kernel FUSE3/NFSv3 mount succeeded.
    Mounted { mount_label: String },
    /// Host reported mount failure (or closed/cancelled before confirming mount).
    MountFailed {
        reason: String,
        fallback_eager: bool,
    },
}

/// Live handle to an active Rung 2 lazy offer being served on a background task.
pub struct LazyOfferHandle {
    transfer_id: u64,
    revoke_tx: watch::Sender<bool>,
    closed_rx: oneshot::Receiver<LazyOfferClosure>,
    closed_watch: watch::Receiver<bool>,
    mount_state_rx: watch::Receiver<LazyMountState>,
}

impl fmt::Debug for LazyOfferHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LazyOfferHandle")
            .field("transfer_id", &self.transfer_id)
            .field("mount_state", &*self.mount_state_rx.borrow())
            .finish_non_exhaustive()
    }
}

impl LazyOfferHandle {
    #[must_use]
    pub const fn transfer_id(&self) -> u64 {
        self.transfer_id
    }

    /// Return the current host-reported kernel mount acknowledgement state.
    #[must_use]
    pub fn mount_state(&self) -> LazyMountState {
        self.mount_state_rx.borrow().clone()
    }

    /// Wait until the host sends `FileMountReady` or `FileMountFailed`, or until the
    /// background lazy server exits before confirming mount (never hangs).
    pub async fn wait_mount_ready(&self) -> LazyMountState {
        let mut rx = self.mount_state_rx.clone();
        loop {
            let state = rx.borrow_and_update().clone();
            if !matches!(state, LazyMountState::PendingMount) {
                return state;
            }
            if rx.changed().await.is_err() {
                return LazyMountState::MountFailed {
                    reason: "lazy server task terminated before mount confirmation".into(),
                    fallback_eager: false,
                };
            }
        }
    }

    /// Return `true` once the background lazy server task has exited.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        *self.closed_watch.borrow() || self.closed_watch.has_changed().is_err()
    }

    /// Subscribe to a watch receiver that flips to `true` (or closes) when the serving task exits.
    #[must_use]
    pub(crate) fn subscribe_closed(&self) -> watch::Receiver<bool> {
        self.closed_watch.clone()
    }

    /// Subscribe to a watch receiver reporting live host mount acknowledgement state.
    #[must_use]
    pub(crate) fn subscribe_mount_state(&self) -> watch::Receiver<LazyMountState> {
        self.mount_state_rx.clone()
    }

    /// Clone the internal revoke sender so session managers can revoke by `transfer_id`.
    #[must_use]
    pub(crate) fn revoke_sender(&self) -> watch::Sender<bool> {
        self.revoke_tx.clone()
    }

    /// Immediately revoke this lazy offer, notifying the host and stopping range serving.
    pub fn revoke(&self) {
        let _ = self.revoke_tx.send(true);
    }

    /// Wait until the lazy offer stops serving and return the exact terminal closure reason.
    pub async fn wait_closed(self) -> LazyOfferClosure {
        self.closed_rx.await.unwrap_or_else(|_| {
            LazyOfferClosure::Failed("lazy server task terminated unexpectedly".into())
        })
    }
}

/// Result of initiating a `PIFS` offer from the viewer side.
pub enum ClientPifsResult {
    /// Rung 1 eager transfer finished and was acknowledged/closed by the host.
    EagerCompleted {
        transfer_id: u64,
        total_entries: usize,
        total_bytes: u64,
    },
    /// Rung 2 lazy mount was accepted by the host and is actively serving in the background.
    LazyMountActive {
        transfer_id: u64,
        total_entries: usize,
        total_bytes: u64,
        handle: LazyOfferHandle,
    },
}

impl fmt::Debug for ClientPifsResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EagerCompleted {
                transfer_id,
                total_entries,
                total_bytes,
            } => f
                .debug_struct("EagerCompleted")
                .field("transfer_id", transfer_id)
                .field("total_entries", total_entries)
                .field("total_bytes", total_bytes)
                .finish(),
            Self::LazyMountActive {
                transfer_id,
                total_entries,
                total_bytes,
                handle,
            } => f
                .debug_struct("LazyMountActive")
                .field("transfer_id", transfer_id)
                .field("total_entries", total_entries)
                .field("total_bytes", total_bytes)
                .field("handle", handle)
                .finish(),
        }
    }
}

/// Status returned to desktop UIs when initiating a `PIFS` file drop on `PinnedViewerHandle`.
#[derive(Debug)]
pub enum ViewerFileDropOutcome {
    /// Rung 1 eager transfer finished and was cleanly drained/closed by the host.
    EagerCompleted {
        transfer_id: u64,
        total_entries: usize,
        total_bytes: u64,
    },
    /// Rung 2 lazy mount was accepted and is actively serving in the background.
    LazyMountActive {
        transfer_id: u64,
        total_entries: usize,
        total_bytes: u64,
        /// `true` once the host sent `FileMountReady` confirming kernel mount success.
        /// `false` if an N-1 host did not emit the acknowledgement within the bounded wait.
        mount_confirmed: bool,
        /// Host-provided display label from `FileMountReady` when `mount_confirmed == true`.
        mount_label: Option<String>,
        handle: LazyOfferHandle,
    },
    /// Rejected by viewer or host policy (`ViewOnly`, `HardNoRelay`, `QuotaExceeded`, etc.).
    Rejected(FileRejectReason),
    /// Peer or transport does not support `PIFS` or the requested mode.
    Unsupported(String),
    /// Transfer failed, was cancelled, or timed out.
    Failed(PifsError),
}

/// Configuration for the live host `PIFS` acceptor attached to a [`PinnedHostStats`].
#[derive(Clone)]
pub struct HostPifsConfig {
    pub staging_root: PathBuf,
    pub max_quota_bytes: u64,
    pub mode_pref: TransferMode,
    /// Authoritative session permission (`true` iff `ScreenPermission::Interactive`).
    pub allow_input: bool,
    /// `true` when the session transport is currently relayed (`HardNoRelay`).
    pub relay_in_use: bool,
    /// Per-RPC absolute deadline for Rung 2 lazy virtual filesystem calls.
    pub rpc_timeout: Duration,
    /// Optional negotiated capability mask enforced fail-closed when selecting or falling back.
    pub allowed_capabilities: Option<PifsCapabilities>,
    pub on_drop: Option<Arc<dyn Fn(IncomingPifsOutcome) + Send + Sync>>,
}

impl HostPifsConfig {
    /// Restrict this acceptor configuration to negotiated `caps` (fail closed).
    #[must_use]
    pub const fn with_allowed_capabilities(mut self, caps: PifsCapabilities) -> Self {
        self.allowed_capabilities = Some(caps);
        self
    }
}

impl fmt::Debug for HostPifsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostPifsConfig")
            .field("staging_root", &self.staging_root)
            .field("max_quota_bytes", &self.max_quota_bytes)
            .field("mode_pref", &self.mode_pref)
            .field("allow_input", &self.allow_input)
            .field("relay_in_use", &self.relay_in_use)
            .field("rpc_timeout", &self.rpc_timeout)
            .field("allowed_capabilities", &self.allowed_capabilities)
            .field("has_on_drop", &self.on_drop.is_some())
            .finish()
    }
}

/// Pending viewer-initiated file drop queued onto `PinnedViewerHandle`.
pub struct ViewerFileDropRequest {
    pub transfer_id: u64,
    pub paths: Vec<PathBuf>,
    pub origin: DropOrigin,
    pub target: Option<DropTargetHint>,
    pub max_quota_bytes: u64,
    pub lazy_supported: bool,
    pub cancel_tx: watch::Sender<bool>,
    pub progress_tx: watch::Sender<PifsTransferProgress>,
    pub result_tx: oneshot::Sender<ViewerFileDropOutcome>,
}

impl fmt::Debug for ViewerFileDropRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ViewerFileDropRequest")
            .field("transfer_id", &self.transfer_id)
            .field("paths_len", &self.paths.len())
            .field("origin", &self.origin)
            .field("target", &self.target)
            .field("max_quota_bytes", &self.max_quota_bytes)
            .field("lazy_supported", &self.lazy_supported)
            .finish()
    }
}

/// Symmetric viewer/host aliases so incoming `PIFS` handling reuses the exact same staging and
/// kernel-mount manager with zero duplicated FUSE3/NFSv3 code.
pub type PifsReceiverConfig = HostPifsConfig;
/// Symmetric alias for [`HostPifsManagerConfig`].
pub type PifsReceiverManagerConfig = HostPifsManagerConfig;
/// Symmetric alias for [`HostPifsManager`].
pub type PifsReceiverManager = HostPifsManager;

/// Tracked active sender-originated lazy mount entry shared between a sender handle and its
/// session task.
#[derive(Clone)]
pub(crate) struct ActiveLazyMountEntry {
    pub(crate) summary: ActiveLazyMountSummary,
    pub(crate) revoke_tx: watch::Sender<bool>,
    pub(crate) closed_rx: watch::Receiver<bool>,
    pub(crate) mount_state_rx: watch::Receiver<LazyMountState>,
}

impl ActiveLazyMountEntry {
    pub(crate) fn is_live(&self) -> bool {
        !*self.closed_rx.borrow() && self.closed_rx.has_changed().is_ok()
    }

    pub(crate) fn live_summary(&self) -> ActiveLazyMountSummary {
        let mut summary = self.summary.clone();
        if let LazyMountState::Mounted { mount_label } = &*self.mount_state_rx.borrow() {
            summary.mount_confirmed = true;
            summary.mount_label = Some(mount_label.clone());
        }
        summary
    }
}

/// Configuration for the session-owned production [`HostPifsManager`].
#[derive(Clone, Debug)]
pub struct HostPifsManagerConfig {
    /// Root directory for Rung 1 eager staged drops (`0o700`).
    pub staging_root: PathBuf,
    /// Parent directory for Rung 2 lazy kernel mountpoints (`0o700`).
    pub mount_root: PathBuf,
    /// Maximum aggregate bytes accepted per offer.
    pub max_quota_bytes: u64,
    /// Preferred host acceptance mode (`EagerStream` or `LazyMount`).
    pub mode_pref: TransferMode,
    /// Whether to publish mounted lazy top-level entry paths to the OS clipboard on macOS.
    /// `true` in production desktop sessions, `false` in unit/integration tests.
    pub publish_to_clipboard: bool,
    /// Per-RPC absolute deadline for Rung 2 lazy virtual filesystem calls.
    pub rpc_timeout: Duration,
    /// Optional negotiated capability mask enforced on incoming channels accepted via this manager.
    pub allowed_capabilities: Option<PifsCapabilities>,
}

impl Default for HostPifsManagerConfig {
    fn default() -> Self {
        Self {
            staging_root: default_pifs_staging_root(),
            mount_root: default_pifs_mount_root(),
            max_quota_bytes: PIFS_DEFAULT_MAX_QUOTA_BYTES,
            mode_pref: TransferMode::LazyMount,
            publish_to_clipboard: cfg!(any(target_os = "macos", target_os = "linux")),
            rpc_timeout: PIFS_DEFAULT_RPC_TIMEOUT,
            allowed_capabilities: None,
        }
    }
}

fn current_user_dir_suffix() -> String {
    if let Ok(uid) = std::env::var("UID")
        && !uid.is_empty()
    {
        return uid;
    }
    #[cfg(target_os = "linux")]
    if let Ok(meta) = fs::metadata("/proc/self") {
        use std::os::unix::fs::MetadataExt;
        return meta.uid().to_string();
    }
    if let Ok(user) = std::env::var("USER")
        && !user.is_empty()
    {
        return user;
    }
    std::process::id().to_string()
}

fn default_pifs_staging_root() -> PathBuf {
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        let downloads = PathBuf::from(home).join("Downloads");
        if downloads.is_dir() {
            return downloads.join("Plugged-In");
        }
    }
    std::env::temp_dir().join(format!("plugged-in-drops-{}", current_user_dir_suffix()))
}

fn default_pifs_mount_root() -> PathBuf {
    #[cfg(target_os = "linux")]
    {
        if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR")
            && !runtime_dir.is_empty()
        {
            return PathBuf::from(runtime_dir).join("plugged-in").join("mounts");
        }
        PathBuf::from(format!(
            "/tmp/plugged-in-mounts-{}",
            current_user_dir_suffix()
        ))
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(tmpdir) = std::env::var("TMPDIR")
            && !tmpdir.is_empty()
        {
            return PathBuf::from(tmpdir)
                .join(format!("plugged-in-mounts-{}", current_user_dir_suffix()));
        }
        PathBuf::from(format!(
            "/tmp/plugged-in-mounts-{}",
            current_user_dir_suffix()
        ))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        std::env::temp_dir().join(format!("plugged-in-mounts-{}", current_user_dir_suffix()))
    }
}

enum ActiveLazyMount {
    #[cfg(target_os = "linux")]
    LinuxFuse(plugged_in_platform::linux::fuse_mount::LinuxFuseMount),
    #[cfg(target_os = "macos")]
    MacNfs(plugged_in_platform::macos::drag_drop::MacLoopbackNfsMount),
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    Unsupported,
    #[cfg(test)]
    TestFail {
        mount_point: PathBuf,
        fail_remaining: usize,
    },
}

impl ActiveLazyMount {
    fn mount_point(&self) -> Option<&Path> {
        match self {
            #[cfg(target_os = "linux")]
            Self::LinuxFuse(m) => Some(m.mount_point()),
            #[cfg(target_os = "macos")]
            Self::MacNfs(m) => Some(m.mount_point()),
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            Self::Unsupported => None,
            #[cfg(test)]
            Self::TestFail { mount_point, .. } => Some(mount_point.as_path()),
        }
    }

    fn unmount(self) -> Result<(), Box<(Self, String)>> {
        match self {
            #[cfg(target_os = "linux")]
            Self::LinuxFuse(mut m) => match m.try_unmount() {
                Ok(()) => Ok(()),
                Err(err) => Err(Box::new((Self::LinuxFuse(m), err))),
            },
            #[cfg(target_os = "macos")]
            Self::MacNfs(mut m) => match m.unmount() {
                Ok(()) => Ok(()),
                Err(err) => Err(Box::new((Self::MacNfs(m), err))),
            },
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            Self::Unsupported => Ok(()),
            #[cfg(test)]
            Self::TestFail {
                mount_point,
                mut fail_remaining,
            } => {
                if fail_remaining > 0 {
                    fail_remaining -= 1;
                    Err(Box::new((
                        Self::TestFail {
                            mount_point,
                            fail_remaining,
                        },
                        "simulated unmount failure".to_string(),
                    )))
                } else {
                    Ok(())
                }
            }
        }
    }
}

/// RAII guard tracking one live kernel-mounted lazy `PIFS` filesystem on [`PinnedHostStats`].
///
/// Increments `pifs_lazy_mounts_active` when created (only after mount succeeds) and decrements
/// it unconditionally when dropped during unmount/teardown.
pub struct ActiveLazyMountGuard {
    stats: Arc<PinnedHostStats>,
}

impl fmt::Debug for ActiveLazyMountGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveLazyMountGuard")
            .field("active_lazy_mounts", &self.stats.active_lazy_mounts())
            .finish()
    }
}

impl ActiveLazyMountGuard {
    /// Increment `pifs_lazy_mounts_active` on `stats` and decrement it when this guard drops.
    #[must_use]
    pub fn new(stats: Arc<PinnedHostStats>) -> Self {
        stats.inc_pifs_lazy_mounts();
        Self { stats }
    }
}

impl Drop for ActiveLazyMountGuard {
    fn drop(&mut self) {
        self.stats.dec_pifs_lazy_mounts();
    }
}

struct MountedLazySession {
    transfer_id: u64,
    mount_dir: PathBuf,
    remote_fs: Arc<PifsRemoteLazyFs>,
    mount: Option<ActiveLazyMount>,
    _guard: Option<ActiveLazyMountGuard>,
}

struct HostPifsManagerInner {
    closed: bool,
    eager_drops: Vec<StagedFileDrop>,
    mounts: Vec<MountedLazySession>,
    failed_mounts: Vec<MountedLazySession>,
}

type IncomingPifsEventCallback = Arc<dyn Fn(IncomingPifsEvent) + Send + Sync>;

type ClipboardPublishFn = Arc<dyn Fn(&[PathBuf]) -> Result<(), String> + Send + Sync>;

fn platform_clipboard_publish_fn() -> ClipboardPublishFn {
    #[cfg(target_os = "macos")]
    {
        Arc::new(|paths| {
            plugged_in_platform::macos::drag_drop::publish_lazy_file_urls_to_clipboard(paths)
        })
    }
    #[cfg(target_os = "linux")]
    {
        Arc::new(|paths| {
            plugged_in_platform::linux::drag_drop::publish_file_uris_to_clipboard(paths)
        })
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Arc::new(|_paths| Ok(()))
    }
}

struct PendingClipboardPublish {
    generation: u64,
    transfer_id: u64,
    paths: Vec<PathBuf>,
}

#[derive(Default)]
struct ClipboardQueueState {
    closed: bool,
    latest_gen: u64,
    pending: Option<PendingClipboardPublish>,
    cancelled_transfers: HashSet<u64>,
    in_flight_transfer: Option<u64>,
    worker_running: bool,
}

struct ClipboardPublisherInner {
    state: Mutex<ClipboardQueueState>,
    cv: Condvar,
    publish_fn: ClipboardPublishFn,
}

/// Session-owned serialized clipboard publisher.
///
/// Guarantees:
/// - Runs at most one clipboard publication at a time on a single `pifs-clipboard` worker thread
///   started lazily on first enqueue.
/// - Supersedes any older queued drop whenever a newer drop arrives so stale drops can never
///   overwrite newer clipboard contents.
/// - Coordinates [`Self::shutdown`] (and per-transfer cancellation on unmount) with in-flight
///   publication under a bounded deadline so publication neither outlives the session nor
///   overlaps unmounting.
struct ClipboardPublisher {
    inner: Arc<ClipboardPublisherInner>,
    worker: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl ClipboardPublisher {
    fn new(publish_fn: ClipboardPublishFn) -> Self {
        Self {
            inner: Arc::new(ClipboardPublisherInner {
                state: Mutex::new(ClipboardQueueState::default()),
                cv: Condvar::new(),
                publish_fn,
            }),
            worker: Mutex::new(None),
        }
    }

    fn reserve_generation(&self) -> Option<u64> {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closed {
            return None;
        }
        state.latest_gen = state.latest_gen.wrapping_add(1);
        Some(state.latest_gen)
    }

    fn enqueue_reserved(&self, reserved_gen: u64, transfer_id: u64, paths: Vec<PathBuf>) {
        if paths.is_empty() {
            return;
        }
        let mut worker_slot = self
            .worker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let need_spawn = {
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.closed
                || state.cancelled_transfers.contains(&transfer_id)
                || reserved_gen < state.latest_gen
            {
                return;
            }
            state.pending = Some(PendingClipboardPublish {
                generation: reserved_gen,
                transfer_id,
                paths,
            });
            self.inner.cv.notify_all();
            if state.worker_running {
                false
            } else {
                state.worker_running = true;
                true
            }
        };
        if need_spawn {
            if let Some(prev) = worker_slot.take() {
                let _ = prev.join();
            }
            let inner = Arc::clone(&self.inner);
            match std::thread::Builder::new()
                .name("pifs-clipboard".to_string())
                .spawn(move || Self::worker_loop(inner))
            {
                Ok(handle) => {
                    *worker_slot = Some(handle);
                }
                Err(err) => {
                    let mut state = self
                        .inner
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    state.worker_running = false;
                    state.pending = None;
                    self.inner.cv.notify_all();
                    eprintln!(
                        "[plugged-in-session] PIFS clipboard worker spawn failed for transfer {transfer_id}: {err}"
                    );
                }
            }
        }
    }

    fn cancel_transfer_and_wait(&self, transfer_id: u64, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.cancelled_transfers.insert(transfer_id);
        if state
            .pending
            .as_ref()
            .is_some_and(|queued| queued.transfer_id == transfer_id)
        {
            state.pending = None;
        }
        while state.in_flight_transfer == Some(transfer_id) {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            if remaining.is_zero() {
                break;
            }
            let (next, res) = self
                .inner
                .cv
                .wait_timeout(state, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state = next;
            if res.timed_out() && state.in_flight_transfer == Some(transfer_id) {
                break;
            }
        }
        state.in_flight_transfer != Some(transfer_id)
    }

    fn shutdown(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let (handle, finished) = {
            let mut worker_slot = self
                .worker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.closed = true;
            state.latest_gen = state.latest_gen.wrapping_add(1);
            state.pending = None;
            self.inner.cv.notify_all();
            let handle = worker_slot.take();
            drop(worker_slot);

            while state.in_flight_transfer.is_some() || state.worker_running {
                let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                    break;
                };
                if remaining.is_zero() {
                    break;
                }
                let (next, res) = self
                    .inner
                    .cv
                    .wait_timeout(state, remaining)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                state = next;
                if res.timed_out() && (state.in_flight_transfer.is_some() || state.worker_running) {
                    break;
                }
            }
            let finished = state.in_flight_transfer.is_none() && !state.worker_running;
            if finished {
                state.cancelled_transfers.clear();
            }
            (handle, finished)
        };
        if let Some(handle) = handle {
            if finished {
                let _ = handle.join();
            } else {
                eprintln!(
                    "[plugged-in-session] PIFS clipboard worker did not finish within {timeout:?}; proceeding with teardown"
                );
                drop(handle);
            }
        }
        finished
    }

    fn worker_loop(inner: Arc<ClipboardPublisherInner>) {
        struct WorkerRunningGuard {
            inner: Arc<ClipboardPublisherInner>,
        }
        impl Drop for WorkerRunningGuard {
            fn drop(&mut self) {
                let mut state = self
                    .inner
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                state.in_flight_transfer = None;
                state.worker_running = false;
                self.inner.cv.notify_all();
            }
        }

        let _exit_guard = WorkerRunningGuard {
            inner: Arc::clone(&inner),
        };

        loop {
            let item = {
                let mut state = inner
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                loop {
                    if let Some(queued) = state.pending.take() {
                        if state.closed
                            || state.cancelled_transfers.contains(&queued.transfer_id)
                            || queued.generation < state.latest_gen
                        {
                            continue;
                        }
                        state.in_flight_transfer = Some(queued.transfer_id);
                        break Some((queued.transfer_id, queued.paths));
                    }
                    if state.closed {
                        break None;
                    }
                    state = inner
                        .cv
                        .wait(state)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
            };

            let Some((transfer_id, paths)) = item else {
                break;
            };

            if let Err(err) = (inner.publish_fn)(&paths) {
                eprintln!(
                    "[plugged-in-session] PIFS transfer {transfer_id} clipboard publish failed: {err}"
                );
            }

            let mut state = inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.in_flight_transfer = None;
            inner.cv.notify_all();
            if state.closed && state.pending.is_none() {
                break;
            }
        }
    }
}

/// Session-owned production manager for incoming `PIFS` v1 eager drops and live lazy kernel
/// mounts (`LinuxFuseMount` on Linux, `MacLoopbackNfsMount` on macOS).
///
/// Guarantees:
/// - Acquires [`ActiveLazyMountGuard`] on `PinnedHostStats` ONLY after kernel mount succeeds.
/// - Immediately calls `remote_fs.revoke()` if mounting fails so the viewer learns at once.
/// - Captures only `Weak<Self>` in callbacks and watchers so aborted sessions never leak.
/// - Retains any mount whose unmount fails (along with its [`ActiveLazyMountGuard`]) inside
///   `failed_mounts` so `stats.active_lazy_mounts()` stays truthful until retry succeeds.
/// - On [`Self::teardown`] or [`Drop`], clears `stats`'s PIFS config, revokes all `remote_fs`
///   handles, unmounts every active mount within a bounded deadline, removes empty mount dirs,
///   and retries any retained failed mounts.
pub struct HostPifsManager {
    config: HostPifsManagerConfig,
    stats: Arc<PinnedHostStats>,
    inner: Arc<Mutex<HostPifsManagerInner>>,
    on_event: Mutex<Option<IncomingPifsEventCallback>>,
    clipboard: ClipboardPublisher,
}

impl fmt::Debug for HostPifsManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (eager_count, mount_count, failed_count, closed) = match self.inner.lock() {
            Ok(g) => (
                g.eager_drops.len(),
                g.mounts.len(),
                g.failed_mounts.len(),
                g.closed,
            ),
            Err(p) => {
                let g = p.into_inner();
                (
                    g.eager_drops.len(),
                    g.mounts.len(),
                    g.failed_mounts.len(),
                    g.closed,
                )
            }
        };
        f.debug_struct("HostPifsManager")
            .field("config", &self.config)
            .field("closed", &closed)
            .field("eager_drops", &eager_count)
            .field("mounts", &mount_count)
            .field("failed_mounts", &failed_count)
            .finish()
    }
}

impl HostPifsManager {
    /// Construct a new session-owned manager bound to `stats`.
    #[must_use]
    pub fn new(config: HostPifsManagerConfig, stats: Arc<PinnedHostStats>) -> Self {
        Self::new_with_clipboard_publisher(config, stats, platform_clipboard_publish_fn())
    }

    fn new_with_clipboard_publisher(
        config: HostPifsManagerConfig,
        stats: Arc<PinnedHostStats>,
        publish_fn: ClipboardPublishFn,
    ) -> Self {
        Self {
            config,
            stats,
            inner: Arc::new(Mutex::new(HostPifsManagerInner {
                closed: false,
                eager_drops: Vec::new(),
                mounts: Vec::new(),
                failed_mounts: Vec::new(),
            })),
            on_event: Mutex::new(None),
            clipboard: ClipboardPublisher::new(publish_fn),
        }
    }

    fn is_closed(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .closed
    }

    /// Construct a viewer-side [`PifsReceiverManager`] with its own isolated stats counter.
    #[must_use]
    pub fn new_viewer_receiver(config: PifsReceiverManagerConfig) -> Self {
        Self::new(config, Arc::new(PinnedHostStats::new()))
    }

    /// Register an event callback notified when eager drops finish, lazy mounts come up or
    /// tear down, or mount failures occur. Always invoked outside internal locks.
    pub fn set_event_callback(&self, cb: Arc<dyn Fn(IncomingPifsEvent) + Send + Sync>) {
        *self
            .on_event
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(cb);
    }

    /// Clear any registered [`IncomingPifsEvent`] callback.
    pub fn clear_event_callback(&self) {
        *self
            .on_event
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    /// Borrow the underlying [`PinnedHostStats`] tracking accepted/rejected/mounted counts.
    #[must_use]
    pub fn stats(&self) -> Arc<PinnedHostStats> {
        Arc::clone(&self.stats)
    }

    fn emit_event(&self, event: IncomingPifsEvent) {
        let cb = self
            .on_event
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(cb) = cb {
            cb(event);
        }
    }

    /// Build a [`HostPifsConfig`] wired to this manager with authoritative session policy.
    ///
    /// Captures only a `Weak<HostPifsManager>` so storing this config inside `PinnedHostStats`
    /// never forms a strong ownership cycle.
    #[must_use]
    pub fn host_pifs_config(
        self: &Arc<Self>,
        allow_input: bool,
        relay_in_use: bool,
    ) -> HostPifsConfig {
        let weak_mgr: Weak<Self> = Arc::downgrade(self);
        HostPifsConfig {
            staging_root: self.config.staging_root.clone(),
            max_quota_bytes: self.config.max_quota_bytes,
            mode_pref: self.config.mode_pref,
            allow_input,
            relay_in_use,
            rpc_timeout: self.config.rpc_timeout,
            allowed_capabilities: self.config.allowed_capabilities,
            on_drop: Some(Arc::new(move |outcome| {
                if let Some(mgr) = weak_mgr.upgrade() {
                    mgr.handle_outcome(outcome);
                } else if let IncomingPifsOutcome::Lazy { fs, .. } = outcome {
                    fs.revoke();
                }
            })),
        }
    }

    /// Number of eager drops recorded during this session.
    #[must_use]
    pub fn eager_drop_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .eager_drops
            .len()
    }

    /// Snapshot of all staged eager drops recorded during this session.
    #[must_use]
    pub fn eager_drops(&self) -> Vec<StagedFileDrop> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .eager_drops
            .clone()
    }

    /// Number of mounts retained after a failed unmount attempt.
    #[must_use]
    pub fn failed_unmount_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .failed_mounts
            .len()
    }

    /// Active mount point paths currently managed by this session.
    #[must_use]
    pub fn active_mount_points(&self) -> Vec<PathBuf> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .mounts
            .iter()
            .filter_map(|m| m.mount.as_ref().and_then(ActiveLazyMount::mount_point))
            .map(Path::to_path_buf)
            .collect()
    }

    /// Handle one completed eager drop or accepted lazy offer from `run_host_pifs_acceptor`.
    pub fn handle_outcome(self: &Arc<Self>, outcome: IncomingPifsOutcome) {
        match outcome {
            IncomingPifsOutcome::Eager(drop) => {
                let total_bytes: u64 = drop.files.iter().map(|f| f.size_bytes).sum();
                let paths = top_level_staged_paths(&drop);
                eprintln!(
                    "[plugged-in-session] PIFS eager drop {} staged {} entry(s) ({total_bytes} bytes) at {}",
                    drop.transfer_id,
                    drop.files.len(),
                    drop.staging_dir.display()
                );
                let transfer_id = drop.transfer_id;
                let event = IncomingPifsEvent::EagerReceived {
                    transfer_id,
                    files: drop.files.clone(),
                    total_bytes,
                };
                let reserved_gen = {
                    let mut inner = self
                        .inner
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let reserved_gen =
                        if self.config.publish_to_clipboard && !paths.is_empty() && !inner.closed {
                            self.clipboard.reserve_generation()
                        } else {
                            None
                        };
                    inner.eager_drops.push(drop);
                    reserved_gen
                };
                if let Some(reserved_gen) = reserved_gen {
                    self.clipboard
                        .enqueue_reserved(reserved_gen, transfer_id, paths);
                }
                self.emit_event(event);
            }
            IncomingPifsOutcome::Lazy {
                transfer_id, fs, ..
            } => {
                // Mount on a blocking thread so `fusermount3`/`mount_nfs` (and any synchronous
                // `readdir` for macOS clipboard URLs) never block or deadlock a Tokio worker.
                let rt_handle = tokio::runtime::Handle::try_current().ok();
                let weak_mgr = Arc::downgrade(self);
                let run_mount = move || {
                    let Some(mgr) = weak_mgr.upgrade() else {
                        fs.revoke();
                        return;
                    };
                    mgr.mount_lazy_blocking(transfer_id, fs, weak_mgr, rt_handle);
                };
                if tokio::runtime::Handle::try_current().is_ok() {
                    tokio::task::spawn_blocking(run_mount);
                } else {
                    let _ = std::thread::Builder::new()
                        .name(format!("pifs-mount-{transfer_id}"))
                        .spawn(run_mount);
                }
            }
        }
    }

    fn mount_lazy_blocking(
        &self,
        transfer_id: u64,
        remote_fs: Arc<PifsRemoteLazyFs>,
        weak_mgr: Weak<Self>,
        rt_handle: Option<tokio::runtime::Handle>,
    ) {
        // Fast abort if session already tore down before the worker started.
        if self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .closed
        {
            remote_fs.revoke();
            return;
        }

        let canonical_mount_root = match create_private_dir_recursive(&self.config.mount_root) {
            Ok(root) => root,
            Err(err) => {
                let msg = format!("failed creating mount root: {err}");
                eprintln!(
                    "[plugged-in-session] PIFS lazy mount {transfer_id} failed creating mount root {}: {err}",
                    self.config.mount_root.display()
                );
                remote_fs.notify_mount_failed(msg.clone(), true);
                remote_fs.revoke();
                self.emit_event(IncomingPifsEvent::Failed {
                    transfer_id,
                    error: msg,
                });
                return;
            }
        };
        let mount_dir = match create_exclusive_mount_dir(&canonical_mount_root, transfer_id) {
            Ok(dir) => dir,
            Err(err) => {
                let msg = format!("failed creating mount dir: {err}");
                eprintln!(
                    "[plugged-in-session] PIFS lazy mount {transfer_id} failed creating exclusive mount dir under {}: {err}",
                    canonical_mount_root.display()
                );
                remote_fs.notify_mount_failed(msg.clone(), true);
                remote_fs.revoke();
                self.emit_event(IncomingPifsEvent::Failed {
                    transfer_id,
                    error: msg,
                });
                return;
            }
        };

        let mount_res = mount_platform_lazy_fs(&mount_dir, Arc::clone(&remote_fs));
        let active_mount = match mount_res {
            Ok(m) => m,
            Err(err) => {
                eprintln!(
                    "[plugged-in-session] PIFS lazy mount {transfer_id} failed at {}: {err}",
                    mount_dir.display()
                );
                remote_fs.notify_mount_failed(err.clone(), true);
                remote_fs.revoke();
                let _ = fs::remove_dir(&mount_dir);
                self.emit_event(IncomingPifsEvent::Failed {
                    transfer_id,
                    error: err,
                });
                return;
            }
        };

        // Acquire the RAII stats guard ONLY after the kernel mount succeeded.
        let guard = ActiveLazyMountGuard::new(Arc::clone(&self.stats));
        #[cfg_attr(not(target_os = "macos"), allow(unused_variables))]
        let mount_point = active_mount
            .mount_point()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| mount_dir.clone());

        let (late_mount, clipboard_gen) = {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if inner.closed {
                (Some((active_mount, guard)), None)
            } else {
                let reserved_gen = if self.config.publish_to_clipboard {
                    self.clipboard.reserve_generation()
                } else {
                    None
                };
                inner.mounts.push(MountedLazySession {
                    transfer_id,
                    mount_dir: mount_dir.clone(),
                    remote_fs: Arc::clone(&remote_fs),
                    mount: Some(active_mount),
                    _guard: Some(guard),
                });
                (None, reserved_gen)
            }
        };

        if let Some((late_active_mount, late_guard)) = late_mount {
            // Session tore down while this mount was in flight: revoke and unmount.
            remote_fs.revoke();
            match late_active_mount.unmount() {
                Ok(()) => {
                    let _ = fs::remove_dir(&mount_dir);
                    drop(late_guard);
                }
                Err(boxed) => {
                    let (returned_mount, err) = *boxed;
                    eprintln!(
                        "[plugged-in-session] PIFS lazy mount {transfer_id} late unmount error at {}: {err}",
                        mount_point.display()
                    );
                    self.inner
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .failed_mounts
                        .push(MountedLazySession {
                            transfer_id,
                            mount_dir,
                            remote_fs,
                            mount: Some(returned_mount),
                            _guard: Some(late_guard),
                        });
                }
            }
        } else {
            // Post-mount acknowledgement: emit FileMountReady ONLY after the kernel mount
            // succeeded and was registered with this active session.
            remote_fs.notify_mount_ready(DEFAULT_MOUNT_LABEL.to_owned());
            self.emit_event(IncomingPifsEvent::LazyMounted {
                transfer_id,
                mount_dir: mount_point.clone(),
                mount_label: DEFAULT_MOUNT_LABEL.to_owned(),
            });
            if let Some(handle) = rt_handle {
                let watch_fs = Arc::clone(&remote_fs);
                let watch_mgr = weak_mgr;
                handle.spawn(async move {
                    watch_fs.wait_revoked().await;
                    let Some(mgr) = watch_mgr.upgrade() else {
                        return;
                    };
                    let target_fs = watch_fs;
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = mgr.unmount_matching(|s| Arc::ptr_eq(&s.remote_fs, &target_fs));
                    })
                    .await;
                });
            }
            if let Some(reserved_gen) = clipboard_gen
                && !self.is_closed()
                && !remote_fs.is_revoked()
            {
                match remote_fs.readdir(LAZY_FS_ROOT_HANDLE) {
                    Ok(entries) if !self.is_closed() && !remote_fs.is_revoked() => {
                        let paths = lazy_mount_top_level_paths(&mount_point, &entries);
                        if !paths.is_empty() {
                            self.clipboard
                                .enqueue_reserved(reserved_gen, transfer_id, paths);
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        eprintln!(
                            "[plugged-in-session] PIFS lazy mount {transfer_id} root readdir for clipboard failed: {err:?}"
                        );
                    }
                }
            }
        }
    }

    fn unmount_matching<P>(&self, mut predicate: P) -> Result<bool, String>
    where
        P: FnMut(&MountedLazySession) -> bool,
    {
        let mut session = {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(idx) = inner.mounts.iter().position(&mut predicate) {
                inner.mounts.swap_remove(idx)
            } else if let Some(idx) = inner.failed_mounts.iter().position(&mut predicate) {
                inner.failed_mounts.swap_remove(idx)
            } else {
                return Ok(false);
            }
        };

        session.remote_fs.revoke();
        if !self
            .clipboard
            .cancel_transfer_and_wait(session.transfer_id, PIFS_CLIPBOARD_SHUTDOWN_TIMEOUT)
        {
            eprintln!(
                "[plugged-in-session] PIFS lazy mount {} clipboard publish did not drain within {PIFS_CLIPBOARD_SHUTDOWN_TIMEOUT:?}; proceeding with unmount",
                session.transfer_id
            );
        }
        if let Some(mount) = session.mount.take() {
            match mount.unmount() {
                Ok(()) => {}
                Err(boxed) => {
                    let (returned_mount, err) = *boxed;
                    eprintln!(
                        "[plugged-in-session] PIFS lazy mount {} unmount error at {}: {err}",
                        session.transfer_id,
                        session.mount_dir.display()
                    );
                    session.mount = Some(returned_mount);
                    self.inner
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .failed_mounts
                        .push(session);
                    return Err(err);
                }
            }
        }
        let _ = fs::remove_dir(&session.mount_dir);
        let unmounted_id = session.transfer_id;
        // Dropping `session` drops `_guard`, decrementing `active_lazy_mounts`.
        drop(session);
        self.emit_event(IncomingPifsEvent::LazyUnmounted {
            transfer_id: unmounted_id,
        });
        Ok(true)
    }

    /// Explicitly revoke and unmount a single lazy mount by `transfer_id`.
    /// Returns `Ok(true)` if the mount was found and unmounted, `Ok(false)` if not present,
    /// or `Err(...)` if unmount failed (retaining ownership in `failed_mounts`).
    pub fn unmount_transfer(&self, transfer_id: u64) -> Result<bool, String> {
        self.unmount_matching(|s| s.transfer_id == transfer_id)
    }

    /// Retry unmounting all mounts previously retained in `failed_mounts`.
    /// Returns the number of mounts newly unmounted cleanly.
    pub fn retry_failed_unmounts(&self) -> usize {
        let failed = {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut inner.failed_mounts)
        };
        if failed.is_empty() {
            return 0;
        }
        for session in &failed {
            session.remote_fs.revoke();
        }
        let mut unmounted = 0usize;
        let mut unmounted_ids = Vec::new();
        let mut still_failed = Vec::new();
        for mut session in failed {
            if let Some(mount) = session.mount.take() {
                match mount.unmount() {
                    Ok(()) => {
                        let _ = fs::remove_dir(&session.mount_dir);
                        unmounted_ids.push(session.transfer_id);
                        unmounted += 1;
                    }
                    Err(boxed) => {
                        let (returned_mount, err) = *boxed;
                        eprintln!(
                            "[plugged-in-session] PIFS lazy mount {} retry unmount error at {}: {err}",
                            session.transfer_id,
                            session.mount_dir.display()
                        );
                        session.mount = Some(returned_mount);
                        still_failed.push(session);
                    }
                }
            } else {
                let _ = fs::remove_dir(&session.mount_dir);
                unmounted_ids.push(session.transfer_id);
                unmounted += 1;
            }
        }
        if !still_failed.is_empty() {
            self.inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .failed_mounts
                .extend(still_failed);
        }
        for transfer_id in unmounted_ids {
            self.emit_event(IncomingPifsEvent::LazyUnmounted { transfer_id });
        }
        unmounted
    }

    /// Clear `stats`'s PIFS config, revoke all active `remote_fs` handles, and cleanly unmount
    /// every active and previously-failed lazy mount. Idempotent and safe to call multiple times
    /// or from [`Drop`]. Failed unmounts remain tracked in `failed_mounts` with their
    /// [`ActiveLazyMountGuard`] intact so `active_lazy_mounts()` stays truthful.
    pub fn teardown(&self) {
        self.stats.clear_pifs_config();
        let sessions = {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            inner.closed = true;
            let mut all = std::mem::take(&mut inner.mounts);
            all.extend(std::mem::take(&mut inner.failed_mounts));
            all
        };
        // Revoke all streams first so any blocked kernel reader or root readdir unblocks at once.
        for session in &sessions {
            session.remote_fs.revoke();
        }
        // Close the clipboard queue and wait for any in-flight publish before unmounting.
        self.clipboard.shutdown(PIFS_CLIPBOARD_SHUTDOWN_TIMEOUT);
        if sessions.is_empty() {
            return;
        }
        let mut still_failed = Vec::new();
        let mut unmounted_ids = Vec::new();
        for mut session in sessions {
            if let Some(mount) = session.mount.take() {
                match mount.unmount() {
                    Ok(()) => {
                        let _ = fs::remove_dir(&session.mount_dir);
                        unmounted_ids.push(session.transfer_id);
                        // Dropping `session` drops `_guard`, decrementing `active_lazy_mounts`.
                    }
                    Err(boxed) => {
                        let (returned_mount, err) = *boxed;
                        eprintln!(
                            "[plugged-in-session] PIFS lazy mount {} unmount error at {}: {err}",
                            session.transfer_id,
                            session.mount_dir.display()
                        );
                        session.mount = Some(returned_mount);
                        still_failed.push(session);
                    }
                }
            } else {
                let _ = fs::remove_dir(&session.mount_dir);
                unmounted_ids.push(session.transfer_id);
            }
        }
        if !still_failed.is_empty() {
            self.inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .failed_mounts
                .extend(still_failed);
        }
        for transfer_id in unmounted_ids {
            self.emit_event(IncomingPifsEvent::LazyUnmounted { transfer_id });
        }
    }
}

impl Drop for HostPifsManager {
    fn drop(&mut self) {
        self.teardown();
    }
}

fn create_private_dir_recursive(path: &Path) -> Result<PathBuf, PifsError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(PifsError::SymlinkRejected(path.to_path_buf()));
        }
        if !meta.is_dir() {
            return Err(PifsError::SpecialFileRejected(path.to_path_buf()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
        }
        return Ok(fs::canonicalize(path)?);
    }

    // Walk up to the deepest already-existing ancestor directory and canonicalise it so
    // OS root symlinks (e.g. macOS `/var -> /private/var`, `/tmp -> /private/tmp`, Linux
    // `/var/run -> /run`) resolve cleanly without touching system directory permissions.
    let mut missing: Vec<std::ffi::OsString> = Vec::new();
    let mut ancestor = path;
    loop {
        if let Ok(meta) = fs::metadata(ancestor) {
            if !meta.is_dir() {
                return Err(PifsError::SpecialFileRejected(ancestor.to_path_buf()));
            }
            break;
        }
        let Some(name) = ancestor.file_name() else {
            return Err(PifsError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("no existing parent directory for {}", path.display()),
            )));
        };
        missing.push(name.to_os_string());
        ancestor = match ancestor.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
    }

    let mut cur = fs::canonicalize(ancestor)?;
    for seg in missing.into_iter().rev() {
        cur.push(seg);
        create_private_dir(&cur)?;
    }
    Ok(cur)
}

fn mount_platform_lazy_fs(
    mount_dir: &Path,
    remote_fs: Arc<PifsRemoteLazyFs>,
) -> Result<ActiveLazyMount, String> {
    #[cfg(target_os = "linux")]
    {
        let cfg = plugged_in_platform::linux::fuse_mount::LinuxFuseMountConfig::new(mount_dir);
        let mount = plugged_in_platform::linux::fuse_mount::LinuxFuseMount::mount(cfg, remote_fs)?;
        Ok(ActiveLazyMount::LinuxFuse(mount))
    }
    #[cfg(target_os = "macos")]
    {
        let mount = plugged_in_platform::macos::drag_drop::MacLoopbackNfsMount::mount(
            mount_dir.to_path_buf(),
            remote_fs,
        )?;
        Ok(ActiveLazyMount::MacNfs(mount))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (mount_dir, remote_fs);
        Err("lazy kernel mounts are only supported on Linux and macOS".to_string())
    }
}

// ---------------------------------------------------------------------------
// Local safe filesystem helpers (`0o700` dirs, `0o600` files, no symlinks)
// ---------------------------------------------------------------------------

fn create_private_dir(path: &Path) -> Result<(), PifsError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(PifsError::SymlinkRejected(path.to_path_buf()));
        }
        if !meta.is_dir() {
            return Err(PifsError::SpecialFileRejected(path.to_path_buf()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
        }
        return Ok(());
    }
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    Ok(())
}

fn create_private_dir_all(root: &Path, rel_dir: &Path) -> Result<PathBuf, PifsError> {
    let mut cur = root.to_path_buf();
    for comp in rel_dir.components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                create_private_dir(&cur)?;
            }
            _ => return Err(PifsError::Rejected(FileRejectReason::UnsafePath)),
        }
    }
    Ok(cur)
}

fn verify_inside_root(canonical_root: &Path, candidate_parent: &Path) -> Result<(), PifsError> {
    let canon_parent = fs::canonicalize(candidate_parent)?;
    if !canon_parent.starts_with(canonical_root) {
        return Err(PifsError::Rejected(FileRejectReason::UnsafePath));
    }
    Ok(())
}

fn create_private_temp_file(path: &Path) -> Result<File, PifsError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(PifsError::SymlinkRejected(path.to_path_buf()));
        }
        let _ = fs::remove_file(path);
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    Ok(opts.open(path)?)
}

fn verify_regular_no_symlink(path: &Path) -> Result<fs::Metadata, PifsError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(PifsError::SymlinkRejected(path.to_path_buf()));
    }
    if !meta.is_file() {
        return Err(PifsError::SpecialFileRejected(path.to_path_buf()));
    }
    Ok(meta)
}

fn sanitize_utf8_reason(reason: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in reason.chars().filter(|c| !c.is_control()) {
        if out.len() + ch.len_utf8() > max_bytes {
            break;
        }
        out.push(ch);
    }
    out
}

fn sanitize_mount_label(label: &str) -> String {
    let mut out = String::new();
    for ch in label
        .trim()
        .chars()
        .filter(|c| !c.is_control() && *c != '/' && *c != '\\')
    {
        if out.len() + ch.len_utf8() > PIFS_MAX_MOUNT_LABEL_BYTES {
            break;
        }
        out.push(ch);
    }
    if is_valid_mount_label(&out) {
        out
    } else {
        DEFAULT_MOUNT_LABEL.to_owned()
    }
}

fn sanitize_cancel_reason(reason: &str) -> String {
    sanitize_utf8_reason(reason, 256)
}

async fn send_reject_and_finish(tx: &mut PifsSender, transfer_id: u64, reason: FileRejectReason) {
    let _ = tx
        .send(&PifsMessage::FileReject(FileReject {
            transfer_id,
            reason,
        }))
        .await;
    let _ = tx.finish();
}

async fn send_cancel_and_reset(tx: &mut PifsSender, transfer_id: u64, reason: &str) {
    let _ = tokio::time::timeout(
        PIFS_CANCEL_SEND_TIMEOUT,
        tx.send(&PifsMessage::FileCancel(FileCancel {
            transfer_id,
            reason: sanitize_cancel_reason(reason),
        })),
    )
    .await;
    tx.cancel();
}

async fn wait_revoked(rx: &mut Option<watch::Receiver<bool>>) {
    match rx.as_mut() {
        Some(r) => {
            while !*r.borrow_and_update() {
                if r.changed().await.is_err() {
                    return;
                }
            }
        }
        None => std::future::pending::<()>().await,
    }
}

fn is_revoked_now(rx: &Option<watch::Receiver<bool>>) -> bool {
    rx.as_ref()
        .is_some_and(|r| *r.borrow() || r.has_changed().is_err())
}

fn intersect_pifs_capabilities(
    a: Option<PifsCapabilities>,
    b: Option<PifsCapabilities>,
) -> Option<PifsCapabilities> {
    match (a, b) {
        (Some(x), Some(y)) => Some(PifsCapabilities {
            eager: x.eager && y.eager,
            lazy_mount: x.lazy_mount && y.lazy_mount,
        }),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

fn resolve_receiver_mode(
    mode_pref: TransferMode,
    offer_lazy_supported: bool,
    allowed_caps: Option<PifsCapabilities>,
) -> Result<TransferMode, FileRejectReason> {
    let mut selected = if mode_pref == TransferMode::LazyMount && !offer_lazy_supported {
        TransferMode::EagerStream
    } else {
        mode_pref
    };
    if let Some(caps) = allowed_caps {
        if caps.is_empty() {
            return Err(FileRejectReason::Unsupported);
        }
        match selected {
            TransferMode::LazyMount if !caps.lazy_mount => {
                if caps.eager {
                    selected = TransferMode::EagerStream;
                } else {
                    return Err(FileRejectReason::Unsupported);
                }
            }
            TransferMode::EagerStream if !caps.eager => {
                if mode_pref == TransferMode::LazyMount && !offer_lazy_supported {
                    return Err(FileRejectReason::Unsupported);
                }
                if caps.lazy_mount && offer_lazy_supported {
                    selected = TransferMode::LazyMount;
                } else {
                    return Err(FileRejectReason::Unsupported);
                }
            }
            _ => {}
        }
    }
    Ok(selected)
}

/// RAII guard guaranteeing an in-flight `LazyOfferHandle` is revoked if its owning future is
/// dropped, cancelled, or panics before ownership transfers to the caller/registry.
struct RevokeOnDrop(Option<LazyOfferHandle>);

impl RevokeOnDrop {
    const fn new(handle: LazyOfferHandle) -> Self {
        Self(Some(handle))
    }

    fn as_ref(&self) -> &LazyOfferHandle {
        self.0
            .as_ref()
            .expect("LazyOfferHandle still owned by RevokeOnDrop")
    }

    fn take(&mut self) -> LazyOfferHandle {
        self.0
            .take()
            .expect("LazyOfferHandle already taken from RevokeOnDrop")
    }
}

impl Drop for RevokeOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.revoke();
        }
    }
}

// ---------------------------------------------------------------------------
// Sender (viewer) side: Rung 1 eager stream + Rung 2 lazy server loop
// ---------------------------------------------------------------------------

/// Open a `PIFS` channel on `session`, enforce `policy`, send `catalog`'s offer, wait up to
/// a single shared `offer_timeout` deadline across `open_pifs`, `send(FileOffer)`, and
/// `FileAccept`/`FileReject`, and either:
/// - complete a Rung 1 eager transfer and return [`ClientPifsResult::EagerCompleted`], or
/// - spawn the Rung 2 lazy range-read server on a background task and immediately return
///   [`ClientPifsResult::LazyMountActive`] with a [`LazyOfferHandle`].
pub async fn send_file_offer(
    session: &PeerSession,
    catalog: &PifsOfferCatalog,
    policy: PifsPolicy,
    offer_timeout: Duration,
    cancel_rx: Option<watch::Receiver<bool>>,
) -> Result<ClientPifsResult, PifsError> {
    let config = ClientPifsConfig {
        offer_timeout,
        ..ClientPifsConfig::default()
    };
    send_file_offer_with_config_policy_and_caps(
        session,
        catalog,
        catalog.offer.transfer_id,
        policy,
        config,
        PifsPacingPolicy::Auto,
        PifsDirection::ViewerToHost,
        None,
        cancel_rx,
        None,
    )
    .await
}

/// Same as [`send_file_offer`], with explicit [`ClientPifsConfig`] chunk pacing and optional
/// throttled [`PifsTransferProgress`] reporting.
pub async fn send_file_offer_with_config(
    session: &PeerSession,
    catalog: &PifsOfferCatalog,
    policy: PifsPolicy,
    config: ClientPifsConfig,
    direction: PifsDirection,
    cancel_rx: Option<watch::Receiver<bool>>,
    progress_tx: Option<watch::Sender<PifsTransferProgress>>,
) -> Result<ClientPifsResult, PifsError> {
    send_file_offer_with_config_and_caps(
        session,
        catalog,
        catalog.offer.transfer_id,
        policy,
        config,
        direction,
        None,
        cancel_rx,
        progress_tx,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn send_file_offer_with_config_and_caps(
    session: &PeerSession,
    catalog: &PifsOfferCatalog,
    public_transfer_id: u64,
    policy: PifsPolicy,
    config: ClientPifsConfig,
    direction: PifsDirection,
    allowed_caps: Option<PifsCapabilities>,
    cancel_rx: Option<watch::Receiver<bool>>,
    progress_tx: Option<watch::Sender<PifsTransferProgress>>,
) -> Result<ClientPifsResult, PifsError> {
    send_file_offer_with_config_policy_and_caps(
        session,
        catalog,
        public_transfer_id,
        policy,
        config,
        PifsPacingPolicy::Explicit(config.pacing),
        direction,
        allowed_caps,
        cancel_rx,
        progress_tx,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn send_file_offer_with_config_policy_and_caps(
    session: &PeerSession,
    catalog: &PifsOfferCatalog,
    public_transfer_id: u64,
    policy: PifsPolicy,
    config: ClientPifsConfig,
    pacing_policy: PifsPacingPolicy,
    direction: PifsDirection,
    allowed_caps: Option<PifsCapabilities>,
    mut cancel_rx: Option<watch::Receiver<bool>>,
    progress_tx: Option<watch::Sender<PifsTransferProgress>>,
) -> Result<ClientPifsResult, PifsError> {
    policy
        .evaluate(catalog.total_bytes())
        .map_err(PifsError::Rejected)?;
    if let Some(caps) = allowed_caps {
        if caps.is_empty() {
            return Err(PifsError::Rejected(FileRejectReason::Unsupported));
        }
        if !catalog.offer.lazy_supported && !caps.eager {
            return Err(PifsError::Rejected(FileRejectReason::Unsupported));
        }
    }
    if is_revoked_now(&cancel_rx) {
        return Err(PifsError::Revoked);
    }
    let deadline = tokio::time::Instant::now() + config.offer_timeout;
    let channel = tokio::select! {
        biased;
        () = wait_revoked(&mut cancel_rx) => {
            return Err(PifsError::Revoked);
        }
        res = tokio::time::timeout_at(deadline, session.open_pifs_channel()) => {
            match res {
                Err(_) => {
                    return Err(PifsError::Timeout(
                        "timed out opening PIFS channel".into(),
                    ));
                }
                Ok(inner) => inner?,
            }
        }
    };
    let effective_pacing = resolve_eager_pacing(pacing_policy, session);
    send_file_offer_on_channel_until(
        channel,
        catalog,
        public_transfer_id,
        policy,
        deadline,
        effective_pacing,
        direction,
        allowed_caps,
        cancel_rx,
        progress_tx,
    )
    .await
}

/// Convenience wrapper for eager-only offers on `session` using [`PIFS_DEFAULT_OFFER_TIMEOUT`].
///
/// For offers where the host may select [`TransferMode::LazyMount`], use [`send_file_offer`] so
/// acceptance / active serving is cleanly separated from terminal closure.
pub async fn send_file_offer_eager(
    session: &PeerSession,
    catalog: &PifsOfferCatalog,
    policy: PifsPolicy,
    cancel_rx: Option<watch::Receiver<bool>>,
) -> Result<TransferMode, PifsError> {
    match send_file_offer(
        session,
        catalog,
        policy,
        PIFS_DEFAULT_OFFER_TIMEOUT,
        cancel_rx,
    )
    .await?
    {
        ClientPifsResult::EagerCompleted { .. } => Ok(TransferMode::EagerStream),
        ClientPifsResult::LazyMountActive { handle, .. } => {
            handle.revoke();
            Err(PifsError::Protocol(
                "host selected LazyMount; use send_file_offer to manage active lazy mounts".into(),
            ))
        }
    }
}

/// Run the sender half of a `PIFS` offer over an already-opened [`PifsChannel`].
/// Initiate a `PIFS` offer, and when the host accepts `LazyMount`, wait up to
/// `mount_ack_timeout` for `FileMountReady` / `FileMountFailed`.
///
/// - `Mounted { mount_label }` -> returns `Ok((LazyMountActive, true, Some(mount_label)))`.
/// - Timeout (N-1 host that never sends `FileMountReady`) -> returns
///   `Ok((LazyMountActive, false, None))`.
/// - `MountFailed { fallback_eager: true, .. }` -> automatically retries on a fresh `PIFS`
///   stream with `lazy_supported = false` (Rung 1 `EagerStream`).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn send_file_offer_with_mount_ack(
    session: &PeerSession,
    catalog: &PifsOfferCatalog,
    policy: PifsPolicy,
    offer_timeout: Duration,
    mount_ack_timeout: Duration,
    cancel_rx: Option<watch::Receiver<bool>>,
) -> Result<(ClientPifsResult, bool, Option<String>), PifsError> {
    let config = ClientPifsConfig {
        offer_timeout,
        mount_ack_timeout,
        ..ClientPifsConfig::default()
    };
    send_file_offer_with_mount_ack_paced_policy(
        session,
        catalog,
        catalog.offer.transfer_id,
        policy,
        config,
        PifsPacingPolicy::Auto,
        PifsDirection::ViewerToHost,
        None,
        cancel_rx,
        None,
    )
    .await
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn send_file_offer_with_mount_ack_paced(
    session: &PeerSession,
    catalog: &PifsOfferCatalog,
    public_transfer_id: u64,
    policy: PifsPolicy,
    config: ClientPifsConfig,
    direction: PifsDirection,
    allowed_caps: Option<PifsCapabilities>,
    cancel_rx: Option<watch::Receiver<bool>>,
    progress_tx: Option<watch::Sender<PifsTransferProgress>>,
) -> Result<(ClientPifsResult, bool, Option<String>), PifsError> {
    send_file_offer_with_mount_ack_paced_policy(
        session,
        catalog,
        public_transfer_id,
        policy,
        config,
        PifsPacingPolicy::Explicit(config.pacing),
        direction,
        allowed_caps,
        cancel_rx,
        progress_tx,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn send_file_offer_with_mount_ack_paced_policy(
    session: &PeerSession,
    catalog: &PifsOfferCatalog,
    public_transfer_id: u64,
    policy: PifsPolicy,
    config: ClientPifsConfig,
    pacing_policy: PifsPacingPolicy,
    direction: PifsDirection,
    allowed_caps: Option<PifsCapabilities>,
    mut cancel_rx: Option<watch::Receiver<bool>>,
    progress_tx: Option<watch::Sender<PifsTransferProgress>>,
) -> Result<(ClientPifsResult, bool, Option<String>), PifsError> {
    let res = send_file_offer_with_config_policy_and_caps(
        session,
        catalog,
        public_transfer_id,
        policy,
        config,
        pacing_policy,
        direction,
        allowed_caps,
        cancel_rx.clone(),
        progress_tx.clone(),
    )
    .await?;
    let ClientPifsResult::LazyMountActive {
        transfer_id,
        total_entries,
        total_bytes,
        handle,
    } = res
    else {
        return Ok((res, false, None));
    };

    let mut handle_guard = RevokeOnDrop::new(handle);
    let wait_res = tokio::select! {
        biased;
        () = wait_revoked(&mut cancel_rx) => {
            return Err(PifsError::Revoked);
        }
        state = tokio::time::timeout(
            config.mount_ack_timeout,
            handle_guard.as_ref().wait_mount_ready(),
        ) => state,
    };

    match wait_res {
        Ok(LazyMountState::Mounted { mount_label }) => Ok((
            ClientPifsResult::LazyMountActive {
                transfer_id,
                total_entries,
                total_bytes,
                handle: handle_guard.take(),
            },
            true,
            Some(mount_label),
        )),
        Err(_) | Ok(LazyMountState::PendingMount) => Ok((
            ClientPifsResult::LazyMountActive {
                transfer_id,
                total_entries,
                total_bytes,
                handle: handle_guard.take(),
            },
            false,
            None,
        )),
        Ok(LazyMountState::MountFailed {
            reason,
            fallback_eager: false,
        }) => Err(PifsError::Cancelled(reason)),
        Ok(LazyMountState::MountFailed {
            reason,
            fallback_eager: true,
        }) => {
            let handle = handle_guard.take();
            handle.revoke();
            let _ = tokio::time::timeout(Duration::from_millis(200), handle.wait_closed()).await;
            if matches!(allowed_caps, Some(caps) if !caps.eager) {
                eprintln!(
                    "[plugged-in-session] PIFS lazy mount {transfer_id} failed on host ({reason}); eager fallback disallowed by negotiated capabilities"
                );
                return Err(PifsError::Rejected(FileRejectReason::Unsupported));
            }
            eprintln!(
                "[plugged-in-session] PIFS lazy mount {transfer_id} failed on host ({reason}); falling back to eager transfer"
            );
            let eager_catalog = catalog.for_eager_fallback();
            let eager_res = send_file_offer_with_config_policy_and_caps(
                session,
                &eager_catalog,
                public_transfer_id,
                policy,
                config,
                pacing_policy,
                direction,
                allowed_caps,
                cancel_rx,
                progress_tx,
            )
            .await?;
            Ok((eager_res, false, None))
        }
    }
}

pub async fn send_file_offer_on_channel(
    channel: PifsChannel,
    catalog: &PifsOfferCatalog,
    policy: PifsPolicy,
    offer_timeout: Duration,
    cancel_rx: Option<watch::Receiver<bool>>,
) -> Result<ClientPifsResult, PifsError> {
    let deadline = tokio::time::Instant::now() + offer_timeout;
    send_file_offer_on_channel_until(
        channel,
        catalog,
        catalog.offer.transfer_id,
        policy,
        deadline,
        PifsPacingConfig::default(),
        PifsDirection::ViewerToHost,
        None,
        cancel_rx,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn send_file_offer_on_channel_until(
    channel: PifsChannel,
    catalog: &PifsOfferCatalog,
    public_transfer_id: u64,
    policy: PifsPolicy,
    deadline: tokio::time::Instant,
    pacing: PifsPacingConfig,
    direction: PifsDirection,
    allowed_caps: Option<PifsCapabilities>,
    mut cancel_rx: Option<watch::Receiver<bool>>,
    progress_tx: Option<watch::Sender<PifsTransferProgress>>,
) -> Result<ClientPifsResult, PifsError> {
    policy
        .evaluate(catalog.total_bytes())
        .map_err(PifsError::Rejected)?;
    if let Some(caps) = allowed_caps {
        if caps.is_empty() {
            return Err(PifsError::Rejected(FileRejectReason::Unsupported));
        }
        if !catalog.offer.lazy_supported && !caps.eager {
            return Err(PifsError::Rejected(FileRejectReason::Unsupported));
        }
    }
    if is_revoked_now(&cancel_rx) {
        return Err(PifsError::Revoked);
    }

    let (mut tx, mut rx) = channel.split();
    let wire_transfer_id = catalog.offer.transfer_id;
    let total_entries = catalog.offer.entries.len();
    let total_bytes = catalog.total_bytes;

    let offer_msg = PifsMessage::FileOffer(catalog.offer.clone());
    tokio::select! {
        biased;
        () = wait_revoked(&mut cancel_rx) => {
            tx.cancel();
            rx.cancel();
            return Err(PifsError::Revoked);
        }
        res = tokio::time::timeout_at(deadline, tx.send(&offer_msg)) => {
            match res {
                Err(_) => {
                    tx.cancel();
                    rx.cancel();
                    return Err(PifsError::Timeout("timed out sending FileOffer".into()));
                }
                Ok(inner) => inner?,
            }
        }
    }

    let accept = tokio::select! {
        biased;
        () = wait_revoked(&mut cancel_rx) => {
            send_cancel_and_reset(&mut tx, wire_transfer_id, "revoked").await;
            return Err(PifsError::Revoked);
        }
        res = tokio::time::timeout_at(deadline, rx.recv()) => {
            match res {
                Err(_) => {
                    tx.cancel();
                    rx.cancel();
                    return Err(PifsError::Timeout(
                        "timed out waiting for FileAccept/FileReject".into(),
                    ));
                }
                Ok(inner) => match inner? {
                    Some(PifsMessage::FileAccept(acc)) if acc.transfer_id == wire_transfer_id => acc,
                    Some(PifsMessage::FileReject(rej)) => {
                        let _ = tx.finish();
                        return Err(PifsError::Rejected(rej.reason));
                    }
                    Some(PifsMessage::FileCancel(c)) => {
                        tx.cancel();
                        return Err(PifsError::Cancelled(c.reason));
                    }
                    Some(other) => {
                        tx.cancel();
                        return Err(PifsError::Protocol(format!(
                            "expected FileAccept/FileReject, got {other:?}"
                        )));
                    }
                    None => return Err(PifsError::Cancelled("peer closed PIFS stream".into())),
                }
            }
        }
    };

    if let Some(caps) = allowed_caps {
        let mode_allowed = match accept.mode {
            TransferMode::EagerStream => caps.eager,
            TransferMode::LazyMount => caps.lazy_mount,
        };
        if !mode_allowed {
            send_cancel_and_reset(
                &mut tx,
                wire_transfer_id,
                "accepted mode disallowed by negotiated capabilities",
            )
            .await;
            return Err(PifsError::Rejected(FileRejectReason::Unsupported));
        }
    }

    match accept.mode {
        TransferMode::EagerStream => {
            stream_eager_catalog(
                &mut tx,
                &mut rx,
                catalog,
                public_transfer_id,
                pacing,
                direction,
                &mut cancel_rx,
                progress_tx.as_ref(),
            )
            .await?;
            Ok(ClientPifsResult::EagerCompleted {
                transfer_id: public_transfer_id,
                total_entries,
                total_bytes,
            })
        }
        TransferMode::LazyMount => {
            if !catalog.offer.lazy_supported {
                send_cancel_and_reset(&mut tx, wire_transfer_id, "lazy mount unsupported").await;
                return Err(PifsError::Rejected(FileRejectReason::Unsupported));
            }
            let (revoke_tx, revoke_rx) = watch::channel(false);
            let (closed_tx, closed_rx) = oneshot::channel();
            let (closed_watch_tx, closed_watch) = watch::channel(false);
            let (mount_state_tx, mount_state_rx) = watch::channel(LazyMountState::PendingMount);
            let bg_catalog = catalog.clone();
            let bg_cancel = cancel_rx;
            let bg_revoke_rx = revoke_rx;
            tokio::spawn(async move {
                let closure = serve_lazy_catalog_managed(
                    tx,
                    rx,
                    &bg_catalog,
                    Some(bg_revoke_rx),
                    bg_cancel,
                    Some(mount_state_tx),
                )
                .await;
                let _ = closed_watch_tx.send(true);
                let _ = closed_tx.send(closure);
            });
            Ok(ClientPifsResult::LazyMountActive {
                transfer_id: public_transfer_id,
                total_entries,
                total_bytes,
                handle: LazyOfferHandle {
                    transfer_id: public_transfer_id,
                    revoke_tx,
                    closed_rx,
                    closed_watch,
                    mount_state_rx,
                },
            })
        }
    }
}

struct ProgressTracker<'a> {
    tx: Option<&'a watch::Sender<PifsTransferProgress>>,
    transfer_id: u64,
    direction: PifsDirection,
    total_files: u32,
    total_bytes: u64,
    started_at: Instant,
    last_emit: Instant,
    files_completed: u32,
    bytes_transferred: u64,
}

impl<'a> ProgressTracker<'a> {
    fn new(
        tx: Option<&'a watch::Sender<PifsTransferProgress>>,
        transfer_id: u64,
        direction: PifsDirection,
        total_files: u32,
        total_bytes: u64,
    ) -> Self {
        let now = Instant::now();
        Self {
            tx,
            transfer_id,
            direction,
            total_files,
            total_bytes,
            started_at: now,
            last_emit: now,
            files_completed: 0,
            bytes_transferred: 0,
        }
    }

    fn emit(&mut self) {
        let Some(tx) = self.tx else {
            return;
        };
        let elapsed_us = self.started_at.elapsed().as_micros() as u64;
        let bytes_per_sec = self
            .bytes_transferred
            .saturating_mul(1_000_000)
            .checked_div(elapsed_us.max(1))
            .unwrap_or(0);
        let _ = tx.send(PifsTransferProgress {
            transfer_id: self.transfer_id,
            direction: self.direction,
            files_completed: self.files_completed,
            total_files: self.total_files,
            bytes_transferred: self.bytes_transferred,
            total_bytes: self.total_bytes,
            bytes_per_sec,
        });
        self.last_emit = Instant::now();
    }

    fn record_bytes(&mut self, n: u64) {
        self.bytes_transferred = self.bytes_transferred.saturating_add(n);
        if self.last_emit.elapsed() >= PIFS_DEFAULT_PROGRESS_INTERVAL
            || self.bytes_transferred >= self.total_bytes
        {
            self.emit();
        }
    }

    fn record_file_complete(&mut self) {
        self.files_completed = self.files_completed.saturating_add(1);
        self.emit();
    }
}

#[allow(clippy::too_many_arguments)]
async fn stream_eager_catalog(
    tx: &mut PifsSender,
    rx: &mut PifsReceiver,
    catalog: &PifsOfferCatalog,
    public_transfer_id: u64,
    pacing: PifsPacingConfig,
    direction: PifsDirection,
    cancel_rx: &mut Option<watch::Receiver<bool>>,
    progress_tx: Option<&watch::Sender<PifsTransferProgress>>,
) -> Result<(), PifsError> {
    let transfer_id = catalog.offer.transfer_id;
    let mut pacer = PifsChunkPacer::new(pacing);
    let chunk_cap = pacer.chunk_bytes();
    let mut chunk_buf = vec![0u8; chunk_cap];
    let total_files = u32::try_from(catalog.offer.entries.iter().filter(|e| !e.is_dir).count())
        .unwrap_or(u32::MAX);
    let mut progress = ProgressTracker::new(
        progress_tx,
        public_transfer_id,
        direction,
        total_files,
        catalog.total_bytes,
    );
    progress.emit();

    for entry in &catalog.offer.entries {
        if entry.is_dir {
            continue;
        }
        let path = catalog
            .handles
            .get(&entry.handle)
            .ok_or(PifsError::InvalidHandle(entry.handle))?
            .clone();

        // H3: perform symlink check and open off the async (potentially current_thread) runtime.
        let open_res =
            tokio::task::spawn_blocking(move || -> Result<(File, fs::Metadata), PifsError> {
                let meta = verify_regular_no_symlink(&path)?;
                let file = open_regular_nofollow(&path)?;
                let fmeta = file.metadata()?;
                if !fmeta.is_file() {
                    return Err(PifsError::SpecialFileRejected(path));
                }
                Ok((file, meta.min_len_meta(fmeta)))
            })
            .await
            .map_err(|e| PifsError::Io(std::io::Error::other(e.to_string())))?;

        let (mut file, meta) = match open_res {
            Ok(pair) => pair,
            Err(err) => {
                send_cancel_and_reset(tx, transfer_id, "source file changed or rejected").await;
                return Err(err);
            }
        };

        let target_len = entry.size_bytes.min(meta.len());
        let mut offset: u64 = 0;
        if target_len == 0 {
            send_checked_or_cancel(
                tx,
                rx,
                transfer_id,
                cancel_rx,
                &PifsMessage::FileChunk(FileChunk {
                    transfer_id,
                    handle: entry.handle,
                    offset: 0,
                    data: Vec::new(),
                    eof: true,
                }),
            )
            .await?;
        } else {
            while offset < target_len {
                let to_read = (target_len - offset).min(chunk_cap as u64) as usize;
                let (returned_file, returned_buf, read_res) =
                    tokio::task::spawn_blocking(move || {
                        let res = file.read(&mut chunk_buf[..to_read]);
                        (file, chunk_buf, res)
                    })
                    .await
                    .map_err(|e| PifsError::Io(std::io::Error::other(e.to_string())))?;
                file = returned_file;
                chunk_buf = returned_buf;
                let n = read_res?;
                if n == 0 {
                    break;
                }
                if let Err(err) = pacer.wait_before_send(n, cancel_rx, rx).await {
                    match err {
                        PifsError::Revoked => {
                            send_cancel_and_reset(tx, transfer_id, "revoked").await;
                            rx.cancel();
                        }
                        PifsError::Cancelled(_) | PifsError::Rejected(_) => {
                            tx.cancel();
                        }
                        _ => {}
                    }
                    return Err(err);
                }
                let next_offset = offset + n as u64;
                let eof = next_offset >= target_len;
                send_checked_or_cancel(
                    tx,
                    rx,
                    transfer_id,
                    cancel_rx,
                    &PifsMessage::FileChunk(FileChunk {
                        transfer_id,
                        handle: entry.handle,
                        offset,
                        data: chunk_buf[..n].to_vec(),
                        eof,
                    }),
                )
                .await?;
                offset = next_offset;
                progress.record_bytes(n as u64);
            }
        }

        if offset != entry.size_bytes {
            send_cancel_and_reset(tx, transfer_id, "source file truncated during send").await;
            return Err(PifsError::SizeMismatch {
                handle: entry.handle,
                expected: entry.size_bytes,
                actual: offset,
            });
        }

        // `blake3` is not a dependency of `plugged-in-session` (only `sha2` is present),
        // so `blake3_hex` stays `None` rather than mislabelling a SHA-256 digest as BLAKE3.
        send_checked_or_cancel(
            tx,
            rx,
            transfer_id,
            cancel_rx,
            &PifsMessage::FileComplete(FileComplete {
                transfer_id,
                handle: entry.handle,
                total_bytes: offset,
                blake3_hex: None,
            }),
        )
        .await?;
        progress.record_file_complete();
    }

    tx.finish()?;

    // Drain until host closes cleanly or cancels so the caller knows staging completed.
    loop {
        tokio::select! {
            biased;
            () = wait_revoked(cancel_rx) => {
                rx.cancel();
                return Err(PifsError::Revoked);
            }
            res = rx.recv() => {
                match res {
                    Ok(None) => return Ok(()),
                    Ok(Some(PifsMessage::FileCancel(c))) => {
                        return Err(PifsError::Cancelled(c.reason));
                    }
                    Ok(Some(PifsMessage::FileReject(r))) => {
                        return Err(PifsError::Rejected(r.reason));
                    }
                    Ok(Some(_)) => {}
                    Err(e) => return Err(PifsError::Transport(e)),
                }
            }
        }
    }
}

trait MetadataExtLen {
    fn min_len_meta(self, other: Self) -> Self;
}

impl MetadataExtLen for fs::Metadata {
    fn min_len_meta(self, other: Self) -> Self {
        if other.len() < self.len() {
            other
        } else {
            self
        }
    }
}

fn open_regular_nofollow(path: &Path) -> Result<File, PifsError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW);
    }
    match opts.open(path) {
        Ok(f) => Ok(f),
        Err(err) => {
            #[cfg(unix)]
            if err.raw_os_error() == Some(UNIX_ELOOP) {
                return Err(PifsError::SymlinkRejected(path.to_path_buf()));
            }
            Err(PifsError::Io(err))
        }
    }
}

async fn send_checked_or_cancel(
    tx: &mut PifsSender,
    rx: &mut PifsReceiver,
    transfer_id: u64,
    cancel_rx: &mut Option<watch::Receiver<bool>>,
    msg: &PifsMessage,
) -> Result<(), PifsError> {
    tokio::select! {
        biased;
        () = wait_revoked(cancel_rx) => {
            send_cancel_and_reset(tx, transfer_id, "revoked").await;
            rx.cancel();
            Err(PifsError::Revoked)
        }
        incoming = rx.recv() => {
            match incoming {
                Ok(Some(PifsMessage::FileCancel(c))) => {
                    tx.cancel();
                    Err(PifsError::Cancelled(c.reason))
                }
                Ok(Some(PifsMessage::FileReject(r))) => {
                    tx.cancel();
                    Err(PifsError::Rejected(r.reason))
                }
                Ok(None) => Err(PifsError::Cancelled("peer closed PIFS stream".into())),
                Ok(Some(_)) => tx.send(msg).await.map_err(PifsError::Transport),
                Err(e) => Err(PifsError::Transport(e)),
            }
        }
        sent = tx.send(msg) => sent.map_err(PifsError::Transport),
    }
}

/// Rung 2 sender-side lazy range-read server loop answering `FsStatReq`, `FsReadDirReq`,
/// and `FsReadRangeReq` strictly from `catalog`'s offered handle map.
pub async fn serve_lazy_catalog(
    channel: PifsChannel,
    catalog: &PifsOfferCatalog,
    revoke_rx: watch::Receiver<bool>,
) -> Result<(), PifsError> {
    let (tx, rx) = channel.split();
    match serve_lazy_catalog_managed(tx, rx, catalog, Some(revoke_rx), None, None).await {
        LazyOfferClosure::HostClosed | LazyOfferClosure::Revoked => Ok(()),
        LazyOfferClosure::Cancelled(reason) => Err(PifsError::Cancelled(reason)),
        LazyOfferClosure::Failed(msg) => Err(PifsError::Protocol(msg)),
    }
}

fn mark_mount_state_if_pending(tx: &Option<watch::Sender<LazyMountState>>, next: LazyMountState) {
    if let Some(tx) = tx {
        let mut next = Some(next);
        tx.send_if_modified(|cur| {
            if matches!(cur, LazyMountState::PendingMount)
                && let Some(val) = next.take()
            {
                *cur = val;
                return true;
            }
            false
        });
    }
}

async fn serve_lazy_catalog_managed(
    tx: PifsSender,
    rx: PifsReceiver,
    catalog: &PifsOfferCatalog,
    revoke_rx: Option<watch::Receiver<bool>>,
    cancel_rx: Option<watch::Receiver<bool>>,
    mount_state_tx: Option<watch::Sender<LazyMountState>>,
) -> LazyOfferClosure {
    let closure =
        serve_lazy_catalog_loop(tx, rx, catalog, revoke_rx, cancel_rx, &mount_state_tx).await;
    let fail_reason = match &closure {
        LazyOfferClosure::HostClosed => {
            "host closed PIFS stream before mount confirmation".to_owned()
        }
        LazyOfferClosure::Revoked => "lazy offer revoked before mount confirmation".to_owned(),
        LazyOfferClosure::Cancelled(reason) => reason.clone(),
        LazyOfferClosure::Failed(msg) => msg.clone(),
    };
    mark_mount_state_if_pending(
        &mount_state_tx,
        LazyMountState::MountFailed {
            reason: fail_reason,
            fallback_eager: false,
        },
    );
    closure
}

struct CachedReadFile {
    handle: u64,
    file: Arc<File>,
    snapshot: FileSnapshot,
}

/// Bounded LRU read-only FD cache keyed by validated offer handle (`>= 2`).
///
/// Only caches regular files opened with `O_NOFOLLOW` that matched the offer snapshot captured
/// at scan time. On Unix, concurrent callers share `Arc<File>` and issue positional `pread`
/// calls (`FileExt::read_at`) with zero seek-offset contention.
struct LazyFdCache {
    capacity: usize,
    closed: bool,
    entries: Vec<CachedReadFile>,
}

impl LazyFdCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            closed: false,
            entries: Vec::with_capacity(capacity.min(LAZY_FD_CACHE_CAPACITY)),
        }
    }

    fn get(&mut self, handle: u64, snapshot: FileSnapshot) -> Option<Arc<File>> {
        if self.closed {
            return None;
        }
        let pos = self.entries.iter().position(|e| e.handle == handle)?;
        if self.entries[pos].snapshot != snapshot {
            self.entries.remove(pos);
            return None;
        }
        let entry = self.entries.remove(pos);
        let file = Arc::clone(&entry.file);
        self.entries.push(entry);
        Some(file)
    }

    fn insert(&mut self, handle: u64, snapshot: FileSnapshot, file: Arc<File>) {
        if self.closed || self.capacity == 0 {
            return;
        }
        if let Some(pos) = self.entries.iter().position(|e| e.handle == handle) {
            self.entries.remove(pos);
        } else if self.entries.len() >= self.capacity {
            self.entries.remove(0);
        }
        self.entries.push(CachedReadFile {
            handle,
            file,
            snapshot,
        });
    }

    fn remove(&mut self, handle: u64) {
        if let Some(pos) = self.entries.iter().position(|e| e.handle == handle) {
            self.entries.remove(pos);
        }
    }

    /// Permanently close the cache and drop all cached descriptors so late blocking workers
    /// cannot repopulate it after teardown.
    fn close_and_clear(&mut self) {
        self.closed = true;
        self.entries.clear();
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

struct PooledReadBuf {
    pool: Arc<Mutex<Vec<Vec<u8>>>>,
    buf: Option<Vec<u8>>,
}

impl PooledReadBuf {
    fn checkout(pool: &Arc<Mutex<Vec<Vec<u8>>>>) -> Self {
        let buf = pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop()
            .unwrap_or_else(|| vec![0u8; PIFS_MAX_CHUNK_BYTES]);
        Self {
            pool: Arc::clone(pool),
            buf: Some(buf),
        }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        self.buf.as_deref_mut().expect("pooled buffer present")
    }
}

impl Drop for PooledReadBuf {
    fn drop(&mut self) {
        if let Some(buf) = self.buf.take() {
            let mut guard = self
                .pool
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.len() < LAZY_MAX_CONCURRENT_SERVER_READS {
                guard.push(buf);
            }
        }
    }
}

#[derive(Clone)]
enum OutboundStop {
    None,
    Finish,
    Cancel(String),
}

async fn run_lazy_server_sender(
    mut tx: PifsSender,
    transfer_id: u64,
    mut out_rx: mpsc::Receiver<PifsMessage>,
    mut stop_rx: watch::Receiver<OutboundStop>,
) -> Result<(), TransportError> {
    loop {
        let next_msg = tokio::select! {
            biased;
            changed = stop_rx.changed() => {
                if changed.is_err() {
                    tx.cancel();
                    return Ok(());
                }
                let stop = stop_rx.borrow().clone();
                match stop {
                    OutboundStop::None => continue,
                    OutboundStop::Finish => {
                        let _ = tx.finish();
                        return Ok(());
                    }
                    OutboundStop::Cancel(reason) => {
                        send_cancel_and_reset(&mut tx, transfer_id, &reason).await;
                        return Ok(());
                    }
                }
            }
            msg = out_rx.recv() => msg,
        };
        let Some(msg) = next_msg else {
            let _ = tx.finish();
            return Ok(());
        };
        tokio::select! {
            biased;
            changed = stop_rx.changed() => {
                if changed.is_err() {
                    tx.cancel();
                    return Ok(());
                }
                let stop = stop_rx.borrow().clone();
                match stop {
                    OutboundStop::None => {}
                    OutboundStop::Finish => {
                        let _ = tx.finish();
                        return Ok(());
                    }
                    OutboundStop::Cancel(reason) => {
                        send_cancel_and_reset(&mut tx, transfer_id, &reason).await;
                        return Ok(());
                    }
                }
            }
            res = tx.send(&msg) => {
                if let Err(e) = res {
                    tx.cancel();
                    return Err(e);
                }
            }
        }
    }
}

struct LazyServerCleanupGuard {
    fd_cache: Arc<Mutex<LazyFdCache>>,
    cancel_reads: Arc<AtomicBool>,
    cleaned: bool,
}

impl LazyServerCleanupGuard {
    fn new(fd_cache: Arc<Mutex<LazyFdCache>>, cancel_reads: Arc<AtomicBool>) -> Self {
        Self {
            fd_cache,
            cancel_reads,
            cleaned: false,
        }
    }

    fn cleanup(&mut self) {
        if self.cleaned {
            return;
        }
        self.cleaned = true;
        self.cancel_reads.store(true, Ordering::Release);
        self.fd_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .close_and_clear();
    }
}

impl Drop for LazyServerCleanupGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

#[cfg(test)]
struct LazyServerTestHook {
    started: Arc<std::sync::atomic::AtomicUsize>,
    all_started: Arc<tokio::sync::Notify>,
    release: Arc<(Mutex<bool>, Condvar)>,
}

fn enqueue_lazy_out(
    out_tx: &mpsc::Sender<PifsMessage>,
    out_queue: &mut VecDeque<PifsMessage>,
    msg: PifsMessage,
) -> bool {
    if out_queue.is_empty() {
        match out_tx.try_send(msg) {
            Ok(()) => return true,
            Err(mpsc::error::TrySendError::Full(returned)) => {
                out_queue.push_back(returned);
                return true;
            }
            Err(mpsc::error::TrySendError::Closed(_)) => return false,
        }
    }
    out_queue.push_back(msg);
    true
}

#[allow(clippy::too_many_arguments)]
fn dispatch_lazy_request(
    msg: PifsMessage,
    catalog: &PifsOfferCatalog,
    fd_cache: &Arc<Mutex<LazyFdCache>>,
    cancel_reads: &Arc<AtomicBool>,
    buf_pool: &Arc<Mutex<Vec<Vec<u8>>>>,
    read_tasks: &mut tokio::task::JoinSet<PifsMessage>,
    out_tx: &mpsc::Sender<PifsMessage>,
    out_queue: &mut VecDeque<PifsMessage>,
    #[cfg(test)] read_hook: Option<&Arc<LazyServerTestHook>>,
) -> bool {
    match msg {
        PifsMessage::FsStatReq(FsStatReq { handle }) => {
            let resp = if handle == LAZY_FS_ROOT_HANDLE {
                PifsMessage::FsStatResp(FsStatResp {
                    entry: FileEntryMeta {
                        handle: LAZY_FS_ROOT_HANDLE,
                        name: "root".to_owned(),
                        rel_path: String::new(),
                        size_bytes: 0,
                        is_dir: true,
                        mtime_unix_s: 0,
                        mime_hint: None,
                    },
                })
            } else if let Some(entry) = catalog.meta_by_handle.get(&handle) {
                PifsMessage::FsStatResp(FsStatResp {
                    entry: entry.clone(),
                })
            } else {
                PifsMessage::FsError(FsError {
                    req_id: 0,
                    code: FsErrorCode::NotFound,
                })
            };
            enqueue_lazy_out(out_tx, out_queue, resp)
        }
        PifsMessage::FsReadDirReq(FsReadDirReq {
            dir_handle,
            cursor,
            max_entries,
        }) => {
            let resp = if dir_handle != LAZY_FS_ROOT_HANDLE
                && !catalog
                    .meta_by_handle
                    .get(&dir_handle)
                    .is_some_and(|m| m.is_dir)
            {
                let code = if catalog.meta_by_handle.contains_key(&dir_handle) {
                    FsErrorCode::PermissionDenied
                } else {
                    FsErrorCode::NotFound
                };
                PifsMessage::FsError(FsError { req_id: 0, code })
            } else {
                let kids = catalog
                    .children
                    .get(&dir_handle)
                    .map_or(&[][..], Vec::as_slice);
                let start = usize::try_from(cursor)
                    .unwrap_or(usize::MAX)
                    .min(kids.len());
                let limit = usize::from(max_entries.min(PIFS_MAX_READDIR_ENTRIES));
                let end = start.saturating_add(limit).min(kids.len());
                let entries = kids[start..end]
                    .iter()
                    .filter_map(|h| catalog.meta_by_handle.get(h).cloned())
                    .collect();
                PifsMessage::FsReadDirResp(FsReadDirResp {
                    entries,
                    eof: end >= kids.len(),
                })
            };
            enqueue_lazy_out(out_tx, out_queue, resp)
        }
        PifsMessage::FsReadRangeReq(FsReadRangeReq {
            req_id,
            handle,
            offset,
            len,
        }) => {
            let lookup = catalog.meta_by_handle.get(&handle).map(|meta| {
                (
                    meta.is_dir,
                    catalog.handles.get(&handle).cloned(),
                    catalog.snapshot_by_handle.get(&handle).copied(),
                )
            });
            match lookup {
                None | Some((false, None, _)) => enqueue_lazy_out(
                    out_tx,
                    out_queue,
                    PifsMessage::FsError(FsError {
                        req_id,
                        code: FsErrorCode::NotFound,
                    }),
                ),
                Some((true, _, _)) => enqueue_lazy_out(
                    out_tx,
                    out_queue,
                    PifsMessage::FsError(FsError {
                        req_id,
                        code: FsErrorCode::PermissionDenied,
                    }),
                ),
                Some((false, Some(_), None)) => enqueue_lazy_out(
                    out_tx,
                    out_queue,
                    PifsMessage::FsError(FsError {
                        req_id,
                        code: FsErrorCode::IoError,
                    }),
                ),
                Some((false, Some(path), Some(snapshot))) => {
                    let worker_cache = Arc::clone(fd_cache);
                    let worker_cancel = Arc::clone(cancel_reads);
                    let worker_pool = Arc::clone(buf_pool);
                    #[cfg(test)]
                    let worker_hook = read_hook.cloned();
                    // H3 + Round 2: execute concurrent range reads off the async runtime
                    // using a shared read-only FD cache, cooperative cancellation, and pooled
                    // read buffers.
                    read_tasks.spawn_blocking(move || {
                        #[cfg(test)]
                        if let Some(ref hook) = worker_hook {
                            if hook.started.fetch_add(1, Ordering::AcqRel) + 1
                                >= LAZY_MAX_CONCURRENT_SERVER_READS
                            {
                                hook.all_started.notify_one();
                            }
                            let (lock, cvar) = &*hook.release;
                            let mut released = lock
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            while !*released {
                                released = cvar
                                    .wait(released)
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                            }
                        }
                        let mut read_buf = PooledReadBuf::checkout(&worker_pool);
                        serve_range_read_blocking_with_cancel(
                            handle,
                            &path,
                            snapshot,
                            Some(&worker_cache),
                            Some(&worker_cancel),
                            req_id,
                            offset,
                            len,
                            read_buf.as_mut_slice(),
                        )
                    });
                    true
                }
            }
        }
        _ => unreachable!("only lazy data/metadata requests may be dispatched"),
    }
}

async fn serve_lazy_catalog_loop(
    tx: PifsSender,
    rx: PifsReceiver,
    catalog: &PifsOfferCatalog,
    revoke_rx: Option<watch::Receiver<bool>>,
    cancel_rx: Option<watch::Receiver<bool>>,
    mount_state_tx: &Option<watch::Sender<LazyMountState>>,
) -> LazyOfferClosure {
    let fd_cache = Arc::new(Mutex::new(LazyFdCache::new(LAZY_FD_CACHE_CAPACITY)));
    let cancel_reads = Arc::new(AtomicBool::new(false));
    serve_lazy_catalog_loop_inner(
        tx,
        rx,
        catalog,
        revoke_rx,
        cancel_rx,
        mount_state_tx,
        fd_cache,
        cancel_reads,
        #[cfg(test)]
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn serve_lazy_catalog_loop_inner(
    tx: PifsSender,
    mut rx: PifsReceiver,
    catalog: &PifsOfferCatalog,
    mut revoke_rx: Option<watch::Receiver<bool>>,
    mut cancel_rx: Option<watch::Receiver<bool>>,
    mount_state_tx: &Option<watch::Sender<LazyMountState>>,
    fd_cache: Arc<Mutex<LazyFdCache>>,
    cancel_reads: Arc<AtomicBool>,
    #[cfg(test)] read_hook: Option<Arc<LazyServerTestHook>>,
) -> LazyOfferClosure {
    let transfer_id = catalog.offer.transfer_id;
    let mut revoked = is_revoked_now(&revoke_rx) || is_revoked_now(&cancel_rx);
    let mut cleanup_guard =
        LazyServerCleanupGuard::new(Arc::clone(&fd_cache), Arc::clone(&cancel_reads));
    let buf_pool: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let mut read_tasks: tokio::task::JoinSet<PifsMessage> = tokio::task::JoinSet::new();

    let (out_tx, out_rx) = mpsc::channel::<PifsMessage>(LAZY_MAX_CONCURRENT_SERVER_READS + 4);
    let (stop_tx, stop_rx) = watch::channel(OutboundStop::None);
    let mut send_handle = tokio::spawn(run_lazy_server_sender(tx, transfer_id, out_rx, stop_rx));
    let mut out_queue: VecDeque<PifsMessage> = VecDeque::new();
    let mut pending_reqs: VecDeque<PifsMessage> = VecDeque::new();

    let finish_sender = |stop_tx: &watch::Sender<OutboundStop>, reason: OutboundStop| {
        let _ = stop_tx.send(reason);
    };

    loop {
        if revoked {
            cleanup_guard.cleanup();
            drop(read_tasks);
            finish_sender(&stop_tx, OutboundStop::Cancel("revoked".into()));
            let _ = send_handle.await;
            return LazyOfferClosure::Revoked;
        }

        // Flush queued outbound frames without blocking whenever the sender queue has capacity.
        while let Some(front) = out_queue.pop_front() {
            match out_tx.try_send(front) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(returned)) => {
                    out_queue.push_front(returned);
                    break;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    cleanup_guard.cleanup();
                    drop(read_tasks);
                    let res = send_handle.await;
                    return match res {
                        Ok(Err(e)) => LazyOfferClosure::Failed(e.to_string()),
                        _ => LazyOfferClosure::Failed("lazy outbound sender closed".into()),
                    };
                }
            }
        }

        // Drain queued requests whenever outbound capacity and worker slots allow.
        while out_queue.is_empty() {
            let can_dispatch = match pending_reqs.front() {
                Some(PifsMessage::FsReadRangeReq(_)) => {
                    read_tasks.len() < LAZY_MAX_CONCURRENT_SERVER_READS
                }
                Some(_) => true,
                None => false,
            };
            if !can_dispatch {
                break;
            }
            let queued = pending_reqs.pop_front().expect("front checked");
            if !dispatch_lazy_request(
                queued,
                catalog,
                &fd_cache,
                &cancel_reads,
                &buf_pool,
                &mut read_tasks,
                &out_tx,
                &mut out_queue,
                #[cfg(test)]
                read_hook.as_ref(),
            ) {
                cleanup_guard.cleanup();
                drop(read_tasks);
                let res = send_handle.await;
                return match res {
                    Ok(Err(e)) => LazyOfferClosure::Failed(e.to_string()),
                    _ => LazyOfferClosure::Failed("lazy outbound sender closed".into()),
                };
            }
        }

        let send_backpressured = !out_queue.is_empty();
        // Always poll `rx.recv()` even when all read workers are busy or outbound is backpressured
        // so peer `FileCancel`, `FileMountFailed`, EOF, and protocol errors are handled promptly.
        let next = tokio::select! {
            biased;
            () = wait_revoked(&mut revoke_rx) => {
                revoked = true;
                continue;
            }
            () = wait_revoked(&mut cancel_rx) => {
                revoked = true;
                continue;
            }
            send_res = &mut send_handle => {
                cleanup_guard.cleanup();
                drop(read_tasks);
                return match send_res {
                    Ok(Err(e)) => LazyOfferClosure::Failed(e.to_string()),
                    Err(e) => LazyOfferClosure::Failed(format!("lazy sender task failed: {e}")),
                    Ok(Ok(())) => LazyOfferClosure::Failed("lazy outbound sender exited".into()),
                };
            }
            permit = out_tx.reserve(), if send_backpressured => {
                if let Ok(permit) = permit
                    && let Some(front) = out_queue.pop_front()
                {
                    permit.send(front);
                } else if out_tx.is_closed() {
                    cleanup_guard.cleanup();
                    drop(read_tasks);
                    let res = send_handle.await;
                    return match res {
                        Ok(Err(e)) => LazyOfferClosure::Failed(e.to_string()),
                        _ => LazyOfferClosure::Failed("lazy outbound sender closed".into()),
                    };
                }
                continue;
            }
            done = read_tasks.join_next(), if !read_tasks.is_empty() && !send_backpressured => {
                let resp = match done {
                    Some(Ok(msg)) => msg,
                    Some(Err(e)) => {
                        cleanup_guard.cleanup();
                        drop(read_tasks);
                        finish_sender(&stop_tx, OutboundStop::Cancel("worker failed".into()));
                        let _ = send_handle.await;
                        return LazyOfferClosure::Failed(format!(
                            "lazy read_range worker failed: {e}"
                        ));
                    }
                    None => continue,
                };
                if is_revoked_now(&revoke_rx) || is_revoked_now(&cancel_rx) {
                    revoked = true;
                    continue;
                }
                if !enqueue_lazy_out(&out_tx, &mut out_queue, resp) {
                    cleanup_guard.cleanup();
                    drop(read_tasks);
                    let res = send_handle.await;
                    return match res {
                        Ok(Err(e)) => LazyOfferClosure::Failed(e.to_string()),
                        _ => LazyOfferClosure::Failed("lazy outbound sender closed".into()),
                    };
                }
                continue;
            }
            res = rx.recv() => res,
        };

        let msg = match next {
            Ok(Some(m)) => m,
            Ok(None) => {
                cleanup_guard.cleanup();
                drop(read_tasks);
                finish_sender(&stop_tx, OutboundStop::Finish);
                let _ = send_handle.await;
                return LazyOfferClosure::HostClosed;
            }
            Err(TransportError::BulkCancelled) => {
                cleanup_guard.cleanup();
                drop(read_tasks);
                finish_sender(&stop_tx, OutboundStop::Cancel("revoked".into()));
                let _ = send_handle.await;
                return LazyOfferClosure::Revoked;
            }
            Err(e) => {
                cleanup_guard.cleanup();
                drop(read_tasks);
                finish_sender(&stop_tx, OutboundStop::Cancel("recv error".into()));
                let _ = send_handle.await;
                return LazyOfferClosure::Failed(e.to_string());
            }
        };

        if is_revoked_now(&revoke_rx) || is_revoked_now(&cancel_rx) {
            let req_id = match &msg {
                PifsMessage::FsReadRangeReq(r) => r.req_id,
                _ => 0,
            };
            cleanup_guard.cleanup();
            drop(read_tasks);
            let _ = out_tx.try_send(PifsMessage::FsError(FsError {
                req_id,
                code: FsErrorCode::Revoked,
            }));
            finish_sender(&stop_tx, OutboundStop::Cancel("revoked".into()));
            let _ = send_handle.await;
            return LazyOfferClosure::Revoked;
        }

        match msg {
            req @ (PifsMessage::FsStatReq(_)
            | PifsMessage::FsReadDirReq(_)
            | PifsMessage::FsReadRangeReq(_)) => {
                let must_queue = !pending_reqs.is_empty()
                    || !out_queue.is_empty()
                    || (matches!(req, PifsMessage::FsReadRangeReq(_))
                        && read_tasks.len() >= LAZY_MAX_CONCURRENT_SERVER_READS);
                if must_queue {
                    if pending_reqs.len() >= LAZY_MAX_PENDING_SERVER_REQS {
                        cleanup_guard.cleanup();
                        drop(read_tasks);
                        finish_sender(
                            &stop_tx,
                            OutboundStop::Cancel("pending request queue overflow".into()),
                        );
                        let _ = send_handle.await;
                        return LazyOfferClosure::Failed(
                            "lazy server pending request queue overflow".into(),
                        );
                    }
                    pending_reqs.push_back(req);
                    continue;
                }
                if !dispatch_lazy_request(
                    req,
                    catalog,
                    &fd_cache,
                    &cancel_reads,
                    &buf_pool,
                    &mut read_tasks,
                    &out_tx,
                    &mut out_queue,
                    #[cfg(test)]
                    read_hook.as_ref(),
                ) {
                    cleanup_guard.cleanup();
                    drop(read_tasks);
                    let res = send_handle.await;
                    return match res {
                        Ok(Err(e)) => LazyOfferClosure::Failed(e.to_string()),
                        _ => LazyOfferClosure::Failed("lazy outbound sender closed".into()),
                    };
                }
            }
            PifsMessage::FileMountReady {
                transfer_id: msg_tid,
                mount_label,
            } => {
                if msg_tid != transfer_id {
                    cleanup_guard.cleanup();
                    drop(read_tasks);
                    finish_sender(
                        &stop_tx,
                        OutboundStop::Cancel("mismatched transfer_id in FileMountReady".into()),
                    );
                    let _ = send_handle.await;
                    return LazyOfferClosure::Failed(format!(
                        "mismatched transfer_id in FileMountReady: expected {transfer_id}, got {msg_tid}"
                    ));
                }
                mark_mount_state_if_pending(
                    mount_state_tx,
                    LazyMountState::Mounted { mount_label },
                );
            }
            PifsMessage::FileMountFailed {
                transfer_id: msg_tid,
                reason,
                fallback_eager,
            } => {
                if msg_tid != transfer_id {
                    cleanup_guard.cleanup();
                    drop(read_tasks);
                    finish_sender(
                        &stop_tx,
                        OutboundStop::Cancel("mismatched transfer_id in FileMountFailed".into()),
                    );
                    let _ = send_handle.await;
                    return LazyOfferClosure::Failed(format!(
                        "mismatched transfer_id in FileMountFailed: expected {transfer_id}, got {msg_tid}"
                    ));
                }
                mark_mount_state_if_pending(
                    mount_state_tx,
                    LazyMountState::MountFailed {
                        reason: reason.clone(),
                        fallback_eager,
                    },
                );
                cleanup_guard.cleanup();
                drop(read_tasks);
                finish_sender(&stop_tx, OutboundStop::Finish);
                let _ = send_handle.await;
                return LazyOfferClosure::Cancelled(reason);
            }
            PifsMessage::FileCancel(c) => {
                cleanup_guard.cleanup();
                drop(read_tasks);
                finish_sender(&stop_tx, OutboundStop::Finish);
                let _ = send_handle.await;
                return LazyOfferClosure::Cancelled(c.reason);
            }
            other => {
                cleanup_guard.cleanup();
                drop(read_tasks);
                finish_sender(
                    &stop_tx,
                    OutboundStop::Cancel(sanitize_cancel_reason(&format!(
                        "unexpected msg: {other:?}"
                    ))),
                );
                let _ = send_handle.await;
                return LazyOfferClosure::Failed(format!(
                    "unexpected message in lazy server loop: {other:?}"
                ));
            }
        }
    }
}

fn open_verified_range_file(
    handle: u64,
    path: &Path,
    snapshot: FileSnapshot,
    fd_cache: Option<&Mutex<LazyFdCache>>,
    cancel_flag: Option<&AtomicBool>,
) -> Result<Arc<File>, FsErrorCode> {
    if cancel_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
        return Err(FsErrorCode::Revoked);
    }
    #[cfg(unix)]
    if let Some(cache) = fd_cache {
        let cached = cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(handle, snapshot);
        if let Some(cached) = cached {
            // Re-validate path with `lstat` (no `open()`) so deletions, symlink swaps, or atomic
            // rename replacements cannot serve stale cached content.
            let path_meta = match fs::symlink_metadata(path) {
                Ok(m) => m,
                Err(_) => {
                    cache
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(handle);
                    return Err(FsErrorCode::IoError);
                }
            };
            if path_meta.file_type().is_symlink() || !snapshot.matches_metadata(&path_meta) {
                cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(handle);
                return Err(FsErrorCode::IoError);
            }
            match cached.metadata() {
                Ok(fmeta) if snapshot.matches_metadata(&fmeta) => {
                    return Ok(cached);
                }
                _ => {
                    cache
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(handle);
                    return Err(FsErrorCode::IoError);
                }
            }
        }
    }

    if cancel_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
        return Err(FsErrorCode::Revoked);
    }

    // Re-validate path with `lstat` before opening on cache miss so ancestor directory swaps
    // or symlink/rename replacements fail closed before opening the target inode.
    let pre_path_meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(ref e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(FsErrorCode::NotFound);
        }
        Err(_) => return Err(FsErrorCode::IoError),
    };
    if pre_path_meta.file_type().is_symlink() || !pre_path_meta.is_file() {
        return Err(FsErrorCode::PermissionDenied);
    }
    if !snapshot.matches_metadata(&pre_path_meta) {
        return Err(FsErrorCode::IoError);
    }

    // M7: open with O_NOFOLLOW so post-offer symlink swaps fail atomically in the kernel.
    let file = match open_regular_nofollow(path) {
        Ok(f) => f,
        Err(PifsError::SymlinkRejected(_) | PifsError::SpecialFileRejected(_)) => {
            return Err(FsErrorCode::PermissionDenied);
        }
        Err(PifsError::Io(ref e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(FsErrorCode::NotFound);
        }
        Err(_) => return Err(FsErrorCode::IoError),
    };

    // M7: fstat the opened fd and verify it is still a regular file matching the exact
    // snapshot captured when the offer was scanned.
    let fmeta = file.metadata().map_err(|_| FsErrorCode::IoError)?;
    if !fmeta.is_file() {
        return Err(FsErrorCode::PermissionDenied);
    }
    if !snapshot.matches_metadata(&fmeta) {
        // FsErrorCode has no dedicated Stale variant on the v1 wire format; map to IoError.
        return Err(FsErrorCode::IoError);
    }

    let arc = Arc::new(file);
    if cancel_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
        return Err(FsErrorCode::Revoked);
    }
    #[cfg(unix)]
    if let Some(cache) = fd_cache {
        cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(handle, snapshot, Arc::clone(&arc));
    }
    #[cfg(not(unix))]
    let _ = (handle, fd_cache);
    Ok(arc)
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn serve_range_read_blocking(
    handle: u64,
    path: &Path,
    snapshot: FileSnapshot,
    fd_cache: Option<&Mutex<LazyFdCache>>,
    req_id: u64,
    offset: u64,
    len: u32,
    buf: &mut [u8],
) -> PifsMessage {
    serve_range_read_blocking_with_cancel(
        handle, path, snapshot, fd_cache, None, req_id, offset, len, buf,
    )
}

#[allow(clippy::too_many_arguments)]
fn serve_range_read_blocking_with_cancel(
    handle: u64,
    path: &Path,
    snapshot: FileSnapshot,
    fd_cache: Option<&Mutex<LazyFdCache>>,
    cancel_flag: Option<&AtomicBool>,
    req_id: u64,
    offset: u64,
    len: u32,
    buf: &mut [u8],
) -> PifsMessage {
    if cancel_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
        return PifsMessage::FsError(FsError {
            req_id,
            code: FsErrorCode::Revoked,
        });
    }
    if offset > snapshot.size_bytes {
        return PifsMessage::FsError(FsError {
            req_id,
            code: FsErrorCode::OutOfBounds,
        });
    }
    if offset == snapshot.size_bytes || len == 0 {
        return PifsMessage::FsReadRangeResp(FsReadRangeResp {
            req_id,
            offset,
            data: Vec::new(),
            eof: offset >= snapshot.size_bytes,
        });
    }

    let file = match open_verified_range_file(handle, path, snapshot, fd_cache, cancel_flag) {
        Ok(f) => f,
        Err(code) => return PifsMessage::FsError(FsError { req_id, code }),
    };

    let max_read = (len as usize)
        .min(PIFS_MAX_CHUNK_BYTES)
        .min(buf.len())
        .min(usize::try_from(snapshot.size_bytes - offset).unwrap_or(usize::MAX));

    let mut total_read = 0usize;
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        while total_read < max_read {
            if cancel_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
                return PifsMessage::FsError(FsError {
                    req_id,
                    code: FsErrorCode::Revoked,
                });
            }
            match file.read_at(&mut buf[total_read..max_read], offset + total_read as u64) {
                Ok(0) => break,
                Ok(n) => total_read += n,
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    if let Some(cache) = fd_cache {
                        cache
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .remove(handle);
                    }
                    return PifsMessage::FsError(FsError {
                        req_id,
                        code: FsErrorCode::IoError,
                    });
                }
            }
        }
        // Re-verify both the opened fd and the offered path after `read_at` so concurrent
        // modifications or ancestor directory swaps evict the cached FD and fail closed instead
        // of returning torn/stale content.
        let post_fmeta_ok = file
            .metadata()
            .is_ok_and(|fmeta| snapshot.matches_metadata(&fmeta));
        let post_path_meta_ok = fs::symlink_metadata(path).is_ok_and(|pmeta| {
            !pmeta.file_type().is_symlink() && snapshot.matches_metadata(&pmeta)
        });
        if !post_fmeta_ok || !post_path_meta_ok {
            if let Some(cache) = fd_cache {
                cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(handle);
            }
            return PifsMessage::FsError(FsError {
                req_id,
                code: FsErrorCode::IoError,
            });
        }
    }
    #[cfg(not(unix))]
    {
        let mut file = match Arc::try_unwrap(file) {
            Ok(f) => f,
            Err(_) => {
                return PifsMessage::FsError(FsError {
                    req_id,
                    code: FsErrorCode::IoError,
                });
            }
        };
        if file.seek(SeekFrom::Start(offset)).is_err() {
            return PifsMessage::FsError(FsError {
                req_id,
                code: FsErrorCode::IoError,
            });
        }
        while total_read < max_read {
            if cancel_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
                return PifsMessage::FsError(FsError {
                    req_id,
                    code: FsErrorCode::Revoked,
                });
            }
            match file.read(&mut buf[total_read..max_read]) {
                Ok(0) => break,
                Ok(n) => total_read += n,
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    return PifsMessage::FsError(FsError {
                        req_id,
                        code: FsErrorCode::IoError,
                    });
                }
            }
        }
    }

    let eof =
        offset.saturating_add(total_read as u64) >= snapshot.size_bytes || total_read < max_read;
    PifsMessage::FsReadRangeResp(FsReadRangeResp {
        req_id,
        offset,
        data: buf[..total_read].to_vec(),
        eof,
    })
}

// ---------------------------------------------------------------------------
// Host side: offer validation, eager staging, and lazy remote FS client
// ---------------------------------------------------------------------------

struct ValidatedOfferMap {
    total_bytes: u64,
    entries_by_handle: HashMap<u64, FileEntryMeta>,
    parent_by_handle: HashMap<u64, u64>,
}

fn validate_incoming_offer(offer: &FileOffer) -> Result<ValidatedOfferMap, PifsError> {
    if offer.entries.len() > PIFS_MAX_ENTRIES_PER_OFFER {
        return Err(PifsError::Rejected(FileRejectReason::UnsafePath));
    }

    let mut entries_by_handle: HashMap<u64, FileEntryMeta> = HashMap::new();
    let mut handle_by_rel: HashMap<String, u64> = HashMap::new();
    let mut max_handle: u64 = FIRST_ENTRY_HANDLE - 1;

    for entry in &offer.entries {
        if entry.handle < FIRST_ENTRY_HANDLE {
            return Err(PifsError::InvalidHandle(entry.handle));
        }
        entry.validate().map_err(PifsError::Rejected)?;
        if entry.rel_path.is_empty() {
            return Err(PifsError::Rejected(FileRejectReason::UnsafePath));
        }
        if !handle_by_rel.contains_key(&entry.rel_path) {
            handle_by_rel.insert(entry.rel_path.clone(), entry.handle);
        } else {
            return Err(PifsError::DuplicatePath(entry.rel_path.clone()));
        }
        if entries_by_handle
            .insert(entry.handle, entry.clone())
            .is_some()
        {
            return Err(PifsError::DuplicateHandle(entry.handle));
        }
        max_handle = max_handle.max(entry.handle);
    }

    let mut next_synth_handle = max_handle.wrapping_add(1).max(FIRST_ENTRY_HANDLE);
    let mut alloc_synth_handle = |entries: &HashMap<u64, FileEntryMeta>| -> Result<u64, PifsError> {
        let start = next_synth_handle;
        loop {
            let candidate = next_synth_handle;
            next_synth_handle = next_synth_handle.wrapping_add(1).max(FIRST_ENTRY_HANDLE);
            if candidate >= FIRST_ENTRY_HANDLE && !entries.contains_key(&candidate) {
                return Ok(candidate);
            }
            if next_synth_handle == start {
                return Err(PifsError::Rejected(FileRejectReason::UnsafePath));
            }
        }
    };

    // Walk all ancestor prefixes, reject any regular-file ancestor, synthesise missing
    // intermediate directory entries keyed by their full relative path (so e.g. `a/report.txt`
    // and `b/report.txt` never collapse into root), and reject sibling collisions under the
    // real parent handle.
    let mut parent_by_handle = HashMap::new();
    let mut seen_children: HashMap<u64, HashSet<String>> = HashMap::new();

    for entry in &offer.entries {
        let mut cur_parent = LAZY_FS_ROOT_HANDLE;
        if let Some((parent_rel, _)) = entry.rel_path.rsplit_once('/') {
            let mut prefix = String::with_capacity(parent_rel.len());
            for seg in parent_rel.split('/') {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(seg);
                if let Some(&existing_h) = handle_by_rel.get(&prefix) {
                    if !entries_by_handle.get(&existing_h).is_some_and(|p| p.is_dir) {
                        return Err(PifsError::Rejected(FileRejectReason::UnsafePath));
                    }
                    cur_parent = existing_h;
                } else {
                    let synth_h = alloc_synth_handle(&entries_by_handle)?;
                    let synth_meta = FileEntryMeta {
                        handle: synth_h,
                        name: seg.to_owned(),
                        rel_path: prefix.clone(),
                        size_bytes: 0,
                        is_dir: true,
                        mtime_unix_s: 0,
                        mime_hint: None,
                    };
                    if !seen_children
                        .entry(cur_parent)
                        .or_default()
                        .insert(synth_meta.name.clone())
                    {
                        return Err(PifsError::DuplicatePath(prefix));
                    }
                    parent_by_handle.insert(synth_h, cur_parent);
                    handle_by_rel.insert(prefix.clone(), synth_h);
                    entries_by_handle.insert(synth_h, synth_meta);
                    cur_parent = synth_h;
                }
            }
        }
        if !seen_children
            .entry(cur_parent)
            .or_default()
            .insert(entry.name.clone())
        {
            return Err(PifsError::DuplicatePath(entry.rel_path.clone()));
        }
        parent_by_handle.insert(entry.handle, cur_parent);
    }

    let total_bytes = offer.total_bytes().map_err(PifsError::Rejected)?;
    Ok(ValidatedOfferMap {
        total_bytes,
        entries_by_handle,
        parent_by_handle,
    })
}

/// Convenience wrapper for accepting a single Rung 1 eager push/drop on `channel`.
pub async fn receive_file_offer_eager(
    channel: PifsChannel,
    policy: PifsPolicy,
    staging_root: &Path,
) -> Result<StagedFileDrop, PifsError> {
    match handle_incoming_pifs_channel(
        channel,
        policy,
        staging_root,
        TransferMode::EagerStream,
        None,
        |_| {},
    )
    .await?
    {
        IncomingPifsOutcome::Eager(drop) => Ok(drop),
        IncomingPifsOutcome::Lazy { .. } => Err(PifsError::Protocol(
            "expected eager outcome for EagerStream".into(),
        )),
    }
}

/// Accept and validate an incoming `PIFS` offer from `channel`, enforcing `policy`
/// independently of the viewer, then either stage files atomically into `staging_root`
/// (Rung 1) or return a live [`PifsRemoteLazyFs`] implementing [`LazyRemoteFs`] (Rung 2).
pub async fn handle_incoming_pifs_channel<F>(
    channel: PifsChannel,
    policy: PifsPolicy,
    staging_root: &Path,
    mode_pref: TransferMode,
    revoke_rx: Option<watch::Receiver<bool>>,
    on_drop: F,
) -> Result<IncomingPifsOutcome, PifsError>
where
    F: FnOnce(&IncomingPifsOutcome) + Send,
{
    handle_incoming_pifs_channel_with_timeout(
        channel,
        policy,
        staging_root,
        mode_pref,
        PIFS_DEFAULT_RPC_TIMEOUT,
        revoke_rx,
        on_drop,
    )
    .await
}

/// Same as [`handle_incoming_pifs_channel`] with an explicit per-RPC deadline for Rung 2 lazy FS.
pub async fn handle_incoming_pifs_channel_with_timeout<F>(
    channel: PifsChannel,
    policy: PifsPolicy,
    staging_root: &Path,
    mode_pref: TransferMode,
    rpc_timeout: Duration,
    revoke_rx: Option<watch::Receiver<bool>>,
    on_drop: F,
) -> Result<IncomingPifsOutcome, PifsError>
where
    F: FnOnce(&IncomingPifsOutcome) + Send,
{
    handle_incoming_pifs_channel_with_caps(
        channel,
        policy,
        staging_root,
        mode_pref,
        None,
        rpc_timeout,
        revoke_rx,
        on_drop,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_incoming_pifs_channel_with_caps<F>(
    channel: PifsChannel,
    policy: PifsPolicy,
    staging_root: &Path,
    mode_pref: TransferMode,
    allowed_caps: Option<PifsCapabilities>,
    rpc_timeout: Duration,
    mut revoke_rx: Option<watch::Receiver<bool>>,
    on_drop: F,
) -> Result<IncomingPifsOutcome, PifsError>
where
    F: FnOnce(&IncomingPifsOutcome) + Send,
{
    let (mut tx, mut rx) = channel.split();

    let offer = tokio::select! {
        biased;
        () = wait_revoked(&mut revoke_rx) => {
            tx.cancel();
            return Err(PifsError::Revoked);
        }
        res = rx.recv() => {
            match res? {
                Some(PifsMessage::FileOffer(o)) => o,
                Some(other) => {
                    tx.cancel();
                    return Err(PifsError::Protocol(format!("expected FileOffer, got {other:?}")));
                }
                None => return Err(PifsError::Cancelled("peer closed before FileOffer".into())),
            }
        }
    };

    let transfer_id = offer.transfer_id;
    let validated = match validate_incoming_offer(&offer) {
        Ok(v) => v,
        Err(err) => {
            let reason = match &err {
                PifsError::Rejected(r) => *r,
                _ => FileRejectReason::UnsafePath,
            };
            send_reject_and_finish(&mut tx, transfer_id, reason).await;
            return Err(err);
        }
    };

    if let Err(reason) = policy.evaluate(validated.total_bytes) {
        send_reject_and_finish(&mut tx, transfer_id, reason).await;
        return Err(PifsError::Rejected(reason));
    }

    let selected_mode = match resolve_receiver_mode(mode_pref, offer.lazy_supported, allowed_caps) {
        Ok(mode) => mode,
        Err(reason) => {
            send_reject_and_finish(&mut tx, transfer_id, reason).await;
            return Err(PifsError::Rejected(reason));
        }
    };

    tx.send(&PifsMessage::FileAccept(FileAccept {
        transfer_id,
        mode: selected_mode,
        max_bytes_per_sec: 0,
    }))
    .await?;

    let outcome = match selected_mode {
        TransferMode::EagerStream => {
            let staged = receive_eager_into_staging(
                &mut tx,
                &mut rx,
                &offer,
                &validated,
                policy,
                staging_root,
                &mut revoke_rx,
            )
            .await?;
            IncomingPifsOutcome::Eager(staged)
        }
        TransferMode::LazyMount => {
            let metadata = LazyOfferMetadataIndex::from_validated(&validated);
            let fs = PifsRemoteLazyFs::new(
                tx,
                rx,
                transfer_id,
                offer.origin,
                offer.target,
                metadata,
                rpc_timeout,
                revoke_rx,
            );
            IncomingPifsOutcome::Lazy {
                transfer_id,
                origin: offer.origin,
                target: offer.target,
                fs,
            }
        }
    };

    on_drop(&outcome);
    Ok(outcome)
}

/// Split `name` into `(stem, ext_with_dot)` preserving leading dots on dotfiles
/// (e.g. `".env"` -> `(".env", "")`, `"Report.pdf"` -> `("Report", ".pdf")`).
fn split_stem_and_ext(name: &str) -> (&str, &str) {
    match name.rsplit_once('.') {
        Some((stem, _ext)) if !stem.is_empty() => (stem, &name[stem.len()..]),
        _ => (name, ""),
    }
}

fn format_disambiguated_name(name: &str, suffix_num: usize) -> String {
    let (stem, ext) = split_stem_and_ext(name);
    let suffix = format!(" ({suffix_num})");
    let max_stem = PIFS_MAX_NAME_BYTES
        .saturating_sub(suffix.len())
        .saturating_sub(ext.len());
    let mut trimmed_len = stem.len().min(max_stem);
    while trimmed_len > 0 && !stem.is_char_boundary(trimmed_len) {
        trimmed_len -= 1;
    }
    format!("{}{suffix}{ext}", &stem[..trimmed_len])
}

/// H1: Atomically finalise `temp_path` into `parent_dir` using `hard_link` + `remove_file`.
///
/// Never clobbers an existing file, and catches BOTH pre-existing files AND APFS
/// case-insensitive / Unicode NFD-NFC collisions using the actual destination filesystem's
/// semantics. Disambiguates cleanly (`stem (2).ext`, `stem (3).ext`, ...) up to
/// [`MAX_EAGER_COLLISION_RETRIES`], preserving `0o600` mode and removing `temp_path` on any error.
fn finalize_non_clobbering(
    temp_path: &Path,
    parent_dir: &Path,
    desired_name: &str,
) -> Result<PathBuf, PifsError> {
    for attempt in 0..=MAX_EAGER_COLLISION_RETRIES {
        let candidate_name = if attempt == 0 {
            desired_name.to_owned()
        } else {
            format_disambiguated_name(desired_name, attempt + 1)
        };
        let candidate = parent_dir.join(&candidate_name);
        match fs::hard_link(temp_path, &candidate) {
            Ok(()) => {
                let _ = fs::remove_file(temp_path);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&candidate, fs::Permissions::from_mode(0o600));
                }
                return Ok(candidate);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                let _ = fs::remove_file(temp_path);
                return Err(PifsError::Io(err));
            }
        }
    }
    let _ = fs::remove_file(temp_path);
    Err(PifsError::Io(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        format!(
            "exceeded {MAX_EAGER_COLLISION_RETRIES} collision retries finalising {desired_name}"
        ),
    )))
}

struct ActiveTempFile {
    file: File,
    temp_path: PathBuf,
    final_path: PathBuf,
    expected_size: u64,
    received: u64,
    completed: bool,
}

fn create_exclusive_private_dir(
    canon_root: &Path,
    prefix: &str,
    transfer_id: u64,
    seq_counter: &AtomicU64,
) -> Result<PathBuf, PifsError> {
    let unix_ms = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    for _ in 0..1000 {
        let seq = seq_counter.fetch_add(1, Ordering::Relaxed);
        let candidate = canon_root.join(format!("{prefix}-{transfer_id}-{unix_ms}-{seq}"));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(PifsError::Io(err)),
        }
    }
    Err(PifsError::Io(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        format!("failed to allocate exclusive {prefix} dir for transfer {transfer_id}"),
    )))
}

fn create_exclusive_staging_dir(
    canon_staging_root: &Path,
    transfer_id: u64,
) -> Result<PathBuf, PifsError> {
    create_exclusive_private_dir(canon_staging_root, "drop", transfer_id, &NEXT_STAGING_SEQ)
}

fn create_exclusive_mount_dir(
    canon_mount_root: &Path,
    transfer_id: u64,
) -> Result<PathBuf, PifsError> {
    create_exclusive_private_dir(canon_mount_root, "mount", transfer_id, &NEXT_MOUNT_SEQ)
}

enum EagerWriterCmd {
    Write { handle: u64, data: Vec<u8> },
    Complete { handle: u64 },
    Finalize,
}

struct EagerStagingSetup {
    staging_dir: PathBuf,
    canon_staging: PathBuf,
    active_files: HashMap<u64, ActiveTempFile>,
    staged_entries: Vec<StagedFile>,
}

fn prepare_eager_staging_blocking(
    staging_root: &Path,
    offer: &FileOffer,
) -> Result<EagerStagingSetup, PifsError> {
    let transfer_id = offer.transfer_id;
    let canon_staging_root = create_private_dir_recursive(staging_root)?;
    let staging_dir = create_exclusive_staging_dir(&canon_staging_root, transfer_id)?;
    let canon_staging = match fs::canonicalize(&staging_dir) {
        Ok(p) => p,
        Err(err) => {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(PifsError::Io(err));
        }
    };

    let mut active_files: HashMap<u64, ActiveTempFile> = HashMap::new();
    let mut staged_entries: Vec<StagedFile> = Vec::with_capacity(offer.entries.len());

    let prep_res: Result<(), PifsError> = (|| {
        // Pre-create private directories (`0o700`) and record directory entries.
        for entry in &offer.entries {
            if entry.is_dir {
                let rel = Path::new(&entry.rel_path);
                let dir_path = create_private_dir_all(&staging_dir, rel)?;
                verify_inside_root(&canon_staging, &dir_path)?;
                staged_entries.push(StagedFile {
                    handle: entry.handle,
                    name: entry.name.clone(),
                    rel_path: entry.rel_path.clone(),
                    staged_path: dir_path,
                    size_bytes: 0,
                    is_dir: true,
                    mtime_unix_s: entry.mtime_unix_s,
                });
            }
        }

        // Pre-create private `0o600` temp files for all regular files.
        for entry in &offer.entries {
            if entry.is_dir {
                continue;
            }
            let rel = Path::new(&entry.rel_path);
            let parent_dir = match rel.parent().filter(|p| !p.as_os_str().is_empty()) {
                Some(p) => create_private_dir_all(&staging_dir, p)?,
                None => staging_dir.clone(),
            };
            verify_inside_root(&canon_staging, &parent_dir)?;

            let final_path = parent_dir.join(&entry.name);
            if let Ok(meta) = fs::symlink_metadata(&final_path)
                && meta.file_type().is_symlink()
            {
                return Err(PifsError::SymlinkRejected(final_path));
            }
            let temp_name = format!(".{}.{}.pifs.tmp", transfer_id, entry.handle);
            let temp_path = parent_dir.join(temp_name);
            let file = create_private_temp_file(&temp_path)?;
            active_files.insert(
                entry.handle,
                ActiveTempFile {
                    file,
                    temp_path,
                    final_path,
                    expected_size: entry.size_bytes,
                    received: 0,
                    completed: false,
                },
            );
        }
        Ok(())
    })();

    if let Err(err) = prep_res {
        for (_, active) in active_files {
            drop(active.file);
            let _ = fs::remove_file(&active.temp_path);
        }
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(err);
    }

    Ok(EagerStagingSetup {
        staging_dir,
        canon_staging,
        active_files,
        staged_entries,
    })
}

fn cleanup_staging_blocking(mut active_files: HashMap<u64, ActiveTempFile>, staging_dir: &Path) {
    for (_, active) in active_files.drain() {
        drop(active.file);
        let _ = fs::remove_file(&active.temp_path);
    }
    let _ = fs::remove_dir_all(staging_dir);
}

/// Owning RAII guard that removes an eager staging directory on drop unless explicitly disarmed
/// when ownership transfers to [`StagedFileDrop`].
struct StagingDirGuard {
    staging_dir: Option<PathBuf>,
}

impl StagingDirGuard {
    const fn new(staging_dir: PathBuf) -> Self {
        Self {
            staging_dir: Some(staging_dir),
        }
    }

    fn path(&self) -> &Path {
        self.staging_dir
            .as_deref()
            .expect("StagingDirGuard used after disarm")
    }

    fn disarm(mut self) -> PathBuf {
        self.staging_dir
            .take()
            .expect("StagingDirGuard already disarmed")
    }
}

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.staging_dir.take() {
            let _ = fs::remove_dir_all(&dir);
        }
    }
}

fn run_eager_writer_blocking(
    staging_root: PathBuf,
    offer: FileOffer,
    mut writer_rx: mpsc::Receiver<EagerWriterCmd>,
) -> Result<(StagingDirGuard, Vec<StagedFile>), PifsError> {
    let setup = prepare_eager_staging_blocking(&staging_root, &offer)?;
    let EagerStagingSetup {
        staging_dir,
        canon_staging,
        mut active_files,
        mut staged_entries,
    } = setup;
    let staging_guard = StagingDirGuard::new(staging_dir);

    let mut finalized = false;
    let write_res: Result<(), PifsError> = (|| {
        while let Some(cmd) = writer_rx.blocking_recv() {
            match cmd {
                EagerWriterCmd::Write { handle, data } => {
                    let active = active_files
                        .get_mut(&handle)
                        .ok_or(PifsError::InvalidHandle(handle))?;
                    active.file.write_all(&data)?;
                    active.received = active
                        .received
                        .checked_add(data.len() as u64)
                        .ok_or(PifsError::Rejected(FileRejectReason::QuotaExceeded))?;
                }
                EagerWriterCmd::Complete { handle } => {
                    let active = active_files
                        .get_mut(&handle)
                        .ok_or(PifsError::InvalidHandle(handle))?;
                    active.file.flush()?;
                    active.completed = true;
                }
                EagerWriterCmd::Finalize => {
                    finalized = true;
                    break;
                }
            }
        }

        if !finalized {
            return Err(PifsError::Cancelled(
                "eager writer closed before finalisation".into(),
            ));
        }

        // Verify every regular file completed, close temp handles, and atomically finalise
        // without clobbering (H1: catches pre-existing, case-insensitive, and Unicode collisions).
        for entry in &offer.entries {
            if entry.is_dir {
                continue;
            }
            let active = active_files
                .remove(&entry.handle)
                .ok_or(PifsError::MissingCompletion(entry.handle))?;
            if !active.completed || active.received != active.expected_size {
                let _ = fs::remove_file(&active.temp_path);
                return Err(PifsError::MissingCompletion(entry.handle));
            }
            drop(active.file);
            let parent = active
                .final_path
                .parent()
                .ok_or(PifsError::Rejected(FileRejectReason::UnsafePath))?;
            verify_inside_root(&canon_staging, parent)?;
            if let Ok(meta) = fs::symlink_metadata(&active.final_path)
                && meta.file_type().is_symlink()
            {
                let _ = fs::remove_file(&active.temp_path);
                return Err(PifsError::SymlinkRejected(active.final_path));
            }
            let final_path = finalize_non_clobbering(&active.temp_path, parent, &entry.name)?;
            let actual_name = final_path
                .file_name()
                .and_then(|s| s.to_str())
                .map_or_else(|| entry.name.clone(), ToOwned::to_owned);
            staged_entries.push(StagedFile {
                handle: entry.handle,
                name: actual_name,
                rel_path: entry.rel_path.clone(),
                staged_path: final_path,
                size_bytes: active.received,
                is_dir: false,
                mtime_unix_s: entry.mtime_unix_s,
            });
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        cleanup_staging_blocking(active_files, staging_guard.path());
        return Err(err);
    }

    Ok((staging_guard, staged_entries))
}

async fn resolve_writer_early_exit(
    writer_handle: &mut tokio::task::JoinHandle<
        Result<(StagingDirGuard, Vec<StagedFile>), PifsError>,
    >,
    fallback_msg: &str,
) -> PifsError {
    match writer_handle.await {
        Ok(Err(err)) => err,
        Ok(Ok((guard, _))) => {
            drop(guard);
            PifsError::Io(std::io::Error::other(fallback_msg))
        }
        Err(join_err) => PifsError::Io(std::io::Error::other(join_err.to_string())),
    }
}

struct ExpectedFileState {
    expected_size: u64,
    received: u64,
    completed: bool,
}

async fn receive_eager_into_staging(
    tx: &mut PifsSender,
    rx: &mut PifsReceiver,
    offer: &FileOffer,
    _validated: &ValidatedOfferMap,
    policy: PifsPolicy,
    staging_root: &Path,
    revoke_rx: &mut Option<watch::Receiver<bool>>,
) -> Result<StagedFileDrop, PifsError> {
    let transfer_id = offer.transfer_id;
    let mut expected_files: HashMap<u64, ExpectedFileState> = offer
        .entries
        .iter()
        .filter(|e| !e.is_dir)
        .map(|e| {
            (
                e.handle,
                ExpectedFileState {
                    expected_size: e.size_bytes,
                    received: 0,
                    completed: false,
                },
            )
        })
        .collect();

    let (writer_tx, writer_rx) = mpsc::channel::<EagerWriterCmd>(EAGER_WRITER_QUEUE_CAP);
    let writer_root = staging_root.to_path_buf();
    let writer_offer = offer.clone();
    // Round 2: keep all eager staging I/O (mkdir, temp create, write_all, flush, rename, cleanup)
    // on a dedicated blocking thread fed by a bounded channel for backpressure without stalling
    // Tokio runtime workers.
    let mut writer_handle = tokio::task::spawn_blocking(move || {
        run_eager_writer_blocking(writer_root, writer_offer, writer_rx)
    });

    let mut total_received: u64 = 0;
    let expected_file_count = expected_files.len();
    let mut completed_count = 0usize;
    let mut writer_awaited = false;

    let recv_res: Result<(), PifsError> = async {
        while completed_count < expected_file_count {
            let msg = tokio::select! {
                biased;
                () = wait_revoked(revoke_rx) => {
                    send_cancel_and_reset(tx, transfer_id, "revoked").await;
                    return Err(PifsError::Revoked);
                }
                wres = &mut writer_handle => {
                    writer_awaited = true;
                    let err = match wres {
                        Ok(Err(e)) => e,
                        Ok(Ok((guard, _))) => {
                            drop(guard);
                            PifsError::Io(std::io::Error::other(
                                "eager writer exited before completion",
                            ))
                        }
                        Err(join_err) => {
                            PifsError::Io(std::io::Error::other(join_err.to_string()))
                        }
                    };
                    send_cancel_and_reset(tx, transfer_id, "eager writer failed").await;
                    return Err(err);
                }
                res = rx.recv() => {
                    match res? {
                        Some(m) => m,
                        None => break,
                    }
                }
            };

            match msg {
                PifsMessage::FileChunk(chunk) => {
                    if chunk.transfer_id != transfer_id {
                        send_cancel_and_reset(tx, transfer_id, "transfer_id mismatch").await;
                        return Err(PifsError::Protocol("transfer_id mismatch in chunk".into()));
                    }
                    let Some(active) = expected_files.get_mut(&chunk.handle) else {
                        send_cancel_and_reset(tx, transfer_id, "unknown file handle").await;
                        return Err(PifsError::InvalidHandle(chunk.handle));
                    };
                    if active.completed {
                        send_cancel_and_reset(tx, transfer_id, "chunk after FileComplete").await;
                        return Err(PifsError::Protocol(
                            "chunk received after FileComplete".into(),
                        ));
                    }
                    if chunk.offset != active.received {
                        send_cancel_and_reset(tx, transfer_id, "unexpected chunk offset").await;
                        return Err(PifsError::UnexpectedOffset {
                            handle: chunk.handle,
                            expected: active.received,
                            actual: chunk.offset,
                        });
                    }
                    let new_file_bytes = active
                        .received
                        .checked_add(chunk.data.len() as u64)
                        .ok_or(PifsError::Rejected(FileRejectReason::QuotaExceeded))?;
                    if new_file_bytes > active.expected_size {
                        send_cancel_and_reset(
                            tx,
                            transfer_id,
                            "chunk stream exceeded declared size",
                        )
                        .await;
                        return Err(PifsError::SizeMismatch {
                            handle: chunk.handle,
                            expected: active.expected_size,
                            actual: new_file_bytes,
                        });
                    }
                    let new_total = total_received
                        .checked_add(chunk.data.len() as u64)
                        .ok_or(PifsError::Rejected(FileRejectReason::QuotaExceeded))?;
                    if new_total > policy.max_quota_bytes {
                        send_cancel_and_reset(tx, transfer_id, "quota exceeded").await;
                        return Err(PifsError::QuotaExceeded {
                            total: new_total,
                            max: policy.max_quota_bytes,
                        });
                    }
                    if !chunk.data.is_empty() {
                        tokio::select! {
                            biased;
                            () = wait_revoked(revoke_rx) => {
                                send_cancel_and_reset(tx, transfer_id, "revoked").await;
                                return Err(PifsError::Revoked);
                            }
                            sent = writer_tx.send(EagerWriterCmd::Write {
                                handle: chunk.handle,
                                data: chunk.data,
                            }) => {
                                if sent.is_err() {
                                    writer_awaited = true;
                                    let err = resolve_writer_early_exit(
                                        &mut writer_handle,
                                        "eager writer exited early",
                                    )
                                    .await;
                                    send_cancel_and_reset(tx, transfer_id, "eager writer failed")
                                        .await;
                                    return Err(err);
                                }
                            }
                        }
                    }
                    active.received = new_file_bytes;
                    total_received = new_total;
                }
                PifsMessage::FileComplete(done) => {
                    if done.transfer_id != transfer_id {
                        send_cancel_and_reset(tx, transfer_id, "transfer_id mismatch").await;
                        return Err(PifsError::Protocol(
                            "transfer_id mismatch in FileComplete".into(),
                        ));
                    }
                    let Some(active) = expected_files.get_mut(&done.handle) else {
                        send_cancel_and_reset(tx, transfer_id, "unknown handle in FileComplete")
                            .await;
                        return Err(PifsError::InvalidHandle(done.handle));
                    };
                    if active.completed {
                        send_cancel_and_reset(tx, transfer_id, "duplicate FileComplete").await;
                        return Err(PifsError::Protocol("duplicate FileComplete".into()));
                    }
                    if done.total_bytes != active.expected_size
                        || active.received != active.expected_size
                    {
                        send_cancel_and_reset(tx, transfer_id, "file size mismatch").await;
                        return Err(PifsError::SizeMismatch {
                            handle: done.handle,
                            expected: active.expected_size,
                            actual: active.received,
                        });
                    }
                    tokio::select! {
                        biased;
                        () = wait_revoked(revoke_rx) => {
                            send_cancel_and_reset(tx, transfer_id, "revoked").await;
                            return Err(PifsError::Revoked);
                        }
                        sent = writer_tx.send(EagerWriterCmd::Complete { handle: done.handle }) => {
                            if sent.is_err() {
                                writer_awaited = true;
                                let err = resolve_writer_early_exit(
                                    &mut writer_handle,
                                    "eager writer exited early",
                                )
                                .await;
                                send_cancel_and_reset(tx, transfer_id, "eager writer failed")
                                    .await;
                                return Err(err);
                            }
                        }
                    }
                    active.completed = true;
                    completed_count += 1;
                }
                PifsMessage::FileCancel(c) => {
                    return Err(PifsError::Cancelled(c.reason));
                }
                other => {
                    send_cancel_and_reset(tx, transfer_id, "unexpected message").await;
                    return Err(PifsError::Protocol(format!(
                        "unexpected message during eager receive: {other:?}"
                    )));
                }
            }
        }

        for entry in &offer.entries {
            if entry.is_dir {
                continue;
            }
            let active = expected_files
                .get(&entry.handle)
                .ok_or(PifsError::MissingCompletion(entry.handle))?;
            if !active.completed || active.received != active.expected_size {
                return Err(PifsError::MissingCompletion(entry.handle));
            }
        }

        tokio::select! {
            biased;
            () = wait_revoked(revoke_rx) => {
                send_cancel_and_reset(tx, transfer_id, "revoked").await;
                return Err(PifsError::Revoked);
            }
            sent = writer_tx.send(EagerWriterCmd::Finalize) => {
                if sent.is_err() {
                    writer_awaited = true;
                    let err = resolve_writer_early_exit(
                        &mut writer_handle,
                        "eager writer exited early",
                    )
                    .await;
                    send_cancel_and_reset(tx, transfer_id, "eager writer failed").await;
                    return Err(err);
                }
            }
        }
        Ok(())
    }
    .await;

    drop(writer_tx);
    if writer_awaited {
        return Err(recv_res.expect_err("writer_awaited implies error"));
    }

    let writer_res = match (&mut writer_handle).await {
        Ok(res) => res,
        Err(join_err) => Err(PifsError::Io(std::io::Error::other(join_err.to_string()))),
    };

    let (staging_guard, staged_entries) = match (recv_res, writer_res) {
        (Ok(()), Ok(pair)) => pair,
        (Err(err), Ok((guard, _))) => {
            let dir = guard.disarm();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = fs::remove_dir_all(&dir);
            })
            .await;
            return Err(err);
        }
        (Ok(()), Err(err)) => return Err(err),
        (Err(recv_err), Err(writer_err)) => {
            // Prefer the blocking writer's real I/O error if the async loop only noticed the
            // closed channel.
            if matches!(recv_err, PifsError::Io(_)) {
                return Err(writer_err);
            }
            return Err(recv_err);
        }
    };

    // M2: consume sender's graceful FIN cleanly and disarm StopOnDropRecv before finishing,
    // while aborting immediately if revoked (e.g. receiver cleared or relay clamp engaged).
    let drain_res: Result<(), PifsError> = tokio::select! {
        biased;
        () = wait_revoked(revoke_rx) => {
            send_cancel_and_reset(tx, transfer_id, "revoked").await;
            Err(PifsError::Revoked)
        }
        res = rx.drain_clean_eof() => {
            res.map_err(PifsError::from)
        }
    };
    if let Err(err) = drain_res {
        let dir = staging_guard.disarm();
        let _ = tokio::task::spawn_blocking(move || {
            let _ = fs::remove_dir_all(&dir);
        })
        .await;
        return Err(err);
    }
    let _ = tx.finish();

    Ok(StagedFileDrop {
        transfer_id,
        origin: offer.origin,
        target: offer.target,
        staging_dir: staging_guard.disarm(),
        files: staged_entries,
    })
}

enum HostMountNotice {
    Ready {
        mount_label: String,
    },
    Failed {
        reason: String,
        fallback_eager: bool,
    },
}

struct RpcReplyState {
    value: Option<Result<PifsMessage, LazyFsError>>,
    closed: bool,
}

struct RpcReplyTx {
    inner: Arc<(Mutex<RpcReplyState>, Condvar)>,
}

struct RpcReplyRx {
    inner: Arc<(Mutex<RpcReplyState>, Condvar)>,
}

enum RpcRecvTimeout {
    Timeout,
}

fn rpc_reply_channel() -> (RpcReplyTx, RpcReplyRx) {
    let inner = Arc::new((
        Mutex::new(RpcReplyState {
            value: None,
            closed: false,
        }),
        Condvar::new(),
    ));
    (
        RpcReplyTx {
            inner: Arc::clone(&inner),
        },
        RpcReplyRx { inner },
    )
}

impl RpcReplyTx {
    fn is_closed(&self) -> bool {
        self.inner
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .closed
    }

    fn send(&self, value: Result<PifsMessage, LazyFsError>) {
        let mut guard = self
            .inner
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.closed || guard.value.is_some() {
            return;
        }
        guard.value = Some(value);
        self.inner.1.notify_one();
    }
}

impl Drop for RpcReplyTx {
    fn drop(&mut self) {
        let mut guard = self
            .inner
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.closed {
            guard.closed = true;
            self.inner.1.notify_one();
        }
    }
}

impl RpcReplyRx {
    fn try_recv(&self) -> Option<Result<PifsMessage, LazyFsError>> {
        let mut guard = self
            .inner
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(value) = guard.value.take() {
            return Some(value);
        }
        if guard.closed {
            return Some(Err(LazyFsError::Revoked));
        }
        None
    }

    fn recv_timeout(
        &self,
        timeout: Duration,
    ) -> Result<Result<PifsMessage, LazyFsError>, RpcRecvTimeout> {
        let deadline = Instant::now() + timeout;
        let mut guard = self
            .inner
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if let Some(value) = guard.value.take() {
                return Ok(value);
            }
            if guard.closed {
                return Ok(Err(LazyFsError::Revoked));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(RpcRecvTimeout::Timeout);
            }
            let (next_guard, wait_res) = self
                .inner
                .1
                .wait_timeout(guard, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard = next_guard;
            if let Some(value) = guard.value.take() {
                return Ok(value);
            }
            if guard.closed {
                return Ok(Err(LazyFsError::Revoked));
            }
            if wait_res.timed_out() && Instant::now() >= deadline {
                return Err(RpcRecvTimeout::Timeout);
            }
        }
    }
}

impl Drop for RpcReplyRx {
    fn drop(&mut self) {
        self.inner
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .closed = true;
    }
}

struct AbandonedReqTracker {
    cap: usize,
    set: HashSet<u64>,
    order: VecDeque<u64>,
}

impl AbandonedReqTracker {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            set: HashSet::with_capacity(cap.min(LAZY_MAX_ABANDONED_REQ_IDS)),
            order: VecDeque::with_capacity(cap.min(LAZY_MAX_ABANDONED_REQ_IDS)),
        }
    }

    fn insert(&mut self, req_id: u64) {
        if self.cap == 0 || !self.set.insert(req_id) {
            return;
        }
        self.order.push_back(req_id);
        while self.set.len() > self.cap {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            } else {
                break;
            }
        }
        // Keep queue bounded if many entries were already removed on late reply arrival.
        if self.order.len() > self.cap.saturating_mul(2) {
            self.order.retain(|id| self.set.contains(id));
        }
    }

    fn remove(&mut self, req_id: u64) -> bool {
        self.set.remove(&req_id)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.set.len()
    }
}

struct LazyDriverCmd {
    msg: PifsMessage,
    deadline: Instant,
    reply_tx: RpcReplyTx,
}

/// Immutable in-memory metadata index built from validated `FileOffer.entries`.
///
/// Serves `stat`, `lookup`, and `readdir` at 0-RTT without network round-trips while preserving
/// exact `NotFound` / `NotADirectory` semantics and deterministic name ordering.
struct LazyOfferMetadataIndex {
    entries_by_handle: HashMap<u64, LazyFsEntry>,
    children_by_parent: HashMap<u64, Vec<u64>>,
    child_by_name: HashMap<u64, HashMap<String, u64>>,
}

impl LazyOfferMetadataIndex {
    fn from_validated(validated: &ValidatedOfferMap) -> Self {
        let mut entries_by_handle = HashMap::with_capacity(validated.entries_by_handle.len() + 1);
        let mut children_by_parent: HashMap<u64, Vec<u64>> = HashMap::new();
        let mut child_by_name: HashMap<u64, HashMap<String, u64>> = HashMap::new();

        entries_by_handle.insert(
            LAZY_FS_ROOT_HANDLE,
            LazyFsEntry {
                handle: LAZY_FS_ROOT_HANDLE,
                parent_handle: LAZY_FS_ROOT_HANDLE,
                name: String::new(),
                size_bytes: 0,
                is_dir: true,
                mtime_unix_s: 0,
            },
        );
        children_by_parent.insert(LAZY_FS_ROOT_HANDLE, Vec::new());

        for (&handle, meta) in &validated.entries_by_handle {
            let parent_handle = validated
                .parent_by_handle
                .get(&handle)
                .copied()
                .unwrap_or(LAZY_FS_ROOT_HANDLE);
            let entry = LazyFsEntry::from_pifs(meta, parent_handle);
            let is_dir = entry.is_dir;
            let name = entry.name.clone();
            entries_by_handle.insert(handle, entry);
            children_by_parent
                .entry(parent_handle)
                .or_default()
                .push(handle);
            child_by_name
                .entry(parent_handle)
                .or_default()
                .insert(name, handle);
            if is_dir {
                children_by_parent.entry(handle).or_default();
            }
        }

        for kids in children_by_parent.values_mut() {
            kids.sort_by(|a, b| {
                let na = entries_by_handle.get(a).map(|e| e.name.as_str());
                let nb = entries_by_handle.get(b).map(|e| e.name.as_str());
                na.cmp(&nb)
            });
        }

        Self {
            entries_by_handle,
            children_by_parent,
            child_by_name,
        }
    }

    fn stat(&self, handle: u64) -> Result<LazyFsEntry, LazyFsError> {
        self.entries_by_handle
            .get(&handle)
            .cloned()
            .ok_or(LazyFsError::NotFound)
    }

    fn lookup(&self, parent_handle: u64, name: &str) -> Result<LazyFsEntry, LazyFsError> {
        let parent = self
            .entries_by_handle
            .get(&parent_handle)
            .ok_or(LazyFsError::NotFound)?;
        if !parent.is_dir {
            return Err(LazyFsError::NotADirectory);
        }
        let child_handle = self
            .child_by_name
            .get(&parent_handle)
            .and_then(|kids| kids.get(name))
            .copied()
            .ok_or(LazyFsError::NotFound)?;
        self.entries_by_handle
            .get(&child_handle)
            .cloned()
            .ok_or(LazyFsError::NotFound)
    }

    fn readdir(&self, dir_handle: u64) -> Result<Vec<LazyFsEntry>, LazyFsError> {
        let parent = self
            .entries_by_handle
            .get(&dir_handle)
            .ok_or(LazyFsError::NotFound)?;
        if !parent.is_dir {
            return Err(LazyFsError::NotADirectory);
        }
        let Some(kids) = self.children_by_parent.get(&dir_handle) else {
            return Ok(Vec::new());
        };
        Ok(kids
            .iter()
            .filter_map(|h| self.entries_by_handle.get(h).cloned())
            .collect())
    }
}

/// Host-side Rung 2 lazy virtual-filesystem client implementing [`LazyRemoteFs`].
///
/// Safe to invoke synchronously from unprivileged FUSE3 or loopback NFSv3 worker threads
/// without deadlocking the Tokio executor: metadata (`stat`/`lookup`/`readdir`) is served at
/// 0-RTT from the immutable `FileOffer.entries` index, and range reads multiplex up to
/// `LAZY_MAX_INFLIGHT_RPCS` concurrent `req_id`s over a bounded channel to an isolated async
/// driver task owning the [`PifsChannel`]. Calling [`PifsRemoteLazyFs::revoke`] (or tearing
/// down the session / clamping to relay) immediately wakes every waiter with
/// [`LazyFsError::Revoked`].
pub struct PifsRemoteLazyFs {
    transfer_id: u64,
    origin: DropOrigin,
    target: Option<DropTargetHint>,
    metadata: LazyOfferMetadataIndex,
    cmd_tx: mpsc::Sender<LazyDriverCmd>,
    mount_notice_tx: mpsc::UnboundedSender<HostMountNotice>,
    revoked: Arc<AtomicBool>,
    revoke_tx: watch::Sender<bool>,
    next_req_id: AtomicU64,
    rpc_timeout: Duration,
}

impl fmt::Debug for PifsRemoteLazyFs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PifsRemoteLazyFs")
            .field("transfer_id", &self.transfer_id)
            .field("origin", &self.origin)
            .field("target", &self.target)
            .field("revoked", &self.is_revoked())
            .finish()
    }
}

impl Drop for PifsRemoteLazyFs {
    fn drop(&mut self) {
        self.revoke();
    }
}

impl PifsRemoteLazyFs {
    #[allow(clippy::too_many_arguments)]
    fn new(
        tx: PifsSender,
        rx: PifsReceiver,
        transfer_id: u64,
        origin: DropOrigin,
        target: Option<DropTargetHint>,
        metadata: LazyOfferMetadataIndex,
        rpc_timeout: Duration,
        external_revoke: Option<watch::Receiver<bool>>,
    ) -> Arc<Self> {
        Self::new_inner(
            tx,
            rx,
            transfer_id,
            origin,
            target,
            metadata,
            rpc_timeout,
            external_revoke,
            #[cfg(test)]
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_inner(
        tx: PifsSender,
        rx: PifsReceiver,
        transfer_id: u64,
        origin: DropOrigin,
        target: Option<DropTargetHint>,
        metadata: LazyOfferMetadataIndex,
        rpc_timeout: Duration,
        external_revoke: Option<watch::Receiver<bool>>,
        #[cfg(test)] stall_send_after_first: Option<Arc<tokio::sync::Notify>>,
    ) -> Arc<Self> {
        let (cmd_tx, cmd_rx) = mpsc::channel(LAZY_RPC_QUEUE_CAP);
        let (mount_notice_tx, mount_notice_rx) = mpsc::unbounded_channel();
        let (revoke_tx, revoke_rx) = watch::channel(false);
        let revoked = Arc::new(AtomicBool::new(false));
        if external_revoke.as_ref().is_some_and(|r| *r.borrow()) {
            revoked.store(true, Ordering::Release);
            let _ = revoke_tx.send(true);
        }

        let driver_revoked = Arc::clone(&revoked);
        let driver_revoke_tx = revoke_tx.clone();
        tokio::spawn(run_lazy_driver(
            tx,
            rx,
            transfer_id,
            cmd_rx,
            mount_notice_rx,
            revoke_rx,
            external_revoke,
            driver_revoked,
            driver_revoke_tx,
            #[cfg(test)]
            stall_send_after_first,
        ));

        Arc::new(Self {
            transfer_id,
            origin,
            target,
            metadata,
            cmd_tx,
            mount_notice_tx,
            revoked,
            revoke_tx,
            next_req_id: AtomicU64::new(1),
            rpc_timeout,
        })
    }

    #[must_use]
    pub const fn transfer_id(&self) -> u64 {
        self.transfer_id
    }

    #[must_use]
    pub const fn origin(&self) -> DropOrigin {
        self.origin
    }

    #[must_use]
    pub const fn target(&self) -> Option<DropTargetHint> {
        self.target
    }

    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }

    /// Notify the viewer that the host's kernel lazy mount succeeded.
    ///
    /// Non-blocking so it is safe to invoke from `mount_lazy_blocking` worker threads.
    pub fn notify_mount_ready(&self, mount_label: String) {
        let mount_label = sanitize_mount_label(&mount_label);
        let _ = self
            .mount_notice_tx
            .send(HostMountNotice::Ready { mount_label });
    }

    /// Notify the viewer that the host's kernel lazy mount failed at runtime.
    ///
    /// Non-blocking so it is safe to invoke from `mount_lazy_blocking` worker threads.
    pub fn notify_mount_failed(&self, reason: String, fallback_eager: bool) {
        let reason = sanitize_utf8_reason(&reason, PIFS_MAX_MOUNT_FAIL_REASON_BYTES);
        let _ = self.mount_notice_tx.send(HostMountNotice::Failed {
            reason,
            fallback_eager,
        });
    }

    /// Immediately revoke this lazy mount, cancel the underlying `PIFS` stream, and fail
    /// all in-flight and future RPCs with [`LazyFsError::Revoked`].
    pub fn revoke(&self) {
        self.revoked.store(true, Ordering::Release);
        let _ = self.revoke_tx.send(true);
    }

    /// Wait asynchronously until this lazy filesystem is revoked (by peer, relay clamp,
    /// timeout, explicit revoke, or session teardown).
    pub async fn wait_revoked(&self) {
        if self.is_revoked() {
            return;
        }
        let mut rx = self.revoke_tx.subscribe();
        while !*rx.borrow_and_update() {
            if rx.changed().await.is_err() {
                return;
            }
        }
    }

    fn submit_rpc(&self, msg: PifsMessage, deadline: Instant) -> Result<RpcReplyRx, LazyFsError> {
        if self.is_revoked() {
            return Err(LazyFsError::Revoked);
        }
        let now = Instant::now();
        if now >= deadline {
            self.revoke();
            return Err(LazyFsError::Io("lazy fs RPC timed out".into()));
        }

        let (reply_tx, reply_rx) = rpc_reply_channel();
        let in_runtime = tokio::runtime::Handle::try_current().is_ok();
        let mut cmd = Some(LazyDriverCmd {
            msg,
            deadline,
            reply_tx,
        });

        // H2: bounded deadline-aware queue admission (never blocks past `deadline`).
        loop {
            if self.is_revoked() {
                return Err(LazyFsError::Revoked);
            }
            match self.cmd_tx.try_send(cmd.take().expect("cmd present")) {
                Ok(()) => break,
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Err(LazyFsError::Revoked);
                }
                Err(mpsc::error::TrySendError::Full(returned)) => {
                    if in_runtime {
                        return Err(LazyFsError::Io("lazy fs RPC queue full".into()));
                    }
                    let now = Instant::now();
                    if now >= deadline {
                        self.revoke();
                        return Err(LazyFsError::Io(
                            "lazy fs RPC timed out waiting for queue".into(),
                        ));
                    }
                    cmd = Some(returned);
                    std::thread::sleep((deadline - now).min(Duration::from_millis(2)));
                }
            }
        }

        Ok(reply_rx)
    }

    fn await_rpc_reply(
        &self,
        reply_rx: RpcReplyRx,
        deadline: Instant,
    ) -> Result<PifsMessage, LazyFsError> {
        if let Some(res) = reply_rx.try_recv() {
            return res;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            if let Some(res) = reply_rx.try_recv() {
                return res;
            }
            self.revoke();
            return Err(LazyFsError::Io("lazy fs RPC timed out".into()));
        }
        match reply_rx.recv_timeout(remaining) {
            Ok(res) => res,
            Err(RpcRecvTimeout::Timeout) => {
                // Prefer any driver reply delivered right at the deadline boundary.
                if let Some(res) = reply_rx.try_recv() {
                    return res;
                }
                self.revoke();
                Err(LazyFsError::Io("lazy fs RPC timed out".into()))
            }
        }
    }

    fn send_rpc(&self, msg: PifsMessage, deadline: Instant) -> Result<PifsMessage, LazyFsError> {
        let reply_rx = self.submit_rpc(msg, deadline)?;
        self.await_rpc_reply(reply_rx, deadline)
    }
}

const MOUNT_NOTICE_FLUSH_TIMEOUT: Duration = Duration::from_millis(500);

async fn send_host_mount_notice(
    tx: &mut PifsSender,
    transfer_id: u64,
    notice: HostMountNotice,
    sent_mount_failed: &mut bool,
) -> Result<(), TransportError> {
    let msg = match notice {
        HostMountNotice::Ready { mount_label } => PifsMessage::FileMountReady {
            transfer_id,
            mount_label,
        },
        HostMountNotice::Failed {
            reason,
            fallback_eager,
        } => {
            *sent_mount_failed = true;
            PifsMessage::FileMountFailed {
                transfer_id,
                reason,
                fallback_eager,
            }
        }
    };
    tokio::time::timeout(MOUNT_NOTICE_FLUSH_TIMEOUT, tx.send(&msg))
        .await
        .map_err(|_| TransportError::BulkCancelled)?
}

async fn flush_mount_notices(
    tx: &mut PifsSender,
    transfer_id: u64,
    mount_notice_rx: &mut mpsc::UnboundedReceiver<HostMountNotice>,
    sent_mount_failed: &mut bool,
) {
    while let Ok(notice) = mount_notice_rx.try_recv() {
        if send_host_mount_notice(tx, transfer_id, notice, sent_mount_failed)
            .await
            .is_err()
        {
            break;
        }
    }
}

struct PendingRpc {
    deadline: tokio::time::Instant,
    reply_tx: RpcReplyTx,
}

fn rpc_req_id_for_request(msg: &PifsMessage) -> Option<u64> {
    match msg {
        PifsMessage::FsReadRangeReq(r) => Some(r.req_id),
        _ => None,
    }
}

fn rpc_req_id_for_response(msg: &PifsMessage) -> Option<u64> {
    match msg {
        PifsMessage::FsReadRangeResp(r) => Some(r.req_id),
        PifsMessage::FsError(e) => Some(e.req_id),
        _ => None,
    }
}

fn classify_pending_rpc_error(
    deadline: tokio::time::Instant,
    timed_out_at: Option<tokio::time::Instant>,
) -> LazyFsError {
    match timed_out_at {
        Some(now) if deadline <= now => LazyFsError::Io("lazy fs RPC timed out".into()),
        _ => LazyFsError::Revoked,
    }
}

fn fail_all_pending(
    cmd_rx: &mut mpsc::Receiver<LazyDriverCmd>,
    in_flight: &mut HashMap<u64, PendingRpc>,
    timed_out_at: Option<tokio::time::Instant>,
) {
    // Close admission FIRST so no concurrent `submit_rpc` can succeed after draining.
    cmd_rx.close();
    for (_, pending) in in_flight.drain() {
        if pending.reply_tx.is_closed() {
            continue;
        }
        pending.reply_tx.send(Err(classify_pending_rpc_error(
            pending.deadline,
            timed_out_at,
        )));
    }
    while let Ok(pending) = cmd_rx.try_recv() {
        if pending.reply_tx.is_closed() {
            continue;
        }
        let async_deadline = tokio::time::Instant::from_std(pending.deadline);
        pending.reply_tx.send(Err(classify_pending_rpc_error(
            async_deadline,
            timed_out_at,
        )));
    }
}

fn prune_abandoned_in_flight(
    in_flight: &mut HashMap<u64, PendingRpc>,
    abandoned: &mut AbandonedReqTracker,
) {
    let closed_ids: Vec<u64> = in_flight
        .iter()
        .filter(|(_, p)| p.reply_tx.is_closed())
        .map(|(&id, _)| id)
        .collect();
    for id in closed_ids {
        in_flight.remove(&id);
        abandoned.insert(id);
    }
}

async fn run_lazy_driver_sender(
    mut tx: PifsSender,
    transfer_id: u64,
    mut out_rx: mpsc::Receiver<PifsMessage>,
    mut mount_notice_rx: mpsc::UnboundedReceiver<HostMountNotice>,
    mut stop_rx: watch::Receiver<OutboundStop>,
    #[cfg(test)] stall_send_after_first: Option<Arc<tokio::sync::Notify>>,
) -> Result<(), TransportError> {
    let mut sent_mount_failed = false;
    #[cfg(test)]
    let mut sent_read_reqs = 0usize;

    let stop_action = |stop_rx: &watch::Receiver<OutboundStop>| stop_rx.borrow().clone();

    loop {
        let next_ev = tokio::select! {
            biased;
            changed = stop_rx.changed() => {
                if changed.is_err() {
                    tx.cancel();
                    return Ok(());
                }
                match stop_action(&stop_rx) {
                    OutboundStop::None => continue,
                    OutboundStop::Finish => {
                        flush_mount_notices(
                            &mut tx,
                            transfer_id,
                            &mut mount_notice_rx,
                            &mut sent_mount_failed,
                        )
                        .await;
                        let _ = tx.finish();
                        return Ok(());
                    }
                    OutboundStop::Cancel(reason) => {
                        flush_mount_notices(
                            &mut tx,
                            transfer_id,
                            &mut mount_notice_rx,
                            &mut sent_mount_failed,
                        )
                        .await;
                        if sent_mount_failed {
                            let _ = tx.finish();
                        } else {
                            send_cancel_and_reset(&mut tx, transfer_id, &reason).await;
                        }
                        return Ok(());
                    }
                }
            }
            notice = mount_notice_rx.recv() => {
                if let Some(notice) = notice {
                    // Deliver an already-dequeued mount notice with a bounded timeout even if
                    // revoke arrives simultaneously so automatic eager fallback is not lost.
                    if let Err(e) = send_host_mount_notice(
                        &mut tx,
                        transfer_id,
                        notice,
                        &mut sent_mount_failed,
                    )
                    .await
                    {
                        tx.cancel();
                        return Err(e);
                    }
                    match stop_action(&stop_rx) {
                        OutboundStop::None => {}
                        OutboundStop::Finish => {
                            flush_mount_notices(
                                &mut tx,
                                transfer_id,
                                &mut mount_notice_rx,
                                &mut sent_mount_failed,
                            )
                            .await;
                            let _ = tx.finish();
                            return Ok(());
                        }
                        OutboundStop::Cancel(reason) => {
                            flush_mount_notices(
                                &mut tx,
                                transfer_id,
                                &mut mount_notice_rx,
                                &mut sent_mount_failed,
                            )
                            .await;
                            if sent_mount_failed {
                                let _ = tx.finish();
                            } else {
                                send_cancel_and_reset(&mut tx, transfer_id, &reason).await;
                            }
                            return Ok(());
                        }
                    }
                }
                continue;
            }
            msg = out_rx.recv() => msg,
        };

        let Some(msg) = next_ev else {
            flush_mount_notices(
                &mut tx,
                transfer_id,
                &mut mount_notice_rx,
                &mut sent_mount_failed,
            )
            .await;
            let _ = tx.finish();
            return Ok(());
        };

        #[cfg(test)]
        let should_stall = {
            if matches!(msg, PifsMessage::FsReadRangeReq(_)) {
                sent_read_reqs += 1;
                stall_send_after_first.is_some() && sent_read_reqs >= 2
            } else {
                false
            }
        };

        let send_fut = async {
            #[cfg(test)]
            if should_stall && let Some(ref gate) = stall_send_after_first {
                gate.notified().await;
            }
            tx.send(&msg).await
        };

        tokio::select! {
            biased;
            changed = stop_rx.changed() => {
                if changed.is_err() {
                    tx.cancel();
                    return Ok(());
                }
                match stop_action(&stop_rx) {
                    OutboundStop::None => {}
                    OutboundStop::Finish => {
                        flush_mount_notices(
                            &mut tx,
                            transfer_id,
                            &mut mount_notice_rx,
                            &mut sent_mount_failed,
                        )
                        .await;
                        let _ = tx.finish();
                        return Ok(());
                    }
                    OutboundStop::Cancel(reason) => {
                        flush_mount_notices(
                            &mut tx,
                            transfer_id,
                            &mut mount_notice_rx,
                            &mut sent_mount_failed,
                        )
                        .await;
                        if sent_mount_failed {
                            let _ = tx.finish();
                        } else {
                            send_cancel_and_reset(&mut tx, transfer_id, &reason).await;
                        }
                        return Ok(());
                    }
                }
            }
            res = send_fut => {
                if let Err(e) = res {
                    tx.cancel();
                    return Err(e);
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_lazy_driver(
    tx: PifsSender,
    mut rx: PifsReceiver,
    transfer_id: u64,
    mut cmd_rx: mpsc::Receiver<LazyDriverCmd>,
    mount_notice_rx: mpsc::UnboundedReceiver<HostMountNotice>,
    mut revoke_rx: watch::Receiver<bool>,
    mut external_revoke: Option<watch::Receiver<bool>>,
    revoked: Arc<AtomicBool>,
    revoke_tx: watch::Sender<bool>,
    #[cfg(test)] stall_send_after_first: Option<Arc<tokio::sync::Notify>>,
) {
    let mut in_flight: HashMap<u64, PendingRpc> = HashMap::new();
    let mut abandoned = AbandonedReqTracker::new(LAZY_MAX_ABANDONED_REQ_IDS);
    let (out_tx, out_rx) = mpsc::channel::<PifsMessage>(LAZY_MAX_INFLIGHT_RPCS + 4);
    let (stop_tx, stop_rx) = watch::channel(OutboundStop::None);
    let mut send_handle = tokio::spawn(run_lazy_driver_sender(
        tx,
        transfer_id,
        out_rx,
        mount_notice_rx,
        stop_rx,
        #[cfg(test)]
        stall_send_after_first,
    ));

    let teardown = |cmd_rx: &mut mpsc::Receiver<LazyDriverCmd>,
                    in_flight: &mut HashMap<u64, PendingRpc>,
                    rx: &mut PifsReceiver,
                    stop_tx: &watch::Sender<OutboundStop>,
                    timed_out_at: Option<tokio::time::Instant>,
                    stop: OutboundStop| {
        // Wake all pending callers FIRST so timed-out RPCs deterministically receive `Io`
        // before observing `revoked == true`, and never block on best-effort wire cancellation.
        fail_all_pending(cmd_rx, in_flight, timed_out_at);
        revoked.store(true, Ordering::Release);
        let _ = revoke_tx.send(true);
        let _ = stop_tx.send(stop);
        rx.cancel();
    };

    loop {
        prune_abandoned_in_flight(&mut in_flight, &mut abandoned);

        if *revoke_rx.borrow() || is_revoked_now(&external_revoke) {
            let now = tokio::time::Instant::now();
            teardown(
                &mut cmd_rx,
                &mut in_flight,
                &mut rx,
                &stop_tx,
                Some(now),
                OutboundStop::Cancel("revoked".into()),
            );
            return;
        }

        let can_accept_cmd = in_flight.len() < LAZY_MAX_INFLIGHT_RPCS && out_tx.capacity() > 0;
        let earliest_deadline = in_flight.values().map(|p| p.deadline).min();

        let next_event = tokio::select! {
            biased;
            () = wait_revoked(&mut external_revoke) => {
                let now = tokio::time::Instant::now();
                teardown(
                    &mut cmd_rx,
                    &mut in_flight,
                    &mut rx,
                    &stop_tx,
                    Some(now),
                    OutboundStop::Cancel("revoked".into()),
                );
                return;
            }
            changed = revoke_rx.changed() => {
                if changed.is_err() || *revoke_rx.borrow() {
                    let now = tokio::time::Instant::now();
                    teardown(
                        &mut cmd_rx,
                        &mut in_flight,
                        &mut rx,
                        &stop_tx,
                        Some(now),
                        OutboundStop::Cancel("revoked".into()),
                    );
                    return;
                }
                continue;
            }
            _send_done = &mut send_handle => {
                let now = tokio::time::Instant::now();
                teardown(
                    &mut cmd_rx,
                    &mut in_flight,
                    &mut rx,
                    &stop_tx,
                    Some(now),
                    OutboundStop::None,
                );
                return;
            }
            () = async {
                match earliest_deadline {
                    Some(dl) => tokio::time::sleep_until(dl).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                prune_abandoned_in_flight(&mut in_flight, &mut abandoned);
                let now = tokio::time::Instant::now();
                // Only revoke if at least one live (non-abandoned) request actually expired.
                if in_flight.values().any(|p| p.deadline <= now) {
                    teardown(
                        &mut cmd_rx,
                        &mut in_flight,
                        &mut rx,
                        &stop_tx,
                        Some(now),
                        OutboundStop::Cancel("rpc timeout".into()),
                    );
                    return;
                }
                continue;
            }
            // Drain incoming responses independently of outbound send progress and detect peer
            // `FileCancel` / stream close immediately even while a send is stalled.
            incoming = rx.recv() => {
                match incoming {
                    Ok(Some(PifsMessage::FileCancel(_))) | Ok(None) | Err(_) => {
                        let now = tokio::time::Instant::now();
                        teardown(
                            &mut cmd_rx,
                            &mut in_flight,
                            &mut rx,
                            &stop_tx,
                            Some(now),
                            OutboundStop::Cancel("peer closed".into()),
                        );
                        return;
                    }
                    Ok(Some(msg)) => {
                        if matches!(
                            msg,
                            PifsMessage::FsError(FsError {
                                code: FsErrorCode::Revoked,
                                ..
                            })
                        ) {
                            let now = tokio::time::Instant::now();
                            teardown(
                                &mut cmd_rx,
                                &mut in_flight,
                                &mut rx,
                                &stop_tx,
                                Some(now),
                                OutboundStop::Cancel("revoked".into()),
                            );
                            return;
                        }
                        let req_id_opt = rpc_req_id_for_response(&msg);
                        match req_id_opt.and_then(|req_id| in_flight.remove(&req_id).map(|p| (req_id, p))) {
                            Some((req_id, pending)) => {
                                if pending.reply_tx.is_closed() {
                                    abandoned.insert(req_id);
                                } else {
                                    pending.reply_tx.send(Ok(msg));
                                }
                            }
                            None => {
                                if let Some(req_id) = req_id_opt
                                    && abandoned.remove(req_id)
                                {
                                    continue;
                                }
                                let now = tokio::time::Instant::now();
                                teardown(
                                    &mut cmd_rx,
                                    &mut in_flight,
                                    &mut rx,
                                    &stop_tx,
                                    Some(now),
                                    OutboundStop::Cancel("unexpected response".into()),
                                );
                                return;
                            }
                        }
                    }
                }
                continue;
            }
            maybe_cmd = cmd_rx.recv(), if can_accept_cmd => maybe_cmd,
        };

        let Some(cmd) = next_event else {
            fail_all_pending(&mut cmd_rx, &mut in_flight, None);
            let _ = stop_tx.send(OutboundStop::Finish);
            return;
        };

        if cmd.reply_tx.is_closed() {
            continue;
        }

        let Some(req_id) = rpc_req_id_for_request(&cmd.msg) else {
            cmd.reply_tx
                .send(Err(LazyFsError::Io("unexpected non-range RPC".into())));
            continue;
        };
        if in_flight.contains_key(&req_id) {
            cmd.reply_tx
                .send(Err(LazyFsError::Io("duplicate read_range req_id".into())));
            continue;
        }

        // H2: single absolute deadline shared across queue admission, send, and recv.
        let async_deadline = tokio::time::Instant::from_std(cmd.deadline);
        let now = tokio::time::Instant::now();
        if now >= async_deadline {
            cmd.reply_tx
                .send(Err(LazyFsError::Io("lazy fs RPC timed out".into())));
            teardown(
                &mut cmd_rx,
                &mut in_flight,
                &mut rx,
                &stop_tx,
                Some(now),
                OutboundStop::Cancel("rpc timeout".into()),
            );
            return;
        }

        // Hand off the frame to the non-blocking outbound sender task so incoming replies,
        // revocation, and earlier deadlines remain independently pollable even if `tx.send` stalls.
        match out_tx.try_send(cmd.msg) {
            Ok(()) => {
                in_flight.insert(
                    req_id,
                    PendingRpc {
                        deadline: async_deadline,
                        reply_tx: cmd.reply_tx,
                    },
                );
            }
            Err(_) => {
                cmd.reply_tx.send(Err(LazyFsError::Revoked));
                teardown(
                    &mut cmd_rx,
                    &mut in_flight,
                    &mut rx,
                    &stop_tx,
                    Some(now),
                    OutboundStop::Cancel("outbound sender closed".into()),
                );
                return;
            }
        }
    }
}

impl LazyRemoteFs for PifsRemoteLazyFs {
    fn stat(&self, handle: u64) -> Result<LazyFsEntry, LazyFsError> {
        if self.is_revoked() {
            return Err(LazyFsError::Revoked);
        }
        self.metadata.stat(handle)
    }

    fn lookup(&self, parent_handle: u64, name: &str) -> Result<LazyFsEntry, LazyFsError> {
        if self.is_revoked() {
            return Err(LazyFsError::Revoked);
        }
        self.metadata.lookup(parent_handle, name)
    }

    fn readdir(&self, dir_handle: u64) -> Result<Vec<LazyFsEntry>, LazyFsError> {
        if self.is_revoked() {
            return Err(LazyFsError::Revoked);
        }
        self.metadata.readdir(dir_handle)
    }

    fn read_range(&self, handle: u64, offset: u64, len: u32) -> Result<Vec<u8>, LazyFsError> {
        let deadline = Instant::now() + self.rpc_timeout;
        if self.is_revoked() {
            return Err(LazyFsError::Revoked);
        }
        let meta = self.metadata.stat(handle)?;
        if meta.is_dir {
            return Err(LazyFsError::IsADirectory);
        }
        if offset > meta.size_bytes {
            return Err(LazyFsError::OutOfBounds);
        }
        if offset == meta.size_bytes || len == 0 {
            return Ok(Vec::new());
        }

        let target_len = (len as u64).min(meta.size_bytes - offset);
        let max_chunk = PIFS_MAX_CHUNK_BYTES as u64;

        // Fast single-slice path for reads up to `PIFS_MAX_CHUNK_BYTES`.
        if target_len <= max_chunk {
            let slice_len = target_len as u32;
            let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
            return match self.send_rpc(
                PifsMessage::FsReadRangeReq(FsReadRangeReq {
                    req_id,
                    handle,
                    offset,
                    len: slice_len,
                }),
                deadline,
            )? {
                PifsMessage::FsReadRangeResp(resp) => {
                    if resp.req_id != req_id {
                        return Err(LazyFsError::Io("mismatched read_range req_id".into()));
                    }
                    if resp.offset != offset {
                        return Err(LazyFsError::Io("mismatched read_range offset".into()));
                    }
                    if resp.data.len() > slice_len as usize {
                        return Err(LazyFsError::Io(
                            "remote read_range returned more bytes than requested".into(),
                        ));
                    }
                    Ok(resp.data)
                }
                PifsMessage::FsError(err) => Err(LazyFsError::from(err.code)),
                other => Err(LazyFsError::Io(format!(
                    "unexpected read_range resp: {other:?}"
                ))),
            };
        }

        // Pipeline multi-slice reads in batches of up to `LAZY_MAX_INFLIGHT_RPCS` requests.
        let mut out = Vec::with_capacity(usize::try_from(target_len).unwrap_or(0));
        let mut cur_offset = offset;
        let mut remaining = target_len;
        let mut done = false;

        while remaining > 0 && !done {
            let mut batch = Vec::new();
            while remaining > 0 && batch.len() < LAZY_MAX_INFLIGHT_RPCS {
                let slice_len = remaining.min(max_chunk) as u32;
                let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
                let reply_rx = self.submit_rpc(
                    PifsMessage::FsReadRangeReq(FsReadRangeReq {
                        req_id,
                        handle,
                        offset: cur_offset,
                        len: slice_len,
                    }),
                    deadline,
                )?;
                batch.push((req_id, cur_offset, slice_len, reply_rx));
                cur_offset = cur_offset.saturating_add(u64::from(slice_len));
                remaining = remaining.saturating_sub(u64::from(slice_len));
            }

            for (req_id, expected_offset, slice_len, reply_rx) in batch {
                match self.await_rpc_reply(reply_rx, deadline)? {
                    PifsMessage::FsReadRangeResp(resp) => {
                        if resp.req_id != req_id {
                            return Err(LazyFsError::Io("mismatched read_range req_id".into()));
                        }
                        if resp.offset != expected_offset {
                            return Err(LazyFsError::Io("mismatched read_range offset".into()));
                        }
                        if resp.data.len() > slice_len as usize {
                            return Err(LazyFsError::Io(
                                "remote read_range returned more bytes than requested".into(),
                            ));
                        }
                        let got = resp.data.len();
                        out.extend_from_slice(&resp.data);
                        if resp.eof || got == 0 || got < slice_len as usize {
                            done = true;
                            break;
                        }
                    }
                    PifsMessage::FsError(err) => return Err(LazyFsError::from(err.code)),
                    other => {
                        return Err(LazyFsError::Io(format!(
                            "unexpected read_range resp: {other:?}"
                        )));
                    }
                }
            }
        }

        Ok(out)
    }
}

/// Shared outgoing `PIFS` drop execution engine reused by both `PinnedViewerHandle`
/// (Viewer -> Host) and [`PinnedHostPifsSender`] (Host -> Viewer).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_outgoing_file_drop(
    session: PeerSession,
    transfer_id: u64,
    direction: PifsDirection,
    allow_input: bool,
    relay_clamp: Arc<RelayClampGovernor>,
    sem: Arc<Semaphore>,
    pacing: PifsPacingConfig,
    allowed_capabilities: Option<PifsCapabilities>,
    active_lazy_mounts: Arc<Mutex<Vec<ActiveLazyMountEntry>>>,
    inflight_transfers: Arc<Mutex<HashMap<u64, watch::Sender<bool>>>>,
    paths: Vec<PathBuf>,
    origin: DropOrigin,
    target: Option<DropTargetHint>,
    max_quota_bytes: u64,
    lazy_supported: bool,
    cancel_tx: watch::Sender<bool>,
    progress_tx: watch::Sender<PifsTransferProgress>,
    shutdown_rx: watch::Receiver<bool>,
) -> ViewerFileDropOutcome {
    execute_outgoing_file_drop_with_policy(
        session,
        transfer_id,
        direction,
        allow_input,
        relay_clamp,
        sem,
        pacing,
        PifsPacingPolicy::Explicit(pacing),
        allowed_capabilities,
        active_lazy_mounts,
        inflight_transfers,
        paths,
        origin,
        target,
        max_quota_bytes,
        lazy_supported,
        cancel_tx,
        progress_tx,
        shutdown_rx,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn execute_outgoing_file_drop_with_policy(
    session: PeerSession,
    transfer_id: u64,
    direction: PifsDirection,
    allow_input: bool,
    relay_clamp: Arc<RelayClampGovernor>,
    sem: Arc<Semaphore>,
    pacing: PifsPacingConfig,
    pacing_policy: PifsPacingPolicy,
    allowed_capabilities: Option<PifsCapabilities>,
    active_lazy_mounts: Arc<Mutex<Vec<ActiveLazyMountEntry>>>,
    inflight_transfers: Arc<Mutex<HashMap<u64, watch::Sender<bool>>>>,
    paths: Vec<PathBuf>,
    origin: DropOrigin,
    target: Option<DropTargetHint>,
    max_quota_bytes: u64,
    lazy_supported: bool,
    cancel_tx: watch::Sender<bool>,
    progress_tx: watch::Sender<PifsTransferProgress>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> ViewerFileDropOutcome {
    struct InflightGuard {
        transfer_id: u64,
        map: Arc<Mutex<HashMap<u64, watch::Sender<bool>>>>,
    }
    impl Drop for InflightGuard {
        fn drop(&mut self) {
            self.map
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&self.transfer_id);
        }
    }
    let _inflight_guard = InflightGuard {
        transfer_id,
        map: Arc::clone(&inflight_transfers),
    };

    // Blocker 1: subscribe immediately and check cancellation/shutdown/relay BEFORE scanning disk
    // or opening QUIC.
    let cancel_rx = cancel_tx.subscribe();
    if *cancel_rx.borrow() || *shutdown_rx.borrow() {
        return ViewerFileDropOutcome::Failed(PifsError::Revoked);
    }
    if !relay_clamp.clipboard_allowed() {
        return ViewerFileDropOutcome::Rejected(FileRejectReason::HardNoRelay);
    }

    let effective_lazy = match resolve_outgoing_lazy_mode(allowed_capabilities, lazy_supported) {
        Ok(lazy) => lazy,
        Err(msg) => return ViewerFileDropOutcome::Unsupported(msg),
    };

    let Ok(permit) = sem.try_acquire_owned() else {
        return ViewerFileDropOutcome::Failed(PifsError::Cancelled(
            "too many concurrent PIFS transfers".into(),
        ));
    };

    if effective_lazy {
        let mut lazy_guard = active_lazy_mounts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        lazy_guard.retain(ActiveLazyMountEntry::is_live);
        if lazy_guard.len() >= PIFS_MAX_ACTIVE_LAZY_MOUNTS {
            return ViewerFileDropOutcome::Failed(PifsError::Cancelled(
                "too many active lazy PIFS mounts".into(),
            ));
        }
    }

    // H3: run catalog scanning off the async (potentially current_thread) runtime.
    let catalog = match tokio::task::spawn_blocking(move || {
        PifsOfferCatalog::from_paths_with_options(
            &paths,
            transfer_id,
            origin,
            target,
            max_quota_bytes,
            effective_lazy,
        )
    })
    .await
    {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => return ViewerFileDropOutcome::Failed(e),
        Err(e) => {
            return ViewerFileDropOutcome::Failed(PifsError::Io(std::io::Error::other(
                e.to_string(),
            )));
        }
    };

    // Re-check cancellation, live shutdown, and live relay clamp RIGHT AFTER blocking scan and
    // RIGHT BEFORE opening the QUIC channel or starting the watcher.
    if *cancel_rx.borrow() || *shutdown_rx.borrow() {
        return ViewerFileDropOutcome::Failed(PifsError::Revoked);
    }
    let mut abort = relay_clamp.clipboard_abort_signal();
    if !abort.rearm() {
        let _ = relay_clamp.clipboard_allowed();
        return ViewerFileDropOutcome::Rejected(FileRejectReason::HardNoRelay);
    }
    if !relay_clamp.clipboard_allowed() {
        return ViewerFileDropOutcome::Rejected(FileRejectReason::HardNoRelay);
    }
    let policy = PifsPolicy {
        allow_input,
        is_capped_relay: false,
        max_quota_bytes,
    };

    let total_files = u32::try_from(catalog.offer.entries.iter().filter(|e| !e.is_dir).count())
        .unwrap_or(u32::MAX);
    let _ = progress_tx.send(PifsTransferProgress {
        transfer_id,
        direction,
        files_completed: 0,
        total_files,
        bytes_transferred: 0,
        total_bytes: catalog.total_bytes,
        bytes_per_sec: 0,
    });

    // Keep the shutdown/relay-clamp watcher alive until the transfer or lazy server drops
    // `cancel_rx`. The 4-slot transfer `permit` is NOT held across an active lazy mount lifetime.
    tokio::spawn(async move {
        tokio::select! {
            biased;
            () = async {
                while !*shutdown_rx.borrow_and_update() {
                    if shutdown_rx.changed().await.is_err() {
                        break;
                    }
                }
            } => {
                cancel_tx.send_replace(true);
            }
            () = abort.aborted() => {
                cancel_tx.send_replace(true);
            }
            () = cancel_tx.closed() => {}
        }
    });

    let config = ClientPifsConfig {
        pacing,
        offer_timeout: PIFS_DEFAULT_OFFER_TIMEOUT,
        mount_ack_timeout: PIFS_DEFAULT_MOUNT_ACK_TIMEOUT,
    };
    let offer_res = send_file_offer_with_mount_ack_paced_policy(
        &session,
        &catalog,
        transfer_id,
        policy,
        config,
        pacing_policy,
        direction,
        allowed_capabilities,
        Some(cancel_rx),
        Some(progress_tx),
    )
    .await;
    // Release the 4-slot transfer concurrency permit immediately once negotiation + bounded
    // mount ack (or eager fallback) finishes.
    drop(permit);

    match offer_res {
        Ok((
            ClientPifsResult::EagerCompleted {
                transfer_id,
                total_entries,
                total_bytes,
            },
            _,
            _,
        )) => ViewerFileDropOutcome::EagerCompleted {
            transfer_id,
            total_entries,
            total_bytes,
        },
        Ok((
            ClientPifsResult::LazyMountActive {
                transfer_id,
                total_entries,
                total_bytes,
                handle,
            },
            mount_confirmed,
            mount_label,
        )) => {
            let mut handle_guard = RevokeOnDrop::new(handle);
            let closed_rx = handle_guard.as_ref().subscribe_closed();
            let mut watch_rx = closed_rx.clone();
            let mount_state_rx = handle_guard.as_ref().subscribe_mount_state();
            let revoke_tx = handle_guard.as_ref().revoke_sender();
            let entry = ActiveLazyMountEntry {
                summary: ActiveLazyMountSummary {
                    transfer_id,
                    total_entries: u32::try_from(total_entries).unwrap_or(u32::MAX),
                    total_bytes,
                    mount_confirmed,
                    mount_label: mount_label.clone(),
                },
                revoke_tx,
                closed_rx,
                mount_state_rx,
            };
            {
                let mut lazy_guard = active_lazy_mounts
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                lazy_guard.retain(ActiveLazyMountEntry::is_live);
                if lazy_guard.len() >= PIFS_MAX_ACTIVE_LAZY_MOUNTS {
                    drop(lazy_guard);
                    return ViewerFileDropOutcome::Failed(PifsError::Cancelled(
                        "too many active lazy PIFS mounts".into(),
                    ));
                }
                lazy_guard.push(entry);
            }
            let prune_mounts = Arc::clone(&active_lazy_mounts);
            tokio::spawn(async move {
                while !*watch_rx.borrow_and_update() {
                    if watch_rx.changed().await.is_err() {
                        break;
                    }
                }
                prune_mounts
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .retain(ActiveLazyMountEntry::is_live);
            });
            ViewerFileDropOutcome::LazyMountActive {
                transfer_id,
                total_entries,
                total_bytes,
                mount_confirmed,
                mount_label,
                handle: handle_guard.take(),
            }
        }
        Err(PifsError::Rejected(reason)) => ViewerFileDropOutcome::Rejected(reason),
        Err(err) => ViewerFileDropOutcome::Failed(err),
    }
}

/// Host-side handle for sending `PIFS` v1 eager or lazy drops to the connected viewer.
#[derive(Clone)]
pub struct PinnedHostPifsSender {
    session: PeerSession,
    allow_input: bool,
    relay_clamp: Arc<RelayClampGovernor>,
    sem: Arc<Semaphore>,
    pacing: PifsPacingConfig,
    pacing_policy: PifsPacingPolicy,
    allowed_capabilities: Arc<Mutex<Option<PifsCapabilities>>>,
    active_lazy_mounts: Arc<Mutex<Vec<ActiveLazyMountEntry>>>,
    inflight_transfers: Arc<Mutex<HashMap<u64, watch::Sender<bool>>>>,
    shutdown_rx: watch::Receiver<bool>,
}

impl fmt::Debug for PinnedHostPifsSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedHostPifsSender")
            .field("allow_input", &self.allow_input)
            .field("pacing", &self.pacing)
            .field("capabilities", &self.capabilities())
            .field("active_lazy_mounts", &self.active_lazy_mounts().len())
            .finish_non_exhaustive()
    }
}

fn resolve_outgoing_lazy_mode(
    allowed_capabilities: Option<PifsCapabilities>,
    lazy_supported: bool,
) -> Result<bool, String> {
    let Some(caps) = allowed_capabilities else {
        return Ok(lazy_supported);
    };
    if caps.is_empty() {
        return Err("peer does not support PIFS file transfers".into());
    }
    if !lazy_supported && !caps.eager {
        return Err("peer does not support eager PIFS transfers".into());
    }
    if lazy_supported && !caps.lazy_mount && !caps.eager {
        return Err("peer does not support lazy PIFS mounts".into());
    }
    Ok(lazy_supported && caps.lazy_mount)
}

impl PinnedHostPifsSender {
    /// Construct a host-to-viewer sender bound to the live Quinn `VO` control leg.
    #[must_use]
    pub fn new(
        session: PeerSession,
        allow_input: bool,
        relay_clamp: Arc<RelayClampGovernor>,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Self {
        Self {
            session,
            allow_input,
            relay_clamp,
            sem: Arc::new(Semaphore::new(PIFS_MAX_CONCURRENT_TRANSFERS)),
            pacing: PifsPacingConfig::default(),
            pacing_policy: PifsPacingPolicy::Auto,
            allowed_capabilities: Arc::new(Mutex::new(None)),
            active_lazy_mounts: Arc::new(Mutex::new(Vec::new())),
            inflight_transfers: Arc::new(Mutex::new(HashMap::new())),
            shutdown_rx,
        }
    }

    /// Override chunk pacing parameters for outgoing host-to-viewer transfers.
    ///
    /// Preserves explicitness even when `pacing` has the same field values as
    /// [`PifsPacingConfig::default`], disabling automatic `DirectLan` cap lifting.
    #[must_use]
    pub const fn with_pacing(mut self, pacing: PifsPacingConfig) -> Self {
        self.pacing = pacing;
        self.pacing_policy = PifsPacingPolicy::Explicit(pacing);
        self
    }

    /// Restrict outgoing host-to-viewer transfers to negotiated `caps` (fail closed).
    #[must_use]
    pub fn with_capabilities(self, caps: PifsCapabilities) -> Self {
        self.set_capabilities(caps);
        self
    }

    /// Update negotiated `PIFS` v1 capabilities enforced on outgoing host-to-viewer transfers.
    pub fn set_capabilities(&self, caps: PifsCapabilities) {
        *self
            .allowed_capabilities
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(caps);
    }

    /// Current negotiated `PIFS` v1 capabilities enforced by this sender, if set.
    #[must_use]
    pub fn capabilities(&self) -> Option<PifsCapabilities> {
        *self
            .allowed_capabilities
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Initiate a host-to-viewer `PIFS` file drop (eager or lazy) over the live `VO` leg.
    pub async fn send_file_drop_to_viewer(
        &self,
        paths: Vec<PathBuf>,
        origin: DropOrigin,
        target: Option<DropTargetHint>,
        max_quota_bytes: u64,
        lazy_supported: bool,
    ) -> ViewerFileDropOutcome {
        self.send_file_drop_to_viewer_with_progress(
            paths,
            origin,
            target,
            max_quota_bytes,
            lazy_supported,
            None,
        )
        .await
    }

    /// Submit a host-to-viewer `PIFS` file drop synchronously, returning both the outcome
    /// receiver and a progress watch pre-initialized with the transfer's real `transfer_id`
    /// so the caller can cancel immediately before disk scanning starts.
    #[must_use]
    pub fn send_file_drop_with_progress(
        &self,
        paths: Vec<PathBuf>,
        origin: DropOrigin,
        target: Option<DropTargetHint>,
        max_quota_bytes: u64,
        lazy_supported: bool,
    ) -> (
        oneshot::Receiver<ViewerFileDropOutcome>,
        watch::Receiver<PifsTransferProgress>,
    ) {
        let transfer_id = next_pifs_transfer_id();
        let (result_tx, result_rx) = oneshot::channel();
        let (progress_tx, progress_rx) = watch::channel(PifsTransferProgress::initial(
            transfer_id,
            PifsDirection::HostToViewer,
        ));
        if let Err(reason) = evaluate_file_transfer_policy(
            self.allow_input,
            !self.relay_clamp.clipboard_allowed(),
            0,
            max_quota_bytes,
        ) {
            let _ = result_tx.send(ViewerFileDropOutcome::Rejected(reason));
            return (result_rx, progress_rx);
        }
        let allowed_capabilities = self.capabilities();
        let effective_lazy = match resolve_outgoing_lazy_mode(allowed_capabilities, lazy_supported)
        {
            Ok(lazy) => lazy,
            Err(msg) => {
                let _ = result_tx.send(ViewerFileDropOutcome::Unsupported(msg));
                return (result_rx, progress_rx);
            }
        };
        let (cancel_tx, _initial_cancel_rx) = watch::channel(false);
        self.inflight_transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(transfer_id, cancel_tx.clone());
        let session = self.session.clone();
        let allow_input = self.allow_input;
        let relay_clamp = Arc::clone(&self.relay_clamp);
        let sem = Arc::clone(&self.sem);
        let pacing = self.pacing;
        let pacing_policy = self.pacing_policy;
        let active_lazy_mounts = Arc::clone(&self.active_lazy_mounts);
        let inflight_transfers = Arc::clone(&self.inflight_transfers);
        let shutdown_rx = self.shutdown_rx.clone();
        tokio::spawn(async move {
            let outcome = execute_outgoing_file_drop_with_policy(
                session,
                transfer_id,
                PifsDirection::HostToViewer,
                allow_input,
                relay_clamp,
                sem,
                pacing,
                pacing_policy,
                allowed_capabilities,
                active_lazy_mounts,
                inflight_transfers,
                paths,
                origin,
                target,
                max_quota_bytes,
                effective_lazy,
                cancel_tx,
                progress_tx,
                shutdown_rx,
            )
            .await;
            let _ = result_tx.send(outcome);
        });
        (result_rx, progress_rx)
    }

    /// Same as [`Self::send_file_drop_to_viewer`], emitting throttled [`PifsTransferProgress`]
    /// updates on `progress_tx` when provided.
    pub async fn send_file_drop_to_viewer_with_progress(
        &self,
        paths: Vec<PathBuf>,
        origin: DropOrigin,
        target: Option<DropTargetHint>,
        max_quota_bytes: u64,
        lazy_supported: bool,
        progress_tx: Option<watch::Sender<PifsTransferProgress>>,
    ) -> ViewerFileDropOutcome {
        if let Err(reason) = evaluate_file_transfer_policy(
            self.allow_input,
            !self.relay_clamp.clipboard_allowed(),
            0,
            max_quota_bytes,
        ) {
            return ViewerFileDropOutcome::Rejected(reason);
        }
        let allowed_capabilities = self.capabilities();
        let effective_lazy = match resolve_outgoing_lazy_mode(allowed_capabilities, lazy_supported)
        {
            Ok(lazy) => lazy,
            Err(msg) => return ViewerFileDropOutcome::Unsupported(msg),
        };
        let transfer_id = next_pifs_transfer_id();
        let (cancel_tx, _initial_cancel_rx) = watch::channel(false);
        self.inflight_transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(transfer_id, cancel_tx.clone());
        let progress_tx = match progress_tx {
            Some(tx) => {
                let _ = tx.send(PifsTransferProgress::initial(
                    transfer_id,
                    PifsDirection::HostToViewer,
                ));
                tx
            }
            None => {
                watch::channel(PifsTransferProgress::initial(
                    transfer_id,
                    PifsDirection::HostToViewer,
                ))
                .0
            }
        };
        execute_outgoing_file_drop_with_policy(
            self.session.clone(),
            transfer_id,
            PifsDirection::HostToViewer,
            self.allow_input,
            Arc::clone(&self.relay_clamp),
            Arc::clone(&self.sem),
            self.pacing,
            self.pacing_policy,
            allowed_capabilities,
            Arc::clone(&self.active_lazy_mounts),
            Arc::clone(&self.inflight_transfers),
            paths,
            origin,
            target,
            max_quota_bytes,
            effective_lazy,
            cancel_tx,
            progress_tx,
            self.shutdown_rx.clone(),
        )
        .await
    }

    /// Cancel an in-flight eager transfer or active lazy mount initiated by the host.
    #[must_use]
    pub fn cancel_file_drop(&self, transfer_id: u64) -> bool {
        let mut cancelled = false;
        if let Some(tx) = self
            .inflight_transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&transfer_id)
        {
            tx.send_replace(true);
            cancelled = true;
        }
        if let Some(entry) = self
            .active_lazy_mounts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .find(|e| e.summary.transfer_id == transfer_id)
            .cloned()
        {
            entry.revoke_tx.send_replace(true);
            cancelled = true;
        }
        cancelled
    }

    /// Revoke and prune a single host-originated lazy mount without affecting siblings.
    #[must_use]
    pub fn unmount_lazy_drop(&self, transfer_id: u64) -> bool {
        let removed = {
            let mut guard = self
                .active_lazy_mounts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.retain(ActiveLazyMountEntry::is_live);
            guard
                .iter()
                .position(|e| e.summary.transfer_id == transfer_id)
                .map(|idx| guard.swap_remove(idx))
        };
        if let Some(entry) = removed {
            entry.revoke_tx.send_replace(true);
            true
        } else {
            false
        }
    }

    /// Snapshot of currently active host-originated lazy mounts.
    #[must_use]
    pub fn active_lazy_mounts(&self) -> Vec<ActiveLazyMountSummary> {
        let mut guard = self
            .active_lazy_mounts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.retain(ActiveLazyMountEntry::is_live);
        guard
            .iter()
            .map(ActiveLazyMountEntry::live_summary)
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Live pinned-session host & viewer acceptors (bounded concurrency + clamp/stop revoke)
// ---------------------------------------------------------------------------

/// Isolated background task accepting incoming `PIFS` bi-streams on a live host `VO`
/// [`PeerSession`], gated by a bounded semaphore ([`PIFS_MAX_CONCURRENT_TRANSFERS`]).
///
/// Active eager transfers and lazy mounts are revoked immediately on session shutdown or
/// whenever `relay_clamp` enters `HardNoRelay`.
pub async fn run_host_pifs_acceptor(
    session: PeerSession,
    allow_input: bool,
    relay_clamp: Arc<RelayClampGovernor>,
    config: HostPifsConfig,
    stats: Arc<PinnedHostStats>,
    shutdown_rx: watch::Receiver<bool>,
) {
    run_pifs_acceptor_inner(
        session,
        allow_input,
        relay_clamp,
        None,
        config,
        stats,
        shutdown_rx,
    )
    .await;
}

/// Symmetric viewer-side acceptor task receiving incoming host-to-viewer `PIFS` bi-streams
/// on the viewer's live Quinn `VO` [`PeerSession`].
///
/// Enforces the exact same `allow_input`, `HardNoRelay`, `ViewOnly`, and bounded-concurrency
/// gates as [`run_host_pifs_acceptor`], plus fail-closed [`PifsCapabilities`] gating read
/// dynamically from `capabilities` (so late negotiation updates apply immediately).
pub async fn run_viewer_pifs_acceptor(
    session: PeerSession,
    allow_input: bool,
    relay_clamp: Arc<RelayClampGovernor>,
    capabilities: Arc<Mutex<Option<PifsCapabilities>>>,
    config: PifsReceiverConfig,
    stats: Arc<PinnedHostStats>,
    shutdown_rx: watch::Receiver<bool>,
) {
    run_pifs_acceptor_inner(
        session,
        allow_input,
        relay_clamp,
        Some(capabilities),
        config,
        stats,
        shutdown_rx,
    )
    .await;
}

async fn run_pifs_acceptor_inner(
    session: PeerSession,
    allow_input: bool,
    relay_clamp: Arc<RelayClampGovernor>,
    capabilities: Option<Arc<Mutex<Option<PifsCapabilities>>>>,
    config: HostPifsConfig,
    stats: Arc<PinnedHostStats>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let sem = Arc::new(Semaphore::new(PIFS_MAX_CONCURRENT_TRANSFERS));
    let mut abort = relay_clamp.clipboard_abort_signal();
    let mut clamped = !relay_clamp.clipboard_allowed();
    let (mut revoke_tx, mut revoke_rx) = watch::channel(clamped);
    // Guarantee every spawned child task sees revocation even if this acceptor exits, panics,
    // or is aborted on timeout.
    struct RevokeChildrenOnDrop(watch::Sender<bool>);
    impl Drop for RevokeChildrenOnDrop {
        fn drop(&mut self) {
            self.0.send_replace(true);
        }
    }
    let mut revoke_guard = RevokeChildrenOnDrop(revoke_tx.clone());

    loop {
        if *shutdown_rx.borrow() {
            revoke_tx.send_replace(true);
            return;
        }
        let chan = tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    revoke_tx.send_replace(true);
                    return;
                }
                continue;
            }
            () = async {
                if clamped {
                    abort.resumed().await;
                } else {
                    abort.aborted().await;
                }
            } => {
                // Rearm at the latest clamp-entry counter so returning to direct never
                // spins forever on a stale `entries != armed_entries` match in the biased select.
                let now_clamped = !abort.rearm();
                revoke_tx.send_replace(true);
                let (ntx, nrx) = watch::channel(now_clamped);
                revoke_tx = ntx;
                revoke_rx = nrx;
                revoke_guard.0 = revoke_tx.clone();
                clamped = now_clamped;
                continue;
            }
            res = session.accept_pifs_channel() => match res {
                Ok(c) => c,
                Err(err) if err.is_connection_closed() => {
                    revoke_tx.send_replace(true);
                    return;
                }
                Err(err) => {
                    // H6: keep the acceptor alive across per-stream header/reset errors.
                    eprintln!("[plugged-in-session] ignoring per-stream PIFS open error: {err}");
                    continue;
                }
            }
        };

        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
            let mut full_chan = chan;
            full_chan.cancel();
            stats.record_pifs_rejected();
            continue;
        };

        // Fail closed on negotiated PifsCapabilities (intersecting viewer slot, config, and stats).
        let slot_caps = capabilities.as_ref().and_then(|slot| {
            *slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        });
        let caps_snapshot = intersect_pifs_capabilities(
            intersect_pifs_capabilities(slot_caps, config.allowed_capabilities),
            stats.pifs_capabilities(),
        );
        if matches!(caps_snapshot, Some(caps) if caps.is_empty()) {
            let mut rejected_chan = chan;
            rejected_chan.cancel();
            stats.record_pifs_rejected();
            continue;
        }

        let policy = PifsPolicy {
            allow_input: allow_input && config.allow_input,
            is_capped_relay: config.relay_in_use || !relay_clamp.clipboard_allowed(),
            max_quota_bytes: config.max_quota_bytes,
        };
        let staging_root = config.staging_root.clone();
        let mode_pref = config.mode_pref;
        let rpc_timeout = config.rpc_timeout;
        let on_drop = config.on_drop.clone();
        let task_revoke = revoke_rx.clone();
        let task_stats = Arc::clone(&stats);

        tokio::spawn(async move {
            let _permit = permit;
            let res = handle_incoming_pifs_channel_with_caps(
                chan,
                policy,
                &staging_root,
                mode_pref,
                caps_snapshot,
                rpc_timeout,
                Some(task_revoke),
                |_| {},
            )
            .await;
            match res {
                Ok(outcome) => {
                    task_stats.record_pifs_accepted();
                    // L2: do NOT bump `pifs_lazy_mounts_active` here; `HostPifsManager` acquires
                    // an RAII `ActiveLazyMountGuard` only after the kernel mount succeeds.
                    if let Some(cb) = on_drop {
                        cb(outcome);
                    }
                }
                Err(_) => {
                    task_stats.record_pifs_rejected();
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugged_in_transport::{PathKind, QuicPeer};

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "plugged-in-pifs-test-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn loopback_pair() -> (PeerSession, PeerSession) {
        let server = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let addr = server.local_addr().unwrap();
        let client = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let srv_task = tokio::spawn(async move { server.accept().await.unwrap().unwrap() });
        let cli = client.connect(addr, PathKind::DirectLan).await.unwrap();
        let srv = srv_task.await.unwrap();
        (cli, srv)
    }

    #[test]
    fn catalog_rejects_symlinks_and_special_files() {
        let dir = unique_temp_dir("symlink");
        let real_file = dir.join("real.txt");
        fs::write(&real_file, b"secret").unwrap();

        #[cfg(unix)]
        {
            // Direct symlink must be rejected.
            let direct_link = dir.join("link.txt");
            std::os::unix::fs::symlink(&real_file, &direct_link).unwrap();
            let err = PifsOfferCatalog::from_paths(std::slice::from_ref(&direct_link), 1024 * 1024)
                .unwrap_err();
            assert!(
                matches!(err, PifsError::SymlinkRejected(_)),
                "expected SymlinkRejected, got {err:?}"
            );

            // Symlink nested inside a dropped directory must also be rejected.
            let sub = dir.join("folder");
            fs::create_dir_all(&sub).unwrap();
            fs::write(sub.join("ok.txt"), b"hello").unwrap();
            std::os::unix::fs::symlink("/etc/hosts", sub.join("escape.txt")).unwrap();
            let err =
                PifsOfferCatalog::from_paths(std::slice::from_ref(&sub), 1024 * 1024).unwrap_err();
            assert!(
                matches!(err, PifsError::SymlinkRejected(_)),
                "expected nested SymlinkRejected, got {err:?}"
            );

            // Unix domain socket (special file) must be rejected.
            // Use a short `/tmp/pi-sock-<pid>-<counter>.sock` path to stay well under macOS
            // `SUN_LEN` (104 bytes) and clean it up unconditionally on drop.
            static SOCK_COUNTER: AtomicU64 = AtomicU64::new(0);
            struct SockCleanup(PathBuf);
            impl Drop for SockCleanup {
                fn drop(&mut self) {
                    let _ = fs::remove_file(&self.0);
                }
            }
            let sock_path = PathBuf::from(format!(
                "/tmp/pi-sock-{}-{}.sock",
                std::process::id(),
                SOCK_COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_file(&sock_path);
            let _cleanup = SockCleanup(sock_path.clone());
            let _listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
            let err = PifsOfferCatalog::from_paths(std::slice::from_ref(&sock_path), 1024 * 1024)
                .unwrap_err();
            assert!(
                matches!(err, PifsError::SpecialFileRejected(_)),
                "expected SpecialFileRejected, got {err:?}"
            );
        }

        // Valid regular file succeeds with handle >= 2.
        let cat = PifsOfferCatalog::from_paths(&[real_file], 1024).unwrap();
        assert_eq!(cat.offer().entries.len(), 1);
        assert!(cat.offer().entries[0].handle >= 2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn rung1_eager_drop_transfers_multi_file_and_nested_folder_with_0600_perms() {
        let src_dir = unique_temp_dir("src-eager");
        let stage_dir = unique_temp_dir("stage-eager");

        let top_file = src_dir.join("notes.txt");
        let top_bytes = b"top level notes payload".to_vec();
        fs::write(&top_file, &top_bytes).unwrap();

        let empty_file = src_dir.join("empty.bin");
        fs::write(&empty_file, b"").unwrap();

        let folder = src_dir.join("bundle");
        let nested = folder.join("sub");
        fs::create_dir_all(&nested).unwrap();
        let big_bytes: Vec<u8> = (0..(PIFS_MAX_CHUNK_BYTES * 2 + 137))
            .map(|i| (i % 251) as u8)
            .collect();
        fs::write(nested.join("big.bin"), &big_bytes).unwrap();

        let catalog =
            PifsOfferCatalog::from_paths(&[top_file, empty_file, folder], 10 * 1024 * 1024)
                .unwrap();
        let policy = PifsPolicy {
            allow_input: true,
            is_capped_relay: false,
            max_quota_bytes: 10 * 1024 * 1024,
        };

        let (cli, srv) = loopback_pair().await;
        let srv_task_handle = srv.clone();
        let stage_clone = stage_dir.clone();
        let host_task = tokio::spawn(async move {
            let chan = srv_task_handle.accept_pifs_channel().await.unwrap();
            receive_file_offer_eager(chan, policy, &stage_clone)
                .await
                .unwrap()
        });

        let mode = send_file_offer_eager(&cli, &catalog, policy, None)
            .await
            .unwrap();
        assert_eq!(mode, TransferMode::EagerStream);

        let drop_res = host_task.await.unwrap();
        drop(srv);
        assert_eq!(drop_res.transfer_id, catalog.offer().transfer_id);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::symlink_metadata(&drop_res.staging_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700, "staging dir must be 0o700");
        }

        let got_notes = drop_res
            .files
            .iter()
            .find(|f| f.rel_path == "notes.txt")
            .unwrap();
        assert_eq!(fs::read(&got_notes.staged_path).unwrap(), top_bytes);

        let got_empty = drop_res
            .files
            .iter()
            .find(|f| f.rel_path == "empty.bin")
            .unwrap();
        assert!(fs::read(&got_empty.staged_path).unwrap().is_empty());

        let got_big = drop_res
            .files
            .iter()
            .find(|f| f.rel_path == "bundle/sub/big.bin")
            .unwrap();
        assert_eq!(fs::read(&got_big.staged_path).unwrap(), big_bytes);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for f in &drop_res.files {
                let mode = fs::symlink_metadata(&f.staged_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
                if f.is_dir {
                    assert_eq!(mode, 0o700, "dir {} must be 0o700", f.rel_path);
                } else {
                    assert_eq!(mode, 0o600, "file {} must be 0o600", f.rel_path);
                }
            }
        }

        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&stage_dir);
    }

    #[tokio::test]
    async fn rung1_rejects_view_only_hard_no_relay_and_quota_exceeded_at_host() {
        let src_dir = unique_temp_dir("src-policy");
        let stage_dir = unique_temp_dir("stage-policy");
        let file_path = src_dir.join("payload.bin");
        fs::write(&file_path, vec![0x42u8; 4096]).unwrap();
        let catalog = PifsOfferCatalog::from_paths(&[file_path], 1024 * 1024).unwrap();

        let permissive = PifsPolicy {
            allow_input: true,
            is_capped_relay: false,
            max_quota_bytes: 1024 * 1024,
        };

        for (host_policy, expected_reason) in [
            (
                PifsPolicy {
                    allow_input: false,
                    is_capped_relay: false,
                    max_quota_bytes: 1024 * 1024,
                },
                FileRejectReason::ViewOnly,
            ),
            (
                PifsPolicy {
                    allow_input: true,
                    is_capped_relay: true,
                    max_quota_bytes: 1024 * 1024,
                },
                FileRejectReason::HardNoRelay,
            ),
            (
                PifsPolicy {
                    allow_input: true,
                    is_capped_relay: false,
                    max_quota_bytes: 1024,
                },
                FileRejectReason::QuotaExceeded,
            ),
        ] {
            let (cli, srv) = loopback_pair().await;
            let srv_task_handle = srv.clone();
            let stage_clone = stage_dir.clone();
            let host_task = tokio::spawn(async move {
                let chan = srv_task_handle.accept_pifs_channel().await.unwrap();
                receive_file_offer_eager(chan, host_policy, &stage_clone).await
            });

            // Even with a permissive viewer, the host MUST independently reject.
            let cli_err = send_file_offer_eager(&cli, &catalog, permissive, None)
                .await
                .unwrap_err();
            assert!(
                matches!(cli_err, PifsError::Rejected(r) if r == expected_reason),
                "expected viewer Rejected({expected_reason:?}), got {cli_err:?}"
            );
            let host_err = host_task.await.unwrap().unwrap_err();
            drop(srv);
            assert!(
                matches!(host_err, PifsError::Rejected(r) if r == expected_reason),
                "expected host Rejected({expected_reason:?}), got {host_err:?}"
            );
        }

        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&stage_dir);
    }

    #[tokio::test]
    async fn rung1_rejects_oversized_chunk_stream_exceeding_declared_size() {
        let stage_dir = unique_temp_dir("stage-oversize");
        let policy = PifsPolicy {
            allow_input: true,
            is_capped_relay: false,
            max_quota_bytes: 1024 * 1024,
        };

        let (cli, srv) = loopback_pair().await;
        let stage_clone = stage_dir.clone();
        let host_task = tokio::spawn(async move {
            let chan = srv.accept_pifs_channel().await.unwrap();
            receive_file_offer_eager(chan, policy, &stage_clone).await
        });

        let mut chan = cli.open_pifs_channel().await.unwrap();
        // Lie and declare 10 bytes, then send 64 bytes.
        chan.send(&PifsMessage::FileOffer(FileOffer {
            transfer_id: 777,
            origin: DropOrigin::CanvasDrop,
            target: None,
            entries: vec![FileEntryMeta {
                handle: 2,
                name: "lie.bin".to_owned(),
                rel_path: "lie.bin".to_owned(),
                size_bytes: 10,
                is_dir: false,
                mtime_unix_s: 0,
                mime_hint: None,
            }],
            lazy_supported: false,
        }))
        .await
        .unwrap();

        match chan.recv().await.unwrap().unwrap() {
            PifsMessage::FileAccept(a) => assert_eq!(a.mode, TransferMode::EagerStream),
            other => panic!("expected FileAccept, got {other:?}"),
        }

        chan.send(&PifsMessage::FileChunk(FileChunk {
            transfer_id: 777,
            handle: 2,
            offset: 0,
            data: vec![0xAA; 64],
            eof: true,
        }))
        .await
        .unwrap();

        let host_err = host_task.await.unwrap().unwrap_err();
        assert!(
            matches!(
                host_err,
                PifsError::SizeMismatch {
                    handle: 2,
                    expected: 10,
                    actual: 64
                }
            ),
            "expected SizeMismatch, got {host_err:?}"
        );
        // Staging directory must have been cleaned up on failure.
        assert!(!stage_dir.join("777").exists());

        let _ = fs::remove_dir_all(&stage_dir);
    }

    #[tokio::test]
    async fn rung2_lazy_mount_serves_stat_readdir_and_exact_range_reads_without_eager_copy() {
        let src_dir = unique_temp_dir("src-lazy");
        let stage_dir = unique_temp_dir("stage-lazy");
        let sub = src_dir.join("media");
        fs::create_dir_all(&sub).unwrap();
        let data: Vec<u8> = (0..(PIFS_MAX_CHUNK_BYTES * 2 + 500))
            .map(|i| ((i * 31) % 256) as u8)
            .collect();
        fs::write(sub.join("clip.bin"), &data).unwrap();

        let catalog = PifsOfferCatalog::from_paths(&[sub], 10 * 1024 * 1024).unwrap();
        let policy = PifsPolicy {
            allow_input: true,
            is_capped_relay: false,
            max_quota_bytes: 10 * 1024 * 1024,
        };

        let (cli, srv) = loopback_pair().await;

        let cli_cat = catalog.clone();
        let active = send_file_offer(&cli, &cli_cat, policy, PIFS_DEFAULT_OFFER_TIMEOUT, None);
        let host_fut = async {
            let chan = srv.accept_pifs_channel().await.unwrap();
            handle_incoming_pifs_channel(
                chan,
                policy,
                &stage_dir,
                TransferMode::LazyMount,
                None,
                |_| {},
            )
            .await
            .unwrap()
        };
        let (cli_res, outcome) = tokio::join!(active, host_fut);
        let lazy_handle = match cli_res.unwrap() {
            ClientPifsResult::LazyMountActive { handle, .. } => handle,
            ClientPifsResult::EagerCompleted { .. } => panic!("expected LazyMountActive"),
        };

        let lazy_fs = match outcome {
            IncomingPifsOutcome::Lazy { fs, .. } => fs,
            IncomingPifsOutcome::Eager(_) => panic!("expected Lazy outcome"),
        };

        // Nothing should have been eagerly copied into staging_root.
        assert_eq!(fs::read_dir(&stage_dir).unwrap().count(), 0);

        let fs_blocking = Arc::clone(&lazy_fs);
        let expected_data = data.clone();
        tokio::task::spawn_blocking(move || {
            let root = fs_blocking.stat(LAZY_FS_ROOT_HANDLE).unwrap();
            assert!(root.is_dir);
            assert_eq!(root.handle, LAZY_FS_ROOT_HANDLE);

            let top = fs_blocking.readdir(LAZY_FS_ROOT_HANDLE).unwrap();
            assert_eq!(top.len(), 1);
            assert_eq!(top[0].name, "media");
            assert!(top[0].is_dir);

            let looked_up = fs_blocking.lookup(top[0].handle, "clip.bin").unwrap();
            assert_eq!(looked_up.size_bytes, expected_data.len() as u64);

            let st = fs_blocking.stat(looked_up.handle).unwrap();
            assert_eq!(st.name, "clip.bin");
            assert_eq!(st.size_bytes, expected_data.len() as u64);

            // Exact mid-file slice spanning across the 256 KiB RPC chunk boundary.
            let mid_start = 123_456u64;
            let mid_len = 300_000u32;
            let slice = fs_blocking
                .read_range(looked_up.handle, mid_start, mid_len)
                .unwrap();
            assert_eq!(
                slice,
                &expected_data[mid_start as usize..(mid_start as usize + mid_len as usize)]
            );

            // Tail read past EOF clamps cleanly to remaining bytes.
            let tail_start = (expected_data.len() - 50) as u64;
            let tail = fs_blocking
                .read_range(looked_up.handle, tail_start, 500)
                .unwrap();
            assert_eq!(tail, &expected_data[tail_start as usize..]);

            // Out-of-bounds offset fails with OutOfBounds.
            assert_eq!(
                fs_blocking.read_range(looked_up.handle, expected_data.len() as u64 + 10, 16),
                Err(LazyFsError::OutOfBounds)
            );
        })
        .await
        .unwrap();

        lazy_handle.revoke();
        assert_eq!(lazy_handle.wait_closed().await, LazyOfferClosure::Revoked);
        lazy_fs.revoke();

        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&stage_dir);
    }

    #[tokio::test]
    async fn rung2_lazy_mount_returns_revoked_after_session_teardown() {
        let src_dir = unique_temp_dir("src-revoke");
        let stage_dir = unique_temp_dir("stage-revoke");
        let file_path = src_dir.join("doc.txt");
        fs::write(&file_path, b"hello lazy world").unwrap();

        let catalog = PifsOfferCatalog::from_paths(&[file_path], 1024 * 1024).unwrap();
        let file_handle = catalog.offer().entries[0].handle;
        let policy = PifsPolicy {
            allow_input: true,
            is_capped_relay: false,
            max_quota_bytes: 1024 * 1024,
        };

        let (cli, srv) = loopback_pair().await;
        let (stop_tx, stop_rx) = watch::channel(false);

        let cli_cat = catalog.clone();
        let (cli_res, host_res) = tokio::join!(
            send_file_offer(
                &cli,
                &cli_cat,
                policy,
                PIFS_DEFAULT_OFFER_TIMEOUT,
                Some(stop_rx),
            ),
            async {
                let chan = srv.accept_pifs_channel().await.unwrap();
                handle_incoming_pifs_channel(
                    chan,
                    policy,
                    &stage_dir,
                    TransferMode::LazyMount,
                    None,
                    |_| {},
                )
                .await
            }
        );
        let lazy_handle = match cli_res.unwrap() {
            ClientPifsResult::LazyMountActive { handle, .. } => handle,
            ClientPifsResult::EagerCompleted { .. } => panic!("expected LazyMountActive"),
        };
        let lazy_fs = match host_res.unwrap() {
            IncomingPifsOutcome::Lazy { fs, .. } => fs,
            IncomingPifsOutcome::Eager(_) => panic!("expected Lazy outcome"),
        };

        // Confirm read works before teardown.
        let fs_ok = Arc::clone(&lazy_fs);
        let before = tokio::task::spawn_blocking(move || fs_ok.read_range(file_handle, 0, 5))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(before, b"hello");

        // Trigger session teardown on the sender side.
        let _ = stop_tx.send(true);
        assert_eq!(lazy_handle.wait_closed().await, LazyOfferClosure::Revoked);

        // Give the async driver a moment to observe the cancel frame, then verify Revoked.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let fs_rev = Arc::clone(&lazy_fs);
        tokio::task::spawn_blocking(move || {
            assert_eq!(
                fs_rev.read_range(file_handle, 0, 5),
                Err(LazyFsError::Revoked)
            );
            assert_eq!(fs_rev.stat(file_handle), Err(LazyFsError::Revoked));
            assert_eq!(
                fs_rev.readdir(LAZY_FS_ROOT_HANDLE),
                Err(LazyFsError::Revoked)
            );
            assert_eq!(
                fs_rev.lookup(LAZY_FS_ROOT_HANDLE, "doc.txt"),
                Err(LazyFsError::Revoked)
            );
        })
        .await
        .unwrap();

        // Also test explicit host-side revoke().
        let (cli2, srv2) = loopback_pair().await;
        let cli_cat2 = catalog.clone();
        let (cli_res2, host_res2) = tokio::join!(
            send_file_offer(&cli2, &cli_cat2, policy, PIFS_DEFAULT_OFFER_TIMEOUT, None),
            async {
                let chan2 = srv2.accept_pifs_channel().await.unwrap();
                handle_incoming_pifs_channel(
                    chan2,
                    policy,
                    &stage_dir,
                    TransferMode::LazyMount,
                    None,
                    |_| {},
                )
                .await
            }
        );
        let lazy_handle2 = match cli_res2.unwrap() {
            ClientPifsResult::LazyMountActive { handle, .. } => handle,
            ClientPifsResult::EagerCompleted { .. } => panic!("expected LazyMountActive"),
        };
        let fs2 = match host_res2.unwrap() {
            IncomingPifsOutcome::Lazy { fs, .. } => fs,
            IncomingPifsOutcome::Eager(_) => panic!("expected Lazy outcome"),
        };
        fs2.revoke();
        let fs2_check = Arc::clone(&fs2);
        tokio::task::spawn_blocking(move || {
            assert_eq!(fs2_check.stat(file_handle), Err(LazyFsError::Revoked));
            assert_eq!(
                fs2_check.read_range(file_handle, 0, 4),
                Err(LazyFsError::Revoked)
            );
        })
        .await
        .unwrap();
        let _ = lazy_handle2.wait_closed().await;

        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&stage_dir);
    }

    #[tokio::test]
    async fn h1_eager_non_clobbering_preserves_case_unicode_and_disambiguates_collisions() {
        let src_dir = unique_temp_dir("src-h1");
        let stage_dir = unique_temp_dir("stage-h1");

        // Pre-verify direct collision disambiguation (`stem (2).ext`, `stem (3).ext`, dotfiles).
        let coll_dir = unique_temp_dir("coll-h1");
        let t1 = coll_dir.join(".t1.tmp");
        let t2 = coll_dir.join(".t2.tmp");
        let t3 = coll_dir.join(".t3.tmp");
        fs::write(&t1, b"first").unwrap();
        fs::write(&t2, b"second").unwrap();
        fs::write(&t3, b"third").unwrap();
        let p1 = finalize_non_clobbering(&t1, &coll_dir, "Report.pdf").unwrap();
        let p2 = finalize_non_clobbering(&t2, &coll_dir, "Report.pdf").unwrap();
        let p3 = finalize_non_clobbering(&t3, &coll_dir, "Report.pdf").unwrap();
        assert_eq!(p1.file_name().unwrap().to_str().unwrap(), "Report.pdf");
        assert_eq!(p2.file_name().unwrap().to_str().unwrap(), "Report (2).pdf");
        assert_eq!(p3.file_name().unwrap().to_str().unwrap(), "Report (3).pdf");
        assert_eq!(fs::read(&p1).unwrap(), b"first");
        assert_eq!(fs::read(&p2).unwrap(), b"second");
        assert_eq!(fs::read(&p3).unwrap(), b"third");
        assert!(!t1.exists() && !t2.exists() && !t3.exists());
        let _ = fs::remove_dir_all(&coll_dir);

        // Offer BOTH `Report.pdf` & `report.pdf` AND NFC `caf\u{00e9}.txt` & NFD `cafe\u{0301}.txt`.
        // On case-insensitive / Unicode-normalizing filesystems (e.g. macOS APFS), creating both
        // source files in the same dir fails with EEXIST, so place colliding pairs in separate
        // source dirs and send them in a single offer into one destination dir.
        let src_a = src_dir.join("a");
        let src_b = src_dir.join("b");
        fs::create_dir_all(&src_a).unwrap();
        fs::create_dir_all(&src_b).unwrap();
        let upper = src_a.join("Report.pdf");
        let lower = src_b.join("report.pdf");
        let nfc = src_a.join("caf\u{00e9}.txt");
        let nfd = src_b.join("cafe\u{0301}.txt");
        fs::write(&upper, b"UPPER-REPORT").unwrap();
        fs::write(&lower, b"lower-report").unwrap();
        fs::write(&nfc, b"NFC-CAFE").unwrap();
        fs::write(&nfd, b"NFD-CAFE").unwrap();

        let catalog = PifsOfferCatalog::from_paths(&[upper, lower, nfc, nfd], 1024 * 1024).unwrap();
        assert_eq!(catalog.offer().entries.len(), 4);

        let policy = PifsPolicy {
            allow_input: true,
            is_capped_relay: false,
            max_quota_bytes: 1024 * 1024,
        };
        let (cli, srv) = loopback_pair().await;
        let srv_task_handle = srv.clone();
        let stage_clone = stage_dir.clone();
        let host_task = tokio::spawn(async move {
            let chan = srv_task_handle.accept_pifs_channel().await.unwrap();
            receive_file_offer_eager(chan, policy, &stage_clone)
                .await
                .unwrap()
        });
        let mode = send_file_offer_eager(&cli, &catalog, policy, None)
            .await
            .unwrap();
        assert_eq!(mode, TransferMode::EagerStream);
        let drop_res = host_task.await.unwrap();
        drop(srv);
        assert_eq!(drop_res.files.len(), 4);

        // ALL 4 files must survive on disk with distinct paths and exact contents.
        let saved_paths: HashSet<PathBuf> = drop_res
            .files
            .iter()
            .map(|f| f.staged_path.clone())
            .collect();
        assert_eq!(saved_paths.len(), 4, "all 4 staged paths must be distinct");
        let contents: HashSet<Vec<u8>> = drop_res
            .files
            .iter()
            .map(|f| fs::read(&f.staged_path).unwrap())
            .collect();
        assert_eq!(
            contents,
            HashSet::from([
                b"UPPER-REPORT".to_vec(),
                b"lower-report".to_vec(),
                b"NFC-CAFE".to_vec(),
                b"NFD-CAFE".to_vec(),
            ])
        );

        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&stage_dir);
    }

    #[tokio::test]
    async fn h2_lazy_rpc_stall_times_out_and_fails_subsequent_calls_immediately() {
        let stage_dir = unique_temp_dir("stage-h2");
        let (cli, srv) = loopback_pair().await;
        let policy = PifsPolicy {
            allow_input: true,
            is_capped_relay: false,
            max_quota_bytes: 1024 * 1024,
        };
        let short_timeout = Duration::from_millis(150);

        let host_fut = async {
            let chan = srv.accept_pifs_channel().await.unwrap();
            handle_incoming_pifs_channel_with_timeout(
                chan,
                policy,
                &stage_dir,
                TransferMode::LazyMount,
                short_timeout,
                None,
                |_| {},
            )
            .await
            .unwrap()
        };

        // Peer accepts LazyMount, then stalls forever without answering any FsStatReq.
        let peer_task = tokio::spawn(async move {
            let mut ch = cli.open_pifs_channel().await.unwrap();
            ch.send(&PifsMessage::FileOffer(FileOffer {
                transfer_id: 901,
                origin: DropOrigin::CanvasDrop,
                target: None,
                entries: vec![FileEntryMeta {
                    handle: 2,
                    name: "stall.bin".to_owned(),
                    rel_path: "stall.bin".to_owned(),
                    size_bytes: 4096,
                    is_dir: false,
                    mtime_unix_s: 0,
                    mime_hint: None,
                }],
                lazy_supported: true,
            }))
            .await
            .unwrap();
            let _accept = ch.recv().await.unwrap().unwrap();
            // Hold stream open and intentionally ignore requests.
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let lazy_fs = match host_fut.await {
            IncomingPifsOutcome::Lazy { fs, .. } => fs,
            IncomingPifsOutcome::Eager(_) => panic!("expected Lazy outcome"),
        };

        let fs1 = Arc::clone(&lazy_fs);
        let t0 = Instant::now();
        let err1 = tokio::task::spawn_blocking(move || fs1.read_range(2, 0, 16))
            .await
            .unwrap()
            .unwrap_err();
        let elapsed1 = t0.elapsed();
        assert!(
            matches!(err1, LazyFsError::Io(_) | LazyFsError::Revoked),
            "expected timeout/revoked, got {err1:?}"
        );
        assert!(
            elapsed1 < Duration::from_secs(1),
            "first stalled RPC must time out promptly (took {elapsed1:?})"
        );
        assert!(lazy_fs.is_revoked(), "timeout must revoke lazy fs");

        // Subsequent calls (including 0-RTT metadata) must fail immediately with Revoked.
        let fs2 = Arc::clone(&lazy_fs);
        let t1 = Instant::now();
        let (stat_err, read_err) =
            tokio::task::spawn_blocking(move || (fs2.stat(2), fs2.read_range(2, 0, 16)))
                .await
                .unwrap();
        assert_eq!(stat_err, Err(LazyFsError::Revoked));
        assert_eq!(read_err, Err(LazyFsError::Revoked));
        assert!(t1.elapsed() < Duration::from_millis(100));

        peer_task.abort();
        let _ = fs::remove_dir_all(&stage_dir);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn h3_current_thread_runtime_timers_keep_firing_during_file_io() {
        let src_dir = unique_temp_dir("src-h3");
        let stage_dir = unique_temp_dir("stage-h3");
        let payload: Vec<u8> = (0..(PIFS_MAX_CHUNK_BYTES * 4))
            .map(|i| (i % 253) as u8)
            .collect();
        let file_path = src_dir.join("large.bin");
        fs::write(&file_path, &payload).unwrap();

        let catalog = tokio::task::spawn_blocking({
            let p = file_path.clone();
            move || PifsOfferCatalog::from_paths(&[p], 10 * 1024 * 1024).unwrap()
        })
        .await
        .unwrap();
        let policy = PifsPolicy {
            allow_input: true,
            is_capped_relay: false,
            max_quota_bytes: 10 * 1024 * 1024,
        };

        let ticks = Arc::new(AtomicU64::new(0));
        let ticks_task = Arc::clone(&ticks);
        let timer = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(5));
            for _ in 0..20 {
                interval.tick().await;
                ticks_task.fetch_add(1, Ordering::Relaxed);
            }
        });

        let (cli, srv) = loopback_pair().await;
        let srv_task_handle = srv.clone();
        let stage_clone = stage_dir.clone();
        let host_task = tokio::spawn(async move {
            let chan = srv_task_handle.accept_pifs_channel().await.unwrap();
            receive_file_offer_eager(chan, policy, &stage_clone)
                .await
                .unwrap()
        });
        let mode = send_file_offer_eager(&cli, &catalog, policy, None)
            .await
            .unwrap();
        assert_eq!(mode, TransferMode::EagerStream);
        let _ = host_task.await.unwrap();
        drop(srv);
        timer.await.unwrap();
        assert!(ticks.load(Ordering::Relaxed) >= 20);

        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&stage_dir);
    }

    #[tokio::test]
    async fn h6_host_acceptor_survives_bad_header_stream_and_accepts_subsequent_drop() {
        let src_dir = unique_temp_dir("src-h6");
        let stage_dir = unique_temp_dir("stage-h6");
        let file_path = src_dir.join("after_bad.txt");
        fs::write(&file_path, b"survived bad stream").unwrap();

        let catalog = PifsOfferCatalog::from_paths(&[file_path], 1024 * 1024).unwrap();
        let policy = PifsPolicy {
            allow_input: true,
            is_capped_relay: false,
            max_quota_bytes: 1024 * 1024,
        };
        let stats = Arc::new(PinnedHostStats::new());
        let clamp = Arc::new(RelayClampGovernor::new(
            plugged_in_protocol::RelayFallbackPolicy::CappedRecovery,
        ));
        let (stop_tx, stop_rx) = watch::channel(false);
        let (drop_tx, drop_rx) = oneshot::channel();
        let drop_tx = Arc::new(Mutex::new(Some(drop_tx)));
        let cfg = HostPifsConfig {
            staging_root: stage_dir.clone(),
            max_quota_bytes: 1024 * 1024,
            mode_pref: TransferMode::EagerStream,
            allow_input: true,
            relay_in_use: false,
            rpc_timeout: PIFS_DEFAULT_RPC_TIMEOUT,
            allowed_capabilities: None,
            on_drop: Some(Arc::new(move |outcome| {
                if let Some(tx) = drop_tx.lock().unwrap().take() {
                    let _ = tx.send(outcome);
                }
            })),
        };

        let (cli, srv) = loopback_pair().await;
        let acceptor = tokio::spawn(run_host_pifs_acceptor(
            srv,
            true,
            clamp,
            cfg,
            Arc::clone(&stats),
            stop_rx,
        ));

        // 1. Open a malformed/non-PIFS bi-stream that causes accept_pifs_channel() to fail
        //    with a per-stream header error (NOT connection close).
        let mut bad_ch = cli.open_control_channel().await.unwrap();
        let _ = bad_ch
            .send(&plugged_in_protocol::ControlMessage::FocusLeave {
                epoch: 0,
                edge_normalized: 0.0,
                applied_acc_x: 0,
                applied_acc_y: 0,
            })
            .await;
        drop(bad_ch);
        tokio::time::sleep(Duration::from_millis(50)).await;

        // 2. Subsequent valid eager drop on the SAME connection MUST succeed!
        let mode = send_file_offer_eager(&cli, &catalog, policy, None)
            .await
            .unwrap();
        assert_eq!(mode, TransferMode::EagerStream);
        let outcome = tokio::time::timeout(Duration::from_secs(2), drop_rx)
            .await
            .unwrap()
            .unwrap();
        match outcome {
            IncomingPifsOutcome::Eager(d) => {
                assert_eq!(d.files.len(), 1);
                assert_eq!(
                    fs::read(&d.files[0].staged_path).unwrap(),
                    b"survived bad stream"
                );
            }
            IncomingPifsOutcome::Lazy { .. } => panic!("expected Eager outcome"),
        }
        assert_eq!(stats.pifs_drops_accepted(), 1);

        let _ = stop_tx.send(true);
        let _ = acceptor.await;
        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&stage_dir);
    }

    #[tokio::test]
    async fn m6_send_file_offer_times_out_when_peer_ignores_file_offer() {
        let src_dir = unique_temp_dir("src-m6");
        let file_path = src_dir.join("ignored.txt");
        fs::write(&file_path, b"hello").unwrap();
        let catalog = PifsOfferCatalog::from_paths(&[file_path], 1024 * 1024).unwrap();
        let policy = PifsPolicy {
            allow_input: true,
            is_capped_relay: false,
            max_quota_bytes: 1024 * 1024,
        };

        let (cli, srv) = loopback_pair().await;
        let silent_host = tokio::spawn(async move {
            let _chan = srv.accept_pifs_channel().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let t0 = Instant::now();
        let err = send_file_offer(&cli, &catalog, policy, Duration::from_millis(120), None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, PifsError::Timeout(_)),
            "expected Timeout, got {err:?}"
        );
        assert!(t0.elapsed() < Duration::from_secs(1));

        silent_host.abort();
        let _ = fs::remove_dir_all(&src_dir);
    }

    #[tokio::test]
    async fn m7_lazy_read_rejects_mutated_source_file_snapshot() {
        let src_dir = unique_temp_dir("src-m7");
        let stage_dir = unique_temp_dir("stage-m7");
        let file_path = src_dir.join("mutable.txt");
        fs::write(&file_path, b"original-content-1234").unwrap();

        let catalog =
            PifsOfferCatalog::from_paths(std::slice::from_ref(&file_path), 1024 * 1024).unwrap();
        let handle = catalog.offer().entries[0].handle;
        let policy = PifsPolicy {
            allow_input: true,
            is_capped_relay: false,
            max_quota_bytes: 1024 * 1024,
        };

        let (cli, srv) = loopback_pair().await;
        let (cli_res, host_res) = tokio::join!(
            send_file_offer(&cli, &catalog, policy, PIFS_DEFAULT_OFFER_TIMEOUT, None),
            async {
                let chan = srv.accept_pifs_channel().await.unwrap();
                handle_incoming_pifs_channel(
                    chan,
                    policy,
                    &stage_dir,
                    TransferMode::LazyMount,
                    None,
                    |_| {},
                )
                .await
                .unwrap()
            }
        );
        let lazy_handle = match cli_res.unwrap() {
            ClientPifsResult::LazyMountActive { handle, .. } => handle,
            ClientPifsResult::EagerCompleted { .. } => panic!("expected LazyMountActive"),
        };
        let lazy_fs = match host_res {
            IncomingPifsOutcome::Lazy { fs, .. } => fs,
            IncomingPifsOutcome::Eager(_) => panic!("expected Lazy outcome"),
        };

        // Mutate the file size and mtime after offering it lazily.
        fs::write(&file_path, b"MUTATED-content-that-is-longer").unwrap();

        let fs_check = Arc::clone(&lazy_fs);
        let err = tokio::task::spawn_blocking(move || fs_check.read_range(handle, 0, 16))
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            matches!(err, LazyFsError::Io(_)),
            "expected stale/IoError after source mutation, got {err:?}"
        );

        lazy_handle.revoke();
        let _ = lazy_handle.wait_closed().await;
        lazy_fs.revoke();
        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&stage_dir);
    }

    #[tokio::test]
    async fn h4_lazy_offer_separates_active_serving_from_terminal_closure() {
        let src_dir = unique_temp_dir("src-h4");
        let stage_dir = unique_temp_dir("stage-h4");
        let file_path = src_dir.join("active.txt");
        fs::write(&file_path, b"live lazy data").unwrap();

        let catalog = PifsOfferCatalog::from_paths(&[file_path], 1024 * 1024).unwrap();
        let file_handle = catalog.offer().entries[0].handle;
        let policy = PifsPolicy {
            allow_input: true,
            is_capped_relay: false,
            max_quota_bytes: 1024 * 1024,
        };

        // Case 1: Host cleanly closes -> LazyOfferClosure::HostClosed (or Revoked/Cancelled).
        let (cli, srv) = loopback_pair().await;
        let (cli_res, host_res) = tokio::join!(
            send_file_offer(&cli, &catalog, policy, PIFS_DEFAULT_OFFER_TIMEOUT, None),
            async {
                let chan = srv.accept_pifs_channel().await.unwrap();
                handle_incoming_pifs_channel(
                    chan,
                    policy,
                    &stage_dir,
                    TransferMode::LazyMount,
                    None,
                    |_| {},
                )
                .await
                .unwrap()
            }
        );
        let (handle1, total_entries, total_bytes) = match cli_res.unwrap() {
            ClientPifsResult::LazyMountActive {
                handle,
                total_entries,
                total_bytes,
                ..
            } => (handle, total_entries, total_bytes),
            ClientPifsResult::EagerCompleted { .. } => panic!("expected LazyMountActive"),
        };
        assert_eq!(total_entries, 1);
        assert_eq!(total_bytes, b"live lazy data".len() as u64);
        let fs1 = match host_res {
            IncomingPifsOutcome::Lazy { fs, .. } => fs,
            IncomingPifsOutcome::Eager(_) => panic!("expected Lazy outcome"),
        };
        let fs1_read = Arc::clone(&fs1);
        let bytes = tokio::task::spawn_blocking(move || fs1_read.read_range(file_handle, 0, 14))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(bytes, b"live lazy data");

        // Host revokes/unmounts -> viewer observes non-success closure (Revoked or Cancelled).
        fs1.revoke();
        let closure1 = handle1.wait_closed().await;
        assert!(
            matches!(
                closure1,
                LazyOfferClosure::Revoked | LazyOfferClosure::Cancelled(_)
            ),
            "expected Revoked or Cancelled on host unmount, got {closure1:?}"
        );

        // Case 2: Viewer revokes -> LazyOfferClosure::Revoked.
        let (cli2, srv2) = loopback_pair().await;
        let (cli_res2, host_res2) = tokio::join!(
            send_file_offer(&cli2, &catalog, policy, PIFS_DEFAULT_OFFER_TIMEOUT, None),
            async {
                let chan2 = srv2.accept_pifs_channel().await.unwrap();
                handle_incoming_pifs_channel(
                    chan2,
                    policy,
                    &stage_dir,
                    TransferMode::LazyMount,
                    None,
                    |_| {},
                )
                .await
                .unwrap()
            }
        );
        let handle2 = match cli_res2.unwrap() {
            ClientPifsResult::LazyMountActive { handle, .. } => handle,
            ClientPifsResult::EagerCompleted { .. } => panic!("expected LazyMountActive"),
        };
        let _fs2 = match host_res2 {
            IncomingPifsOutcome::Lazy { fs, .. } => fs,
            IncomingPifsOutcome::Eager(_) => panic!("expected Lazy outcome"),
        };
        handle2.revoke();
        assert_eq!(handle2.wait_closed().await, LazyOfferClosure::Revoked);

        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&stage_dir);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn e2e_quic_pifs_remote_lazy_fs_mounted_via_live_fuse3() {
        if !plugged_in_platform::linux::fuse_mount::LinuxFuseMount::is_available() {
            eprintln!("skipping live FUSE3 e2e test: /dev/fuse or fusermount3 unavailable");
            return;
        }
        let src_dir = unique_temp_dir("src-e2e-fuse");
        let stage_dir = unique_temp_dir("stage-e2e-fuse");
        let mount_root = unique_temp_dir("mnt-e2e-fuse");
        let payload_len = 2 * 1024 * 1024 + 137;
        let payload: Vec<u8> = (0..payload_len)
            .map(|i| ((i * 73 + 19) % 251) as u8)
            .collect();
        let file_path = src_dir.join("movie.bin");
        fs::write(&file_path, &payload).unwrap();

        let catalog = PifsOfferCatalog::from_paths(&[file_path], 16 * 1024 * 1024).unwrap();
        let policy = PifsPolicy {
            allow_input: true,
            is_capped_relay: false,
            max_quota_bytes: 16 * 1024 * 1024,
        };
        let stats = Arc::new(PinnedHostStats::new());
        let clamp = Arc::new(RelayClampGovernor::new(
            plugged_in_protocol::RelayFallbackPolicy::CappedRecovery,
        ));
        let (stop_tx, stop_rx) = watch::channel(false);

        let mgr = Arc::new(HostPifsManager::new(
            HostPifsManagerConfig {
                staging_root: stage_dir.clone(),
                mount_root: mount_root.clone(),
                max_quota_bytes: 16 * 1024 * 1024,
                mode_pref: TransferMode::LazyMount,
                publish_to_clipboard: false,
                rpc_timeout: PIFS_DEFAULT_RPC_TIMEOUT,
                allowed_capabilities: None,
            },
            Arc::clone(&stats),
        ));
        let host_cfg = mgr.host_pifs_config(true, false);

        let (cli, srv) = loopback_pair().await;
        let acceptor = tokio::spawn(run_host_pifs_acceptor(
            srv,
            true,
            clamp,
            host_cfg,
            Arc::clone(&stats),
            stop_rx,
        ));

        let lazy_handle =
            match send_file_offer(&cli, &catalog, policy, PIFS_DEFAULT_OFFER_TIMEOUT, None)
                .await
                .unwrap()
            {
                ClientPifsResult::LazyMountActive { handle, .. } => handle,
                ClientPifsResult::EagerCompleted { .. } => panic!("expected LazyMountActive"),
            };

        // Wait for background FUSE3 mount to succeed and bump active_lazy_mounts to 1.
        let wait_deadline = Instant::now() + Duration::from_secs(5);
        while stats.active_lazy_mounts() != 1 {
            assert!(
                Instant::now() < wait_deadline,
                "timed out waiting for live FUSE3 mount"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let mount_points = mgr.active_mount_points();
        assert_eq!(mount_points.len(), 1);
        let mount_point = mount_points[0].clone();

        // 1. Metadata & readdir against live kernel FUSE3 mount MUST NOT fetch the 2 MiB payload.
        let mp_meta = mount_point.clone();
        let expected_len = payload.len() as u64;
        tokio::task::spawn_blocking(move || {
            let entries: Vec<_> = fs::read_dir(&mp_meta)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert_eq!(entries, vec![std::ffi::OsString::from("movie.bin")]);
            let meta = fs::metadata(mp_meta.join("movie.bin")).unwrap();
            assert_eq!(meta.len(), expected_len);
        })
        .await
        .unwrap();
        let bytes_after_meta = cli.stats().udp_tx.bytes;
        assert!(
            bytes_after_meta < 64 * 1024,
            "metadata/readdir fetched unexpected bytes over QUIC: {bytes_after_meta}"
        );

        // 2. Sparse seek reads (0, mid @ 1 MiB, tail @ 2 MiB) return exact source bytes.
        let expected = payload.clone();
        let mp_check = mount_point.clone();
        tokio::task::spawn_blocking(move || {
            use std::io::{Read, Seek, SeekFrom};
            let mounted_file = mp_check.join("movie.bin");
            let mut f = File::open(&mounted_file).unwrap();
            let mut head = [0u8; 64];
            f.read_exact(&mut head).unwrap();
            assert_eq!(&head[..], &expected[..64]);

            let mid = 1_048_576usize;
            f.seek(SeekFrom::Start(mid as u64)).unwrap();
            let mut mid_buf = vec![0u8; 4096];
            f.read_exact(&mut mid_buf).unwrap();
            assert_eq!(&mid_buf[..], &expected[mid..mid + 4096]);

            let tail_start = expected.len() - 100;
            f.seek(SeekFrom::Start(tail_start as u64)).unwrap();
            let mut tail_buf = Vec::new();
            f.read_to_end(&mut tail_buf).unwrap();
            assert_eq!(tail_buf, expected[tail_start..]);
        })
        .await
        .unwrap();
        // Even with sparse reads across 2 MiB, kernel must not have eagerly fetched the whole file.
        let bytes_after_sparse = cli.stats().udp_tx.bytes;
        assert!(
            bytes_after_sparse < (payload_len / 2) as u64,
            "sparse reads fetched too many bytes over QUIC: {bytes_after_sparse}"
        );

        // Eager staging dir must remain empty (zero eager bytes written).
        assert!(
            !stage_dir.exists() || fs::read_dir(&stage_dir).unwrap().count() == 0,
            "lazy mount must not populate staging_root"
        );

        // Tear down host manager and verify active_lazy_mounts returns to 0 and unmounts cleanly.
        mgr.teardown();
        assert_eq!(stats.active_lazy_mounts(), 0);
        let _ = stop_tx.send(true);
        let _ = acceptor.await;
        lazy_handle.revoke();
        let _ = lazy_handle.wait_closed().await;

        let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        assert!(
            !mountinfo.contains(&mount_point.to_string_lossy().into_owned()),
            "FUSE3 mount must be unmounted after HostPifsManager::teardown()"
        );

        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&stage_dir);
        let _ = fs::remove_dir_all(&mount_root);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn e2e_quic_pifs_remote_lazy_fs_mounted_via_live_nfs() {
        let src_dir = unique_temp_dir("src-e2e-nfs");
        let stage_dir = unique_temp_dir("stage-e2e-nfs");
        let mount_root = unique_temp_dir("mnt-e2e-nfs");
        let payload_len = 2 * 1024 * 1024 + 137;
        let payload: Vec<u8> = (0..payload_len)
            .map(|i| ((i * 73 + 19) % 251) as u8)
            .collect();
        let file_path = src_dir.join("movie.bin");
        fs::write(&file_path, &payload).unwrap();

        let catalog = PifsOfferCatalog::from_paths(&[file_path], 16 * 1024 * 1024).unwrap();
        let policy = PifsPolicy {
            allow_input: true,
            is_capped_relay: false,
            max_quota_bytes: 16 * 1024 * 1024,
        };
        let stats = Arc::new(PinnedHostStats::new());
        let clamp = Arc::new(RelayClampGovernor::new(
            plugged_in_protocol::RelayFallbackPolicy::CappedRecovery,
        ));
        let (stop_tx, stop_rx) = watch::channel(false);

        let mgr = Arc::new(HostPifsManager::new(
            HostPifsManagerConfig {
                staging_root: stage_dir.clone(),
                mount_root: mount_root.clone(),
                max_quota_bytes: 16 * 1024 * 1024,
                mode_pref: TransferMode::LazyMount,
                publish_to_clipboard: false,
                rpc_timeout: PIFS_DEFAULT_RPC_TIMEOUT,
                allowed_capabilities: None,
            },
            Arc::clone(&stats),
        ));
        let host_cfg = mgr.host_pifs_config(true, false);

        let (cli, srv) = loopback_pair().await;
        let acceptor = tokio::spawn(run_host_pifs_acceptor(
            srv,
            true,
            clamp,
            host_cfg,
            Arc::clone(&stats),
            stop_rx,
        ));

        let lazy_handle =
            match send_file_offer(&cli, &catalog, policy, PIFS_DEFAULT_OFFER_TIMEOUT, None)
                .await
                .unwrap()
            {
                ClientPifsResult::LazyMountActive { handle, .. } => handle,
                ClientPifsResult::EagerCompleted { .. } => panic!("expected LazyMountActive"),
            };

        let wait_deadline = Instant::now() + Duration::from_secs(10);
        while stats.active_lazy_mounts() != 1 {
            assert!(
                Instant::now() < wait_deadline,
                "timed out waiting for live macOS loopback NFSv3 mount"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let mount_points = mgr.active_mount_points();
        assert_eq!(mount_points.len(), 1);
        let mount_point = mount_points[0].clone();

        let mp_meta = mount_point.clone();
        let expected_len = payload.len() as u64;
        tokio::task::spawn_blocking(move || {
            let entries: Vec<_> = fs::read_dir(&mp_meta)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert_eq!(entries, vec![std::ffi::OsString::from("movie.bin")]);
            let meta = fs::metadata(mp_meta.join("movie.bin")).unwrap();
            assert_eq!(meta.len(), expected_len);
        })
        .await
        .unwrap();
        let bytes_after_meta = cli.stats().udp_tx.bytes;
        assert!(
            bytes_after_meta < 64 * 1024,
            "metadata/readdir fetched unexpected bytes over QUIC: {bytes_after_meta}"
        );

        let expected = payload.clone();
        let mp_check = mount_point.clone();
        tokio::task::spawn_blocking(move || {
            use std::io::{Read, Seek, SeekFrom};
            let mounted_file = mp_check.join("movie.bin");
            let mut f = File::open(&mounted_file).unwrap();
            let mut head = [0u8; 64];
            f.read_exact(&mut head).unwrap();
            assert_eq!(&head[..], &expected[..64]);

            let mid = 1_048_576usize;
            f.seek(SeekFrom::Start(mid as u64)).unwrap();
            let mut mid_buf = vec![0u8; 4096];
            f.read_exact(&mut mid_buf).unwrap();
            assert_eq!(&mid_buf[..], &expected[mid..mid + 4096]);

            let tail_start = expected.len() - 100;
            f.seek(SeekFrom::Start(tail_start as u64)).unwrap();
            let mut tail_buf = Vec::new();
            f.read_to_end(&mut tail_buf).unwrap();
            assert_eq!(tail_buf, expected[tail_start..]);
        })
        .await
        .unwrap();
        let bytes_after_sparse = cli.stats().udp_tx.bytes;
        assert!(
            bytes_after_sparse < (payload_len / 2) as u64,
            "sparse reads fetched too many bytes over QUIC: {bytes_after_sparse}"
        );

        mgr.teardown();
        assert_eq!(stats.active_lazy_mounts(), 0);
        let _ = stop_tx.send(true);
        let _ = acceptor.await;
        lazy_handle.revoke();
        let _ = lazy_handle.wait_closed().await;

        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&stage_dir);
        let _ = fs::remove_dir_all(&mount_root);
    }

    #[tokio::test]
    async fn r2_host_pifs_manager_has_no_ownership_cycle_and_drops_on_abort() {
        let stage_dir = unique_temp_dir("r2-cycle-stage");
        let mount_root = unique_temp_dir("r2-cycle-mnt");
        let stats = Arc::new(PinnedHostStats::new());
        let mgr = Arc::new(HostPifsManager::new(
            HostPifsManagerConfig {
                staging_root: stage_dir.clone(),
                mount_root: mount_root.clone(),
                max_quota_bytes: 16 * 1024 * 1024,
                mode_pref: TransferMode::LazyMount,
                publish_to_clipboard: false,
                rpc_timeout: PIFS_DEFAULT_RPC_TIMEOUT,
                allowed_capabilities: None,
            },
            Arc::clone(&stats),
        ));
        stats.set_pifs_config(mgr.host_pifs_config(true, false));
        let weak = Arc::downgrade(&mgr);
        let handle = tokio::spawn(async move {
            let _held = mgr;
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        assert_eq!(weak.strong_count(), 1);
        handle.abort();
        let _ = handle.await;

        assert_eq!(
            weak.strong_count(),
            0,
            "HostPifsManager must not be leaked by a strong ownership cycle through PinnedHostStats"
        );
        assert_eq!(stats.active_lazy_mounts(), 0);
        assert!(
            stats.pifs_config().is_none(),
            "HostPifsManager::drop/teardown must clear PinnedHostStats::pifs_config"
        );

        let _ = fs::remove_dir_all(&stage_dir);
        let _ = fs::remove_dir_all(&mount_root);
    }

    #[tokio::test]
    async fn r2_failed_eager_transfer_with_same_id_preserves_prior_completed_drop() {
        let src_dir = unique_temp_dir("r2-same-id-src");
        let stage_dir = unique_temp_dir("r2-same-id-stage");
        let file1 = src_dir.join("first.txt");
        let expected_bytes = b"important completed drop bytes 0123456789".to_vec();
        fs::write(&file1, &expected_bytes).unwrap();
        let catalog1 = PifsOfferCatalog::from_paths_with_options(
            &[file1],
            1,
            DropOrigin::CanvasDrop,
            None,
            1024 * 1024,
            false,
        )
        .unwrap();

        let file2 = src_dir.join("second-too-big.bin");
        fs::write(&file2, vec![b'X'; 4096]).unwrap();
        let catalog2 = PifsOfferCatalog::from_paths_with_options(
            &[file2],
            1,
            DropOrigin::CanvasDrop,
            None,
            1024 * 1024,
            false,
        )
        .unwrap();

        let ok_policy = PifsPolicy {
            allow_input: true,
            is_capped_relay: false,
            max_quota_bytes: 1024 * 1024,
        };
        let (cli, srv) = loopback_pair().await;

        let (cli1, host1) = tokio::join!(
            send_file_offer(&cli, &catalog1, ok_policy, PIFS_DEFAULT_OFFER_TIMEOUT, None),
            async {
                let chan = srv.accept_pifs_channel().await.unwrap();
                handle_incoming_pifs_channel(
                    chan,
                    ok_policy,
                    &stage_dir,
                    TransferMode::EagerStream,
                    None,
                    |_| {},
                )
                .await
                .unwrap()
            }
        );
        assert!(matches!(cli1, Ok(ClientPifsResult::EagerCompleted { .. })));
        let drop1 = match host1 {
            IncomingPifsOutcome::Eager(d) => d,
            IncomingPifsOutcome::Lazy { .. } => panic!("expected Eager"),
        };
        assert_eq!(drop1.files.len(), 1);
        let first_staged_path = drop1.files[0].staged_path.clone();
        assert_eq!(fs::read(&first_staged_path).unwrap(), expected_bytes);

        // Now send a second transfer with the EXACT same transfer_id = 1 that fails mid-stream
        // (sender cancels right after sending a partial chunk).
        let ((), host2) = tokio::join!(
            async {
                let ch = cli.open_pifs_channel().await.unwrap();
                let (mut tx, mut rx) = ch.split();
                tx.send(&PifsMessage::FileOffer(catalog2.offer().clone()))
                    .await
                    .unwrap();
                match rx.recv().await.unwrap() {
                    Some(PifsMessage::FileAccept(_)) => {}
                    other => panic!("expected FileAccept, got {other:?}"),
                }
                let h = catalog2.offer().entries[0].handle;
                tx.send(&PifsMessage::FileChunk(FileChunk {
                    transfer_id: 1,
                    handle: h,
                    offset: 0,
                    data: vec![b'X'; 64],
                    eof: false,
                }))
                .await
                .unwrap();
                tx.send(&PifsMessage::FileCancel(FileCancel {
                    transfer_id: 1,
                    reason: "simulated failure".into(),
                }))
                .await
                .unwrap();
                let _ = tx.finish();
            },
            async {
                let chan = srv.accept_pifs_channel().await.unwrap();
                handle_incoming_pifs_channel(
                    chan,
                    ok_policy,
                    &stage_dir,
                    TransferMode::EagerStream,
                    None,
                    |_| {},
                )
                .await
            }
        );
        assert!(
            matches!(host2, Err(PifsError::Cancelled(_))),
            "expected failed second transfer, got {host2:?}"
        );

        assert!(
            first_staged_path.exists(),
            "prior completed drop must survive failed transfer with identical transfer_id"
        );
        assert_eq!(fs::read(&first_staged_path).unwrap(), expected_bytes);

        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&stage_dir);
    }

    #[tokio::test]
    async fn r2_revoked_mount_reaps_immediately_and_failed_unmount_retains_guard() {
        let src_dir = unique_temp_dir("r2-reap-src");
        let stage_dir = unique_temp_dir("r2-reap-stage");
        let mount_root = unique_temp_dir("r2-reap-mnt");
        let file_path = src_dir.join("sample.bin");
        fs::write(&file_path, b"lazy-payload-bytes").unwrap();
        let catalog = PifsOfferCatalog::from_paths(&[file_path], 1024 * 1024).unwrap();
        let policy = PifsPolicy {
            allow_input: true,
            is_capped_relay: false,
            max_quota_bytes: 1024 * 1024,
        };
        let stats = Arc::new(PinnedHostStats::new());
        let mgr = Arc::new(HostPifsManager::new(
            HostPifsManagerConfig {
                staging_root: stage_dir.clone(),
                mount_root: mount_root.clone(),
                max_quota_bytes: 1024 * 1024,
                mode_pref: TransferMode::LazyMount,
                publish_to_clipboard: false,
                rpc_timeout: PIFS_DEFAULT_RPC_TIMEOUT,
                allowed_capabilities: None,
            },
            Arc::clone(&stats),
        ));

        let (cli, srv) = loopback_pair().await;
        let (cli_res, host_res) = tokio::join!(
            send_file_offer(&cli, &catalog, policy, PIFS_DEFAULT_OFFER_TIMEOUT, None),
            async {
                let chan = srv.accept_pifs_channel().await.unwrap();
                handle_incoming_pifs_channel(
                    chan,
                    policy,
                    &stage_dir,
                    TransferMode::LazyMount,
                    None,
                    |_| {},
                )
                .await
                .unwrap()
            }
        );
        let lazy_handle = match cli_res.unwrap() {
            ClientPifsResult::LazyMountActive { handle, .. } => handle,
            ClientPifsResult::EagerCompleted { .. } => panic!("expected LazyMountActive"),
        };
        let (tid, remote_fs) = match host_res {
            IncomingPifsOutcome::Lazy {
                transfer_id, fs, ..
            } => (transfer_id, fs),
            IncomingPifsOutcome::Eager(_) => panic!("expected Lazy"),
        };

        // Insert a deterministic stub mount wired with a revocation watcher so we verify
        // immediate reaping without waiting for session teardown.
        let stub_dir = mount_root.join(format!("stub-{tid}"));
        fs::create_dir_all(&stub_dir).unwrap();
        let guard = ActiveLazyMountGuard::new(Arc::clone(&stats));
        assert_eq!(stats.active_lazy_mounts(), 1);
        mgr.inner.lock().unwrap().mounts.push(MountedLazySession {
            transfer_id: tid,
            mount_dir: stub_dir.clone(),
            remote_fs: Arc::clone(&remote_fs),
            mount: Some(ActiveLazyMount::TestFail {
                mount_point: stub_dir.clone(),
                fail_remaining: 0,
            }),
            _guard: Some(guard),
        });
        let watch_fs = Arc::clone(&remote_fs);
        let watch_mgr = Arc::downgrade(&mgr);
        tokio::spawn(async move {
            watch_fs.wait_revoked().await;
            if let Some(m) = watch_mgr.upgrade() {
                let target = watch_fs;
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = m.unmount_matching(|s| Arc::ptr_eq(&s.remote_fs, &target));
                })
                .await;
            }
        });

        remote_fs.revoke();
        let deadline = Instant::now() + Duration::from_secs(2);
        while stats.active_lazy_mounts() != 0 {
            assert!(
                Instant::now() < deadline,
                "revoked mount must reap and decrement active_lazy_mounts immediately"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(mgr.active_mount_points().is_empty());

        // Verify failed unmount preserves mount + ActiveLazyMountGuard until retry succeeds.
        let fail_dir = mount_root.join("fail-once");
        fs::create_dir_all(&fail_dir).unwrap();
        let fail_guard = ActiveLazyMountGuard::new(Arc::clone(&stats));
        assert_eq!(stats.active_lazy_mounts(), 1);
        mgr.inner.lock().unwrap().mounts.push(MountedLazySession {
            transfer_id: 9999,
            mount_dir: fail_dir.clone(),
            remote_fs: Arc::clone(&remote_fs),
            mount: Some(ActiveLazyMount::TestFail {
                mount_point: fail_dir.clone(),
                fail_remaining: 1,
            }),
            _guard: Some(fail_guard),
        });
        mgr.teardown();
        assert_eq!(mgr.failed_unmount_count(), 1);
        assert_eq!(
            stats.active_lazy_mounts(),
            1,
            "active_lazy_mounts must remain 1 while unmount is failing"
        );
        assert_eq!(mgr.retry_failed_unmounts(), 1);
        assert_eq!(mgr.failed_unmount_count(), 0);
        assert_eq!(stats.active_lazy_mounts(), 0);

        lazy_handle.revoke();
        let _ = lazy_handle.wait_closed().await;
        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&stage_dir);
        let _ = fs::remove_dir_all(&mount_root);
    }

    #[test]
    fn r2_eager_top_level_staged_paths_preserves_folders_and_empty_dirs() {
        let staging_dir = PathBuf::from("/tmp/pi-drop-test");
        let staged = StagedFileDrop {
            transfer_id: 7,
            origin: DropOrigin::CanvasDrop,
            target: None,
            staging_dir: staging_dir.clone(),
            files: vec![
                StagedFile {
                    handle: 2,
                    name: "docs".into(),
                    rel_path: "docs".into(),
                    staged_path: staging_dir.join("docs"),
                    size_bytes: 0,
                    is_dir: true,
                    mtime_unix_s: 0,
                },
                StagedFile {
                    handle: 3,
                    name: "a.txt".into(),
                    rel_path: "docs/a.txt".into(),
                    staged_path: staging_dir.join("docs/a.txt"),
                    size_bytes: 10,
                    is_dir: false,
                    mtime_unix_s: 0,
                },
                StagedFile {
                    handle: 4,
                    name: "sub".into(),
                    rel_path: "docs/sub".into(),
                    staged_path: staging_dir.join("docs/sub"),
                    size_bytes: 0,
                    is_dir: true,
                    mtime_unix_s: 0,
                },
                StagedFile {
                    handle: 5,
                    name: "b.txt".into(),
                    rel_path: "docs/sub/b.txt".into(),
                    staged_path: staging_dir.join("docs/sub/b.txt"),
                    size_bytes: 20,
                    is_dir: false,
                    mtime_unix_s: 0,
                },
                StagedFile {
                    handle: 6,
                    name: "empty_dir".into(),
                    rel_path: "empty_dir".into(),
                    staged_path: staging_dir.join("empty_dir"),
                    size_bytes: 0,
                    is_dir: true,
                    mtime_unix_s: 0,
                },
                StagedFile {
                    handle: 7,
                    name: "top.pdf".into(),
                    rel_path: "top.pdf".into(),
                    staged_path: staging_dir.join("top.pdf"),
                    size_bytes: 30,
                    is_dir: false,
                    mtime_unix_s: 0,
                },
            ],
        };
        let got = top_level_staged_paths(&staged);
        assert_eq!(
            got,
            vec![
                staging_dir.join("docs"),
                staging_dir.join("empty_dir"),
                staging_dir.join("top.pdf"),
            ]
        );
    }

    #[test]
    fn t2_1_clipboard_path_helpers_collect_exact_top_level_eager_and_lazy_paths() {
        let staging_dir = PathBuf::from("/tmp/pi-clip-eager-test");
        let staged = StagedFileDrop {
            transfer_id: 99,
            origin: DropOrigin::CanvasDrop,
            target: None,
            staging_dir: staging_dir.clone(),
            files: vec![
                StagedFile {
                    handle: 2,
                    name: "folder".into(),
                    rel_path: "folder".into(),
                    staged_path: staging_dir.join("folder"),
                    size_bytes: 0,
                    is_dir: true,
                    mtime_unix_s: 0,
                },
                StagedFile {
                    handle: 3,
                    name: "nested.txt".into(),
                    rel_path: "folder/nested.txt".into(),
                    staged_path: staging_dir.join("folder/nested.txt"),
                    size_bytes: 5,
                    is_dir: false,
                    mtime_unix_s: 0,
                },
                StagedFile {
                    handle: 4,
                    name: "note.md".into(),
                    rel_path: "note.md".into(),
                    staged_path: staging_dir.join("note.md"),
                    size_bytes: 12,
                    is_dir: false,
                    mtime_unix_s: 0,
                },
            ],
        };
        assert_eq!(
            top_level_staged_paths(&staged),
            vec![staging_dir.join("folder"), staging_dir.join("note.md")]
        );

        let mount_point = PathBuf::from("/tmp/pi-clip-lazy-mount");
        let lazy_entries = vec![
            LazyFsEntry {
                handle: 2,
                parent_handle: LAZY_FS_ROOT_HANDLE,
                name: "folder".into(),
                size_bytes: 0,
                is_dir: true,
                mtime_unix_s: 0,
            },
            LazyFsEntry {
                handle: 3,
                parent_handle: LAZY_FS_ROOT_HANDLE,
                name: "report.pdf".into(),
                size_bytes: 4096,
                is_dir: false,
                mtime_unix_s: 0,
            },
        ];
        assert_eq!(
            lazy_mount_top_level_paths(&mount_point, &lazy_entries),
            vec![mount_point.join("folder"), mount_point.join("report.pdf")]
        );

        // With `publish_to_clipboard: false`, HostPifsManager records the eager drop cleanly
        // without touching the developer's desktop clipboard.
        let mgr = Arc::new(HostPifsManager::new(
            HostPifsManagerConfig {
                staging_root: staging_dir.clone(),
                mount_root: mount_point,
                publish_to_clipboard: false,
                ..HostPifsManagerConfig::default()
            },
            Arc::new(PinnedHostStats::new()),
        ));
        mgr.handle_outcome(IncomingPifsOutcome::Eager(staged));
        assert_eq!(mgr.eager_drop_count(), 1);
    }

    #[tokio::test]
    async fn r2_send_file_offer_deadline_covers_open_send_and_recv() {
        let src_dir = unique_temp_dir("r2-deadline-src");
        let file_path = src_dir.join("f.txt");
        fs::write(&file_path, b"hello").unwrap();
        let catalog = PifsOfferCatalog::from_paths(&[file_path], 1024 * 1024).unwrap();
        let policy = PifsPolicy {
            allow_input: true,
            is_capped_relay: false,
            max_quota_bytes: 1024 * 1024,
        };
        let (cli, srv) = loopback_pair().await;
        let _silent = tokio::spawn(async move {
            let _chan = srv.accept_pifs_channel().await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let t0 = Instant::now();
        let err = send_file_offer(&cli, &catalog, policy, Duration::from_millis(120), None)
            .await
            .unwrap_err();
        assert!(matches!(err, PifsError::Timeout(_)), "got {err:?}");
        assert!(t0.elapsed() < Duration::from_secs(1));

        let _ = fs::remove_dir_all(&src_dir);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn t1_2_live_fuse3_mount_emits_file_mount_ready_and_confirms_mounted() {
        if !plugged_in_platform::linux::fuse_mount::LinuxFuseMount::is_available() {
            eprintln!("skipping T1.2 live FUSE3 test: /dev/fuse or fusermount3 unavailable");
            return;
        }
        let src_dir = unique_temp_dir("t1-2-fuse-src");
        let stage_dir = unique_temp_dir("t1-2-fuse-stage");
        let mount_root = unique_temp_dir("t1-2-fuse-mnt");
        let file_path = src_dir.join("hello.bin");
        fs::write(&file_path, b"post-mount-ack-fuse3").unwrap();

        let catalog = PifsOfferCatalog::from_paths(&[file_path], 1024 * 1024).unwrap();
        let policy = PifsPolicy {
            allow_input: true,
            is_capped_relay: false,
            max_quota_bytes: 1024 * 1024,
        };
        let stats = Arc::new(PinnedHostStats::new());
        let clamp = Arc::new(RelayClampGovernor::new(
            plugged_in_protocol::RelayFallbackPolicy::CappedRecovery,
        ));
        let (stop_tx, stop_rx) = watch::channel(false);

        let mgr = Arc::new(HostPifsManager::new(
            HostPifsManagerConfig {
                staging_root: stage_dir.clone(),
                mount_root: mount_root.clone(),
                max_quota_bytes: 1024 * 1024,
                mode_pref: TransferMode::LazyMount,
                publish_to_clipboard: false,
                rpc_timeout: PIFS_DEFAULT_RPC_TIMEOUT,
                allowed_capabilities: None,
            },
            Arc::clone(&stats),
        ));
        let host_cfg = mgr.host_pifs_config(true, false);

        let (cli, srv) = loopback_pair().await;
        let acceptor = tokio::spawn(run_host_pifs_acceptor(
            srv,
            true,
            clamp,
            host_cfg,
            Arc::clone(&stats),
            stop_rx,
        ));

        let (res, mount_confirmed, mount_label) = send_file_offer_with_mount_ack(
            &cli,
            &catalog,
            policy,
            PIFS_DEFAULT_OFFER_TIMEOUT,
            Duration::from_secs(5),
            None,
        )
        .await
        .expect("send_file_offer_with_mount_ack");

        assert!(mount_confirmed, "expected host FileMountReady confirmation");
        assert_eq!(mount_label.as_deref(), Some(DEFAULT_MOUNT_LABEL));
        let lazy_handle = match res {
            ClientPifsResult::LazyMountActive { handle, .. } => handle,
            ClientPifsResult::EagerCompleted { .. } => panic!("expected LazyMountActive"),
        };
        assert_eq!(
            lazy_handle.mount_state(),
            LazyMountState::Mounted {
                mount_label: DEFAULT_MOUNT_LABEL.to_owned(),
            }
        );
        // Post-mount invariant: active_lazy_mounts is already 1 and mount point is readable
        // without polling.
        assert_eq!(stats.active_lazy_mounts(), 1);
        let mount_points = mgr.active_mount_points();
        assert_eq!(mount_points.len(), 1);
        let mount_point = mount_points[0].clone();
        let mp_check = mount_point.clone();
        tokio::task::spawn_blocking(move || {
            let meta = fs::metadata(mp_check.join("hello.bin")).unwrap();
            assert_eq!(meta.len(), b"post-mount-ack-fuse3".len() as u64);
        })
        .await
        .unwrap();

        mgr.teardown();
        assert_eq!(stats.active_lazy_mounts(), 0);
        let _ = stop_tx.send(true);
        let _ = acceptor.await;
        lazy_handle.revoke();
        let _ = lazy_handle.wait_closed().await;

        let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        assert!(
            !mountinfo.contains(&mount_point.to_string_lossy().into_owned()),
            "FUSE3 mount must be unmounted after HostPifsManager::teardown()"
        );

        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&stage_dir);
        let _ = fs::remove_dir_all(&mount_root);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn t1_2_live_nfs_mount_emits_file_mount_ready_and_confirms_mounted() {
        let src_dir = unique_temp_dir("t1-2-nfs-src");
        let stage_dir = unique_temp_dir("t1-2-nfs-stage");
        let mount_root = unique_temp_dir("t1-2-nfs-mnt");
        let file_path = src_dir.join("hello.bin");
        fs::write(&file_path, b"post-mount-ack-nfs").unwrap();

        let catalog = PifsOfferCatalog::from_paths(&[file_path], 1024 * 1024).unwrap();
        let policy = PifsPolicy {
            allow_input: true,
            is_capped_relay: false,
            max_quota_bytes: 1024 * 1024,
        };
        let stats = Arc::new(PinnedHostStats::new());
        let clamp = Arc::new(RelayClampGovernor::new(
            plugged_in_protocol::RelayFallbackPolicy::CappedRecovery,
        ));
        let (stop_tx, stop_rx) = watch::channel(false);

        let mgr = Arc::new(HostPifsManager::new(
            HostPifsManagerConfig {
                staging_root: stage_dir.clone(),
                mount_root: mount_root.clone(),
                max_quota_bytes: 1024 * 1024,
                mode_pref: TransferMode::LazyMount,
                publish_to_clipboard: false,
                rpc_timeout: PIFS_DEFAULT_RPC_TIMEOUT,
                allowed_capabilities: None,
            },
            Arc::clone(&stats),
        ));
        let host_cfg = mgr.host_pifs_config(true, false);

        let (cli, srv) = loopback_pair().await;
        let acceptor = tokio::spawn(run_host_pifs_acceptor(
            srv,
            true,
            clamp,
            host_cfg,
            Arc::clone(&stats),
            stop_rx,
        ));

        let (res, mount_confirmed, mount_label) = send_file_offer_with_mount_ack(
            &cli,
            &catalog,
            policy,
            PIFS_DEFAULT_OFFER_TIMEOUT,
            Duration::from_secs(10),
            None,
        )
        .await
        .expect("send_file_offer_with_mount_ack");

        assert!(mount_confirmed, "expected host FileMountReady confirmation");
        assert_eq!(mount_label.as_deref(), Some(DEFAULT_MOUNT_LABEL));
        let lazy_handle = match res {
            ClientPifsResult::LazyMountActive { handle, .. } => handle,
            ClientPifsResult::EagerCompleted { .. } => panic!("expected LazyMountActive"),
        };
        assert_eq!(
            lazy_handle.mount_state(),
            LazyMountState::Mounted {
                mount_label: DEFAULT_MOUNT_LABEL.to_owned(),
            }
        );
        assert_eq!(stats.active_lazy_mounts(), 1);
        let mount_points = mgr.active_mount_points();
        assert_eq!(mount_points.len(), 1);
        let mp_check = mount_points[0].clone();
        tokio::task::spawn_blocking(move || {
            let meta = fs::metadata(mp_check.join("hello.bin")).unwrap();
            assert_eq!(meta.len(), b"post-mount-ack-nfs".len() as u64);
        })
        .await
        .unwrap();

        let mgr_td = Arc::clone(&mgr);
        tokio::task::spawn_blocking(move || mgr_td.teardown())
            .await
            .unwrap();
        assert_eq!(stats.active_lazy_mounts(), 0);
        let _ = stop_tx.send(true);
        let _ = acceptor.await;
        lazy_handle.revoke();
        let _ = lazy_handle.wait_closed().await;

        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&stage_dir);
        let _ = fs::remove_dir_all(&mount_root);
    }

    #[tokio::test]
    async fn t1_2_runtime_mount_failure_triggers_automatic_eager_fallback() {
        let src_dir = unique_temp_dir("t1-2-fallback-src");
        let stage_dir = unique_temp_dir("t1-2-fallback-stage");
        let payload: Vec<u8> = (0..(128 * 1024 + 37))
            .map(|i| ((i * 31 + 7) % 253) as u8)
            .collect();
        let file_path = src_dir.join("fallback.bin");
        fs::write(&file_path, &payload).unwrap();

        let catalog = PifsOfferCatalog::from_paths(&[file_path], 16 * 1024 * 1024).unwrap();
        let lazy_tid = catalog.offer.transfer_id;
        let policy = PifsPolicy {
            allow_input: true,
            is_capped_relay: false,
            max_quota_bytes: 16 * 1024 * 1024,
        };
        let stats = Arc::new(PinnedHostStats::new());
        let clamp = Arc::new(RelayClampGovernor::new(
            plugged_in_protocol::RelayFallbackPolicy::CappedRecovery,
        ));
        let (stop_tx, stop_rx) = watch::channel(false);

        let staged_slot: Arc<Mutex<Option<StagedFileDrop>>> = Arc::new(Mutex::new(None));
        let staged_cb = Arc::clone(&staged_slot);
        let host_cfg = HostPifsConfig {
            staging_root: stage_dir.clone(),
            max_quota_bytes: 16 * 1024 * 1024,
            mode_pref: TransferMode::LazyMount,
            allow_input: true,
            relay_in_use: false,
            rpc_timeout: PIFS_DEFAULT_RPC_TIMEOUT,
            allowed_capabilities: None,
            on_drop: Some(Arc::new(move |outcome| match outcome {
                IncomingPifsOutcome::Lazy { fs, .. } => {
                    fs.notify_mount_failed(
                        "simulated runtime kernel mount failure".to_owned(),
                        true,
                    );
                    fs.revoke();
                }
                IncomingPifsOutcome::Eager(drop) => {
                    *staged_cb.lock().unwrap() = Some(drop);
                }
            })),
        };

        let (cli, srv) = loopback_pair().await;
        let acceptor = tokio::spawn(run_host_pifs_acceptor(
            srv,
            true,
            clamp,
            host_cfg,
            Arc::clone(&stats),
            stop_rx,
        ));

        let (res, mount_confirmed, mount_label) = send_file_offer_with_mount_ack(
            &cli,
            &catalog,
            policy,
            PIFS_DEFAULT_OFFER_TIMEOUT,
            Duration::from_secs(5),
            None,
        )
        .await
        .expect("automatic eager fallback should succeed");

        assert!(!mount_confirmed);
        assert!(mount_label.is_none());
        match res {
            ClientPifsResult::EagerCompleted {
                transfer_id,
                total_entries,
                total_bytes,
            } => {
                assert_eq!(
                    transfer_id, lazy_tid,
                    "fallback must preserve the original public transfer_id"
                );
                assert_eq!(total_entries, 1);
                assert_eq!(total_bytes, payload.len() as u64);
            }
            ClientPifsResult::LazyMountActive { .. } => {
                panic!("expected automatic fallback to EagerCompleted")
            }
        }

        let staged = staged_slot
            .lock()
            .unwrap()
            .take()
            .expect("host must receive staged eager drop");
        assert_ne!(
            staged.transfer_id, lazy_tid,
            "fallback wire FileOffer must use a fresh wire attempt transfer_id"
        );
        assert_eq!(staged.files.len(), 1);
        let received = fs::read(&staged.files[0].staged_path).unwrap();
        assert_eq!(received, payload);

        let _ = stop_tx.send(true);
        let _ = acceptor.await;
        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&stage_dir);
    }

    #[derive(Clone, Copy, Debug)]
    struct RttSummary {
        count: usize,
        p50_us: u64,
        p95_us: u64,
        p99_us: u64,
        max_us: u64,
    }

    impl RttSummary {
        fn from_samples(mut samples_us: Vec<u64>) -> Self {
            samples_us.sort_unstable();
            let count = samples_us.len();
            assert!(count > 0, "need at least one RTT sample");
            let pct = |num: usize, den: usize| {
                let idx = (count.saturating_mul(num)).div_ceil(den).saturating_sub(1);
                samples_us[idx.min(count - 1)]
            };
            Self {
                count,
                p50_us: pct(50, 100),
                p95_us: pct(95, 100),
                p99_us: pct(99, 100),
                max_us: samples_us[count - 1],
            }
        }
    }

    async fn run_vo_clkp_probes(
        cli: &PeerSession,
        probe_count: usize,
        interval: Duration,
    ) -> RttSummary {
        let mut samples_us = Vec::with_capacity(probe_count);
        let mut next_tick = tokio::time::Instant::now();
        for seq in 0..probe_count {
            let sent = Instant::now();
            let seq_bytes = (seq as u64).to_le_bytes();
            let mut probe = [0u8; 12];
            probe[0..4].copy_from_slice(&crate::MAGIC_CLKP);
            probe[4..12].copy_from_slice(&seq_bytes);
            cli.send_raw_datagram(bytes::Bytes::copy_from_slice(&probe))
                .expect("send CLKP probe");
            loop {
                let reply = tokio::time::timeout(Duration::from_secs(2), cli.recv_raw_datagram())
                    .await
                    .expect("CLKP echo timed out")
                    .expect("recv CLKR reply");
                if reply.len() >= 12
                    && reply[0..4] == crate::MAGIC_CLKR
                    && reply[4..12] == seq_bytes
                {
                    samples_us.push(sent.elapsed().as_micros() as u64);
                    break;
                }
            }
            next_tick += interval;
            let now = tokio::time::Instant::now();
            if next_tick > now {
                tokio::time::sleep_until(next_tick).await;
            }
        }
        RttSummary::from_samples(samples_us)
    }

    async fn run_vo_clkp_probes_until(
        cli: &PeerSession,
        interval: Duration,
        stop: &AtomicBool,
        min_probes: usize,
    ) -> RttSummary {
        let mut samples_us = Vec::with_capacity(min_probes.max(64));
        let mut next_tick = tokio::time::Instant::now();
        let mut seq: u64 = 0;
        while !stop.load(Ordering::Acquire) || samples_us.len() < min_probes {
            let sent = Instant::now();
            let seq_bytes = seq.to_le_bytes();
            seq = seq.wrapping_add(1);
            let mut probe = [0u8; 12];
            probe[0..4].copy_from_slice(&crate::MAGIC_CLKP);
            probe[4..12].copy_from_slice(&seq_bytes);
            cli.send_raw_datagram(bytes::Bytes::copy_from_slice(&probe))
                .expect("send CLKP probe");
            loop {
                let reply = tokio::time::timeout(Duration::from_secs(2), cli.recv_raw_datagram())
                    .await
                    .expect("CLKP echo timed out")
                    .expect("recv CLKR reply");
                if reply.len() >= 12
                    && reply[0..4] == crate::MAGIC_CLKR
                    && reply[4..12] == seq_bytes
                {
                    samples_us.push(sent.elapsed().as_micros() as u64);
                    break;
                }
            }
            next_tick += interval;
            let now = tokio::time::Instant::now();
            if next_tick > now {
                tokio::time::sleep_until(next_tick).await;
            }
        }
        RttSummary::from_samples(samples_us)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn t1_4_concurrent_pifs_bulk_drop_preserves_vo_control_latency_ratchet() {
        const BULK_BYTES: usize = 16 * 1024 * 1024;
        const BASELINE_PROBES: usize = 200;
        const PROBE_INTERVAL: Duration = Duration::from_millis(1);
        const UNDER_LOAD_P95_BUDGET_US: u64 = if cfg!(debug_assertions) {
            100_000
        } else {
            4_000
        };
        const MIN_THROUGHPUT_MIB_S: f64 = if cfg!(debug_assertions) { 1.0 } else { 10.0 };

        let src_dir = unique_temp_dir("t1-4-src");
        let stage_dir = unique_temp_dir("t1-4-stage");
        let file_path = src_dir.join("bulk-16m.bin");
        let payload: Vec<u8> = (0..BULK_BYTES).map(|i| i.wrapping_mul(29) as u8).collect();
        fs::write(&file_path, &payload).unwrap();

        let catalog = PifsOfferCatalog::from_paths_with_options(
            &[file_path],
            next_transfer_id(),
            DropOrigin::CanvasDrop,
            None,
            (BULK_BYTES as u64) * 2,
            false,
        )
        .unwrap();
        let policy = PifsPolicy {
            allow_input: true,
            is_capped_relay: false,
            max_quota_bytes: (BULK_BYTES as u64) * 2,
        };

        let (cli, srv) = loopback_pair().await;
        let (stop_echo_tx, mut stop_echo_rx) = watch::channel(false);
        let srv_echo = srv.clone();
        let echo_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = stop_echo_rx.changed() => {
                        if changed.is_err() || *stop_echo_rx.borrow() {
                            break;
                        }
                    }
                    res = srv_echo.recv_raw_datagram() => {
                        match res {
                            Ok(dgram) if dgram.len() >= 12 && dgram[0..4] == crate::MAGIC_CLKP => {
                                let mut reply = [0u8; 20];
                                reply[0..4].copy_from_slice(&crate::MAGIC_CLKR);
                                reply[4..12].copy_from_slice(&dgram[4..12]);
                                let _ = srv_echo.send_raw_datagram(bytes::Bytes::copy_from_slice(&reply));
                            }
                            Ok(_) => {}
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        let baseline = run_vo_clkp_probes(&cli, BASELINE_PROBES, PROBE_INTERVAL).await;

        let stats = Arc::new(PinnedHostStats::new());
        let clamp = Arc::new(RelayClampGovernor::new(
            plugged_in_protocol::RelayFallbackPolicy::CappedRecovery,
        ));
        let (stop_pifs_tx, stop_pifs_rx) = watch::channel(false);
        let received_bytes = Arc::new(AtomicU64::new(0));
        let received_cb = Arc::clone(&received_bytes);
        let host_cfg = HostPifsConfig {
            staging_root: stage_dir.clone(),
            max_quota_bytes: (BULK_BYTES as u64) * 2,
            mode_pref: TransferMode::EagerStream,
            allow_input: true,
            relay_in_use: false,
            rpc_timeout: PIFS_DEFAULT_RPC_TIMEOUT,
            allowed_capabilities: None,
            on_drop: Some(Arc::new(move |outcome| {
                if let IncomingPifsOutcome::Eager(drop) = outcome {
                    let sum: u64 = drop.files.iter().map(|f| f.size_bytes).sum();
                    received_cb.store(sum, Ordering::Release);
                }
            })),
        };
        let acceptor = tokio::spawn(run_host_pifs_acceptor(
            srv,
            true,
            clamp,
            host_cfg,
            stats,
            stop_pifs_rx,
        ));

        let transfer_done = Arc::new(AtomicBool::new(false));
        let transfer_done_flag = Arc::clone(&transfer_done);
        let cli_probe = cli.clone();
        let pifs_fut = async move {
            let start = Instant::now();
            let res =
                send_file_offer(&cli, &catalog, policy, PIFS_DEFAULT_OFFER_TIMEOUT, None).await;
            let elapsed = start.elapsed();
            transfer_done_flag.store(true, Ordering::Release);
            (res, elapsed)
        };
        let probe_fut = run_vo_clkp_probes_until(&cli_probe, PROBE_INTERVAL, &transfer_done, 1);

        let ((pifs_res, pifs_elapsed), under_load) = tokio::join!(pifs_fut, probe_fut);

        let pifs_bytes = match pifs_res.expect("16 MiB eager PIFS drop failed") {
            ClientPifsResult::EagerCompleted { total_bytes, .. } => total_bytes,
            ClientPifsResult::LazyMountActive { .. } => panic!("expected EagerCompleted"),
        };
        let transfer_secs = pifs_elapsed.as_secs_f64().max(1e-6);
        let mib_per_sec = (pifs_bytes as f64 / (1024.0 * 1024.0)) / transfer_secs;

        let _ = stop_echo_tx.send(true);
        let _ = stop_pifs_tx.send(true);
        let _ = echo_task.await;
        let _ = acceptor.await;

        println!(
            "[t1.4] baseline_us count={} p50={} p95={} p99={} max={}",
            baseline.count, baseline.p50_us, baseline.p95_us, baseline.p99_us, baseline.max_us
        );
        println!(
            "[t1.4] under_load_us count={} p50={} p95={} p99={} max={} pifs_bytes={} transfer_ms={:.1} mib_per_sec={:.2}",
            under_load.count,
            under_load.p50_us,
            under_load.p95_us,
            under_load.p99_us,
            under_load.max_us,
            pifs_bytes,
            transfer_secs * 1000.0,
            mib_per_sec
        );

        assert_eq!(pifs_bytes, BULK_BYTES as u64);
        assert_eq!(received_bytes.load(Ordering::Acquire), BULK_BYTES as u64);
        assert!(under_load.count >= 1);
        assert!(
            mib_per_sec >= MIN_THROUGHPUT_MIB_S,
            "16 MiB eager PIFS throughput {:.2} MiB/s below {:.2} MiB/s floor (transfer_ms={:.1})",
            mib_per_sec,
            MIN_THROUGHPUT_MIB_S,
            transfer_secs * 1000.0
        );
        assert!(
            under_load.p95_us < UNDER_LOAD_P95_BUDGET_US,
            "VO CLKP p95 under 16 MiB PIFS load exceeded {} us ratchet: {} us (baseline {} us, p99 {} us, max {} us)",
            UNDER_LOAD_P95_BUDGET_US,
            under_load.p95_us,
            baseline.p95_us,
            under_load.p99_us,
            under_load.max_us
        );

        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&stage_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn w2_capability_enforcement_fails_closed_both_directions() {
        let src_dir = unique_temp_dir("w2-caps-src");
        let stage_dir = unique_temp_dir("w2-caps-stage");
        let payload = vec![0x5Au8; 32 * 1024];
        let file_path = src_dir.join("caps.bin");
        fs::write(&file_path, &payload).unwrap();

        let policy = PifsPolicy {
            allow_input: true,
            is_capped_relay: false,
            max_quota_bytes: 16 * 1024 * 1024,
        };
        let lazy_only = PifsCapabilities {
            eager: false,
            lazy_mount: true,
        };
        let eager_only = PifsCapabilities {
            eager: true,
            lazy_mount: false,
        };

        // 1. Unit matrix for resolve_receiver_mode: lazy-only NEVER downgrades to eager.
        assert_eq!(
            resolve_receiver_mode(TransferMode::LazyMount, false, Some(lazy_only)),
            Err(FileRejectReason::Unsupported)
        );
        assert_eq!(
            resolve_receiver_mode(TransferMode::LazyMount, true, Some(lazy_only)),
            Ok(TransferMode::LazyMount)
        );
        assert_eq!(
            resolve_receiver_mode(TransferMode::EagerStream, false, Some(lazy_only)),
            Err(FileRejectReason::Unsupported)
        );
        assert_eq!(
            resolve_receiver_mode(TransferMode::LazyMount, true, Some(eager_only)),
            Ok(TransferMode::EagerStream)
        );
        assert_eq!(
            resolve_receiver_mode(
                TransferMode::LazyMount,
                true,
                Some(PifsCapabilities::none())
            ),
            Err(FileRejectReason::Unsupported)
        );

        // 2. Lazy-only sender refuses automatic eager fallback on runtime mount failure.
        let catalog_lazy =
            PifsOfferCatalog::from_paths(std::slice::from_ref(&file_path), 16 * 1024 * 1024)
                .unwrap();
        let (cli, srv) = loopback_pair().await;
        let stats = Arc::new(PinnedHostStats::new());
        let clamp = Arc::new(RelayClampGovernor::new(
            plugged_in_protocol::RelayFallbackPolicy::CappedRecovery,
        ));
        let (stop_tx, stop_rx) = watch::channel(false);
        let eager_received = Arc::new(AtomicBool::new(false));
        let eager_flag = Arc::clone(&eager_received);
        let host_cfg = HostPifsConfig {
            staging_root: stage_dir.clone(),
            max_quota_bytes: 16 * 1024 * 1024,
            mode_pref: TransferMode::LazyMount,
            allow_input: true,
            relay_in_use: false,
            rpc_timeout: PIFS_DEFAULT_RPC_TIMEOUT,
            allowed_capabilities: Some(lazy_only),
            on_drop: Some(Arc::new(move |outcome| match outcome {
                IncomingPifsOutcome::Lazy { fs, .. } => {
                    fs.notify_mount_failed("mount failed".into(), true);
                    fs.revoke();
                }
                IncomingPifsOutcome::Eager(_) => {
                    eager_flag.store(true, Ordering::Release);
                }
            })),
        };
        let acceptor = tokio::spawn(run_host_pifs_acceptor(
            srv,
            true,
            Arc::clone(&clamp),
            host_cfg,
            Arc::clone(&stats),
            stop_rx,
        ));

        let fallback_res = send_file_offer_with_mount_ack_paced(
            &cli,
            &catalog_lazy,
            catalog_lazy.offer.transfer_id,
            policy,
            ClientPifsConfig::default(),
            PifsDirection::ViewerToHost,
            Some(lazy_only),
            None,
            None,
        )
        .await;
        assert!(
            matches!(
                fallback_res,
                Err(PifsError::Rejected(FileRejectReason::Unsupported))
            ),
            "lazy-only sender must refuse eager fallback, got {fallback_res:?}"
        );
        assert!(!eager_received.load(Ordering::Acquire));

        // 3. Lazy-only receiver rejects eager-only offer instead of silently downgrading.
        let catalog_eager = PifsOfferCatalog::from_paths_with_options(
            std::slice::from_ref(&file_path),
            next_transfer_id(),
            DropOrigin::CanvasDrop,
            None,
            16 * 1024 * 1024,
            false,
        )
        .unwrap();
        let recv_reject = send_file_offer(
            &cli,
            &catalog_eager,
            policy,
            PIFS_DEFAULT_OFFER_TIMEOUT,
            None,
        )
        .await;
        assert!(
            matches!(
                recv_reject,
                Err(PifsError::Rejected(FileRejectReason::Unsupported))
            ),
            "lazy-only receiver must reject eager-only offer, got {recv_reject:?}"
        );
        assert!(!eager_received.load(Ordering::Acquire));

        // 4. PifsCapabilities::none() rejects both directions (sender + receiver).
        let none_sender =
            PinnedHostPifsSender::new(cli.clone(), true, Arc::clone(&clamp), stop_tx.subscribe())
                .with_capabilities(PifsCapabilities::none());
        let none_out = none_sender
            .send_file_drop_to_viewer(
                vec![file_path.clone()],
                DropOrigin::CanvasDrop,
                None,
                16 * 1024 * 1024,
                true,
            )
            .await;
        assert!(matches!(none_out, ViewerFileDropOutcome::Unsupported(_)));

        // Setting none() on host stats immediately fails closed on the live acceptor too.
        stats.set_pifs_capabilities(PifsCapabilities::none());
        let none_recv = send_file_offer(
            &cli,
            &catalog_lazy,
            policy,
            PIFS_DEFAULT_OFFER_TIMEOUT,
            None,
        )
        .await;
        assert!(
            none_recv.is_err(),
            "acceptor with PifsCapabilities::none() must reject incoming offers"
        );

        let _ = stop_tx.send(true);
        let _ = acceptor.await;
        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&stage_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn w2_dropping_host_send_future_mid_mount_ack_revokes_lazy_server() {
        let src_dir = unique_temp_dir("w2-drop-src");
        let stage_dir = unique_temp_dir("w2-drop-stage");
        let file_path = src_dir.join("pending.bin");
        fs::write(&file_path, b"pending mount ack payload").unwrap();

        let (cli, srv) = loopback_pair().await;
        let stats = Arc::new(PinnedHostStats::new());
        let clamp = Arc::new(RelayClampGovernor::new(
            plugged_in_protocol::RelayFallbackPolicy::CappedRecovery,
        ));
        let (stop_tx, stop_rx) = watch::channel(false);
        let (lazy_fs_tx, lazy_fs_rx) = oneshot::channel();
        let lazy_fs_tx = Arc::new(Mutex::new(Some(lazy_fs_tx)));
        let host_cfg = HostPifsConfig {
            staging_root: stage_dir.clone(),
            max_quota_bytes: 16 * 1024 * 1024,
            mode_pref: TransferMode::LazyMount,
            allow_input: true,
            relay_in_use: false,
            rpc_timeout: PIFS_DEFAULT_RPC_TIMEOUT,
            allowed_capabilities: None,
            on_drop: Some(Arc::new(move |outcome| {
                // Intentionally never call notify_mount_ready so sender stays in wait_mount_ready.
                if let IncomingPifsOutcome::Lazy { fs, .. } = outcome
                    && let Some(tx) = lazy_fs_tx.lock().unwrap().take()
                {
                    let _ = tx.send(fs);
                }
            })),
        };
        let acceptor = tokio::spawn(run_host_pifs_acceptor(
            srv,
            true,
            Arc::clone(&clamp),
            host_cfg,
            stats,
            stop_rx,
        ));

        let sender = PinnedHostPifsSender::new(cli, true, clamp, stop_tx.subscribe());
        let mut send_fut = Box::pin(sender.send_file_drop_to_viewer(
            vec![file_path],
            DropOrigin::CanvasDrop,
            None,
            16 * 1024 * 1024,
            true,
        ));

        // Poll send_fut until the receiver observes the incoming Lazy offer.
        let remote_fs = tokio::select! {
            _ = &mut send_fut => panic!("send future finished before mount ack was sent"),
            res = tokio::time::timeout(Duration::from_secs(5), lazy_fs_rx) => {
                res.expect("receiver did not get lazy offer").expect("lazy_fs_rx")
            }
        };
        // Drop the in-flight future mid-mount-ack: RevokeOnDrop must revoke the lazy server!
        drop(send_fut);

        tokio::time::timeout(Duration::from_secs(2), remote_fs.wait_revoked())
            .await
            .expect("dropping host send future mid-mount-ack must revoke remote lazy server");

        let _ = stop_tx.send(true);
        let _ = acceptor.await;
        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&stage_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn w2_peer_cancel_interrupts_pacing_sleep() {
        let src_dir = unique_temp_dir("w2-pace-src");
        let payload = vec![0x33u8; 128 * 1024]; // 2 chunks of 64 KiB -> 64 s sleep at 1024 B/s
        let file_path = src_dir.join("slow.bin");
        fs::write(&file_path, &payload).unwrap();

        let catalog = PifsOfferCatalog::from_paths_with_options(
            &[file_path],
            next_transfer_id(),
            DropOrigin::CanvasDrop,
            None,
            16 * 1024 * 1024,
            false,
        )
        .unwrap();
        let policy = PifsPolicy {
            allow_input: true,
            is_capped_relay: false,
            max_quota_bytes: 16 * 1024 * 1024,
        };
        let slow_pacing = PifsPacingConfig {
            max_chunk_bytes: 64 * 1024,
            max_bytes_per_sec: 1024,
            burst_bytes: 0,
            yield_every_chunks: 1,
        };

        let (cli, srv) = loopback_pair().await;
        let (done_tx, done_rx) = oneshot::channel::<()>();
        let peer_task = tokio::spawn(async move {
            let ch = srv.accept_pifs_channel().await.expect("accept pifs");
            let (mut tx, mut rx) = ch.split();
            let offer = match rx.recv().await.expect("recv offer") {
                Some(PifsMessage::FileOffer(o)) => o,
                other => panic!("expected FileOffer, got {other:?}"),
            };
            tx.send(&PifsMessage::FileAccept(FileAccept {
                transfer_id: offer.transfer_id,
                mode: TransferMode::EagerStream,
                max_bytes_per_sec: 0,
            }))
            .await
            .expect("send FileAccept");
            // Read the first chunk so the sender enters the 64 s pacing sleep for chunk 2.
            let _first = rx.recv().await.expect("recv first chunk");
            tokio::time::sleep(Duration::from_millis(50)).await;
            tx.send(&PifsMessage::FileCancel(FileCancel {
                transfer_id: offer.transfer_id,
                reason: "peer cancelled during pacing".into(),
            }))
            .await
            .expect("send FileCancel");
            // Keep `srv` alive until sender observes FileCancel (avoid racing connection close 0).
            let _ = done_rx.await;
        });

        let start = Instant::now();
        let res = send_file_offer_with_config(
            &cli,
            &catalog,
            policy,
            ClientPifsConfig {
                pacing: slow_pacing,
                offer_timeout: PIFS_DEFAULT_OFFER_TIMEOUT,
                mount_ack_timeout: PIFS_DEFAULT_MOUNT_ACK_TIMEOUT,
            },
            PifsDirection::ViewerToHost,
            None,
            None,
        )
        .await;
        let elapsed = start.elapsed();
        let _ = done_tx.send(());

        assert!(
            matches!(res, Err(PifsError::Cancelled(ref r)) if r == "peer cancelled during pacing"),
            "expected peer cancel error, got {res:?}"
        );
        assert!(
            elapsed < Duration::from_millis(500),
            "peer FileCancel took {elapsed:?} to interrupt 64 s pacing sleep"
        );
        peer_task.await.unwrap();
        let _ = fs::remove_dir_all(&src_dir);
    }

    #[test]
    fn w2_exclusive_mount_dirs_never_collide_for_same_transfer_id() {
        let root = unique_temp_dir("w2-mount-excl");
        let canon = create_private_dir_recursive(&root).unwrap();
        let d1 = create_exclusive_mount_dir(&canon, 42).unwrap();
        let d2 = create_exclusive_mount_dir(&canon, 42).unwrap();
        assert_ne!(d1, d2);
        assert!(d1.is_dir() && d2.is_dir());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn w2_active_lazy_mount_entry_reflects_late_mount_ready() {
        let (revoke_tx, _revoke_rx) = watch::channel(false);
        let (_closed_tx, closed_rx) = watch::channel(false);
        let (mount_state_tx, mount_state_rx) = watch::channel(LazyMountState::PendingMount);
        let entry = ActiveLazyMountEntry {
            summary: ActiveLazyMountSummary {
                transfer_id: 99,
                total_entries: 1,
                total_bytes: 123,
                mount_confirmed: false,
                mount_label: None,
            },
            revoke_tx,
            closed_rx,
            mount_state_rx,
        };
        assert!(!entry.live_summary().mount_confirmed);
        assert_eq!(entry.live_summary().mount_label, None);
        let _ = mount_state_tx.send(LazyMountState::Mounted {
            mount_label: "LateMount".to_owned(),
        });
        let live = entry.live_summary();
        assert!(live.mount_confirmed);
        assert_eq!(live.mount_label.as_deref(), Some("LateMount"));
    }

    #[tokio::test]
    async fn w3_host_pifs_manager_allowed_capabilities_restricts_incoming_channel() {
        let src_dir = unique_temp_dir("w3-cap-src");
        let stage_dir = unique_temp_dir("w3-cap-stage");
        let mount_root = unique_temp_dir("w3-cap-mnt");
        let file_path = src_dir.join("eager.txt");
        fs::write(&file_path, b"eager-only payload").unwrap();

        let catalog = PifsOfferCatalog::from_paths_with_options(
            &[file_path],
            next_transfer_id(),
            DropOrigin::CanvasDrop,
            None,
            1024 * 1024,
            false,
        )
        .unwrap();
        let policy = PifsPolicy {
            allow_input: true,
            is_capped_relay: false,
            max_quota_bytes: 1024 * 1024,
        };
        let stats = Arc::new(PinnedHostStats::new());
        let lazy_only = PifsCapabilities {
            eager: false,
            lazy_mount: true,
        };
        let mgr = Arc::new(HostPifsManager::new(
            HostPifsManagerConfig {
                staging_root: stage_dir.clone(),
                mount_root: mount_root.clone(),
                max_quota_bytes: 1024 * 1024,
                mode_pref: TransferMode::EagerStream,
                publish_to_clipboard: false,
                rpc_timeout: PIFS_DEFAULT_RPC_TIMEOUT,
                allowed_capabilities: Some(lazy_only),
            },
            Arc::clone(&stats),
        ));
        let host_cfg = mgr.host_pifs_config(true, false);
        assert_eq!(host_cfg.allowed_capabilities, Some(lazy_only));

        let (cli, srv) = loopback_pair().await;
        let (cli_res, host_res) = tokio::join!(
            send_file_offer(&cli, &catalog, policy, PIFS_DEFAULT_OFFER_TIMEOUT, None),
            async {
                let chan = srv.accept_pifs_channel().await.unwrap();
                let res = handle_incoming_pifs_channel_with_caps(
                    chan,
                    policy,
                    &host_cfg.staging_root,
                    host_cfg.mode_pref,
                    host_cfg.allowed_capabilities,
                    host_cfg.rpc_timeout,
                    None,
                    |_| panic!("unexpected drop callback for rejected eager offer"),
                )
                .await;
                match res {
                    Ok(outcome) => {
                        mgr.handle_outcome(outcome);
                        Ok(())
                    }
                    Err(err) => Err(err),
                }
            }
        );
        assert!(
            matches!(
                host_res,
                Err(PifsError::Rejected(FileRejectReason::Unsupported))
            ),
            "expected lazy-only manager config to reject eager offer, got {host_res:?}"
        );
        assert!(
            matches!(
                cli_res,
                Err(PifsError::Rejected(FileRejectReason::Unsupported))
            ),
            "expected sender to observe Unsupported rejection, got {cli_res:?}"
        );
        assert_eq!(mgr.eager_drop_count(), 0);

        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&stage_dir);
        let _ = fs::remove_dir_all(&mount_root);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn w3_acceptor_survives_direct_relay_direct_recovery_without_spin() {
        let src_dir = unique_temp_dir("w3-recover-src");
        let stage_dir = unique_temp_dir("w3-recover-stage");
        let mount_root = unique_temp_dir("w3-recover-mnt");
        let file1 = src_dir.join("before.txt");
        let file2 = src_dir.join("after.txt");
        fs::write(&file1, b"before-relay").unwrap();
        fs::write(&file2, b"after-relay").unwrap();

        let stats = Arc::new(PinnedHostStats::new());
        let clamp = Arc::new(RelayClampGovernor::new(
            plugged_in_protocol::RelayFallbackPolicy::CappedRecovery,
        ));
        let (stop_tx, stop_rx) = watch::channel(false);
        let mgr = Arc::new(HostPifsManager::new(
            HostPifsManagerConfig {
                staging_root: stage_dir.clone(),
                mount_root: mount_root.clone(),
                max_quota_bytes: 16 * 1024 * 1024,
                mode_pref: TransferMode::EagerStream,
                publish_to_clipboard: false,
                rpc_timeout: PIFS_DEFAULT_RPC_TIMEOUT,
                allowed_capabilities: Some(PifsCapabilities::eager_and_lazy()),
            },
            Arc::clone(&stats),
        ));
        let host_cfg = mgr.host_pifs_config(true, false);

        let (cli, srv) = loopback_pair().await;
        let acceptor = tokio::spawn(run_host_pifs_acceptor(
            srv,
            true,
            Arc::clone(&clamp),
            host_cfg,
            Arc::clone(&stats),
            stop_rx,
        ));

        let policy = PifsPolicy {
            allow_input: true,
            is_capped_relay: false,
            max_quota_bytes: 16 * 1024 * 1024,
        };
        let cat1 = PifsOfferCatalog::from_paths_with_options(
            &[file1],
            next_transfer_id(),
            DropOrigin::CanvasDrop,
            None,
            16 * 1024 * 1024,
            false,
        )
        .unwrap();
        let res1 = tokio::time::timeout(
            Duration::from_secs(3),
            send_file_offer(&cli, &cat1, policy, PIFS_DEFAULT_OFFER_TIMEOUT, None),
        )
        .await
        .expect("pre-relay drop timed out")
        .expect("pre-relay drop failed");
        assert!(matches!(res1, ClientPifsResult::EagerCompleted { .. }));

        // Transition direct -> relay -> direct (full lift stability window).
        let t0 = Instant::now();
        let relay_tier = plugged_in_protocol::CarrierTier::IrohRelay {
            capped_recovery: false,
        };
        clamp.observe_at(relay_tier, &plugged_in_protocol::NetworkPath::Idle, t0);
        tokio::time::sleep(Duration::from_millis(20)).await;
        let t_direct = t0 + Duration::from_secs(1);
        clamp.observe_at(
            plugged_in_protocol::CarrierTier::IrohDirect,
            &plugged_in_protocol::NetworkPath::DirectLan,
            t_direct,
        );
        clamp.observe_at(
            plugged_in_protocol::CarrierTier::IrohDirect,
            &plugged_in_protocol::NetworkPath::DirectLan,
            t_direct + RelayClampGovernor::lift_stability(),
        );
        assert!(clamp.clipboard_allowed());
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Single-threaded runtime must remain responsive and accept a subsequent drop.
        let cat2 = PifsOfferCatalog::from_paths_with_options(
            &[file2],
            next_transfer_id(),
            DropOrigin::CanvasDrop,
            None,
            16 * 1024 * 1024,
            false,
        )
        .unwrap();
        let res2 = tokio::time::timeout(
            Duration::from_secs(3),
            send_file_offer(&cli, &cat2, policy, PIFS_DEFAULT_OFFER_TIMEOUT, None),
        )
        .await
        .expect("post-recovery drop timed out (acceptor likely spun on stale abort signal)")
        .expect("post-recovery drop failed");
        assert!(matches!(res2, ClientPifsResult::EagerCompleted { .. }));
        assert_eq!(stats.pifs_drops_accepted(), 2);

        let _ = stop_tx.send(true);
        tokio::time::timeout(Duration::from_secs(2), acceptor)
            .await
            .expect("acceptor shutdown timed out")
            .expect("acceptor join");
        let mgr_td = Arc::clone(&mgr);
        let _ = tokio::task::spawn_blocking(move || mgr_td.teardown()).await;
        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&stage_dir);
        let _ = fs::remove_dir_all(&mount_root);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn w3_outgoing_transfer_aborts_if_relay_clamp_or_shutdown_triggers_during_scan() {
        let src_dir = unique_temp_dir("w3-scan-abort-src");
        let stage_dir = unique_temp_dir("w3-scan-abort-stage");
        let mount_root = unique_temp_dir("w3-scan-abort-mnt");
        for i in 0..100usize {
            let sub = src_dir.join(format!("dir-{i:03}"));
            fs::create_dir_all(&sub).unwrap();
            fs::write(sub.join("payload.bin"), vec![0x5Au8; 1024]).unwrap();
        }

        let stats = Arc::new(PinnedHostStats::new());
        let (stop_tx, stop_rx) = watch::channel(false);
        let (cli, srv) = loopback_pair().await;
        let acceptor_clamp = Arc::new(RelayClampGovernor::new(
            plugged_in_protocol::RelayFallbackPolicy::CappedRecovery,
        ));
        let mgr = Arc::new(HostPifsManager::new(
            HostPifsManagerConfig {
                staging_root: stage_dir.clone(),
                mount_root: mount_root.clone(),
                max_quota_bytes: 16 * 1024 * 1024,
                mode_pref: TransferMode::EagerStream,
                publish_to_clipboard: false,
                rpc_timeout: PIFS_DEFAULT_RPC_TIMEOUT,
                allowed_capabilities: Some(PifsCapabilities::eager_and_lazy()),
            },
            Arc::clone(&stats),
        ));
        let acceptor = tokio::spawn(run_host_pifs_acceptor(
            srv,
            true,
            acceptor_clamp,
            mgr.host_pifs_config(true, false),
            Arc::clone(&stats),
            stop_rx,
        ));

        let noop_waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(noop_waker);

        // Case 1: relay clamp engages while blocking catalog scan is in flight.
        let clamp1 = Arc::new(RelayClampGovernor::new(
            plugged_in_protocol::RelayFallbackPolicy::CappedRecovery,
        ));
        let (shut_tx1, shut_rx1) = watch::channel(false);
        let (cancel_tx1, _cancel_rx1) = watch::channel(false);
        let (prog_tx1, _prog_rx1) = watch::channel(PifsTransferProgress::initial(
            next_pifs_transfer_id(),
            PifsDirection::HostToViewer,
        ));
        let mut fut1 = Box::pin(execute_outgoing_file_drop(
            cli.clone(),
            next_pifs_transfer_id(),
            PifsDirection::HostToViewer,
            true,
            Arc::clone(&clamp1),
            Arc::new(Semaphore::new(PIFS_MAX_CONCURRENT_TRANSFERS)),
            PifsPacingConfig::default(),
            Some(PifsCapabilities::eager_and_lazy()),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(Mutex::new(HashMap::new())),
            vec![src_dir.clone()],
            DropOrigin::CanvasDrop,
            None,
            16 * 1024 * 1024,
            false,
            cancel_tx1,
            prog_tx1,
            shut_rx1,
        ));
        let first_poll = fut1.as_mut().poll(&mut cx);
        assert!(first_poll.is_pending(), "scan should still be in flight");
        clamp1.observe_at(
            plugged_in_protocol::CarrierTier::IrohRelay {
                capped_recovery: false,
            },
            &plugged_in_protocol::NetworkPath::Idle,
            Instant::now(),
        );
        let out1 = tokio::time::timeout(Duration::from_secs(5), fut1)
            .await
            .expect("relay-clamped outgoing drop timed out");
        assert!(
            matches!(
                out1,
                ViewerFileDropOutcome::Rejected(FileRejectReason::HardNoRelay)
                    | ViewerFileDropOutcome::Failed(PifsError::Revoked)
            ),
            "expected HardNoRelay or Revoked after relay entry during scan, got {out1:?}"
        );
        assert_eq!(stats.pifs_drops_accepted(), 0);
        drop(shut_tx1);

        // Case 2: shutdown triggers while blocking catalog scan is in flight.
        let clamp2 = Arc::new(RelayClampGovernor::new(
            plugged_in_protocol::RelayFallbackPolicy::CappedRecovery,
        ));
        let (shut_tx2, shut_rx2) = watch::channel(false);
        let (cancel_tx2, _cancel_rx2) = watch::channel(false);
        let (prog_tx2, _prog_rx2) = watch::channel(PifsTransferProgress::initial(
            next_pifs_transfer_id(),
            PifsDirection::HostToViewer,
        ));
        let mut fut2 = Box::pin(execute_outgoing_file_drop(
            cli.clone(),
            next_pifs_transfer_id(),
            PifsDirection::HostToViewer,
            true,
            clamp2,
            Arc::new(Semaphore::new(PIFS_MAX_CONCURRENT_TRANSFERS)),
            PifsPacingConfig::default(),
            Some(PifsCapabilities::eager_and_lazy()),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(Mutex::new(HashMap::new())),
            vec![src_dir.clone()],
            DropOrigin::CanvasDrop,
            None,
            16 * 1024 * 1024,
            false,
            cancel_tx2,
            prog_tx2,
            shut_rx2,
        ));
        let second_poll = fut2.as_mut().poll(&mut cx);
        assert!(second_poll.is_pending(), "scan should still be in flight");
        let _ = shut_tx2.send(true);
        let out2 = tokio::time::timeout(Duration::from_secs(5), fut2)
            .await
            .expect("shutdown outgoing drop timed out");
        assert!(
            matches!(out2, ViewerFileDropOutcome::Failed(PifsError::Revoked)),
            "expected Revoked after shutdown during scan, got {out2:?}"
        );
        assert_eq!(stats.pifs_drops_accepted(), 0);

        let _ = stop_tx.send(true);
        let _ = acceptor.await;
        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&stage_dir);
        let _ = fs::remove_dir_all(&mount_root);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn w3_eager_eof_drain_aborts_immediately_on_revocation() {
        let stage_dir = unique_temp_dir("w3-eof-revoke-stage");
        let payload = b"complete-but-no-fin".to_vec();
        let transfer_id = next_transfer_id();
        let offer = FileOffer {
            transfer_id,
            origin: DropOrigin::CanvasDrop,
            target: None,
            entries: vec![FileEntryMeta {
                handle: FIRST_ENTRY_HANDLE,
                mime_hint: None,
                name: "held.txt".into(),
                rel_path: "held.txt".into(),
                size_bytes: payload.len() as u64,
                is_dir: false,
                mtime_unix_s: 0,
            }],
            lazy_supported: false,
        };
        let policy = PifsPolicy {
            allow_input: true,
            is_capped_relay: false,
            max_quota_bytes: 1024 * 1024,
        };
        let (revoke_tx, revoke_rx) = watch::channel(false);
        let callback_count = Arc::new(AtomicU64::new(0));
        let callback_count_cb = Arc::clone(&callback_count);

        let (cli, srv) = loopback_pair().await;
        let (done_tx, done_rx) = oneshot::channel::<()>();
        let sender_task = tokio::spawn(async move {
            let ch = cli.open_pifs_channel().await.expect("open pifs");
            let (mut tx, mut rx) = ch.split();
            tx.send(&PifsMessage::FileOffer(offer))
                .await
                .expect("send offer");
            match rx.recv().await.expect("recv accept") {
                Some(PifsMessage::FileAccept(a)) => assert_eq!(a.mode, TransferMode::EagerStream),
                other => panic!("expected FileAccept, got {other:?}"),
            }
            tx.send(&PifsMessage::FileChunk(FileChunk {
                transfer_id,
                handle: FIRST_ENTRY_HANDLE,
                offset: 0,
                data: payload.clone(),
                eof: true,
            }))
            .await
            .expect("send chunk");
            tx.send(&PifsMessage::FileComplete(FileComplete {
                transfer_id,
                handle: FIRST_ENTRY_HANDLE,
                total_bytes: payload.len() as u64,
                blake3_hex: None,
            }))
            .await
            .expect("send FileComplete");
            // Intentionally withhold tx.finish() so receiver blocks inside rx.drain_clean_eof().
            let _ = done_rx.await;
            drop(tx);
        });

        let stage_for_recv = stage_dir.clone();
        let recv_task = tokio::spawn(async move {
            let chan = srv.accept_pifs_channel().await.expect("accept pifs");
            handle_incoming_pifs_channel_with_caps(
                chan,
                policy,
                &stage_for_recv,
                TransferMode::EagerStream,
                Some(PifsCapabilities::eager_and_lazy()),
                PIFS_DEFAULT_RPC_TIMEOUT,
                Some(revoke_rx),
                move |_outcome| {
                    callback_count_cb.fetch_add(1, Ordering::AcqRel);
                },
            )
            .await
        });

        // Allow receiver to process FileComplete, finalize, and block on drain_clean_eof.
        tokio::time::sleep(Duration::from_millis(60)).await;
        let revoke_at = Instant::now();
        revoke_tx.send_replace(true);

        let recv_res = tokio::time::timeout(Duration::from_secs(2), recv_task)
            .await
            .expect("receiver hung inside drain_clean_eof after revocation")
            .expect("recv join");
        let elapsed = revoke_at.elapsed();
        let _ = done_tx.send(());
        let _ = sender_task.await;

        assert!(
            matches!(recv_res, Err(PifsError::Revoked)),
            "expected Err(PifsError::Revoked), got {recv_res:?}"
        );
        assert!(
            elapsed < Duration::from_millis(500),
            "revocation during drain_clean_eof took too long: {elapsed:?}"
        );
        assert_eq!(
            callback_count.load(Ordering::Acquire),
            0,
            "revoked eager drop must never invoke completion callback"
        );
        let remaining_entries = fs::read_dir(&stage_dir).map(|it| it.count()).unwrap_or(0);
        assert_eq!(
            remaining_entries, 0,
            "revoked eager drop must clean up its staging directory"
        );

        let _ = fs::remove_dir_all(&stage_dir);
    }

    fn test_staged_drop(transfer_id: u64, root: &Path, name: &str) -> StagedFileDrop {
        let staging_dir = root.join(transfer_id.to_string());
        let staged_path = staging_dir.join(name);
        StagedFileDrop {
            transfer_id,
            origin: DropOrigin::CanvasDrop,
            target: None,
            staging_dir,
            files: vec![StagedFile {
                handle: FIRST_ENTRY_HANDLE,
                name: name.to_string(),
                rel_path: name.to_string(),
                staged_path,
                size_bytes: 1,
                is_dir: false,
                mtime_unix_s: 0,
            }],
        }
    }

    #[test]
    fn f6_clipboard_publisher_supersedes_queued_drop_with_newer_drop() {
        let root = unique_temp_dir("f6-clip-supersede");
        let drop1 = test_staged_drop(1, &root, "first.txt");
        let drop2 = test_staged_drop(2, &root, "second.txt");
        let drop3 = test_staged_drop(3, &root, "third.txt");
        let path1 = top_level_staged_paths(&drop1)[0].clone();
        let path3 = top_level_staged_paths(&drop3)[0].clone();

        let published: Arc<Mutex<Vec<Vec<PathBuf>>>> = Arc::new(Mutex::new(Vec::new()));
        let (first_started_tx, first_started_rx) = std_mpsc::channel::<()>();
        let (release_first_tx, release_first_rx) = std_mpsc::channel::<()>();
        let release_first_rx = Arc::new(Mutex::new(release_first_rx));
        let (third_done_tx, third_done_rx) = std_mpsc::channel::<()>();

        let pub_log = Arc::clone(&published);
        let p1_match = path1.clone();
        let p3_match = path3.clone();
        let publish_fn: ClipboardPublishFn = Arc::new(move |paths| {
            pub_log.lock().unwrap().push(paths.to_vec());
            if paths == std::slice::from_ref(&p1_match) {
                let _ = first_started_tx.send(());
                let _ = release_first_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(2));
            } else if paths == std::slice::from_ref(&p3_match) {
                let _ = third_done_tx.send(());
            }
            Ok(())
        });

        let mgr = Arc::new(HostPifsManager::new_with_clipboard_publisher(
            HostPifsManagerConfig {
                staging_root: root.clone(),
                mount_root: root.join("mounts"),
                publish_to_clipboard: true,
                ..HostPifsManagerConfig::default()
            },
            Arc::new(PinnedHostStats::new()),
            publish_fn,
        ));

        mgr.handle_outcome(IncomingPifsOutcome::Eager(drop1));
        first_started_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("drop #1 did not start publishing");

        // Enqueue drop #2 then drop #3 while drop #1 holds the single clipboard worker.
        // Drop #3 must supersede drop #2 so drop #2 is never published.
        mgr.handle_outcome(IncomingPifsOutcome::Eager(drop2));
        mgr.handle_outcome(IncomingPifsOutcome::Eager(drop3));

        release_first_tx
            .send(())
            .expect("failed to release drop #1");
        third_done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("drop #3 did not publish");

        mgr.teardown();

        let recorded = published.lock().unwrap().clone();
        assert_eq!(
            recorded,
            vec![vec![path1], vec![path3]],
            "superseded drop #2 must be skipped and drop #3 must publish last"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn f6_teardown_waits_for_inflight_publish_and_blocks_post_teardown_enqueue() {
        let root = unique_temp_dir("f6-clip-teardown");
        let src_dir = root.join("src");
        let stage_dir = root.join("stage");
        let mount_root = root.join("mounts");
        fs::create_dir_all(&src_dir).unwrap();
        let src_file = src_dir.join("hello.txt");
        fs::write(&src_file, b"hello").unwrap();

        let drop1 = test_staged_drop(10, &stage_dir, "first.txt");
        let drop_after = test_staged_drop(11, &stage_dir, "after.txt");
        let path1 = top_level_staged_paths(&drop1)[0].clone();
        let path_after = top_level_staged_paths(&drop_after)[0].clone();

        let published: Arc<Mutex<Vec<Vec<PathBuf>>>> = Arc::new(Mutex::new(Vec::new()));
        let first_finished = Arc::new(AtomicBool::new(false));
        let (started_tx, started_rx) = std_mpsc::channel::<()>();
        let (release_tx, release_rx) = std_mpsc::channel::<()>();
        let release_rx = Arc::new(Mutex::new(release_rx));

        let pub_log = Arc::clone(&published);
        let pub_finished = Arc::clone(&first_finished);
        let p1_match = path1.clone();
        let publish_fn: ClipboardPublishFn = Arc::new(move |paths| {
            pub_log.lock().unwrap().push(paths.to_vec());
            if paths == std::slice::from_ref(&p1_match) {
                let _ = started_tx.send(());
                let _ = release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(2));
                pub_finished.store(true, Ordering::Release);
            }
            Ok(())
        });

        let stats = Arc::new(PinnedHostStats::new());
        let mgr = Arc::new(HostPifsManager::new_with_clipboard_publisher(
            HostPifsManagerConfig {
                staging_root: stage_dir.clone(),
                mount_root: mount_root.clone(),
                publish_to_clipboard: true,
                ..HostPifsManagerConfig::default()
            },
            Arc::clone(&stats),
            publish_fn,
        ));

        // Attach a stub active lazy mount so teardown must coordinate clipboard shutdown before
        // unmounting and dropping the ActiveLazyMountGuard.
        let catalog = PifsOfferCatalog::from_paths(&[src_file], 1024 * 1024).unwrap();
        let policy = PifsPolicy {
            allow_input: true,
            is_capped_relay: false,
            max_quota_bytes: 1024 * 1024,
        };
        let (cli, srv) = loopback_pair().await;
        let (cli_res, host_res) = tokio::join!(
            send_file_offer(&cli, &catalog, policy, PIFS_DEFAULT_OFFER_TIMEOUT, None),
            async {
                let chan = srv.accept_pifs_channel().await.unwrap();
                handle_incoming_pifs_channel(
                    chan,
                    policy,
                    &stage_dir,
                    TransferMode::LazyMount,
                    None,
                    |_| {},
                )
                .await
                .unwrap()
            }
        );
        let _lazy_handle = match cli_res.unwrap() {
            ClientPifsResult::LazyMountActive { handle, .. } => handle,
            ClientPifsResult::EagerCompleted { .. } => panic!("expected LazyMountActive"),
        };
        let (tid, remote_fs) = match host_res {
            IncomingPifsOutcome::Lazy {
                transfer_id, fs, ..
            } => (transfer_id, fs),
            IncomingPifsOutcome::Eager(_) => panic!("expected Lazy"),
        };
        let stub_dir = mount_root.join(format!("stub-{tid}"));
        fs::create_dir_all(&stub_dir).unwrap();
        let guard = ActiveLazyMountGuard::new(Arc::clone(&stats));
        mgr.inner.lock().unwrap().mounts.push(MountedLazySession {
            transfer_id: tid,
            mount_dir: stub_dir.clone(),
            remote_fs,
            mount: Some(ActiveLazyMount::TestFail {
                mount_point: stub_dir,
                fail_remaining: 0,
            }),
            _guard: Some(guard),
        });
        assert_eq!(stats.active_lazy_mounts(), 1);

        mgr.handle_outcome(IncomingPifsOutcome::Eager(drop1));
        started_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("in-flight publish did not start");

        let (teardown_done_tx, teardown_done_rx) = std_mpsc::channel::<()>();
        let mgr_for_td = Arc::clone(&mgr);
        let td_thread = std::thread::spawn(move || {
            mgr_for_td.teardown();
            let _ = teardown_done_tx.send(());
        });

        // Teardown must stay blocked while the in-flight publish is running, keeping the mount
        // guard active until publication finishes.
        assert!(
            teardown_done_rx
                .recv_timeout(Duration::from_millis(120))
                .is_err(),
            "teardown returned before in-flight clipboard publish finished"
        );
        assert!(
            !first_finished.load(Ordering::Acquire),
            "test invariant broken: publish should still be blocked"
        );
        assert_eq!(
            stats.active_lazy_mounts(),
            1,
            "lazy mount must not unmount before in-flight clipboard publish finishes"
        );

        // Enqueue attempts while closing / after teardown must be ignored.
        assert_eq!(mgr.clipboard.reserve_generation(), None);
        mgr.clipboard
            .enqueue_reserved(u64::MAX, 11, vec![path_after]);
        release_tx.send(()).expect("failed to release publish");

        teardown_done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("teardown did not finish after publish completed");
        td_thread.join().unwrap();
        assert!(first_finished.load(Ordering::Acquire));
        assert_eq!(stats.active_lazy_mounts(), 0);

        mgr.handle_outcome(IncomingPifsOutcome::Eager(drop_after));
        assert_eq!(
            *published.lock().unwrap(),
            vec![vec![path1]],
            "post-teardown enqueue must produce zero extra clipboard calls"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn f6_older_lazy_drop_cannot_overwrite_newer_eager_drop() {
        let root = unique_temp_dir("f6-clip-ordering");
        let drop10 = test_staged_drop(10, &root, "lazy10.txt");
        let drop11 = test_staged_drop(11, &root, "eager11.txt");
        let path10 = top_level_staged_paths(&drop10)[0].clone();
        let path11 = top_level_staged_paths(&drop11)[0].clone();

        let published: Arc<Mutex<Vec<Vec<PathBuf>>>> = Arc::new(Mutex::new(Vec::new()));
        let (done_tx, done_rx) = std_mpsc::channel::<()>();
        let pub_log = Arc::clone(&published);
        let p11_match = path11.clone();
        let publish_fn: ClipboardPublishFn = Arc::new(move |paths| {
            pub_log.lock().unwrap().push(paths.to_vec());
            if paths == std::slice::from_ref(&p11_match) {
                let _ = done_tx.send(());
            }
            Ok(())
        });

        let mgr = HostPifsManager::new_with_clipboard_publisher(
            HostPifsManagerConfig {
                staging_root: root.clone(),
                mount_root: root.join("mounts"),
                publish_to_clipboard: true,
                ..HostPifsManagerConfig::default()
            },
            Arc::new(PinnedHostStats::new()),
            publish_fn,
        );

        let gen10 = mgr
            .clipboard
            .reserve_generation()
            .expect("gen for lazy drop #10");
        let gen11 = mgr
            .clipboard
            .reserve_generation()
            .expect("gen for eager drop #11");
        assert!(gen10 < gen11);

        mgr.clipboard
            .enqueue_reserved(gen11, 11, vec![path11.clone()]);
        done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("eager drop #11 did not publish");

        // Late enqueue from older lazy drop #10 must be dropped cleanly.
        mgr.clipboard.enqueue_reserved(gen10, 10, vec![path10]);
        assert!(mgr.clipboard.shutdown(PIFS_CLIPBOARD_SHUTDOWN_TIMEOUT));

        assert_eq!(
            *published.lock().unwrap(),
            vec![vec![path11]],
            "stale lazy drop #10 must have 0 publishes and must not overwrite eager drop #11"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn f6_cancel_transfer_blocks_late_enqueue_race() {
        let root = unique_temp_dir("f6-clip-cancel-race");
        let drop42 = test_staged_drop(42, &root, "lazy42.txt");
        let path42 = top_level_staged_paths(&drop42)[0].clone();

        let published: Arc<Mutex<Vec<Vec<PathBuf>>>> = Arc::new(Mutex::new(Vec::new()));
        let pub_log = Arc::clone(&published);
        let publish_fn: ClipboardPublishFn = Arc::new(move |paths| {
            pub_log.lock().unwrap().push(paths.to_vec());
            Ok(())
        });

        let mgr = HostPifsManager::new_with_clipboard_publisher(
            HostPifsManagerConfig {
                staging_root: root.clone(),
                mount_root: root.join("mounts"),
                publish_to_clipboard: true,
                ..HostPifsManagerConfig::default()
            },
            Arc::new(PinnedHostStats::new()),
            publish_fn,
        );

        let gen42 = mgr
            .clipboard
            .reserve_generation()
            .expect("gen for transfer #42");
        assert!(
            mgr.clipboard
                .cancel_transfer_and_wait(42, PIFS_CLIPBOARD_SHUTDOWN_TIMEOUT)
        );
        mgr.clipboard.enqueue_reserved(gen42, 42, vec![path42]);
        assert!(mgr.clipboard.shutdown(PIFS_CLIPBOARD_SHUTDOWN_TIMEOUT));

        assert!(
            published.lock().unwrap().is_empty(),
            "cancelled transfer #42 must produce 0 publishes on late enqueue"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn round2_lazy_metadata_index_serves_zero_rtt_without_network_round_trips() {
        let stage_dir = unique_temp_dir("round2-meta-stage");
        let (cli, srv) = loopback_pair().await;
        let policy = PifsPolicy {
            allow_input: true,
            is_capped_relay: false,
            max_quota_bytes: 1024 * 1024,
        };
        let peer_task = tokio::spawn(async move {
            let mut ch = cli.open_pifs_channel().await.unwrap();
            ch.send(&PifsMessage::FileOffer(FileOffer {
                transfer_id: 9201,
                origin: DropOrigin::CanvasDrop,
                target: None,
                entries: vec![
                    FileEntryMeta {
                        handle: 2,
                        name: "docs".to_owned(),
                        rel_path: "docs".to_owned(),
                        size_bytes: 0,
                        is_dir: true,
                        mtime_unix_s: 100,
                        mime_hint: None,
                    },
                    FileEntryMeta {
                        handle: 3,
                        name: "zeta.txt".to_owned(),
                        rel_path: "docs/zeta.txt".to_owned(),
                        size_bytes: 512,
                        is_dir: false,
                        mtime_unix_s: 101,
                        mime_hint: None,
                    },
                    FileEntryMeta {
                        handle: 4,
                        name: "alpha.txt".to_owned(),
                        rel_path: "docs/alpha.txt".to_owned(),
                        size_bytes: 256,
                        is_dir: false,
                        mtime_unix_s: 102,
                        mime_hint: None,
                    },
                ],
                lazy_supported: true,
            }))
            .await
            .unwrap();
            let _accept = ch.recv().await.unwrap().unwrap();
            // Intentionally never answer any RPC so any network round-trip would time out.
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let chan = srv.accept_pifs_channel().await.unwrap();
        let lazy_fs = match handle_incoming_pifs_channel_with_timeout(
            chan,
            policy,
            &stage_dir,
            TransferMode::LazyMount,
            Duration::from_secs(2),
            None,
            |_| {},
        )
        .await
        .unwrap()
        {
            IncomingPifsOutcome::Lazy { fs, .. } => fs,
            IncomingPifsOutcome::Eager(_) => panic!("expected Lazy outcome"),
        };

        let fs_check = Arc::clone(&lazy_fs);
        let t0 = Instant::now();
        tokio::task::spawn_blocking(move || {
            let root = fs_check.stat(LAZY_FS_ROOT_HANDLE).unwrap();
            assert!(root.is_dir);
            let top = fs_check.readdir(LAZY_FS_ROOT_HANDLE).unwrap();
            assert_eq!(top.len(), 1);
            assert_eq!(top[0].handle, 2);
            assert_eq!(top[0].name, "docs");

            let children = fs_check.readdir(2).unwrap();
            let names: Vec<&str> = children.iter().map(|e| e.name.as_str()).collect();
            assert_eq!(names, vec!["alpha.txt", "zeta.txt"]);

            assert_eq!(fs_check.lookup(2, "alpha.txt").unwrap().handle, 4);
            assert_eq!(
                fs_check.lookup(2, "missing.txt"),
                Err(LazyFsError::NotFound)
            );
            assert_eq!(fs_check.lookup(2, ".."), Err(LazyFsError::NotFound));
            assert_eq!(fs_check.lookup(2, "."), Err(LazyFsError::NotFound));
            assert_eq!(
                fs_check.lookup(2, "docs/alpha.txt"),
                Err(LazyFsError::NotFound)
            );
            assert_eq!(fs_check.lookup(2, ""), Err(LazyFsError::NotFound));
            assert_eq!(fs_check.stat(999), Err(LazyFsError::NotFound));
            assert_eq!(fs_check.readdir(999), Err(LazyFsError::NotFound));
            assert_eq!(fs_check.readdir(3), Err(LazyFsError::NotADirectory));
            assert_eq!(fs_check.lookup(3, "x"), Err(LazyFsError::NotADirectory));
            assert_eq!(
                fs_check.read_range(2, 0, 16),
                Err(LazyFsError::IsADirectory)
            );
            assert_eq!(
                fs_check.read_range(3, 513, 16),
                Err(LazyFsError::OutOfBounds)
            );
            assert_eq!(fs_check.read_range(3, 512, 16).unwrap(), Vec::<u8>::new());
            assert_eq!(fs_check.read_range(3, 0, 0).unwrap(), Vec::<u8>::new());
        })
        .await
        .unwrap();

        assert!(
            t0.elapsed() < Duration::from_millis(200),
            "0-RTT metadata took {:?}",
            t0.elapsed()
        );
        assert!(!lazy_fs.is_revoked());
        lazy_fs.revoke();
        peer_task.abort();
        let _ = fs::remove_dir_all(&stage_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round2_lazy_driver_pipelines_concurrent_read_range_out_of_order() {
        const CONCURRENT_READS: usize = 6;
        const SLICE_LEN: u32 = 4096;
        let total_size = (CONCURRENT_READS as u64) * u64::from(SLICE_LEN);
        let stage_dir = unique_temp_dir("round2-pipeline-stage");
        let (cli, srv) = loopback_pair().await;
        let policy = PifsPolicy {
            allow_input: true,
            is_capped_relay: false,
            max_quota_bytes: 16 * 1024 * 1024,
        };

        let peer_task = tokio::spawn(async move {
            let mut ch = cli.open_pifs_channel().await.unwrap();
            ch.send(&PifsMessage::FileOffer(FileOffer {
                transfer_id: 9202,
                origin: DropOrigin::CanvasDrop,
                target: None,
                entries: vec![FileEntryMeta {
                    handle: 2,
                    name: "pipelined.bin".to_owned(),
                    rel_path: "pipelined.bin".to_owned(),
                    size_bytes: total_size,
                    is_dir: false,
                    mtime_unix_s: 0,
                    mime_hint: None,
                }],
                lazy_supported: true,
            }))
            .await
            .unwrap();
            let _accept = ch.recv().await.unwrap().unwrap();

            // Must receive ALL 6 requests BEFORE replying to any one of them, proving
            // `run_lazy_driver` pipelines concurrent `FsReadRangeReq`s without serialising.
            let mut reqs = Vec::with_capacity(CONCURRENT_READS);
            for _ in 0..CONCURRENT_READS {
                match ch.recv().await.unwrap().unwrap() {
                    PifsMessage::FsReadRangeReq(req) => reqs.push(req),
                    other => panic!("expected FsReadRangeReq, got {other:?}"),
                }
            }
            // Reply strictly in reverse order to verify `req_id` demultiplexing.
            for req in reqs.into_iter().rev() {
                let marker = ((req.offset / u64::from(SLICE_LEN)) as u8).wrapping_add(0x41);
                ch.send(&PifsMessage::FsReadRangeResp(FsReadRangeResp {
                    req_id: req.req_id,
                    offset: req.offset,
                    data: vec![marker; req.len as usize],
                    eof: req.offset + u64::from(req.len) >= total_size,
                }))
                .await
                .unwrap();
            }

            // Now keep connection alive until receiver revokes cleanly.
            let _ = ch.recv().await;
        });

        let chan = srv.accept_pifs_channel().await.unwrap();
        let lazy_fs = match handle_incoming_pifs_channel_with_timeout(
            chan,
            policy,
            &stage_dir,
            TransferMode::LazyMount,
            Duration::from_secs(2),
            None,
            |_| {},
        )
        .await
        .unwrap()
        {
            IncomingPifsOutcome::Lazy { fs, .. } => fs,
            IncomingPifsOutcome::Eager(_) => panic!("expected Lazy outcome"),
        };

        let mut joins = Vec::with_capacity(CONCURRENT_READS);
        for i in 0..CONCURRENT_READS {
            let fs_worker = Arc::clone(&lazy_fs);
            joins.push(tokio::task::spawn_blocking(move || {
                let offset = (i as u64) * u64::from(SLICE_LEN);
                let data = fs_worker.read_range(2, offset, SLICE_LEN).unwrap();
                let expected = vec![(i as u8).wrapping_add(0x41); SLICE_LEN as usize];
                assert_eq!(
                    data, expected,
                    "slice {i} mismatch after out-of-order reply"
                );
            }));
        }
        for j in joins {
            tokio::time::timeout(Duration::from_secs(2), j)
                .await
                .expect("pipelined read_range deadlocked")
                .unwrap();
        }

        lazy_fs.revoke();
        let _ = tokio::time::timeout(Duration::from_secs(2), peer_task).await;
        let _ = fs::remove_dir_all(&stage_dir);
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round2_lazy_fd_cache_concurrent_positional_reads_eviction_and_clear() {
        let dir = unique_temp_dir("round2-fd-cache");
        let files: Vec<(u64, PathBuf, FileSnapshot, Vec<u8>)> = (0..4usize)
            .map(|idx| {
                let path = dir.join(format!("f{idx}.bin"));
                let content: Vec<u8> = (0..(16 * 1024))
                    .map(|off| ((off * 13 + idx * 37) % 256) as u8)
                    .collect();
                fs::write(&path, &content).unwrap();
                let meta = fs::symlink_metadata(&path).unwrap();
                let snap = FileSnapshot::from_metadata(&meta, meta.len());
                (FIRST_ENTRY_HANDLE + idx as u64, path, snap, content)
            })
            .collect();

        // LRU capacity 2: inserting 3 distinct handles must evict the least recently used one.
        let cache = Arc::new(Mutex::new(LazyFdCache::new(2)));
        let (h0, ref p0, s0, ref d0) = files[0];
        let mut buf = vec![0u8; 4096];
        let r0 = serve_range_read_blocking(h0, p0, s0, Some(&cache), 1, 0, 1024, &mut buf);
        assert!(matches!(r0, PifsMessage::FsReadRangeResp(ref r) if r.data == d0[..1024]));
        assert_eq!(cache.lock().unwrap().len(), 1);

        let (h1, ref p1, s1, ref d1) = files[1];
        let r1 = serve_range_read_blocking(h1, p1, s1, Some(&cache), 2, 0, 1024, &mut buf);
        assert!(matches!(r1, PifsMessage::FsReadRangeResp(ref r) if r.data == d1[..1024]));
        assert_eq!(cache.lock().unwrap().len(), 2);

        // Touch h0 so h1 becomes least recently used.
        let _ = serve_range_read_blocking(h0, p0, s0, Some(&cache), 3, 1024, 512, &mut buf);
        let (h2, ref p2, s2, _) = files[2];
        let _ = serve_range_read_blocking(h2, p2, s2, Some(&cache), 4, 0, 256, &mut buf);
        assert_eq!(cache.lock().unwrap().len(), 2);
        assert!(cache.lock().unwrap().get(h0, s0).is_some());
        assert!(cache.lock().unwrap().get(h1, s1).is_none());

        // 8 concurrent positional reads against the same cached FD must return exact slices.
        let mut workers = Vec::new();
        for i in 0..8usize {
            let cache_c = Arc::clone(&cache);
            let p0_c = p0.clone();
            let d0_c = d0.clone();
            workers.push(tokio::task::spawn_blocking(move || {
                let mut local_buf = vec![0u8; 2048];
                let off = (i * 2048) as u64;
                match serve_range_read_blocking(
                    h0,
                    &p0_c,
                    s0,
                    Some(&cache_c),
                    100 + i as u64,
                    off,
                    2048,
                    &mut local_buf,
                ) {
                    PifsMessage::FsReadRangeResp(resp) => {
                        assert_eq!(resp.offset, off);
                        assert_eq!(resp.data, d0_c[off as usize..off as usize + 2048]);
                    }
                    other => panic!("unexpected resp: {other:?}"),
                }
            }));
        }
        for w in workers {
            w.await.unwrap();
        }

        // Mutating file size/mtime on disk must fail `lstat`/`fstat` and evict the cached FD.
        fs::write(p0, b"mutated").unwrap();
        let stale = serve_range_read_blocking(h0, p0, s0, Some(&cache), 200, 0, 16, &mut buf);
        assert!(matches!(
            stale,
            PifsMessage::FsError(FsError {
                code: FsErrorCode::IoError,
                ..
            })
        ));
        assert!(cache.lock().unwrap().get(h0, s0).is_none());

        // Deleting a cached file must fail `lstat` and evict the cached FD.
        let (h3, ref p3, s3, _) = files[3];
        let _ = serve_range_read_blocking(h3, p3, s3, Some(&cache), 201, 0, 16, &mut buf);
        assert!(cache.lock().unwrap().get(h3, s3).is_some());
        fs::remove_file(p3).unwrap();
        let deleted = serve_range_read_blocking(h3, p3, s3, Some(&cache), 202, 0, 16, &mut buf);
        assert!(matches!(
            deleted,
            PifsMessage::FsError(FsError {
                code: FsErrorCode::IoError,
                ..
            })
        ));
        assert!(cache.lock().unwrap().get(h3, s3).is_none());

        // Atomic rename replacement (new inode, same size) must fail `lstat` inode check and evict.
        let rep_path = dir.join("rep.bin");
        let rep_tmp = dir.join("rep.tmp");
        fs::write(&rep_path, b"original").unwrap();
        let rep_meta = fs::symlink_metadata(&rep_path).unwrap();
        let rep_snap = FileSnapshot::from_metadata(&rep_meta, rep_meta.len());
        let h_rep = FIRST_ENTRY_HANDLE + 100;
        let ok_rep = serve_range_read_blocking(
            h_rep,
            &rep_path,
            rep_snap,
            Some(&cache),
            203,
            0,
            8,
            &mut buf,
        );
        assert!(matches!(ok_rep, PifsMessage::FsReadRangeResp(ref r) if r.data == b"original"));
        fs::write(&rep_tmp, b"replaced").unwrap();
        fs::rename(&rep_tmp, &rep_path).unwrap();
        let replaced = serve_range_read_blocking(
            h_rep,
            &rep_path,
            rep_snap,
            Some(&cache),
            204,
            0,
            8,
            &mut buf,
        );
        assert!(matches!(
            replaced,
            PifsMessage::FsError(FsError {
                code: FsErrorCode::IoError,
                ..
            })
        ));
        assert!(cache.lock().unwrap().get(h_rep, rep_snap).is_none());

        // Cooperative cancel flag stops reads immediately.
        let cancel_flag = AtomicBool::new(true);
        let cancelled = serve_range_read_blocking_with_cancel(
            h2,
            p2,
            s2,
            Some(&cache),
            Some(&cancel_flag),
            205,
            0,
            16,
            &mut buf,
        );
        assert!(matches!(
            cancelled,
            PifsMessage::FsError(FsError {
                code: FsErrorCode::Revoked,
                ..
            })
        ));

        // `close_and_clear()` drops all descriptors and rejects late insertions from workers.
        cache.lock().unwrap().close_and_clear();
        assert_eq!(cache.lock().unwrap().len(), 0);
        let late_file = Arc::new(File::open(p2).unwrap());
        cache.lock().unwrap().insert(h2, s2, late_file);
        assert_eq!(cache.lock().unwrap().len(), 0);
        assert!(cache.lock().unwrap().get(h2, s2).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(not(unix))]
    #[test]
    fn round2_lazy_fd_cache_non_unix_sequential_fallback() {
        let dir = unique_temp_dir("round2-fd-cache-non-unix");
        let path = dir.join("f0.bin");
        let content = b"sequential-fallback-data".to_vec();
        fs::write(&path, &content).unwrap();
        let meta = fs::symlink_metadata(&path).unwrap();
        let snap = FileSnapshot::from_metadata(&meta, meta.len());
        let cache = Mutex::new(LazyFdCache::new(4));
        let mut buf = vec![0u8; 1024];
        match serve_range_read_blocking(
            FIRST_ENTRY_HANDLE,
            &path,
            snap,
            Some(&cache),
            1,
            0,
            10,
            &mut buf,
        ) {
            PifsMessage::FsReadRangeResp(resp) => assert_eq!(resp.data, content[..10]),
            other => panic!("unexpected resp: {other:?}"),
        }
        assert_eq!(cache.lock().unwrap().len(), 0);
        fs::write(&path, b"mutated").unwrap();
        let stale = serve_range_read_blocking(
            FIRST_ENTRY_HANDLE,
            &path,
            snap,
            Some(&cache),
            2,
            0,
            10,
            &mut buf,
        );
        assert!(matches!(
            stale,
            PifsMessage::FsError(FsError {
                code: FsErrorCode::IoError,
                ..
            })
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn round2_resolve_eager_pacing_respects_direct_lan_and_explicit_overrides() {
        let (cli, _srv) = loopback_pair().await;
        let resolved_auto = resolve_eager_pacing(PifsPacingPolicy::Auto, &cli);
        assert_eq!(resolved_auto.max_bytes_per_sec, 0);
        assert_eq!(
            resolved_auto.max_chunk_bytes,
            PIFS_DEFAULT_PACED_CHUNK_BYTES
        );
        assert_eq!(resolved_auto.yield_every_chunks, 1);

        // Explicit default-valued override MUST stay capped instead of lifting on DirectLan.
        let explicit_default = PifsPacingConfig::default();
        assert_eq!(
            resolve_eager_pacing(PifsPacingPolicy::Explicit(explicit_default), &cli),
            explicit_default
        );

        let custom = PifsPacingConfig {
            max_chunk_bytes: 32 * 1024,
            max_bytes_per_sec: 10 * 1024 * 1024,
            burst_bytes: 32 * 1024,
            yield_every_chunks: 2,
        };
        assert_eq!(
            resolve_eager_pacing(PifsPacingPolicy::Explicit(custom), &cli),
            custom
        );

        let (_tx, rx) = watch::channel(false);
        let clamp = Arc::new(RelayClampGovernor::new(
            plugged_in_protocol::RelayFallbackPolicy::CappedRecovery,
        ));
        let auto_sender =
            PinnedHostPifsSender::new(cli.clone(), true, Arc::clone(&clamp), rx.clone());
        assert_eq!(auto_sender.pacing_policy, PifsPacingPolicy::Auto);
        let explicit_sender = PinnedHostPifsSender::new(cli, true, clamp, rx)
            .with_pacing(PifsPacingConfig::default());
        assert_eq!(
            explicit_sender.pacing_policy,
            PifsPacingPolicy::Explicit(PifsPacingConfig::default())
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn astra_stalled_send_staggered_deadlines_and_classification() {
        let (cli, srv) = loopback_pair().await;
        let stall_gate = Arc::new(tokio::sync::Notify::new());
        let _peer_task = tokio::spawn(async move {
            let ch = srv.accept_pifs_channel().await.unwrap();
            let (_tx, mut rx) = ch.split();
            // Receive first request, then ignore everything without replying.
            let _ = rx.recv().await;
            let _ = tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let chan = cli.open_pifs_channel().await.unwrap();
        let (tx, rx) = chan.split();
        let offer = FileOffer {
            transfer_id: 9001,
            origin: DropOrigin::CanvasDrop,
            target: None,
            entries: vec![FileEntryMeta {
                handle: 2,
                name: "big.bin".into(),
                rel_path: "big.bin".into(),
                size_bytes: 4 * 1024 * 1024,
                is_dir: false,
                mtime_unix_s: 0,
                mime_hint: None,
            }],
            lazy_supported: true,
        };
        let validated = validate_incoming_offer(&offer).unwrap();
        let metadata = LazyOfferMetadataIndex::from_validated(&validated);
        let lazy_fs = PifsRemoteLazyFs::new_inner(
            tx,
            rx,
            9001,
            DropOrigin::CanvasDrop,
            None,
            metadata,
            Duration::from_secs(5),
            None,
            Some(Arc::clone(&stall_gate)),
        );

        let now = Instant::now();
        let r1 = lazy_fs
            .submit_rpc(
                PifsMessage::FsReadRangeReq(FsReadRangeReq {
                    req_id: 1,
                    handle: 2,
                    offset: 0,
                    len: 64,
                }),
                now + Duration::from_millis(60),
            )
            .unwrap();
        // Give req 1 a moment to enter the sender task so req 2 hits the stall gate.
        tokio::time::sleep(Duration::from_millis(15)).await;
        let r2 = lazy_fs
            .submit_rpc(
                PifsMessage::FsReadRangeReq(FsReadRangeReq {
                    req_id: 2,
                    handle: 2,
                    offset: 64,
                    len: 64,
                }),
                now + Duration::from_secs(5),
            )
            .unwrap();
        let r3_live = lazy_fs
            .submit_rpc(
                PifsMessage::FsReadRangeReq(FsReadRangeReq {
                    req_id: 3,
                    handle: 2,
                    offset: 128,
                    len: 64,
                }),
                now + Duration::from_secs(5),
            )
            .unwrap();

        let started = Instant::now();
        let res1 = tokio::task::spawn_blocking(move || r1.recv_timeout(Duration::from_secs(2)))
            .await
            .unwrap();
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(600),
            "stalled send delayed earlier deadline: {elapsed:?}"
        );
        assert!(matches!(res1, Ok(Err(LazyFsError::Io(_)))));
        assert!(matches!(
            r2.recv_timeout(Duration::from_millis(50)),
            Ok(Err(LazyFsError::Revoked))
        ));
        assert!(matches!(
            r3_live.recv_timeout(Duration::from_millis(50)),
            Ok(Err(LazyFsError::Revoked))
        ));
        assert!(lazy_fs.is_revoked());

        // Verify centralised deadline classification handles BOTH in-flight and queued requests.
        let (cmd_tx, mut cmd_rx) = mpsc::channel(4);
        let async_now = tokio::time::Instant::now();
        let std_now = Instant::now();
        let (inflight_exp_tx, inflight_exp_rx) = rpc_reply_channel();
        let (inflight_live_tx, inflight_live_rx) = rpc_reply_channel();
        let mut in_flight = HashMap::new();
        in_flight.insert(
            10,
            PendingRpc {
                deadline: async_now - Duration::from_millis(5),
                reply_tx: inflight_exp_tx,
            },
        );
        in_flight.insert(
            11,
            PendingRpc {
                deadline: async_now + Duration::from_secs(5),
                reply_tx: inflight_live_tx,
            },
        );
        let (queued_exp_tx, queued_exp_rx) = rpc_reply_channel();
        let (queued_live_tx, queued_live_rx) = rpc_reply_channel();
        cmd_tx
            .try_send(LazyDriverCmd {
                msg: PifsMessage::FsReadRangeReq(FsReadRangeReq {
                    req_id: 12,
                    handle: 2,
                    offset: 0,
                    len: 1,
                }),
                deadline: std_now - Duration::from_millis(5),
                reply_tx: queued_exp_tx,
            })
            .unwrap();
        cmd_tx
            .try_send(LazyDriverCmd {
                msg: PifsMessage::FsReadRangeReq(FsReadRangeReq {
                    req_id: 13,
                    handle: 2,
                    offset: 1,
                    len: 1,
                }),
                deadline: std_now + Duration::from_secs(5),
                reply_tx: queued_live_tx,
            })
            .unwrap();
        fail_all_pending(&mut cmd_rx, &mut in_flight, Some(async_now));
        assert!(matches!(
            inflight_exp_rx.try_recv(),
            Some(Err(LazyFsError::Io(_)))
        ));
        assert!(matches!(
            inflight_live_rx.try_recv(),
            Some(Err(LazyFsError::Revoked))
        ));
        assert!(matches!(
            queued_exp_rx.try_recv(),
            Some(Err(LazyFsError::Io(_)))
        ));
        assert!(matches!(
            queued_live_rx.try_recv(),
            Some(Err(LazyFsError::Revoked))
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn astra_stalled_send_interrupts_on_peer_cancel() {
        let (cli, srv) = loopback_pair().await;
        let stall_gate = Arc::new(tokio::sync::Notify::new());
        let peer_task = tokio::spawn(async move {
            let ch = srv.accept_pifs_channel().await.unwrap();
            let (mut tx, mut rx) = ch.split();
            let _ = rx.recv().await;
            tx.send(&PifsMessage::FileCancel(FileCancel {
                transfer_id: 9002,
                reason: "peer cancelled".into(),
            }))
            .await
            .unwrap();
        });

        let chan = cli.open_pifs_channel().await.unwrap();
        let (tx, rx) = chan.split();
        let offer = FileOffer {
            transfer_id: 9002,
            origin: DropOrigin::CanvasDrop,
            target: None,
            entries: vec![FileEntryMeta {
                handle: 2,
                name: "big.bin".into(),
                rel_path: "big.bin".into(),
                size_bytes: 4 * 1024 * 1024,
                is_dir: false,
                mtime_unix_s: 0,
                mime_hint: None,
            }],
            lazy_supported: true,
        };
        let validated = validate_incoming_offer(&offer).unwrap();
        let metadata = LazyOfferMetadataIndex::from_validated(&validated);
        let lazy_fs = PifsRemoteLazyFs::new_inner(
            tx,
            rx,
            9002,
            DropOrigin::CanvasDrop,
            None,
            metadata,
            Duration::from_secs(5),
            None,
            Some(stall_gate),
        );
        let now = Instant::now();
        let r1 = lazy_fs
            .submit_rpc(
                PifsMessage::FsReadRangeReq(FsReadRangeReq {
                    req_id: 1,
                    handle: 2,
                    offset: 0,
                    len: 64,
                }),
                now + Duration::from_secs(5),
            )
            .unwrap();
        let r2 = lazy_fs
            .submit_rpc(
                PifsMessage::FsReadRangeReq(FsReadRangeReq {
                    req_id: 2,
                    handle: 2,
                    offset: 64,
                    len: 64,
                }),
                now + Duration::from_secs(5),
            )
            .unwrap();
        tokio::time::timeout(Duration::from_millis(500), lazy_fs.wait_revoked())
            .await
            .expect("peer FileCancel did not interrupt stalled send");
        assert!(matches!(
            r1.recv_timeout(Duration::from_millis(50)),
            Ok(Err(LazyFsError::Revoked))
        ));
        assert!(matches!(
            r2.recv_timeout(Duration::from_millis(50)),
            Ok(Err(LazyFsError::Revoked))
        ));
        let _ = peer_task.await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn astra_abandoned_batch_slices_do_not_revoke_mount() {
        let mut tracker = AbandonedReqTracker::new(4);
        for i in 1..=6u64 {
            tracker.insert(i);
        }
        assert_eq!(tracker.len(), 4);
        assert!(!tracker.remove(1));
        assert!(!tracker.remove(2));
        assert!(tracker.remove(6));

        let (cli, srv) = loopback_pair().await;
        let peer_task = tokio::spawn(async move {
            let ch = srv.accept_pifs_channel().await.unwrap();
            let (mut tx, mut rx) = ch.split();
            // Receive the 2-slice batch from read_range.
            let first = match rx.recv().await.unwrap().unwrap() {
                PifsMessage::FsReadRangeReq(r) => r,
                other => panic!("expected FsReadRangeReq, got {other:?}"),
            };
            let second = match rx.recv().await.unwrap().unwrap() {
                PifsMessage::FsReadRangeReq(r) => r,
                other => panic!("expected FsReadRangeReq, got {other:?}"),
            };
            // Return short EOF for slice 1 so slice 2 is abandoned by read_range.
            tx.send(&PifsMessage::FsReadRangeResp(FsReadRangeResp {
                req_id: first.req_id,
                offset: first.offset,
                data: vec![0xAB; 16],
                eof: true,
            }))
            .await
            .unwrap();
            // Wait past the client's rpc_timeout BEFORE replying late to slice 2.
            tokio::time::sleep(Duration::from_millis(220)).await;
            tx.send(&PifsMessage::FsReadRangeResp(FsReadRangeResp {
                req_id: second.req_id,
                offset: second.offset,
                data: vec![0xCD; 16],
                eof: true,
            }))
            .await
            .unwrap();
            // Serve a follow-up request proving the mount stayed alive!
            if let Ok(Some(PifsMessage::FsReadRangeReq(third))) = rx.recv().await {
                tx.send(&PifsMessage::FsReadRangeResp(FsReadRangeResp {
                    req_id: third.req_id,
                    offset: third.offset,
                    data: vec![0xEF; 4],
                    eof: true,
                }))
                .await
                .unwrap();
            }
            // Keep send half alive until the client revokes cleanly.
            let _ = rx.recv().await;
        });

        let chan = cli.open_pifs_channel().await.unwrap();
        let (tx, rx) = chan.split();
        let offer = FileOffer {
            transfer_id: 9003,
            origin: DropOrigin::CanvasDrop,
            target: None,
            entries: vec![FileEntryMeta {
                handle: 2,
                name: "multi.bin".into(),
                rel_path: "multi.bin".into(),
                size_bytes: (PIFS_MAX_CHUNK_BYTES as u64) * 2,
                is_dir: false,
                mtime_unix_s: 0,
                mime_hint: None,
            }],
            lazy_supported: true,
        };
        let validated = validate_incoming_offer(&offer).unwrap();
        let metadata = LazyOfferMetadataIndex::from_validated(&validated);
        let lazy_fs = PifsRemoteLazyFs::new(
            tx,
            rx,
            9003,
            DropOrigin::CanvasDrop,
            None,
            metadata,
            Duration::from_millis(120),
            None,
        );

        let fs_c = Arc::clone(&lazy_fs);
        let got = tokio::task::spawn_blocking(move || {
            fs_c.read_range(2, 0, (PIFS_MAX_CHUNK_BYTES * 2) as u32)
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(got, vec![0xAB; 16]);

        tokio::time::sleep(Duration::from_millis(280)).await;
        assert!(
            !lazy_fs.is_revoked(),
            "abandoned slice deadline must not revoke mount"
        );
        let fs_c2 = Arc::clone(&lazy_fs);
        let got2 = tokio::task::spawn_blocking(move || fs_c2.read_range(2, 0, 4))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got2, vec![0xEF; 4]);
        lazy_fs.revoke();
        let _ = peer_task.await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn astra_eager_writer_early_error_aborts_reception_immediately() {
        let dir = unique_temp_dir("astra-writer-early-err");
        let not_a_dir = dir.join("blocker-file");
        fs::write(&not_a_dir, b"not a directory").unwrap();

        let (cli, srv) = loopback_pair().await;
        let offer = FileOffer {
            transfer_id: 9004,
            origin: DropOrigin::CanvasDrop,
            target: None,
            entries: vec![FileEntryMeta {
                handle: 2,
                name: "x.bin".into(),
                rel_path: "x.bin".into(),
                size_bytes: 1024,
                is_dir: false,
                mtime_unix_s: 0,
                mime_hint: None,
            }],
            lazy_supported: false,
        };
        let validated = validate_incoming_offer(&offer).unwrap();
        let peer_task = tokio::spawn(async move {
            let ch = srv.accept_pifs_channel().await.unwrap();
            let (_tx, mut rx) = ch.split();
            // Never send any chunks; just wait for cancellation/reset.
            let _ = rx.recv().await;
        });

        let chan = cli.open_pifs_channel().await.unwrap();
        let (mut tx, mut rx) = chan.split();
        let policy = PifsPolicy {
            allow_input: true,
            is_capped_relay: false,
            max_quota_bytes: 1024 * 1024,
        };
        let mut revoke_rx = None;
        let res = tokio::time::timeout(
            Duration::from_secs(1),
            receive_eager_into_staging(
                &mut tx,
                &mut rx,
                &offer,
                &validated,
                policy,
                &not_a_dir,
                &mut revoke_rx,
            ),
        )
        .await
        .expect("early writer error stalled eager reception");
        assert!(
            matches!(res, Err(PifsError::SpecialFileRejected(_))),
            "expected original writer SpecialFileRejected error, got {res:?}"
        );
        let _ = peer_task.await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn astra_dropping_eager_future_cleans_up_staging_dir() {
        let stage_root = unique_temp_dir("astra-drop-cleanup");
        let (cli, srv) = loopback_pair().await;
        let offer = FileOffer {
            transfer_id: 9005,
            origin: DropOrigin::CanvasDrop,
            target: None,
            entries: vec![FileEntryMeta {
                handle: 2,
                name: "hello.txt".into(),
                rel_path: "hello.txt".into(),
                size_bytes: 5,
                is_dir: false,
                mtime_unix_s: 0,
                mime_hint: None,
            }],
            lazy_supported: false,
        };
        let validated = validate_incoming_offer(&offer).unwrap();
        let peer_task = tokio::spawn(async move {
            let ch = srv.accept_pifs_channel().await.unwrap();
            let (mut tx, _rx) = ch.split();
            tx.send(&PifsMessage::FileChunk(FileChunk {
                transfer_id: 9005,
                handle: 2,
                offset: 0,
                data: b"hello".to_vec(),
                eof: true,
            }))
            .await
            .unwrap();
            tx.send(&PifsMessage::FileComplete(FileComplete {
                transfer_id: 9005,
                handle: 2,
                total_bytes: 5,
                blake3_hex: None,
            }))
            .await
            .unwrap();
            // Intentionally keep send stream open without FIN so receiver parks in drain_clean_eof.
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let chan = cli.open_pifs_channel().await.unwrap();
        let (mut tx, mut rx) = chan.split();
        let policy = PifsPolicy {
            allow_input: true,
            is_capped_relay: false,
            max_quota_bytes: 1024 * 1024,
        };
        let mut revoke_rx = None;
        let mut fut = Box::pin(receive_eager_into_staging(
            &mut tx,
            &mut rx,
            &offer,
            &validated,
            policy,
            &stage_root,
            &mut revoke_rx,
        ));
        // Poll until Finalize completes and receiver parks on drain_clean_eof.
        let timed = tokio::time::timeout(Duration::from_millis(250), &mut fut).await;
        assert!(timed.is_err(), "future should still be waiting for FIN");
        // Drop the boxed future itself so `StagingDirGuard::drop` runs immediately!
        drop(fut);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let remaining: Vec<_> = fs::read_dir(&stage_root)
            .map(|it| it.filter_map(Result::ok).collect())
            .unwrap_or_default();
        assert!(
            remaining.is_empty(),
            "dropping eager future orphaned staging dirs: {remaining:?}"
        );
        peer_task.abort();
        let _ = fs::remove_dir_all(&stage_root);
    }

    #[test]
    fn astra_implicit_parent_directories_preserve_hierarchy() {
        let offer = FileOffer {
            transfer_id: 9006,
            origin: DropOrigin::CanvasDrop,
            target: None,
            entries: vec![
                FileEntryMeta {
                    handle: 2,
                    name: "report.txt".into(),
                    rel_path: "a/report.txt".into(),
                    size_bytes: 10,
                    is_dir: false,
                    mtime_unix_s: 0,
                    mime_hint: None,
                },
                FileEntryMeta {
                    handle: 3,
                    name: "report.txt".into(),
                    rel_path: "b/report.txt".into(),
                    size_bytes: 20,
                    is_dir: false,
                    mtime_unix_s: 0,
                    mime_hint: None,
                },
                FileEntryMeta {
                    handle: 4,
                    name: "file.txt".into(),
                    rel_path: "deep/nested/file.txt".into(),
                    size_bytes: 30,
                    is_dir: false,
                    mtime_unix_s: 0,
                    mime_hint: None,
                },
            ],
            lazy_supported: true,
        };
        let validated = validate_incoming_offer(&offer).expect("implicit parents must not collide");
        let idx = LazyOfferMetadataIndex::from_validated(&validated);
        let root_names: Vec<String> = idx
            .readdir(LAZY_FS_ROOT_HANDLE)
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(root_names, vec!["a", "b", "deep"]);

        let dir_a = idx.lookup(LAZY_FS_ROOT_HANDLE, "a").unwrap();
        assert!(dir_a.is_dir);
        let rep_a = idx.lookup(dir_a.handle, "report.txt").unwrap();
        assert_eq!(rep_a.handle, 2);
        assert_eq!(rep_a.size_bytes, 10);

        let dir_b = idx.lookup(LAZY_FS_ROOT_HANDLE, "b").unwrap();
        assert!(dir_b.is_dir);
        let rep_b = idx.lookup(dir_b.handle, "report.txt").unwrap();
        assert_eq!(rep_b.handle, 3);
        assert_eq!(rep_b.size_bytes, 20);

        let deep = idx.lookup(LAZY_FS_ROOT_HANDLE, "deep").unwrap();
        let nested = idx.lookup(deep.handle, "nested").unwrap();
        let leaf = idx.lookup(nested.handle, "file.txt").unwrap();
        assert_eq!(leaf.handle, 4);

        // Regular file used as ancestor of a nested entry must be rejected.
        let bad_offer = FileOffer {
            transfer_id: 9007,
            origin: DropOrigin::CanvasDrop,
            target: None,
            entries: vec![
                FileEntryMeta {
                    handle: 2,
                    name: "x".into(),
                    rel_path: "x".into(),
                    size_bytes: 1,
                    is_dir: false,
                    mtime_unix_s: 0,
                    mime_hint: None,
                },
                FileEntryMeta {
                    handle: 3,
                    name: "child.txt".into(),
                    rel_path: "x/sub/child.txt".into(),
                    size_bytes: 2,
                    is_dir: false,
                    mtime_unix_s: 0,
                    mime_hint: None,
                },
            ],
            lazy_supported: true,
        };
        assert!(matches!(
            validate_incoming_offer(&bad_offer),
            Err(PifsError::Rejected(FileRejectReason::UnsafePath))
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn astra_lazy_server_reads_cancel_with_32_blocked_workers() {
        let dir = unique_temp_dir("astra-32-blocked-cancel");
        let file_path = dir.join("payload.bin");
        fs::write(&file_path, vec![0x5Au8; 64]).unwrap();
        let catalog = PifsOfferCatalog::from_paths(&[file_path], 1024 * 1024).unwrap();
        let transfer_id = catalog.offer.transfer_id;
        let file_handle = catalog.offer.entries[0].handle;

        let (cli, srv) = loopback_pair().await;
        let fd_cache = Arc::new(Mutex::new(LazyFdCache::new(LAZY_FD_CACHE_CAPACITY)));
        let cancel_reads = Arc::new(AtomicBool::new(false));
        let hook = Arc::new(LazyServerTestHook {
            started: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            all_started: Arc::new(tokio::sync::Notify::new()),
            release: Arc::new((Mutex::new(false), Condvar::new())),
        });
        struct ReleaseGuard(Arc<(Mutex<bool>, Condvar)>);
        impl Drop for ReleaseGuard {
            fn drop(&mut self) {
                let (lock, cvar) = &*self.0;
                *lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
                cvar.notify_all();
            }
        }
        let _release_guard = ReleaseGuard(Arc::clone(&hook.release));

        let server_cache = Arc::clone(&fd_cache);
        let server_cancel = Arc::clone(&cancel_reads);
        let server_hook = Arc::clone(&hook);
        let server_catalog = catalog.clone();
        let server_task = tokio::spawn(async move {
            let ch = srv.accept_pifs_channel().await.unwrap();
            let (tx, rx) = ch.split();
            let mount_state_tx = None;
            serve_lazy_catalog_loop_inner(
                tx,
                rx,
                &server_catalog,
                None,
                None,
                &mount_state_tx,
                server_cache,
                server_cancel,
                Some(server_hook),
            )
            .await
        });

        let chan = cli.open_pifs_channel().await.unwrap();
        let (mut tx, _rx) = chan.split();
        // Saturate all 32 blocking read workers plus queue a 33rd request in pending_reqs.
        for req_id in 1..=(LAZY_MAX_CONCURRENT_SERVER_READS as u64 + 1) {
            tx.send(&PifsMessage::FsReadRangeReq(FsReadRangeReq {
                req_id,
                handle: file_handle,
                offset: 0,
                len: 16,
            }))
            .await
            .unwrap();
        }
        tokio::time::timeout(Duration::from_secs(2), hook.all_started.notified())
            .await
            .expect("32 read workers did not start in time");

        tx.send(&PifsMessage::FileCancel(FileCancel {
            transfer_id,
            reason: "peer cancel under load".into(),
        }))
        .await
        .unwrap();

        let closure = tokio::time::timeout(Duration::from_millis(500), server_task)
            .await
            .expect("FileCancel was not read while 32 read workers were blocked")
            .unwrap();
        assert!(
            matches!(closure, LazyOfferClosure::Cancelled(ref r) if r == "peer cancel under load"),
            "unexpected closure: {closure:?}"
        );
        assert!(cancel_reads.load(Ordering::Acquire));
        assert!(fd_cache.lock().unwrap().closed);
        drop(_release_guard);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn astra_reply_tx_drop_wakes_immediately_and_fail_closes_cmd_rx() {
        let (reply_tx, reply_rx) = rpc_reply_channel();
        let started = Instant::now();
        let waiter =
            tokio::task::spawn_blocking(move || reply_rx.recv_timeout(Duration::from_secs(5)));
        tokio::time::sleep(Duration::from_millis(15)).await;
        drop(reply_tx);
        let res = waiter.await.unwrap();
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "dropping RpcReplyTx did not wake waiter immediately: {:?}",
            started.elapsed()
        );
        assert!(matches!(res, Ok(Err(LazyFsError::Revoked))));

        // fail_all_pending MUST close cmd_rx before draining so concurrent sends fail immediately.
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<LazyDriverCmd>(4);
        let (q_tx, q_rx) = rpc_reply_channel();
        cmd_tx
            .try_send(LazyDriverCmd {
                msg: PifsMessage::FsReadRangeReq(FsReadRangeReq {
                    req_id: 1,
                    handle: 2,
                    offset: 0,
                    len: 1,
                }),
                deadline: Instant::now() + Duration::from_secs(5),
                reply_tx: q_tx,
            })
            .unwrap();
        let mut in_flight = HashMap::new();
        fail_all_pending(&mut cmd_rx, &mut in_flight, None);
        assert!(cmd_rx.is_closed());
        assert!(matches!(q_rx.try_recv(), Some(Err(LazyFsError::Revoked))));
        let (after_tx, _after_rx) = rpc_reply_channel();
        assert!(matches!(
            cmd_tx.try_send(LazyDriverCmd {
                msg: PifsMessage::FsReadRangeReq(FsReadRangeReq {
                    req_id: 2,
                    handle: 2,
                    offset: 0,
                    len: 1,
                }),
                deadline: Instant::now() + Duration::from_secs(5),
                reply_tx: after_tx,
            }),
            Err(mpsc::error::TrySendError::Closed(_))
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn astra_mount_failed_notice_delivered_when_revoked_immediately() {
        // Test 1: direct sender task with pre-queued mount failure + immediate stop signal.
        let (cli, srv) = loopback_pair().await;
        let peer_task = tokio::spawn(async move {
            let ch = srv.accept_pifs_channel().await.unwrap();
            let (_tx, mut rx) = ch.split();
            tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .expect("timed out waiting for FileMountFailed")
                .unwrap()
        });
        let chan = cli.open_pifs_channel().await.unwrap();
        let (tx, _rx) = chan.split();
        let (_out_tx, out_rx) = mpsc::channel::<PifsMessage>(4);
        let (notice_tx, notice_rx) = mpsc::unbounded_channel();
        let (stop_tx, stop_rx) = watch::channel(OutboundStop::None);
        notice_tx
            .send(HostMountNotice::Failed {
                reason: "fuse unavailable".into(),
                fallback_eager: true,
            })
            .unwrap();
        let sender_task = tokio::spawn(run_lazy_driver_sender(
            tx, 9010, out_rx, notice_rx, stop_rx, None,
        ));
        let _ = stop_tx.send(OutboundStop::Cancel("revoked".into()));
        let got = peer_task.await.unwrap();
        assert!(matches!(
            got,
            Some(PifsMessage::FileMountFailed {
                transfer_id: 9010,
                fallback_eager: true,
                ref reason,
            }) if reason == "fuse unavailable"
        ));
        sender_task.await.unwrap().unwrap();

        // Test 2: full PifsRemoteLazyFs calling notify_mount_failed immediately before revoke.
        let (cli2, srv2) = loopback_pair().await;
        let peer_task2 = tokio::spawn(async move {
            let ch = srv2.accept_pifs_channel().await.unwrap();
            let (_tx, mut rx) = ch.split();
            tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .expect("timed out waiting for FileMountFailed from remote fs")
                .unwrap()
        });
        let chan2 = cli2.open_pifs_channel().await.unwrap();
        let (tx2, rx2) = chan2.split();
        let offer = FileOffer {
            transfer_id: 9011,
            origin: DropOrigin::CanvasDrop,
            target: None,
            entries: vec![FileEntryMeta {
                handle: 2,
                name: "a.bin".into(),
                rel_path: "a.bin".into(),
                size_bytes: 16,
                is_dir: false,
                mtime_unix_s: 0,
                mime_hint: None,
            }],
            lazy_supported: true,
        };
        let validated = validate_incoming_offer(&offer).unwrap();
        let metadata = LazyOfferMetadataIndex::from_validated(&validated);
        let lazy_fs = PifsRemoteLazyFs::new(
            tx2,
            rx2,
            9011,
            DropOrigin::CanvasDrop,
            None,
            metadata,
            Duration::from_secs(5),
            None,
        );
        lazy_fs.notify_mount_failed("mount failed".into(), true);
        lazy_fs.revoke();
        let got2 = peer_task2.await.unwrap();
        assert!(matches!(
            got2,
            Some(PifsMessage::FileMountFailed {
                transfer_id: 9011,
                fallback_eager: true,
                ref reason,
            }) if reason == "mount failed"
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn astra_dropping_lazy_server_future_closes_and_clears_fd_cache() {
        let dir = unique_temp_dir("astra-drop-lazy-server");
        let file_path = dir.join("cached.bin");
        fs::write(&file_path, b"hello world").unwrap();
        let catalog =
            PifsOfferCatalog::from_paths(std::slice::from_ref(&file_path), 1024 * 1024).unwrap();
        let meta = fs::symlink_metadata(&file_path).unwrap();
        let snap = FileSnapshot::from_metadata(&meta, meta.len());
        let file = Arc::new(File::open(&file_path).unwrap());

        let fd_cache = Arc::new(Mutex::new(LazyFdCache::new(4)));
        fd_cache.lock().unwrap().insert(2, snap, file);
        assert_eq!(fd_cache.lock().unwrap().len(), 1);
        let cancel_reads = Arc::new(AtomicBool::new(false));

        let (cli, srv) = loopback_pair().await;
        let peer_task = tokio::spawn(async move {
            let _ch = srv.accept_pifs_channel().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let chan = cli.open_pifs_channel().await.unwrap();
        let (tx, rx) = chan.split();
        let mount_state_tx = None;

        let mut fut = Box::pin(serve_lazy_catalog_loop_inner(
            tx,
            rx,
            &catalog,
            None,
            None,
            &mount_state_tx,
            Arc::clone(&fd_cache),
            Arc::clone(&cancel_reads),
            None,
        ));
        let timed = tokio::time::timeout(Duration::from_millis(100), &mut fut).await;
        assert!(timed.is_err(), "server future should remain pending");

        drop(fut);
        assert!(
            cancel_reads.load(Ordering::Acquire),
            "dropping server future must set cancel_reads"
        );
        let cache = fd_cache.lock().unwrap();
        assert!(cache.closed, "dropping server future must close fd_cache");
        assert_eq!(cache.len(), 0, "dropping server future must clear fd_cache");
        drop(cache);

        peer_task.abort();
        let _ = fs::remove_dir_all(&dir);
    }
}
