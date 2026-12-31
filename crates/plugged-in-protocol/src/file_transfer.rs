//! Clean-room wire protocol for Rung 1 push/drop file transfers and Rung 2 lazy
//! virtual-filesystem RPCs over a dedicated bidirectional QUIC stream (`PIFS` v1).
//!
//! All types live in their own module and ride on a dedicated stream prefixed with
//! [`PIFS_STREAM_MAGIC`] + [`PIFS_VERSION`], keeping positional `postcard` control
//! messages (`PeerCapabilities`, `ControlMessage`) untouched for N-1/N+1 compatibility.
//!
//! All types are 100% safe Rust (`#![forbid(unsafe_code)]`) and strictly bounded to
//! prevent oversized-frame OOM DoS and path-traversal attacks.

use std::fmt;

use serde::{Deserialize, Serialize};

/// 4-byte stream magic identifying a dedicated `plugged-in` file-transfer / lazy-FS stream.
pub const PIFS_STREAM_MAGIC: [u8; 4] = *b"PIFS";

/// Current `PIFS` wire protocol version byte immediately following [`PIFS_STREAM_MAGIC`].
pub const PIFS_VERSION: u8 = 1;

/// Exact byte length of the `PIFS` stream opening header (`magic[4] + version[1]`).
pub const PIFS_HEADER_LEN: usize = PIFS_STREAM_MAGIC.len() + 1;

/// Byte length of the little-endian `u32` frame length prefix before each `postcard` payload.
pub const PIFS_LENGTH_PREFIX_LEN: usize = 4;

/// Maximum raw file bytes carried in a single [`FileChunk`] or [`FsReadRangeResp`],
/// and maximum `len` requested by a single [`FsReadRangeReq`] (256 KiB).
pub const PIFS_MAX_CHUNK_BYTES: usize = 256 * 1024;

/// Maximum UTF-8 byte length of a relative path in [`FileEntryMeta::rel_path`].
pub const PIFS_MAX_PATH_BYTES: usize = 1024;

/// Maximum UTF-8 byte length of a single basename or path segment.
pub const PIFS_MAX_NAME_BYTES: usize = 255;

/// Maximum number of entries allowed in a single [`FileOffer`] or [`FsReadDirResp`].
pub const PIFS_MAX_ENTRIES_PER_OFFER: usize = 256;

/// Maximum `max_entries` allowed in a single [`FsReadDirReq`].
pub const PIFS_MAX_READDIR_ENTRIES: u16 = 256;

/// Maximum UTF-8 byte length of an optional MIME hint.
pub const PIFS_MAX_MIME_BYTES: usize = 128;

/// Maximum UTF-8 byte length of a [`FileCancel::reason`] string.
pub const PIFS_MAX_REASON_BYTES: usize = 256;

/// Maximum UTF-8 byte length of a [`PifsMessage::FileMountReady::mount_label`] string.
pub const PIFS_MAX_MOUNT_LABEL_BYTES: usize = 256;

/// Maximum UTF-8 byte length of a [`PifsMessage::FileMountFailed::reason`] string.
pub const PIFS_MAX_MOUNT_FAIL_REASON_BYTES: usize = 512;

/// Expected ASCII hex length of a BLAKE3 256-bit digest string.
pub const PIFS_BLAKE3_HEX_LEN: usize = 64;

/// Hard upper bound on any single encoded `postcard` frame payload (512 KiB).
///
/// Accommodates both a maximum 256 KiB chunk with framing overhead and a worst-case
/// 256-entry [`FileOffer`] without allowing unbounded allocations on untrusted input.
pub const PIFS_MAX_FRAME_BYTES: usize = 512 * 1024;

/// Origin of a Rung 1 / Rung 2 file offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DropOrigin {
    /// Dragged and dropped onto the remote session canvas.
    CanvasDrop,
    /// Dragged across the virtual display edge into the peer host.
    EdgeDrag,
    /// Shared via file-list clipboard copy/paste.
    FileClipboard,
}

/// Normalised pointer coordinate (`0..=65535`, matching `MouseAbs`) indicating where a
/// drop landed on the receiver's display.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DropTargetHint {
    pub x_norm: u16,
    pub y_norm: u16,
}

impl DropTargetHint {
    /// Convert normalised floats in `0.0..=1.0` (clamped) into `0..=65535`.
    #[must_use]
    pub fn from_normalized_f32(x: f32, y: f32) -> Self {
        let to_u16 = |v: f32| {
            let clamped = if v.is_nan() { 0.0 } else { v.clamp(0.0, 1.0) };
            (clamped * f32::from(u16::MAX)).round() as u16
        };
        Self {
            x_norm: to_u16(x),
            y_norm: to_u16(y),
        }
    }
}

/// Transfer mode selected by the receiver in [`FileAccept`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TransferMode {
    /// Rung 1: stream file bytes eagerly via [`FileChunk`] frames.
    EagerStream,
    /// Rung 2: mount lazily and pull metadata/byte ranges via `Fs*` RPCs.
    LazyMount,
}

/// Reason a peer rejected or policy-blocked a file transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FileRejectReason {
    /// Session is view-only (`allow_input == false`).
    ViewOnly,
    /// Route is relayed under `HardNoRelay` policy (ADR-006).
    HardNoRelay,
    /// Transfer size exceeds the peer's remaining quota (or overflows `u64`).
    QuotaExceeded,
    /// Entry name or relative path failed safety validation.
    UnsafePath,
    /// User explicitly denied the transfer.
    UserDenied,
    /// Requested mode or feature is unsupported by this peer.
    Unsupported,
}

impl fmt::Display for FileRejectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ViewOnly => f.write_str("view-only session"),
            Self::HardNoRelay => f.write_str("blocked on relayed route (HardNoRelay)"),
            Self::QuotaExceeded => f.write_str("transfer exceeds quota"),
            Self::UnsafePath => f.write_str("unsafe path rejected"),
            Self::UserDenied => f.write_str("denied by user"),
            Self::Unsupported => f.write_str("unsupported transfer mode"),
        }
    }
}

/// Metadata describing a single offered file or directory entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntryMeta {
    pub handle: u64,
    pub name: String,
    pub rel_path: String,
    pub size_bytes: u64,
    pub is_dir: bool,
    pub mtime_unix_s: u64,
    pub mime_hint: Option<String>,
}

impl FileEntryMeta {
    /// Validate basename, optional relative path, and optional MIME hint.
    pub fn validate(&self) -> Result<(), FileRejectReason> {
        let _ = validate_safe_basename(&self.name)?;
        if !self.rel_path.is_empty() {
            let clean_rel = validate_safe_rel_path(&self.rel_path)?;
            let last_seg = clean_rel.rsplit('/').next().unwrap_or(&clean_rel);
            if last_seg != self.name {
                return Err(FileRejectReason::UnsafePath);
            }
        }
        if let Some(mime) = &self.mime_hint
            && (mime.is_empty()
                || mime.len() > PIFS_MAX_MIME_BYTES
                || mime.chars().any(char::is_control))
        {
            return Err(FileRejectReason::UnsafePath);
        }
        Ok(())
    }
}

/// Rung 1 / Rung 2 offer announcing one or more files/directories to transfer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileOffer {
    pub transfer_id: u64,
    pub origin: DropOrigin,
    pub target: Option<DropTargetHint>,
    pub entries: Vec<FileEntryMeta>,
    pub lazy_supported: bool,
}

impl FileOffer {
    /// Sum `size_bytes` across all entries using checked arithmetic.
    ///
    /// Returns [`FileRejectReason::QuotaExceeded`] on `u64` overflow so a malicious
    /// peer cannot wrap the total below a quota check.
    pub fn total_bytes(&self) -> Result<u64, FileRejectReason> {
        let mut total = 0u64;
        for entry in &self.entries {
            if !entry.is_dir {
                total = total
                    .checked_add(entry.size_bytes)
                    .ok_or(FileRejectReason::QuotaExceeded)?;
            }
        }
        Ok(total)
    }
}

/// Acceptance of a [`FileOffer`], selecting eager streaming or lazy mount mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileAccept {
    pub transfer_id: u64,
    pub mode: TransferMode,
    pub max_bytes_per_sec: u64,
}

/// Rejection of a [`FileOffer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileReject {
    pub transfer_id: u64,
    pub reason: FileRejectReason,
}

/// Eagerly streamed slice of file content (Rung 1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileChunk {
    pub transfer_id: u64,
    pub handle: u64,
    pub offset: u64,
    pub data: Vec<u8>,
    pub eof: bool,
}

/// Completion marker for a single file handle in a Rung 1 transfer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileComplete {
    pub transfer_id: u64,
    pub handle: u64,
    pub total_bytes: u64,
    pub blake3_hex: Option<String>,
}

/// Cancellation notice aborting an active transfer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileCancel {
    pub transfer_id: u64,
    pub reason: String,
}

/// Error codes returned by Rung 2 lazy virtual-filesystem RPCs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FsErrorCode {
    NotFound,
    PermissionDenied,
    OutOfBounds,
    IoError,
    Revoked,
}

/// Rung 2 RPC: fetch metadata for a handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsStatReq {
    pub handle: u64,
}

/// Rung 2 RPC response: metadata for a handle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsStatResp {
    pub entry: FileEntryMeta,
}

/// Rung 2 RPC: list children inside a directory handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsReadDirReq {
    pub dir_handle: u64,
    pub cursor: u64,
    pub max_entries: u16,
}

/// Rung 2 RPC response: slice of directory entries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsReadDirResp {
    pub entries: Vec<FileEntryMeta>,
    pub eof: bool,
}

/// Rung 2 RPC: read a byte range from a file handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsReadRangeReq {
    pub req_id: u64,
    pub handle: u64,
    pub offset: u64,
    pub len: u32,
}

/// Rung 2 RPC response: bytes read for a prior [`FsReadRangeReq`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsReadRangeResp {
    pub req_id: u64,
    pub offset: u64,
    pub data: Vec<u8>,
    pub eof: bool,
}

/// Rung 2 RPC error response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsError {
    pub req_id: u64,
    pub code: FsErrorCode,
}

/// Top-level framed message carried on a `PIFS` v1 bidirectional QUIC stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PifsMessage {
    FileOffer(FileOffer),
    FileAccept(FileAccept),
    FileReject(FileReject),
    FileChunk(FileChunk),
    FileComplete(FileComplete),
    FileCancel(FileCancel),
    FsStatReq(FsStatReq),
    FsStatResp(FsStatResp),
    FsReadDirReq(FsReadDirReq),
    FsReadDirResp(FsReadDirResp),
    FsReadRangeReq(FsReadRangeReq),
    FsReadRangeResp(FsReadRangeResp),
    FsError(FsError),
    /// Additive post-mount acknowledgement sent by the host AFTER kernel FUSE3/NFSv3 mount
    /// succeeds. Appended at the end to preserve all existing `postcard` discriminants.
    FileMountReady {
        transfer_id: u64,
        mount_label: String,
    },
    /// Additive runtime mount-failure notification sent by the host if kernel mount fails
    /// AFTER `FileAccept(LazyMount)` was sent. Appended at the end to preserve all existing
    /// `postcard` discriminants.
    FileMountFailed {
        transfer_id: u64,
        reason: String,
        fallback_eager: bool,
    },
}

impl PifsMessage {
    /// Enforce all wire-level size, digest, and path-safety invariants.
    pub fn validate(&self) -> Result<(), PifsCodecError> {
        match self {
            Self::FileOffer(offer) => {
                if offer.entries.len() > PIFS_MAX_ENTRIES_PER_OFFER {
                    return Err(PifsCodecError::TooManyEntries {
                        count: offer.entries.len(),
                        max: PIFS_MAX_ENTRIES_PER_OFFER,
                    });
                }
                for entry in &offer.entries {
                    entry.validate().map_err(PifsCodecError::UnsafeEntry)?;
                }
            }
            Self::FileAccept(_) | Self::FileReject(_) | Self::FsStatReq(_) | Self::FsError(_) => {}
            Self::FileChunk(chunk) => {
                if chunk.data.len() > PIFS_MAX_CHUNK_BYTES {
                    return Err(PifsCodecError::ChunkTooLarge {
                        len: chunk.data.len(),
                        max: PIFS_MAX_CHUNK_BYTES,
                    });
                }
                if chunk.offset.checked_add(chunk.data.len() as u64).is_none() {
                    return Err(PifsCodecError::InvalidOffset);
                }
            }
            Self::FileComplete(done) => {
                if let Some(hex) = &done.blake3_hex
                    && !is_valid_blake3_hex(hex)
                {
                    return Err(PifsCodecError::InvalidDigest);
                }
            }
            Self::FileCancel(cancel) => {
                if cancel.reason.len() > PIFS_MAX_REASON_BYTES
                    || cancel.reason.chars().any(char::is_control)
                {
                    return Err(PifsCodecError::UnsafeEntry(FileRejectReason::UnsafePath));
                }
            }
            Self::FsStatResp(resp) => {
                resp.entry.validate().map_err(PifsCodecError::UnsafeEntry)?;
            }
            Self::FsReadDirReq(req) => {
                if req.max_entries > PIFS_MAX_READDIR_ENTRIES {
                    return Err(PifsCodecError::TooManyEntries {
                        count: usize::from(req.max_entries),
                        max: usize::from(PIFS_MAX_READDIR_ENTRIES),
                    });
                }
            }
            Self::FsReadDirResp(resp) => {
                if resp.entries.len() > PIFS_MAX_ENTRIES_PER_OFFER {
                    return Err(PifsCodecError::TooManyEntries {
                        count: resp.entries.len(),
                        max: PIFS_MAX_ENTRIES_PER_OFFER,
                    });
                }
                for entry in &resp.entries {
                    entry.validate().map_err(PifsCodecError::UnsafeEntry)?;
                }
            }
            Self::FsReadRangeReq(req) => {
                if req.len as usize > PIFS_MAX_CHUNK_BYTES {
                    return Err(PifsCodecError::ChunkTooLarge {
                        len: req.len as usize,
                        max: PIFS_MAX_CHUNK_BYTES,
                    });
                }
                if req.offset.checked_add(u64::from(req.len)).is_none() {
                    return Err(PifsCodecError::InvalidOffset);
                }
            }
            Self::FsReadRangeResp(resp) => {
                if resp.data.len() > PIFS_MAX_CHUNK_BYTES {
                    return Err(PifsCodecError::ChunkTooLarge {
                        len: resp.data.len(),
                        max: PIFS_MAX_CHUNK_BYTES,
                    });
                }
                if resp.offset.checked_add(resp.data.len() as u64).is_none() {
                    return Err(PifsCodecError::InvalidOffset);
                }
            }
            Self::FileMountReady { mount_label, .. } => {
                if !is_valid_mount_label(mount_label) {
                    return Err(PifsCodecError::UnsafeEntry(FileRejectReason::UnsafePath));
                }
            }
            Self::FileMountFailed { reason, .. } => {
                if reason.len() > PIFS_MAX_MOUNT_FAIL_REASON_BYTES
                    || reason.chars().any(char::is_control)
                {
                    return Err(PifsCodecError::UnsafeEntry(FileRejectReason::UnsafePath));
                }
            }
        }
        Ok(())
    }
}

/// Errors returned by `PIFS` header and frame codecs.
#[derive(Debug)]
pub enum PifsCodecError {
    TruncatedHeader,
    BadMagic([u8; 4]),
    UnsupportedVersion(u8),
    TruncatedFrame { expected: usize, actual: usize },
    TrailingBytes { extra: usize },
    FrameTooLarge { len: usize, max: usize },
    ChunkTooLarge { len: usize, max: usize },
    TooManyEntries { count: usize, max: usize },
    UnsafeEntry(FileRejectReason),
    InvalidDigest,
    InvalidOffset,
    Postcard(postcard::Error),
}

impl fmt::Display for PifsCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedHeader => f.write_str("PIFS stream header truncated"),
            Self::BadMagic(magic) => write!(f, "unexpected PIFS stream magic: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported PIFS version: {v}"),
            Self::TruncatedFrame { expected, actual } => {
                write!(
                    f,
                    "PIFS frame truncated (expected {expected} bytes, got {actual})"
                )
            }
            Self::TrailingBytes { extra } => {
                write!(f, "PIFS frame has {extra} unexpected trailing bytes")
            }
            Self::FrameTooLarge { len, max } => {
                write!(
                    f,
                    "PIFS frame payload ({len} bytes) exceeds limit ({max} bytes)"
                )
            }
            Self::ChunkTooLarge { len, max } => {
                write!(f, "PIFS chunk ({len} bytes) exceeds limit ({max} bytes)")
            }
            Self::TooManyEntries { count, max } => {
                write!(f, "PIFS entry count ({count}) exceeds limit ({max})")
            }
            Self::UnsafeEntry(reason) => write!(f, "PIFS entry rejected: {reason}"),
            Self::InvalidDigest => f.write_str("invalid BLAKE3 hex digest"),
            Self::InvalidOffset => f.write_str("file offset + length overflows u64"),
            Self::Postcard(err) => write!(f, "PIFS postcard error: {err}"),
        }
    }
}

impl std::error::Error for PifsCodecError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Postcard(err) => Some(err),
            _ => None,
        }
    }
}

impl From<postcard::Error> for PifsCodecError {
    fn from(err: postcard::Error) -> Self {
        Self::Postcard(err)
    }
}

fn has_windows_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Returns `true` iff `label` is a non-empty, bounded, traversal-free display label with no
/// path separators, Windows drive prefixes, or control characters.
#[must_use]
pub fn is_valid_mount_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= PIFS_MAX_MOUNT_LABEL_BYTES
        && label != "."
        && label != ".."
        && !has_windows_drive_prefix(label)
        && !label
            .chars()
            .any(|c| c == '/' || c == '\\' || c.is_control())
}

/// Validate that `name` is a single safe filename component (no separators, traversal,
/// NUL, control chars, Windows drive prefix, or oversized length).
pub fn validate_safe_basename(name: &str) -> Result<String, FileRejectReason> {
    if name.is_empty()
        || name.len() > PIFS_MAX_NAME_BYTES
        || name == "."
        || name == ".."
        || has_windows_drive_prefix(name)
    {
        return Err(FileRejectReason::UnsafePath);
    }
    if name
        .chars()
        .any(|c| c == '/' || c == '\\' || c.is_control())
    {
        return Err(FileRejectReason::UnsafePath);
    }
    Ok(name.to_owned())
}

/// Validate that `path` is a canonical, traversal-free POSIX relative path.
///
/// Rejects empty strings, oversized paths (`> PIFS_MAX_PATH_BYTES`), leading/trailing `/`,
/// empty segments (`//`), `.` and `..` segments, backslashes, NUL and control characters,
/// Windows drive prefixes (`C:`), and segments exceeding [`PIFS_MAX_NAME_BYTES`].
pub fn validate_safe_rel_path(path: &str) -> Result<String, FileRejectReason> {
    if path.is_empty()
        || path.len() > PIFS_MAX_PATH_BYTES
        || path.starts_with('/')
        || path.ends_with('/')
        || has_windows_drive_prefix(path)
    {
        return Err(FileRejectReason::UnsafePath);
    }
    if path.chars().any(|c| c == '\\' || c.is_control()) {
        return Err(FileRejectReason::UnsafePath);
    }
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.len() > PIFS_MAX_NAME_BYTES {
            return Err(FileRejectReason::UnsafePath);
        }
    }
    Ok(path.to_owned())
}

/// Returns `true` iff `hex` is a 64-character ASCII hexadecimal BLAKE3 digest.
#[must_use]
pub fn is_valid_blake3_hex(hex: &str) -> bool {
    hex.len() == PIFS_BLAKE3_HEX_LEN && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Enforce session permission, relay (`HardNoRelay`), and quota policy before admitting a
/// file transfer.
///
/// Precedence: `ViewOnly` -> `HardNoRelay` -> `QuotaExceeded`.
pub fn evaluate_file_transfer_policy(
    allow_input: bool,
    is_capped_relay: bool,
    total_bytes: u64,
    max_quota_bytes: u64,
) -> Result<(), FileRejectReason> {
    if !allow_input {
        return Err(FileRejectReason::ViewOnly);
    }
    if is_capped_relay {
        return Err(FileRejectReason::HardNoRelay);
    }
    if total_bytes > max_quota_bytes {
        return Err(FileRejectReason::QuotaExceeded);
    }
    Ok(())
}

/// Encode the 5-byte `PIFS` v1 stream opening header.
#[must_use]
pub const fn encode_pifs_stream_header() -> [u8; PIFS_HEADER_LEN] {
    [
        PIFS_STREAM_MAGIC[0],
        PIFS_STREAM_MAGIC[1],
        PIFS_STREAM_MAGIC[2],
        PIFS_STREAM_MAGIC[3],
        PIFS_VERSION,
    ]
}

/// Validate the 5-byte `PIFS` stream opening header and return its version byte.
pub fn decode_pifs_stream_header(header: &[u8]) -> Result<u8, PifsCodecError> {
    if header.len() < PIFS_HEADER_LEN {
        return Err(PifsCodecError::TruncatedHeader);
    }
    let magic: [u8; 4] = [header[0], header[1], header[2], header[3]];
    if magic != PIFS_STREAM_MAGIC {
        return Err(PifsCodecError::BadMagic(magic));
    }
    let version = header[4];
    if version != PIFS_VERSION {
        return Err(PifsCodecError::UnsupportedVersion(version));
    }
    Ok(version)
}

/// Serialize `msg` into a length-prefixed frame (`[len_u32_le][postcard]`), enforcing
/// [`PIFS_MAX_FRAME_BYTES`] and all message safety invariants.
pub fn encode_pifs_frame(msg: &PifsMessage) -> Result<Vec<u8>, PifsCodecError> {
    msg.validate()?;
    let mut out = Vec::with_capacity(PIFS_LENGTH_PREFIX_LEN + 256);
    out.extend_from_slice(&[0u8; PIFS_LENGTH_PREFIX_LEN]);
    out = postcard::to_extend(msg, out)?;
    let payload_len = out.len() - PIFS_LENGTH_PREFIX_LEN;
    if payload_len > PIFS_MAX_FRAME_BYTES {
        return Err(PifsCodecError::FrameTooLarge {
            len: payload_len,
            max: PIFS_MAX_FRAME_BYTES,
        });
    }
    out[..PIFS_LENGTH_PREFIX_LEN].copy_from_slice(&(payload_len as u32).to_le_bytes());
    Ok(out)
}

/// Decode a raw `postcard` payload (after the 4-byte length prefix has been read and
/// checked), enforcing [`PIFS_MAX_FRAME_BYTES`] and all message safety invariants.
pub fn decode_pifs_payload(payload: &[u8]) -> Result<PifsMessage, PifsCodecError> {
    if payload.len() > PIFS_MAX_FRAME_BYTES {
        return Err(PifsCodecError::FrameTooLarge {
            len: payload.len(),
            max: PIFS_MAX_FRAME_BYTES,
        });
    }
    let msg: PifsMessage = postcard::from_bytes(payload)?;
    msg.validate()?;
    Ok(msg)
}

/// Decode a single exact length-prefixed frame (`[len_u32_le][postcard]`), rejecting
/// truncated buffers, trailing bytes, oversized frames, and unsafe entries.
pub fn decode_pifs_frame(frame: &[u8]) -> Result<PifsMessage, PifsCodecError> {
    if frame.len() < PIFS_LENGTH_PREFIX_LEN {
        return Err(PifsCodecError::TruncatedFrame {
            expected: PIFS_LENGTH_PREFIX_LEN,
            actual: frame.len(),
        });
    }
    let len = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if len > PIFS_MAX_FRAME_BYTES {
        return Err(PifsCodecError::FrameTooLarge {
            len,
            max: PIFS_MAX_FRAME_BYTES,
        });
    }
    let expected = PIFS_LENGTH_PREFIX_LEN + len;
    if frame.len() < expected {
        return Err(PifsCodecError::TruncatedFrame {
            expected,
            actual: frame.len(),
        });
    }
    if frame.len() > expected {
        return Err(PifsCodecError::TrailingBytes {
            extra: frame.len() - expected,
        });
    }
    decode_pifs_payload(&frame[PIFS_LENGTH_PREFIX_LEN..expected])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entry(handle: u64, name: &str, rel_path: &str, size_bytes: u64) -> FileEntryMeta {
        FileEntryMeta {
            handle,
            name: name.to_owned(),
            rel_path: rel_path.to_owned(),
            size_bytes,
            is_dir: false,
            mtime_unix_s: 1_766_180_000,
            mime_hint: Some("application/pdf".to_owned()),
        }
    }

    #[test]
    fn stream_header_round_trip_and_rejections() {
        let hdr = encode_pifs_stream_header();
        assert_eq!(&hdr[..4], b"PIFS");
        assert_eq!(hdr[4], 1);
        assert_eq!(decode_pifs_stream_header(&hdr).unwrap(), PIFS_VERSION);

        assert!(matches!(
            decode_pifs_stream_header(&hdr[..3]),
            Err(PifsCodecError::TruncatedHeader)
        ));
        let mut bad_magic = hdr;
        bad_magic[0] = b'X';
        assert!(matches!(
            decode_pifs_stream_header(&bad_magic),
            Err(PifsCodecError::BadMagic(_))
        ));
        let mut bad_ver = hdr;
        bad_ver[4] = 99;
        assert!(matches!(
            decode_pifs_stream_header(&bad_ver),
            Err(PifsCodecError::UnsupportedVersion(99))
        ));
    }

    #[test]
    fn validate_safe_rel_path_accepts_valid_and_rejects_attacks() {
        for valid in [
            "report.pdf",
            "docs/2026/report.pdf",
            "my folder/file (1).tar.gz",
            "café/résumé.txt",
            "logs/2026-12-19T12:00:00Z.log",
            "a/b/c/d.bin",
        ] {
            assert_eq!(
                validate_safe_rel_path(valid),
                Ok(valid.to_owned()),
                "should accept {valid:?}"
            );
        }

        let long_path = "a/".repeat(PIFS_MAX_PATH_BYTES);
        let long_segment = "x".repeat(PIFS_MAX_NAME_BYTES + 1);
        for bad in [
            "",
            ".",
            "..",
            "./foo",
            "../foo",
            "a/../b",
            "a/./b",
            "a/..",
            "a/.",
            "/etc/passwd",
            "//server/share/file",
            "a//b",
            "a/",
            r"a\b",
            r"..\secret",
            r"\\server\share",
            "C:",
            "C:foo",
            "C:/Windows/System32",
            "c:/secret.txt",
            "foo\0bar",
            "foo\nbar",
            "foo\rbar",
            "foo\x1fbar",
            "foo\x7fbar",
            long_path.as_str(),
            long_segment.as_str(),
        ] {
            assert_eq!(
                validate_safe_rel_path(bad),
                Err(FileRejectReason::UnsafePath),
                "should reject {bad:?}"
            );
        }
    }

    #[test]
    fn validate_safe_basename_accepts_valid_and_rejects_attacks() {
        for valid in [
            "file.txt",
            "my report (2).pdf",
            "2026-12-19T12:00:00Z.log",
            "résumé",
        ] {
            assert_eq!(validate_safe_basename(valid), Ok(valid.to_owned()));
        }
        let too_long = "z".repeat(PIFS_MAX_NAME_BYTES + 1);
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            r"a\b",
            "C:",
            "C:boot.ini",
            "bad\0name",
            "bad\nname",
            "bad\x7fname",
            too_long.as_str(),
        ] {
            assert_eq!(
                validate_safe_basename(bad),
                Err(FileRejectReason::UnsafePath),
                "should reject basename {bad:?}"
            );
        }
    }

    #[test]
    fn evaluate_file_transfer_policy_precedence() {
        // ViewOnly takes precedence over relay and quota.
        assert_eq!(
            evaluate_file_transfer_policy(false, true, 999, 10),
            Err(FileRejectReason::ViewOnly)
        );
        // HardNoRelay takes precedence over quota.
        assert_eq!(
            evaluate_file_transfer_policy(true, true, 999, 10),
            Err(FileRejectReason::HardNoRelay)
        );
        // Quota check catches strict excess, allows exact equality.
        assert_eq!(
            evaluate_file_transfer_policy(true, false, 101, 100),
            Err(FileRejectReason::QuotaExceeded)
        );
        assert_eq!(evaluate_file_transfer_policy(true, false, 100, 100), Ok(()));
        assert_eq!(evaluate_file_transfer_policy(true, false, 0, 0), Ok(()));
    }

    #[test]
    fn file_offer_total_bytes_detects_overflow() {
        let offer = FileOffer {
            transfer_id: 1,
            origin: DropOrigin::CanvasDrop,
            target: Some(DropTargetHint {
                x_norm: 32768,
                y_norm: 16384,
            }),
            entries: vec![
                sample_entry(1, "a.bin", "a.bin", u64::MAX - 10),
                sample_entry(2, "b.bin", "b.bin", 20),
            ],
            lazy_supported: true,
        };
        assert_eq!(offer.total_bytes(), Err(FileRejectReason::QuotaExceeded));
    }

    #[test]
    fn all_rung1_and_rung2_messages_round_trip() {
        let digest = "a1b2c3d4".repeat(8);
        let entry = sample_entry(42, "spec.pdf", "docs/spec.pdf", 4096);
        let messages = [
            PifsMessage::FileOffer(FileOffer {
                transfer_id: 7,
                origin: DropOrigin::EdgeDrag,
                target: Some(DropTargetHint::from_normalized_f32(0.5, 1.0)),
                entries: vec![entry.clone()],
                lazy_supported: true,
            }),
            PifsMessage::FileAccept(FileAccept {
                transfer_id: 7,
                mode: TransferMode::LazyMount,
                max_bytes_per_sec: 100 * 1024 * 1024,
            }),
            PifsMessage::FileReject(FileReject {
                transfer_id: 8,
                reason: FileRejectReason::HardNoRelay,
            }),
            PifsMessage::FileChunk(FileChunk {
                transfer_id: 7,
                handle: 42,
                offset: 0,
                data: vec![0xAB; 1024],
                eof: false,
            }),
            PifsMessage::FileComplete(FileComplete {
                transfer_id: 7,
                handle: 42,
                total_bytes: 4096,
                blake3_hex: Some(digest),
            }),
            PifsMessage::FileCancel(FileCancel {
                transfer_id: 7,
                reason: "peer navigated away".to_owned(),
            }),
            PifsMessage::FsStatReq(FsStatReq { handle: 42 }),
            PifsMessage::FsStatResp(FsStatResp {
                entry: entry.clone(),
            }),
            PifsMessage::FsReadDirReq(FsReadDirReq {
                dir_handle: 1,
                cursor: 0,
                max_entries: 64,
            }),
            PifsMessage::FsReadDirResp(FsReadDirResp {
                entries: vec![entry],
                eof: true,
            }),
            PifsMessage::FsReadRangeReq(FsReadRangeReq {
                req_id: 99,
                handle: 42,
                offset: 1024,
                len: PIFS_MAX_CHUNK_BYTES as u32,
            }),
            PifsMessage::FsReadRangeResp(FsReadRangeResp {
                req_id: 99,
                offset: 1024,
                data: vec![0xCD; 512],
                eof: true,
            }),
            PifsMessage::FsError(FsError {
                req_id: 100,
                code: FsErrorCode::Revoked,
            }),
            PifsMessage::FileMountReady {
                transfer_id: 7,
                mount_label: "Plugged-In Share".to_owned(),
            },
            PifsMessage::FileMountFailed {
                transfer_id: 7,
                reason: "fusermount3 failed: permission denied".to_owned(),
                fallback_eager: true,
            },
            PifsMessage::FileMountFailed {
                transfer_id: 9,
                reason: String::new(),
                fallback_eager: false,
            },
        ];

        for msg in messages {
            let encoded = encode_pifs_frame(&msg).expect("encode");
            let payload = postcard::to_allocvec(&msg).expect("postcard reference encode");
            assert_eq!(
                &encoded[..PIFS_LENGTH_PREFIX_LEN],
                &(payload.len() as u32).to_le_bytes(),
                "length prefix must match payload length"
            );
            assert_eq!(
                &encoded[PIFS_LENGTH_PREFIX_LEN..],
                payload.as_slice(),
                "wire payload must match postcard encoding"
            );
            let decoded = decode_pifs_frame(&encoded).expect("decode");
            assert_eq!(decoded, msg);
        }
    }

    #[test]
    fn t1_2_mount_ack_discriminants_preserve_existing_order_and_validate() {
        let entry = sample_entry(1, "a.txt", "a.txt", 12);
        let ordered = [
            (
                0u8,
                PifsMessage::FileOffer(FileOffer {
                    transfer_id: 1,
                    origin: DropOrigin::CanvasDrop,
                    target: None,
                    entries: vec![entry.clone()],
                    lazy_supported: true,
                }),
            ),
            (
                1,
                PifsMessage::FileAccept(FileAccept {
                    transfer_id: 1,
                    mode: TransferMode::LazyMount,
                    max_bytes_per_sec: 1024,
                }),
            ),
            (
                2,
                PifsMessage::FileReject(FileReject {
                    transfer_id: 1,
                    reason: FileRejectReason::Unsupported,
                }),
            ),
            (
                3,
                PifsMessage::FileChunk(FileChunk {
                    transfer_id: 1,
                    handle: 1,
                    offset: 0,
                    data: vec![1, 2],
                    eof: true,
                }),
            ),
            (
                4,
                PifsMessage::FileComplete(FileComplete {
                    transfer_id: 1,
                    handle: 1,
                    total_bytes: 2,
                    blake3_hex: None,
                }),
            ),
            (
                5,
                PifsMessage::FileCancel(FileCancel {
                    transfer_id: 1,
                    reason: "bye".to_owned(),
                }),
            ),
            (6, PifsMessage::FsStatReq(FsStatReq { handle: 1 })),
            (
                7,
                PifsMessage::FsStatResp(FsStatResp {
                    entry: entry.clone(),
                }),
            ),
            (
                8,
                PifsMessage::FsReadDirReq(FsReadDirReq {
                    dir_handle: 1,
                    cursor: 0,
                    max_entries: 16,
                }),
            ),
            (
                9,
                PifsMessage::FsReadDirResp(FsReadDirResp {
                    entries: vec![entry],
                    eof: true,
                }),
            ),
            (
                10,
                PifsMessage::FsReadRangeReq(FsReadRangeReq {
                    req_id: 1,
                    handle: 1,
                    offset: 0,
                    len: 12,
                }),
            ),
            (
                11,
                PifsMessage::FsReadRangeResp(FsReadRangeResp {
                    req_id: 1,
                    offset: 0,
                    data: vec![0; 12],
                    eof: true,
                }),
            ),
            (
                12,
                PifsMessage::FsError(FsError {
                    req_id: 1,
                    code: FsErrorCode::NotFound,
                }),
            ),
            (
                13,
                PifsMessage::FileMountReady {
                    transfer_id: 1,
                    mount_label: "Plugged-In Share".to_owned(),
                },
            ),
            (
                14,
                PifsMessage::FileMountFailed {
                    transfer_id: 1,
                    reason: "mount failed".to_owned(),
                    fallback_eager: true,
                },
            ),
        ];

        for (expected_tag, msg) in ordered {
            let raw = postcard::to_allocvec(&msg).expect("postcard encode");
            assert_eq!(raw[0], expected_tag, "discriminant mismatch for {msg:?}");
        }

        let too_long_label = "a".repeat(PIFS_MAX_MOUNT_LABEL_BYTES + 1);
        for bad_label in [
            "",
            ".",
            "..",
            "../escape",
            "a/b",
            r"a\b",
            "C:share",
            "bad\0label",
            "bad\nlabel",
            too_long_label.as_str(),
        ] {
            let msg = PifsMessage::FileMountReady {
                transfer_id: 1,
                mount_label: bad_label.to_owned(),
            };
            assert!(
                matches!(
                    encode_pifs_frame(&msg),
                    Err(PifsCodecError::UnsafeEntry(FileRejectReason::UnsafePath))
                ),
                "should reject mount_label {bad_label:?}"
            );
        }

        let raw_bad_label = PifsMessage::FileMountReady {
            transfer_id: 1,
            mount_label: "../secret".to_owned(),
        };
        let payload = postcard::to_allocvec(&raw_bad_label).unwrap();
        let mut frame = Vec::with_capacity(4 + payload.len());
        frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        frame.extend_from_slice(&payload);
        assert!(matches!(
            decode_pifs_frame(&frame),
            Err(PifsCodecError::UnsafeEntry(FileRejectReason::UnsafePath))
        ));

        let too_long_reason = "r".repeat(PIFS_MAX_MOUNT_FAIL_REASON_BYTES + 1);
        for bad_reason in ["bad\0reason", "line1\nline2", too_long_reason.as_str()] {
            let msg = PifsMessage::FileMountFailed {
                transfer_id: 1,
                reason: bad_reason.to_owned(),
                fallback_eager: true,
            };
            assert!(
                matches!(
                    encode_pifs_frame(&msg),
                    Err(PifsCodecError::UnsafeEntry(FileRejectReason::UnsafePath))
                ),
                "should reject mount fail reason {bad_reason:?}"
            );
        }

        let max_label = "m".repeat(PIFS_MAX_MOUNT_LABEL_BYTES);
        let max_reason = "e".repeat(PIFS_MAX_MOUNT_FAIL_REASON_BYTES);
        for ok_msg in [
            PifsMessage::FileMountReady {
                transfer_id: 42,
                mount_label: max_label,
            },
            PifsMessage::FileMountFailed {
                transfer_id: 42,
                reason: max_reason,
                fallback_eager: false,
            },
        ] {
            let encoded = encode_pifs_frame(&ok_msg).expect("encode max valid");
            assert_eq!(decode_pifs_frame(&encoded).expect("decode"), ok_msg);
        }
    }

    #[test]
    fn frame_codec_rejects_oversized_truncated_trailing_and_unsafe_wire_frames() {
        // Oversized length prefix must be rejected before allocating/deserializing.
        let fake_len = ((PIFS_MAX_FRAME_BYTES as u32) + 1).to_le_bytes();
        assert!(matches!(
            decode_pifs_frame(&fake_len),
            Err(PifsCodecError::FrameTooLarge { .. })
        ));

        // Truncated prefix and payload.
        assert!(matches!(
            decode_pifs_frame(&[1, 2]),
            Err(PifsCodecError::TruncatedFrame { .. })
        ));
        let valid = encode_pifs_frame(&PifsMessage::FsStatReq(FsStatReq { handle: 1 })).unwrap();
        assert!(matches!(
            decode_pifs_frame(&valid[..valid.len() - 1]),
            Err(PifsCodecError::TruncatedFrame { .. })
        ));

        // Trailing bytes rejected.
        let mut with_tail = valid;
        with_tail.push(0);
        assert!(matches!(
            decode_pifs_frame(&with_tail),
            Err(PifsCodecError::TrailingBytes { extra: 1 })
        ));

        // Malicious traversal path encoded directly via postcard is rejected on decode.
        let evil = PifsMessage::FileOffer(FileOffer {
            transfer_id: 1,
            origin: DropOrigin::FileClipboard,
            target: None,
            entries: vec![sample_entry(1, "passwd", "../../etc/passwd", 10)],
            lazy_supported: false,
        });
        let raw_payload = postcard::to_allocvec(&evil).unwrap();
        let mut raw_frame = Vec::with_capacity(4 + raw_payload.len());
        raw_frame.extend_from_slice(&(raw_payload.len() as u32).to_le_bytes());
        raw_frame.extend_from_slice(&raw_payload);
        assert!(matches!(
            decode_pifs_frame(&raw_frame),
            Err(PifsCodecError::UnsafeEntry(FileRejectReason::UnsafePath))
        ));

        // Entry rel_path basename mismatch is rejected.
        let mismatch = PifsMessage::FileOffer(FileOffer {
            transfer_id: 1,
            origin: DropOrigin::CanvasDrop,
            target: None,
            entries: vec![sample_entry(1, "safe.txt", "dir/evil.sh", 10)],
            lazy_supported: false,
        });
        assert!(matches!(
            encode_pifs_frame(&mismatch),
            Err(PifsCodecError::UnsafeEntry(FileRejectReason::UnsafePath))
        ));

        // Oversized chunk rejected.
        let big_chunk = PifsMessage::FileChunk(FileChunk {
            transfer_id: 1,
            handle: 1,
            offset: 0,
            data: vec![0u8; PIFS_MAX_CHUNK_BYTES + 1],
            eof: false,
        });
        assert!(matches!(
            encode_pifs_frame(&big_chunk),
            Err(PifsCodecError::ChunkTooLarge { .. })
        ));

        // Invalid BLAKE3 hex rejected.
        let bad_digest = PifsMessage::FileComplete(FileComplete {
            transfer_id: 1,
            handle: 1,
            total_bytes: 0,
            blake3_hex: Some("not-a-digest".to_owned()),
        });
        assert!(matches!(
            encode_pifs_frame(&bad_digest),
            Err(PifsCodecError::InvalidDigest)
        ));

        // Too many entries rejected.
        let many_entries = PifsMessage::FileOffer(FileOffer {
            transfer_id: 1,
            origin: DropOrigin::CanvasDrop,
            target: None,
            entries: (0..=PIFS_MAX_ENTRIES_PER_OFFER as u64)
                .map(|h| sample_entry(h, "f.txt", "f.txt", 1))
                .collect(),
            lazy_supported: false,
        });
        assert!(matches!(
            encode_pifs_frame(&many_entries),
            Err(PifsCodecError::TooManyEntries { .. })
        ));

        // Offset overflow rejected.
        let overflow_req = PifsMessage::FsReadRangeReq(FsReadRangeReq {
            req_id: 1,
            handle: 1,
            offset: u64::MAX - 5,
            len: 16,
        });
        assert!(matches!(
            encode_pifs_frame(&overflow_req),
            Err(PifsCodecError::InvalidOffset)
        ));
    }

    #[test]
    fn drop_target_hint_clamps_nans_and_out_of_range() {
        assert_eq!(
            DropTargetHint::from_normalized_f32(-0.5, 2.0),
            DropTargetHint {
                x_norm: 0,
                y_norm: u16::MAX,
            }
        );
        assert_eq!(
            DropTargetHint::from_normalized_f32(f32::NAN, 0.0),
            DropTargetHint {
                x_norm: 0,
                y_norm: 0,
            }
        );
    }
}
