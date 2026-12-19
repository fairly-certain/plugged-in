//! Shared read-only lazy virtual filesystem interface (`LazyRemoteFs`) consumed by both
//! Linux unprivileged FUSE3 mounts (`linux::fuse_mount`) and macOS unprivileged loopback NFSv3
//! mounts (`nfs_loopback` + `macos::drag_drop`), backed by `PIFS` v1 range reads over QUIC.

use std::collections::BTreeMap;
use std::sync::Arc;

use plugged_in_protocol::{FileEntryMeta, FsErrorCode};

/// Fixed inode / handle number for the virtual mount root directory.
pub const LAZY_FS_ROOT_HANDLE: u64 = 1;

/// Metadata for a single file or directory exposed in a lazy peer mount.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LazyFsEntry {
    /// Stable non-zero handle (`>= 2`; `1` is reserved for the root directory).
    pub handle: u64,
    /// Parent directory handle (`LAZY_FS_ROOT_HANDLE` for top-level items).
    pub parent_handle: u64,
    /// Validated single-segment filename.
    pub name: String,
    /// Size in bytes (`0` for directories).
    pub size_bytes: u64,
    /// True if this node is a directory.
    pub is_dir: bool,
    /// Last modification time in Unix seconds.
    pub mtime_unix_s: u64,
}

impl LazyFsEntry {
    /// Build a root-level or nested `LazyFsEntry` from a `PIFS` `FileEntryMeta`.
    #[must_use]
    pub fn from_pifs(meta: &FileEntryMeta, parent_handle: u64) -> Self {
        Self {
            handle: meta.handle,
            parent_handle,
            name: meta.name.clone(),
            size_bytes: if meta.is_dir { 0 } else { meta.size_bytes },
            is_dir: meta.is_dir,
            mtime_unix_s: meta.mtime_unix_s,
        }
    }
}

/// Errors returned by [`LazyRemoteFs`] backends, mapped to POSIX `errno` / NFSv3 `nfsstat3`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LazyFsError {
    NotFound,
    NotADirectory,
    IsADirectory,
    PermissionDenied,
    OutOfBounds,
    Io(String),
    Revoked,
}

impl From<FsErrorCode> for LazyFsError {
    fn from(code: FsErrorCode) -> Self {
        match code {
            FsErrorCode::NotFound => Self::NotFound,
            FsErrorCode::PermissionDenied => Self::PermissionDenied,
            FsErrorCode::OutOfBounds => Self::OutOfBounds,
            FsErrorCode::IoError => Self::Io("remote I/O error".into()),
            FsErrorCode::Revoked => Self::Revoked,
        }
    }
}

impl std::fmt::Display for LazyFsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => write!(f, "not found"),
            Self::NotADirectory => write!(f, "not a directory"),
            Self::IsADirectory => write!(f, "is a directory"),
            Self::PermissionDenied => write!(f, "permission denied"),
            Self::OutOfBounds => write!(f, "offset out of bounds"),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
            Self::Revoked => write!(f, "mount revoked"),
        }
    }
}

impl std::error::Error for LazyFsError {}

/// Synchronous, thread-safe read-only lazy filesystem backend.
///
/// Implementations may bridge over `tokio::runtime::Handle::block_on` to a `PIFS` QUIC client
/// or serve synthetic/in-memory data in unit tests.
pub trait LazyRemoteFs: Send + Sync + 'static {
    /// Fetch metadata for `handle` (including `LAZY_FS_ROOT_HANDLE`).
    fn stat(&self, handle: u64) -> Result<LazyFsEntry, LazyFsError>;

    /// Resolve direct child `name` under `parent_handle`.
    fn lookup(&self, parent_handle: u64, name: &str) -> Result<LazyFsEntry, LazyFsError>;

    /// List direct children of `dir_handle`.
    fn readdir(&self, dir_handle: u64) -> Result<Vec<LazyFsEntry>, LazyFsError>;

    /// Read up to `len` bytes from regular file `handle` starting at `offset`.
    /// Returning fewer bytes than `len` (including empty) signals EOF.
    fn read_range(&self, handle: u64, offset: u64, len: u32) -> Result<Vec<u8>, LazyFsError>;
}

/// Pure in-memory [`LazyRemoteFs`] useful for deterministic tests and virtual root overlays.
#[derive(Debug)]
pub struct MemoryLazyFs {
    entries: BTreeMap<u64, LazyFsEntry>,
    blobs: BTreeMap<u64, Arc<[u8]>>,
}

impl Default for MemoryLazyFs {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryLazyFs {
    /// Create a new in-memory filesystem pre-populated with the root directory (`handle = 1`).
    #[must_use]
    pub fn new() -> Self {
        let mut entries = BTreeMap::new();
        entries.insert(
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
        Self {
            entries,
            blobs: BTreeMap::new(),
        }
    }

    /// Insert a directory node (`handle >= 2`).
    pub fn insert_dir(
        &mut self,
        handle: u64,
        parent_handle: u64,
        name: impl Into<String>,
        mtime_unix_s: u64,
    ) {
        self.entries.insert(
            handle,
            LazyFsEntry {
                handle,
                parent_handle,
                name: name.into(),
                size_bytes: 0,
                is_dir: true,
                mtime_unix_s,
            },
        );
    }

    /// Insert a regular file node (`handle >= 2`) backed by `data`.
    pub fn insert_file(
        &mut self,
        handle: u64,
        parent_handle: u64,
        name: impl Into<String>,
        data: impl Into<Arc<[u8]>>,
        mtime_unix_s: u64,
    ) {
        let blob: Arc<[u8]> = data.into();
        let size_bytes = blob.len() as u64;
        self.entries.insert(
            handle,
            LazyFsEntry {
                handle,
                parent_handle,
                name: name.into(),
                size_bytes,
                is_dir: false,
                mtime_unix_s,
            },
        );
        self.blobs.insert(handle, blob);
    }
}

impl LazyRemoteFs for MemoryLazyFs {
    fn stat(&self, handle: u64) -> Result<LazyFsEntry, LazyFsError> {
        self.entries
            .get(&handle)
            .cloned()
            .ok_or(LazyFsError::NotFound)
    }

    fn lookup(&self, parent_handle: u64, name: &str) -> Result<LazyFsEntry, LazyFsError> {
        let parent = self
            .entries
            .get(&parent_handle)
            .ok_or(LazyFsError::NotFound)?;
        if !parent.is_dir {
            return Err(LazyFsError::NotADirectory);
        }
        self.entries
            .values()
            .find(|e| {
                e.handle != LAZY_FS_ROOT_HANDLE
                    && e.parent_handle == parent_handle
                    && e.name == name
            })
            .cloned()
            .ok_or(LazyFsError::NotFound)
    }

    fn readdir(&self, dir_handle: u64) -> Result<Vec<LazyFsEntry>, LazyFsError> {
        let parent = self.entries.get(&dir_handle).ok_or(LazyFsError::NotFound)?;
        if !parent.is_dir {
            return Err(LazyFsError::NotADirectory);
        }
        Ok(self
            .entries
            .values()
            .filter(|e| e.handle != LAZY_FS_ROOT_HANDLE && e.parent_handle == dir_handle)
            .cloned()
            .collect())
    }

    fn read_range(&self, handle: u64, offset: u64, len: u32) -> Result<Vec<u8>, LazyFsError> {
        let entry = self.entries.get(&handle).ok_or(LazyFsError::NotFound)?;
        if entry.is_dir {
            return Err(LazyFsError::IsADirectory);
        }
        let blob = self.blobs.get(&handle).ok_or(LazyFsError::NotFound)?;
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        if start >= blob.len() {
            return Ok(Vec::new());
        }
        let end = start.saturating_add(len as usize).min(blob.len());
        Ok(blob[start..end].to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_lazy_fs_default_initializes_root_entry() {
        let fs = MemoryLazyFs::default();
        let root = fs
            .stat(LAZY_FS_ROOT_HANDLE)
            .expect("default MemoryLazyFs must contain root entry");
        assert_eq!(root.handle, LAZY_FS_ROOT_HANDLE);
        assert!(root.is_dir);
    }
}
