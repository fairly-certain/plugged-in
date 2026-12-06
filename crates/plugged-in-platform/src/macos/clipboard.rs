//! Lazy macOS clipboard provider (`pbpaste`/`pbcopy` with hash-based change detection).

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::io::Write;
use std::process::{Command, Stdio};

use crate::traits::{ClipboardMeta, ClipboardProvider, PlatformError};

pub struct MacClipboard {
    last_hash: u64,
    change_id: u64,
}

impl Default for MacClipboard {
    fn default() -> Self {
        Self::new()
    }
}

impl MacClipboard {
    pub fn new() -> Self {
        Self {
            last_hash: 0,
            change_id: 0,
        }
    }

    fn hash_bytes(data: &[u8]) -> u64 {
        let mut h = DefaultHasher::new();
        data.hash(&mut h);
        h.finish()
    }
}

impl ClipboardProvider for MacClipboard {
    fn poll_change(&mut self) -> Option<ClipboardMeta> {
        let out = Command::new("pbpaste").output().ok()?;
        if !out.status.success() {
            return None;
        }
        let h = Self::hash_bytes(&out.stdout);
        if h == self.last_hash || out.stdout.is_empty() {
            return None;
        }
        self.last_hash = h;
        self.change_id += 1;
        Some(ClipboardMeta {
            change_id: self.change_id,
            mime_type: "text/plain;charset=utf-8".into(),
            size_bytes: out.stdout.len() as u64,
        })
    }

    fn read_bytes(&mut self, _mime_type: &str) -> Result<Vec<u8>, PlatformError> {
        let out = Command::new("pbpaste").output()?;
        if !out.status.success() {
            return Err(PlatformError::Unavailable("pbpaste failed".into()));
        }
        Ok(out.stdout)
    }

    fn write_bytes(&mut self, _mime_type: &str, data: &[u8]) -> Result<(), PlatformError> {
        let mut child = Command::new("pbcopy").stdin(Stdio::piped()).spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(data)?;
        }
        let status = child.wait()?;
        if !status.success() {
            return Err(PlatformError::Unavailable("pbcopy failed".into()));
        }
        self.last_hash = Self::hash_bytes(data);
        Ok(())
    }
}
