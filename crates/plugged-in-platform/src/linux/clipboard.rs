//! Lazy Linux Wayland (`wl-paste`/`wl-copy`) with X11 (`xclip`) fallback clipboard provider.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::io::Write;
use std::process::{Command, Stdio};

use crate::traits::{ClipboardMeta, ClipboardProvider, PlatformError};

pub struct LinuxClipboard {
    use_wayland: bool,
    last_hash: u64,
    change_id: u64,
}

impl Default for LinuxClipboard {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxClipboard {
    pub fn new() -> Self {
        let use_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some();
        Self {
            use_wayland,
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

impl ClipboardProvider for LinuxClipboard {
    fn poll_change(&mut self) -> Option<ClipboardMeta> {
        let bytes = self.read_bytes("text/plain").ok()?;
        let h = Self::hash_bytes(&bytes);
        if h == self.last_hash || bytes.is_empty() {
            return None;
        }
        self.last_hash = h;
        self.change_id += 1;
        Some(ClipboardMeta {
            change_id: self.change_id,
            mime_type: "text/plain;charset=utf-8".into(),
            size_bytes: bytes.len() as u64,
        })
    }

    fn read_bytes(&mut self, _mime_type: &str) -> Result<Vec<u8>, PlatformError> {
        let out = if self.use_wayland {
            Command::new("wl-paste").arg("--no-newline").output()?
        } else {
            Command::new("xclip").args(["-o", "-selection", "clipboard"]).output()?
        };
        if !out.status.success() {
            return Err(PlatformError::Unavailable("clipboard read failed".into()));
        }
        Ok(out.stdout)
    }

    fn write_bytes(&mut self, _mime_type: &str, data: &[u8]) -> Result<(), PlatformError> {
        let mut child = if self.use_wayland {
            Command::new("wl-copy").stdin(Stdio::piped()).spawn()?
        } else {
            Command::new("xclip")
                .args(["-i", "-selection", "clipboard"])
                .stdin(Stdio::piped())
                .spawn()?
        };
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(data)?;
        }
        let status = child.wait()?;
        if !status.success() {
            return Err(PlatformError::Unavailable("clipboard write failed".into()));
        }
        self.last_hash = Self::hash_bytes(data);
        Ok(())
    }
}
