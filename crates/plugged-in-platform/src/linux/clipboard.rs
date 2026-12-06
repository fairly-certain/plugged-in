//! Lazy Linux Wayland (`wl-paste`/`wl-copy`) with X11 (`xclip`) fallback clipboard provider.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::io::Write;
use std::process::{Command, Stdio};

use crate::traits::{ClipboardMeta, ClipboardProvider, PlatformError};

pub struct LinuxClipboard {
    wayland_display: Option<String>,
    xdg_runtime_dir: Option<String>,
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
        let runtime_dir = std::env::var("XDG_RUNTIME_DIR").ok().or_else(|| {
            // SAFETY: `getuid()` is a thread-safe POSIX syscall returning the current UID.
            let uid = unsafe { libc::getuid() };
            let candidate = format!("/run/user/{uid}");
            std::path::Path::new(&candidate).exists().then_some(candidate)
        });
        let wayland_display = std::env::var("WAYLAND_DISPLAY").ok().or_else(|| {
            let dir = runtime_dir.as_deref()?;
            let sock = format!("{dir}/wayland-0");
            std::path::Path::new(&sock)
                .exists()
                .then(|| "wayland-0".to_string())
        });
        Self {
            wayland_display,
            xdg_runtime_dir: runtime_dir,
            last_hash: 0,
            change_id: 0,
        }
    }

    fn wayland_cmd(&self, bin: &str) -> Command {
        let mut cmd = Command::new(bin);
        if let Some(ref wd) = self.wayland_display {
            cmd.env("WAYLAND_DISPLAY", wd);
        }
        if let Some(ref rd) = self.xdg_runtime_dir {
            cmd.env("XDG_RUNTIME_DIR", rd);
        }
        cmd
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
        let out = if self.wayland_display.is_some() {
            self.wayland_cmd("wl-paste").arg("--no-newline").output()?
        } else {
            Command::new("xclip").args(["-o", "-selection", "clipboard"]).output()?
        };
        if !out.status.success() {
            return Err(PlatformError::Unavailable("clipboard read failed".into()));
        }
        Ok(out.stdout)
    }

    fn write_bytes(&mut self, _mime_type: &str, data: &[u8]) -> Result<(), PlatformError> {
        let mut child = if self.wayland_display.is_some() {
            self.wayland_cmd("wl-copy").stdin(Stdio::piped()).spawn()?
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
