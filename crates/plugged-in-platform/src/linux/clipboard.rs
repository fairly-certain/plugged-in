//! Lazy Linux Wayland (`wl-paste`/`wl-copy`) with X11 (`xclip`) fallback clipboard provider.
//!
//! Wayland exposes no global selection serial to unprivileged clients outside a live
//! `wl_data_device` session, so every offer is bound to a provider-local monotonic
//! [`ClipboardGeneration`] that bumps whenever the observed selection content (offered MIME
//! types + selected payload bytes) changes. Reads are revalidated against that generation
//! before AND after, so a later copy is never returned for an earlier offer.
//!
//! Supported payloads: `text/plain;charset=utf-8`, `image/png`, and local files (exposed via
//! `text/uri-list`, applied as exclusive `0o600` staged files).

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::traits::{
    CLIPBOARD_MIME_PNG, CLIPBOARD_MIME_TEXT_UTF8, CLIPBOARD_MIME_URI_LIST, ClipboardGeneration,
    ClipboardMeta, ClipboardProvider, ClipboardReadError, MAX_CLIPBOARD_PAYLOAD_BYTES,
    PlatformError, check_payload_size, default_staged_name, file_mime_with_name, is_file_mime,
    is_image_mime, is_text_mime, materialize_staged_file, mime_essence, payload_too_large_error,
    read_file_capped, remove_staged_file,
};

/// Text targets accepted from the selection, in preference order.
const TEXT_TARGETS: [&str; 3] = [CLIPBOARD_MIME_TEXT_UTF8, "UTF8_STRING", "text/plain"];

/// What the current selection offers, picked in preference order (PNG > file > text).
#[derive(Clone, Debug, PartialEq, Eq)]
enum Selected {
    Png,
    File(PathBuf),
    Text(&'static str),
}

pub struct LinuxClipboard {
    wayland_display: Option<String>,
    xdg_runtime_dir: Option<String>,
    staging_dir: PathBuf,
    /// Fingerprint (types + selected payload) of the last observed selection content.
    last_fingerprint: Option<u64>,
    /// Monotonic content generation (bumped whenever `last_fingerprint` changes).
    generation: u64,
    last_seen_generation: Option<ClipboardGeneration>,
    last_self_written_generation: Option<ClipboardGeneration>,
    /// Hash of the payload we last wrote (echo suppression even if re-observation races).
    last_self_written_payload: Option<u64>,
    change_id: u64,
    staged: Vec<PathBuf>,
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
            std::path::Path::new(&candidate)
                .exists()
                .then_some(candidate)
        });
        let staging_dir = runtime_dir
            .as_deref()
            .map(|d| PathBuf::from(d).join("plugged-in-clipboard"))
            .unwrap_or_else(|| std::env::temp_dir().join("plugged-in-clipboard"));
        Self::with_runtime(runtime_dir, staging_dir)
    }

    /// Provider staging received image/file payloads under `staging_dir`.
    pub fn with_staging_dir(staging_dir: impl Into<PathBuf>) -> Self {
        let mut cb = Self::new();
        cb.staging_dir = staging_dir.into();
        cb
    }

    fn with_runtime(runtime_dir: Option<String>, staging_dir: PathBuf) -> Self {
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
            staging_dir,
            last_fingerprint: None,
            generation: 0,
            last_seen_generation: None,
            last_self_written_generation: None,
            last_self_written_payload: None,
            change_id: 0,
            staged: Vec::new(),
        }
    }

    /// Staging directory for materialized image/file payloads.
    pub fn staging_dir(&self) -> &Path {
        &self.staging_dir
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

    /// MIME targets currently offered by the CLIPBOARD selection.
    fn list_types(&self) -> Vec<String> {
        let cmd = if self.wayland_display.is_some() {
            let mut c = self.wayland_cmd("wl-paste");
            c.arg("--list-types");
            c
        } else {
            let mut c = Command::new("xclip");
            c.args(["-o", "-selection", "clipboard", "-t", "TARGETS"]);
            c
        };
        run_capped(cmd)
            .map(|out| {
                String::from_utf8_lossy(&out)
                    .lines()
                    .map(|l| l.trim().to_string())
                    .filter(|l| !l.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Read the selection converted to `target`, buffering at most `cap + 1` bytes.
    fn read_target(&self, target: &str) -> Result<Vec<u8>, PlatformError> {
        let cmd = if self.wayland_display.is_some() {
            let mut c = self.wayland_cmd("wl-paste");
            c.args(["--no-newline", "--type", target]);
            c
        } else {
            let mut c = Command::new("xclip");
            c.args(["-o", "-selection", "clipboard", "-t", target]);
            c
        };
        run_capped(cmd)
    }

    fn select(&self, types: &[String]) -> Option<Selected> {
        let has = |t: &str| types.iter().any(|x| x.eq_ignore_ascii_case(t));
        if has(CLIPBOARD_MIME_PNG) {
            return Some(Selected::Png);
        }
        if has(CLIPBOARD_MIME_URI_LIST)
            && let Ok(list) = self.read_target(CLIPBOARD_MIME_URI_LIST)
            && let Some(path) = first_local_file(&String::from_utf8_lossy(&list))
        {
            return Some(Selected::File(path));
        }
        TEXT_TARGETS
            .into_iter()
            .find(|t| has(t))
            .map(Selected::Text)
            .or_else(|| types.is_empty().then_some(Selected::Text("text/plain")))
    }

    /// Re-observe the selection, bump the generation if its content changed, and return the
    /// current generation plus the selected representation and its payload bytes.
    fn observe(&mut self) -> (ClipboardGeneration, Option<(Selected, Vec<u8>)>) {
        let types = self.list_types();
        let selected = self.select(&types);
        let payload = selected.and_then(|sel| {
            let bytes = match &sel {
                Selected::Png => self.read_target(CLIPBOARD_MIME_PNG).ok()?,
                Selected::Text(t) => self.read_target(t).ok()?,
                // Files: fingerprint by path + size + mtime (never buffer the file to poll).
                Selected::File(p) => {
                    let meta = std::fs::metadata(p).ok()?;
                    let mtime = meta
                        .modified()
                        .ok()
                        .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
                        .map_or(0, |d| d.as_nanos());
                    format!("{}\0{}\0{mtime}", p.display(), meta.len()).into_bytes()
                }
            };
            Some((sel, bytes))
        });
        let mut h = DefaultHasher::new();
        types.hash(&mut h);
        if let Some((sel, bytes)) = &payload {
            format!("{sel:?}").hash(&mut h);
            bytes.hash(&mut h);
        }
        let fp = h.finish();
        if self.last_fingerprint != Some(fp) {
            self.last_fingerprint = Some(fp);
            self.generation = self.generation.wrapping_add(1).max(1);
        }
        (ClipboardGeneration(self.generation), payload)
    }

    fn read_payload(&self, mime_type: &str) -> Result<Vec<u8>, ClipboardReadError> {
        let bytes = if mime_essence(mime_type).eq_ignore_ascii_case(CLIPBOARD_MIME_PNG) {
            self.read_target(CLIPBOARD_MIME_PNG)?
        } else if is_text_mime(mime_type) {
            let types = self.list_types();
            let target = TEXT_TARGETS
                .into_iter()
                .find(|t| types.iter().any(|x| x.eq_ignore_ascii_case(t)))
                .unwrap_or("text/plain");
            self.read_target(target)?
        } else if is_file_mime(mime_type) {
            let list = self.read_target(CLIPBOARD_MIME_URI_LIST)?;
            if mime_essence(mime_type).eq_ignore_ascii_case(CLIPBOARD_MIME_URI_LIST) {
                list
            } else {
                let path = first_local_file(&String::from_utf8_lossy(&list)).ok_or_else(|| {
                    PlatformError::Unavailable("no local file URI on clipboard".into())
                })?;
                return read_file_capped(&path);
            }
        } else {
            return Err(PlatformError::Unavailable(format!(
                "unsupported clipboard MIME type {mime_type}"
            ))
            .into());
        };
        check_payload_size(bytes.len())?;
        Ok(bytes)
    }

    fn copy(&self, target: &str, data: &[u8]) -> Result<(), PlatformError> {
        let mut child = if self.wayland_display.is_some() {
            self.wayland_cmd("wl-copy")
                .args(["--type", target])
                .stdin(Stdio::piped())
                .spawn()?
        } else {
            Command::new("xclip")
                .args(["-i", "-selection", "clipboard", "-t", target])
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
        Ok(())
    }

    fn record_self_write(&mut self, payload_fingerprint: u64, staged: Option<PathBuf>) {
        self.last_self_written_payload = Some(payload_fingerprint);
        let (generation, _) = self.observe();
        self.last_self_written_generation = Some(generation);
        self.last_seen_generation = Some(generation);
        for old in self.staged.drain(..) {
            if staged.as_ref() != Some(&old) {
                remove_staged_file(&old);
            }
        }
        self.staged.extend(staged);
    }
}

impl ClipboardProvider for LinuxClipboard {
    fn poll_change(&mut self) -> Option<ClipboardMeta> {
        let (generation, payload) = self.observe();
        if self.last_seen_generation == Some(generation) {
            return None;
        }
        self.last_seen_generation = Some(generation);
        if self.last_self_written_generation == Some(generation) {
            return None;
        }
        let (sel, bytes) = payload?;
        if self.last_self_written_payload == Some(Self::hash_bytes(&bytes)) {
            return None;
        }
        let (mime_type, size) = match sel {
            Selected::Png => (CLIPBOARD_MIME_PNG.to_string(), bytes.len()),
            Selected::Text(_) => (CLIPBOARD_MIME_TEXT_UTF8.to_string(), bytes.len()),
            Selected::File(path) => {
                let meta = std::fs::metadata(&path).ok()?;
                if !meta.is_file() {
                    return None;
                }
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                (
                    file_mime_with_name(&name),
                    usize::try_from(meta.len()).unwrap_or(usize::MAX),
                )
            }
        };
        if size == 0 || size > MAX_CLIPBOARD_PAYLOAD_BYTES {
            return None;
        }
        self.change_id += 1;
        Some(ClipboardMeta {
            change_id: self.change_id,
            mime_type,
            size_bytes: size as u64,
            generation,
        })
    }

    fn read_bytes(&mut self, mime_type: &str) -> Result<Vec<u8>, PlatformError> {
        self.read_payload(mime_type).map_err(PlatformError::from)
    }

    fn write_bytes(&mut self, mime_type: &str, data: &[u8]) -> Result<(), PlatformError> {
        if data.len() > MAX_CLIPBOARD_PAYLOAD_BYTES {
            return Err(payload_too_large_error(data.len()));
        }
        if is_text_mime(mime_type) {
            std::str::from_utf8(data).map_err(|e| {
                PlatformError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e))
            })?;
            self.copy(CLIPBOARD_MIME_TEXT_UTF8, data)?;
            self.record_self_write(Self::hash_bytes(data), None);
            return Ok(());
        }
        if is_image_mime(mime_type) || is_file_mime(mime_type) {
            let staged =
                materialize_staged_file(&self.staging_dir, &default_staged_name(mime_type), data)?;
            let res = if mime_essence(mime_type).eq_ignore_ascii_case(CLIPBOARD_MIME_PNG) {
                self.copy(CLIPBOARD_MIME_PNG, data)
                    .map(|()| Self::hash_bytes(data))
            } else {
                let uri = format!("{}\r\n", file_uri(&staged));
                self.copy(CLIPBOARD_MIME_URI_LIST, uri.as_bytes())
                    .map(|()| Self::hash_bytes(uri.as_bytes()))
            };
            return match res {
                Ok(fp) => {
                    self.record_self_write(fp, Some(staged));
                    Ok(())
                }
                Err(e) => {
                    remove_staged_file(&staged);
                    Err(e)
                }
            };
        }
        Err(PlatformError::Unavailable(format!(
            "unsupported clipboard MIME type {mime_type}"
        )))
    }

    fn current_generation(&mut self) -> ClipboardGeneration {
        self.observe().0
    }

    fn read_bytes_for_generation(
        &mut self,
        mime_type: &str,
        expected: ClipboardGeneration,
    ) -> Result<Vec<u8>, ClipboardReadError> {
        let gen_before = self.current_generation();
        if gen_before != expected {
            return Err(ClipboardReadError::StaleGeneration {
                expected,
                observed: gen_before,
            });
        }
        let bytes = self.read_payload(mime_type)?;
        check_payload_size(bytes.len())?;
        let gen_after = self.current_generation();
        if gen_after != expected {
            return Err(ClipboardReadError::StaleGeneration {
                expected,
                observed: gen_after,
            });
        }
        Ok(bytes)
    }

    fn cleanup_staged_files(&mut self) {
        for path in self.staged.drain(..) {
            remove_staged_file(&path);
        }
    }
}

impl Drop for LinuxClipboard {
    fn drop(&mut self) {
        self.cleanup_staged_files();
    }
}

/// Run `cmd`, capturing at most `MAX_CLIPBOARD_PAYLOAD_BYTES + 1` bytes of stdout (the child is
/// killed past the cap so an oversized selection can never balloon memory).
fn run_capped(mut cmd: Command) -> Result<Vec<u8>, PlatformError> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut out = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        stdout
            .take(MAX_CLIPBOARD_PAYLOAD_BYTES as u64 + 1)
            .read_to_end(&mut out)?;
    }
    if out.len() > MAX_CLIPBOARD_PAYLOAD_BYTES {
        let _ = child.kill();
        let _ = child.wait();
        return Ok(out);
    }
    let status = child.wait()?;
    if !status.success() {
        return Err(PlatformError::Unavailable("clipboard read failed".into()));
    }
    Ok(out)
}

/// First local `file://` path in an RFC 2483 `text/uri-list` (comments skipped).
fn first_local_file(list: &str) -> Option<PathBuf> {
    list.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .find_map(|l| {
            let rest = l.strip_prefix("file://")?;
            // `file:///path` or `file://localhost/path`.
            let path = rest.strip_prefix("localhost").unwrap_or(rest);
            path.starts_with('/')
                .then(|| percent_decode(path))
                .flatten()
                .map(PathBuf::from)
        })
}

fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// `file://` URI for an absolute local path (RFC 8089, percent-encoding non-unreserved bytes).
fn file_uri(path: &Path) -> String {
    let mut out = String::from("file://");
    for &b in path.to_string_lossy().as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clipboard_linux_file_uri_round_trip() {
        let p = Path::new("/run/user/1000/plugged-in-clipboard/my file #1.txt");
        let uri = file_uri(p);
        assert_eq!(
            uri,
            "file:///run/user/1000/plugged-in-clipboard/my%20file%20%231.txt"
        );
        let list = format!("# comment\r\n{uri}\r\nhttps://example.com/x\r\n");
        assert_eq!(first_local_file(&list).as_deref(), Some(p));
        assert_eq!(
            first_local_file("file://localhost/tmp/a").as_deref(),
            Some(Path::new("/tmp/a"))
        );
        assert!(first_local_file("https://example.com/a").is_none());
        assert!(first_local_file("file:///bad%zz").is_none());
    }

    #[test]
    fn clipboard_linux_rejects_oversized_writes_before_touching_selection() {
        let dir =
            std::env::temp_dir().join(format!("plugged-in-linux-clip-{}", std::process::id()));
        let mut cb = LinuxClipboard::with_staging_dir(&dir);
        let big = vec![b'x'; MAX_CLIPBOARD_PAYLOAD_BYTES + 1];
        assert!(cb.write_bytes(CLIPBOARD_MIME_TEXT_UTF8, &big).is_err());
        assert!(cb.write_bytes(CLIPBOARD_MIME_PNG, &big).is_err());
        assert!(!dir.exists() || std::fs::read_dir(&dir).unwrap().next().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
