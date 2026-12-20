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
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const WATCHER_DROP_TIMEOUT: Duration = Duration::from_millis(200);
const FALLBACK_OBSERVE_INTERVAL: Duration = Duration::from_secs(2);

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

/// Persistent Wayland selection watcher (`wl-paste --watch echo`) that sets a dirty flag
/// whenever the clipboard changes and is cleanly killed and reaped on [`Drop`].
struct SelectionWatcher {
    child: Child,
    reaped: bool,
    reader: Option<JoinHandle<()>>,
    done: Arc<(Mutex<bool>, Condvar)>,
}

impl SelectionWatcher {
    fn spawn(mut cmd: Command, dirty: Arc<AtomicBool>, alive: Arc<AtomicBool>) -> Option<Self> {
        let mut child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let mut stdout = child.stdout.take()?;
        alive.store(true, Ordering::Release);
        let done = Arc::new((Mutex::new(false), Condvar::new()));
        let reader_alive = Arc::clone(&alive);
        let reader_dirty = Arc::clone(&dirty);
        let reader_done = Arc::clone(&done);
        let reader = std::thread::Builder::new()
            .name("plugged-in-clip-watch".into())
            .spawn(move || {
                struct ReaderExitGuard {
                    alive: Arc<AtomicBool>,
                    dirty: Arc<AtomicBool>,
                    done: Arc<(Mutex<bool>, Condvar)>,
                }
                impl Drop for ReaderExitGuard {
                    fn drop(&mut self) {
                        // Fall back to polling if the watcher exits unexpectedly.
                        self.alive.store(false, Ordering::Release);
                        self.dirty.store(true, Ordering::Release);
                        let (lock, cv) = &*self.done;
                        if let Ok(mut finished) = lock.lock() {
                            *finished = true;
                            cv.notify_all();
                        }
                    }
                }
                let _exit = ReaderExitGuard {
                    alive: reader_alive,
                    dirty: reader_dirty,
                    done: reader_done,
                };
                let mut buf = [0u8; 64];
                loop {
                    match stdout.read(&mut buf) {
                        Ok(0) => break,
                        Ok(_) => _exit.dirty.store(true, Ordering::Release),
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            })
            .ok();
        let Some(reader) = reader else {
            let _ = child.kill();
            let _ = child.wait();
            alive.store(false, Ordering::Release);
            return None;
        };
        Some(Self {
            child,
            reaped: false,
            reader: Some(reader),
            done,
        })
    }

    fn reap_if_exited(&mut self) -> bool {
        if self.reaped {
            return true;
        }
        match self.child.try_wait() {
            Ok(Some(_)) | Err(_) => {
                self.reaped = true;
                true
            }
            Ok(None) => false,
        }
    }
}

impl Drop for SelectionWatcher {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.child.kill();
            let _ = self.child.wait();
            self.reaped = true;
        }
        if let Some(reader) = self.reader.take() {
            let (lock, cv) = &*self.done;
            let deadline = Instant::now() + WATCHER_DROP_TIMEOUT;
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
                let _ = reader.join();
            }
            // Otherwise detach cleanly so a descendant holding stdout open cannot hang Drop.
        }
    }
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
    /// Set by `wl-paste --watch` whenever Wayland clipboard selection changes.
    dirty: Arc<AtomicBool>,
    /// `true` while the persistent `wl-paste --watch` process is running.
    watcher_alive: Arc<AtomicBool>,
    watcher_attempted: bool,
    watcher: Option<SelectionWatcher>,
    last_observe_at: Option<Instant>,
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
            dirty: Arc::new(AtomicBool::new(true)),
            watcher_alive: Arc::new(AtomicBool::new(false)),
            watcher_attempted: false,
            watcher: None,
            last_observe_at: None,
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
    fn list_types_checked(&self) -> Result<Vec<String>, PlatformError> {
        let cmd = if self.wayland_display.is_some() {
            let mut c = self.wayland_cmd("wl-paste");
            c.arg("--list-types");
            c
        } else {
            let mut c = Command::new("xclip");
            c.args(["-o", "-selection", "clipboard", "-t", "TARGETS"]);
            c
        };
        run_capped(cmd).map(|out| {
            String::from_utf8_lossy(&out)
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect()
        })
    }

    /// MIME targets currently offered by the CLIPBOARD selection.
    fn list_types(&self) -> Vec<String> {
        self.list_types_checked().unwrap_or_default()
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

    fn select(&self, types: &[String]) -> (Option<Selected>, bool) {
        let has = |t: &str| types.iter().any(|x| x.eq_ignore_ascii_case(t));
        if has(CLIPBOARD_MIME_PNG) {
            return (Some(Selected::Png), false);
        }
        if has(CLIPBOARD_MIME_URI_LIST) {
            match self.read_target(CLIPBOARD_MIME_URI_LIST) {
                Ok(list) => {
                    if let Some(path) = first_local_file(&String::from_utf8_lossy(&list)) {
                        return (Some(Selected::File(path)), false);
                    }
                }
                Err(_) => return (None, true),
            }
        }
        let sel = TEXT_TARGETS
            .into_iter()
            .find(|t| has(t))
            .map(Selected::Text)
            .or_else(|| types.is_empty().then_some(Selected::Text("text/plain")));
        (sel, false)
    }

    fn ensure_watcher(&mut self) {
        if self.watcher_attempted || self.wayland_display.is_none() {
            return;
        }
        self.watcher_attempted = true;
        let mut cmd = self.wayland_cmd("wl-paste");
        cmd.args(["--watch", "echo"]);
        self.watcher = SelectionWatcher::spawn(
            cmd,
            Arc::clone(&self.dirty),
            Arc::clone(&self.watcher_alive),
        );
    }

    fn reap_exited_watcher(&mut self) {
        let should_drop = if !self.watcher_alive.load(Ordering::Acquire) {
            self.watcher.is_some()
        } else if let Some(w) = self.watcher.as_mut() {
            w.reap_if_exited()
        } else {
            false
        };
        if should_drop {
            self.watcher_alive.store(false, Ordering::Release);
            self.dirty.store(true, Ordering::Release);
            self.watcher.take();
        }
    }

    /// Re-observe the selection when dirty (or when no Wayland watcher is alive), bump the
    /// generation if its content changed, and return the current generation plus the selected
    /// representation and its payload bytes.
    fn observe(&mut self) -> (ClipboardGeneration, Option<(Selected, Vec<u8>)>) {
        self.reap_exited_watcher();
        self.ensure_watcher();
        if self.should_skip_observe() {
            return (ClipboardGeneration(self.generation), None);
        }
        let (generation, payload, recoverable_err) = self.observe_live_inner();
        self.apply_observe_outcome(recoverable_err);
        (generation, payload)
    }

    /// Re-arm `dirty` on recoverable failures so the next poll retries; otherwise record the
    /// successful observation timestamp for the coarse fallback reconciliation interval.
    fn apply_observe_outcome(&mut self, recoverable_err: bool) {
        if recoverable_err {
            self.dirty.store(true, Ordering::Release);
        } else {
            self.last_observe_at = Some(Instant::now());
        }
    }

    /// Returns `true` when a live selection watcher reports zero changes since the last read
    /// and the coarse fallback reconciliation interval has not elapsed.
    fn should_skip_observe(&self) -> bool {
        self.watcher_alive.load(Ordering::Acquire)
            && self
                .last_observe_at
                .is_some_and(|t| t.elapsed() < FALLBACK_OBSERVE_INTERVAL)
            && !self.dirty.swap(false, Ordering::AcqRel)
    }

    /// Unconditionally read and hash the current selection (used for initial reads, after a
    /// watcher notification, self-writes, and generation revalidation during reads).
    fn observe_live(&mut self) -> (ClipboardGeneration, Option<(Selected, Vec<u8>)>) {
        let (generation, payload, recoverable_err) = self.observe_live_inner();
        self.apply_observe_outcome(recoverable_err);
        (generation, payload)
    }

    fn observe_live_inner(&mut self) -> (ClipboardGeneration, Option<(Selected, Vec<u8>)>, bool) {
        let types = match self.list_types_checked() {
            Ok(types) => types,
            Err(_) => return (ClipboardGeneration(self.generation), None, true),
        };
        let (selected, uri_list_err) = self.select(&types);
        if uri_list_err {
            return (ClipboardGeneration(self.generation), None, true);
        }
        let mut recoverable_err = false;
        let payload = selected.and_then(|sel| {
            let bytes = match &sel {
                Selected::Png => match self.read_target(CLIPBOARD_MIME_PNG) {
                    Ok(b) => b,
                    Err(_) => {
                        recoverable_err = true;
                        return None;
                    }
                },
                Selected::Text(t) => match self.read_target(t) {
                    Ok(b) => b,
                    Err(_) => {
                        // Only treat a read failure as recoverable when the selection explicitly
                        // advertised targets (empty `types` means empty clipboard).
                        if !types.is_empty() {
                            recoverable_err = true;
                        }
                        return None;
                    }
                },
                // Files: fingerprint by path + size + mtime (never buffer the file to poll).
                Selected::File(p) => {
                    let meta = match std::fs::metadata(p) {
                        Ok(m) => m,
                        Err(_) => {
                            recoverable_err = true;
                            return None;
                        }
                    };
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
        if recoverable_err {
            return (ClipboardGeneration(self.generation), None, true);
        }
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
        (ClipboardGeneration(self.generation), payload, false)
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
        let (generation, _) = self.observe_live();
        self.last_self_written_generation = Some(generation);
        self.last_seen_generation = Some(generation);
        for old in self.staged.drain(..) {
            if staged.as_ref() != Some(&old) {
                remove_staged_file(&old);
            }
        }
        self.staged.extend(staged);
    }
    fn current_generation_checked(&mut self) -> Result<ClipboardGeneration, ClipboardReadError> {
        let (generation, _, recoverable_err) = self.observe_live_inner();
        self.apply_observe_outcome(recoverable_err);
        if recoverable_err {
            return Err(ClipboardReadError::Platform(PlatformError::Unavailable(
                "clipboard generation revalidation failed".into(),
            )));
        }
        Ok(generation)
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
        self.observe_live().0
    }

    fn read_bytes_for_generation(
        &mut self,
        mime_type: &str,
        expected: ClipboardGeneration,
    ) -> Result<Vec<u8>, ClipboardReadError> {
        let gen_before = self.current_generation_checked()?;
        if gen_before != expected {
            return Err(ClipboardReadError::StaleGeneration {
                expected,
                observed: gen_before,
            });
        }
        let bytes = self.read_payload(mime_type)?;
        check_payload_size(bytes.len())?;
        let gen_after = self.current_generation_checked()?;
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
        self.watcher.take();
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

    #[test]
    fn clipboard_linux_dirty_flag_gates_idle_observe() {
        let dir =
            std::env::temp_dir().join(format!("plugged-in-linux-clip-gate-{}", std::process::id()));
        let mut cb = LinuxClipboard::with_runtime(None, dir);
        // No watcher alive -> never skips polling.
        assert!(!cb.should_skip_observe());
        // Watcher alive, no prior successful observe -> runs once for fallback reconciliation.
        cb.watcher_alive.store(true, Ordering::Release);
        assert!(!cb.should_skip_observe());
        cb.apply_observe_outcome(false);
        // Watcher alive, dirty initially true -> runs once and clears dirty.
        assert!(!cb.should_skip_observe());
        // Idle with watcher alive -> skips all forks and hashing.
        assert!(cb.should_skip_observe());
        assert!(cb.should_skip_observe());
        // Selection change sets dirty -> runs once again, then returns to idle.
        cb.dirty.store(true, Ordering::Release);
        assert!(!cb.should_skip_observe());
        assert!(cb.should_skip_observe());
        // Coarse fallback interval forces reconciliation even when dirty stayed false.
        cb.last_observe_at = Some(Instant::now() - FALLBACK_OBSERVE_INTERVAL);
        assert!(!cb.should_skip_observe());
    }

    #[test]
    fn clipboard_linux_recoverable_error_rearms_dirty() {
        let dir = std::env::temp_dir().join(format!(
            "plugged-in-linux-clip-retry-{}",
            std::process::id()
        ));
        let mut cb = LinuxClipboard::with_runtime(None, dir);
        cb.watcher_alive.store(true, Ordering::Release);
        cb.apply_observe_outcome(false);
        // Consume the dirty flag as `observe()` does before calling `observe_live_inner()`.
        assert!(!cb.should_skip_observe());
        assert!(cb.should_skip_observe());
        // Simulate a transient read failure during live observation -> dirty must be re-armed.
        cb.dirty.store(true, Ordering::Release);
        assert!(!cb.should_skip_observe());
        cb.apply_observe_outcome(true);
        assert!(
            !cb.should_skip_observe(),
            "recoverable observe error must re-arm dirty so the next poll retries"
        );
    }

    #[test]
    fn clipboard_linux_reaps_exited_watcher_and_bounds_descendant_drop() {
        let dirty = Arc::new(AtomicBool::new(false));
        let alive = Arc::new(AtomicBool::new(false));
        let mut cmd = Command::new("sh");
        // Child exits immediately while a descendant keeps stdout open for 5 s.
        cmd.args(["-c", "(sleep 5 &) ; echo changed; exit 0"]);
        let watcher = SelectionWatcher::spawn(cmd, Arc::clone(&dirty), Arc::clone(&alive))
            .expect("spawn watcher with lingering descendant");
        let dir =
            std::env::temp_dir().join(format!("plugged-in-linux-clip-reap-{}", std::process::id()));
        let mut cb = LinuxClipboard::with_runtime(None, dir);
        cb.dirty = Arc::clone(&dirty);
        cb.watcher_alive = Arc::clone(&alive);
        cb.watcher_attempted = true;
        cb.watcher = Some(watcher);

        let deadline = Instant::now() + Duration::from_secs(2);
        while cb.watcher.as_mut().is_some_and(|w| !w.reap_if_exited()) {
            assert!(Instant::now() < deadline, "watcher child did not exit");
            std::thread::sleep(Duration::from_millis(5));
        }
        let started = Instant::now();
        cb.reap_exited_watcher();
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "reap/drop blocked on lingering descendant stdout: {:?}",
            started.elapsed()
        );
        assert!(cb.watcher.is_none());
        assert!(!cb.watcher_alive.load(Ordering::Acquire));
    }

    #[test]
    fn clipboard_linux_watcher_kills_child_and_joins_on_drop() {
        let dirty = Arc::new(AtomicBool::new(false));
        let alive = Arc::new(AtomicBool::new(false));
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "echo changed; exec sleep 30"]);
        let watcher = SelectionWatcher::spawn(cmd, Arc::clone(&dirty), Arc::clone(&alive))
            .expect("spawn dummy watcher");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while !dirty.load(Ordering::Acquire) {
            assert!(
                std::time::Instant::now() < deadline,
                "watcher did not signal dirty flag"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(alive.load(Ordering::Acquire));

        let started = std::time::Instant::now();
        drop(watcher);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "watcher teardown stalled: {:?}",
            started.elapsed()
        );
        assert!(!alive.load(Ordering::Acquire));
    }
}
