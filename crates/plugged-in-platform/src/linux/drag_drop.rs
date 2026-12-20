//! Clean-room Linux `text/uri-list` (RFC 2483 / RFC 3986) encoder, decoder, and desktop
//! clipboard file-URI helpers for Wayland (`wl-copy`/`wl-paste`) and X11 (`xclip`).

use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const URI_LIST_MIME: &str = "text/uri-list";
const CLIPBOARD_CMD_TIMEOUT: Duration = Duration::from_secs(3);
const CLIPBOARD_CMD_POLL_INTERVAL: Duration = Duration::from_millis(10);
const CHILD_REAP_TIMEOUT: Duration = Duration::from_millis(250);
const CHILD_REAP_POLL_INTERVAL: Duration = Duration::from_millis(2);
const MAX_CLIPBOARD_URI_LIST_BYTES: usize = 1024 * 1024;
const MAX_STDERR_BYTES: u64 = 16 * 1024;

/// Encode absolute local paths into an RFC 2483 `text/uri-list` (`\r\n`-separated with trailing
/// `\r\n`), percent-encoding every byte outside RFC 3986 unreserved characters plus `/`.
///
/// Rejects empty slices, empty paths, relative paths, and paths containing embedded NUL bytes.
pub fn encode_uri_list(paths: &[PathBuf]) -> Result<String, String> {
    if paths.is_empty() {
        return Err("no file paths provided for URI list encoding".to_string());
    }
    let mut out = String::new();
    for path in paths {
        let bytes = path.as_os_str().as_bytes();
        if bytes.is_empty() {
            return Err("file path must not be empty".to_string());
        }
        if !bytes.starts_with(b"/") {
            return Err(format!("file path must be absolute: {}", path.display()));
        }
        if bytes.contains(&0) {
            return Err(format!(
                "file path must not contain NUL byte: {}",
                path.display()
            ));
        }
        out.push_str("file://");
        for &b in bytes {
            if is_unreserved_or_slash(b) {
                out.push(b as char);
            } else {
                let _ = write!(&mut out, "%{b:02X}");
            }
        }
        out.push_str("\r\n");
    }
    Ok(out)
}

/// Decode an RFC 2483 `text/uri-list` into local absolute paths.
///
/// Skips blank lines and `#` comment lines, accepts `file:///` and `file://localhost/`, preserves
/// raw percent-decoded bytes on Unix, and rejects non-local hosts, invalid percent escapes,
/// non-absolute paths, and embedded NUL bytes.
#[must_use]
pub fn decode_uri_list(raw: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(path) = parse_local_file_uri(trimmed) {
            out.push(path);
        }
    }
    out
}

/// Canonicalise existing local `paths`, encode them as `text/uri-list`, and publish them to the
/// user's desktop clipboard via `wl-copy` (Wayland) or `xclip` (X11 fallback).
///
/// Child stdout and stderr are directed to `/dev/null` so the forked Wayland/X11 selection owner
/// cannot hold pipes open and stall the caller.
pub fn publish_file_uris_to_clipboard(paths: &[PathBuf]) -> Result<(), String> {
    if paths.is_empty() {
        return Err("no file paths provided for clipboard publish".to_string());
    }
    let mut canonical = Vec::with_capacity(paths.len());
    for path in paths {
        if path.as_os_str().as_bytes().contains(&0) {
            return Err(format!(
                "file path must not contain NUL byte: {}",
                path.display()
            ));
        }
        let resolved = std::fs::canonicalize(path)
            .map_err(|e| format!("failed to canonicalise {}: {e}", path.display()))?;
        canonical.push(resolved);
    }
    let uri_list = encode_uri_list(&canonical)?;
    if uri_list.len() > MAX_CLIPBOARD_URI_LIST_BYTES {
        return Err(format!(
            "clipboard text/uri-list exceeds {MAX_CLIPBOARD_URI_LIST_BYTES} byte limit"
        ));
    }
    let (program, args) = select_clipboard_writer()?;
    publish_uri_list_with_command(program, args, &uri_list, CLIPBOARD_CMD_TIMEOUT)
}

/// Read and decode `text/uri-list` entries currently on the user's desktop clipboard via
/// `wl-paste` (Wayland) or `xclip` (X11 fallback), bounded to a 3 second wait.
pub fn read_file_uris_from_clipboard() -> Result<Vec<PathBuf>, String> {
    let (program, args) = select_clipboard_reader()?;
    read_uri_list_with_command(program, args, CLIPBOARD_CMD_TIMEOUT)
}

#[inline]
fn is_unreserved_or_slash(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/')
}

fn parse_local_file_uri(uri: &str) -> Option<PathBuf> {
    // RFC 3986 scheme names are ASCII case-insensitive.
    let rest = strip_prefix_ignore_ascii_case(uri, "file://")?;
    let path_part = if let Some(after_host) = strip_prefix_ignore_ascii_case(rest, "localhost") {
        if !after_host.starts_with('/') {
            return None;
        }
        after_host
    } else if rest.starts_with('/') {
        rest
    } else {
        // Non-local authority (e.g. `file://evil.host/etc/passwd`).
        return None;
    };
    let decoded = percent_decode_bytes_no_nul(path_part)?;
    if !decoded.starts_with(b"/") {
        return None;
    }
    Some(PathBuf::from(OsString::from_vec(decoded)))
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &s[prefix.len()..])
}

fn percent_decode_bytes_no_nul(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        let decoded = if b == b'%' {
            let hi = decode_hex_nibble(*bytes.get(i + 1)?)?;
            let lo = decode_hex_nibble(*bytes.get(i + 2)?)?;
            i += 3;
            (hi << 4) | lo
        } else {
            i += 1;
            b
        };
        if decoded == 0 {
            return None;
        }
        out.push(decoded);
    }
    Some(out)
}

#[inline]
fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn has_non_empty_env(name: &str) -> bool {
    std::env::var_os(name).is_some_and(|v| !v.is_empty())
}

fn select_clipboard_writer() -> Result<(&'static str, &'static [&'static str]), String> {
    if has_non_empty_env("WAYLAND_DISPLAY") {
        Ok(("wl-copy", &["--type", URI_LIST_MIME]))
    } else if has_non_empty_env("DISPLAY") {
        Ok((
            "xclip",
            &["-selection", "clipboard", "-t", URI_LIST_MIME, "-i"],
        ))
    } else {
        Err("no Wayland (WAYLAND_DISPLAY) or X11 (DISPLAY) clipboard session available".to_string())
    }
}

fn select_clipboard_reader() -> Result<(&'static str, &'static [&'static str]), String> {
    if has_non_empty_env("WAYLAND_DISPLAY") {
        Ok(("wl-paste", &["--no-newline", "--type", URI_LIST_MIME]))
    } else if has_non_empty_env("DISPLAY") {
        Ok((
            "xclip",
            &["-o", "-selection", "clipboard", "-t", URI_LIST_MIME],
        ))
    } else {
        Err("no Wayland (WAYLAND_DISPLAY) or X11 (DISPLAY) clipboard session available".to_string())
    }
}

const PIPE_READ_CHUNK_BYTES: usize = 16 * 1024;

fn set_nonblocking(fd: RawFd) -> Result<(), String> {
    // SAFETY: `fd` is a valid open pipe file descriptor owned by the caller.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(format!(
            "fcntl(F_GETFL) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `fd` is a valid open pipe file descriptor and we preserve existing status flags.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(format!(
            "fcntl(F_SETFL, O_NONBLOCK) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn remaining_poll_timeout_ms(deadline: Instant) -> Option<libc::c_int> {
    let now = Instant::now();
    if now >= deadline {
        return None;
    }
    let step = (deadline - now).min(CLIPBOARD_CMD_POLL_INTERVAL);
    let ms = step.as_millis().max(1).min(libc::c_int::MAX as u128);
    Some(ms as libc::c_int)
}

fn poll_fds(fds: &mut [libc::pollfd], timeout_ms: libc::c_int) -> std::io::Result<libc::c_int> {
    // SAFETY: `fds` is a valid mutable slice whose length fits in `nfds_t`, and every `fd` in
    // `fds` is an open pipe descriptor owned by the caller for the duration of this call.
    let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout_ms) };
    if rc < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

fn drain_nonblocking_pipe(pipe: &mut impl Read, buf: &mut Vec<u8>, max_bytes: usize) -> bool {
    let mut chunk = [0u8; PIPE_READ_CHUNK_BYTES];
    loop {
        let remaining = max_bytes.saturating_sub(buf.len());
        if remaining == 0 {
            return true;
        }
        let to_read = remaining.min(chunk.len());
        match pipe.read(&mut chunk[..to_read]) {
            Ok(0) => return true,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() >= max_bytes {
                    return true;
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock => return false,
            Err(_) => return true,
        }
    }
}

fn publish_uri_list_with_command(
    program: &str,
    args: &[&str],
    uri_list: &str,
    timeout: Duration,
) -> Result<(), String> {
    if uri_list.len() > MAX_CLIPBOARD_URI_LIST_BYTES {
        return Err(format!(
            "clipboard text/uri-list exceeds {MAX_CLIPBOARD_URI_LIST_BYTES} byte limit"
        ));
    }

    let deadline = Instant::now() + timeout;
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        // Direct stdout/stderr to /dev/null so a forked selection owner never hangs open pipes.
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| map_spawn_error(program, &e))?;

    let mut stdin = child.stdin.take();
    if let Some(ref s) = stdin
        && let Err(e) = set_nonblocking(s.as_raw_fd())
    {
        drop(stdin.take());
        kill_and_reap(&mut child);
        return Err(format!("failed configuring stdin pipe for {program}: {e}"));
    }

    let payload = uri_list.as_bytes();
    let mut written = 0usize;
    let mut exit_status = None;

    loop {
        if stdin.is_some() && written >= payload.len() {
            drop(stdin.take());
        }

        if exit_status.is_none() {
            match child.try_wait() {
                Ok(Some(status)) => exit_status = Some(status),
                Ok(None) => {}
                Err(e) => {
                    drop(stdin.take());
                    kill_and_reap(&mut child);
                    return Err(format!("failed waiting on {program}: {e}"));
                }
            }
        }

        if stdin.is_none()
            && let Some(status) = exit_status
        {
            if !status.success() {
                return Err(format!("{program} exited with {status}"));
            }
            return Ok(());
        }

        let Some(timeout_ms) = remaining_poll_timeout_ms(deadline) else {
            drop(stdin.take());
            if exit_status.is_none() {
                kill_and_reap(&mut child);
            }
            return Err(format!(
                "{program} timed out after {}ms",
                timeout.as_millis()
            ));
        };

        if let Some(ref mut s) = stdin {
            let mut pfd = [libc::pollfd {
                fd: s.as_raw_fd(),
                events: libc::POLLOUT,
                revents: 0,
            }];
            match poll_fds(&mut pfd, timeout_ms) {
                Ok(0) => continue,
                Ok(_) => {
                    if pfd[0].revents & (libc::POLLOUT | libc::POLLERR | libc::POLLHUP) == 0 {
                        continue;
                    }
                    loop {
                        match s.write(&payload[written..]) {
                            Ok(0) => {
                                drop(stdin.take());
                                if exit_status.is_none() {
                                    kill_and_reap(&mut child);
                                }
                                return Err(format!(
                                    "failed writing URI list to {program}: write returned 0 bytes"
                                ));
                            }
                            Ok(n) => {
                                written += n;
                                if written >= payload.len() {
                                    drop(stdin.take());
                                    break;
                                }
                            }
                            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                            Err(e) => {
                                drop(stdin.take());
                                if exit_status.is_none() {
                                    kill_and_reap(&mut child);
                                }
                                return Err(format!("failed writing URI list to {program}: {e}"));
                            }
                        }
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => {
                    drop(stdin.take());
                    if exit_status.is_none() {
                        kill_and_reap(&mut child);
                    }
                    return Err(format!("failed polling stdin pipe for {program}: {e}"));
                }
            }
        } else {
            let wait_step = (deadline.saturating_duration_since(Instant::now()))
                .min(CLIPBOARD_CMD_POLL_INTERVAL);
            thread::sleep(wait_step);
        }
    }
}

fn read_uri_list_with_command(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<Vec<PathBuf>, String> {
    let deadline = Instant::now() + timeout;
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| map_spawn_error(program, &e))?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    if let Some(ref p) = stdout_pipe
        && let Err(e) = set_nonblocking(p.as_raw_fd())
    {
        drop(stdout_pipe.take());
        drop(stderr_pipe.take());
        kill_and_reap(&mut child);
        return Err(format!("failed configuring stdout pipe for {program}: {e}"));
    }
    if let Some(ref p) = stderr_pipe
        && let Err(e) = set_nonblocking(p.as_raw_fd())
    {
        drop(stdout_pipe.take());
        drop(stderr_pipe.take());
        kill_and_reap(&mut child);
        return Err(format!("failed configuring stderr pipe for {program}: {e}"));
    }

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_status = None;
    let stdout_cap = MAX_CLIPBOARD_URI_LIST_BYTES + 1;
    let stderr_cap = MAX_STDERR_BYTES as usize;

    loop {
        if exit_status.is_none() {
            match child.try_wait() {
                Ok(Some(status)) => exit_status = Some(status),
                Ok(None) => {}
                Err(e) => {
                    drop(stdout_pipe.take());
                    drop(stderr_pipe.take());
                    kill_and_reap(&mut child);
                    return Err(format!("failed waiting on {program}: {e}"));
                }
            }
        }

        if stdout_pipe.is_none()
            && stderr_pipe.is_none()
            && let Some(status) = exit_status
        {
            if !status.success() {
                let detail = String::from_utf8_lossy(&stderr).trim().to_string();
                return if detail.is_empty() {
                    Err(format!("{program} exited with {status}"))
                } else {
                    Err(format!("{program} failed ({status}): {detail}"))
                };
            }
            if stdout.len() > MAX_CLIPBOARD_URI_LIST_BYTES {
                return Err(format!(
                    "clipboard text/uri-list exceeds {MAX_CLIPBOARD_URI_LIST_BYTES} byte limit"
                ));
            }
            let text = String::from_utf8(stdout)
                .map_err(|e| format!("clipboard text/uri-list is not valid UTF-8: {e}"))?;
            return Ok(decode_uri_list(&text));
        }

        let Some(timeout_ms) = remaining_poll_timeout_ms(deadline) else {
            drop(stdout_pipe.take());
            drop(stderr_pipe.take());
            if exit_status.is_none() {
                kill_and_reap(&mut child);
            }
            return Err(format!(
                "{program} timed out after {}ms",
                timeout.as_millis()
            ));
        };

        let mut fds = [libc::pollfd {
            fd: -1,
            events: 0,
            revents: 0,
        }; 2];
        let mut nfds = 0usize;
        let mut stdout_idx = None;
        let mut stderr_idx = None;
        if let Some(ref p) = stdout_pipe {
            fds[nfds] = libc::pollfd {
                fd: p.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            stdout_idx = Some(nfds);
            nfds += 1;
        }
        if let Some(ref p) = stderr_pipe {
            fds[nfds] = libc::pollfd {
                fd: p.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            stderr_idx = Some(nfds);
            nfds += 1;
        }

        if nfds == 0 {
            let wait_step = (deadline.saturating_duration_since(Instant::now()))
                .min(CLIPBOARD_CMD_POLL_INTERVAL);
            thread::sleep(wait_step);
            continue;
        }

        match poll_fds(&mut fds[..nfds], timeout_ms) {
            Ok(0) => continue,
            Ok(_) => {
                if let Some(idx) = stdout_idx
                    && fds[idx].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0
                    && let Some(ref mut p) = stdout_pipe
                    && drain_nonblocking_pipe(p, &mut stdout, stdout_cap)
                {
                    drop(stdout_pipe.take());
                }
                if let Some(idx) = stderr_idx
                    && fds[idx].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0
                    && let Some(ref mut p) = stderr_pipe
                    && drain_nonblocking_pipe(p, &mut stderr, stderr_cap)
                {
                    drop(stderr_pipe.take());
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => {
                drop(stdout_pipe.take());
                drop(stderr_pipe.take());
                if exit_status.is_none() {
                    kill_and_reap(&mut child);
                }
                return Err(format!("failed polling pipes for {program}: {e}"));
            }
        }
    }
}

fn kill_and_reap(child: &mut Child) {
    let _ = child.kill();
    let reap_deadline = Instant::now() + CHILD_REAP_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => return,
            Ok(None) if Instant::now() >= reap_deadline => return,
            Ok(None) => thread::sleep(CHILD_REAP_POLL_INTERVAL),
        }
    }
}

fn map_spawn_error(program: &str, err: &std::io::Error) -> String {
    if err.kind() == ErrorKind::NotFound {
        format!("clipboard helper `{program}` not found in PATH")
    } else {
        format!("failed to spawn `{program}`: {err}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_uri_list_escapes_reserved_and_unicode_bytes_with_crlf() {
        let paths = vec![
            PathBuf::from("/tmp/my file.txt"),
            PathBuf::from("/tmp/100%20done#frag?query=1"),
            PathBuf::from("/tmp/café.txt"),
            PathBuf::from("/tmp/safe-AZ_az.09~dir/file"),
        ];
        let encoded = encode_uri_list(&paths).expect("encode valid absolute paths");
        assert_eq!(
            encoded,
            concat!(
                "file:///tmp/my%20file.txt\r\n",
                "file:///tmp/100%2520done%23frag%3Fquery%3D1\r\n",
                "file:///tmp/caf%C3%A9.txt\r\n",
                "file:///tmp/safe-AZ_az.09~dir/file\r\n",
            )
        );
        assert_eq!(decode_uri_list(&encoded), paths);
    }

    #[test]
    fn encode_uri_list_rejects_invalid_inputs() {
        assert!(encode_uri_list(&[]).is_err());
        assert!(encode_uri_list(&[PathBuf::from("")]).is_err());
        assert!(encode_uri_list(&[PathBuf::from("relative/file.txt")]).is_err());
        let nul_path = PathBuf::from(OsString::from_vec(b"/tmp/bad\0name".to_vec()));
        assert!(encode_uri_list(&[nul_path]).is_err());
    }

    #[test]
    fn decode_uri_list_skips_comments_blanks_and_rejects_unsafe_uris() {
        let raw = concat!(
            "# comment line\r\n",
            "\r\n",
            "   \n",
            "file:///tmp/alpha%20beta.txt\r\n",
            "file://localhost/tmp/local%23file%3F.txt\n",
            "FILE://LOCALHOST/tmp/caf%C3%A9.txt\r\n",
            "file://evil.host/etc/passwd\r\n",
            "file://evil.host:8080/etc/passwd\r\n",
            "file://localhostfoo/etc/passwd\r\n",
            "https://example.com/tmp/remote.txt\r\n",
            "file:///tmp/nul%00byte.txt\r\n",
            "file:///tmp/bad%ZZescape.txt\r\n",
            "file:///tmp/truncated%2\r\n",
            "file:///tmp/invalid%FFutf8.txt\r\n",
            "file:///tmp/ok%2520literal.txt\r\n",
        );
        assert_eq!(
            decode_uri_list(raw),
            vec![
                PathBuf::from("/tmp/alpha beta.txt"),
                PathBuf::from("/tmp/local#file?.txt"),
                PathBuf::from("/tmp/café.txt"),
                PathBuf::from(OsString::from_vec(b"/tmp/invalid\xffutf8.txt".to_vec())),
                PathBuf::from("/tmp/ok%20literal.txt"),
            ]
        );
    }

    #[test]
    fn non_utf8_unix_path_round_trips_identically() {
        let non_utf8 = PathBuf::from(OsString::from_vec(b"/tmp/bad-\xff-name.bin".to_vec()));
        let encoded = encode_uri_list(std::slice::from_ref(&non_utf8)).expect("encode non-UTF-8");
        assert_eq!(encoded, "file:///tmp/bad-%FF-name.bin\r\n");
        let decoded = decode_uri_list(&encoded);
        assert_eq!(decoded, vec![non_utf8]);
    }

    #[test]
    fn publish_file_uris_rejects_empty_and_missing_paths() {
        assert!(publish_file_uris_to_clipboard(&[]).is_err());
        let missing = PathBuf::from("/tmp/definitely-does-not-exist-plugged-in-t21-check");
        assert!(publish_file_uris_to_clipboard(&[missing]).is_err());
        let nul_path = PathBuf::from(OsString::from_vec(b"/tmp/bad\0path".to_vec()));
        assert!(publish_file_uris_to_clipboard(&[nul_path]).is_err());
    }

    #[test]
    fn command_helpers_do_not_hang_on_forked_owner_and_enforce_timeout() {
        let start = Instant::now();
        publish_uri_list_with_command(
            "sh",
            &["-c", "cat >/dev/null; sleep 2 &"],
            "file:///tmp/a\r\n",
            Duration::from_millis(500),
        )
        .expect("forked background child with nulled stdio must not hang");
        assert!(
            start.elapsed() < Duration::from_millis(450),
            "publish helper waited unexpectedly: {:?}",
            start.elapsed()
        );

        let err = publish_uri_list_with_command(
            "sh",
            &["-c", "sleep 5"],
            "file:///tmp/a\r\n",
            Duration::from_millis(100),
        )
        .unwrap_err();
        assert!(err.contains("timed out"), "unexpected error: {err}");

        let got = read_uri_list_with_command(
            "sh",
            &[
                "-c",
                "printf '# hdr\\r\\nfile:///tmp/caf%%C3%%A9.txt\\r\\n'",
            ],
            Duration::from_secs(1),
        )
        .expect("read helper decodes stdout");
        assert_eq!(got, vec![PathBuf::from("/tmp/café.txt")]);

        let err = read_uri_list_with_command(
            "sh",
            &["-c", "echo 'no selection' >&2; exit 1"],
            Duration::from_secs(1),
        )
        .unwrap_err();
        assert!(err.contains("no selection"), "unexpected error: {err}");
    }

    #[test]
    fn publish_helper_caps_payload_and_times_out_on_blocked_stdin_pipe() {
        let oversized = format!(
            "file:///tmp/{}\r\n",
            "a".repeat(MAX_CLIPBOARD_URI_LIST_BYTES)
        );
        let err = publish_uri_list_with_command(
            "sh",
            &["-c", "exit 0"],
            &oversized,
            Duration::from_secs(1),
        )
        .unwrap_err();
        assert!(err.contains("byte limit"), "unexpected error: {err}");

        // Exceed typical Linux 64 KiB pipe buffer so write_all blocks on a non-reading child.
        let large_payload = format!("file:///tmp/{}\r\n", "b".repeat(300 * 1024));
        let start = Instant::now();
        let err = publish_uri_list_with_command(
            "sh",
            &["-c", "sleep 10"],
            &large_payload,
            Duration::from_millis(200),
        )
        .unwrap_err();
        assert!(err.contains("timed out"), "unexpected error: {err}");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "blocked stdin write exceeded deadline: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn read_helper_times_out_when_grandchild_holds_stdout_open() {
        let start = Instant::now();
        let err = read_uri_list_with_command(
            "sh",
            &["-c", "printf 'file:///tmp/a\\r\\n'; sleep 10 &"],
            Duration::from_millis(200),
        )
        .unwrap_err();
        assert!(err.contains("timed out"), "unexpected error: {err}");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "inherited stdout grandchild stalled reader past deadline: {:?}",
            start.elapsed()
        );
    }
}
