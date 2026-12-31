//! Canonical RFC 2483 `text/uri-list` / RFC 3986 codec for local `file://` URIs.
//!
//! Handles raw Unix path bytes, percent-encoding/decoding, local-host authority checks
//! (`file:///` and `file://localhost/`), and strict NUL-byte rejection.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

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
        out.push_str(&encode_file_uri_bytes(bytes));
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

/// First local `file://` path in an RFC 2483 `text/uri-list` (comments skipped), converted to
/// UTF-8 for the clipboard provider.
pub(crate) fn first_local_file(list: &str) -> Option<PathBuf> {
    list.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .find_map(|l| {
            let decoded = parse_local_file_uri_bytes(l)?;
            String::from_utf8(decoded).ok().map(PathBuf::from)
        })
}

/// `file://` URI for an absolute local path (RFC 8089), percent-encoding non-unreserved bytes.
///
/// Clipboard staging paths are encoded from their lossy UTF-8 representation, matching the
/// previous clipboard provider behaviour.
pub(crate) fn file_uri(path: &Path) -> String {
    encode_file_uri_bytes(path.to_string_lossy().as_bytes())
}

fn encode_file_uri_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() + 8);
    out.push_str("file://");
    for &b in bytes {
        if is_unreserved_or_slash(b) {
            out.push(b as char);
        } else {
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

#[inline]
fn is_unreserved_or_slash(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/')
}

fn parse_local_file_uri(uri: &str) -> Option<PathBuf> {
    parse_local_file_uri_bytes(uri).map(|bytes| PathBuf::from(OsString::from_vec(bytes)))
}

fn parse_local_file_uri_bytes(uri: &str) -> Option<Vec<u8>> {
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
    decoded.starts_with(b"/").then_some(decoded)
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &s[prefix.len()..])
}

/// Percent-decode `input` to raw bytes, rejecting malformed escapes and embedded NUL bytes.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_escapes_reserved_and_unicode_bytes_with_crlf() {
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
    fn decode_skips_comments_blanks_and_rejects_unsafe_uris() {
        let raw = concat!(
            "# comment line\r\n",
            "\r\n",
            "   \n",
            "file:///tmp/alpha%20beta.txt\r\n",
            "file://localhost/tmp/local%23file%3F.txt\n",
            "FILE://LOCALHOST/tmp/caf%C3%A9.txt\r\n",
            "file://remotehost/tmp/nope.txt\r\n",
            "file://evil.host/etc/passwd\r\n",
            "file://evil.host:8080/etc/passwd\r\n",
            "file://localhostfoo/etc/passwd\r\n",
            "https://example.com/tmp/remote.txt\r\n",
            "file:///tmp/nul%00byte.txt\r\n",
            "file:///tmp/bad%ZZescape.txt\r\n",
            "file:///tmp/truncated%2\r\n",
            "file:///tmp/ok%2520literal.txt\r\n",
        );
        assert_eq!(
            decode_uri_list(raw),
            vec![
                PathBuf::from("/tmp/alpha beta.txt"),
                PathBuf::from("/tmp/local#file?.txt"),
                PathBuf::from("/tmp/café.txt"),
                PathBuf::from("/tmp/ok%20literal.txt"),
            ]
        );
    }

    #[test]
    fn rejects_nul_bytes_on_encode_and_decode() {
        let nul_path = PathBuf::from(OsString::from_vec(b"/tmp/bad\0name".to_vec()));
        assert!(encode_uri_list(&[nul_path]).is_err());
        assert!(decode_uri_list("file:///tmp/bad%00name").is_empty());
        assert!(first_local_file("file:///tmp/bad%00name").is_none());
    }

    #[test]
    fn non_utf8_unix_path_round_trips_and_clipboard_rejects_it() {
        let non_utf8 = PathBuf::from(OsString::from_vec(b"/tmp/bad-\xff-name.bin".to_vec()));
        let encoded = encode_uri_list(std::slice::from_ref(&non_utf8)).expect("encode non-UTF-8");
        assert_eq!(encoded, "file:///tmp/bad-%FF-name.bin\r\n");
        assert_eq!(decode_uri_list(&encoded), vec![non_utf8]);
        assert!(first_local_file(&encoded).is_none());
    }

    #[test]
    fn clipboard_file_uri_round_trips_and_skips_comments() {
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
}
