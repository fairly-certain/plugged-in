//! A metadata-only consumer on a second portal connection to the same source.
//! Never duplicate the video socket: two independent clients cannot share its byte stream.
use std::os::fd::OwnedFd;
use std::sync::Arc;
#[cfg(pipewire_cursor)]
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;

use crate::HostCursorSampler;
#[cfg(pipewire_cursor)]
use plugged_in_protocol::HostCursorSample;

#[cfg(pipewire_cursor)]
#[derive(Default)]
struct Latest(Mutex<Option<HostCursorSample>>);

#[cfg(pipewire_cursor)]
impl HostCursorSampler for Latest {
    fn sample(&self, _: Option<u32>) -> Option<HostCursorSample> {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

pub(super) struct Observer {
    pub(super) sampler: Arc<dyn HostCursorSampler>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Drop for Observer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Observer {
    pub(super) fn failed(&self) -> bool {
        self.worker.as_ref().is_none_or(JoinHandle::is_finished)
    }

    #[cfg(not(pipewire_cursor))]
    pub(super) fn start(_: OwnedFd, _: u32, _: Option<&AtomicBool>) -> Option<Self> {
        None
    }
}

#[cfg_attr(not(pipewire_cursor), allow(dead_code))]
mod xcursor {
    use std::collections::{HashMap, HashSet, VecDeque};
    use std::io::Read;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use plugged_in_protocol::CursorShape;

    pub(super) const MAX_CURSOR_DIM: u32 = 512;
    pub(super) const MAX_XCURSOR_FILE_BYTES: usize = 4 * 1024 * 1024;
    pub(super) const MAX_XCURSOR_IMAGES: usize = 64;
    const MAX_XCURSOR_TOC_ENTRIES: usize = 256;
    const MAX_THEMES: usize = 8;
    const MAX_CONFIG_FILE_BYTES: usize = 64 * 1024;

    const XCURSOR_MAGIC: &[u8; 4] = b"Xcur";
    const XCURSOR_HEADER_LEN: usize = 16;
    const XCURSOR_TOC_ENTRY_LEN: usize = 12;
    const XCURSOR_IMAGE_TYPE: u32 = 0xfffd_0002;
    const XCURSOR_IMAGE_HEADER_LEN: usize = 36;

    const FNV1A_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV1A_PRIME: u64 = 0x0000_0100_0000_01b3;
    const GSETTINGS_TIMEOUT: Duration = Duration::from_millis(150);

    const SHAPE_CURSOR_NAMES: &[(CursorShape, &[&str])] = &[
        (CursorShape::Arrow, &["default", "left_ptr", "arrow"]),
        (CursorShape::IBeam, &["text", "xterm", "ibeam"]),
        (CursorShape::PointingHand, &["pointer", "hand2", "hand1"]),
        (CursorShape::OpenHand, &["grab", "openhand"]),
        (
            CursorShape::ClosedHand,
            &["grabbing", "closedhand", "dnd-none"],
        ),
        (CursorShape::Crosshair, &["crosshair", "tcross", "cross"]),
        (
            CursorShape::ResizeLeftRight,
            &[
                "ew-resize",
                "col-resize",
                "sb_h_double_arrow",
                "size_hor",
                "e-resize",
                "w-resize",
            ],
        ),
        (
            CursorShape::ResizeUpDown,
            &[
                "ns-resize",
                "row-resize",
                "sb_v_double_arrow",
                "size_ver",
                "n-resize",
                "s-resize",
            ],
        ),
        (
            CursorShape::ResizeDiagonalNwSe,
            &[
                "nwse-resize",
                "bd_double_arrow",
                "size_fdiag",
                "nw-resize",
                "se-resize",
            ],
        ),
        (
            CursorShape::ResizeDiagonalNeSw,
            &[
                "nesw-resize",
                "fd_double_arrow",
                "size_bdiag",
                "ne-resize",
                "sw-resize",
            ],
        ),
        (
            CursorShape::NotAllowed,
            &["not-allowed", "crossed_circle", "no-drop"],
        ),
        (
            CursorShape::Wait,
            &["wait", "watch", "left_ptr_watch", "progress"],
        ),
        (CursorShape::Copy, &["copy", "dnd-copy"]),
        (CursorShape::Alias, &["alias", "dnd-link", "link"]),
        (CursorShape::ContextMenu, &["context-menu"]),
    ];

    fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
        let end = offset.checked_add(4)?;
        let slice = bytes.get(offset..end)?;
        Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    #[inline]
    fn fnv1a_bytes(mut h: u64, bytes: &[u8]) -> u64 {
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(FNV1A_PRIME);
        }
        h
    }

    /// Computes the canonical 64-bit FNV-1a hash matching `pi_cursor_hash_bitmap` in `cursor.c`.
    /// Pixels must be tightly packed little-endian ARGB8888 (`[B, G, R, A]` in memory).
    pub(super) fn hash_argb8888_le_bitmap(
        width: u32,
        height: u32,
        hotspot_x: i32,
        hotspot_y: i32,
        pixels: &[u8],
    ) -> Option<u64> {
        if width == 0 || height == 0 || width > MAX_CURSOR_DIM || height > MAX_CURSOR_DIM {
            return None;
        }
        let expected_len = (width as usize)
            .checked_mul(height as usize)?
            .checked_mul(4)?;
        let body = pixels.get(..expected_len)?;

        let mut h = FNV1A_OFFSET;
        h = fnv1a_bytes(h, &width.to_le_bytes());
        h = fnv1a_bytes(h, &height.to_le_bytes());
        h = fnv1a_bytes(h, &hotspot_x.to_le_bytes());
        h = fnv1a_bytes(h, &hotspot_y.to_le_bytes());
        for &px in body.as_chunks::<4>().0 {
            let normalized = if px[3] == 0 { [0u8; 4] } else { px };
            h = fnv1a_bytes(h, &normalized);
        }
        Some(h)
    }

    /// Parses an Xcursor binary buffer and returns the canonical bitmap hash of every valid
    /// image chunk (up to [`MAX_XCURSOR_IMAGES`]). Malformed or truncated data is ignored.
    pub(super) fn parse_xcursor_hashes(data: &[u8]) -> Vec<u64> {
        if data.len() < XCURSOR_HEADER_LEN || data.len() > MAX_XCURSOR_FILE_BYTES {
            return Vec::new();
        }
        if data.get(0..4) != Some(XCURSOR_MAGIC.as_slice()) {
            return Vec::new();
        }
        let Some(header_size) = read_u32_le(data, 4).map(|v| v as usize) else {
            return Vec::new();
        };
        if header_size < XCURSOR_HEADER_LEN || header_size > data.len() {
            return Vec::new();
        }
        let Some(ntoc) = read_u32_le(data, 12).map(|v| v as usize) else {
            return Vec::new();
        };

        let mut hashes = Vec::new();
        for i in 0..ntoc.min(MAX_XCURSOR_TOC_ENTRIES) {
            if hashes.len() >= MAX_XCURSOR_IMAGES {
                break;
            }
            let Some(toc_off) = i
                .checked_mul(XCURSOR_TOC_ENTRY_LEN)
                .and_then(|rel| header_size.checked_add(rel))
            else {
                break;
            };
            let Some(toc_end) = toc_off.checked_add(XCURSOR_TOC_ENTRY_LEN) else {
                break;
            };
            if toc_end > data.len() {
                break;
            }
            if read_u32_le(data, toc_off) != Some(XCURSOR_IMAGE_TYPE) {
                continue;
            }
            let Some(pos) = read_u32_le(data, toc_off + 8).map(|v| v as usize) else {
                continue;
            };
            let Some(chunk_header_size) = read_u32_le(data, pos).map(|v| v as usize) else {
                continue;
            };
            if chunk_header_size < XCURSOR_IMAGE_HEADER_LEN {
                continue;
            }
            if read_u32_le(data, pos + 4) != Some(XCURSOR_IMAGE_TYPE) {
                continue;
            }
            let (Some(width), Some(height), Some(xhot), Some(yhot)) = (
                read_u32_le(data, pos + 16),
                read_u32_le(data, pos + 20),
                read_u32_le(data, pos + 24),
                read_u32_le(data, pos + 28),
            ) else {
                continue;
            };
            if width == 0 || height == 0 || width > MAX_CURSOR_DIM || height > MAX_CURSOR_DIM {
                continue;
            }
            let Some(pixels_start) = pos.checked_add(chunk_header_size) else {
                continue;
            };
            let Some(pixel_bytes) = (width as usize)
                .checked_mul(height as usize)
                .and_then(|px| px.checked_mul(4))
            else {
                continue;
            };
            let Some(pixels_end) = pixels_start.checked_add(pixel_bytes) else {
                continue;
            };
            let Some(pixels) = data.get(pixels_start..pixels_end) else {
                continue;
            };
            if let Some(hash) =
                hash_argb8888_le_bitmap(width, height, xhot as i32, yhot as i32, pixels)
            {
                hashes.push(hash);
            }
        }
        hashes
    }

    fn read_bounded_file(path: &Path, max_bytes: usize) -> Option<Vec<u8>> {
        let file = std::fs::File::open(path).ok()?;
        let meta = file.metadata().ok()?;
        if !meta.is_file() || meta.len() > max_bytes as u64 {
            return None;
        }
        let mut buf = Vec::with_capacity(meta.len().min(64 * 1024) as usize);
        let mut limited = file.take((max_bytes as u64).saturating_add(1));
        limited.read_to_end(&mut buf).ok()?;
        if buf.len() > max_bytes {
            return None;
        }
        Some(buf)
    }

    fn parse_theme_value(raw: &str) -> Option<String> {
        let trimmed = raw.trim().trim_matches(['\'', '"']).trim();
        if trimmed.is_empty() || trimmed.contains('/') || trimmed == "." || trimmed == ".." {
            None
        } else {
            Some(trimmed.to_owned())
        }
    }

    fn parse_ini_value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
        let rest = line.trim().strip_prefix(key)?.trim_start();
        let value = rest.strip_prefix('=')?.trim();
        Some(value)
    }

    fn read_theme_inherits(index_theme_path: &Path) -> Vec<String> {
        let Some(bytes) = read_bounded_file(index_theme_path, MAX_CONFIG_FILE_BYTES) else {
            return Vec::new();
        };
        let Ok(text) = std::str::from_utf8(&bytes) else {
            return Vec::new();
        };
        let mut inherited = Vec::new();
        for line in text.lines() {
            if let Some(raw) = parse_ini_value(line, "Inherits") {
                for part in raw.split([',', ';']) {
                    if let Some(theme) = parse_theme_value(part) {
                        inherited.push(theme);
                    }
                }
            }
        }
        inherited
    }

    fn read_gtk_cursor_theme(home: &Path) -> Option<String> {
        for rel in [
            ".config/gtk-4.0/settings.ini",
            ".config/gtk-3.0/settings.ini",
        ] {
            let path = home.join(rel);
            let Some(bytes) = read_bounded_file(&path, MAX_CONFIG_FILE_BYTES) else {
                continue;
            };
            let Ok(text) = std::str::from_utf8(&bytes) else {
                continue;
            };
            for line in text.lines() {
                if let Some(theme) =
                    parse_ini_value(line, "gtk-cursor-theme-name").and_then(parse_theme_value)
                {
                    return Some(theme);
                }
            }
        }
        None
    }

    fn query_gsettings_cursor_theme() -> Option<String> {
        let mut child = Command::new("gsettings")
            .args(["get", "org.gnome.desktop.interface", "cursor-theme"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let deadline = Instant::now() + GSETTINGS_TIMEOUT;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    if !status.success() {
                        return None;
                    }
                    let mut stdout = child.stdout.take()?;
                    let mut buf = Vec::new();
                    let _ = stdout.by_ref().take(256).read_to_end(&mut buf);
                    let raw = std::str::from_utf8(&buf).ok()?;
                    return parse_theme_value(raw);
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return None;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
            }
        }
    }

    fn discover_themes_and_roots() -> (Vec<String>, Vec<PathBuf>) {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let mut roots = Vec::new();
        if let Some(xdg_data) = std::env::var_os("XDG_DATA_HOME")
            && !xdg_data.is_empty()
        {
            roots.push(PathBuf::from(xdg_data).join("icons"));
        }
        if let Some(ref home_dir) = home {
            let local_icons = home_dir.join(".local/share/icons");
            if !roots.contains(&local_icons) {
                roots.push(local_icons);
            }
            roots.push(home_dir.join(".icons"));
        }
        roots.push(PathBuf::from("/usr/share/icons"));
        roots.push(PathBuf::from("/usr/local/share/icons"));

        let mut themes = Vec::new();
        let active = std::env::var("XCURSOR_THEME")
            .ok()
            .and_then(|v| parse_theme_value(&v))
            .or_else(query_gsettings_cursor_theme)
            .or_else(|| home.as_deref().and_then(read_gtk_cursor_theme));
        if let Some(theme) = active {
            themes.push(theme);
        }
        for fallback in ["Adwaita", "default"] {
            if !themes.iter().any(|t| t == fallback) {
                themes.push(fallback.to_owned());
            }
        }
        (themes, roots)
    }

    /// Maps canonical PipeWire cursor bitmap hashes to built-in [`CursorShape`] values using
    /// installed Linux Xcursor themes.
    #[derive(Debug, Default)]
    pub(super) struct XcursorClassifier {
        shapes: HashMap<u64, CursorShape>,
        last_lookup: Option<(u32, u64, CursorShape)>,
    }

    impl XcursorClassifier {
        pub(super) fn load_system() -> Self {
            let (themes, roots) = discover_themes_and_roots();
            Self::load_from_roots(&themes, &roots)
        }

        pub(super) fn load_from_roots(themes: &[String], roots: &[PathBuf]) -> Self {
            let mut classifier = Self::default();
            let mut queue = VecDeque::new();
            let mut seen_themes = HashSet::new();
            for theme in themes {
                if seen_themes.len() >= MAX_THEMES {
                    break;
                }
                if seen_themes.insert(theme.clone()) {
                    queue.push_back(theme.clone());
                }
            }

            let mut visited_files = HashSet::new();
            while let Some(theme) = queue.pop_front() {
                for root in roots {
                    let theme_dir = root.join(&theme);
                    let cursors_dir = theme_dir.join("cursors");
                    if cursors_dir.is_dir() {
                        classifier.load_cursors_dir(&cursors_dir, &mut visited_files);
                    }
                    let index_path = theme_dir.join("index.theme");
                    for inherited in read_theme_inherits(&index_path).into_iter().rev() {
                        if seen_themes.len() < MAX_THEMES && seen_themes.insert(inherited.clone()) {
                            queue.push_front(inherited);
                        }
                    }
                }
            }
            classifier
        }

        fn load_cursors_dir(&mut self, cursors_dir: &Path, visited: &mut HashSet<PathBuf>) {
            for &(shape, names) in SHAPE_CURSOR_NAMES {
                for &name in names {
                    let path = cursors_dir.join(name);
                    let Ok(canonical) = std::fs::canonicalize(&path) else {
                        continue;
                    };
                    if !visited.insert(canonical.clone()) {
                        continue;
                    }
                    let Some(bytes) = read_bounded_file(&canonical, MAX_XCURSOR_FILE_BYTES) else {
                        continue;
                    };
                    self.insert_xcursor_bytes(shape, &bytes);
                }
            }
        }

        pub(super) fn insert_xcursor_bytes(&mut self, shape: CursorShape, bytes: &[u8]) -> usize {
            let hashes = parse_xcursor_hashes(bytes);
            let count = hashes.len();
            for hash in hashes {
                self.shapes.entry(hash).or_insert(shape);
            }
            count
        }

        pub(super) fn classify(&self, bitmap_hash: u64) -> CursorShape {
            if bitmap_hash == 0 {
                return CursorShape::Arrow;
            }
            self.shapes
                .get(&bitmap_hash)
                .copied()
                .unwrap_or(CursorShape::Arrow)
        }

        pub(super) fn classify_cached(
            &mut self,
            bitmap_serial: u32,
            bitmap_hash: u64,
        ) -> CursorShape {
            match self.last_lookup {
                Some((serial, hash, shape)) if serial == bitmap_serial && hash == bitmap_hash => {
                    shape
                }
                _ => {
                    let shape = self.classify(bitmap_hash);
                    self.last_lookup = Some((bitmap_serial, bitmap_hash, shape));
                    shape
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn build_synthetic_xcursor(
            images: &[(u32, u32, u32, u32, Vec<u32>)],
            include_comment: bool,
        ) -> Vec<u8> {
            let mut out = Vec::new();
            let ntoc = images.len() + usize::from(include_comment);
            out.extend_from_slice(XCURSOR_MAGIC);
            out.extend_from_slice(&(XCURSOR_HEADER_LEN as u32).to_le_bytes());
            out.extend_from_slice(&0x0001_0000u32.to_le_bytes());
            out.extend_from_slice(&(ntoc as u32).to_le_bytes());

            let toc_start = out.len();
            out.resize(toc_start + ntoc * XCURSOR_TOC_ENTRY_LEN, 0);

            let mut toc_index = 0usize;
            if include_comment {
                let comment_pos = out.len() as u32;
                let entry_off = toc_start + toc_index * XCURSOR_TOC_ENTRY_LEN;
                out[entry_off..entry_off + 4].copy_from_slice(&0xfffe_0001u32.to_le_bytes());
                out[entry_off + 4..entry_off + 8].copy_from_slice(&1u32.to_le_bytes());
                out[entry_off + 8..entry_off + 12].copy_from_slice(&comment_pos.to_le_bytes());
                toc_index += 1;

                let comment = b"synthetic";
                out.extend_from_slice(&20u32.to_le_bytes());
                out.extend_from_slice(&0xfffe_0001u32.to_le_bytes());
                out.extend_from_slice(&1u32.to_le_bytes());
                out.extend_from_slice(&1u32.to_le_bytes());
                out.extend_from_slice(&(comment.len() as u32).to_le_bytes());
                out.extend_from_slice(comment);
            }

            for (width, height, xhot, yhot, pixels) in images {
                let pos = out.len() as u32;
                let entry_off = toc_start + toc_index * XCURSOR_TOC_ENTRY_LEN;
                out[entry_off..entry_off + 4].copy_from_slice(&XCURSOR_IMAGE_TYPE.to_le_bytes());
                out[entry_off + 4..entry_off + 8].copy_from_slice(&width.to_le_bytes());
                out[entry_off + 8..entry_off + 12].copy_from_slice(&pos.to_le_bytes());
                toc_index += 1;

                out.extend_from_slice(&(XCURSOR_IMAGE_HEADER_LEN as u32).to_le_bytes());
                out.extend_from_slice(&XCURSOR_IMAGE_TYPE.to_le_bytes());
                out.extend_from_slice(&width.to_le_bytes());
                out.extend_from_slice(&1u32.to_le_bytes());
                out.extend_from_slice(&width.to_le_bytes());
                out.extend_from_slice(&height.to_le_bytes());
                out.extend_from_slice(&xhot.to_le_bytes());
                out.extend_from_slice(&yhot.to_le_bytes());
                out.extend_from_slice(&50u32.to_le_bytes());
                for &px in pixels {
                    out.extend_from_slice(&px.to_le_bytes());
                }
            }
            out
        }

        fn make_pattern_pixels(size: u32, seed: u32) -> Vec<u32> {
            let count = (size * size) as usize;
            let mut pixels = vec![0x0000_0000u32; count];
            for (i, slot) in pixels.iter_mut().enumerate() {
                if (i as u32).is_multiple_of(3) {
                    let r = ((seed.wrapping_mul(31) + i as u32) & 0xff) << 16;
                    let g = ((seed.wrapping_mul(17) + i as u32) & 0xff) << 8;
                    let b = (seed.wrapping_mul(13) + i as u32) & 0xff;
                    *slot = 0xff00_0000 | r | g | b;
                } else {
                    // Transparent pixel with non-zero RGB garbage that must normalise to 0.
                    *slot = (seed + i as u32) & 0x00ff_ffff;
                }
            }
            pixels
        }

        #[test]
        fn xcursor_parser_extracts_multiple_sizes_and_classifies_shapes() {
            let specs: &[(CursorShape, &str, u32, (u32, u32))] = &[
                (CursorShape::Arrow, "default", 1, (1, 1)),
                (CursorShape::IBeam, "text", 2, (12, 12)),
                (CursorShape::PointingHand, "pointer", 3, (6, 2)),
                (CursorShape::ResizeLeftRight, "ew-resize", 4, (12, 12)),
                (CursorShape::Wait, "wait", 5, (12, 12)),
            ];

            let mut classifier = XcursorClassifier::default();
            let mut expected = Vec::new();
            for &(shape, _name, seed, (hx, hy)) in specs {
                let images: Vec<_> = [24u32, 32, 48]
                    .into_iter()
                    .map(|dim| {
                        let px = make_pattern_pixels(dim, seed * 100 + dim);
                        (dim, dim, hx, hy, px)
                    })
                    .collect();
                let xcur = build_synthetic_xcursor(&images, true);
                let parsed = parse_xcursor_hashes(&xcur);
                assert_eq!(parsed.len(), 3, "expected 24/32/48 images for {shape:?}");
                assert_eq!(classifier.insert_xcursor_bytes(shape, &xcur), 3);
                for hash in parsed {
                    expected.push((hash, shape));
                }
            }

            for (serial, (hash, shape)) in expected.into_iter().enumerate() {
                assert_eq!(classifier.classify(hash), shape);
                assert_eq!(classifier.classify_cached(serial as u32, hash), shape);
                assert_eq!(classifier.classify_cached(serial as u32, hash), shape);
            }
            assert_eq!(classifier.classify(0), CursorShape::Arrow);
            assert_eq!(
                classifier.classify(0xdead_beef_cafe_babe),
                CursorShape::Arrow
            );

            // Verify theme directory loading + index.theme inheritance end-to-end.
            let root = std::env::temp_dir().join(format!(
                "pi-xcursor-test-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos())
            ));
            let child_cursors = root.join("ChildTheme/cursors");
            let parent_cursors = root.join("ParentTheme/cursors");
            std::fs::create_dir_all(&child_cursors).unwrap();
            std::fs::create_dir_all(&parent_cursors).unwrap();
            std::fs::write(
                root.join("ChildTheme/index.theme"),
                "[Icon Theme]\nName=ChildTheme\nInherits=ParentTheme\n",
            )
            .unwrap();

            let ibeam_buf =
                build_synthetic_xcursor(&[(24, 24, 10, 11, make_pattern_pixels(24, 701))], false);
            let wait_buf =
                build_synthetic_xcursor(&[(32, 32, 16, 16, make_pattern_pixels(32, 702))], false);
            std::fs::write(child_cursors.join("text"), &ibeam_buf).unwrap();
            std::fs::write(parent_cursors.join("wait"), &wait_buf).unwrap();

            let loaded = XcursorClassifier::load_from_roots(
                &[String::from("ChildTheme")],
                std::slice::from_ref(&root),
            );
            assert_eq!(
                loaded.classify(parse_xcursor_hashes(&ibeam_buf)[0]),
                CursorShape::IBeam
            );
            assert_eq!(
                loaded.classify(parse_xcursor_hashes(&wait_buf)[0]),
                CursorShape::Wait
            );
            let _ = std::fs::remove_dir_all(&root);
        }

        #[test]
        fn xcursor_normalises_transparent_pixels() {
            let img_a = vec![0x0012_3456, 0xff11_2233, 0x00ab_cdef, 0x8044_5566];
            let img_b = vec![0x0000_0000, 0xff11_2233, 0x00fe_dcba, 0x8044_5566];
            let img_c = vec![0x0100_0000, 0xff11_2233, 0x0000_0000, 0x8044_5566];

            let buf_a = build_synthetic_xcursor(&[(2, 2, 1, 0, img_a)], false);
            let buf_b = build_synthetic_xcursor(&[(2, 2, 1, 0, img_b)], false);
            let buf_c = build_synthetic_xcursor(&[(2, 2, 1, 0, img_c)], false);

            let ha = parse_xcursor_hashes(&buf_a);
            let hb = parse_xcursor_hashes(&buf_b);
            let hc = parse_xcursor_hashes(&buf_c);
            assert_eq!(ha.len(), 1);
            assert_eq!(ha, hb);
            assert_ne!(ha, hc);
        }

        #[test]
        fn xcursor_handles_corrupt_and_truncated_buffers_without_panicking() {
            // Empty & bad magic.
            assert!(parse_xcursor_hashes(&[]).is_empty());
            assert!(parse_xcursor_hashes(b"NotXcur000000000").is_empty());

            // Valid buffer truncated at every byte boundary must never panic.
            let valid = build_synthetic_xcursor(&[(4, 4, 2, 2, make_pattern_pixels(4, 99))], true);
            assert_eq!(parse_xcursor_hashes(&valid).len(), 1);
            for len in 0..valid.len() {
                let hashes = parse_xcursor_hashes(&valid[..len]);
                assert!(
                    hashes.is_empty(),
                    "truncated buffer len={len} should reject"
                );
            }

            // Malicious ntoc = u32::MAX and header_size < 16.
            let mut huge_ntoc = Vec::new();
            huge_ntoc.extend_from_slice(XCURSOR_MAGIC);
            huge_ntoc.extend_from_slice(&16u32.to_le_bytes());
            huge_ntoc.extend_from_slice(&0x0001_0000u32.to_le_bytes());
            huge_ntoc.extend_from_slice(&u32::MAX.to_le_bytes());
            assert!(parse_xcursor_hashes(&huge_ntoc).is_empty());

            let mut tiny_header = huge_ntoc.clone();
            tiny_header[4..8].copy_from_slice(&8u32.to_le_bytes());
            assert!(parse_xcursor_hashes(&tiny_header).is_empty());

            // Oversized image dimensions (> 512) and u32::MAX overflow attempt.
            let mut bad_dims = valid.clone();
            // Find the image chunk (located after header + 2 TOC entries + comment chunk).
            let pos = read_u32_le(&bad_dims, 16 + 12 + 8).unwrap() as usize;
            bad_dims[pos + 16..pos + 20].copy_from_slice(&(MAX_CURSOR_DIM + 1).to_le_bytes());
            assert!(parse_xcursor_hashes(&bad_dims).is_empty());

            bad_dims[pos + 16..pos + 20].copy_from_slice(&u32::MAX.to_le_bytes());
            bad_dims[pos + 20..pos + 24].copy_from_slice(&u32::MAX.to_le_bytes());
            assert!(parse_xcursor_hashes(&bad_dims).is_empty());

            // Invalid chunk_header_size < 36.
            let mut bad_chunk_hdr = valid;
            bad_chunk_hdr[pos..pos + 4].copy_from_slice(&16u32.to_le_bytes());
            assert!(parse_xcursor_hashes(&bad_chunk_hdr).is_empty());
        }
    }
}

#[cfg(pipewire_cursor)]
mod native {
    use super::*;
    use plugged_in_protocol::{CursorOwner, CursorShape};
    use std::ffi::c_void;
    use std::os::fd::IntoRawFd;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    #[derive(Default)]
    #[repr(C)]
    struct Sample {
        width: u32,
        height: u32,
        id: u32,
        x: i32,
        y: i32,
        hotspot_x: i32,
        hotspot_y: i32,
        visible: u32,
        bitmap_hash: u64,
        bitmap_serial: u32,
    }

    impl Sample {
        fn normalised(&self, classifier: &mut xcursor::XcursorClassifier) -> HostCursorSample {
            // SPA coordinates are in the negotiated raw stream's pixel grid.
            // Portal sizes may instead be logical or the encoder may downscale.
            let visible = self.visible != 0
                && self.id != 0
                && (self.x as u32) < self.width
                && (self.y as u32) < self.height;
            let shape = if visible {
                classifier.classify_cached(self.bitmap_serial, self.bitmap_hash)
            } else {
                CursorShape::Hidden
            };
            // Position already identifies the click point. A compositor bitmap
            // hotspot would offset the viewer's differently sized fallback glyph.
            let (hotspot_x, hotspot_y) = shape.default_hotspot_logical();
            HostCursorSample {
                visible,
                norm_x: (self.x as f32 / self.width.max(1) as f32).clamp(0.0, 1.0),
                norm_y: (self.y as f32 / self.height.max(1) as f32).clamp(0.0, 1.0),
                shape,
                shape_id: shape.as_shape_id(),
                hotspot_x,
                hotspot_y,
                backing_scale: 1.0,
                owner: CursorOwner::PicrOverlay,
            }
        }
    }

    unsafe extern "C" {
        fn pi_cursor_open(fd: i32, node: u32) -> *mut c_void;
        fn pi_cursor_read(handle: *mut c_void, sample: *mut Sample) -> i32;
        fn pi_cursor_destroy(handle: *mut c_void);
    }

    impl Observer {
        pub(in crate::linux) fn start(
            fd: OwnedFd,
            node: u32,
            cancel: Option<&AtomicBool>,
        ) -> Option<Self> {
            let latest = Arc::new(Latest::default());
            let mut observer = Self {
                sampler: latest.clone(),
                stop: Arc::new(AtomicBool::new(false)),
                worker: None,
            };
            let stop = observer.stop.clone();
            let (ready, rx) = mpsc::sync_channel(1);
            observer.worker = Some(
                std::thread::Builder::new()
                    .name("plugged-in-cursor".into())
                    .spawn(move || {
                        // SAFETY: transfer a distinct portal socket, consumed even on error.
                        let handle = unsafe { pi_cursor_open(fd.into_raw_fd(), node) };
                        if handle.is_null() {
                            return;
                        }
                        let mut classifier = xcursor::XcursorClassifier::load_system();
                        let mut first = true;
                        let mut sample = Sample::default();
                        while !stop.load(Ordering::Acquire) {
                            // SAFETY: single owning thread, live handle, matching repr(C) output.
                            match unsafe { pi_cursor_read(handle, &mut sample) } {
                                0 => continue,
                                1 => {
                                    *latest
                                        .0
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                        Some(sample.normalised(&mut classifier));
                                    if first {
                                        first = false;
                                        if ready.send(()).is_err() {
                                            break;
                                        }
                                    }
                                }
                                _ => break,
                            }
                        }
                        // SAFETY: final use of the sole handle on its owning thread.
                        unsafe { pi_cursor_destroy(handle) };
                    })
                    .ok()?,
            );
            // Require a negotiated SPA cursor block before claiming overlay ownership.
            let deadline = Instant::now() + Duration::from_secs(1);
            while Instant::now() < deadline && !cancel.is_some_and(|s| s.load(Ordering::Acquire)) {
                match rx.recv_timeout(Duration::from_millis(20)) {
                    Ok(()) => return Some(observer),
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                }
            }
            None
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        // Stable PipeWire SPA enum spa_video_format values (spa/param/video/raw.h).
        const SPA_VIDEO_FORMAT_RGBX: u32 = 7;
        const SPA_VIDEO_FORMAT_BGRX: u32 = 8;
        const SPA_VIDEO_FORMAT_RGBA: u32 = 11;
        const SPA_VIDEO_FORMAT_BGRA: u32 = 12;
        const SPA_VIDEO_FORMAT_ARGB: u32 = 13;
        const SPA_VIDEO_FORMAT_ABGR: u32 = 14;

        unsafe extern "C" {
            fn pi_cursor_update(sample: *mut Sample, bytes: *const u32, len: u32) -> i32;
        }

        #[test]
        fn cursor_bitmap_changes_and_truncated_updates() {
            fn update(sample: &mut Sample, words: &[u32]) -> (i32, u32, i32, i32) {
                // SAFETY: both buffers are live and len is the input's exact byte length.
                let changed =
                    unsafe { pi_cursor_update(sample, words.as_ptr(), size_of_val(words) as u32) };
                (changed, sample.visible, sample.x, sample.hotspot_x)
            }

            // Native SPA cursor header, bitmap header and a single pixel.
            let mut sample = Sample::default();
            let mut bitmap = [1, 0, 10, 5, 3, 2, 28, SPA_VIDEO_FORMAT_BGRX, 1, 1, 4, 20, 0];
            assert_eq!(update(&mut sample, &bitmap), (1, 1, 10, 3));
            let first_hash = sample.bitmap_hash;
            let first_serial = sample.bitmap_serial;
            assert_ne!(first_hash, 0);
            assert_eq!(first_serial, 1);

            // Position-only update preserves visibility, hotspot, hash and serial.
            assert_eq!(update(&mut sample, &[1, 0, 12, 6, 0, 0, 0]), (1, 1, 12, 3));
            assert_eq!(sample.bitmap_hash, first_hash);
            assert_eq!(sample.bitmap_serial, first_serial);

            // Zero id and truncated headers leave previous sample intact.
            assert_eq!(update(&mut sample, &[0; 7]), (0, 1, 12, 3));
            assert_eq!(update(&mut sample, &bitmap[..8]), (0, 1, 12, 3));
            bitmap[11] = u32::MAX;
            assert_eq!(update(&mut sample, &bitmap), (0, 1, 12, 3));
            assert_eq!(sample.bitmap_hash, first_hash);

            // Empty bitmap offset hides cursor, clears hash, increments serial.
            bitmap[11] = 0;
            assert_eq!(update(&mut sample, &bitmap), (1, 0, 10, 3));
            assert_eq!(sample.bitmap_hash, 0);
            assert_eq!(sample.bitmap_serial, first_serial + 1);
            assert_eq!(update(&mut sample, &[1, 0, 20, 6, 0, 0, 0]), (1, 0, 20, 3));
            assert_eq!(sample.bitmap_hash, 0);
            assert_eq!(sample.bitmap_serial, first_serial + 1);

            // Re-showing updates hotspot, recomputes hash, increments serial.
            bitmap[4] = 6;
            bitmap[11] = 20;
            assert_eq!(update(&mut sample, &bitmap), (1, 1, 10, 6));
            assert_ne!(sample.bitmap_hash, 0);
            assert_ne!(sample.bitmap_hash, first_hash);
            assert_eq!(sample.bitmap_serial, first_serial + 2);

            // Synthetic 2x2 BGRA bitmap with padded stride (12 bytes/row) matches Rust hasher
            // byte-for-byte, and transparent pixels ignore RGB garbage.
            let bgra_pixels: [u8; 16] = [
                0x11, 0x22, 0x33, 0xff, // (0,0) opaque
                0xaa, 0xbb, 0xcc, 0x00, // (1,0) transparent with garbage RGB
                0x44, 0x55, 0x66, 0x80, // (0,1) translucent
                0xde, 0xad, 0xbe, 0x00, // (1,1) transparent with garbage RGB
            ];
            let expected_hash = xcursor::hash_argb8888_le_bitmap(2, 2, 4, 7, &bgra_pixels).unwrap();

            let build_spa = |format: u32, w: u32, h: u32, stride: i32, rows: &[u32]| {
                let mut words = vec![1, 0, 50, 60, 4, 7, 28, format, w, h, stride as u32, 20];
                words.extend_from_slice(rows);
                words
            };

            let row0_p0 = u32::from_le_bytes([0x11, 0x22, 0x33, 0xff]);
            let row0_p1_a = u32::from_le_bytes([0xaa, 0xbb, 0xcc, 0x00]);
            let row0_p1_b = u32::from_le_bytes([0x01, 0x02, 0x03, 0x00]);
            let row1_p0 = u32::from_le_bytes([0x44, 0x55, 0x66, 0x80]);
            let row1_p1_a = u32::from_le_bytes([0xde, 0xad, 0xbe, 0x00]);
            let row1_p1_b = u32::from_le_bytes([0x00, 0x00, 0x00, 0x00]);
            let pad = 0xfeed_faceu32;

            let bgra_a = build_spa(
                SPA_VIDEO_FORMAT_BGRA,
                2,
                2,
                12,
                &[row0_p0, row0_p1_a, pad, row1_p0, row1_p1_a, pad],
            );
            assert_eq!(update(&mut sample, &bgra_a), (1, 1, 50, 4));
            assert_eq!(sample.bitmap_hash, expected_hash);

            let bgra_b = build_spa(
                SPA_VIDEO_FORMAT_BGRA,
                2,
                2,
                12,
                &[row0_p0, row0_p1_b, 0, row1_p0, row1_p1_b, 0],
            );
            assert_eq!(update(&mut sample, &bgra_b), (1, 1, 50, 4));
            assert_eq!(sample.bitmap_hash, expected_hash);

            // Equivalent RGBA, ARGB, ABGR bitmaps produce the identical canonical hash.
            let rgba_words = build_spa(
                SPA_VIDEO_FORMAT_RGBA,
                2,
                2,
                8,
                &[
                    u32::from_le_bytes([0x33, 0x22, 0x11, 0xff]),
                    u32::from_le_bytes([0x99, 0x88, 0x77, 0x00]),
                    u32::from_le_bytes([0x66, 0x55, 0x44, 0x80]),
                    u32::from_le_bytes([0x12, 0x34, 0x56, 0x00]),
                ],
            );
            assert_eq!(update(&mut sample, &rgba_words), (1, 1, 50, 4));
            assert_eq!(sample.bitmap_hash, expected_hash);

            let argb_words = build_spa(
                SPA_VIDEO_FORMAT_ARGB,
                2,
                2,
                8,
                &[
                    u32::from_le_bytes([0xff, 0x33, 0x22, 0x11]),
                    u32::from_le_bytes([0x00, 0x99, 0x88, 0x77]),
                    u32::from_le_bytes([0x80, 0x66, 0x55, 0x44]),
                    u32::from_le_bytes([0x00, 0x12, 0x34, 0x56]),
                ],
            );
            assert_eq!(update(&mut sample, &argb_words), (1, 1, 50, 4));
            assert_eq!(sample.bitmap_hash, expected_hash);

            let abgr_words = build_spa(
                SPA_VIDEO_FORMAT_ABGR,
                2,
                2,
                8,
                &[
                    u32::from_le_bytes([0xff, 0x11, 0x22, 0x33]),
                    u32::from_le_bytes([0x00, 0x77, 0x88, 0x99]),
                    u32::from_le_bytes([0x80, 0x44, 0x55, 0x66]),
                    u32::from_le_bytes([0x00, 0x56, 0x34, 0x12]),
                ],
            );
            assert_eq!(update(&mut sample, &abgr_words), (1, 1, 50, 4));
            assert_eq!(sample.bitmap_hash, expected_hash);

            // RGBx and BGRx force alpha to 0xFF and match canonical BGRA with alpha=0xFF.
            let rgbx_expected =
                xcursor::hash_argb8888_le_bitmap(1, 1, 4, 7, &[0x11, 0x22, 0x33, 0xff]).unwrap();
            let rgbx_words = build_spa(
                SPA_VIDEO_FORMAT_RGBX,
                1,
                1,
                4,
                &[u32::from_le_bytes([0x33, 0x22, 0x11, 0x00])],
            );
            assert_eq!(update(&mut sample, &rgbx_words), (1, 1, 50, 4));
            assert_eq!(sample.bitmap_hash, rgbx_expected);

            // Reject overflow, negative stride, undersized stride, oversized dim, truncated rows.
            let saved_hash = sample.bitmap_hash;
            let saved_serial = sample.bitmap_serial;
            let bad_cases = [
                build_spa(SPA_VIDEO_FORMAT_BGRA, 513, 1, 513 * 4, &[0; 513]),
                build_spa(SPA_VIDEO_FORMAT_BGRA, 1, 513, 4, &[0; 513]),
                build_spa(SPA_VIDEO_FORMAT_BGRA, 2, 1, 4, &[0, 0]),
                build_spa(SPA_VIDEO_FORMAT_BGRA, 1, 1, -4, &[0]),
                build_spa(SPA_VIDEO_FORMAT_BGRA, 2, 2, 8, &[0, 0, 0]),
                build_spa(SPA_VIDEO_FORMAT_BGRA, 2, 2, i32::MAX, &[0, 0, 0, 0]),
            ];
            for bad in &bad_cases {
                assert_eq!(update(&mut sample, bad), (0, 1, 50, 4));
                assert_eq!(sample.bitmap_hash, saved_hash);
                assert_eq!(sample.bitmap_serial, saved_serial);
            }

            // Unknown format preserves visibility/position and clears bitmap_hash to 0.
            let unknown_fmt = build_spa(999, 1, 1, 4, &[0]);
            assert_eq!(update(&mut sample, &unknown_fmt), (1, 1, 50, 4));
            assert_eq!(sample.bitmap_hash, 0);
            assert_eq!(sample.bitmap_serial, saved_serial + 1);
        }

        #[test]
        fn cursor_uses_stream_pixels_and_hides_off_screen() {
            let mut classifier = xcursor::XcursorClassifier::default();
            let ibeam_pixels = [0x10u8, 0x20, 0x30, 0xff];
            let ibeam_hash = xcursor::hash_argb8888_le_bitmap(1, 1, 0, 0, &ibeam_pixels).unwrap();
            let mut xcur = Vec::new();
            xcur.extend_from_slice(b"Xcur");
            xcur.extend_from_slice(&16u32.to_le_bytes());
            xcur.extend_from_slice(&0x0001_0000u32.to_le_bytes());
            xcur.extend_from_slice(&1u32.to_le_bytes());
            xcur.extend_from_slice(&0xfffd_0002u32.to_le_bytes());
            xcur.extend_from_slice(&1u32.to_le_bytes());
            xcur.extend_from_slice(&28u32.to_le_bytes());
            xcur.extend_from_slice(&36u32.to_le_bytes());
            xcur.extend_from_slice(&0xfffd_0002u32.to_le_bytes());
            xcur.extend_from_slice(&1u32.to_le_bytes());
            xcur.extend_from_slice(&1u32.to_le_bytes());
            xcur.extend_from_slice(&1u32.to_le_bytes());
            xcur.extend_from_slice(&1u32.to_le_bytes());
            xcur.extend_from_slice(&0u32.to_le_bytes());
            xcur.extend_from_slice(&0u32.to_le_bytes());
            xcur.extend_from_slice(&0u32.to_le_bytes());
            xcur.extend_from_slice(&ibeam_pixels);
            assert_eq!(
                classifier.insert_xcursor_bytes(CursorShape::IBeam, &xcur),
                1
            );

            let mut sample = Sample {
                width: 3840,
                height: 2160,
                id: 1,
                visible: 1,
                x: 960,
                y: 1080,
                hotspot_x: 3,
                hotspot_y: 4,
                bitmap_hash: 0,
                bitmap_serial: 0,
            };
            let cursor = sample.normalised(&mut classifier);
            assert_eq!((cursor.norm_x, cursor.norm_y), (0.25, 0.5));
            assert_eq!(cursor.shape, CursorShape::Arrow);
            assert_eq!((cursor.hotspot_x, cursor.hotspot_y), (0.0, 0.0));
            assert!(cursor.visible);

            sample.bitmap_hash = ibeam_hash;
            sample.bitmap_serial = 1;
            let ibeam = sample.normalised(&mut classifier);
            assert_eq!(ibeam.shape, CursorShape::IBeam);
            assert_eq!(ibeam.shape_id, CursorShape::IBeam.as_shape_id());
            assert_eq!(
                (ibeam.hotspot_x, ibeam.hotspot_y),
                CursorShape::IBeam.default_hotspot_logical()
            );

            for (x, y) in [(-1, 0), (0, -1), (3840, 0), (0, 2160)] {
                sample.x = x;
                sample.y = y;
                let off = sample.normalised(&mut classifier);
                assert!(!off.visible);
                assert_eq!(off.shape, CursorShape::Hidden);
            }
            sample.x = 10;
            sample.y = 0;
            sample.visible = 0;
            let hidden = sample.normalised(&mut classifier);
            assert!(!hidden.visible);
            assert_eq!(hidden.shape, CursorShape::Hidden);
        }
    }
}
