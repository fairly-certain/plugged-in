//! Deterministic headless test-pattern generator & pixel oracle for `video-e2e`.
//!
//! Renders an NV12 (BT.709 Full-Range) test card containing:
//! 1. **16-bit monotonic `frame_id` barcode** (top band) — decoded directly from final
//!    rendered `wgpu` RGBA pixels to verify frame identity and glass-to-glass timing.
//! 2. **100% BT.709 color bars** (White, Yellow, Cyan, Green, Magenta, Red, Blue, Black) —
//!    immediately exposes BT.601/BT.709 matrix mismatches or UV-plane swaps.
//! 3. **Syntax-highlighted dark-mode terminal/code block** with crisp bitmap glyphs —
//!    gives visual & quantitative sharpness telemetry when inspecting PNGs.
//! 4. **Moving motion-sweep bar** driven by `frame_id` — exercises real P-frame motion
//!    vectors when active, and freezes cleanly during static-idle `0.0 Mbps` checks.

use crate::types::{ColorMatrix, Nv12Buffer, Nv12PlanesRef, PixelFormat};

/// Height of the top barcode band in pixels.
pub const BARCODE_HEIGHT: u32 = 48;

/// Number of calibration + data cells across the barcode row:
/// `[START=1, CAL_0=0, BIT0..BIT15 (16 bits), CAL_1=1, END=0]` = 20 cells.
const BARCODE_CELLS: u32 = 20;

/// Exact BT.709 full-range RGB → YUV (8-bit) conversion matching `plugged-in-wgpu`'s WGSL shader.
#[inline]
pub fn rgb_to_yuv_bt709_full(r: u8, g: u8, b: u8) -> (u8, u8, u8) {
    let rf = r as f32;
    let gf = g as f32;
    let bf = b as f32;
    let y = (0.2126 * rf + 0.7152 * gf + 0.0722 * bf).round().clamp(0.0, 255.0) as u8;
    let u = (-0.1146 * rf - 0.3854 * gf + 0.5000 * bf + 128.0)
        .round()
        .clamp(0.0, 255.0) as u8;
    let v = (0.5000 * rf - 0.4542 * gf - 0.0458 * bf + 128.0)
        .round()
        .clamp(0.0, 255.0) as u8;
    (y, u, v)
}

/// Exact BT.709 full-range YUV → RGB (8-bit) inverse matching `plugged-in-wgpu`'s WGSL shader.
#[inline]
pub fn yuv_to_rgb_bt709_full(y: u8, u: u8, v: u8) -> (u8, u8, u8) {
    let yf = y as f32;
    let uf = u as f32 - 128.0;
    let vf = v as f32 - 128.0;
    bt709_rgb(yf, uf, vf)
}

fn bt709_rgb(yf: f32, uf: f32, vf: f32) -> (u8, u8, u8) {
    let r = (yf + 1.5748 * vf).round().clamp(0.0, 255.0) as u8;
    let g = (yf - 0.1873 * uf - 0.4681 * vf).round().clamp(0.0, 255.0) as u8;
    let b = (yf + 1.8556 * uf).round().clamp(0.0, 255.0) as u8;
    (r, g, b)
}

/// The 8 reference color bars `(name, R, G, B)`.
pub const COLOR_BARS: [(&str, u8, u8, u8); 8] = [
    ("White", 240, 240, 240),
    ("Yellow", 235, 235, 20),
    ("Cyan", 20, 235, 235),
    ("Green", 20, 220, 40),
    ("Magenta", 225, 30, 225),
    ("Red", 235, 30, 30),
    ("Blue", 30, 60, 235),
    ("Black", 16, 16, 16),
];

/// Generate a deterministic RGBA8 test card and convert it cleanly to NV12 (`Bt709Full`).
/// Returns `(nv12_buffer, reference_rgba8)`.
pub fn generate_test_card(width: u32, height: u32, frame_id: u32) -> (Nv12Buffer, Vec<u8>) {
    generate_test_card_with_format(width, height, frame_id, PixelFormat::Nv12)
}

/// Render the base deterministic RGBA8 test card pixels.
fn render_test_card_rgba(width: u32, height: u32, frame_id: u32) -> Vec<u8> {
    assert!(width >= 320 && height >= 240 && width.is_multiple_of(2) && height.is_multiple_of(2));
    let mut rgba = vec![0u8; (width * height * 4) as usize];

    let set_px = |rgba: &mut [u8], x: u32, y: u32, r: u8, g: u8, b: u8| {
        if x < width && y < height {
            let off = ((y * width + x) * 4) as usize;
            rgba[off] = r;
            rgba[off + 1] = g;
            rgba[off + 2] = b;
            rgba[off + 3] = 255;
        }
    };

    // 0. Dark editor background everywhere (`#181A20`).
    for y in 0..height {
        for x in 0..width {
            set_px(&mut rgba, x, y, 24, 26, 32);
        }
    }

    // 1. Top band: 20-cell 16-bit frame_id barcode (`y = 0..BARCODE_HEIGHT`).
    let cell_w = width / BARCODE_CELLS;
    for cell in 0..BARCODE_CELLS {
        let bit_on = match cell {
            0 => true,
            1 => false,
            2..=17 => ((frame_id >> (cell - 2)) & 1) != 0,
            18 => true,
            _ => false,
        };
        let v = if bit_on { 244 } else { 12 };
        let x0 = cell * cell_w;
        let x1 = if cell == BARCODE_CELLS - 1 {
            width
        } else {
            (cell + 1) * cell_w
        };
        for y in 0..BARCODE_HEIGHT {
            for x in x0..x1 {
                set_px(&mut rgba, x, y, v, v, v);
            }
        }
    }

    // 2. Color bars band (`y = BARCODE_HEIGHT .. BARCODE_HEIGHT + bar_h`).
    let bar_h = (height / 5).max(64);
    let bar_y0 = BARCODE_HEIGHT;
    let bar_y1 = bar_y0 + bar_h;
    let bar_w = width / COLOR_BARS.len() as u32;
    for (i, &(_, r, g, b)) in COLOR_BARS.iter().enumerate() {
        let x0 = i as u32 * bar_w;
        let x1 = if i + 1 == COLOR_BARS.len() {
            width
        } else {
            (i as u32 + 1) * bar_w
        };
        for y in bar_y0..bar_y1 {
            for x in x0..x1 {
                set_px(&mut rgba, x, y, r, g, b);
            }
        }
    }

    // 3. Syntax-highlighted code block (dark terminal card with sharp colored glyphs).
    let code_y0 = bar_y1 + 24;
    let code_x0 = 32;
    let scale = if width >= 1280 { 3 } else { 2 };
    let lines: [(&str, (u8, u8, u8)); 6] = [
        ("PLUGGED-IN PHASE-4 VIDEO ORACLE", (235, 240, 250)),
        ("FN VIDEO_E2E(FRAME_ID: U32) -> OK", (90, 220, 255)),
        ("LET LATENCY_MS = GLASS_TO_GLASS();", (140, 235, 130)),
        ("ASSERT!(IDLE_MBPS == 0.00);", (255, 100, 110)),
        ("CODEC: HEVC VT -> QUIC -> WGPU", (250, 210, 90)),
        (&format!("FRAME #{frame_id:05}  1920X1080  BT709"), (220, 140, 255)),
    ];
    for (idx, (text, (r, g, b))) in lines.iter().enumerate() {
        let y = code_y0 + idx as u32 * (10 * scale + 8);
        draw_text(&mut rgba, width, height, code_x0, y, text, scale, (*r, *g, *b));
    }

    // 4. Bottom moving sweep bar (exercises P-frame motion vectors when frame_id advances).
    let sweep_h = 40;
    let sweep_y0 = height.saturating_sub(sweep_h + 24);
    let sweep_y1 = sweep_y0 + sweep_h;
    // Track background
    for y in sweep_y0..sweep_y1 {
        for x in 32..(width - 32) {
            set_px(&mut rgba, x, y, 42, 46, 56);
        }
    }
    let track_w = width - 64;
    let bar_len = (track_w / 8).max(48);
    let pos = ((frame_id as u64 * 37) % (track_w - bar_len) as u64) as u32;
    for y in (sweep_y0 + 4)..(sweep_y1 - 4) {
        for x in (32 + pos)..(32 + pos + bar_len) {
            set_px(&mut rgba, x, y, 64, 210, 255);
        }
    }

    rgba
}

/// Generate a deterministic RGBA8 test card and convert it to the requested biplanar format
/// (`PixelFormat::Nv12` 8-bit 4:2:0 or `PixelFormat::P422_10` 10-bit 4:2:2 `'xf22'`).
pub fn generate_test_card_with_format(
    width: u32,
    height: u32,
    frame_id: u32,
    pixel_format: PixelFormat,
) -> (Nv12Buffer, Vec<u8>) {
    let rgba = render_test_card_rgba(width, height, frame_id);
    // Convert RGBA → requested biplanar YUV format (`Bt709Full`).
    let yuv = match pixel_format {
        PixelFormat::Nv12 => rgba_to_nv12_bt709_full(&rgba, width, height),
        PixelFormat::P422_10 => rgba_to_p422_10_bt709_full(&rgba, width, height),
    };
    (yuv, rgba)
}

/// Reusable, zero-per-frame-allocation NV12 test-card generator that produces **byte-identical**
/// output to [`generate_test_card_with_format`] (`PixelFormat::Nv12`) by caching the static
/// background/color-bar/text rows and updating only the three per-frame dynamic bands (top
/// barcode, `FRAME #NNNNN` caption row, and bottom sweep bar).
pub struct FastTestCardNv12Generator {
    width: u32,
    height: u32,
    last_id: u32,
    caption: [u8; 32],
    caption_y: usize,
    glyphs: Nv12Buffer,
    nv12: Nv12Buffer,
}

impl FastTestCardNv12Generator {
    /// Initialize the static test-card template for `(width, height)` without running scalar
    /// floating-point YUV conversion over the uniform `#181A20` dark background rows.
    pub fn new(width: u32, height: u32) -> Self {
        let rgba = render_test_card_rgba(width, height, 0);
        let mut nv12 = Nv12Buffer::new(width, height, ColorMatrix::Bt709Full);
        let (bg_y, bg_u, bg_v) = rgb_to_yuv_bt709_full(24, 26, 32);
        nv12.y_plane.fill(bg_y);
        for chunk in nv12.uv_plane.as_chunks_mut::<2>().0 {
            chunk[0] = bg_u;
            chunk[1] = bg_v;
        }
        let w = width as usize;
        let h = height as usize;
        // Convert only the non-background row bands (barcode + color bars, code block, sweep bar).
        let bar_h = (height / 5).max(64);
        let bar_y1 = ((BARCODE_HEIGHT + bar_h) as usize + 1).min(h) & !1;
        Self::convert_rgba_rows_to_nv12(&rgba, &mut nv12, w, 0, bar_y1);

        let code_y0 = BARCODE_HEIGHT + bar_h + 24;
        let scale = if width >= 1280 { 3 } else { 2 };
        let code_y1 = (code_y0 + 5 * (10 * scale + 8) + 7 * scale + 2).min(height);
        let c_y0_even = (code_y0 as usize) & !1;
        let c_y1_even = ((code_y1 as usize) + 1).min(h) & !1;
        Self::convert_rgba_rows_to_nv12(&rgba, &mut nv12, w, c_y0_even, c_y1_even);

        let sweep_h = 40;
        let sweep_y0 = height.saturating_sub(sweep_h + 24);
        let sweep_y1 = sweep_y0 + sweep_h;
        let sw_y0_even = (sweep_y0 as usize) & !1;
        let sw_y1_even = ((sweep_y1 as usize) + 1).min(h) & !1;
        Self::convert_rgba_rows_to_nv12(&rgba, &mut nv12, w, sw_y0_even, sw_y1_even);

        // Cache caption cells on the same 2x2 chroma grid as the destination.
        // Each cell is an even width, so adjacent glyphs never share a UV pair.
        let caption_y = code_y0 + 5 * (10 * scale + 8);
        let alphabet: String = (' '..='X').collect();
        let gw = alphabet.len() as u32 * 6 * scale;
        let gh = (7 * scale + (caption_y & 1) + 1) & !1;
        let mut pixels = [24, 26, 32, 255].repeat((gw * gh) as usize);
        draw_text(
            &mut pixels,
            gw,
            gh,
            0,
            caption_y & 1,
            &alphabet,
            scale,
            (220, 140, 255),
        );
        Self {
            width,
            height,
            last_id: 0,
            caption: Self::caption(0),
            caption_y: caption_y as usize & !1,
            glyphs: rgba_to_nv12_bt709_full(&pixels, gw, gh),
            nv12,
        }
    }

    fn caption(frame_id: u32) -> [u8; 32] {
        use std::io::Write;
        // Space padding erases the old suffix when the decimal ID shrinks.
        let mut bytes = [b' '; 32];
        write!(&mut bytes[..], "{frame_id:05}  1920X1080  BT709").expect("u32 caption fits");
        bytes
    }

    /// Update the dynamic bands for `frame_id` in place and borrow the resulting NV12 planes.
    ///
    /// Output Y and UV planes are byte-identical to `generate_test_card_with_format(w, h, frame_id, Nv12).0`.
    pub fn render(&mut self, frame_id: u32) -> Nv12PlanesRef<'_> {
        if frame_id == self.last_id {
            return self.nv12.planes();
        }
        let w = self.width as usize;
        // Even a mixed black/white pair has neutral chroma. Only luma changes.
        let cell_w = w / BARCODE_CELLS as usize;
        let mut changed = (frame_id ^ self.last_id) & 0xffff;
        while changed != 0 {
            let bit = changed.trailing_zeros();
            changed &= changed - 1;
            let x = (bit as usize + 2) * cell_w;
            let value = if frame_id & (1 << bit) != 0 { 244 } else { 12 };
            for row in self
                .nv12
                .y_plane
                .chunks_exact_mut(w)
                .take(BARCODE_HEIGHT as usize)
            {
                row[x..x + cell_w].fill(value);
            }
        }

        self.update_caption(frame_id);
        let track = w - 64;
        let len = (track / 8).max(48);
        let position = |id: u32| 32 + (id as u64 * 37 % (track - len) as u64) as usize;
        let old = position(self.last_id);
        let new = position(frame_id);
        if old != new {
            self.paint_sweep(old, old + len, false);
            self.paint_sweep(new, new + len, true);
        }
        self.last_id = frame_id;
        self.nv12.planes()
    }

    fn update_caption(&mut self, frame_id: u32) {
        let caption = Self::caption(frame_id);
        let w = self.width as usize;
        let h = self.height as usize;
        let cell = if w >= 1280 { 18 } else { 12 };
        let track = h - 64..h - 24;
        for (i, &ch) in caption.iter().enumerate() {
            if ch == self.caption[i] {
                continue;
            }
            let x = 32 + ("FRAME #".len() + i) * cell;
            if x >= w {
                break;
            }
            let src = (ch - b' ') as usize * cell;
            for dy in (0..self.glyphs.height as usize).step_by(2) {
                let y = self.caption_y + dy;
                if y >= h {
                    break;
                }
                // On short cards the track covers part of the text, except in the margin.
                let skip = if track.contains(&y) {
                    (w - 32).saturating_sub(x).min(cell)
                } else {
                    0
                };
                if skip == cell {
                    continue;
                }
                let n = cell.min(w - x) - skip;
                let dst = y * w + x + skip;
                let from = dy * self.glyphs.y_stride + src + skip;
                for offset in 0..2 {
                    let d = dst + offset * w;
                    let s = from + offset * self.glyphs.y_stride;
                    self.nv12.y_plane[d..d + n].copy_from_slice(&self.glyphs.y_plane[s..s + n]);
                }
                let d = y / 2 * w + x + skip;
                let s = dy / 2 * self.glyphs.uv_stride + src + skip;
                self.nv12.uv_plane[d..d + n].copy_from_slice(&self.glyphs.uv_plane[s..s + n]);
            }
        }
        self.caption = caption;
    }

    fn paint_sweep(&mut self, start: usize, end: usize, bar: bool) {
        let w = self.width as usize;
        let top = self.height as usize - 60;
        let (y, u, v) = if bar {
            rgb_to_yuv_bt709_full(64, 210, 255)
        } else {
            rgb_to_yuv_bt709_full(42, 46, 56)
        };
        for row in self.nv12.y_plane[top * w..(top + 32) * w].chunks_exact_mut(w) {
            row[start..end].fill(y);
        }
        // The reference averages RGB before conversion, truncating fractional channels.
        let (_, mu, mv) = rgb_to_yuv_bt709_full(53, 128, 155);
        let left = start & !1;
        let right = (end + 1) & !1;
        let uv = &mut self.nv12.uv_plane[top / 2 * w..(top / 2 + 16) * w];
        let (first, rest) = uv.split_at_mut(w);
        for pair in first[left..right].as_chunks_mut::<2>().0 {
            *pair = [u, v];
        }
        if bar && start != left {
            first[left..left + 2].copy_from_slice(&[mu, mv]);
        }
        if bar && end != right {
            first[right - 2..right].copy_from_slice(&[mu, mv]);
        }
        for row in rest.chunks_exact_mut(w) {
            row[left..right].copy_from_slice(&first[left..right]);
        }
    }

    fn convert_rgba_rows_to_nv12(
        rgba: &[u8],
        nv12: &mut Nv12Buffer,
        w: usize,
        y_start_even: usize,
        y_end_even: usize,
    ) {
        for y in y_start_even..y_end_even {
            let y_row = y * nv12.y_stride;
            for x in 0..w {
                let off = (y * w + x) * 4;
                let (yy, _, _) = rgb_to_yuv_bt709_full(rgba[off], rgba[off + 1], rgba[off + 2]);
                nv12.y_plane[y_row + x] = yy;
            }
        }
        for cy in (y_start_even / 2)..(y_end_even / 2) {
            let uv_row = cy * nv12.uv_stride;
            let y0 = cy * 2;
            let y1 = y0 + 1;
            for cx in 0..(w / 2) {
                let x0 = cx * 2;
                let x1 = x0 + 1;
                let p00 = (y0 * w + x0) * 4;
                let p10 = (y0 * w + x1) * 4;
                let p01 = (y1 * w + x0) * 4;
                let p11 = (y1 * w + x1) * 4;
                let r = ((rgba[p00] as u16
                    + rgba[p10] as u16
                    + rgba[p01] as u16
                    + rgba[p11] as u16)
                    / 4) as u8;
                let g = ((rgba[p00 + 1] as u16
                    + rgba[p10 + 1] as u16
                    + rgba[p01 + 1] as u16
                    + rgba[p11 + 1] as u16)
                    / 4) as u8;
                let b = ((rgba[p00 + 2] as u16
                    + rgba[p10 + 2] as u16
                    + rgba[p01 + 2] as u16
                    + rgba[p11 + 2] as u16)
                    / 4) as u8;
                let (_, u, v) = rgb_to_yuv_bt709_full(r, g, b);
                nv12.uv_plane[uv_row + cx * 2] = u;
                nv12.uv_plane[uv_row + cx * 2 + 1] = v;
            }
        }
    }
}

#[inline]
const fn splitmix64_pattern(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Deterministic high-entropy variant of [`generate_test_card_with_format`].
///
/// Preserves the top `frame_id` barcode, BT.709 color bars, syntax-highlighted code block, and
/// bottom motion sweep bar verbatim (so barcode, color-bar, and text-region oracles still work),
/// while painting the lower dark canvas (`y = code_end..sweep_y0`) with deterministic per-frame
/// 4×4 textured spatial-temporal noise so hardware HEVC encoders produce genuine multi-megabit
/// bursts (used to exercise rate-limiters such as `WX-02b` `DataRateLimits`).
pub fn generate_high_entropy_test_card_with_format(
    width: u32,
    height: u32,
    frame_id: u32,
    pixel_format: PixelFormat,
) -> (Nv12Buffer, Vec<u8>) {
    let mut rgba = render_test_card_rgba(width, height, frame_id);

    let bar_h = (height / 5).max(64);
    let bar_y1 = BARCODE_HEIGHT + bar_h;
    let scale = if width >= 1280 { 3 } else { 2 };
    let code_end = bar_y1 + 24 + 6 * (10 * scale + 8) + 16;
    let sweep_y0 = height.saturating_sub(40 + 24);
    let noise_y0 = code_end.min(sweep_y0);
    let noise_y1 = sweep_y0.saturating_sub(8).max(noise_y0);

    // Paint 4×4 deterministic pseudo-random textured blocks across the lower canvas.
    let block = 4u32;
    let frame_seed = u64::from(frame_id).wrapping_mul(0xD1B5_4A32_D192_ED03);
    let mut by = noise_y0;
    while by < noise_y1 {
        let row_end = (by + block).min(noise_y1);
        let mut bx = 32u32;
        let x_limit = width.saturating_sub(32);
        while bx < x_limit {
            let col_end = (bx + block).min(x_limit);
            let h = splitmix64_pattern(
                frame_seed ^ ((u64::from(by) << 16) | u64::from(bx)),
            );
            let r = 32u8.wrapping_add((h & 0xBF) as u8);
            let g = 32u8.wrapping_add(((h >> 8) & 0xBF) as u8);
            let b = 32u8.wrapping_add(((h >> 16) & 0xBF) as u8);
            for y in by..row_end {
                let row_off = (y * width) as usize;
                for x in bx..col_end {
                    let off = (row_off + x as usize) * 4;
                    rgba[off] = r;
                    rgba[off + 1] = g;
                    rgba[off + 2] = b;
                    rgba[off + 3] = 255;
                }
            }
            bx += block;
        }
        by += block;
    }

    let yuv = match pixel_format {
        PixelFormat::Nv12 => rgba_to_nv12_bt709_full(&rgba, width, height),
        PixelFormat::P422_10 => rgba_to_p422_10_bt709_full(&rgba, width, height),
    };
    (yuv, rgba)
}

/// Convert RGBA8 → 10-bit 4:2:2 biplanar (`'xf22'` / `P210`, full-range BT.709, 10 bits in MSBs
/// of each native-endian `u16`). Preserves 100% vertical chroma resolution for sharp code glyphs.
pub fn rgba_to_p422_10_bt709_full(rgba: &[u8], width: u32, height: u32) -> Nv12Buffer {
    let mut buf = Nv12Buffer::with_format(width, height, PixelFormat::P422_10, ColorMatrix::Bt709Full);
    let w = width as usize;
    let h = height as usize;

    let to_u16_msb10 = |val_0_to_1: f32| -> u16 {
        let q10 = (val_0_to_1 * 1023.0).round().clamp(0.0, 1023.0) as u16;
        q10 << 6
    };

    for y in 0..h {
        let y_row = y * buf.y_stride;
        let uv_row = y * buf.uv_stride;
        for x in 0..w {
            let off = (y * w + x) * 4;
            let r = rgba[off] as f32 / 255.0;
            let g = rgba[off + 1] as f32 / 255.0;
            let b = rgba[off + 2] as f32 / 255.0;
            let luma = 0.2126 * r + 0.7152 * g + 0.0722 * b;
            let y16 = to_u16_msb10(luma);
            buf.y_plane[y_row + x * 2..y_row + x * 2 + 2].copy_from_slice(&y16.to_ne_bytes());
        }
        for cx in 0..(w / 2) {
            let p0 = (y * w + cx * 2) * 4;
            let p1 = (y * w + cx * 2 + 1) * 4;
            let r = (rgba[p0] as f32 + rgba[p1] as f32) / 510.0;
            let g = (rgba[p0 + 1] as f32 + rgba[p1 + 1] as f32) / 510.0;
            let b = (rgba[p0 + 2] as f32 + rgba[p1 + 2] as f32) / 510.0;
            let u = -0.1146 * r - 0.3854 * g + 0.5000 * b + 0.5;
            let v = 0.5000 * r - 0.4542 * g - 0.0458 * b + 0.5;
            let u16_val = to_u16_msb10(u);
            let v16_val = to_u16_msb10(v);
            let dst = uv_row + cx * 4;
            buf.uv_plane[dst..dst + 2].copy_from_slice(&u16_val.to_ne_bytes());
            buf.uv_plane[dst + 2..dst + 4].copy_from_slice(&v16_val.to_ne_bytes());
        }
    }

    buf
}

/// Convert RGBA8 → NV12 (`Bt709Full`) using 2×2 averaged chroma samples.
pub fn rgba_to_nv12_bt709_full(rgba: &[u8], width: u32, height: u32) -> Nv12Buffer {
    let mut nv12 = Nv12Buffer::new(width, height, ColorMatrix::Bt709Full);
    let w = width as usize;
    let h = height as usize;

    for y in 0..h {
        let y_row = y * nv12.y_stride;
        for x in 0..w {
            let off = (y * w + x) * 4;
            let (yy, _, _) = rgb_to_yuv_bt709_full(rgba[off], rgba[off + 1], rgba[off + 2]);
            nv12.y_plane[y_row + x] = yy;
        }
    }

    for cy in 0..(h / 2) {
        let uv_row = cy * nv12.uv_stride;
        let y0 = cy * 2;
        let y1 = y0 + 1;
        for cx in 0..(w / 2) {
            let x0 = cx * 2;
            let x1 = x0 + 1;
            let p00 = (y0 * w + x0) * 4;
            let p10 = (y0 * w + x1) * 4;
            let p01 = (y1 * w + x0) * 4;
            let p11 = (y1 * w + x1) * 4;
            let r = ((rgba[p00] as u16 + rgba[p10] as u16 + rgba[p01] as u16 + rgba[p11] as u16)
                / 4) as u8;
            let g = ((rgba[p00 + 1] as u16
                + rgba[p10 + 1] as u16
                + rgba[p01 + 1] as u16
                + rgba[p11 + 1] as u16)
                / 4) as u8;
            let b = ((rgba[p00 + 2] as u16
                + rgba[p10 + 2] as u16
                + rgba[p01 + 2] as u16
                + rgba[p11 + 2] as u16)
                / 4) as u8;
            let (_, u, v) = rgb_to_yuv_bt709_full(r, g, b);
            nv12.uv_plane[uv_row + cx * 2] = u;
            nv12.uv_plane[uv_row + cx * 2 + 1] = v;
        }
    }

    nv12
}

/// Convert biplanar NV12 or P422_10 (`Bt709Full`) planes back to RGBA8 on CPU (for reference comparison & diffing).
pub fn nv12_to_rgba_bt709_full(planes: Nv12PlanesRef<'_>) -> Vec<u8> {
    nv12_to_rgba_bt709(Nv12PlanesRef {
        matrix: ColorMatrix::Bt709Full,
        ..planes
    })
}

/// CPU reference for the full and video-range BT.709 renderer paths.
pub fn nv12_to_rgba_bt709(planes: Nv12PlanesRef<'_>) -> Vec<u8> {
    let w = planes.width as usize;
    let h = planes.height as usize;
    let mut out = vec![0u8; w * h * 4];
    match planes.pixel_format {
        PixelFormat::Nv12 => {
            for y in 0..h {
                let y_row = y * planes.y_stride;
                let uv_row = (y / 2) * planes.uv_stride;
                for x in 0..w {
                    let yy = planes.y_plane[y_row + x];
                    let uv_idx = uv_row + (x / 2) * 2;
                    let u = planes.uv_plane[uv_idx];
                    let v = planes.uv_plane[uv_idx + 1];
                    let (r, g, b) = match planes.matrix {
                        ColorMatrix::Bt709Full => yuv_to_rgb_bt709_full(yy, u, v),
                        ColorMatrix::Bt709Video => bt709_rgb(
                            (f32::from(yy) - 16.).clamp(0., 219.) * (255. / 219.),
                            (f32::from(u) - 128.) * (255. / 224.),
                            (f32::from(v) - 128.) * (255. / 224.),
                        ),
                    };
                    let off = (y * w + x) * 4;
                    out[off] = r;
                    out[off + 1] = g;
                    out[off + 2] = b;
                    out[off + 3] = 255;
                }
            }
        }
        PixelFormat::P422_10 => {
            for y in 0..h {
                let y_row = y * planes.y_stride;
                let uv_row = y * planes.uv_stride;
                for x in 0..w {
                    let y16 = u16::from_ne_bytes([
                        planes.y_plane[y_row + x * 2],
                        planes.y_plane[y_row + x * 2 + 1],
                    ]);
                    let uv_idx = uv_row + (x / 2) * 4;
                    let u16_val =
                        u16::from_ne_bytes([planes.uv_plane[uv_idx], planes.uv_plane[uv_idx + 1]]);
                    let v16_val = u16::from_ne_bytes([
                        planes.uv_plane[uv_idx + 2],
                        planes.uv_plane[uv_idx + 3],
                    ]);
                    let (yf, uf, vf) = match planes.matrix {
                        ColorMatrix::Bt709Full => (
                            y16 as f32 / 65535.0,
                            u16_val as f32 / 65535.0 - 0.5,
                            v16_val as f32 / 65535.0 - 0.5,
                        ),
                        ColorMatrix::Bt709Video => (
                            (f32::from(y16 >> 6) - 64.).clamp(0., 876.) / 876.,
                            (f32::from(u16_val >> 6) - 512.) / 896.,
                            (f32::from(v16_val >> 6) - 512.) / 896.,
                        ),
                    };
                    let r = ((yf + 1.5748 * vf).clamp(0.0, 1.0) * 255.0).round() as u8;
                    let g =
                        ((yf - 0.1873 * uf - 0.4681 * vf).clamp(0.0, 1.0) * 255.0).round() as u8;
                    let b = ((yf + 1.8556 * uf).clamp(0.0, 1.0) * 255.0).round() as u8;
                    let off = (y * w + x) * 4;
                    out[off] = r;
                    out[off + 1] = g;
                    out[off + 2] = b;
                    out[off + 3] = 255;
                }
            }
        }
    }
    out
}

/// Result of verifying a decoded & `wgpu`-rendered RGBA8 frame against the synthetic oracle.
#[derive(Clone, Debug)]
pub struct OracleReport {
    pub expected_frame_id: u32,
    pub decoded_frame_id: Option<u32>,
    pub barcode_ok: bool,
    pub psnr_db: f64,
    pub mae_rgb: f64,
    pub max_colorbar_err: u8,
}

/// Decode the 16-bit frame-ID barcode from rendered RGBA8 pixels.
pub fn decode_barcode_rgba(rgba: &[u8], width: u32, height: u32) -> Option<u32> {
    if height < BARCODE_HEIGHT || rgba.len() < (width * height * 4) as usize {
        return None;
    }
    let cell_w = width / BARCODE_CELLS;
    let sample_y0 = BARCODE_HEIGHT / 4;
    let sample_y1 = (BARCODE_HEIGHT * 3) / 4;
    let mut bits = [false; BARCODE_CELLS as usize];

    for (c, bit) in bits.iter_mut().enumerate() {
        let x0 = c as u32 * cell_w + cell_w / 4;
        let x1 = (c as u32 + 1) * cell_w - cell_w / 4;
        let mut sum: u64 = 0;
        let mut cnt: u64 = 0;
        for y in sample_y0..sample_y1 {
            for x in x0..x1 {
                let off = ((y * width + x) * 4) as usize;
                let luma = (rgba[off] as u64 + rgba[off + 1] as u64 + rgba[off + 2] as u64) / 3;
                sum += luma;
                cnt += 1;
            }
        }
        *bit = cnt > 0 && (sum / cnt) >= 128;
    }

    // Check calibration markers `[START=1, CAL_0=0, ..., CAL_1=1, END=0]`.
    if !bits[0] || bits[1] || !bits[18] || bits[19] {
        return None;
    }

    let mut id = 0u32;
    for bit_idx in 0..16 {
        if bits[2 + bit_idx] {
            id |= 1 << bit_idx;
        }
    }
    Some(id)
}

/// Verify a rendered RGBA8 frame against the reference RGBA8 test card.
pub fn verify_rendered_rgba(
    reference_rgba: &[u8],
    rendered_rgba: &[u8],
    width: u32,
    height: u32,
    expected_frame_id: u32,
) -> OracleReport {
    let decoded_frame_id = decode_barcode_rgba(rendered_rgba, width, height);
    let barcode_ok = decoded_frame_id == Some(expected_frame_id & 0xFFFF);

    let pixel_count = (width * height) as usize;
    let mut sq_err: f64 = 0.0;
    let mut abs_err: f64 = 0.0;
    for i in 0..pixel_count {
        let off = i * 4;
        for c in 0..3 {
            let diff = (reference_rgba[off + c] as f64) - (rendered_rgba[off + c] as f64);
            sq_err += diff * diff;
            abs_err += diff.abs();
        }
    }
    let samples = (pixel_count * 3) as f64;
    let mse = sq_err / samples;
    let psnr_db = if mse <= 1e-9 {
        99.9
    } else {
        10.0 * ((255.0_f64 * 255.0) / mse).log10()
    };
    let mae_rgb = abs_err / samples;

    // Sample the center of each of the 8 color bars to verify BT.709 color accuracy & UV order.
    let bar_h = (height / 5).max(64);
    let bar_cy = BARCODE_HEIGHT + bar_h / 2;
    let bar_w = width / COLOR_BARS.len() as u32;
    let mut max_colorbar_err = 0u8;
    for (i, &(_, er, eg, eb)) in COLOR_BARS.iter().enumerate() {
        let cx = i as u32 * bar_w + bar_w / 2;
        let off = ((bar_cy * width + cx) * 4) as usize;
        let dr = rendered_rgba[off].abs_diff(er);
        let dg = rendered_rgba[off + 1].abs_diff(eg);
        let db = rendered_rgba[off + 2].abs_diff(eb);
        max_colorbar_err = max_colorbar_err.max(dr).max(dg).max(db);
    }

    OracleReport {
        expected_frame_id,
        decoded_frame_id,
        barcode_ok,
        psnr_db,
        mae_rgb,
        max_colorbar_err,
    }
}

/// Produce an `8x`-amplified absolute-difference RGBA8 heatmap (`|src - dst| * 8`) for visual
/// inspection of compression/shader artifacts.
pub fn amplified_diff_rgba(reference_rgba: &[u8], rendered_rgba: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; reference_rgba.len()];
    for i in (0..reference_rgba.len()).step_by(4) {
        out[i] = reference_rgba[i].abs_diff(rendered_rgba[i]).saturating_mul(8);
        out[i + 1] = reference_rgba[i + 1]
            .abs_diff(rendered_rgba[i + 1])
            .saturating_mul(8);
        out[i + 2] = reference_rgba[i + 2]
            .abs_diff(rendered_rgba[i + 2])
            .saturating_mul(8);
        out[i + 3] = 255;
    }
    out
}

/// Minimal clean-room 5×7 uppercase ASCII bitmap font for the test card's code block.
fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch.to_ascii_uppercase() {
        'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'J' => [0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0C],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '2' => [0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F],
        '3' => [0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E],
        '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        '6' => [0x0E, 0x10, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x01, 0x0E],
        '-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        '_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F],
        ':' => [0x00, 0x04, 0x04, 0x00, 0x04, 0x04, 0x00],
        ';' => [0x00, 0x04, 0x04, 0x00, 0x04, 0x04, 0x08],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
        '(' => [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
        ')' => [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
        '=' => [0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00],
        '>' => [0x10, 0x08, 0x04, 0x02, 0x04, 0x08, 0x10],
        '!' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04],
        '#' => [0x0A, 0x0A, 0x1F, 0x0A, 0x1F, 0x0A, 0x0A],
        _ => [0x00; 7],
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_text(
    rgba: &mut [u8],
    width: u32,
    height: u32,
    x0: u32,
    y0: u32,
    text: &str,
    scale: u32,
    color: (u8, u8, u8),
) {
    let mut cx = x0;
    for ch in text.chars() {
        let bitmap = glyph_5x7(ch);
        for (row, &bits) in bitmap.iter().enumerate() {
            for col in 0..5u32 {
                if (bits & (1 << (4 - col))) != 0 {
                    for sy in 0..scale {
                        for sx in 0..scale {
                            let px = cx + col * scale + sx;
                            let py = y0 + row as u32 * scale + sy;
                            if px < width && py < height {
                                let off = ((py * width + px) * 4) as usize;
                                rgba[off] = color.0;
                                rgba[off + 1] = color.1;
                                rgba[off + 2] = color.2;
                                rgba[off + 3] = 255;
                            }
                        }
                    }
                }
            }
        }
        cx += 6 * scale;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn video_range_preserves_black_and_white_without_stretching_full_range() {
        let mut buf = Nv12Buffer::new(2, 2, ColorMatrix::Bt709Video);
        buf.y_plane.copy_from_slice(&[16, 235, 0, 255]);
        buf.uv_plane.fill(128);
        let rgba = nv12_to_rgba_bt709(buf.planes());
        assert_eq!(&rgba[..8], &[0, 0, 0, 255, 255, 255, 255, 255]);
        assert_eq!(&rgba[8..], &rgba[..8]);
        buf.matrix = ColorMatrix::Bt709Full;
        assert_eq!(
            &nv12_to_rgba_bt709(buf.planes())[..8],
            &[16, 16, 16, 255, 235, 235, 235, 255]
        );
    }

    #[test]
    fn test_card_nv12_roundtrip_passes_barcode_and_color_oracle() {
        let (nv12, ref_rgba) = generate_test_card(640, 360, 0xA53C);
        let roundtrip = nv12_to_rgba_bt709_full(nv12.planes());
        let report = verify_rendered_rgba(&ref_rgba, &roundtrip, 640, 360, 0xA53C);
        assert!(report.barcode_ok, "barcode decode failed: {report:?}");
        assert!(report.psnr_db > 36.0, "low PSNR: {:.2} dB", report.psnr_db);
        assert!(
            report.max_colorbar_err <= 4,
            "color bar mismatch: {}",
            report.max_colorbar_err
        );
    }

    #[test]
    fn fast_test_card_nv12_generator_is_byte_identical_to_reference() {
        for &(w, h) in &[
            (320u32, 240u32),
            (342, 340),
            (458, 378),
            (640, 360),
            (1282, 546),
            (1920, 1080),
        ] {
            let mut generator = FastTestCardNv12Generator::new(w, h);
            for &fid in &[
                0u32,
                1,
                2,
                42,
                42,
                0xA53C,
                65_535,
                65_536,
                99_999,
                100_000,
                u32::MAX,
                1,
                0,
            ] {
                let fast = generator.render(fid);
                let (ref_nv12, _) = generate_test_card_with_format(w, h, fid, PixelFormat::Nv12);
                assert_eq!(fast.y_stride, ref_nv12.y_stride);
                assert_eq!(fast.uv_stride, ref_nv12.uv_stride);
                assert_eq!(
                    fast.y_plane,
                    ref_nv12.y_plane.as_slice(),
                    "Y mismatch at {w}x{h} f#{fid}"
                );
                assert_eq!(
                    fast.uv_plane,
                    ref_nv12.uv_plane.as_slice(),
                    "UV mismatch at {w}x{h} f#{fid}"
                );
            }
        }
    }
}
