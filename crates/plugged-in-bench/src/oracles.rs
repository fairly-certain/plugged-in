//! Closed-loop input-to-display (`MouseReactiveTestCard`), unique-ID hover-to-highlight oracle
//! (`HoverHighlightCard`, `HoverOracle`), numbered-movie continuity oracle, real-content
//! Golden-Pair SSIM/PSNR/chroma oracle (`compare_golden_pair`), separate static colour/text vs
//! motion/cadence scoring, environment (`EnvState`) probes, and the extensible §5 workload
//! registry for `plugged-in-bench`.
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};

use plugged_in_media::{
    BARCODE_HEIGHT, COLOR_BARS, Nv12Buffer, rgba_to_nv12_bt709_full, verify_rendered_rgba,
};
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Tier B1: MouseReactiveTestCard (RGBA / NV12 generator & HEVC-robust decoder)
// ---------------------------------------------------------------------------

/// Pixel side length of each solid luma bit cell in the reactive header strip.
/// 8×8 blocks align with HEVC/H.264 transform units and survive 4:2:0 subsampling & QP noise.
pub const REACTIVE_BLOCK_PX: u32 = 8;

/// Top-left X origin of the 2-row × 32-column reactive header strip (`256×16` px).
pub const REACTIVE_STRIP_X: u32 = 16;

/// Top-left Y origin of the reactive header strip (immediately below the `frame_id` barcode).
pub const REACTIVE_STRIP_Y: u32 = BARCODE_HEIGHT + 8;

/// Columns per row in the 64-bit reactive header strip (2 rows × 32 cols = 64 bits).
const REACTIVE_COLS: u32 = 32;
const REACTIVE_ROWS: u32 = 2;
const REACTIVE_TOTAL_BITS: usize = (REACTIVE_COLS * REACTIVE_ROWS) as usize; // 64 bits

/// Bit-level header layout (64 bits total):
/// - Bits  0..4  : calibration preamble `[1, 0, 1, 0]`
/// - Bits  4..20 : `cursor_x_q16` (LSB first)
/// - Bits 20..36 : `cursor_y_q16` (LSB first)
/// - Bits 36..52 : `last_input_seq_low16` (LSB first)
/// - Bits 52..60 : CRC-8 checksum over the 6 payload bytes
/// - Bits 60..64 : calibration trailer `[0, 1, 0, 1]`
const PREAMBLE: [bool; 4] = [true, false, true, false];
const TRAILER: [bool; 4] = [false, true, false, true];

/// Decoded or encoded reactive cursor/input stamp embedded into each Tier-B1 frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ReactiveFrameStamp {
    pub cursor_x_q16: u16,
    pub cursor_y_q16: u16,
    pub last_input_seq_low16: u16,
}

impl ReactiveFrameStamp {
    /// Construct a stamp from normalized `[0.0, 1.0]` cursor coordinates and a 64-bit input seq.
    #[must_use]
    pub fn from_norm(x_norm: f32, y_norm: f32, last_input_seq: u64) -> Self {
        let x = (x_norm.clamp(0.0, 1.0) * 65_535.0).round() as u16;
        let y = (y_norm.clamp(0.0, 1.0) * 65_535.0).round() as u16;
        Self {
            cursor_x_q16: x,
            cursor_y_q16: y,
            last_input_seq_low16: (last_input_seq & 0xFFFF) as u16,
        }
    }

    /// Convert quantized 16-bit cursor coordinates back into normalized `[0.0, 1.0]` space.
    #[must_use]
    pub fn to_norm(self) -> (f32, f32) {
        (
            self.cursor_x_q16 as f32 / 65_535.0,
            self.cursor_y_q16 as f32 / 65_535.0,
        )
    }

    /// Convert quantized coordinates to pixel coordinates on a `width × height` surface.
    #[must_use]
    pub fn to_pixels(self, width: u32, height: u32) -> (u32, u32) {
        let (xn, yn) = self.to_norm();
        let px =
            ((xn * width.saturating_sub(1) as f32).round() as u32).min(width.saturating_sub(1));
        let py =
            ((yn * height.saturating_sub(1) as f32).round() as u32).min(height.saturating_sub(1));
        (px, py)
    }
}

fn crc8_stamp(stamp: ReactiveFrameStamp) -> u8 {
    let bytes = [
        (stamp.cursor_x_q16 & 0xFF) as u8,
        (stamp.cursor_x_q16 >> 8) as u8,
        (stamp.cursor_y_q16 & 0xFF) as u8,
        (stamp.cursor_y_q16 >> 8) as u8,
        (stamp.last_input_seq_low16 & 0xFF) as u8,
        (stamp.last_input_seq_low16 >> 8) as u8,
    ];
    crc8_with_init(&bytes, 0xA5)
}

/// CRC-8 (poly `0x07`, MSB-first) with a caller-chosen init so distinct strips never cross-decode.
fn crc8_with_init(bytes: &[u8], init: u8) -> u8 {
    let mut crc: u8 = init;
    for &b in bytes {
        crc ^= b;
        for _ in 0..8 {
            if (crc & 0x80) != 0 {
                crc = (crc << 1) ^ 0x07;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

fn stamp_to_bits(stamp: ReactiveFrameStamp) -> [bool; REACTIVE_TOTAL_BITS] {
    let mut bits = [false; REACTIVE_TOTAL_BITS];
    bits[..4].copy_from_slice(&PREAMBLE);
    for i in 0..16 {
        bits[4 + i] = ((stamp.cursor_x_q16 >> i) & 1) != 0;
        bits[20 + i] = ((stamp.cursor_y_q16 >> i) & 1) != 0;
        bits[36 + i] = ((stamp.last_input_seq_low16 >> i) & 1) != 0;
    }
    let crc = crc8_stamp(stamp);
    for i in 0..8 {
        bits[52 + i] = ((crc >> i) & 1) != 0;
    }
    bits[60..64].copy_from_slice(&TRAILER);
    bits
}

/// Paint a 64-bit 2×32 strip of 8×8 solid-luma cells at `(REACTIVE_STRIP_X, y0)` surrounded by a
/// 2 px dark guard band.
fn paint_strip_bits(
    rgba: &mut [u8],
    width: u32,
    height: u32,
    y0: u32,
    bits: &[bool; REACTIVE_TOTAL_BITS],
) {
    let mut fill = |x: u32, y: u32, v: u8| {
        if x < width && y < height {
            let off = ((y * width + x) * 4) as usize;
            rgba[off] = v;
            rgba[off + 1] = v;
            rgba[off + 2] = v;
            rgba[off + 3] = 255;
        }
    };
    let strip_w = REACTIVE_COLS * REACTIVE_BLOCK_PX;
    let strip_h = REACTIVE_ROWS * REACTIVE_BLOCK_PX;
    for y in y0.saturating_sub(2)..(y0 + strip_h + 2).min(height) {
        for x in REACTIVE_STRIP_X.saturating_sub(2)..(REACTIVE_STRIP_X + strip_w + 2).min(width) {
            fill(x, y, 12);
        }
    }
    for (bit_idx, &bit_on) in bits.iter().enumerate() {
        let row = (bit_idx as u32) / REACTIVE_COLS;
        let col = (bit_idx as u32) % REACTIVE_COLS;
        let bx = REACTIVE_STRIP_X + col * REACTIVE_BLOCK_PX;
        let by = y0 + row * REACTIVE_BLOCK_PX;
        let v = if bit_on { 240 } else { 16 };
        for y in by..(by + REACTIVE_BLOCK_PX) {
            for x in bx..(bx + REACTIVE_BLOCK_PX) {
                fill(x, y, v);
            }
        }
    }
}

/// Sample a 64-bit strip at `(REACTIVE_STRIP_X, y0)`: averages the inner 4×4 core of each 8×8
/// block (immune to HEVC deblocking ringing), calibrates an adaptive luma threshold from the
/// preamble/trailer cells, and verifies both calibration markers.
fn sample_strip_bits(
    rgba: &[u8],
    width: u32,
    height: u32,
    y0: u32,
) -> Option<[bool; REACTIVE_TOTAL_BITS]> {
    let min_w = REACTIVE_STRIP_X + REACTIVE_COLS * REACTIVE_BLOCK_PX;
    let min_h = y0 + REACTIVE_ROWS * REACTIVE_BLOCK_PX;
    if width < min_w || height < min_h || rgba.len() < (width as usize * height as usize * 4) {
        return None;
    }

    let mut lumas = [0.0f64; REACTIVE_TOTAL_BITS];
    for (bit_idx, luma_slot) in lumas.iter_mut().enumerate() {
        let row = (bit_idx as u32) / REACTIVE_COLS;
        let col = (bit_idx as u32) % REACTIVE_COLS;
        let bx = REACTIVE_STRIP_X + col * REACTIVE_BLOCK_PX;
        let by = y0 + row * REACTIVE_BLOCK_PX;
        let mut sum_y = 0.0f64;
        for y in (by + 2)..(by + REACTIVE_BLOCK_PX - 2) {
            for x in (bx + 2)..(bx + REACTIVE_BLOCK_PX - 2) {
                let off = ((y * width + x) * 4) as usize;
                let r = rgba[off] as f64;
                let g = rgba[off + 1] as f64;
                let b = rgba[off + 2] as f64;
                sum_y += 0.2126 * r + 0.7152 * g + 0.0722 * b;
            }
        }
        *luma_slot = sum_y / 16.0;
    }

    // Calibrate white/black reference levels from preamble [1,0,1,0] and trailer [0,1,0,1].
    let cal_high = (lumas[0] + lumas[2] + lumas[61] + lumas[63]) * 0.25;
    let cal_low = (lumas[1] + lumas[3] + lumas[60] + lumas[62]) * 0.25;
    if cal_high - cal_low < 60.0 {
        return None;
    }
    let threshold = (cal_high + cal_low) * 0.5;

    let mut bits = [false; REACTIVE_TOTAL_BITS];
    for (bit, &luma) in bits.iter_mut().zip(lumas.iter()) {
        *bit = luma >= threshold;
    }
    if bits[..4] != PREAMBLE || bits[60..64] != TRAILER {
        return None;
    }
    Some(bits)
}

/// Pure-Rust Tier-B1 synthetic test-card generator that stamps a high-contrast target box at
/// `(cursor_x, cursor_y)` plus a 64-bit HEVC-robust 8×8 solid-luma header strip encoding
/// `(cursor_x_q16, cursor_y_q16, last_input_seq_low16)`.
#[derive(Debug, Clone, Copy)]
pub struct MouseReactiveTestCard {
    width: u32,
    height: u32,
}

impl MouseReactiveTestCard {
    /// Create a generator for an even-dimensioned frame (`width >= 320`, `height >= 240`).
    #[must_use]
    pub fn new(width: u32, height: u32) -> Self {
        assert!(
            width >= 320 && height >= 240 && width.is_multiple_of(2) && height.is_multiple_of(2),
            "MouseReactiveTestCard requires even dimensions >= 320x240, got {width}x{height}"
        );
        Self { width, height }
    }

    #[must_use]
    pub const fn width(self) -> u32 {
        self.width
    }

    #[must_use]
    pub const fn height(self) -> u32 {
        self.height
    }

    /// Render an RGBA8 frame containing:
    /// 1. 16-bit `frame_id` top barcode (compatible with `plugged_in_media::decode_barcode_rgba`)
    /// 2. BT.709 color bar reference strip along the bottom
    /// 3. High-contrast crosshair target box centered at `stamp`'s `(cursor_x, cursor_y)`
    /// 4. 8×8 solid-luma reactive header strip encoding `(cursor_x_q16, cursor_y_q16, last_input_seq_low16)`
    #[must_use]
    pub fn render_rgba(self, frame_id: u32, stamp: ReactiveFrameStamp) -> Vec<u8> {
        self.render_rgba_with_overlay(frame_id, stamp, |_| {})
    }

    /// Render the Tier-B1 card, invoking `overlay` on the RGBA buffer after the background and
    /// color bars are drawn but before the target box, barcode and header strip are stamped, so
    /// metadata bands and the cursor target always stay on top of any overlay content.
    fn render_rgba_with_overlay(
        self,
        frame_id: u32,
        stamp: ReactiveFrameStamp,
        overlay: impl FnOnce(&mut [u8]),
    ) -> Vec<u8> {
        let w = self.width;
        let h = self.height;
        let mut rgba = vec![0u8; (w * h * 4) as usize];

        let set_px = |buf: &mut [u8], x: u32, y: u32, r: u8, g: u8, b: u8| {
            if x < w && y < h {
                let off = ((y * w + x) * 4) as usize;
                buf[off] = r;
                buf[off + 1] = g;
                buf[off + 2] = b;
                buf[off + 3] = 255;
            }
        };

        // 0. Dark grid background (#181A20 with subtle 64 px grid lines for motion vectors).
        for y in 0..h {
            for x in 0..w {
                let grid = x.is_multiple_of(64) || y.is_multiple_of(64);
                let (r, g, b) = if grid { (40, 44, 54) } else { (24, 26, 32) };
                set_px(&mut rgba, x, y, r, g, b);
            }
        }

        // 1. Bottom BT.709 reference color bars (32 px strip).
        let bar_h = 32u32.min(h / 6);
        let bar_y0 = h.saturating_sub(bar_h);
        let bar_w = w / COLOR_BARS.len() as u32;
        for (i, &(_, r, g, b)) in COLOR_BARS.iter().enumerate() {
            let x0 = i as u32 * bar_w;
            let x1 = if i + 1 == COLOR_BARS.len() {
                w
            } else {
                (i as u32 + 1) * bar_w
            };
            for y in bar_y0..h {
                for x in x0..x1 {
                    set_px(&mut rgba, x, y, r, g, b);
                }
            }
        }

        // 1b. Caller overlay (e.g. hover zones + crisp text grid for `HoverHighlightCard`).
        overlay(&mut rgba);

        // 2. High-contrast target box at `(cx, cy)` (magenta/white 32×32 box with dark halo).
        // Rendered before top barcode & reactive header strip so metadata bands are never corrupted.
        let (cx, cy) = stamp.to_pixels(w, h);
        let half = 16i32;
        for dy in -(half + 2)..=(half + 2) {
            for dx in -(half + 2)..=(half + 2) {
                let px = cx as i32 + dx;
                let py = cy as i32 + dy;
                if px < 0 || py < 0 || px >= w as i32 || py >= h as i32 {
                    continue;
                }
                let adx = dx.abs();
                let ady = dy.abs();
                let (r, g, b) = if adx > half || ady > half {
                    (12, 12, 12) // dark contrast halo
                } else if adx <= 2 || ady <= 2 {
                    (250, 250, 250) // bright white crosshair
                } else {
                    (250, 20, 250) // high-chroma magenta target body
                };
                set_px(&mut rgba, px as u32, py as u32, r, g, b);
            }
        }

        // 3. Top 20-cell 16-bit frame_id barcode (y = 0..BARCODE_HEIGHT).
        const BARCODE_CELLS: u32 = 20;
        let cell_w = w / BARCODE_CELLS;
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
            let x1 = if cell + 1 == BARCODE_CELLS {
                w
            } else {
                (cell + 1) * cell_w
            };
            for y in 0..BARCODE_HEIGHT {
                for x in x0..x1 {
                    set_px(&mut rgba, x, y, v, v, v);
                }
            }
        }

        // 4. Stamp reactive 64-bit header strip LAST so cursor target box never corrupts bits
        // (painted with a 2 px dark guard band for clean DCT edges).
        paint_strip_bits(&mut rgba, w, h, REACTIVE_STRIP_Y, &stamp_to_bits(stamp));

        rgba
    }

    /// Render the test card directly to BT.709 Full-Range NV12 alongside its reference RGBA8.
    #[must_use]
    pub fn render_nv12(self, frame_id: u32, stamp: ReactiveFrameStamp) -> (Nv12Buffer, Vec<u8>) {
        let rgba = self.render_rgba(frame_id, stamp);
        let nv12 = rgba_to_nv12_bt709_full(&rgba, self.width, self.height);
        (nv12, rgba)
    }
}

/// Decode the 64-bit 8×8 solid-luma reactive header strip from a rendered RGBA8 frame.
///
/// Samples only the inner 4×4 core of each 8×8 block (immune to HEVC deblocking ringing),
/// calibrates an adaptive luma threshold from the preamble/trailer cells, and verifies
/// both calibration markers and the CRC-8 checksum.
#[must_use]
pub fn decode_reactive_header(rgba: &[u8], width: u32, height: u32) -> Option<ReactiveFrameStamp> {
    let bits = sample_strip_bits(rgba, width, height, REACTIVE_STRIP_Y)?;

    let mut cursor_x_q16 = 0u16;
    let mut cursor_y_q16 = 0u16;
    let mut last_input_seq_low16 = 0u16;
    for i in 0..16 {
        if bits[4 + i] {
            cursor_x_q16 |= 1u16 << i;
        }
        if bits[20 + i] {
            cursor_y_q16 |= 1u16 << i;
        }
        if bits[36 + i] {
            last_input_seq_low16 |= 1u16 << i;
        }
    }

    let mut rx_crc = 0u8;
    for i in 0..8 {
        if bits[52 + i] {
            rx_crc |= 1u8 << i;
        }
    }

    let stamp = ReactiveFrameStamp {
        cursor_x_q16,
        cursor_y_q16,
        last_input_seq_low16,
    };
    if crc8_stamp(stamp) != rx_crc {
        return None;
    }
    Some(stamp)
}

/// Locate the centroid of the high-contrast magenta target box in an RGBA8 frame.
/// Useful for independent pixel-position verification alongside [`decode_reactive_header`].
#[must_use]
pub fn locate_target_box(rgba: &[u8], width: u32, height: u32) -> Option<(u32, u32)> {
    if rgba.len() < (width as usize * height as usize * 4) {
        return None;
    }
    // Exclude bottom color-bar band where a magenta bar also exists.
    let bar_h = 32u32.min(height / 6);
    let scan_y_max = height.saturating_sub(bar_h);

    let mut sum_x: u64 = 0;
    let mut sum_y: u64 = 0;
    let mut count: u64 = 0;
    for y in BARCODE_HEIGHT..scan_y_max {
        for x in 0..width {
            let off = ((y * width + x) * 4) as usize;
            let r = rgba[off];
            let g = rgba[off + 1];
            let b = rgba[off + 2];
            // High-chroma magenta body: R > 180, B > 180, G < 90.
            if r > 180 && b > 180 && g < 90 {
                sum_x += x as u64;
                sum_y += y as u64;
                count += 1;
            }
        }
    }
    if count < 32 {
        return None;
    }
    Some(((sum_x / count) as u32, (sum_y / count) as u32))
}

// ---------------------------------------------------------------------------
// Golden-Pair Real-Content SSIM, PSNR & Chroma Subsampling Oracle
// ---------------------------------------------------------------------------

/// Visual quality comparison metrics between a pre-encode reference RGBA8 frame and a
/// post-decode viewer RGBA8 frame for the same `frame_id`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GoldenPairMetrics {
    pub width: u32,
    pub height: u32,
    /// Mean 8×8 windowed luminance SSIM (`0.0..=1.0`, `1.0` for identical frames).
    pub ssim: f64,
    /// RGB Peak Signal-to-Noise Ratio in dB (capped at `99.99` dB for identical frames).
    pub psnr_db: f64,
    /// Luminance-only PSNR in dB (capped at `99.99` dB for identical frames).
    pub luma_psnr_db: f64,
    /// Maximum BT.709 chroma (`Cb` or `Cr`) absolute pixel error across the frame (`0..=255`).
    pub max_chroma_delta: f64,
    /// Mean BT.709 chroma `(|ΔCb| + |ΔCr|) / 2` across all pixels.
    pub mean_chroma_delta: f64,
    /// Whether the pair satisfies the §3 LAN visual quality budget (`PSNR >= 38 dB`, `SSIM >= 0.97`).
    pub passes_lan_gate: bool,
}

#[inline]
fn rgba_to_bt709_ycbcr_f64(r: u8, g: u8, b: u8) -> (f64, f64, f64) {
    let rf = r as f64;
    let gf = g as f64;
    let bf = b as f64;
    let y = 0.2126 * rf + 0.7152 * gf + 0.0722 * bf;
    let cb = -0.1146 * rf - 0.3854 * gf + 0.5000 * bf + 128.0;
    let cr = 0.5000 * rf - 0.4542 * gf - 0.0458 * bf + 128.0;
    (y, cb, cr)
}

/// Compare a pre-encode reference RGBA8 frame against a post-decode RGBA8 frame.
///
/// Computes 8×8 windowed standard luminance SSIM (Wang et al., `C1=(0.01*255)^2`,
/// `C2=(0.03*255)^2`), RGB & luma PSNR dB, and BT.709 chroma subsampling error
/// (`max_chroma_delta`, `mean_chroma_delta`) with zero external crates.
pub fn compare_golden_pair(
    ref_rgba: &[u8],
    test_rgba: &[u8],
    width: u32,
    height: u32,
) -> Result<GoldenPairMetrics, String> {
    if width < 8 || height < 8 {
        return Err(format!(
            "golden-pair frame must be at least 8x8, got {width}x{height}"
        ));
    }
    let expected_len = (width as usize)
        .checked_mul(height as usize)
        .and_then(|p| p.checked_mul(4))
        .ok_or_else(|| "frame dimensions overflow usize".to_owned())?;
    if ref_rgba.len() != expected_len || test_rgba.len() != expected_len {
        return Err(format!(
            "RGBA length mismatch: expected {expected_len}, got ref={} test={}",
            ref_rgba.len(),
            test_rgba.len()
        ));
    }

    let pixels = (width as usize) * (height as usize);
    let mut y_ref = Vec::with_capacity(pixels);
    let mut y_test = Vec::with_capacity(pixels);

    let mut rgb_sq_err = 0.0f64;
    let mut y_sq_err = 0.0f64;
    let mut max_chroma_delta = 0.0f64;
    let mut sum_chroma_delta = 0.0f64;

    for i in 0..pixels {
        let off = i * 4;
        let (rr, rg, rb) = (ref_rgba[off], ref_rgba[off + 1], ref_rgba[off + 2]);
        let (tr, tg, tb) = (test_rgba[off], test_rgba[off + 1], test_rgba[off + 2]);

        let dr = rr as f64 - tr as f64;
        let dg = rg as f64 - tg as f64;
        let db = rb as f64 - tb as f64;
        rgb_sq_err += dr * dr + dg * dg + db * db;

        let (yr, cbr, crr) = rgba_to_bt709_ycbcr_f64(rr, rg, rb);
        let (yt, cbt, crt) = rgba_to_bt709_ycbcr_f64(tr, tg, tb);
        y_ref.push(yr);
        y_test.push(yt);

        let dy = yr - yt;
        y_sq_err += dy * dy;

        let dcb = (cbr - cbt).abs();
        let dcr = (crr - crt).abs();
        max_chroma_delta = max_chroma_delta.max(dcb).max(dcr);
        sum_chroma_delta += (dcb + dcr) * 0.5;
    }

    let rgb_mse = rgb_sq_err / (pixels as f64 * 3.0);
    let y_mse = y_sq_err / (pixels as f64);
    let psnr_db = if rgb_mse <= 1e-12 {
        99.99
    } else {
        (10.0 * ((255.0 * 255.0) / rgb_mse).log10()).min(99.99)
    };
    let luma_psnr_db = if y_mse <= 1e-12 {
        99.99
    } else {
        (10.0 * ((255.0 * 255.0) / y_mse).log10()).min(99.99)
    };

    // 8×8 windowed luminance SSIM (Wang et al. 2004).
    const C1: f64 = (0.01 * 255.0) * (0.01 * 255.0); // 6.5025
    const C2: f64 = (0.03 * 255.0) * (0.03 * 255.0); // 58.5225

    let blocks_x = (width / 8) as usize;
    let blocks_y = (height / 8) as usize;
    let w_usize = width as usize;
    let mut ssim_sum = 0.0f64;
    let mut block_count = 0usize;

    for by in 0..blocks_y {
        for bx in 0..blocks_x {
            let mut sum_x = 0.0f64;
            let mut sum_y = 0.0f64;
            for dy in 0..8 {
                let row = (by * 8 + dy) * w_usize + bx * 8;
                for dx in 0..8 {
                    sum_x += y_ref[row + dx];
                    sum_y += y_test[row + dx];
                }
            }
            let mu_x = sum_x / 64.0;
            let mu_y = sum_y / 64.0;

            let mut var_x = 0.0f64;
            let mut var_y = 0.0f64;
            let mut cov_xy = 0.0f64;
            for dy in 0..8 {
                let row = (by * 8 + dy) * w_usize + bx * 8;
                for dx in 0..8 {
                    let dx_val = y_ref[row + dx] - mu_x;
                    let dy_val = y_test[row + dx] - mu_y;
                    var_x += dx_val * dx_val;
                    var_y += dy_val * dy_val;
                    cov_xy += dx_val * dy_val;
                }
            }
            // Unbiased 1/(N-1) variance/covariance per standard SSIM definition.
            var_x /= 63.0;
            var_y /= 63.0;
            cov_xy /= 63.0;

            let num = (2.0 * mu_x * mu_y + C1) * (2.0 * cov_xy + C2);
            let den = (mu_x * mu_x + mu_y * mu_y + C1) * (var_x + var_y + C2);
            ssim_sum += (num / den).clamp(-1.0, 1.0);
            block_count += 1;
        }
    }

    let ssim = if block_count > 0 {
        ssim_sum / block_count as f64
    } else {
        0.0
    };
    let mean_chroma_delta = sum_chroma_delta / pixels as f64;
    let passes_lan_gate = psnr_db >= 38.0 && ssim >= 0.97;

    Ok(GoldenPairMetrics {
        width,
        height,
        ssim,
        psnr_db,
        luma_psnr_db,
        max_chroma_delta,
        mean_chroma_delta,
        passes_lan_gate,
    })
}

// ---------------------------------------------------------------------------
// Unique-ID Hover-to-Highlight Card (Tier B1+): 32-bit stimulus strip + 16 target zones
// ---------------------------------------------------------------------------

/// Top-left Y origin of the 64-bit unique-stimulus strip (directly below the reactive header
/// strip, sharing its X origin, 8×8 cell geometry and calibration preamble/trailer).
pub const UNIQUE_STIMULUS_STRIP_Y: u32 = REACTIVE_STRIP_Y + REACTIVE_ROWS * REACTIVE_BLOCK_PX + 8;

/// CRC-8 init for the unique-stimulus strip (distinct from the reactive header's `0xA5`).
const UNIQUE_STRIP_CRC_INIT: u8 = 0x5A;

/// Number of distinct, non-overlapping high-contrast hover target zones (`4 × 4` grid).
pub const HOVER_ZONE_COUNT: u16 = 16;
/// Columns in the hover zone grid.
pub const HOVER_ZONE_COLS: u16 = 4;
/// Rows in the hover zone grid.
pub const HOVER_ZONE_ROWS: u16 = 4;

/// Normalized hover-zone grid bounds. The band sits below every metadata strip and above the
/// bottom color bars on every supported (`>= 320×240`) card size.
const HOVER_ZONE_X0_NORM: f32 = 0.0625;
const HOVER_ZONE_X1_NORM: f32 = 0.9375;
const HOVER_ZONE_Y0_NORM: f32 = 0.45;
const HOVER_ZONE_Y1_NORM: f32 = 0.85;
/// Pixel inset applied on every side of each zone so neighbouring zones never touch.
const HOVER_ZONE_INSET_PX: u32 = 3;

/// Highlight fill colour (amber) rendered inside the zone targeted by the active stimulus.
pub const HOVER_HIGHLIGHT_RGB: (u8, u8, u8) = (250, 210, 20);

/// Decoded or encoded unique hover stimulus stamp (`32-bit stimulus_id + 16-bit target_zone`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UniqueStimulusStamp {
    /// Unique, strictly increasing stimulus ID (`0` = no stimulus applied yet).
    pub stimulus_id: u32,
    /// Target hover zone (`0..HOVER_ZONE_COUNT`).
    pub target_zone: u16,
}

fn unique_stamp_crc(stamp: UniqueStimulusStamp) -> u8 {
    let id = stamp.stimulus_id.to_le_bytes();
    let zone = stamp.target_zone.to_le_bytes();
    crc8_with_init(
        &[id[0], id[1], id[2], id[3], zone[0], zone[1]],
        UNIQUE_STRIP_CRC_INIT,
    )
}

/// Bit layout (64 bits): preamble `[1,0,1,0]` · `stimulus_id` 32 bits LSB-first ·
/// `target_zone` 16 bits LSB-first · CRC-8 · trailer `[0,1,0,1]`.
fn unique_stamp_to_bits(stamp: UniqueStimulusStamp) -> [bool; REACTIVE_TOTAL_BITS] {
    let mut bits = [false; REACTIVE_TOTAL_BITS];
    bits[..4].copy_from_slice(&PREAMBLE);
    for i in 0..32 {
        bits[4 + i] = ((stamp.stimulus_id >> i) & 1) != 0;
    }
    for i in 0..16 {
        bits[36 + i] = ((stamp.target_zone >> i) & 1) != 0;
    }
    let crc = unique_stamp_crc(stamp);
    for i in 0..8 {
        bits[52 + i] = ((crc >> i) & 1) != 0;
    }
    bits[60..64].copy_from_slice(&TRAILER);
    bits
}

/// Stamp the 64-bit unique-stimulus strip into an RGBA8 frame at [`UNIQUE_STIMULUS_STRIP_Y`].
pub fn encode_unique_stimulus_strip(
    rgba: &mut [u8],
    width: u32,
    height: u32,
    stamp: UniqueStimulusStamp,
) -> Result<(), String> {
    let min_w = REACTIVE_STRIP_X + REACTIVE_COLS * REACTIVE_BLOCK_PX + 2;
    let min_h = UNIQUE_STIMULUS_STRIP_Y + REACTIVE_ROWS * REACTIVE_BLOCK_PX + 2;
    if width < min_w || height < min_h {
        return Err(format!(
            "unique stimulus strip needs >= {min_w}x{min_h}, got {width}x{height}"
        ));
    }
    if rgba.len() < (width as usize) * (height as usize) * 4 {
        return Err("RGBA buffer shorter than width*height*4".to_owned());
    }
    paint_strip_bits(
        rgba,
        width,
        height,
        UNIQUE_STIMULUS_STRIP_Y,
        &unique_stamp_to_bits(stamp),
    );
    Ok(())
}

/// Decode the 64-bit unique-stimulus strip (calibration markers + CRC-8 verified).
#[must_use]
pub fn decode_unique_stimulus_strip(
    rgba: &[u8],
    width: u32,
    height: u32,
) -> Option<UniqueStimulusStamp> {
    let bits = sample_strip_bits(rgba, width, height, UNIQUE_STIMULUS_STRIP_Y)?;
    let mut stimulus_id = 0u32;
    for i in 0..32 {
        if bits[4 + i] {
            stimulus_id |= 1u32 << i;
        }
    }
    let mut target_zone = 0u16;
    for i in 0..16 {
        if bits[36 + i] {
            target_zone |= 1u16 << i;
        }
    }
    let mut rx_crc = 0u8;
    for i in 0..8 {
        if bits[52 + i] {
            rx_crc |= 1u8 << i;
        }
    }
    let stamp = UniqueStimulusStamp {
        stimulus_id,
        target_zone,
    };
    (unique_stamp_crc(stamp) == rx_crc).then_some(stamp)
}

/// Normalized `(x, y)` center of hover `zone` (wraps modulo [`HOVER_ZONE_COUNT`]).
#[must_use]
pub fn hover_zone_center_norm(zone: u16) -> (f32, f32) {
    let z = zone % HOVER_ZONE_COUNT;
    let col = f32::from(z % HOVER_ZONE_COLS);
    let row = f32::from(z / HOVER_ZONE_COLS);
    let cw = (HOVER_ZONE_X1_NORM - HOVER_ZONE_X0_NORM) / f32::from(HOVER_ZONE_COLS);
    let ch = (HOVER_ZONE_Y1_NORM - HOVER_ZONE_Y0_NORM) / f32::from(HOVER_ZONE_ROWS);
    (
        HOVER_ZONE_X0_NORM + (col + 0.5) * cw,
        HOVER_ZONE_Y0_NORM + (row + 0.5) * ch,
    )
}

/// Pixel rectangle `(x0, y0, x1, y1)` (exclusive upper bounds) of hover `zone` on a
/// `width × height` card. Neighbouring zones never overlap (`2 × 3 px` gutter).
#[must_use]
pub fn hover_zone_rect_px(zone: u16, width: u32, height: u32) -> (u32, u32, u32, u32) {
    let z = zone % HOVER_ZONE_COUNT;
    let col = f32::from(z % HOVER_ZONE_COLS);
    let row = f32::from(z / HOVER_ZONE_COLS);
    let cw = (HOVER_ZONE_X1_NORM - HOVER_ZONE_X0_NORM) / f32::from(HOVER_ZONE_COLS);
    let ch = (HOVER_ZONE_Y1_NORM - HOVER_ZONE_Y0_NORM) / f32::from(HOVER_ZONE_ROWS);
    let px = |n: f32, dim: u32| (n * dim as f32).round() as u32;
    let x0 = px(HOVER_ZONE_X0_NORM + col * cw, width) + HOVER_ZONE_INSET_PX;
    let x1 = px(HOVER_ZONE_X0_NORM + (col + 1.0) * cw, width).saturating_sub(HOVER_ZONE_INSET_PX);
    let y0 = px(HOVER_ZONE_Y0_NORM + row * ch, height) + HOVER_ZONE_INSET_PX;
    let y1 = px(HOVER_ZONE_Y0_NORM + (row + 1.0) * ch, height).saturating_sub(HOVER_ZONE_INSET_PX);
    (x0, y0, x1.max(x0), y1.max(y0))
}

/// Clean-room 3×5 digit bitmaps (`row`-major, 3 LSBs per row, MSB = leftmost pixel).
const DIGITS_3X5: [[u8; 5]; 10] = [
    [0b111, 0b101, 0b101, 0b101, 0b111],
    [0b010, 0b110, 0b010, 0b010, 0b111],
    [0b111, 0b001, 0b111, 0b100, 0b111],
    [0b111, 0b001, 0b111, 0b001, 0b111],
    [0b101, 0b101, 0b111, 0b001, 0b001],
    [0b111, 0b100, 0b111, 0b001, 0b111],
    [0b111, 0b100, 0b111, 0b101, 0b111],
    [0b111, 0b001, 0b010, 0b010, 0b010],
    [0b111, 0b101, 0b111, 0b101, 0b111],
    [0b111, 0b101, 0b111, 0b001, 0b111],
];

fn fill_rect(
    rgba: &mut [u8],
    width: u32,
    height: u32,
    rect: (u32, u32, u32, u32),
    rgb: (u8, u8, u8),
) {
    let (x0, y0, x1, y1) = rect;
    for y in y0..y1.min(height) {
        for x in x0..x1.min(width) {
            let off = ((y * width + x) * 4) as usize;
            rgba[off] = rgb.0;
            rgba[off + 1] = rgb.1;
            rgba[off + 2] = rgb.2;
            rgba[off + 3] = 255;
        }
    }
}

/// Draw the 16 hover zones as a crisp, high-contrast text grid: 2 px light outlines, dark
/// bodies, and a two-digit zone label rendered with hard 1-px-aligned glyph edges. The zone
/// targeted by `highlight` is filled with [`HOVER_HIGHLIGHT_RGB`] and labelled in black.
fn draw_hover_zone_grid(rgba: &mut [u8], width: u32, height: u32, highlight: Option<u16>) {
    let scale = if height >= 720 { 4 } else { 2 };
    for zone in 0..HOVER_ZONE_COUNT {
        let (x0, y0, x1, y1) = hover_zone_rect_px(zone, width, height);
        if x1 <= x0 + 4 || y1 <= y0 + 4 {
            continue;
        }
        let lit = highlight == Some(zone);
        fill_rect(rgba, width, height, (x0, y0, x1, y1), (210, 214, 224));
        let body = if lit {
            HOVER_HIGHLIGHT_RGB
        } else {
            (34, 38, 50)
        };
        fill_rect(rgba, width, height, (x0 + 2, y0 + 2, x1 - 2, y1 - 2), body);

        let ink = if lit { (12, 12, 12) } else { (248, 248, 248) };
        let label = [zone / 10, zone % 10];
        let glyph_w = 3 * scale;
        let glyph_h = 5 * scale;
        let mut gx = x0 + 5;
        let gy = y0 + 4;
        if gy + glyph_h + 2 > y1 {
            continue;
        }
        for digit in label {
            for (row, bits) in DIGITS_3X5[digit as usize].iter().enumerate() {
                for col in 0..3u32 {
                    if (bits >> (2 - col)) & 1 == 0 {
                        continue;
                    }
                    let px0 = gx + col * scale;
                    let py0 = gy + row as u32 * scale;
                    fill_rect(
                        rgba,
                        width,
                        height,
                        (px0, py0, px0 + scale, py0 + scale),
                        ink,
                    );
                }
            }
            gx += glyph_w + scale;
        }
    }
}

/// Locate which hover zone is rendered highlighted (amber) in an RGBA8 frame, independently of
/// the unique-stimulus strip. Returns the zone with the most amber pixels when they cover at
/// least 5% of that zone's area (and at least 48 px). Unlit zones contain no amber at all, so
/// the low floor tolerates the cursor target box covering most of a small zone.
#[must_use]
pub fn locate_highlighted_zone(rgba: &[u8], width: u32, height: u32) -> Option<u16> {
    if rgba.len() < (width as usize) * (height as usize) * 4 {
        return None;
    }
    let mut best: Option<(u16, u64)> = None;
    for zone in 0..HOVER_ZONE_COUNT {
        let (x0, y0, x1, y1) = hover_zone_rect_px(zone, width, height);
        let area = u64::from(x1.saturating_sub(x0)) * u64::from(y1.saturating_sub(y0));
        if area == 0 {
            continue;
        }
        let mut amber = 0u64;
        for y in y0..y1.min(height) {
            for x in x0..x1.min(width) {
                let off = ((y * width + x) * 4) as usize;
                if rgba[off] > 200 && rgba[off + 1] > 150 && rgba[off + 2] < 90 {
                    amber += 1;
                }
            }
        }
        if amber >= 48 && amber * 20 >= area && best.is_none_or(|(_, n)| amber > n) {
            best = Some((zone, amber));
        }
    }
    best.map(|(zone, _)| zone)
}

/// Tier-B1 hover-to-highlight card: the full [`MouseReactiveTestCard`] (frame barcode, 64-bit
/// cursor/seq strip, color bars, magenta cursor target) plus a 16-zone crisp text grid whose
/// targeted zone lights up, and a second 64-bit strip carrying the unique `stimulus_id` and
/// `target_zone` the frame reacts to.
#[derive(Debug, Clone, Copy)]
pub struct HoverHighlightCard {
    base: MouseReactiveTestCard,
}

impl HoverHighlightCard {
    /// Create a generator for an even-dimensioned frame (`width >= 320`, `height >= 240`).
    #[must_use]
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            base: MouseReactiveTestCard::new(width, height),
        }
    }

    #[must_use]
    pub const fn base(self) -> MouseReactiveTestCard {
        self.base
    }

    /// Render RGBA8. A `stimulus.stimulus_id == 0` renders no highlighted zone.
    #[must_use]
    pub fn render_rgba(
        self,
        frame_id: u32,
        stamp: ReactiveFrameStamp,
        stimulus: UniqueStimulusStamp,
    ) -> Vec<u8> {
        let (w, h) = (self.base.width, self.base.height);
        let highlight = (stimulus.stimulus_id != 0).then_some(stimulus.target_zone);
        let mut rgba = self.base.render_rgba_with_overlay(frame_id, stamp, |buf| {
            draw_hover_zone_grid(buf, w, h, highlight);
        });
        // Dimensions are validated by `MouseReactiveTestCard::new` (>= 320×240), which always
        // fits the strip, so encoding cannot fail here.
        let _ = encode_unique_stimulus_strip(&mut rgba, w, h, stimulus);
        rgba
    }

    /// Render to BT.709 Full-Range NV12 alongside the reference RGBA8.
    #[must_use]
    pub fn render_nv12(
        self,
        frame_id: u32,
        stamp: ReactiveFrameStamp,
        stimulus: UniqueStimulusStamp,
    ) -> (Nv12Buffer, Vec<u8>) {
        let rgba = self.render_rgba(frame_id, stamp, stimulus);
        let nv12 = rgba_to_nv12_bt709_full(&rgba, self.base.width, self.base.height);
        (nv12, rgba)
    }
}

impl MouseReactiveTestCard {
    /// Render this card upgraded with the unique-ID hover zone grid + stimulus strip
    /// (see [`HoverHighlightCard`]). The existing 64-bit cursor/seq strip is unchanged.
    #[must_use]
    pub fn render_hover_rgba(
        self,
        frame_id: u32,
        stamp: ReactiveFrameStamp,
        stimulus: UniqueStimulusStamp,
    ) -> Vec<u8> {
        HoverHighlightCard { base: self }.render_rgba(frame_id, stamp, stimulus)
    }
}

/// Deterministic discrete hover schedule: one stimulus every `interval_ms` (min 1 ms) for
/// `duration_s`, yielding `(ts_ms, stimulus_id, target_zone, x_norm, y_norm)`.
///
/// `stimulus_id` starts at `1` and increases by one per stimulus. Zones cycle through all 16
/// non-overlapping zones with stride 7 (coprime with 16), so consecutive stimuli always target
/// different, non-adjacent-in-sequence zones and a stale frame can never show the right zone.
#[must_use]
pub fn generate_hover_stimuli_schedule(
    duration_s: u32,
    interval_ms: u32,
) -> Vec<(u32, u64, u16, f32, f32)> {
    let total_ms = duration_s.saturating_mul(1_000);
    let step = interval_ms.max(1);
    let mut out = Vec::with_capacity((total_ms / step) as usize + 1);
    let mut t = 0u32;
    let mut i = 0u64;
    while t < total_ms {
        let zone = ((i * 7) % u64::from(HOVER_ZONE_COUNT)) as u16;
        let (x, y) = hover_zone_center_norm(zone);
        out.push((t, i + 1, zone, x, y));
        i += 1;
        t = match t.checked_add(step) {
            Some(next) => next,
            None => break,
        };
    }
    out
}

// ---------------------------------------------------------------------------
// Unique-ID Hover-to-Highlight Oracle (miss/timeout-censored empirical CDF)
// ---------------------------------------------------------------------------

/// Default hover reaction timeout (ms). Unmatched stimuli are censored at this ceiling.
pub const DEFAULT_HOVER_TIMEOUT_MS: f64 = 250.0;

/// One discrete hover stimulus sent by the viewer (viewer monotonic clock).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct HoverStimulus {
    /// Unique, strictly increasing, non-zero stimulus ID.
    pub stimulus_id: u64,
    pub sent_ts_us: u64,
    pub target_zone: u16,
    pub x_norm: f32,
    pub y_norm: f32,
}

/// One displayed frame's observed stimulus echo (viewer monotonic clock).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoverObservation {
    pub observed_ts_us: u64,
    /// Stimulus ID the frame shows (`0` = no stimulus applied yet; ignored).
    pub observed_stimulus_id: u64,
    /// Highlighted zone decoded from pixels, when available.
    pub observed_zone: Option<u16>,
    pub frame_id: u32,
}

/// Hover oracle verdict. Latency percentiles are taken over **every** sent stimulus: misses and
/// timeouts contribute `timeout_ms` (a right-censored ceiling) and are never skipped.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HoverOracleReport {
    pub stimuli_sent: u64,
    pub matched: u64,
    /// Matches that included the expected zone. An echoed sequence alone provides no zone.
    #[serde(default)]
    pub matched_with_zone: u64,
    pub misses: u64,
    pub wrong_matches: u64,
    pub stale_rejections: u64,
    pub reaction_p50_ms: f64,
    pub reaction_p95_ms: f64,
    pub reaction_p99_ms: f64,
    pub reaction_max_ms: f64,
    pub timeout_ms: f64,
    pub p95_censored_by_misses: bool,
    pub passes_gate: bool,
}

/// Unique-ID hover-to-highlight oracle. A stimulus only matches a frame that shows its exact ID
/// (and its zone, when observed), so superseded, stale, duplicate or out-of-order frames can
/// never be credited to a stimulus they do not show.
#[derive(Debug, Clone)]
pub struct HoverOracle {
    timeout_ms: f64,
    stimuli: Vec<HoverStimulus>,
    observations: Vec<HoverObservation>,
}

impl HoverOracle {
    /// Create an oracle. Non-finite or non-positive timeouts fall back to
    /// [`DEFAULT_HOVER_TIMEOUT_MS`].
    #[must_use]
    pub fn new(timeout_ms: f64) -> Self {
        let timeout_ms = if timeout_ms.is_finite() && timeout_ms > 0.0 {
            timeout_ms
        } else {
            DEFAULT_HOVER_TIMEOUT_MS
        };
        Self {
            timeout_ms,
            stimuli: Vec::new(),
            observations: Vec::new(),
        }
    }

    #[must_use]
    pub const fn timeout_ms(&self) -> f64 {
        self.timeout_ms
    }

    #[must_use]
    pub fn stimuli_sent(&self) -> u64 {
        self.stimuli.len() as u64
    }

    /// Register a sent stimulus. IDs must be non-zero and strictly increasing.
    pub fn record_stimulus(&mut self, stimulus: HoverStimulus) -> Result<(), String> {
        if stimulus.stimulus_id == 0 {
            return Err("hover stimulus_id must be >= 1".to_owned());
        }
        if let Some(last) = self.stimuli.last()
            && stimulus.stimulus_id <= last.stimulus_id
        {
            return Err(format!(
                "hover stimulus_id {} is not strictly greater than previous {}",
                stimulus.stimulus_id, last.stimulus_id
            ));
        }
        self.stimuli.push(stimulus);
        Ok(())
    }

    /// Record one displayed-frame observation (in display/arrival order).
    pub fn record_observation(&mut self, observation: HoverObservation) {
        self.observations.push(observation);
    }

    /// Evaluate all observations against all stimuli.
    #[must_use]
    pub fn evaluate(&self) -> HoverOracleReport {
        let timeout_ms = self.timeout_ms;
        let mut matched_dt: BTreeMap<u64, f64> = BTreeMap::new();
        let mut matched_with_zone = 0u64;
        let mut max_matched_id = 0u64;
        let mut wrong_matches = 0u64;
        let mut stale_rejections = 0u64;

        for obs in &self.observations {
            if obs.observed_stimulus_id == 0 {
                continue;
            }
            let Ok(idx) = self
                .stimuli
                .binary_search_by_key(&obs.observed_stimulus_id, |s| s.stimulus_id)
            else {
                // Frame claims a stimulus that was never sent.
                wrong_matches += 1;
                continue;
            };
            let s = &self.stimuli[idx];
            if obs.observed_ts_us < s.sent_ts_us {
                // Displayed before the stimulus was sent: impossible causality.
                stale_rejections += 1;
                continue;
            }
            if let Some(zone) = obs.observed_zone
                && zone != s.target_zone
            {
                // Wrong highlight rendered for this stimulus ID.
                wrong_matches += 1;
                continue;
            }
            if matched_dt.contains_key(&s.stimulus_id) || max_matched_id > s.stimulus_id {
                // Duplicate frame, or out-of-order frame behind a newer matched stimulus.
                stale_rejections += 1;
                continue;
            }
            let dt_ms = (obs.observed_ts_us - s.sent_ts_us) as f64 / 1_000.0;
            if dt_ms <= timeout_ms {
                matched_with_zone += u64::from(obs.observed_zone.is_some());
                matched_dt.insert(s.stimulus_id, dt_ms);
                max_matched_id = max_matched_id.max(s.stimulus_id);
            }
            // else: timed out; accounted as a miss below.
        }

        let stimuli_sent = self.stimuli.len() as u64;
        let matched = matched_dt.len() as u64;
        let misses = stimuli_sent - matched;

        let mut samples: Vec<f64> = self
            .stimuli
            .iter()
            .map(|s| {
                matched_dt
                    .get(&s.stimulus_id)
                    .copied()
                    .unwrap_or(timeout_ms)
            })
            .collect();
        samples.sort_by(f64::total_cmp);
        let pct = |q: f64| -> f64 {
            if samples.is_empty() {
                return 0.0;
            }
            let idx = ((samples.len() - 1) as f64 * q).round() as usize;
            samples[idx.min(samples.len() - 1)]
        };

        let p95_censored_by_misses = if stimuli_sent == 0 {
            false
        } else {
            let p95_idx = ((stimuli_sent as usize - 1) as f64 * 0.95).round() as usize;
            misses > 0 && p95_idx >= matched as usize
        };

        HoverOracleReport {
            stimuli_sent,
            matched,
            matched_with_zone,
            misses,
            wrong_matches,
            stale_rejections,
            reaction_p50_ms: pct(0.50),
            reaction_p95_ms: pct(0.95),
            reaction_p99_ms: pct(0.99),
            reaction_max_ms: samples.last().copied().unwrap_or(0.0),
            timeout_ms,
            p95_censored_by_misses,
            passes_gate: stimuli_sent > 0 && wrong_matches == 0 && !p95_censored_by_misses,
        }
    }
}

// ---------------------------------------------------------------------------
// Numbered-Movie Oracle + separate Static (colour/text) vs Motion (cadence) scoring
// ---------------------------------------------------------------------------

/// Continuity verdict over a numbered-movie playback (`frame_id` in display order).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MovieContinuityReport {
    /// `last_unique - first_unique + 1` over the observed ID span.
    pub expected_frames: u64,
    pub observed_frames: u64,
    /// First `frame_id` displayed.
    pub first_frame_id: Option<u32>,
    /// Last `frame_id` displayed.
    pub last_frame_id: Option<u32>,
    /// Frames displayed after a strictly newer frame (going backwards in the movie).
    pub out_of_order_count: u64,
    /// Frames displayed more than once.
    pub duplicate_count: u64,
    /// Frame IDs inside the observed span that were never displayed.
    pub gap_count: u64,
    /// `true` when display order is strictly increasing (no reorders, no repeats).
    pub monotonic: bool,
    /// Unique frames displayed as a percentage of `expected_frames`.
    pub continuity_pct: f64,
}

/// Numbered-movie oracle: feed every displayed `frame_id` in display order.
#[derive(Debug, Clone, Default)]
pub struct NumberedMovieOracle {
    frames: Vec<u32>,
}

impl NumberedMovieOracle {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe(&mut self, frame_id: u32) {
        self.frames.push(frame_id);
    }

    #[must_use]
    pub fn evaluate(&self) -> MovieContinuityReport {
        let mut seen: BTreeSet<u32> = BTreeSet::new();
        let mut max_seen: Option<u32> = None;
        let mut out_of_order_count = 0u64;
        let mut duplicate_count = 0u64;
        for &fid in &self.frames {
            if !seen.insert(fid) {
                duplicate_count += 1;
            } else if max_seen.is_some_and(|m| fid < m) {
                out_of_order_count += 1;
            }
            max_seen = Some(max_seen.map_or(fid, |m| m.max(fid)));
        }
        let (expected_frames, gap_count, continuity_pct) =
            match (seen.first().copied(), seen.last().copied()) {
                (Some(lo), Some(hi)) => {
                    let expected = u64::from(hi - lo) + 1;
                    let unique = seen.len() as u64;
                    (
                        expected,
                        expected - unique,
                        unique as f64 / expected as f64 * 100.0,
                    )
                }
                _ => (0, 0, 0.0),
            };
        MovieContinuityReport {
            expected_frames,
            observed_frames: self.frames.len() as u64,
            first_frame_id: self.frames.first().copied(),
            last_frame_id: self.frames.last().copied(),
            out_of_order_count,
            duplicate_count,
            gap_count,
            monotonic: out_of_order_count == 0 && duplicate_count == 0,
            continuity_pct,
        }
    }
}

/// Static colour/text fidelity score for one reference/decoded frame pair, independent of motion.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StaticVisualScore {
    pub psnr_db: f64,
    pub luma_psnr_db: f64,
    pub ssim: f64,
    pub max_chroma_delta: f64,
    pub mean_chroma_delta: f64,
    /// PSNR over the crisp text/grid band only (barcode and bottom color bars excluded).
    pub text_region_psnr_db: f64,
    /// SSIM over the crisp text/grid band only (barcode and bottom color bars excluded).
    pub text_region_ssim: f64,
    pub color_bar_max_err: u8,
    pub barcode_ok: bool,
    /// `psnr_db >= 38.0 && ssim >= 0.97 && barcode_ok`.
    pub passes_lan_gate: bool,
}

impl StaticVisualScore {
    /// Aggregate each metric independently so a higher-PSNR frame cannot hide a bad barcode or SSIM.
    pub(crate) fn worst_with(&self, other: &Self) -> Self {
        let mut out = Self {
            psnr_db: self.psnr_db.min(other.psnr_db),
            luma_psnr_db: self.luma_psnr_db.min(other.luma_psnr_db),
            ssim: self.ssim.min(other.ssim),
            max_chroma_delta: self.max_chroma_delta.max(other.max_chroma_delta),
            mean_chroma_delta: self.mean_chroma_delta.max(other.mean_chroma_delta),
            text_region_psnr_db: self.text_region_psnr_db.min(other.text_region_psnr_db),
            text_region_ssim: self.text_region_ssim.min(other.text_region_ssim),
            color_bar_max_err: self.color_bar_max_err.max(other.color_bar_max_err),
            barcode_ok: self.barcode_ok && other.barcode_ok,
            passes_lan_gate: false,
        };
        out.passes_lan_gate = out.lan_gate();
        out
    }

    /// Recompute [`Self::passes_lan_gate`] from the current fields.
    #[must_use]
    pub fn lan_gate(&self) -> bool {
        self.psnr_db >= 38.0 && self.ssim >= 0.97 && self.barcode_ok
    }
}

/// Rows `[y0, y1)` of the dedicated text/grid band: `BARCODE_HEIGHT + 32 .. height - 40`.
/// Excludes the `frame_id` barcode, the reactive strip and the bottom color bars of both
/// `plugged_in_media::generate_test_card` and [`MouseReactiveTestCard`].
#[must_use]
pub fn text_region_rows(height: u32) -> Option<(u32, u32)> {
    let y0 = BARCODE_HEIGHT + 32;
    let y1 = height.saturating_sub(40);
    (y1 >= y0 + 8).then_some((y0, y1))
}

/// Score static colour/text fidelity of `test_rgba` against `ref_rgba` for `expected_frame_id`.
pub fn score_static_visual_quality(
    ref_rgba: &[u8],
    test_rgba: &[u8],
    width: u32,
    height: u32,
    expected_frame_id: u32,
) -> Result<StaticVisualScore, String> {
    let full = compare_golden_pair(ref_rgba, test_rgba, width, height)?;
    let oracle = verify_rendered_rgba(ref_rgba, test_rgba, width, height, expected_frame_id);

    let (y0, y1) = text_region_rows(height)
        .ok_or_else(|| format!("frame height {height} too small for a text region"))?;
    let row_bytes = width as usize * 4;
    let crop = |buf: &[u8]| buf[y0 as usize * row_bytes..y1 as usize * row_bytes].to_vec();
    let text = compare_golden_pair(&crop(ref_rgba), &crop(test_rgba), width, y1 - y0)?;

    let mut score = StaticVisualScore {
        psnr_db: full.psnr_db,
        luma_psnr_db: full.luma_psnr_db,
        ssim: full.ssim,
        max_chroma_delta: full.max_chroma_delta,
        mean_chroma_delta: full.mean_chroma_delta,
        text_region_psnr_db: text.psnr_db,
        text_region_ssim: text.ssim,
        color_bar_max_err: oracle.max_colorbar_err,
        barcode_ok: oracle.barcode_ok,
        passes_lan_gate: false,
    };
    score.passes_lan_gate = score.lan_gate();
    Ok(score)
}

/// Motion & cadence score, independent of static colour/text fidelity.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MotionCadenceScore {
    pub pacing_jitter_p50_ms: f64,
    pub pacing_jitter_p95_ms: f64,
    pub pacing_jitter_p99_ms: f64,
    pub frame_drop_pct: f64,
    pub max_freeze_ms: f64,
    pub movie_continuity: Option<MovieContinuityReport>,
    /// `frame_drop_pct <= 0.5 && max_freeze_ms <= 500.0 && movie is monotonic (when present)`.
    pub passes_lan_gate: bool,
}

impl MotionCadenceScore {
    /// Build a score and compute its LAN gate.
    #[must_use]
    pub fn new(
        pacing_jitter_p50_ms: f64,
        pacing_jitter_p95_ms: f64,
        pacing_jitter_p99_ms: f64,
        frame_drop_pct: f64,
        max_freeze_ms: f64,
        movie_continuity: Option<MovieContinuityReport>,
    ) -> Self {
        let passes_lan_gate = frame_drop_pct <= 0.5
            && max_freeze_ms <= 500.0
            && movie_continuity.as_ref().is_none_or(|m| m.monotonic);
        Self {
            pacing_jitter_p50_ms,
            pacing_jitter_p95_ms,
            pacing_jitter_p99_ms,
            frame_drop_pct,
            max_freeze_ms,
            movie_continuity,
            passes_lan_gate,
        }
    }
}

// ---------------------------------------------------------------------------
// Environment state (AWDL, thermal, foreground, readback overhead) — SCHEMA.md `env_state`
// ---------------------------------------------------------------------------

/// Golden-pair readback mode, logged so readback overhead is never confused with session latency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadbackMode {
    #[default]
    FinalFrameOnly,
    PeriodicGolden,
    Off,
}

impl ReadbackMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FinalFrameOnly => "final_frame_only",
            Self::PeriodicGolden => "periodic_golden",
            Self::Off => "off",
        }
    }

    /// Parse a snake_case (or kebab-case) mode name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "final_frame_only" | "final" => Some(Self::FinalFrameOnly),
            "periodic_golden" | "periodic" => Some(Self::PeriodicGolden),
            "off" | "none" => Some(Self::Off),
            _ => None,
        }
    }
}

/// `benchmarks/results.jsonl` `env_state` object (`schema_version: 1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvState {
    /// `"up"` | `"down"`.
    pub awdl_state: String,
    /// `"nominal"` | `"fair"` | `"serious"` | `"critical"`.
    pub host_thermal: String,
    /// `"nominal"` | `"fair"` | `"serious"` | `"critical"`.
    pub viewer_thermal: String,
    pub foreground: bool,
    pub readback_mode: ReadbackMode,
    pub readback_overhead_us: u64,
}

impl EnvState {
    /// Probe this machine for AWDL + thermal state (used for both host and viewer thermal when
    /// one process plays both roles).
    #[must_use]
    pub fn probe_local(
        foreground: bool,
        readback_mode: ReadbackMode,
        readback_overhead_us: u64,
    ) -> Self {
        let thermal = probe_local_thermal_state();
        Self {
            awdl_state: probe_local_awdl_state(),
            host_thermal: thermal.clone(),
            viewer_thermal: thermal,
            foreground,
            readback_mode,
            readback_overhead_us,
        }
    }
}

/// Classify `ifconfig awdl0` output: `"up"` when the `UP` flag is set and the interface is not
/// `status: inactive`, else `"down"`.
#[must_use]
pub fn classify_ifconfig_awdl(output: &str) -> &'static str {
    let flags_up = output.lines().next().is_some_and(|first| {
        first
            .split_once('<')
            .and_then(|(_, rest)| rest.split_once('>'))
            .is_some_and(|(flags, _)| flags.split(',').any(|f| f.trim() == "UP"))
    });
    let inactive = output
        .lines()
        .any(|l| l.trim().eq_ignore_ascii_case("status: inactive"));
    if flags_up && !inactive { "up" } else { "down" }
}

/// Probe AWDL (`awdl0`) state: `"up"` / `"down"` on macOS, always `"down"` elsewhere.
#[must_use]
pub fn probe_local_awdl_state() -> String {
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("/sbin/ifconfig")
            .arg("awdl0")
            .output();
        match out {
            Ok(o) if o.status.success() => {
                classify_ifconfig_awdl(&String::from_utf8_lossy(&o.stdout)).to_owned()
            }
            _ => "down".to_owned(),
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        "down".to_owned()
    }
}

/// Classify `pmset -g therm` output. Uses `CPU_Speed_Limit` (100 = nominal, `>= 80` fair,
/// `>= 50` serious, else critical) or a non-zero `... warning level ... = N` line; defaults to
/// `"nominal"` when no warning is recorded.
#[must_use]
pub fn classify_pmset_therm(output: &str) -> &'static str {
    let mut level = "nominal";
    let rank = |s: &str| match s {
        "fair" => 1,
        "serious" => 2,
        "critical" => 3,
        _ => 0,
    };
    let mut bump = |candidate: &'static str| {
        if rank(candidate) > rank(level) {
            level = candidate;
        }
    };
    for line in output.lines() {
        let Some((key, val)) = line.split_once('=').or_else(|| line.split_once(':')) else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let Ok(num) = val.trim().parse::<i64>() else {
            continue;
        };
        if key.contains("cpu_speed_limit") {
            bump(match num {
                n if n >= 100 => "nominal",
                n if n >= 80 => "fair",
                n if n >= 50 => "serious",
                _ => "critical",
            });
        } else if key.contains("warning level") || key.contains("thermal_level") {
            bump(match num {
                n if n <= 0 => "nominal",
                1 => "fair",
                2 => "serious",
                _ => "critical",
            });
        }
    }
    level
}

/// Classify the hottest Linux thermal zone reading (millidegrees Celsius).
#[must_use]
pub const fn classify_linux_thermal_millic(max_millic: i64) -> &'static str {
    if max_millic < 70_000 {
        "nominal"
    } else if max_millic < 85_000 {
        "fair"
    } else if max_millic < 95_000 {
        "serious"
    } else {
        "critical"
    }
}

/// Probe local thermal state (`pmset -g therm` on macOS, `/sys/class/thermal` on Linux),
/// defaulting to `"nominal"` when unavailable.
#[must_use]
pub fn probe_local_thermal_state() -> String {
    #[cfg(target_os = "macos")]
    {
        match std::process::Command::new("/usr/bin/pmset")
            .args(["-g", "therm"])
            .output()
        {
            Ok(o) if o.status.success() => {
                classify_pmset_therm(&String::from_utf8_lossy(&o.stdout)).to_owned()
            }
            _ => "nominal".to_owned(),
        }
    }
    #[cfg(target_os = "linux")]
    {
        let max = std::fs::read_dir("/sys/class/thermal")
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("thermal_zone"))
            .filter_map(|e| std::fs::read_to_string(e.path().join("temp")).ok())
            .filter_map(|s| s.trim().parse::<i64>().ok())
            .max();
        max.map_or("nominal", classify_linux_thermal_millic)
            .to_owned()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        "nominal".to_owned()
    }
}

// ---------------------------------------------------------------------------
// Extensible §5 Workload Registry & Deterministic Step Generators
// ---------------------------------------------------------------------------

/// Specification metadata for one §5 benchmark workload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct WorkloadSpec {
    pub id: &'static str,
    pub description: &'static str,
    pub catches: &'static str,
    pub default_duration_s: u32,
    pub target_fps: u32,
    pub requires_input: bool,
    pub requires_golden_pair: bool,
    pub netem_profile: Option<&'static str>,
    pub requires_derp: bool,
    pub bidirectional: bool,
}

/// Complete §5 workload registry covering all desktop, WAN, cellular, soak, and lifecycle cases.
pub const WORKLOAD_REGISTRY: &[WorkloadSpec] = &[
    WorkloadSpec {
        id: "static_idle",
        description: "10 s still screen, no input",
        catches: "Idle Mbps (0.00), idle CPU/wakeups, spurious keyframes, 4 s listener idle timeout",
        default_duration_s: 10,
        target_fps: 60,
        requires_input: false,
        requires_golden_pair: false,
        netem_profile: None,
        requires_derp: false,
        bidirectional: false,
    },
    WorkloadSpec {
        id: "idle_resume",
        description: "Still screen for 1 / 5 / 15 / 60 s, then burst motion + keystroke",
        catches: "Wi-Fi micro-sleep & cellular RRC idle-to-connected first-frame wake spike",
        default_duration_s: 90,
        target_fps: 60,
        requires_input: true,
        requires_golden_pair: false,
        netem_profile: None,
        requires_derp: false,
        bidirectional: false,
    },
    WorkloadSpec {
        id: "motion_60",
        description: "Continuous 60 fps high-motion frames, no input",
        catches: "Pure video cadence, encoder/decoder P95, zero-copy %, pacing jitter, PSNR",
        default_duration_s: 15,
        target_fps: 60,
        requires_input: false,
        requires_golden_pair: true,
        netem_profile: None,
        requires_derp: false,
        bidirectional: false,
    },
    WorkloadSpec {
        id: "motion_120",
        description: "Continuous 120 fps high-motion frames, no input",
        catches: "120 Hz ProMotion/high-refresh pacing jitter, encoder/decoder headroom",
        default_duration_s: 15,
        target_fps: 120,
        requires_input: false,
        requires_golden_pair: true,
        netem_profile: None,
        requires_derp: false,
        bidirectional: false,
    },
    WorkloadSpec {
        id: "text_scroll_hidpi",
        description: "Real terminal scroll + IDE typing at native HiDPI + Golden-Pair SSIM",
        catches: "Off-aspect Retina downscaling blur, chroma subsampling degradation, scroll hitching",
        default_duration_s: 20,
        target_fps: 60,
        requires_input: true,
        requires_golden_pair: true,
        netem_profile: None,
        requires_derp: false,
        bidirectional: false,
    },
    WorkloadSpec {
        id: "rapid_mouse_sweep",
        description: "250 Hz circular + figure-8 MouseAbs sweeps + drag during active video",
        catches: "Input-vs-video contention, PICR cadence, UI relayout-per-move, dual cursor writer fights",
        default_duration_s: 15,
        target_fps: 60,
        requires_input: true,
        requires_golden_pair: false,
        netem_profile: None,
        requires_derp: false,
        bidirectional: false,
    },
    WorkloadSpec {
        id: "burst_scroll_and_type",
        description: "Continuous trackpad scroll + rapid key chords + focus loss",
        catches: "Stuck keys (0), ReleaseAll burst, scroll smoothness, frame drops during high-change scrolling",
        default_duration_s: 15,
        target_fps: 60,
        requires_input: true,
        requires_golden_pair: false,
        netem_profile: None,
        requires_derp: false,
        bidirectional: false,
    },
    WorkloadSpec {
        id: "bidirectional_dual",
        description: "Simultaneous dual-direction streams + input",
        catches: "Half-duplex Wi-Fi 6 airtime contention, dual encoder/decoder pressure",
        default_duration_s: 20,
        target_fps: 60,
        requires_input: true,
        requires_golden_pair: false,
        netem_profile: None,
        requires_derp: false,
        bidirectional: true,
    },
    WorkloadSpec {
        id: "wifi_jitter_netem",
        description: "motion_60 + rapid_mouse_sweep under wifi_noisy / elevator netem",
        catches: "ABR step-down, drain_pause_ms, FEC recovery, IDR storm prevention",
        default_duration_s: 30,
        target_fps: 60,
        requires_input: true,
        requires_golden_pair: false,
        netem_profile: Some("wifi_noisy"),
        requires_derp: false,
        bidirectional: false,
    },
    WorkloadSpec {
        id: "derp_forced",
        description: "Real Tailscale session with TS_DEBUG_ALWAYS_USE_DERP=1",
        catches: "TCP head-of-line delay, wasted FEC overhead over DERP, ABR tuning for relay paths",
        default_duration_s: 20,
        target_fps: 60,
        requires_input: true,
        requires_golden_pair: false,
        netem_profile: None,
        requires_derp: true,
        bidirectional: false,
    },
    WorkloadSpec {
        id: "cellular_handover",
        description: "Cellular Android over Tailscale (4G/5G <-> Wi-Fi toggle / signal fade)",
        catches: "50 ms send-stall death, reconnect latency, MTU 1000/1100/1200 sweep, CGNAT rebind",
        default_duration_s: 30,
        target_fps: 60,
        requires_input: true,
        requires_golden_pair: false,
        netem_profile: Some("lte_handover"),
        requires_derp: false,
        bidirectional: false,
    },
    WorkloadSpec {
        id: "reconnect_storm",
        description: "Forced drop/reconnect cycles under PQC mTLS (no 0-RTT)",
        catches: "Serial handshake latency, SeatLease cleanup, zero leaked sockets/FDs",
        default_duration_s: 25,
        target_fps: 60,
        requires_input: true,
        requires_golden_pair: false,
        netem_profile: None,
        requires_derp: false,
        bidirectional: false,
    },
    WorkloadSpec {
        id: "thermal_soak_30m",
        description: "30-60 min sustained active session on desktop & mobile",
        catches: "Thermal throttling curves, P/E core migration, RSS/FD/VT-session/DMA-BUF leaks",
        default_duration_s: 1_800,
        target_fps: 60,
        requires_input: true,
        requires_golden_pair: true,
        netem_profile: None,
        requires_derp: false,
        bidirectional: false,
    },
    WorkloadSpec {
        id: "viewer_backgrounded",
        description: "Occluded/backgrounded desktop window or suspended/resumed mobile app",
        catches: "macOS App Nap, Android Doze, iOS socket death & rebind() recovery",
        default_duration_s: 20,
        target_fps: 60,
        requires_input: true,
        requires_golden_pair: false,
        netem_profile: None,
        requires_derp: false,
        bidirectional: false,
    },
];

/// Network or lifecycle perturbation step emitted by workload step generators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkActionKind {
    ApplyNetemWifiNoisy,
    ApplyNetemElevator,
    ToggleCellularWifiHandover,
    ForceReconnect,
    BackgroundViewer,
    ForegroundViewer,
}

/// Deterministic action emitted by [`generate_workload_steps`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum WorkloadStep {
    Idle {
        start_ms: u32,
        duration_ms: u32,
    },
    MotionBurst {
        start_ms: u32,
        duration_ms: u32,
        fps: u32,
    },
    MouseAbs {
        ts_ms: u32,
        x_norm: f32,
        y_norm: f32,
    },
    MouseButton {
        ts_ms: u32,
        button: u8,
        pressed: bool,
    },
    Key {
        ts_ms: u32,
        hid_usage: u16,
        pressed: bool,
    },
    ScrollContinuous {
        ts_ms: u32,
        dx: i16,
        dy: i16,
    },
    ReleaseAll {
        ts_ms: u32,
    },
    NetworkAction {
        ts_ms: u32,
        action: NetworkActionKind,
    },
}

/// Look up a workload specification by its canonical ID.
#[must_use]
pub fn lookup_workload(id: &str) -> Option<&'static WorkloadSpec> {
    WORKLOAD_REGISTRY.iter().find(|w| w.id == id)
}

/// Return all registered §5 workloads.
#[must_use]
pub const fn list_workloads() -> &'static [WorkloadSpec] {
    WORKLOAD_REGISTRY
}

/// Generate a deterministic sequence of motion, idle, input, and network/lifecycle steps for `id`.
///
/// Every generated sequence guarantees balanced key-down / key-up pairs plus a trailing
/// `ReleaseAll` whenever keys or buttons are pressed.
pub fn generate_workload_steps(id: &str, duration_s: u32) -> Result<Vec<WorkloadStep>, String> {
    let spec = lookup_workload(id).ok_or_else(|| format!("unknown workload '{id}'"))?;
    let total_ms = duration_s.max(1).saturating_mul(1_000);
    let mut steps = Vec::new();

    match spec.id {
        "static_idle" => {
            steps.push(WorkloadStep::Idle {
                start_ms: 0,
                duration_ms: total_ms,
            });
        }
        "idle_resume" => {
            // Canonical idle intervals: 1 s, 5 s, 15 s, 60 s, each followed by 1 s burst + keystroke.
            let intervals_ms = [1_000u32, 5_000, 15_000, 60_000];
            let mut cursor_ms = 0u32;
            for &idle_ms in &intervals_ms {
                if cursor_ms >= total_ms {
                    break;
                }
                let actual_idle = idle_ms.min(total_ms - cursor_ms);
                steps.push(WorkloadStep::Idle {
                    start_ms: cursor_ms,
                    duration_ms: actual_idle,
                });
                cursor_ms = cursor_ms.saturating_add(actual_idle);
                if cursor_ms >= total_ms {
                    break;
                }
                let burst = 1_000u32.min(total_ms - cursor_ms);
                steps.push(WorkloadStep::MotionBurst {
                    start_ms: cursor_ms,
                    duration_ms: burst,
                    fps: spec.target_fps,
                });
                steps.push(WorkloadStep::Key {
                    ts_ms: cursor_ms,
                    hid_usage: 0x04, // USB HID 'A'
                    pressed: true,
                });
                steps.push(WorkloadStep::Key {
                    ts_ms: cursor_ms.saturating_add(40).min(total_ms),
                    hid_usage: 0x04,
                    pressed: false,
                });
                cursor_ms = cursor_ms.saturating_add(burst);
            }
            steps.push(WorkloadStep::ReleaseAll { ts_ms: total_ms });
        }
        "motion_60" | "motion_120" => {
            steps.push(WorkloadStep::MotionBurst {
                start_ms: 0,
                duration_ms: total_ms,
                fps: spec.target_fps,
            });
        }
        "text_scroll_hidpi" => {
            steps.push(WorkloadStep::MotionBurst {
                start_ms: 0,
                duration_ms: total_ms,
                fps: spec.target_fps,
            });
            // Alternate 120 ms typing cadence and 16 ms smooth vertical scroll pulses.
            let keys: [u16; 8] = [0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x2C, 0x28];
            let mut t = 0u32;
            let mut idx = 0usize;
            while t < total_ms {
                if (t / 2_000).is_multiple_of(2) {
                    let k = keys[idx % keys.len()];
                    idx += 1;
                    steps.push(WorkloadStep::Key {
                        ts_ms: t,
                        hid_usage: k,
                        pressed: true,
                    });
                    steps.push(WorkloadStep::Key {
                        ts_ms: t.saturating_add(30).min(total_ms),
                        hid_usage: k,
                        pressed: false,
                    });
                    t = t.saturating_add(120);
                } else {
                    steps.push(WorkloadStep::ScrollContinuous {
                        ts_ms: t,
                        dx: 0,
                        dy: -24,
                    });
                    t = t.saturating_add(16);
                }
            }
            steps.push(WorkloadStep::ReleaseAll { ts_ms: total_ms });
        }
        "rapid_mouse_sweep" => {
            steps.push(WorkloadStep::MotionBurst {
                start_ms: 0,
                duration_ms: total_ms,
                fps: spec.target_fps,
            });
            append_250hz_mouse_sweep(&mut steps, 0, total_ms, true);
            steps.push(WorkloadStep::ReleaseAll { ts_ms: total_ms });
        }
        "burst_scroll_and_type" => {
            steps.push(WorkloadStep::MotionBurst {
                start_ms: 0,
                duration_ms: total_ms,
                fps: spec.target_fps,
            });
            let mut t = 0u32;
            let mut cycle = 0u32;
            while t < total_ms {
                // Continuous trackpad scroll + Shift+'K' chord + periodic focus-loss ReleaseAll.
                steps.push(WorkloadStep::ScrollContinuous {
                    ts_ms: t,
                    dx: 0,
                    dy: if cycle.is_multiple_of(2) { -32 } else { 32 },
                });
                if cycle.is_multiple_of(5) {
                    steps.push(WorkloadStep::Key {
                        ts_ms: t,
                        hid_usage: 0xE1, // Left Shift
                        pressed: true,
                    });
                    steps.push(WorkloadStep::Key {
                        ts_ms: t.saturating_add(10).min(total_ms),
                        hid_usage: 0x0E, // 'K'
                        pressed: true,
                    });
                    steps.push(WorkloadStep::Key {
                        ts_ms: t.saturating_add(35).min(total_ms),
                        hid_usage: 0x0E,
                        pressed: false,
                    });
                    steps.push(WorkloadStep::Key {
                        ts_ms: t.saturating_add(45).min(total_ms),
                        hid_usage: 0xE1,
                        pressed: false,
                    });
                }
                if cycle > 0 && cycle.is_multiple_of(25) {
                    steps.push(WorkloadStep::ReleaseAll {
                        ts_ms: t.saturating_add(50).min(total_ms),
                    });
                }
                cycle += 1;
                t = t.saturating_add(64);
            }
            steps.push(WorkloadStep::ReleaseAll { ts_ms: total_ms });
        }
        "bidirectional_dual" | "derp_forced" => {
            steps.push(WorkloadStep::MotionBurst {
                start_ms: 0,
                duration_ms: total_ms,
                fps: spec.target_fps,
            });
            append_periodic_mouse(&mut steps, 0, total_ms, 16);
            steps.push(WorkloadStep::ReleaseAll { ts_ms: total_ms });
        }
        "wifi_jitter_netem" => {
            steps.push(WorkloadStep::NetworkAction {
                ts_ms: 0,
                action: NetworkActionKind::ApplyNetemWifiNoisy,
            });
            steps.push(WorkloadStep::MotionBurst {
                start_ms: 0,
                duration_ms: total_ms,
                fps: spec.target_fps,
            });
            if total_ms > 10_000 {
                steps.push(WorkloadStep::NetworkAction {
                    ts_ms: total_ms / 2,
                    action: NetworkActionKind::ApplyNetemElevator,
                });
            }
            append_250hz_mouse_sweep(&mut steps, 0, total_ms, false);
            steps.push(WorkloadStep::ReleaseAll { ts_ms: total_ms });
        }
        "cellular_handover" => {
            steps.push(WorkloadStep::MotionBurst {
                start_ms: 0,
                duration_ms: total_ms,
                fps: spec.target_fps,
            });
            let mut t = 5_000u32;
            while t < total_ms {
                steps.push(WorkloadStep::NetworkAction {
                    ts_ms: t,
                    action: NetworkActionKind::ToggleCellularWifiHandover,
                });
                t = t.saturating_add(10_000);
            }
            append_periodic_mouse(&mut steps, 0, total_ms, 20);
            steps.push(WorkloadStep::ReleaseAll { ts_ms: total_ms });
        }
        "reconnect_storm" => {
            steps.push(WorkloadStep::MotionBurst {
                start_ms: 0,
                duration_ms: total_ms,
                fps: spec.target_fps,
            });
            let mut t = 3_000u32;
            while t < total_ms {
                steps.push(WorkloadStep::NetworkAction {
                    ts_ms: t,
                    action: NetworkActionKind::ForceReconnect,
                });
                steps.push(WorkloadStep::ReleaseAll { ts_ms: t });
                t = t.saturating_add(4_000);
            }
            append_periodic_mouse(&mut steps, 0, total_ms, 50);
            steps.push(WorkloadStep::ReleaseAll { ts_ms: total_ms });
        }
        "thermal_soak_30m" => {
            steps.push(WorkloadStep::MotionBurst {
                start_ms: 0,
                duration_ms: total_ms,
                fps: spec.target_fps,
            });
            // Lightweight periodic cursor/scroll heartbeat (every 250 ms) to bound vector size on 30 min soaks.
            append_periodic_mouse(&mut steps, 0, total_ms, 250);
            steps.push(WorkloadStep::ReleaseAll { ts_ms: total_ms });
        }
        "viewer_backgrounded" => {
            let third = (total_ms / 3).max(1_000);
            steps.push(WorkloadStep::MotionBurst {
                start_ms: 0,
                duration_ms: third,
                fps: spec.target_fps,
            });
            steps.push(WorkloadStep::NetworkAction {
                ts_ms: third,
                action: NetworkActionKind::BackgroundViewer,
            });
            steps.push(WorkloadStep::Idle {
                start_ms: third,
                duration_ms: third.min(total_ms.saturating_sub(third)),
            });
            let resume_ts = (third * 2).min(total_ms);
            steps.push(WorkloadStep::NetworkAction {
                ts_ms: resume_ts,
                action: NetworkActionKind::ForegroundViewer,
            });
            if resume_ts < total_ms {
                steps.push(WorkloadStep::MotionBurst {
                    start_ms: resume_ts,
                    duration_ms: total_ms - resume_ts,
                    fps: spec.target_fps,
                });
            }
            steps.push(WorkloadStep::ReleaseAll { ts_ms: total_ms });
        }
        _ => return Err(format!("unhandled workload '{id}'")),
    }

    Ok(steps)
}

fn append_250hz_mouse_sweep(
    steps: &mut Vec<WorkloadStep>,
    start_ms: u32,
    duration_ms: u32,
    with_drag: bool,
) {
    let end_ms = start_ms.saturating_add(duration_ms);
    let mut t = start_ms;
    let mut dragging = false;
    while t < end_ms {
        let phase = (t as f32) * std::f32::consts::TAU / 2_000.0;
        // Alternate circular sweep (even 4 s windows) and figure-8 Lissajous sweep (odd 4 s windows).
        let (x_norm, y_norm) = if (t / 4_000).is_multiple_of(2) {
            (0.5 + 0.35 * phase.cos(), 0.5 + 0.35 * phase.sin())
        } else {
            (0.5 + 0.35 * phase.sin(), 0.5 + 0.30 * (2.0 * phase).sin())
        };
        if with_drag && t.is_multiple_of(2_000) {
            dragging = !dragging;
            steps.push(WorkloadStep::MouseButton {
                ts_ms: t,
                button: 1,
                pressed: dragging,
            });
        }
        steps.push(WorkloadStep::MouseAbs {
            ts_ms: t,
            x_norm: x_norm.clamp(0.05, 0.95),
            y_norm: y_norm.clamp(0.05, 0.95),
        });
        t = t.saturating_add(4); // 250 Hz
    }
    if dragging {
        steps.push(WorkloadStep::MouseButton {
            ts_ms: end_ms,
            button: 1,
            pressed: false,
        });
    }
}

fn append_periodic_mouse(
    steps: &mut Vec<WorkloadStep>,
    start_ms: u32,
    duration_ms: u32,
    step_ms: u32,
) {
    let end_ms = start_ms.saturating_add(duration_ms);
    let mut t = start_ms;
    while t < end_ms {
        let phase = (t as f32) * std::f32::consts::TAU / 4_000.0;
        steps.push(WorkloadStep::MouseAbs {
            ts_ms: t,
            x_norm: (0.5 + 0.3 * phase.cos()).clamp(0.05, 0.95),
            y_norm: (0.5 + 0.3 * phase.sin()).clamp(0.05, 0.95),
        });
        t = t.saturating_add(step_ms.max(4));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugged_in_media::{decode_barcode_rgba, nv12_to_rgba_bt709_full};

    #[test]
    fn reactive_header_round_trip_with_compression_noise_and_nv12() {
        let card = MouseReactiveTestCard::new(640, 360);
        let stamp = ReactiveFrameStamp {
            cursor_x_q16: 0xABCD,
            cursor_y_q16: 0x8234,
            last_input_seq_low16: 0xBEEF,
        };

        // 1. Exact RGBA round-trip + frame_id barcode + target box centroid.
        let mut rgba = card.render_rgba(1234, stamp);
        assert_eq!(decode_barcode_rgba(&rgba, 640, 360), Some(1234));
        assert_eq!(decode_reactive_header(&rgba, 640, 360), Some(stamp));

        let (exp_x, exp_y) = stamp.to_pixels(640, 360);
        let (got_x, got_y) = locate_target_box(&rgba, 640, 360).expect("locate target box");
        assert!(got_x.abs_diff(exp_x) <= 2, "x mismatch: {got_x} vs {exp_x}");
        assert!(got_y.abs_diff(exp_y) <= 2, "y mismatch: {got_y} vs {exp_y}");

        // 2. Inject deterministic ±15 luma compression noise across the entire frame.
        for (idx, px) in rgba.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let noise: i32 = ((idx as i32 * 13) % 31) - 15; // [-15, +15]
            for c in &mut px[..3] {
                *c = (*c as i32 + noise).clamp(0, 255) as u8;
            }
        }
        assert_eq!(
            decode_reactive_header(&rgba, 640, 360),
            Some(stamp),
            "header must survive ±15 luma compression noise"
        );

        // 3. Full BT.709 NV12 4:2:0 subsampling round-trip (even with cursor overlapping barcode & strip!).
        let overlap_stamp = ReactiveFrameStamp::from_norm(0.15, 0.08, 999);
        let (nv12, _) = card.render_nv12(42, overlap_stamp);
        let decoded_rgba = nv12_to_rgba_bt709_full(nv12.planes());
        assert_eq!(decode_barcode_rgba(&decoded_rgba, 640, 360), Some(42));
        assert_eq!(
            decode_reactive_header(&decoded_rgba, 640, 360),
            Some(overlap_stamp)
        );
    }

    #[test]
    fn golden_pair_ssim_and_chroma_oracle() {
        let card = MouseReactiveTestCard::new(320, 240);
        let stamp = ReactiveFrameStamp::from_norm(0.5, 0.5, 10);
        let ref_rgba = card.render_rgba(1, stamp);

        // 1. Identical frames -> SSIM == 1.0, PSNR == 99.99, chroma delta == 0.0.
        let identical = compare_golden_pair(&ref_rgba, &ref_rgba, 320, 240).expect("identical");
        assert!((identical.ssim - 1.0).abs() < 1e-9);
        assert!((identical.psnr_db - 99.99).abs() < 1e-6);
        assert!(identical.max_chroma_delta < 1e-9);
        assert!(identical.mean_chroma_delta < 1e-9);
        assert!(identical.passes_lan_gate);

        // 2. Heavy 5x5 box blur -> SSIM < 0.90 and fails LAN gate.
        let mut blurred = ref_rgba.clone();
        let w = 320usize;
        let h = 240usize;
        for y in 2..(h - 2) {
            for x in 2..(w - 2) {
                let mut sr = 0u32;
                let mut sg = 0u32;
                let mut sb = 0u32;
                for dy in 0..5 {
                    for dx in 0..5 {
                        let off = ((y + dy - 2) * w + (x + dx - 2)) * 4;
                        sr += ref_rgba[off] as u32;
                        sg += ref_rgba[off + 1] as u32;
                        sb += ref_rgba[off + 2] as u32;
                    }
                }
                let out_off = (y * w + x) * 4;
                blurred[out_off] = (sr / 25) as u8;
                blurred[out_off + 1] = (sg / 25) as u8;
                blurred[out_off + 2] = (sb / 25) as u8;
            }
        }
        let blur_metrics = compare_golden_pair(&ref_rgba, &blurred, 320, 240).expect("blurred");
        assert!(
            blur_metrics.ssim < 0.90,
            "expected blurred SSIM < 0.90, got {:.4}",
            blur_metrics.ssim
        );
        assert!(!blur_metrics.passes_lan_gate);
        assert!(blur_metrics.max_chroma_delta > 10.0);
    }

    #[test]
    fn workload_registry_contains_all_section5_workloads() {
        let expected_ids = [
            "static_idle",
            "idle_resume",
            "motion_60",
            "motion_120",
            "text_scroll_hidpi",
            "rapid_mouse_sweep",
            "burst_scroll_and_type",
            "bidirectional_dual",
            "wifi_jitter_netem",
            "derp_forced",
            "cellular_handover",
            "reconnect_storm",
            "thermal_soak_30m",
            "viewer_backgrounded",
        ];

        assert_eq!(list_workloads().len(), expected_ids.len());
        for id in expected_ids {
            let spec = lookup_workload(id).unwrap_or_else(|| panic!("missing workload '{id}'"));
            assert_eq!(spec.id, id);

            let steps = generate_workload_steps(id, 6)
                .unwrap_or_else(|e| panic!("failed generating steps for '{id}': {e}"));
            assert!(!steps.is_empty(), "empty steps for '{id}'");

            // Verify every key down has a matching key up (or trailing ReleaseAll).
            let mut down_count = 0usize;
            let mut up_count = 0usize;
            for step in &steps {
                if let WorkloadStep::Key { pressed, .. } = step {
                    if *pressed {
                        down_count += 1;
                    } else {
                        up_count += 1;
                    }
                }
            }
            assert_eq!(
                down_count, up_count,
                "unbalanced key presses in workload '{id}'"
            );
        }

        assert!(lookup_workload("nonexistent_workload").is_none());
        assert!(generate_workload_steps("nonexistent_workload", 5).is_err());
    }

    // -----------------------------------------------------------------------
    // W2-01: unique-ID hover oracle, numbered movie, static vs motion, env state
    // -----------------------------------------------------------------------

    fn stim(id: u64, sent_ms: u64, zone: u16) -> HoverStimulus {
        let (x_norm, y_norm) = hover_zone_center_norm(zone);
        HoverStimulus {
            stimulus_id: id,
            sent_ts_us: sent_ms * 1_000,
            target_zone: zone,
            x_norm,
            y_norm,
        }
    }

    fn obs(id: u64, ts_ms: u64, zone: Option<u16>, frame_id: u32) -> HoverObservation {
        HoverObservation {
            observed_ts_us: ts_ms * 1_000,
            observed_stimulus_id: id,
            observed_zone: zone,
            frame_id,
        }
    }

    /// `n` stimuli every 150 ms; every stimulus not in `missed` is echoed 20 ms later.
    fn hover_run(n: u64, missed: &[u64]) -> HoverOracleReport {
        let mut oracle = HoverOracle::new(DEFAULT_HOVER_TIMEOUT_MS);
        for id in 1..=n {
            oracle
                .record_stimulus(stim(id, id * 150, (id % 16) as u16))
                .expect("monotonic id");
        }
        for id in 1..=n {
            if !missed.contains(&id) {
                oracle.record_observation(obs(
                    id,
                    id * 150 + 20,
                    Some((id % 16) as u16),
                    id as u32,
                ));
            }
        }
        oracle.evaluate()
    }

    #[test]
    fn hover_misses_are_censored_at_timeout_and_fail_p95_gate() {
        // (a) 3% misses: never omitted (max/P99 hit the 250 ms ceiling) but P95 stays uncensored.
        let few = hover_run(100, &[10, 40, 70]);
        assert_eq!((few.stimuli_sent, few.matched, few.misses), (100, 97, 3));
        assert_eq!(few.matched_with_zone, 97);
        assert!((few.reaction_p50_ms - 20.0).abs() < 1e-9);
        assert!((few.reaction_p95_ms - 20.0).abs() < 1e-9);
        assert!(few.reaction_p99_ms >= DEFAULT_HOVER_TIMEOUT_MS);
        assert!(few.reaction_max_ms >= DEFAULT_HOVER_TIMEOUT_MS);
        assert!(!few.p95_censored_by_misses);
        assert!(few.passes_gate);

        // (a) 6% misses (> 5%): P95 lands on a censored sample and the gate fails.
        let many = hover_run(100, &[5, 20, 35, 50, 65, 80]);
        assert_eq!((many.matched, many.misses), (94, 6));
        assert!(
            many.reaction_p95_ms >= many.timeout_ms,
            "P95 {} must be >= timeout",
            many.reaction_p95_ms
        );
        assert!(many.p95_censored_by_misses);
        assert!(!many.passes_gate);
        assert_eq!(many.wrong_matches, 0);

        // A late echo beyond the timeout is a miss, never a 300 ms "match".
        let mut late = HoverOracle::new(DEFAULT_HOVER_TIMEOUT_MS);
        late.record_stimulus(stim(1, 0, 3)).expect("stim");
        late.record_observation(obs(1, 300, Some(3), 1));
        let late = late.evaluate();
        assert_eq!((late.matched, late.misses), (0, 1));
        assert!((late.reaction_p50_ms - DEFAULT_HOVER_TIMEOUT_MS).abs() < 1e-9);
        assert!(!late.passes_gate);

        // Superseded stimulus: frames jump 4 -> 6, so 5 is a miss and never matches frame 6.
        let mut skip = HoverOracle::new(DEFAULT_HOVER_TIMEOUT_MS);
        for id in 1..=6 {
            skip.record_stimulus(stim(id, id * 100, id as u16))
                .expect("stim");
        }
        for id in [1u64, 2, 3, 4, 6] {
            skip.record_observation(obs(id, id * 100 + 15, None, id as u32));
        }
        let skip = skip.evaluate();
        assert_eq!((skip.matched, skip.misses, skip.wrong_matches), (5, 1, 0));

        // No stimuli never vacuously passes.
        assert!(
            !HoverOracle::new(DEFAULT_HOVER_TIMEOUT_MS)
                .evaluate()
                .passes_gate
        );
    }

    #[test]
    fn hover_wrong_id_or_zone_is_a_hard_gate_failure() {
        // (b) Wrong highlight zone for a known stimulus ID.
        let mut zone = HoverOracle::new(DEFAULT_HOVER_TIMEOUT_MS);
        zone.record_stimulus(stim(1, 0, 4)).expect("stim");
        zone.record_stimulus(stim(2, 150, 9)).expect("stim");
        zone.record_observation(obs(1, 20, Some(4), 1));
        zone.record_observation(obs(2, 170, Some(10), 2));
        let zone = zone.evaluate();
        assert_eq!(zone.wrong_matches, 1);
        assert_eq!((zone.matched, zone.misses), (1, 1));
        assert!(!zone.passes_gate);

        // (b) A frame claiming a never-sent stimulus ID; all real stimuli otherwise match.
        let mut ghost = HoverOracle::new(DEFAULT_HOVER_TIMEOUT_MS);
        for id in 1..=20 {
            ghost.record_stimulus(stim(id, id * 150, 0)).expect("stim");
            ghost.record_observation(obs(id, id * 150 + 10, None, id as u32));
        }
        ghost.record_observation(obs(999, 5_000, None, 21));
        let ghost = ghost.evaluate();
        assert_eq!(
            (ghost.matched, ghost.misses, ghost.wrong_matches),
            (20, 0, 1)
        );
        assert!(!ghost.p95_censored_by_misses);
        assert!(!ghost.passes_gate, "any wrong match must fail the gate");

        // ID 0 (no stimulus applied yet) is ignored, not a wrong match.
        let mut zero = HoverOracle::new(DEFAULT_HOVER_TIMEOUT_MS);
        zero.record_stimulus(stim(1, 0, 0)).expect("stim");
        zero.record_observation(obs(0, 5, None, 1));
        zero.record_observation(obs(1, 12, None, 2));
        let zero = zero.evaluate();
        assert_eq!((zero.wrong_matches, zero.matched), (0, 1));
        assert!(zero.passes_gate);
    }

    #[test]
    fn hover_unique_ids_reject_stale_duplicate_and_out_of_order_frames() {
        // (c)
        let mut oracle = HoverOracle::new(DEFAULT_HOVER_TIMEOUT_MS);
        assert!(
            oracle.record_stimulus(stim(0, 0, 0)).is_err(),
            "id 0 rejected"
        );
        oracle.record_stimulus(stim(1, 100, 1)).expect("stim");
        oracle.record_stimulus(stim(2, 250, 2)).expect("stim");
        oracle.record_stimulus(stim(3, 400, 3)).expect("stim");
        assert!(
            oracle.record_stimulus(stim(3, 550, 4)).is_err(),
            "duplicate id rejected"
        );
        assert!(
            oracle.record_stimulus(stim(2, 550, 4)).is_err(),
            "decreasing id rejected"
        );

        // Frame showing stimulus 2 displayed before stimulus 2 was sent: impossible causality.
        oracle.record_observation(obs(2, 240, None, 1));
        oracle.record_observation(obs(1, 120, None, 2)); // match 20 ms
        oracle.record_observation(obs(1, 130, None, 3)); // duplicate
        oracle.record_observation(obs(3, 430, None, 4)); // match 30 ms
        oracle.record_observation(obs(2, 440, None, 5)); // out-of-order behind matched 3
        let r = oracle.evaluate();
        assert_eq!(r.stale_rejections, 3);
        assert_eq!(r.wrong_matches, 0);
        assert_eq!(
            (r.matched, r.misses),
            (2, 1),
            "stale frames never match stimulus 2"
        );
        assert!((r.reaction_p50_ms - 30.0).abs() < 1e-9);
        assert!(r.reaction_max_ms >= DEFAULT_HOVER_TIMEOUT_MS);
        assert!(r.p95_censored_by_misses);
    }

    #[test]
    fn hover_schedule_cycles_distinct_zones_with_unique_ids() {
        let sched = generate_hover_stimuli_schedule(3, 150);
        assert_eq!(sched.len(), 20);
        let zones: BTreeSet<u16> = sched.iter().take(16).map(|s| s.2).collect();
        assert_eq!(zones.len(), 16, "first 16 stimuli cover all 16 zones");
        for (i, w) in sched.windows(2).enumerate() {
            assert_eq!(w[1].1, w[0].1 + 1, "ids strictly +1 at {i}");
            assert_ne!(w[1].2, w[0].2, "consecutive zones differ at {i}");
            assert_eq!(w[1].0 - w[0].0, 150);
        }
        assert_eq!(sched[0].1, 1);
        let (x, y) = hover_zone_center_norm(sched[3].2);
        assert!((sched[3].3 - x).abs() < 1e-6 && (sched[3].4 - y).abs() < 1e-6);
        // Zones never overlap.
        for a in 0..HOVER_ZONE_COUNT {
            for b in (a + 1)..HOVER_ZONE_COUNT {
                let (ax0, ay0, ax1, ay1) = hover_zone_rect_px(a, 640, 360);
                let (bx0, by0, bx1, by1) = hover_zone_rect_px(b, 640, 360);
                assert!(
                    ax1 <= bx0 || bx1 <= ax0 || ay1 <= by0 || by1 <= ay0,
                    "{a} vs {b}"
                );
            }
        }
    }

    fn box_blur_rows(src: &[u8], w: usize, y0: usize, y1: usize) -> Vec<u8> {
        let mut out = src.to_vec();
        for y in y0.max(2)..y1 {
            for x in 2..(w - 2) {
                let mut acc = [0u32; 3];
                for dy in 0..5 {
                    for dx in 0..5 {
                        let off = ((y + dy - 2) * w + (x + dx - 2)) * 4;
                        for c in 0..3 {
                            acc[c] += src[off + c] as u32;
                        }
                    }
                }
                let o = (y * w + x) * 4;
                for c in 0..3 {
                    out[o + c] = (acc[c] / 25) as u8;
                }
            }
        }
        out
    }

    #[test]
    fn static_text_quality_and_motion_cadence_are_scored_independently() {
        // (d) Blurred text fails static scoring while a clean movie passes motion scoring.
        let (w, h) = (640u32, 480u32);
        let (_, ref_rgba) = plugged_in_media::generate_test_card(w, h, 7);
        let (ty0, ty1) = text_region_rows(h).expect("text region");
        let blurred = box_blur_rows(&ref_rgba, w as usize, ty0 as usize, ty1 as usize);
        let blur_score =
            score_static_visual_quality(&ref_rgba, &blurred, w, h, 7).expect("blur score");
        assert!(blur_score.barcode_ok, "barcode untouched by text blur");
        assert!(
            blur_score.text_region_ssim < 0.9,
            "text SSIM {}",
            blur_score.text_region_ssim
        );
        assert!(blur_score.text_region_ssim < blur_score.ssim);
        assert!(!blur_score.passes_lan_gate, "{blur_score:?}");

        let mut clean_movie = NumberedMovieOracle::new();
        for f in 1..=120 {
            clean_movie.observe(f);
        }
        let clean_report = clean_movie.evaluate();
        assert!(clean_report.monotonic);
        assert_eq!(clean_report.expected_frames, 120);
        assert!((clean_report.continuity_pct - 100.0).abs() < 1e-9);
        let motion_ok = MotionCadenceScore::new(0.2, 0.6, 0.9, 0.0, 16.7, Some(clean_report));
        assert!(motion_ok.passes_lan_gate);

        // (d) Out-of-order movie frames fail motion scoring while static scoring passes.
        let exact = score_static_visual_quality(&ref_rgba, &ref_rgba, w, h, 7).expect("exact");
        assert!(exact.passes_lan_gate);
        assert!(exact.text_region_ssim > 0.999);
        assert_eq!(exact.color_bar_max_err, 0);

        let mut bad_movie = NumberedMovieOracle::new();
        for f in [1u32, 2, 3, 5, 4, 6, 6, 9, 10] {
            bad_movie.observe(f);
        }
        let bad = bad_movie.evaluate();
        assert_eq!(bad.out_of_order_count, 1);
        assert_eq!(bad.duplicate_count, 1);
        assert_eq!(bad.gap_count, 2); // 7, 8
        assert_eq!(bad.expected_frames, 10);
        assert_eq!((bad.first_frame_id, bad.last_frame_id), (Some(1), Some(10)));
        assert!(!bad.monotonic);
        let motion_bad = MotionCadenceScore::new(0.2, 0.6, 0.9, 0.0, 16.7, Some(bad));
        assert!(!motion_bad.passes_lan_gate);

        // Drop/freeze budgets gate motion independently of continuity.
        assert!(!MotionCadenceScore::new(0.0, 0.0, 0.0, 0.6, 0.0, None).passes_lan_gate);
        assert!(!MotionCadenceScore::new(0.0, 0.0, 0.0, 0.0, 501.0, None).passes_lan_gate);
        assert!(MotionCadenceScore::new(0.0, 0.0, 0.0, 0.5, 500.0, None).passes_lan_gate);
    }

    #[test]
    fn unique_stimulus_strip_round_trip_with_noise_and_nv12() {
        // (e)
        let card = HoverHighlightCard::new(640, 360);
        let stimulus = UniqueStimulusStamp {
            stimulus_id: 0xDEAD_BEEF,
            target_zone: 11,
        };
        let (cx, cy) = hover_zone_center_norm(stimulus.target_zone);
        let stamp = ReactiveFrameStamp::from_norm(cx, cy, 0xDEAD_BEEF);
        let mut rgba = card.render_rgba(321, stamp, stimulus);

        // The legacy 64-bit cursor/seq strip, barcode and target box are intact.
        assert_eq!(decode_barcode_rgba(&rgba, 640, 360), Some(321));
        assert_eq!(decode_reactive_header(&rgba, 640, 360), Some(stamp));
        assert!(locate_target_box(&rgba, 640, 360).is_some());
        assert_eq!(
            decode_unique_stimulus_strip(&rgba, 640, 360),
            Some(stimulus)
        );
        assert_eq!(locate_highlighted_zone(&rgba, 640, 360), Some(11));
        assert_eq!(
            card.base().render_hover_rgba(321, stamp, stimulus),
            rgba,
            "MouseReactiveTestCard::render_hover_rgba matches HoverHighlightCard"
        );

        // ±15 luma noise.
        for (idx, px) in rgba.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let noise: i32 = ((idx as i32 * 13) % 31) - 15;
            for c in &mut px[..3] {
                *c = (*c as i32 + noise).clamp(0, 255) as u8;
            }
        }
        assert_eq!(
            decode_unique_stimulus_strip(&rgba, 640, 360),
            Some(stimulus)
        );
        assert_eq!(decode_reactive_header(&rgba, 640, 360), Some(stamp));
        assert_eq!(locate_highlighted_zone(&rgba, 640, 360), Some(11));

        // BT.709 NV12 4:2:0 round trip on the minimum card size.
        let small = HoverHighlightCard::new(320, 240);
        let s2 = UniqueStimulusStamp {
            stimulus_id: 7,
            target_zone: 0,
        };
        let (zx, zy) = hover_zone_center_norm(0);
        let (nv12, _) = small.render_nv12(9, ReactiveFrameStamp::from_norm(zx, zy, 7), s2);
        let decoded = nv12_to_rgba_bt709_full(nv12.planes());
        assert_eq!(decode_barcode_rgba(&decoded, 320, 240), Some(9));
        assert_eq!(decode_unique_stimulus_strip(&decoded, 320, 240), Some(s2));
        assert_eq!(locate_highlighted_zone(&decoded, 320, 240), Some(0));

        // No stimulus yet: no highlighted zone, ID 0 still decodes.
        let idle = card.render_rgba(1, stamp, UniqueStimulusStamp::default());
        assert_eq!(locate_highlighted_zone(&idle, 640, 360), None);
        assert_eq!(
            decode_unique_stimulus_strip(&idle, 640, 360),
            Some(UniqueStimulusStamp::default())
        );

        // Corrupting one payload bit is rejected by the CRC.
        let mut corrupt = card.render_rgba(2, stamp, stimulus);
        let bx = REACTIVE_STRIP_X + 6 * REACTIVE_BLOCK_PX;
        for y in UNIQUE_STIMULUS_STRIP_Y..UNIQUE_STIMULUS_STRIP_Y + REACTIVE_BLOCK_PX {
            for x in bx..bx + REACTIVE_BLOCK_PX {
                let off = ((y * 640 + x) * 4) as usize;
                let v = if corrupt[off] > 128 { 16 } else { 240 };
                corrupt[off..off + 3].fill(v);
            }
        }
        assert_eq!(decode_unique_stimulus_strip(&corrupt, 640, 360), None);
    }

    #[test]
    fn env_state_serializes_to_schema_v1_shape_and_probes_classify() {
        // (e) `env_state` JSON shape matches benchmarks/SCHEMA.md verbatim.
        let env = EnvState {
            awdl_state: "down".to_owned(),
            host_thermal: "nominal".to_owned(),
            viewer_thermal: "fair".to_owned(),
            foreground: true,
            readback_mode: ReadbackMode::FinalFrameOnly,
            readback_overhead_us: 850,
        };
        let json = serde_json::to_value(&env).expect("json");
        assert_eq!(
            json,
            serde_json::json!({
                "awdl_state": "down",
                "host_thermal": "nominal",
                "viewer_thermal": "fair",
                "foreground": true,
                "readback_mode": "final_frame_only",
                "readback_overhead_us": 850
            })
        );
        let back: EnvState = serde_json::from_value(json).expect("round trip");
        assert_eq!(back, env);

        for mode in [
            ReadbackMode::FinalFrameOnly,
            ReadbackMode::PeriodicGolden,
            ReadbackMode::Off,
        ] {
            assert_eq!(ReadbackMode::parse(mode.as_str()), Some(mode));
            assert_eq!(
                serde_json::to_value(mode).expect("json"),
                serde_json::Value::String(mode.as_str().to_owned())
            );
        }
        assert_eq!(
            ReadbackMode::parse("periodic-golden"),
            Some(ReadbackMode::PeriodicGolden)
        );
        assert_eq!(ReadbackMode::parse("bogus"), None);

        let up = "awdl0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tstatus: active\n";
        let inactive = "awdl0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tstatus: inactive\n";
        let down = "awdl0: flags=8802<BROADCAST,SIMPLEX,MULTICAST> mtu 1500\n";
        assert_eq!(classify_ifconfig_awdl(up), "up");
        assert_eq!(classify_ifconfig_awdl(inactive), "down");
        assert_eq!(classify_ifconfig_awdl(down), "down");
        assert_eq!(classify_ifconfig_awdl(""), "down");

        assert_eq!(
            classify_pmset_therm("Note: No thermal warning level has been recorded\n"),
            "nominal"
        );
        assert_eq!(classify_pmset_therm("CPU_Speed_Limit \t= 100\n"), "nominal");
        assert_eq!(classify_pmset_therm("CPU_Speed_Limit = 85\n"), "fair");
        assert_eq!(classify_pmset_therm("CPU_Speed_Limit = 60\n"), "serious");
        assert_eq!(classify_pmset_therm("CPU_Speed_Limit = 20\n"), "critical");
        assert_eq!(classify_linux_thermal_millic(45_000), "nominal");
        assert_eq!(classify_linux_thermal_millic(90_000), "serious");

        let probed = EnvState::probe_local(true, ReadbackMode::Off, 0);
        assert!(matches!(probed.awdl_state.as_str(), "up" | "down"));
        assert!(matches!(
            probed.host_thermal.as_str(),
            "nominal" | "fair" | "serious" | "critical"
        ));
    }
}
