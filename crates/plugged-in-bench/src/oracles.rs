//! Closed-loop input-to-display (`MouseReactiveTestCard`), real-content Golden-Pair
//! SSIM/PSNR/chroma oracle (`compare_golden_pair`), and extensible §5 workload registry
//! for `plugged-in-bench`.
#![allow(dead_code)]

use plugged_in_media::{
    BARCODE_HEIGHT, COLOR_BARS, Nv12Buffer, rgba_to_nv12_bt709_full,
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
        let px = ((xn * width.saturating_sub(1) as f32).round() as u32).min(width.saturating_sub(1));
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
    let mut crc: u8 = 0xA5;
    for b in bytes {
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

        // 4. Stamp reactive 64-bit header strip LAST so cursor target box never corrupts bits.
        // Surround with a 2 px dark guard band for clean DCT edges.
        let strip_w = REACTIVE_COLS * REACTIVE_BLOCK_PX;
        let strip_h = REACTIVE_ROWS * REACTIVE_BLOCK_PX;
        for y in REACTIVE_STRIP_Y.saturating_sub(2)..(REACTIVE_STRIP_Y + strip_h + 2).min(h) {
            for x in REACTIVE_STRIP_X.saturating_sub(2)..(REACTIVE_STRIP_X + strip_w + 2).min(w) {
                set_px(&mut rgba, x, y, 12, 12, 12);
            }
        }

        let bits = stamp_to_bits(stamp);
        for (bit_idx, &bit_on) in bits.iter().enumerate() {
            let row = (bit_idx as u32) / REACTIVE_COLS;
            let col = (bit_idx as u32) % REACTIVE_COLS;
            let x0 = REACTIVE_STRIP_X + col * REACTIVE_BLOCK_PX;
            let y0 = REACTIVE_STRIP_Y + row * REACTIVE_BLOCK_PX;
            let v = if bit_on { 240 } else { 16 };
            for y in y0..(y0 + REACTIVE_BLOCK_PX) {
                for x in x0..(x0 + REACTIVE_BLOCK_PX) {
                    set_px(&mut rgba, x, y, v, v, v);
                }
            }
        }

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
pub fn decode_reactive_header(
    rgba: &[u8],
    width: u32,
    height: u32,
) -> Option<ReactiveFrameStamp> {
    let min_w = REACTIVE_STRIP_X + REACTIVE_COLS * REACTIVE_BLOCK_PX;
    let min_h = REACTIVE_STRIP_Y + REACTIVE_ROWS * REACTIVE_BLOCK_PX;
    if width < min_w || height < min_h || rgba.len() < (width as usize * height as usize * 4) {
        return None;
    }

    let mut lumas = [0.0f64; REACTIVE_TOTAL_BITS];
    for (bit_idx, luma_slot) in lumas.iter_mut().enumerate() {
        let row = (bit_idx as u32) / REACTIVE_COLS;
        let col = (bit_idx as u32) % REACTIVE_COLS;
        let x0 = REACTIVE_STRIP_X + col * REACTIVE_BLOCK_PX;
        let y0 = REACTIVE_STRIP_Y + row * REACTIVE_BLOCK_PX;

        // Average inner 4×4 pixels (inset by 2 px on every edge).
        let mut sum_y = 0.0f64;
        for y in (y0 + 2)..(y0 + REACTIVE_BLOCK_PX - 2) {
            for x in (x0 + 2)..(x0 + REACTIVE_BLOCK_PX - 2) {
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
    for i in 0..REACTIVE_TOTAL_BITS {
        bits[i] = lumas[i] >= threshold;
    }

    if bits[..4] != PREAMBLE || bits[60..64] != TRAILER {
        return None;
    }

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
}
