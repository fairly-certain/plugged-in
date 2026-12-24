//! `StaticRefiner` v2 hybrid lossless QOI-style RGB dirty tiles and yield-on-motion lane.

use std::collections::VecDeque;
use std::fmt;

/// Datagram/frame magic prefix for lossless RGB static-tile payloads.
pub const MAGIC_RTIL: [u8; 4] = *b"RTIL";

/// Default square dirty-tile edge length in pixels.
pub const TILE_SIZE_PX: u32 = 64;

/// Default quiet period (in microseconds) after motion/input before emitting static tiles (`80 ms`).
pub const DEFAULT_TILE_SETTLE_US: u64 = 80_000;

/// Maximum supported tile width or height in pixels.
pub const MAX_TILE_DIM: u16 = 256;

/// Maximum encoded payload length for a single lossless tile (`256 KiB`).
pub const MAX_TILE_ENCODED_BYTES: usize = 256 * 1024;

/// Wire header byte length for [`StaticTileWireFrame`] (`MAGIC_RTIL` + metadata + `payload_len`).
pub const STATIC_TILE_HEADER_LEN: usize = 24;

const QOI_OP_DIFF: u8 = 0x40;
const QOI_OP_LUMA: u8 = 0x80;
const QOI_OP_RUN: u8 = 0xC0;
const QOI_OP_RGB: u8 = 0xFE;
const QOI_OP_RGBA: u8 = 0xFF;
const QOI_MAX_RUN: u8 = 62;

/// Errors returned by lossless tile coding and wire-frame decoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TileCodecError {
    /// Tile width or height is `0` or exceeds [`MAX_TILE_DIM`].
    InvalidDimensions { width: u16, height: u16 },
    /// Input RGBA buffer does not match `width * height * 4`.
    InvalidBufferLength { expected: usize, actual: usize },
    /// Encoded payload exceeds [`MAX_TILE_ENCODED_BYTES`].
    EncodedTooLarge { actual: usize, max: usize },
    /// Wire frame does not start with [`MAGIC_RTIL`].
    InvalidMagic,
    /// Input ended before completing the header, opcode arguments, or pixel count.
    Truncated,
    /// Extra unread bytes remained after decoding the header or all pixels.
    TrailingBytes { remaining: usize },
    /// Encountered an unsupported opcode byte (such as `0xFF`).
    InvalidOpcode(u8),
    /// Run-length opcode would write past the remaining pixel count.
    RunOverflow { run: usize, remaining: usize },
    /// Tile rectangle extends outside the maximum frame dimensions.
    OutOfBounds {
        tile_x: u16,
        tile_y: u16,
        tile_w: u16,
        tile_h: u16,
        max_frame_w: u16,
        max_frame_h: u16,
    },
}

impl fmt::Display for TileCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDimensions { width, height } => {
                write!(f, "invalid tile dimensions {width}x{height}")
            }
            Self::InvalidBufferLength { expected, actual } => {
                write!(
                    f,
                    "invalid RGBA buffer length {actual} (expected {expected})"
                )
            }
            Self::EncodedTooLarge { actual, max } => {
                write!(f, "encoded tile payload {actual} bytes exceeds max {max}")
            }
            Self::InvalidMagic => write!(f, "invalid static tile magic prefix"),
            Self::Truncated => write!(f, "truncated static tile stream"),
            Self::TrailingBytes { remaining } => {
                write!(f, "unexpected {remaining} trailing byte(s) in static tile")
            }
            Self::InvalidOpcode(op) => write!(f, "unsupported tile opcode 0x{op:02x}"),
            Self::RunOverflow { run, remaining } => {
                write!(f, "tile run length {run} exceeds {remaining} remaining px")
            }
            Self::OutOfBounds {
                tile_x,
                tile_y,
                tile_w,
                tile_h,
                max_frame_w,
                max_frame_h,
            } => write!(
                f,
                "tile ({tile_x},{tile_y} {tile_w}x{tile_h}) exceeds frame {max_frame_w}x{max_frame_h}"
            ),
        }
    }
}

impl std::error::Error for TileCodecError {}

#[inline]
fn validate_tile_dims(width: u16, height: u16) -> Result<usize, TileCodecError> {
    if width == 0 || height == 0 || width > MAX_TILE_DIM || height > MAX_TILE_DIM {
        return Err(TileCodecError::InvalidDimensions { width, height });
    }
    Ok(usize::from(width) * usize::from(height))
}

#[inline]
const fn rgb_hash(r: u8, g: u8, b: u8) -> usize {
    ((r as usize) * 3 + (g as usize) * 5 + (b as usize) * 7) & 63
}

/// Encodes an RGBA8888 tile losslessly for RGB channels (alpha is ignored on encode and restored
/// to `255` on decode) using a clean-room 64-entry table, runs (`1..=62`), 2-bit diffs, luma
/// diffs, and literal RGB opcodes.
pub fn encode_qoi_rgbx(rgba: &[u8], width: u16, height: u16) -> Result<Vec<u8>, TileCodecError> {
    let pixel_count = validate_tile_dims(width, height)?;
    let expected = pixel_count * 4;
    if rgba.len() != expected {
        return Err(TileCodecError::InvalidBufferLength {
            expected,
            actual: rgba.len(),
        });
    }

    let mut out = Vec::with_capacity(pixel_count.min(1024));
    let mut table = [(0u8, 0u8, 0u8); 64];
    let mut prev = (0u8, 0u8, 0u8);
    let mut run: u8 = 0;

    for (idx, px) in rgba.as_chunks::<4>().0.iter().enumerate() {
        let cur = (px[0], px[1], px[2]);
        if cur == prev {
            run += 1;
            if run == QOI_MAX_RUN || idx + 1 == pixel_count {
                out.push(QOI_OP_RUN | (run - 1));
                run = 0;
            }
            continue;
        }

        if run > 0 {
            out.push(QOI_OP_RUN | (run - 1));
            run = 0;
        }

        let slot = rgb_hash(cur.0, cur.1, cur.2);
        if table[slot] == cur {
            out.push(slot as u8);
        } else {
            table[slot] = cur;
            let dr = cur.0.wrapping_sub(prev.0) as i8;
            let dg = cur.1.wrapping_sub(prev.1) as i8;
            let db = cur.2.wrapping_sub(prev.2) as i8;
            let dr_dg = dr.wrapping_sub(dg);
            let db_dg = db.wrapping_sub(dg);

            if (-2..=1).contains(&dr) && (-2..=1).contains(&dg) && (-2..=1).contains(&db) {
                let op = QOI_OP_DIFF
                    | (((dr + 2) as u8) << 4)
                    | (((dg + 2) as u8) << 2)
                    | ((db + 2) as u8);
                out.push(op);
            } else if (-32..=31).contains(&dg)
                && (-8..=7).contains(&dr_dg)
                && (-8..=7).contains(&db_dg)
            {
                out.push(QOI_OP_LUMA | ((dg + 32) as u8));
                out.push((((dr_dg + 8) as u8) << 4) | ((db_dg + 8) as u8));
            } else {
                out.extend_from_slice(&[QOI_OP_RGB, cur.0, cur.1, cur.2]);
            }
        }
        prev = cur;
    }

    if out.len() > MAX_TILE_ENCODED_BYTES {
        return Err(TileCodecError::EncodedTooLarge {
            actual: out.len(),
            max: MAX_TILE_ENCODED_BYTES,
        });
    }
    Ok(out)
}

/// Decodes a lossless RGBX stream produced by [`encode_qoi_rgbx`] into RGBA8888 with `A = 255`.
///
/// Rejects empty or truncated streams, trailing bytes, unsupported opcodes (including `0xFF`),
/// runs exceeding remaining pixels, and invalid tile dimensions.
pub fn decode_qoi_rgbx(encoded: &[u8], width: u16, height: u16) -> Result<Vec<u8>, TileCodecError> {
    let pixel_count = validate_tile_dims(width, height)?;
    if encoded.is_empty() {
        return Err(TileCodecError::Truncated);
    }
    if encoded.len() > MAX_TILE_ENCODED_BYTES {
        return Err(TileCodecError::EncodedTooLarge {
            actual: encoded.len(),
            max: MAX_TILE_ENCODED_BYTES,
        });
    }

    let mut out = Vec::with_capacity(pixel_count * 4);
    let mut table = [(0u8, 0u8, 0u8); 64];
    let mut prev = (0u8, 0u8, 0u8);
    let mut pos = 0usize;
    let mut written = 0usize;

    while written < pixel_count {
        let byte = *encoded.get(pos).ok_or(TileCodecError::Truncated)?;
        pos += 1;

        match byte {
            0x00..=0x3F => {
                prev = table[usize::from(byte)];
                out.extend_from_slice(&[prev.0, prev.1, prev.2, 255]);
                written += 1;
            }
            0x40..=0x7F => {
                let dr = (((byte >> 4) & 0x03) as i8) - 2;
                let dg = (((byte >> 2) & 0x03) as i8) - 2;
                let db = ((byte & 0x03) as i8) - 2;
                prev = (
                    prev.0.wrapping_add_signed(dr),
                    prev.1.wrapping_add_signed(dg),
                    prev.2.wrapping_add_signed(db),
                );
                table[rgb_hash(prev.0, prev.1, prev.2)] = prev;
                out.extend_from_slice(&[prev.0, prev.1, prev.2, 255]);
                written += 1;
            }
            0x80..=0xBF => {
                let b2 = *encoded.get(pos).ok_or(TileCodecError::Truncated)?;
                pos += 1;
                let dg = ((byte & 0x3F) as i8) - 32;
                let dr_dg = (((b2 >> 4) & 0x0F) as i8) - 8;
                let db_dg = ((b2 & 0x0F) as i8) - 8;
                prev = (
                    prev.0.wrapping_add_signed(dg.wrapping_add(dr_dg)),
                    prev.1.wrapping_add_signed(dg),
                    prev.2.wrapping_add_signed(dg.wrapping_add(db_dg)),
                );
                table[rgb_hash(prev.0, prev.1, prev.2)] = prev;
                out.extend_from_slice(&[prev.0, prev.1, prev.2, 255]);
                written += 1;
            }
            0xC0..=0xFD => {
                let run = usize::from(byte & 0x3F) + 1;
                let remaining = pixel_count - written;
                if run > remaining {
                    return Err(TileCodecError::RunOverflow { run, remaining });
                }
                for _ in 0..run {
                    out.extend_from_slice(&[prev.0, prev.1, prev.2, 255]);
                }
                written += run;
            }
            QOI_OP_RGB => {
                let rgb = encoded.get(pos..pos + 3).ok_or(TileCodecError::Truncated)?;
                pos += 3;
                prev = (rgb[0], rgb[1], rgb[2]);
                table[rgb_hash(prev.0, prev.1, prev.2)] = prev;
                out.extend_from_slice(&[prev.0, prev.1, prev.2, 255]);
                written += 1;
            }
            QOI_OP_RGBA => return Err(TileCodecError::InvalidOpcode(byte)),
        }
    }

    if pos != encoded.len() {
        return Err(TileCodecError::TrailingBytes {
            remaining: encoded.len() - pos,
        });
    }
    Ok(out)
}

/// Framed lossless static-tile payload sent over the refinement lane.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaticTileWireFrame {
    pub frame_id: u32,
    pub stream_gen: u32,
    pub tile_x: u16,
    pub tile_y: u16,
    pub tile_w: u16,
    pub tile_h: u16,
    pub qoi_bytes: Vec<u8>,
}

impl StaticTileWireFrame {
    /// Encodes this frame as:
    /// `MAGIC_RTIL(4) + frame_id(4) + stream_gen(4) + tile_x(2) + tile_y(2) + tile_w(2) + tile_h(2) + payload_len(4) + qoi_bytes`.
    pub fn encode_wire(&self) -> Result<Vec<u8>, TileCodecError> {
        let _ = validate_tile_dims(self.tile_w, self.tile_h)?;
        if self.tile_x.checked_add(self.tile_w).is_none()
            || self.tile_y.checked_add(self.tile_h).is_none()
        {
            return Err(TileCodecError::OutOfBounds {
                tile_x: self.tile_x,
                tile_y: self.tile_y,
                tile_w: self.tile_w,
                tile_h: self.tile_h,
                max_frame_w: u16::MAX,
                max_frame_h: u16::MAX,
            });
        }
        if self.qoi_bytes.is_empty() {
            return Err(TileCodecError::Truncated);
        }
        if self.qoi_bytes.len() > MAX_TILE_ENCODED_BYTES {
            return Err(TileCodecError::EncodedTooLarge {
                actual: self.qoi_bytes.len(),
                max: MAX_TILE_ENCODED_BYTES,
            });
        }

        let mut out = Vec::with_capacity(STATIC_TILE_HEADER_LEN + self.qoi_bytes.len());
        out.extend_from_slice(&MAGIC_RTIL);
        out.extend_from_slice(&self.frame_id.to_le_bytes());
        out.extend_from_slice(&self.stream_gen.to_le_bytes());
        out.extend_from_slice(&self.tile_x.to_le_bytes());
        out.extend_from_slice(&self.tile_y.to_le_bytes());
        out.extend_from_slice(&self.tile_w.to_le_bytes());
        out.extend_from_slice(&self.tile_h.to_le_bytes());
        out.extend_from_slice(&(self.qoi_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.qoi_bytes);
        Ok(out)
    }

    /// Decodes a framed static tile, strictly checking magic, dimensions, frame bounds, and
    /// exact byte length.
    pub fn decode_wire(
        buf: &[u8],
        max_frame_w: u16,
        max_frame_h: u16,
    ) -> Result<Self, TileCodecError> {
        if buf.len() < STATIC_TILE_HEADER_LEN {
            return Err(TileCodecError::Truncated);
        }
        if buf[0..4] != MAGIC_RTIL {
            return Err(TileCodecError::InvalidMagic);
        }

        let frame_id = u32::from_le_bytes(
            buf[4..8]
                .try_into()
                .map_err(|_| TileCodecError::Truncated)?,
        );
        let stream_gen = u32::from_le_bytes(
            buf[8..12]
                .try_into()
                .map_err(|_| TileCodecError::Truncated)?,
        );
        let tile_x = u16::from_le_bytes(
            buf[12..14]
                .try_into()
                .map_err(|_| TileCodecError::Truncated)?,
        );
        let tile_y = u16::from_le_bytes(
            buf[14..16]
                .try_into()
                .map_err(|_| TileCodecError::Truncated)?,
        );
        let tile_w = u16::from_le_bytes(
            buf[16..18]
                .try_into()
                .map_err(|_| TileCodecError::Truncated)?,
        );
        let tile_h = u16::from_le_bytes(
            buf[18..20]
                .try_into()
                .map_err(|_| TileCodecError::Truncated)?,
        );
        let payload_len = u32::from_le_bytes(
            buf[20..24]
                .try_into()
                .map_err(|_| TileCodecError::Truncated)?,
        ) as usize;

        let _ = validate_tile_dims(tile_w, tile_h)?;
        let right = tile_x.checked_add(tile_w);
        let bottom = tile_y.checked_add(tile_h);
        if right.is_none_or(|r| r > max_frame_w) || bottom.is_none_or(|b| b > max_frame_h) {
            return Err(TileCodecError::OutOfBounds {
                tile_x,
                tile_y,
                tile_w,
                tile_h,
                max_frame_w,
                max_frame_h,
            });
        }

        if payload_len == 0 {
            return Err(TileCodecError::Truncated);
        }
        if payload_len > MAX_TILE_ENCODED_BYTES {
            return Err(TileCodecError::EncodedTooLarge {
                actual: payload_len,
                max: MAX_TILE_ENCODED_BYTES,
            });
        }

        let expected_total = STATIC_TILE_HEADER_LEN + payload_len;
        if buf.len() < expected_total {
            return Err(TileCodecError::Truncated);
        }
        if buf.len() > expected_total {
            return Err(TileCodecError::TrailingBytes {
                remaining: buf.len() - expected_total,
            });
        }

        Ok(Self {
            frame_id,
            stream_gen,
            tile_x,
            tile_y,
            tile_w,
            tile_h,
            qoi_bytes: buf[STATIC_TILE_HEADER_LEN..].to_vec(),
        })
    }
}

/// Rectangular dirty tile region in pixel coordinates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TileRect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

/// Partitions `(width, height)` into edge-clamped `tile_size x tile_size` tiles and returns every
/// tile whose maximum RGB channel difference between `base_rgba` and `reference_rgba` is at least
/// `min_channel_diff` (ignoring alpha).
#[must_use]
pub fn diff_dirty_tiles(
    base_rgba: &[u8],
    reference_rgba: &[u8],
    width: u32,
    height: u32,
    tile_size: u32,
    min_channel_diff: u8,
) -> Vec<TileRect> {
    if width == 0 || height == 0 || tile_size == 0 {
        return Vec::new();
    }
    let Some(expected) = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(4))
    else {
        return Vec::new();
    };
    if base_rgba.len() != expected || reference_rgba.len() != expected {
        return Vec::new();
    }

    let stride = (width as usize) * 4;
    let mut dirty = Vec::new();
    let mut ty = 0u32;
    while ty < height {
        let th = (height - ty).min(tile_size);
        let mut tx = 0u32;
        while tx < width {
            let tw = (width - tx).min(tile_size);
            let mut is_dirty = false;
            'tile: for row in ty..(ty + th) {
                let row_start = (row as usize) * stride + (tx as usize) * 4;
                for col in 0..(tw as usize) {
                    let i = row_start + col * 4;
                    let max_diff = base_rgba[i]
                        .abs_diff(reference_rgba[i])
                        .max(base_rgba[i + 1].abs_diff(reference_rgba[i + 1]))
                        .max(base_rgba[i + 2].abs_diff(reference_rgba[i + 2]));
                    if max_diff >= min_channel_diff {
                        is_dirty = true;
                        break 'tile;
                    }
                }
            }
            if is_dirty {
                dirty.push(TileRect {
                    x: tx,
                    y: ty,
                    w: tw,
                    h: th,
                });
            }
            tx = tx.saturating_add(tile_size);
        }
        ty = ty.saturating_add(tile_size);
    }
    dirty
}

/// Yield-on-motion scheduler gating static dirty-tile refinement behind a quiet settle window.
#[derive(Clone, Debug)]
pub struct StaticTileLane {
    last_motion_us: u64,
    last_input_us: u64,
    settle_us: u64,
    pending: VecDeque<TileRect>,
    yielded_count: u64,
    tiles_emitted: u64,
    bytes_emitted: u64,
}

impl Default for StaticTileLane {
    fn default() -> Self {
        Self::new(DEFAULT_TILE_SETTLE_US)
    }
}

impl StaticTileLane {
    /// Creates a new scheduler requiring `settle_us` of quiet after motion and input.
    #[must_use]
    pub fn new(settle_us: u64) -> Self {
        Self {
            last_motion_us: 0,
            last_input_us: 0,
            settle_us,
            pending: VecDeque::new(),
            yielded_count: 0,
            tiles_emitted: 0,
            bytes_emitted: 0,
        }
    }

    /// Appends candidate dirty tiles to the pending queue.
    pub fn enqueue_tiles(&mut self, tiles: impl IntoIterator<Item = TileRect>) {
        self.pending.extend(tiles);
    }

    /// Records a motion frame and immediately drains queued tiles in O(1).
    pub fn on_motion_frame(&mut self, now_us: u64) {
        self.last_motion_us = self.last_motion_us.max(now_us);
        self.yield_pending();
    }

    /// Records an input event and immediately drains queued tiles in O(1).
    pub fn on_input_event(&mut self, now_us: u64) {
        self.last_input_us = self.last_input_us.max(now_us);
        self.yield_pending();
    }

    /// Pops the next queued tile only once both motion and input have been quiet for at least
    /// `settle_us` and the link is neither congested nor relayed.
    pub fn poll_next_tile(
        &mut self,
        now_us: u64,
        link_congested_or_relayed: bool,
    ) -> Option<TileRect> {
        if link_congested_or_relayed {
            return None;
        }
        if now_us.saturating_sub(self.last_motion_us) < self.settle_us
            || now_us.saturating_sub(self.last_input_us) < self.settle_us
        {
            return None;
        }
        let tile = self.pending.pop_front()?;
        self.tiles_emitted = self.tiles_emitted.saturating_add(1);
        Some(tile)
    }

    /// Records encoded payload bytes emitted for accounting.
    pub fn record_bytes_emitted(&mut self, bytes: usize) {
        self.bytes_emitted = self.bytes_emitted.saturating_add(bytes as u64);
    }

    /// Configured quiet settle interval in microseconds.
    #[inline]
    #[must_use]
    pub const fn settle_us(&self) -> u64 {
        self.settle_us
    }

    /// Last observed motion timestamp in microseconds.
    #[inline]
    #[must_use]
    pub const fn last_motion_us(&self) -> u64 {
        self.last_motion_us
    }

    /// Last observed input timestamp in microseconds.
    #[inline]
    #[must_use]
    pub const fn last_input_us(&self) -> u64 {
        self.last_input_us
    }

    /// Number of queued tiles waiting to emit.
    #[inline]
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Cumulative number of queued tiles cancelled on motion or input.
    #[inline]
    #[must_use]
    pub const fn yielded_count(&self) -> u64 {
        self.yielded_count
    }

    /// Cumulative number of tiles emitted by [`Self::poll_next_tile`].
    #[inline]
    #[must_use]
    pub const fn tiles_emitted(&self) -> u64 {
        self.tiles_emitted
    }

    /// Cumulative number of bytes recorded via [`Self::record_bytes_emitted`].
    #[inline]
    #[must_use]
    pub const fn bytes_emitted(&self) -> u64 {
        self.bytes_emitted
    }

    #[inline]
    fn yield_pending(&mut self) {
        if !self.pending.is_empty() {
            self.yielded_count = self.yielded_count.saturating_add(self.pending.len() as u64);
            self.pending.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_rgb_round_trip(rgba: &[u8], width: u16, height: u16) {
        let encoded = encode_qoi_rgbx(rgba, width, height).unwrap();
        let decoded = decode_qoi_rgbx(&encoded, width, height).unwrap();
        assert_eq!(decoded.len(), rgba.len());
        for (src, dst) in rgba
            .as_chunks::<4>()
            .0
            .iter()
            .zip(decoded.as_chunks::<4>().0.iter())
        {
            assert_eq!(dst[0], src[0]);
            assert_eq!(dst[1], src[1]);
            assert_eq!(dst[2], src[2]);
            assert_eq!(dst[3], 255);
        }
    }

    #[test]
    fn qoi_round_trip_solid_gradient_ide_text_and_noise() {
        // Solid (including long runs > 62).
        let mut solid = Vec::with_capacity(64 * 64 * 4);
        for _ in 0..(64 * 64) {
            solid.extend_from_slice(&[0x1E, 0x22, 0x2A, 17]);
        }
        assert_rgb_round_trip(&solid, 64, 64);

        // Smooth RGB gradient exercising 2-bit diff and luma diff paths.
        let mut grad = Vec::with_capacity(64 * 64 * 4);
        for y in 0..64u16 {
            for x in 0..64u16 {
                grad.extend_from_slice(&[(x * 4) as u8, (y * 4) as u8, ((x + y) * 2) as u8, 128]);
            }
        }
        assert_rgb_round_trip(&grad, 64, 64);

        // Synthetic IDE text: dark background, crisp glyph strokes, syntax colors.
        let mut ide = vec![0u8; 64 * 64 * 4];
        for y in 0..64usize {
            for x in 0..64usize {
                let i = (y * 64 + x) * 4;
                let (r, g, b) = if (y % 8 == 2 || y % 8 == 3) && (4..58).contains(&x) && x % 5 < 3 {
                    if x < 18 {
                        (0xC6, 0x78, 0xDD)
                    } else if x < 36 {
                        (0x98, 0xC3, 0x79)
                    } else {
                        (0x61, 0xAF, 0xEF)
                    }
                } else {
                    (0x28, 0x2C, 0x34)
                };
                ide[i..i + 4].copy_from_slice(&[r, g, b, 200]);
            }
        }
        assert_rgb_round_trip(&ide, 64, 64);

        // Deterministic PRNG noise (xorshift32) exercising literal RGB and wraparound diffs.
        let mut state = 0xDEAD_BEEFu32;
        let mut noise = Vec::with_capacity(64 * 64 * 4);
        for _ in 0..(64 * 64) {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            noise.extend_from_slice(&[
                (state & 0xFF) as u8,
                ((state >> 8) & 0xFF) as u8,
                ((state >> 16) & 0xFF) as u8,
                ((state >> 24) & 0xFF) as u8,
            ]);
        }
        assert_rgb_round_trip(&noise, 64, 64);
    }

    #[test]
    fn qoi_rejects_malformed_streams_and_bad_dimensions() {
        assert_eq!(decode_qoi_rgbx(&[], 1, 1), Err(TileCodecError::Truncated));
        assert_eq!(
            decode_qoi_rgbx(&[0xc1], 1, 1),
            Err(TileCodecError::RunOverflow {
                run: 2,
                remaining: 1,
            })
        );
        assert_eq!(
            decode_qoi_rgbx(&[0xfd], 1, 1),
            Err(TileCodecError::RunOverflow {
                run: 62,
                remaining: 1,
            })
        );
        assert_eq!(
            decode_qoi_rgbx(&[0xff], 1, 1),
            Err(TileCodecError::InvalidOpcode(0xff))
        );
        // Truncated literal RGB and luma diff opcodes.
        assert_eq!(
            decode_qoi_rgbx(&[0xfe, 1, 2], 1, 1),
            Err(TileCodecError::Truncated)
        );
        assert_eq!(
            decode_qoi_rgbx(&[0x80], 1, 1),
            Err(TileCodecError::Truncated)
        );
        // Trailing garbage byte after completing 1x1 pixel.
        assert_eq!(
            decode_qoi_rgbx(&[0x00, 0x00], 1, 1),
            Err(TileCodecError::TrailingBytes { remaining: 1 })
        );
        // Run overflow mid-stream on 2x2 (4 px: 1 literal + run 4).
        assert_eq!(
            decode_qoi_rgbx(&[0x00, 0xc3], 2, 2),
            Err(TileCodecError::RunOverflow {
                run: 4,
                remaining: 3,
            })
        );
        // Dimension and buffer length guards.
        assert_eq!(
            encode_qoi_rgbx(&[], 0, 1),
            Err(TileCodecError::InvalidDimensions {
                width: 0,
                height: 1,
            })
        );
        assert_eq!(
            encode_qoi_rgbx(&[], MAX_TILE_DIM + 1, 1),
            Err(TileCodecError::InvalidDimensions {
                width: MAX_TILE_DIM + 1,
                height: 1,
            })
        );
        assert_eq!(
            decode_qoi_rgbx(&[0x00], 1, MAX_TILE_DIM + 1),
            Err(TileCodecError::InvalidDimensions {
                width: 1,
                height: MAX_TILE_DIM + 1,
            })
        );
        assert_eq!(
            encode_qoi_rgbx(&[0u8; 3], 1, 1),
            Err(TileCodecError::InvalidBufferLength {
                expected: 4,
                actual: 3,
            })
        );
    }

    #[test]
    fn wire_frame_round_trips_and_rejects_invalid_frames() {
        let qoi_bytes = encode_qoi_rgbx(&[10, 20, 30, 255, 40, 50, 60, 255], 2, 1).unwrap();
        let frame = StaticTileWireFrame {
            frame_id: 99,
            stream_gen: 7,
            tile_x: 64,
            tile_y: 128,
            tile_w: 2,
            tile_h: 1,
            qoi_bytes,
        };
        let wire = frame.encode_wire().unwrap();
        assert_eq!(&wire[0..4], &MAGIC_RTIL);
        assert_eq!(wire.len(), STATIC_TILE_HEADER_LEN + frame.qoi_bytes.len());
        assert_eq!(
            StaticTileWireFrame::decode_wire(&wire, 1920, 1080).unwrap(),
            frame
        );

        // Out-of-bounds wire coords.
        assert!(matches!(
            StaticTileWireFrame::decode_wire(&wire, 65, 1080),
            Err(TileCodecError::OutOfBounds { .. })
        ));
        assert!(matches!(
            StaticTileWireFrame::decode_wire(&wire, 1920, 128),
            Err(TileCodecError::OutOfBounds { .. })
        ));
        // Wrong magic, truncated, trailing bytes.
        let mut bad_magic = wire.clone();
        bad_magic[0] = b'X';
        assert_eq!(
            StaticTileWireFrame::decode_wire(&bad_magic, 1920, 1080),
            Err(TileCodecError::InvalidMagic)
        );
        assert_eq!(
            StaticTileWireFrame::decode_wire(&wire[..wire.len() - 1], 1920, 1080),
            Err(TileCodecError::Truncated)
        );
        let mut trailing = wire.clone();
        trailing.push(0xAA);
        assert_eq!(
            StaticTileWireFrame::decode_wire(&trailing, 1920, 1080),
            Err(TileCodecError::TrailingBytes { remaining: 1 })
        );
        // Zero payload length rejected.
        let mut zero_len = wire;
        zero_len[20..24].copy_from_slice(&0u32.to_le_bytes());
        zero_len.truncate(STATIC_TILE_HEADER_LEN);
        assert_eq!(
            StaticTileWireFrame::decode_wire(&zero_len, 1920, 1080),
            Err(TileCodecError::Truncated)
        );
    }

    #[test]
    fn diff_dirty_tiles_edge_clamping_and_alpha_ignored() {
        let width = 100u32;
        let height = 70u32;
        let base = vec![100u8; (width * height * 4) as usize];
        let mut reference = base.clone();

        // Alpha-only change must be ignored.
        reference[3] = 250;
        assert!(diff_dirty_tiles(&base, &reference, width, height, TILE_SIZE_PX, 1).is_empty());

        // Below-threshold RGB change ignored; exact threshold detected.
        reference[0] = 104;
        assert!(diff_dirty_tiles(&base, &reference, width, height, TILE_SIZE_PX, 5).is_empty());
        assert_eq!(
            diff_dirty_tiles(&base, &reference, width, height, TILE_SIZE_PX, 4),
            vec![TileRect {
                x: 0,
                y: 0,
                w: 64,
                h: 64,
            }]
        );

        // Edge-clamped bottom-right tile (x=64, y=64, w=36, h=6).
        let br_idx = ((69 * width + 99) * 4) as usize;
        reference[br_idx + 2] = 110;
        assert_eq!(
            diff_dirty_tiles(&base, &reference, width, height, TILE_SIZE_PX, 5),
            vec![TileRect {
                x: 64,
                y: 64,
                w: 36,
                h: 6,
            }]
        );

        // Mismatched or zero inputs return empty.
        assert!(
            diff_dirty_tiles(&base[..4], &reference, width, height, TILE_SIZE_PX, 1).is_empty()
        );
        assert!(diff_dirty_tiles(&base, &reference, width, height, 0, 1).is_empty());
    }

    #[test]
    fn static_tile_lane_settle_and_instant_yield() {
        let mut lane = StaticTileLane::default();
        assert_eq!(lane.settle_us(), DEFAULT_TILE_SETTLE_US);

        let t1 = TileRect {
            x: 0,
            y: 0,
            w: 64,
            h: 64,
        };
        let t2 = TileRect {
            x: 64,
            y: 0,
            w: 64,
            h: 64,
        };

        lane.on_motion_frame(100_000);
        lane.on_input_event(120_000);
        lane.enqueue_tiles([t1, t2]);
        assert_eq!(lane.pending_len(), 2);

        // Not yet settled (input was at 120_000; need >= 200_000).
        assert_eq!(lane.poll_next_tile(199_999, false), None);
        // Settled, but congested/relayed blocks emission without discarding.
        assert_eq!(lane.poll_next_tile(200_000, true), None);
        assert_eq!(lane.pending_len(), 2);

        // Direct and settled emits first tile.
        assert_eq!(lane.poll_next_tile(200_000, false), Some(t1));
        lane.record_bytes_emitted(512);
        assert_eq!(lane.tiles_emitted(), 1);
        assert_eq!(lane.bytes_emitted(), 512);
        assert_eq!(lane.pending_len(), 1);

        // Motion immediately yields remaining queued tile.
        lane.on_motion_frame(210_000);
        assert_eq!(lane.pending_len(), 0);
        assert_eq!(lane.yielded_count(), 1);
        assert_eq!(lane.poll_next_tile(500_000, false), None);

        // Input event also immediately yields queued tiles.
        lane.enqueue_tiles([t1, t2]);
        lane.on_input_event(510_000);
        assert_eq!(lane.pending_len(), 0);
        assert_eq!(lane.yielded_count(), 3);
    }
}
