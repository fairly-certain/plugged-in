//! Phase 4A `StaticRefiner` v2 hybrid lossless RGB dirty-tile session lane.
//!
//! Refines static fine-stroke UI/code regions after an `80 ms` quiet window using clean-room
//! QOI-style RGBX encoding (`MAGIC_RTIL`). Any motion frame or input event cancels pending tiles
//! in O(1) so interactive latency stays unaffected.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use bytes::Bytes;
use plugged_in_protocol::{
    DEFAULT_TILE_SETTLE_US, StaticTileLane, StaticTileWireFrame, TILE_SIZE_PX, decode_qoi_rgbx,
    diff_dirty_tiles, encode_qoi_rgbx,
};

/// Bounded channel sender carrying framed `MAGIC_RTIL` static tile payloads to the host loop.
pub type StaticTileWireSender = tokio::sync::mpsc::Sender<Bytes>;

/// Bounded channel receiver draining framed `MAGIC_RTIL` static tile payloads in the host loop.
pub type StaticTileWireReceiver = tokio::sync::mpsc::Receiver<Bytes>;

/// Maximum dimensions accepted by [`nv12_planes_to_rgba`] to keep automatic tile buffers bounded.
const MAX_AUTO_STATIC_TILE_DIM: u32 = 4096;

/// Maximum `MAGIC_RTIL` tiles drained per idle encoder tick so bulk sends stay paced.
const MAX_AUTO_STATIC_TILES_PER_POLL: usize = 8;

/// Convert a captured or synthetic semi-planar YUV frame (`NV12`, `P010`, or `P444_8`) into
/// tightly packed `RGBA8` (`width * height * 4` bytes) for lossless static tile diffing.
///
/// Returns `false` if the dimensions or plane slices are out of range.
pub fn nv12_planes_to_rgba(planes: plugged_in_media::Nv12PlanesRef<'_>, out: &mut Vec<u8>) -> bool {
    let w = planes.width as usize;
    let h = planes.height as usize;
    if w == 0
        || h == 0
        || planes.width > MAX_AUTO_STATIC_TILE_DIM
        || planes.height > MAX_AUTO_STATIC_TILE_DIM
    {
        return false;
    }
    let Some(out_len) = w.checked_mul(h).and_then(|px| px.checked_mul(4)) else {
        return false;
    };
    let bpc = planes.pixel_format.bytes_per_component();
    let is_10bit = bpc == 2;
    let chroma_w_div = planes.pixel_format.chroma_width_div() as usize;
    let chroma_h_div = planes.pixel_format.chroma_height_div() as usize;
    if !w.is_multiple_of(chroma_w_div) || !h.is_multiple_of(chroma_h_div) {
        return false;
    }
    let is_444 = planes.pixel_format == plugged_in_media::PixelFormat::P444_8;
    let y_row_bytes = w * bpc;
    let uv_row_bytes = (w / chroma_w_div) * 2 * bpc;
    let uv_rows = h / chroma_h_div;
    if planes.y_stride > isize::MAX as usize || planes.uv_stride > isize::MAX as usize {
        return false;
    }
    let Some(required_y) = (h - 1)
        .checked_mul(planes.y_stride)
        .and_then(|v| v.checked_add(y_row_bytes))
    else {
        return false;
    };
    let Some(required_uv) = uv_rows
        .saturating_sub(1)
        .checked_mul(planes.uv_stride)
        .and_then(|v| v.checked_add(uv_row_bytes))
    else {
        return false;
    };
    if planes.y_stride < y_row_bytes
        || planes.uv_stride < uv_row_bytes
        || planes.y_plane.len() < required_y
        || planes.uv_plane.len() < required_uv
    {
        return false;
    }
    out.resize(out_len, 255);
    let full_range = planes.matrix == plugged_in_media::ColorMatrix::Bt709Full;
    for y in 0..h {
        let y_off = y * planes.y_stride;
        let uv_off = (y / chroma_h_div) * planes.uv_stride;
        let dst_row = y * w * 4;
        for x in 0..w {
            let (yv, cb, cr) = if is_10bit {
                let yi = y_off + x * 2;
                let uvi = uv_off + (x & !1) * 2;
                let y16 = u16::from_le_bytes([planes.y_plane[yi], planes.y_plane[yi + 1]]);
                let u16v = u16::from_le_bytes([planes.uv_plane[uvi], planes.uv_plane[uvi + 1]]);
                let v16v = u16::from_le_bytes([planes.uv_plane[uvi + 2], planes.uv_plane[uvi + 3]]);
                (
                    f32::from(y16 >> 8),
                    f32::from(u16v >> 8),
                    f32::from(v16v >> 8),
                )
            } else {
                let uvi = uv_off + if is_444 { x * 2 } else { x & !1 };
                (
                    f32::from(planes.y_plane[y_off + x]),
                    f32::from(planes.uv_plane[uvi]),
                    f32::from(planes.uv_plane[uvi + 1]),
                )
            };
            let (yn, u, v) = if full_range {
                (yv, cb - 128.0, cr - 128.0)
            } else {
                (
                    (yv - 16.0).max(0.0) * (255.0 / 219.0),
                    (cb - 128.0) * (255.0 / 224.0),
                    (cr - 128.0) * (255.0 / 224.0),
                )
            };
            let r = (yn + 1.5748 * v).round().clamp(0.0, 255.0) as u8;
            let g = (yn - 0.1873 * u - 0.4681 * v).round().clamp(0.0, 255.0) as u8;
            let b = (yn + 1.8556 * u).round().clamp(0.0, 255.0) as u8;
            let di = dst_row + x * 4;
            out[di] = r;
            out[di + 1] = g;
            out[di + 2] = b;
            out[di + 3] = 255;
        }
    }
    true
}

/// Shared host->encoder wiring enabling automatic Phase 4A lossless static tile production
/// whenever the viewer advertises `MAGIC_RTIL` and no custom `static_tile_rx` was supplied.
#[derive(Clone)]
pub(crate) struct StaticTileEncoderHooks {
    pub(crate) tx: StaticTileWireSender,
    pub(crate) peer_supports_static_tiles: Arc<AtomicBool>,
    pub(crate) last_input_us: Arc<AtomicU64>,
    pub(crate) cancel_epoch: Arc<AtomicU64>,
}

/// Automatic Phase 4A static tile producer driven on idle encoder ticks.
///
/// Allocates zero RGBA buffers while `peer_supports_static_tiles` is `false` and performs zero
/// pixel conversions during active motion (converting only once after `DEFAULT_TILE_SETTLE_US`
/// of quiet).
pub(crate) struct AutoStaticTileProducer {
    sender: StaticTileSessionSender,
    hooks: StaticTileEncoderHooks,
    curr_rgba: Vec<u8>,
    prev_refined_rgba: Vec<u8>,
    width: u32,
    height: u32,
    last_motion_us: u64,
    pending_frame_id: u32,
    pending_stream_gen: u32,
    prepared_frame_id: u32,
    prepared_stream_gen: u32,
    refined_frame_id: u32,
    refined_stream_gen: u32,
    seen_cancel_epoch: u64,
}

impl AutoStaticTileProducer {
    #[must_use]
    pub(crate) fn new(hooks: StaticTileEncoderHooks) -> Self {
        let seen_cancel_epoch = hooks.cancel_epoch.load(Ordering::Acquire);
        Self {
            sender: StaticTileSessionSender::new(),
            hooks,
            curr_rgba: Vec::new(),
            prev_refined_rgba: Vec::new(),
            width: 0,
            height: 0,
            last_motion_us: 0,
            pending_frame_id: 0,
            pending_stream_gen: 0,
            prepared_frame_id: 0,
            prepared_stream_gen: 0,
            refined_frame_id: 0,
            refined_stream_gen: 0,
            seen_cancel_epoch,
        }
    }

    /// Record a newly encoded frame and cancel any pending static tiles in O(1).
    pub(crate) fn on_frame_sent(&mut self, now_us: u64, frame_id: u32, stream_gen: u32) {
        self.sender.on_motion_frame(now_us);
        self.last_motion_us = now_us;
        self.pending_frame_id = frame_id;
        self.pending_stream_gen = stream_gen;
        self.prepared_frame_id = 0;
        self.prepared_stream_gen = 0;
    }

    /// On an idle tick, emit up to [`MAX_AUTO_STATIC_TILES_PER_POLL`] lossless `MAGIC_RTIL`
    /// tiles once the viewer supports `MAGIC_RTIL`, the quiet settle window has elapsed, and the
    /// link is direct and unstressed.
    pub(crate) fn poll_and_emit(
        &mut self,
        now_us: u64,
        link_blocked: bool,
        load_rgba: impl FnOnce(&mut Vec<u8>) -> Option<(u32, u32)>,
    ) {
        if !self
            .hooks
            .peer_supports_static_tiles
            .load(Ordering::Acquire)
        {
            return;
        }
        if self.pending_frame_id == 0 || link_blocked {
            return;
        }
        let cur_cancel = self.hooks.cancel_epoch.load(Ordering::Acquire);
        if cur_cancel != self.seen_cancel_epoch {
            self.seen_cancel_epoch = cur_cancel;
            self.refined_frame_id = 0;
            self.refined_stream_gen = 0;
            self.prepared_frame_id = 0;
            self.prepared_stream_gen = 0;
            self.prev_refined_rgba.fill(0);
            self.sender.reset_pending();
        }
        let last_in = self.hooks.last_input_us.load(Ordering::Acquire);
        if last_in != 0 && now_us.saturating_sub(last_in) < DEFAULT_TILE_SETTLE_US {
            self.sender.on_input_event(last_in);
            self.prepared_frame_id = 0;
            self.prepared_stream_gen = 0;
            return;
        }
        if now_us.saturating_sub(self.last_motion_us) < DEFAULT_TILE_SETTLE_US {
            return;
        }
        if self.refined_frame_id == self.pending_frame_id
            && self.refined_stream_gen == self.pending_stream_gen
        {
            return;
        }
        if self.prepared_frame_id != self.pending_frame_id
            || self.prepared_stream_gen != self.pending_stream_gen
        {
            let Some((w, h)) = load_rgba(&mut self.curr_rgba) else {
                return;
            };
            // Snapshot `cancel_epoch` right before preparing the settled diff so a cancel
            // arriving mid-emission is detected on the next quiet poll even if this poll finishes
            // enqueueing the entire batch (R43 M11).
            self.seen_cancel_epoch = self.hooks.cancel_epoch.load(Ordering::Acquire);
            if self.width != w
                || self.height != h
                || self.prev_refined_rgba.len() != self.curr_rgba.len()
            {
                self.width = w;
                self.height = h;
                self.prev_refined_rgba.clear();
                self.prev_refined_rgba.resize(self.curr_rgba.len(), 0);
            } else {
                // Every new primary frame or stream generation clears the receiver's static tile
                // overlay (`wgpu::Nv12Renderer::set_active_frame_identity` /
                // `PluggedInMetalRenderer`), so reset the reference baseline before diffing
                // (R42 #7).
                self.prev_refined_rgba.fill(0);
            }
            let count = self.sender.prepare_settled_diff(
                &self.prev_refined_rgba,
                &self.curr_rgba,
                w,
                h,
                self.pending_frame_id,
                self.pending_stream_gen,
            );
            self.prepared_frame_id = self.pending_frame_id;
            self.prepared_stream_gen = self.pending_stream_gen;
            if count == 0 {
                self.refined_frame_id = self.pending_frame_id;
                self.refined_stream_gen = self.pending_stream_gen;
                return;
            }
        }
        for _ in 0..MAX_AUTO_STATIC_TILES_PER_POLL {
            // Reserve channel capacity BEFORE popping/encoding the next tile so a full queue
            // never drops a tile or marks an incomplete frame refined (R42 #6).
            let Ok(permit) = self.hooks.tx.try_reserve() else {
                return;
            };
            let Some(wire) = self.sender.poll_next_wire_frame(
                now_us,
                false,
                &self.curr_rgba,
                self.width,
                self.height,
            ) else {
                break;
            };
            permit.send(wire);
        }
        if self.sender.pending_len() == 0 {
            self.prev_refined_rgba.copy_from_slice(&self.curr_rgba);
            self.refined_frame_id = self.prepared_frame_id;
            self.refined_stream_gen = self.prepared_stream_gen;
        }
    }
}

/// MIME type used when streaming framed `MAGIC_RTIL` dirty tiles over the `VI` bulk lane.
pub const STATIC_TILE_BULK_MIME: &str = "application/x-plugged-in-rtil";

/// Sink receiving validated lossless `MAGIC_RTIL` static tile patches on the viewer side.
pub trait StaticTileReceiverSink: Send + Sync + 'static {
    /// Deliver one validated decoded static tile patch.
    fn on_static_tile(&self, tile: DecodedStaticTile);
}

/// Cumulative statistics for [`StaticTileSessionSender`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StaticTileSenderStats {
    pub tiles_sent: u64,
    pub bytes_sent: u64,
    pub frames_refined: u64,
    pub yield_cancellations: u64,
    pub last_encode_us: u64,
}

/// Session-layer sender coordinating dirty-tile diffing, settle gating, and QOI-RGBX framing.
#[derive(Clone, Debug)]
pub struct StaticTileSessionSender {
    lane: StaticTileLane,
    stats: StaticTileSenderStats,
    active_frame_id: u32,
    active_stream_gen: u32,
    remaining_for_frame: usize,
    tile_size: u32,
    min_channel_diff: u8,
}

impl Default for StaticTileSessionSender {
    fn default() -> Self {
        Self::new()
    }
}

impl StaticTileSessionSender {
    /// Construct a sender using [`DEFAULT_TILE_SETTLE_US`] (`80 ms`) and [`TILE_SIZE_PX`] (`64`).
    #[must_use]
    pub fn new() -> Self {
        Self::with_settle_us(DEFAULT_TILE_SETTLE_US)
    }

    /// Construct a sender with a custom quiet settle threshold in microseconds.
    #[must_use]
    pub fn with_settle_us(settle_us: u64) -> Self {
        Self {
            lane: StaticTileLane::new(settle_us),
            stats: StaticTileSenderStats::default(),
            active_frame_id: 0,
            active_stream_gen: 0,
            remaining_for_frame: 0,
            tile_size: TILE_SIZE_PX,
            min_channel_diff: 1,
        }
    }

    /// Override the minimum per-channel RGB difference required to mark a tile dirty.
    #[must_use]
    pub fn with_min_channel_diff(mut self, min_channel_diff: u8) -> Self {
        self.min_channel_diff = min_channel_diff;
        self
    }

    /// Record a motion frame and immediately cancel pending static refinement tiles in O(1).
    pub fn on_motion_frame(&mut self, now_us: u64) {
        let before = self.lane.yielded_count();
        self.lane.on_motion_frame(now_us);
        self.stats.yield_cancellations = self
            .stats
            .yield_cancellations
            .saturating_add(self.lane.yielded_count().saturating_sub(before));
        self.remaining_for_frame = 0;
    }

    /// Record an input event and immediately cancel pending static refinement tiles in O(1).
    pub fn on_input_event(&mut self, now_us: u64) {
        let before = self.lane.yielded_count();
        self.lane.on_input_event(now_us);
        self.stats.yield_cancellations = self
            .stats
            .yield_cancellations
            .saturating_add(self.lane.yielded_count().saturating_sub(before));
        self.remaining_for_frame = 0;
    }

    /// Clear any queued dirty tiles without advancing `last_motion_us`.
    pub fn reset_pending(&mut self) {
        if self.lane.pending_len() > 0 {
            // Passing `0` drains pending tiles without advancing `last_motion_us`.
            let before = self.lane.yielded_count();
            self.lane.on_motion_frame(0);
            self.stats.yield_cancellations = self
                .stats
                .yield_cancellations
                .saturating_add(self.lane.yielded_count().saturating_sub(before));
        }
        self.remaining_for_frame = 0;
    }

    /// Diff `base_rgba` against `reference_rgba`, replacing any stale queued tiles with the
    /// dirty `64x64` tiles for `(frame_id, stream_gen)`.
    ///
    /// Returns the number of dirty tiles queued.
    pub fn prepare_settled_diff(
        &mut self,
        base_rgba: &[u8],
        reference_rgba: &[u8],
        width: u32,
        height: u32,
        frame_id: u32,
        stream_gen: u32,
    ) -> usize {
        self.reset_pending();
        if frame_id == 0 {
            self.active_frame_id = 0;
            self.active_stream_gen = stream_gen;
            self.remaining_for_frame = 0;
            return 0;
        }
        let dirty = diff_dirty_tiles(
            base_rgba,
            reference_rgba,
            width,
            height,
            self.tile_size,
            self.min_channel_diff,
        );
        let count = dirty.len();
        self.active_frame_id = frame_id;
        self.active_stream_gen = stream_gen;
        self.remaining_for_frame = count;
        self.lane.enqueue_tiles(dirty);
        count
    }

    /// Emit the next queued dirty tile as a framed `MAGIC_RTIL` payload once `now_us` satisfies
    /// the quiet settle threshold and the link is neither congested nor relayed.
    pub fn poll_next_wire_frame(
        &mut self,
        now_us: u64,
        link_congested_or_relayed: bool,
        reference_rgba: &[u8],
        width: u32,
        height: u32,
    ) -> Option<Bytes> {
        if self.active_frame_id == 0 {
            return None;
        }
        let expected_len = (width as usize)
            .checked_mul(height as usize)?
            .checked_mul(4)?;
        if reference_rgba.len() != expected_len {
            return None;
        }
        let tile = self
            .lane
            .poll_next_tile(now_us, link_congested_or_relayed)?;
        let tile_x = u16::try_from(tile.x).ok()?;
        let tile_y = u16::try_from(tile.y).ok()?;
        let tile_w = u16::try_from(tile.w).ok()?;
        let tile_h = u16::try_from(tile.h).ok()?;
        if tile.x.checked_add(tile.w)? > width || tile.y.checked_add(tile.h)? > height {
            return None;
        }

        let stride = (width as usize) * 4;
        let row_bytes = (tile.w as usize) * 4;
        let mut tile_rgba = Vec::with_capacity(row_bytes * (tile.h as usize));
        for row in tile.y..(tile.y + tile.h) {
            let start = (row as usize) * stride + (tile.x as usize) * 4;
            tile_rgba.extend_from_slice(&reference_rgba[start..start + row_bytes]);
        }

        let t0 = Instant::now();
        let qoi_bytes = encode_qoi_rgbx(&tile_rgba, tile_w, tile_h).ok()?;
        let encode_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);

        let wire = StaticTileWireFrame {
            frame_id: self.active_frame_id,
            stream_gen: self.active_stream_gen,
            tile_x,
            tile_y,
            tile_w,
            tile_h,
            qoi_bytes,
        }
        .encode_wire()
        .ok()?;

        self.lane.record_bytes_emitted(wire.len());
        self.stats.tiles_sent = self.stats.tiles_sent.saturating_add(1);
        self.stats.bytes_sent = self.stats.bytes_sent.saturating_add(wire.len() as u64);
        self.stats.last_encode_us = encode_us;
        self.remaining_for_frame = self.remaining_for_frame.saturating_sub(1);
        if self.remaining_for_frame == 0 {
            self.stats.frames_refined = self.stats.frames_refined.saturating_add(1);
        }
        Some(Bytes::from(wire))
    }

    /// Snapshot sender statistics.
    #[must_use]
    pub const fn stats(&self) -> StaticTileSenderStats {
        self.stats
    }

    /// Number of pending dirty tiles waiting for settle/emit.
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.lane.pending_len()
    }

    /// Active `frame_id` attached to emitted tiles.
    #[must_use]
    pub const fn active_frame_id(&self) -> u32 {
        self.active_frame_id
    }

    /// Active `stream_gen` attached to emitted tiles.
    #[must_use]
    pub const fn active_stream_gen(&self) -> u32 {
        self.active_stream_gen
    }
}

/// Validated lossless tile decoded from a `MAGIC_RTIL` payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedStaticTile {
    pub frame_id: u32,
    pub stream_gen: u32,
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    pub rgba: Vec<u8>,
}

/// Session-layer receiver validating `stream_gen`/`frame_id` fencing and decoding `MAGIC_RTIL`
/// payloads onto a base RGBA frame buffer.
#[derive(Clone, Debug)]
pub struct StaticTileSessionReceiver {
    max_frame_w: u16,
    max_frame_h: u16,
    active_stream_gen: u32,
    active_frame_id: u32,
    tiles_applied: u64,
    tiles_rejected_stale: u64,
    tiles_rejected_invalid: u64,
}

impl StaticTileSessionReceiver {
    /// Construct a receiver rejecting tiles extending past `(max_frame_w, max_frame_h)`.
    #[must_use]
    pub const fn new(max_frame_w: u16, max_frame_h: u16) -> Self {
        Self {
            max_frame_w,
            max_frame_h,
            active_stream_gen: 0,
            active_frame_id: 0,
            tiles_applied: 0,
            tiles_rejected_stale: 0,
            tiles_rejected_invalid: 0,
        }
    }

    /// Update the active `(stream_gen, frame_id)` fence. Tiles from any other frame are dropped.
    pub fn set_active_frame(&mut self, stream_gen: u32, frame_id: u32) {
        self.active_stream_gen = stream_gen;
        self.active_frame_id = frame_id;
    }

    /// Statelessly validate and decode a `MAGIC_RTIL` wire frame against `(max_frame_w, max_frame_h)`.
    ///
    /// Rejects malformed frames, `frame_id == 0`, out-of-bounds rectangles (`tile_x + tile_w >
    /// max_frame_w` or `tile_y + tile_h > max_frame_h`), oversized payloads, and invalid QOI data.
    #[must_use]
    pub fn decode_wire_frame(
        wire: &[u8],
        max_frame_w: u16,
        max_frame_h: u16,
    ) -> Option<DecodedStaticTile> {
        let frame = StaticTileWireFrame::decode_wire(wire, max_frame_w, max_frame_h).ok()?;
        if frame.frame_id == 0 {
            return None;
        }
        let rgba = decode_qoi_rgbx(&frame.qoi_bytes, frame.tile_w, frame.tile_h).ok()?;
        Some(DecodedStaticTile {
            frame_id: frame.frame_id,
            stream_gen: frame.stream_gen,
            x: frame.tile_x,
            y: frame.tile_y,
            width: frame.tile_w,
            height: frame.tile_h,
            rgba,
        })
    }

    /// Validate and decode an incoming `MAGIC_RTIL` wire frame.
    pub fn decode_wire_tile(&mut self, wire: &[u8]) -> Option<DecodedStaticTile> {
        let Ok(frame) = StaticTileWireFrame::decode_wire(wire, self.max_frame_w, self.max_frame_h)
        else {
            self.tiles_rejected_invalid = self.tiles_rejected_invalid.saturating_add(1);
            return None;
        };
        if frame.frame_id == 0 {
            self.tiles_rejected_invalid = self.tiles_rejected_invalid.saturating_add(1);
            return None;
        }
        if self.active_frame_id == 0
            || frame.stream_gen != self.active_stream_gen
            || frame.frame_id != self.active_frame_id
        {
            self.tiles_rejected_stale = self.tiles_rejected_stale.saturating_add(1);
            return None;
        }
        let Ok(rgba) = decode_qoi_rgbx(&frame.qoi_bytes, frame.tile_w, frame.tile_h) else {
            self.tiles_rejected_invalid = self.tiles_rejected_invalid.saturating_add(1);
            return None;
        };
        Some(DecodedStaticTile {
            frame_id: frame.frame_id,
            stream_gen: frame.stream_gen,
            x: frame.tile_x,
            y: frame.tile_y,
            width: frame.tile_w,
            height: frame.tile_h,
            rgba,
        })
    }

    /// Decode a `MAGIC_RTIL` wire frame and composite it into `dst_rgba` (`frame_w x frame_h`).
    pub fn apply_wire_tile(
        &mut self,
        wire: &[u8],
        dst_rgba: &mut [u8],
        frame_w: u32,
        frame_h: u32,
    ) -> bool {
        let Some(expected_len) = (frame_w as usize)
            .checked_mul(frame_h as usize)
            .and_then(|px| px.checked_mul(4))
        else {
            self.tiles_rejected_invalid = self.tiles_rejected_invalid.saturating_add(1);
            return false;
        };
        if dst_rgba.len() != expected_len {
            self.tiles_rejected_invalid = self.tiles_rejected_invalid.saturating_add(1);
            return false;
        }
        let Some(tile) = self.decode_wire_tile(wire) else {
            return false;
        };
        let x = u32::from(tile.x);
        let y = u32::from(tile.y);
        let w = u32::from(tile.width);
        let h = u32::from(tile.height);
        if x.checked_add(w).is_none_or(|r| r > frame_w)
            || y.checked_add(h).is_none_or(|b| b > frame_h)
        {
            self.tiles_rejected_invalid = self.tiles_rejected_invalid.saturating_add(1);
            return false;
        }
        let dst_stride = (frame_w as usize) * 4;
        let row_bytes = (w as usize) * 4;
        for row in 0..(h as usize) {
            let src_start = row * row_bytes;
            let dst_start = (y as usize + row) * dst_stride + (x as usize) * 4;
            dst_rgba[dst_start..dst_start + row_bytes]
                .copy_from_slice(&tile.rgba[src_start..src_start + row_bytes]);
        }
        self.tiles_applied = self.tiles_applied.saturating_add(1);
        true
    }

    /// Total validated tiles composited via [`Self::apply_wire_tile`].
    #[must_use]
    pub const fn tiles_applied(&self) -> u64 {
        self.tiles_applied
    }

    /// Total tiles dropped because `stream_gen` or `frame_id` did not match the active frame.
    #[must_use]
    pub const fn tiles_rejected_stale(&self) -> u64 {
        self.tiles_rejected_stale
    }

    /// Total malformed or out-of-bounds tiles rejected.
    #[must_use]
    pub const fn tiles_rejected_invalid(&self) -> u64 {
        self.tiles_rejected_invalid
    }

    /// Currently active `stream_gen` fence.
    #[must_use]
    pub const fn active_stream_gen(&self) -> u32 {
        self.active_stream_gen
    }

    /// Currently active `frame_id` fence.
    #[must_use]
    pub const fn active_frame_id(&self) -> u32 {
        self.active_frame_id
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugged_in_media::pattern::{nv12_to_rgba_bt709_full, render_code_scroll_nv12};

    fn rgb_error_metrics(a: &[u8], b: &[u8]) -> (f64, u8, f64) {
        assert_eq!(a.len(), b.len());
        let mut sum_abs = 0u64;
        let mut sum_sq = 0u64;
        let mut max_diff = 0u8;
        let mut channels = 0u64;
        for (pa, pb) in a.as_chunks::<4>().0.iter().zip(b.as_chunks::<4>().0.iter()) {
            for c in 0..3 {
                let d = pa[c].abs_diff(pb[c]);
                sum_abs += u64::from(d);
                sum_sq += u64::from(d) * u64::from(d);
                max_diff = max_diff.max(d);
                channels += 1;
            }
        }
        let mae = sum_abs as f64 / channels as f64;
        let mse = sum_sq as f64 / channels as f64;
        let psnr = if mse == 0.0 {
            f64::INFINITY
        } else {
            10.0 * ((255.0_f64 * 255.0_f64) / mse).log10()
        };
        (mae, max_diff, psnr)
    }

    #[test]
    fn code_scroll_settle_refine_yield_and_stale_rejection() {
        const W: u32 = 640;
        const H: u32 = 360;
        let (nv12, reference_rgba) = render_code_scroll_nv12(W, H, 0);
        let mut composited = nv12_to_rgba_bt709_full(nv12.planes());
        let (base_mae, base_max_diff, base_psnr) = rgb_error_metrics(&composited, &reference_rgba);
        assert!(base_mae > 0.0 && base_max_diff > 0);

        let mut sender = StaticTileSessionSender::new();
        let mut receiver = StaticTileSessionReceiver::new(W as u16, H as u16);
        let t0 = 1_000_000u64;

        // Active motion keeps tile lane completely silent.
        sender.on_motion_frame(t0);
        let queued = sender.prepare_settled_diff(&composited, &reference_rgba, W, H, 10, 1);
        assert!(queued > 0);
        assert!(
            sender
                .poll_next_wire_frame(t0, false, &reference_rgba, W, H)
                .is_none()
        );
        assert!(
            sender
                .poll_next_wire_frame(t0 + 79_999, false, &reference_rgba, W, H)
                .is_none()
        );

        // Input event yields pending tiles immediately.
        sender.on_input_event(t0 + 70_000);
        assert_eq!(sender.pending_len(), 0);
        assert_eq!(sender.stats().yield_cancellations, queued as u64);

        // Re-queue after motion stops and verify congestion/relay gating.
        let t_stop = t0 + 70_000;
        let queued2 = sender.prepare_settled_diff(&composited, &reference_rgba, W, H, 11, 1);
        assert_eq!(queued2, queued);
        assert!(
            sender
                .poll_next_wire_frame(t_stop + DEFAULT_TILE_SETTLE_US, true, &reference_rgba, W, H)
                .is_none()
        );

        // Settle at +80 ms and transmit all dirty tiles; total elapsed stays well under 120 ms.
        receiver.set_active_frame(1, 11);
        let drain_start = Instant::now();
        let mut emitted = Vec::new();
        let mut max_tile_encode_us = 0u64;
        let mut max_tile_wire_bytes = 0usize;
        while let Some(wire) = sender.poll_next_wire_frame(
            t_stop + DEFAULT_TILE_SETTLE_US,
            false,
            &reference_rgba,
            W,
            H,
        ) {
            max_tile_encode_us = max_tile_encode_us.max(sender.stats().last_encode_us);
            max_tile_wire_bytes = max_tile_wire_bytes.max(wire.len());
            assert!(receiver.apply_wire_tile(&wire, &mut composited, W, H));
            emitted.push(wire);
        }
        let drain_us = u64::try_from(drain_start.elapsed().as_micros()).unwrap_or(u64::MAX);
        assert_eq!(emitted.len(), queued2);
        assert_eq!(receiver.tiles_applied(), queued2 as u64);
        assert_eq!(sender.stats().frames_refined, 1);
        assert!(
            DEFAULT_TILE_SETTLE_US + drain_us < 120_000,
            "settle+drain exceeded 120 ms budget: {} us",
            DEFAULT_TILE_SETTLE_US + drain_us
        );

        let (final_mae, final_max_diff, final_psnr) =
            rgb_error_metrics(&composited, &reference_rgba);
        println!(
            "tile_lane bench 640x360: dirty_tiles={queued2}, total_bytes={}, max_tile_wire_bytes={max_tile_wire_bytes}, max_tile_encode_us={max_tile_encode_us}, drain_us={drain_us}, base_mae={base_mae:.3} (psnr={base_psnr:.2} dB), final_mae={final_mae:.3} (max_diff={final_max_diff}, psnr={final_psnr:.2} dB)",
            sender.stats().bytes_sent
        );
        assert_eq!(final_max_diff, 0);
        assert_eq!(final_mae, 0.0);
        assert!(final_psnr.is_infinite() && final_psnr >= 55.0);

        // Next motion frame invalidates stale tiles from frame 11.
        sender.on_motion_frame(t_stop + 100_000);
        receiver.set_active_frame(1, 12);
        assert!(!receiver.apply_wire_tile(&emitted[0], &mut composited, W, H));
        assert_eq!(receiver.tiles_rejected_stale(), 1);
    }

    #[test]
    fn stateful_receiver_rejects_frame_zero_before_active_frame_established() {
        let pixel = [0x12u8, 0x34, 0x56, 0xff];
        let qoi = plugged_in_protocol::encode_qoi_rgbx(&pixel, 1, 1).unwrap();
        let frame_zero = StaticTileWireFrame {
            frame_id: 0,
            stream_gen: 0,
            tile_x: 0,
            tile_y: 0,
            tile_w: 1,
            tile_h: 1,
            qoi_bytes: qoi,
        }
        .encode_wire()
        .unwrap();

        assert!(StaticTileSessionReceiver::decode_wire_frame(&frame_zero, 16, 16).is_none());

        let mut receiver = StaticTileSessionReceiver::new(16, 16);
        let mut dst = [0u8; 4];
        assert!(receiver.decode_wire_tile(&frame_zero).is_none());
        assert!(!receiver.apply_wire_tile(&frame_zero, &mut dst, 1, 1));
        assert_eq!(dst, [0u8; 4]);
        assert_eq!(receiver.tiles_applied(), 0);
        assert_eq!(receiver.tiles_rejected_invalid(), 2);

        let mut sender = StaticTileSessionSender::with_settle_us(0);
        let base = [0u8, 0, 0, 255];
        let fg = [255u8, 0, 0, 255];
        assert_eq!(sender.prepare_settled_diff(&base, &fg, 1, 1, 0, 1), 0);
        assert!(sender.poll_next_wire_frame(100, false, &fg, 1, 1).is_none());
    }

    #[test]
    fn r42_m6_m7_auto_tile_producer_reserves_queue_capacity_and_resets_across_generations() {
        // 640x512 = 10x8 = 80 non-black 64x64 tiles through the production 64-slot channel.
        const W: u32 = 640;
        const H: u32 = 512;
        const EXPECTED_TILES: usize = 80;

        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        let hooks = StaticTileEncoderHooks {
            tx,
            peer_supports_static_tiles: Arc::new(AtomicBool::new(true)),
            last_input_us: Arc::new(AtomicU64::new(0)),
            cancel_epoch: Arc::new(AtomicU64::new(0)),
        };
        let mut producer = AutoStaticTileProducer::new(hooks);
        let make_frame = |out: &mut Vec<u8>| {
            out.clear();
            out.resize((W * H * 4) as usize, 0);
            for (i, px) in out.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                px[0] = ((i % 251) as u8).saturating_add(20);
                px[1] = (((i / 7) % 241) as u8).saturating_add(15);
                px[2] = (((i / 19) % 233) as u8).saturating_add(10);
                px[3] = 255;
            }
            Some((W, H))
        };

        // Gen 1, frame 1: pump until queue saturates at 64, then drain incrementally — must
        // deliver ALL 80/80 tiles with zero drops (R42 M6).
        producer.on_frame_sent(10_000, 1, 1);
        for _ in 0..12 {
            producer.poll_and_emit(10_000 + DEFAULT_TILE_SETTLE_US + 5_000, false, make_frame);
        }
        let mut received_gen1 = Vec::new();
        while let Ok(tile) = rx.try_recv() {
            received_gen1.push(tile);
        }
        assert_eq!(
            received_gen1.len(),
            64,
            "queue should fill to exact 64 capacity without dropping"
        );
        for _ in 0..4 {
            producer.poll_and_emit(10_000 + DEFAULT_TILE_SETTLE_US + 10_000, false, make_frame);
            while let Ok(tile) = rx.try_recv() {
                received_gen1.push(tile);
            }
        }
        assert_eq!(
            received_gen1.len(),
            EXPECTED_TILES,
            "R42 M6: all 80/80 tiles must be delivered across queue backpressure"
        );

        // Gen 2, frame 1 with IDENTICAL image pixels: receiver cleared its overlay on new
        // stream_gen, so producer MUST re-emit all 80/80 tiles (R42 M7).
        producer.on_frame_sent(500_000, 1, 2);
        let mut received_gen2 = Vec::new();
        for _ in 0..16 {
            producer.poll_and_emit(500_000 + DEFAULT_TILE_SETTLE_US + 5_000, false, make_frame);
            while let Ok(tile) = rx.try_recv() {
                received_gen2.push(tile);
            }
        }
        assert_eq!(
            received_gen2.len(),
            EXPECTED_TILES,
            "R42 M7: identical image on new stream_gen must re-emit all 80/80 tiles"
        );
    }

    #[test]
    fn r42_l8_odd_subsampled_nv12_and_p010_rejected_without_panic() {
        use plugged_in_media::{ColorMatrix, Nv12PlanesRef, PixelFormat};

        let mut out = Vec::new();
        // 3x2 NV12 with 3-byte strides must return false instead of panicking on UV read.
        let y3x2 = [128u8; 6];
        let uv3x1 = [128u8; 3];
        assert!(!nv12_planes_to_rgba(
            Nv12PlanesRef {
                width: 3,
                height: 2,
                y_plane: &y3x2,
                y_stride: 3,
                uv_plane: &uv3x1,
                uv_stride: 3,
                pixel_format: PixelFormat::Nv12,
                matrix: ColorMatrix::Bt709Full,
            },
            &mut out,
        ));
        // 2x3 odd-height NV12 must also be rejected cleanly.
        let y2x3 = [128u8; 6];
        let uv2x2 = [128u8; 4];
        assert!(!nv12_planes_to_rgba(
            Nv12PlanesRef {
                width: 2,
                height: 3,
                y_plane: &y2x3,
                y_stride: 2,
                uv_plane: &uv2x2,
                uv_stride: 2,
                pixel_format: PixelFormat::Nv12,
                matrix: ColorMatrix::Bt709Full,
            },
            &mut out,
        ));
        // 3x2 odd-width P010 must be rejected cleanly.
        let y10 = [0u8; 12];
        let uv10 = [0u8; 6];
        assert!(!nv12_planes_to_rgba(
            Nv12PlanesRef {
                width: 3,
                height: 2,
                y_plane: &y10,
                y_stride: 6,
                uv_plane: &uv10,
                uv_stride: 6,
                pixel_format: PixelFormat::P010,
                matrix: ColorMatrix::Bt709Full,
            },
            &mut out,
        ));
        // 3x2 P444_8 (unsubsampled 4:4:4) is valid and converts cleanly.
        let uv444 = [128u8; 12];
        assert!(nv12_planes_to_rgba(
            Nv12PlanesRef {
                width: 3,
                height: 2,
                y_plane: &y3x2,
                y_stride: 3,
                uv_plane: &uv444,
                uv_stride: 6,
                pixel_format: PixelFormat::P444_8,
                matrix: ColorMatrix::Bt709Full,
            },
            &mut out,
        ));
        assert_eq!(out.len(), 3 * 2 * 4);
    }

    #[test]
    fn r43_m11_cancelled_final_tile_batch_requeues_after_quiet() {
        // 128x128 = 2x2 = 4 non-black 64x64 tiles (fits inside a single poll of up to 8 tiles).
        const W: u32 = 128;
        const H: u32 = 128;
        const EXPECTED_TILES: usize = 4;

        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        let last_input_us = Arc::new(AtomicU64::new(0));
        let cancel_epoch = Arc::new(AtomicU64::new(0));
        let hooks = StaticTileEncoderHooks {
            tx,
            peer_supports_static_tiles: Arc::new(AtomicBool::new(true)),
            last_input_us: Arc::clone(&last_input_us),
            cancel_epoch: Arc::clone(&cancel_epoch),
        };
        let mut producer = AutoStaticTileProducer::new(hooks);
        let make_frame = |out: &mut Vec<u8>| {
            out.clear();
            out.resize((W * H * 4) as usize, 0);
            for (i, px) in out.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                px[0] = ((i % 251) as u8).saturating_add(20);
                px[1] = (((i / 7) % 241) as u8).saturating_add(15);
                px[2] = (((i / 19) % 233) as u8).saturating_add(10);
                px[3] = 255;
            }
            Some((W, H))
        };

        // Frame 1 settles -> producer queues all 4 tiles in one poll and marks frame 1 refined.
        let t_motion = 10_000u64;
        producer.on_frame_sent(t_motion, 1, 1);
        let t_first_emit = t_motion + DEFAULT_TILE_SETTLE_US + 5_000;
        producer.poll_and_emit(t_first_emit, false, make_frame);

        // Host cancels/drains the queued final batch (e.g. transient input) and bumps cancel_epoch.
        let mut drained = 0usize;
        while rx.try_recv().is_ok() {
            drained += 1;
        }
        assert_eq!(drained, EXPECTED_TILES);
        let t_input = t_first_emit + 2_000;
        last_input_us.store(t_input, Ordering::Release);
        cancel_epoch.fetch_add(1, Ordering::AcqRel);

        // During the input quiet window, no tiles are emitted.
        producer.poll_and_emit(t_input + 10_000, false, make_frame);
        assert!(rx.try_recv().is_err());

        // Once quiet again (with no new video frame), all 4 tiles MUST re-emit.
        let t_quiet = t_input + DEFAULT_TILE_SETTLE_US + 5_000;
        producer.poll_and_emit(t_quiet, false, make_frame);
        let mut requeued = Vec::new();
        while let Ok(tile) = rx.try_recv() {
            requeued.push(tile);
        }
        assert_eq!(
            requeued.len(),
            EXPECTED_TILES,
            "R43 M11: cancelled final batch must re-emit all 4 tiles after quiet"
        );

        // Subsequent quiet poll with no further cancel emits zero duplicate tiles.
        producer.poll_and_emit(t_quiet + 20_000, false, make_frame);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn r43_l13_overflowing_stride_rejected_without_panic() {
        use plugged_in_media::{ColorMatrix, Nv12PlanesRef, PixelFormat};

        let mut out = Vec::new();
        let y2x2 = [128u8; 4];
        let uv2x1 = [128u8; 2];

        // 2x2 NV12 with y_stride = usize::MAX must return false without panicking.
        assert!(!nv12_planes_to_rgba(
            Nv12PlanesRef {
                width: 2,
                height: 2,
                y_plane: &y2x2,
                y_stride: usize::MAX,
                uv_plane: &uv2x1,
                uv_stride: 2,
                pixel_format: PixelFormat::Nv12,
                matrix: ColorMatrix::Bt709Full,
            },
            &mut out,
        ));

        // 2x2 NV12 with uv_stride = usize::MAX must return false without panicking.
        assert!(!nv12_planes_to_rgba(
            Nv12PlanesRef {
                width: 2,
                height: 2,
                y_plane: &y2x2,
                y_stride: 2,
                uv_plane: &uv2x1,
                uv_stride: usize::MAX,
                pixel_format: PixelFormat::Nv12,
                matrix: ColorMatrix::Bt709Full,
            },
            &mut out,
        ));

        // 2x2 NV12 with both strides = usize::MAX must return false without panicking.
        assert!(!nv12_planes_to_rgba(
            Nv12PlanesRef {
                width: 2,
                height: 2,
                y_plane: &y2x2,
                y_stride: usize::MAX,
                uv_plane: &uv2x1,
                uv_stride: usize::MAX,
                pixel_format: PixelFormat::Nv12,
                matrix: ColorMatrix::Bt709Full,
            },
            &mut out,
        ));

        // 4x4 NV12 with mid-range overflowing strides (checked_mul overflow) must return false.
        let y4x4 = [128u8; 16];
        let uv4x2 = [128u8; 8];
        assert!(!nv12_planes_to_rgba(
            Nv12PlanesRef {
                width: 4,
                height: 4,
                y_plane: &y4x4,
                y_stride: usize::MAX / 2,
                uv_plane: &uv4x2,
                uv_stride: 4,
                pixel_format: PixelFormat::Nv12,
                matrix: ColorMatrix::Bt709Full,
            },
            &mut out,
        ));
        assert!(!nv12_planes_to_rgba(
            Nv12PlanesRef {
                width: 4,
                height: 4,
                y_plane: &y4x4,
                y_stride: 4,
                uv_plane: &uv4x2,
                uv_stride: usize::MAX / 2,
                pixel_format: PixelFormat::Nv12,
                matrix: ColorMatrix::Bt709Full,
            },
            &mut out,
        ));
    }
}
