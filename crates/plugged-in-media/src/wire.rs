//! Clean-room RFC 9221 QUIC datagram video slicing, proactive XOR-striped FEC,
//! and bounded low-latency frame reassembly.
//!
//! Respects Invariant #5 (`LESSONS_AND_INVARIANTS.md`):
//! - Dynamically clamps every slice to `max_datagram_size.saturating_sub(16)` so
//!   `SendDatagramError::TooLarge` never fires before DPLPMTUD finishes probing.
//! - Uses proactive parity groups so single-packet wireless drops recover in `0 ms`
//!   without ARQ retransmission stalls.

use std::collections::BTreeMap;

use bytes::{Bytes, BytesMut};
use plugged_in_protocol::{
    CURSOR_SCALE_1X_Q8, CursorOwner, CursorShape, HostCursorSample, hotspot_to_q4, q4_to_hotspot,
    q8_to_scale, scale_to_q8,
};

use crate::types::{EncodedFrame, MediaError};

/// 4-byte datagram magic identifying `plugged-in` video slices.
pub const VIDEO_SLICE_MAGIC: [u8; 4] = *b"PIVD";

/// 4-byte capability datagram exchanged by modern viewers and hosts on `VO` to opt into
/// Direct-LAN selective slice NACK (`SNK1`) recovery. Legacy peers ignore unknown 4-byte
/// datagrams and continue relying strictly on FEC / IDR recovery.
pub const MAGIC_NACK: [u8; 4] = *b"NACK";

/// 4-byte capability datagram exchanged by modern viewers and hosts on `VO` to opt into
/// negotiated Gradual Decoder Refresh (`FLAG_GDR_RECOVERY`) wave recovery instead of suppressing
/// all dependent P-frames until a full IDR after packet loss. Legacy peers ignore unknown 4-byte
/// datagrams and retain strict IDR-gated suppression.
pub const MAGIC_GDR1: [u8; 4] = *b"GDR1";

/// 4-byte wire magic for Direct-LAN selective slice NACK requests (`VO`, viewer -> host).
///
/// Layout (all integers little-endian, `16..=46` bytes exact):
/// - `0..4`:   magic (`b"SNK1"`)
/// - `4..8`:   `frame_id: u32`
/// - `8..12`:  `stream_gen: u32`
/// - `12`:     `count: u8` (`1..=16`)
/// - `13`:     `flags: u8` (`0`; non-zero rejected)
/// - `14..14 + 2 * count`: `count` strictly sorted, deduplicated `u16` data-slice indices
pub const MAGIC_SNK1: [u8; 4] = *b"SNK1";

/// Maximum number of missing slice indices carried in a single [`SliceNackRequest`].
pub const SNK1_MAX_INDICES: usize = 16;
/// Minimum valid wire length of an `SNK1` datagram (`1` index).
pub const SNK1_MIN_LEN: usize = 14 + 2;
/// Maximum valid wire length of an `SNK1` datagram (`16` indices).
pub const SNK1_MAX_LEN: usize = 14 + 2 * SNK1_MAX_INDICES;
/// Maximum measured RTT (microseconds) at which the viewer triggers selective `SNK1` NACKs.
pub const NACK_MAX_RTT_US: u64 = 12_000;
/// Debounce window (microseconds) before NACKing a tail hole or single-gap interior hole.
pub const NACK_DEBOUNCE_US: u64 = 750;
/// Minimum spacing (microseconds) between repeated NACKs for the same frame.
pub const NACK_MIN_SPACING_US: u64 = 2_000;
/// Maximum selective NACK requests sent per frame.
pub const NACK_MAX_PER_FRAME: u8 = 2;
/// Maximum hold deadline (microseconds) for an incomplete frame awaiting a NACK response.
pub const NACK_MAX_DEADLINE_US: u64 = 15_000;
/// Number of strictly higher data slices that immediately confirm an interior hole without
/// waiting for [`NACK_DEBOUNCE_US`].
const NACK_INTERIOR_REORDER_SLICES: usize = 2;

/// Validated selective slice NACK request (`SNK1`) sent from viewer to host over `VO`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SliceNackRequest {
    pub frame_id: u32,
    pub stream_gen: u32,
    /// Strictly sorted, deduplicated data-slice indices (`1..=16`).
    pub indices: Vec<u16>,
}

impl SliceNackRequest {
    /// Construct a validated request (`None` if empty, `> 16`, or not strictly sorted/deduped).
    #[must_use]
    pub fn new(frame_id: u32, stream_gen: u32, indices: Vec<u16>) -> Option<Self> {
        if !Self::indices_valid(&indices) {
            return None;
        }
        Some(Self {
            frame_id,
            stream_gen,
            indices,
        })
    }

    #[inline]
    fn indices_valid(indices: &[u16]) -> bool {
        if indices.is_empty() || indices.len() > SNK1_MAX_INDICES {
            return false;
        }
        indices.windows(2).all(|w| w[0] < w[1])
    }

    /// Encode this request into an exact-length `SNK1` datagram (`16..=46` bytes).
    #[must_use]
    pub fn encode(&self) -> Option<Bytes> {
        if !Self::indices_valid(&self.indices) {
            return None;
        }
        let mut out = BytesMut::with_capacity(14 + 2 * self.indices.len());
        out.extend_from_slice(&MAGIC_SNK1);
        out.extend_from_slice(&self.frame_id.to_le_bytes());
        out.extend_from_slice(&self.stream_gen.to_le_bytes());
        out.extend_from_slice(&[self.indices.len() as u8, 0u8]);
        for &idx in &self.indices {
            out.extend_from_slice(&idx.to_le_bytes());
        }
        Some(out.freeze())
    }

    /// Strictly decode an `SNK1` datagram, rejecting wrong magic, bad lengths, trailing bytes,
    /// non-zero flags, `count == 0`, `count > 16`, and unsorted or duplicate slice indices.
    #[must_use]
    pub fn decode(buf: &[u8]) -> Option<Self> {
        if !(SNK1_MIN_LEN..=SNK1_MAX_LEN).contains(&buf.len()) || buf[0..4] != MAGIC_SNK1 {
            return None;
        }
        let count = usize::from(buf[12]);
        let flags = buf[13];
        if !(1..=SNK1_MAX_INDICES).contains(&count) || flags != 0 || buf.len() != 14 + 2 * count {
            return None;
        }
        let frame_id = rd_u32(buf, 4);
        let stream_gen = rd_u32(buf, 8);
        let mut indices = Vec::with_capacity(count);
        for i in 0..count {
            let idx = rd_u16(buf, 14 + 2 * i);
            if let Some(&prev) = indices.last()
                && idx <= prev
            {
                return None;
            }
            indices.push(idx);
        }
        Some(Self {
            frame_id,
            stream_gen,
            indices,
        })
    }
}

/// 4-byte datagram magic identifying 120 Hz hardware cursor position datagrams on the Media
/// connection (demultiplexed before `PIVD` frame reassembly).
pub const CURSOR_DATAGRAM_MAGIC: [u8; 4] = *b"PICR";

/// Legacy v1 wire size for [`CursorDatagram`] (position + visibility only).
pub const CURSOR_DATAGRAM_LEGACY_LEN: usize = 28;
/// Current v2 wire size for [`CursorDatagram`] (adds shape, scale, and hotspot metadata).
pub const CURSOR_DATAGRAM_LEN: usize = 36;

/// The viewer should render the `PICR` overlay cursor.
pub const CURSOR_FLAG_VISIBLE: u16 = 1 << 0;
/// The datagram carries v2 shape/scale/hotspot metadata.
pub const CURSOR_FLAG_EXTENDED_META: u16 = 1 << 1;
/// The host composites the cursor into video; the viewer MUST NOT draw an overlay.
pub const CURSOR_FLAG_EMBEDDED_IN_VIDEO: u16 = 1 << 2;

/// Fixed-size, latest-only 120 Hz hardware cursor state carried on Media datagrams.
///
/// v2 layout (36 bytes, all little-endian):
/// - `0..4`:   magic (`b"PICR"`)
/// - `4..8`:   `stream_gen: u32`
/// - `8..12`:  `epoch: u32`
/// - `12..16`: `seq: u32`
/// - `16..20`: `shape_id: u32`
/// - `20..22`: `flags: u16` (`CURSOR_FLAG_VISIBLE | CURSOR_FLAG_EXTENDED_META |
///   CURSOR_FLAG_EMBEDDED_IN_VIDEO`)
/// - `22..24`: `norm_x_u16: u16` (`0..=65535` mapped to `0.0..=1.0`)
/// - `24..26`: `norm_y_u16: u16` (`0..=65535` mapped to `0.0..=1.0`)
/// - `26..28`: `shape_kind: u16` ([`CursorShape::as_u16`])
/// - `28..30`: `scale_factor_q8: u16` (`256` = 1.0x, `512` = 2.0x)
/// - `30..32`: `hotspot_x_q4: i16` (`1/16` logical pt)
/// - `32..34`: `hotspot_y_q4: i16` (`1/16` logical pt)
/// - `34..36`: `reserved: u16` (`0`)
///
/// The legacy v1 layout is the first 28 bytes with `26..28` reserved; [`CursorDatagram::decode`]
/// accepts both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CursorDatagram {
    pub stream_gen: u32,
    pub epoch: u32,
    pub seq: u32,
    pub shape_id: u32,
    pub visible: bool,
    pub norm_x_u16: u16,
    pub norm_y_u16: u16,
    pub shape: CursorShape,
    pub owner: CursorOwner,
    pub scale_factor_q8: u16,
    pub hotspot_x_q4: i16,
    pub hotspot_y_q4: i16,
}

impl Default for CursorDatagram {
    fn default() -> Self {
        Self {
            stream_gen: 0,
            epoch: 0,
            seq: 0,
            shape_id: CursorShape::Arrow.as_shape_id(),
            visible: false,
            norm_x_u16: 0,
            norm_y_u16: 0,
            shape: CursorShape::Arrow,
            owner: CursorOwner::PicrOverlay,
            scale_factor_q8: CURSOR_SCALE_1X_Q8,
            hotspot_x_q4: 0,
            hotspot_y_q4: 0,
        }
    }
}

#[inline]
fn norm_to_u16(n: f32) -> u16 {
    if n.is_finite() {
        (n.clamp(0.0, 1.0) * 65535.0).round() as u16
    } else {
        0
    }
}

#[inline]
fn rd_u16(buf: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([buf[at], buf[at + 1]])
}

#[inline]
fn rd_u32(buf: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
}

impl CursorDatagram {
    /// Legacy-compatible constructor: derives `shape` from `shape_id`, uses the shape's default
    /// hotspot, `1.0x` scale, and [`CursorOwner::PicrOverlay`].
    #[inline]
    pub fn from_norm(
        stream_gen: u32,
        epoch: u32,
        seq: u32,
        shape_id: u32,
        visible: bool,
        norm_x: f32,
        norm_y: f32,
    ) -> Self {
        let shape = CursorShape::from_shape_id(shape_id);
        let (hx, hy) = shape.default_hotspot_logical();
        Self {
            stream_gen,
            epoch,
            seq,
            shape_id,
            visible,
            norm_x_u16: norm_to_u16(norm_x),
            norm_y_u16: norm_to_u16(norm_y),
            shape,
            owner: CursorOwner::PicrOverlay,
            scale_factor_q8: CURSOR_SCALE_1X_Q8,
            hotspot_x_q4: hotspot_to_q4(hx),
            hotspot_y_q4: hotspot_to_q4(hy),
        }
    }

    /// Full-metadata constructor. Hotspot is in logical points; `scale_factor` is the backing
    /// scale. Enforces single ownership: [`CursorOwner::EmbeddedInVideo`] forces
    /// `visible = false`.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub fn from_metadata(
        stream_gen: u32,
        epoch: u32,
        seq: u32,
        shape: CursorShape,
        shape_id: u32,
        visible: bool,
        owner: CursorOwner,
        norm_x: f32,
        norm_y: f32,
        hotspot_x: f32,
        hotspot_y: f32,
        scale_factor: f32,
    ) -> Self {
        Self {
            stream_gen,
            epoch,
            seq,
            shape_id,
            visible: visible && owner.picr_renders_overlay(),
            norm_x_u16: norm_to_u16(norm_x),
            norm_y_u16: norm_to_u16(norm_y),
            shape,
            owner,
            scale_factor_q8: scale_to_q8(scale_factor),
            hotspot_x_q4: hotspot_to_q4(hotspot_x),
            hotspot_y_q4: hotspot_to_q4(hotspot_y),
        }
    }

    /// Builds a datagram from a mapped host cursor sample.
    #[inline]
    pub fn from_sample(stream_gen: u32, epoch: u32, seq: u32, sample: &HostCursorSample) -> Self {
        Self::from_metadata(
            stream_gen,
            epoch,
            seq,
            sample.shape,
            sample.shape_id,
            sample.visible,
            sample.owner,
            sample.norm_x,
            sample.norm_y,
            sample.hotspot_x,
            sample.hotspot_y,
            sample.backing_scale,
        )
    }

    /// Datagram announcing that the cursor is composited into video (viewer draws nothing).
    #[inline]
    pub fn embedded_in_video(stream_gen: u32, epoch: u32, seq: u32) -> Self {
        Self {
            stream_gen,
            epoch,
            seq,
            shape_id: 0,
            visible: false,
            norm_x_u16: 0,
            norm_y_u16: 0,
            shape: CursorShape::Hidden,
            owner: CursorOwner::EmbeddedInVideo,
            scale_factor_q8: CURSOR_SCALE_1X_Q8,
            hotspot_x_q4: 0,
            hotspot_y_q4: 0,
        }
    }

    #[inline]
    pub fn norm_x(&self) -> f32 {
        (self.norm_x_u16 as f32) / 65535.0
    }

    #[inline]
    pub fn norm_y(&self) -> f32 {
        (self.norm_y_u16 as f32) / 65535.0
    }

    /// Hotspot X in logical points.
    #[inline]
    pub fn hotspot_x(&self) -> f32 {
        q4_to_hotspot(self.hotspot_x_q4)
    }

    /// Hotspot Y in logical points.
    #[inline]
    pub fn hotspot_y(&self) -> f32 {
        q4_to_hotspot(self.hotspot_y_q4)
    }

    /// Backing scale factor (`1.0` when unset).
    #[inline]
    pub fn scale_factor(&self) -> f32 {
        q8_to_scale(self.scale_factor_q8)
    }

    /// Hotspot in physical (backing) pixels.
    #[inline]
    pub fn hotspot_physical_px(&self) -> (f32, f32) {
        let s = self.scale_factor();
        (self.hotspot_x() * s, self.hotspot_y() * s)
    }

    /// Whether the viewer should draw the overlay (single-owner enforced).
    #[inline]
    fn overlay_visible(&self) -> bool {
        self.visible && self.owner.picr_renders_overlay()
    }

    #[inline]
    fn write_common(&self, out: &mut [u8], flags: u16) {
        out[0..4].copy_from_slice(&CURSOR_DATAGRAM_MAGIC);
        out[4..8].copy_from_slice(&self.stream_gen.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.seq.to_le_bytes());
        out[16..20].copy_from_slice(&self.shape_id.to_le_bytes());
        out[20..22].copy_from_slice(&flags.to_le_bytes());
        out[22..24].copy_from_slice(&self.norm_x_u16.to_le_bytes());
        out[24..26].copy_from_slice(&self.norm_y_u16.to_le_bytes());
    }

    /// Encodes the 36-byte v2 datagram on the stack.
    #[inline]
    pub fn encode(&self) -> [u8; CURSOR_DATAGRAM_LEN] {
        let mut flags = CURSOR_FLAG_EXTENDED_META;
        if self.overlay_visible() {
            flags |= CURSOR_FLAG_VISIBLE;
        }
        if self.owner.capture_shows_cursor() {
            flags |= CURSOR_FLAG_EMBEDDED_IN_VIDEO;
        }
        let mut out = [0u8; CURSOR_DATAGRAM_LEN];
        self.write_common(&mut out, flags);
        out[26..28].copy_from_slice(&self.shape.as_u16().to_le_bytes());
        out[28..30].copy_from_slice(&self.scale_factor_q8.to_le_bytes());
        out[30..32].copy_from_slice(&self.hotspot_x_q4.to_le_bytes());
        out[32..34].copy_from_slice(&self.hotspot_y_q4.to_le_bytes());
        out
    }

    /// Encodes the 28-byte legacy v1 datagram on the stack (position + visibility only).
    #[inline]
    pub fn encode_legacy(&self) -> [u8; CURSOR_DATAGRAM_LEGACY_LEN] {
        let flags = if self.overlay_visible() {
            CURSOR_FLAG_VISIBLE
        } else {
            0
        };
        let mut out = [0u8; CURSOR_DATAGRAM_LEGACY_LEN];
        self.write_common(&mut out, flags);
        out
    }

    /// Decodes either a 36-byte v2 or a 28-byte legacy v1 datagram. Any other length or a
    /// wrong magic returns `None`.
    #[inline]
    pub fn decode(buf: &[u8]) -> Option<Self> {
        if (buf.len() != CURSOR_DATAGRAM_LEN && buf.len() != CURSOR_DATAGRAM_LEGACY_LEN)
            || buf[0..4] != CURSOR_DATAGRAM_MAGIC
        {
            return None;
        }
        let flags = rd_u16(buf, 20);
        let shape_id = rd_u32(buf, 16);
        let mut pkt = Self {
            stream_gen: rd_u32(buf, 4),
            epoch: rd_u32(buf, 8),
            seq: rd_u32(buf, 12),
            shape_id,
            visible: (flags & CURSOR_FLAG_VISIBLE) != 0,
            norm_x_u16: rd_u16(buf, 22),
            norm_y_u16: rd_u16(buf, 24),
            ..Self::default()
        };
        if buf.len() == CURSOR_DATAGRAM_LEGACY_LEN {
            let shape = CursorShape::from_shape_id(shape_id);
            let (hx, hy) = shape.default_hotspot_logical();
            pkt.shape = shape;
            pkt.hotspot_x_q4 = hotspot_to_q4(hx);
            pkt.hotspot_y_q4 = hotspot_to_q4(hy);
            return Some(pkt);
        }
        pkt.shape = CursorShape::from_u16(rd_u16(buf, 26));
        pkt.scale_factor_q8 = match rd_u16(buf, 28) {
            0 => CURSOR_SCALE_1X_Q8,
            q8 => q8,
        };
        pkt.hotspot_x_q4 = rd_u16(buf, 30) as i16;
        pkt.hotspot_y_q4 = rd_u16(buf, 32) as i16;
        if (flags & CURSOR_FLAG_EMBEDDED_IN_VIDEO) != 0 {
            pkt.owner = CursorOwner::EmbeddedInVideo;
            pkt.visible = false;
        }
        Some(pkt)
    }
}

/// Cursor state compared by [`CursorDatagramFilter::should_emit`] (everything except `seq`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CursorStateSnapshot {
    stream_gen: u32,
    epoch: u32,
    norm_x_u16: u16,
    norm_y_u16: u16,
    visible: bool,
    shape: CursorShape,
    shape_id: u32,
    hotspot_x_q4: i16,
    hotspot_y_q4: i16,
    scale_factor_q8: u16,
    owner: CursorOwner,
}

impl CursorStateSnapshot {
    #[inline]
    fn of(pkt: &CursorDatagram) -> Self {
        Self {
            stream_gen: pkt.stream_gen,
            epoch: pkt.epoch,
            norm_x_u16: pkt.norm_x_u16,
            norm_y_u16: pkt.norm_y_u16,
            visible: pkt.visible,
            shape: pkt.shape,
            shape_id: pkt.shape_id,
            hotspot_x_q4: pkt.hotspot_x_q4,
            hotspot_y_q4: pkt.hotspot_y_q4,
            scale_factor_q8: pkt.scale_factor_q8,
            owner: pkt.owner,
        }
    }
}

/// Ordering of an incoming datagram relative to the last accepted one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SeqOrder {
    /// First packet, or `stream_gen` / `epoch` advanced.
    Advance,
    /// Same `stream_gen` + `epoch`, newer `seq` (RFC 1982).
    Newer,
    /// Duplicate, reordered, or from an older generation/epoch.
    Stale,
}

/// Monotonic sequence filter (receiver side) and state-change filter (sender side) for
/// `PICR` cursor datagrams. Allocation-free and `Copy`.
#[derive(Clone, Copy, Debug, Default)]
pub struct CursorDatagramFilter {
    last_stream_gen: u32,
    last_epoch: u32,
    last_seq: u32,
    initialized: bool,
    last_state: Option<CursorStateSnapshot>,
}

impl CursorDatagramFilter {
    #[inline]
    fn classify(&self, pkt: &CursorDatagram) -> SeqOrder {
        if !self.initialized
            || pkt.stream_gen > self.last_stream_gen
            || (pkt.stream_gen == self.last_stream_gen && pkt.epoch > self.last_epoch)
        {
            return SeqOrder::Advance;
        }
        if pkt.stream_gen < self.last_stream_gen || pkt.epoch < self.last_epoch {
            return SeqOrder::Stale;
        }
        // Wrapping serial number comparison (RFC 1982).
        let diff = pkt.seq.wrapping_sub(self.last_seq);
        if diff > 0 && diff < (1u32 << 31) {
            SeqOrder::Newer
        } else {
            SeqOrder::Stale
        }
    }

    #[inline]
    fn commit_seq(&mut self, pkt: &CursorDatagram) {
        self.initialized = true;
        self.last_stream_gen = pkt.stream_gen;
        self.last_epoch = pkt.epoch;
        self.last_seq = pkt.seq;
    }

    #[inline]
    fn commit_state(&mut self, pkt: &CursorDatagram) -> bool {
        let snap = CursorStateSnapshot::of(pkt);
        if self.last_state == Some(snap) {
            return false;
        }
        self.last_state = Some(snap);
        true
    }

    /// Returns `true` if `pkt` is newer than previously accepted cursor state (ignores stale
    /// reordered UDP/QUIC datagrams while allowing `stream_gen` or `epoch` advances). Newer
    /// packets are accepted even when the position did not move.
    #[inline]
    pub fn accept(&mut self, pkt: CursorDatagram) -> bool {
        match self.classify(&pkt) {
            SeqOrder::Advance | SeqOrder::Newer => {
                self.commit_seq(&pkt);
                true
            }
            SeqOrder::Stale => false,
        }
    }

    /// Sender-side state-change filter. Returns `true` on the first packet or whenever any
    /// cursor state field (`stream_gen`, `epoch`, position, `visible`, `shape`, `shape_id`,
    /// hotspot, `scale_factor_q8`, `owner`) changed since the last emitted packet, so
    /// metadata transitions emit immediately even when the cursor is stationary. Returns
    /// `false` for an identical repeat.
    #[inline]
    pub fn should_emit(&mut self, pkt: &CursorDatagram) -> bool {
        self.commit_state(pkt)
    }

    /// Receiver-side combined filter: rejects stale or reordered packets, accepts on
    /// `stream_gen`/`epoch` advance, and otherwise accepts newer packets only when cursor
    /// state changed. Newer identical repeats still advance the sequence so older reordered
    /// packets stay rejected.
    #[inline]
    pub fn accept_changed(&mut self, pkt: CursorDatagram) -> bool {
        match self.classify(&pkt) {
            SeqOrder::Stale => false,
            SeqOrder::Advance => {
                self.commit_seq(&pkt);
                self.commit_state(&pkt);
                true
            }
            SeqOrder::Newer => {
                self.commit_seq(&pkt);
                self.commit_state(&pkt)
            }
        }
    }

    /// Clears all sequence and state tracking.
    #[inline]
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

/// Fixed wire header size for every video datagram slice.
///
/// Layout (all integers little-endian):
/// - `0..4`:   magic (`b"PIVD"`)
/// - `4..8`:   `frame_id: u32`
/// - `8..16`:  `capture_ts_us: u64`
/// - `16..18`: `slice_idx: u16` (`0..data_slices` = data, `data_slices..total` = FEC parity)
/// - `18..20`: `data_slices: u16`
/// - `20..22`: `fec_slices: u16`
/// - `22..24`: `flags: u16`
/// - `24..28`: `frame_byte_len: u32`
/// - `28..30`: `width: u16`
/// - `30..32`: `height: u16`
pub const VIDEO_SLICE_HDR_LEN: usize = 32;

pub const FLAG_KEYFRAME: u16 = 1 << 0;
pub const FLAG_HAS_PARAM_SETS: u16 = 1 << 1;
pub const FLAG_IDLE_HEARTBEAT: u16 = 1 << 2;
/// Indicates the assembled frame payload begins with a 24-byte extended metadata prefix
/// (`capture_seq: u64`, `source_pts_us: u64`, `last_injected_input_seq: u64`, little-endian).
pub const FLAG_HAS_EXT_META: u16 = 1 << 3;
/// Indicates parity groups use modulo-stride membership (`idx % fec_slices == g`) instead of
/// contiguous blocks, with sequential data slices followed by rotated parity slices.
pub const FLAG_FEC_STRIDED: u16 = 1 << 4;
/// Indicates this frame belongs to an active Gradual Decoder Refresh (GDR) / Rolling Intra-Refresh
/// recovery wave. Only negotiated viewers with [`FrameReassembler::set_gdr_enabled`]`(true)`
/// admit these recovery P-frames after a loss event; legacy peers ignore this flag and keep
/// suppressing dependent P-frames until a full `FLAG_KEYFRAME` IDR arrives.
///
/// Note: bit `1 << 4` is already occupied by [`FLAG_FEC_STRIDED`], so GDR uses `1 << 5`.
pub const FLAG_GDR_RECOVERY: u16 = 1 << 5;
/// Marks the first frame of a negotiated GDR recovery wave. Combined with [`FLAG_GDR_RECOVERY`],
/// this explicitly delimits wave boundaries so receivers reject a mid-wave frame arriving after a
/// lost wave-start frame.
///
/// Note: bit `1 << 5` is occupied by [`FLAG_GDR_RECOVERY`], so wave-start uses `1 << 6`.
pub const FLAG_GDR_WAVE_START: u16 = 1 << 6;

/// Default number of strictly contiguous `FLAG_GDR_RECOVERY` frames required to heal a loss event
/// when the caller does not configure an explicit wave length.
pub const DEFAULT_GDR_WAVE_FRAMES: u16 = 3;

/// Default maximum wall-clock duration (microseconds) to wait for a negotiated GDR recovery wave
/// to complete before escalating back to a forced IDR keyframe (`500 ms` = 30 frames at 60 fps).
pub const DEFAULT_GDR_RECOVERY_TIMEOUT_US: u64 = 500_000;

/// Default brief reorder grace window (4 ms) when enabled on live viewers so a single
/// slightly delayed slice of frame `N` does not trigger immediate eviction when `N+1` completes.
pub const DEFAULT_REORDER_GRACE_US: u64 = 4_000;

/// Upper 8 bits of `VideoSliceHeader::flags` carry the exact `fec_group_size` (`0..=255`)
/// used by the sender so non-multiple slice counts (e.g. `11` slices with `group = 8`)
/// always recover over the exact original slice range.
#[inline]
pub const fn pack_fec_group_flag(flags: u16, fec_group_size: usize) -> u16 {
    let clamped = if fec_group_size > 255 {
        255
    } else {
        fec_group_size
    };
    (flags & 0x00FF) | ((clamped as u16) << 8)
}

#[inline]
pub const fn unpack_fec_group_flag(flags: u16) -> usize {
    (flags >> 8) as usize
}

/// Parsed header of a single video datagram slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VideoSliceHeader {
    pub frame_id: u32,
    pub capture_ts_us: u64,
    pub slice_idx: u16,
    pub data_slices: u16,
    pub fec_slices: u16,
    pub flags: u16,
    pub frame_byte_len: u32,
    pub width: u16,
    pub height: u16,
}

impl VideoSliceHeader {
    #[inline]
    pub fn encode(&self, out: &mut [u8; VIDEO_SLICE_HDR_LEN]) {
        out[0..4].copy_from_slice(&VIDEO_SLICE_MAGIC);
        out[4..8].copy_from_slice(&self.frame_id.to_le_bytes());
        out[8..16].copy_from_slice(&self.capture_ts_us.to_le_bytes());
        out[16..18].copy_from_slice(&self.slice_idx.to_le_bytes());
        out[18..20].copy_from_slice(&self.data_slices.to_le_bytes());
        out[20..22].copy_from_slice(&self.fec_slices.to_le_bytes());
        out[22..24].copy_from_slice(&self.flags.to_le_bytes());
        out[24..28].copy_from_slice(&self.frame_byte_len.to_le_bytes());
        out[28..30].copy_from_slice(&self.width.to_le_bytes());
        out[30..32].copy_from_slice(&self.height.to_le_bytes());
    }

    #[inline]
    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < VIDEO_SLICE_HDR_LEN || buf[0..4] != VIDEO_SLICE_MAGIC {
            return None;
        }
        Some(Self {
            frame_id: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            capture_ts_us: u64::from_le_bytes([
                buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
            ]),
            slice_idx: u16::from_le_bytes([buf[16], buf[17]]),
            data_slices: u16::from_le_bytes([buf[18], buf[19]]),
            fec_slices: u16::from_le_bytes([buf[20], buf[21]]),
            flags: u16::from_le_bytes([buf[22], buf[23]]),
            frame_byte_len: u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]),
            width: u16::from_le_bytes([buf[28], buf[29]]),
            height: u16::from_le_bytes([buf[30], buf[31]]),
        })
    }

    #[inline]
    pub fn is_parity(&self) -> bool {
        self.slice_idx >= self.data_slices
    }
}

/// Configuration for video slicing and proactive XOR-striped FEC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SliceConfig {
    /// Number of data slices per parity slice (`0` disables FEC).
    /// Default `8` gives 12.5% parity overhead and instant 1-drop-per-8-slice recovery.
    pub fec_group_size: usize,
    /// Minimum number of parity groups when FEC is enabled (`fec_group_size > 0`).
    /// Default `1` preserves legacy single-group layout for small frames.
    /// Setting `2` splits frames with `>= 2` data slices into at least 2 balanced contiguous
    /// groups so round-robin interleaved emission survives any 2-packet Wi-Fi burst loss.
    pub min_parity_groups: u8,
    /// Emit slices round-robin across parity groups instead of emitting each group contiguously.
    /// Group membership stays contiguous `[g*eff_group .. min((g+1)*eff_group, data_slices))`
    /// with `eff_group` packed into `flags[15:8]`, so unmodified legacy receivers decode natively.
    pub interleave: bool,
    /// Use modulo-stride XOR parity (`FLAG_FEC_STRIDED`): emit data slices sequentially
    /// `0..data_slices`, then emit parity slices in rotated order starting at
    /// `g = data_slices % fec_slices` so every pair of packets in the same XOR group is
    /// strictly `>= fec_slices` packets apart on the wire.
    pub strided_fec: bool,
}

impl Default for SliceConfig {
    fn default() -> Self {
        Self {
            fec_group_size: 8,
            min_parity_groups: 1,
            interleave: false,
            strided_fec: false,
        }
    }
}

/// Stream MTU-clamped QUIC datagrams (data slices first, then proactive XOR parity slices)
/// directly to `emit` as each slice is built, avoiding parity-wait head-of-line delay.
pub fn slice_encoded_frame_cb<F>(
    frame: &EncodedFrame,
    max_datagram_size: usize,
    cfg: SliceConfig,
    emit: F,
) where
    F: FnMut(Bytes),
{
    slice_encoded_frame_cb_with_ext(frame, max_datagram_size, cfg, frame.has_ext_meta(), emit);
}

/// XOR `src` into `dst` in 8-byte `u64` chunks (endian-independent) plus any trailing bytes.
#[inline]
fn xor_slice_into(dst: &mut [u8], src: &[u8]) {
    let n = dst.len().min(src.len());
    let (dst_chunks, dst_rem) = dst[..n].as_chunks_mut::<8>();
    let (src_chunks, src_rem) = src[..n].as_chunks::<8>();
    for (d, s) in dst_chunks.iter_mut().zip(src_chunks.iter()) {
        let val = u64::from_ne_bytes(*d) ^ u64::from_ne_bytes(*s);
        *d = val.to_ne_bytes();
    }
    for (d, &s) in dst_rem.iter_mut().zip(src_rem.iter()) {
        *d ^= s;
    }
}

/// Stream MTU-clamped QUIC datagrams with explicit control over whether the 32-byte
/// `FLAG_HAS_EXT_META` header is prepended (pass `false` when talking to legacy peers that
/// have not negotiated extended metadata).
pub fn slice_encoded_frame_cb_with_ext<F>(
    frame: &EncodedFrame,
    max_datagram_size: usize,
    cfg: SliceConfig,
    include_ext_meta: bool,
    emit: F,
) where
    F: FnMut(Bytes),
{
    slice_encoded_frame_cb_with_flags(frame, max_datagram_size, cfg, include_ext_meta, 0, emit);
}

/// Stream MTU-clamped QUIC datagrams with explicit extended-metadata control and additive
/// low-byte slice flags (e.g. [`FLAG_GDR_RECOVERY`]). Upper bits (`0xFF00`) are masked off
/// because [`pack_fec_group_flag`] owns them for the XOR parity group size.
pub fn slice_encoded_frame_cb_with_flags<F>(
    frame: &EncodedFrame,
    max_datagram_size: usize,
    cfg: SliceConfig,
    include_ext_meta: bool,
    extra_flags: u16,
    mut emit: F,
) where
    F: FnMut(Bytes),
{
    let has_ext_meta = include_ext_meta && frame.has_ext_meta();
    let wire = if has_ext_meta {
        frame.to_wire_payload_ext()
    } else {
        frame.to_wire_payload()
    };
    let max_dgram = max_datagram_size
        .saturating_sub(16)
        .max(VIDEO_SLICE_HDR_LEN + 64);
    let max_payload = max_dgram - VIDEO_SLICE_HDR_LEN;

    let group = cfg.fec_group_size.min(255);
    let data_slices = wire.len().div_ceil(max_payload).max(1);

    let mut base_flags = extra_flags & 0x00FF;
    if frame.is_keyframe {
        base_flags |= FLAG_KEYFRAME;
    }
    if frame.param_sets.as_ref().is_some_and(|ps| !ps.is_empty()) {
        base_flags |= FLAG_HAS_PARAM_SETS;
    }
    if has_ext_meta {
        base_flags |= FLAG_HAS_EXT_META;
    }

    let mut hdr_bytes = [0u8; VIDEO_SLICE_HDR_LEN];
    // Slice data packets from bounded chunk arenas so a single retained packet under
    // backpressure pins at most max(32 KiB, single slice_budget) instead of an entire
    // multi-MiB frame while still cutting heap allocations by up to 16x.
    const ARENA_CHUNK_PACKETS: usize = 16;
    const ARENA_CHUNK_MAX_BYTES: usize = 32 * 1024;
    let slice_budget = (VIDEO_SLICE_HDR_LEN + max_payload).max(1);
    let chunk_packets = (ARENA_CHUNK_MAX_BYTES / slice_budget).clamp(1, ARENA_CHUNK_PACKETS);
    let arena_cap = chunk_packets * slice_budget;
    let total_data_bytes = data_slices * VIDEO_SLICE_HDR_LEN + wire.len();
    let mut data_arena = BytesMut::with_capacity(arena_cap.min(total_data_bytes));
    let mut arena_used_packets = 0usize;
    let alloc_data_slice = |arena: &mut BytesMut,
                            used: &mut usize,
                            hdr_bytes: &[u8; VIDEO_SLICE_HDR_LEN],
                            chunk: &[u8]|
     -> Bytes {
        let pkt_len = VIDEO_SLICE_HDR_LEN + chunk.len();
        if *used >= chunk_packets || arena.capacity() - arena.len() < pkt_len {
            *arena = BytesMut::with_capacity(arena_cap.max(pkt_len));
            *used = 0;
        }
        arena.extend_from_slice(hdr_bytes);
        arena.extend_from_slice(chunk);
        *used += 1;
        arena.split().freeze()
    };

    // Legacy contiguous emission (also used whenever FEC is disabled): byte-identical to
    // original slicing output and zero extra state.
    if group == 0 || (!cfg.interleave && cfg.min_parity_groups <= 1 && !cfg.strided_fec) {
        let fec_slices = if group > 0 {
            data_slices.div_ceil(group)
        } else {
            0
        };
        let flags = pack_fec_group_flag(base_flags, group);
        let mut parity = if fec_slices > 0 {
            vec![0u8; max_payload]
        } else {
            Vec::new()
        };
        let mut group_max_len = 0usize;

        for idx in 0..data_slices {
            let start = idx * max_payload;
            let end = (start + max_payload).min(wire.len());
            let chunk = &wire[start..end];

            let hdr = VideoSliceHeader {
                frame_id: frame.frame_id,
                capture_ts_us: frame.capture_ts_us,
                slice_idx: idx as u16,
                data_slices: data_slices as u16,
                fec_slices: fec_slices as u16,
                flags,
                frame_byte_len: wire.len() as u32,
                width: frame.width as u16,
                height: frame.height as u16,
            };
            hdr.encode(&mut hdr_bytes);

            emit(alloc_data_slice(
                &mut data_arena,
                &mut arena_used_packets,
                &hdr_bytes,
                chunk,
            ));

            // Accumulate XOR parity inline and emit immediately at each group boundary so parity
            // arrives interleaved right behind its own group instead of trailing the entire frame.
            if fec_slices > 0 {
                group_max_len = group_max_len.max(chunk.len());
                xor_slice_into(&mut parity, chunk);
                let is_group_end = (idx + 1) % group == 0 || idx + 1 == data_slices;
                if is_group_end {
                    let g = idx / group;
                    let p_hdr = VideoSliceHeader {
                        frame_id: frame.frame_id,
                        capture_ts_us: frame.capture_ts_us,
                        slice_idx: (data_slices + g) as u16,
                        data_slices: data_slices as u16,
                        fec_slices: fec_slices as u16,
                        flags,
                        frame_byte_len: wire.len() as u32,
                        width: frame.width as u16,
                        height: frame.height as u16,
                    };
                    p_hdr.encode(&mut hdr_bytes);
                    let mut p_buf = BytesMut::with_capacity(VIDEO_SLICE_HDR_LEN + group_max_len);
                    p_buf.extend_from_slice(&hdr_bytes);
                    p_buf.extend_from_slice(&parity[..group_max_len]);
                    emit(p_buf.freeze());
                    parity[..group_max_len].fill(0);
                    group_max_len = 0;
                }
            }
        }
        return;
    }

    let min_groups = usize::from(cfg.min_parity_groups.max(1));
    let k_target = data_slices.div_ceil(group).max(data_slices.min(min_groups));

    // Modulo-stride FEC (`FLAG_FEC_STRIDED`):
    // - Data slices emit sequentially `0..data_slices` (zero data reordering).
    // - Group `g` (`0..K`, `K = fec_slices`) covers `{ idx in 0..data_slices : idx % K == g }`.
    // - Parity slices emit in rotated order `(data_slices % K)..K` then `0..(data_slices % K)` so
    //   every two packets in the same XOR group are strictly `K` packets apart on the wire.
    if cfg.strided_fec {
        let fec_slices = k_target;
        let eff_group = data_slices.div_ceil(fec_slices).clamp(1, 255);
        let flags = pack_fec_group_flag(base_flags | FLAG_FEC_STRIDED, eff_group);

        for idx in 0..data_slices {
            let start = idx * max_payload;
            let end = (start + max_payload).min(wire.len());
            let chunk = &wire[start..end];
            let hdr = VideoSliceHeader {
                frame_id: frame.frame_id,
                capture_ts_us: frame.capture_ts_us,
                slice_idx: idx as u16,
                data_slices: data_slices as u16,
                fec_slices: fec_slices as u16,
                flags,
                frame_byte_len: wire.len() as u32,
                width: frame.width as u16,
                height: frame.height as u16,
            };
            hdr.encode(&mut hdr_bytes);
            emit(alloc_data_slice(
                &mut data_arena,
                &mut arena_used_packets,
                &hdr_bytes,
                chunk,
            ));
        }

        let mut parity = vec![0u8; max_payload];
        let rot = data_slices % fec_slices;
        for step in 0..fec_slices {
            let g = (rot + step) % fec_slices;
            let mut group_max_len = 0usize;
            for idx in (g..data_slices).step_by(fec_slices) {
                let start = idx * max_payload;
                let end = (start + max_payload).min(wire.len());
                let chunk = &wire[start..end];
                group_max_len = group_max_len.max(chunk.len());
                xor_slice_into(&mut parity, chunk);
            }
            let p_hdr = VideoSliceHeader {
                frame_id: frame.frame_id,
                capture_ts_us: frame.capture_ts_us,
                slice_idx: (data_slices + g) as u16,
                data_slices: data_slices as u16,
                fec_slices: fec_slices as u16,
                flags,
                frame_byte_len: wire.len() as u32,
                width: frame.width as u16,
                height: frame.height as u16,
            };
            p_hdr.encode(&mut hdr_bytes);
            let mut p_buf = BytesMut::with_capacity(VIDEO_SLICE_HDR_LEN + group_max_len);
            p_buf.extend_from_slice(&hdr_bytes);
            p_buf.extend_from_slice(&parity[..group_max_len]);
            emit(p_buf.freeze());
            parity[..group_max_len].fill(0);
        }
        return;
    }

    // Balanced parity groups + round-robin interleaved emission:
    // Group membership remains contiguous `[g * eff_group .. min((g + 1) * eff_group, data_slices))`
    // with `eff_group` packed identically into `flags[15:8]` on every slice so unmodified legacy
    // receivers recover natively regardless of arrival order.
    let mut eff_group = data_slices.div_ceil(k_target).clamp(1, 255);
    if data_slices.div_ceil(eff_group) < k_target {
        eff_group = (data_slices / k_target).clamp(1, 255);
    }
    let fec_slices = data_slices.div_ceil(eff_group);
    let flags = pack_fec_group_flag(base_flags, eff_group);

    let mut parity = vec![0u8; max_payload];

    let mut emit_data = |idx: usize, hdr_bytes: &mut [u8; VIDEO_SLICE_HDR_LEN], emit: &mut F| {
        let start = idx * max_payload;
        let end = (start + max_payload).min(wire.len());
        let chunk = &wire[start..end];
        let hdr = VideoSliceHeader {
            frame_id: frame.frame_id,
            capture_ts_us: frame.capture_ts_us,
            slice_idx: idx as u16,
            data_slices: data_slices as u16,
            fec_slices: fec_slices as u16,
            flags,
            frame_byte_len: wire.len() as u32,
            width: frame.width as u16,
            height: frame.height as u16,
        };
        hdr.encode(hdr_bytes);
        emit(alloc_data_slice(
            &mut data_arena,
            &mut arena_used_packets,
            hdr_bytes,
            chunk,
        ));
    };

    let emit_parity =
        |g: usize, parity: &mut [u8], hdr_bytes: &mut [u8; VIDEO_SLICE_HDR_LEN], emit: &mut F| {
            let g_start = g * eff_group;
            let g_end = ((g + 1) * eff_group).min(data_slices);
            let mut group_max_len = 0usize;
            for idx in g_start..g_end {
                let start = idx * max_payload;
                let end = (start + max_payload).min(wire.len());
                let chunk = &wire[start..end];
                group_max_len = group_max_len.max(chunk.len());
                xor_slice_into(parity, chunk);
            }
            let p_hdr = VideoSliceHeader {
                frame_id: frame.frame_id,
                capture_ts_us: frame.capture_ts_us,
                slice_idx: (data_slices + g) as u16,
                data_slices: data_slices as u16,
                fec_slices: fec_slices as u16,
                flags,
                frame_byte_len: wire.len() as u32,
                width: frame.width as u16,
                height: frame.height as u16,
            };
            p_hdr.encode(hdr_bytes);
            let mut p_buf = BytesMut::with_capacity(VIDEO_SLICE_HDR_LEN + group_max_len);
            p_buf.extend_from_slice(hdr_bytes);
            p_buf.extend_from_slice(&parity[..group_max_len]);
            emit(p_buf.freeze());
            parity[..group_max_len].fill(0);
        };

    if cfg.interleave {
        for r in 0..=eff_group {
            for g in 0..fec_slices {
                let g_start = g * eff_group;
                let g_end = ((g + 1) * eff_group).min(data_slices);
                let g_data_len = g_end - g_start;
                if r < g_data_len {
                    emit_data(g_start + r, &mut hdr_bytes, &mut emit);
                } else if r == g_data_len {
                    emit_parity(g, &mut parity, &mut hdr_bytes, &mut emit);
                }
            }
        }
    } else {
        for g in 0..fec_slices {
            let g_start = g * eff_group;
            let g_end = ((g + 1) * eff_group).min(data_slices);
            for idx in g_start..g_end {
                emit_data(idx, &mut hdr_bytes, &mut emit);
            }
            emit_parity(g, &mut parity, &mut hdr_bytes, &mut emit);
        }
    }
}

/// Slice an [`EncodedFrame`] into MTU-clamped QUIC datagrams plus proactive XOR FEC slices.
///
/// `max_datagram_size` should come directly from `PeerSession::max_datagram_size().unwrap_or(1180)`.
pub fn slice_encoded_frame(
    frame: &EncodedFrame,
    max_datagram_size: usize,
    cfg: SliceConfig,
) -> Vec<Bytes> {
    let mut out = Vec::new();
    slice_encoded_frame_cb(frame, max_datagram_size, cfg, |pkt| out.push(pkt));
    out
}

/// Slice an [`EncodedFrame`] with additive low-byte slice flags (e.g. [`FLAG_GDR_RECOVERY`]).
pub fn slice_encoded_frame_with_flags(
    frame: &EncodedFrame,
    max_datagram_size: usize,
    cfg: SliceConfig,
    include_ext_meta: bool,
    extra_flags: u16,
) -> Vec<Bytes> {
    let mut out = Vec::new();
    slice_encoded_frame_cb_with_flags(
        frame,
        max_datagram_size,
        cfg,
        include_ext_meta,
        extra_flags,
        |pkt| out.push(pkt),
    );
    out
}

/// Reason why a frame was dropped or suppressed inside [`FrameReassembler`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReassemblerDropReason {
    /// Partial frame evicted before all data slices arrived (and unrecoverable via FEC).
    IncompleteEvicted,
    /// Entire frame missing from the wire between consecutive completed frame IDs.
    WholeFrameLost,
    /// Complete dependent P-frame suppressed while waiting for a recovery keyframe (IDR).
    SuppressedAwaitingKeyframe,
}

/// Exact frame-level drop record emitted by [`FrameReassembler`] so telemetry never double-counts
/// or loses track of `frame_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReassemblerDrop {
    pub frame_id: u32,
    pub reason: ReassemblerDropReason,
}

/// Summary counters for receiver-side video reassembly & FEC recovery.
#[derive(Clone, Copy, Debug, Default)]
pub struct ReassemblerStats {
    pub slices_received: u64,
    pub parity_slices_received: u64,
    pub frames_completed: u64,
    pub frames_fec_recovered: u64,
    pub frames_dropped_incomplete: u64,
    pub frames_lost_whole: u64,
    pub frames_suppressed_awaiting_keyframe: u64,
    pub frames_gdr_recovery_admitted: u64,
    pub duplicate_slices: u64,
}

struct InFlightFrame {
    header: VideoSliceHeader,
    /// Local monotonic timestamp when the first slice of this frame arrived.
    first_slice_rx_us: u64,
    /// Local monotonic timestamp when the most recent non-duplicate slice of this frame arrived.
    last_slice_rx_us: u64,
    /// Local monotonic timestamp when this frame first became complete (used to bound reorder grace).
    completed_at_us: Option<u64>,
    /// Inferred uniform slice capacity from slice 0 (or parity slice length).
    slot_len: usize,
    data: Vec<Option<Bytes>>,
    received_data: usize,
    parity: Vec<Option<Bytes>>,
    received_parity: usize,
    fec_recovered: bool,
    saw_any_data: bool,
    highest_data_idx_seen: u16,
    nacks_sent: u8,
    last_nack_us: u64,
    nack_deadline_us: u64,
}

/// Whether a non-keyframe with `(data_slices, fec_slices)` uses host-side deferred parity
/// (`1–2` data slices with any parity, or `3–4` data slices with full 1:1 parity).
/// Shared between host slicing (`media_send`) and receiver reorder grace (`FrameReassembler`)
/// so sender and receiver classification can never diverge.
#[inline]
#[must_use]
pub const fn uses_deferred_parity(is_keyframe: bool, data_slices: u16, fec_slices: u16) -> bool {
    !is_keyframe
        && fec_slices > 0
        && (data_slices <= 2 || (data_slices <= 4 && fec_slices == data_slices))
}

impl InFlightFrame {
    /// Maximum total age (`5 * reorder_grace_us`, i.e. 20 ms at 4 ms grace) an older incomplete
    /// deferred-parity P-frame may wait across the host's intentional deferred-parity hold.
    const DEFERRED_PARITY_MAX_AGE_MULT: u64 = 5;

    fn new(header: VideoSliceHeader, slot_len: usize, now_us: u64) -> Self {
        Self {
            header,
            first_slice_rx_us: now_us,
            last_slice_rx_us: now_us,
            completed_at_us: None,
            slot_len,
            data: vec![None; header.data_slices as usize],
            received_data: 0,
            parity: vec![None; header.fec_slices as usize],
            received_parity: 0,
            fec_recovered: false,
            saw_any_data: false,
            highest_data_idx_seen: 0,
            nacks_sent: 0,
            last_nack_us: 0,
            nack_deadline_us: 0,
        }
    }

    /// True when this incomplete non-keyframe uses host-side deferred parity and has not yet
    /// received all of its parity slices (either none arrived yet, or only a subset arrived from
    /// stage 1 while stage 2 / remaining deferred parity is still in flight).
    #[inline]
    fn awaiting_deferred_parity(&self) -> bool {
        uses_deferred_parity(
            (self.header.flags & FLAG_KEYFRAME) != 0,
            self.header.data_slices,
            self.header.fec_slices,
        ) && self.received_parity < usize::from(self.header.fec_slices)
    }

    #[inline]
    fn is_complete(&self) -> bool {
        self.received_data == self.header.data_slices as usize
    }

    #[inline]
    fn missing_data_slices(&self) -> usize {
        (self.header.data_slices as usize).saturating_sub(self.received_data)
    }

    fn expected_slice_len(&self, idx: usize) -> usize {
        let total = self.header.frame_byte_len as usize;
        let data_slices = self.header.data_slices as usize;
        if data_slices <= 1 {
            return total;
        }
        let start = idx * self.slot_len;
        total.saturating_sub(start).min(self.slot_len)
    }

    /// Attempt 1-erasure-per-group XOR FEC recovery for every parity slice we hold.
    fn try_fec_recover(&mut self) -> bool {
        let data_slices = self.header.data_slices as usize;
        let fec_slices = self.header.fec_slices as usize;
        if fec_slices == 0 || self.received_data == data_slices || self.slot_len == 0 {
            return false;
        }
        let is_strided = (self.header.flags & FLAG_FEC_STRIDED) != 0;
        let group = {
            let g = unpack_fec_group_flag(self.header.flags);
            if g > 0 {
                g
            } else {
                data_slices.div_ceil(fec_slices).max(1)
            }
        };
        let mut recovered_any = false;

        for g in 0..fec_slices {
            let Some(parity_bytes) = self.parity[g].as_ref() else {
                continue;
            };
            let mut missing_idx = None;
            let mut missing_count = 0usize;
            if is_strided {
                for idx in (g..data_slices).step_by(fec_slices) {
                    if self.data[idx].is_none() {
                        missing_idx = Some(idx);
                        missing_count += 1;
                    }
                }
            } else {
                let first = g * group;
                let last = ((g + 1) * group).min(data_slices);
                for (idx, slot) in self.data.iter().enumerate().take(last).skip(first) {
                    if slot.is_none() {
                        missing_idx = Some(idx);
                        missing_count += 1;
                    }
                }
            }
            if missing_count == 1
                && let Some(miss) = missing_idx
            {
                let mut rec = vec![0u8; parity_bytes.len()];
                rec.copy_from_slice(parity_bytes);
                if is_strided {
                    for idx in (g..data_slices).step_by(fec_slices) {
                        if idx == miss {
                            continue;
                        }
                        if let Some(other) = self.data[idx].as_ref() {
                            xor_slice_into(&mut rec, other);
                        }
                    }
                } else {
                    let first = g * group;
                    let last = ((g + 1) * group).min(data_slices);
                    for (idx, slot) in self.data.iter().enumerate().take(last).skip(first) {
                        if idx == miss {
                            continue;
                        }
                        if let Some(other) = slot.as_ref() {
                            xor_slice_into(&mut rec, other);
                        }
                    }
                }
                let exact_len = self.expected_slice_len(miss);
                rec.truncate(exact_len);
                self.data[miss] = Some(Bytes::from(rec));
                self.received_data += 1;
                self.fec_recovered = true;
                recovered_any = true;
            }
        }
        recovered_any
    }

    fn assemble(&self) -> Result<EncodedFrame, MediaError> {
        let expected_len = self.header.frame_byte_len as usize;
        let mut wire = Vec::with_capacity(expected_len);
        for slot in &self.data {
            let Some(bytes) = slot else {
                return Err(MediaError::InvalidBitstream(
                    "incomplete frame assembly".into(),
                ));
            };
            wire.extend_from_slice(bytes);
        }
        if wire.len() != expected_len {
            return Err(MediaError::InvalidBitstream(format!(
                "assembled length {} != declared frame_byte_len {}",
                wire.len(),
                expected_len
            )));
        }
        let mut frame = EncodedFrame::from_wire_payload_ext(
            self.header.frame_id,
            self.header.capture_ts_us,
            self.header.width as u32,
            self.header.height as u32,
            (self.header.flags & FLAG_KEYFRAME) != 0,
            (self.header.flags & FLAG_HAS_PARAM_SETS) != 0,
            (self.header.flags & FLAG_HAS_EXT_META) != 0,
            &wire,
        )?;
        frame.first_slice_rx_us = self.first_slice_rx_us;
        frame.fec_recovered = self.fec_recovered;
        Ok(frame)
    }
}

/// Bounded low-latency video frame reassembler with proactive FEC recovery,
/// persistent IDR/keyframe recovery latching on post-FEC reference loss, and
/// opt-in negotiated GDR (`MAGIC_GDR1` / `FLAG_GDR_RECOVERY` + `FLAG_GDR_WAVE_START`) recovery.
pub struct FrameReassembler {
    in_flight: BTreeMap<u32, InFlightFrame>,
    last_completed_frame: Option<u32>,
    evicted_through: Option<u32>,
    max_in_flight: usize,
    reorder_grace_us: u64,
    needs_keyframe: bool,
    gdr_enabled: bool,
    gdr_recovery_timeout_us: u64,
    gdr_wave_expected_frames: u16,
    gdr_wave_active: bool,
    gdr_wave_started_us: Option<u64>,
    gdr_wave_last_frame_id: Option<u32>,
    gdr_wave_contiguous_count: u16,
    gdr_fallback_to_idr: bool,
    gdr_decoder_failed: bool,
    stats: ReassemblerStats,
    pending_drops: Vec<ReassemblerDrop>,
}

impl Default for FrameReassembler {
    fn default() -> Self {
        Self::new(4)
    }
}

/// Hard cap on slices per frame and assembled AU size to prevent hostile allocation DoS.
const MAX_SLICES_PER_FRAME: u32 = 4096;
const MAX_FRAME_BYTES: u32 = 16 * 1024 * 1024;

impl FrameReassembler {
    pub fn new(max_in_flight: usize) -> Self {
        Self {
            in_flight: BTreeMap::new(),
            last_completed_frame: None,
            evicted_through: None,
            max_in_flight: max_in_flight.max(2),
            reorder_grace_us: 0,
            needs_keyframe: false,
            gdr_enabled: false,
            gdr_recovery_timeout_us: DEFAULT_GDR_RECOVERY_TIMEOUT_US,
            gdr_wave_expected_frames: DEFAULT_GDR_WAVE_FRAMES,
            gdr_wave_active: false,
            gdr_wave_started_us: None,
            gdr_wave_last_frame_id: None,
            gdr_wave_contiguous_count: 0,
            gdr_fallback_to_idr: false,
            gdr_decoder_failed: false,
            stats: ReassemblerStats::default(),
            pending_drops: Vec::new(),
        }
    }

    /// Enable or disable negotiated GDR (`MAGIC_GDR1`) recovery wave admission.
    /// Defaults to `false` (fail-closed to standard IDR) so legacy or unverified decoders never
    /// rely on GDR.
    pub fn set_gdr_enabled(&mut self, enabled: bool) {
        if enabled && self.gdr_decoder_failed {
            self.gdr_enabled = false;
            return;
        }
        self.gdr_enabled = enabled;
        if !enabled {
            self.clear_gdr_recovery_state();
        }
    }

    /// Builder variant of [`Self::set_gdr_enabled`].
    #[must_use]
    pub fn with_gdr_enabled(mut self, enabled: bool) -> Self {
        self.set_gdr_enabled(enabled);
        self
    }

    #[must_use]
    pub fn gdr_enabled(&self) -> bool {
        self.gdr_enabled
    }

    /// Configure the exact number of strictly contiguous `FLAG_GDR_RECOVERY` frames required
    /// before clearing `needs_keyframe = false`. Clamped to at least `1`.
    pub fn set_gdr_wave_expected_frames(&mut self, frames: u16) {
        self.gdr_wave_expected_frames = frames.max(1);
    }

    /// Builder variant of [`Self::set_gdr_wave_expected_frames`].
    #[must_use]
    pub fn with_gdr_wave_expected_frames(mut self, frames: u16) -> Self {
        self.set_gdr_wave_expected_frames(frames);
        self
    }

    #[must_use]
    pub fn gdr_wave_expected_frames(&self) -> u16 {
        self.gdr_wave_expected_frames
    }

    /// Configure the maximum wall-clock duration (microseconds) a negotiated GDR recovery wave
    /// may stay open before timing out and latching `needs_keyframe = true` for a forced IDR.
    pub fn set_gdr_recovery_timeout_us(&mut self, timeout_us: u64) {
        self.gdr_recovery_timeout_us = timeout_us;
    }

    /// Builder variant of [`Self::set_gdr_recovery_timeout_us`].
    #[must_use]
    pub fn with_gdr_recovery_timeout_us(mut self, timeout_us: u64) -> Self {
        self.gdr_recovery_timeout_us = timeout_us;
        self
    }

    #[must_use]
    pub fn gdr_recovery_timeout_us(&self) -> u64 {
        self.gdr_recovery_timeout_us
    }

    /// True while a negotiated `FLAG_GDR_RECOVERY` wave is actively healing a prior loss event.
    #[must_use]
    pub fn gdr_wave_active(&self) -> bool {
        self.gdr_wave_active
    }

    /// Compatibility alias for [`Self::gdr_wave_active`].
    #[must_use]
    pub fn gdr_recovery_active(&self) -> bool {
        self.gdr_wave_active
    }

    /// Last frame ID accepted into the active contiguous GDR recovery wave.
    #[must_use]
    pub fn gdr_wave_last_frame_id(&self) -> Option<u32> {
        self.gdr_wave_last_frame_id
    }

    /// Count of uninterrupted contiguous `FLAG_GDR_RECOVERY` frames accepted in the current wave.
    #[must_use]
    pub fn gdr_wave_contiguous_count(&self) -> u16 {
        self.gdr_wave_contiguous_count
    }

    /// Number of `FLAG_GDR_RECOVERY` frames admitted during the current recovery wave.
    #[must_use]
    pub fn gdr_recovery_frames_seen(&self) -> u32 {
        u32::from(self.gdr_wave_contiguous_count)
    }

    /// True after a GDR wave aborted (gap, eviction, premature P-frame, timeout, or decoder
    /// failure) and recovery is latched to full IDR until a real keyframe completes.
    #[must_use]
    pub fn gdr_fallback_to_idr(&self) -> bool {
        self.gdr_fallback_to_idr
    }

    #[inline]
    fn clear_gdr_recovery_state(&mut self) {
        self.gdr_wave_active = false;
        self.gdr_wave_started_us = None;
        self.gdr_wave_last_frame_id = None;
        self.gdr_wave_contiguous_count = 0;
        self.gdr_fallback_to_idr = false;
    }

    #[inline]
    fn abort_gdr_wave_to_idr(&mut self) {
        self.gdr_wave_active = false;
        self.gdr_wave_started_us = None;
        self.gdr_wave_last_frame_id = None;
        self.gdr_wave_contiguous_count = 0;
        self.gdr_fallback_to_idr = true;
        self.needs_keyframe = true;
    }

    /// Abort any active GDR wave, disable GDR for the remainder of the session, and latch
    /// `needs_keyframe = true` so any decoder that fails to reconstruct missing references
    /// immediately falls back to full IDR recovery.
    pub fn notify_decoder_gdr_failure(&mut self) {
        self.gdr_decoder_failed = true;
        self.gdr_enabled = false;
        self.abort_gdr_wave_to_idr();
    }

    /// Check whether an active GDR recovery wave has exceeded [`Self::gdr_recovery_timeout_us`].
    /// When expired, aborts the wave, latches `gdr_fallback_to_idr = true` and
    /// `needs_keyframe = true`, and blocks further `FLAG_GDR_RECOVERY` admissions until a real
    /// keyframe arrives.
    pub fn poll_gdr_timeout_at(&mut self, now_us: u64) -> bool {
        if self.gdr_wave_active
            && self.needs_keyframe
            && let Some(started_us) = self.gdr_wave_started_us
            && now_us.saturating_sub(started_us) >= self.gdr_recovery_timeout_us
        {
            self.abort_gdr_wave_to_idr();
            return true;
        }
        false
    }

    /// Enable a brief reorder grace window (microseconds) before evicting an older incomplete
    /// frame (FEC-recoverable P-frames or in-flight keyframes) when a newer non-keyframe completes.
    #[must_use]
    pub fn with_reorder_grace_us(mut self, grace_us: u64) -> Self {
        self.reorder_grace_us = grace_us;
        self
    }

    /// Highest frame ID already settled (completed, finalized, or capacity-evicted) so late
    /// slices for evicted frames cannot re-enter `in_flight` and inflate drop counters.
    #[inline]
    fn accounted_through(&self) -> Option<u32> {
        match (self.last_completed_frame, self.evicted_through) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// Capacity-evict the oldest in-flight frame while recording any preceding whole-frame gaps
    /// once and advancing `evicted_through` so repeated late slices never inflate VACK loss.
    fn evict_oldest_incomplete(&mut self, oldest: u32) {
        if let Some(prev) = self.accounted_through()
            && oldest > prev.saturating_add(1)
        {
            let span = (oldest - prev - 1).min(64);
            for offset in 1..=span {
                let missing_id = prev.saturating_add(offset);
                if !self.in_flight.contains_key(&missing_id) {
                    self.stats.frames_lost_whole += 1;
                    self.pending_drops.push(ReassemblerDrop {
                        frame_id: missing_id,
                        reason: ReassemblerDropReason::WholeFrameLost,
                    });
                }
            }
        }
        self.in_flight.remove(&oldest);
        self.evicted_through = Some(self.evicted_through.map_or(oldest, |p| p.max(oldest)));
        self.stats.frames_dropped_incomplete += 1;
        if self.gdr_wave_active {
            // Any mid-wave slice drop/eviction breaks contiguity: abort the wave and latch IDR.
            self.abort_gdr_wave_to_idr();
        } else {
            self.needs_keyframe = true;
        }
        self.pending_drops.push(ReassemblerDrop {
            frame_id: oldest,
            reason: ReassemblerDropReason::IncompleteEvicted,
        });
    }

    /// Whether `ready_id` sits immediately across a single-frame missing gap (`prev + 1` has
    /// zero slices received yet), such as a 1-slice P-frame whose data slice was lost and whose
    /// deferred parity slice is still in flight.
    #[inline]
    fn has_single_frame_gap(&self, ready_id: u32) -> bool {
        self.last_completed_frame.is_some_and(|prev| {
            prev.checked_add(2) == Some(ready_id)
                && self
                    .evicted_through
                    .is_none_or(|ev| ev < prev.saturating_add(1))
        })
    }

    /// Whether every missing data slice in `entry` fits in a single `SNK1` packet
    /// (`<= SNK1_MAX_INDICES` = 16 slices), so both NACK rounds cover all remaining holes
    /// without truncation regardless of XOR parity group layout.
    #[inline]
    fn nack_recoverable(entry: &InFlightFrame) -> bool {
        entry.missing_data_slices() <= SNK1_MAX_INDICES
    }

    /// Release any active NACK eviction holds without fencing future NACKs (e.g. when NACK
    /// is temporarily disabled by a path or RTT change).
    pub fn release_nack_holds(&mut self) {
        for entry in self.in_flight.values_mut() {
            entry.nack_deadline_us = 0;
        }
    }

    /// Fence all currently in-flight incomplete frames against future NACK requests and
    /// release their NACK eviction holds (used on pair handover / `stream_gen` change so
    /// frames from a previous generation are never NACKed under a new `stream_gen`).
    pub fn fence_nack_state(&mut self) {
        for entry in self.in_flight.values_mut() {
            entry.nacks_sent = NACK_MAX_PER_FRAME;
            entry.nack_deadline_us = 0;
        }
    }

    /// Compute the grace expiration deadline for an older incomplete frame `older` relative to a
    /// newer complete non-keyframe that completed at `ready_completed_at`. Returns `None` if
    /// `older` has too many missing data slices to be eligible for reorder grace.
    #[inline]
    fn older_grace_deadline_us(
        &self,
        older: &InFlightFrame,
        ready_completed_at: u64,
    ) -> Option<u64> {
        let nack_deadline =
            (older.nacks_sent > 0 && older.nack_deadline_us > 0 && Self::nack_recoverable(older))
                .then_some(older.nack_deadline_us);
        if (older.header.flags & FLAG_KEYFRAME) != 0 {
            let kf_grace = self
                .reorder_grace_us
                .saturating_mul(InFlightFrame::DEFERRED_PARITY_MAX_AGE_MULT);
            let grace = (self.reorder_grace_us > 0).then(|| {
                ready_completed_at
                    .saturating_add(kf_grace)
                    .min(older.last_slice_rx_us.saturating_add(kf_grace))
            });
            return match (grace, nack_deadline) {
                (Some(g), Some(n)) => Some(g.max(n)),
                (Some(g), None) => Some(g),
                (None, Some(n)) => Some(n),
                (None, None) => None,
            };
        }
        let grace = if self.reorder_grace_us == 0 {
            None
        } else {
            let ready_deadline = ready_completed_at.saturating_add(self.reorder_grace_us);
            if older.awaiting_deferred_parity() {
                if older.missing_data_slices() <= usize::from(older.header.fec_slices) {
                    let max_age = self
                        .reorder_grace_us
                        .saturating_mul(InFlightFrame::DEFERRED_PARITY_MAX_AGE_MULT);
                    Some(ready_deadline.min(older.last_slice_rx_us.saturating_add(max_age)))
                } else {
                    None
                }
            } else {
                let max_recoverable = usize::from(older.header.fec_slices).max(2);
                if older.missing_data_slices() <= max_recoverable {
                    Some(
                        ready_deadline
                            .min(older.last_slice_rx_us.saturating_add(self.reorder_grace_us)),
                    )
                } else {
                    None
                }
            }
        };
        match (grace, nack_deadline) {
            (Some(g), Some(n)) => Some(g.max(n)),
            (Some(g), None) => Some(g),
            (None, Some(n)) => Some(n),
            (None, None) => None,
        }
    }

    /// Compute the reorder-grace deadline for a completed non-keyframe `ready_id` (or `None` when
    /// it should finalize immediately). Shared by [`Self::next_grace_deadline_us`] and
    /// [`Self::try_emit_ready`] so timer scheduling and eviction decisions never diverge.
    #[inline]
    fn defer_deadline_for_ready(&self, ready_id: u32, ready_completed_at: u64) -> Option<u64> {
        // Always protect an older in-flight keyframe (including while `needs_keyframe == true`)
        // so a fast dependent P-frame cannot evict a recovery IDR whose trailing paced bursts are
        // still arriving over WAN. Older incomplete P-frames `< kf_id` are ignored because the
        // keyframe resets the reference chain.
        if let Some((_, older_kf)) = self
            .in_flight
            .range(..ready_id)
            .rev()
            .find(|(_, f)| (f.header.flags & FLAG_KEYFRAME) != 0)
        {
            return self.older_grace_deadline_us(older_kf, ready_completed_at);
        }
        if self.needs_keyframe {
            return None;
        }
        let mut deadline = ready_completed_at.saturating_add(self.reorder_grace_us);
        let mut any_deadline = false;
        let mut has_older = false;
        for (_, older) in self.in_flight.range(..ready_id) {
            has_older = true;
            let older_dl = self.older_grace_deadline_us(older, ready_completed_at)?;
            if !any_deadline {
                deadline = older_dl;
                any_deadline = true;
            } else {
                deadline = deadline.min(older_dl);
            }
        }
        let has_gap =
            self.reorder_grace_us > 0 && !has_older && self.has_single_frame_gap(ready_id);
        (any_deadline || has_gap).then_some(deadline)
    }

    /// Monotonic microsecond deadline when a currently deferred completed frame should expire
    /// its reorder grace / pending NACK hold window and evict older incomplete frames (`None`
    /// when nothing is deferred).
    #[must_use]
    pub fn next_grace_deadline_us(&self) -> Option<u64> {
        let (&ready_id, ready) = self.in_flight.iter().find(|(_, f)| f.is_complete())?;
        if (ready.header.flags & FLAG_KEYFRAME) != 0 {
            return None;
        }
        let ready_completed_at = ready.completed_at_us?;
        self.defer_deadline_for_ready(ready_id, ready_completed_at)
    }

    /// Earliest monotonic timestamp when `entry` becomes eligible for its next NACK request.
    ///
    /// Shared directly by [`Self::next_nack_check_us`] and [`Self::poll_nacks`] so wake
    /// scheduling and emission can never diverge or spin at `0 us`.
    fn next_nack_due_for_entry(entry: &InFlightFrame, min_spacing: u64) -> Option<u64> {
        if entry.is_complete()
            || entry.nacks_sent >= NACK_MAX_PER_FRAME
            || !Self::nack_recoverable(entry)
        {
            return None;
        }
        let silence_due = entry.last_slice_rx_us.saturating_add(NACK_DEBOUNCE_US);
        let first_due = entry.first_slice_rx_us.saturating_add(NACK_DEBOUNCE_US);
        let mut received_above = 0usize;
        let mut hole_due: Option<u64> = None;
        for idx in (0..entry.data.len()).rev() {
            if entry.data[idx].is_some() {
                received_above += 1;
                continue;
            }
            let is_interior = entry.saw_any_data && (idx as u16) < entry.highest_data_idx_seen;
            let idx_due = if is_interior {
                if received_above >= NACK_INTERIOR_REORDER_SLICES {
                    0
                } else {
                    silence_due.min(first_due)
                }
            } else {
                silence_due
            };
            hole_due = Some(hole_due.map_or(idx_due, |cur| cur.min(idx_due)));
        }
        let hole_due = hole_due?;
        let due = if entry.nacks_sent == 0 {
            hole_due
        } else {
            hole_due.max(entry.last_nack_us.saturating_add(min_spacing))
        };
        Some(due)
    }

    /// Next monotonic microsecond timestamp when the caller should wake to call
    /// [`Self::poll_nacks`] for tail-slice silence or retry spacing (`None` when disabled,
    /// `stream_gen == 0`, or nothing is eligible).
    #[must_use]
    pub fn next_nack_check_us(
        &self,
        now_us: u64,
        rtt_us: u64,
        stream_gen: u32,
        nack_enabled: bool,
    ) -> Option<u64> {
        if !nack_enabled || rtt_us >= NACK_MAX_RTT_US || stream_gen == 0 {
            return None;
        }
        let min_spacing = rtt_us.max(NACK_MIN_SPACING_US);
        let mut next: Option<u64> = None;
        for entry in self.in_flight.values() {
            if self.needs_keyframe && (entry.header.flags & FLAG_KEYFRAME) == 0 {
                continue;
            }
            let Some(due) = Self::next_nack_due_for_entry(entry, min_spacing) else {
                continue;
            };
            let clamped = due.max(now_us);
            next = Some(next.map_or(clamped, |cur| cur.min(clamped)));
        }
        next
    }

    /// Poll all in-flight incomplete frames for Direct-LAN selective slice NACK (`SNK1`) requests.
    ///
    /// - Disabled immediately when `!nack_enabled`, `rtt_us >= NACK_MAX_RTT_US`, or
    ///   `stream_gen == 0`.
    /// - When [`Self::needs_keyframe`] is true, only requests missing slices of keyframes.
    /// - Detects interior holes immediately when `>= 2` strictly higher data slices have arrived,
    ///   or after [`NACK_DEBOUNCE_US`] (`750 us`); detects tail holes after [`NACK_DEBOUNCE_US`]
    ///   since the last non-duplicate slice arrived.
    /// - Caps at [`NACK_MAX_PER_FRAME`] (`2`) NACKs per frame with minimum spacing
    ///   `max(rtt_us, 2 ms)` and at most [`SNK1_MAX_INDICES`] (`16`) sorted, deduplicated indices
    ///   per request.
    /// - On the first NACK for a frame, latches `nack_deadline_us = now_us + min(15 ms, 2 * rtt + 3 ms)`
    ///   so newer frames will not evict it before the retransmitted slice returns.
    pub fn poll_nacks(
        &mut self,
        now_us: u64,
        rtt_us: u64,
        stream_gen: u32,
        nack_enabled: bool,
    ) -> Vec<SliceNackRequest> {
        if !nack_enabled || rtt_us >= NACK_MAX_RTT_US || stream_gen == 0 {
            self.release_nack_holds();
            return Vec::new();
        }
        let min_spacing = rtt_us.max(NACK_MIN_SPACING_US);
        let mut out = Vec::new();
        for entry in self.in_flight.values_mut() {
            if self.needs_keyframe && (entry.header.flags & FLAG_KEYFRAME) == 0 {
                continue;
            }
            if Self::next_nack_due_for_entry(entry, min_spacing).is_none_or(|due| now_us < due) {
                continue;
            }
            let silence_elapsed = now_us.saturating_sub(entry.last_slice_rx_us) >= NACK_DEBOUNCE_US;
            let first_elapsed = now_us.saturating_sub(entry.first_slice_rx_us) >= NACK_DEBOUNCE_US;
            let data_slices = entry.data.len();
            // Count received data slices strictly above each index in one reverse pass (O(N)).
            let mut received_above = 0usize;
            let mut missing_rev = Vec::new();
            for idx in (0..data_slices).rev() {
                if entry.data[idx].is_some() {
                    received_above += 1;
                    continue;
                }
                let is_interior = entry.saw_any_data && (idx as u16) < entry.highest_data_idx_seen;
                let eligible = if is_interior {
                    received_above >= NACK_INTERIOR_REORDER_SLICES
                        || silence_elapsed
                        || first_elapsed
                } else {
                    silence_elapsed
                };
                if eligible {
                    missing_rev.push(idx as u16);
                }
            }
            if missing_rev.is_empty() {
                continue;
            }
            missing_rev.reverse();
            missing_rev.truncate(SNK1_MAX_INDICES);
            if entry.nacks_sent == 0 {
                let budget = 2u64
                    .saturating_mul(rtt_us)
                    .saturating_add(3_000)
                    .min(NACK_MAX_DEADLINE_US);
                entry.nack_deadline_us = now_us.saturating_add(budget);
            }
            entry.nacks_sent = entry.nacks_sent.saturating_add(1);
            entry.last_nack_us = now_us;
            out.push(SliceNackRequest {
                frame_id: entry.header.frame_id,
                stream_gen,
                indices: missing_rev,
            });
        }
        out
    }

    pub fn stats(&self) -> ReassemblerStats {
        self.stats
    }

    /// Drain all frame-exact drop records accumulated since the previous call.
    pub fn drain_drops(&mut self) -> Vec<ReassemblerDrop> {
        std::mem::take(&mut self.pending_drops)
    }

    pub fn last_completed_frame(&self) -> Option<u32> {
        self.last_completed_frame
    }

    /// True whenever an incomplete frame was evicted, a frame-ID gap occurred without a
    /// keyframe, or the decoder reported a reference error. Cleared when a keyframe completes.
    pub fn needs_keyframe(&self) -> bool {
        self.needs_keyframe
    }

    /// Latch `needs_keyframe` when downstream hardware decode fails on a corrupted reference.
    pub fn mark_decode_error(&mut self) {
        self.abort_gdr_wave_to_idr();
    }

    /// Finalize a completed frame `frame_id` currently in `self.in_flight`, evicting any older
    /// incomplete frames and updating `last_completed_frame` / `needs_keyframe`.
    fn finalize_completed_frame(
        &mut self,
        frame_id: u32,
        now_us: u64,
    ) -> Result<Option<EncodedFrame>, MediaError> {
        let _ = self.poll_gdr_timeout_at(now_us);
        let finished = self.in_flight.remove(&frame_id).expect("entry exists");
        let is_gdr_recovery = (finished.header.flags & FLAG_GDR_RECOVERY) != 0;
        let is_gdr_wave_start = (finished.header.flags & FLAG_GDR_WAVE_START) != 0;
        let assembled = finished.assemble()?;
        self.stats.frames_completed += 1;
        if finished.fec_recovered {
            self.stats.frames_fec_recovered += 1;
        }

        // Detect entire-frame gaps (e.g., all slices of an intervening P-frame lost).
        let prev_completed = self.last_completed_frame;
        let prev_floor = self.accounted_through();
        let had_gap = prev_completed.is_some_and(|prev| frame_id > prev.saturating_add(1));

        // Evict any older frames so decoder latency never snowballs. A complete P-frame that was
        // only waiting in reorder grace when a newer recovery IDR superseded it is classified as
        // `SuppressedAwaitingKeyframe` (not `IncompleteEvicted`) so VACK does not inflate wire
        // loss by double-counting it alongside the actually missing older frame.
        let stale_ids: Vec<u32> = self
            .in_flight
            .keys()
            .copied()
            .filter(|&id| id < frame_id)
            .collect();
        let mut had_incomplete_evictions = false;
        for &stale in &stale_ids {
            if let Some(entry) = self.in_flight.remove(&stale) {
                if entry.is_complete() {
                    self.stats.frames_suppressed_awaiting_keyframe += 1;
                    self.pending_drops.push(ReassemblerDrop {
                        frame_id: stale,
                        reason: ReassemblerDropReason::SuppressedAwaitingKeyframe,
                    });
                } else {
                    had_incomplete_evictions = true;
                    self.stats.frames_dropped_incomplete += 1;
                    self.pending_drops.push(ReassemblerDrop {
                        frame_id: stale,
                        reason: ReassemblerDropReason::IncompleteEvicted,
                    });
                }
            }
        }

        // Record any completely missing frame IDs (zero slices received) between
        // `prev_floor` and `frame_id` that were not already accounted for as stale or evicted.
        if let Some(prev) = prev_floor
            && frame_id > prev.saturating_add(1)
        {
            let span = (frame_id - prev - 1).min(64);
            for offset in 1..=span {
                let missing_id = prev.saturating_add(offset);
                if !stale_ids.contains(&missing_id) {
                    self.stats.frames_lost_whole += 1;
                    self.pending_drops.push(ReassemblerDrop {
                        frame_id: missing_id,
                        reason: ReassemblerDropReason::WholeFrameLost,
                    });
                }
            }
        }

        self.last_completed_frame = Some(frame_id);
        let loss_event = had_gap || had_incomplete_evictions;

        if assembled.is_keyframe {
            self.needs_keyframe = false;
            self.clear_gdr_recovery_state();
            Ok(Some(assembled))
        } else if self.gdr_enabled && !self.gdr_fallback_to_idr {
            if is_gdr_recovery {
                if self.gdr_wave_active {
                    let is_contiguous = !loss_event
                        && self
                            .gdr_wave_last_frame_id
                            .is_some_and(|prev| frame_id == prev.wrapping_add(1));
                    if !is_contiguous {
                        // Missing frame or eviction mid-wave: abort immediately and latch IDR.
                        self.abort_gdr_wave_to_idr();
                        self.stats.frames_suppressed_awaiting_keyframe += 1;
                        self.pending_drops.push(ReassemblerDrop {
                            frame_id,
                            reason: ReassemblerDropReason::SuppressedAwaitingKeyframe,
                        });
                        Ok(None)
                    } else if is_gdr_wave_start {
                        // Encoder restarted the GDR wave from block 0 while a wave was active:
                        // restart the contiguous window so a full new wave must arrive before
                        // clearing `needs_keyframe`.
                        self.gdr_wave_started_us = Some(now_us);
                        self.gdr_wave_last_frame_id = Some(frame_id);
                        self.gdr_wave_contiguous_count = 1;
                        self.stats.frames_gdr_recovery_admitted += 1;
                        if self.gdr_wave_contiguous_count >= self.gdr_wave_expected_frames {
                            self.needs_keyframe = false;
                            self.clear_gdr_recovery_state();
                        } else {
                            self.needs_keyframe = true;
                        }
                        Ok(Some(assembled))
                    } else {
                        self.gdr_wave_last_frame_id = Some(frame_id);
                        self.gdr_wave_contiguous_count =
                            self.gdr_wave_contiguous_count.saturating_add(1);
                        self.stats.frames_gdr_recovery_admitted += 1;
                        // Keep `needs_keyframe = true` until an uninterrupted contiguous wave
                        // reaches `gdr_wave_expected_frames`. Once reached, clear all wave fields.
                        if self.gdr_wave_contiguous_count >= self.gdr_wave_expected_frames {
                            self.needs_keyframe = false;
                            self.clear_gdr_recovery_state();
                        } else {
                            self.needs_keyframe = true;
                        }
                        Ok(Some(assembled))
                    }
                } else if self.needs_keyframe || loss_event {
                    if is_gdr_wave_start && !had_incomplete_evictions {
                        self.gdr_wave_active = true;
                        self.gdr_wave_started_us = Some(now_us);
                        self.gdr_wave_last_frame_id = Some(frame_id);
                        self.gdr_wave_contiguous_count = 1;
                        self.stats.frames_gdr_recovery_admitted += 1;
                        if self.gdr_wave_contiguous_count >= self.gdr_wave_expected_frames {
                            self.needs_keyframe = false;
                            self.clear_gdr_recovery_state();
                        } else {
                            self.needs_keyframe = true;
                        }
                        Ok(Some(assembled))
                    } else {
                        // Mid-wave GDR frame without wave-start (or with an incomplete eviction
                        // during handoff): reject and latch full IDR recovery.
                        self.abort_gdr_wave_to_idr();
                        self.stats.frames_suppressed_awaiting_keyframe += 1;
                        self.pending_drops.push(ReassemblerDrop {
                            frame_id,
                            reason: ReassemblerDropReason::SuppressedAwaitingKeyframe,
                        });
                        Ok(None)
                    }
                } else {
                    Ok(Some(assembled))
                }
            } else if self.gdr_wave_active
                && !loss_event
                && self.gdr_wave_contiguous_count >= self.gdr_wave_expected_frames
            {
                // First clean non-GDR P-frame after an uninterrupted full GDR wave clears state.
                self.clear_gdr_recovery_state();
                self.needs_keyframe = false;
                Ok(Some(assembled))
            } else if self.gdr_wave_active {
                // Ordinary P-frame arrived before the GDR wave completed contiguously (or with a
                // loss event): abort wave and latch full IDR recovery.
                self.abort_gdr_wave_to_idr();
                self.stats.frames_suppressed_awaiting_keyframe += 1;
                self.pending_drops.push(ReassemblerDrop {
                    frame_id,
                    reason: ReassemblerDropReason::SuppressedAwaitingKeyframe,
                });
                Ok(None)
            } else if self.needs_keyframe || loss_event {
                // Ordinary P-frame arrived on an initial loss before the host started a GDR wave:
                // suppress it and keep `needs_keyframe = true`, while still allowing a subsequent
                // `FLAG_GDR_RECOVERY | FLAG_GDR_WAVE_START` frame to start recovery.
                self.needs_keyframe = true;
                self.stats.frames_suppressed_awaiting_keyframe += 1;
                self.pending_drops.push(ReassemblerDrop {
                    frame_id,
                    reason: ReassemblerDropReason::SuppressedAwaitingKeyframe,
                });
                Ok(None)
            } else {
                Ok(Some(assembled))
            }
        } else if self.needs_keyframe || loss_event {
            // Legacy IDR-gated recovery (or post-timeout GDR fallback): suppress dependent
            // P-frames until a fresh keyframe arrives.
            self.needs_keyframe = true;
            self.stats.frames_suppressed_awaiting_keyframe += 1;
            self.pending_drops.push(ReassemblerDrop {
                frame_id,
                reason: ReassemblerDropReason::SuppressedAwaitingKeyframe,
            });
            Ok(None)
        } else {
            Ok(Some(assembled))
        }
    }

    /// Emit the next ready frame from `self.in_flight` at timestamp `now_us`, honoring
    /// `reorder_grace_us` for older FEC-recoverable frames and in-flight keyframes.
    fn try_emit_ready(&mut self, now_us: u64) -> Result<Option<EncodedFrame>, MediaError> {
        let _ = self.poll_gdr_timeout_at(now_us);
        loop {
            // A completed keyframe resets the reference chain and never waits for older P-frames.
            if let Some(&kf_id) = self
                .in_flight
                .iter()
                .rev()
                .find(|(_, f)| f.is_complete() && (f.header.flags & FLAG_KEYFRAME) != 0)
                .map(|(id, _)| id)
            {
                return self.finalize_completed_frame(kf_id, now_us);
            }

            let Some(&ready_id) = self
                .in_flight
                .iter()
                .find(|(_, f)| f.is_complete())
                .map(|(id, _)| id)
            else {
                // Bound in-flight memory by evicting oldest frames if buffer exceeds limit.
                while self.in_flight.len() > self.max_in_flight {
                    if let Some((&oldest, _)) = self.in_flight.iter().next() {
                        self.evict_oldest_incomplete(oldest);
                    }
                }
                return Ok(None);
            };

            let ready_completed_at = self
                .in_flight
                .get(&ready_id)
                .and_then(|f| f.completed_at_us)
                .unwrap_or(now_us);
            if self
                .defer_deadline_for_ready(ready_id, ready_completed_at)
                .is_some_and(|dl| now_us < dl)
            {
                // Still bound in-flight memory if many frames pile up while deferring.
                if self.in_flight.len() > self.max_in_flight {
                    if let Some((&oldest, _)) = self.in_flight.iter().next()
                        && oldest < ready_id
                    {
                        self.evict_oldest_incomplete(oldest);
                        continue;
                    }
                    // Only `ready_id` and newer frames are in flight (`has_single_gap`), so
                    // fall through and finalize `ready_id` cleanly instead of evicting it.
                } else {
                    return Ok(None);
                }
            }

            if let Some(frame) = self.finalize_completed_frame(ready_id, now_us)? {
                return Ok(Some(frame));
            }
        }
    }

    /// Returns `true` when at least one partial (incomplete) frame is buffered in flight.
    #[must_use]
    pub fn has_incomplete_frames(&self) -> bool {
        self.in_flight.values().any(|f| !f.is_complete())
    }

    /// Poll for any buffered completed frame that is now unblocked (after an older frame
    /// completed or after `reorder_grace_us` elapsed) using an explicit monotonic timestamp.
    pub fn poll_ready_at(&mut self, now_us: u64) -> Result<Option<EncodedFrame>, MediaError> {
        self.try_emit_ready(now_us)
    }

    /// Poll for any buffered completed frame that is now unblocked using the monotonic clock.
    pub fn poll_ready(&mut self) -> Result<Option<EncodedFrame>, MediaError> {
        self.poll_ready_at(crate::now_monotonic_us())
    }

    /// Zero-copy [`Bytes`] datagram ingress (avoids per-slice `to_vec()` heap copies).
    pub fn push_datagram_bytes(
        &mut self,
        datagram: Bytes,
    ) -> Result<Option<EncodedFrame>, MediaError> {
        self.push_datagram_bytes_at(datagram, crate::now_monotonic_us())
    }

    /// Zero-copy [`Bytes`] datagram ingress with an explicit monotonic timestamp (microseconds),
    /// enabling deterministic reorder-grace testing.
    pub fn push_datagram_bytes_at(
        &mut self,
        datagram: Bytes,
        now_us: u64,
    ) -> Result<Option<EncodedFrame>, MediaError> {
        let Some(hdr) = VideoSliceHeader::decode(&datagram) else {
            return Ok(None);
        };
        let total_slices = u32::from(hdr.data_slices) + u32::from(hdr.fec_slices);
        if hdr.data_slices == 0
            || total_slices > MAX_SLICES_PER_FRAME
            || hdr.frame_byte_len == 0
            || hdr.frame_byte_len > MAX_FRAME_BYTES
            || u32::from(hdr.slice_idx) >= total_slices
        {
            return Ok(None);
        }
        if let Some(floor) = self.accounted_through()
            && hdr.frame_id <= floor
        {
            return self.try_emit_ready(now_us);
        }

        let payload = datagram.slice(VIDEO_SLICE_HDR_LEN..);
        self.stats.slices_received += 1;
        if hdr.is_parity() {
            self.stats.parity_slices_received += 1;
        }

        // Infer uniform slot length ONLY from a guaranteed full-size slice:
        // - single-slice frame -> exact `frame_byte_len`
        // - any non-final data slice (`slice_idx < data_slices - 1`)
        // - for strided FEC (`FLAG_FEC_STRIDED`): when `data_slices > fec_slices`, every parity
        //   group contains at least one full-width slice `< data_slices - 1`; when
        //   `data_slices == fec_slices`, every group except the last (`p_idx + 1 < fec_slices`)
        //   is full-width.
        // - for contiguous FEC: any non-final parity group, or the only parity group of a
        //   multi-slice frame (includes slice 0).
        let is_strided = (hdr.flags & FLAG_FEC_STRIDED) != 0;
        let inferred_slot_len = if hdr.data_slices == 1 {
            hdr.frame_byte_len as usize
        } else if !hdr.is_parity() && hdr.slice_idx < hdr.data_slices - 1 {
            payload.len()
        } else if hdr.is_parity() {
            let p_idx = hdr.slice_idx - hdr.data_slices;
            if is_strided {
                if hdr.data_slices > hdr.fec_slices || p_idx + 1 < hdr.fec_slices {
                    payload.len()
                } else {
                    0
                }
            } else if hdr.fec_slices == 1 || p_idx + 1 < hdr.fec_slices {
                payload.len()
            } else {
                0
            }
        } else {
            0
        };

        let entry = self
            .in_flight
            .entry(hdr.frame_id)
            .or_insert_with(|| InFlightFrame::new(hdr, inferred_slot_len, now_us));

        // Require frame-wide header invariants to match the first accepted slice before indexing.
        if entry.header.data_slices != hdr.data_slices
            || entry.header.fec_slices != hdr.fec_slices
            || entry.header.frame_byte_len != hdr.frame_byte_len
            || entry.header.flags != hdr.flags
            || entry.header.width != hdr.width
            || entry.header.height != hdr.height
        {
            return Ok(None);
        }

        if inferred_slot_len > entry.slot_len {
            entry.slot_len = inferred_slot_len;
        }

        if hdr.is_parity() {
            let p_idx = (hdr.slice_idx - hdr.data_slices) as usize;
            if entry.parity[p_idx].is_some() {
                self.stats.duplicate_slices += 1;
            } else {
                entry.parity[p_idx] = Some(payload);
                entry.received_parity += 1;
                entry.last_slice_rx_us = now_us;
            }
        } else {
            let d_idx = hdr.slice_idx as usize;
            if entry.data[d_idx].is_some() {
                self.stats.duplicate_slices += 1;
            } else {
                entry.data[d_idx] = Some(payload);
                entry.received_data += 1;
                entry.last_slice_rx_us = now_us;
                if !entry.saw_any_data || (d_idx as u16) > entry.highest_data_idx_seen {
                    entry.saw_any_data = true;
                    entry.highest_data_idx_seen = d_idx as u16;
                }
            }
        }

        if entry.received_data < hdr.data_slices as usize {
            entry.try_fec_recover();
        }
        if entry.is_complete() && entry.completed_at_us.is_none() {
            entry.completed_at_us = Some(now_us);
        }

        self.try_emit_ready(now_us)
    }

    /// Feed a raw QUIC datagram slice. Returns `Ok(Some(EncodedFrame))` the moment
    /// a frame completes (either directly or via 0ms XOR FEC recovery).
    pub fn push_datagram(&mut self, datagram: &[u8]) -> Result<Option<EncodedFrame>, MediaError> {
        self.push_datagram_bytes(Bytes::copy_from_slice(datagram))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{HevcParamSets, VideoCodec};
    use plugged_in_protocol::CURSOR_SCALE_2X_Q8;

    fn sample_frame(frame_id: u32, payload_len: usize, keyframe: bool) -> EncodedFrame {
        let payload: Vec<u8> = (0..payload_len)
            .map(|i| ((i.wrapping_mul(31) ^ (frame_id as usize)) & 0xFF) as u8)
            .collect();
        EncodedFrame {
            frame_id,
            capture_seq: 0,
            capture_ts_us: 123_456 + frame_id as u64 * 8333,
            source_pts_us: 0,
            encode_done_us: 124_000,
            last_injected_input_seq: 0,
            send_ts_us: 0,
            first_slice_rx_us: 0,
            fec_recovered: false,
            width: 1920,
            height: 1080,
            codec: VideoCodec::Hevc,
            is_keyframe: keyframe,
            param_sets: if keyframe {
                Some(HevcParamSets {
                    vps: vec![0x40, 0x01, 0x0c, 0x01],
                    sps: vec![0x42, 0x01, 0x01, 0x01, 0x60],
                    pps: vec![0x44, 0x01, 0xc1, 0x72],
                })
            } else {
                None
            },
            hvcc_payload: payload,
        }
    }

    #[test]
    fn roundtrip_and_fec_recovery_on_dropped_slice() {
        let frame = sample_frame(7, 14_321, true);
        let slices = slice_encoded_frame(
            &frame,
            1200,
            SliceConfig {
                fec_group_size: 4,
                ..SliceConfig::default()
            },
        );
        // Verify MTU clamp holds for every slice.
        assert!(slices.iter().all(|s| s.len() <= 1200 - 16));

        // Drop one data slice in group 0 (slice_idx 2) and one in group 1 (slice_idx 5) —
        // both should recover cleanly in 0 ms via XOR parity!
        let mut reasm = FrameReassembler::default();
        let mut out = None;
        for s in &slices {
            let hdr = VideoSliceHeader::decode(s).unwrap();
            if hdr.slice_idx == 2 || hdr.slice_idx == 5 {
                continue;
            }
            if let Some(f) = reasm.push_datagram(s).unwrap() {
                out = Some(f);
            }
        }
        let recovered = out.expect("FEC must recover single drop per group");
        assert_eq!(recovered.frame_id, frame.frame_id);
        assert_eq!(recovered.hvcc_payload, frame.hvcc_payload);
        assert_eq!(recovered.param_sets, frame.param_sets);
        assert_eq!(reasm.stats().frames_fec_recovered, 1);
    }

    #[test]
    fn wan_parity_preserves_reference_chain_after_one_lost_datagram() {
        // Include the single-packet P frames seen on a remote desktop, two-packet
        // frames with a short tail, and a final parity group with just one slice.
        for size in [758, 1500, 18_600] {
            for group in [8, 16] {
                let config = SliceConfig {
                    fec_group_size: group,
                    ..SliceConfig::default()
                };
                let frame = sample_frame(2, size, false);
                let packets = slice_encoded_frame(&frame, 1200, config);
                for lost in 0..packets.len() {
                    for reverse in [false, true] {
                        let mut rx = FrameReassembler::default();
                        let anchor = slice_encoded_frame(&sample_frame(1, 200, true), 1200, config);
                        assert!(rx.push_datagram(&anchor[0]).unwrap().is_some());
                        let mut output = None;
                        for i in 0..packets.len() {
                            let index = if reverse { packets.len() - 1 - i } else { i };
                            if index != lost
                                && let Some(decoded) = rx.push_datagram(&packets[index]).unwrap()
                            {
                                assert!(output.replace(decoded).is_none());
                            }
                        }
                        let recovered = output.unwrap_or_else(|| {
                            panic!("size={size}, group={group}, lost={lost}, reverse={reverse}")
                        });
                        assert_eq!(recovered.hvcc_payload, frame.hvcc_payload);
                        let next = slice_encoded_frame(&sample_frame(3, 200, false), 1200, config);
                        assert_eq!(rx.push_datagram(&next[0]).unwrap().unwrap().frame_id, 3);
                        assert!(!rx.needs_keyframe());
                    }
                }
            }
        }
    }

    #[test]
    fn fec_recovers_short_tail_slice() {
        let frame = sample_frame(9, 5_100, false);
        let slices = slice_encoded_frame(
            &frame,
            1200,
            SliceConfig {
                fec_group_size: 8,
                ..SliceConfig::default()
            },
        );
        let data_slices = VideoSliceHeader::decode(&slices[0]).unwrap().data_slices;

        // Drop the very last (short) data slice!
        let mut reasm = FrameReassembler::default();
        let mut out = None;
        for s in &slices {
            let hdr = VideoSliceHeader::decode(s).unwrap();
            if hdr.slice_idx == data_slices - 1 {
                continue;
            }
            if let Some(f) = reasm.push_datagram(s).unwrap() {
                out = Some(f);
            }
        }
        let recovered = out.expect("FEC must recover short final data slice");
        assert_eq!(recovered.hvcc_payload, frame.hvcc_payload);
    }

    #[test]
    fn fec_recovers_non_multiple_group_size_11_over_8() {
        // 11 data slices with fec_group_size=8 => group 0 is 0..8, group 1 is 8..11.
        // Without exact group size in the wire header, `11.div_ceil(2) == 6` corrupts recovery!
        let frame = sample_frame(5, 11_490, false);
        let slices = slice_encoded_frame(
            &frame,
            1162,
            SliceConfig {
                fec_group_size: 8,
                ..SliceConfig::default()
            },
        );
        let hdr0 = VideoSliceHeader::decode(&slices[0]).unwrap();
        assert_eq!(hdr0.data_slices, 11);
        assert_eq!(hdr0.fec_slices, 2);

        // Drop slice 6 (in group 0: 0..8) and slice 9 (in group 1: 8..11).
        let mut reasm = FrameReassembler::default();
        let mut out = None;
        for s in &slices {
            let hdr = VideoSliceHeader::decode(s).unwrap();
            if hdr.slice_idx == 6 || hdr.slice_idx == 9 {
                continue;
            }
            if let Some(f) = reasm.push_datagram(s).unwrap() {
                out = Some(f);
            }
        }
        let recovered = out.expect("FEC must recover exact 11-slice / group-8 frame");
        assert_eq!(recovered.hvcc_payload, frame.hvcc_payload);
        assert_eq!(reasm.stats().frames_fec_recovered, 1);
    }

    #[test]
    fn reassembler_latches_keyframe_on_gap_and_clears_on_idr() {
        let mut reasm = FrameReassembler::default();
        // Frame 1 (keyframe) completes cleanly.
        let f1 = sample_frame(1, 2000, true);
        let mut out1 = None;
        for s in slice_encoded_frame(
            &f1,
            1200,
            SliceConfig {
                fec_group_size: 0,
                ..SliceConfig::default()
            },
        ) {
            if let Some(f) = reasm.push_datagram_bytes(s).unwrap() {
                out1 = Some(f);
            }
        }
        assert!(out1.is_some());
        assert!(!reasm.needs_keyframe());

        // Frame 2 lost entirely; Frame 3 (P-frame) arrives -> gap latches needs_keyframe
        // and suppresses dependent P-frame 3.
        let f3 = sample_frame(3, 2000, false);
        let mut out3 = None;
        for s in slice_encoded_frame(
            &f3,
            1200,
            SliceConfig {
                fec_group_size: 0,
                ..SliceConfig::default()
            },
        ) {
            if let Some(f) = reasm.push_datagram_bytes(s).unwrap() {
                out3 = Some(f);
            }
        }
        assert!(out3.is_none());
        assert!(reasm.needs_keyframe());

        // Frame 4 (recovery IDR) clears latch and emits frame.
        let f4 = sample_frame(4, 2000, true);
        let mut out4 = None;
        for s in slice_encoded_frame(
            &f4,
            1200,
            SliceConfig {
                fec_group_size: 0,
                ..SliceConfig::default()
            },
        ) {
            if let Some(f) = reasm.push_datagram_bytes(s).unwrap() {
                out4 = Some(f);
            }
        }
        assert_eq!(out4.expect("recovery IDR must emit").frame_id, 4);
        assert!(!reasm.needs_keyframe());
    }

    #[test]
    fn cursor_datagram_roundtrip_and_monotonic_filter() {
        let pkt = CursorDatagram::from_norm(2, 5, 10, 77, true, 0.25, 0.75);
        let raw = pkt.encode();
        let dec = CursorDatagram::decode(&raw).expect("valid PICR datagram");
        assert_eq!(dec, pkt);
        assert!((dec.norm_x() - 0.25).abs() < 0.001);
        assert!((dec.norm_y() - 0.75).abs() < 0.001);

        let mut filter = CursorDatagramFilter::default();
        assert!(filter.accept(dec));
        // Duplicate or older seq rejected.
        assert!(!filter.accept(dec));
        assert!(!filter.accept(CursorDatagram::from_norm(2, 5, 9, 77, true, 0.1, 0.1)));
        // Newer seq accepted.
        assert!(filter.accept(CursorDatagram::from_norm(2, 5, 11, 77, true, 0.5, 0.5)));
        // Newer stream_gen resets seq cleanly.
        assert!(filter.accept(CursorDatagram::from_norm(3, 5, 1, 77, false, 0.0, 0.0)));
        // Older stream_gen rejected.
        assert!(!filter.accept(CursorDatagram::from_norm(2, 5, 99, 77, true, 0.5, 0.5)));
        // Epoch advance within same stream_gen resets seq cleanly.
        assert!(filter.accept(CursorDatagram::from_norm(3, 6, 0, 77, true, 0.5, 0.5)));
    }

    fn meta_pkt(seq: u32) -> CursorDatagram {
        CursorDatagram::from_metadata(
            4,
            2,
            seq,
            CursorShape::IBeam,
            CursorShape::IBeam.as_shape_id(),
            true,
            CursorOwner::PicrOverlay,
            0.4,
            0.6,
            4.0,
            9.0,
            2.0,
        )
    }

    #[test]
    fn cursor_datagram_v2_round_trip_full_metadata() {
        let pkt = CursorDatagram::from_metadata(
            7,
            3,
            0xFFFF_FFF0,
            CursorShape::Custom,
            0x1_0001,
            true,
            CursorOwner::PicrOverlay,
            0.125,
            0.875,
            -2.5,
            11.0625,
            1.5,
        );
        let raw: [u8; CURSOR_DATAGRAM_LEN] = pkt.encode();
        assert_eq!(raw.len(), 36);
        assert_eq!(&raw[0..4], b"PICR");
        let flags = u16::from_le_bytes([raw[20], raw[21]]);
        assert_eq!(flags, CURSOR_FLAG_VISIBLE | CURSOR_FLAG_EXTENDED_META);
        assert_eq!(u16::from_le_bytes([raw[26], raw[27]]), 0xFFFF);
        assert_eq!(u16::from_le_bytes([raw[28], raw[29]]), 384);
        assert_eq!(
            u16::from_le_bytes([raw[34], raw[35]]),
            0,
            "reserved stays zero"
        );

        let dec = CursorDatagram::decode(&raw).expect("v2 decode");
        assert_eq!(dec, pkt);
        assert_eq!(dec.shape, CursorShape::Custom);
        assert_eq!(dec.shape_id, 0x1_0001);
        assert!((dec.scale_factor() - 1.5).abs() < 1e-6);
        assert!((dec.hotspot_x() + 2.5).abs() < 1e-6);
        assert!((dec.hotspot_y() - 11.0625).abs() < 1e-6);
        let (px, py) = dec.hotspot_physical_px();
        assert!((px + 3.75).abs() < 1e-5 && (py - 16.593_75).abs() < 1e-5);

        // Every built-in shape survives the wire, at 1x and 2x Retina.
        for code in 0u16..=15 {
            let shape = CursorShape::from_u16(code);
            for scale in [1.0f32, 2.0] {
                let p = CursorDatagram::from_metadata(
                    1,
                    1,
                    u32::from(code),
                    shape,
                    shape.as_shape_id(),
                    true,
                    CursorOwner::PicrOverlay,
                    0.5,
                    0.5,
                    shape.default_hotspot_logical().0,
                    shape.default_hotspot_logical().1,
                    scale,
                );
                let d = CursorDatagram::decode(&p.encode()).unwrap();
                assert_eq!(d, p);
                assert_eq!(
                    d.scale_factor_q8,
                    if scale == 1.0 {
                        CURSOR_SCALE_1X_Q8
                    } else {
                        CURSOR_SCALE_2X_Q8
                    }
                );
            }
        }

        // Custom shape_id 77 preserved through from_norm.
        let p = CursorDatagram::from_norm(1, 1, 1, 77, true, 0.5, 0.5);
        let d = CursorDatagram::decode(&p.encode()).unwrap();
        assert_eq!((d.shape, d.shape_id), (CursorShape::Custom, 77));
    }

    #[test]
    fn cursor_datagram_from_norm_and_default() {
        let d = CursorDatagram::default();
        assert_eq!(d.shape, CursorShape::Arrow);
        assert_eq!(d.shape_id, 1);
        assert_eq!(d.owner, CursorOwner::PicrOverlay);
        assert_eq!(d.scale_factor_q8, CURSOR_SCALE_1X_Q8);
        assert!(!d.visible);
        assert_eq!(
            (d.norm_x_u16, d.norm_y_u16, d.hotspot_x_q4, d.hotspot_y_q4),
            (0, 0, 0, 0)
        );

        let p = CursorDatagram::from_norm(1, 1, 1, 2, true, 0.5, 0.5);
        assert_eq!(p.shape, CursorShape::IBeam);
        assert_eq!((p.hotspot_x(), p.hotspot_y()), (4.0, 9.0));
        assert_eq!(p.scale_factor(), 1.0);
        assert_eq!(p.owner, CursorOwner::PicrOverlay);
        // Non-finite positions clamp to 0 instead of producing garbage.
        let p = CursorDatagram::from_norm(1, 1, 1, 1, true, f32::NAN, 2.0);
        assert_eq!((p.norm_x_u16, p.norm_y_u16), (0, u16::MAX));
    }

    #[test]
    fn cursor_datagram_legacy_v1_backwards_compatible() {
        let pkt = CursorDatagram::from_norm(2, 5, 10, 3, true, 0.25, 0.75);
        let legacy: [u8; CURSOR_DATAGRAM_LEGACY_LEN] = pkt.encode_legacy();
        assert_eq!(legacy.len(), 28);
        assert_eq!(
            u16::from_le_bytes([legacy[20], legacy[21]]),
            CURSOR_FLAG_VISIBLE
        );
        assert_eq!(&legacy[26..28], &[0, 0]);
        // Legacy encode matches the v2 prefix except for flags.
        let v2 = pkt.encode();
        assert_eq!(legacy[..20], v2[..20]);
        assert_eq!(legacy[22..26], v2[22..26]);

        let dec = CursorDatagram::decode(&legacy).expect("legacy decode");
        assert_eq!(dec, pkt);
        assert_eq!(dec.shape, CursorShape::PointingHand);
        assert_eq!((dec.hotspot_x(), dec.hotspot_y()), (5.0, 1.0));
        assert_eq!(dec.scale_factor_q8, CURSOR_SCALE_1X_Q8);
        assert_eq!(dec.owner, CursorOwner::PicrOverlay);

        // Hand-built v1 bytes (as an older host would send) with custom shape id 77.
        let mut raw = [0u8; 28];
        raw[0..4].copy_from_slice(b"PICR");
        raw[4..8].copy_from_slice(&9u32.to_le_bytes());
        raw[8..12].copy_from_slice(&1u32.to_le_bytes());
        raw[12..16].copy_from_slice(&42u32.to_le_bytes());
        raw[16..20].copy_from_slice(&77u32.to_le_bytes());
        raw[20..22].copy_from_slice(&CURSOR_FLAG_VISIBLE.to_le_bytes());
        raw[22..24].copy_from_slice(&32768u16.to_le_bytes());
        raw[24..26].copy_from_slice(&65535u16.to_le_bytes());
        let d = CursorDatagram::decode(&raw).unwrap();
        assert_eq!((d.stream_gen, d.epoch, d.seq, d.shape_id), (9, 1, 42, 77));
        assert!(d.visible);
        assert_eq!(d.shape, CursorShape::Custom);
        assert_eq!((d.norm_x_u16, d.norm_y_u16), (32768, 65535));

        // Legacy encode of a metadata-rich packet drops metadata but keeps position.
        let rich = meta_pkt(1);
        let d = CursorDatagram::decode(&rich.encode_legacy()).unwrap();
        assert_eq!(
            (d.norm_x_u16, d.norm_y_u16),
            (rich.norm_x_u16, rich.norm_y_u16)
        );
        assert_eq!(d.scale_factor_q8, CURSOR_SCALE_1X_Q8);
    }

    #[test]
    fn cursor_datagram_rejects_malformed() {
        let v2 = meta_pkt(1).encode();
        for len in [0usize, 3, 4, 27, 29, 35, 37] {
            let mut buf = [0u8; 40];
            buf[..v2.len().min(40)].copy_from_slice(&v2);
            assert!(CursorDatagram::decode(&buf[..len]).is_none(), "len {len}");
        }
        assert!(CursorDatagram::decode(&[0u8; 40]).is_none());
        let mut bad = v2;
        bad[0] = b'X';
        assert!(CursorDatagram::decode(&bad).is_none());
        let mut bad_legacy = meta_pkt(1).encode_legacy();
        bad_legacy[3] = b'D';
        assert!(CursorDatagram::decode(&bad_legacy).is_none());
        // A PIVD video slice header must never decode as a cursor datagram.
        let mut pivd = [0u8; CURSOR_DATAGRAM_LEN];
        pivd[..4].copy_from_slice(&VIDEO_SLICE_MAGIC);
        assert!(CursorDatagram::decode(&pivd).is_none());

        // v2 scale 0 on the wire decodes as 1x.
        let mut zero_scale = v2;
        zero_scale[28..30].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(
            CursorDatagram::decode(&zero_scale).unwrap().scale_factor_q8,
            CURSOR_SCALE_1X_Q8
        );
        // Unknown shape_kind decodes as Custom.
        let mut unknown = v2;
        unknown[26..28].copy_from_slice(&0x1234u16.to_le_bytes());
        assert_eq!(
            CursorDatagram::decode(&unknown).unwrap().shape,
            CursorShape::Custom
        );
    }

    #[test]
    fn cursor_datagram_single_owner_enforced() {
        // from_metadata with EmbeddedInVideo forces visible = false.
        let p = CursorDatagram::from_metadata(
            1,
            1,
            1,
            CursorShape::Arrow,
            1,
            true,
            CursorOwner::EmbeddedInVideo,
            0.5,
            0.5,
            0.0,
            0.0,
            1.0,
        );
        assert!(!p.visible);
        let raw = p.encode();
        let flags = u16::from_le_bytes([raw[20], raw[21]]);
        assert_eq!(flags & CURSOR_FLAG_VISIBLE, 0);
        assert_ne!(flags & CURSOR_FLAG_EMBEDDED_IN_VIDEO, 0);
        let d = CursorDatagram::decode(&raw).unwrap();
        assert_eq!(d.owner, CursorOwner::EmbeddedInVideo);
        assert!(!d.visible);

        // Even a hand-mutated struct cannot put visible + embedded on the wire.
        let mut forced = p;
        forced.visible = true;
        let d = CursorDatagram::decode(&forced.encode()).unwrap();
        assert!(!d.visible);
        assert!(
            !CursorDatagram::decode(&forced.encode_legacy())
                .unwrap()
                .visible
        );

        // A hostile/buggy sender setting both flags is still decoded as hidden.
        let mut raw = forced.encode();
        raw[20..22].copy_from_slice(
            &(CURSOR_FLAG_VISIBLE | CURSOR_FLAG_EXTENDED_META | CURSOR_FLAG_EMBEDDED_IN_VIDEO)
                .to_le_bytes(),
        );
        let d = CursorDatagram::decode(&raw).unwrap();
        assert!(!d.visible);
        assert!(d.owner.enforces_single_owner(true, d.visible));

        let e = CursorDatagram::embedded_in_video(3, 4, 5);
        assert_eq!((e.stream_gen, e.epoch, e.seq), (3, 4, 5));
        assert!(!e.visible);
        assert_eq!(e.owner, CursorOwner::EmbeddedInVideo);
        assert_eq!(e.shape, CursorShape::Hidden);
        assert_eq!(e.shape_id, 0);
        assert_eq!(e.scale_factor_q8, CURSOR_SCALE_1X_Q8);
        assert_eq!(CursorDatagram::decode(&e.encode()).unwrap(), e);
    }

    #[test]
    fn cursor_datagram_from_sample_mapped_display() {
        use plugged_in_protocol::{CapturedDisplayGeometry, map_cursor_to_display};
        let geom = CapturedDisplayGeometry {
            origin_x: -1440.0,
            origin_y: -200.0,
            logical_width: 1440.0,
            logical_height: 900.0,
            backing_scale: 2.0,
            rotation_deg: 0,
            capture_is_upright: true,
        };
        let sample = map_cursor_to_display(
            -720.0,
            250.0,
            true,
            CursorShape::PointingHand,
            3,
            (5.0, 1.0),
            (16.0, 16.0),
            &geom,
        );
        let p = CursorDatagram::from_sample(1, 2, 3, &sample);
        assert!(p.visible);
        assert_eq!(p.shape, CursorShape::PointingHand);
        assert_eq!(p.scale_factor_q8, CURSOR_SCALE_2X_Q8);
        assert_eq!(p.hotspot_physical_px(), (10.0, 2.0));
        assert!((p.norm_x() - 0.5).abs() < 1e-4 && (p.norm_y() - 0.5).abs() < 1e-4);
        assert_eq!(CursorDatagram::decode(&p.encode()).unwrap(), p);

        let mut embedded = sample;
        embedded.owner = CursorOwner::EmbeddedInVideo;
        assert!(!CursorDatagram::from_sample(1, 2, 4, &embedded).visible);
    }

    #[test]
    fn cursor_hot_path_is_heap_free() {
        // `Copy` types cannot own heap allocations, and fixed-size array returns are
        // stack-only, so encode/decode/filter never touch the allocator.
        fn assert_copy<T: Copy>() {}
        assert_copy::<CursorDatagram>();
        assert_copy::<CursorDatagramFilter>();
        assert_copy::<[u8; CURSOR_DATAGRAM_LEN]>();
        assert!(!std::mem::needs_drop::<CursorDatagram>());
        assert!(!std::mem::needs_drop::<CursorDatagramFilter>());
        assert!(std::mem::size_of::<CursorDatagramFilter>() <= 64);
        let encode: fn(&CursorDatagram) -> [u8; CURSOR_DATAGRAM_LEN] = CursorDatagram::encode;
        let encode_legacy: fn(&CursorDatagram) -> [u8; CURSOR_DATAGRAM_LEGACY_LEN] =
            CursorDatagram::encode_legacy;
        let decode: fn(&[u8]) -> Option<CursorDatagram> = CursorDatagram::decode;
        let mut f = CursorDatagramFilter::default();
        let pkt = meta_pkt(1);
        assert!(decode(&encode(&pkt)).is_some());
        assert!(decode(&encode_legacy(&pkt)).is_some());
        assert!(f.should_emit(&pkt));
        assert!(f.accept_changed(pkt));
    }

    /// Every metadata mutation that must trigger an immediate emit while the cursor is
    /// stationary.
    type Transition = (&'static str, fn(&mut CursorDatagram));

    fn stationary_transitions() -> [Transition; 8] {
        [
            ("shape", |p| p.shape = CursorShape::PointingHand),
            ("shape_id", |p| p.shape_id = 0x1_0001),
            ("hotspot_x", |p| p.hotspot_x_q4 += 1),
            ("hotspot_y", |p| p.hotspot_y_q4 -= 1),
            ("visible", |p| p.visible = !p.visible),
            ("scale_factor_q8", |p| {
                p.scale_factor_q8 = CURSOR_SCALE_1X_Q8
            }),
            ("owner", |p| {
                p.owner = CursorOwner::EmbeddedInVideo;
                p.visible = false;
            }),
            ("position", |p| p.norm_x_u16 = p.norm_x_u16.wrapping_add(1)),
        ]
    }

    #[test]
    fn should_emit_fires_on_every_stationary_metadata_transition() {
        for (name, mutate) in stationary_transitions() {
            let mut f = CursorDatagramFilter::default();
            let base = meta_pkt(1);
            assert!(f.should_emit(&base), "{name}: first packet emits");
            // Identical stationary repeats are suppressed (seq is not state).
            assert!(!f.should_emit(&base), "{name}: identical repeat suppressed");
            assert!(
                !f.should_emit(&meta_pkt(2)),
                "{name}: newer seq alone suppressed"
            );

            let mut changed = meta_pkt(3);
            mutate(&mut changed);
            assert_eq!(changed.norm_y_u16, base.norm_y_u16);
            assert!(
                f.should_emit(&changed),
                "{name}: transition emits immediately"
            );
            assert!(
                !f.should_emit(&changed),
                "{name}: repeat after transition suppressed"
            );
            // Reverting is also a transition.
            assert!(f.should_emit(&meta_pkt(4)), "{name}: revert emits");
        }

        // stream_gen / epoch advance emits even when everything else is identical.
        let mut f = CursorDatagramFilter::default();
        let base = meta_pkt(1);
        assert!(f.should_emit(&base));
        let mut next_gen = base;
        next_gen.stream_gen += 1;
        assert!(f.should_emit(&next_gen));
        let mut ep = next_gen;
        ep.epoch += 1;
        assert!(f.should_emit(&ep));

        // reset() makes the next packet emit again.
        assert!(!f.should_emit(&ep));
        f.reset();
        assert!(f.should_emit(&ep));
    }

    #[test]
    fn accept_changed_combines_monotonic_and_state_change() {
        for (name, mutate) in stationary_transitions() {
            let mut f = CursorDatagramFilter::default();
            assert!(f.accept_changed(meta_pkt(10)), "{name}: first accepted");
            assert!(
                !f.accept_changed(meta_pkt(10)),
                "{name}: duplicate rejected"
            );
            assert!(
                !f.accept_changed(meta_pkt(11)),
                "{name}: newer no-op repeat ignored"
            );

            let mut changed = meta_pkt(12);
            mutate(&mut changed);
            assert!(
                f.accept_changed(changed),
                "{name}: stationary transition accepted"
            );

            // A stale reordered packet carrying a different state is still rejected.
            let mut stale = meta_pkt(9);
            stale.shape = CursorShape::Wait;
            assert!(!f.accept_changed(stale), "{name}: stale rejected");
            // The no-op seq 11 advanced last_seq, so reordered seq 11 is stale too.
            let mut reordered = meta_pkt(11);
            reordered.shape = CursorShape::Crosshair;
            assert!(!f.accept_changed(reordered), "{name}: reordered rejected");
        }

        let mut f = CursorDatagramFilter::default();
        let base = meta_pkt(100);
        assert!(f.accept_changed(base));
        // stream_gen advance accepted even with identical state and lower seq.
        let mut next_gen = base;
        next_gen.stream_gen += 1;
        next_gen.seq = 0;
        assert!(f.accept_changed(next_gen));
        // Epoch advance accepted.
        let mut ep = next_gen;
        ep.epoch += 1;
        assert!(f.accept_changed(ep));
        // Older generation rejected regardless of state.
        let mut old = meta_pkt(5000);
        old.shape = CursorShape::Wait;
        assert!(!f.accept_changed(old));
        // RFC 1982 wrap-around: seq u32::MAX -> 0 with a change is accepted.
        let mut f = CursorDatagramFilter::default();
        assert!(f.accept_changed(meta_pkt(u32::MAX)));
        let mut wrapped = meta_pkt(0);
        wrapped.visible = false;
        assert!(f.accept_changed(wrapped));
        f.reset();
        assert!(f.accept_changed(meta_pkt(0)));
    }

    #[test]
    fn accept_still_takes_newer_packets_without_movement() {
        let mut f = CursorDatagramFilter::default();
        assert!(f.accept(meta_pkt(1)));
        assert!(
            f.accept(meta_pkt(2)),
            "stationary newer seq accepted by plain accept()"
        );
        assert!(!f.accept(meta_pkt(2)));
        f.reset();
        assert!(f.accept(meta_pkt(1)));
    }

    #[test]
    fn reassembler_rejects_u16_overflow_inconsistent_headers_and_tail_parity_first() {
        let mut reasm = FrameReassembler::default();

        // 1. Hostile u16 overflow header (`data_slices = 0xFFFF, fec_slices = 1`) must not panic.
        let mut bad = [0u8; VIDEO_SLICE_HDR_LEN + 8];
        VideoSliceHeader {
            frame_id: 1,
            capture_ts_us: 1,
            slice_idx: 0,
            data_slices: u16::MAX,
            fec_slices: 1,
            flags: 0,
            frame_byte_len: 100,
            width: 1920,
            height: 1080,
        }
        .encode((&mut bad[..VIDEO_SLICE_HDR_LEN]).try_into().unwrap());
        assert!(reasm.push_datagram(&bad).unwrap().is_none());

        // 2. Tail-parity-first 17-slice / group-8 recovery (1-byte final slice) must NOT corrupt
        //    recovered slice 0!
        let frame = sample_frame(10, 18_425, true);
        let slices = slice_encoded_frame(
            &frame,
            1200,
            SliceConfig {
                fec_group_size: 8,
                ..SliceConfig::default()
            },
        );
        let last_parity = slices.last().unwrap().clone();
        // Deliver tail parity first, drop data slice 0, deliver remaining slices.
        assert!(reasm.push_datagram_bytes(last_parity).unwrap().is_none());
        let mut out = None;
        for s in &slices[..slices.len() - 1] {
            let h = VideoSliceHeader::decode(s).unwrap();
            if h.slice_idx == 0 {
                continue;
            }
            if let Some(f) = reasm.push_datagram_bytes(s.clone()).unwrap() {
                out = Some(f);
            }
        }
        let rec = out.expect("17-slice tail-parity-first must recover byte-exact");
        assert_eq!(rec.hvcc_payload, frame.hvcc_payload);
    }

    #[test]
    fn ext_meta_roundtrips_through_slicing_and_fec_recovery() {
        let mut frame = sample_frame(12, 8_192, true);
        frame.capture_seq = 987;
        frame.source_pts_us = 42_000_123;
        frame.last_injected_input_seq = 55_443;

        let slices = slice_encoded_frame(
            &frame,
            1200,
            SliceConfig {
                fec_group_size: 4,
                ..SliceConfig::default()
            },
        );
        let hdr0 = VideoSliceHeader::decode(&slices[0]).unwrap();
        assert_ne!(hdr0.flags & FLAG_HAS_EXT_META, 0);

        // Drop slice 0 (carrying the extended metadata prefix!) and recover via XOR parity.
        let mut reasm = FrameReassembler::default();
        let mut out = None;
        for s in &slices {
            let h = VideoSliceHeader::decode(s).unwrap();
            if h.slice_idx == 0 {
                continue;
            }
            if let Some(f) = reasm.push_datagram_bytes(s.clone()).unwrap() {
                out = Some(f);
            }
        }
        let rec = out.expect("FEC must recover slice 0 with extended metadata intact");
        assert_eq!(rec.capture_seq, 987);
        assert_eq!(rec.source_pts_us, 42_000_123);
        assert_eq!(rec.last_injected_input_seq, 55_443);
        assert_eq!(rec.param_sets, frame.param_sets);
        assert_eq!(rec.hvcc_payload, frame.hvcc_payload);
        assert_eq!(reasm.stats().frames_fec_recovered, 1);
    }

    fn frame_with_exact_slices(frame_id: u32, data_slices: usize, keyframe: bool) -> EncodedFrame {
        const MAX_DGRAM: usize = 1200;
        const MAX_PAYLOAD: usize = MAX_DGRAM - 16 - VIDEO_SLICE_HDR_LEN; // 1152
        // `sample_frame(..., true)` carries 19 bytes of VPS/SPS/PPS framing before `hvcc_payload`.
        let param_overhead = if keyframe { 19 } else { 0 };
        let tail_len = 373usize;
        let payload_len = (data_slices - 1) * MAX_PAYLOAD + tail_len - param_overhead;
        sample_frame(frame_id, payload_len, keyframe)
    }

    #[test]
    fn interleaved_parity_survives_every_two_packet_burst() {
        let cfg = SliceConfig {
            fec_group_size: 16,
            min_parity_groups: 2,
            interleave: true,
            ..SliceConfig::default()
        };
        let anchor_cfg = SliceConfig {
            fec_group_size: 0,
            ..SliceConfig::default()
        };
        for n in [2, 3, 4, 5, 8, 15, 16, 17, 28, 33, 207] {
            let frame = frame_with_exact_slices(2, n, false);
            let slices = slice_encoded_frame(&frame, 1200, cfg);
            let hdr0 = VideoSliceHeader::decode(&slices[0]).unwrap();
            assert_eq!(hdr0.data_slices as usize, n, "n={n}");

            let anchor = slice_encoded_frame(&sample_frame(1, 200, true), 1200, anchor_cfg);
            let next = slice_encoded_frame(&sample_frame(3, 200, false), 1200, anchor_cfg);
            let mut fec_recovery_hits = 0usize;

            for drop_pos in 0..slices.len().saturating_sub(1) {
                let h_a = VideoSliceHeader::decode(&slices[drop_pos]).unwrap();
                let h_b = VideoSliceHeader::decode(&slices[drop_pos + 1]).unwrap();
                let dropped_data = !h_a.is_parity() || !h_b.is_parity();

                for reverse in [false, true] {
                    let mut rx = FrameReassembler::default();
                    assert_eq!(rx.push_datagram(&anchor[0]).unwrap().unwrap().frame_id, 1);

                    let mut out = None;
                    for step in 0..slices.len() {
                        let idx = if reverse {
                            slices.len() - 1 - step
                        } else {
                            step
                        };
                        if idx == drop_pos || idx == drop_pos + 1 {
                            continue;
                        }
                        if let Some(decoded) = rx.push_datagram(&slices[idx]).unwrap() {
                            assert!(out.replace(decoded).is_none());
                        }
                    }

                    let recovered = out.unwrap_or_else(|| {
                        panic!(
                            "n={n}, drop_pair=({drop_pos}, {}), reverse={reverse}",
                            drop_pos + 1
                        )
                    });
                    assert_eq!(recovered.frame_id, 2);
                    assert_eq!(recovered.hvcc_payload, frame.hvcc_payload);
                    if dropped_data {
                        assert_eq!(
                            rx.stats().frames_fec_recovered,
                            1,
                            "n={n}, drop_pair=({drop_pos}, {}), reverse={reverse}",
                            drop_pos + 1
                        );
                    } else if !reverse {
                        assert_eq!(
                            rx.stats().frames_fec_recovered,
                            0,
                            "n={n}, drop_pair=({drop_pos}, {}), reverse={reverse}",
                            drop_pos + 1
                        );
                    }
                    if dropped_data {
                        fec_recovery_hits += 1;
                    }

                    let next_out = rx.push_datagram(&next[0]).unwrap().unwrap();
                    assert_eq!(next_out.frame_id, 3);
                    assert!(!rx.needs_keyframe());
                }
            }
            assert!(fec_recovery_hits > 0, "n={n} must exercise FEC recovery");
        }
    }

    #[test]
    fn interleaved_idr_survives_bursts_up_to_k_minus_1() {
        let cfg = SliceConfig {
            fec_group_size: 16,
            min_parity_groups: 2,
            interleave: true,
            ..SliceConfig::default()
        };
        let frame = frame_with_exact_slices(1, 207, true);
        let slices = slice_encoded_frame(&frame, 1200, cfg);
        let hdr0 = VideoSliceHeader::decode(&slices[0]).unwrap();
        assert_eq!(hdr0.data_slices, 207);
        assert_eq!(hdr0.fec_slices, 13);

        let burst = usize::from(hdr0.fec_slices) - 1; // 12 consecutive dropped packets
        assert_eq!(burst, 12);

        for start in 0..=(slices.len() - burst) {
            let mut rx = FrameReassembler::default();
            let mut out = None;
            for (idx, s) in slices.iter().enumerate() {
                if (start..start + burst).contains(&idx) {
                    continue;
                }
                if let Some(decoded) = rx.push_datagram(s).unwrap() {
                    assert!(out.replace(decoded).is_none());
                }
            }
            let recovered = out.unwrap_or_else(|| {
                panic!("IDR burst start={start}, len={burst} failed to recover")
            });
            assert_eq!(recovered.frame_id, 1);
            assert!(recovered.is_keyframe);
            assert_eq!(recovered.param_sets, frame.param_sets);
            assert_eq!(recovered.hvcc_payload, frame.hvcc_payload);
            assert!(!rx.needs_keyframe());
        }
    }

    #[test]
    fn interleaved_output_is_legacy_decodable() {
        let cfg = SliceConfig {
            fec_group_size: 16,
            min_parity_groups: 2,
            interleave: true,
            ..SliceConfig::default()
        };
        for n in [2, 3, 11, 16, 17, 33, 207] {
            let frame = frame_with_exact_slices(7, n, n == 207);
            let slices = slice_encoded_frame(&frame, 1200, cfg);
            let hdr0 = VideoSliceHeader::decode(&slices[0]).unwrap();
            let eff_group = unpack_fec_group_flag(hdr0.flags);
            let fec = usize::from(hdr0.fec_slices);

            assert_eq!(usize::from(hdr0.data_slices), n);
            assert!(eff_group >= 1 && eff_group <= cfg.fec_group_size);
            assert_eq!(fec, n.div_ceil(eff_group));
            assert_eq!(slices.len(), n + fec);

            let mut data_payloads: Vec<Option<&[u8]>> = vec![None; n];
            let mut parity_payloads: Vec<Option<&[u8]>> = vec![None; fec];
            let mut seen = vec![false; n + fec];

            for s in &slices {
                let h = VideoSliceHeader::decode(s).unwrap();
                assert_eq!(h.data_slices, hdr0.data_slices);
                assert_eq!(h.fec_slices, hdr0.fec_slices);
                assert_eq!(h.flags, hdr0.flags);
                assert_eq!(unpack_fec_group_flag(h.flags), eff_group);
                assert_eq!(h.frame_byte_len, hdr0.frame_byte_len);
                assert_eq!(h.width, hdr0.width);
                assert_eq!(h.height, hdr0.height);

                let idx = usize::from(h.slice_idx);
                assert!(!seen[idx], "duplicate slice_idx {idx}");
                seen[idx] = true;
                let payload = &s[VIDEO_SLICE_HDR_LEN..];
                if h.is_parity() {
                    parity_payloads[idx - n] = Some(payload);
                } else {
                    data_payloads[idx] = Some(payload);
                }
            }
            assert!(seen.iter().all(|&s| s), "must cover exact 0..n+fec");

            // Verify every parity slice is the exact XOR of its contiguous block
            // `[g * eff_group .. min((g + 1) * eff_group, n))`.
            for (g, parity_opt) in parity_payloads.iter().enumerate() {
                let actual_parity = parity_opt.unwrap();
                let g_start = g * eff_group;
                let g_end = ((g + 1) * eff_group).min(n);
                let max_len = (g_start..g_end)
                    .map(|i| data_payloads[i].unwrap().len())
                    .max()
                    .unwrap();
                let mut expected = vec![0u8; max_len];
                for slot in &data_payloads[g_start..g_end] {
                    for (dst, &src) in expected.iter_mut().zip(slot.unwrap().iter()) {
                        *dst ^= src;
                    }
                }
                assert_eq!(actual_parity, expected.as_slice(), "n={n}, group={g}");
            }

            // Verify unmodified reassembler decodes identically in forward and reverse order.
            for reverse in [false, true] {
                let mut rx = FrameReassembler::default();
                let mut out = None;
                let iter: Box<dyn Iterator<Item = &Bytes>> = if reverse {
                    Box::new(slices.iter().rev())
                } else {
                    Box::new(slices.iter())
                };
                for s in iter {
                    if let Some(decoded) = rx.push_datagram_bytes(s.clone()).unwrap() {
                        assert!(out.replace(decoded).is_none());
                    }
                }
                let decoded = out.unwrap();
                assert_eq!(decoded.hvcc_payload, frame.hvcc_payload);
                assert_eq!(decoded.param_sets, frame.param_sets);
            }
        }
    }

    #[test]
    fn default_slice_config_is_byte_identical() {
        let def = SliceConfig::default();
        assert_eq!(def.fec_group_size, 8);
        assert_eq!(def.min_parity_groups, 1);
        assert!(!def.interleave);

        // 11 data slices over group 8 => contiguous [0..8, p0(11), 8..11, p1(12)] with group=8.
        let frame = sample_frame(5, 11_490, false);
        let slices = slice_encoded_frame(&frame, 1162, def);
        let idxs: Vec<u16> = slices
            .iter()
            .map(|s| VideoSliceHeader::decode(s).unwrap().slice_idx)
            .collect();
        assert_eq!(idxs, vec![0, 1, 2, 3, 4, 5, 6, 7, 11, 8, 9, 10, 12]);
        for s in &slices {
            let h = VideoSliceHeader::decode(s).unwrap();
            assert_eq!(unpack_fec_group_flag(h.flags), 8);
            assert_eq!(h.data_slices, 11);
            assert_eq!(h.fec_slices, 2);
        }

        // Disabled FEC produces zero parity regardless of `min_parity_groups` / `interleave`.
        let no_fec = slice_encoded_frame(
            &frame,
            1162,
            SliceConfig {
                fec_group_size: 0,
                min_parity_groups: 2,
                interleave: true,
                ..SliceConfig::default()
            },
        );
        let no_fec_idxs: Vec<u16> = no_fec
            .iter()
            .map(|s| VideoSliceHeader::decode(s).unwrap().slice_idx)
            .collect();
        assert_eq!(no_fec_idxs, (0..11u16).collect::<Vec<_>>());
        assert_eq!(
            unpack_fec_group_flag(VideoSliceHeader::decode(&no_fec[0]).unwrap().flags),
            0
        );
    }

    #[test]
    fn min_two_groups_costs_one_slice_only_when_small() {
        let interleaved = SliceConfig {
            fec_group_size: 16,
            min_parity_groups: 2,
            interleave: true,
            ..SliceConfig::default()
        };
        let disabled = SliceConfig {
            fec_group_size: 0,
            min_parity_groups: 2,
            interleave: true,
            ..SliceConfig::default()
        };

        // 1-slice frame still has 1 parity slice.
        let s1 = slice_encoded_frame(&frame_with_exact_slices(1, 1, false), 1200, interleaved);
        assert_eq!(VideoSliceHeader::decode(&s1[0]).unwrap().fec_slices, 1);

        // 2..=16 data slices: exactly 2 parity slices (1 extra over legacy 1).
        for n in 2..=16 {
            let slices =
                slice_encoded_frame(&frame_with_exact_slices(1, n, false), 1200, interleaved);
            let h = VideoSliceHeader::decode(&slices[0]).unwrap();
            assert_eq!(usize::from(h.data_slices), n);
            assert_eq!(h.fec_slices, 2, "n={n} should have exactly 2 parity groups");
        }

        // >= 17 data slices: exact `ceil(n / 16)` parity slices (zero extra overhead).
        for n in [17, 18, 31, 32, 33, 48, 49, 64, 100, 207] {
            let slices =
                slice_encoded_frame(&frame_with_exact_slices(1, n, false), 1200, interleaved);
            let h = VideoSliceHeader::decode(&slices[0]).unwrap();
            assert_eq!(usize::from(h.data_slices), n);
            assert_eq!(
                usize::from(h.fec_slices),
                n.div_ceil(16),
                "n={n} must match ceil(n/16)"
            );
        }

        // fec_group_size == 0 => 0 parity slices everywhere.
        for n in [1, 2, 16, 17, 207] {
            let slices = slice_encoded_frame(&frame_with_exact_slices(1, n, false), 1200, disabled);
            let h = VideoSliceHeader::decode(&slices[0]).unwrap();
            assert_eq!(h.fec_slices, 0, "n={n} with group=0 must have 0 parity");
        }
    }

    #[test]
    fn ge_burst_loss_frame_loss_regression() {
        fn xorshift64(state: &mut u64) -> u64 {
            let mut x = *state;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *state = x;
            x
        }

        fn rand_f64(state: &mut u64) -> f64 {
            ((xorshift64(state) >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
        }

        fn slice_groups(slices: &[Bytes]) -> (usize, Vec<usize>) {
            let h0 = VideoSliceHeader::decode(&slices[0]).unwrap();
            let eff_group = unpack_fec_group_flag(h0.flags).max(1);
            let data_slices = usize::from(h0.data_slices);
            let fec_slices = usize::from(h0.fec_slices);
            let groups = slices
                .iter()
                .map(|s| {
                    let h = VideoSliceHeader::decode(s).unwrap();
                    let idx = usize::from(h.slice_idx);
                    if idx >= data_slices {
                        idx - data_slices
                    } else {
                        idx / eff_group
                    }
                })
                .collect();
            (fec_slices, groups)
        }

        fn sim_ge_losses(slices: &[Bytes], trials: usize, seed: u64) -> usize {
            let (num_groups, groups) = slice_groups(slices);
            let mut rng = seed;
            let mut bad = false;
            let mut lost_frames = 0usize;
            let mut group_drops = vec![0usize; num_groups];

            for _ in 0..trials {
                group_drops.fill(0);
                for &g in &groups {
                    if bad {
                        if rand_f64(&mut rng) < 0.5 {
                            bad = false;
                        }
                    } else if rand_f64(&mut rng) < 0.00505 {
                        bad = true;
                    }
                    if bad {
                        group_drops[g] += 1;
                    }
                }
                if group_drops.iter().any(|&d| d >= 2) {
                    lost_frames += 1;
                }
            }
            lost_frames
        }

        let legacy = SliceConfig {
            fec_group_size: 16,
            min_parity_groups: 1,
            interleave: false,
            ..SliceConfig::default()
        };
        let interleaved = SliceConfig {
            fec_group_size: 16,
            min_parity_groups: 2,
            interleave: true,
            ..SliceConfig::default()
        };

        for n in [8, 16] {
            let frame = frame_with_exact_slices(1, n, false);
            let leg_slices = slice_encoded_frame(&frame, 1200, legacy);
            let int_slices = slice_encoded_frame(&frame, 1200, interleaved);
            let leg_losses = sim_ge_losses(&leg_slices, 10_000, 0xA11C_E5E5_0000_0001 + n as u64);
            let int_losses = sim_ge_losses(&int_slices, 10_000, 0xA11C_E5E5_0000_0001 + n as u64);
            assert!(leg_losses > 0, "n={n}: legacy must see GE burst losses");
            assert!(
                int_losses * 10 <= leg_losses * 6,
                "n={n}: interleaved losses ({int_losses}) must be <= 0.6x legacy ({leg_losses})"
            );
        }

        let idr = frame_with_exact_slices(1, 207, true);
        let leg_idr = slice_encoded_frame(&idr, 1200, legacy);
        let int_idr = slice_encoded_frame(&idr, 1200, interleaved);
        let leg_idr_losses = sim_ge_losses(&leg_idr, 2_000, 0xB00B_CAFE_2070_0001);
        let int_idr_losses = sim_ge_losses(&int_idr, 2_000, 0xB00B_CAFE_2070_0001);
        assert!(leg_idr_losses > 0);
        assert!(
            int_idr_losses * 100 <= leg_idr_losses * 35,
            "n=207: interleaved losses ({int_idr_losses}) must be <= 0.35x legacy ({leg_idr_losses})"
        );

        // Exact-2-burst dropper verified end-to-end through FrameReassembler: 0 losses for n >= 2.
        for n in [2, 3, 8, 16, 17, 207] {
            let frame = frame_with_exact_slices(1, n, n == 207);
            let int_slices = slice_encoded_frame(&frame, 1200, interleaved);
            let mut rng = 0x5EED_2222_0000_0000 + n as u64;
            for _ in 0..32 {
                let start = (xorshift64(&mut rng) as usize) % (int_slices.len() - 1);
                let mut rx = FrameReassembler::default();
                let mut completed = None;
                for (i, s) in int_slices.iter().enumerate() {
                    if i == start || i == start + 1 {
                        continue;
                    }
                    if let Some(f) = rx.push_datagram_bytes(s.clone()).unwrap() {
                        completed = Some(f);
                    }
                }
                let recovered = completed.unwrap_or_else(|| {
                    panic!("exact-2-burst drop at {start} lost frame for n={n}")
                });
                assert_eq!(recovered.hvcc_payload, frame.hvcc_payload);
            }
        }
    }

    #[test]
    fn strided_fec_recovers_any_four_packet_burst() {
        let cfg = SliceConfig {
            fec_group_size: 8,
            min_parity_groups: 4,
            interleave: false,
            strided_fec: true,
        };
        let anchor_cfg = SliceConfig {
            fec_group_size: 0,
            ..SliceConfig::default()
        };

        // Test both aligned (4, 8, 16, 32) and unaligned (5, 7, 10, 11, 13, 17, 25, 31)
        // `data_slices` counts (with short last data slice from `frame_with_exact_slices`).
        for n in [4, 5, 7, 8, 10, 11, 13, 16, 17, 25, 31, 32] {
            let frame = frame_with_exact_slices(2, n, n == 31);
            let slices = slice_encoded_frame(&frame, 1200, cfg);
            let hdr0 = VideoSliceHeader::decode(&slices[0]).unwrap();
            assert_eq!(usize::from(hdr0.data_slices), n, "n={n}");
            assert_eq!(hdr0.fec_slices, 4, "n={n} must produce K=4 parity slices");
            assert_ne!(
                hdr0.flags & FLAG_FEC_STRIDED,
                0,
                "n={n} must set FLAG_FEC_STRIDED"
            );
            assert_eq!(slices.len(), n + 4, "n={n}");

            // Verify zero data reordering: first `n` emitted packets are sequential `0..n`.
            for (i, slice) in slices.iter().enumerate().take(n) {
                let h = VideoSliceHeader::decode(slice).unwrap();
                assert_eq!(
                    usize::from(h.slice_idx),
                    i,
                    "n={n}: data must be sequential"
                );
            }
            // Verify rotated parity order `(n % 4)..4` then `0..(n % 4)`.
            let rot = n % 4;
            for step in 0..4 {
                let expected_g = (rot + step) % 4;
                let h = VideoSliceHeader::decode(&slices[n + step]).unwrap();
                assert_eq!(
                    usize::from(h.slice_idx),
                    n + expected_g,
                    "n={n}, step={step}: rotated parity order"
                );
            }

            let anchor = slice_encoded_frame(&sample_frame(1, 200, true), 1200, anchor_cfg);
            let next = slice_encoded_frame(&sample_frame(3, 200, false), 1200, anchor_cfg);

            // Drop EVERY possible 4-consecutive-packet window (start, middle, data/parity boundary, tail).
            for burst_start in 0..=(slices.len() - 4) {
                for reverse in [false, true] {
                    let mut rx = FrameReassembler::default();
                    assert_eq!(rx.push_datagram(&anchor[0]).unwrap().unwrap().frame_id, 1);

                    let mut out = None;
                    for step in 0..slices.len() {
                        let idx = if reverse {
                            slices.len() - 1 - step
                        } else {
                            step
                        };
                        if (burst_start..burst_start + 4).contains(&idx) {
                            continue;
                        }
                        if let Some(decoded) = rx.push_datagram(&slices[idx]).unwrap() {
                            assert!(out.replace(decoded).is_none());
                        }
                    }
                    let recovered = out.unwrap_or_else(|| {
                        panic!("n={n}, burst_start={burst_start}, reverse={reverse} failed")
                    });
                    assert_eq!(recovered.frame_id, 2);
                    assert_eq!(recovered.hvcc_payload, frame.hvcc_payload);
                    assert_eq!(recovered.param_sets, frame.param_sets);
                    assert!(!rx.needs_keyframe());
                    let next_out = rx.push_datagram(&next[0]).unwrap().unwrap();
                    assert_eq!(next_out.frame_id, 3);
                    assert!(!rx.needs_keyframe());
                }
            }
        }

        // Also test small frames `n < 4` (1, 2, 3) with short tail slice: K = n, survives K-burst.
        for n in [1, 2, 3] {
            let frame = frame_with_exact_slices(2, n, false);
            let slices = slice_encoded_frame(&frame, 1200, cfg);
            let hdr0 = VideoSliceHeader::decode(&slices[0]).unwrap();
            assert_eq!(usize::from(hdr0.data_slices), n);
            assert_eq!(usize::from(hdr0.fec_slices), n);
            assert_ne!(hdr0.flags & FLAG_FEC_STRIDED, 0);

            for burst_start in 0..=(slices.len() - n) {
                let mut rx = FrameReassembler::default();
                let mut out = None;
                for (idx, s) in slices.iter().enumerate() {
                    if (burst_start..burst_start + n).contains(&idx) {
                        continue;
                    }
                    if let Some(decoded) = rx.push_datagram(s).unwrap() {
                        assert!(out.replace(decoded).is_none());
                    }
                }
                let recovered =
                    out.unwrap_or_else(|| panic!("small n={n}, burst_start={burst_start} failed"));
                assert_eq!(recovered.hvcc_payload, frame.hvcc_payload);
            }
        }
    }

    #[test]
    fn legacy_non_strided_fec_continues_unchanged() {
        let cfg = SliceConfig {
            fec_group_size: 8,
            min_parity_groups: 4,
            interleave: true,
            strided_fec: false,
        };
        let frame = frame_with_exact_slices(4, 15, false);
        let slices = slice_encoded_frame(&frame, 1200, cfg);
        let hdr0 = VideoSliceHeader::decode(&slices[0]).unwrap();
        assert_eq!(hdr0.flags & FLAG_FEC_STRIDED, 0);
        assert_eq!(hdr0.fec_slices, 4);

        // Drop one slice per contiguous group and verify legacy recovery.
        let eff_group = unpack_fec_group_flag(hdr0.flags);
        let dropped: Vec<u16> = (0..4).map(|g| (g * eff_group) as u16).collect();
        let mut rx = FrameReassembler::default();
        let mut out = None;
        for s in &slices {
            let h = VideoSliceHeader::decode(s).unwrap();
            if dropped.contains(&h.slice_idx) {
                continue;
            }
            if let Some(decoded) = rx.push_datagram(s).unwrap() {
                assert!(out.replace(decoded).is_none());
            }
        }
        let recovered = out.expect("legacy contiguous FEC must recover 1 loss per group");
        assert_eq!(recovered.hvcc_payload, frame.hvcc_payload);
        assert_eq!(rx.stats().frames_fec_recovered, 1);
    }

    #[test]
    fn reorder_grace_rescues_late_slice_and_evicts_after_grace() {
        let no_fec = SliceConfig {
            fec_group_size: 0,
            ..SliceConfig::default()
        };
        let f1 = sample_frame(1, 200, true);
        let f2 = frame_with_exact_slices(2, 4, false);
        let f3 = frame_with_exact_slices(3, 4, false);
        let s1 = slice_encoded_frame(&f1, 1200, no_fec);
        let s2 = slice_encoded_frame(&f2, 1200, no_fec);
        let s3 = slice_encoded_frame(&f3, 1200, no_fec);

        // Case 1: Late slice of frame 2 arrives 2 ms after frame 3 completes -> both rescued,
        // zero drops, `needs_keyframe` stays false!
        let mut rx = FrameReassembler::new(6).with_reorder_grace_us(DEFAULT_REORDER_GRACE_US);
        assert_eq!(
            rx.push_datagram_bytes_at(s1[0].clone(), 1_000)
                .unwrap()
                .unwrap()
                .frame_id,
            1
        );
        // Frame 2 slices 0, 1, 2 arrive at t = 10_000 us (missing slice 3).
        for slice in &s2[..3] {
            assert!(
                rx.push_datagram_bytes_at(slice.clone(), 10_000)
                    .unwrap()
                    .is_none()
            );
        }
        // All 4 slices of Frame 3 arrive at t = 11_000 us -> deferred inside 4 ms grace!
        for slice in &s3 {
            assert!(
                rx.push_datagram_bytes_at(slice.clone(), 11_000)
                    .unwrap()
                    .is_none()
            );
        }
        assert!(!rx.needs_keyframe());
        assert_eq!(rx.stats().frames_dropped_incomplete, 0);
        assert!(rx.next_grace_deadline_us().is_some());

        // Late slice 3 of Frame 2 arrives 2 ms after Frame 3 completed (t = 13_000 us < 14_000 us).
        let out2 = rx
            .push_datagram_bytes_at(s2[3].clone(), 13_000)
            .unwrap()
            .expect("frame 2 must complete when late slice arrives within grace");
        assert_eq!(out2.frame_id, 2);
        assert_eq!(out2.hvcc_payload, f2.hvcc_payload);
        assert!(!rx.needs_keyframe());

        // Frame 3 is immediately unblocked via `poll_ready_at`.
        let out3 = rx
            .poll_ready_at(13_000)
            .unwrap()
            .expect("frame 3 must immediately drain after frame 2 completes");
        assert_eq!(out3.frame_id, 3);
        assert_eq!(out3.hvcc_payload, f3.hvcc_payload);
        assert!(!rx.needs_keyframe());
        assert_eq!(rx.stats().frames_dropped_incomplete, 0);
        assert!(rx.drain_drops().is_empty());

        // Case 2: Late slice NEVER arrives -> still deferred at 3.9 ms, evicted cleanly at 4.0 ms!
        let mut rx2 = FrameReassembler::new(6).with_reorder_grace_us(DEFAULT_REORDER_GRACE_US);
        assert_eq!(
            rx2.push_datagram_bytes_at(s1[0].clone(), 1_000)
                .unwrap()
                .unwrap()
                .frame_id,
            1
        );
        for slice in &s2[..3] {
            assert!(
                rx2.push_datagram_bytes_at(slice.clone(), 10_000)
                    .unwrap()
                    .is_none()
            );
        }
        for slice in &s3 {
            assert!(
                rx2.push_datagram_bytes_at(slice.clone(), 11_000)
                    .unwrap()
                    .is_none()
            );
        }
        // At t = 13_999 us (< 10_000 + 4_000), still within grace.
        assert!(rx2.poll_ready_at(13_999).unwrap().is_none());
        assert!(!rx2.needs_keyframe());
        // At t = 14_000 us (4 ms since frame 2's last slice), grace expires -> evict frame 2,
        // suppress frame 3, latch `needs_keyframe`.
        assert!(rx2.poll_ready_at(14_000).unwrap().is_none());
        assert!(rx2.needs_keyframe());
        assert_eq!(rx2.stats().frames_dropped_incomplete, 1);
        assert_eq!(rx2.stats().frames_suppressed_awaiting_keyframe, 1);
        let drops = rx2.drain_drops();
        assert_eq!(
            drops,
            vec![
                ReassemblerDrop {
                    frame_id: 2,
                    reason: ReassemblerDropReason::IncompleteEvicted,
                },
                ReassemblerDrop {
                    frame_id: 3,
                    reason: ReassemblerDropReason::SuppressedAwaitingKeyframe,
                },
            ]
        );

        // Case 3: Missing > 2 slices (e.g. 3 missing out of 4) evicts immediately without grace.
        let mut rx3 = FrameReassembler::new(6).with_reorder_grace_us(DEFAULT_REORDER_GRACE_US);
        assert!(
            rx3.push_datagram_bytes_at(s1[0].clone(), 1_000)
                .unwrap()
                .is_some()
        );
        assert!(
            rx3.push_datagram_bytes_at(s2[0].clone(), 10_000)
                .unwrap()
                .is_none()
        );
        for slice in &s3 {
            assert!(
                rx3.push_datagram_bytes_at(slice.clone(), 11_000)
                    .unwrap()
                    .is_none()
            );
        }
        assert!(rx3.needs_keyframe());
        assert_eq!(rx3.stats().frames_dropped_incomplete, 1);
    }

    #[test]
    fn reorder_grace_rescues_single_frame_gap_deferred_parity_and_evicts_on_timeout() {
        let cfg = SliceConfig {
            fec_group_size: 4,
            min_parity_groups: 1,
            interleave: false,
            strided_fec: true,
        };
        let s1 = slice_encoded_frame(&sample_frame(1, 500, true), 1_200, cfg);
        // Single-data-slice P-frame (`data_slices == 1`, `fec_slices == 1`), matching deferred parity.
        let s2 = slice_encoded_frame(&sample_frame(2, 500, false), 1_200, cfg);
        let s3 = slice_encoded_frame(&sample_frame(3, 500, false), 1_200, cfg);
        let s4 = slice_encoded_frame(&sample_frame(4, 500, false), 1_200, cfg);
        assert_eq!(s2.len(), 2, "1 data + 1 parity slice");

        // Case 1: Frame 2's data slice is lost; frame 3 arrives before frame 2's deferred parity.
        // Grace holds frame 3 up to 4 ms, allowing frame 2's parity slice to rescue frame 2 in-order.
        let mut rx = FrameReassembler::new(6).with_reorder_grace_us(DEFAULT_REORDER_GRACE_US);
        assert_eq!(
            rx.push_datagram_bytes_at(s1[0].clone(), 1_000)
                .unwrap()
                .unwrap()
                .frame_id,
            1
        );
        assert!(
            rx.push_datagram_bytes_at(s3[0].clone(), 10_000)
                .unwrap()
                .is_none(),
            "frame 3 must defer inside 4 ms grace across single missing frame 2"
        );
        assert_eq!(
            rx.next_grace_deadline_us(),
            Some(10_000 + DEFAULT_REORDER_GRACE_US)
        );
        assert!(!rx.needs_keyframe());
        // Frame 2's deferred parity arrives 1.5 ms later -> rescues frame 2, then frame 3 drains!
        let f2 = rx
            .push_datagram_bytes_at(s2[1].clone(), 11_500)
            .unwrap()
            .expect("frame 2 must recover from deferred parity inside grace");
        assert_eq!(f2.frame_id, 2);
        assert!(f2.fec_recovered);
        let f3 = rx
            .poll_ready_at(11_500)
            .unwrap()
            .expect("frame 3 must immediately drain after rescued frame 2");
        assert_eq!(f3.frame_id, 3);
        assert!(!rx.needs_keyframe());
        assert!(rx.drain_drops().is_empty());

        // Case 2: Frame 2 truly lost all slices -> grace expires cleanly at 4 ms -> WholeFrameLost.
        let mut rx2 = FrameReassembler::new(6).with_reorder_grace_us(DEFAULT_REORDER_GRACE_US);
        assert!(
            rx2.push_datagram_bytes_at(s1[0].clone(), 1_000)
                .unwrap()
                .is_some()
        );
        assert!(
            rx2.push_datagram_bytes_at(s3[0].clone(), 10_000)
                .unwrap()
                .is_none()
        );
        assert!(rx2.poll_ready_at(13_999).unwrap().is_none());
        assert!(!rx2.needs_keyframe());
        assert!(rx2.poll_ready_at(14_000).unwrap().is_none());
        assert!(rx2.needs_keyframe());
        assert_eq!(
            rx2.drain_drops(),
            vec![
                ReassemblerDrop {
                    frame_id: 2,
                    reason: ReassemblerDropReason::WholeFrameLost,
                },
                ReassemblerDrop {
                    frame_id: 3,
                    reason: ReassemblerDropReason::SuppressedAwaitingKeyframe,
                },
            ]
        );

        // Case 3: Multi-frame gap (frame 4 after frame 1, missing 2 & 3) does NOT wait for grace.
        let mut rx3 = FrameReassembler::new(6).with_reorder_grace_us(DEFAULT_REORDER_GRACE_US);
        assert!(
            rx3.push_datagram_bytes_at(s1[0].clone(), 1_000)
                .unwrap()
                .is_some()
        );
        assert!(
            rx3.push_datagram_bytes_at(s4[0].clone(), 10_000)
                .unwrap()
                .is_none()
        );
        assert!(rx3.needs_keyframe());
        assert_eq!(rx3.stats().frames_lost_whole, 2);

        // Case 4: In-flight overflow during single-frame gap deferral finalizes `ready_id` cleanly
        // rather than mis-evicting complete `ready_id` as `IncompleteEvicted`.
        let mut rx4 = FrameReassembler::new(2).with_reorder_grace_us(DEFAULT_REORDER_GRACE_US);
        assert!(
            rx4.push_datagram_bytes_at(s1[0].clone(), 1_000)
                .unwrap()
                .is_some()
        );
        assert!(
            rx4.push_datagram_bytes_at(s3[0].clone(), 10_000)
                .unwrap()
                .is_none()
        );
        assert!(
            rx4.push_datagram_bytes_at(s4[0].clone(), 10_500)
                .unwrap()
                .is_none()
        );
        let s5 = slice_encoded_frame(&sample_frame(5, 500, false), 1_200, cfg);
        assert!(
            rx4.push_datagram_bytes_at(s5[0].clone(), 11_000)
                .unwrap()
                .is_none()
        );
        assert!(rx4.needs_keyframe());
        assert_eq!(rx4.stats().frames_dropped_incomplete, 0);
        assert_eq!(rx4.stats().frames_lost_whole, 1);

        // Case 5: Frame 1 complete, frame 2 missing, frame 3 complete (deferred inside grace),
        // and frame 4 IDR arrives inside grace. Frame 4 emits immediately, frame 2 is counted as
        // `WholeFrameLost`, and complete frame 3 is classified as `SuppressedAwaitingKeyframe`
        // (NOT `IncompleteEvicted`) so VACK does not inflate wire loss.
        let s4_idr = slice_encoded_frame(&sample_frame(4, 500, true), 1_200, cfg);
        let mut rx5 = FrameReassembler::new(6).with_reorder_grace_us(DEFAULT_REORDER_GRACE_US);
        assert_eq!(
            rx5.push_datagram_bytes_at(s1[0].clone(), 1_000)
                .unwrap()
                .unwrap()
                .frame_id,
            1
        );
        assert!(
            rx5.push_datagram_bytes_at(s3[0].clone(), 10_000)
                .unwrap()
                .is_none()
        );
        let idr = rx5
            .push_datagram_bytes_at(s4_idr[0].clone(), 11_000)
            .unwrap()
            .expect("frame 4 IDR must emit immediately during grace");
        assert_eq!(idr.frame_id, 4);
        assert!(idr.is_keyframe);
        assert!(!rx5.needs_keyframe());
        assert_eq!(rx5.stats().frames_dropped_incomplete, 0);
        assert_eq!(rx5.stats().frames_lost_whole, 1);
        assert_eq!(rx5.stats().frames_suppressed_awaiting_keyframe, 1);
        assert_eq!(
            rx5.drain_drops(),
            vec![
                ReassemblerDrop {
                    frame_id: 3,
                    reason: ReassemblerDropReason::SuppressedAwaitingKeyframe,
                },
                ReassemblerDrop {
                    frame_id: 2,
                    reason: ReassemblerDropReason::WholeFrameLost,
                },
            ]
        );
    }

    #[test]
    fn reorder_grace_rescues_partial_deferred_parity_frame_across_8ms_frame_gap() {
        let cfg = SliceConfig {
            fec_group_size: 4,
            min_parity_groups: 4,
            interleave: false,
            strided_fec: true,
        };
        let s1 = slice_encoded_frame(&sample_frame(1, 500, true), 1_200, cfg);
        // 2-data-slice P-frame (`data_slices == 2`, `fec_slices == 2`) whose parity is deferred.
        let s2 = slice_encoded_frame(&sample_frame(2, 1_500, false), 1_200, cfg);
        assert_eq!(s2.len(), 4, "2 data + 2 parity slices");
        let s3 = slice_encoded_frame(&sample_frame(3, 500, false), 1_200, cfg);

        // Case 1: Frame 2 slice 0 arrives at t = 10 ms; slice 1 is lost. Frame 3 arrives 8.33 ms
        // later (t = 18_330 us > 10_000 + 4_000!). Because frame 2 is awaiting deferred parity,
        // frame 3 must still wait up to 4 ms (until 22_330 us) for frame 2's deferred parity.
        let mut rx = FrameReassembler::new(6).with_reorder_grace_us(DEFAULT_REORDER_GRACE_US);
        assert!(
            rx.push_datagram_bytes_at(s1[0].clone(), 1_000)
                .unwrap()
                .is_some()
        );
        assert!(
            rx.push_datagram_bytes_at(s2[0].clone(), 10_000)
                .unwrap()
                .is_none()
        );
        assert!(
            rx.push_datagram_bytes_at(s3[0].clone(), 18_330)
                .unwrap()
                .is_none(),
            "frame 3 must defer for partial deferred-parity frame 2 across 8.33 ms frame interval"
        );
        assert_eq!(
            rx.next_grace_deadline_us(),
            Some(18_330 + DEFAULT_REORDER_GRACE_US)
        );
        assert!(!rx.needs_keyframe());
        // Deferred parity for slice 1 arrives 1 ms later -> recovers frame 2 and drains frame 3!
        let f2 = rx
            .push_datagram_bytes_at(s2[3].clone(), 19_330)
            .unwrap()
            .expect("frame 2 must recover when deferred parity arrives inside grace");
        assert_eq!(f2.frame_id, 2);
        assert!(f2.fec_recovered);
        let f3 = rx
            .poll_ready_at(19_330)
            .unwrap()
            .expect("frame 3 must drain immediately after rescued frame 2");
        assert_eq!(f3.frame_id, 3);
        assert!(!rx.needs_keyframe());
        assert!(rx.drain_drops().is_empty());

        // Case 2: Ancient partial deferred-parity frame (>= 20 ms old) does NOT stall frame 3.
        let mut rx2 = FrameReassembler::new(6).with_reorder_grace_us(DEFAULT_REORDER_GRACE_US);
        assert!(
            rx2.push_datagram_bytes_at(s1[0].clone(), 1_000)
                .unwrap()
                .is_some()
        );
        assert!(
            rx2.push_datagram_bytes_at(s2[0].clone(), 10_000)
                .unwrap()
                .is_none()
        );
        assert!(
            rx2.push_datagram_bytes_at(s3[0].clone(), 30_000)
                .unwrap()
                .is_none()
        );
        assert!(rx2.needs_keyframe());
        assert_eq!(rx2.stats().frames_dropped_incomplete, 1);

        // Case 3: 3-slice deferred-parity frame (`3` data + `3` parity) losing 2 data slices
        // survives across an 8.33 ms gap when deferred parity arrives inside 4 ms grace.
        let s2_3 = slice_encoded_frame(&sample_frame(2, 2_800, false), 1_200, cfg);
        assert_eq!(s2_3.len(), 6, "3 data + 3 parity slices");
        let mut rx3 = FrameReassembler::new(6).with_reorder_grace_us(DEFAULT_REORDER_GRACE_US);
        assert!(
            rx3.push_datagram_bytes_at(s1[0].clone(), 1_000)
                .unwrap()
                .is_some()
        );
        assert!(
            rx3.push_datagram_bytes_at(s2_3[0].clone(), 10_000)
                .unwrap()
                .is_none()
        );
        assert!(
            rx3.push_datagram_bytes_at(s3[0].clone(), 18_330)
                .unwrap()
                .is_none()
        );
        assert_eq!(rx3.next_grace_deadline_us(), Some(22_330));
        // Parity for slice 1 arrives at 19_000 (still missing slice 2), then parity for slice 2 at 19_100.
        assert!(
            rx3.push_datagram_bytes_at(s2_3[4].clone(), 19_000)
                .unwrap()
                .is_none()
        );
        let f2_3 = rx3
            .push_datagram_bytes_at(s2_3[5].clone(), 19_100)
            .unwrap()
            .expect("3-slice frame must complete once both deferred parity slices arrive");
        assert_eq!(f2_3.frame_id, 2);
        assert!(f2_3.fec_recovered);
        let f3_3 = rx3.poll_ready_at(19_100).unwrap().expect("frame 3 drains");
        assert_eq!(f3_3.frame_id, 3);
        assert!(!rx3.needs_keyframe());

        // Case 4: 3-data-slice frames with 1 parity slice (Near-3G) or 2 parity slices (4G) use
        // INLINE parity, NOT deferred parity:
        // (a) Missing 2 of 3 data slices must STILL receive normal 4 ms reorder grace (not instant
        //     eviction when `missing > fec_slices` on Near-3G 1-parity frames).
        // (b) Missing 1 of 3 data slices must NOT receive the extended 20 ms deferred-parity age
        //     window when `now_us >= last_slice_rx_us + 4 ms`.
        for (fec_group_size, min_parity_groups, expected_fec) in [(3usize, 1u8, 1usize), (2, 2, 2)]
        {
            let inline_cfg = SliceConfig {
                fec_group_size,
                min_parity_groups,
                interleave: false,
                strided_fec: true,
            };
            let s2_inline = slice_encoded_frame(&sample_frame(2, 2_800, false), 1_200, inline_cfg);
            assert_eq!(s2_inline.len(), 3 + expected_fec);
            assert!(!uses_deferred_parity(false, 3, expected_fec as u16));

            // (a) 1 of 3 data slices arrives at 10 ms (missing 2), frame 3 completes at 11 ms ->
            //     must defer until 14 ms (last_slice_rx_us + 4 ms), NOT evict immediately.
            let mut rx_a = FrameReassembler::new(6).with_reorder_grace_us(DEFAULT_REORDER_GRACE_US);
            assert!(
                rx_a.push_datagram_bytes_at(s1[0].clone(), 1_000)
                    .unwrap()
                    .is_some()
            );
            assert!(
                rx_a.push_datagram_bytes_at(s2_inline[0].clone(), 10_000)
                    .unwrap()
                    .is_none()
            );
            assert!(
                rx_a.push_datagram_bytes_at(s3[0].clone(), 11_000)
                    .unwrap()
                    .is_none()
            );
            assert!(
                !rx_a.needs_keyframe(),
                "3-slice inline-parity frame (fec={expected_fec}) missing 2 data slices must stay in normal 4 ms grace"
            );
            assert_eq!(rx_a.next_grace_deadline_us(), Some(14_000));
            // Remaining 2 data slices arrive inside 4 ms -> rescues frame 2 + drains frame 3.
            assert!(
                rx_a.push_datagram_bytes_at(s2_inline[1].clone(), 12_000)
                    .unwrap()
                    .is_none()
            );
            let f2_a = rx_a
                .push_datagram_bytes_at(s2_inline[2].clone(), 12_500)
                .unwrap()
                .expect("frame 2 completes");
            assert_eq!(f2_a.frame_id, 2);
            assert_eq!(rx_a.poll_ready_at(12_500).unwrap().unwrap().frame_id, 3);

            // (b) 2 of 3 data slices arrive at 10 ms (missing 1), frame 3 completes at 18.33 ms ->
            //     must evict immediately (normal 4 ms age expired), NOT get extended deferred grace.
            let mut rx_b = FrameReassembler::new(6).with_reorder_grace_us(DEFAULT_REORDER_GRACE_US);
            assert!(
                rx_b.push_datagram_bytes_at(s1[0].clone(), 1_000)
                    .unwrap()
                    .is_some()
            );
            assert!(
                rx_b.push_datagram_bytes_at(s2_inline[0].clone(), 10_000)
                    .unwrap()
                    .is_none()
            );
            assert!(
                rx_b.push_datagram_bytes_at(s2_inline[1].clone(), 10_000)
                    .unwrap()
                    .is_none()
            );
            assert!(
                rx_b.push_datagram_bytes_at(s3[0].clone(), 18_330)
                    .unwrap()
                    .is_none()
            );
            assert!(
                rx_b.needs_keyframe(),
                "3-slice inline-parity frame (fec={expected_fec}) must not receive extended deferred grace"
            );
            assert_eq!(rx_b.stats().frames_dropped_incomplete, 1);
        }

        // Case 5: Two-stage deferred parity on a 2-data-slice frame (`2` data + `2` parity):
        // Data slice 0 arrives at t = 10 ms and stage-1 parity slice 0 arrives at t = 14 ms
        // (while data slice 1 and stage-1 parity slice 1 were lost in a fade). Frame 3 completes
        // at t = 18.33 ms (`> 14 ms + 4 ms`), yet frame 2 still awaits its missing deferred parity
        // slice (`received_parity == 1 < fec_slices == 2`) and is rescued when stage-2 parity
        // slice 1 arrives inside frame 3's 4 ms grace. A subsequent duplicate stage-2 parity slice
        // for the already-completed frame 2 must be ignored without inflating duplicate counters.
        let mut rx5 = FrameReassembler::new(6).with_reorder_grace_us(DEFAULT_REORDER_GRACE_US);
        assert!(
            rx5.push_datagram_bytes_at(s1[0].clone(), 1_000)
                .unwrap()
                .is_some()
        );
        assert!(
            rx5.push_datagram_bytes_at(s2[0].clone(), 10_000)
                .unwrap()
                .is_none()
        );
        assert!(
            rx5.push_datagram_bytes_at(s2[2].clone(), 14_000)
                .unwrap()
                .is_none()
        );
        assert!(
            rx5.push_datagram_bytes_at(s3[0].clone(), 18_330)
                .unwrap()
                .is_none(),
            "frame 3 must defer for 2-slice frame still missing 1 of 2 deferred parity slices"
        );
        assert_eq!(
            rx5.next_grace_deadline_us(),
            Some(18_330 + DEFAULT_REORDER_GRACE_US)
        );
        let f2_5 = rx5
            .push_datagram_bytes_at(s2[3].clone(), 19_000)
            .unwrap()
            .expect("stage-2 deferred parity slice 1 must rescue frame 2");
        assert_eq!(f2_5.frame_id, 2);
        assert!(f2_5.fec_recovered);
        assert_eq!(rx5.poll_ready_at(19_000).unwrap().unwrap().frame_id, 3);
        let dup_before = rx5.stats().duplicate_slices;
        let rx_before = rx5.stats().slices_received;
        assert!(
            rx5.push_datagram_bytes_at(s2[2].clone(), 19_500)
                .unwrap()
                .is_none()
        );
        assert_eq!(rx5.stats().duplicate_slices, dup_before);
        assert_eq!(rx5.stats().slices_received, rx_before);
        assert!(!rx5.needs_keyframe());

        // Case 6 (Cycle 11): 4-data-slice P-frame with full 4-slice parity (`4+4` fast WAN) uses
        // deferred parity (`+4 ms`), whereas partial parity (`4+1` Near-3G, `4+2` 4G, `4+3`) stays
        // inline with normal 4 ms grace.
        assert!(uses_deferred_parity(false, 4, 4));
        assert!(!uses_deferred_parity(true, 4, 4));
        for partial_fec in [1u16, 2, 3] {
            assert!(!uses_deferred_parity(false, 4, partial_fec));
        }

        let cfg_4x4 = SliceConfig {
            fec_group_size: 4,
            min_parity_groups: 4,
            interleave: false,
            strided_fec: true,
        };
        let s2_4 = slice_encoded_frame(&sample_frame(2, 4_000, false), 1_200, cfg_4x4);
        assert_eq!(s2_4.len(), 8);
        // (a) 1 of 4 data slices arrives at 10 ms (3 missing <= 4 deferred parity); frame 3
        //     completes at 18.33 ms -> stays in extended grace and recovers when deferred parity
        //     slices 1..4 arrive at 19 ms.
        let mut rx6a = FrameReassembler::new(6).with_reorder_grace_us(DEFAULT_REORDER_GRACE_US);
        assert!(
            rx6a.push_datagram_bytes_at(s1[0].clone(), 1_000)
                .unwrap()
                .is_some()
        );
        assert!(
            rx6a.push_datagram_bytes_at(s2_4[0].clone(), 10_000)
                .unwrap()
                .is_none()
        );
        assert!(
            rx6a.push_datagram_bytes_at(s3[0].clone(), 18_330)
                .unwrap()
                .is_none()
        );
        assert!(!rx6a.needs_keyframe());
        assert_eq!(
            rx6a.next_grace_deadline_us(),
            Some(18_330 + DEFAULT_REORDER_GRACE_US)
        );
        assert!(
            rx6a.push_datagram_bytes_at(s2_4[5].clone(), 19_000)
                .unwrap()
                .is_none()
        );
        assert!(
            rx6a.push_datagram_bytes_at(s2_4[6].clone(), 19_000)
                .unwrap()
                .is_none()
        );
        let f2_6a = rx6a
            .push_datagram_bytes_at(s2_4[7].clone(), 19_000)
            .unwrap()
            .expect("4-slice deferred parity must rescue 3 lost data slices");
        assert_eq!(f2_6a.frame_id, 2);
        assert!(f2_6a.fec_recovered);
        assert_eq!(rx6a.poll_ready_at(19_000).unwrap().unwrap().frame_id, 3);
        assert!(!rx6a.needs_keyframe());

        // (b) All 4 data slices wiped out at t = 10 ms; all 4 deferred parity slices arrive at
        //     t = 14 ms -> reconstructs the complete 4-slice frame with zero IDR stall.
        let mut rx6b = FrameReassembler::new(6).with_reorder_grace_us(DEFAULT_REORDER_GRACE_US);
        assert!(
            rx6b.push_datagram_bytes_at(s1[0].clone(), 1_000)
                .unwrap()
                .is_some()
        );
        assert!(
            rx6b.push_datagram_bytes_at(s2_4[4].clone(), 14_000)
                .unwrap()
                .is_none()
        );
        assert!(
            rx6b.push_datagram_bytes_at(s2_4[5].clone(), 14_000)
                .unwrap()
                .is_none()
        );
        assert!(
            rx6b.push_datagram_bytes_at(s2_4[6].clone(), 14_000)
                .unwrap()
                .is_none()
        );
        let f2_6b = rx6b
            .push_datagram_bytes_at(s2_4[7].clone(), 14_000)
            .unwrap()
            .expect("all 4 deferred parity slices must reconstruct a wiped 4-slice data burst");
        assert_eq!(f2_6b.frame_id, 2);
        assert!(f2_6b.fec_recovered);
        assert_eq!(
            rx6b.push_datagram_bytes_at(s3[0].clone(), 18_330)
                .unwrap()
                .unwrap()
                .frame_id,
            3
        );
        assert!(!rx6b.needs_keyframe());

        // (c) 4-slice inline parity on Near-3G (4+1) and 4G (4+2) must NOT get extended deferred
        //     grace after 4 ms.
        for (fec_group_size, min_parity_groups, expected_fec) in [(4usize, 1u8, 1usize), (2, 2, 2)]
        {
            let inline4_cfg = SliceConfig {
                fec_group_size,
                min_parity_groups,
                interleave: false,
                strided_fec: true,
            };
            let s2_4_inline =
                slice_encoded_frame(&sample_frame(2, 4_000, false), 1_200, inline4_cfg);
            assert_eq!(s2_4_inline.len(), 4 + expected_fec);
            let mut rx6c = FrameReassembler::new(6).with_reorder_grace_us(DEFAULT_REORDER_GRACE_US);
            assert!(
                rx6c.push_datagram_bytes_at(s1[0].clone(), 1_000)
                    .unwrap()
                    .is_some()
            );
            assert!(
                rx6c.push_datagram_bytes_at(s2_4_inline[0].clone(), 10_000)
                    .unwrap()
                    .is_none()
            );
            assert!(
                rx6c.push_datagram_bytes_at(s2_4_inline[1].clone(), 10_000)
                    .unwrap()
                    .is_none()
            );
            assert!(
                rx6c.push_datagram_bytes_at(s2_4_inline[2].clone(), 10_000)
                    .unwrap()
                    .is_none()
            );
            assert!(
                rx6c.push_datagram_bytes_at(s3[0].clone(), 18_330)
                    .unwrap()
                    .is_none()
            );
            assert!(
                rx6c.needs_keyframe(),
                "4-slice inline-parity frame (fec={expected_fec}) must not receive extended deferred grace"
            );
        }
        assert!(rx5.drain_drops().is_empty());
    }

    #[test]
    fn reorder_grace_protects_recovery_keyframe_and_fec_recoverable_pframes() {
        let strided_cfg = SliceConfig {
            fec_group_size: 4,
            min_parity_groups: 4,
            interleave: false,
            strided_fec: true,
        };
        let large_cfg = SliceConfig {
            fec_group_size: 4,
            min_parity_groups: 6,
            interleave: false,
            strided_fec: true,
        };
        let s1 = slice_encoded_frame(&sample_frame(1, 500, true), 1_200, strided_cfg);
        let s2_dead = slice_encoded_frame(&sample_frame(2, 9_000, false), 1_200, strided_cfg);
        // Recovery keyframe (8 data + 4 strided parity = 12 slices).
        let s3_kf = slice_encoded_frame(&sample_frame(3, 9_000, true), 1_200, strided_cfg);
        let kf_hdr = VideoSliceHeader::decode(&s3_kf[0]).unwrap();
        assert_eq!(kf_hdr.data_slices, 8);
        assert_eq!(kf_hdr.fec_slices, 4);
        // Fast dependent P-frame right after the recovery keyframe (1 data + 1 parity).
        let s4_p = slice_encoded_frame(&sample_frame(4, 500, false), 1_200, strided_cfg);

        // Case 1: While `needs_keyframe == true`, a fast completed dependent P-frame (frame 4)
        // must NOT evict an in-flight recovery keyframe (frame 3) missing 3 data slices whose
        // trailing parity slices arrive 15 ms later (within the 20 ms keyframe grace).
        let mut rx1 = FrameReassembler::new(10).with_reorder_grace_us(DEFAULT_REORDER_GRACE_US);
        assert_eq!(
            rx1.push_datagram_bytes_at(s1[0].clone(), 1_000)
                .unwrap()
                .unwrap()
                .frame_id,
            1
        );
        rx1.mark_decode_error();
        assert!(rx1.needs_keyframe());
        // Deliver 5 of 8 data slices of recovery keyframe 3 (missing 3 data + 4 parity).
        for slice in &s3_kf[..5] {
            assert!(
                rx1.push_datagram_bytes_at(slice.clone(), 18_000)
                    .unwrap()
                    .is_none()
            );
        }
        // Dependent P-frame 4 arrives completely at t = 20 ms.
        assert!(
            rx1.push_datagram_bytes_at(s4_p[0].clone(), 20_000)
                .unwrap()
                .is_none(),
            "dependent P-frame must defer for an in-flight recovery keyframe instead of evicting it"
        );
        let expected_kf_dl = 18_000 + DEFAULT_REORDER_GRACE_US * 5;
        assert_eq!(rx1.next_grace_deadline_us(), Some(expected_kf_dl));
        assert!(rx1.poll_ready_at(34_000).unwrap().is_none());
        assert_eq!(rx1.stats().frames_dropped_incomplete, 0);
        // Trailing strided parity slices for frame 3 arrive at t = 35 ms -> rescues IDR 3 via FEC,
        // clears `needs_keyframe`, and immediately drains frame 4 with zero drops.
        let mut got_kf = None;
        for slice in &s3_kf[8..] {
            if let Some(f) = rx1.push_datagram_bytes_at(slice.clone(), 35_000).unwrap() {
                got_kf = Some(f);
                break;
            }
        }
        let kf = got_kf.expect("recovery keyframe 3 completes via strided FEC");
        assert_eq!(kf.frame_id, 3);
        assert!(kf.is_keyframe);
        assert!(kf.fec_recovered);
        assert!(!rx1.needs_keyframe());
        let f4 = rx1
            .poll_ready_at(35_000)
            .unwrap()
            .expect("frame 4 drains cleanly right behind recovered keyframe 3");
        assert_eq!(f4.frame_id, 4);
        assert_eq!(
            rx1.drain_drops(),
            vec![ReassemblerDrop {
                frame_id: 2,
                reason: ReassemblerDropReason::WholeFrameLost,
            }]
        );

        // Case 2: A genuinely dead recovery keyframe still evicts once its 20 ms grace expires.
        let mut rx2 = FrameReassembler::new(10).with_reorder_grace_us(DEFAULT_REORDER_GRACE_US);
        assert!(
            rx2.push_datagram_bytes_at(s1[0].clone(), 1_000)
                .unwrap()
                .is_some()
        );
        rx2.mark_decode_error();
        for slice in &s3_kf[..5] {
            assert!(
                rx2.push_datagram_bytes_at(slice.clone(), 18_000)
                    .unwrap()
                    .is_none()
            );
        }
        assert!(
            rx2.push_datagram_bytes_at(s4_p[0].clone(), 20_000)
                .unwrap()
                .is_none()
        );
        assert!(rx2.poll_ready_at(expected_kf_dl - 1).unwrap().is_none());
        assert!(rx2.poll_ready_at(expected_kf_dl).unwrap().is_none());
        assert!(rx2.needs_keyframe());
        assert_eq!(rx2.next_grace_deadline_us(), None);
        assert_eq!(rx2.stats().frames_dropped_incomplete, 1);
        assert_eq!(
            rx2.drain_drops(),
            vec![
                ReassemblerDrop {
                    frame_id: 3,
                    reason: ReassemblerDropReason::IncompleteEvicted,
                },
                ReassemblerDrop {
                    frame_id: 2,
                    reason: ReassemblerDropReason::WholeFrameLost,
                },
                ReassemblerDrop {
                    frame_id: 4,
                    reason: ReassemblerDropReason::SuppressedAwaitingKeyframe,
                },
            ]
        );

        // Case 3: A dead pre-keyframe P-frame (frame 2) sitting before an in-flight recovery
        // keyframe (frame 3) must not cause frame 4 to evict frame 3 early.
        let mut rx3 = FrameReassembler::new(10).with_reorder_grace_us(DEFAULT_REORDER_GRACE_US);
        assert!(
            rx3.push_datagram_bytes_at(s1[0].clone(), 1_000)
                .unwrap()
                .is_some()
        );
        // Frame 2 receives only 1 of 8 data slices (unrecoverable).
        assert!(
            rx3.push_datagram_bytes_at(s2_dead[0].clone(), 10_000)
                .unwrap()
                .is_none()
        );
        for slice in &s3_kf[..5] {
            assert!(
                rx3.push_datagram_bytes_at(slice.clone(), 18_000)
                    .unwrap()
                    .is_none()
            );
        }
        assert!(
            rx3.push_datagram_bytes_at(s4_p[0].clone(), 20_000)
                .unwrap()
                .is_none(),
            "dead pre-keyframe P-frame 2 must not block grace for recovery keyframe 3"
        );
        assert_eq!(rx3.next_grace_deadline_us(), Some(expected_kf_dl));
        let mut got_kf3 = None;
        for slice in &s3_kf[8..] {
            if let Some(f) = rx3.push_datagram_bytes_at(slice.clone(), 25_000).unwrap() {
                got_kf3 = Some(f);
                break;
            }
        }
        assert_eq!(got_kf3.expect("keyframe 3 completes").frame_id, 3);
        assert!(!rx3.needs_keyframe());
        assert_eq!(rx3.poll_ready_at(25_000).unwrap().unwrap().frame_id, 4);

        // Case 4: FEC-aware reorder grace on large P-frames (`18` data + `6` parity):
        // missing `4` data slices (`> 2` AND `<= fec_slices = 6`) stays in 4 ms reorder grace and
        // recovers via trailing parity, whereas missing `7 > 6` data slices evicts immediately.
        let s2_large = slice_encoded_frame(&sample_frame(2, 20_000, false), 1_200, large_cfg);
        let lhdr = VideoSliceHeader::decode(&s2_large[0]).unwrap();
        assert!(lhdr.data_slices >= 16);
        assert_eq!(lhdr.fec_slices, 6);
        let data_n = usize::from(lhdr.data_slices);
        let s3_next = slice_encoded_frame(&sample_frame(3, 500, false), 1_200, large_cfg);

        // (a) Missing 4 data slices (<= fec_slices = 6) -> 4 ms grace -> rescued by parity.
        let mut rx4a = FrameReassembler::new(10).with_reorder_grace_us(DEFAULT_REORDER_GRACE_US);
        assert!(
            rx4a.push_datagram_bytes_at(s1[0].clone(), 1_000)
                .unwrap()
                .is_some()
        );
        for slice in &s2_large[..(data_n - 4)] {
            assert!(
                rx4a.push_datagram_bytes_at(slice.clone(), 18_000)
                    .unwrap()
                    .is_none()
            );
        }
        assert!(
            rx4a.push_datagram_bytes_at(s3_next[0].clone(), 20_000)
                .unwrap()
                .is_none(),
            "P-frame missing 4 <= 6 parity slices must wait in 4 ms reorder grace"
        );
        assert_eq!(
            rx4a.next_grace_deadline_us(),
            Some(18_000 + DEFAULT_REORDER_GRACE_US)
        );
        let mut got_p2 = None;
        for slice in &s2_large[data_n..] {
            if let Some(f) = rx4a.push_datagram_bytes_at(slice.clone(), 21_500).unwrap() {
                got_p2 = Some(f);
                break;
            }
        }
        let p2 = got_p2.expect("large P-frame 2 rescues via 4 trailing strided parity slices");
        assert_eq!(p2.frame_id, 2);
        assert!(p2.fec_recovered);
        assert_eq!(rx4a.poll_ready_at(21_500).unwrap().unwrap().frame_id, 3);
        assert!(rx4a.drain_drops().is_empty());

        // (b) Missing 7 data slices (> fec_slices = 6) -> evicts immediately with zero grace.
        let mut rx4b = FrameReassembler::new(10).with_reorder_grace_us(DEFAULT_REORDER_GRACE_US);
        assert!(
            rx4b.push_datagram_bytes_at(s1[0].clone(), 1_000)
                .unwrap()
                .is_some()
        );
        for slice in &s2_large[..(data_n - 7)] {
            assert!(
                rx4b.push_datagram_bytes_at(slice.clone(), 18_000)
                    .unwrap()
                    .is_none()
            );
        }
        assert!(
            rx4b.push_datagram_bytes_at(s3_next[0].clone(), 20_000)
                .unwrap()
                .is_none()
        );
        assert!(rx4b.needs_keyframe());
        assert_eq!(rx4b.stats().frames_dropped_incomplete, 1);

        // Case 5: Capacity eviction while deferring for a protected recovery keyframe must
        // deduplicate late slices of the evicted frame so VACK loss is never inflated and the
        // evicted frame is not double-counted as WholeFrameLost once the keyframe completes.
        let s4_p = slice_encoded_frame(&sample_frame(4, 500, false), 1_200, strided_cfg);
        let s5_p = slice_encoded_frame(&sample_frame(5, 500, false), 1_200, strided_cfg);
        let mut rx5 = FrameReassembler::new(3).with_reorder_grace_us(DEFAULT_REORDER_GRACE_US);
        assert_eq!(
            rx5.push_datagram_bytes_at(s1[0].clone(), 1_000)
                .unwrap()
                .unwrap()
                .frame_id,
            1
        );
        assert!(
            rx5.push_datagram_bytes_at(s2_dead[0].clone(), 10_000)
                .unwrap()
                .is_none()
        );
        for slice in &s3_kf[..5] {
            assert!(
                rx5.push_datagram_bytes_at(slice.clone(), 15_000)
                    .unwrap()
                    .is_none()
            );
        }
        assert!(
            rx5.push_datagram_bytes_at(s4_p[0].clone(), 16_000)
                .unwrap()
                .is_none()
        );
        // Pushing frame 5 pushes `in_flight` to 4 > max_in_flight(3) -> evicts frame 2 once.
        assert!(
            rx5.push_datagram_bytes_at(s5_p[0].clone(), 17_000)
                .unwrap()
                .is_none()
        );
        assert_eq!(rx5.stats().frames_dropped_incomplete, 1);
        assert_eq!(
            rx5.drain_drops(),
            vec![ReassemblerDrop {
                frame_id: 2,
                reason: ReassemblerDropReason::IncompleteEvicted,
            }]
        );
        // Repeated late slices of evicted frame 2 must be ignored without recreating frame 2 or
        // incrementing `frames_dropped_incomplete` again.
        for slice in &s2_dead[1..4] {
            assert!(
                rx5.push_datagram_bytes_at(slice.clone(), 18_000)
                    .unwrap()
                    .is_none()
            );
        }
        assert_eq!(rx5.stats().frames_dropped_incomplete, 1);
        assert!(rx5.drain_drops().is_empty());
        // Completing recovery keyframe 3 drains frames 4 and 5 cleanly without double-counting 2.
        let mut got_kf5 = None;
        for slice in &s3_kf[8..] {
            if let Some(f) = rx5.push_datagram_bytes_at(slice.clone(), 19_000).unwrap() {
                got_kf5 = Some(f);
                break;
            }
        }
        assert_eq!(got_kf5.expect("keyframe 3 completes").frame_id, 3);
        assert_eq!(rx5.poll_ready_at(19_000).unwrap().unwrap().frame_id, 4);
        assert_eq!(rx5.poll_ready_at(19_000).unwrap().unwrap().frame_id, 5);
        assert!(rx5.drain_drops().is_empty());
        assert_eq!(rx5.stats().frames_lost_whole, 0);
    }

    #[test]
    fn snk1_roundtrip_and_strict_malformed_rejection() {
        let single = SliceNackRequest::new(42, 7, vec![3]).expect("valid single-slice NACK");
        let single_bytes = single.encode().expect("encode single");
        assert_eq!(single_bytes.len(), SNK1_MIN_LEN);
        assert_eq!(SliceNackRequest::decode(&single_bytes), Some(single));

        let max_indices: Vec<u16> = (0..16).map(|i| i * 2).collect();
        let full = SliceNackRequest::new(u32::MAX, 99, max_indices).expect("valid 16-slice NACK");
        let full_bytes = full.encode().expect("encode full");
        assert_eq!(full_bytes.len(), SNK1_MAX_LEN);
        assert_eq!(SliceNackRequest::decode(&full_bytes), Some(full));

        // Constructor & encoder reject empty, >16, unsorted, and duplicates.
        assert!(SliceNackRequest::new(1, 1, vec![]).is_none());
        assert!(SliceNackRequest::new(1, 1, (0..17).collect()).is_none());
        assert!(SliceNackRequest::new(1, 1, vec![3, 2]).is_none());
        assert!(SliceNackRequest::new(1, 1, vec![4, 4]).is_none());
        assert!(
            SliceNackRequest {
                frame_id: 1,
                stream_gen: 1,
                indices: vec![5, 5],
            }
            .encode()
            .is_none()
        );

        // Wrong magic.
        let mut bad_magic = single_bytes.to_vec();
        bad_magic[0..4].copy_from_slice(b"NOPE");
        assert!(SliceNackRequest::decode(&bad_magic).is_none());

        // Count == 0.
        let mut count_zero = single_bytes.to_vec();
        count_zero[12] = 0;
        assert!(SliceNackRequest::decode(&count_zero).is_none());

        // Count == 17.
        let mut count_17 = full_bytes.to_vec();
        count_17[12] = 17;
        count_17.extend_from_slice(&32u16.to_le_bytes());
        assert!(SliceNackRequest::decode(&count_17).is_none());

        // Non-zero flags.
        let mut bad_flags = single_bytes.to_vec();
        bad_flags[13] = 1;
        assert!(SliceNackRequest::decode(&bad_flags).is_none());

        // Truncated buffer.
        assert!(SliceNackRequest::decode(&single_bytes[..single_bytes.len() - 1]).is_none());

        // Trailing garbage.
        let mut trailing = single_bytes.to_vec();
        trailing.push(0xAA);
        assert!(SliceNackRequest::decode(&trailing).is_none());

        // Unsorted indices on wire.
        let mut unsorted = single_bytes.to_vec();
        unsorted[12] = 2;
        unsorted[14..16].copy_from_slice(&5u16.to_le_bytes());
        unsorted.extend_from_slice(&4u16.to_le_bytes());
        assert!(SliceNackRequest::decode(&unsorted).is_none());

        // Duplicate indices on wire.
        let mut dup = single_bytes.to_vec();
        dup[12] = 2;
        dup[14..16].copy_from_slice(&5u16.to_le_bytes());
        dup.extend_from_slice(&5u16.to_le_bytes());
        assert!(SliceNackRequest::decode(&dup).is_none());
    }

    #[test]
    fn reassembler_selective_nack_interior_and_tail_recovery() {
        let cfg = SliceConfig {
            fec_group_size: 0,
            ..SliceConfig::default()
        };
        let frame = sample_frame(1, 6_000, false);
        let slices = slice_encoded_frame(&frame, 1_452, cfg);
        assert!(slices.len() >= 5, "need >= 5 slices (got {})", slices.len());

        // Interior hole with >= 2 strictly higher slices fires immediately (no debounce).
        let mut rx = FrameReassembler::new(4);
        assert!(
            rx.push_datagram_bytes_at(slices[0].clone(), 1_000)
                .unwrap()
                .is_none()
        );
        assert!(
            rx.push_datagram_bytes_at(slices[2].clone(), 1_010)
                .unwrap()
                .is_none()
        );
        // Only 1 higher slice so far and < 750 us elapsed -> wait.
        assert!(rx.poll_nacks(1_100, 2_000, 9, true).is_empty());
        assert!(
            rx.push_datagram_bytes_at(slices[3].clone(), 1_020)
                .unwrap()
                .is_none()
        );
        let reqs = rx.poll_nacks(1_020, 2_000, 9, true);
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].frame_id, 1);
        assert_eq!(reqs[0].stream_gen, 9);
        assert_eq!(reqs[0].indices, vec![1]);

        // Regression: after retransmitted interior slice arrives at >= min_spacing while tail
        // slices are still missing, next_nack_check_us must wait for 750 us silence (never spin
        // at now_us).
        assert!(
            rx.push_datagram_bytes_at(slices[1].clone(), 3_500)
                .unwrap()
                .is_none()
        );
        assert!(rx.poll_nacks(3_500, 2_000, 9, true).is_empty());
        assert_eq!(rx.next_nack_check_us(3_500, 2_000, 9, true), Some(4_250));
        assert!(rx.next_nack_check_us(3_500, 2_000, 0, true).is_none());

        // Tail slice dropped: no NACK until 750 us silence elapsed, then recovers cleanly.
        let mut rx_tail = FrameReassembler::new(4);
        for slice in &slices[..slices.len() - 1] {
            assert!(
                rx_tail
                    .push_datagram_bytes_at(slice.clone(), 5_000)
                    .unwrap()
                    .is_none()
            );
        }
        assert_eq!(
            rx_tail.next_nack_check_us(5_000, 2_000, 9, true),
            Some(5_750)
        );
        assert!(rx_tail.poll_nacks(5_749, 2_000, 9, true).is_empty());
        let tail_reqs = rx_tail.poll_nacks(5_750, 2_000, 9, true);
        assert_eq!(tail_reqs.len(), 1);
        assert_eq!(tail_reqs[0].indices, vec![(slices.len() - 1) as u16]);

        // Retransmitted tail slice completes frame with 0 drops and no IDR forced.
        let done = rx_tail
            .push_datagram_bytes_at(slices[slices.len() - 1].clone(), 7_000)
            .unwrap()
            .expect("retransmitted tail slice completes frame");
        assert_eq!(done.frame_id, 1);
        assert_eq!(done.hvcc_payload, frame.hvcc_payload);
        assert!(!rx_tail.needs_keyframe());
        assert!(rx_tail.drain_drops().is_empty());
    }

    #[test]
    fn reassembler_nack_respects_needs_keyframe_cap_and_disabled() {
        let cfg = SliceConfig {
            fec_group_size: 0,
            ..SliceConfig::default()
        };
        let pframe = sample_frame(1, 6_000, false);
        let p_slices = slice_encoded_frame(&pframe, 1_452, cfg);
        let kframe = sample_frame(2, 6_000, true);
        let k_slices = slice_encoded_frame(&kframe, 1_452, cfg);

        let mut rx = FrameReassembler::new(4);
        rx.mark_decode_error();
        assert!(rx.needs_keyframe());

        for slice in [
            p_slices[0].clone(),
            p_slices[2].clone(),
            p_slices[3].clone(),
        ] {
            let _ = rx.push_datagram_bytes_at(slice, 1_000).unwrap();
        }
        // P-frames must never be NACKed while awaiting a keyframe.
        assert!(rx.poll_nacks(2_000, 2_000, 3, true).is_empty());
        assert!(rx.next_nack_check_us(2_000, 2_000, 3, true).is_none());

        for slice in [
            k_slices[0].clone(),
            k_slices[2].clone(),
            k_slices[3].clone(),
        ] {
            let _ = rx.push_datagram_bytes_at(slice, 2_000).unwrap();
        }
        // Disabled, high RTT (>= 12 ms), or stream_gen == 0 never emit NACKs or schedule wakes.
        assert!(rx.poll_nacks(2_000, 2_000, 3, false).is_empty());
        assert!(rx.poll_nacks(2_000, NACK_MAX_RTT_US, 3, true).is_empty());
        assert!(rx.poll_nacks(2_000, 2_000, 0, true).is_empty());
        assert!(rx.next_nack_check_us(2_000, 2_000, 3, false).is_none());
        assert!(rx.next_nack_check_us(2_000, 2_000, 0, true).is_none());

        // Keyframe IS NACKed, capped at 2 NACKs with min spacing max(rtt, 2 ms).
        let first = rx.poll_nacks(2_000, 1_000, 3, true);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].frame_id, 2);
        assert_eq!(first[0].indices, vec![1]);
        assert!(rx.poll_nacks(3_999, 1_000, 3, true).is_empty());
        let second = rx.poll_nacks(4_000, 1_000, 3, true);
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].frame_id, 2);
        assert!(rx.poll_nacks(10_000, 1_000, 3, true).is_empty());
        assert!(rx.next_nack_check_us(10_000, 1_000, 3, true).is_none());
    }

    #[test]
    fn reassembler_nack_holds_eviction_until_nack_deadline() {
        let cfg = SliceConfig {
            fec_group_size: 0,
            ..SliceConfig::default()
        };
        let f1 = sample_frame(1, 7_500, false);
        let f2 = sample_frame(2, 1_200, false);
        let s1 = slice_encoded_frame(&f1, 1_452, cfg);
        let s2 = slice_encoded_frame(&f2, 1_452, cfg);
        assert!(s1.len() >= 6);
        assert_eq!(s2.len(), 1);

        // Even with reorder_grace_us == 0, an active NACK holds frame 2 until nack_deadline_us.
        let mut rx = FrameReassembler::new(4);
        assert!(
            rx.push_datagram_bytes_at(s1[0].clone(), 1_000)
                .unwrap()
                .is_none()
        );
        assert!(
            rx.push_datagram_bytes_at(s1[4].clone(), 1_010)
                .unwrap()
                .is_none()
        );
        assert!(
            rx.push_datagram_bytes_at(s1[5].clone(), 1_020)
                .unwrap()
                .is_none()
        );
        let nacks = rx.poll_nacks(1_020, 4_000, 5, true);
        assert_eq!(nacks.len(), 1);
        assert_eq!(nacks[0].indices, vec![1, 2, 3]);
        // Budget = min(15_000, 2 * 4_000 + 3_000) = 11_000 -> deadline = 12_020.
        assert!(
            rx.push_datagram_bytes_at(s2[0].clone(), 3_000)
                .unwrap()
                .is_none()
        );
        assert_eq!(rx.next_grace_deadline_us(), Some(12_020));
        assert!(rx.poll_ready_at(11_999).unwrap().is_none());

        // Retransmitted slices arrive before deadline -> both frames emit with 0 drops / 0 IDR.
        assert!(
            rx.push_datagram_bytes_at(s1[1].clone(), 5_000)
                .unwrap()
                .is_none()
        );
        assert!(
            rx.push_datagram_bytes_at(s1[2].clone(), 5_010)
                .unwrap()
                .is_none()
        );
        let out1 = rx
            .push_datagram_bytes_at(s1[3].clone(), 5_020)
            .unwrap()
            .expect("frame 1 completes before deadline");
        let out2 = rx
            .poll_ready_at(5_020)
            .unwrap()
            .expect("held frame 2 unblocks immediately");
        assert_eq!(out1.frame_id, 1);
        assert_eq!(out2.frame_id, 2);
        assert!(!rx.needs_keyframe());
        assert!(rx.drain_drops().is_empty());

        // Verify deadline expiry still evicts cleanly if retransmits never return.
        let f3 = sample_frame(3, 7_500, false);
        let f4 = sample_frame(4, 1_200, false);
        let s3 = slice_encoded_frame(&f3, 1_452, cfg);
        let s4 = slice_encoded_frame(&f4, 1_452, cfg);
        let _ = rx.push_datagram_bytes_at(s3[0].clone(), 20_000).unwrap();
        let _ = rx.push_datagram_bytes_at(s3[4].clone(), 20_010).unwrap();
        let _ = rx.push_datagram_bytes_at(s3[5].clone(), 20_020).unwrap();
        assert_eq!(rx.poll_nacks(20_020, 4_000, 5, true).len(), 1);
        assert!(
            rx.push_datagram_bytes_at(s4[0].clone(), 21_000)
                .unwrap()
                .is_none()
        );
        assert_eq!(rx.next_grace_deadline_us(), Some(31_020));
        assert!(rx.poll_ready_at(31_019).unwrap().is_none());
        // Expires at 31_020, evicting 3 and suppressing dependent 4 while latching needs_keyframe.
        assert!(rx.poll_ready_at(31_020).unwrap().is_none());
        assert!(rx.needs_keyframe());
        assert_eq!(rx.stats().frames_dropped_incomplete, 1);
    }

    #[test]
    fn reassembler_nack_releases_unrecoverable_disabled_and_fenced_holds() {
        let cfg = SliceConfig {
            fec_group_size: 0,
            ..SliceConfig::default()
        };
        // 20-slice frame missing 17 slices (> 16 single-SNK1 cap with 0 FEC): must neither NACK
        // nor hold eviction of a subsequent frame.
        let huge = sample_frame(1, 28_000, false);
        let huge_slices = slice_encoded_frame(&huge, 1_452, cfg);
        assert!(huge_slices.len() >= 20);
        let mut rx = FrameReassembler::new(4);
        let _ = rx
            .push_datagram_bytes_at(huge_slices[0].clone(), 1_000)
            .unwrap();
        let _ = rx
            .push_datagram_bytes_at(huge_slices[huge_slices.len() - 2].clone(), 1_010)
            .unwrap();
        let _ = rx
            .push_datagram_bytes_at(huge_slices[huge_slices.len() - 1].clone(), 1_020)
            .unwrap();
        assert!(rx.next_nack_check_us(1_020, 2_000, 5, true).is_none());
        assert!(rx.poll_nacks(1_020, 2_000, 5, true).is_empty());
        assert_eq!(rx.next_grace_deadline_us(), None);

        // Non-zero FEC case: 24 data slices with strided parity (6 parity slices), missing 18
        // data slices (0..=16 and 22 -> two holes in group 4, > 16 single-SNK1 cap): must neither
        // emit truncated NACKs nor hold eviction.
        let fec_cfg = SliceConfig {
            fec_group_size: 4,
            strided_fec: true,
            ..SliceConfig::default()
        };
        let fec_frame = sample_frame(2, 33_500, false);
        let fec_slices = slice_encoded_frame(&fec_frame, 1_452, fec_cfg);
        let data_cnt = VideoSliceHeader::decode(&fec_slices[0])
            .unwrap()
            .data_slices as usize;
        assert!(data_cnt >= 23, "need >= 23 data slices (got {data_cnt})");
        let mut rx_fec = FrameReassembler::new(4);
        for slice in &fec_slices {
            let hdr = VideoSliceHeader::decode(slice).unwrap();
            let keep = if hdr.is_parity() {
                true
            } else {
                let idx = hdr.slice_idx as usize;
                idx > 16 && idx != 22
            };
            if keep {
                let _ = rx_fec.push_datagram_bytes_at(slice.clone(), 1_000).unwrap();
            }
        }
        assert!(rx_fec.next_nack_check_us(2_000, 2_000, 5, true).is_none());
        assert!(rx_fec.poll_nacks(2_000, 2_000, 5, true).is_empty());
        assert_eq!(rx_fec.next_grace_deadline_us(), None);

        // Disabling NACK releases any active eviction hold immediately.
        let f1 = sample_frame(10, 7_500, false);
        let f2 = sample_frame(11, 1_200, false);
        let s1 = slice_encoded_frame(&f1, 1_452, cfg);
        let s2 = slice_encoded_frame(&f2, 1_452, cfg);
        let mut rx2 = FrameReassembler::new(4);
        let _ = rx2.push_datagram_bytes_at(s1[0].clone(), 1_000).unwrap();
        let _ = rx2.push_datagram_bytes_at(s1[4].clone(), 1_010).unwrap();
        let _ = rx2.push_datagram_bytes_at(s1[5].clone(), 1_020).unwrap();
        assert_eq!(rx2.poll_nacks(1_020, 4_000, 5, true).len(), 1);
        let _ = rx2.push_datagram_bytes_at(s2[0].clone(), 2_000).unwrap();
        assert_eq!(rx2.next_grace_deadline_us(), Some(12_020));
        // Path switch disables NACK -> hold cleared immediately.
        assert!(rx2.poll_nacks(2_500, 4_000, 5, false).is_empty());
        assert_eq!(rx2.next_grace_deadline_us(), None);

        // Fencing on shadow upgrade / stream_gen change prevents old incomplete frames from
        // being NACKed under the new generation and drops their hold.
        let mut rx3 = FrameReassembler::new(4);
        let _ = rx3.push_datagram_bytes_at(s1[0].clone(), 1_000).unwrap();
        let _ = rx3.push_datagram_bytes_at(s1[4].clone(), 1_010).unwrap();
        let _ = rx3.push_datagram_bytes_at(s1[5].clone(), 1_020).unwrap();
        rx3.fence_nack_state();
        assert!(rx3.next_nack_check_us(1_020, 2_000, 6, true).is_none());
        assert!(rx3.poll_nacks(1_020, 2_000, 6, true).is_empty());
    }

    #[test]
    fn gdr_flag_has_no_collision_and_magic_is_gdr1() {
        assert_eq!(MAGIC_GDR1, *b"GDR1");
        let existing_flags = FLAG_KEYFRAME
            | FLAG_HAS_PARAM_SETS
            | FLAG_IDLE_HEARTBEAT
            | FLAG_HAS_EXT_META
            | FLAG_FEC_STRIDED;
        assert_eq!(FLAG_GDR_RECOVERY & existing_flags, 0);
        assert_eq!(
            FLAG_GDR_WAVE_START & (existing_flags | FLAG_GDR_RECOVERY),
            0
        );
        assert_eq!(FLAG_GDR_RECOVERY & 0xFF00, 0);
        assert_eq!(FLAG_GDR_WAVE_START & 0xFF00, 0);

        let frame = sample_frame(1, 2_000, false);
        let slices = slice_encoded_frame_with_flags(
            &frame,
            1_200,
            SliceConfig::default(),
            false,
            FLAG_GDR_RECOVERY | FLAG_GDR_WAVE_START,
        );
        assert!(!slices.is_empty());
        for s in &slices {
            let hdr = VideoSliceHeader::decode(s).expect("valid slice header");
            assert_ne!(hdr.flags & FLAG_GDR_RECOVERY, 0);
            assert_ne!(hdr.flags & FLAG_GDR_WAVE_START, 0);
            assert_eq!(hdr.flags & FLAG_KEYFRAME, 0);
        }
    }

    #[test]
    fn gdr_legacy_mode_suppresses_p_frames_until_idr() {
        let mut rx = FrameReassembler::new(4);
        assert!(!rx.gdr_enabled());
        let cfg = SliceConfig {
            fec_group_size: 0,
            ..SliceConfig::default()
        };

        // Deliver initial keyframe (id=1).
        let kf = sample_frame(1, 2_000, true);
        for s in slice_encoded_frame(&kf, 1_200, cfg) {
            let _ = rx.push_datagram_bytes_at(s, 1_000).unwrap();
        }
        assert!(!rx.needs_keyframe());

        // Drop frame 2 completely, then send frame 3 flagged with FLAG_GDR_RECOVERY | WAVE_START.
        let p3 = sample_frame(3, 1_000, false);
        let mut out3 = None;
        for s in slice_encoded_frame_with_flags(
            &p3,
            1_200,
            cfg,
            false,
            FLAG_GDR_RECOVERY | FLAG_GDR_WAVE_START,
        ) {
            if let Some(f) = rx.push_datagram_bytes_at(s, 2_000).unwrap() {
                out3 = Some(f);
            }
        }
        assert!(out3.is_none(), "legacy peer must suppress GDR wave P-frame");
        assert!(rx.needs_keyframe());
        assert_eq!(rx.stats().frames_suppressed_awaiting_keyframe, 1);
        assert_eq!(rx.stats().frames_gdr_recovery_admitted, 0);

        // Fresh IDR clears suppression.
        let kf4 = sample_frame(4, 2_000, true);
        let mut out4 = None;
        for s in slice_encoded_frame(&kf4, 1_200, cfg) {
            if let Some(f) = rx.push_datagram_bytes_at(s, 3_000).unwrap() {
                out4 = Some(f);
            }
        }
        assert_eq!(out4.expect("IDR admitted").frame_id, 4);
        assert!(!rx.needs_keyframe());
    }

    #[test]
    fn gdr_negotiated_mode_admits_wave_and_clears_on_completion() {
        let mut rx = FrameReassembler::new(4)
            .with_gdr_enabled(true)
            .with_gdr_wave_expected_frames(3)
            .with_gdr_recovery_timeout_us(200_000);
        assert!(rx.gdr_enabled());
        assert_eq!(rx.gdr_wave_expected_frames(), 3);
        let cfg = SliceConfig {
            fec_group_size: 0,
            ..SliceConfig::default()
        };

        // Initial IDR (id=1).
        let kf = sample_frame(1, 2_000, true);
        let mut got = None;
        for s in slice_encoded_frame(&kf, 1_200, cfg) {
            got = rx.push_datagram_bytes_at(s, 1_000).unwrap().or(got);
        }
        assert_eq!(got.unwrap().frame_id, 1);

        // Drop frame 2 entirely; frame 3 arrives as an unflagged P-frame before host learns of loss.
        let p3 = sample_frame(3, 1_000, false);
        let mut out3 = None;
        for s in slice_encoded_frame(&p3, 1_200, cfg) {
            out3 = rx.push_datagram_bytes_at(s, 17_000).unwrap().or(out3);
        }
        assert!(out3.is_none(), "unflagged P-frame after loss is suppressed");
        assert!(rx.needs_keyframe());
        assert!(!rx.gdr_wave_active());
        assert!(!rx.gdr_fallback_to_idr());

        // Host starts a 3-frame contiguous GDR recovery wave (ids 4, 5, 6).
        for (idx, fid) in [4u32, 5, 6].into_iter().enumerate() {
            let p = sample_frame(fid, 1_200, false);
            let ts = 33_000 + idx as u64 * 16_000;
            let flags = if idx == 0 {
                FLAG_GDR_RECOVERY | FLAG_GDR_WAVE_START
            } else {
                FLAG_GDR_RECOVERY
            };
            let mut out = None;
            for s in slice_encoded_frame_with_flags(&p, 1_200, cfg, false, flags) {
                out = rx.push_datagram_bytes_at(s, ts).unwrap().or(out);
            }
            assert_eq!(
                out.expect("GDR recovery frame must be admitted").frame_id,
                fid
            );
            if idx < 2 {
                assert!(rx.gdr_wave_active());
                assert_eq!(rx.gdr_wave_last_frame_id(), Some(fid));
                assert_eq!(rx.gdr_wave_contiguous_count(), (idx + 1) as u16);
                assert_eq!(rx.gdr_recovery_frames_seen(), (idx + 1) as u32);
                assert!(rx.needs_keyframe());
            } else {
                // Completing the 3rd contiguous frame clears wave state and `needs_keyframe`.
                assert!(!rx.gdr_wave_active());
                assert_eq!(rx.gdr_wave_last_frame_id(), None);
                assert_eq!(rx.gdr_wave_contiguous_count(), 0);
                assert_eq!(rx.gdr_recovery_frames_seen(), 0);
                assert!(!rx.needs_keyframe());
            }
        }
        assert_eq!(rx.stats().frames_gdr_recovery_admitted, 3);
        assert_eq!(rx.stats().frames_suppressed_awaiting_keyframe, 1);

        // First clean non-GDR P-frame (id=7) completes the wave and clears recovery state.
        let p7 = sample_frame(7, 1_000, false);
        let mut out7 = None;
        for s in slice_encoded_frame(&p7, 1_200, cfg) {
            out7 = rx.push_datagram_bytes_at(s, 82_000).unwrap().or(out7);
        }
        assert_eq!(out7.expect("post-wave P-frame admitted").frame_id, 7);
        assert!(!rx.gdr_wave_active());
        assert!(!rx.needs_keyframe());
        assert_eq!(rx.gdr_wave_contiguous_count(), 0);
        assert_eq!(rx.gdr_wave_last_frame_id(), None);
    }

    #[test]
    fn gdr_missing_frame_mid_wave_aborts_and_latches_idr() {
        let mut rx = FrameReassembler::new(4)
            .with_gdr_enabled(true)
            .with_gdr_wave_expected_frames(3)
            .with_gdr_recovery_timeout_us(200_000);
        let cfg = SliceConfig {
            fec_group_size: 0,
            ..SliceConfig::default()
        };

        // Deliver IDR (id=1) and clean P-frame (id=2).
        for (fid, ts) in [(1u32, 1_000u64), (2, 17_000)] {
            let mut out = None;
            for s in slice_encoded_frame(&sample_frame(fid, 1_500, fid == 1), 1_200, cfg) {
                out = rx.push_datagram_bytes_at(s, ts).unwrap().or(out);
            }
            assert_eq!(out.expect("baseline frame").frame_id, fid);
        }
        assert!(!rx.needs_keyframe());

        // Lose frame 3 -> receive GDR wave-start frame 4.
        let mut out4 = None;
        for s in slice_encoded_frame_with_flags(
            &sample_frame(4, 1_200, false),
            1_200,
            cfg,
            false,
            FLAG_GDR_RECOVERY | FLAG_GDR_WAVE_START,
        ) {
            out4 = rx.push_datagram_bytes_at(s, 49_000).unwrap().or(out4);
        }
        assert_eq!(out4.expect("wave start frame 4 admitted").frame_id, 4);
        assert!(rx.gdr_wave_active());
        assert_eq!(rx.gdr_wave_contiguous_count(), 1);
        assert!(
            rx.needs_keyframe(),
            "incomplete wave must keep needs_keyframe latched"
        );

        // Drop frame 5 -> receive GDR frame 6 (gap mid-wave).
        let mut out6 = None;
        for s in slice_encoded_frame_with_flags(
            &sample_frame(6, 1_200, false),
            1_200,
            cfg,
            false,
            FLAG_GDR_RECOVERY,
        ) {
            out6 = rx.push_datagram_bytes_at(s, 81_000).unwrap().or(out6);
        }
        assert!(out6.is_none(), "mid-wave gap must reject frame 6");
        assert!(!rx.gdr_wave_active());
        assert_eq!(rx.gdr_wave_contiguous_count(), 0);
        assert_eq!(rx.gdr_wave_last_frame_id(), None);
        assert!(rx.gdr_fallback_to_idr());
        assert!(rx.needs_keyframe());

        // Receive ordinary P-frame 7 -> MUST be rejected and keep needs_keyframe latched.
        let mut out7 = None;
        for s in slice_encoded_frame(&sample_frame(7, 1_200, false), 1_200, cfg) {
            out7 = rx.push_datagram_bytes_at(s, 97_000).unwrap().or(out7);
        }
        assert!(
            out7.is_none(),
            "ordinary frame 7 must be rejected after wave abort"
        );
        assert!(rx.needs_keyframe());
        assert!(rx.gdr_fallback_to_idr());

        // Even a fresh GDR wave-start (id=8) stays blocked until a real IDR arrives.
        let mut out8 = None;
        for s in slice_encoded_frame_with_flags(
            &sample_frame(8, 1_200, false),
            1_200,
            cfg,
            false,
            FLAG_GDR_RECOVERY | FLAG_GDR_WAVE_START,
        ) {
            out8 = rx.push_datagram_bytes_at(s, 113_000).unwrap().or(out8);
        }
        assert!(
            out8.is_none(),
            "post-abort GDR frame must remain suppressed until IDR"
        );
        assert!(rx.needs_keyframe());

        // Only a subsequent IDR (id=9) clears needs_keyframe and fallback latch.
        let mut out9 = None;
        for s in slice_encoded_frame(&sample_frame(9, 2_000, true), 1_200, cfg) {
            out9 = rx.push_datagram_bytes_at(s, 129_000).unwrap().or(out9);
        }
        assert_eq!(out9.expect("IDR clears latch").frame_id, 9);
        assert!(!rx.needs_keyframe());
        assert!(!rx.gdr_fallback_to_idr());
    }

    #[test]
    fn gdr_rejects_premature_p_frame_missing_wave_start_and_eviction() {
        let cfg = SliceConfig {
            fec_group_size: 0,
            ..SliceConfig::default()
        };

        // Case 1: GDR frame without FLAG_GDR_WAVE_START after loss cannot start a wave.
        let mut rx1 = FrameReassembler::new(4)
            .with_gdr_enabled(true)
            .with_gdr_wave_expected_frames(3);
        for s in slice_encoded_frame(&sample_frame(1, 1_500, true), 1_200, cfg) {
            let _ = rx1.push_datagram_bytes_at(s, 1_000).unwrap();
        }
        let mut out3 = None;
        for s in slice_encoded_frame_with_flags(
            &sample_frame(3, 1_200, false),
            1_200,
            cfg,
            false,
            FLAG_GDR_RECOVERY,
        ) {
            out3 = rx1.push_datagram_bytes_at(s, 17_000).unwrap().or(out3);
        }
        assert!(out3.is_none());
        assert!(rx1.needs_keyframe());
        assert!(rx1.gdr_fallback_to_idr());

        // Case 2: Ordinary P-frame before wave reaches expected length aborts and latches IDR.
        let mut rx2 = FrameReassembler::new(4)
            .with_gdr_enabled(true)
            .with_gdr_wave_expected_frames(3);
        for s in slice_encoded_frame(&sample_frame(1, 1_500, true), 1_200, cfg) {
            let _ = rx2.push_datagram_bytes_at(s, 1_000).unwrap();
        }
        let mut out3 = None;
        for s in slice_encoded_frame_with_flags(
            &sample_frame(3, 1_200, false),
            1_200,
            cfg,
            false,
            FLAG_GDR_RECOVERY | FLAG_GDR_WAVE_START,
        ) {
            out3 = rx2.push_datagram_bytes_at(s, 17_000).unwrap().or(out3);
        }
        assert_eq!(out3.unwrap().frame_id, 3);
        let mut out4 = None;
        for s in slice_encoded_frame(&sample_frame(4, 1_200, false), 1_200, cfg) {
            out4 = rx2.push_datagram_bytes_at(s, 33_000).unwrap().or(out4);
        }
        assert!(out4.is_none());
        assert!(!rx2.gdr_wave_active());
        assert!(rx2.gdr_fallback_to_idr());
        assert!(rx2.needs_keyframe());

        // Case 3: Capacity eviction mid-wave aborts wave and latches IDR.
        let mut rx3 = FrameReassembler::new(2)
            .with_gdr_enabled(true)
            .with_gdr_wave_expected_frames(3);
        for s in slice_encoded_frame(&sample_frame(1, 1_500, true), 1_200, cfg) {
            let _ = rx3.push_datagram_bytes_at(s, 1_000).unwrap();
        }
        for s in slice_encoded_frame_with_flags(
            &sample_frame(3, 1_200, false),
            1_200,
            cfg,
            false,
            FLAG_GDR_RECOVERY | FLAG_GDR_WAVE_START,
        ) {
            let _ = rx3.push_datagram_bytes_at(s, 17_000).unwrap();
        }
        assert!(rx3.gdr_wave_active());
        // Inject 1 slice each of frames 4, 5, 6 (multi-slice) so frame 4 is evicted incomplete.
        for fid in [4u32, 5, 6] {
            let slices = slice_encoded_frame_with_flags(
                &sample_frame(fid, 3_000, false),
                1_200,
                cfg,
                false,
                FLAG_GDR_RECOVERY,
            );
            let _ = rx3
                .push_datagram_bytes_at(slices[0].clone(), 33_000 + u64::from(fid) * 1_000)
                .unwrap();
        }
        assert!(!rx3.gdr_wave_active());
        assert!(rx3.gdr_fallback_to_idr());
        assert!(rx3.needs_keyframe());
    }

    #[test]
    fn gdr_notify_decoder_failure_disables_gdr_and_latches_idr() {
        let mut rx = FrameReassembler::new(4)
            .with_gdr_enabled(true)
            .with_gdr_wave_expected_frames(3);
        let cfg = SliceConfig {
            fec_group_size: 0,
            ..SliceConfig::default()
        };

        for s in slice_encoded_frame(&sample_frame(1, 1_500, true), 1_200, cfg) {
            let _ = rx.push_datagram_bytes_at(s, 1_000).unwrap();
        }
        for s in slice_encoded_frame_with_flags(
            &sample_frame(3, 1_200, false),
            1_200,
            cfg,
            false,
            FLAG_GDR_RECOVERY | FLAG_GDR_WAVE_START,
        ) {
            let _ = rx.push_datagram_bytes_at(s, 17_000).unwrap();
        }
        assert!(rx.gdr_wave_active());

        rx.notify_decoder_gdr_failure();
        assert!(!rx.gdr_enabled());
        assert!(!rx.gdr_wave_active());
        assert!(rx.gdr_fallback_to_idr());
        assert!(rx.needs_keyframe());

        // IDR clears needs_keyframe, but GDR MUST remain disabled for the session.
        let mut out4 = None;
        for s in slice_encoded_frame(&sample_frame(4, 2_000, true), 1_200, cfg) {
            out4 = rx.push_datagram_bytes_at(s, 33_000).unwrap().or(out4);
        }
        assert_eq!(out4.unwrap().frame_id, 4);
        assert!(!rx.needs_keyframe());
        assert!(!rx.gdr_enabled());

        // Subsequent loss (drop frame 5) must reject GDR wave-start frame 6 until another IDR.
        let mut out6 = None;
        for s in slice_encoded_frame_with_flags(
            &sample_frame(6, 1_200, false),
            1_200,
            cfg,
            false,
            FLAG_GDR_RECOVERY | FLAG_GDR_WAVE_START,
        ) {
            out6 = rx.push_datagram_bytes_at(s, 49_000).unwrap().or(out6);
        }
        assert!(out6.is_none());
        assert!(rx.needs_keyframe());
    }

    #[test]
    fn gdr_negotiated_mode_falls_back_to_idr_on_stall_or_timeout() {
        let mut rx = FrameReassembler::new(4)
            .with_gdr_enabled(true)
            .with_gdr_wave_expected_frames(3)
            .with_gdr_recovery_timeout_us(100_000);
        let cfg = SliceConfig {
            fec_group_size: 0,
            ..SliceConfig::default()
        };

        // Initial IDR (id=1).
        for s in slice_encoded_frame(&sample_frame(1, 2_000, true), 1_200, cfg) {
            let _ = rx.push_datagram_bytes_at(s, 1_000).unwrap();
        }

        // Frame 2 lost; frame 3 starts GDR wave at t=17_000 us.
        let mut out3 = None;
        for s in slice_encoded_frame_with_flags(
            &sample_frame(3, 1_200, false),
            1_200,
            cfg,
            false,
            FLAG_GDR_RECOVERY | FLAG_GDR_WAVE_START,
        ) {
            out3 = rx.push_datagram_bytes_at(s, 17_000).unwrap().or(out3);
        }
        assert_eq!(out3.expect("wave start admitted").frame_id, 3);
        assert!(rx.gdr_wave_active());
        assert!(rx.needs_keyframe());

        // Wave stalls past timeout (100 ms elapsed from 17_000 us -> 117_000 us).
        assert!(!rx.poll_gdr_timeout_at(116_999));
        assert!(rx.poll_gdr_timeout_at(117_000));
        assert!(!rx.gdr_wave_active());
        assert!(rx.gdr_fallback_to_idr());
        assert!(rx.needs_keyframe());

        // Late FLAG_GDR_RECOVERY frame after timeout MUST be suppressed until a real IDR arrives.
        let mut out4 = None;
        for s in slice_encoded_frame_with_flags(
            &sample_frame(4, 1_200, false),
            1_200,
            cfg,
            false,
            FLAG_GDR_RECOVERY | FLAG_GDR_WAVE_START,
        ) {
            out4 = rx.push_datagram_bytes_at(s, 120_000).unwrap().or(out4);
        }
        assert!(out4.is_none(), "post-timeout GDR frame must be suppressed");
        assert!(rx.needs_keyframe());

        // Full IDR resets timeout latch and restores normal operation (and future GDR waves).
        let mut out5 = None;
        for s in slice_encoded_frame(&sample_frame(5, 2_000, true), 1_200, cfg) {
            out5 = rx.push_datagram_bytes_at(s, 130_000).unwrap().or(out5);
        }
        assert_eq!(out5.expect("IDR recovers").frame_id, 5);
        assert!(!rx.needs_keyframe());
        assert!(!rx.gdr_fallback_to_idr());

        // Drop frame 6; frame 7 starts a fresh GDR wave cleanly.
        let mut out7 = None;
        for s in slice_encoded_frame_with_flags(
            &sample_frame(7, 1_200, false),
            1_200,
            cfg,
            false,
            FLAG_GDR_RECOVERY | FLAG_GDR_WAVE_START,
        ) {
            out7 = rx.push_datagram_bytes_at(s, 146_000).unwrap().or(out7);
        }
        assert_eq!(out7.expect("post-IDR GDR wave admitted").frame_id, 7);
        assert!(rx.gdr_wave_active());
    }

    #[test]
    fn gdr_restarted_wave_requires_full_contiguous_window_before_clearing_latch() {
        let mut rx = FrameReassembler::new(4)
            .with_gdr_enabled(true)
            .with_gdr_wave_expected_frames(3);
        let cfg = SliceConfig {
            fec_group_size: 0,
            ..SliceConfig::default()
        };

        // IDR(1), then drop frame 2.
        let mut out1 = None;
        for s in slice_encoded_frame(&sample_frame(1, 2_000, true), 1_200, cfg) {
            out1 = rx.push_datagram_bytes_at(s, 1_000).unwrap().or(out1);
        }
        assert_eq!(out1.unwrap().frame_id, 1);

        // START(3) begins wave 1 (count=1, needs_keyframe=true).
        let mut out3 = None;
        for s in slice_encoded_frame_with_flags(
            &sample_frame(3, 1_200, false),
            1_200,
            cfg,
            false,
            FLAG_GDR_RECOVERY | FLAG_GDR_WAVE_START,
        ) {
            out3 = rx.push_datagram_bytes_at(s, 33_000).unwrap().or(out3);
        }
        assert_eq!(out3.unwrap().frame_id, 3);
        assert!(rx.gdr_wave_active());
        assert_eq!(rx.gdr_wave_contiguous_count(), 1);
        assert!(rx.needs_keyframe());

        // START(4) restarts wave from block 0 (count resets to 1, needs_keyframe=true).
        let mut out4 = None;
        for s in slice_encoded_frame_with_flags(
            &sample_frame(4, 1_200, false),
            1_200,
            cfg,
            false,
            FLAG_GDR_RECOVERY | FLAG_GDR_WAVE_START,
        ) {
            out4 = rx.push_datagram_bytes_at(s, 49_000).unwrap().or(out4);
        }
        assert_eq!(out4.unwrap().frame_id, 4);
        assert!(rx.gdr_wave_active());
        assert_eq!(rx.gdr_wave_contiguous_count(), 1);
        assert_eq!(rx.gdr_wave_last_frame_id(), Some(4));
        assert!(rx.needs_keyframe());

        // RECOVERY(5) is only frame 2 of the restarted wave: needs_keyframe MUST stay true.
        let mut out5 = None;
        for s in slice_encoded_frame_with_flags(
            &sample_frame(5, 1_200, false),
            1_200,
            cfg,
            false,
            FLAG_GDR_RECOVERY,
        ) {
            out5 = rx.push_datagram_bytes_at(s, 65_000).unwrap().or(out5);
        }
        assert_eq!(out5.unwrap().frame_id, 5);
        assert!(rx.gdr_wave_active());
        assert_eq!(rx.gdr_wave_contiguous_count(), 2);
        assert!(rx.needs_keyframe());

        // RECOVERY(6) completes all 3 contiguous frames of the restarted wave.
        let mut out6 = None;
        for s in slice_encoded_frame_with_flags(
            &sample_frame(6, 1_200, false),
            1_200,
            cfg,
            false,
            FLAG_GDR_RECOVERY,
        ) {
            out6 = rx.push_datagram_bytes_at(s, 81_000).unwrap().or(out6);
        }
        assert_eq!(out6.unwrap().frame_id, 6);
        assert!(!rx.gdr_wave_active());
        assert_eq!(rx.gdr_wave_contiguous_count(), 0);
        assert_eq!(rx.gdr_wave_last_frame_id(), None);
        assert!(!rx.needs_keyframe());
    }

    #[test]
    fn gdr_completed_wave_never_times_out_during_subsequent_idle() {
        let mut rx = FrameReassembler::new(4)
            .with_gdr_enabled(true)
            .with_gdr_wave_expected_frames(3);
        let cfg = SliceConfig {
            fec_group_size: 0,
            ..SliceConfig::default()
        };

        // Initial IDR (id=1).
        for s in slice_encoded_frame(&sample_frame(1, 2_000, true), 1_200, cfg) {
            let _ = rx.push_datagram_bytes_at(s, 1_000).unwrap();
        }

        // Lose frame 2, then complete a 3-frame contiguous GDR wave (ids 3, 4, 5).
        for (idx, fid) in [3u32, 4, 5].into_iter().enumerate() {
            let ts = 17_000 + idx as u64 * 16_000;
            let flags = if idx == 0 {
                FLAG_GDR_RECOVERY | FLAG_GDR_WAVE_START
            } else {
                FLAG_GDR_RECOVERY
            };
            let mut out = None;
            for s in slice_encoded_frame_with_flags(
                &sample_frame(fid, 1_200, false),
                1_200,
                cfg,
                false,
                flags,
            ) {
                out = rx.push_datagram_bytes_at(s, ts).unwrap().or(out);
            }
            assert_eq!(out.expect("GDR frame admitted").frame_id, fid);
        }
        assert!(!rx.needs_keyframe());
        assert!(!rx.gdr_wave_active());
        assert!(!rx.gdr_fallback_to_idr());
        assert_eq!(rx.gdr_wave_last_frame_id(), None);
        assert_eq!(rx.gdr_wave_contiguous_count(), 0);

        // Idle past 2x DEFAULT_GDR_RECOVERY_TIMEOUT_US and poll readiness.
        let idle_now_us = 49_000 + DEFAULT_GDR_RECOVERY_TIMEOUT_US.saturating_mul(2);
        assert!(!rx.poll_gdr_timeout_at(idle_now_us));
        assert!(rx.poll_ready_at(idle_now_us).unwrap().is_none());
        assert!(!rx.needs_keyframe());
        assert!(!rx.gdr_fallback_to_idr());
        assert!(!rx.gdr_wave_active());
    }

    #[test]
    fn gdr_decoder_failure_permanently_blocks_re_enabling_via_set_gdr_enabled() {
        let mut rx = FrameReassembler::new(4)
            .with_gdr_enabled(true)
            .with_gdr_wave_expected_frames(3);
        let cfg = SliceConfig {
            fec_group_size: 0,
            ..SliceConfig::default()
        };

        for s in slice_encoded_frame(&sample_frame(1, 2_000, true), 1_200, cfg) {
            let _ = rx.push_datagram_bytes_at(s, 1_000).unwrap();
        }
        rx.notify_decoder_gdr_failure();
        assert!(!rx.gdr_enabled());
        assert!(rx.gdr_fallback_to_idr());
        assert!(rx.needs_keyframe());

        // Delayed MAGIC_GDR1 echo must NOT re-enable GDR after decoder failure.
        rx.set_gdr_enabled(true);
        assert!(!rx.gdr_enabled());
        assert!(rx.gdr_fallback_to_idr());
        assert!(rx.needs_keyframe());

        // GDR wave-start frame stays suppressed before IDR.
        let mut out3 = None;
        for s in slice_encoded_frame_with_flags(
            &sample_frame(3, 1_200, false),
            1_200,
            cfg,
            false,
            FLAG_GDR_RECOVERY | FLAG_GDR_WAVE_START,
        ) {
            out3 = rx.push_datagram_bytes_at(s, 17_000).unwrap().or(out3);
        }
        assert!(out3.is_none());
        assert!(rx.needs_keyframe());

        // IDR clears needs_keyframe, but GDR remains permanently disabled even on another echo.
        let mut out4 = None;
        for s in slice_encoded_frame(&sample_frame(4, 2_000, true), 1_200, cfg) {
            out4 = rx.push_datagram_bytes_at(s, 33_000).unwrap().or(out4);
        }
        assert_eq!(out4.unwrap().frame_id, 4);
        assert!(!rx.needs_keyframe());
        rx.set_gdr_enabled(true);
        assert!(!rx.gdr_enabled());

        // Drop frame 5: GDR frame 6 must stay suppressed until another IDR arrives.
        let mut out6 = None;
        for s in slice_encoded_frame_with_flags(
            &sample_frame(6, 1_200, false),
            1_200,
            cfg,
            false,
            FLAG_GDR_RECOVERY | FLAG_GDR_WAVE_START,
        ) {
            out6 = rx.push_datagram_bytes_at(s, 49_000).unwrap().or(out6);
        }
        assert!(out6.is_none());
        assert!(rx.needs_keyframe());
    }
}
