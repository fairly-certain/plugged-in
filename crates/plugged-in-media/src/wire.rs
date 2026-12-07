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

use crate::types::{EncodedFrame, MediaError};

/// 4-byte datagram magic identifying `plugged-in` video slices.
pub const VIDEO_SLICE_MAGIC: [u8; 4] = *b"PIVD";

/// 4-byte datagram magic identifying 120 Hz hardware cursor position datagrams on the Media
/// connection (demultiplexed before `PIVD` frame reassembly).
pub const CURSOR_DATAGRAM_MAGIC: [u8; 4] = *b"PICR";

/// Fixed wire size for [`CursorDatagram`].
pub const CURSOR_DATAGRAM_LEN: usize = 28;

pub const CURSOR_FLAG_VISIBLE: u16 = 1 << 0;

/// Fixed-size, latest-only 120 Hz hardware cursor state carried on Media datagrams.
///
/// Layout (28 bytes, all little-endian):
/// - `0..4`:   magic (`b"PICR"`)
/// - `4..8`:   `stream_gen: u32`
/// - `8..12`:  `epoch: u32`
/// - `12..16`: `seq: u32`
/// - `16..20`: `shape_id: u32`
/// - `20..22`: `flags: u16` (`CURSOR_FLAG_VISIBLE`)
/// - `22..24`: `norm_x_u16: u16` (`0..=65535` mapped to `0.0..=1.0`)
/// - `24..26`: `norm_y_u16: u16` (`0..=65535` mapped to `0.0..=1.0`)
/// - `26..28`: `reserved: u16`
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CursorDatagram {
    pub stream_gen: u32,
    pub epoch: u32,
    pub seq: u32,
    pub shape_id: u32,
    pub visible: bool,
    pub norm_x_u16: u16,
    pub norm_y_u16: u16,
}

impl CursorDatagram {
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
        Self {
            stream_gen,
            epoch,
            seq,
            shape_id,
            visible,
            norm_x_u16: (norm_x.clamp(0.0, 1.0) * 65535.0).round() as u16,
            norm_y_u16: (norm_y.clamp(0.0, 1.0) * 65535.0).round() as u16,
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

    #[inline]
    pub fn encode(&self) -> [u8; CURSOR_DATAGRAM_LEN] {
        let mut out = [0u8; CURSOR_DATAGRAM_LEN];
        out[0..4].copy_from_slice(&CURSOR_DATAGRAM_MAGIC);
        out[4..8].copy_from_slice(&self.stream_gen.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.seq.to_le_bytes());
        out[16..20].copy_from_slice(&self.shape_id.to_le_bytes());
        let flags = if self.visible { CURSOR_FLAG_VISIBLE } else { 0 };
        out[20..22].copy_from_slice(&flags.to_le_bytes());
        out[22..24].copy_from_slice(&self.norm_x_u16.to_le_bytes());
        out[24..26].copy_from_slice(&self.norm_y_u16.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() != CURSOR_DATAGRAM_LEN || buf[0..4] != CURSOR_DATAGRAM_MAGIC {
            return None;
        }
        let flags = u16::from_le_bytes([buf[20], buf[21]]);
        Some(Self {
            stream_gen: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            epoch: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            seq: u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]),
            shape_id: u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]),
            visible: (flags & CURSOR_FLAG_VISIBLE) != 0,
            norm_x_u16: u16::from_le_bytes([buf[22], buf[23]]),
            norm_y_u16: u16::from_le_bytes([buf[24], buf[25]]),
        })
    }
}

/// Monotonic sequence filter for incoming `PICR` cursor datagrams.
#[derive(Clone, Copy, Debug, Default)]
pub struct CursorDatagramFilter {
    last_stream_gen: u32,
    last_epoch: u32,
    last_seq: u32,
    initialized: bool,
}

impl CursorDatagramFilter {
    /// Returns `true` if `pkt` is newer than previously accepted cursor state (ignores stale
    /// reordered UDP/QUIC datagrams while allowing `stream_gen` or `epoch` advances).
    #[inline]
    pub fn accept(&mut self, pkt: CursorDatagram) -> bool {
        if !self.initialized
            || pkt.stream_gen > self.last_stream_gen
            || (pkt.stream_gen == self.last_stream_gen && pkt.epoch > self.last_epoch)
        {
            self.initialized = true;
            self.last_stream_gen = pkt.stream_gen;
            self.last_epoch = pkt.epoch;
            self.last_seq = pkt.seq;
            return true;
        }
        if pkt.stream_gen < self.last_stream_gen || pkt.epoch < self.last_epoch {
            return false;
        }
        // Wrapping serial number comparison (RFC 1982).
        let diff = pkt.seq.wrapping_sub(self.last_seq);
        if diff > 0 && diff < (1u32 << 31) {
            self.last_seq = pkt.seq;
            true
        } else {
            false
        }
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
#[derive(Clone, Copy, Debug)]
pub struct SliceConfig {
    /// Number of data slices per parity slice (`0` disables FEC).
    /// Default `8` gives 12.5% parity overhead and instant 1-drop-per-8-slice recovery.
    pub fec_group_size: usize,
}

impl Default for SliceConfig {
    fn default() -> Self {
        Self { fec_group_size: 8 }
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

/// Stream MTU-clamped QUIC datagrams with explicit control over whether the 32-byte
/// `FLAG_HAS_EXT_META` header is prepended (pass `false` when talking to legacy peers that
/// have not negotiated extended metadata).
pub fn slice_encoded_frame_cb_with_ext<F>(
    frame: &EncodedFrame,
    max_datagram_size: usize,
    cfg: SliceConfig,
    include_ext_meta: bool,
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
    let fec_slices = if group > 0 && data_slices > 0 {
        data_slices.div_ceil(group)
    } else {
        0
    };

    let mut flags = 0u16;
    if frame.is_keyframe {
        flags |= FLAG_KEYFRAME;
    }
    if frame.param_sets.as_ref().is_some_and(|ps| !ps.is_empty()) {
        flags |= FLAG_HAS_PARAM_SETS;
    }
    if has_ext_meta {
        flags |= FLAG_HAS_EXT_META;
    }
    flags = pack_fec_group_flag(flags, group);

    let mut hdr_bytes = [0u8; VIDEO_SLICE_HDR_LEN];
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

        let mut buf = BytesMut::with_capacity(VIDEO_SLICE_HDR_LEN + chunk.len());
        buf.extend_from_slice(&hdr_bytes);
        buf.extend_from_slice(chunk);
        emit(buf.freeze());

        // Accumulate XOR parity inline and emit immediately at each group boundary so parity
        // arrives interleaved right behind its own group instead of trailing the entire frame.
        if fec_slices > 0 {
            group_max_len = group_max_len.max(chunk.len());
            for (dst, &src) in parity.iter_mut().zip(chunk.iter()) {
                *dst ^= src;
            }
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
    pub duplicate_slices: u64,
}

struct InFlightFrame {
    header: VideoSliceHeader,
    /// Local monotonic timestamp when the first slice of this frame arrived.
    first_slice_rx_us: u64,
    /// Inferred uniform slice capacity from slice 0 (or parity slice length).
    slot_len: usize,
    data: Vec<Option<Bytes>>,
    received_data: usize,
    parity: Vec<Option<Bytes>>,
    fec_recovered: bool,
}

impl InFlightFrame {
    fn new(header: VideoSliceHeader, slot_len: usize) -> Self {
        Self {
            header,
            first_slice_rx_us: crate::now_monotonic_us(),
            slot_len,
            data: vec![None; header.data_slices as usize],
            received_data: 0,
            parity: vec![None; header.fec_slices as usize],
            fec_recovered: false,
        }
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
            let first = g * group;
            let last = ((g + 1) * group).min(data_slices);
            let mut missing_idx = None;
            let mut missing_count = 0usize;
            for (idx, slot) in self.data.iter().enumerate().take(last).skip(first) {
                if slot.is_none() {
                    missing_idx = Some(idx);
                    missing_count += 1;
                }
            }
            if missing_count == 1
                && let Some(miss) = missing_idx
            {
                let mut rec = vec![0u8; parity_bytes.len()];
                rec.copy_from_slice(parity_bytes);
                for (idx, slot) in self.data.iter().enumerate().take(last).skip(first) {
                    if idx == miss {
                        continue;
                    }
                    if let Some(other) = slot.as_ref() {
                        for (d, &s) in rec.iter_mut().zip(other.iter()) {
                            *d ^= s;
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
                return Err(MediaError::InvalidBitstream("incomplete frame assembly".into()));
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

/// Bounded low-latency video frame reassembler with proactive FEC recovery and
/// persistent IDR/keyframe recovery latching on post-FEC reference loss.
pub struct FrameReassembler {
    in_flight: BTreeMap<u32, InFlightFrame>,
    last_completed_frame: Option<u32>,
    max_in_flight: usize,
    needs_keyframe: bool,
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
            max_in_flight: max_in_flight.max(2),
            needs_keyframe: false,
            stats: ReassemblerStats::default(),
            pending_drops: Vec::new(),
        }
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
        self.needs_keyframe = true;
    }

    /// Zero-copy [`Bytes`] datagram ingress (avoids per-slice `to_vec()` heap copies).
    pub fn push_datagram_bytes(&mut self, datagram: Bytes) -> Result<Option<EncodedFrame>, MediaError> {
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
        if let Some(last) = self.last_completed_frame
            && hdr.frame_id <= last
        {
            return Ok(None);
        }

        let payload = datagram.slice(VIDEO_SLICE_HDR_LEN..);
        self.stats.slices_received += 1;
        if hdr.is_parity() {
            self.stats.parity_slices_received += 1;
        }

        // Infer uniform slot length ONLY from a guaranteed full-size slice:
        // - single-slice frame -> exact `frame_byte_len`
        // - any non-final data slice (`slice_idx < data_slices - 1`)
        // - any non-final parity group (`parity_idx + 1 < fec_slices`) — NEVER the tail parity
        //   slice, which may cover only a short 1-byte final data slice!
        let inferred_slot_len = if hdr.data_slices == 1 {
            hdr.frame_byte_len as usize
        } else if (!hdr.is_parity() && hdr.slice_idx < hdr.data_slices - 1)
            || (hdr.is_parity()
                && hdr.fec_slices > 1
                && (hdr.slice_idx - hdr.data_slices) + 1 < hdr.fec_slices)
        {
            payload.len()
        } else {
            0
        };

        let entry = self
            .in_flight
            .entry(hdr.frame_id)
            .or_insert_with(|| InFlightFrame::new(hdr, inferred_slot_len));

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
            }
        } else {
            let d_idx = hdr.slice_idx as usize;
            if entry.data[d_idx].is_some() {
                self.stats.duplicate_slices += 1;
            } else {
                entry.data[d_idx] = Some(payload);
                entry.received_data += 1;
            }
        }

        if entry.received_data < hdr.data_slices as usize {
            entry.try_fec_recover();
        }

        let completed = if entry.received_data == hdr.data_slices as usize {
            let frame_id = hdr.frame_id;
            let finished = self.in_flight.remove(&frame_id).expect("entry exists");
            let assembled = finished.assemble()?;
            self.stats.frames_completed += 1;
            if finished.fec_recovered {
                self.stats.frames_fec_recovered += 1;
            }

            // Detect entire-frame gaps (e.g., all slices of an intervening P-frame lost).
            let prev_completed = self.last_completed_frame;
            let had_gap = prev_completed.is_some_and(|prev| frame_id > prev.saturating_add(1));

            // Evict any older incomplete frames so decoder latency never snowballs.
            let stale_ids: Vec<u32> = self
                .in_flight
                .keys()
                .copied()
                .filter(|&id| id < frame_id)
                .collect();
            let had_evictions = !stale_ids.is_empty();
            for &stale in &stale_ids {
                self.in_flight.remove(&stale);
                self.stats.frames_dropped_incomplete += 1;
                self.pending_drops.push(ReassemblerDrop {
                    frame_id: stale,
                    reason: ReassemblerDropReason::IncompleteEvicted,
                });
            }

            // Record any completely missing frame IDs (zero slices received) between
            // `prev_completed` and `frame_id` that were not already accounted for as stale.
            if let Some(prev) = prev_completed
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

            if assembled.is_keyframe {
                self.needs_keyframe = false;
                Some(assembled)
            } else if self.needs_keyframe || had_gap || had_evictions {
                // Reference chain broken: latch IDR request and suppress dependent P-frames
                // until a fresh keyframe arrives.
                self.needs_keyframe = true;
                self.stats.frames_suppressed_awaiting_keyframe += 1;
                self.pending_drops.push(ReassemblerDrop {
                    frame_id,
                    reason: ReassemblerDropReason::SuppressedAwaitingKeyframe,
                });
                None
            } else {
                Some(assembled)
            }
        } else {
            // Bound in-flight memory by evicting oldest frames if buffer exceeds limit.
            while self.in_flight.len() > self.max_in_flight {
                if let Some((&oldest, _)) = self.in_flight.iter().next() {
                    self.in_flight.remove(&oldest);
                    self.stats.frames_dropped_incomplete += 1;
                    self.needs_keyframe = true;
                    self.pending_drops.push(ReassemblerDrop {
                        frame_id: oldest,
                        reason: ReassemblerDropReason::IncompleteEvicted,
                    });
                }
            }
            None
        };

        Ok(completed)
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
        let slices = slice_encoded_frame(&frame, 1200, SliceConfig { fec_group_size: 4 });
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
    fn fec_recovers_short_tail_slice() {
        let frame = sample_frame(9, 5_100, false);
        let slices = slice_encoded_frame(&frame, 1200, SliceConfig { fec_group_size: 8 });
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
        let slices = slice_encoded_frame(&frame, 1162, SliceConfig { fec_group_size: 8 });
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
        for s in slice_encoded_frame(&f1, 1200, SliceConfig { fec_group_size: 0 }) {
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
        for s in slice_encoded_frame(&f3, 1200, SliceConfig { fec_group_size: 0 }) {
            if let Some(f) = reasm.push_datagram_bytes(s).unwrap() {
                out3 = Some(f);
            }
        }
        assert!(out3.is_none());
        assert!(reasm.needs_keyframe());

        // Frame 4 (recovery IDR) clears latch and emits frame.
        let f4 = sample_frame(4, 2000, true);
        let mut out4 = None;
        for s in slice_encoded_frame(&f4, 1200, SliceConfig { fec_group_size: 0 }) {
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
        let slices = slice_encoded_frame(&frame, 1200, SliceConfig { fec_group_size: 8 });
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

        let slices = slice_encoded_frame(&frame, 1200, SliceConfig { fec_group_size: 4 });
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
}
