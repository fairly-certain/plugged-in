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

/// Slice an [`EncodedFrame`] into MTU-clamped QUIC datagrams plus proactive XOR FEC slices.
///
/// `max_datagram_size` should come directly from `PeerSession::max_datagram_size().unwrap_or(1180)`.
pub fn slice_encoded_frame(
    frame: &EncodedFrame,
    max_datagram_size: usize,
    cfg: SliceConfig,
) -> Vec<Bytes> {
    let wire = frame.to_wire_payload();
    let max_dgram = max_datagram_size.saturating_sub(16).max(VIDEO_SLICE_HDR_LEN + 64);
    let max_payload = max_dgram - VIDEO_SLICE_HDR_LEN;

    let data_slices = wire.len().div_ceil(max_payload).max(1);
    let fec_slices = if cfg.fec_group_size > 0 && data_slices > 0 {
        data_slices.div_ceil(cfg.fec_group_size)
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
    flags = pack_fec_group_flag(flags, cfg.fec_group_size);

    let mut out = Vec::with_capacity(data_slices + fec_slices);
    let mut hdr_bytes = [0u8; VIDEO_SLICE_HDR_LEN];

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
        out.push(buf.freeze());
    }

    // Emit one XOR parity slice per `fec_group_size` data slices (padded to `max_payload` so
    // even the tail data slice of a frame can be recovered with exact length).
    if fec_slices > 0 {
        let group = cfg.fec_group_size;
        let mut parity = vec![0u8; max_payload];
        for g in 0..fec_slices {
            parity.fill(0);
            let first = g * group;
            let last = ((g + 1) * group).min(data_slices);
            let mut max_chunk_len = 0usize;
            for idx in first..last {
                let start = idx * max_payload;
                let end = (start + max_payload).min(wire.len());
                let chunk = &wire[start..end];
                max_chunk_len = max_chunk_len.max(chunk.len());
                for (dst, &src) in parity.iter_mut().zip(chunk.iter()) {
                    *dst ^= src;
                }
            }

            let hdr = VideoSliceHeader {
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
            hdr.encode(&mut hdr_bytes);

            let mut buf = BytesMut::with_capacity(VIDEO_SLICE_HDR_LEN + max_chunk_len);
            buf.extend_from_slice(&hdr_bytes);
            buf.extend_from_slice(&parity[..max_chunk_len]);
            out.push(buf.freeze());
        }
    }

    out
}

/// Summary counters for receiver-side video reassembly & FEC recovery.
#[derive(Clone, Copy, Debug, Default)]
pub struct ReassemblerStats {
    pub slices_received: u64,
    pub parity_slices_received: u64,
    pub frames_completed: u64,
    pub frames_fec_recovered: u64,
    pub frames_dropped_incomplete: u64,
    pub duplicate_slices: u64,
}

struct InFlightFrame {
    header: VideoSliceHeader,
    /// Inferred uniform slice capacity from slice 0 (or parity slice length).
    slot_len: usize,
    data: Vec<Option<Vec<u8>>>,
    received_data: usize,
    parity: Vec<Option<Vec<u8>>>,
    fec_recovered: bool,
}

impl InFlightFrame {
    fn new(header: VideoSliceHeader, slot_len: usize) -> Self {
        Self {
            header,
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
                self.data[miss] = Some(rec);
                self.received_data += 1;
                self.fec_recovered = true;
                recovered_any = true;
            }
        }
        recovered_any
    }

    fn assemble(&self) -> Result<EncodedFrame, MediaError> {
        let mut wire = Vec::with_capacity(self.header.frame_byte_len as usize);
        for slot in &self.data {
            let Some(bytes) = slot else {
                return Err(MediaError::InvalidBitstream("incomplete frame assembly".into()));
            };
            wire.extend_from_slice(bytes);
        }
        wire.truncate(self.header.frame_byte_len as usize);
        EncodedFrame::from_wire_payload(
            self.header.frame_id,
            self.header.capture_ts_us,
            self.header.width as u32,
            self.header.height as u32,
            (self.header.flags & FLAG_KEYFRAME) != 0,
            (self.header.flags & FLAG_HAS_PARAM_SETS) != 0,
            &wire,
        )
    }
}

/// Bounded low-latency video frame reassembler with proactive FEC recovery.
pub struct FrameReassembler {
    in_flight: BTreeMap<u32, InFlightFrame>,
    last_completed_frame: Option<u32>,
    max_in_flight: usize,
    stats: ReassemblerStats,
}

impl Default for FrameReassembler {
    fn default() -> Self {
        Self::new(4)
    }
}

impl FrameReassembler {
    pub fn new(max_in_flight: usize) -> Self {
        Self {
            in_flight: BTreeMap::new(),
            last_completed_frame: None,
            max_in_flight: max_in_flight.max(2),
            stats: ReassemblerStats::default(),
        }
    }

    pub fn stats(&self) -> ReassemblerStats {
        self.stats
    }

    /// Feed a raw QUIC datagram slice. Returns `Ok(Some(EncodedFrame))` the moment
    /// a frame completes (either directly or via 0ms XOR FEC recovery).
    pub fn push_datagram(&mut self, datagram: &[u8]) -> Result<Option<EncodedFrame>, MediaError> {
        let Some(hdr) = VideoSliceHeader::decode(datagram) else {
            return Ok(None);
        };
        if hdr.data_slices == 0 || hdr.slice_idx >= hdr.data_slices + hdr.fec_slices {
            return Ok(None);
        }
        if let Some(last) = self.last_completed_frame
            && hdr.frame_id <= last
        {
            return Ok(None);
        }

        let payload = &datagram[VIDEO_SLICE_HDR_LEN..];
        self.stats.slices_received += 1;
        if hdr.is_parity() {
            self.stats.parity_slices_received += 1;
        }

        // Infer slot length from any non-final data slice or parity slice.
        let inferred_slot_len = if hdr.data_slices == 1 {
            hdr.frame_byte_len as usize
        } else if hdr.slice_idx < hdr.data_slices - 1 || hdr.is_parity() {
            payload.len()
        } else {
            0
        };

        let entry = self
            .in_flight
            .entry(hdr.frame_id)
            .or_insert_with(|| InFlightFrame::new(hdr, inferred_slot_len));

        if entry.slot_len == 0 && inferred_slot_len > 0 {
            entry.slot_len = inferred_slot_len;
        }

        if hdr.is_parity() {
            let p_idx = (hdr.slice_idx - hdr.data_slices) as usize;
            if entry.parity[p_idx].is_some() {
                self.stats.duplicate_slices += 1;
            } else {
                entry.parity[p_idx] = Some(payload.to_vec());
            }
        } else {
            let d_idx = hdr.slice_idx as usize;
            if entry.data[d_idx].is_some() {
                self.stats.duplicate_slices += 1;
            } else {
                entry.data[d_idx] = Some(payload.to_vec());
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
            self.last_completed_frame = Some(frame_id);

            // Evict any older incomplete frames so decoder latency never snowballs.
            let stale_ids: Vec<u32> = self
                .in_flight
                .keys()
                .copied()
                .filter(|&id| id < frame_id)
                .collect();
            for stale in stale_ids {
                self.in_flight.remove(&stale);
                self.stats.frames_dropped_incomplete += 1;
            }
            Some(assembled)
        } else {
            // Bound in-flight memory by evicting oldest frames if buffer exceeds limit.
            while self.in_flight.len() > self.max_in_flight {
                if let Some((&oldest, _)) = self.in_flight.iter().next() {
                    self.in_flight.remove(&oldest);
                    self.stats.frames_dropped_incomplete += 1;
                }
            }
            None
        };

        Ok(completed)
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
            capture_ts_us: 123_456 + frame_id as u64 * 8333,
            encode_done_us: 124_000,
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

        // Drop one data slice in group 0 (idx 2) and one in group 1 (idx 5) — both should
        // recover cleanly in 0 ms via XOR parity!
        let mut reasm = FrameReassembler::default();
        let mut out = None;
        for (i, s) in slices.iter().enumerate() {
            if i == 2 || i == 5 {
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
        let data_slices = VideoSliceHeader::decode(&slices[0]).unwrap().data_slices as usize;

        // Drop the very last (short) data slice!
        let mut reasm = FrameReassembler::default();
        let mut out = None;
        for (i, s) in slices.iter().enumerate() {
            if i == data_slices - 1 {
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
        for (i, s) in slices.iter().enumerate() {
            if i == 6 || i == 9 {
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
}
