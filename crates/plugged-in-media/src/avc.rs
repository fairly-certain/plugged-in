//! Clean-room H.264 / AVC Annex-B NAL parsing, SPS/PPS parameter sets, and cross-platform
//! in-process hardware decoder ([`AvcDecoder`]).
//!
//! Targets low-latency, zero-reordering decode of Android emulator / camera H.264 streams
//! without spawning external decoder subprocesses:
//! - Linux: in-process `dlopen` GStreamer `appsrc -> h264parse -> vah264dec -> appsink`
//!   (zero-copy `DMA-BUF` or in-process `CpuNv12` output).
//! - macOS / iPadOS / iOS: Apple `VideoToolbox` (`kCMVideoCodecType_H264`) outputting
//!   Metal-compatible `IOSurface`-backed [`crate::apple::MacPixelBuffer`] frames.

#[cfg(any(target_os = "macos", target_os = "ios", test))]
use std::collections::VecDeque;
use std::time::Duration;

use crate::types::{ColorMatrix, MediaError, VideoFrame};

/// Bounded output queue capacity for synchronous Apple VideoToolbox decode results.
#[cfg(any(target_os = "macos", target_os = "ios"))]
const APPLE_OUTPUT_QUEUE_CAPACITY: usize = 8;

/// Bounded FIFO output queue that drops the oldest frame on overflow while counting drops.
#[cfg(any(target_os = "macos", target_os = "ios", test))]
struct BoundedFrameQueue {
    frames: VecDeque<VideoFrame>,
    capacity: usize,
    dropped: u64,
}

#[cfg(any(target_os = "macos", target_os = "ios", test))]
impl BoundedFrameQueue {
    fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            frames: VecDeque::with_capacity(cap),
            capacity: cap,
            dropped: 0,
        }
    }

    fn push(&mut self, frame: VideoFrame) {
        if self.frames.len() >= self.capacity
            && let Some(oldest) = self.frames.pop_front()
        {
            self.dropped = self.dropped.saturating_add(1);
            eprintln!(
                "plugged-in-media: AVC output queue full (cap={}); dropped oldest frame_id={} (total_dropped={})",
                self.capacity, oldest.frame_id, self.dropped
            );
        }
        self.frames.push_back(frame);
    }

    fn pop_front(&mut self) -> Option<VideoFrame> {
        self.frames.pop_front()
    }

    fn drain_all(&mut self) -> Vec<VideoFrame> {
        self.frames.drain(..).collect()
    }

    #[cfg(test)]
    fn dropped(&self) -> u64 {
        self.dropped
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.frames.len()
    }
}

/// H.264 / AVC Access Unit Delimiter (`nal_unit_type = 9`, `primary_pic_type = 7`) used to
/// flush streaming `h264parse` pipelines at `t = 0 ms` without waiting for the next frame.
pub const AVC_AUD_NALU: [u8; 6] = [0x00, 0x00, 0x00, 0x01, 0x09, 0xF0];

/// H.264 / AVC parameter sets (SPS, PPS) without Annex-B start codes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AvcParamSets {
    pub sps: Vec<u8>,
    pub pps: Vec<u8>,
}

impl AvcParamSets {
    /// Returns `true` when either SPS or PPS is missing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sps.is_empty() || self.pps.is_empty()
    }

    /// Serialize parameter sets as `[u16 sps_len LE][sps][u16 pps_len LE][pps]`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.sps.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.sps);
        out.extend_from_slice(&(self.pps.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.pps);
    }

    /// Decode parameter sets from the front of `buf`, returning `(param_sets, bytes_consumed)`.
    #[must_use]
    pub fn decode(buf: &[u8]) -> Option<(Self, usize)> {
        let mut off = 0usize;
        let read_vec = |off: &mut usize| -> Option<Vec<u8>> {
            if *off + 2 > buf.len() {
                return None;
            }
            let len = u16::from_le_bytes([buf[*off], buf[*off + 1]]) as usize;
            *off += 2;
            if *off + len > buf.len() {
                return None;
            }
            let v = buf[*off..*off + len].to_vec();
            *off += len;
            Some(v)
        };
        let sps = read_vec(&mut off)?;
        let pps = read_vec(&mut off)?;
        Some((Self { sps, pps }, off))
    }

    /// Write SPS and PPS prefixed with 4-byte Annex-B start codes (`00 00 00 01`).
    pub fn write_annex_b(&self, out: &mut Vec<u8>) {
        if self.is_empty() {
            return;
        }
        out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        out.extend_from_slice(&self.sps);
        out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        out.extend_from_slice(&self.pps);
    }
}

/// Parsed H.264 / AVC Annex-B access unit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvcAccessUnit {
    /// Complete `(SPS, PPS)` pair if both were present in this access unit.
    pub param_sets: Option<AvcParamSets>,
    /// Most recent SPS seen in this access unit (even if PPS arrived separately).
    pub sps: Option<Vec<u8>>,
    /// Most recent PPS seen in this access unit (even if SPS arrived separately).
    pub pps: Option<Vec<u8>>,
    /// 4-byte big-endian AVCC length-prefixed slice/SEI NALUs (AUD & filler stripped).
    pub avcc_payload: Vec<u8>,
    /// `true` when this access unit contains an IDR slice (`nal_unit_type == 5`).
    pub is_keyframe: bool,
    /// `true` when this access unit contains at least one VCL slice (`nal_unit_type` in `1..=5`).
    pub has_vcl_slice: bool,
}

/// Remove H.264/HEVC emulation-prevention bytes (`00 00 03 xx` -> `00 00 xx`) per §7.3.1.
#[must_use]
pub fn remove_emulation_prevention(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut zero_run = 0usize;
    for &b in data {
        if zero_run >= 2 && b == 0x03 {
            // Skip emulation prevention byte; preserve `zero_run` reset so consecutive
            // `00 00 03 00 00 03` sequences are handled cleanly.
            zero_run = 0;
            continue;
        }
        out.push(b);
        if b == 0x00 {
            zero_run += 1;
        } else {
            zero_run = 0;
        }
    }
    out
}

/// Minimal bit reader for RBSP Exp-Golomb parsing (ISO/IEC 14496-10 §9.1).
struct BitReader<'a> {
    bytes: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, bit_pos: 0 }
    }

    fn read_bit(&mut self) -> Option<u32> {
        let byte_idx = self.bit_pos / 8;
        let bit_idx = 7 - (self.bit_pos % 8);
        let byte = *self.bytes.get(byte_idx)?;
        self.bit_pos += 1;
        Some(u32::from((byte >> bit_idx) & 1))
    }

    fn read_bits(&mut self, n: usize) -> Option<u32> {
        if n > 32 {
            return None;
        }
        let mut val = 0u32;
        for _ in 0..n {
            val = (val << 1) | self.read_bit()?;
        }
        Some(val)
    }

    fn read_ue(&mut self) -> Option<u32> {
        let mut zeros = 0usize;
        while self.read_bit()? == 0 {
            zeros += 1;
            if zeros > 31 {
                return None;
            }
        }
        if zeros == 0 {
            return Some(0);
        }
        let suffix = self.read_bits(zeros)?;
        ((1u32 << zeros) - 1).checked_add(suffix)
    }

    fn read_se(&mut self) -> Option<i32> {
        let code = self.read_ue()?;
        let mag = i64::from(code.div_ceil(2));
        let val = if code & 1 == 1 { mag } else { -mag };
        i32::try_from(val).ok()
    }

    fn skip_scaling_list(&mut self, size: usize) -> Option<()> {
        let mut last_scale = 8i64;
        let mut next_scale = 8i64;
        for _ in 0..size {
            if next_scale != 0 {
                let delta = i64::from(self.read_se()?);
                // ISO/IEC 14496-10 §7.3.2.1.1.1: delta_scale shall be in the range -128..=127.
                if !(-128..=127).contains(&delta) {
                    return None;
                }
                next_scale = (last_scale + delta + 256) % 256;
            }
            last_scale = if next_scale == 0 {
                last_scale
            } else {
                next_scale
            };
        }
        Some(())
    }
}

/// Parse coded display `(width, height)` from a raw H.264 SPS NALU (without Annex-B start code).
///
/// Follows ISO/IEC 14496-10 §7.3.2.1.1 (`seq_parameter_set_data`), applying frame cropping and
/// `frame_mbs_only_flag`. Returns `None` if the NALU is not an SPS or is truncated.
#[must_use]
pub fn parse_avc_sps_dimensions(sps_nalu: &[u8]) -> Option<(u32, u32)> {
    if sps_nalu.len() < 4 || (sps_nalu[0] & 0x1F) != 7 {
        return None;
    }
    let rbsp = remove_emulation_prevention(&sps_nalu[1..]);
    let mut br = BitReader::new(&rbsp);

    let profile_idc = br.read_bits(8)?;
    let _constraint_flags = br.read_bits(8)?;
    let _level_idc = br.read_bits(8)?;
    let _sps_id = br.read_ue()?;

    let mut chroma_format_idc = 1u32;
    let mut separate_colour_plane = false;
    if matches!(
        profile_idc,
        100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 139 | 134 | 135
    ) {
        chroma_format_idc = br.read_ue()?;
        if chroma_format_idc == 3 {
            separate_colour_plane = br.read_bit()? != 0;
        }
        let _bit_depth_luma_minus8 = br.read_ue()?;
        let _bit_depth_chroma_minus8 = br.read_ue()?;
        let _qpprime_y_zero_transform_bypass = br.read_bit()?;
        let seq_scaling_matrix_present = br.read_bit()?;
        if seq_scaling_matrix_present != 0 {
            let count = if chroma_format_idc != 3 { 8 } else { 12 };
            for i in 0..count {
                if br.read_bit()? != 0 {
                    br.skip_scaling_list(if i < 6 { 16 } else { 64 })?;
                }
            }
        }
    }

    let _log2_max_frame_num_minus4 = br.read_ue()?;
    let pic_order_cnt_type = br.read_ue()?;
    match pic_order_cnt_type {
        0 => {
            let _log2_max_pic_order_cnt_lsb_minus4 = br.read_ue()?;
        }
        1 => {
            let _delta_pic_order_always_zero = br.read_bit()?;
            let _offset_for_non_ref_pic = br.read_se()?;
            let _offset_for_top_to_bottom_field = br.read_se()?;
            let num_ref_frames_in_cycle = br.read_ue()?;
            for _ in 0..num_ref_frames_in_cycle.min(255) {
                let _offset = br.read_se()?;
            }
        }
        2 => {}
        _ => return None,
    }

    let _max_num_ref_frames = br.read_ue()?;
    let _gaps_in_frame_num_value_allowed = br.read_bit()?;
    let pic_width_in_mbs_minus1 = br.read_ue()?;
    let pic_height_in_map_units_minus1 = br.read_ue()?;
    let frame_mbs_only_flag = br.read_bit()?;
    if frame_mbs_only_flag == 0 {
        let _mb_adaptive_frame_field = br.read_bit()?;
    }
    let _direct_8x8_inference = br.read_bit()?;
    let frame_cropping_flag = br.read_bit()?;

    let (crop_left, crop_right, crop_top, crop_bottom) = if frame_cropping_flag != 0 {
        (br.read_ue()?, br.read_ue()?, br.read_ue()?, br.read_ue()?)
    } else {
        (0, 0, 0, 0)
    };

    let coded_w = pic_width_in_mbs_minus1.checked_add(1)?.checked_mul(16)?;
    let coded_h = pic_height_in_map_units_minus1
        .checked_add(1)?
        .checked_mul(16)?
        .checked_mul(2 - frame_mbs_only_flag)?;

    let (sub_w_c, sub_h_c) = if separate_colour_plane || chroma_format_idc == 0 {
        (1u32, 1u32)
    } else {
        match chroma_format_idc {
            1 => (2, 2),
            2 => (2, 1),
            3 => (1, 1),
            _ => return None,
        }
    };
    let crop_unit_x = sub_w_c;
    let crop_unit_y = sub_h_c * (2 - frame_mbs_only_flag);

    let w = coded_w.checked_sub(
        crop_left
            .checked_add(crop_right)?
            .checked_mul(crop_unit_x)?,
    )?;
    let h = coded_h.checked_sub(
        crop_top
            .checked_add(crop_bottom)?
            .checked_mul(crop_unit_y)?,
    )?;
    if w == 0 || h == 0 {
        return None;
    }
    Some((w, h))
}

fn find_start_code(data: &[u8], mut pos: usize) -> Option<(usize, usize)> {
    while pos + 3 <= data.len() {
        if data[pos] == 0 && data[pos + 1] == 0 {
            if pos + 3 < data.len() && data[pos + 2] == 0 && data[pos + 3] == 1 {
                return Some((pos, 4));
            }
            if data[pos + 2] == 1 {
                return Some((pos, 3));
            }
        }
        pos += 1;
    }
    None
}

/// Parse an Annex-B (`00 00 00 01` or `00 00 01`) H.264/AVC access unit into extracted SPS/PPS
/// parameter sets and 4-byte big-endian AVCC length-prefixed NAL units.
///
/// Strips Access Unit Delimiter (`nal_unit_type = 9`) and Filler Data (`nal_unit_type = 12`).
/// Parameter-set-only buffers (SPS/PPS without slice data) are returned with `has_vcl_slice = false`
/// so callers can cache parameter sets before the first IDR arrives.
pub fn parse_avc_annex_b(annex_b: &[u8]) -> Result<AvcAccessUnit, MediaError> {
    let mut sps: Option<Vec<u8>> = None;
    let mut pps: Option<Vec<u8>> = None;
    let mut avcc_payload = Vec::with_capacity(annex_b.len() + 16);
    let mut is_keyframe = false;
    let mut has_vcl_slice = false;
    let mut saw_any_nalu = false;

    let mut i = 0usize;
    let len = annex_b.len();
    while let Some((sc_pos, sc_len)) = find_start_code(annex_b, i) {
        let nalu_start = sc_pos + sc_len;
        let nalu_end = find_start_code(annex_b, nalu_start)
            .map(|(next_pos, _)| next_pos)
            .unwrap_or(len);
        if nalu_start < nalu_end {
            // Trim trailing zero padding bytes before the next start code or end-of-buffer.
            let mut trimmed_end = nalu_end;
            while trimmed_end > nalu_start && annex_b[trimmed_end - 1] == 0 {
                trimmed_end -= 1;
            }
            if nalu_start < trimmed_end {
                let nalu = &annex_b[nalu_start..trimmed_end];
                saw_any_nalu = true;
                let nal_type = nalu[0] & 0x1F;
                match nal_type {
                    7 => {
                        sps = Some(nalu.to_vec());
                    }
                    8 => {
                        pps = Some(nalu.to_vec());
                    }
                    9 | 12 => {
                        // Strip AUD (9) and Filler Data (12).
                    }
                    _ => {
                        if nal_type == 5 {
                            is_keyframe = true;
                            has_vcl_slice = true;
                        } else if (1..=4).contains(&nal_type) {
                            has_vcl_slice = true;
                        }
                        avcc_payload.extend_from_slice(&(nalu.len() as u32).to_be_bytes());
                        avcc_payload.extend_from_slice(nalu);
                    }
                }
            }
        }
        i = nalu_end;
    }

    if !saw_any_nalu {
        return Err(MediaError::InvalidBitstream(
            "Annex-B H.264 buffer contained no NAL units".into(),
        ));
    }

    let param_sets = match (&sps, &pps) {
        (Some(s), Some(p)) if !s.is_empty() && !p.is_empty() => Some(AvcParamSets {
            sps: s.clone(),
            pps: p.clone(),
        }),
        _ => None,
    };

    Ok(AvcAccessUnit {
        param_sets,
        sps,
        pps,
        avcc_payload,
        is_keyframe,
        has_vcl_slice,
    })
}

/// Convert AVCC (4-byte big-endian length-prefixed) H.264 NALUs and optional parameter sets back
/// into an Annex-B byte stream, optionally appending an AUD (`00 00 00 01 09 F0`) to flush
/// streaming `h264parse` pipelines immediately.
pub fn avc_au_to_annex_b(
    param_sets: Option<&AvcParamSets>,
    avcc_payload: &[u8],
    out: &mut Vec<u8>,
    trailing_aud_flush: bool,
) -> Result<(), MediaError> {
    const START_CODE: [u8; 4] = [0x00, 0x00, 0x00, 0x01];
    out.clear();
    if let Some(ps) = param_sets {
        ps.write_annex_b(out);
    }
    let mut off = 0usize;
    while off < avcc_payload.len() {
        let rem = avcc_payload.len() - off;
        if rem < 4 {
            return Err(MediaError::InvalidBitstream(format!(
                "truncated AVCC NALU length prefix (rem={rem})"
            )));
        }
        let nalu_len = u32::from_be_bytes([
            avcc_payload[off],
            avcc_payload[off + 1],
            avcc_payload[off + 2],
            avcc_payload[off + 3],
        ]) as usize;
        off += 4;
        let payload_rem = avcc_payload.len() - off;
        if nalu_len == 0 || nalu_len > payload_rem {
            return Err(MediaError::InvalidBitstream(format!(
                "truncated AVCC NALU (len={nalu_len}, rem={payload_rem})"
            )));
        }
        out.extend_from_slice(&START_CODE);
        out.extend_from_slice(&avcc_payload[off..off + nalu_len]);
        off += nalu_len;
    }
    if trailing_aud_flush {
        out.extend_from_slice(&AVC_AUD_NALU);
    }
    Ok(())
}

/// Output backing preference for [`AvcDecoder`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum AvcOutputMode {
    /// Prefer zero-copy GPU output (`LinuxDmabuf` on Linux, `MacPixelBuffer` `IOSurface` on Apple);
    /// on Linux falls back to in-process `CpuNv12` if DMA-BUF export is unavailable.
    #[default]
    PreferZeroCopy,
    /// Output CPU-accessible `FrameBacking::CpuNv12` planes (still hardware-decoded in-process
    /// via `vah264dec` on Linux; on Apple uses `MacPixelBuffer` which supports `with_nv12_planes`).
    CpuNv12,
}

/// High-level cross-platform in-process hardware H.264 / AVC decoder.
pub struct AvcDecoder {
    #[cfg(target_os = "linux")]
    inner: crate::linux::avc::LinuxVaapiAvcDecoder,
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    inner: crate::apple::MacAvcDecoder,
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    apple_output_queue: BoundedFrameQueue,
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios")))]
    _phantom: (u32, u32, ColorMatrix),
    cached_sps: Option<Vec<u8>>,
    cached_pps: Option<Vec<u8>>,
    next_frame_id: u32,
}

impl AvcDecoder {
    /// Create a hardware H.264 / AVC decoder preferring zero-copy GPU output.
    pub fn new(width: u32, height: u32, matrix: ColorMatrix) -> Result<Self, MediaError> {
        Self::with_output_mode(width, height, matrix, AvcOutputMode::PreferZeroCopy)
    }

    /// Create a hardware H.264 / AVC decoder with an explicit [`AvcOutputMode`].
    pub fn with_output_mode(
        width: u32,
        height: u32,
        matrix: ColorMatrix,
        mode: AvcOutputMode,
    ) -> Result<Self, MediaError> {
        if width == 0 || height == 0 || !width.is_multiple_of(2) || !height.is_multiple_of(2) {
            return Err(MediaError::InvalidDimensions { width, height });
        }
        #[cfg(target_os = "linux")]
        {
            let inner = crate::linux::avc::LinuxVaapiAvcDecoder::new(width, height, matrix, mode)?;
            Ok(Self {
                inner,
                cached_sps: None,
                cached_pps: None,
                next_frame_id: 0,
            })
        }
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            let _ = mode;
            let inner = crate::apple::MacAvcDecoder::new(matrix);
            Ok(Self {
                inner,
                apple_output_queue: BoundedFrameQueue::new(APPLE_OUTPUT_QUEUE_CAPACITY),
                cached_sps: None,
                cached_pps: None,
                next_frame_id: 0,
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios")))]
        {
            let _ = (matrix, mode);
            Err(MediaError::Unavailable(
                "in-process hardware H.264 decoder is only implemented on Linux VA-API and Apple VideoToolbox".into(),
            ))
        }
    }

    /// Short backend identifier (`"vah264dec-dmabuf"`, `"vah264dec-nv12"`, `"videotoolbox-h264"`).
    #[must_use]
    pub fn backend_name(&self) -> &'static str {
        #[cfg(target_os = "linux")]
        {
            self.inner.backend_name()
        }
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            "videotoolbox-h264"
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios")))]
        {
            "unavailable"
        }
    }

    /// Returns `true` when decoded frames are backed by zero-copy GPU memory.
    #[must_use]
    pub fn is_zero_copy_gpu(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.inner.is_zero_copy_dmabuf()
        }
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            true
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios")))]
        {
            false
        }
    }

    fn parse_and_update_param_sets(&mut self, annex_b: &[u8]) -> Result<AvcAccessUnit, MediaError> {
        let mut au = parse_avc_annex_b(annex_b)?;
        if let Some(sps) = au.sps.clone() {
            self.cached_sps = Some(sps);
        }
        if let Some(pps) = au.pps.clone() {
            self.cached_pps = Some(pps);
        }
        if au.param_sets.is_none()
            && au.is_keyframe
            && let (Some(sps), Some(pps)) = (&self.cached_sps, &self.cached_pps)
        {
            au.param_sets = Some(AvcParamSets {
                sps: sps.clone(),
                pps: pps.clone(),
            });
        }
        Ok(au)
    }

    /// Submit one Annex-B H.264 access unit without blocking on decode completion.
    ///
    /// Parameter-set-only access units (SPS/PPS without slice data) update cached parameter sets
    /// and return `Ok(())` without submitting an empty slice.
    pub fn submit_annex_b(
        &mut self,
        annex_b: &[u8],
        capture_ts_us: u64,
        reasm_done_us: u64,
    ) -> Result<(), MediaError> {
        let au = self.parse_and_update_param_sets(annex_b)?;
        if !au.has_vcl_slice {
            return Ok(());
        }
        let frame_id = self.next_frame_id;
        self.next_frame_id = self.next_frame_id.wrapping_add(1);
        #[cfg(target_os = "linux")]
        {
            self.inner
                .submit_au(&au, frame_id, capture_ts_us, reasm_done_us)
        }
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            let _ = reasm_done_us;
            let frame = self.inner.decode_au(&au, frame_id, capture_ts_us)?;
            self.apple_output_queue.push(frame);
            Ok(())
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios")))]
        {
            let _ = (frame_id, capture_ts_us, reasm_done_us);
            Err(MediaError::Unavailable(
                "H.264 decoder unavailable on this platform".into(),
            ))
        }
    }

    /// Non-blocking poll for the next decoded frame (returns `None` if nothing is ready yet).
    pub fn try_recv(&mut self) -> Option<Result<VideoFrame, MediaError>> {
        #[cfg(target_os = "linux")]
        {
            let res = self.inner.try_recv().map(|r| r.map(|d| d.frame));
            if matches!(res, Some(Err(_))) {
                // If DMA-BUF failed asynchronously during initial negotiation/decode, latch
                // fallback so the next IDR keyframe transparently rebuilds on CpuNv12.
                let _ = self.inner.try_fallback_to_cpu_nv12();
            }
            res
        }
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            self.apple_output_queue.pop_front().map(Ok)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios")))]
        {
            None
        }
    }

    /// Decode a single Annex-B H.264 access unit, returning `Ok(Some(frame))` when a decoded
    /// frame is emitted, `Ok(None)` for parameter-set-only buffers or when an async hardware
    /// pipeline has not yet emitted output within its bounded wait window.
    pub fn decode_access_unit(&mut self, annex_b: &[u8]) -> Result<Option<VideoFrame>, MediaError> {
        let au = self.parse_and_update_param_sets(annex_b)?;
        if !au.has_vcl_slice {
            return Ok(None);
        }
        let frame_id = self.next_frame_id;
        self.next_frame_id = self.next_frame_id.wrapping_add(1);
        let now_us = crate::now_monotonic_us();

        #[cfg(target_os = "linux")]
        {
            let timeout = if au.is_keyframe {
                Duration::from_millis(120)
            } else {
                Duration::from_millis(40)
            };
            self.inner.submit_au(&au, frame_id, now_us, now_us)?;
            match self.inner.recv_timeout(timeout) {
                Some(Ok(decoded)) => Ok(Some(decoded.frame)),
                Some(Err(err)) => {
                    if self.inner.try_fallback_to_cpu_nv12() && au.is_keyframe {
                        self.inner.submit_au(&au, frame_id, now_us, now_us)?;
                        match self.inner.recv_timeout(timeout) {
                            Some(Ok(decoded)) => Ok(Some(decoded.frame)),
                            Some(Err(fallback_err)) => Err(fallback_err),
                            None => Ok(None),
                        }
                    } else {
                        Err(err)
                    }
                }
                None => Ok(None),
            }
        }
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            let frame = self.inner.decode_au(&au, frame_id, now_us)?;
            self.apple_output_queue.push(frame);
            Ok(self.apple_output_queue.pop_front())
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios")))]
        {
            let _ = (frame_id, now_us);
            Err(MediaError::Unavailable(
                "H.264 decoder unavailable on this platform".into(),
            ))
        }
    }

    /// Drain any frames still in flight inside an asynchronous hardware decoder pipeline.
    pub fn flush(&mut self, timeout: Duration) -> Vec<VideoFrame> {
        #[cfg(target_os = "linux")]
        {
            self.inner.flush(timeout)
        }
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            let _ = timeout;
            self.apple_output_queue.drain_all()
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios")))]
        {
            let _ = timeout;
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emulation_prevention_removal_handles_consecutive_sequences() {
        assert_eq!(remove_emulation_prevention(&[]), Vec::<u8>::new());
        assert_eq!(
            remove_emulation_prevention(&[0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x01]),
            vec![0x00, 0x00, 0x00, 0x00, 0x01]
        );
        // `00 03 00` has only one leading zero, so 0x03 must stay.
        assert_eq!(
            remove_emulation_prevention(&[0x00, 0x03, 0x00]),
            vec![0x00, 0x03, 0x00]
        );
        // `00 00 03 03` removes the first 0x03 and keeps the second.
        assert_eq!(
            remove_emulation_prevention(&[0x00, 0x00, 0x03, 0x03]),
            vec![0x00, 0x00, 0x03]
        );
    }

    #[test]
    fn parse_avc_annex_b_extracts_sps_pps_idr_and_strips_aud_and_filler() {
        let sps = [0x67, 0x42, 0xC0, 0x1E, 0xDA, 0x01, 0x40, 0x16, 0xEC, 0x04];
        let pps = [0x68, 0xCE, 0x3C, 0x80];
        let aud = [0x09, 0xF0];
        let idr = [0x65, 0x88, 0x84, 0x00, 0x10];
        let filler = [0x0C, 0xFF, 0xFF, 0x80];

        let mut buf = Vec::new();
        buf.extend_from_slice(&[0, 0, 0, 1]);
        buf.extend_from_slice(&aud);
        // Mix 3-byte and 4-byte Annex-B start codes.
        buf.extend_from_slice(&[0, 0, 1]);
        buf.extend_from_slice(&sps);
        buf.extend_from_slice(&[0, 0, 0, 1]);
        buf.extend_from_slice(&pps);
        buf.extend_from_slice(&[0, 0, 1]);
        buf.extend_from_slice(&idr);
        buf.extend_from_slice(&[0, 0, 0, 1]);
        buf.extend_from_slice(&filler);

        let au = parse_avc_annex_b(&buf).expect("parse H.264 IDR access unit");
        assert!(au.is_keyframe);
        assert!(au.has_vcl_slice);
        let ps = au.param_sets.as_ref().expect("SPS/PPS extracted");
        assert_eq!(ps.sps, sps);
        assert_eq!(ps.pps, pps);
        assert_eq!(
            au.avcc_payload,
            vec![0, 0, 0, 5, 0x65, 0x88, 0x84, 0x00, 0x10]
        );

        // Round-trip back to Annex-B with trailing AUD flush.
        let mut out = Vec::new();
        avc_au_to_annex_b(au.param_sets.as_ref(), &au.avcc_payload, &mut out, true)
            .expect("AVCC to Annex-B");
        assert!(out.ends_with(&AVC_AUD_NALU));
        let reparsed = parse_avc_annex_b(&out).expect("reparse Annex-B");
        assert_eq!(reparsed.param_sets, au.param_sets);
        assert_eq!(reparsed.avcc_payload, au.avcc_payload);
        assert!(reparsed.is_keyframe);
    }

    #[test]
    fn parse_avc_annex_b_non_idr_and_param_set_only_buffers() {
        // Parameter-set-only buffer.
        let mut ps_only = Vec::new();
        ps_only.extend_from_slice(&[0, 0, 0, 1, 0x67, 0x42, 0xC0, 0x1F]);
        ps_only.extend_from_slice(&[0, 0, 0, 1, 0x68, 0xCE, 0x3C, 0x80]);
        let au = parse_avc_annex_b(&ps_only).expect("parse SPS/PPS only");
        assert!(!au.is_keyframe);
        assert!(!au.has_vcl_slice);
        assert!(au.param_sets.is_some());
        assert!(au.avcc_payload.is_empty());

        // Non-IDR P-slice (type 1 -> 0x41) with trailing zero padding before end.
        let p_slice = [0, 0, 0, 1, 0x41, 0x9A, 0x22, 0x33, 0x00, 0x00];
        let au_p = parse_avc_annex_b(&p_slice).expect("parse non-IDR slice");
        assert!(!au_p.is_keyframe);
        assert!(au_p.has_vcl_slice);
        assert!(au_p.param_sets.is_none());
        assert_eq!(au_p.avcc_payload, vec![0, 0, 0, 4, 0x41, 0x9A, 0x22, 0x33]);

        // Empty / garbage input without start codes must fail cleanly.
        assert!(parse_avc_annex_b(&[1, 2, 3, 4]).is_err());
    }

    #[test]
    fn avc_param_sets_encode_decode_roundtrip() {
        let orig = AvcParamSets {
            sps: vec![0x67, 0x42, 0xC0, 0x1E],
            pps: vec![0x68, 0xCE, 0x3C, 0x80],
        };
        let mut wire = Vec::new();
        orig.encode(&mut wire);
        let (decoded, used) = AvcParamSets::decode(&wire).expect("decode AvcParamSets");
        assert_eq!(used, wire.len());
        assert_eq!(decoded, orig);
        assert!(AvcParamSets::decode(&wire[..wire.len() - 1]).is_none());
    }

    #[test]
    fn parse_avc_sps_dimensions_decodes_1080p_and_640x480_baseline() {
        // Construct a minimal Baseline Constrained (profile 66) SPS with cropping for 1920x1080:
        // pic_width_in_mbs_minus1 = 119 (120 * 16 = 1920)
        // pic_height_in_map_units_minus1 = 67 (68 * 16 = 1088), crop_bottom = 4 (4 * 2 = 8 -> 1080).
        fn write_bits(bits: &mut Vec<u8>, val: u32, n: usize) {
            for i in (0..n).rev() {
                bits.push(((val >> i) & 1) as u8);
            }
        }
        fn write_ue(bits: &mut Vec<u8>, val: u32) {
            let code = val + 1;
            let len = 32 - code.leading_zeros() as usize;
            for _ in 0..(len - 1) {
                bits.push(0);
            }
            write_bits(bits, code, len);
        }
        let build_sps = |w: u32, h: u32| -> Vec<u8> {
            let mb_w = w.div_ceil(16);
            let mb_h = h.div_ceil(16);
            let crop_r = (mb_w * 16 - w) / 2;
            let crop_b = (mb_h * 16 - h) / 2;
            let mut bits = Vec::new();
            write_bits(&mut bits, 66, 8); // profile_idc = Baseline
            write_bits(&mut bits, 0xC0, 8); // constraints
            write_bits(&mut bits, 40, 8); // level 4.0
            write_ue(&mut bits, 0); // sps_id
            write_ue(&mut bits, 0); // log2_max_frame_num_minus4
            write_ue(&mut bits, 2); // pic_order_cnt_type = 2
            write_ue(&mut bits, 1); // max_num_ref_frames
            write_bits(&mut bits, 0, 1); // gaps_in_frame_num_value_allowed
            write_ue(&mut bits, mb_w - 1);
            write_ue(&mut bits, mb_h - 1);
            write_bits(&mut bits, 1, 1); // frame_mbs_only_flag
            write_bits(&mut bits, 1, 1); // direct_8x8_inference_flag
            if crop_r > 0 || crop_b > 0 {
                write_bits(&mut bits, 1, 1); // frame_cropping_flag
                write_ue(&mut bits, 0);
                write_ue(&mut bits, crop_r);
                write_ue(&mut bits, 0);
                write_ue(&mut bits, crop_b);
            } else {
                write_bits(&mut bits, 0, 1);
            }
            write_bits(&mut bits, 0, 1); // vui_parameters_present_flag
            // Pack bits into bytes with NAL header 0x67.
            let mut nalu = vec![0x67];
            for chunk in bits.chunks(8) {
                let mut byte = 0u8;
                for (idx, &b) in chunk.iter().enumerate() {
                    byte |= b << (7 - idx);
                }
                nalu.push(byte);
            }
            nalu
        };

        assert_eq!(
            parse_avc_sps_dimensions(&build_sps(1920, 1080)),
            Some((1920, 1080))
        );
        assert_eq!(
            parse_avc_sps_dimensions(&build_sps(1280, 720)),
            Some((1280, 720))
        );
        assert_eq!(
            parse_avc_sps_dimensions(&build_sps(640, 480)),
            Some((640, 480))
        );
        assert_eq!(parse_avc_sps_dimensions(&[0x68, 0xCE, 0x3C, 0x80]), None);
    }

    #[test]
    fn bounded_frame_queue_fifo_overflow_drop_oldest_and_drain() {
        use crate::types::{FrameBacking, Nv12Buffer, PixelFormat};

        let make_frame = |id: u32| VideoFrame {
            frame_id: id,
            width: 16,
            height: 16,
            pixel_format: PixelFormat::Nv12,
            matrix: ColorMatrix::Bt709Full,
            is_keyframe: id == 0,
            capture_ts_us: id as u64,
            decode_done_us: id as u64,
            backing: FrameBacking::CpuNv12(Nv12Buffer::new(16, 16, ColorMatrix::Bt709Full)),
        };

        let mut q = BoundedFrameQueue::new(3);
        assert!(q.pop_front().is_none());
        q.push(make_frame(0));
        q.push(make_frame(1));
        q.push(make_frame(2));
        assert_eq!(q.len(), 3);
        assert_eq!(q.dropped(), 0);

        // Overflow drops oldest (0, then 1).
        q.push(make_frame(3));
        q.push(make_frame(4));
        assert_eq!(q.len(), 3);
        assert_eq!(q.dropped(), 2);

        // FIFO pop returns 2, drain returns [3, 4].
        assert_eq!(q.pop_front().map(|f| f.frame_id), Some(2));
        let drained: Vec<u32> = q.drain_all().into_iter().map(|f| f.frame_id).collect();
        assert_eq!(drained, vec![3, 4]);
        assert_eq!(q.len(), 0);
        assert!(q.pop_front().is_none());
    }

    #[test]
    fn scaling_list_validates_delta_scale_bounds_without_overflow() {
        fn push_bits(bits: &mut Vec<u8>, val: u32, n: usize) {
            for i in (0..n).rev() {
                bits.push(((val >> i) & 1) as u8);
            }
        }
        fn push_ue(bits: &mut Vec<u8>, val: u32) {
            let code = val + 1;
            let len = 32 - code.leading_zeros() as usize;
            for _ in 0..(len - 1) {
                bits.push(0);
            }
            push_bits(bits, code, len);
        }
        fn push_se(bits: &mut Vec<u8>, val: i32) {
            let code = if val > 0 {
                (2 * (val as u32)) - 1
            } else {
                2 * (val.unsigned_abs())
            };
            push_ue(bits, code);
        }
        fn pack(bits: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            for chunk in bits.chunks(8) {
                let mut byte = 0u8;
                for (i, &b) in chunk.iter().enumerate() {
                    byte |= b << (7 - i);
                }
                out.push(byte);
            }
            out
        }

        // Valid delta_scale values at boundaries (-128 and 127) and wrapping to 0 (terminate early).
        let mut valid_bits = Vec::new();
        push_se(&mut valid_bits, 127);
        push_se(&mut valid_bits, -128);
        push_se(&mut valid_bits, -7); // (135 - 128 + 256)%256 = 7; (7 - 7 + 256)%256 = 0
        for _ in 0..13 {
            push_bits(&mut valid_bits, 0, 1);
        }
        let valid_bytes = pack(&valid_bits);
        let mut br = BitReader::new(&valid_bytes);
        assert_eq!(br.skip_scaling_list(16), Some(()));

        // Out-of-range delta_scale (+128) must be rejected.
        let mut too_high = Vec::new();
        push_se(&mut too_high, 128);
        let too_high_bytes = pack(&too_high);
        assert_eq!(BitReader::new(&too_high_bytes).skip_scaling_list(16), None);

        // Out-of-range delta_scale (-129) must be rejected.
        let mut too_low = Vec::new();
        push_se(&mut too_low, -129);
        let too_low_bytes = pack(&too_low);
        assert_eq!(BitReader::new(&too_low_bytes).skip_scaling_list(16), None);

        // Extreme se(v) near i32::MAX (code_num = 0xFFFF_FFFF) must not overflow or panic.
        let mut extreme = vec![0u8; 31];
        extreme.push(1);
        extreme.extend(std::iter::repeat_n(1u8, 31));
        let extreme_bytes = pack(&extreme);
        assert_eq!(BitReader::new(&extreme_bytes).skip_scaling_list(16), None);
    }

    #[test]
    fn avc_au_to_annex_b_rejects_truncated_avcc_tails_and_lengths() {
        let mut out = Vec::new();

        // 1-byte, 2-byte, and 3-byte trailing remnants after a valid NALU must fail.
        for tail in [&[0xAA][..], &[0xAA, 0xBB][..], &[0xAA, 0xBB, 0xCC][..]] {
            let mut payload = vec![0, 0, 0, 2, 0x65, 0x88];
            payload.extend_from_slice(tail);
            assert!(
                matches!(
                    avc_au_to_annex_b(None, &payload, &mut out, false),
                    Err(MediaError::InvalidBitstream(_))
                ),
                "expected error for {}-byte AVCC tail",
                tail.len()
            );
        }

        // Declared NALU length exceeding remaining bytes must fail.
        let short = [0, 0, 0, 5, 0x65, 0x88, 0x84];
        assert!(matches!(
            avc_au_to_annex_b(None, &short, &mut out, false),
            Err(MediaError::InvalidBitstream(_))
        ));

        // Zero-length NALU must fail.
        let zero_len = [0, 0, 0, 0];
        assert!(matches!(
            avc_au_to_annex_b(None, &zero_len, &mut out, false),
            Err(MediaError::InvalidBitstream(_))
        ));
    }
}
