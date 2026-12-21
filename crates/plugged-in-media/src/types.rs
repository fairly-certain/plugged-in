//! Core clean-room media types shared across capture, hardware codecs, transport framing,
//! and zero-copy GPU presentation (`plugged-in-wgpu`).

use thiserror::Error;

/// Supported hardware video codecs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum VideoCodec {
    /// H.265 / HEVC (primary: Apple Silicon VideoToolbox, NVENC, VA-API, iOS/Android).
    Hevc = 1,
    /// H.264 / AVC (in-process VA-API `vah264dec` on Linux, VideoToolbox `avc1` on Apple).
    Avc = 2,
}

/// Pixel memory layout for uncompressed video frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum PixelFormat {
    /// 8-bit 4:2:0 biplanar (`NV12`: Y plane `R8Unorm`, interleaved UV plane `Rg8Unorm`).
    #[default]
    Nv12 = 1,
    /// 10-bit 4:2:2 biplanar (`'xf22'` / `P210`: Y plane `R16Unorm` MSBs, interleaved UV plane
    /// `Rg16Unorm` MSBs at full vertical resolution — doubles chroma resolution & 10-bit precision
    /// for razor-sharp colored terminal text on Apple Silicon `HEVC Main42210`).
    P422_10 = 2,
    /// 8-bit 4:4:4 biplanar (`'444f'` / `'444v'`: Y plane `R8Unorm`, full-resolution interleaved
    /// UV plane `Rg8Unorm` — full horizontal & vertical chroma for bit-sharp syntax text on
    /// Apple-to-Apple `HEVC_Main444_AutoLevel` hardware pipelines).
    P444_8 = 3,
    /// 10-bit 4:2:0 biplanar (`P010_10LE` / `'xf20'` / `'x420'`: Y plane `R16Unorm` MSBs,
    /// half-width/half-height interleaved UV plane `Rg16Unorm` MSBs — 10-bit precision for
    /// banding-free gradients and crisp anti-aliased text on HEVC Main 10 hardware pipelines).
    P010 = 4,
}

impl PixelFormat {
    /// Horizontal chroma subsampling divisor (`2` for 4:2:0 NV12/P010 and 4:2:2 P422_10, `1` for 4:4:4).
    #[inline]
    pub const fn chroma_width_div(self) -> u32 {
        match self {
            Self::Nv12 | Self::P422_10 | Self::P010 => 2,
            Self::P444_8 => 1,
        }
    }

    /// Vertical chroma subsampling divisor (`2` for 4:2:0 NV12/P010, `1` for 4:2:2 P422_10 and 4:4:4).
    #[inline]
    pub const fn chroma_height_div(self) -> u32 {
        match self {
            Self::Nv12 | Self::P010 => 2,
            Self::P422_10 | Self::P444_8 => 1,
        }
    }

    /// Bytes per Y sample (`1` for 8-bit NV12/P444_8, `2` for 10-bit-in-16-bit P422_10/P010).
    #[inline]
    pub const fn bytes_per_component(self) -> usize {
        match self {
            Self::Nv12 | Self::P444_8 => 1,
            Self::P422_10 | Self::P010 => 2,
        }
    }

    /// Minimum tight row byte count for the Y plane of a frame `width` pixels wide.
    #[inline]
    pub const fn y_row_bytes(self, width: u32) -> usize {
        width as usize * self.bytes_per_component()
    }

    /// Minimum tight row byte count for the interleaved UV plane of a frame `width` pixels wide.
    #[inline]
    pub const fn uv_row_bytes(self, width: u32) -> usize {
        (width / self.chroma_width_div()) as usize * 2 * self.bytes_per_component()
    }
}

impl From<plugged_in_protocol::NegotiatedChroma> for PixelFormat {
    #[inline]
    fn from(chroma: plugged_in_protocol::NegotiatedChroma) -> Self {
        match chroma {
            plugged_in_protocol::NegotiatedChroma::Nv12 => Self::Nv12,
            plugged_in_protocol::NegotiatedChroma::P444_8 => Self::P444_8,
            plugged_in_protocol::NegotiatedChroma::P010 => Self::P010,
        }
    }
}

/// YUV-to-RGB color matrix & range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum ColorMatrix {
    /// ITU-R BT.709 full-range (`Y, U, V ∈ [0, 255]`, `kCVPixelFormatType_420YpCbCr8BiPlanarFullRange`).
    #[default]
    Bt709Full = 1,
    /// ITU-R BT.709 video-range (`Y ∈ [16, 235]`, `UV ∈ [16, 240]`).
    Bt709Video = 2,
}

/// Owned CPU biplanar YUV frame buffer (`Nv12`, `P422_10`, `P444_8`, or `P010`).
#[derive(Clone, Debug)]
pub struct Nv12Buffer {
    pub width: u32,
    pub height: u32,
    pub y_stride: usize,
    pub uv_stride: usize,
    pub y_plane: Vec<u8>,
    pub uv_plane: Vec<u8>,
    pub pixel_format: PixelFormat,
    pub matrix: ColorMatrix,
}

impl Nv12Buffer {
    /// Allocate a zeroed 8-bit NV12 buffer with tightly packed row strides (even dimensions).
    pub fn new(width: u32, height: u32, matrix: ColorMatrix) -> Self {
        Self::with_format(width, height, PixelFormat::Nv12, matrix)
    }

    /// Allocate a biplanar buffer for `Nv12` (8-bit 4:2:0), `P422_10` (10-bit 4:2:2),
    /// `P444_8` (8-bit 4:4:4), or `P010` (10-bit 4:2:0).
    pub fn with_format(
        width: u32,
        height: u32,
        pixel_format: PixelFormat,
        matrix: ColorMatrix,
    ) -> Self {
        assert!(width > 0 && height > 0 && width.is_multiple_of(2) && height.is_multiple_of(2));
        let y_stride = pixel_format.y_row_bytes(width);
        let uv_stride = pixel_format.uv_row_bytes(width);
        let uv_rows = height as usize / pixel_format.chroma_height_div() as usize;
        let y_plane = vec![0u8; y_stride * height as usize];
        let mut uv_plane = vec![0u8; uv_stride * uv_rows];
        match pixel_format {
            PixelFormat::Nv12 | PixelFormat::P444_8 => uv_plane.fill(128),
            PixelFormat::P422_10 | PixelFormat::P010 => {
                for chunk in uv_plane.as_chunks_mut::<2>().0 {
                    *chunk = 0x8000u16.to_ne_bytes();
                }
            }
        }
        Self {
            width,
            height,
            y_stride,
            uv_stride,
            y_plane,
            uv_plane,
            pixel_format,
            matrix,
        }
    }

    /// Borrow tight or strided planes uniformly.
    pub fn planes(&self) -> Nv12PlanesRef<'_> {
        Nv12PlanesRef {
            width: self.width,
            height: self.height,
            y_plane: &self.y_plane,
            y_stride: self.y_stride,
            uv_plane: &self.uv_plane,
            uv_stride: self.uv_stride,
            pixel_format: self.pixel_format,
            matrix: self.matrix,
        }
    }
}

/// Borrowed view of a biplanar YUV frame's Y and interleaved UV planes (`Nv12`, `P422_10`, or `P444_8`).
#[derive(Clone, Copy, Debug)]
pub struct Nv12PlanesRef<'a> {
    pub width: u32,
    pub height: u32,
    pub y_plane: &'a [u8],
    pub y_stride: usize,
    pub uv_plane: &'a [u8],
    pub uv_stride: usize,
    pub pixel_format: PixelFormat,
    pub matrix: ColorMatrix,
}

/// Backing storage for a decoded or captured [`VideoFrame`].
pub enum FrameBacking {
    /// Portable CPU NV12 planes.
    CpuNv12(Nv12Buffer),
    /// Apple (macOS & iPadOS/iOS) GPU-resident, Metal-compatible `IOSurface`-backed `CVPixelBuffer`.
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    MacPixelBuffer(crate::apple::MacPixelBuffer),
    /// Linux GPU-resident `DMA-BUF` surface exported by VA-API hardware decode.
    #[cfg(target_os = "linux")]
    LinuxDmabuf(crate::linux::LinuxDmabufFrame),
}

impl std::fmt::Debug for FrameBacking {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CpuNv12(buf) => f
                .debug_struct("CpuNv12")
                .field("width", &buf.width)
                .field("height", &buf.height)
                .field("matrix", &buf.matrix)
                .finish(),
            #[cfg(any(target_os = "macos", target_os = "ios"))]
            Self::MacPixelBuffer(pb) => f
                .debug_struct("MacPixelBuffer")
                .field("width", &pb.width())
                .field("height", &pb.height())
                .field("has_iosurface", &pb.has_iosurface())
                .finish(),
            #[cfg(target_os = "linux")]
            Self::LinuxDmabuf(dma) => f
                .debug_struct("LinuxDmabuf")
                .field("width", &dma.width)
                .field("height", &dma.height)
                .field("modifier", &format_args!("{:#x}", dma.drm_modifier))
                .field("planes", &dma.num_planes)
                .finish(),
        }
    }
}

/// An uncompressed video frame with microsecond pipeline stage timestamps.
#[derive(Debug)]
pub struct VideoFrame {
    pub frame_id: u32,
    pub width: u32,
    pub height: u32,
    pub pixel_format: PixelFormat,
    pub matrix: ColorMatrix,
    pub is_keyframe: bool,
    pub capture_ts_us: u64,
    pub decode_done_us: u64,
    pub backing: FrameBacking,
}

impl VideoFrame {
    /// Execute a closure with read-only access to the biplanar Y/UV planes (locks the
    /// `CVPixelBuffer` only for the duration of the closure on macOS).
    pub fn with_nv12_planes<R>(
        &self,
        f: impl FnOnce(Nv12PlanesRef<'_>) -> R,
    ) -> Result<R, MediaError> {
        match &self.backing {
            FrameBacking::CpuNv12(buf) => Ok(f(buf.planes())),
            #[cfg(any(target_os = "macos", target_os = "ios"))]
            FrameBacking::MacPixelBuffer(pb) => {
                pb.with_nv12_read(self.pixel_format, self.matrix, f)
            }
            #[cfg(target_os = "linux")]
            FrameBacking::LinuxDmabuf(_) => Err(MediaError::Unavailable(
                "LinuxDmabuf is GPU-resident; import via Vulkan DMA-BUF".into(),
            )),
        }
    }

    /// Returns `true` when backed by a GPU-resident `IOSurface` (macOS/iOS) or `DMA-BUF` (Linux).
    pub fn is_gpu_backed(&self) -> bool {
        match &self.backing {
            FrameBacking::CpuNv12(_) => false,
            #[cfg(any(target_os = "macos", target_os = "ios"))]
            FrameBacking::MacPixelBuffer(pb) => pb.has_iosurface(),
            #[cfg(target_os = "linux")]
            FrameBacking::LinuxDmabuf(_) => true,
        }
    }
}

/// HEVC parameter sets (VPS, SPS, PPS) extracted from keyframes for decoder initialization.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HevcParamSets {
    pub vps: Vec<u8>,
    pub sps: Vec<u8>,
    pub pps: Vec<u8>,
}

impl HevcParamSets {
    pub fn is_empty(&self) -> bool {
        self.vps.is_empty() || self.sps.is_empty() || self.pps.is_empty()
    }

    /// Serialize parameter sets as `[u16 vps_len][vps][u16 sps_len][sps][u16 pps_len][pps]`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.vps.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.vps);
        out.extend_from_slice(&(self.sps.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.sps);
        out.extend_from_slice(&(self.pps.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.pps);
    }

    /// Decode parameter sets from the front of `buf`, returning `(param_sets, bytes_consumed)`.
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
        let vps = read_vec(&mut off)?;
        let sps = read_vec(&mut off)?;
        let pps = read_vec(&mut off)?;
        Some((Self { vps, sps, pps }, off))
    }
}

/// Compressed frame ready for MTU slicing and transmission over `SessionRole::Media`.
#[derive(Clone, Debug)]
pub struct EncodedFrame {
    pub frame_id: u32,
    /// Monotonic source capture sequence counter (distinct from `frame_id` so idle-skips
    /// and pre-encode drops are cleanly separated in conservation audits).
    pub capture_seq: u64,
    pub capture_ts_us: u64,
    /// True OS capture timestamp (`SCStreamFrameInfoDisplayTime` on macOS, PipeWire buffer
    /// ingress on Linux) mapped into the local monotonic microsecond clock domain.
    pub source_pts_us: u64,
    pub encode_done_us: u64,
    /// Sequence number of the latest viewer `InputEvent` injected by the host prior to this
    /// frame (echoed over the wire for offset-free viewer-clock input-to-display measurement).
    pub last_injected_input_seq: u64,
    /// Host-domain monotonic send timestamp stamped right before QUIC slicing/tx (used as
    /// the pure-network ABR probe instead of `capture_ts_us` so encode/queue jitter never
    /// pollutes RTT estimates).
    pub send_ts_us: u64,
    /// Receiver-local monotonic timestamp when the first slice of this frame arrived
    /// (populated by [`crate::FrameReassembler`]; `0` on host).
    pub first_slice_rx_us: u64,
    /// Receiver-local flag indicating whether XOR FEC recovered at least one missing slice
    /// for this frame (populated by [`crate::FrameReassembler`]).
    pub fec_recovered: bool,
    pub width: u32,
    pub height: u32,
    pub codec: VideoCodec,
    pub is_keyframe: bool,
    pub param_sets: Option<HevcParamSets>,
    /// HVCC length-prefixed (4-byte big-endian) HEVC NAL units.
    pub hvcc_payload: Vec<u8>,
}

/// Fixed wire size of the optional extended metadata block (`capture_seq`, `source_pts_us`,
/// `last_injected_input_seq`, `send_ts_us`, each `u64` little-endian) carried when
/// `FLAG_HAS_EXT_META` is set.
pub const EXT_META_WIRE_LEN: usize = 32;

impl EncodedFrame {
    /// Returns `true` when any extended telemetry/measurement metadata field is non-zero.
    #[inline]
    pub const fn has_ext_meta(&self) -> bool {
        self.capture_seq != 0
            || self.source_pts_us != 0
            || self.last_injected_input_seq != 0
            || self.send_ts_us != 0
    }

    /// Pack parameter sets (if present) + HVCC NALUs into a single contiguous wire frame buffer.
    pub fn to_wire_payload(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.hvcc_payload.len() + 128);
        if let Some(ps) = &self.param_sets
            && !ps.is_empty()
        {
            ps.encode(&mut out);
        }
        out.extend_from_slice(&self.hvcc_payload);
        out
    }

    /// Pack optional 32-byte extended metadata (when [`Self::has_ext_meta`] is true) +
    /// parameter sets + HVCC NALUs into a single contiguous wire frame buffer.
    pub fn to_wire_payload_ext(&self) -> Vec<u8> {
        let has_ext = self.has_ext_meta();
        let extra = if has_ext { EXT_META_WIRE_LEN } else { 0 };
        let mut out = Vec::with_capacity(self.hvcc_payload.len() + 128 + extra);
        if has_ext {
            out.extend_from_slice(&self.capture_seq.to_le_bytes());
            out.extend_from_slice(&self.source_pts_us.to_le_bytes());
            out.extend_from_slice(&self.last_injected_input_seq.to_le_bytes());
            out.extend_from_slice(&self.send_ts_us.to_le_bytes());
        }
        if let Some(ps) = &self.param_sets
            && !ps.is_empty()
        {
            ps.encode(&mut out);
        }
        out.extend_from_slice(&self.hvcc_payload);
        out
    }

    /// Unpack a reassembled wire frame buffer back into an [`EncodedFrame`] (legacy header
    /// without extended metadata).
    #[allow(clippy::too_many_arguments)]
    pub fn from_wire_payload(
        frame_id: u32,
        capture_ts_us: u64,
        width: u32,
        height: u32,
        is_keyframe: bool,
        has_param_sets: bool,
        wire: &[u8],
    ) -> Result<Self, MediaError> {
        Self::from_wire_payload_ext(
            frame_id,
            capture_ts_us,
            width,
            height,
            is_keyframe,
            has_param_sets,
            false,
            wire,
        )
    }

    /// Unpack a reassembled wire frame buffer back into an [`EncodedFrame`], decoding the
    /// optional 24-byte extended metadata prefix when `has_ext_meta` is `true`.
    #[allow(clippy::too_many_arguments)]
    pub fn from_wire_payload_ext(
        frame_id: u32,
        capture_ts_us: u64,
        width: u32,
        height: u32,
        is_keyframe: bool,
        has_param_sets: bool,
        has_ext_meta: bool,
        wire: &[u8],
    ) -> Result<Self, MediaError> {
        let (capture_seq, source_pts_us, last_injected_input_seq, send_ts_us, rest) =
            if has_ext_meta {
                if wire.len() < EXT_META_WIRE_LEN {
                    return Err(MediaError::InvalidBitstream(
                        "truncated extended frame metadata header".into(),
                    ));
                }
                let capture_seq = u64::from_le_bytes(wire[0..8].try_into().unwrap_or([0; 8]));
                let source_pts_us = u64::from_le_bytes(wire[8..16].try_into().unwrap_or([0; 8]));
                let last_injected_input_seq =
                    u64::from_le_bytes(wire[16..24].try_into().unwrap_or([0; 8]));
                let send_ts_us = u64::from_le_bytes(wire[24..32].try_into().unwrap_or([0; 8]));
                (
                    capture_seq,
                    source_pts_us,
                    last_injected_input_seq,
                    send_ts_us,
                    &wire[EXT_META_WIRE_LEN..],
                )
            } else {
                (0, 0, 0, 0, wire)
            };

        let (param_sets, payload_offset) = if has_param_sets {
            let (ps, consumed) = HevcParamSets::decode(rest).ok_or_else(|| {
                MediaError::InvalidBitstream("truncated HEVC parameter sets header".into())
            })?;
            (Some(ps), consumed)
        } else {
            (None, 0)
        };

        Ok(Self {
            frame_id,
            capture_seq,
            capture_ts_us,
            source_pts_us,
            encode_done_us: 0,
            last_injected_input_seq,
            send_ts_us,
            first_slice_rx_us: 0,
            fec_recovered: false,
            width,
            height,
            codec: VideoCodec::Hevc,
            is_keyframe,
            param_sets,
            hvcc_payload: rest[payload_offset..].to_vec(),
        })
    }

    /// Convert this HVCC (4-byte big-endian length-prefixed) HEVC frame into an Annex-B
    /// (`00 00 00 01` start-code) byte stream.
    ///
    /// When `trailing_aud_flush` is `true` (for streaming `h265parse` pipelines), a trailing
    /// HEVC Access Unit Delimiter (`00 00 00 01 46 01 50`) is appended after the frame's NALUs
    /// so the parser closes and flushes this access unit at `t = 0 ms` instead of waiting an
    /// entire frame period (`16.67 ms`) for the next frame's start code. Pass `leading_aud = true`
    /// only on the first frame of the stream (subsequent frames inherit the previous trailing AUD).
    pub fn to_annex_b_streaming(
        &self,
        out: &mut Vec<u8>,
        leading_aud: bool,
        trailing_aud_flush: bool,
    ) -> Result<(), MediaError> {
        const START_CODE: [u8; 4] = [0x00, 0x00, 0x00, 0x01];
        // HEVC AUD NALU: nal_unit_type = 35 (`0x46 = 35 << 1`), nuh_temporal_id_plus1 = 1, pic_type = I/P/B (`0x50`).
        const HEVC_AUD: [u8; 7] = [0x00, 0x00, 0x00, 0x01, 0x46, 0x01, 0x50];

        out.clear();
        if leading_aud {
            out.extend_from_slice(&HEVC_AUD);
        }
        if let Some(ps) = &self.param_sets
            && !ps.is_empty()
        {
            out.extend_from_slice(&START_CODE);
            out.extend_from_slice(&ps.vps);
            out.extend_from_slice(&START_CODE);
            out.extend_from_slice(&ps.sps);
            out.extend_from_slice(&START_CODE);
            out.extend_from_slice(&ps.pps);
        }

        let mut off = 0usize;
        let buf = &self.hvcc_payload;
        while off + 4 <= buf.len() {
            let nalu_len =
                u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
            off += 4;
            if nalu_len == 0 || off + nalu_len > buf.len() {
                return Err(MediaError::InvalidBitstream(format!(
                    "truncated HVCC NALU (len={nalu_len}, rem={})",
                    buf.len().saturating_sub(off)
                )));
            }
            out.extend_from_slice(&START_CODE);
            out.extend_from_slice(&buf[off..off + nalu_len]);
            off += nalu_len;
        }
        if trailing_aud_flush {
            out.extend_from_slice(&HEVC_AUD);
        }
        Ok(())
    }

    /// Parse an Annex-B (`00 00 00 01` or `00 00 01`) HEVC Access Unit (e.g. from Linux VA-API
    /// `vah265enc ! h265parse`) into an [`EncodedFrame`] with extracted `HevcParamSets` (VPS/SPS/PPS)
    /// and 4-byte big-endian HVCC length-prefixed NALUs (stripping AUD NALUs).
    #[allow(clippy::too_many_arguments)]
    pub fn from_annex_b(
        annex_b: &[u8],
        frame_id: u32,
        capture_ts_us: u64,
        encode_done_us: u64,
        width: u32,
        height: u32,
    ) -> Result<Self, MediaError> {
        let mut vps = Vec::new();
        let mut sps = Vec::new();
        let mut pps = Vec::new();
        let mut hvcc_payload = Vec::with_capacity(annex_b.len() + 32);
        let mut is_keyframe = false;

        let mut i = 0usize;
        let len = annex_b.len();
        let find_start_code = |data: &[u8], mut pos: usize| -> Option<(usize, usize)> {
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
        };

        while let Some((sc_pos, sc_len)) = find_start_code(annex_b, i) {
            let nalu_start = sc_pos + sc_len;
            let nalu_end = find_start_code(annex_b, nalu_start)
                .map(|(next_pos, _)| next_pos)
                .unwrap_or(len);
            if nalu_start < nalu_end {
                let nalu = &annex_b[nalu_start..nalu_end];
                let nal_type = (nalu[0] >> 1) & 0x3F;
                match nal_type {
                    32 => {
                        vps.clear();
                        vps.extend_from_slice(nalu);
                    }
                    33 => {
                        sps.clear();
                        sps.extend_from_slice(nalu);
                    }
                    34 => {
                        pps.clear();
                        pps.extend_from_slice(nalu);
                    }
                    35 | 38 => {
                        // Strip Access Unit Delimiter (AUD=35) and Filler Data (FD_NUT=38)
                        // for HVCC wire format so CBR/HRD padding never bloats QUIC traffic.
                    }
                    _ => {
                        // HEVC IRAP (BLA/IDR/CRA) NAL unit types are 16..=21.
                        if (16..=21).contains(&nal_type) {
                            is_keyframe = true;
                        }
                        hvcc_payload.extend_from_slice(&(nalu.len() as u32).to_be_bytes());
                        hvcc_payload.extend_from_slice(nalu);
                    }
                }
            }
            i = nalu_end;
        }

        if hvcc_payload.is_empty() {
            return Err(MediaError::InvalidBitstream(
                "Annex-B HEVC access unit contained no slice NALUs".into(),
            ));
        }

        let param_sets = if !vps.is_empty() && !sps.is_empty() && !pps.is_empty() {
            Some(HevcParamSets { vps, sps, pps })
        } else {
            None
        };

        Ok(Self {
            frame_id,
            capture_seq: 0,
            capture_ts_us,
            source_pts_us: capture_ts_us,
            encode_done_us,
            last_injected_input_seq: 0,
            send_ts_us: 0,
            first_slice_rx_us: 0,
            fec_recovered: false,
            width,
            height,
            codec: VideoCodec::Hevc,
            is_keyframe,
            param_sets,
            hvcc_payload,
        })
    }
}

/// Low-latency hardware encoder configuration.
#[derive(Clone, Copy, Debug)]
pub struct EncoderConfig {
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub target_bitrate_bps: u32,
    pub codec: VideoCodec,
    pub pixel_format: PixelFormat,
    pub matrix: ColorMatrix,
    /// Opt-in macOS VideoToolbox `kVTCompressionPropertyKey_DataRateLimits` hard 1-second window
    /// headroom multiplier relative to `target_bitrate_bps` (`None` = unconstrained / OFF;
    /// `Some(mult)` sets `[mult * bps / 8, 1.0]`, updated coherently on `set_bitrate_kbps`).
    pub data_rate_limit_multiplier: Option<f64>,
}

/// Default macOS VideoToolbox `DataRateLimits` 1-second headroom multiplier (`1.5×` proven in
/// `WX-02b` on Apple Silicon to keep 1 s average within `+1.4%` of `AverageBitRate`, reduce
/// `peak1s` overshoots by `1.5 Mbps`, cut encode latency vs unconstrained, with `0%` drops and
/// higher PSNR than `2.0×`).
pub const VT_DATA_RATE_LIMIT_DEFAULT_MULTIPLIER: f64 = 1.5;

impl EncoderConfig {
    /// Returns the default macOS VideoToolbox `DataRateLimits` headroom multiplier (`1.5×`).
    /// Individual sessions can still opt out explicitly via `VtDataRateLimitsMode::Off`.
    #[inline]
    #[must_use]
    pub const fn default_vt_data_rate_limit_multiplier() -> Option<f64> {
        Some(VT_DATA_RATE_LIMIT_DEFAULT_MULTIPLIER)
    }

    pub fn hevc_1080p(fps: u32, bitrate_mbps: u32) -> Self {
        Self {
            width: 1920,
            height: 1080,
            fps,
            target_bitrate_bps: bitrate_mbps * 1_000_000,
            codec: VideoCodec::Hevc,
            pixel_format: PixelFormat::Nv12,
            matrix: ColorMatrix::Bt709Full,
            data_rate_limit_multiplier: None,
        }
    }
}

#[derive(Debug, Error)]
pub enum MediaError {
    #[error("OS/hardware media error (status={status}): {context}")]
    OsStatus { context: &'static str, status: i32 },
    #[error("media codec unavailable on this platform: {0}")]
    Unavailable(String),
    #[error("invalid video bitstream: {0}")]
    InvalidBitstream(String),
    #[error("invalid video dimensions {width}x{height}")]
    InvalidDimensions { width: u32, height: u32 },
    #[error("decoder not initialized (waiting for keyframe with parameter sets)")]
    AwaitingKeyframe,
    #[error("OS capture permission denied: {0}")]
    PermissionDenied(String),
    #[error("hardware codec dropped frame: {0}")]
    FrameDropped(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn annex_b_to_hvcc_roundtrip_extracts_param_sets_and_keyframe() {
        let orig = EncodedFrame {
            frame_id: 42,
            capture_seq: 0,
            capture_ts_us: 123_456,
            source_pts_us: 123_456,
            encode_done_us: 124_000,
            last_injected_input_seq: 0,
            send_ts_us: 0,
            first_slice_rx_us: 0,
            fec_recovered: false,
            width: 1920,
            height: 1080,
            codec: VideoCodec::Hevc,
            is_keyframe: true,
            param_sets: Some(HevcParamSets {
                vps: vec![0x40, 0x01, 0x0c, 0x01],
                sps: vec![0x42, 0x01, 0x01, 0x01, 0x60],
                pps: vec![0x44, 0x01, 0xc1, 0x72],
            }),
            // IDR_W_RADL (type 19 -> 0x26) NALU with 4-byte BE length prefix.
            hvcc_payload: vec![0, 0, 0, 5, 0x26, 0x01, 0xAA, 0xBB, 0xCC],
        };

        let mut annex_b = Vec::new();
        orig.to_annex_b_streaming(&mut annex_b, true, true)
            .expect("convert HVCC to Annex-B");

        let parsed = EncodedFrame::from_annex_b(&annex_b, 42, 123_456, 124_000, 1920, 1080)
            .expect("parse Annex-B back to HVCC");
        assert!(parsed.is_keyframe);
        assert_eq!(parsed.param_sets, orig.param_sets);
        assert_eq!(parsed.hvcc_payload, orig.hvcc_payload);
    }

    #[test]
    fn from_annex_b_strips_hevc_filler_data_nalus() {
        // AUD (type 35 -> 0x46), P-slice (type 1 -> 0x02), FD_NUT filler (type 38 -> 0x4C).
        let mut annex_b = Vec::new();
        annex_b.extend_from_slice(&[0, 0, 0, 1, 0x46, 0x01, 0x50]);
        annex_b.extend_from_slice(&[0, 0, 0, 1, 0x02, 0x01, 0x11, 0x22, 0x33]);
        annex_b.extend_from_slice(&[0, 0, 0, 1, 0x4C, 0x01, 0xFF, 0xFF, 0xFF, 0x80]);

        let parsed = EncodedFrame::from_annex_b(&annex_b, 7, 100, 200, 1920, 1080)
            .expect("parse Annex-B with filler NALU");
        assert!(!parsed.is_keyframe);
        assert_eq!(
            parsed.hvcc_payload,
            vec![0, 0, 0, 5, 0x02, 0x01, 0x11, 0x22, 0x33]
        );
    }

    #[test]
    fn p444_8_geometry_and_negotiated_chroma_mapping() {
        assert_eq!(
            PixelFormat::from(plugged_in_protocol::NegotiatedChroma::Nv12),
            PixelFormat::Nv12
        );
        assert_eq!(
            PixelFormat::from(plugged_in_protocol::NegotiatedChroma::P444_8),
            PixelFormat::P444_8
        );

        let buf = Nv12Buffer::with_format(16, 10, PixelFormat::P444_8, ColorMatrix::Bt709Full);
        assert_eq!(buf.pixel_format, PixelFormat::P444_8);
        assert_eq!(buf.pixel_format.chroma_width_div(), 1);
        assert_eq!(buf.pixel_format.chroma_height_div(), 1);
        assert_eq!(buf.pixel_format.bytes_per_component(), 1);
        assert_eq!(buf.y_stride, 16);
        assert_eq!(buf.uv_stride, 32);
        assert_eq!(buf.y_plane.len(), 16 * 10);
        assert_eq!(buf.uv_plane.len(), 32 * 10);
        assert!(buf.uv_plane.iter().all(|&b| b == 128));
    }

    #[test]
    fn p010_geometry_and_negotiated_chroma_mapping() {
        assert_eq!(PixelFormat::P010 as u8, 4);
        assert_eq!(
            PixelFormat::from(plugged_in_protocol::NegotiatedChroma::P010),
            PixelFormat::P010
        );

        let buf = Nv12Buffer::with_format(16, 10, PixelFormat::P010, ColorMatrix::Bt709Full);
        assert_eq!(buf.pixel_format, PixelFormat::P010);
        assert_eq!(buf.pixel_format.chroma_width_div(), 2);
        assert_eq!(buf.pixel_format.chroma_height_div(), 2);
        assert_eq!(buf.pixel_format.bytes_per_component(), 2);
        assert_eq!(buf.pixel_format.y_row_bytes(16), 32);
        assert_eq!(buf.pixel_format.uv_row_bytes(16), 32);
        assert_eq!(buf.y_stride, 32);
        assert_eq!(buf.uv_stride, 32);
        assert_eq!(buf.y_plane.len(), 32 * 10);
        assert_eq!(buf.uv_plane.len(), 32 * 5);
        for chunk in buf.uv_plane.as_chunks::<2>().0 {
            assert_eq!(u16::from_ne_bytes(*chunk), 0x8000);
        }
    }
}
