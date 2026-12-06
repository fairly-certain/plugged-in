//! Core clean-room media types shared across capture, hardware codecs, transport framing,
//! and zero-copy GPU presentation (`plugged-in-wgpu`).

use thiserror::Error;

/// Supported hardware video codecs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum VideoCodec {
    /// H.265 / HEVC (primary: Apple Silicon VideoToolbox, NVENC, VA-API, iOS/Android).
    Hevc = 1,
}

/// Pixel memory layout for uncompressed video frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PixelFormat {
    /// 8-bit 4:2:0 biplanar (Y plane `R8Unorm`, interleaved UV plane `Rg8Unorm`).
    Nv12 = 1,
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

/// Owned CPU NV12 biplanar frame buffer.
#[derive(Clone, Debug)]
pub struct Nv12Buffer {
    pub width: u32,
    pub height: u32,
    pub y_stride: usize,
    pub uv_stride: usize,
    pub y_plane: Vec<u8>,
    pub uv_plane: Vec<u8>,
    pub matrix: ColorMatrix,
}

impl Nv12Buffer {
    /// Allocate a zeroed NV12 buffer with tightly packed row strides (even dimensions).
    pub fn new(width: u32, height: u32, matrix: ColorMatrix) -> Self {
        assert!(width > 0 && height > 0 && width.is_multiple_of(2) && height.is_multiple_of(2));
        let y_stride = width as usize;
        let uv_stride = width as usize;
        let y_plane = vec![0u8; y_stride * height as usize];
        let uv_plane = vec![128u8; uv_stride * (height as usize / 2)];
        Self {
            width,
            height,
            y_stride,
            uv_stride,
            y_plane,
            uv_plane,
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
            matrix: self.matrix,
        }
    }
}

/// Borrowed view of an NV12 frame's Y and interleaved UV planes.
#[derive(Clone, Copy, Debug)]
pub struct Nv12PlanesRef<'a> {
    pub width: u32,
    pub height: u32,
    pub y_plane: &'a [u8],
    pub y_stride: usize,
    pub uv_plane: &'a [u8],
    pub uv_stride: usize,
    pub matrix: ColorMatrix,
}

/// Backing storage for a decoded or captured [`VideoFrame`].
pub enum FrameBacking {
    /// Portable CPU NV12 planes.
    CpuNv12(Nv12Buffer),
    /// macOS GPU-resident, Metal-compatible `IOSurface`-backed `CVPixelBuffer`.
    #[cfg(target_os = "macos")]
    MacPixelBuffer(crate::macos::MacPixelBuffer),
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
            #[cfg(target_os = "macos")]
            Self::MacPixelBuffer(pb) => f
                .debug_struct("MacPixelBuffer")
                .field("width", &pb.width())
                .field("height", &pb.height())
                .field("has_iosurface", &pb.has_iosurface())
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
    /// Execute a closure with read-only access to the NV12 planes (locks the `CVPixelBuffer`
    /// only for the duration of the closure on macOS).
    pub fn with_nv12_planes<R>(&self, f: impl FnOnce(Nv12PlanesRef<'_>) -> R) -> Result<R, MediaError> {
        match &self.backing {
            FrameBacking::CpuNv12(buf) => Ok(f(buf.planes())),
            #[cfg(target_os = "macos")]
            FrameBacking::MacPixelBuffer(pb) => pb.with_nv12_read(self.matrix, f),
        }
    }

    /// Returns `true` when backed by a GPU-resident `IOSurface` (macOS) or `DMA-BUF` (Linux).
    pub fn is_gpu_backed(&self) -> bool {
        match &self.backing {
            FrameBacking::CpuNv12(_) => false,
            #[cfg(target_os = "macos")]
            FrameBacking::MacPixelBuffer(pb) => pb.has_iosurface(),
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
    pub capture_ts_us: u64,
    pub encode_done_us: u64,
    pub width: u32,
    pub height: u32,
    pub codec: VideoCodec,
    pub is_keyframe: bool,
    pub param_sets: Option<HevcParamSets>,
    /// HVCC length-prefixed (4-byte big-endian) HEVC NAL units.
    pub hvcc_payload: Vec<u8>,
}

impl EncodedFrame {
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

    /// Unpack a reassembled wire frame buffer back into an [`EncodedFrame`].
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
        let (param_sets, payload_offset) = if has_param_sets {
            let (ps, consumed) = HevcParamSets::decode(wire).ok_or_else(|| {
                MediaError::InvalidBitstream("truncated HEVC parameter sets header".into())
            })?;
            (Some(ps), consumed)
        } else {
            (None, 0)
        };

        Ok(Self {
            frame_id,
            capture_ts_us,
            encode_done_us: 0,
            width,
            height,
            codec: VideoCodec::Hevc,
            is_keyframe,
            param_sets,
            hvcc_payload: wire[payload_offset..].to_vec(),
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
    pub matrix: ColorMatrix,
}

impl EncoderConfig {
    pub fn hevc_1080p(fps: u32, bitrate_mbps: u32) -> Self {
        Self {
            width: 1920,
            height: 1080,
            fps,
            target_bitrate_bps: bitrate_mbps * 1_000_000,
            codec: VideoCodec::Hevc,
            matrix: ColorMatrix::Bt709Full,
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
}
