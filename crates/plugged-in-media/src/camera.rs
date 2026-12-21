//! Wire framing and bounded reassembly for uplink camera streaming (`CVCF` / `CVSL`).
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]`). All multi-byte fields are big-endian.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

/// 4-byte magic header for camera configuration datagrams (`CVCF`).
pub const CAMERA_CONFIG_MAGIC: [u8; 4] = *b"CVCF";
/// 4-byte magic header for camera video slice datagrams (`CVSL`).
pub const CAMERA_SLICE_MAGIC: [u8; 4] = *b"CVSL";
/// Hard privacy/freshness ceiling for uplink camera frames (`250 ms`).
pub const CAMERA_MAX_AGE_US: u64 = 250_000;

/// Fixed header length of `CVCF`:
/// `magic(4) + epoch_gen(8) + codec(1) + facing(1) + rotation(1) + reserved(1) + width(2) + height(2) + fps(1) + reserved(1) + sps_pps_len(2)`.
pub const CAMERA_CONFIG_HEADER_LEN: usize = 24;
/// Maximum total encoded size of a `CVCF` config datagram.
pub const CAMERA_CONFIG_MAX_BYTES: usize = 1024;
/// Maximum `sps_pps_bytes` payload length inside a `CVCF` frame.
pub const CAMERA_CONFIG_MAX_SPS_PPS_BYTES: usize =
    CAMERA_CONFIG_MAX_BYTES - CAMERA_CONFIG_HEADER_LEN;

/// Fixed header length of `CVSL`:
/// `magic(4) + epoch_gen(8) + frame_id(4) + capture_ts_us(8) + slice_idx(2) + data_slices(2) + parity_slices(2) + flags(1) + reserved(1)`.
pub const CAMERA_SLICE_HEADER_LEN: usize = 32;
/// Maximum reassembled payload size for one camera access unit (`512 KiB`).
pub const CAMERA_MAX_FRAME_BYTES: usize = 512 * 1024;
/// Maximum default number of concurrent partially reassembled camera frames.
pub const CAMERA_DEFAULT_MAX_ACTIVE_FRAMES: usize = 4;
/// Hard ceiling on active frame slots allowed in [`CameraFrameReassembler`].
pub const CAMERA_MAX_ACTIVE_FRAMES_LIMIT: usize = 16;

/// `CVSL` flag bit 0: access unit is an IDR / keyframe.
pub const CAMERA_SLICE_FLAG_KEYFRAME: u8 = 1 << 0;
/// `CVSL` flag bit 1: camera facing is rear (0 = front, 1 = rear).
pub const CAMERA_SLICE_FLAG_FACING_REAR: u8 = 1 << 1;
/// `CVSL` flag bits 2..3: sensor rotation (`CameraRotation as u8`).
pub const CAMERA_SLICE_FLAG_ROTATION_SHIFT: u8 = 2;
pub const CAMERA_SLICE_FLAG_ROTATION_MASK: u8 = 0b11 << CAMERA_SLICE_FLAG_ROTATION_SHIFT;
const CAMERA_SLICE_VALID_FLAGS_MASK: u8 =
    CAMERA_SLICE_FLAG_KEYFRAME | CAMERA_SLICE_FLAG_FACING_REAR | CAMERA_SLICE_FLAG_ROTATION_MASK;

/// Camera lens facing direction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CameraFacing {
    #[default]
    Front = 0,
    Rear = 1,
}

impl CameraFacing {
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Front),
            1 => Some(Self::Rear),
            _ => None,
        }
    }

    #[must_use]
    pub const fn flipped(self) -> Self {
        match self {
            Self::Front => Self::Rear,
            Self::Rear => Self::Front,
        }
    }
}

/// Clockwise camera frame rotation in 90-degree increments.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CameraRotation {
    #[default]
    Deg0 = 0,
    Deg90 = 1,
    Deg180 = 2,
    Deg270 = 3,
}

impl CameraRotation {
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Deg0),
            1 => Some(Self::Deg90),
            2 => Some(Self::Deg180),
            3 => Some(Self::Deg270),
            _ => None,
        }
    }
}

/// Negotiated uplink camera codec.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CameraCodec {
    #[default]
    H264 = 1,
}

impl CameraCodec {
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::H264),
            _ => None,
        }
    }
}

/// Validation / decoding errors for `CVCF` and `CVSL` wire datagrams.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CameraWireError {
    Truncated,
    TrailingBytes,
    InvalidMagic,
    InvalidCodec(u8),
    InvalidFacing(u8),
    InvalidRotation(u8),
    InvalidReserved,
    InvalidFlags(u8),
    InvalidDimensions,
    InvalidFps,
    ConfigTooLarge,
    InvalidSliceCounts,
    SliceIndexOutOfRange,
    InvalidMaxDatagram,
    FrameTooLarge,
    EpochMismatch,
    HeaderMismatch,
    DuplicateSlice,
    StaleFrame,
    SlotExhausted,
}

impl std::fmt::Display for CameraWireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for CameraWireError {}

/// Returns `true` when `bytes` begins with `CAMERA_CONFIG_MAGIC` (`CVCF`).
#[inline]
#[must_use]
pub fn is_camera_config_datagram(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[0..4] == CAMERA_CONFIG_MAGIC
}

/// Returns `true` when `bytes` begins with `CAMERA_SLICE_MAGIC` (`CVSL`).
#[inline]
#[must_use]
pub fn is_camera_slice_datagram(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[0..4] == CAMERA_SLICE_MAGIC
}

/// Returns `true` when `bytes` begins with either `CVCF` or `CVSL`.
#[inline]
#[must_use]
pub fn is_camera_media_datagram(bytes: &[u8]) -> bool {
    is_camera_config_datagram(bytes) || is_camera_slice_datagram(bytes)
}

/// Read the big-endian `epoch_gen` field from bytes `4..12` of a `CVCF` or `CVSL` datagram.
#[inline]
#[must_use]
pub fn read_camera_media_epoch(bytes: &[u8]) -> Option<u64> {
    if bytes.len() < 12 || !is_camera_media_datagram(bytes) {
        return None;
    }
    let raw: [u8; 8] = bytes[4..12].try_into().ok()?;
    Some(u64::from_be_bytes(raw))
}

/// Overwrite the big-endian `epoch_gen` field at bytes `4..12` of a `CVCF` or `CVSL` datagram.
#[inline]
pub fn stamp_camera_media_epoch(bytes: &mut [u8], epoch_gen: u64) -> bool {
    if bytes.len() < 12 || !is_camera_media_datagram(bytes) {
        return false;
    }
    bytes[4..12].copy_from_slice(&epoch_gen.to_be_bytes());
    true
}

/// Camera configuration frame (`CVCF`): carries epoch, codec, geometry, fps, facing,
/// rotation, and optional Annex-B SPS/PPS parameter sets (`<= 1024` bytes total).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CameraConfigFrame {
    pub epoch_gen: u64,
    pub codec: CameraCodec,
    pub facing: CameraFacing,
    pub rotation: CameraRotation,
    pub width: u16,
    pub height: u16,
    pub fps: u8,
    pub sps_pps: Vec<u8>,
}

impl CameraConfigFrame {
    /// Validate invariants and encode to a big-endian `CVCF` datagram.
    pub fn encode(&self) -> Result<Vec<u8>, CameraWireError> {
        if self.width == 0 || self.height == 0 {
            return Err(CameraWireError::InvalidDimensions);
        }
        if self.fps == 0 {
            return Err(CameraWireError::InvalidFps);
        }
        if self.sps_pps.len() > CAMERA_CONFIG_MAX_SPS_PPS_BYTES {
            return Err(CameraWireError::ConfigTooLarge);
        }
        let sps_pps_len =
            u16::try_from(self.sps_pps.len()).map_err(|_| CameraWireError::ConfigTooLarge)?;
        let mut out = Vec::with_capacity(CAMERA_CONFIG_HEADER_LEN + self.sps_pps.len());
        out.extend_from_slice(&CAMERA_CONFIG_MAGIC);
        out.extend_from_slice(&self.epoch_gen.to_be_bytes());
        out.push(self.codec as u8);
        out.push(self.facing as u8);
        out.push(self.rotation as u8);
        out.push(0); // reserved
        out.extend_from_slice(&self.width.to_be_bytes());
        out.extend_from_slice(&self.height.to_be_bytes());
        out.push(self.fps);
        out.push(0); // reserved
        out.extend_from_slice(&sps_pps_len.to_be_bytes());
        out.extend_from_slice(&self.sps_pps);
        debug_assert_eq!(out.len(), CAMERA_CONFIG_HEADER_LEN + self.sps_pps.len());
        Ok(out)
    }

    /// Strictly decode a big-endian `CVCF` datagram (rejects truncation, trailing bytes,
    /// invalid enums, zero dimensions/fps, non-zero reserved bytes, and oversized frames).
    pub fn decode(bytes: &[u8]) -> Result<Self, CameraWireError> {
        if bytes.len() < CAMERA_CONFIG_HEADER_LEN {
            return Err(CameraWireError::Truncated);
        }
        if bytes.len() > CAMERA_CONFIG_MAX_BYTES {
            return Err(CameraWireError::ConfigTooLarge);
        }
        if bytes[0..4] != CAMERA_CONFIG_MAGIC {
            return Err(CameraWireError::InvalidMagic);
        }
        let epoch_gen = u64::from_be_bytes(
            bytes[4..12]
                .try_into()
                .map_err(|_| CameraWireError::Truncated)?,
        );
        let codec =
            CameraCodec::from_u8(bytes[12]).ok_or(CameraWireError::InvalidCodec(bytes[12]))?;
        let facing =
            CameraFacing::from_u8(bytes[13]).ok_or(CameraWireError::InvalidFacing(bytes[13]))?;
        let rotation = CameraRotation::from_u8(bytes[14])
            .ok_or(CameraWireError::InvalidRotation(bytes[14]))?;
        if bytes[15] != 0 || bytes[21] != 0 {
            return Err(CameraWireError::InvalidReserved);
        }
        let width = u16::from_be_bytes([bytes[16], bytes[17]]);
        let height = u16::from_be_bytes([bytes[18], bytes[19]]);
        if width == 0 || height == 0 {
            return Err(CameraWireError::InvalidDimensions);
        }
        let fps = bytes[20];
        if fps == 0 {
            return Err(CameraWireError::InvalidFps);
        }
        let sps_pps_len = usize::from(u16::from_be_bytes([bytes[22], bytes[23]]));
        let expected_len = CAMERA_CONFIG_HEADER_LEN + sps_pps_len;
        if expected_len > CAMERA_CONFIG_MAX_BYTES {
            return Err(CameraWireError::ConfigTooLarge);
        }
        if bytes.len() < expected_len {
            return Err(CameraWireError::Truncated);
        }
        if bytes.len() > expected_len {
            return Err(CameraWireError::TrailingBytes);
        }
        Ok(Self {
            epoch_gen,
            codec,
            facing,
            rotation,
            width,
            height,
            fps,
            sps_pps: bytes[CAMERA_CONFIG_HEADER_LEN..expected_len].to_vec(),
        })
    }
}

/// 32-byte big-endian header for a camera slice datagram (`CVSL`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CameraSliceHeader {
    pub epoch_gen: u64,
    pub frame_id: u32,
    pub capture_ts_us: u64,
    pub slice_idx: u16,
    pub data_slices: u16,
    pub parity_slices: u16,
    pub is_keyframe: bool,
    pub facing: CameraFacing,
    pub rotation: CameraRotation,
}

impl CameraSliceHeader {
    /// Pack boolean/enum attributes into the `flags` wire byte.
    #[inline]
    #[must_use]
    pub const fn flags_byte(&self) -> u8 {
        let mut flags = 0u8;
        if self.is_keyframe {
            flags |= CAMERA_SLICE_FLAG_KEYFRAME;
        }
        if matches!(self.facing, CameraFacing::Rear) {
            flags |= CAMERA_SLICE_FLAG_FACING_REAR;
        }
        flags |= (self.rotation as u8) << CAMERA_SLICE_FLAG_ROTATION_SHIFT;
        flags
    }

    /// Encode this header into exactly 32 big-endian bytes.
    pub fn encode(&self) -> Result<[u8; CAMERA_SLICE_HEADER_LEN], CameraWireError> {
        if self.data_slices == 0 {
            return Err(CameraWireError::InvalidSliceCounts);
        }
        let total = self
            .data_slices
            .checked_add(self.parity_slices)
            .ok_or(CameraWireError::InvalidSliceCounts)?;
        if self.slice_idx >= total {
            return Err(CameraWireError::SliceIndexOutOfRange);
        }
        let mut out = [0u8; CAMERA_SLICE_HEADER_LEN];
        out[0..4].copy_from_slice(&CAMERA_SLICE_MAGIC);
        out[4..12].copy_from_slice(&self.epoch_gen.to_be_bytes());
        out[12..16].copy_from_slice(&self.frame_id.to_be_bytes());
        out[16..24].copy_from_slice(&self.capture_ts_us.to_be_bytes());
        out[24..26].copy_from_slice(&self.slice_idx.to_be_bytes());
        out[26..28].copy_from_slice(&self.data_slices.to_be_bytes());
        out[28..30].copy_from_slice(&self.parity_slices.to_be_bytes());
        out[30] = self.flags_byte();
        out[31] = 0; // reserved
        Ok(out)
    }

    /// Strictly decode the 32-byte big-endian `CVSL` header prefix of `bytes`.
    pub fn decode(bytes: &[u8]) -> Result<Self, CameraWireError> {
        if bytes.len() < CAMERA_SLICE_HEADER_LEN {
            return Err(CameraWireError::Truncated);
        }
        if bytes[0..4] != CAMERA_SLICE_MAGIC {
            return Err(CameraWireError::InvalidMagic);
        }
        let epoch_gen = u64::from_be_bytes(
            bytes[4..12]
                .try_into()
                .map_err(|_| CameraWireError::Truncated)?,
        );
        let frame_id = u32::from_be_bytes(
            bytes[12..16]
                .try_into()
                .map_err(|_| CameraWireError::Truncated)?,
        );
        let capture_ts_us = u64::from_be_bytes(
            bytes[16..24]
                .try_into()
                .map_err(|_| CameraWireError::Truncated)?,
        );
        let slice_idx = u16::from_be_bytes([bytes[24], bytes[25]]);
        let data_slices = u16::from_be_bytes([bytes[26], bytes[27]]);
        let parity_slices = u16::from_be_bytes([bytes[28], bytes[29]]);
        let flags = bytes[30];
        let reserved = bytes[31];
        if reserved != 0 {
            return Err(CameraWireError::InvalidReserved);
        }
        if (flags & !CAMERA_SLICE_VALID_FLAGS_MASK) != 0 {
            return Err(CameraWireError::InvalidFlags(flags));
        }
        if data_slices == 0 {
            return Err(CameraWireError::InvalidSliceCounts);
        }
        let total = data_slices
            .checked_add(parity_slices)
            .ok_or(CameraWireError::InvalidSliceCounts)?;
        if slice_idx >= total {
            return Err(CameraWireError::SliceIndexOutOfRange);
        }
        let is_keyframe = (flags & CAMERA_SLICE_FLAG_KEYFRAME) != 0;
        let facing = if (flags & CAMERA_SLICE_FLAG_FACING_REAR) != 0 {
            CameraFacing::Rear
        } else {
            CameraFacing::Front
        };
        let rot_raw = (flags & CAMERA_SLICE_FLAG_ROTATION_MASK) >> CAMERA_SLICE_FLAG_ROTATION_SHIFT;
        let rotation =
            CameraRotation::from_u8(rot_raw).ok_or(CameraWireError::InvalidRotation(rot_raw))?;
        Ok(Self {
            epoch_gen,
            frame_id,
            capture_ts_us,
            slice_idx,
            data_slices,
            parity_slices,
            is_keyframe,
            facing,
            rotation,
        })
    }
}

/// Slice one encoded camera access unit into MTU-clamped `CVSL` datagrams (`parity_slices = 0`).
#[allow(clippy::too_many_arguments)]
pub fn slice_camera_frame(
    epoch_gen: u64,
    frame_id: u32,
    capture_ts_us: u64,
    is_keyframe: bool,
    facing: CameraFacing,
    rotation: CameraRotation,
    payload: &[u8],
    max_dgram: usize,
) -> Result<Vec<Vec<u8>>, CameraWireError> {
    if max_dgram <= CAMERA_SLICE_HEADER_LEN {
        return Err(CameraWireError::InvalidMaxDatagram);
    }
    if payload.is_empty() || payload.len() > CAMERA_MAX_FRAME_BYTES {
        return Err(CameraWireError::FrameTooLarge);
    }
    let chunk_cap = max_dgram - CAMERA_SLICE_HEADER_LEN;
    let count = payload.len().div_ceil(chunk_cap);
    let data_slices = u16::try_from(count).map_err(|_| CameraWireError::InvalidSliceCounts)?;
    let mut out = Vec::with_capacity(count);
    for (idx, chunk) in payload.chunks(chunk_cap).enumerate() {
        let slice_idx = u16::try_from(idx).map_err(|_| CameraWireError::InvalidSliceCounts)?;
        let header = CameraSliceHeader {
            epoch_gen,
            frame_id,
            capture_ts_us,
            slice_idx,
            data_slices,
            parity_slices: 0,
            is_keyframe,
            facing,
            rotation,
        }
        .encode()?;
        let mut dgram = Vec::with_capacity(CAMERA_SLICE_HEADER_LEN + chunk.len());
        dgram.extend_from_slice(&header);
        dgram.extend_from_slice(chunk);
        out.push(dgram);
    }
    Ok(out)
}

/// Complete reassembled uplink camera access unit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReassembledCameraFrame {
    pub epoch_gen: u64,
    pub frame_id: u32,
    pub capture_ts_us: u64,
    pub first_rx_us: u64,
    pub is_keyframe: bool,
    pub facing: CameraFacing,
    pub rotation: CameraRotation,
    pub data: Vec<u8>,
}

struct PartialCameraFrame {
    capture_ts_us: u64,
    first_rx_us: u64,
    data_slices: u16,
    parity_slices: u16,
    flags: u8,
    is_keyframe: bool,
    facing: CameraFacing,
    rotation: CameraRotation,
    slices: Vec<Option<Vec<u8>>>,
    received: usize,
    total_bytes: usize,
}

#[inline]
const fn frame_id_is_newer(candidate: u32, baseline: u32) -> bool {
    (candidate.wrapping_sub(baseline) as i32) > 0
}

/// Epoch-fenced, bounded-slot, monotonic `frame_id` reassembler for `CVSL` camera slices.
pub struct CameraFrameReassembler {
    expected_epoch: Option<u64>,
    last_completed_frame_id: Option<u32>,
    max_active_frames: usize,
    active: BTreeMap<u32, PartialCameraFrame>,
}

impl Default for CameraFrameReassembler {
    fn default() -> Self {
        Self::new(CAMERA_DEFAULT_MAX_ACTIVE_FRAMES)
    }
}

impl CameraFrameReassembler {
    /// Construct a reassembler keeping at most `max_active_frames` partial frames in flight
    /// (clamped to `1..=16`).
    #[must_use]
    pub fn new(max_active_frames: usize) -> Self {
        Self {
            expected_epoch: None,
            last_completed_frame_id: None,
            max_active_frames: max_active_frames.clamp(1, CAMERA_MAX_ACTIVE_FRAMES_LIMIT),
            active: BTreeMap::new(),
        }
    }

    /// Set the active `epoch_gen`. Clears all partial frames and resets the monotonic
    /// `frame_id` fence whenever the epoch changes.
    pub fn set_epoch(&mut self, epoch_gen: u64) {
        if self.expected_epoch != Some(epoch_gen) {
            self.expected_epoch = Some(epoch_gen);
            self.last_completed_frame_id = None;
            self.active.clear();
        }
    }

    /// Clear active slots and monotonic fence without changing `expected_epoch`.
    pub fn clear(&mut self) {
        self.last_completed_frame_id = None;
        self.active.clear();
    }

    /// Clear incomplete partial frames while preserving `last_completed_frame_id` so
    /// delayed older keyframes within the same epoch cannot reappear after silence.
    pub fn clear_partials_preserving_fence(&mut self) {
        self.active.clear();
    }

    /// Active partial frame count.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    /// Currently configured epoch, if any.
    #[must_use]
    pub const fn expected_epoch(&self) -> Option<u64> {
        self.expected_epoch
    }

    /// Push one `CVSL` datagram using the current monotonic clock timestamp.
    pub fn push_slice(
        &mut self,
        dgram: &[u8],
    ) -> Result<Option<ReassembledCameraFrame>, CameraWireError> {
        self.push_slice_at(dgram, crate::now_monotonic_us())
    }

    /// Push one `CVSL` datagram received at monotonic timestamp `rx_us`, expiring partial
    /// frames whose `rx_us - first_rx_us >= CAMERA_MAX_AGE_US` and propagating `first_rx_us`
    /// onto completed frames so the 250 ms privacy deadman runs from the first slice.
    pub fn push_slice_at(
        &mut self,
        dgram: &[u8],
        rx_us: u64,
    ) -> Result<Option<ReassembledCameraFrame>, CameraWireError> {
        let header = CameraSliceHeader::decode(dgram)?;
        let Some(expected_epoch) = self.expected_epoch else {
            return Err(CameraWireError::EpochMismatch);
        };
        if header.epoch_gen != expected_epoch {
            return Err(CameraWireError::EpochMismatch);
        }
        // Check if this frame already exists and expired before evicting expired partials.
        if let Some(existing) = self.active.get(&header.frame_id)
            && (rx_us < existing.first_rx_us
                || rx_us.saturating_sub(existing.first_rx_us) >= CAMERA_MAX_AGE_US)
        {
            self.active.remove(&header.frame_id);
            self.active.retain(|_, p| {
                p.first_rx_us <= rx_us && rx_us.saturating_sub(p.first_rx_us) < CAMERA_MAX_AGE_US
            });
            return Err(CameraWireError::StaleFrame);
        }
        // Evict any other partial frames past the 250 ms deadman anchored at their first slice.
        self.active.retain(|_, p| {
            p.first_rx_us <= rx_us && rx_us.saturating_sub(p.first_rx_us) < CAMERA_MAX_AGE_US
        });
        // Monotonic frame_id fence: reject any frame <= last completed frame_id.
        if let Some(last) = self.last_completed_frame_id
            && !frame_id_is_newer(header.frame_id, last)
        {
            return Err(CameraWireError::StaleFrame);
        }
        // Ignore parity slices in Phase 3A after validating header & epoch.
        if header.slice_idx >= header.data_slices {
            return Ok(None);
        }
        let payload = &dgram[CAMERA_SLICE_HEADER_LEN..];
        if payload.len() > CAMERA_MAX_FRAME_BYTES {
            return Err(CameraWireError::FrameTooLarge);
        }
        let flags = header.flags_byte();

        if !self.active.contains_key(&header.frame_id) {
            if self.active.len() >= self.max_active_frames {
                let oldest = self
                    .active
                    .keys()
                    .copied()
                    .min_by(|a, b| {
                        if frame_id_is_newer(*a, *b) {
                            std::cmp::Ordering::Greater
                        } else if a == b {
                            std::cmp::Ordering::Equal
                        } else {
                            std::cmp::Ordering::Less
                        }
                    })
                    .expect("active map non-empty");
                if !frame_id_is_newer(header.frame_id, oldest) {
                    return Err(CameraWireError::SlotExhausted);
                }
                self.active.remove(&oldest);
            }
            self.active.insert(
                header.frame_id,
                PartialCameraFrame {
                    capture_ts_us: header.capture_ts_us,
                    first_rx_us: rx_us,
                    data_slices: header.data_slices,
                    parity_slices: header.parity_slices,
                    flags,
                    is_keyframe: header.is_keyframe,
                    facing: header.facing,
                    rotation: header.rotation,
                    slices: vec![None; usize::from(header.data_slices)],
                    received: 0,
                    total_bytes: 0,
                },
            );
        }

        let entry = self
            .active
            .get_mut(&header.frame_id)
            .expect("inserted above");
        if entry.capture_ts_us != header.capture_ts_us
            || entry.data_slices != header.data_slices
            || entry.parity_slices != header.parity_slices
            || entry.flags != flags
        {
            return Err(CameraWireError::HeaderMismatch);
        }
        let idx = usize::from(header.slice_idx);
        if entry.slices[idx].is_some() {
            return Err(CameraWireError::DuplicateSlice);
        }
        let next_total = entry
            .total_bytes
            .checked_add(payload.len())
            .ok_or(CameraWireError::FrameTooLarge)?;
        if next_total > CAMERA_MAX_FRAME_BYTES {
            self.active.remove(&header.frame_id);
            return Err(CameraWireError::FrameTooLarge);
        }
        entry.slices[idx] = Some(payload.to_vec());
        entry.received += 1;
        entry.total_bytes = next_total;

        if entry.received < usize::from(entry.data_slices) {
            return Ok(None);
        }

        let done = self.active.remove(&header.frame_id).expect("present");
        let mut data = Vec::with_capacity(done.total_bytes);
        for slice in done.slices {
            data.extend_from_slice(&slice.expect("all slices received"));
        }
        self.last_completed_frame_id = Some(header.frame_id);
        // Drop any older partial frames strictly behind the newly completed frame.
        self.active
            .retain(|&fid, _| frame_id_is_newer(fid, header.frame_id));
        Ok(Some(ReassembledCameraFrame {
            epoch_gen: expected_epoch,
            frame_id: header.frame_id,
            capture_ts_us: done.capture_ts_us,
            first_rx_us: done.first_rx_us,
            is_keyframe: done.is_keyframe,
            facing: done.facing,
            rotation: done.rotation,
            data,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audio::{MAGIC_MIC1, MAGIC_MIC2};
    use crate::wire::VIDEO_SLICE_MAGIC;

    #[test]
    fn camera_magics_do_not_collide_with_video_or_audio_magics() {
        let others: [[u8; 4]; 5] = [
            VIDEO_SLICE_MAGIC,
            MAGIC_MIC1,
            MAGIC_MIC2,
            *b"PIA1",
            *b"PIA2",
        ];
        for cam in [CAMERA_CONFIG_MAGIC, CAMERA_SLICE_MAGIC] {
            for other in others {
                assert_ne!(cam, other);
            }
        }
        assert_ne!(CAMERA_CONFIG_MAGIC, CAMERA_SLICE_MAGIC);
    }

    #[test]
    fn config_frame_round_trips_and_rejects_malformed_inputs() {
        let cfg = CameraConfigFrame {
            epoch_gen: 0x0102_0304_0506_0708,
            codec: CameraCodec::H264,
            facing: CameraFacing::Rear,
            rotation: CameraRotation::Deg270,
            width: 1280,
            height: 720,
            fps: 30,
            sps_pps: vec![0, 0, 0, 1, 0x67, 0x42, 0, 0, 0, 1, 0x68],
        };
        let encoded = cfg.encode().unwrap();
        assert_eq!(encoded.len(), CAMERA_CONFIG_HEADER_LEN + cfg.sps_pps.len());
        assert!(is_camera_config_datagram(&encoded));
        assert_eq!(read_camera_media_epoch(&encoded), Some(cfg.epoch_gen));
        assert_eq!(CameraConfigFrame::decode(&encoded).unwrap(), cfg);

        // Truncated & trailing bytes.
        assert_eq!(
            CameraConfigFrame::decode(&encoded[..encoded.len() - 1]),
            Err(CameraWireError::Truncated)
        );
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert_eq!(
            CameraConfigFrame::decode(&trailing),
            Err(CameraWireError::TrailingBytes)
        );

        // Zero dimensions & invalid enums.
        let mut bad = encoded.clone();
        bad[16] = 0;
        bad[17] = 0;
        assert_eq!(
            CameraConfigFrame::decode(&bad),
            Err(CameraWireError::InvalidDimensions)
        );
        let mut bad = encoded.clone();
        bad[12] = 99;
        assert_eq!(
            CameraConfigFrame::decode(&bad),
            Err(CameraWireError::InvalidCodec(99))
        );
        let mut bad = encoded.clone();
        bad[13] = 2;
        assert_eq!(
            CameraConfigFrame::decode(&bad),
            Err(CameraWireError::InvalidFacing(2))
        );
        let mut bad = encoded.clone();
        bad[14] = 4;
        assert_eq!(
            CameraConfigFrame::decode(&bad),
            Err(CameraWireError::InvalidRotation(4))
        );
        let mut bad = encoded.clone();
        bad[15] = 1;
        assert_eq!(
            CameraConfigFrame::decode(&bad),
            Err(CameraWireError::InvalidReserved)
        );
        let mut bad = encoded;
        bad[20] = 0;
        assert_eq!(
            CameraConfigFrame::decode(&bad),
            Err(CameraWireError::InvalidFps)
        );

        // Oversized sps_pps (> 1024 total bytes).
        let huge = CameraConfigFrame {
            sps_pps: vec![1; CAMERA_CONFIG_MAX_SPS_PPS_BYTES + 1],
            ..cfg
        };
        assert_eq!(huge.encode(), Err(CameraWireError::ConfigTooLarge));
    }

    #[test]
    fn slice_header_round_trips_and_validates_fields() {
        let hdr = CameraSliceHeader {
            epoch_gen: 42,
            frame_id: 7,
            capture_ts_us: 999_123,
            slice_idx: 2,
            data_slices: 3,
            parity_slices: 1,
            is_keyframe: true,
            facing: CameraFacing::Rear,
            rotation: CameraRotation::Deg180,
        };
        let raw = hdr.encode().unwrap();
        assert_eq!(raw.len(), CAMERA_SLICE_HEADER_LEN);
        assert_eq!(CameraSliceHeader::decode(&raw).unwrap(), hdr);

        let mut bad = raw;
        bad[31] = 1;
        assert_eq!(
            CameraSliceHeader::decode(&bad),
            Err(CameraWireError::InvalidReserved)
        );
        let mut bad = raw;
        bad[30] |= 1 << 7;
        assert_eq!(
            CameraSliceHeader::decode(&bad),
            Err(CameraWireError::InvalidFlags(bad[30]))
        );
        let mut bad = raw;
        bad[26..28].copy_from_slice(&0u16.to_be_bytes());
        assert_eq!(
            CameraSliceHeader::decode(&bad),
            Err(CameraWireError::InvalidSliceCounts)
        );
    }

    #[test]
    fn out_of_order_reassembly_epoch_filtering_and_stale_frame_fencing() {
        let payload: Vec<u8> = (0..2500).map(|i| (i % 251) as u8).collect();
        let slices = slice_camera_frame(
            10,
            5,
            1_000_000,
            true,
            CameraFacing::Front,
            CameraRotation::Deg90,
            &payload,
            600,
        )
        .unwrap();
        assert!(slices.len() > 2);

        let mut reasm = CameraFrameReassembler::new(2);
        // No epoch set yet -> rejected.
        assert_eq!(
            reasm.push_slice(&slices[0]),
            Err(CameraWireError::EpochMismatch)
        );

        reasm.set_epoch(11);
        // Wrong epoch -> rejected.
        assert_eq!(
            reasm.push_slice(&slices[0]),
            Err(CameraWireError::EpochMismatch)
        );

        reasm.set_epoch(10);
        // Start an older frame 4 partially.
        let older = slice_camera_frame(
            10,
            4,
            900_000,
            false,
            CameraFacing::Front,
            CameraRotation::Deg0,
            &[9u8; 1200],
            600,
        )
        .unwrap();
        assert_eq!(reasm.push_slice(&older[0]).unwrap(), None);

        // Deliver frame 5 out of order.
        for s in slices[1..].iter().rev() {
            assert_eq!(reasm.push_slice(s).unwrap(), None);
        }
        // Duplicate slice is rejected without corrupting state.
        assert_eq!(
            reasm.push_slice(&slices[1]),
            Err(CameraWireError::DuplicateSlice)
        );
        let done = reasm.push_slice(&slices[0]).unwrap().expect("frame 5 done");
        assert_eq!(done.epoch_gen, 10);
        assert_eq!(done.frame_id, 5);
        assert_eq!(done.data, payload);
        assert!(done.is_keyframe);
        assert_eq!(done.rotation, CameraRotation::Deg90);
        // Older partial frame 4 was evicted when frame 5 completed.
        assert_eq!(reasm.active_count(), 0);
        assert_eq!(
            reasm.push_slice(&older[1]),
            Err(CameraWireError::StaleFrame)
        );

        // Epoch reset clears the monotonic frame_id fence cleanly.
        reasm.set_epoch(12);
        let reset_slices = slice_camera_frame(
            12,
            1,
            2_000_000,
            true,
            CameraFacing::Rear,
            CameraRotation::Deg0,
            b"ok",
            200,
        )
        .unwrap();
        let done = reasm.push_slice(&reset_slices[0]).unwrap().unwrap();
        assert_eq!(done.epoch_gen, 12);
        assert_eq!(done.frame_id, 1);
        assert_eq!(done.data, b"ok");
    }

    #[test]
    fn partial_frame_expires_when_first_slice_exceeds_max_age() {
        let payload = vec![0x42u8; 1000];
        let slices = slice_camera_frame(
            7,
            42,
            1_000,
            true,
            CameraFacing::Front,
            CameraRotation::Deg0,
            &payload,
            600,
        )
        .unwrap();
        assert_eq!(slices.len(), 2);

        let mut reasm = CameraFrameReassembler::new(2);
        reasm.set_epoch(7);
        // Slice 0 arrives at t = 0 ms.
        assert_eq!(reasm.push_slice_at(&slices[0], 1_000_000).unwrap(), None);
        assert_eq!(reasm.active_count(), 1);
        // Slice 1 arrives at t = 300 ms (>= 250 ms deadman from slice 0) -> expired, NOT emitted.
        assert_eq!(
            reasm.push_slice_at(&slices[1], 1_300_000),
            Err(CameraWireError::StaleFrame)
        );
        assert_eq!(reasm.active_count(), 0);

        // Fresh frame whose slices arrive within the budget returns `first_rx_us` from slice 0.
        let fresh = slice_camera_frame(
            7,
            43,
            2_000,
            false,
            CameraFacing::Front,
            CameraRotation::Deg0,
            &payload,
            600,
        )
        .unwrap();
        assert_eq!(reasm.push_slice_at(&fresh[0], 2_000_000).unwrap(), None);
        let done = reasm
            .push_slice_at(&fresh[1], 2_050_000)
            .unwrap()
            .expect("fresh frame completes");
        assert_eq!(done.first_rx_us, 2_000_000);
        assert_eq!(done.data, payload);
    }

    #[test]
    fn reassembler_rejects_header_mismatch_and_oversized_frame() {
        let mut reasm = CameraFrameReassembler::new(2);
        reasm.set_epoch(1);
        let mut s0 = CameraSliceHeader {
            epoch_gen: 1,
            frame_id: 1,
            capture_ts_us: 100,
            slice_idx: 0,
            data_slices: 2,
            parity_slices: 0,
            is_keyframe: false,
            facing: CameraFacing::Front,
            rotation: CameraRotation::Deg0,
        }
        .encode()
        .unwrap()
        .to_vec();
        s0.extend_from_slice(b"abc");
        assert_eq!(reasm.push_slice(&s0).unwrap(), None);

        let mut s1_mismatch = CameraSliceHeader {
            epoch_gen: 1,
            frame_id: 1,
            capture_ts_us: 101, // differs
            slice_idx: 1,
            data_slices: 2,
            parity_slices: 0,
            is_keyframe: false,
            facing: CameraFacing::Front,
            rotation: CameraRotation::Deg0,
        }
        .encode()
        .unwrap()
        .to_vec();
        s1_mismatch.extend_from_slice(b"def");
        assert_eq!(
            reasm.push_slice(&s1_mismatch),
            Err(CameraWireError::HeaderMismatch)
        );

        assert_eq!(
            slice_camera_frame(
                1,
                2,
                200,
                false,
                CameraFacing::Front,
                CameraRotation::Deg0,
                &vec![0u8; CAMERA_MAX_FRAME_BYTES + 1],
                1200,
            ),
            Err(CameraWireError::FrameTooLarge)
        );
    }

    #[test]
    fn clear_partials_preserving_fence_rejects_delayed_older_keyframe() {
        let mut reasm = CameraFrameReassembler::new(4);
        reasm.set_epoch(7);
        let f5 = slice_camera_frame(
            7,
            5,
            5_000,
            true,
            CameraFacing::Front,
            CameraRotation::Deg0,
            b"frame-5",
            1200,
        )
        .unwrap();
        let done = reasm.push_slice_at(&f5[0], 10_000).unwrap().unwrap();
        assert_eq!(done.frame_id, 5);

        // Simulate silence clearing incomplete partials within the same epoch.
        reasm.clear_partials_preserving_fence();
        let delayed_f3 = slice_camera_frame(
            7,
            3,
            3_000,
            true,
            CameraFacing::Front,
            CameraRotation::Deg0,
            b"stale-keyframe-3",
            1200,
        )
        .unwrap();
        assert_eq!(
            reasm.push_slice_at(&delayed_f3[0], 300_000),
            Err(CameraWireError::StaleFrame)
        );
    }
}
