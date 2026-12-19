//! Clean-room codec-level clamping for negotiated video modes.
//!
//! Provenance: `clean-room-spec-only`. Every table and constraint below is derived solely from
//! the published ITU-T recommendations:
//!
//! * ITU-T Rec. H.265 Annex A: Table A.8 (`MaxLumaPs`), Table A.9 (`MaxLumaSr`) and
//!   Clause A.4.1 (per-axis ceiling `Sqrt(MaxLumaPs * 8)`).
//! * ITU-T Rec. H.264 Annex A: Table A-1 (`MaxFS`, `MaxMBPS`) and Clause A.3.1 (per-axis
//!   ceiling `Sqrt(MaxFS * 8)` macroblocks).
//!
//! [`clamp_negotiated_video_mode`] takes a requested `width x height @ fps` and a receiver's
//! capability, and returns the largest aspect-preserving, even-dimensioned (NV12/P422_10-safe)
//! mode that fits both the receiver ceilings and the codec level's frame-size, per-axis and
//! sample-rate limits.

#![forbid(unsafe_code)]

use crate::types::PixelFormat;

/// HEVC minimum coding block size used for coded-picture rounding (`MinCbSizeY = 8`).
const HEVC_MIN_CB_SIZE: u64 = 8;
/// H.264 macroblock edge length in luma samples.
const AVC_MB_SIZE: u64 = 16;
/// Luma samples per H.264 macroblock (`16 * 16`).
const AVC_MB_SAMPLES: u64 = AVC_MB_SIZE * AVC_MB_SIZE;
/// Largest honoured alignment quantum (the largest HEVC CTB edge). Keeps the minimum output
/// dimension small enough to fit every level in both tables.
const MAX_ALIGN: u32 = 64;
/// Preferred minimum output dimension in pixels.
const MIN_DIM: u32 = 16;

/// Video coding standard a level belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodecStandard {
    /// ITU-T Rec. H.265 (HEVC).
    H265,
    /// ITU-T Rec. H.264 (AVC).
    H264,
}

/// ITU-T Rec. H.265 Annex A levels (Tables A.8 and A.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum HevcLevel {
    L1,
    L2,
    L2_1,
    L3,
    L3_1,
    L4,
    L4_1,
    L5,
    L5_1,
    L5_2,
    L6,
    L6_1,
    L6_2,
}

impl HevcLevel {
    /// `(general_level_idc, MaxLumaPs, MaxLumaSr)` from H.265 Tables A.8 and A.9.
    const fn table(self) -> (u8, u64, u64) {
        match self {
            Self::L1 => (30, 36_864, 552_960),
            Self::L2 => (60, 122_880, 3_686_400),
            Self::L2_1 => (63, 245_760, 7_372_800),
            Self::L3 => (90, 552_960, 16_588_800),
            Self::L3_1 => (93, 983_040, 33_177_600),
            Self::L4 => (120, 2_228_224, 66_846_720),
            Self::L4_1 => (123, 2_228_224, 133_693_440),
            Self::L5 => (150, 8_912_896, 267_386_880),
            Self::L5_1 => (153, 8_912_896, 534_773_760),
            Self::L5_2 => (156, 8_912_896, 1_069_547_520),
            Self::L6 => (180, 35_651_584, 1_069_547_520),
            Self::L6_1 => (183, 35_651_584, 2_139_095_040),
            Self::L6_2 => (186, 35_651_584, 4_278_190_080),
        }
    }

    /// `general_level_idc` (30 x the level number).
    pub const fn level_idc(self) -> u8 {
        self.table().0
    }

    /// Level limits, including the Clause A.4.1 per-axis ceiling `floor(sqrt(MaxLumaPs * 8))`.
    pub const fn limits(self) -> CodecLevelLimits {
        let (level_idc, max_luma_ps, max_luma_sr) = self.table();
        CodecLevelLimits {
            standard: CodecStandard::H265,
            level_idc,
            max_luma_samples: max_luma_ps,
            max_luma_sample_rate: max_luma_sr,
            // 16x16-equivalent units (informational for H.265; every table value divides evenly).
            max_macroblocks_per_frame: max_luma_ps / AVC_MB_SAMPLES,
            max_macroblocks_per_sec: max_luma_sr / AVC_MB_SAMPLES,
            max_axis_pixels: (max_luma_ps * 8).isqrt() as u32,
        }
    }
}

/// ITU-T Rec. H.264 Annex A levels (Table A-1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AvcLevel {
    L1,
    L1_1,
    L1_2,
    L1_3,
    L2,
    L2_1,
    L2_2,
    L3,
    L3_1,
    L3_2,
    L4,
    L4_1,
    L4_2,
    L5,
    L5_1,
    L5_2,
    L6,
    L6_1,
    L6_2,
}

impl AvcLevel {
    /// `(level_idc, MaxFS, MaxMBPS)` from H.264 Table A-1.
    const fn table(self) -> (u8, u64, u64) {
        match self {
            Self::L1 => (10, 99, 1_485),
            Self::L1_1 => (11, 396, 3_000),
            Self::L1_2 => (12, 396, 6_000),
            Self::L1_3 => (13, 396, 11_880),
            Self::L2 => (20, 396, 11_880),
            Self::L2_1 => (21, 792, 19_800),
            Self::L2_2 => (22, 1_620, 20_250),
            Self::L3 => (30, 1_620, 40_500),
            Self::L3_1 => (31, 3_600, 108_000),
            Self::L3_2 => (32, 5_120, 216_000),
            Self::L4 => (40, 8_192, 245_760),
            Self::L4_1 => (41, 8_192, 245_760),
            Self::L4_2 => (42, 8_704, 522_240),
            Self::L5 => (50, 22_080, 589_824),
            Self::L5_1 => (51, 36_864, 983_040),
            Self::L5_2 => (52, 36_864, 2_073_600),
            Self::L6 => (60, 139_264, 4_177_920),
            Self::L6_1 => (61, 139_264, 8_355_840),
            Self::L6_2 => (62, 139_264, 16_711_680),
        }
    }

    /// `level_idc` (10 x the level number).
    pub const fn level_idc(self) -> u8 {
        self.table().0
    }

    /// Level limits, including the Clause A.3.1 per-axis ceiling `floor(sqrt(MaxFS * 8))`
    /// macroblocks, expressed in pixels (`x 16`).
    pub const fn limits(self) -> CodecLevelLimits {
        let (level_idc, max_fs, max_mbps) = self.table();
        CodecLevelLimits {
            standard: CodecStandard::H264,
            level_idc,
            max_luma_samples: max_fs * AVC_MB_SAMPLES,
            max_luma_sample_rate: max_mbps * AVC_MB_SAMPLES,
            max_macroblocks_per_frame: max_fs,
            max_macroblocks_per_sec: max_mbps,
            max_axis_pixels: ((max_fs * 8).isqrt() * AVC_MB_SIZE) as u32,
        }
    }
}

/// A level within a specific coding standard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodecLevel {
    H265(HevcLevel),
    H264(AvcLevel),
}

impl CodecLevel {
    /// Limits for this level.
    pub const fn limits(self) -> CodecLevelLimits {
        match self {
            Self::H265(level) => level.limits(),
            Self::H264(level) => level.limits(),
        }
    }

    /// Coding standard of this level.
    pub const fn standard(self) -> CodecStandard {
        match self {
            Self::H265(_) => CodecStandard::H265,
            Self::H264(_) => CodecStandard::H264,
        }
    }
}

/// Resolved numeric limits for one codec level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodecLevelLimits {
    pub standard: CodecStandard,
    pub level_idc: u8,
    /// Maximum luma samples per picture (H.265 `MaxLumaPs`; H.264 `MaxFS * 256`).
    pub max_luma_samples: u64,
    /// Maximum luma samples per second (H.265 `MaxLumaSr`; H.264 `MaxMBPS * 256`).
    pub max_luma_sample_rate: u64,
    /// Maximum macroblocks per frame (H.264 `MaxFS`; 16x16-equivalent for H.265).
    pub max_macroblocks_per_frame: u64,
    /// Maximum macroblocks per second (H.264 `MaxMBPS`; 16x16-equivalent for H.265).
    pub max_macroblocks_per_sec: u64,
    /// Per-axis ceiling in luma samples (H.265 Clause A.4.1; H.264 Clause A.3.1 x 16).
    pub max_axis_pixels: u32,
}

/// What a receiver can decode and present.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceiverVideoCapability {
    pub max_width: u32,
    pub max_height: u32,
    pub max_fps: u32,
    pub codec_level: CodecLevel,
    pub pixel_format: PixelFormat,
    /// Output dimension alignment quantum. `0` or `1` select the NV12 2x2 chroma alignment
    /// (`2`). Odd values round up to the next even number; values above 64 are capped at 64.
    pub align_pixels: u32,
}

impl ReceiverVideoCapability {
    /// 1920x1080 @ 60, H.265 Level 4.1.
    pub const fn hevc_1080p60() -> Self {
        Self::preset(1920, 1080, 60, CodecLevel::H265(HevcLevel::L4_1))
    }

    /// 3840x2160 @ 60, H.265 Level 5.1.
    pub const fn hevc_4k60() -> Self {
        Self::preset(3840, 2160, 60, CodecLevel::H265(HevcLevel::L5_1))
    }

    /// 3840x2160 @ 120, H.265 Level 5.2.
    pub const fn hevc_4k120() -> Self {
        Self::preset(3840, 2160, 120, CodecLevel::H265(HevcLevel::L5_2))
    }

    /// 1920x1080 @ 60, H.264 Level 4.2.
    pub const fn h264_1080p60() -> Self {
        Self::preset(1920, 1080, 60, CodecLevel::H264(AvcLevel::L4_2))
    }

    /// Return a copy of this capability with `pixel_format` overridden (for example
    /// [`PixelFormat::P444_8`] after Apple-to-Apple negotiation).
    #[must_use]
    pub const fn with_pixel_format(self, pixel_format: PixelFormat) -> Self {
        Self {
            pixel_format,
            ..self
        }
    }

    const fn preset(max_width: u32, max_height: u32, max_fps: u32, level: CodecLevel) -> Self {
        Self {
            max_width,
            max_height,
            max_fps,
            codec_level: level,
            pixel_format: PixelFormat::Nv12,
            align_pixels: 2,
        }
    }
}

impl Default for ReceiverVideoCapability {
    fn default() -> Self {
        Self::hevc_4k120()
    }
}

/// A requested video mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VideoModeRequest {
    pub width: u32,
    pub height: u32,
    pub fps: u32,
}

/// The negotiated mode after receiver and codec-level clamping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClampedVideoMode {
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    /// `true` when any of width, height or fps differs from the request.
    pub was_clamped: bool,
    pub level_applied: CodecLevel,
}

/// Effective even alignment quantum in `[2, 64]`.
fn effective_align(align_pixels: u32) -> u32 {
    let align = align_pixels.clamp(2, MAX_ALIGN);
    if align.is_multiple_of(2) {
        align
    } else {
        align + 1
    }
}

/// Round `value` down to a multiple of `align` (`align > 0`).
fn align_down(value: u32, align: u32) -> u32 {
    value - value % align
}

/// Align `value` down to `align`; if that yields zero, fall back to the largest even value,
/// floored at `2`.
fn align_down_nonzero(value: u32, align: u32) -> u32 {
    match align_down(value, align) {
        0 => (value & !1).max(2),
        aligned => aligned,
    }
}

/// Luma samples of the coded picture after rounding each axis up to the standard's coding unit.
fn coded_frame_units(w: u32, h: u32, standard: CodecStandard) -> u64 {
    match standard {
        CodecStandard::H265 => {
            u64::from(w).div_ceil(HEVC_MIN_CB_SIZE)
                * HEVC_MIN_CB_SIZE
                * (u64::from(h).div_ceil(HEVC_MIN_CB_SIZE) * HEVC_MIN_CB_SIZE)
        }
        CodecStandard::H264 => {
            u64::from(w).div_ceil(AVC_MB_SIZE) * u64::from(h).div_ceil(AVC_MB_SIZE)
        }
    }
}

/// Whether a `w x h` picture satisfies the level's per-axis and per-frame limits, measured in
/// coded units (HEVC `MinCbSizeY = 8` samples, H.264 16x16 macroblocks).
pub fn fits_level_frame(w: u32, h: u32, limits: CodecLevelLimits) -> bool {
    match limits.standard {
        CodecStandard::H265 => {
            let axis = u64::from(limits.max_axis_pixels);
            let coded_w = u64::from(w).div_ceil(HEVC_MIN_CB_SIZE) * HEVC_MIN_CB_SIZE;
            let coded_h = u64::from(h).div_ceil(HEVC_MIN_CB_SIZE) * HEVC_MIN_CB_SIZE;
            coded_w <= axis && coded_h <= axis && coded_w * coded_h <= limits.max_luma_samples
        }
        CodecStandard::H264 => {
            let max_axis_mbs = u64::from(limits.max_axis_pixels) / AVC_MB_SIZE;
            let mb_w = u64::from(w).div_ceil(AVC_MB_SIZE);
            let mb_h = u64::from(h).div_ceil(AVC_MB_SIZE);
            mb_w <= max_axis_mbs
                && mb_h <= max_axis_mbs
                && mb_w * mb_h <= limits.max_macroblocks_per_frame
        }
    }
}

/// Highest frame rate the level's sample-rate (H.265) or macroblock-rate (H.264) limit allows
/// for a `w x h` picture, saturated to `u32`.
fn max_level_fps(w: u32, h: u32, limits: CodecLevelLimits) -> u32 {
    let per_frame = coded_frame_units(w, h, limits.standard).max(1);
    let per_sec = match limits.standard {
        CodecStandard::H265 => limits.max_luma_sample_rate,
        CodecStandard::H264 => limits.max_macroblocks_per_sec,
    };
    (per_sec / per_frame).min(u64::from(u32::MAX)) as u32
}

/// Clamp a requested mode to the receiver's ceilings and the codec level's limits.
///
/// The output always has even dimensions that are multiples of the effective alignment
/// (where the ceilings allow), preserves the requested aspect ratio when downscaling, never
/// upscales a valid request, and has `fps >= 1`. Degenerate input (any zero request field or
/// zero receiver ceiling) yields the safe minimum `16x16 @ 1`.
pub fn clamp_negotiated_video_mode(
    request: VideoModeRequest,
    capability: ReceiverVideoCapability,
) -> ClampedVideoMode {
    let level = capability.codec_level;
    let limits = level.limits();
    let align = effective_align(capability.align_pixels);
    // Smallest multiple of `align` that is at least 16 (<= 64, so it fits every level).
    let min_dim = MIN_DIM.div_ceil(align) * align;

    let degenerate = request.width == 0
        || request.height == 0
        || request.fps == 0
        || capability.max_width == 0
        || capability.max_height == 0
        || capability.max_fps == 0;
    if degenerate {
        return finish(request, min_dim, min_dim, 1, level);
    }

    let cap_w = align_down_nonzero(capability.max_width.min(limits.max_axis_pixels), align);
    let cap_h = align_down_nonzero(capability.max_height.min(limits.max_axis_pixels), align);
    let min_w = min_dim.min(cap_w);
    let min_h = min_dim.min(cap_h);

    let req_w = f64::from(request.width);
    let req_h = f64::from(request.height);
    let area_scale = (limits.max_luma_samples as f64 / (req_w * req_h)).sqrt();
    let scale = 1.0_f64
        .min(f64::from(cap_w) / req_w)
        .min(f64::from(cap_h) / req_h)
        .min(area_scale);

    // A tiny epsilon absorbs float error on exact ratios such as 1920 / 3840.
    let scaled = |dim: f64, min: u32, cap: u32| -> u32 {
        let raw = (dim * scale + 1e-6).floor().min(f64::from(u32::MAX)) as u32;
        align_down(raw, align).clamp(min, cap)
    };
    let mut w = scaled(req_w, min_w, cap_w);
    let mut h = scaled(req_h, min_h, cap_h);

    // Coded-unit rounding can still exceed the level; step the larger axis down by `align`
    // and re-derive the other from the requested aspect ratio until the frame fits.
    let landscape = request.width >= request.height;
    while !fits_level_frame(w, h, limits) {
        let (big, big_min, small_min, small_cap, ratio) = if landscape {
            (&mut w, min_w, min_h, cap_h, req_h / req_w)
        } else {
            (&mut h, min_h, min_w, cap_w, req_w / req_h)
        };
        if *big <= big_min {
            break; // Unreachable for min_dim <= 64, kept as a hard termination guarantee.
        }
        *big = big.saturating_sub(align).max(big_min);
        let small_raw = (f64::from(*big) * ratio + 1e-6).floor() as u32;
        let small = align_down(small_raw, align).clamp(small_min, small_cap);
        if landscape {
            h = small;
        } else {
            w = small;
        }
    }

    let fps = request
        .fps
        .min(capability.max_fps)
        .min(max_level_fps(w, h, limits).max(1));
    finish(request, w, h, fps, level)
}

fn finish(
    request: VideoModeRequest,
    w: u32,
    h: u32,
    fps: u32,
    level: CodecLevel,
) -> ClampedVideoMode {
    ClampedVideoMode {
        width: w,
        height: h,
        fps,
        was_clamped: w != request.width || h != request.height || fps != request.fps,
        level_applied: level,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ColorMatrix, Nv12Buffer};

    fn req(width: u32, height: u32, fps: u32) -> VideoModeRequest {
        VideoModeRequest { width, height, fps }
    }

    fn cap(
        max_width: u32,
        max_height: u32,
        max_fps: u32,
        level: CodecLevel,
    ) -> ReceiverVideoCapability {
        ReceiverVideoCapability {
            max_width,
            max_height,
            max_fps,
            codec_level: level,
            pixel_format: PixelFormat::Nv12,
            align_pixels: 2,
        }
    }

    /// Checks every invariant the clamp promises, and builds an NV12 buffer at the output size.
    fn assert_valid(out: ClampedVideoMode, capability: ReceiverVideoCapability) {
        let limits = capability.codec_level.limits();
        assert!(out.width >= 2 && out.height >= 2, "{out:?}");
        assert!(
            out.width.is_multiple_of(2) && out.height.is_multiple_of(2),
            "{out:?}"
        );
        assert!(out.fps >= 1, "{out:?}");
        assert!(out.width <= capability.max_width.max(16), "{out:?}");
        assert!(out.height <= capability.max_height.max(16), "{out:?}");
        assert!(out.fps <= capability.max_fps.max(1), "{out:?}");
        assert!(fits_level_frame(out.width, out.height, limits), "{out:?}");
        assert!(
            out.fps <= max_level_fps(out.width, out.height, limits).max(1),
            "{out:?}"
        );
        assert_eq!(out.level_applied, capability.codec_level);
        let buf = Nv12Buffer::new(out.width, out.height, ColorMatrix::Bt709Full);
        assert_eq!(buf.width, out.width);
    }

    fn assert_aspect(out: ClampedVideoMode, rw: u32, rh: u32, tolerance: f64) {
        let want = f64::from(rw) / f64::from(rh);
        let got = f64::from(out.width) / f64::from(out.height);
        assert!(
            (got - want).abs() / want < tolerance,
            "aspect {got} vs {want}: {out:?}"
        );
    }

    #[test]
    fn level_tables_match_itu_spec() {
        assert_eq!(HevcLevel::L1.level_idc(), 30);
        assert_eq!(HevcLevel::L4_1.level_idc(), 123);
        assert_eq!(HevcLevel::L6_2.level_idc(), 186);
        assert_eq!(AvcLevel::L1.level_idc(), 10);
        assert_eq!(AvcLevel::L4_2.level_idc(), 42);
        assert_eq!(AvcLevel::L6_2.level_idc(), 62);

        // Clause A.4.1: floor(sqrt(MaxLumaPs * 8)).
        assert_eq!(HevcLevel::L4_1.limits().max_axis_pixels, 4222);
        assert_eq!(HevcLevel::L5_1.limits().max_axis_pixels, 8444);
        assert_eq!(HevcLevel::L6.limits().max_axis_pixels, 16888);
        // Clause A.3.1: floor(sqrt(MaxFS * 8)) macroblocks x 16.
        let l42 = AvcLevel::L4_2.limits();
        assert_eq!(l42.max_axis_pixels, 263 * 16);
        assert_eq!(l42.max_luma_samples, 8_704 * 256);
        assert_eq!(l42.max_luma_sample_rate, 522_240 * 256);
        assert_eq!(l42.max_macroblocks_per_frame, 8_704);
        assert_eq!(l42.max_macroblocks_per_sec, 522_240);
        assert_eq!(l42.standard, CodecStandard::H264);
        assert_eq!(
            CodecLevel::H264(AvcLevel::L4_2).standard(),
            CodecStandard::H264
        );
        assert_eq!(
            CodecLevel::H265(HevcLevel::L5_2).standard(),
            CodecStandard::H265
        );
        assert!(HevcLevel::L5_1 > HevcLevel::L4_1);
        assert!(AvcLevel::L1_3 < AvcLevel::L2);
    }

    #[test]
    fn defaults_and_presets() {
        let d = ReceiverVideoCapability::default();
        assert_eq!((d.max_width, d.max_height, d.max_fps), (3840, 2160, 120));
        assert_eq!(d.codec_level, CodecLevel::H265(HevcLevel::L5_2));
        assert_eq!(d.pixel_format, PixelFormat::Nv12);
        assert_eq!(d.align_pixels, 2);
        assert_eq!(
            ReceiverVideoCapability::hevc_1080p60().codec_level,
            CodecLevel::H265(HevcLevel::L4_1)
        );
        assert_eq!(
            ReceiverVideoCapability::hevc_4k60().codec_level,
            CodecLevel::H265(HevcLevel::L5_1)
        );
        assert_eq!(
            ReceiverVideoCapability::h264_1080p60().codec_level,
            CodecLevel::H264(AvcLevel::L4_2)
        );
    }

    #[test]
    fn standard_modes_pass_untouched() {
        let cases = [
            (req(1920, 1080, 60), ReceiverVideoCapability::hevc_1080p60()),
            (req(1920, 1080, 60), ReceiverVideoCapability::h264_1080p60()),
            (req(3840, 2160, 60), ReceiverVideoCapability::hevc_4k60()),
            (req(3840, 2160, 120), ReceiverVideoCapability::hevc_4k120()),
        ];
        for (r, c) in cases {
            let out = clamp_negotiated_video_mode(r, c);
            assert_eq!(
                (out.width, out.height, out.fps),
                (r.width, r.height, r.fps),
                "{c:?}"
            );
            assert!(!out.was_clamped);
            assert_valid(out, c);
        }
    }

    #[test]
    fn odd_dimensions_round_to_even_nv12() {
        let c = ReceiverVideoCapability::default();
        for (rw, rh, ew, eh) in [
            (1921, 1081, 1920, 1080),
            (1365, 767, 1364, 766),
            (2561, 1441, 2560, 1440),
        ] {
            let out = clamp_negotiated_video_mode(req(rw, rh, 60), c);
            assert_eq!((out.width, out.height, out.fps), (ew, eh, 60));
            assert!(out.was_clamped);
            assert_valid(out, c);
            let _ = Nv12Buffer::with_format(
                out.width,
                out.height,
                PixelFormat::P422_10,
                ColorMatrix::Bt709Full,
            );
            let _ = Nv12Buffer::with_format(
                out.width,
                out.height,
                PixelFormat::P444_8,
                ColorMatrix::Bt709Full,
            );
        }
        let p444_cap = ReceiverVideoCapability::hevc_4k120().with_pixel_format(PixelFormat::P444_8);
        assert_eq!(p444_cap.pixel_format, PixelFormat::P444_8);
        assert_eq!(p444_cap.max_fps, 120);
    }

    #[test]
    fn hevc_4k120_on_level_5_1_clamps_fps() {
        let c = cap(3840, 2160, 120, CodecLevel::H265(HevcLevel::L5_1));
        let out = clamp_negotiated_video_mode(req(3840, 2160, 120), c);
        assert_eq!((out.width, out.height), (3840, 2160));
        assert_eq!(out.fps, 64); // 534_773_760 / 8_294_400 = 64.47
        assert!(out.was_clamped);
        assert_valid(out, c);

        let c60 = ReceiverVideoCapability::hevc_4k60();
        let out = clamp_negotiated_video_mode(req(3840, 2160, 120), c60);
        assert_eq!((out.width, out.height, out.fps), (3840, 2160, 60));
        assert_valid(out, c60);
    }

    #[test]
    fn hevc_4k120_to_1080p60_receiver() {
        let c = ReceiverVideoCapability::hevc_1080p60();
        let out = clamp_negotiated_video_mode(req(3840, 2160, 120), c);
        assert_eq!((out.width, out.height, out.fps), (1920, 1080, 60));
        assert!(out.was_clamped);
        assert_valid(out, c);
        assert_aspect(out, 16, 9, 1e-9);
    }

    #[test]
    fn hevc_4k120_on_level_4_1_downscales_to_max_luma_ps() {
        let c = cap(3840, 2160, 120, CodecLevel::H265(HevcLevel::L4_1));
        let out = clamp_negotiated_video_mode(req(3840, 2160, 120), c);
        assert!(out.was_clamped);
        assert_valid(out, c);
        let coded = coded_frame_units(out.width, out.height, CodecStandard::H265);
        assert!(coded <= 2_228_224, "{out:?}");
        assert!(u64::from(out.fps) * coded <= 133_693_440, "{out:?}");
        assert_aspect(out, 16, 9, 0.01);
        // Close to the ceiling, not over-shrunk.
        assert!(out.width >= 1900, "{out:?}");
        assert_eq!((out.width, out.height, out.fps), (1984, 1116, 60));
    }

    #[test]
    fn h264_macroblock_accounting() {
        // 120 x 68 = 8160 MB <= 8704; 8160 * 60 = 489_600 MB/s <= 522_240.
        assert_eq!(coded_frame_units(1920, 1080, CodecStandard::H264), 8_160);
        let l42 = ReceiverVideoCapability::h264_1080p60();
        let out = clamp_negotiated_video_mode(req(1920, 1080, 60), l42);
        assert_eq!(
            (out.width, out.height, out.fps, out.was_clamped),
            (1920, 1080, 60, false)
        );

        // L4.1: MaxMBPS 245_760 / 8160 = 30.1 -> 30 fps, size kept.
        let l41 = cap(1920, 1080, 60, CodecLevel::H264(AvcLevel::L4_1));
        let out = clamp_negotiated_video_mode(req(1920, 1080, 60), l41);
        assert_eq!((out.width, out.height, out.fps), (1920, 1080, 30));
        assert!(out.was_clamped);
        assert_valid(out, l41);

        // 4K60 under L4.2 with a 4K receiver: aspect-preserving downscale to <= 8704 MB.
        let big = cap(3840, 2160, 60, CodecLevel::H264(AvcLevel::L4_2));
        let out = clamp_negotiated_video_mode(req(3840, 2160, 60), big);
        assert_valid(out, big);
        let mbs = u64::from(out.width.div_ceil(16)) * u64::from(out.height.div_ceil(16));
        assert!(mbs <= 8_704, "{out:?}");
        assert!(mbs * u64::from(out.fps) <= 522_240, "{out:?}");
        assert_aspect(out, 16, 9, 0.01);
        assert_eq!((out.width, out.height, out.fps), (1984, 1116, 60));
    }

    #[test]
    fn ultrawide_and_portrait_preserve_aspect() {
        let c = ReceiverVideoCapability::default();
        let out = clamp_negotiated_video_mode(req(5120, 1440, 60), c);
        assert_eq!((out.width, out.height), (3840, 1080));
        assert_valid(out, c);

        let out = clamp_negotiated_video_mode(req(3440, 1440, 60), c);
        assert_eq!((out.width, out.height), (3440, 1440));
        assert!(!out.was_clamped);

        let c1080 = ReceiverVideoCapability::hevc_1080p60();
        let out = clamp_negotiated_video_mode(req(3440, 1440, 60), c1080);
        assert_valid(out, c1080);
        assert_aspect(out, 3440, 1440, 0.01);
        assert_eq!(out.width, 1920);

        let portrait = cap(2160, 3840, 60, CodecLevel::H265(HevcLevel::L5_1));
        let out = clamp_negotiated_video_mode(req(1440, 2560, 60), portrait);
        assert_eq!(
            (out.width, out.height, out.was_clamped),
            (1440, 2560, false)
        );

        let out = clamp_negotiated_video_mode(req(2160, 3840, 60), c);
        assert_valid(out, c);
        assert_eq!(out.height, 2160);
        assert_aspect(out, 2160, 3840, 0.01);

        // Portrait under an area-limited level steps the height axis.
        let tall = cap(4000, 4000, 60, CodecLevel::H265(HevcLevel::L4_1));
        let out = clamp_negotiated_video_mode(req(2160, 3840, 60), tall);
        assert_valid(out, tall);
        assert!(out.height > out.width);
        assert_aspect(out, 2160, 3840, 0.01);
    }

    #[test]
    fn per_axis_ceiling_on_extreme_aspect() {
        // H.265 L4.1: axis 4222, so coded width (ceil to 8) must stay <= 4222 -> 4216.
        let c = cap(20_000, 20_000, 60, CodecLevel::H265(HevcLevel::L4_1));
        let out = clamp_negotiated_video_mode(req(10_000, 500, 30), c);
        assert_valid(out, c);
        assert!(out.width <= 4216, "{out:?}");
        assert_aspect(out, 10_000, 500, 0.02);

        // H.264 L4.2: axis 263 MB = 4208 px.
        let c = cap(20_000, 20_000, 60, CodecLevel::H264(AvcLevel::L4_2));
        let out = clamp_negotiated_video_mode(req(10_000, 500, 30), c);
        assert_valid(out, c);
        assert!(out.width.div_ceil(16) <= 263, "{out:?}");
        assert_aspect(out, 10_000, 500, 0.02);

        let out = clamp_negotiated_video_mode(req(500, 10_000, 30), c);
        assert_valid(out, c);
        assert!(out.height.div_ceil(16) <= 263, "{out:?}");
    }

    #[test]
    fn degenerate_inputs_never_panic() {
        let c = ReceiverVideoCapability::default();
        for r in [
            req(0, 0, 0),
            req(0, 1080, 60),
            req(1920, 0, 60),
            req(1920, 1080, 0),
        ] {
            let out = clamp_negotiated_video_mode(r, c);
            assert_eq!((out.width, out.height, out.fps), (16, 16, 1));
            assert!(out.was_clamped);
            assert_valid(out, c);
        }
        let zero_cap = cap(0, 0, 0, CodecLevel::H264(AvcLevel::L1));
        let out = clamp_negotiated_video_mode(req(1920, 1080, 60), zero_cap);
        assert_eq!((out.width, out.height, out.fps), (16, 16, 1));

        // Tiny ceilings and huge requests stay even and in bounds.
        let tiny = cap(7, 5, 1, CodecLevel::H264(AvcLevel::L1));
        let out = clamp_negotiated_video_mode(req(u32::MAX, u32::MAX, u32::MAX), tiny);
        assert!(out.width.is_multiple_of(2) && out.height.is_multiple_of(2) && out.width >= 2);
        assert!(out.width <= 6 && out.height <= 4 && out.fps == 1, "{out:?}");

        let odd_align = ReceiverVideoCapability {
            align_pixels: u32::MAX,
            ..Default::default()
        };
        let out = clamp_negotiated_video_mode(req(1921, 1081, 60), odd_align);
        assert_valid(out, odd_align);
        assert_eq!((out.width % 64, out.height % 64), (0, 0));
    }

    #[test]
    fn custom_alignment() {
        let mut c = ReceiverVideoCapability {
            align_pixels: 8,
            ..Default::default()
        };
        let out = clamp_negotiated_video_mode(req(1920, 1080, 60), c);
        assert_eq!(
            (out.width, out.height, out.was_clamped),
            (1920, 1080, false)
        );
        let out = clamp_negotiated_video_mode(req(1921, 1083, 60), c);
        assert_eq!((out.width, out.height), (1920, 1080));

        c.align_pixels = 16;
        let out = clamp_negotiated_video_mode(req(1920, 1080, 60), c);
        assert_eq!((out.width, out.height), (1920, 1072));
        assert!(out.was_clamped);
        assert_valid(out, c);

        c.align_pixels = 3; // rounds up to 4
        let out = clamp_negotiated_video_mode(req(1366, 768, 60), c);
        assert_eq!((out.width, out.height), (1364, 768));

        let mut l41 = cap(3840, 2160, 120, CodecLevel::H265(HevcLevel::L4_1));
        l41.align_pixels = 16;
        let out = clamp_negotiated_video_mode(req(3840, 2160, 120), l41);
        assert_valid(out, l41);
        assert_eq!((out.width % 16, out.height % 16), (0, 0));
        assert_aspect(out, 16, 9, 0.02);
    }
}
