// SPDX-License-Identifier: Apache-2.0
//! Clean-room direct `libva.so.2` / `libva-drm.so.2` Rolling Intra-Refresh (GDR) probe,
//! `libva` 2.23.0 ABI layouts, minimal HEVC Main direct encode harness, and wave scheduler for
//! Linux VA-API encoders.
//!
//! Runtime `dlopen` keeps `plugged-in-media` strictly `Apache-2.0` (matching workspace
//! `Cargo.toml`) with zero new Cargo dependencies and zero build-time `libva-dev` requirement.
//!
//! Upstream `intel/libva` `2.23.0` (`va/va.h` and `va/va_enc_hevc.h`) ABI constants:
//! - `VAConfigAttribEncPackedHeaders = 10`
//! - `VAConfigAttribEncMaxRefFrames = 13`
//! - `VAConfigAttribEncIntraRefresh = 23`
//! - `VA_RT_FORMAT_YUV420 = 0x0000_0001`
//! - `VA_RT_FORMAT_YUV420_10 = 0x0000_0100`
//! - `VAEncCodedBufferType = 21`
//! - `VAEncSequenceParameterBufferType = 22`
//! - `VAEncPictureParameterBufferType = 23`
//! - `VAEncSliceParameterBufferType = 24`
//! - `VAEncPackedHeaderParameterBufferType = 25`
//! - `VAEncPackedHeaderDataBufferType = 26`
//! - `VAEncMiscParameterBufferType = 27`
//! - `VAEncMiscParameterTypeFrameRate = 0`, `RateControl = 1`, `HRD = 5`, `RIR = 7`
//!
//! Mesa 26.2.4 `radeonsi` VCN 4.0 note (`src/gallium/drivers/radeonsi/mm/radeon_vcn_enc.c`):
//! - HEVC RIR offset and region size are indexed in 64x64 CTB units (`PIPE_H265_ENC_CTB_SIZE = 64`),
//!   not 16x16 macroblocks. When deblocking is enabled, Mesa increments `region_size` by 1 to
//!   overlap across loop-filter boundaries. Callers targeting AMD VCN 4.0 HEVC hardware should
//!   pass `block_size_px = 64` to [`GdrWaveSchedule::new_with_block_size`].
//! - Measured on AMD Radeon 780M (VA-API 1.23, Mesa 26.2.4, FFmpeg 8.0.1, 1920x1080@60 20 Mbps):
//!   - `max_ref_frames_l0 = 1`, `max_ref_frames_l1 = 0`, `multi_ref = false`, so the encoder cannot
//!     retain a second acknowledged/long-term reference alongside the rolling `-1` short-term ref.
//!   - The driver emits its own VPS/SPS/PPS (`driver_emitted_param_sets = true`) with
//!     `constrained_intra_pred_flag = 0`, overriding both our packed PPS (`= 1`) and `pic_fields`
//!     bit 7 (`= 1`).
//!   - Recovery Point SEI (`nal_unit_type = 39`, `payloadType = 6`, `recovery_poc_cnt = 9`,
//!     `exact_match_flag = 0`, `broken_link_flag = 0`) is parsed cleanly by FFmpeg `trace_headers`.
//!   - Under default FFmpeg flags, dropping frame 14 stops decoding at `14/29` and dropping frame 19
//!     stops at `19/29` (`Could not find ref with POC ...` / `Error constructing the frame RPS.`).
//!   - Under `-err_detect ignore_err -ec guess_mvs+deblock -flags2 +showall`, dropping frame 14
//!     (immediately before wave `15..=24`) decodes `29/29` and recovers bit-exactly post-wave
//!     (`25.91 dB` vs source, `99.99 dB` / MSE 0 vs intact decoded), whereas dropping frame 19
//!     (mid-wave) decodes `29/29` but remains corrupted (`8.92 dB` vs source, `7.85 dB` vs intact).
//!   - Therefore `decode_verified` stays `false` and `recovery_support` stays
//!     [`GdrRecoverySupport::UnsupportedWithoutErrorConcealment`] on `max_ref_frames_l0 <= 1`
//!     hardware; production sessions MUST remain gated off unless missing-reference concealment
//!     and uninterrupted wave delivery are proven.

use std::ffi::{CStr, c_char, c_int, c_uint, c_void};
use std::fs::OpenOptions;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::ptr;
use std::sync::OnceLock;
use std::time::Instant;

use libloading::Library;

use crate::types::{MediaError, Nv12PlanesRef, PixelFormat};

pub const VA_STATUS_SUCCESS: c_int = 0;
pub const VA_ATTRIB_NOT_SUPPORTED: u32 = 0x8000_0000;
pub const VA_INVALID_ID: u32 = 0xffff_ffff;
pub const VA_INVALID_SURFACE: u32 = VA_INVALID_ID;
pub const VA_PROGRESSIVE: c_int = 1;

pub const VA_PROFILE_HEVC_MAIN: c_int = 17;
pub const VA_PROFILE_HEVC_MAIN10: c_int = 18;
pub const VA_ENTRYPOINT_ENC_SLICE: c_int = 6;

pub const VA_RT_FORMAT_YUV420: u32 = 0x0000_0001;
pub const VA_RT_FORMAT_YUV420_10: u32 = 0x0000_0100;
pub const VA_RC_VBR: u32 = 0x0000_0004;

pub const VA_FOURCC_NV12: u32 = 0x3231_564E;
pub const VA_FOURCC_P010: u32 = 0x3031_3050;

pub const VA_CONFIG_ATTRIB_RT_FORMAT: c_int = 0;
pub const VA_CONFIG_ATTRIB_RATE_CONTROL: c_int = 5;
pub const VA_CONFIG_ATTRIB_ENC_PACKED_HEADERS: c_int = 10;
pub const VA_CONFIG_ATTRIB_ENC_MAX_REF_FRAMES: c_int = 13;
pub const VA_CONFIG_ATTRIB_ENC_MAX_SLICES: c_int = 14;
pub const VA_CONFIG_ATTRIB_MAX_PICTURE_WIDTH: c_int = 18;
pub const VA_CONFIG_ATTRIB_MAX_PICTURE_HEIGHT: c_int = 19;
pub const VA_CONFIG_ATTRIB_ENC_QUALITY_RANGE: c_int = 21;
pub const VA_CONFIG_ATTRIB_ENC_INTRA_REFRESH: c_int = 23;

pub const VA_ENC_PACKED_HEADER_NONE: u32 = 0x0000_0000;
pub const VA_ENC_PACKED_HEADER_SEQUENCE: u32 = 0x0000_0001;
pub const VA_ENC_PACKED_HEADER_PICTURE: u32 = 0x0000_0002;
pub const VA_ENC_PACKED_HEADER_SLICE: u32 = 0x0000_0004;
pub const VA_ENC_PACKED_HEADER_RAW_DATA: u32 = 0x0000_0010;

pub const VA_ENC_PACKED_HEADER_TYPE_SEQUENCE: u32 = 1;
pub const VA_ENC_PACKED_HEADER_TYPE_PICTURE: u32 = 2;
pub const VA_ENC_PACKED_HEADER_TYPE_SLICE: u32 = 3;

pub const VA_ENC_INTRA_REFRESH_NONE: u32 = 0x0000_0000;
pub const VA_ENC_INTRA_REFRESH_ROLLING_COLUMN: u32 = 0x0000_0001;
pub const VA_ENC_INTRA_REFRESH_ROLLING_ROW: u32 = 0x0000_0002;
pub const VA_ENC_INTRA_REFRESH_ADAPTIVE: u32 = 0x0000_0010;
pub const VA_ENC_INTRA_REFRESH_CYCLIC: u32 = 0x0000_0020;
pub const VA_ENC_INTRA_REFRESH_P_FRAME: u32 = 0x0001_0000;
pub const VA_ENC_INTRA_REFRESH_B_FRAME: u32 = 0x0002_0000;
pub const VA_ENC_INTRA_REFRESH_MULTI_REF: u32 = 0x0004_0000;

pub const VA_ENC_CODED_BUFFER_TYPE: c_int = 21;
pub const VA_ENC_SEQUENCE_PARAMETER_BUFFER_TYPE: c_int = 22;
pub const VA_ENC_PICTURE_PARAMETER_BUFFER_TYPE: c_int = 23;
pub const VA_ENC_SLICE_PARAMETER_BUFFER_TYPE: c_int = 24;
pub const VA_ENC_PACKED_HEADER_PARAMETER_BUFFER_TYPE: c_int = 25;
pub const VA_ENC_PACKED_HEADER_DATA_BUFFER_TYPE: c_int = 26;
pub const VA_ENC_MISC_PARAMETER_BUFFER_TYPE: c_int = 27;

pub const VA_ENC_MISC_PARAMETER_TYPE_FRAME_RATE: u32 = 0;
pub const VA_ENC_MISC_PARAMETER_TYPE_RATE_CONTROL: u32 = 1;
pub const VA_ENC_MISC_PARAMETER_TYPE_HRD: u32 = 5;
pub const VA_ENC_MISC_PARAMETER_TYPE_QUALITY_LEVEL: u32 = 6;
pub const VA_ENC_MISC_PARAMETER_TYPE_RIR: u32 = 7;

pub const VA_SURFACE_ATTRIB_PIXEL_FORMAT: c_int = 1;
pub const VA_SURFACE_ATTRIB_MEM_TYPE: c_int = 6;
pub const VA_SURFACE_ATTRIB_SETTABLE: u32 = 2;
pub const VA_GENERIC_VALUE_TYPE_INTEGER: c_int = 1;
pub const VA_SURFACE_ATTRIB_MEM_TYPE_VA: i32 = 0x0000_0001;

pub const VA_PICTURE_HEVC_INVALID: u32 = 0x0001;
pub const VA_PICTURE_HEVC_LONG_TERM_REFERENCE: u32 = 0x0008;
pub const VA_PICTURE_HEVC_RPS_ST_CURR_BEFORE: u32 = 0x0010;

/// Average picture QP mask in `VACodedBufferSegment::status` (bits `0..=7`; not an error).
pub const VA_CODED_BUF_STATUS_PICTURE_AVE_QP_MASK: u32 = 0x0000_00ff;
/// At least one slice exceeded the maximum specified slice size (`va/va.h`).
pub const VA_CODED_BUF_STATUS_SLICE_OVERFLOW_MASK: u32 = 0x0000_0200;
/// Peak bitrate threshold exceeded for this frame (`va/va.h`).
pub const VA_CODED_BUF_STATUS_BITRATE_OVERFLOW: u32 = 0x0000_0400;
/// Frame exceeded the maximum requested frame size (`va/va.h`).
pub const VA_CODED_BUF_STATUS_FRAME_SIZE_OVERFLOW: u32 = 0x0000_1000;
/// Driver reported a bad or corrupt bitstream (`va/va.h`).
/// Note: upstream `intel/libva` 2.23.0 `va/va.h` does not define a separate
/// `VA_CODED_BUF_STATUS_PICTURE_CODING_ERROR` constant.
pub const VA_CODED_BUF_STATUS_BAD_BITSTREAM: u32 = 0x0000_8000;
/// Bitmask of `VACodedBufferSegment::status` error flags that invalidate a coded frame.
pub const VA_CODED_BUF_STATUS_ERROR_MASK: u32 = VA_CODED_BUF_STATUS_SLICE_OVERFLOW_MASK
    | VA_CODED_BUF_STATUS_FRAME_SIZE_OVERFLOW
    | VA_CODED_BUF_STATUS_BAD_BITSTREAM;

pub const VA_PADDING_LOW: usize = 4;
pub const VA_PADDING_MEDIUM: usize = 8;
pub const VA_PADDING_HIGH: usize = 16;

/// `VAEncMiscParameterRIR::rir_flags` bit 0 (`enable_rir_column`).
pub const VA_RIR_FLAG_ENABLE_COLUMN: u32 = 1 << 0;
/// `VAEncMiscParameterRIR::rir_flags` bit 1 (`enable_rir_row`).
pub const VA_RIR_FLAG_ENABLE_ROW: u32 = 1 << 1;

/// Default macroblock-equivalent unit size in luma pixels documented by `va.h` for RIR.
pub const DEFAULT_RIR_BLOCK_SIZE_PX: u32 = 16;
/// HEVC CTB unit size used by Mesa `radeonsi` VCN 4.0 for `VAEncMiscParameterRIR`.
pub const HEVC_VCN_CTB_SIZE_PX: u32 = 64;

const HEVC_SLICE_TYPE_P: u8 = 1;
const HEVC_SLICE_TYPE_I: u8 = 2;
const HEVC_NAL_TRAIL_R: u8 = 1;
const HEVC_NAL_IDR_W_RADL: u8 = 19;
const HEVC_NAL_PREFIX_SEI: u8 = 39;
const HEVC_SEI_TYPE_RECOVERY_POINT: u32 = 6;

type VaDisplay = *mut c_void;
type VaConfigId = u32;
type VaContextId = u32;
type VaSurfaceId = u32;
type VaBufferId = u32;
type VaImageId = u32;

/// Select the VA-API render-target chroma/bit-depth format matching `profile`.
///
/// `VA_PROFILE_HEVC_MAIN10` requires `VA_RT_FORMAT_YUV420_10` (`0x0000_0100`); all other
/// 8-bit 4:2:0 profiles use `VA_RT_FORMAT_YUV420` (`0x0000_0001`).
#[must_use]
pub const fn rt_format_for_profile(profile: i32) -> u32 {
    if profile == VA_PROFILE_HEVC_MAIN10 {
        VA_RT_FORMAT_YUV420_10
    } else {
        VA_RT_FORMAT_YUV420
    }
}

/// Select the VA-API fourcc matching `profile` (`P010` for Main10, `NV12` for Main).
#[must_use]
pub const fn fourcc_for_profile(profile: i32) -> u32 {
    if profile == VA_PROFILE_HEVC_MAIN10 {
        VA_FOURCC_P010
    } else {
        VA_FOURCC_NV12
    }
}

/// C ABI layout of `VAConfigAttrib` from `va/va.h`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VaConfigAttrib {
    pub attrib_type: c_int,
    pub value: u32,
}

/// C ABI layout of `VAGenericValue` (`16` bytes, align `8`) from `va/va.h`.
#[repr(C)]
#[derive(Clone, Copy)]
pub union VaGenericValueData {
    pub i: i32,
    pub f: f32,
    pub p: *mut c_void,
}

/// C ABI layout of `VAGenericValue` (`16` bytes, align `8`) from `va/va.h`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VaGenericValue {
    pub value_type: c_int,
    pub _pad: u32,
    pub value: VaGenericValueData,
}

/// C ABI layout of `VASurfaceAttrib` (`24` bytes, align `8`) from `va/va.h`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VaSurfaceAttrib {
    pub attrib_type: c_int,
    pub flags: u32,
    pub value: VaGenericValue,
}

impl VaSurfaceAttrib {
    const fn integer(attrib_type: c_int, val: i32) -> Self {
        Self {
            attrib_type,
            flags: VA_SURFACE_ATTRIB_SETTABLE,
            value: VaGenericValue {
                value_type: VA_GENERIC_VALUE_TYPE_INTEGER,
                _pad: 0,
                value: VaGenericValueData { i: val },
            },
        }
    }
}

/// C ABI layout of `VAImageFormat` (`48` bytes, align `4`) from `va/va.h`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct VaImageFormat {
    pub fourcc: u32,
    pub byte_order: u32,
    pub bits_per_pixel: u32,
    pub depth: u32,
    pub red_mask: u32,
    pub green_mask: u32,
    pub blue_mask: u32,
    pub alpha_mask: u32,
    pub va_reserved: [u32; VA_PADDING_LOW],
}

/// C ABI layout of `VAImage` (`120` bytes, align `4`) from `va/va.h`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct VaImage {
    pub image_id: VaImageId,
    pub format: VaImageFormat,
    pub buf: VaBufferId,
    pub width: u16,
    pub height: u16,
    pub data_size: u32,
    pub num_planes: u32,
    pub pitches: [u32; 3],
    pub offsets: [u32; 3],
    pub num_palette_entries: i32,
    pub entry_bytes: i32,
    pub component_order: [i8; 4],
    pub va_reserved: [u32; VA_PADDING_LOW],
}

/// C ABI layout of `VACodedBufferSegment` (`48` bytes, align `8`) from `va/va.h`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct VaCodedBufferSegment {
    pub size: u32,
    pub bit_offset: u32,
    pub status: u32,
    pub reserved: u32,
    pub buf: *mut c_void,
    pub next: *mut VaCodedBufferSegment,
    pub va_reserved: [u32; VA_PADDING_LOW],
}

/// C ABI layout of `VAEncPackedHeaderParameterBuffer` (`28` bytes, align `4`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct VaEncPackedHeaderParameterBuffer {
    pub header_type: u32,
    pub bit_length: u32,
    pub has_emulation_bytes: u8,
    pub _pad: [u8; 3],
    pub va_reserved: [u32; VA_PADDING_LOW],
}

/// C ABI layout of `VAPictureHEVC` (`28` bytes, align `4`) from `va/va.h`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VaPictureHevc {
    pub picture_id: VaSurfaceId,
    pub pic_order_cnt: i32,
    pub flags: u32,
    pub va_reserved: [u32; VA_PADDING_LOW],
}

impl Default for VaPictureHevc {
    fn default() -> Self {
        Self::invalid()
    }
}

impl VaPictureHevc {
    #[must_use]
    pub const fn invalid() -> Self {
        Self {
            picture_id: VA_INVALID_SURFACE,
            pic_order_cnt: 0,
            flags: VA_PICTURE_HEVC_INVALID,
            va_reserved: [0; VA_PADDING_LOW],
        }
    }
}

/// C ABI layout of `VAEncSequenceParameterBufferHEVC` (`116` bytes, align `4`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct VaEncSequenceParameterBufferHevc {
    pub general_profile_idc: u8,
    pub general_level_idc: u8,
    pub general_tier_flag: u8,
    pub _pad0: u8,
    pub intra_period: u32,
    pub intra_idr_period: u32,
    pub ip_period: u32,
    pub bits_per_second: u32,
    pub pic_width_in_luma_samples: u16,
    pub pic_height_in_luma_samples: u16,
    pub seq_fields: u32,
    pub log2_min_luma_coding_block_size_minus3: u8,
    pub log2_diff_max_min_luma_coding_block_size: u8,
    pub log2_min_transform_block_size_minus2: u8,
    pub log2_diff_max_min_transform_block_size: u8,
    pub max_transform_hierarchy_depth_inter: u8,
    pub max_transform_hierarchy_depth_intra: u8,
    pub _pad1: [u8; 2],
    pub pcm_sample_bit_depth_luma_minus1: u32,
    pub pcm_sample_bit_depth_chroma_minus1: u32,
    pub log2_min_pcm_luma_coding_block_size_minus3: u32,
    pub log2_max_pcm_luma_coding_block_size_minus3: u32,
    pub vui_parameters_present_flag: u8,
    pub _pad2: [u8; 3],
    pub vui_fields: u32,
    pub aspect_ratio_idc: u8,
    pub _pad3: [u8; 3],
    pub sar_width: u32,
    pub sar_height: u32,
    pub vui_num_units_in_tick: u32,
    pub vui_time_scale: u32,
    pub min_spatial_segmentation_idc: u16,
    pub max_bytes_per_pic_denom: u8,
    pub max_bits_per_min_cu_denom: u8,
    pub scc_fields: u32,
    pub va_reserved: [u32; VA_PADDING_MEDIUM - 1],
}

/// C ABI layout of `VAEncPictureParameterBufferHEVC` (`576` bytes, align `4`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct VaEncPictureParameterBufferHevc {
    pub decoded_curr_pic: VaPictureHevc,
    pub reference_frames: [VaPictureHevc; 15],
    pub coded_buf: VaBufferId,
    pub collocated_ref_pic_index: u8,
    pub last_picture: u8,
    pub pic_init_qp: u8,
    pub diff_cu_qp_delta_depth: u8,
    pub pps_cb_qp_offset: i8,
    pub pps_cr_qp_offset: i8,
    pub num_tile_columns_minus1: u8,
    pub num_tile_rows_minus1: u8,
    pub column_width_minus1: [u8; 19],
    pub row_height_minus1: [u8; 21],
    pub log2_parallel_merge_level_minus2: u8,
    pub ctu_max_bitsize_allowed: u8,
    pub num_ref_idx_l0_default_active_minus1: u8,
    pub num_ref_idx_l1_default_active_minus1: u8,
    pub slice_pic_parameter_set_id: u8,
    pub nal_unit_type: u8,
    pub _pad0: [u8; 2],
    pub pic_fields: u32,
    pub hierarchical_level_plus1: u8,
    pub va_byte_reserved: u8,
    pub scc_fields: u16,
    pub va_reserved: [u32; VA_PADDING_HIGH - 1],
}

impl Default for VaEncPictureParameterBufferHevc {
    fn default() -> Self {
        Self {
            decoded_curr_pic: VaPictureHevc::invalid(),
            reference_frames: [VaPictureHevc::invalid(); 15],
            coded_buf: VA_INVALID_ID,
            collocated_ref_pic_index: 0xff,
            last_picture: 0,
            pic_init_qp: 26,
            diff_cu_qp_delta_depth: 0,
            pps_cb_qp_offset: 0,
            pps_cr_qp_offset: 0,
            num_tile_columns_minus1: 0,
            num_tile_rows_minus1: 0,
            column_width_minus1: [0; 19],
            row_height_minus1: [0; 21],
            log2_parallel_merge_level_minus2: 0,
            ctu_max_bitsize_allowed: 0,
            num_ref_idx_l0_default_active_minus1: 0,
            num_ref_idx_l1_default_active_minus1: 0,
            slice_pic_parameter_set_id: 0,
            nal_unit_type: HEVC_NAL_IDR_W_RADL,
            _pad0: [0; 2],
            pic_fields: 0,
            hierarchical_level_plus1: 0,
            va_byte_reserved: 0,
            scc_fields: 0,
            va_reserved: [0; VA_PADDING_HIGH - 1],
        }
    }
}

/// C ABI layout of `VAEncSliceParameterBufferHEVC` (`1076` bytes, align `4`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct VaEncSliceParameterBufferHevc {
    pub slice_segment_address: u32,
    pub num_ctu_in_slice: u32,
    pub slice_type: u8,
    pub slice_pic_parameter_set_id: u8,
    pub num_ref_idx_l0_active_minus1: u8,
    pub num_ref_idx_l1_active_minus1: u8,
    pub ref_pic_list0: [VaPictureHevc; 15],
    pub ref_pic_list1: [VaPictureHevc; 15],
    pub luma_log2_weight_denom: u8,
    pub delta_chroma_log2_weight_denom: i8,
    pub delta_luma_weight_l0: [i8; 15],
    pub luma_offset_l0: [i8; 15],
    pub delta_chroma_weight_l0: [[i8; 2]; 15],
    pub chroma_offset_l0: [[i8; 2]; 15],
    pub delta_luma_weight_l1: [i8; 15],
    pub luma_offset_l1: [i8; 15],
    pub delta_chroma_weight_l1: [[i8; 2]; 15],
    pub chroma_offset_l1: [[i8; 2]; 15],
    pub max_num_merge_cand: u8,
    pub slice_qp_delta: i8,
    pub slice_cb_qp_offset: i8,
    pub slice_cr_qp_offset: i8,
    pub slice_beta_offset_div2: i8,
    pub slice_tc_offset_div2: i8,
    pub slice_fields: u32,
    pub pred_weight_table_bit_offset: u32,
    pub pred_weight_table_bit_length: u32,
    pub va_reserved: [u32; VA_PADDING_MEDIUM - 2],
}

impl Default for VaEncSliceParameterBufferHevc {
    fn default() -> Self {
        Self {
            slice_segment_address: 0,
            num_ctu_in_slice: 0,
            slice_type: HEVC_SLICE_TYPE_I,
            slice_pic_parameter_set_id: 0,
            num_ref_idx_l0_active_minus1: 0,
            num_ref_idx_l1_active_minus1: 0,
            ref_pic_list0: [VaPictureHevc::invalid(); 15],
            ref_pic_list1: [VaPictureHevc::invalid(); 15],
            luma_log2_weight_denom: 0,
            delta_chroma_log2_weight_denom: 0,
            delta_luma_weight_l0: [0; 15],
            luma_offset_l0: [0; 15],
            delta_chroma_weight_l0: [[0; 2]; 15],
            chroma_offset_l0: [[0; 2]; 15],
            delta_luma_weight_l1: [0; 15],
            luma_offset_l1: [0; 15],
            delta_chroma_weight_l1: [[0; 2]; 15],
            chroma_offset_l1: [[0; 2]; 15],
            max_num_merge_cand: 5,
            slice_qp_delta: 0,
            slice_cb_qp_offset: 0,
            slice_cr_qp_offset: 0,
            slice_beta_offset_div2: 0,
            slice_tc_offset_div2: 0,
            slice_fields: 0,
            pred_weight_table_bit_offset: 0,
            pred_weight_table_bit_length: 0,
            va_reserved: [0; VA_PADDING_MEDIUM - 2],
        }
    }
}

/// C ABI layout of `VAEncMiscParameterRateControl` (`60` bytes, align `4`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct VaEncMiscParameterRateControl {
    pub bits_per_second: u32,
    pub target_percentage: u32,
    pub window_size: u32,
    pub initial_qp: u32,
    pub min_qp: u32,
    pub basic_unit_size: u32,
    pub rc_flags: u32,
    pub icq_quality_factor: u32,
    pub max_qp: u32,
    pub quality_factor: u32,
    pub target_frame_size: u32,
    pub va_reserved: [u32; VA_PADDING_LOW],
}

/// `VAEncMiscParameterBuffer` header followed inline by `VAEncMiscParameterRateControl` (`64` B).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct VaEncMiscParameterBufferRateControl {
    pub misc_type: u32,
    pub rc: VaEncMiscParameterRateControl,
}

/// C ABI layout of `VAEncMiscParameterFrameRate` (`24` bytes, align `4`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct VaEncMiscParameterFrameRate {
    pub framerate: u32,
    pub framerate_flags: u32,
    pub va_reserved: [u32; VA_PADDING_LOW],
}

/// `VAEncMiscParameterBuffer` header followed inline by `VAEncMiscParameterFrameRate` (`28` B).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct VaEncMiscParameterBufferFrameRate {
    pub misc_type: u32,
    pub fr: VaEncMiscParameterFrameRate,
}

/// C ABI layout of `VAEncMiscParameterHRD` (`24` bytes, align `4`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct VaEncMiscParameterHrd {
    pub initial_buffer_fullness: u32,
    pub buffer_size: u32,
    pub va_reserved: [u32; VA_PADDING_LOW],
}

/// `VAEncMiscParameterBuffer` header followed inline by `VAEncMiscParameterHRD` (`28` B).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct VaEncMiscParameterBufferHrd {
    pub misc_type: u32,
    pub hrd: VaEncMiscParameterHrd,
}

/// C ABI layout of `VAEncMiscParameterRIR` from `va/va.h` (28 bytes, align 4).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VaEncMiscParameterRir {
    /// Bit 0: `enable_rir_column`, bit 1: `enable_rir_row`, bits 2..31: reserved (0).
    pub rir_flags: u32,
    /// Starting column or row index for this frame's intra-refresh stripe.
    pub intra_insertion_location: u16,
    /// Number of columns or rows to force intra on this frame.
    pub intra_insert_size: u16,
    /// Quantizer adjustment applied to inserted intra blocks.
    pub qp_delta_for_inserted_intra: u8,
    /// Explicit C alignment padding matching `uint32_t va_reserved[VA_PADDING_LOW]`.
    pub _pad: [u8; 3],
    /// Reserved fields mandated to be zero by `va.h`.
    pub va_reserved: [u32; VA_PADDING_LOW],
}

impl VaEncMiscParameterRir {
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            rir_flags: 0,
            intra_insertion_location: 0,
            intra_insert_size: 0,
            qp_delta_for_inserted_intra: 0,
            _pad: [0; 3],
            va_reserved: [0; VA_PADDING_LOW],
        }
    }

    #[must_use]
    pub const fn rolling_column(location: u16, size: u16, qp_delta: u8) -> Self {
        Self {
            rir_flags: VA_RIR_FLAG_ENABLE_COLUMN,
            intra_insertion_location: location,
            intra_insert_size: size,
            qp_delta_for_inserted_intra: qp_delta,
            _pad: [0; 3],
            va_reserved: [0; VA_PADDING_LOW],
        }
    }

    #[must_use]
    pub const fn rolling_row(location: u16, size: u16, qp_delta: u8) -> Self {
        Self {
            rir_flags: VA_RIR_FLAG_ENABLE_ROW,
            intra_insertion_location: location,
            intra_insert_size: size,
            qp_delta_for_inserted_intra: qp_delta,
            _pad: [0; 3],
            va_reserved: [0; VA_PADDING_LOW],
        }
    }

    #[must_use]
    pub const fn into_misc_buffer(self) -> VaEncMiscParameterBufferRir {
        VaEncMiscParameterBufferRir {
            misc_type: VA_ENC_MISC_PARAMETER_TYPE_RIR,
            rir: self,
        }
    }
}

/// C ABI layout of `VAEncMiscParameterBuffer` followed inline by `VAEncMiscParameterRIR`
/// (`32` bytes total, align `4`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VaEncMiscParameterBufferRir {
    pub misc_type: u32,
    pub rir: VaEncMiscParameterRir,
}

type FnVaGetDisplayDrm = unsafe extern "C" fn(fd: c_int) -> VaDisplay;
type FnVaInitialize =
    unsafe extern "C" fn(dpy: VaDisplay, major: *mut c_int, minor: *mut c_int) -> c_int;
type FnVaTerminate = unsafe extern "C" fn(dpy: VaDisplay) -> c_int;
type FnVaErrorStr = unsafe extern "C" fn(error_status: c_int) -> *const c_char;
type FnVaQueryVendorString = unsafe extern "C" fn(dpy: VaDisplay) -> *const c_char;
type FnVaGetConfigAttributes = unsafe extern "C" fn(
    dpy: VaDisplay,
    profile: c_int,
    entrypoint: c_int,
    attrib_list: *mut VaConfigAttrib,
    num_attribs: c_int,
) -> c_int;
type FnVaCreateConfig = unsafe extern "C" fn(
    dpy: VaDisplay,
    profile: c_int,
    entrypoint: c_int,
    attrib_list: *mut VaConfigAttrib,
    num_attribs: c_int,
    config_id: *mut VaConfigId,
) -> c_int;
type FnVaDestroyConfig = unsafe extern "C" fn(dpy: VaDisplay, config_id: VaConfigId) -> c_int;
type FnVaCreateSurfaces = unsafe extern "C" fn(
    dpy: VaDisplay,
    format: c_uint,
    width: c_uint,
    height: c_uint,
    surfaces: *mut VaSurfaceId,
    num_surfaces: c_uint,
    attrib_list: *mut VaSurfaceAttrib,
    num_attribs: c_uint,
) -> c_int;
type FnVaDestroySurfaces =
    unsafe extern "C" fn(dpy: VaDisplay, surfaces: *mut VaSurfaceId, num_surfaces: c_int) -> c_int;
type FnVaCreateContext = unsafe extern "C" fn(
    dpy: VaDisplay,
    config_id: VaConfigId,
    picture_width: c_int,
    picture_height: c_int,
    flag: c_int,
    render_targets: *mut VaSurfaceId,
    num_render_targets: c_int,
    context: *mut VaContextId,
) -> c_int;
type FnVaDestroyContext = unsafe extern "C" fn(dpy: VaDisplay, context: VaContextId) -> c_int;
type FnVaCreateBuffer = unsafe extern "C" fn(
    dpy: VaDisplay,
    context: VaContextId,
    buf_type: c_int,
    size: c_uint,
    num_elements: c_uint,
    data: *mut c_void,
    buf_id: *mut VaBufferId,
) -> c_int;
type FnVaDestroyBuffer = unsafe extern "C" fn(dpy: VaDisplay, buffer_id: VaBufferId) -> c_int;
type FnVaBeginPicture =
    unsafe extern "C" fn(dpy: VaDisplay, context: VaContextId, render_target: VaSurfaceId) -> c_int;
type FnVaRenderPicture = unsafe extern "C" fn(
    dpy: VaDisplay,
    context: VaContextId,
    buffers: *mut VaBufferId,
    num_buffers: c_int,
) -> c_int;
type FnVaEndPicture = unsafe extern "C" fn(dpy: VaDisplay, context: VaContextId) -> c_int;
type FnVaSyncSurface = unsafe extern "C" fn(dpy: VaDisplay, render_target: VaSurfaceId) -> c_int;
type FnVaMapBuffer =
    unsafe extern "C" fn(dpy: VaDisplay, buf_id: VaBufferId, pbuf: *mut *mut c_void) -> c_int;
type FnVaUnmapBuffer = unsafe extern "C" fn(dpy: VaDisplay, buf_id: VaBufferId) -> c_int;
type FnVaDeriveImage =
    unsafe extern "C" fn(dpy: VaDisplay, surface: VaSurfaceId, image: *mut VaImage) -> c_int;
type FnVaDestroyImage = unsafe extern "C" fn(dpy: VaDisplay, image: VaImageId) -> c_int;

struct VaApi {
    _libva: Library,
    _libva_drm: Library,
    va_get_display_drm: FnVaGetDisplayDrm,
    va_initialize: FnVaInitialize,
    va_terminate: FnVaTerminate,
    va_error_str: FnVaErrorStr,
    va_query_vendor_string: FnVaQueryVendorString,
    va_get_config_attributes: FnVaGetConfigAttributes,
    va_create_config: FnVaCreateConfig,
    va_destroy_config: FnVaDestroyConfig,
    va_create_surfaces: FnVaCreateSurfaces,
    va_destroy_surfaces: FnVaDestroySurfaces,
    va_create_context: FnVaCreateContext,
    va_destroy_context: FnVaDestroyContext,
    va_create_buffer: FnVaCreateBuffer,
    va_destroy_buffer: FnVaDestroyBuffer,
    va_begin_picture: FnVaBeginPicture,
    va_render_picture: FnVaRenderPicture,
    va_end_picture: FnVaEndPicture,
    va_sync_surface: FnVaSyncSurface,
    va_map_buffer: FnVaMapBuffer,
    va_unmap_buffer: FnVaUnmapBuffer,
    va_derive_image: FnVaDeriveImage,
    va_destroy_image: FnVaDestroyImage,
}

// SAFETY: `libva` function pointers and loaded `Library` handles remain valid for the process
// lifetime inside `OnceLock`; each `VaDisplayGuard` operates on its own opened `VADisplay`.
unsafe impl Send for VaApi {}
// SAFETY: Sharing immutable function pointer tables across threads is safe.
unsafe impl Sync for VaApi {}

impl VaApi {
    fn get() -> Result<&'static Self, MediaError> {
        static API: OnceLock<Result<VaApi, String>> = OnceLock::new();
        API.get_or_init(Self::load)
            .as_ref()
            .map_err(|msg| MediaError::Unavailable(msg.clone()))
    }

    fn load() -> Result<Self, String> {
        // SAFETY: Loads standard OS-installed `libva.so.2` and `libva-drm.so.2` runtime libraries.
        // Both `Library` handles remain alive inside `Self` for the lifetime of the `OnceLock`.
        let (libva, libva_drm) = unsafe {
            let libva =
                Library::new("libva.so.2").map_err(|e| format!("dlopen libva.so.2: {e}"))?;
            let libva_drm = Library::new("libva-drm.so.2")
                .map_err(|e| format!("dlopen libva-drm.so.2: {e}"))?;
            (libva, libva_drm)
        };

        macro_rules! sym {
            ($lib:expr, $name:literal, $ty:ty) => {{
                // SAFETY: Symbol name and C signature match upstream `intel/libva` `2.23.0`
                // (`va/va.h` and `va/va_drm.h`); the owning `Library` stays alive inside `Self`.
                let s = unsafe { $lib.get::<$ty>($name) }.map_err(|e| {
                    format!("missing symbol {}: {e}", String::from_utf8_lossy($name))
                })?;
                *s
            }};
        }

        let va_get_display_drm = sym!(libva_drm, b"vaGetDisplayDRM\0", FnVaGetDisplayDrm);
        let va_initialize = sym!(libva, b"vaInitialize\0", FnVaInitialize);
        let va_terminate = sym!(libva, b"vaTerminate\0", FnVaTerminate);
        let va_error_str = sym!(libva, b"vaErrorStr\0", FnVaErrorStr);
        let va_query_vendor_string = sym!(libva, b"vaQueryVendorString\0", FnVaQueryVendorString);
        let va_get_config_attributes =
            sym!(libva, b"vaGetConfigAttributes\0", FnVaGetConfigAttributes);
        let va_create_config = sym!(libva, b"vaCreateConfig\0", FnVaCreateConfig);
        let va_destroy_config = sym!(libva, b"vaDestroyConfig\0", FnVaDestroyConfig);
        let va_create_surfaces = sym!(libva, b"vaCreateSurfaces\0", FnVaCreateSurfaces);
        let va_destroy_surfaces = sym!(libva, b"vaDestroySurfaces\0", FnVaDestroySurfaces);
        let va_create_context = sym!(libva, b"vaCreateContext\0", FnVaCreateContext);
        let va_destroy_context = sym!(libva, b"vaDestroyContext\0", FnVaDestroyContext);
        let va_create_buffer = sym!(libva, b"vaCreateBuffer\0", FnVaCreateBuffer);
        let va_destroy_buffer = sym!(libva, b"vaDestroyBuffer\0", FnVaDestroyBuffer);
        let va_begin_picture = sym!(libva, b"vaBeginPicture\0", FnVaBeginPicture);
        let va_render_picture = sym!(libva, b"vaRenderPicture\0", FnVaRenderPicture);
        let va_end_picture = sym!(libva, b"vaEndPicture\0", FnVaEndPicture);
        let va_sync_surface = sym!(libva, b"vaSyncSurface\0", FnVaSyncSurface);
        let va_map_buffer = sym!(libva, b"vaMapBuffer\0", FnVaMapBuffer);
        let va_unmap_buffer = sym!(libva, b"vaUnmapBuffer\0", FnVaUnmapBuffer);
        let va_derive_image = sym!(libva, b"vaDeriveImage\0", FnVaDeriveImage);
        let va_destroy_image = sym!(libva, b"vaDestroyImage\0", FnVaDestroyImage);

        Ok(Self {
            _libva: libva,
            _libva_drm: libva_drm,
            va_get_display_drm,
            va_initialize,
            va_terminate,
            va_error_str,
            va_query_vendor_string,
            va_get_config_attributes,
            va_create_config,
            va_destroy_config,
            va_create_surfaces,
            va_destroy_surfaces,
            va_create_context,
            va_destroy_context,
            va_create_buffer,
            va_destroy_buffer,
            va_begin_picture,
            va_render_picture,
            va_end_picture,
            va_sync_surface,
            va_map_buffer,
            va_unmap_buffer,
            va_derive_image,
            va_destroy_image,
        })
    }

    fn err_text(&self, status: c_int) -> String {
        // SAFETY: `vaErrorStr` returns a pointer to a static NUL-terminated string or null.
        let ptr = unsafe { (self.va_error_str)(status) };
        if ptr.is_null() {
            format!("VAStatus({status})")
        } else {
            // SAFETY: Non-null static C string owned by `libva`.
            unsafe { CStr::from_ptr(ptr) }
                .to_string_lossy()
                .into_owned()
        }
    }
}

struct VaDisplayGuard {
    api: &'static VaApi,
    dpy: VaDisplay,
    _drm_file: std::fs::File,
    va_major: i32,
    va_minor: i32,
}

impl VaDisplayGuard {
    fn open(render_node: &Path) -> Result<Self, MediaError> {
        let api = VaApi::get()?;
        let drm_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(render_node)
            .map_err(|e| MediaError::Unavailable(format!("open {}: {e}", render_node.display())))?;
        // SAFETY: `drm_file` holds an open DRM render-node descriptor kept alive by `Self` until
        // after `vaTerminate` executes in `Drop`.
        let dpy = unsafe { (api.va_get_display_drm)(drm_file.as_raw_fd()) };
        if dpy.is_null() {
            return Err(MediaError::Unavailable(format!(
                "vaGetDisplayDRM({}) returned null",
                render_node.display()
            )));
        }
        let mut major: c_int = 0;
        let mut minor: c_int = 0;
        // SAFETY: `dpy` is a non-null `VADisplay` from `vaGetDisplayDRM`, and `major`/`minor`
        // point to initialized stack storage.
        let rc = unsafe { (api.va_initialize)(dpy, &mut major, &mut minor) };
        if rc != VA_STATUS_SUCCESS {
            // SAFETY: Terminate partially initialized display before returning error.
            unsafe {
                let _ = (api.va_terminate)(dpy);
            }
            return Err(MediaError::Unavailable(format!(
                "vaInitialize({}) failed: {}",
                render_node.display(),
                api.err_text(rc)
            )));
        }
        Ok(Self {
            api,
            dpy,
            _drm_file: drm_file,
            va_major: major,
            va_minor: minor,
        })
    }

    fn vendor(&self) -> String {
        // SAFETY: `self.dpy` is an initialized `VADisplay`.
        let ptr = unsafe { (self.api.va_query_vendor_string)(self.dpy) };
        if ptr.is_null() {
            String::new()
        } else {
            // SAFETY: Non-null NUL-terminated vendor string owned by the live `VADisplay`.
            unsafe { CStr::from_ptr(ptr) }
                .to_string_lossy()
                .into_owned()
        }
    }
}

impl Drop for VaDisplayGuard {
    fn drop(&mut self) {
        // SAFETY: `self.dpy` is live and `_drm_file` is dropped strictly after `self.dpy` is
        // terminated (Rust drops struct fields in declaration order, after `Drop::drop`).
        unsafe {
            let _ = (self.api.va_terminate)(self.dpy);
        }
    }
}

/// Decoder-side loss-recovery compatibility for hardware rolling intra-refresh (GDR).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GdrRecoverySupport {
    /// Fail-closed default: decoder missing-reference concealment has not been verified.
    /// Production sessions must remain on full IDR recovery.
    Unverified,
    /// Single-reference P-slices (`max_ref_frames_l0 <= 1`) use short-term RPS (`delta_poc = -1`),
    /// so conformant decoders require the referenced POC in the DPB and drop frames after loss
    /// unless explicit error concealment is enabled and proven.
    UnsupportedWithoutErrorConcealment,
    /// Decoder missing-reference concealment and wave recovery were explicitly verified.
    Verified,
}

/// Probed VA-API Rolling Intra-Refresh (GDR), packed-header, and reference-frame capabilities.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaGdrCapabilities {
    pub va_major: i32,
    pub va_minor: i32,
    pub profile: i32,
    pub vendor: String,
    pub intra_refresh_flags: u32,
    pub packed_headers: u32,
    pub rolling_column: bool,
    pub rolling_row: bool,
    pub adaptive: bool,
    pub cyclic: bool,
    pub p_frame: bool,
    pub b_frame: bool,
    pub multi_ref: bool,
    pub max_ref_frames_l0: u16,
    pub max_ref_frames_l1: u16,
    pub max_slices: u32,
    pub max_width: u32,
    pub max_height: u32,
    pub quality_range: u32,
    /// Always `false` from hardware probing alone: GDR MUST remain gated off in production until
    /// end-to-end decoder missing-reference concealment is explicitly verified.
    pub decode_verified: bool,
    /// Fail-closed assessment of whether GDR can recover packet loss on standard decoders.
    pub recovery_support: GdrRecoverySupport,
}

impl VaGdrCapabilities {
    /// Returns `true` when the driver supports P-frame rolling intra-refresh in columns or rows.
    /// Note: this reflects *encoder* RIR support only; callers must also check
    /// [`Self::decode_verified`] before relying on GDR for loss recovery.
    #[must_use]
    pub const fn supports_rolling_p_frame_gdr(&self) -> bool {
        self.p_frame && (self.rolling_column || self.rolling_row)
    }

    /// Returns `true` only when both encoder rolling intra-refresh and decoder-side
    /// missing-reference recovery have been verified.
    #[must_use]
    pub const fn is_loss_recovery_ready(&self) -> bool {
        self.supports_rolling_p_frame_gdr()
            && self.decode_verified
            && matches!(self.recovery_support, GdrRecoverySupport::Verified)
    }

    /// Maximum L0 reference frames (1 on AMD Radeon 780M VCN).
    #[must_use]
    pub const fn max_ref_frames(&self) -> u16 {
        self.max_ref_frames_l0
    }
}

fn supported_attr(val: u32) -> u32 {
    if val == VA_ATTRIB_NOT_SUPPORTED {
        0
    } else {
        val
    }
}

/// Probe `VAProfileHEVCMain` + `VAEntrypointEncSlice` GDR capabilities on `render_node`.
pub fn probe_va_gdr_capabilities(render_node: &Path) -> Result<VaGdrCapabilities, MediaError> {
    probe_va_gdr_capabilities_for_profile(render_node, VA_PROFILE_HEVC_MAIN)
}

/// Probe GDR capabilities for an explicit VA-API HEVC profile (`VA_PROFILE_HEVC_MAIN` or
/// `VA_PROFILE_HEVC_MAIN10`) with `VAEntrypointEncSlice`.
pub fn probe_va_gdr_capabilities_for_profile(
    render_node: &Path,
    profile: i32,
) -> Result<VaGdrCapabilities, MediaError> {
    let guard = VaDisplayGuard::open(render_node)?;
    let mut attribs = [
        VaConfigAttrib {
            attrib_type: VA_CONFIG_ATTRIB_ENC_INTRA_REFRESH,
            value: 0,
        },
        VaConfigAttrib {
            attrib_type: VA_CONFIG_ATTRIB_ENC_MAX_REF_FRAMES,
            value: 0,
        },
        VaConfigAttrib {
            attrib_type: VA_CONFIG_ATTRIB_ENC_MAX_SLICES,
            value: 0,
        },
        VaConfigAttrib {
            attrib_type: VA_CONFIG_ATTRIB_MAX_PICTURE_WIDTH,
            value: 0,
        },
        VaConfigAttrib {
            attrib_type: VA_CONFIG_ATTRIB_MAX_PICTURE_HEIGHT,
            value: 0,
        },
        VaConfigAttrib {
            attrib_type: VA_CONFIG_ATTRIB_ENC_QUALITY_RANGE,
            value: 0,
        },
        VaConfigAttrib {
            attrib_type: VA_CONFIG_ATTRIB_ENC_PACKED_HEADERS,
            value: 0,
        },
    ];
    // SAFETY: `guard.dpy` is an initialized `VADisplay`, and `attribs` is a valid mutable slice
    // matching `attribs.len()`.
    let rc = unsafe {
        (guard.api.va_get_config_attributes)(
            guard.dpy,
            profile,
            VA_ENTRYPOINT_ENC_SLICE,
            attribs.as_mut_ptr(),
            attribs.len() as c_int,
        )
    };
    if rc != VA_STATUS_SUCCESS {
        return Err(MediaError::Unavailable(format!(
            "vaGetConfigAttributes(profile={profile}, EncSlice) failed: {}",
            guard.api.err_text(rc)
        )));
    }

    let ir = supported_attr(attribs[0].value);
    let max_ref = supported_attr(attribs[1].value);
    let max_slices = supported_attr(attribs[2].value);
    let max_width = supported_attr(attribs[3].value);
    let max_height = supported_attr(attribs[4].value);
    let quality_range = supported_attr(attribs[5].value);
    let packed_headers = supported_attr(attribs[6].value);

    let max_ref_frames_l0 = (max_ref & 0xffff) as u16;
    let recovery_support = if max_ref_frames_l0 <= 1 {
        GdrRecoverySupport::UnsupportedWithoutErrorConcealment
    } else {
        GdrRecoverySupport::Unverified
    };

    Ok(VaGdrCapabilities {
        va_major: guard.va_major,
        va_minor: guard.va_minor,
        profile,
        vendor: guard.vendor(),
        intra_refresh_flags: ir,
        packed_headers,
        rolling_column: (ir & VA_ENC_INTRA_REFRESH_ROLLING_COLUMN) != 0,
        rolling_row: (ir & VA_ENC_INTRA_REFRESH_ROLLING_ROW) != 0,
        adaptive: (ir & VA_ENC_INTRA_REFRESH_ADAPTIVE) != 0,
        cyclic: (ir & VA_ENC_INTRA_REFRESH_CYCLIC) != 0,
        p_frame: (ir & VA_ENC_INTRA_REFRESH_P_FRAME) != 0,
        b_frame: (ir & VA_ENC_INTRA_REFRESH_B_FRAME) != 0,
        multi_ref: (ir & VA_ENC_INTRA_REFRESH_MULTI_REF) != 0,
        max_ref_frames_l0,
        max_ref_frames_l1: ((max_ref >> 16) & 0xffff) as u16,
        max_slices,
        max_width,
        max_height,
        quality_range,
        decode_verified: false,
        recovery_support,
    })
}

/// Outcome of submitting a standalone `VAEncMiscParameterBufferRir` through
/// `vaCreateSurfaces` -> `vaBeginPicture` -> `vaRenderPicture` -> `vaEndPicture`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RirPictureSubmissionStatus {
    pub rt_format: u32,
    pub create_buf_rc: c_int,
    pub begin_pic_rc: c_int,
    pub render_pic_rc: c_int,
    pub end_pic_rc: c_int,
}

/// Submit a real `VAEncMiscParameterBufferRir` (`type = 7`, `32` bytes) inside a complete
/// minimal HEVC encode picture (`vaCreateSurfaces` -> `vaBeginPicture` -> `vaRenderPicture` ->
/// `vaEndPicture` -> `vaSyncSurface`) using `rt_format_for_profile(profile)` and tear down every
/// VA handle cleanly.
///
/// Mesa 26.2.4 `vlVaEndPicture` unconditionally dereferences `context->coded_buf` on encode
/// contexts, so sequence, picture (with `VAEncCodedBufferType`), slice, and rate-control buffers
/// must be submitted alongside `VAEncMiscParameterBufferRir`.
pub fn verify_rir_buffer_submission(
    render_node: &Path,
    profile: i32,
    width: i32,
    height: i32,
) -> Result<RirPictureSubmissionStatus, MediaError> {
    if width <= 0 || height <= 0 {
        return Err(MediaError::InvalidDimensions {
            width: width.max(0) as u32,
            height: height.max(0) as u32,
        });
    }
    let guard = VaDisplayGuard::open(render_node)?;
    let api = guard.api;
    let dpy = guard.dpy;
    let rt_format = rt_format_for_profile(profile);
    let fourcc = fourcc_for_profile(profile);
    let is_main10 = profile == VA_PROFILE_HEVC_MAIN10;
    let aligned_w = (width as u32).next_multiple_of(HEVC_VCN_CTB_SIZE_PX);
    let aligned_h = (height as u32).next_multiple_of(16);

    let mut cfg_attribs = [
        VaConfigAttrib {
            attrib_type: VA_CONFIG_ATTRIB_RT_FORMAT,
            value: rt_format,
        },
        VaConfigAttrib {
            attrib_type: VA_CONFIG_ATTRIB_RATE_CONTROL,
            value: VA_RC_VBR,
        },
    ];
    let mut cfg_id: VaConfigId = 0;
    // SAFETY: `dpy` is live; `cfg_attribs` and `cfg_id` point to valid stack storage.
    let rc = unsafe {
        (api.va_create_config)(
            dpy,
            profile,
            VA_ENTRYPOINT_ENC_SLICE,
            cfg_attribs.as_mut_ptr(),
            cfg_attribs.len() as c_int,
            &mut cfg_id,
        )
    };
    if rc != VA_STATUS_SUCCESS {
        return Err(MediaError::Unavailable(format!(
            "vaCreateConfig(profile={profile}, rt_format={rt_format:#x}) failed: {}",
            api.err_text(rc)
        )));
    }

    let mut surf_attribs = [
        VaSurfaceAttrib::integer(VA_SURFACE_ATTRIB_PIXEL_FORMAT, fourcc as i32),
        VaSurfaceAttrib::integer(VA_SURFACE_ATTRIB_MEM_TYPE, VA_SURFACE_ATTRIB_MEM_TYPE_VA),
    ];
    let mut surfaces = [VA_INVALID_SURFACE; 2];
    // SAFETY: Allocates one input surface and one reconstructed DPB surface.
    let surf_rc = unsafe {
        (api.va_create_surfaces)(
            dpy,
            rt_format,
            aligned_w,
            aligned_h,
            surfaces.as_mut_ptr(),
            2,
            surf_attribs.as_mut_ptr(),
            surf_attribs.len() as c_uint,
        )
    };
    if surf_rc != VA_STATUS_SUCCESS {
        // SAFETY: Destroy `cfg_id` before returning error.
        unsafe {
            let _ = (api.va_destroy_config)(dpy, cfg_id);
        }
        return Err(MediaError::Unavailable(format!(
            "vaCreateSurfaces(rt_format={rt_format:#x}, fourcc={fourcc:#x}) failed: {}",
            api.err_text(surf_rc)
        )));
    }

    let mut ctx_id: VaContextId = 0;
    // SAFETY: `cfg_id` and `surfaces` are live on `dpy`.
    let ctx_rc = unsafe {
        (api.va_create_context)(
            dpy,
            cfg_id,
            aligned_w as c_int,
            aligned_h as c_int,
            VA_PROGRESSIVE,
            surfaces.as_mut_ptr(),
            2,
            &mut ctx_id,
        )
    };
    if ctx_rc != VA_STATUS_SUCCESS {
        // SAFETY: Destroy created handles in reverse order before returning error.
        unsafe {
            let _ = (api.va_destroy_surfaces)(dpy, surfaces.as_mut_ptr(), 2);
            let _ = (api.va_destroy_config)(dpy, cfg_id);
        }
        return Err(MediaError::Unavailable(format!(
            "vaCreateContext failed: {}",
            api.err_text(ctx_rc)
        )));
    }

    let mut created_bufs: Vec<VaBufferId> = Vec::with_capacity(8);
    let create_struct_buf = |bufs: &mut Vec<VaBufferId>,
                             buf_type: c_int,
                             size: usize,
                             data: *mut c_void|
     -> Result<VaBufferId, c_int> {
        let mut id: VaBufferId = VA_INVALID_ID;
        // SAFETY: Caller supplies an initialized struct matching `buf_type` and `size`, or null
        // for driver-allocated `VAEncCodedBufferType`.
        let status = unsafe {
            (api.va_create_buffer)(dpy, ctx_id, buf_type, size as c_uint, 1, data, &mut id)
        };
        if status == VA_STATUS_SUCCESS {
            bufs.push(id);
            Ok(id)
        } else {
            Err(status)
        }
    };

    let mut status_out: Result<RirPictureSubmissionStatus, MediaError> = (|| {
        let coded_buf = create_struct_buf(
            &mut created_bufs,
            VA_ENC_CODED_BUFFER_TYPE,
            2 * 1024 * 1024,
            ptr::null_mut(),
        )
        .map_err(|s| {
            MediaError::Unavailable(format!("vaCreateBuffer(coded): {}", api.err_text(s)))
        })?;

        let bit_depth_minus8: u32 = if is_main10 { 2 } else { 0 };
        let mut seq = VaEncSequenceParameterBufferHevc {
            general_profile_idc: if is_main10 { 2 } else { 1 },
            general_level_idc: 123,
            intra_period: 1024,
            intra_idr_period: 1024,
            ip_period: 1,
            bits_per_second: 20_000_000,
            pic_width_in_luma_samples: aligned_w as u16,
            pic_height_in_luma_samples: aligned_h as u16,
            seq_fields: 1
                | (bit_depth_minus8 << 3)
                | (bit_depth_minus8 << 6)
                | (1 << 10)
                | (1 << 16),
            log2_min_luma_coding_block_size_minus3: 0,
            log2_diff_max_min_luma_coding_block_size: 3,
            log2_min_transform_block_size_minus2: 0,
            log2_diff_max_min_transform_block_size: 3,
            max_transform_hierarchy_depth_inter: 2,
            max_transform_hierarchy_depth_intra: 2,
            vui_parameters_present_flag: 1,
            vui_fields: 1 << 3,
            vui_num_units_in_tick: 1,
            vui_time_scale: 60,
            ..VaEncSequenceParameterBufferHevc::default()
        };
        let seq_id = create_struct_buf(
            &mut created_bufs,
            VA_ENC_SEQUENCE_PARAMETER_BUFFER_TYPE,
            size_of_val(&seq),
            (&raw mut seq).cast::<c_void>(),
        )
        .map_err(|s| {
            MediaError::Unavailable(format!("vaCreateBuffer(seq): {}", api.err_text(s)))
        })?;

        let mut rc_buf = VaEncMiscParameterBufferRateControl {
            misc_type: VA_ENC_MISC_PARAMETER_TYPE_RATE_CONTROL,
            rc: VaEncMiscParameterRateControl {
                bits_per_second: 20_000_000,
                target_percentage: 90,
                window_size: 500,
                initial_qp: 26,
                min_qp: 15,
                max_qp: 48,
                rc_flags: 1,
                ..VaEncMiscParameterRateControl::default()
            },
        };
        let rc_id = create_struct_buf(
            &mut created_bufs,
            VA_ENC_MISC_PARAMETER_BUFFER_TYPE,
            size_of_val(&rc_buf),
            (&raw mut rc_buf).cast::<c_void>(),
        )
        .map_err(|s| MediaError::Unavailable(format!("vaCreateBuffer(rc): {}", api.err_text(s))))?;

        let mut fr_buf = VaEncMiscParameterBufferFrameRate {
            misc_type: VA_ENC_MISC_PARAMETER_TYPE_FRAME_RATE,
            fr: VaEncMiscParameterFrameRate {
                framerate: 60,
                ..VaEncMiscParameterFrameRate::default()
            },
        };
        let fr_id = create_struct_buf(
            &mut created_bufs,
            VA_ENC_MISC_PARAMETER_BUFFER_TYPE,
            size_of_val(&fr_buf),
            (&raw mut fr_buf).cast::<c_void>(),
        )
        .map_err(|s| MediaError::Unavailable(format!("vaCreateBuffer(fr): {}", api.err_text(s))))?;

        let mut hrd_buf = VaEncMiscParameterBufferHrd {
            misc_type: VA_ENC_MISC_PARAMETER_TYPE_HRD,
            hrd: VaEncMiscParameterHrd {
                initial_buffer_fullness: 5_000_000,
                buffer_size: 10_000_000,
                ..VaEncMiscParameterHrd::default()
            },
        };
        let hrd_id = create_struct_buf(
            &mut created_bufs,
            VA_ENC_MISC_PARAMETER_BUFFER_TYPE,
            size_of_val(&hrd_buf),
            (&raw mut hrd_buf).cast::<c_void>(),
        )
        .map_err(|s| {
            MediaError::Unavailable(format!("vaCreateBuffer(hrd): {}", api.err_text(s)))
        })?;

        let mut pic = VaEncPictureParameterBufferHevc {
            decoded_curr_pic: VaPictureHevc {
                picture_id: surfaces[1],
                pic_order_cnt: 0,
                flags: 0,
                va_reserved: [0; VA_PADDING_LOW],
            },
            coded_buf,
            pic_init_qp: 26,
            nal_unit_type: HEVC_NAL_IDR_W_RADL,
            pic_fields: 1 | (1 << 1) | (1 << 4) | (1 << 16),
            ..VaEncPictureParameterBufferHevc::default()
        };
        let pic_id = create_struct_buf(
            &mut created_bufs,
            VA_ENC_PICTURE_PARAMETER_BUFFER_TYPE,
            size_of_val(&pic),
            (&raw mut pic).cast::<c_void>(),
        )
        .map_err(|s| {
            MediaError::Unavailable(format!("vaCreateBuffer(pic): {}", api.err_text(s)))
        })?;

        let ctu_w = aligned_w.div_ceil(HEVC_VCN_CTB_SIZE_PX);
        let ctu_h = aligned_h.div_ceil(HEVC_VCN_CTB_SIZE_PX);
        let mut slice = VaEncSliceParameterBufferHevc {
            slice_segment_address: 0,
            num_ctu_in_slice: ctu_w * ctu_h,
            slice_type: HEVC_SLICE_TYPE_I,
            max_num_merge_cand: 5,
            slice_fields: 1 | (1 << 12) | (1 << 13),
            ..VaEncSliceParameterBufferHevc::default()
        };
        let slice_id = create_struct_buf(
            &mut created_bufs,
            VA_ENC_SLICE_PARAMETER_BUFFER_TYPE,
            size_of_val(&slice),
            (&raw mut slice).cast::<c_void>(),
        )
        .map_err(|s| {
            MediaError::Unavailable(format!("vaCreateBuffer(slice): {}", api.err_text(s)))
        })?;

        let mut rir_buf = VaEncMiscParameterRir::rolling_column(0, 3, 0).into_misc_buffer();
        let rir_id = create_struct_buf(
            &mut created_bufs,
            VA_ENC_MISC_PARAMETER_BUFFER_TYPE,
            size_of_val(&rir_buf),
            (&raw mut rir_buf).cast::<c_void>(),
        )
        .map_err(|s| {
            MediaError::Unavailable(format!(
                "vaCreateBuffer(VAEncMiscParameterTypeRIR): {}",
                api.err_text(s)
            ))
        })?;

        let mut render_ids = [seq_id, rc_id, fr_id, hrd_id, pic_id, slice_id, rir_id];
        // SAFETY: `ctx_id` and `surfaces[0]` are live on `dpy`.
        let begin_pic_rc = unsafe { (api.va_begin_picture)(dpy, ctx_id, surfaces[0]) };
        let render_pic_rc = if begin_pic_rc == VA_STATUS_SUCCESS {
            // SAFETY: Every buffer ID in `render_ids` belongs to `ctx_id`.
            unsafe {
                (api.va_render_picture)(
                    dpy,
                    ctx_id,
                    render_ids.as_mut_ptr(),
                    render_ids.len() as c_int,
                )
            }
        } else {
            begin_pic_rc
        };
        let end_pic_rc = if begin_pic_rc == VA_STATUS_SUCCESS {
            // SAFETY: Pairs with `vaBeginPicture` above.
            unsafe { (api.va_end_picture)(dpy, ctx_id) }
        } else {
            begin_pic_rc
        };
        if end_pic_rc == VA_STATUS_SUCCESS {
            // SAFETY: Wait for hardware task completion before destroying handles.
            let _ = unsafe { (api.va_sync_surface)(dpy, surfaces[0]) };
        }
        Ok(RirPictureSubmissionStatus {
            rt_format,
            create_buf_rc: VA_STATUS_SUCCESS,
            begin_pic_rc,
            render_pic_rc,
            end_pic_rc,
        })
    })();

    // SAFETY: Destroy every created VA handle in reverse creation order before `guard` drops.
    unsafe {
        for id in created_bufs {
            let _ = (api.va_destroy_buffer)(dpy, id);
        }
        let _ = (api.va_destroy_context)(dpy, ctx_id);
        let _ = (api.va_destroy_surfaces)(dpy, surfaces.as_mut_ptr(), 2);
        let _ = (api.va_destroy_config)(dpy, cfg_id);
    }

    if let Ok(st) = &mut status_out {
        if st.begin_pic_rc != VA_STATUS_SUCCESS {
            status_out = Err(MediaError::Unavailable(format!(
                "vaBeginPicture failed: {}",
                api.err_text(st.begin_pic_rc)
            )));
        } else if st.render_pic_rc != VA_STATUS_SUCCESS {
            status_out = Err(MediaError::Unavailable(format!(
                "vaRenderPicture failed: {}",
                api.err_text(st.render_pic_rc)
            )));
        }
    }
    status_out
}

/// MSB-first bitstream writer with H.265 emulation-prevention (`0x00 0x00 0x03`) escaping.
struct BitWriter {
    bits: Vec<u8>,
    cur: u8,
    used: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            bits: Vec::with_capacity(64),
            cur: 0,
            used: 0,
        }
    }

    fn write_u(&mut self, n: u8, val: u64) {
        for shift in (0..n).rev() {
            let bit = ((val >> shift) & 1) as u8;
            self.cur = (self.cur << 1) | bit;
            self.used += 1;
            if self.used == 8 {
                self.bits.push(self.cur);
                self.cur = 0;
                self.used = 0;
            }
        }
    }

    fn write_ue(&mut self, val: u32) {
        let code_num = u64::from(val) + 1;
        let len = 64 - code_num.leading_zeros() as u8;
        self.write_u(len - 1, 0);
        self.write_u(len, code_num);
    }

    fn write_se(&mut self, val: i32) {
        let code_num = if val <= 0 {
            (-2 * i64::from(val)) as u32
        } else {
            (2 * i64::from(val) - 1) as u32
        };
        self.write_ue(code_num);
    }

    fn write_rbsp_trailing(&mut self) {
        self.write_u(1, 1);
        if self.used > 0 {
            self.cur <<= 8 - self.used;
            self.bits.push(self.cur);
            self.cur = 0;
            self.used = 0;
        }
    }

    fn into_annex_b_nal(mut self, nal_type: u8) -> Vec<u8> {
        self.write_rbsp_trailing();
        let mut out = Vec::with_capacity(6 + self.bits.len() + 4);
        out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        // HEVC 2-byte NAL header: forbidden_zero_bit(1)=0, nal_unit_type(6),
        // nuh_layer_id(6)=0, nuh_temporal_id_plus1(3)=1.
        out.push((nal_type & 0x3f) << 1);
        out.push(0x01);
        let mut zeros = 0u8;
        for b in self.bits {
            if zeros >= 2 && b <= 0x03 {
                out.push(0x03);
                zeros = 0;
            }
            out.push(b);
            if b == 0 {
                zeros = zeros.saturating_add(1);
            } else {
                zeros = 0;
            }
        }
        out
    }
}

fn write_ptl(bw: &mut BitWriter, profile_idc: u8, level_idc: u8) {
    bw.write_u(2, 0); // general_profile_space
    bw.write_u(1, 0); // general_tier_flag
    bw.write_u(5, u64::from(profile_idc));
    // general_profile_compatibility_flag[j] for j = 0..32 (MSB first).
    let mut compat: u32 = 1u32 << (31 - profile_idc);
    if profile_idc == 1 {
        compat |= 1u32 << (31 - 2); // Main is compatible with Main10
    }
    bw.write_u(32, u64::from(compat));
    bw.write_u(1, 1); // general_progressive_source_flag
    bw.write_u(1, 0); // general_interlaced_source_flag
    bw.write_u(1, 1); // general_non_packed_constraint_flag
    bw.write_u(1, 1); // general_frame_only_constraint_flag
    bw.write_u(44, 0); // general_reserved_zero_44bits
    bw.write_u(8, u64::from(level_idc));
}

/// Minimal ITU-T H.265 Main / Main10 Annex-B parameter sets matching
/// [`DirectVaHevcEncoder`]'s sequence and picture parameter buffers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HevcAnnexBParamSets {
    pub vps: Vec<u8>,
    pub sps: Vec<u8>,
    pub pps: Vec<u8>,
}

impl HevcAnnexBParamSets {
    #[must_use]
    pub fn concat(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.vps.len() + self.sps.len() + self.pps.len());
        out.extend_from_slice(&self.vps);
        out.extend_from_slice(&self.sps);
        out.extend_from_slice(&self.pps);
        out
    }
}

/// Build ITU-T H.265 Annex-B VPS (32), SPS (33), and PPS (34) matching our single-ref (`L0=1`),
/// no-B-frame, no-SAO, 64x64 CTB, 8x8 min-CU direct VA-API encode configuration.
#[must_use]
pub fn build_hevc_param_sets(
    width: u32,
    height: u32,
    fps: u32,
    profile_idc: u8,
    level_idc: u8,
) -> HevcAnnexBParamSets {
    let aligned_w = width.next_multiple_of(HEVC_VCN_CTB_SIZE_PX);
    let aligned_h = height.next_multiple_of(16);
    let conf_right = (aligned_w - width) / 2;
    let conf_bottom = (aligned_h - height) / 2;
    let bit_depth_minus8: u32 = if profile_idc == 2 { 2 } else { 0 };

    // VPS (NAL type 32).
    let mut vps_bw = BitWriter::new();
    vps_bw.write_u(4, 0); // vps_video_parameter_set_id
    vps_bw.write_u(1, 1); // vps_base_layer_internal_flag
    vps_bw.write_u(1, 1); // vps_base_layer_available_flag
    vps_bw.write_u(6, 0); // vps_max_layers_minus1
    vps_bw.write_u(3, 0); // vps_max_sub_layers_minus1
    vps_bw.write_u(1, 1); // vps_temporal_id_nesting_flag
    vps_bw.write_u(16, 0xffff); // vps_reserved_0xffff_16bits
    write_ptl(&mut vps_bw, profile_idc, level_idc);
    vps_bw.write_u(1, 0); // vps_sub_layer_ordering_info_present_flag
    vps_bw.write_ue(1); // vps_max_dec_pic_buffering_minus1[0]
    vps_bw.write_ue(0); // vps_max_num_reorder_pics[0]
    vps_bw.write_ue(0); // vps_max_latency_increase_plus1[0]
    vps_bw.write_u(6, 0); // vps_max_layer_id
    vps_bw.write_ue(0); // vps_num_layer_sets_minus1
    vps_bw.write_u(1, 0); // vps_timing_info_present_flag
    vps_bw.write_u(1, 0); // vps_extension_flag

    // SPS (NAL type 33).
    let mut sps_bw = BitWriter::new();
    sps_bw.write_u(4, 0); // sps_video_parameter_set_id
    sps_bw.write_u(3, 0); // sps_max_sub_layers_minus1
    sps_bw.write_u(1, 1); // sps_temporal_id_nesting_flag
    write_ptl(&mut sps_bw, profile_idc, level_idc);
    sps_bw.write_ue(0); // sps_seq_parameter_set_id
    sps_bw.write_ue(1); // chroma_format_idc = 4:2:0
    sps_bw.write_ue(aligned_w);
    sps_bw.write_ue(aligned_h);
    let conf_flag = u64::from(conf_right > 0 || conf_bottom > 0);
    sps_bw.write_u(1, conf_flag);
    if conf_flag != 0 {
        sps_bw.write_ue(0); // conf_win_left_offset
        sps_bw.write_ue(conf_right);
        sps_bw.write_ue(0); // conf_win_top_offset
        sps_bw.write_ue(conf_bottom);
    }
    sps_bw.write_ue(bit_depth_minus8);
    sps_bw.write_ue(bit_depth_minus8);
    sps_bw.write_ue(4); // log2_max_pic_order_cnt_lsb_minus4 (8-bit POC, 0..=255)
    sps_bw.write_u(1, 0); // sps_sub_layer_ordering_info_present_flag
    sps_bw.write_ue(1); // sps_max_dec_pic_buffering_minus1[0]
    sps_bw.write_ue(0); // sps_max_num_reorder_pics[0]
    sps_bw.write_ue(0); // sps_max_latency_increase_plus1[0]
    sps_bw.write_ue(0); // log2_min_luma_coding_block_size_minus3 (8x8)
    sps_bw.write_ue(3); // log2_diff_max_min_luma_coding_block_size (64x64 CTB)
    sps_bw.write_ue(0); // log2_min_luma_transform_block_size_minus2 (4x4)
    sps_bw.write_ue(3); // log2_diff_max_min_luma_transform_block_size (32x32)
    sps_bw.write_ue(2); // max_transform_hierarchy_depth_inter
    sps_bw.write_ue(2); // max_transform_hierarchy_depth_intra
    sps_bw.write_u(1, 0); // scaling_list_enabled_flag
    sps_bw.write_u(1, 0); // amp_enabled_flag
    sps_bw.write_u(1, 0); // sample_adaptive_offset_enabled_flag
    sps_bw.write_u(1, 0); // pcm_enabled_flag
    // Single short-term ref pic set (RPS[0]): 1 negative ref at delta_poc = -1, used by curr pic.
    sps_bw.write_ue(1); // num_short_term_ref_pic_sets
    sps_bw.write_ue(1); // num_negative_pics
    sps_bw.write_ue(0); // num_positive_pics
    sps_bw.write_ue(0); // delta_poc_s0_minus1[0] -> delta_poc = -1
    sps_bw.write_u(1, 1); // used_by_curr_pic_s0_flag[0]
    sps_bw.write_u(1, 0); // long_term_ref_pics_present_flag
    sps_bw.write_u(1, 0); // sps_temporal_mvp_enabled_flag
    sps_bw.write_u(1, 1); // strong_intra_smoothing_enabled_flag
    sps_bw.write_u(1, 1); // vui_parameters_present_flag
    // Minimal VUI: timing info only (`fps / 1`).
    sps_bw.write_u(1, 0); // aspect_ratio_info_present_flag
    sps_bw.write_u(1, 0); // overscan_info_present_flag
    sps_bw.write_u(1, 0); // video_signal_type_present_flag
    sps_bw.write_u(1, 0); // chroma_loc_info_present_flag
    sps_bw.write_u(1, 0); // neutral_chroma_indication_flag
    sps_bw.write_u(1, 0); // field_seq_flag
    sps_bw.write_u(1, 0); // frame_field_info_present_flag
    sps_bw.write_u(1, 0); // default_display_window_flag
    sps_bw.write_u(1, 1); // vui_timing_info_present_flag
    sps_bw.write_u(32, 1); // vui_num_units_in_tick
    sps_bw.write_u(32, u64::from(fps.max(1))); // vui_time_scale
    sps_bw.write_u(1, 0); // vui_poc_proportional_to_timing_flag
    sps_bw.write_u(1, 0); // vui_hrd_parameters_present_flag
    sps_bw.write_u(1, 0); // bitstream_restriction_flag
    sps_bw.write_u(1, 0); // sps_extension_present_flag

    // PPS (NAL type 34).
    let mut pps_bw = BitWriter::new();
    pps_bw.write_ue(0); // pps_pic_parameter_set_id
    pps_bw.write_ue(0); // pps_seq_parameter_set_id
    pps_bw.write_u(1, 0); // dependent_slice_segments_enabled_flag
    pps_bw.write_u(1, 0); // output_flag_present_flag
    pps_bw.write_u(3, 0); // num_extra_slice_header_bits
    pps_bw.write_u(1, 0); // sign_data_hiding_enabled_flag
    pps_bw.write_u(1, 0); // cabac_init_present_flag
    pps_bw.write_ue(0); // num_ref_idx_l0_default_active_minus1
    pps_bw.write_ue(0); // num_ref_idx_l1_default_active_minus1
    pps_bw.write_se(0); // init_qp_minus26
    // Constrain intra prediction so intra-refreshed CTBs never spatially predict from
    // potentially corrupted inter-coded neighbours during a GDR recovery wave.
    pps_bw.write_u(1, 1); // constrained_intra_pred_flag
    pps_bw.write_u(1, 0); // transform_skip_enabled_flag
    pps_bw.write_u(1, 0); // cu_qp_delta_enabled_flag
    pps_bw.write_se(0); // pps_cb_qp_offset
    pps_bw.write_se(0); // pps_cr_qp_offset
    pps_bw.write_u(1, 0); // pps_slice_chroma_qp_offsets_present_flag
    pps_bw.write_u(1, 0); // weighted_pred_flag
    pps_bw.write_u(1, 0); // weighted_bipred_flag
    pps_bw.write_u(1, 0); // transquant_bypass_enabled_flag
    pps_bw.write_u(1, 0); // tiles_enabled_flag
    pps_bw.write_u(1, 0); // entropy_coding_sync_enabled_flag
    pps_bw.write_u(1, 1); // pps_loop_filter_across_slices_enabled_flag
    pps_bw.write_u(1, 0); // deblocking_filter_control_present_flag
    pps_bw.write_u(1, 0); // pps_scaling_list_data_present_flag
    pps_bw.write_u(1, 0); // lists_modification_present_flag
    pps_bw.write_ue(0); // log2_parallel_merge_level_minus2
    pps_bw.write_u(1, 0); // slice_segment_header_extension_present_flag
    pps_bw.write_u(1, 0); // pps_extension_present_flag

    HevcAnnexBParamSets {
        vps: vps_bw.into_annex_b_nal(32),
        sps: sps_bw.into_annex_b_nal(33),
        pps: pps_bw.into_annex_b_nal(34),
    }
}

/// Build an Annex-B HEVC packed slice header matching [`build_hevc_param_sets`] (`RPS[0] = -1`,
/// 8-bit `slice_pic_order_cnt_lsb`, `pps_loop_filter_across_slices_enabled_flag = 1`).
/// Returns `(bytes, exact_bit_length)`.
fn build_hevc_slice_header(is_idr: bool, poc: i32) -> (Vec<u8>, u32) {
    let nal_type = if is_idr {
        HEVC_NAL_IDR_W_RADL
    } else {
        HEVC_NAL_TRAIL_R
    };
    let mut bw = BitWriter::new();
    bw.write_u(1, 1); // first_slice_segment_in_pic_flag
    if is_idr {
        bw.write_u(1, 0); // no_output_of_prior_pics_flag
    }
    bw.write_ue(0); // slice_pic_parameter_set_id
    bw.write_ue(if is_idr { 2 } else { 1 }); // slice_type (I=2, P=1)
    if !is_idr {
        bw.write_u(8, (poc as u64) & 0xff); // slice_pic_order_cnt_lsb (8-bit)
        bw.write_u(1, 1); // short_term_ref_pic_set_sps_flag = 1 (use RPS[0])
        bw.write_u(1, 0); // num_ref_idx_active_override_flag
        bw.write_ue(0); // five_minus_max_num_merge_cand (max_num_merge_cand = 5)
    }
    bw.write_se(0); // slice_qp_delta
    bw.write_u(1, 1); // slice_loop_filter_across_slices_enabled_flag
    let header_bits = bw.bits.len() * 8 + usize::from(bw.used);
    let mut out = Vec::with_capacity(6 + bw.bits.len() + 1);
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
    out.push((nal_type & 0x3f) << 1);
    out.push(0x01);
    let mut bytes = bw.bits;
    if bw.used > 0 {
        bytes.push(bw.cur << (8 - bw.used));
    }
    out.extend_from_slice(&bytes);
    (out, (6 * 8 + header_bits) as u32)
}

/// Build an Annex-B ITU-T H.265 `PREFIX_SEI_NUT` (`nal_unit_type = 39`) Recovery Point SEI
/// message (`payloadType = 6`, `exact_match_flag = 0`, `broken_link_flag = 0`) announcing that
/// output pictures at or after `current_poc + recovery_poc_cnt` are fully intra-refreshed.
#[must_use]
pub fn build_hevc_recovery_point_sei(recovery_poc_cnt: i32) -> Vec<u8> {
    let mut payload_bw = BitWriter::new();
    payload_bw.write_se(recovery_poc_cnt);
    payload_bw.write_u(1, 0); // exact_match_flag
    payload_bw.write_u(1, 0); // broken_link_flag
    // Byte-align `sei_payload()` per ITU-T H.265 D.2.1 (`payload_bit_equal_to_one` + zeros).
    if payload_bw.used > 0 {
        payload_bw.write_u(1, 1);
        while payload_bw.used != 0 {
            payload_bw.write_u(1, 0);
        }
    }
    let payload = payload_bw.bits;

    let mut sei_bw = BitWriter::new();
    let mut ptype = HEVC_SEI_TYPE_RECOVERY_POINT;
    while ptype >= 255 {
        sei_bw.write_u(8, 0xff);
        ptype -= 255;
    }
    sei_bw.write_u(8, u64::from(ptype));

    let mut psize = payload.len();
    while psize >= 255 {
        sei_bw.write_u(8, 0xff);
        psize -= 255;
    }
    sei_bw.write_u(8, psize as u64);

    for b in payload {
        sei_bw.write_u(8, u64::from(b));
    }
    sei_bw.into_annex_b_nal(HEVC_NAL_PREFIX_SEI)
}

/// Validate source NV12/P010 planes against the encoder's configured dimensions, pixel format,
/// minimum row strides, and backing slice lengths before calling `vaDeriveImage` / `vaMapBuffer`.
pub fn validate_va_input_planes(
    planes: Nv12PlanesRef<'_>,
    expected_width: u32,
    expected_height: u32,
    expected_format: PixelFormat,
) -> Result<(), MediaError> {
    if expected_width == 0
        || expected_height == 0
        || !expected_width.is_multiple_of(2)
        || !expected_height.is_multiple_of(2)
    {
        return Err(MediaError::InvalidDimensions {
            width: expected_width,
            height: expected_height,
        });
    }
    if planes.width != expected_width || planes.height != expected_height {
        return Err(MediaError::Unavailable(format!(
            "source frame dimensions {}x{} do not match encoder {}x{}",
            planes.width, planes.height, expected_width, expected_height
        )));
    }
    if planes.pixel_format != expected_format {
        return Err(MediaError::Unavailable(format!(
            "source pixel format {:?} does not match encoder {:?}",
            planes.pixel_format, expected_format
        )));
    }
    let bytes_per_sample = match expected_format {
        PixelFormat::Nv12 => 1usize,
        PixelFormat::P010 => 2usize,
        other => {
            return Err(MediaError::Unavailable(format!(
                "unsupported VA-API input pixel format {other:?}; expected Nv12 or P010"
            )));
        }
    };
    let expected_row_bytes = (expected_width as usize)
        .checked_mul(bytes_per_sample)
        .ok_or_else(|| {
            MediaError::Unavailable("source row byte length overflowed usize".to_string())
        })?;
    if planes.y_stride < expected_row_bytes {
        return Err(MediaError::Unavailable(format!(
            "source y_stride {} is smaller than required row bytes {expected_row_bytes}",
            planes.y_stride
        )));
    }
    if planes.uv_stride < expected_row_bytes {
        return Err(MediaError::Unavailable(format!(
            "source uv_stride {} is smaller than required row bytes {expected_row_bytes}",
            planes.uv_stride
        )));
    }
    let y_required = planes
        .y_stride
        .checked_mul(expected_height as usize)
        .ok_or_else(|| {
            MediaError::Unavailable("source Y plane byte length overflowed usize".to_string())
        })?;
    if planes.y_plane.len() < y_required {
        return Err(MediaError::Unavailable(format!(
            "source Y plane length {} is smaller than required {y_required} bytes",
            planes.y_plane.len()
        )));
    }
    let uv_required = planes
        .uv_stride
        .checked_mul((expected_height / 2) as usize)
        .ok_or_else(|| {
            MediaError::Unavailable("source UV plane byte length overflowed usize".to_string())
        })?;
    if planes.uv_plane.len() < uv_required {
        return Err(MediaError::Unavailable(format!(
            "source UV plane length {} is smaller than required {uv_required} bytes",
            planes.uv_plane.len()
        )));
    }
    Ok(())
}

/// Validate `VACodedBufferSegment::status` and coded payload length before committing DPB
/// reference picture state (`prev_dpb`, `dpb_slot`, `poc`).
pub fn validate_coded_buffer_output(
    segment_status: u32,
    coded_len: usize,
) -> Result<(), MediaError> {
    if (segment_status & VA_CODED_BUF_STATUS_ERROR_MASK) != 0 {
        return Err(MediaError::FrameDropped(format!(
            "VA coded buffer reported error status {segment_status:#x}"
        )));
    }
    if coded_len == 0 {
        return Err(MediaError::FrameDropped(format!(
            "VA coded buffer returned empty bitstream (status={segment_status:#x})"
        )));
    }
    Ok(())
}

/// RAII guard guaranteeing `vaUnmapBuffer` and `vaDestroyImage` execute on every exit path
/// (including early returns and panics) after `vaDeriveImage`.
struct MappedVaImageGuard<'a> {
    api: &'a VaApi,
    dpy: VaDisplay,
    image: VaImage,
    mapped: *mut c_void,
}

impl<'a> MappedVaImageGuard<'a> {
    fn derive_and_map(
        api: &'a VaApi,
        dpy: VaDisplay,
        surface: VaSurfaceId,
    ) -> Result<Self, MediaError> {
        let mut image = VaImage::default();
        // SAFETY: `surface` is a live VA surface owned by `dpy`.
        let rc = unsafe { (api.va_derive_image)(dpy, surface, &mut image) };
        if rc != VA_STATUS_SUCCESS {
            return Err(MediaError::Unavailable(format!(
                "vaDeriveImage failed: {}",
                api.err_text(rc)
            )));
        }
        let mut guard = Self {
            api,
            dpy,
            image,
            mapped: ptr::null_mut(),
        };
        let mut mapped: *mut c_void = ptr::null_mut();
        // SAFETY: `guard.image.buf` is a valid buffer handle returned by `vaDeriveImage`.
        let map_rc = unsafe { (api.va_map_buffer)(dpy, guard.image.buf, &mut mapped) };
        if map_rc != VA_STATUS_SUCCESS || mapped.is_null() {
            return Err(MediaError::Unavailable(format!(
                "vaMapBuffer(derived image) failed: {}",
                api.err_text(map_rc)
            )));
        }
        guard.mapped = mapped;
        Ok(guard)
    }
}

impl Drop for MappedVaImageGuard<'_> {
    fn drop(&mut self) {
        // SAFETY: Unmap strictly before destroying the derived image while `dpy` remains alive.
        unsafe {
            if !self.mapped.is_null() {
                let _ = (self.api.va_unmap_buffer)(self.dpy, self.image.buf);
                self.mapped = ptr::null_mut();
            }
            if self.image.image_id != VA_INVALID_ID {
                let _ = (self.api.va_destroy_image)(self.dpy, self.image.image_id);
            }
        }
    }
}

/// RAII guard guaranteeing `vaUnmapBuffer` executes on every exit path after `vaMapBuffer`.
struct MappedVaBufferGuard<'a> {
    api: &'a VaApi,
    dpy: VaDisplay,
    buf_id: VaBufferId,
    mapped: *mut c_void,
}

impl<'a> MappedVaBufferGuard<'a> {
    fn map(api: &'a VaApi, dpy: VaDisplay, buf_id: VaBufferId) -> Result<Self, MediaError> {
        let mut mapped: *mut c_void = ptr::null_mut();
        // SAFETY: `buf_id` is a live VA buffer belonging to `dpy`.
        let map_rc = unsafe { (api.va_map_buffer)(dpy, buf_id, &mut mapped) };
        if map_rc != VA_STATUS_SUCCESS || mapped.is_null() {
            return Err(MediaError::Unavailable(format!(
                "vaMapBuffer(coded_buf) failed: {}",
                api.err_text(map_rc)
            )));
        }
        Ok(Self {
            api,
            dpy,
            buf_id,
            mapped,
        })
    }
}

impl Drop for MappedVaBufferGuard<'_> {
    fn drop(&mut self) {
        if !self.mapped.is_null() {
            // SAFETY: `self.buf_id` was mapped by `Self::map` and `dpy` remains alive.
            unsafe {
                let _ = (self.api.va_unmap_buffer)(self.dpy, self.buf_id);
            }
            self.mapped = ptr::null_mut();
        }
    }
}

/// Output of one hardware-encoded frame from [`DirectVaHevcEncoder`].
#[derive(Clone, Debug)]
pub struct DirectVaEncodedFrame {
    /// Raw hardware-encoded bytes copied directly out of `VAEncCodedBufferType`.
    pub coded_bytes: Vec<u8>,
    /// Standalone Annex-B access unit (prepends VPS/SPS/PPS on IDR / RIR-start if the driver did
    /// not include parameter-set NALs in `coded_bytes`, and inserts any Recovery Point SEI NAL
    /// immediately before the first VCL slice NAL).
    pub annex_b: Vec<u8>,
    /// Whether the hardware driver emitted VPS/SPS/PPS NALs inside `coded_bytes`.
    pub driver_emitted_param_sets: bool,
    pub segment_status: u32,
    pub is_idr: bool,
    pub poc: i32,
    pub encode_us: u64,
    pub rir: Option<VaEncMiscParameterRir>,
    pub recovery_poc_cnt: Option<i32>,
}

/// Minimal direct `libva.so.2` HEVC Main (8-bit NV12) encoder harness for real hardware
/// `VAEncMiscParameterBufferRir` submission and benchmarking on AMD VCN 4.0 / VA-API hosts.
pub struct DirectVaHevcEncoder {
    guard: VaDisplayGuard,
    cfg_id: VaConfigId,
    ctx_id: VaContextId,
    input_surface: VaSurfaceId,
    dpb_surfaces: [VaSurfaceId; 2],
    coded_buf: VaBufferId,
    width: u32,
    height: u32,
    aligned_w: u32,
    aligned_h: u32,
    pixel_format: PixelFormat,
    fps: u32,
    bitrate_bps: u32,
    level_idc: u8,
    param_sets: HevcAnnexBParamSets,
    packed_headers_requested: u32,
    packed_headers_supported: u32,
    seq_sent: bool,
    poc: i32,
    dpb_slot: usize,
    prev_dpb: Option<VaPictureHevc>,
}

fn find_first_vcl_start_offset(data: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    while i + 4 < data.len() {
        let (start_off, nal_off) = if data[i] == 0
            && data[i + 1] == 0
            && data[i + 2] == 0
            && data.get(i + 3) == Some(&1)
        {
            (i, i + 4)
        } else if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
            (i, i + 3)
        } else {
            i += 1;
            continue;
        };
        if let Some(&hdr0) = data.get(nal_off) {
            let nal_type = (hdr0 >> 1) & 0x3f;
            if nal_type < 32 {
                return Some(start_off);
            }
        }
        i = nal_off + 1;
    }
    None
}

fn annex_b_contains_nal_type(data: &[u8], target: u8) -> bool {
    let mut i = 0usize;
    while i + 4 < data.len() {
        if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
            let nal_type = (data[i + 3] >> 1) & 0x3f;
            if nal_type == target {
                return true;
            }
            i += 4;
        } else {
            i += 1;
        }
    }
    false
}

impl DirectVaHevcEncoder {
    /// Open a direct `libva` HEVC Main (8-bit NV12, `L0 = 1`, no B-frames) encoder session on
    /// `render_node`.
    pub fn new_hevc_main_nv12(
        render_node: &Path,
        width: u32,
        height: u32,
        fps: u32,
        bitrate_bps: u32,
        request_packed_headers: u32,
    ) -> Result<Self, MediaError> {
        if width == 0 || height == 0 || !width.is_multiple_of(2) || !height.is_multiple_of(2) {
            return Err(MediaError::InvalidDimensions { width, height });
        }
        let guard = VaDisplayGuard::open(render_node)?;
        let api = guard.api;
        let dpy = guard.dpy;

        let mut query = [VaConfigAttrib {
            attrib_type: VA_CONFIG_ATTRIB_ENC_PACKED_HEADERS,
            value: 0,
        }];
        // SAFETY: `dpy` is initialized and `query` has length 1.
        let q_rc = unsafe {
            (api.va_get_config_attributes)(
                dpy,
                VA_PROFILE_HEVC_MAIN,
                VA_ENTRYPOINT_ENC_SLICE,
                query.as_mut_ptr(),
                1,
            )
        };
        if q_rc != VA_STATUS_SUCCESS {
            return Err(MediaError::Unavailable(format!(
                "vaGetConfigAttributes(EncPackedHeaders) failed: {}",
                api.err_text(q_rc)
            )));
        }
        let packed_headers_supported = supported_attr(query[0].value);
        let packed_headers_requested = request_packed_headers & packed_headers_supported;

        let mut cfg_attribs = vec![
            VaConfigAttrib {
                attrib_type: VA_CONFIG_ATTRIB_RT_FORMAT,
                value: VA_RT_FORMAT_YUV420,
            },
            VaConfigAttrib {
                attrib_type: VA_CONFIG_ATTRIB_RATE_CONTROL,
                value: VA_RC_VBR,
            },
        ];
        if request_packed_headers != 0 {
            cfg_attribs.push(VaConfigAttrib {
                attrib_type: VA_CONFIG_ATTRIB_ENC_PACKED_HEADERS,
                value: packed_headers_requested,
            });
        }
        let mut cfg_id: VaConfigId = 0;
        // SAFETY: `dpy` is live and `cfg_attribs` / `cfg_id` are valid.
        let rc = unsafe {
            (api.va_create_config)(
                dpy,
                VA_PROFILE_HEVC_MAIN,
                VA_ENTRYPOINT_ENC_SLICE,
                cfg_attribs.as_mut_ptr(),
                cfg_attribs.len() as c_int,
                &mut cfg_id,
            )
        };
        if rc != VA_STATUS_SUCCESS {
            return Err(MediaError::Unavailable(format!(
                "vaCreateConfig(HEVCMain, packed={packed_headers_requested:#x}) failed: {}",
                api.err_text(rc)
            )));
        }

        let aligned_w = width.next_multiple_of(HEVC_VCN_CTB_SIZE_PX);
        let aligned_h = height.next_multiple_of(16);
        let mut surf_attribs = [
            VaSurfaceAttrib::integer(VA_SURFACE_ATTRIB_PIXEL_FORMAT, VA_FOURCC_NV12 as i32),
            VaSurfaceAttrib::integer(VA_SURFACE_ATTRIB_MEM_TYPE, VA_SURFACE_ATTRIB_MEM_TYPE_VA),
        ];
        let mut surfaces = [VA_INVALID_SURFACE; 3];
        // SAFETY: Allocates 1 input NV12 surface + 2 DPB recon surfaces sized to `aligned_w x aligned_h`.
        let surf_rc = unsafe {
            (api.va_create_surfaces)(
                dpy,
                VA_RT_FORMAT_YUV420,
                aligned_w,
                aligned_h,
                surfaces.as_mut_ptr(),
                3,
                surf_attribs.as_mut_ptr(),
                surf_attribs.len() as c_uint,
            )
        };
        if surf_rc != VA_STATUS_SUCCESS {
            // SAFETY: Tear down `cfg_id` on error.
            unsafe {
                let _ = (api.va_destroy_config)(dpy, cfg_id);
            }
            return Err(MediaError::Unavailable(format!(
                "vaCreateSurfaces(NV12, {aligned_w}x{aligned_h}) failed: {}",
                api.err_text(surf_rc)
            )));
        }

        let mut ctx_id: VaContextId = 0;
        // SAFETY: `cfg_id` and `surfaces` are live on `dpy`.
        let ctx_rc = unsafe {
            (api.va_create_context)(
                dpy,
                cfg_id,
                aligned_w as c_int,
                aligned_h as c_int,
                VA_PROGRESSIVE,
                surfaces.as_mut_ptr(),
                3,
                &mut ctx_id,
            )
        };
        if ctx_rc != VA_STATUS_SUCCESS {
            // SAFETY: Tear down surfaces and config on error.
            unsafe {
                let _ = (api.va_destroy_surfaces)(dpy, surfaces.as_mut_ptr(), 3);
                let _ = (api.va_destroy_config)(dpy, cfg_id);
            }
            return Err(MediaError::Unavailable(format!(
                "vaCreateContext({aligned_w}x{aligned_h}) failed: {}",
                api.err_text(ctx_rc)
            )));
        }

        let mut coded_buf: VaBufferId = VA_INVALID_ID;
        let coded_size: c_uint = 2 * 1024 * 1024;
        // SAFETY: Allocates a 2 MiB output coded bitstream buffer owned by `ctx_id`.
        let cb_rc = unsafe {
            (api.va_create_buffer)(
                dpy,
                ctx_id,
                VA_ENC_CODED_BUFFER_TYPE,
                coded_size,
                1,
                ptr::null_mut(),
                &mut coded_buf,
            )
        };
        if cb_rc != VA_STATUS_SUCCESS {
            // SAFETY: Tear down context, surfaces, and config on error.
            unsafe {
                let _ = (api.va_destroy_context)(dpy, ctx_id);
                let _ = (api.va_destroy_surfaces)(dpy, surfaces.as_mut_ptr(), 3);
                let _ = (api.va_destroy_config)(dpy, cfg_id);
            }
            return Err(MediaError::Unavailable(format!(
                "vaCreateBuffer(VAEncCodedBufferType) failed: {}",
                api.err_text(cb_rc)
            )));
        }

        let level_idc = if width * height > 1920 * 1088 {
            150
        } else {
            123
        };
        let param_sets = build_hevc_param_sets(width, height, fps, 1, level_idc);

        Ok(Self {
            guard,
            cfg_id,
            ctx_id,
            input_surface: surfaces[0],
            dpb_surfaces: [surfaces[1], surfaces[2]],
            coded_buf,
            width,
            height,
            aligned_w,
            aligned_h,
            pixel_format: PixelFormat::Nv12,
            fps: fps.max(1),
            bitrate_bps: bitrate_bps.max(500_000),
            level_idc,
            param_sets,
            packed_headers_requested,
            packed_headers_supported,
            seq_sent: false,
            poc: 0,
            dpb_slot: 0,
            prev_dpb: None,
        })
    }

    #[must_use]
    pub const fn packed_headers_supported(&self) -> u32 {
        self.packed_headers_supported
    }

    #[must_use]
    pub const fn packed_headers_requested(&self) -> u32 {
        self.packed_headers_requested
    }

    #[must_use]
    pub const fn poc(&self) -> i32 {
        self.poc
    }

    #[must_use]
    pub const fn has_prev_ref(&self) -> bool {
        self.prev_dpb.is_some()
    }

    fn upload_nv12(&self, planes: Nv12PlanesRef<'_>) -> Result<(), MediaError> {
        validate_va_input_planes(planes, self.width, self.height, self.pixel_format)?;
        let guard =
            MappedVaImageGuard::derive_and_map(self.guard.api, self.guard.dpy, self.input_surface)?;

        let w = self.width as usize;
        let h = self.height as usize;
        let ah = self.aligned_h as usize;
        let y_off = guard.image.offsets[0] as usize;
        let y_pitch = guard.image.pitches[0] as usize;
        let uv_off = guard.image.offsets[1] as usize;
        let uv_pitch = guard.image.pitches[1] as usize;
        let total_size = guard.image.data_size as usize;

        if y_pitch < w || uv_pitch < w {
            return Err(MediaError::Unavailable(format!(
                "derived NV12 image pitches too small for width {w} (y_pitch={y_pitch}, uv_pitch={uv_pitch})"
            )));
        }
        let y_end = y_pitch
            .checked_mul(ah)
            .and_then(|n| y_off.checked_add(n))
            .ok_or_else(|| {
                MediaError::Unavailable("derived NV12 Y plane bounds overflowed".to_string())
            })?;
        let uv_end = uv_pitch
            .checked_mul(ah / 2)
            .and_then(|n| uv_off.checked_add(n))
            .ok_or_else(|| {
                MediaError::Unavailable("derived NV12 UV plane bounds overflowed".to_string())
            })?;
        if y_end > total_size || uv_end > total_size {
            return Err(MediaError::Unavailable(format!(
                "derived NV12 image too small (data_size={total_size}, y_end={y_end}, uv_end={uv_end})"
            )));
        }

        // SAFETY: `guard.mapped` points to `total_size` writable bytes backed by `guard.image.buf`,
        // both plane regions were bounds-checked against `total_size`, and `guard` unmaps + destroys
        // the derived image unconditionally on return or panic.
        unsafe {
            let dst = std::slice::from_raw_parts_mut(guard.mapped.cast::<u8>(), total_size);
            for row in 0..h {
                let src_row = &planes.y_plane[row * planes.y_stride..row * planes.y_stride + w];
                let dst_row = &mut dst[y_off + row * y_pitch..y_off + row * y_pitch + w];
                dst_row.copy_from_slice(src_row);
            }
            for row in h..ah {
                let src_row =
                    &planes.y_plane[(h - 1) * planes.y_stride..(h - 1) * planes.y_stride + w];
                let dst_row = &mut dst[y_off + row * y_pitch..y_off + row * y_pitch + w];
                dst_row.copy_from_slice(src_row);
            }
            let uv_h = h / 2;
            let uv_ah = ah / 2;
            for row in 0..uv_h {
                let src_row = &planes.uv_plane[row * planes.uv_stride..row * planes.uv_stride + w];
                let dst_row = &mut dst[uv_off + row * uv_pitch..uv_off + row * uv_pitch + w];
                dst_row.copy_from_slice(src_row);
            }
            for row in uv_h..uv_ah {
                let src_row = &planes.uv_plane
                    [(uv_h - 1) * planes.uv_stride..(uv_h - 1) * planes.uv_stride + w];
                let dst_row = &mut dst[uv_off + row * uv_pitch..uv_off + row * uv_pitch + w];
                dst_row.copy_from_slice(src_row);
            }
        }
        Ok(())
    }

    fn create_buf<T>(&self, buf_type: c_int, data: &mut T) -> Result<VaBufferId, MediaError> {
        let mut id: VaBufferId = VA_INVALID_ID;
        // SAFETY: `data` points to an initialized `#[repr(C)]` struct matching `buf_type`;
        // `vaCreateBuffer` copies its bytes into driver memory before returning.
        let rc = unsafe {
            (self.guard.api.va_create_buffer)(
                self.guard.dpy,
                self.ctx_id,
                buf_type,
                size_of::<T>() as c_uint,
                1,
                ptr::from_mut(data).cast::<c_void>(),
                &mut id,
            )
        };
        if rc != VA_STATUS_SUCCESS {
            return Err(MediaError::Unavailable(format!(
                "vaCreateBuffer(type={buf_type}) failed: {}",
                self.guard.api.err_text(rc)
            )));
        }
        Ok(id)
    }

    fn create_raw_buf(&self, buf_type: c_int, data: &mut [u8]) -> Result<VaBufferId, MediaError> {
        let mut id: VaBufferId = VA_INVALID_ID;
        // SAFETY: `data` is a live mutable byte slice matching `buf_type`.
        let rc = unsafe {
            (self.guard.api.va_create_buffer)(
                self.guard.dpy,
                self.ctx_id,
                buf_type,
                data.len() as c_uint,
                1,
                data.as_mut_ptr().cast::<c_void>(),
                &mut id,
            )
        };
        if rc != VA_STATUS_SUCCESS {
            return Err(MediaError::Unavailable(format!(
                "vaCreateBuffer(raw type={buf_type}, len={}) failed: {}",
                data.len(),
                self.guard.api.err_text(rc)
            )));
        }
        Ok(id)
    }

    /// Encode one NV12 frame through hardware VA-API (`vaBeginPicture` -> `vaRenderPicture` ->
    /// `vaEndPicture` -> `vaSyncSurface` -> `vaMapBuffer(coded_buf)`).
    pub fn encode_frame(
        &mut self,
        planes: Nv12PlanesRef<'_>,
        force_idr: bool,
        rir: Option<VaEncMiscParameterRir>,
    ) -> Result<DirectVaEncodedFrame, MediaError> {
        self.encode_frame_with_recovery_poc(planes, force_idr, rir, None)
    }

    /// Encode one NV12 frame, optionally inserting an ITU-T H.265 Recovery Point SEI NAL
    /// (`recovery_poc_cnt`, `exact_match_flag = 0`, `broken_link_flag = 0`) into `annex_b`
    /// immediately before the first VCL slice NAL (typically `wave_frames - 1` on wave start).
    pub fn encode_frame_with_recovery_poc(
        &mut self,
        planes: Nv12PlanesRef<'_>,
        force_idr: bool,
        rir: Option<VaEncMiscParameterRir>,
        recovery_poc_cnt: Option<i32>,
    ) -> Result<DirectVaEncodedFrame, MediaError> {
        let is_idr = force_idr || self.prev_dpb.is_none();
        self.upload_nv12(planes)?;

        let cur_poc = if is_idr { 0 } else { self.poc };
        let curr_dpb_surf = self.dpb_surfaces[self.dpb_slot];
        let curr_pic = VaPictureHevc {
            picture_id: curr_dpb_surf,
            pic_order_cnt: cur_poc,
            flags: 0,
            va_reserved: [0; VA_PADDING_LOW],
        };

        let mut created_bufs: Vec<VaBufferId> = Vec::with_capacity(12);
        let result = (|| -> Result<DirectVaEncodedFrame, MediaError> {
            let api = self.guard.api;
            let dpy = self.guard.dpy;

            if !self.seq_sent || is_idr {
                let mut seq = VaEncSequenceParameterBufferHevc {
                    general_profile_idc: 1, // Main
                    general_level_idc: self.level_idc,
                    general_tier_flag: 0,
                    _pad0: 0,
                    intra_period: 1024,
                    intra_idr_period: 1024,
                    ip_period: 1,
                    bits_per_second: self.bitrate_bps,
                    pic_width_in_luma_samples: self.aligned_w as u16,
                    pic_height_in_luma_samples: self.aligned_h as u16,
                    // chroma_format_idc=1, strong_intra_smoothing=1, low_delay_seq=1.
                    seq_fields: 1 | (1 << 10) | (1 << 16),
                    log2_min_luma_coding_block_size_minus3: 0,
                    log2_diff_max_min_luma_coding_block_size: 3,
                    log2_min_transform_block_size_minus2: 0,
                    log2_diff_max_min_transform_block_size: 3,
                    max_transform_hierarchy_depth_inter: 2,
                    max_transform_hierarchy_depth_intra: 2,
                    vui_parameters_present_flag: 1,
                    // vui_timing_info_present_flag = bit 3.
                    vui_fields: 1 << 3,
                    vui_num_units_in_tick: 1,
                    vui_time_scale: self.fps,
                    ..VaEncSequenceParameterBufferHevc::default()
                };
                created_bufs
                    .push(self.create_buf(VA_ENC_SEQUENCE_PARAMETER_BUFFER_TYPE, &mut seq)?);

                // Target VBR: target_percentage=90, window=500ms, min_qp=15, max_qp=48.
                let mut rc_buf = VaEncMiscParameterBufferRateControl {
                    misc_type: VA_ENC_MISC_PARAMETER_TYPE_RATE_CONTROL,
                    rc: VaEncMiscParameterRateControl {
                        bits_per_second: self.bitrate_bps,
                        target_percentage: 90,
                        window_size: 500,
                        initial_qp: 26,
                        min_qp: 15,
                        max_qp: 48,
                        rc_flags: if is_idr && !self.seq_sent { 1 } else { 0 },
                        ..VaEncMiscParameterRateControl::default()
                    },
                };
                created_bufs.push(self.create_buf(VA_ENC_MISC_PARAMETER_BUFFER_TYPE, &mut rc_buf)?);

                let mut fr_buf = VaEncMiscParameterBufferFrameRate {
                    misc_type: VA_ENC_MISC_PARAMETER_TYPE_FRAME_RATE,
                    fr: VaEncMiscParameterFrameRate {
                        framerate: self.fps & 0xffff,
                        framerate_flags: 0,
                        va_reserved: [0; VA_PADDING_LOW],
                    },
                };
                created_bufs.push(self.create_buf(VA_ENC_MISC_PARAMETER_BUFFER_TYPE, &mut fr_buf)?);

                // 0.5 s CPB HRD buffer (matches vah265enc floor).
                let cpb_bits = self.bitrate_bps / 2;
                let mut hrd_buf = VaEncMiscParameterBufferHrd {
                    misc_type: VA_ENC_MISC_PARAMETER_TYPE_HRD,
                    hrd: VaEncMiscParameterHrd {
                        initial_buffer_fullness: cpb_bits / 2,
                        buffer_size: cpb_bits,
                        va_reserved: [0; VA_PADDING_LOW],
                    },
                };
                created_bufs
                    .push(self.create_buf(VA_ENC_MISC_PARAMETER_BUFFER_TYPE, &mut hrd_buf)?);
            }

            let emit_ps = is_idr || rir.is_some_and(|r| r.intra_insertion_location == 0);
            if (self.packed_headers_requested & VA_ENC_PACKED_HEADER_SEQUENCE) != 0 && emit_ps {
                let mut vps_sps =
                    Vec::with_capacity(self.param_sets.vps.len() + self.param_sets.sps.len());
                vps_sps.extend_from_slice(&self.param_sets.vps);
                vps_sps.extend_from_slice(&self.param_sets.sps);
                let mut hdr_param = VaEncPackedHeaderParameterBuffer {
                    header_type: VA_ENC_PACKED_HEADER_TYPE_SEQUENCE,
                    bit_length: (vps_sps.len() * 8) as u32,
                    has_emulation_bytes: 1,
                    _pad: [0; 3],
                    va_reserved: [0; VA_PADDING_LOW],
                };
                created_bufs.push(
                    self.create_buf(VA_ENC_PACKED_HEADER_PARAMETER_BUFFER_TYPE, &mut hdr_param)?,
                );
                created_bufs.push(
                    self.create_raw_buf(VA_ENC_PACKED_HEADER_DATA_BUFFER_TYPE, &mut vps_sps)?,
                );
            }
            if (self.packed_headers_requested & VA_ENC_PACKED_HEADER_PICTURE) != 0 && emit_ps {
                let mut pps = self.param_sets.pps.clone();
                let mut hdr_param = VaEncPackedHeaderParameterBuffer {
                    header_type: VA_ENC_PACKED_HEADER_TYPE_PICTURE,
                    bit_length: (pps.len() * 8) as u32,
                    has_emulation_bytes: 1,
                    _pad: [0; 3],
                    va_reserved: [0; VA_PADDING_LOW],
                };
                created_bufs.push(
                    self.create_buf(VA_ENC_PACKED_HEADER_PARAMETER_BUFFER_TYPE, &mut hdr_param)?,
                );
                created_bufs
                    .push(self.create_raw_buf(VA_ENC_PACKED_HEADER_DATA_BUFFER_TYPE, &mut pps)?);
            }
            if (self.packed_headers_requested & VA_ENC_PACKED_HEADER_SLICE) != 0 {
                let (mut slice_hdr, bit_length) = build_hevc_slice_header(is_idr, cur_poc);
                let mut hdr_param = VaEncPackedHeaderParameterBuffer {
                    header_type: VA_ENC_PACKED_HEADER_TYPE_SLICE,
                    bit_length,
                    has_emulation_bytes: 1,
                    _pad: [0; 3],
                    va_reserved: [0; VA_PADDING_LOW],
                };
                created_bufs.push(
                    self.create_buf(VA_ENC_PACKED_HEADER_PARAMETER_BUFFER_TYPE, &mut hdr_param)?,
                );
                created_bufs.push(
                    self.create_raw_buf(VA_ENC_PACKED_HEADER_DATA_BUFFER_TYPE, &mut slice_hdr)?,
                );
            }

            let mut pic = VaEncPictureParameterBufferHevc {
                decoded_curr_pic: curr_pic,
                coded_buf: self.coded_buf,
                pic_init_qp: 26,
                num_ref_idx_l0_default_active_minus1: 0,
                num_ref_idx_l1_default_active_minus1: 0,
                nal_unit_type: if is_idr {
                    HEVC_NAL_IDR_W_RADL
                } else {
                    HEVC_NAL_TRAIL_R
                },
                // bit 0: idr_pic_flag, bits 1..=3: coding_type (1=I, 2=P), bit 4: reference_pic_flag,
                // bit 7: constrained_intra_pred_flag,
                // bit 16: pps_loop_filter_across_slices_enabled_flag.
                pic_fields: if is_idr {
                    1 | (1 << 1) | (1 << 4) | (1 << 7) | (1 << 16)
                } else {
                    (2 << 1) | (1 << 4) | (1 << 7) | (1 << 16)
                },
                ..VaEncPictureParameterBufferHevc::default()
            };
            if !is_idr && let Some(prev) = self.prev_dpb {
                pic.reference_frames[0] = VaPictureHevc {
                    flags: VA_PICTURE_HEVC_RPS_ST_CURR_BEFORE,
                    ..prev
                };
            }
            created_bufs.push(self.create_buf(VA_ENC_PICTURE_PARAMETER_BUFFER_TYPE, &mut pic)?);

            let ctu_w = self.aligned_w.div_ceil(HEVC_VCN_CTB_SIZE_PX);
            let ctu_h = self.aligned_h.div_ceil(HEVC_VCN_CTB_SIZE_PX);
            let mut slice = VaEncSliceParameterBufferHevc {
                slice_segment_address: 0,
                num_ctu_in_slice: ctu_w * ctu_h,
                slice_type: if is_idr {
                    HEVC_SLICE_TYPE_I
                } else {
                    HEVC_SLICE_TYPE_P
                },
                max_num_merge_cand: 5,
                // bit 0: last_slice_of_pic_flag, bit 12: slice_loop_filter_across_slices_enabled_flag,
                // bit 13: collocated_from_l0_flag.
                slice_fields: 1 | (1 << 12) | (1 << 13),
                ..VaEncSliceParameterBufferHevc::default()
            };
            if !is_idr && let Some(prev) = self.prev_dpb {
                slice.ref_pic_list0[0] = VaPictureHevc {
                    flags: VA_PICTURE_HEVC_RPS_ST_CURR_BEFORE,
                    ..prev
                };
            }
            created_bufs.push(self.create_buf(VA_ENC_SLICE_PARAMETER_BUFFER_TYPE, &mut slice)?);

            if let Some(rir_param) = rir {
                let mut rir_buf = rir_param.into_misc_buffer();
                created_bufs
                    .push(self.create_buf(VA_ENC_MISC_PARAMETER_BUFFER_TYPE, &mut rir_buf)?);
            }

            let t0 = Instant::now();
            // SAFETY: Submits picture encoding on the input surface with all prepared parameter buffers.
            let begin_rc = unsafe { (api.va_begin_picture)(dpy, self.ctx_id, self.input_surface) };
            if begin_rc != VA_STATUS_SUCCESS {
                return Err(MediaError::Unavailable(format!(
                    "vaBeginPicture failed: {}",
                    api.err_text(begin_rc)
                )));
            }
            // SAFETY: All buffer handles in `created_bufs` belong to `self.ctx_id`.
            let render_rc = unsafe {
                (api.va_render_picture)(
                    dpy,
                    self.ctx_id,
                    created_bufs.as_mut_ptr(),
                    created_bufs.len() as c_int,
                )
            };
            // SAFETY: Always pair a successful `vaBeginPicture` with `vaEndPicture`.
            let end_rc = unsafe { (api.va_end_picture)(dpy, self.ctx_id) };
            if render_rc != VA_STATUS_SUCCESS {
                return Err(MediaError::Unavailable(format!(
                    "vaRenderPicture failed: {}",
                    api.err_text(render_rc)
                )));
            }
            if end_rc != VA_STATUS_SUCCESS {
                return Err(MediaError::Unavailable(format!(
                    "vaEndPicture failed: {}",
                    api.err_text(end_rc)
                )));
            }
            // SAFETY: Wait for hardware encode completion on `self.input_surface`.
            let sync_rc = unsafe { (api.va_sync_surface)(dpy, self.input_surface) };
            if sync_rc != VA_STATUS_SUCCESS {
                return Err(MediaError::Unavailable(format!(
                    "vaSyncSurface failed: {}",
                    api.err_text(sync_rc)
                )));
            }
            let encode_us = t0.elapsed().as_micros() as u64;

            let mapped_coded = MappedVaBufferGuard::map(api, dpy, self.coded_buf)?;

            let mut coded_bytes = Vec::new();
            let mut segment_status = 0u32;
            // SAFETY: Driver returns a NULL-terminated linked list of `VACodedBufferSegment`.
            unsafe {
                let mut cur = mapped_coded.mapped.cast::<VaCodedBufferSegment>();
                while !cur.is_null() {
                    let seg = &*cur;
                    segment_status |= seg.status;
                    if !seg.buf.is_null() && seg.size > 0 {
                        let start = seg.bit_offset as usize / 8;
                        let slice = std::slice::from_raw_parts(
                            seg.buf.cast::<u8>().add(start),
                            seg.size as usize,
                        );
                        coded_bytes.extend_from_slice(slice);
                    }
                    cur = seg.next;
                }
            }
            drop(mapped_coded);

            // Reject error statuses or empty coded buffers BEFORE advancing reference state.
            validate_coded_buffer_output(segment_status, coded_bytes.len())?;

            let driver_emitted_param_sets = annex_b_contains_nal_type(&coded_bytes, 32)
                && annex_b_contains_nal_type(&coded_bytes, 33)
                && annex_b_contains_nal_type(&coded_bytes, 34);
            let sei_nal = recovery_poc_cnt.map(build_hevc_recovery_point_sei);
            let mut annex_b = Vec::with_capacity(
                coded_bytes.len()
                    + self.param_sets.vps.len()
                    + self.param_sets.sps.len()
                    + self.param_sets.pps.len()
                    + sei_nal.as_ref().map_or(0, Vec::len),
            );
            if !driver_emitted_param_sets
                && (is_idr || rir.is_some_and(|r| r.intra_insertion_location == 0))
            {
                annex_b.extend_from_slice(&self.param_sets.vps);
                annex_b.extend_from_slice(&self.param_sets.sps);
                annex_b.extend_from_slice(&self.param_sets.pps);
            }
            if let Some(sei) = &sei_nal {
                if let Some(vcl_off) = find_first_vcl_start_offset(&coded_bytes) {
                    annex_b.extend_from_slice(&coded_bytes[..vcl_off]);
                    annex_b.extend_from_slice(sei);
                    annex_b.extend_from_slice(&coded_bytes[vcl_off..]);
                } else {
                    annex_b.extend_from_slice(sei);
                    annex_b.extend_from_slice(&coded_bytes);
                }
            } else {
                annex_b.extend_from_slice(&coded_bytes);
            }

            Ok(DirectVaEncodedFrame {
                coded_bytes,
                annex_b,
                driver_emitted_param_sets,
                segment_status,
                is_idr,
                poc: cur_poc,
                encode_us,
                rir,
                recovery_poc_cnt,
            })
        })();

        // SAFETY: Destroy all per-frame parameter buffers created during this encode call.
        unsafe {
            for id in created_bufs {
                let _ = (self.guard.api.va_destroy_buffer)(self.guard.dpy, id);
            }
        }

        if result.is_ok() {
            self.seq_sent = true;
            self.prev_dpb = Some(curr_pic);
            self.dpb_slot = (self.dpb_slot + 1) % self.dpb_surfaces.len();
            self.poc = (cur_poc + 1) & 0xff;
        }
        result
    }
}

impl Drop for DirectVaHevcEncoder {
    fn drop(&mut self) {
        let mut all_surfs = [
            self.input_surface,
            self.dpb_surfaces[0],
            self.dpb_surfaces[1],
        ];
        // SAFETY: Destroy buffer, context, surfaces, and config in reverse creation order while
        // `self.guard` keeps the `VADisplay` alive.
        unsafe {
            let _ = (self.guard.api.va_destroy_buffer)(self.guard.dpy, self.coded_buf);
            let _ = (self.guard.api.va_destroy_context)(self.guard.dpy, self.ctx_id);
            let _ = (self.guard.api.va_destroy_surfaces)(self.guard.dpy, all_surfs.as_mut_ptr(), 3);
            let _ = (self.guard.api.va_destroy_config)(self.guard.dpy, self.cfg_id);
        }
    }
}

/// Direction of a rolling intra-refresh wave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GdrRefreshMode {
    RollingColumn,
    RollingRow,
}

/// Pure-Rust rolling intra-refresh (GDR) wave state machine.
///
/// Uses exact proportional floor partitioning (`start(k) = (k * grid_dim) / wave_frames`,
/// `end(k) = ((k + 1) * grid_dim) / wave_frames`) with `effective_wave_frames` clamped to
/// `1..=grid_dim`, guaranteeing every step refreshes at least 1 unit and 100% of columns/rows
/// are covered in **exactly** `effective_wave_frames` frames with zero gaps and zero overlaps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GdrWaveSchedule {
    mode: GdrRefreshMode,
    grid_dim: u16,
    block_size_px: u32,
    effective_wave_frames: u32,
    qp_delta: u8,
    cursor_blocks: u16,
    frames_emitted: u32,
    active: bool,
}

impl GdrWaveSchedule {
    /// Build a schedule using `va.h`'s 16 px macroblock-unit convention.
    pub fn new(
        width: u32,
        height: u32,
        mode: GdrRefreshMode,
        wave_frames: u32,
        qp_delta: u8,
    ) -> Result<Self, MediaError> {
        Self::new_with_block_size(
            width,
            height,
            mode,
            wave_frames,
            qp_delta,
            DEFAULT_RIR_BLOCK_SIZE_PX,
        )
    }

    /// Build a schedule with an explicit refresh block size in luma pixels (e.g. 16, 32, or 64).
    /// Pass [`HEVC_VCN_CTB_SIZE_PX`] (`64`) when targeting Mesa `radeonsi` VCN 4.0 HEVC hardware.
    pub fn new_with_block_size(
        width: u32,
        height: u32,
        mode: GdrRefreshMode,
        wave_frames: u32,
        qp_delta: u8,
        block_size_px: u32,
    ) -> Result<Self, MediaError> {
        if width == 0 || height == 0 {
            return Err(MediaError::InvalidDimensions { width, height });
        }
        if block_size_px == 0 {
            return Err(MediaError::Unavailable(
                "GDR block_size_px must be non-zero".into(),
            ));
        }
        if wave_frames == 0 {
            return Err(MediaError::Unavailable(
                "GDR wave_frames must be non-zero".into(),
            ));
        }
        let dim_px = match mode {
            GdrRefreshMode::RollingColumn => width,
            GdrRefreshMode::RollingRow => height,
        };
        let grid_dim_u32 = dim_px.div_ceil(block_size_px);
        let grid_dim = u16::try_from(grid_dim_u32).map_err(|_| {
            MediaError::Unavailable(format!(
                "GDR grid dimension {grid_dim_u32} exceeds VAEncMiscParameterRIR u16 range"
            ))
        })?;
        let effective_wave_frames = wave_frames.clamp(1, grid_dim_u32);
        Ok(Self {
            mode,
            grid_dim,
            block_size_px,
            effective_wave_frames,
            qp_delta,
            cursor_blocks: 0,
            frames_emitted: 0,
            active: false,
        })
    }

    /// Start (or restart from block 0) a full rolling intra-refresh recovery wave.
    pub fn trigger_wave(&mut self) {
        self.cursor_blocks = 0;
        self.frames_emitted = 0;
        self.active = true;
    }

    /// Cancel any in-flight wave (e.g. if a full IDR keyframe was forced instead).
    pub fn cancel_wave(&mut self) {
        self.cursor_blocks = 0;
        self.frames_emitted = 0;
        self.active = false;
    }

    #[must_use]
    pub const fn mode(&self) -> GdrRefreshMode {
        self.mode
    }

    #[must_use]
    pub const fn grid_dim(&self) -> u16 {
        self.grid_dim
    }

    #[must_use]
    pub const fn block_size_px(&self) -> u32 {
        self.block_size_px
    }

    /// Maximum stripe width (in blocks) across the wave; individual frames emit either
    /// `floor(grid_dim / wave_frames)` or `ceil(grid_dim / wave_frames)`.
    #[must_use]
    pub const fn refresh_size(&self) -> u16 {
        self.grid_dim.div_ceil(self.effective_wave_frames as u16)
    }

    #[must_use]
    pub const fn wave_frames(&self) -> u32 {
        self.effective_wave_frames
    }

    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    #[must_use]
    pub const fn remaining_frames(&self) -> u32 {
        if !self.active {
            0
        } else {
            self.effective_wave_frames
                .saturating_sub(self.frames_emitted)
        }
    }

    #[must_use]
    pub fn progress_fraction(&self) -> f32 {
        if !self.active {
            0.0
        } else {
            f32::from(self.cursor_blocks) / f32::from(self.grid_dim)
        }
    }

    /// Wall-clock duration in milliseconds to refresh 100% of the frame at `fps`.
    #[must_use]
    pub fn heal_duration_ms(&self, fps: u32) -> f64 {
        f64::from(self.effective_wave_frames) * 1_000.0 / f64::from(fps.max(1))
    }

    /// Advance the state machine by one encoded frame, returning `None` when idle or the exact
    /// [`VaEncMiscParameterRir`] stripe for step `k` computed via
    /// `start(k) = (k * grid_dim) / wave_frames`, `end(k) = ((k + 1) * grid_dim) / wave_frames`.
    pub fn next_frame_param(&mut self) -> Option<VaEncMiscParameterRir> {
        if !self.active {
            return None;
        }
        let k = u64::from(self.frames_emitted);
        let grid = u64::from(self.grid_dim);
        let wf = u64::from(self.effective_wave_frames);
        let loc = ((k * grid) / wf) as u16;
        let end = (((k + 1) * grid) / wf) as u16;
        let size = end.saturating_sub(loc);

        self.cursor_blocks = end;
        self.frames_emitted = self.frames_emitted.saturating_add(1);
        if self.frames_emitted >= self.effective_wave_frames {
            self.active = false;
            self.cursor_blocks = 0;
            self.frames_emitted = 0;
        }
        Some(match self.mode {
            GdrRefreshMode::RollingColumn => {
                VaEncMiscParameterRir::rolling_column(loc, size, self.qp_delta)
            }
            GdrRefreshMode::RollingRow => {
                VaEncMiscParameterRir::rolling_row(loc, size, self.qp_delta)
            }
        })
    }

    /// Advance the state machine and wrap the stripe in a `VAEncMiscParameterBufferRIR` header.
    pub fn next_misc_buffer(&mut self) -> Option<VaEncMiscParameterBufferRir> {
        self.next_frame_param()
            .map(VaEncMiscParameterRir::into_misc_buffer)
    }
}

/// Analytical comparison between one monolithic IDR spike and an N-frame GDR wave, derived from
/// measured encoder IDR and steady-state P-frame sizes.
///
/// NOTE: Values produced by [`Self::from_measured`] are **analytical extrapolations**, not
/// hardware-encoded RIR frame measurements.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GdrCadenceEstimate {
    pub wave_frames: u32,
    pub heal_duration_ms: f64,
    pub idr_bytes: usize,
    pub mean_p_bytes: f64,
    pub idr_to_p_ratio: f64,
    pub amortized_delta_bytes_per_frame: f64,
    pub estimated_gdr_frame_bytes: f64,
    pub peak_frame_reduction_ratio: f64,
    pub idr_mtu_datagrams: usize,
    pub gdr_mtu_datagrams: usize,
}

impl GdrCadenceEstimate {
    /// Analytically estimate amortized per-frame wire size for spreading one IDR's extra intra
    /// cost over `schedule.wave_frames()` frames at `fps` using `mtu_payload_bytes` slices.
    #[must_use]
    pub fn from_measured(
        schedule: &GdrWaveSchedule,
        fps: u32,
        idr_bytes: usize,
        mean_p_bytes: f64,
        mtu_payload_bytes: usize,
    ) -> Self {
        let wave_frames = schedule.wave_frames().max(1);
        let idr_f = idr_bytes as f64;
        let extra = (idr_f - mean_p_bytes).max(0.0);
        let amortized_delta = extra / f64::from(wave_frames);
        let est_gdr_frame = mean_p_bytes + amortized_delta;
        let mtu = mtu_payload_bytes.max(1);
        Self {
            wave_frames,
            heal_duration_ms: schedule.heal_duration_ms(fps),
            idr_bytes,
            mean_p_bytes,
            idr_to_p_ratio: if mean_p_bytes > 0.0 {
                idr_f / mean_p_bytes
            } else {
                0.0
            },
            amortized_delta_bytes_per_frame: amortized_delta,
            estimated_gdr_frame_bytes: est_gdr_frame,
            peak_frame_reduction_ratio: if est_gdr_frame > 0.0 {
                idr_f / est_gdr_frame
            } else {
                0.0
            },
            idr_mtu_datagrams: idr_bytes.div_ceil(mtu),
            gdr_mtu_datagrams: (est_gdr_frame.ceil() as usize).div_ceil(mtu),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of, size_of};

    #[test]
    fn va_enc_abi_layouts_match_libva_2_23() {
        assert_eq!(size_of::<VaConfigAttrib>(), 8);
        assert_eq!(align_of::<VaConfigAttrib>(), 4);
        assert_eq!(size_of::<VaSurfaceAttrib>(), 24);
        assert_eq!(offset_of!(VaSurfaceAttrib, value), 8);
        assert_eq!(size_of::<VaImageFormat>(), 48);
        assert_eq!(size_of::<VaImage>(), 120);
        assert_eq!(offset_of!(VaImage, buf), 52);
        assert_eq!(offset_of!(VaImage, pitches), 68);
        assert_eq!(offset_of!(VaImage, offsets), 80);
        assert_eq!(size_of::<VaCodedBufferSegment>(), 48);
        assert_eq!(offset_of!(VaCodedBufferSegment, buf), 16);
        assert_eq!(offset_of!(VaCodedBufferSegment, next), 24);
        assert_eq!(size_of::<VaEncPackedHeaderParameterBuffer>(), 28);
        assert_eq!(size_of::<VaPictureHevc>(), 28);
        assert_eq!(size_of::<VaEncSequenceParameterBufferHevc>(), 116);
        assert_eq!(
            offset_of!(VaEncSequenceParameterBufferHevc, pic_width_in_luma_samples),
            20
        );
        assert_eq!(offset_of!(VaEncSequenceParameterBufferHevc, seq_fields), 24);
        assert_eq!(offset_of!(VaEncSequenceParameterBufferHevc, vui_fields), 56);
        assert_eq!(
            offset_of!(VaEncSequenceParameterBufferHevc, vui_time_scale),
            76
        );
        assert_eq!(
            offset_of!(VaEncSequenceParameterBufferHevc, va_reserved),
            88
        );
        assert_eq!(size_of::<VaEncPictureParameterBufferHevc>(), 576);
        assert_eq!(offset_of!(VaEncPictureParameterBufferHevc, coded_buf), 448);
        assert_eq!(
            offset_of!(VaEncPictureParameterBufferHevc, nal_unit_type),
            505
        );
        assert_eq!(offset_of!(VaEncPictureParameterBufferHevc, pic_fields), 508);
        assert_eq!(
            offset_of!(VaEncPictureParameterBufferHevc, va_reserved),
            516
        );
        assert_eq!(size_of::<VaEncSliceParameterBufferHevc>(), 1076);
        assert_eq!(offset_of!(VaEncSliceParameterBufferHevc, ref_pic_list0), 12);
        assert_eq!(
            offset_of!(VaEncSliceParameterBufferHevc, ref_pic_list1),
            432
        );
        assert_eq!(
            offset_of!(VaEncSliceParameterBufferHevc, max_num_merge_cand),
            1034
        );
        assert_eq!(
            offset_of!(VaEncSliceParameterBufferHevc, slice_fields),
            1040
        );
        assert_eq!(offset_of!(VaEncSliceParameterBufferHevc, va_reserved), 1052);
        assert_eq!(size_of::<VaEncMiscParameterRateControl>(), 60);
        assert_eq!(size_of::<VaEncMiscParameterBufferRateControl>(), 64);
        assert_eq!(offset_of!(VaEncMiscParameterRateControl, max_qp), 32);
        assert_eq!(size_of::<VaEncMiscParameterFrameRate>(), 24);
        assert_eq!(size_of::<VaEncMiscParameterBufferFrameRate>(), 28);
        assert_eq!(size_of::<VaEncMiscParameterHrd>(), 24);
        assert_eq!(size_of::<VaEncMiscParameterBufferHrd>(), 28);

        assert_eq!(size_of::<VaEncMiscParameterRir>(), 28);
        assert_eq!(align_of::<VaEncMiscParameterRir>(), 4);
        assert_eq!(offset_of!(VaEncMiscParameterRir, rir_flags), 0);
        assert_eq!(
            offset_of!(VaEncMiscParameterRir, intra_insertion_location),
            4
        );
        assert_eq!(offset_of!(VaEncMiscParameterRir, intra_insert_size), 6);
        assert_eq!(
            offset_of!(VaEncMiscParameterRir, qp_delta_for_inserted_intra),
            8
        );
        assert_eq!(offset_of!(VaEncMiscParameterRir, _pad), 9);
        assert_eq!(offset_of!(VaEncMiscParameterRir, va_reserved), 12);
        assert_eq!(size_of::<VaEncMiscParameterBufferRir>(), 32);
        assert_eq!(align_of::<VaEncMiscParameterBufferRir>(), 4);
        assert_eq!(offset_of!(VaEncMiscParameterBufferRir, misc_type), 0);
        assert_eq!(offset_of!(VaEncMiscParameterBufferRir, rir), 4);
    }

    #[test]
    fn rt_format_and_fourcc_match_hevc_profile() {
        assert_eq!(
            rt_format_for_profile(VA_PROFILE_HEVC_MAIN),
            VA_RT_FORMAT_YUV420
        );
        assert_eq!(
            rt_format_for_profile(VA_PROFILE_HEVC_MAIN10),
            VA_RT_FORMAT_YUV420_10
        );
        assert_eq!(VA_RT_FORMAT_YUV420_10, 0x0000_0100);
        assert_eq!(fourcc_for_profile(VA_PROFILE_HEVC_MAIN), VA_FOURCC_NV12);
        assert_eq!(fourcc_for_profile(VA_PROFILE_HEVC_MAIN10), VA_FOURCC_P010);
    }

    #[test]
    fn gdr_wave_schedule_1920px_fifty_frames_exact_partition() {
        let mut s = GdrWaveSchedule::new(1920, 1080, GdrRefreshMode::RollingColumn, 50, 0)
            .expect("1080p 50-frame column schedule");
        assert_eq!(s.grid_dim(), 120);
        assert_eq!(s.wave_frames(), 50);
        assert_eq!(s.refresh_size(), 3);

        s.trigger_wave();
        let mut covered = vec![0u32; 120];
        let mut sizes = Vec::new();
        let mut expected_start = 0u16;
        while let Some(p) = s.next_frame_param() {
            assert_eq!(p.rir_flags, VA_RIR_FLAG_ENABLE_COLUMN);
            assert_eq!(p.intra_insertion_location, expected_start);
            assert!(p.intra_insert_size >= 1, "empty stripe emitted");
            assert!(p.intra_insert_size == 2 || p.intra_insert_size == 3);
            let start = p.intra_insertion_location as usize;
            let end = start + p.intra_insert_size as usize;
            for slot in &mut covered[start..end] {
                *slot += 1;
            }
            expected_start = end as u16;
            sizes.push(p.intra_insert_size);
        }
        assert_eq!(sizes.len(), 50, "must complete in EXACTLY 50 steps");
        assert_eq!(sizes.iter().map(|&x| usize::from(x)).sum::<usize>(), 120);
        assert_eq!(sizes.iter().filter(|&&x| x == 2).count(), 30);
        assert_eq!(sizes.iter().filter(|&&x| x == 3).count(), 20);
        assert!(
            covered.iter().all(|&c| c == 1),
            "zero gaps and zero overlaps"
        );
        assert!(!s.is_active());
    }

    #[test]
    fn gdr_wave_schedule_1080p_ten_frame_column_and_row_cover_all_blocks() {
        let mut col = GdrWaveSchedule::new(1920, 1080, GdrRefreshMode::RollingColumn, 10, 0)
            .expect("1080p column schedule");
        assert_eq!(col.grid_dim(), 120);
        assert_eq!(col.refresh_size(), 12);
        assert_eq!(col.wave_frames(), 10);
        assert!((col.heal_duration_ms(60) - 166.666_666_666_666_66).abs() < 1e-6);
        assert!(col.next_frame_param().is_none());

        col.trigger_wave();
        assert!(col.is_active());
        assert_eq!(col.remaining_frames(), 10);
        let mut covered = vec![0u32; 120];
        for step in 0..10 {
            let p = col.next_frame_param().expect("active frame");
            assert_eq!(p.rir_flags, VA_RIR_FLAG_ENABLE_COLUMN);
            assert_eq!(p.intra_insertion_location, (step * 12) as u16);
            assert_eq!(p.intra_insert_size, 12);
            for slot in &mut covered[p.intra_insertion_location as usize
                ..(p.intra_insertion_location + p.intra_insert_size) as usize]
            {
                *slot += 1;
            }
        }
        assert!(covered.iter().all(|&c| c == 1));
        assert!(!col.is_active());
        assert_eq!(col.remaining_frames(), 0);
        assert!(col.next_frame_param().is_none());

        let mut row = GdrWaveSchedule::new(1920, 1080, GdrRefreshMode::RollingRow, 10, 1)
            .expect("1080p row schedule");
        assert_eq!(row.grid_dim(), 68);
        assert_eq!(row.refresh_size(), 7);
        row.trigger_wave();
        let mut covered_rows = vec![0u32; 68];
        let mut emitted = Vec::new();
        while let Some(buf) = row.next_misc_buffer() {
            assert_eq!(buf.misc_type, VA_ENC_MISC_PARAMETER_TYPE_RIR);
            assert_eq!(buf.rir.rir_flags, VA_RIR_FLAG_ENABLE_ROW);
            assert_eq!(buf.rir.qp_delta_for_inserted_intra, 1);
            let start = buf.rir.intra_insertion_location as usize;
            let end = start + buf.rir.intra_insert_size as usize;
            for slot in &mut covered_rows[start..end] {
                *slot += 1;
            }
            emitted.push((buf.rir.intra_insertion_location, buf.rir.intra_insert_size));
        }
        assert_eq!(emitted.len(), 10);
        assert!(emitted.iter().all(|&(_, sz)| sz == 6 || sz == 7));
        assert_eq!(emitted[9], (61, 7));
        assert!(covered_rows.iter().all(|&c| c == 1));
    }

    #[test]
    fn gdr_wave_schedule_edge_cases_and_retrigger() {
        assert!(GdrWaveSchedule::new(0, 1080, GdrRefreshMode::RollingColumn, 10, 0).is_err());
        assert!(GdrWaveSchedule::new(1920, 1080, GdrRefreshMode::RollingColumn, 0, 0).is_err());
        assert!(
            GdrWaveSchedule::new_with_block_size(
                1920,
                1080,
                GdrRefreshMode::RollingColumn,
                10,
                0,
                0
            )
            .is_err()
        );

        for (w, h, mode, block, waves) in [
            (640, 360, GdrRefreshMode::RollingColumn, 16, 7),
            (1280, 720, GdrRefreshMode::RollingRow, 16, 15),
            (1920, 1080, GdrRefreshMode::RollingColumn, 16, 50),
            (1920, 1080, GdrRefreshMode::RollingColumn, 64, 10),
            (1920, 1080, GdrRefreshMode::RollingColumn, 64, 20),
            (2560, 1440, GdrRefreshMode::RollingColumn, 16, 12),
            (3840, 2160, GdrRefreshMode::RollingRow, 16, 20),
            (1920, 1080, GdrRefreshMode::RollingColumn, 16, 200),
        ] {
            let mut s = GdrWaveSchedule::new_with_block_size(w, h, mode, waves, 0, block)
                .expect("valid schedule");
            let grid = s.grid_dim() as usize;
            let expected_steps = waves.clamp(1, s.grid_dim() as u32) as usize;
            assert_eq!(s.wave_frames() as usize, expected_steps);
            s.trigger_wave();
            let mut cov = vec![0u32; grid];
            let mut steps = 0usize;
            while let Some(p) = s.next_frame_param() {
                assert!(p.intra_insert_size >= 1);
                let start = p.intra_insertion_location as usize;
                let end = start + p.intra_insert_size as usize;
                assert!(end <= grid, "overshot grid {end} > {grid}");
                for slot in &mut cov[start..end] {
                    *slot += 1;
                }
                steps += 1;
            }
            assert_eq!(steps, expected_steps);
            assert!(cov.iter().all(|&c| c == 1), "incomplete/duplicate coverage");
        }

        let mut s = GdrWaveSchedule::new(1920, 1080, GdrRefreshMode::RollingColumn, 10, 0).unwrap();
        s.trigger_wave();
        let _ = s.next_frame_param();
        let _ = s.next_frame_param();
        assert!((s.progress_fraction() - 0.2).abs() < 1e-6);
        s.trigger_wave();
        assert_eq!(s.remaining_frames(), 10);
        assert_eq!(s.next_frame_param().unwrap().intra_insertion_location, 0);
        s.cancel_wave();
        assert!(!s.is_active());
        assert!(s.next_frame_param().is_none());
    }

    #[test]
    fn gdr_cadence_estimate_matches_amortized_delta() {
        let s = GdrWaveSchedule::new(1920, 1080, GdrRefreshMode::RollingColumn, 10, 0).unwrap();
        let est = GdrCadenceEstimate::from_measured(&s, 60, 260_000, 10_000.0, 1_180);
        assert_eq!(est.wave_frames, 10);
        assert!((est.amortized_delta_bytes_per_frame - 25_000.0).abs() < 1e-6);
        assert!((est.estimated_gdr_frame_bytes - 35_000.0).abs() < 1e-6);
        assert!(est.peak_frame_reduction_ratio > 7.0);
        assert_eq!(est.idr_mtu_datagrams, 221);
        assert_eq!(est.gdr_mtu_datagrams, 30);
    }

    #[test]
    fn hevc_param_sets_start_with_valid_annex_b_nal_headers() {
        let ps = build_hevc_param_sets(1920, 1080, 60, 1, 123);
        assert_eq!(&ps.vps[..4], &[0, 0, 0, 1]);
        assert_eq!((ps.vps[4] >> 1) & 0x3f, 32);
        assert_eq!(&ps.sps[..4], &[0, 0, 0, 1]);
        assert_eq!((ps.sps[4] >> 1) & 0x3f, 33);
        assert_eq!(&ps.pps[..4], &[0, 0, 0, 1]);
        assert_eq!((ps.pps[4] >> 1) & 0x3f, 34);

        let sei = build_hevc_recovery_point_sei(9);
        assert_eq!(&sei[..4], &[0, 0, 0, 1]);
        assert_eq!((sei[4] >> 1) & 0x3f, HEVC_NAL_PREFIX_SEI);
        assert_eq!(sei[5], 0x01);
        assert_eq!(sei[6], 6); // payloadType = recovery_point
        assert_eq!(sei[7], 2); // payloadSize = 2 bytes for se(9) + 2 flags + align
        assert_eq!(&sei[8..], &[0x09, 0x10, 0x80]);

        let sei_zero = build_hevc_recovery_point_sei(0);
        assert_eq!(&sei_zero[..4], &[0, 0, 0, 1]);
        assert_eq!((sei_zero[4] >> 1) & 0x3f, HEVC_NAL_PREFIX_SEI);
        assert_eq!(sei_zero[6], 6);
        assert_eq!(sei_zero[7], 1);
    }

    #[test]
    fn validate_va_input_planes_rejects_mismatched_dims_format_stride_and_len() {
        use crate::types::ColorMatrix;

        let y_ok = vec![16u8; 64 * 64];
        let uv_ok = vec![128u8; 64 * 32];
        let ok = Nv12PlanesRef {
            width: 64,
            height: 64,
            y_plane: &y_ok,
            y_stride: 64,
            uv_plane: &uv_ok,
            uv_stride: 64,
            pixel_format: PixelFormat::Nv12,
            matrix: ColorMatrix::Bt709Video,
        };
        assert!(validate_va_input_planes(ok, 64, 64, PixelFormat::Nv12).is_ok());

        // Mismatched dimensions.
        assert!(validate_va_input_planes(ok, 128, 64, PixelFormat::Nv12).is_err());
        assert!(validate_va_input_planes(ok, 64, 128, PixelFormat::Nv12).is_err());

        // Mismatched pixel format (Main vs Main10).
        assert!(validate_va_input_planes(ok, 64, 64, PixelFormat::P010).is_err());

        // Short Y and UV strides.
        let mut short_y_stride = ok;
        short_y_stride.y_stride = 62;
        assert!(validate_va_input_planes(short_y_stride, 64, 64, PixelFormat::Nv12).is_err());
        let mut short_uv_stride = ok;
        short_uv_stride.uv_stride = 62;
        assert!(validate_va_input_planes(short_uv_stride, 64, 64, PixelFormat::Nv12).is_err());

        // P010 requires width * 2 bytes per row.
        let p010_short_stride = Nv12PlanesRef {
            pixel_format: PixelFormat::P010,
            ..ok
        };
        assert!(validate_va_input_planes(p010_short_stride, 64, 64, PixelFormat::P010).is_err());

        // Short Y and UV plane lengths.
        let y_short = vec![16u8; 64 * 64 - 1];
        let uv_short = vec![128u8; 64 * 32 - 1];
        let bad_y = Nv12PlanesRef {
            y_plane: &y_short,
            ..ok
        };
        assert!(validate_va_input_planes(bad_y, 64, 64, PixelFormat::Nv12).is_err());
        let bad_uv = Nv12PlanesRef {
            uv_plane: &uv_short,
            ..ok
        };
        assert!(validate_va_input_planes(bad_uv, 64, 64, PixelFormat::Nv12).is_err());
    }

    #[test]
    fn validate_coded_buffer_output_rejects_error_status_and_empty_bitstream() {
        assert!(validate_coded_buffer_output(0, 1_024).is_ok());
        assert!(validate_coded_buffer_output(26, 1_024).is_ok());
        assert!(validate_coded_buffer_output(VA_CODED_BUF_STATUS_BITRATE_OVERFLOW, 1_024).is_ok());
        assert!(validate_coded_buffer_output(VA_CODED_BUF_STATUS_BAD_BITSTREAM, 1_024).is_err());
        assert!(
            validate_coded_buffer_output(VA_CODED_BUF_STATUS_FRAME_SIZE_OVERFLOW, 1_024).is_err()
        );
        assert!(
            validate_coded_buffer_output(VA_CODED_BUF_STATUS_SLICE_OVERFLOW_MASK, 1_024).is_err()
        );
        assert!(validate_coded_buffer_output(0, 0).is_err());
    }

    #[test]
    fn missing_or_invalid_render_node_returns_err_without_panic() {
        let missing = Path::new("/dev/dri/does-not-exist-va-gdr-test");
        assert!(matches!(
            probe_va_gdr_capabilities(missing),
            Err(MediaError::Unavailable(_))
        ));
        assert!(matches!(
            verify_rir_buffer_submission(missing, VA_PROFILE_HEVC_MAIN, 1920, 1080),
            Err(MediaError::Unavailable(_))
        ));
        assert!(matches!(
            DirectVaHevcEncoder::new_hevc_main_nv12(missing, 1920, 1080, 60, 20_000_000, 0),
            Err(MediaError::Unavailable(_))
        ));
        assert!(matches!(
            verify_rir_buffer_submission(Path::new("/dev/null"), VA_PROFILE_HEVC_MAIN, 0, 1080),
            Err(MediaError::InvalidDimensions { .. })
        ));
        assert!(matches!(
            verify_rir_buffer_submission(Path::new("/dev/null"), VA_PROFILE_HEVC_MAIN10, 64, 64),
            Err(MediaError::Unavailable(_))
        ));
    }

    fn fill_desktop_motion_nv12(buf: &mut crate::types::Nv12Buffer, idx: usize) {
        let w = buf.width as usize;
        let h = buf.height as usize;
        let scroll = (idx * 6) % h;
        for row in 0..h {
            let y_row = &mut buf.y_plane[row * buf.y_stride..row * buf.y_stride + w];
            let src_row = (row + scroll) % h;
            let in_bar = (src_row % 24) < 12;
            for (col, px) in y_row.iter_mut().enumerate() {
                let text_edge = in_bar && (col % 16) < 3;
                *px = if text_edge {
                    232
                } else if (row / 64 + col / 64) % 2 == 0 {
                    32
                } else {
                    44
                };
            }
        }
        let uv_rows = h / 2;
        for r in 0..uv_rows {
            let uv_row = &mut buf.uv_plane[r * buf.uv_stride..r * buf.uv_stride + w];
            for (pair_idx, pair) in uv_row.as_chunks_mut::<2>().0.iter_mut().enumerate() {
                pair[0] = if (r + idx) % 48 < 24 { 128 } else { 148 };
                pair[1] = if pair_idx % 64 < 32 { 128 } else { 112 };
            }
        }
    }

    fn verify_ffmpeg_decodes(tag: &str, annex_b: &[u8], expected_frames: usize) {
        let ffmpeg = Path::new("/usr/bin/ffmpeg");
        if !ffmpeg.exists() {
            println!("  [skip ffmpeg verify: /usr/bin/ffmpeg absent]");
            return;
        }
        let path = std::env::temp_dir().join(format!(
            "plugged_in_va_gdr_{}_{}.h265",
            tag,
            std::process::id()
        ));
        std::fs::write(&path, annex_b).expect("write temp annex-b bitstream");
        let output = std::process::Command::new(ffmpeg)
            .args([
                "-v",
                "error",
                "-i",
                path.to_str().unwrap(),
                "-f",
                "framehash",
                "-",
            ])
            .output()
            .expect("spawn ffmpeg");
        let _ = std::fs::remove_file(&path);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let decoded_frames = stdout.lines().filter(|l| !l.starts_with('#')).count();
        println!(
            "  ffmpeg decode [{tag}]: status={} frames={decoded_frames}/{expected_frames} stderr={:?}",
            output.status,
            stderr.trim()
        );
        assert!(output.status.success(), "ffmpeg failed on {tag}: {stderr}");
        assert!(
            stderr.trim().is_empty(),
            "ffmpeg reported decode errors on {tag}: {stderr}"
        );
        assert_eq!(
            decoded_frames, expected_frames,
            "frame count mismatch for {tag}"
        );
    }

    #[test]
    #[ignore = "requires live VA-API GPU (/dev/dri/renderD128)"]
    fn live_amd_va_gdr_capabilities_and_cadence_bench() {
        use crate::types::{ColorMatrix, Nv12Buffer};

        let render_node = Path::new("/dev/dri/renderD128");
        let main_caps =
            probe_va_gdr_capabilities(render_node).expect("probe VAProfileHEVCMain GDR caps");
        let main10_caps =
            probe_va_gdr_capabilities_for_profile(render_node, VA_PROFILE_HEVC_MAIN10)
                .expect("probe VAProfileHEVCMain10 GDR caps");

        println!(
            "VA-API {}.{} vendor={}",
            main_caps.va_major, main_caps.va_minor, main_caps.vendor
        );
        println!(
            "  HEVCMain   (17): flags={:#010x} packed_headers={:#010x} col={} row={} p_frame={} b_frame={} multi_ref={} max_ref_l0={} max_ref_l1={} max_slices={} max={}x{} quality_range={}",
            main_caps.intra_refresh_flags,
            main_caps.packed_headers,
            main_caps.rolling_column,
            main_caps.rolling_row,
            main_caps.p_frame,
            main_caps.b_frame,
            main_caps.multi_ref,
            main_caps.max_ref_frames_l0,
            main_caps.max_ref_frames_l1,
            main_caps.max_slices,
            main_caps.max_width,
            main_caps.max_height,
            main_caps.quality_range,
        );
        println!(
            "  HEVCMain10 (18): flags={:#010x} packed_headers={:#010x} col={} row={} p_frame={} max_ref_l0={} max_ref_l1={}",
            main10_caps.intra_refresh_flags,
            main10_caps.packed_headers,
            main10_caps.rolling_column,
            main10_caps.rolling_row,
            main10_caps.p_frame,
            main10_caps.max_ref_frames_l0,
            main10_caps.max_ref_frames_l1,
        );

        let main_sub = verify_rir_buffer_submission(render_node, VA_PROFILE_HEVC_MAIN, 1920, 1080)
            .expect("Main RIR vaBeginPicture/vaRenderPicture");
        println!("  RIR picture submit HEVCMain  : {main_sub:?}");
        assert_eq!(main_sub.rt_format, VA_RT_FORMAT_YUV420);
        assert_eq!(main_sub.render_pic_rc, VA_STATUS_SUCCESS);

        let main10_sub =
            verify_rir_buffer_submission(render_node, VA_PROFILE_HEVC_MAIN10, 1920, 1080)
                .expect("Main10 RIR vaBeginPicture/vaRenderPicture");
        println!("  RIR picture submit HEVCMain10: {main10_sub:?}");
        assert_eq!(main10_sub.rt_format, VA_RT_FORMAT_YUV420_10);
        assert_eq!(main10_sub.render_pic_rc, VA_STATUS_SUCCESS);

        // Full direct libva hardware HEVC Main encode on AMD 780M:
        // compare real forced IDR vs real VAEncMiscParameterBufferRir 10-frame CTB wave.
        const WIDTH: u32 = 1920;
        const HEIGHT: u32 = 1080;
        const FPS: u32 = 60;
        const FRAMES: usize = 30;
        const FORCED_IDR_IDX: usize = 15;
        const WAVE_START_IDX: usize = 15;
        const WAVE_FRAMES: u32 = 10;

        let mut frames = Vec::with_capacity(FRAMES);
        for idx in 0..FRAMES {
            let mut buf = Nv12Buffer::new(WIDTH, HEIGHT, ColorMatrix::Bt709Video);
            fill_desktop_motion_nv12(&mut buf, idx);
            frames.push(buf);
        }

        // Probe packed SEQUENCE|PICTURE|SLICE header support on AMD 780M.
        let packed_all = VA_ENC_PACKED_HEADER_SEQUENCE
            | VA_ENC_PACKED_HEADER_PICTURE
            | VA_ENC_PACKED_HEADER_SLICE;
        let mut enc_probe = DirectVaHevcEncoder::new_hevc_main_nv12(
            render_node,
            WIDTH,
            HEIGHT,
            FPS,
            20_000_000,
            packed_all,
        )
        .expect("open direct VA HEVC encoder (packed_all)");
        let mut probe_stream = Vec::new();
        let f0 = enc_probe
            .encode_frame(frames[0].planes(), true, None)
            .expect("direct encode IDR");
        let poc_after_idr = enc_probe.poc();
        assert!(enc_probe.has_prev_ref());
        // Verify incompatible plane dimensions and short buffers fail BEFORE mapping and do NOT
        // advance `poc` or reference state.
        let bad_dims = Nv12PlanesRef {
            width: 1280,
            height: 720,
            ..frames[1].planes()
        };
        assert!(enc_probe.encode_frame(bad_dims, false, None).is_err());
        assert_eq!(enc_probe.poc(), poc_after_idr);
        let short_y = Nv12PlanesRef {
            y_plane: &frames[1].y_plane[..1024],
            ..frames[1].planes()
        };
        assert!(enc_probe.encode_frame(short_y, false, None).is_err());
        assert_eq!(enc_probe.poc(), poc_after_idr);
        let f1 = enc_probe
            .encode_frame(frames[1].planes(), false, None)
            .expect("direct encode P1");
        assert_eq!(enc_probe.poc(), poc_after_idr + 1);
        assert!(!main_caps.decode_verified);
        assert_eq!(
            main_caps.recovery_support,
            GdrRecoverySupport::UnsupportedWithoutErrorConcealment
        );
        assert!(!main_caps.is_loss_recovery_ready());
        println!(
            "  Direct probe [packed_seq_pic_slice] packed_req={:#x} driver_ps_idr={} coded_idr={}B ({}us) status={:#x} coded_p1={}B ({}us)",
            enc_probe.packed_headers_requested(),
            f0.driver_emitted_param_sets,
            f0.coded_bytes.len(),
            f0.encode_us,
            f0.segment_status,
            f1.coded_bytes.len(),
            f1.encode_us,
        );
        probe_stream.extend_from_slice(&f0.annex_b);
        probe_stream.extend_from_slice(&f1.annex_b);
        verify_ffmpeg_decodes("packed_seq_pic_slice", &probe_stream, 2);
        drop(enc_probe);

        // Measure REAL hardware-encoded IDR vs steady-state P-frame vs REAL hardware-encoded
        // VAEncMiscParameterBufferRir 10-frame CTB wave.
        println!(
            "REAL DIRECT LIBVA HARDWARE BENCHMARK (1920x1080@{FPS}fps, 64px HEVC CTB grid = {} cols, {WAVE_FRAMES}-frame wave):",
            WIDTH.div_ceil(HEVC_VCN_CTB_SIZE_PX)
        );
        println!(
            "| Bitrate | Init IDR (B) | Forced IDR (B) | Mean P (B) | Plain P15..24 Mean (B) | RIR Wave Min/Mean/Max (B) | Peak RIR/IDR | Init IDR (ms) | Forced IDR (ms) | P50 (ms) | RIR P50/Max (ms) |"
        );
        println!("|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|");

        for bitrate_kbps in [20_000u32, 35_000u32] {
            let bps = bitrate_kbps * 1_000;

            // Run A: Forced IDR at frame 15.
            let mut enc_idr = DirectVaHevcEncoder::new_hevc_main_nv12(
                render_node,
                WIDTH,
                HEIGHT,
                FPS,
                bps,
                packed_all,
            )
            .expect("direct enc IDR run");
            let mut idr_stream = Vec::new();
            let mut init_idr_bytes = 0usize;
            let mut init_idr_ms = 0.0_f64;
            let mut forced_idr_bytes = 0usize;
            let mut forced_idr_ms = 0.0_f64;
            let mut p_bytes = Vec::new();
            let mut p_ms = Vec::new();
            for (idx, frame) in frames.iter().enumerate() {
                let ef = enc_idr
                    .encode_frame(frame.planes(), idx == FORCED_IDR_IDX, None)
                    .expect("direct encode frame (IDR run)");
                idr_stream.extend_from_slice(&ef.annex_b);
                let dt_ms = ef.encode_us as f64 / 1_000.0;
                if idx == 0 {
                    init_idr_bytes = ef.coded_bytes.len();
                    init_idr_ms = dt_ms;
                } else if idx == FORCED_IDR_IDX {
                    forced_idr_bytes = ef.coded_bytes.len();
                    forced_idr_ms = dt_ms;
                } else {
                    p_bytes.push(ef.coded_bytes.len());
                    p_ms.push(dt_ms);
                }
            }
            drop(enc_idr);
            verify_ffmpeg_decodes(
                &format!("idr_{}m", bitrate_kbps / 1_000),
                &idr_stream,
                FRAMES,
            );

            // Run B: Control steady-state P-frames (no IDR, no RIR on frames 15..24).
            let mut enc_ctrl = DirectVaHevcEncoder::new_hevc_main_nv12(
                render_node,
                WIDTH,
                HEIGHT,
                FPS,
                bps,
                packed_all,
            )
            .expect("direct enc control run");
            let mut ctrl_stream = Vec::new();
            let mut ctrl_win_bytes = Vec::new();
            for (idx, frame) in frames.iter().enumerate() {
                let ef = enc_ctrl
                    .encode_frame(frame.planes(), false, None)
                    .expect("direct encode frame (control run)");
                ctrl_stream.extend_from_slice(&ef.annex_b);
                if (WAVE_START_IDX..WAVE_START_IDX + WAVE_FRAMES as usize).contains(&idx) {
                    ctrl_win_bytes.push(ef.coded_bytes.len());
                }
            }
            drop(enc_ctrl);
            verify_ffmpeg_decodes(
                &format!("ctrl_{}m", bitrate_kbps / 1_000),
                &ctrl_stream,
                FRAMES,
            );

            // Run C: Real VAEncMiscParameterBufferRir 10-frame CTB wave starting at frame 15.
            let mut enc_rir = DirectVaHevcEncoder::new_hevc_main_nv12(
                render_node,
                WIDTH,
                HEIGHT,
                FPS,
                bps,
                packed_all,
            )
            .expect("direct enc RIR run");
            let mut sched = GdrWaveSchedule::new_with_block_size(
                WIDTH,
                HEIGHT,
                GdrRefreshMode::RollingColumn,
                WAVE_FRAMES,
                0,
                HEVC_VCN_CTB_SIZE_PX,
            )
            .expect("64px CTB wave schedule");
            let mut rir_stream = Vec::new();
            let mut rir_bytes = Vec::new();
            let mut rir_ms = Vec::new();
            for (idx, frame) in frames.iter().enumerate() {
                if idx == WAVE_START_IDX {
                    sched.trigger_wave();
                }
                let rir = sched.next_frame_param();
                let ef = enc_rir
                    .encode_frame(frame.planes(), false, rir)
                    .expect("direct encode frame (RIR run)");
                rir_stream.extend_from_slice(&ef.annex_b);
                if rir.is_some() {
                    rir_bytes.push(ef.coded_bytes.len());
                    rir_ms.push(ef.encode_us as f64 / 1_000.0);
                }
            }
            drop(enc_rir);
            verify_ffmpeg_decodes(
                &format!("rir_{}m", bitrate_kbps / 1_000),
                &rir_stream,
                FRAMES,
            );

            let mean_p = p_bytes.iter().copied().sum::<usize>() as f64 / p_bytes.len() as f64;
            let ctrl_win_mean =
                ctrl_win_bytes.iter().copied().sum::<usize>() as f64 / ctrl_win_bytes.len() as f64;
            let rir_min = rir_bytes.iter().copied().min().unwrap_or(0);
            let rir_max = rir_bytes.iter().copied().max().unwrap_or(0);
            let rir_mean =
                rir_bytes.iter().copied().sum::<usize>() as f64 / rir_bytes.len().max(1) as f64;
            p_ms.sort_by(f64::total_cmp);
            rir_ms.sort_by(f64::total_cmp);
            let p50_ms = p_ms[((p_ms.len() - 1) as f64 * 0.50).round() as usize];
            let rir_p50 = rir_ms[((rir_ms.len() - 1) as f64 * 0.50).round() as usize];
            let rir_max_ms = rir_ms.last().copied().unwrap_or(0.0);

            println!(
                "| {} Mbps | {init_idr_bytes} | {forced_idr_bytes} | {mean_p:.0} | {ctrl_win_mean:.0} | {rir_min} / {rir_mean:.0} / {rir_max} | {:.2}x | {init_idr_ms:.2} | {forced_idr_ms:.2} | {p50_ms:.2} | {rir_p50:.2} / {rir_max_ms:.2} |",
                bitrate_kbps / 1_000,
                forced_idr_bytes as f64 / rir_max.max(1) as f64,
            );
            println!(
                "  Plain P15..24 bytes ({} Mbps): {ctrl_win_bytes:?}",
                bitrate_kbps / 1_000
            );
            println!(
                "  RIR   P15..24 bytes ({} Mbps): {rir_bytes:?}",
                bitrate_kbps / 1_000
            );
            assert!(rir_bytes.len() == WAVE_FRAMES as usize);
            assert!(init_idr_bytes > 0 && forced_idr_bytes > 0 && rir_max > 0);
        }
    }

    fn luma_psnr_db(src_y: &[u8], src_stride: usize, dec_y: &[u8], w: usize, h: usize) -> f64 {
        let mut mse_sum = 0.0_f64;
        for row in 0..h {
            let srow = &src_y[row * src_stride..row * src_stride + w];
            let drow = &dec_y[row * w..row * w + w];
            for (&a, &b) in srow.iter().zip(drow.iter()) {
                let d = f64::from(a) - f64::from(b);
                mse_sum += d * d;
            }
        }
        let mse = mse_sum / ((w * h) as f64);
        if mse <= 0.0 {
            99.99
        } else {
            10.0 * ((255.0_f64 * 255.0_f64) / mse).log10()
        }
    }

    fn run_ffmpeg_decode_luma(
        tag: &str,
        annex_b: &[u8],
        w: usize,
        h: usize,
        extra_args: &[&str],
    ) -> (bool, Vec<Vec<u8>>, String) {
        let ffmpeg = Path::new("/usr/bin/ffmpeg");
        let path = std::env::temp_dir().join(format!(
            "plugged_in_va_gdr_loss_{}_{}.h265",
            tag,
            std::process::id()
        ));
        std::fs::write(&path, annex_b).expect("write temp annex-b");
        let mut cmd = std::process::Command::new(ffmpeg);
        cmd.args(["-v", "warning"]);
        cmd.args(extra_args);
        cmd.args([
            "-i",
            path.to_str().unwrap(),
            "-pix_fmt",
            "gray",
            "-f",
            "rawvideo",
            "-",
        ]);
        let output = cmd.output().expect("spawn ffmpeg rawvideo decode");
        let _ = std::fs::remove_file(&path);
        let frame_bytes = w * h;
        let count = output.stdout.len() / frame_bytes;
        let mut y_frames = Vec::with_capacity(count);
        for i in 0..count {
            y_frames.push(output.stdout[i * frame_bytes..(i + 1) * frame_bytes].to_vec());
        }
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        (output.status.success(), y_frames, stderr)
    }

    #[test]
    #[ignore = "requires live VA-API GPU (/dev/dri/renderD128) and /usr/bin/ffmpeg"]
    fn live_amd_va_gdr_ffmpeg_loss_recovery() {
        use crate::types::{ColorMatrix, Nv12Buffer};

        let ffmpeg = Path::new("/usr/bin/ffmpeg");
        if !ffmpeg.exists() {
            println!("[skip: /usr/bin/ffmpeg absent]");
            return;
        }
        const WIDTH: u32 = 1920;
        const HEIGHT: u32 = 1080;
        const FPS: u32 = 60;
        const FRAMES: usize = 30;
        const WAVE_START_IDX: usize = 15;
        const WAVE_FRAMES: u32 = 10;

        let render_node = Path::new("/dev/dri/renderD128");
        let packed_all = VA_ENC_PACKED_HEADER_SEQUENCE
            | VA_ENC_PACKED_HEADER_PICTURE
            | VA_ENC_PACKED_HEADER_SLICE;
        let mut src_frames = Vec::with_capacity(FRAMES);
        for idx in 0..FRAMES {
            let mut buf = Nv12Buffer::new(WIDTH, HEIGHT, ColorMatrix::Bt709Video);
            fill_desktop_motion_nv12(&mut buf, idx);
            src_frames.push(buf);
        }

        let mut enc = DirectVaHevcEncoder::new_hevc_main_nv12(
            render_node,
            WIDTH,
            HEIGHT,
            FPS,
            20_000_000,
            packed_all,
        )
        .expect("open direct VA HEVC encoder");
        let mut sched = GdrWaveSchedule::new_with_block_size(
            WIDTH,
            HEIGHT,
            GdrRefreshMode::RollingColumn,
            WAVE_FRAMES,
            0,
            HEVC_VCN_CTB_SIZE_PX,
        )
        .expect("64px CTB schedule");

        let mut aus = Vec::with_capacity(FRAMES);
        let mut wave_start_driver_ps = false;
        let mut wave_start_sei_present = false;
        for (idx, frame) in src_frames.iter().enumerate() {
            if idx == WAVE_START_IDX {
                sched.trigger_wave();
            }
            let rir = sched.next_frame_param();
            let recovery_poc_cnt = (idx == WAVE_START_IDX).then_some((WAVE_FRAMES - 1) as i32);
            let ef = enc
                .encode_frame_with_recovery_poc(frame.planes(), false, rir, recovery_poc_cnt)
                .expect("encode RIR frame with recovery point SEI");
            assert!(
                validate_coded_buffer_output(ef.segment_status, ef.coded_bytes.len()).is_ok(),
                "frame {idx} coded status invalid: {:#x}",
                ef.segment_status
            );
            if idx == WAVE_START_IDX {
                wave_start_driver_ps = ef.driver_emitted_param_sets;
                wave_start_sei_present =
                    annex_b_contains_nal_type(&ef.annex_b, HEVC_NAL_PREFIX_SEI);
            }
            aus.push(ef.annex_b);
        }
        println!(
            "  wave_start (frame {WAVE_START_IDX}): driver_emitted_param_sets={wave_start_driver_ps} recovery_sei_in_au={wave_start_sei_present}"
        );
        // Also verify our own clean-room packed PPS has constrained_intra_pred_flag = 1.
        let own_ps = build_hevc_param_sets(WIDTH, HEIGHT, FPS, 1, 123);
        let own_ps_path = std::env::temp_dir().join(format!(
            "plugged_in_va_gdr_own_ps_{}.h265",
            std::process::id()
        ));
        std::fs::write(&own_ps_path, own_ps.concat()).expect("write own param sets");
        let own_trace = std::process::Command::new(ffmpeg)
            .args([
                "-v",
                "info",
                "-i",
                own_ps_path.to_str().unwrap(),
                "-c",
                "copy",
                "-bsf:v",
                "trace_headers",
                "-f",
                "null",
                "-",
            ])
            .output()
            .expect("trace own param sets");
        let _ = std::fs::remove_file(&own_ps_path);
        let own_trace_err = String::from_utf8_lossy(&own_trace.stderr);
        let own_cip1 = own_trace_err
            .lines()
            .any(|l| l.contains("constrained_intra_pred_flag") && l.trim_end().ends_with("= 1"));
        println!("  packed PPS constrained_intra_pred_flag=1 verified by ffmpeg: {own_cip1}");
        assert!(
            own_cip1,
            "our packed PPS must set constrained_intra_pred_flag = 1"
        );
        drop(enc);

        // Verify FFmpeg trace_headers sees constrained_intra_pred_flag=1 and recovery_point SEI.
        let intact: Vec<u8> = aus.iter().flat_map(|au| au.iter().copied()).collect();
        let trace_path = std::env::temp_dir().join(format!(
            "plugged_in_va_gdr_trace_{}.h265",
            std::process::id()
        ));
        std::fs::write(&trace_path, &intact).expect("write trace file");
        let trace = std::process::Command::new(ffmpeg)
            .args([
                "-v",
                "info",
                "-i",
                trace_path.to_str().unwrap(),
                "-c",
                "copy",
                "-bsf:v",
                "trace_headers",
                "-f",
                "null",
                "-",
            ])
            .output()
            .expect("spawn ffmpeg trace_headers");
        let _ = std::fs::remove_file(&trace_path);
        let trace_err = String::from_utf8_lossy(&trace.stderr);
        let saw_cip1 = trace_err.contains("constrained_intra_pred_flag")
            && trace_err.lines().any(|l| {
                l.contains("constrained_intra_pred_flag") && l.trim_end().ends_with("= 1")
            });
        let saw_recovery_sei =
            trace_err.contains("Recovery Point") || trace_err.contains("recovery_poc_cnt");
        println!(
            "BITSTREAM SIGNALLING TRACE: driver_emitted_pps_constrained_intra_pred_flag=1 -> {saw_cip1}, recovery_point_sei -> {saw_recovery_sei}"
        );
        for line in trace_err.lines() {
            if line.contains("constrained_intra_pred_flag")
                || line.contains("recovery_poc_cnt")
                || line.contains("exact_match_flag")
                || line.contains("broken_link_flag")
                || line.contains("payload_type")
                || line.contains("Recovery Point")
                || line.contains("nal_unit_type")
                    && (line.contains("= 39") || line.contains("= 34") || line.contains("= 19"))
            {
                println!("  trace: {}", line.trim());
            }
        }
        if !saw_cip1 {
            println!(
                "  NOTE: AMD VCN 4.0 (Mesa radeonsi) generated its own VPS/SPS/PPS ignoring packed PPS + pic_fields bit 7 constrained_intra_pred_flag=1; observed driver PPS constrained_intra_pred_flag=0."
            );
        }
        assert!(
            saw_recovery_sei,
            "expected Recovery Point SEI in bitstream trace"
        );

        let scenarios: [(&str, Option<usize>); 3] = [
            ("intact", None),
            ("drop_frame_14", Some(14)),
            ("drop_frame_19", Some(19)),
        ];
        let modes: [(&str, &[&str]); 2] = [
            ("default", &[]),
            (
                "ec_showall",
                &[
                    "-err_detect",
                    "ignore_err",
                    "-ec",
                    "guess_mvs+deblock",
                    "-flags2",
                    "+showall",
                ],
            ),
        ];

        println!(
            "| Scenario | FFmpeg Flags | Status | Decoded / Expected | Post-wave vs Src (25..29) | Post-wave vs Intact Dec (25..29) | Final Frame vs Src | Stderr |"
        );
        println!("|---|---|---|---:|---:|---:|---:|---|");
        let (_, intact_dec_frames, _) =
            run_ffmpeg_decode_luma("intact_ref", &intact, WIDTH as usize, HEIGHT as usize, &[]);
        if intact_dec_frames.len() == FRAMES {
            let p0 = luma_psnr_db(
                &src_frames[0].y_plane,
                src_frames[0].y_stride,
                &intact_dec_frames[0],
                WIDTH as usize,
                HEIGHT as usize,
            );
            let p14 = luma_psnr_db(
                &src_frames[14].y_plane,
                src_frames[14].y_stride,
                &intact_dec_frames[14],
                WIDTH as usize,
                HEIGHT as usize,
            );
            let p15 = luma_psnr_db(
                &src_frames[15].y_plane,
                src_frames[15].y_stride,
                &intact_dec_frames[15],
                WIDTH as usize,
                HEIGHT as usize,
            );
            let p24 = luma_psnr_db(
                &src_frames[24].y_plane,
                src_frames[24].y_stride,
                &intact_dec_frames[24],
                WIDTH as usize,
                HEIGHT as usize,
            );
            let p29 = luma_psnr_db(
                &src_frames[29].y_plane,
                src_frames[29].y_stride,
                &intact_dec_frames[29],
                WIDTH as usize,
                HEIGHT as usize,
            );
            println!(
                "  intact decoded luma PSNR vs src: f0={p0:.2} dB f14={p14:.2} dB f15={p15:.2} dB f24={p24:.2} dB f29={p29:.2} dB"
            );
        }
        for (sc_name, drop_idx) in scenarios {
            let mut stream = Vec::new();
            let mut kept_indices = Vec::new();
            for (idx, au) in aus.iter().enumerate() {
                if drop_idx == Some(idx) {
                    continue;
                }
                stream.extend_from_slice(au);
                kept_indices.push(idx);
            }
            let expected = kept_indices.len();
            for (mode_name, extra_args) in modes {
                let tag = format!("{sc_name}_{mode_name}");
                let (ok, y_frames, stderr) = run_ffmpeg_decode_luma(
                    &tag,
                    &stream,
                    WIDTH as usize,
                    HEIGHT as usize,
                    extra_args,
                );
                let mut post_psnrs = Vec::new();
                let mut post_vs_intact = Vec::new();
                if y_frames.len() == expected {
                    for (dec_i, &src_i) in kept_indices.iter().enumerate() {
                        if src_i >= WAVE_START_IDX + WAVE_FRAMES as usize {
                            let s = &src_frames[src_i];
                            post_psnrs.push(luma_psnr_db(
                                &s.y_plane,
                                s.y_stride,
                                &y_frames[dec_i],
                                WIDTH as usize,
                                HEIGHT as usize,
                            ));
                            if intact_dec_frames.len() == FRAMES {
                                post_vs_intact.push(luma_psnr_db(
                                    &intact_dec_frames[src_i],
                                    WIDTH as usize,
                                    &y_frames[dec_i],
                                    WIDTH as usize,
                                    HEIGHT as usize,
                                ));
                            }
                        }
                    }
                }
                let post_mean = if post_psnrs.is_empty() {
                    "n/a".to_string()
                } else {
                    format!(
                        "{:.2} dB",
                        post_psnrs.iter().sum::<f64>() / post_psnrs.len() as f64
                    )
                };
                let post_intact_mean = if post_vs_intact.is_empty() {
                    "n/a".to_string()
                } else {
                    format!(
                        "{:.2} dB",
                        post_vs_intact.iter().sum::<f64>() / post_vs_intact.len() as f64
                    )
                };
                let final_psnr = if let Some(v) = post_psnrs.last() {
                    format!("{v:.2} dB")
                } else if let Some(last_dec) = y_frames.last() {
                    let s = &src_frames[FRAMES - 1];
                    format!(
                        "{:.2} dB (unaligned vs src29)",
                        luma_psnr_db(
                            &s.y_plane,
                            s.y_stride,
                            last_dec,
                            WIDTH as usize,
                            HEIGHT as usize,
                        )
                    )
                } else {
                    "n/a".to_string()
                };
                let stderr_brief = stderr
                    .lines()
                    .take(2)
                    .collect::<Vec<_>>()
                    .join(" | ")
                    .replace('|', "/");
                println!(
                    "| {sc_name} | {mode_name} | {} | {}/{expected} | {post_mean} | {post_intact_mean} | {final_psnr} | {stderr_brief} |",
                    if ok { "ok" } else { "err" },
                    y_frames.len(),
                );
                if drop_idx.is_none() {
                    assert!(ok, "intact stream failed in {mode_name}: {stderr}");
                    assert_eq!(y_frames.len(), expected, "intact frame count mismatch");
                }
            }
        }
    }
}
