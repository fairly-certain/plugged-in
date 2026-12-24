//! `plugged-in-media` — clean-room, zero-copy hardware video capture/encode/decode,
//! MTU-clamped QUIC datagram slicing + proactive FEC, `0.0 Mbps` idle detection, and
//! deterministic barcode/color-bar test oracle.

use std::sync::OnceLock;
use std::time::Instant;

pub mod abr;
pub mod audio;
pub mod audio_output;
pub mod avc;
pub mod bounded_native;
pub mod camera;
pub mod codec_limits;
pub mod decoder;
pub mod idle;
pub mod pattern;
pub mod types;
pub mod wire;

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub mod apple;

#[cfg(target_os = "macos")]
pub mod macos;

#[cfg(target_os = "macos")]
pub mod mac_audio;

#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(target_os = "android")]
pub mod android;

/// Runtime probe for hardware HEVC Main 10 (`P010`) encoder support on the current platform.
///
/// Never assumes Main 10 purely from `#[cfg(target_os = ...)]`; checks VA-API on Linux and
/// VideoToolbox on macOS, returning `false` elsewhere (or when hardware probing fails).
#[must_use]
pub fn probe_platform_p010_support() -> bool {
    #[cfg(target_os = "linux")]
    {
        linux::encode::probe_vaapi_p010_support()
    }
    #[cfg(target_os = "macos")]
    {
        macos::codec::probe_videotoolbox_p010_support()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        false
    }
}

/// Runtime probe for hardware-accelerated HEVC decode chroma capabilities on the current platform.
///
/// On macOS/iOS, runs [`apple::probe_apple_hevc_decode_chroma`] (requiring hardware decode of a
/// real IDR frame and `IOSurface` output). Returns `nv12_only()` on other platforms.
#[must_use]
pub fn probe_platform_hevc_decode_chroma() -> plugged_in_protocol::VideoChromaCapabilities {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        apple::probe_apple_hevc_decode_chroma()
    }
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    {
        plugged_in_protocol::VideoChromaCapabilities::nv12_only()
    }
}

/// Process-global monotonic microsecond clock for zero-alloc pipeline stage timing.
#[inline]
pub fn now_monotonic_us() -> u64 {
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    ORIGIN.get_or_init(Instant::now).elapsed().as_micros() as u64
}

pub use abr::{LiveAbrAction, LiveVideoAbr, VirtualAbrV4};
pub use avc::{
    AVC_AUD_NALU, AvcAccessUnit, AvcDecoder, AvcOutputMode, AvcParamSets, avc_au_to_annex_b,
    parse_avc_annex_b, parse_avc_sps_dimensions, remove_emulation_prevention,
};
pub use bounded_native::{
    AbandonedWorker, CALLBACK_WAIT_BUDGET, TEARDOWN_BUDGET, TeardownOutcome,
    abandoned_native_worker_count, abandoned_native_worker_total, abandoned_native_workers,
};
pub use camera::{
    ANDROID_COLOR_FORMAT_YUV420_FLEXIBLE, ANDROID_COLOR_FORMAT_YUV420_SEMI_PLANAR,
    CAMERA_CONFIG_HEADER_LEN, CAMERA_CONFIG_MAGIC, CAMERA_CONFIG_MAX_BYTES,
    CAMERA_DEFAULT_MAX_ACTIVE_FRAMES, CAMERA_MAX_AGE_US, CAMERA_MAX_DIMENSION,
    CAMERA_MAX_FRAME_BYTES, CAMERA_MIN_DIMENSION, CAMERA_SLICE_FLAG_FACING_REAR,
    CAMERA_SLICE_FLAG_KEYFRAME, CAMERA_SLICE_HEADER_LEN, CAMERA_SLICE_MAGIC, CameraCodec,
    CameraConfigFrame, CameraEncodeConfig, CameraEncodedFrame, CameraFacing,
    CameraFrameReassembler, CameraRotation, CameraSliceHeader, CameraWireError,
    ReassembledCameraFrame, android_nv12_padded_footprint, avcc_to_annex_b, contains_avc_idr,
    copy_nv12_into_padded_input, extract_annex_b_sps_pps, is_camera_config_datagram,
    is_camera_media_datagram, is_camera_slice_datagram, read_camera_media_epoch,
    slice_camera_frame, stamp_camera_media_epoch, validate_android_avc_output_size,
    validate_android_pts_us, validate_nv12_plane_geometry,
};
pub use codec_limits::{
    AvcLevel, ClampedVideoMode, CodecLevel, CodecLevelLimits, CodecStandard, HevcLevel,
    ReceiverVideoCapability, VideoModeRequest, clamp_negotiated_video_mode,
};
pub use decoder::{
    DecodedOutput, DecoderFactory, NativeDecoderFactory, NullDecoderFactory, NullVideoDecoder,
    RecoveringDecoderFactory, VideoDecoder, prewarm_platform_decoder_async,
    prewarm_platform_encoder_async,
};
pub use idle::{
    IdleDecision, IdleDetector, RefineAction, RefineEligibilityInput, StaticRefinePolicy,
    StaticRefineStats, StaticRefiner, is_refine_eligible,
};
pub use pattern::{
    BARCODE_HEIGHT, COLOR_BARS, CodeScrollHoldCadence, CodeScrollHoldCard,
    FastTestCardNv12Generator, OracleReport, amplified_diff_rgba, decode_barcode_rgba,
    generate_high_entropy_test_card_with_format, generate_test_card,
    generate_test_card_with_format, nv12_to_rgba_bt709, nv12_to_rgba_bt709_full,
    render_code_scroll_nv12, render_code_scroll_rgba, rgb_to_yuv_bt709_full,
    rgba_to_nv12_bt709_full, rgba_to_p422_10_bt709_full, verify_rendered_rgba,
    yuv_to_rgb_bt709_full,
};
pub use plugged_in_protocol::{
    CURSOR_SCALE_1X_Q8, CURSOR_SCALE_2X_Q8, CursorOwner, CursorShape, HostCursorSample,
};
pub use types::{
    ColorMatrix, EXT_META_WIRE_LEN, EncodedFrame, EncoderConfig, FrameBacking, HevcParamSets,
    MediaError, Nv12Buffer, Nv12PlanesRef, PixelFormat, VideoCodec, VideoFrame,
};
pub use wire::{
    CURSOR_DATAGRAM_LEGACY_LEN, CURSOR_DATAGRAM_LEN, CURSOR_DATAGRAM_MAGIC,
    CURSOR_FLAG_EMBEDDED_IN_VIDEO, CURSOR_FLAG_EXTENDED_META, CURSOR_FLAG_VISIBLE, CursorDatagram,
    CursorDatagramFilter, DEFAULT_GDR_RECOVERY_TIMEOUT_US, DEFAULT_GDR_WAVE_FRAMES,
    DEFAULT_REORDER_GRACE_US, FLAG_FEC_STRIDED, FLAG_GDR_RECOVERY, FLAG_GDR_WAVE_START,
    FLAG_HAS_EXT_META, FLAG_HAS_PARAM_SETS, FLAG_IDLE_HEARTBEAT, FLAG_KEYFRAME, FrameReassembler,
    MAGIC_GDR1, MAGIC_NACK, MAGIC_SNK1, NACK_DEBOUNCE_US, NACK_MAX_DEADLINE_US, NACK_MAX_PER_FRAME,
    NACK_MAX_RTT_US, NACK_MIN_SPACING_US, ReassemblerDrop, ReassemblerDropReason, ReassemblerStats,
    SNK1_MAX_INDICES, SNK1_MAX_LEN, SNK1_MIN_LEN, SliceConfig, SliceNackRequest,
    VIDEO_SLICE_HDR_LEN, VIDEO_SLICE_MAGIC, VideoSliceHeader, slice_encoded_frame,
    slice_encoded_frame_cb, slice_encoded_frame_cb_with_ext, slice_encoded_frame_cb_with_flags,
    slice_encoded_frame_with_flags, uses_deferred_parity,
};

#[cfg(target_os = "linux")]
pub use linux::encode::probe_vaapi_gdr_capabilities;
#[cfg(target_os = "linux")]
pub use linux::va_gdr::{GdrRecoverySupport, VaGdrCapabilities};
