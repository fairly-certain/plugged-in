//! `plugged-in-ffi` — clean-room native C/JNI bridge for embedding `plugged-in-session`
//! and zero-copy hardware decoders (`VideoToolbox`/`IOSurface` on iPadOS, `AMediaCodec`/
//! `ANativeWindow` on Android) into mobile apps.

#[cfg(any(test, target_os = "ios", target_os = "android"))]
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use plugged_in_media::camera::{
    CAMERA_MAX_AGE_US, CameraEncodedFrame, CameraFacing, CameraRotation,
};
use plugged_in_media::now_monotonic_us;
use plugged_in_protocol::{
    CandidateKind, CursorShape, InputEvent, InputKind, QualityPreset, ScreenDialDirection,
    ScrollPhase, ViewerSessionGrant,
};
use plugged_in_session::camera::{
    ActiveCameraSession, CameraFrameEncoder, CameraSource, CameraSubmitOutcome,
    DEFAULT_MAX_CAMERA_DATAGRAM_PAYLOAD, ViewerCameraController,
};
use plugged_in_session::telemetry::{TraceEvent, TraceEventKind, TraceRole};
use plugged_in_session::{
    CursorUpdate, PinnedViewerHandle, ScreenShareHandle, SessionCommand, SessionLinkStatus,
    TelemetryHub, ViewerEndpointAdvertisement, audio::SoundState,
};
use serde::{Deserialize, Serialize};

#[cfg(target_os = "android")]
pub mod android;

#[cfg(target_os = "ios")]
pub mod apple;

pub mod viewport;
pub mod wan_hud;

/// Android `MotionEvent.ACTION_DOWN`.
pub const TOUCH_ACTION_DOWN: i32 = 0;
/// Android `MotionEvent.ACTION_UP`.
pub const TOUCH_ACTION_UP: i32 = 1;
/// Android `MotionEvent.ACTION_MOVE`.
pub const TOUCH_ACTION_MOVE: i32 = 2;
/// Android `MotionEvent.ACTION_CANCEL`.
pub const TOUCH_ACTION_CANCEL: i32 = 3;
/// Android `MotionEvent.ACTION_POINTER_DOWN`.
pub const TOUCH_ACTION_POINTER_DOWN: i32 = 5;
/// Android `MotionEvent.ACTION_POINTER_UP`.
pub const TOUCH_ACTION_POINTER_UP: i32 = 6;

/// Pointer mapping mode constant: `0 = Direct` (1:1 absolute touch), `1 = Trackpad` (relative).
pub const TOUCH_MODE_DIRECT: i32 = 0;
pub const TOUCH_MODE_TRACKPAD: i32 = 1;

/// Scroll gesture phase constants (`0=Began`, `1=Changed`, `2=Ended`, `3=Cancelled`).
pub const SCROLL_PHASE_BEGAN: i32 = 0;
pub const SCROLL_PHASE_CHANGED: i32 = 1;
pub const SCROLL_PHASE_ENDED: i32 = 2;
pub const SCROLL_PHASE_CANCELLED: i32 = 3;

/// Stable numeric codes matching `plugged_in_session::audio::SoundState` (`#[repr(u8)]`).
pub const SOUND_STATE_OFF: u8 = 0;
pub const SOUND_STATE_WAITING: u8 = 1;
pub const SOUND_STATE_RECEIVING: u8 = 2;
pub const SOUND_STATE_MUTED: u8 = 3;
pub const SOUND_STATE_STOPPED: u8 = 4;
pub const SOUND_STATE_AWAITING_HOST: u8 = 5;
pub const SOUND_STATE_TIMED_OUT: u8 = 6;
pub const SOUND_STATE_UNAVAILABLE: u8 = 7;
pub const SOUND_STATE_OUTPUT_FAILED: u8 = 8;
pub const SOUND_STATE_CAPTURE_FAILED: u8 = 9;
pub const SOUND_STATE_INTERRUPTED: u8 = 10;

/// Map [`SoundState`] to its stable numeric FFI code (`SOUND_STATE_*`).
#[must_use]
pub const fn sound_state_code(state: SoundState) -> u8 {
    match state {
        SoundState::Off => SOUND_STATE_OFF,
        SoundState::Waiting => SOUND_STATE_WAITING,
        SoundState::Receiving => SOUND_STATE_RECEIVING,
        SoundState::Muted => SOUND_STATE_MUTED,
        SoundState::Stopped => SOUND_STATE_STOPPED,
        SoundState::AwaitingHost => SOUND_STATE_AWAITING_HOST,
        SoundState::TimedOut => SOUND_STATE_TIMED_OUT,
        SoundState::Unavailable => SOUND_STATE_UNAVAILABLE,
        SoundState::OutputFailed => SOUND_STATE_OUTPUT_FAILED,
        SoundState::CaptureFailed => SOUND_STATE_CAPTURE_FAILED,
        SoundState::Interrupted => SOUND_STATE_INTERRUPTED,
    }
}

/// Map [`SoundState`] to a stable lowercase wire string for JSON telemetry and HUDs.
#[must_use]
pub const fn sound_state_str(state: SoundState) -> &'static str {
    match state {
        SoundState::Off => "off",
        SoundState::Waiting => "waiting",
        SoundState::Receiving => "receiving",
        SoundState::Muted => "muted",
        SoundState::Stopped => "stopped",
        SoundState::AwaitingHost => "awaiting_host",
        SoundState::TimedOut => "timed_out",
        SoundState::Unavailable => "unavailable",
        SoundState::OutputFailed => "output_failed",
        SoundState::CaptureFailed => "capture_failed",
        SoundState::Interrupted => "interrupted",
    }
}

/// Stable numeric codes matching `plugged_in_protocol::QualityPreset` (`#[repr(u8)]`).
pub const QUALITY_PRESET_AUTO: u8 = 0;
pub const QUALITY_PRESET_CRISP_TEXT: u8 = 1;
pub const QUALITY_PRESET_LOW_LATENCY_MOTION: u8 = 2;

/// Map [`QualityPreset`] to its stable numeric FFI code (`QUALITY_PRESET_*`).
#[must_use]
pub const fn quality_preset_code(preset: QualityPreset) -> u8 {
    match preset {
        QualityPreset::Auto => QUALITY_PRESET_AUTO,
        QualityPreset::CrispText => QUALITY_PRESET_CRISP_TEXT,
        QualityPreset::LowLatencyMotion => QUALITY_PRESET_LOW_LATENCY_MOTION,
    }
}

/// Parse an FFI quality preset code (`QUALITY_PRESET_*`), rejecting unknown values.
#[must_use]
pub const fn quality_preset_from_code(code: i32) -> Option<QualityPreset> {
    match code {
        0 => Some(QualityPreset::Auto),
        1 => Some(QualityPreset::CrispText),
        2 => Some(QualityPreset::LowLatencyMotion),
        _ => None,
    }
}

/// Map [`QualityPreset`] to a stable lowercase wire string for JSON telemetry and HUDs.
#[must_use]
pub const fn quality_preset_str(preset: QualityPreset) -> &'static str {
    match preset {
        QualityPreset::Auto => "auto",
        QualityPreset::CrispText => "crisp_text",
        QualityPreset::LowLatencyMotion => "low_latency_motion",
    }
}

/// Stable numeric codes for mobile uplink microphone state.
pub const MIC_STATE_OFF: u8 = 0;
pub const MIC_STATE_AWAITING_HOST: u8 = 1;
pub const MIC_STATE_LIVE: u8 = 2;
pub const MIC_STATE_MUTED: u8 = 3;
pub const MIC_STATE_UNAVAILABLE: u8 = 4;
pub const MIC_STATE_CAPTURE_FAILED: u8 = 5;

/// Map a `MIC_STATE_*` code to a stable lowercase wire string for JSON telemetry and HUDs.
#[must_use]
pub const fn mic_state_str(code: u8) -> &'static str {
    match code {
        MIC_STATE_OFF => "off",
        MIC_STATE_AWAITING_HOST => "awaiting_host",
        MIC_STATE_LIVE => "live",
        MIC_STATE_MUTED => "muted",
        MIC_STATE_CAPTURE_FAILED => "capture_failed",
        _ => "unavailable",
    }
}

/// Derive the live `MIC_STATE_*` code from local viewer toggle and `MicSource` state.
#[must_use]
pub const fn derive_mic_state(
    local_enabled: bool,
    requested: bool,
    revoked: bool,
    capture_failed: bool,
) -> u8 {
    if capture_failed {
        return MIC_STATE_CAPTURE_FAILED;
    }
    if revoked {
        return MIC_STATE_OFF;
    }
    if !local_enabled {
        return if requested {
            MIC_STATE_MUTED
        } else {
            MIC_STATE_OFF
        };
    }
    if requested {
        MIC_STATE_LIVE
    } else {
        MIC_STATE_AWAITING_HOST
    }
}

/// Stable numeric codes for mobile uplink camera state.
pub const CAMERA_STATE_OFF: u8 = 0;
pub const CAMERA_STATE_AWAITING_HOST: u8 = 1;
pub const CAMERA_STATE_LIVE: u8 = 2;
pub const CAMERA_STATE_MUTED: u8 = 3;
pub const CAMERA_STATE_UNAVAILABLE: u8 = 4;
pub const CAMERA_STATE_CAPTURE_FAILED: u8 = 5;

/// Stable numeric codes for mobile uplink camera lens facing.
pub const CAMERA_FACING_FRONT: u8 = 0;
pub const CAMERA_FACING_BACK: u8 = 1;

/// Map a `CAMERA_STATE_*` code to a stable lowercase wire string for JSON telemetry and HUDs.
#[must_use]
pub const fn camera_state_str(code: u8) -> &'static str {
    match code {
        CAMERA_STATE_OFF => "off",
        CAMERA_STATE_AWAITING_HOST => "awaiting_host",
        CAMERA_STATE_LIVE => "live",
        CAMERA_STATE_MUTED => "muted",
        CAMERA_STATE_CAPTURE_FAILED => "capture_failed",
        _ => "unavailable",
    }
}

/// Derive the live `CAMERA_STATE_*` code from local viewer toggle and `CameraSource` state.
#[must_use]
pub const fn derive_camera_state(
    local_enabled: bool,
    requested: bool,
    revoked: bool,
    capture_failed: bool,
) -> u8 {
    if capture_failed {
        return CAMERA_STATE_CAPTURE_FAILED;
    }
    if revoked {
        return CAMERA_STATE_OFF;
    }
    if !local_enabled {
        return if requested {
            CAMERA_STATE_MUTED
        } else {
            CAMERA_STATE_OFF
        };
    }
    if requested {
        CAMERA_STATE_LIVE
    } else {
        CAMERA_STATE_AWAITING_HOST
    }
}

/// Map [`CameraFacing`] to its stable numeric FFI code (`CAMERA_FACING_*`).
#[must_use]
pub const fn camera_facing_code(facing: CameraFacing) -> u8 {
    match facing {
        CameraFacing::Front => CAMERA_FACING_FRONT,
        CameraFacing::Rear => CAMERA_FACING_BACK,
    }
}

/// Parse an FFI camera facing code (`CAMERA_FACING_*`), rejecting unknown values.
#[must_use]
pub const fn camera_facing_from_code(code: i32) -> Option<CameraFacing> {
    match code {
        0 => Some(CameraFacing::Front),
        1 => Some(CameraFacing::Rear),
        _ => None,
    }
}

/// Convert clockwise rotation degrees (`0`, `90`, `180`, `270`) into [`CameraRotation`].
#[must_use]
pub const fn camera_rotation_from_degrees(deg: i32) -> Option<CameraRotation> {
    match deg {
        0 => Some(CameraRotation::Deg0),
        90 => Some(CameraRotation::Deg90),
        180 => Some(CameraRotation::Deg180),
        270 => Some(CameraRotation::Deg270),
        _ => None,
    }
}

/// Minimum and maximum even NV12 frame dimensions accepted by mobile camera FFI entrypoints.
pub const CAMERA_FFI_MIN_DIMENSION: u32 = 16;
pub const CAMERA_FFI_MAX_DIMENSION: u32 = 3840;
/// Default mobile uplink camera frame rate (fps) and target bitrate (kbps).
pub const CAMERA_FFI_DEFAULT_FPS: u8 = 30;
pub const CAMERA_FFI_DEFAULT_BITRATE_KBPS: u32 = 1_500;

/// Compute the minimum valid strided byte length for an NV12 plane:
/// `stride * (rows - 1) + width` using checked arithmetic.
#[must_use]
pub fn min_strided_plane_len(stride: usize, width: usize, rows: usize) -> Option<usize> {
    if rows == 0 || width == 0 || stride < width {
        return None;
    }
    stride.checked_mul(rows - 1)?.checked_add(width)
}

/// Validated NV12 camera frame geometry passed over C/JNI FFI boundaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CameraNv12Layout {
    pub width: u32,
    pub height: u32,
    pub y_stride: usize,
    pub uv_stride: usize,
    pub y_min_len: usize,
    pub uv_min_len: usize,
    pub facing: CameraFacing,
    pub rotation: CameraRotation,
}

/// Strictly validate dimensions (`16..=3840`, even), strides (`>= width`), plane byte lengths
/// (`>= min_strided_plane_len`), facing, and rotation before reading or copying frame memory.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn validate_camera_nv12_ffi(
    width: i32,
    height: i32,
    y_stride: i32,
    uv_stride: i32,
    y_len: usize,
    uv_len: usize,
    facing_code: i32,
    rotation_deg: i32,
) -> Option<CameraNv12Layout> {
    let width_u32 = u32::try_from(width).ok()?;
    let height_u32 = u32::try_from(height).ok()?;
    if width_u32 < CAMERA_FFI_MIN_DIMENSION
        || height_u32 < CAMERA_FFI_MIN_DIMENSION
        || width_u32 > CAMERA_FFI_MAX_DIMENSION
        || height_u32 > CAMERA_FFI_MAX_DIMENSION
        || !width_u32.is_multiple_of(2)
        || !height_u32.is_multiple_of(2)
    {
        return None;
    }
    let w = width_u32 as usize;
    let h = height_u32 as usize;
    let ys = usize::try_from(y_stride).ok()?;
    let uvs = usize::try_from(uv_stride).ok()?;
    let y_min_len = min_strided_plane_len(ys, w, h)?;
    let uv_min_len = min_strided_plane_len(uvs, w, h / 2)?;
    if y_min_len > isize::MAX as usize || uv_min_len > isize::MAX as usize {
        return None;
    }
    if y_len < y_min_len || uv_len < uv_min_len {
        return None;
    }
    let facing = camera_facing_from_code(facing_code)?;
    let rotation = camera_rotation_from_degrees(rotation_deg)?;
    Some(CameraNv12Layout {
        width: width_u32,
        height: height_u32,
        y_stride: ys,
        uv_stride: uvs,
        y_min_len,
        uv_min_len,
        facing,
        rotation,
    })
}

/// Copy a validated strided NV12 plane into a tightly packed (`stride == width`) reusable buffer.
pub fn pack_strided_plane(src: &[u8], width: usize, rows: usize, stride: usize, dst: &mut Vec<u8>) {
    dst.clear();
    let total = width * rows;
    if stride == width {
        dst.extend_from_slice(&src[..total]);
        return;
    }
    dst.reserve(total);
    for row in 0..rows {
        let start = row * stride;
        dst.extend_from_slice(&src[start..start + width]);
    }
}

type LazyEncoderFactory<E> = Box<dyn FnMut(u32, u32, u8, u32) -> Result<E, String> + Send>;

/// Lazily creates a platform hardware H.264 encoder on demand and destroys it immediately on
/// `reset()` so disabled/muted/revoked cameras never hold a `VTCompressionSession` or
/// `AMediaCodec` instance.
pub struct LazyCameraEncoder<E: CameraFrameEncoder> {
    inner: Option<(E, u32, u32)>,
    factory: LazyEncoderFactory<E>,
}

impl<E: CameraFrameEncoder> LazyCameraEncoder<E> {
    /// Construct an idle lazy encoder holding no hardware session until the first active frame.
    #[must_use]
    pub fn new(factory: LazyEncoderFactory<E>) -> Self {
        Self {
            inner: None,
            factory,
        }
    }

    /// Whether a hardware encoder instance is currently allocated.
    #[must_use]
    pub const fn is_allocated(&self) -> bool {
        self.inner.is_some()
    }
}

impl<E: CameraFrameEncoder> CameraFrameEncoder for LazyCameraEncoder<E> {
    fn encode_nv12(
        &mut self,
        y: &[u8],
        uv: &[u8],
        width: u32,
        height: u32,
        y_stride: usize,
        uv_stride: usize,
        capture_ts_us: u64,
        force_keyframe: bool,
    ) -> Result<Option<CameraEncodedFrame>, String> {
        if self
            .inner
            .as_ref()
            .is_some_and(|(_, w, h)| *w != width || *h != height)
        {
            self.inner = None;
        }
        if self.inner.is_none() {
            let enc = (self.factory)(
                width,
                height,
                CAMERA_FFI_DEFAULT_FPS,
                CAMERA_FFI_DEFAULT_BITRATE_KBPS,
            )?;
            self.inner = Some((enc, width, height));
        }
        let (enc, _, _) = self.inner.as_mut().expect("encoder just allocated");
        enc.encode_nv12(
            y,
            uv,
            width,
            height,
            y_stride,
            uv_stride,
            capture_ts_us,
            force_keyframe,
        )
    }

    fn set_bitrate_kbps(&mut self, bitrate_kbps: u32) -> Result<(), String> {
        if let Some((enc, _, _)) = self.inner.as_mut() {
            enc.set_bitrate_kbps(bitrate_kbps)
        } else {
            Ok(())
        }
    }

    fn reset(&mut self) {
        // Drop directly without calling `enc.reset()` so platform encoders (e.g. Android
        // `AMediaCodec`) do not allocate a fresh codec instance right before teardown.
        self.inner = None;
    }
}

/// Small allowed forward clock jitter (in microseconds) when validating caller-supplied
/// monotonic capture timestamps.
const CAMERA_CAPTURE_FUTURE_TOLERANCE_US: u64 = 5_000;

/// Privacy-safe mobile uplink camera runtime shared by Apple and Android FFI bridges.
///
/// Keeps [`CameraSource`] alive across user mute/unmute toggles while immediately dropping the
/// active hardware H.264 encoder whenever the camera is disabled, muted, unrequested, revoked,
/// or flipped.
pub struct MobileCameraRuntime<E: CameraFrameEncoder> {
    ctrl: ViewerCameraController<LazyCameraEncoder<E>>,
    local_enabled: bool,
    local_facing: CameraFacing,
    local_facing_override: bool,
    last_host_facing: Option<CameraFacing>,
    enabled_since_us: Option<u64>,
    flip_since_us: Option<u64>,
    local_fence_us: u64,
    failed: bool,
    y_buf: Vec<u8>,
    uv_buf: Vec<u8>,
}

impl<E: CameraFrameEncoder> MobileCameraRuntime<E> {
    /// Construct a dormant camera runtime starting locally disabled (`local_enabled = false`).
    #[must_use]
    pub fn new(source: CameraSource, factory: LazyEncoderFactory<E>) -> Self {
        let ctrl = ViewerCameraController::new(
            source,
            LazyCameraEncoder::new(factory),
            CAMERA_FFI_DEFAULT_FPS,
            DEFAULT_MAX_CAMERA_DATAGRAM_PAYLOAD,
        );
        Self {
            ctrl,
            local_enabled: false,
            local_facing: CameraFacing::Front,
            local_facing_override: false,
            last_host_facing: None,
            enabled_since_us: None,
            flip_since_us: None,
            local_fence_us: 0,
            failed: false,
            y_buf: Vec::new(),
            uv_buf: Vec::new(),
        }
    }

    /// Reconcile local camera state with host grant lifecycle and facing transitions.
    ///
    /// Drops the hardware encoder immediately when disabled, failed, paused, expired, or revoked,
    /// and aligns `local_facing` with genuine host-initiated `UCQ1`/`UCF1` lens changes while
    /// preserving any pending local flip across inactive/paused periods or prior to the first grant.
    pub fn reconcile_lifecycle(&mut self) -> Option<ActiveCameraSession> {
        if !self.local_enabled || self.failed {
            self.ctrl.reset();
            return None;
        }
        let Some(active) = self.ctrl.source().active_session_state() else {
            self.ctrl.reset();
            return None;
        };
        if self.ctrl.source().take_flip_timeout() {
            // Older host did not honour CAMF within the retry window: revert local_facing
            // to the host's active facing so capture resumes instead of stalling permanently.
            let host_facing = active.facing;
            if self.local_facing != host_facing {
                let now_us = now_monotonic_us();
                self.local_facing = host_facing;
                self.flip_since_us = Some(now_us);
                self.local_fence_us = self.local_fence_us.max(now_us);
                self.ctrl.source().clear_queued_frames();
                self.ctrl.reset();
            }
            self.local_facing_override = false;
            self.last_host_facing = Some(host_facing);
            return Some(active);
        }
        match self.last_host_facing {
            Some(prev) if prev != active.facing => {
                self.last_host_facing = Some(active.facing);
                let host_initiated = self.local_facing != active.facing;
                self.local_facing = active.facing;
                self.local_facing_override = false;
                if host_initiated {
                    let now_us = now_monotonic_us();
                    self.flip_since_us = Some(now_us);
                    self.local_fence_us = self.local_fence_us.max(now_us);
                }
                self.ctrl.source().clear_queued_frames();
                self.ctrl.reset();
            }
            None => {
                self.last_host_facing = Some(active.facing);
                if self.local_facing == active.facing {
                    self.local_facing_override = false;
                } else if !self.local_facing_override {
                    let now_us = now_monotonic_us();
                    self.local_facing = active.facing;
                    self.flip_since_us = Some(now_us);
                    self.local_fence_us = self.local_fence_us.max(now_us);
                    self.ctrl.source().clear_queued_frames();
                    self.ctrl.reset();
                }
            }
            Some(_) => {
                if self.local_facing == active.facing {
                    self.local_facing_override = false;
                }
            }
        }
        Some(active)
    }

    /// Whether a hardware encoder instance is currently allocated.
    #[must_use]
    pub const fn is_encoder_allocated(&self) -> bool {
        self.ctrl.encoder().is_allocated()
    }

    /// Live `CAMERA_STATE_*` code (reconciles lifecycle so revoked/paused grants drop encoders).
    #[must_use]
    pub fn state_code(&mut self) -> u8 {
        let _ = self.reconcile_lifecycle();
        let src = self.ctrl.source();
        derive_camera_state(
            self.local_enabled,
            src.requested(),
            src.revoked(),
            self.failed,
        )
    }

    /// Whether mobile camera hardware capture should be actively running.
    ///
    /// Returns `true` ONLY when local camera is enabled AND an active host camera grant
    /// exists (`CAMERA_STATE_LIVE`). Always `false` for `Off`, `AwaitingHost`, `Muted`,
    /// `Unavailable`, and `CaptureFailed`.
    #[must_use]
    pub fn capture_wanted(&mut self) -> bool {
        self.state_code() == CAMERA_STATE_LIVE
    }

    /// Current local facing preference (`CAMERA_FACING_*`), reconciled against host flips.
    #[must_use]
    pub fn facing_code(&mut self) -> u8 {
        let _ = self.reconcile_lifecycle();
        camera_facing_code(self.local_facing)
    }

    /// Enable or disable local viewer camera streaming. Disabling immediately mutes
    /// [`CameraSource`], clears queued frames, advances the monotonic capture fence, and drops
    /// the hardware encoder.
    pub fn set_enabled(&mut self, enabled: bool) -> bool {
        let now_inst = Instant::now();
        let now_us = now_monotonic_us();
        if enabled {
            if self.ctrl.source().revoked() || self.failed {
                self.ctrl.reset();
                return false;
            }
            self.local_enabled = true;
            self.enabled_since_us = Some(now_us);
            self.local_fence_us = self.local_fence_us.max(now_us);
            let _ = self.ctrl.source().authorise();
            let _ = self.ctrl.source().set_locally_muted_at(false, now_inst);
            let _ = self.reconcile_lifecycle();
            true
        } else {
            self.local_enabled = false;
            self.enabled_since_us = None;
            self.local_fence_us = self.local_fence_us.max(now_us);
            let _ = self.ctrl.source().set_locally_muted_at(true, now_inst);
            self.ctrl.source().clear_queued_frames();
            self.ctrl.reset();
            true
        }
    }

    /// Toggle local lens facing (`Front <-> Rear`), clear queued frames, advance the capture
    /// fence, drop any active encoder so no stale pixels from the previous lens can escape,
    /// and send `CAMF` so the host advances its epoch and replies with a fresh `UCQ1`.
    ///
    /// Frame emission remains gated until both `local_facing` and host-authoritative facing
    /// agree via `UCQ1`/`UCF1`.
    pub fn flip(&mut self) -> CameraFacing {
        let now_us = now_monotonic_us();
        self.local_facing = self.local_facing.flipped();
        self.local_facing_override = true;
        self.flip_since_us = Some(now_us);
        self.local_fence_us = self.local_fence_us.max(now_us);
        self.ctrl.source().clear_queued_frames();
        let _ = self.ctrl.source().request_facing(self.local_facing);
        self.ctrl.reset();
        let _ = self.reconcile_lifecycle();
        self.local_facing
    }

    /// Fast eligibility check before copying any NV12 bytes from C/JNI memory.
    /// Drops the hardware encoder immediately if the camera is no longer active.
    pub fn is_push_eligible(&mut self, facing: CameraFacing) -> bool {
        let Some(active) = self.reconcile_lifecycle() else {
            return false;
        };
        facing == self.local_facing && facing == active.facing
    }

    /// Pack validated strided NV12 slices and submit through [`ViewerCameraController`].
    ///
    /// Callers MUST supply a non-zero monotonic capture timestamp in the
    /// [`plugged_in_media::now_monotonic_us`] clock domain. Zero, pre-fence, future, or expired
    /// timestamps are rejected before encoding.
    pub fn push_nv12(
        &mut self,
        y: &[u8],
        uv: &[u8],
        layout: CameraNv12Layout,
        capture_ts_us: u64,
    ) -> bool {
        if capture_ts_us == 0 {
            return false;
        }
        if !self.is_push_eligible(layout.facing) {
            return false;
        }
        let now_us = now_monotonic_us();
        let now_inst = Instant::now();
        if capture_ts_us < self.local_fence_us
            || self.enabled_since_us.is_none_or(|s| capture_ts_us < s)
            || self.flip_since_us.is_some_and(|s| capture_ts_us < s)
            || capture_ts_us > now_us.saturating_add(CAMERA_CAPTURE_FUTURE_TOLERANCE_US)
        {
            return false;
        }
        let age_us = now_us.saturating_sub(capture_ts_us);
        if age_us >= CAMERA_MAX_AGE_US {
            return false;
        }
        let Some(capture_instant) = now_inst.checked_sub(Duration::from_micros(age_us)) else {
            return false;
        };
        let w = layout.width as usize;
        let h = layout.height as usize;
        // Fail closed on malformed layouts instead of letting plane packing panic.
        if layout.width < 2
            || layout.height < 2
            || !layout.width.is_multiple_of(2)
            || !layout.height.is_multiple_of(2)
        {
            return false;
        }
        let (Some(y_min_len), Some(uv_min_len)) = (
            min_strided_plane_len(layout.y_stride, w, h),
            min_strided_plane_len(layout.uv_stride, w, h / 2),
        ) else {
            return false;
        };
        if y.len() < y_min_len || uv.len() < uv_min_len {
            return false;
        }
        // Zero-copy fast path: when the borrowed planes already satisfy the encoder's
        // full-stride geometry (`stride * rows`), submit them directly with their real strides
        // instead of repacking into tightly packed scratch buffers.
        let y_plane: &[u8];
        let uv_plane: &[u8];
        let y_stride_out: usize;
        let uv_stride_out: usize;
        match (
            layout.y_stride.checked_mul(h),
            layout.uv_stride.checked_mul(h / 2),
        ) {
            (Some(y_full_len), Some(uv_full_len))
                if y.len() >= y_full_len && uv.len() >= uv_full_len =>
            {
                y_plane = &y[..y_full_len];
                uv_plane = &uv[..uv_full_len];
                y_stride_out = layout.y_stride;
                uv_stride_out = layout.uv_stride;
            }
            _ => {
                pack_strided_plane(y, w, h, layout.y_stride, &mut self.y_buf);
                pack_strided_plane(uv, w, h / 2, layout.uv_stride, &mut self.uv_buf);
                y_plane = &self.y_buf;
                uv_plane = &self.uv_buf;
                y_stride_out = w;
                uv_stride_out = w;
            }
        }
        match self.ctrl.submit_nv12_frame(
            y_plane,
            uv_plane,
            layout.width,
            layout.height,
            y_stride_out,
            uv_stride_out,
            layout.facing,
            layout.rotation,
            capture_instant,
            capture_ts_us,
        ) {
            CameraSubmitOutcome::Submitted { .. } => true,
            CameraSubmitOutcome::CaptureFailed => {
                self.failed = true;
                self.last_host_facing = None;
                self.ctrl.reset();
                false
            }
            CameraSubmitOutcome::Dropped
            | CameraSubmitOutcome::Warming
            | CameraSubmitOutcome::EncodeError(_) => false,
        }
    }

    /// Synchronously revoke the uplink grant and destroy any active hardware encoder.
    pub fn revoke_and_drop(mut self) {
        self.local_enabled = false;
        self.enabled_since_us = None;
        self.last_host_facing = None;
        self.ctrl.source().revoke();
        self.ctrl.reset();
    }
}

/// Seat v2 `PINNED_READY` JSON advertisement emitted by `prepare_pinned_viewer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedReadyPayload {
    pub role: String,
    pub control_node_id: String,
    pub media_node_id: String,
    pub control_addr: String,
    pub media_addr: String,
}

impl PinnedReadyPayload {
    /// Build a viewer `PINNED_READY` payload from bound `VO` + `VI` endpoint advertisement.
    #[must_use]
    pub fn viewer_from_advertisement(advert: &ViewerEndpointAdvertisement) -> Self {
        Self {
            role: "viewer".to_owned(),
            control_node_id: advert.control_node_id.to_hex(),
            media_node_id: advert.media_node_id.to_hex(),
            control_addr: advert.control_addr.to_string(),
            media_addr: advert.media_addr.to_string(),
        }
    }
}

/// Latest separated hardware cursor (`PICR`) overlay state for mobile UI frontends.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct CursorSnapshot {
    pub visible: bool,
    /// `true` when `norm_x` and `norm_y` carry a valid remote cursor position, independent of
    /// overlay visibility (so embedded-cursor hosts can still sync viewport cursor tracking).
    pub has_position: bool,
    pub norm_x: f32,
    pub norm_y: f32,
    pub shape_id: u32,
    pub shape: &'static str,
    pub hotspot_x: f32,
    pub hotspot_y: f32,
    pub scale: f32,
    pub seq: u32,
}

impl CursorSnapshot {
    /// Bit `40` in [`Self::pack_u64`]: render the overlay (`visible && owner.picr_renders_overlay()`).
    pub const PACKED_BIT_VISIBLE: u64 = 1 << 40;
    /// Bit `41` in [`Self::pack_u64`]: `norm_x`/`norm_y` carry a valid remote cursor position
    /// even when the host composites the cursor into video.
    pub const PACKED_BIT_HAS_POSITION: u64 = 1 << 41;

    #[inline]
    fn has_position_for(update: CursorUpdate) -> bool {
        update.shape != CursorShape::Hidden
            && update.norm_x.is_finite()
            && update.norm_y.is_finite()
    }

    /// Convert a `plugged-in-session` [`CursorUpdate`], enforcing the single-owner rule
    /// (`visible` is only true when `CursorOwner::picr_renders_overlay()` is true) while keeping
    /// position validity decoupled in `has_position`.
    #[must_use]
    pub fn from_update(update: CursorUpdate) -> Self {
        Self {
            visible: update.visible && update.owner.picr_renders_overlay(),
            has_position: Self::has_position_for(update),
            norm_x: update.norm_x,
            norm_y: update.norm_y,
            shape_id: update.shape_id,
            shape: cursor_shape_str(update.shape),
            hotspot_x: update.hotspot_x,
            hotspot_y: update.hotspot_y,
            scale: update.scale,
            seq: update.seq,
        }
    }

    /// Pack cursor position, shape, visibility, position-validity, and low 22-bit sequence
    /// counter into a single lock-free 64-bit integer for zero-alloc JNI/C polling at 120 Hz:
    /// - bits `0..=15`: `norm_x` quantized `0..=65535`
    /// - bits `16..=31`: `norm_y` quantized `0..=65535`
    /// - bits `32..=39`: `CursorShape` wire id (`0..=255`)
    /// - bit `40`: `visible` (`1` iff `visible && owner.picr_renders_overlay()`)
    /// - bit `41`: `has_position` (`1` iff `shape != Hidden` and coordinates are finite)
    /// - bits `42..=63`: low 22 bits of `seq`
    #[must_use]
    pub fn pack_u64(update: CursorUpdate) -> u64 {
        let visible = update.visible && update.owner.picr_renders_overlay();
        let has_position = Self::has_position_for(update);
        let x = (update.norm_x.clamp(0.0, 1.0) * 65535.0).round() as u64;
        let y = (update.norm_y.clamp(0.0, 1.0) * 65535.0).round() as u64;
        let shape = u64::from(update.shape.as_u16().min(255));
        let vis = if visible { Self::PACKED_BIT_VISIBLE } else { 0 };
        let pos = if has_position {
            Self::PACKED_BIT_HAS_POSITION
        } else {
            0
        };
        let seq = u64::from(update.seq) & 0x003F_FFFF;
        x | (y << 16) | (shape << 32) | vis | pos | (seq << 42)
    }
}

/// Map [`CursorShape`] to a stable lowercase wire string for mobile cursor overlays.
#[must_use]
pub const fn cursor_shape_str(shape: CursorShape) -> &'static str {
    match shape {
        CursorShape::Arrow => "arrow",
        CursorShape::IBeam => "ibeam",
        CursorShape::PointingHand => "pointing_hand",
        CursorShape::OpenHand => "open_hand",
        CursorShape::ClosedHand => "closed_hand",
        CursorShape::Crosshair => "crosshair",
        CursorShape::ResizeLeftRight => "resize_lr",
        CursorShape::ResizeUpDown => "resize_ud",
        CursorShape::ResizeDiagonalNwSe => "resize_nwse",
        CursorShape::ResizeDiagonalNeSw => "resize_nesw",
        CursorShape::NotAllowed => "not_allowed",
        CursorShape::Wait => "wait",
        CursorShape::Copy => "copy",
        CursorShape::ContextMenu => "context_menu",
        CursorShape::Alias => "alias",
        CursorShape::Hidden => "hidden",
        CursorShape::Custom => "custom",
    }
}

/// How long after the host last ignored this viewer's input to go on saying so. The host repeats
/// itself about twice a second.
#[cfg(any(target_os = "android", target_os = "ios"))]
const INPUT_IGNORED_FOR: std::time::Duration = std::time::Duration::from_millis(1_500);

/// Live viewer telemetry snapshot serialized to JSON for mobile HUDs and agentic probes.
#[derive(Debug, Clone, Serialize)]
pub struct ProbeStatsSnapshot {
    pub status: &'static str,
    pub fps: f64,
    pub bitrate_mbps: f64,
    pub decode_ms: f64,
    pub rtt_ms: f64,
    pub frames_rendered: u64,
    pub zero_copy: bool,
    pub backend: String,
    pub notice: Option<String>,
    pub width: u32,
    pub height: u32,
    pub last_frame_id: u32,
    pub surface_attached: bool,
    pub listen_port: u16,
    pub dial_host: Option<String>,
    pub peer_addr: Option<String>,
    /// Another device is in control, so what is typed or touched here is being ignored.
    pub control_elsewhere: bool,
    pub transport: Option<String>,
    pub pinned: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<CursorSnapshot>,
    /// Companion carrier tier slug (`direct_lan`, `iroh_direct`, `iroh_relay`, ...).
    pub carrier_tier_slug: &'static str,
    /// Compact carrier tier code (`CarrierTier::to_code`).
    pub carrier_tier_code: u8,
    /// `true` while relayed over HTTPS/TCP and `CappedRecovery`-clamped.
    pub is_relayed_low_bandwidth: bool,
    /// `"Relayed · Low-Bandwidth"` HUD pill when relayed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relayed_pill: Option<&'static str>,
    /// Stable lowercase viewer audio state slug (`off`, `waiting`, `receiving`, `muted`, ...).
    pub sound_state: &'static str,
    /// Stable viewer audio state numeric code (`SOUND_STATE_*`).
    pub sound_state_code: u8,
    /// Stable lowercase viewer quality preset slug (`auto`, `crisp_text`, `low_latency_motion`).
    pub quality_preset: &'static str,
    /// Stable viewer quality preset numeric code (`QUALITY_PRESET_*`).
    pub quality_preset_code: u8,
    /// Stable lowercase uplink microphone state slug.
    pub mic_state: &'static str,
    /// Stable uplink microphone state numeric code (`MIC_STATE_*`).
    pub mic_state_code: u8,
    /// Stable lowercase uplink camera state slug.
    pub camera_state: &'static str,
    /// Stable uplink camera state numeric code (`CAMERA_STATE_*`).
    pub camera_state_code: u8,
    /// Current uplink camera lens facing (`CAMERA_FACING_FRONT` = 0, `CAMERA_FACING_BACK` = 1).
    pub camera_facing: u8,
}

impl Default for ProbeStatsSnapshot {
    fn default() -> Self {
        Self {
            status: "waiting",
            fps: 0.0,
            bitrate_mbps: 0.0,
            decode_ms: 0.0,
            rtt_ms: 0.0,
            frames_rendered: 0,
            zero_copy: false,
            backend: "mediacodec-hevc".to_owned(),
            notice: None,
            width: 0,
            height: 0,
            last_frame_id: 0,
            surface_attached: false,
            listen_port: 24940,
            dial_host: None,
            peer_addr: None,
            control_elsewhere: false,
            transport: None,
            pinned: false,
            cursor: None,
            carrier_tier_slug: "unavailable",
            carrier_tier_code: plugged_in_protocol::CarrierTier::Unavailable.to_code(),
            is_relayed_low_bandwidth: false,
            relayed_pill: None,
            sound_state: "unavailable",
            sound_state_code: SOUND_STATE_UNAVAILABLE,
            quality_preset: "auto",
            quality_preset_code: QUALITY_PRESET_AUTO,
            mic_state: "unavailable",
            mic_state_code: MIC_STATE_UNAVAILABLE,
            camera_state: "unavailable",
            camera_state_code: CAMERA_STATE_UNAVAILABLE,
            camera_facing: CAMERA_FACING_FRONT,
        }
    }
}

/// Unified viewer session backend supporting both legacy unpinned [`ScreenShareHandle`] and
/// Seat v2 dual-channel mutually-pinned [`PinnedViewerHandle`].
pub enum ViewerSessionBackend {
    Legacy(ScreenShareHandle),
    Pinned {
        handle: PinnedViewerHandle,
        telemetry: Arc<TelemetryHub>,
    },
}

impl ViewerSessionBackend {
    /// Forward one 32-byte wire [`InputEvent`] (uses zero-hop `DirectInputState` on pinned).
    pub fn forward_input(&self, ev: InputEvent) {
        match self {
            Self::Legacy(h) => h.send(SessionCommand::ForwardInput(ev)),
            Self::Pinned { handle, .. } => handle.forward_input(ev),
        }
    }

    /// Send an ungated 3x redundant `ReleaseAll` burst.
    pub fn release_all_now(&self) {
        match self {
            Self::Legacy(h) => h.send(SessionCommand::ReleaseAllNow),
            Self::Pinned { handle, .. } => handle.release_all_now(),
        }
    }

    /// Mobile network transition (`NWPathMonitor` / `ConnectivityManager`): rebind the pinned
    /// viewer's `quinn` endpoints and its active Tier 3 `iroh` rig (Wi-Fi <-> cellular).
    /// No-op on the legacy unpinned backend.
    pub fn notify_network_change(
        &self,
        kind: plugged_in_protocol::MobileNetworkKind,
        network_id: Option<String>,
    ) {
        if let Self::Pinned { handle, .. } = self {
            handle.notify_network_change(kind, network_id);
        }
    }

    /// Request an immediate recovery IDR keyframe from the host.
    pub fn force_keyframe(&self) {
        match self {
            Self::Legacy(h) => h.send(SessionCommand::ForceKeyframe),
            Self::Pinned { handle, .. } => handle.force_keyframe(),
        }
    }

    /// Report compositor/vsync presentation confirmation for `frame_id`.
    pub fn frame_presented(&self, frame_id: u32, present_ts_us: u64) {
        match self {
            Self::Legacy(h) => h.frame_presented(frame_id, present_ts_us),
            Self::Pinned { handle, .. } => handle.frame_presented(frame_id, present_ts_us),
        }
    }

    /// Report that an unrendered frame was coalesced in the renderer's latest-frame-wins slot.
    pub fn frame_overwritten(&self) {
        if let Self::Pinned { handle, .. } = self {
            handle.frame_overwritten();
        }
    }

    /// Dump the always-on ~1 MiB `rtrb` flight-recorder ring to `path`.
    pub fn dump_flight_recorder(&self, path: PathBuf, reason: String) {
        match self {
            Self::Legacy(h) => h.dump_flight_recorder(path, reason),
            Self::Pinned { telemetry, .. } => {
                let _ = telemetry.dump_flight_recorder(&path, &reason);
            }
        }
    }

    /// Access the pinned session's [`TelemetryHub`], if running in Seat v2 pinned mode.
    #[must_use]
    pub fn pinned_telemetry(&self) -> Option<&Arc<TelemetryHub>> {
        match self {
            Self::Legacy(_) => None,
            Self::Pinned { telemetry, .. } => Some(telemetry),
        }
    }

    /// Current viewer audio playback state (`None` on legacy unpinned sessions).
    #[must_use]
    pub fn sound_state(&self) -> Option<SoundState> {
        match self {
            Self::Legacy(_) => None,
            Self::Pinned { handle, .. } => handle.sound_state(),
        }
    }

    /// Mute or unmute local viewer audio playback without changing screen/input grants.
    pub fn set_audio_muted(&self, muted: bool) {
        if let Self::Pinned { handle, .. } = self {
            handle.set_audio_muted(muted);
        }
    }

    /// Cancel a pending viewer sound request even if the first packet races the click.
    pub fn cancel_sound_request(&self) {
        if let Self::Pinned { handle, .. } = self {
            handle.cancel_sound_request();
        }
    }

    /// Current viewer quality preset (`None` on legacy unpinned sessions).
    #[must_use]
    pub fn quality_preset(&self) -> Option<QualityPreset> {
        match self {
            Self::Legacy(_) => None,
            Self::Pinned { handle, .. } => Some(handle.quality_preset()),
        }
    }

    /// Update the viewer's live quality preset. Returns `true` on a pinned session.
    pub fn set_quality_preset(&self, preset: QualityPreset) -> bool {
        match self {
            Self::Legacy(_) => false,
            Self::Pinned { handle, .. } => {
                handle.set_quality_preset(preset);
                true
            }
        }
    }

    /// Gracefully shut down the underlying session.
    pub fn shutdown(&self) {
        match self {
            Self::Legacy(h) => h.shutdown(),
            Self::Pinned { handle, .. } => handle.shutdown(),
        }
    }
}

/// Metadata recorded into the mobile viewer's `SessionMeta` event on pinned session teardown so
/// `plugged-in-bench analyze-trace` reports exact `handshake_ms`, `time_to_first_frame_ms`,
/// `network_path`, and `env_state`.
#[derive(Debug, Clone)]
pub struct MobileSessionMetaContext {
    pub os: &'static str,
    pub path_kind_slug: &'static str,
    pub network_path_json: &'static str,
    pub direction: ScreenDialDirection,
    pub start_us: u64,
}

impl MobileSessionMetaContext {
    /// Build a context from a [`ViewerSessionGrant`] and platform OS label (`"ios"` / `"android"`).
    #[must_use]
    pub fn from_grant(os: &'static str, grant: &ViewerSessionGrant) -> Self {
        let is_tailscale = grant
            .control_candidates
            .first()
            .is_some_and(|c| c.kind == CandidateKind::Tailscale);
        let (path_kind_slug, network_path_json) = if is_tailscale {
            ("tailscale_direct", r#"{"kind":"tailscale_direct"}"#)
        } else {
            ("direct_lan", r#"{"kind":"direct_lan"}"#)
        };
        Self {
            os,
            path_kind_slug,
            network_path_json,
            direction: grant.direction,
            start_us: now_monotonic_us(),
        }
    }

    /// Emit the viewer `SessionMeta` event and flush telemetry producers.
    pub fn emit_to_hub(
        &self,
        hub: &TelemetryHub,
        width: u32,
        height: u32,
        connected_us: u64,
        first_frame_us: u64,
        thermal: &str,
    ) {
        let handshake_ms = if connected_us > self.start_us {
            (connected_us - self.start_us) as f64 / 1_000.0
        } else {
            0.0
        };
        let time_to_first_frame_ms = if first_frame_us > self.start_us {
            (first_frame_us - self.start_us) as f64 / 1_000.0
        } else {
            0.0
        };
        let direction_slug = match self.direction {
            ScreenDialDirection::ViewerDialsHost => "viewer_dials_host",
            ScreenDialDirection::HostDialsViewer => "host_dials_viewer",
        };
        let (w, h) = if width > 0 && height > 0 {
            (width, height)
        } else {
            (1920, 1080)
        };
        let ev = TraceEvent::new(
            now_monotonic_us(),
            TraceRole::Viewer,
            TraceEventKind::SessionMeta {
                git_sha: String::new(),
                os: self.os.to_owned(),
                codec: "hevc".to_owned(),
                source: "mobile-probe".to_owned(),
                width: w,
                height: h,
                target_fps: 60,
                path_kind: self.path_kind_slug.to_owned(),
                hybrid_pq: false,
                protocol: "seat-v2".to_owned(),
                sndbuf_bytes: 0,
                rcvbuf_bytes: 0,
                handshake_ms,
                time_to_first_frame_ms,
            },
        )
        .with_tag("network_path_json", self.network_path_json)
        .with_tag("dial_direction", direction_slug)
        .with_tag("viewer_thermal", thermal)
        .with_tag("foreground", "true")
        .with_tag("readback_mode", "off")
        .with_tag("readback_overhead_us", "0");
        hub.emit_trace_event(ev);
        hub.flush_and_drain();
    }
}

/// Map [`SessionLinkStatus`] to a stable lowercase wire string for JSON telemetry.
#[must_use]
pub const fn link_status_str(status: SessionLinkStatus) -> &'static str {
    match status {
        SessionLinkStatus::Waiting => "waiting",
        SessionLinkStatus::Reconnecting => "reconnecting",
        SessionLinkStatus::Live => "live",
        SessionLinkStatus::IdleSkipping => "idle_skipping",
        SessionLinkStatus::Degraded => "degraded",
    }
}

/// Translate a normalized mobile touch event (`norm_x, norm_y in [0.0, 1.0]`) into up to two
/// fixed-size 32-byte wire [`InputEvent`]s (`MouseAbs` + optional left `MouseButton` down/up).
#[must_use]
pub fn touch_to_input_events(
    seq: &AtomicU64,
    action: i32,
    norm_x: f32,
    norm_y: f32,
    ts_us: u64,
) -> [Option<InputEvent>; 2] {
    let abs_x = (norm_x.clamp(0.0, 1.0) * 65535.0).round() as i32;
    let abs_y = (norm_y.clamp(0.0, 1.0) * 65535.0).round() as i32;

    match action {
        TOUCH_ACTION_DOWN => {
            let s1 = seq.fetch_add(1, Ordering::Relaxed) + 1;
            let s2 = seq.fetch_add(1, Ordering::Relaxed) + 1;
            [
                Some(InputEvent::new(
                    s1,
                    ts_us,
                    InputKind::MouseAbs,
                    0,
                    abs_x,
                    abs_y,
                )),
                Some(InputEvent::new(s2, ts_us, InputKind::MouseButton, 0, 1, 0)),
            ]
        }
        TOUCH_ACTION_MOVE => {
            let s1 = seq.fetch_add(1, Ordering::Relaxed) + 1;
            [
                Some(InputEvent::new(
                    s1,
                    ts_us,
                    InputKind::MouseAbs,
                    0,
                    abs_x,
                    abs_y,
                )),
                None,
            ]
        }
        TOUCH_ACTION_UP | TOUCH_ACTION_CANCEL => {
            let s1 = seq.fetch_add(1, Ordering::Relaxed) + 1;
            let s2 = seq.fetch_add(1, Ordering::Relaxed) + 1;
            [
                Some(InputEvent::new(
                    s1,
                    ts_us,
                    InputKind::MouseAbs,
                    0,
                    abs_x,
                    abs_y,
                )),
                Some(InputEvent::new(s2, ts_us, InputKind::MouseButton, 0, 0, 0)),
            ]
        }
        _ => [None, None],
    }
}

/// Assign the next shared monotonic sequence number from `seq` to an `InputEvent` produced by
/// a gesture or viewport state machine so touch, Pencil, mouse, scroll, and keyboard inputs never
/// collide in per-button stale-sequence checks.
#[inline]
#[must_use]
pub fn stamp_event_seq(seq: &AtomicU64, mut ev: InputEvent) -> InputEvent {
    ev.seq = seq.fetch_add(1, Ordering::Relaxed) + 1;
    ev
}

/// Assign the next shared monotonic sequence number from `seq` and overwrite `ts_us` with the
/// shared [`now_monotonic_us`] session clock timestamp so forwarded gesture events share one
/// clock origin with direct keyboard and pointer telemetry.
#[inline]
#[must_use]
pub fn stamp_event_seq_and_time(seq: &AtomicU64, mut ev: InputEvent, ts_us: u64) -> InputEvent {
    ev.seq = seq.fetch_add(1, Ordering::Relaxed) + 1;
    ev.ts_us = ts_us;
    ev
}

/// Construct a normalized absolute pointer move (`MouseAbs`, `0..=65535`).
#[must_use]
pub fn make_pointer_move_event(
    seq: &AtomicU64,
    norm_x: f32,
    norm_y: f32,
    ts_us: u64,
) -> InputEvent {
    let s = seq.fetch_add(1, Ordering::Relaxed) + 1;
    let abs_x = (norm_x.clamp(0.0, 1.0) * 65535.0).round() as i32;
    let abs_y = (norm_y.clamp(0.0, 1.0) * 65535.0).round() as i32;
    InputEvent::new(s, ts_us, InputKind::MouseAbs, 0, abs_x, abs_y)
}

/// Construct a mouse button press/release event (`button`: `0=left`, `1=right`, `2=middle`).
#[must_use]
pub fn make_mouse_button_event(
    seq: &AtomicU64,
    button: u16,
    pressed: bool,
    ts_us: u64,
) -> InputEvent {
    let s = seq.fetch_add(1, Ordering::Relaxed) + 1;
    InputEvent::new(
        s,
        ts_us,
        InputKind::MouseButton,
        button,
        i32::from(pressed),
        0,
    )
}

/// Construct a continuous pixel-precision scroll event (`dx_px`, `dy_px` encoded Q8.8 fixed point).
#[must_use]
pub fn make_scroll_continuous_event(
    seq: &AtomicU64,
    dx_px: f32,
    dy_px: f32,
    phase_code: i32,
    ts_us: u64,
) -> InputEvent {
    let s = seq.fetch_add(1, Ordering::Relaxed) + 1;
    let phase = match phase_code {
        SCROLL_PHASE_BEGAN => ScrollPhase::Began,
        SCROLL_PHASE_ENDED => ScrollPhase::Ended,
        SCROLL_PHASE_CANCELLED => ScrollPhase::Cancelled,
        _ => ScrollPhase::Changed,
    };
    let dx_fixed = (dx_px.clamp(-4096.0, 4096.0) * 256.0).round() as i32;
    let dy_fixed = (dy_px.clamp(-4096.0, 4096.0) * 256.0).round() as i32;
    InputEvent::new(
        s,
        ts_us,
        InputKind::ScrollContinuous,
        u16::from(phase as u8),
        dx_fixed,
        dy_fixed,
    )
}

/// Construct a USB HID Usage Page `0x07` key press/release event.
#[must_use]
pub fn make_key_event(seq: &AtomicU64, hid_usage: u16, pressed: bool, ts_us: u64) -> InputEvent {
    let s = seq.fetch_add(1, Ordering::Relaxed) + 1;
    let kind = if pressed {
        InputKind::KeyDown
    } else {
        InputKind::KeyUp
    };
    InputEvent::new(s, ts_us, kind, hid_usage, i32::from(pressed), 0)
}

/// Clean-room mapping from Android `android.view.KeyEvent.KEYCODE_*` integers to canonical
/// USB HID Usage Page `0x07` scancodes (per Android SDK `KeyEvent` + USB HID Usage Tables 1.4).
#[must_use]
pub const fn android_keycode_to_hid(keycode: i32) -> Option<u16> {
    match keycode {
        // Letters A (29) .. Z (54) -> HID 0x04 .. 0x1D
        29..=54 => Some((keycode - 29 + 0x04) as u16),
        // Digits 1 (8) .. 9 (16) -> HID 0x1E .. 0x26; 0 (7) -> HID 0x27
        8..=16 => Some((keycode - 8 + 0x1E) as u16),
        7 => Some(0x27),
        // Control & editing
        66 | 160 => Some(0x28), // ENTER / NUMPAD_ENTER
        111 => Some(0x29),      // ESCAPE
        67 => Some(0x2A),       // DEL (Backspace)
        61 => Some(0x2B),       // TAB
        62 => Some(0x2C),       // SPACE
        69 => Some(0x2D),       // MINUS
        70 => Some(0x2E),       // EQUALS
        71 => Some(0x2F),       // LEFT_BRACKET
        72 => Some(0x30),       // RIGHT_BRACKET
        73 => Some(0x31),       // BACKSLASH
        74 => Some(0x33),       // SEMICOLON
        75 => Some(0x34),       // APOSTROPHE
        68 => Some(0x35),       // GRAVE
        55 => Some(0x36),       // COMMA
        56 => Some(0x37),       // PERIOD
        76 => Some(0x38),       // SLASH
        115 => Some(0x39),      // CAPS_LOCK
        // Function keys F1 (131) .. F12 (142) -> HID 0x3A .. 0x45
        131..=142 => Some((keycode - 131 + 0x3A) as u16),
        // Navigation
        124 => Some(0x49), // INSERT
        122 => Some(0x4A), // MOVE_HOME
        92 => Some(0x4B),  // PAGE_UP
        112 => Some(0x4C), // FORWARD_DEL
        123 => Some(0x4D), // MOVE_END
        93 => Some(0x4E),  // PAGE_DOWN
        22 => Some(0x4F),  // DPAD_RIGHT
        21 => Some(0x50),  // DPAD_LEFT
        20 => Some(0x51),  // DPAD_DOWN
        19 => Some(0x52),  // DPAD_UP
        // Modifiers
        113 => Some(0xE0), // CTRL_LEFT
        59 => Some(0xE1),  // SHIFT_LEFT
        57 => Some(0xE2),  // ALT_LEFT
        117 => Some(0xE3), // META_LEFT
        114 => Some(0xE4), // CTRL_RIGHT
        60 => Some(0xE5),  // SHIFT_RIGHT
        58 => Some(0xE6),  // ALT_RIGHT
        118 => Some(0xE7), // META_RIGHT
        _ => None,
    }
}

/// FFI mobile network kind code: `0` Wi-Fi, `1` cellular, `2` ethernet, anything else offline.
#[must_use]
pub fn mobile_network_kind_from_code(code: i32) -> plugged_in_protocol::MobileNetworkKind {
    use plugged_in_protocol::MobileNetworkKind;
    match code {
        0 => MobileNetworkKind::Wifi,
        1 => MobileNetworkKind::Cellular,
        2 => MobileNetworkKind::Ethernet,
        _ => MobileNetworkKind::Offline,
    }
}

/// Parse a viewer `dial_host` string into a socket address, accepting either `host:port` /
/// `[ipv6]:port` or a bare IPv4/IPv6 literal combined with `default_port`.
#[cfg(any(test, target_os = "ios", target_os = "android"))]
pub(crate) fn parse_dial_addr(raw: &str, default_port: u16) -> Result<SocketAddr, String> {
    if let Ok(sa) = raw.parse::<SocketAddr>() {
        return Ok(sa);
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, default_port));
    }
    Err(format!("invalid dial_host '{raw}'"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugged_in_protocol::CursorOwner;

    #[test]
    fn parse_dial_addr_accepts_ipv4_and_ipv6_with_or_without_ports() {
        assert_eq!(
            parse_dial_addr("192.168.1.5:9443", 24940).expect("ipv4 with port"),
            "192.168.1.5:9443".parse().expect("expected addr")
        );
        assert_eq!(
            parse_dial_addr("192.168.1.5", 24940).expect("ipv4 default port"),
            "192.168.1.5:24940".parse().expect("expected addr")
        );
        assert_eq!(
            parse_dial_addr("[fd00::1]:9443", 24940).expect("ipv6 with port"),
            "[fd00::1]:9443".parse().expect("expected addr")
        );
        assert_eq!(
            parse_dial_addr("fd00::1", 24940).expect("ipv6 default port"),
            "[fd00::1]:24940".parse().expect("expected addr")
        );
    }

    #[test]
    fn parse_dial_addr_validates_ports() {
        assert_eq!(
            parse_dial_addr("127.0.0.1:65535", 24940).expect("max port"),
            "127.0.0.1:65535".parse().expect("expected addr")
        );
        assert!(parse_dial_addr("127.0.0.1:65536", 24940).is_err());
        assert!(parse_dial_addr("[::1]:65536", 24940).is_err());
        assert!(parse_dial_addr("127.0.0.1:notaport", 24940).is_err());
    }

    #[test]
    fn parse_dial_addr_rejects_invalid_addresses() {
        assert!(parse_dial_addr("", 24940).is_err());
        assert!(parse_dial_addr("not a host", 24940).is_err());
        assert!(parse_dial_addr("example.com:24940", 24940).is_err());
        assert!(parse_dial_addr("::1:24940", 24940).is_err());
    }

    #[test]
    fn touch_down_move_up_translates_to_clamped_mouse_abs_and_button() {
        let seq = AtomicU64::new(0);

        let down = touch_to_input_events(&seq, TOUCH_ACTION_DOWN, 0.5, 1.5, 1_000);
        let ev0 = down[0].expect("mouse abs");
        let ev1 = down[1].expect("mouse button down");
        assert_eq!(ev0.seq, 1);
        assert_eq!(ev0.kind, InputKind::MouseAbs);
        assert_eq!(ev0.val_a, 32768);
        assert_eq!(ev0.val_b, 65535);
        assert_eq!(ev1.seq, 2);
        assert_eq!(ev1.kind, InputKind::MouseButton);
        assert_eq!(ev1.code, 0);
        assert_eq!(ev1.val_a, 1);

        let mv = touch_to_input_events(&seq, TOUCH_ACTION_MOVE, -0.25, 0.0, 2_000);
        let ev2 = mv[0].expect("mouse move");
        assert!(mv[1].is_none());
        assert_eq!(ev2.seq, 3);
        assert_eq!(ev2.val_a, 0);
        assert_eq!(ev2.val_b, 0);

        let up = touch_to_input_events(&seq, TOUCH_ACTION_UP, 1.0, 0.25, 3_000);
        let ev3 = up[0].expect("mouse abs on up");
        let ev4 = up[1].expect("mouse button up");
        assert_eq!(ev3.seq, 4);
        assert_eq!(ev4.seq, 5);
        assert_eq!(ev4.kind, InputKind::MouseButton);
        assert_eq!(ev4.val_a, 0);
    }

    #[test]
    fn stats_snapshot_serializes_required_keys() {
        let snap = ProbeStatsSnapshot {
            status: link_status_str(SessionLinkStatus::Live),
            fps: 60.0,
            bitrate_mbps: 12.5,
            decode_ms: 2.3,
            rtt_ms: 4.1,
            frames_rendered: 120,
            zero_copy: true,
            backend: "mediacodec-qti-hevc".to_owned(),
            notice: Some("connected".to_owned()),
            pinned: true,
            ..ProbeStatsSnapshot::default()
        };
        let json = serde_json::to_string(&snap).expect("serialize stats json");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("parse json");
        assert_eq!(parsed["status"], "live");
        assert_eq!(parsed["fps"], 60.0);
        assert_eq!(parsed["bitrate_mbps"], 12.5);
        assert_eq!(parsed["decode_ms"], 2.3);
        assert_eq!(parsed["rtt_ms"], 4.1);
        assert_eq!(parsed["frames_rendered"], 120);
        assert_eq!(parsed["zero_copy"], true);
        assert_eq!(parsed["backend"], "mediacodec-qti-hevc");
        assert_eq!(parsed["notice"], "connected");
        assert_eq!(parsed["pinned"], true);
        assert!(parsed.get("cursor").is_none());
    }

    #[test]
    fn cursor_snapshot_enforces_single_owner_rule() {
        let mut upd = CursorUpdate::new(true, 0.25, 0.75, CursorShape::IBeam, 4.0, 8.0, 2.0, 7);
        let snap = CursorSnapshot::from_update(upd);
        assert!(snap.visible);
        assert!(snap.has_position);
        assert_eq!(snap.shape, "ibeam");
        assert_eq!(snap.seq, 7);
        let packed_vis = CursorSnapshot::pack_u64(upd);
        assert_ne!(packed_vis & CursorSnapshot::PACKED_BIT_VISIBLE, 0);
        assert_ne!(packed_vis & CursorSnapshot::PACKED_BIT_HAS_POSITION, 0);
        assert_eq!((packed_vis >> 42) & 0x003F_FFFF, 7);

        // Embedded-in-video with real coordinates keeps overlay hidden while preserving position.
        upd.owner = CursorOwner::EmbeddedInVideo;
        let hidden = CursorSnapshot::from_update(upd);
        assert!(!hidden.visible);
        assert!(hidden.has_position);
        let packed_embedded = CursorSnapshot::pack_u64(upd);
        assert_eq!(packed_embedded & CursorSnapshot::PACKED_BIT_VISIBLE, 0);
        assert_ne!(packed_embedded & CursorSnapshot::PACKED_BIT_HAS_POSITION, 0);
        assert_eq!(packed_embedded & 0xFFFF, (0.25f32 * 65535.0).round() as u64);
        assert_eq!(
            (packed_embedded >> 16) & 0xFFFF,
            (0.75f32 * 65535.0).round() as u64
        );

        // Embedded sentinel with CursorShape::Hidden carries neither overlay visibility nor position.
        let sentinel = CursorUpdate::embedded_in_video(9);
        let sentinel_snap = CursorSnapshot::from_update(sentinel);
        assert!(!sentinel_snap.visible);
        assert!(!sentinel_snap.has_position);
        let packed_sentinel = CursorSnapshot::pack_u64(sentinel);
        assert_eq!(packed_sentinel & CursorSnapshot::PACKED_BIT_VISIBLE, 0);
        assert_eq!(packed_sentinel & CursorSnapshot::PACKED_BIT_HAS_POSITION, 0);
        assert_eq!((packed_sentinel >> 42) & 0x003F_FFFF, 9);
    }

    #[test]
    fn stamp_event_seq_and_time_aligns_timestamp_to_session_clock() {
        let seq = AtomicU64::new(10);
        let ev = InputEvent::new(1, 999_999, InputKind::MouseAbs, 0, 100, 200);
        let stamped = stamp_event_seq_and_time(&seq, ev, 42_000);
        assert_eq!(stamped.seq, 11);
        assert_eq!(stamped.ts_us, 42_000);
        assert_eq!(stamped.val_a, 100);
        assert_eq!(stamped.val_b, 200);
    }

    #[test]
    fn android_keycode_to_hid_maps_letters_arrows_and_modifiers() {
        assert_eq!(android_keycode_to_hid(29), Some(0x04)); // A
        assert_eq!(android_keycode_to_hid(54), Some(0x1D)); // Z
        assert_eq!(android_keycode_to_hid(66), Some(0x28)); // Enter
        assert_eq!(android_keycode_to_hid(111), Some(0x29)); // Escape
        assert_eq!(android_keycode_to_hid(19), Some(0x52)); // Up
        assert_eq!(android_keycode_to_hid(113), Some(0xE0)); // Left Ctrl
        assert_eq!(android_keycode_to_hid(117), Some(0xE3)); // Left Meta
        assert_eq!(android_keycode_to_hid(9999), None);
    }

    #[test]
    fn sound_state_codes_and_strings_match_session_enum() {
        let all = [
            (SoundState::Off, SOUND_STATE_OFF, "off"),
            (SoundState::Waiting, SOUND_STATE_WAITING, "waiting"),
            (SoundState::Receiving, SOUND_STATE_RECEIVING, "receiving"),
            (SoundState::Muted, SOUND_STATE_MUTED, "muted"),
            (SoundState::Stopped, SOUND_STATE_STOPPED, "stopped"),
            (
                SoundState::AwaitingHost,
                SOUND_STATE_AWAITING_HOST,
                "awaiting_host",
            ),
            (SoundState::TimedOut, SOUND_STATE_TIMED_OUT, "timed_out"),
            (
                SoundState::Unavailable,
                SOUND_STATE_UNAVAILABLE,
                "unavailable",
            ),
            (
                SoundState::OutputFailed,
                SOUND_STATE_OUTPUT_FAILED,
                "output_failed",
            ),
            (
                SoundState::CaptureFailed,
                SOUND_STATE_CAPTURE_FAILED,
                "capture_failed",
            ),
            (
                SoundState::Interrupted,
                SOUND_STATE_INTERRUPTED,
                "interrupted",
            ),
        ];
        for (state, code, label) in all {
            assert_eq!(sound_state_code(state), state as u8);
            assert_eq!(sound_state_code(state), code);
            assert_eq!(sound_state_str(state), label);
        }
        let snap = ProbeStatsSnapshot::default();
        let json: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&snap).expect("json")).expect("parse");
        assert_eq!(json["sound_state"], "unavailable");
        assert_eq!(json["sound_state_code"], SOUND_STATE_UNAVAILABLE);
        assert_eq!(json["quality_preset"], "auto");
        assert_eq!(json["quality_preset_code"], QUALITY_PRESET_AUTO);
        assert_eq!(json["mic_state"], "unavailable");
        assert_eq!(json["mic_state_code"], MIC_STATE_UNAVAILABLE);
        assert_eq!(json["camera_state"], "unavailable");
        assert_eq!(json["camera_state_code"], CAMERA_STATE_UNAVAILABLE);
        assert_eq!(json["camera_facing"], CAMERA_FACING_FRONT);
    }

    #[test]
    fn quality_preset_codes_strings_and_invalid_rejection() {
        let cases = [
            (QualityPreset::Auto, QUALITY_PRESET_AUTO, "auto"),
            (
                QualityPreset::CrispText,
                QUALITY_PRESET_CRISP_TEXT,
                "crisp_text",
            ),
            (
                QualityPreset::LowLatencyMotion,
                QUALITY_PRESET_LOW_LATENCY_MOTION,
                "low_latency_motion",
            ),
        ];
        for (preset, code, label) in cases {
            assert_eq!(quality_preset_code(preset), code);
            assert_eq!(quality_preset_from_code(i32::from(code)), Some(preset));
            assert_eq!(quality_preset_str(preset), label);
        }
        assert_eq!(quality_preset_from_code(-1), None);
        assert_eq!(quality_preset_from_code(3), None);
        assert_eq!(quality_preset_from_code(99), None);
    }

    #[test]
    fn mic_state_derivation_and_strings_cover_all_states() {
        assert_eq!(derive_mic_state(false, false, false, false), MIC_STATE_OFF);
        assert_eq!(
            derive_mic_state(true, false, false, false),
            MIC_STATE_AWAITING_HOST
        );
        assert_eq!(derive_mic_state(true, true, false, false), MIC_STATE_LIVE);
        assert_eq!(derive_mic_state(false, true, false, false), MIC_STATE_MUTED);
        assert_eq!(derive_mic_state(true, true, true, false), MIC_STATE_OFF);
        assert_eq!(
            derive_mic_state(true, true, false, true),
            MIC_STATE_CAPTURE_FAILED
        );
        assert_eq!(
            derive_mic_state(false, false, true, true),
            MIC_STATE_CAPTURE_FAILED
        );

        assert_eq!(mic_state_str(MIC_STATE_OFF), "off");
        assert_eq!(mic_state_str(MIC_STATE_AWAITING_HOST), "awaiting_host");
        assert_eq!(mic_state_str(MIC_STATE_LIVE), "live");
        assert_eq!(mic_state_str(MIC_STATE_MUTED), "muted");
        assert_eq!(mic_state_str(MIC_STATE_UNAVAILABLE), "unavailable");
        assert_eq!(mic_state_str(MIC_STATE_CAPTURE_FAILED), "capture_failed");
        assert_eq!(mic_state_str(255), "unavailable");
    }

    #[test]
    fn camera_state_facing_and_rotation_conversions() {
        assert_eq!(
            derive_camera_state(false, false, false, false),
            CAMERA_STATE_OFF
        );
        assert_eq!(
            derive_camera_state(true, false, false, false),
            CAMERA_STATE_AWAITING_HOST
        );
        assert_eq!(
            derive_camera_state(true, true, false, false),
            CAMERA_STATE_LIVE
        );
        assert_eq!(
            derive_camera_state(false, true, false, false),
            CAMERA_STATE_MUTED
        );
        assert_eq!(
            derive_camera_state(true, true, true, false),
            CAMERA_STATE_OFF
        );
        assert_eq!(
            derive_camera_state(true, true, false, true),
            CAMERA_STATE_CAPTURE_FAILED
        );

        assert_eq!(camera_state_str(CAMERA_STATE_OFF), "off");
        assert_eq!(
            camera_state_str(CAMERA_STATE_AWAITING_HOST),
            "awaiting_host"
        );
        assert_eq!(camera_state_str(CAMERA_STATE_LIVE), "live");
        assert_eq!(camera_state_str(CAMERA_STATE_MUTED), "muted");
        assert_eq!(camera_state_str(CAMERA_STATE_UNAVAILABLE), "unavailable");
        assert_eq!(
            camera_state_str(CAMERA_STATE_CAPTURE_FAILED),
            "capture_failed"
        );
        assert_eq!(camera_state_str(42), "unavailable");

        assert_eq!(camera_facing_code(CameraFacing::Front), CAMERA_FACING_FRONT);
        assert_eq!(camera_facing_code(CameraFacing::Rear), CAMERA_FACING_BACK);
        assert_eq!(camera_facing_from_code(0), Some(CameraFacing::Front));
        assert_eq!(camera_facing_from_code(1), Some(CameraFacing::Rear));
        assert_eq!(camera_facing_from_code(-1), None);
        assert_eq!(camera_facing_from_code(2), None);

        assert_eq!(camera_rotation_from_degrees(0), Some(CameraRotation::Deg0));
        assert_eq!(
            camera_rotation_from_degrees(90),
            Some(CameraRotation::Deg90)
        );
        assert_eq!(
            camera_rotation_from_degrees(180),
            Some(CameraRotation::Deg180)
        );
        assert_eq!(
            camera_rotation_from_degrees(270),
            Some(CameraRotation::Deg270)
        );
        assert_eq!(camera_rotation_from_degrees(45), None);
        assert_eq!(camera_rotation_from_degrees(-90), None);
    }

    #[test]
    fn camera_nv12_geometry_validation_and_strided_packing() {
        assert_eq!(min_strided_plane_len(640, 640, 480), Some(640 * 480));
        assert_eq!(min_strided_plane_len(704, 640, 480), Some(704 * 479 + 640));
        assert_eq!(min_strided_plane_len(639, 640, 480), None);
        assert_eq!(min_strided_plane_len(640, 640, 0), None);
        assert_eq!(min_strided_plane_len(640, 0, 10), None);
        assert_eq!(min_strided_plane_len(usize::MAX, 16, 4), None);

        // Exact strided tail length (no trailing padding after final row) succeeds.
        let y_min = 704 * 479 + 640;
        let uv_min = 704 * 239 + 640;
        let layout = validate_camera_nv12_ffi(640, 480, 704, 704, y_min, uv_min, 1, 90)
            .expect("valid layout");
        assert_eq!(layout.width, 640);
        assert_eq!(layout.height, 480);
        assert_eq!(layout.y_min_len, y_min);
        assert_eq!(layout.uv_min_len, uv_min);
        assert_eq!(layout.facing, CameraFacing::Rear);
        assert_eq!(layout.rotation, CameraRotation::Deg90);

        // Reject out-of-range, odd, short stride, short plane, invalid facing/rotation.
        assert!(validate_camera_nv12_ffi(14, 16, 16, 16, 1024, 1024, 0, 0).is_none());
        assert!(validate_camera_nv12_ffi(3842, 16, 3842, 3842, 100_000, 100_000, 0, 0).is_none());
        assert!(validate_camera_nv12_ffi(641, 480, 641, 641, 400_000, 200_000, 0, 0).is_none());
        assert!(validate_camera_nv12_ffi(640, 481, 640, 640, 400_000, 200_000, 0, 0).is_none());
        assert!(validate_camera_nv12_ffi(640, 480, 638, 640, y_min, uv_min, 0, 0).is_none());
        assert!(validate_camera_nv12_ffi(640, 480, 704, 704, y_min - 1, uv_min, 0, 0).is_none());
        assert!(validate_camera_nv12_ffi(640, 480, 704, 704, y_min, uv_min - 1, 0, 0).is_none());
        assert!(validate_camera_nv12_ffi(640, 480, 704, 704, y_min, uv_min, 2, 0).is_none());
        assert!(validate_camera_nv12_ffi(640, 480, 704, 704, y_min, uv_min, 0, 135).is_none());

        // Verify strided packing omits padding bytes and handles trimmed final row.
        let src = vec![
            1, 2, 3, 4, 99, 99, // row 0 (width=4, stride=6)
            5, 6, 7, 8, 88, 88, // row 1
            9, 10, 11, 12, // row 2 (trimmed tail: 6*2 + 4 = 16 bytes)
        ];
        let mut dst = Vec::new();
        pack_strided_plane(&src, 4, 3, 6, &mut dst);
        assert_eq!(dst, vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
    }

    #[cfg(test)]
    mod camera_runtime_tests {
        use super::*;
        use plugged_in_session::camera::{
            CameraGrant, CameraTrack, TAG_UCF1, TAG_UCP1, TAG_UCQ1, TAG_UCX1, desktop_camera_track,
        };
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicBool, AtomicUsize};

        /// Minimal valid Annex-B SPS + PPS + IDR payload accepted by `ViewerCameraController`.
        fn fake_idr_access_unit() -> Vec<u8> {
            vec![
                0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1E, // SPS
                0x00, 0x00, 0x00, 0x01, 0x68, 0xCE, 0x38, 0x80, // PPS
                0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x00, // IDR slice
            ]
        }

        fn build_ucq1(
            track: CameraTrack,
            seq: u64,
            facing: CameraFacing,
            acked_mute_gen: u64,
        ) -> [u8; 30] {
            let mut out = [0u8; 30];
            out[..4].copy_from_slice(&TAG_UCQ1);
            out[4] = track.codec as u8;
            out[5..13].copy_from_slice(&track.generation.get().to_le_bytes());
            out[13..21].copy_from_slice(&seq.to_le_bytes());
            out[21] = facing as u8;
            out[22..30].copy_from_slice(&acked_mute_gen.to_le_bytes());
            out
        }

        fn build_ucf1(track: CameraTrack, facing: CameraFacing, seq: u64) -> [u8; 21] {
            let mut out = [0u8; 21];
            out[..4].copy_from_slice(&TAG_UCF1);
            out[4] = facing as u8;
            out[5..13].copy_from_slice(&track.generation.get().to_le_bytes());
            out[13..21].copy_from_slice(&seq.to_le_bytes());
            out
        }

        fn build_ucp1(track: CameraTrack, seq: u64) -> [u8; 21] {
            let mut out = [0u8; 21];
            out[..4].copy_from_slice(&TAG_UCP1);
            out[4] = track.codec as u8;
            out[5..13].copy_from_slice(&track.generation.get().to_le_bytes());
            out[13..21].copy_from_slice(&seq.to_le_bytes());
            out
        }

        fn build_ucx1(track: CameraTrack) -> [u8; 13] {
            let mut out = [0u8; 13];
            out[..4].copy_from_slice(&TAG_UCX1);
            out[4] = track.codec as u8;
            out[5..13].copy_from_slice(&track.generation.get().to_le_bytes());
            out
        }

        #[derive(Clone, Copy, Debug)]
        struct ObservedEncode {
            y_ptr: usize,
            y_len: usize,
            y_stride: usize,
            uv_ptr: usize,
            uv_len: usize,
            uv_stride: usize,
        }

        struct MockEnc {
            alive: Arc<AtomicBool>,
            reset_calls: Arc<AtomicUsize>,
            encoded_frames: Arc<AtomicUsize>,
            observed: Arc<Mutex<Vec<ObservedEncode>>>,
        }

        impl Drop for MockEnc {
            fn drop(&mut self) {
                self.alive.store(false, Ordering::Release);
            }
        }

        impl CameraFrameEncoder for MockEnc {
            fn encode_nv12(
                &mut self,
                y: &[u8],
                uv: &[u8],
                width: u32,
                height: u32,
                y_stride: usize,
                uv_stride: usize,
                capture_ts_us: u64,
                _force_keyframe: bool,
            ) -> Result<Option<CameraEncodedFrame>, String> {
                self.encoded_frames.fetch_add(1, Ordering::AcqRel);
                self.observed
                    .lock()
                    .expect("observed lock")
                    .push(ObservedEncode {
                        y_ptr: y.as_ptr() as usize,
                        y_len: y.len(),
                        y_stride,
                        uv_ptr: uv.as_ptr() as usize,
                        uv_len: uv.len(),
                        uv_stride,
                    });
                Ok(Some(CameraEncodedFrame {
                    data: fake_idr_access_unit(),
                    sps_pps: Vec::new(),
                    width: u16::try_from(width).expect("u16 width"),
                    height: u16::try_from(height).expect("u16 height"),
                    capture_ts_us,
                    is_keyframe: true,
                }))
            }
            fn set_bitrate_kbps(&mut self, _bitrate_kbps: u32) -> Result<(), String> {
                Ok(())
            }
            fn reset(&mut self) {
                self.reset_calls.fetch_add(1, Ordering::AcqRel);
            }
        }

        struct TestRig {
            runtime: MobileCameraRuntime<MockEnc>,
            grant: CameraGrant,
            track: CameraTrack,
            alive: Arc<AtomicBool>,
            reset_calls: Arc<AtomicUsize>,
            encoded_frames: Arc<AtomicUsize>,
            observed: Arc<Mutex<Vec<ObservedEncode>>>,
            created: Arc<AtomicUsize>,
            y: Vec<u8>,
            uv: Vec<u8>,
        }

        impl TestRig {
            fn new(seed: u8) -> Self {
                let alive = Arc::new(AtomicBool::new(false));
                let reset_calls = Arc::new(AtomicUsize::new(0));
                let encoded_frames = Arc::new(AtomicUsize::new(0));
                let created = Arc::new(AtomicUsize::new(0));
                let observed = Arc::new(Mutex::new(Vec::new()));

                let a = Arc::clone(&alive);
                let r = Arc::clone(&reset_calls);
                let e = Arc::clone(&encoded_frames);
                let c = Arc::clone(&created);
                let o = Arc::clone(&observed);

                let track = desktop_camera_track(&[seed; 32]);
                let (source, grant) = CameraSource::pending(track);
                let runtime = MobileCameraRuntime::new(
                    source,
                    Box::new(move |_w, _h, _fps, _bps| {
                        c.fetch_add(1, Ordering::AcqRel);
                        a.store(true, Ordering::Release);
                        Ok(MockEnc {
                            alive: Arc::clone(&a),
                            reset_calls: Arc::clone(&r),
                            encoded_frames: Arc::clone(&e),
                            observed: Arc::clone(&o),
                        })
                    }),
                );
                Self {
                    runtime,
                    grant,
                    track,
                    alive,
                    reset_calls,
                    encoded_frames,
                    observed,
                    created,
                    y: vec![16u8; 64 * 64],
                    uv: vec![128u8; 64 * 32],
                }
            }

            fn layout(facing: CameraFacing) -> CameraNv12Layout {
                let fc = i32::from(camera_facing_code(facing));
                validate_camera_nv12_ffi(64, 64, 64, 64, 64 * 64, 64 * 32, fc, 0).expect("layout")
            }
        }

        #[test]
        fn mobile_camera_runtime_stays_lazy_without_host_request() {
            let mut rig = TestRig::new(7);
            assert_eq!(rig.runtime.state_code(), CAMERA_STATE_OFF);
            assert_eq!(rig.runtime.facing_code(), CAMERA_FACING_FRONT);
            assert!(!rig.runtime.is_encoder_allocated());
            assert_eq!(rig.created.load(Ordering::Acquire), 0);

            assert!(rig.runtime.set_enabled(true));
            assert_eq!(rig.runtime.state_code(), CAMERA_STATE_AWAITING_HOST);
            let ts = now_monotonic_us();
            assert!(!rig.runtime.push_nv12(
                &rig.y,
                &rig.uv,
                TestRig::layout(CameraFacing::Front),
                ts
            ));
            assert_eq!(rig.created.load(Ordering::Acquire), 0);

            assert_eq!(rig.runtime.flip(), CameraFacing::Rear);
            assert_eq!(rig.runtime.facing_code(), CAMERA_FACING_BACK);
            assert!(rig.runtime.set_enabled(false));
            assert_eq!(rig.runtime.state_code(), CAMERA_STATE_OFF);
            assert!(!rig.runtime.is_encoder_allocated());

            rig.runtime.revoke_and_drop();
            assert!(!rig.alive.load(Ordering::Acquire));
            assert_eq!(rig.reset_calls.load(Ordering::Acquire), 0);
        }

        #[test]
        fn pre_mute_and_zero_timestamp_frames_are_rejected_after_unmute_ack() {
            let mut rig = TestRig::new(11);
            assert!(rig.runtime.set_enabled(true));
            assert!(rig.grant.handle_control(
                &build_ucq1(rig.track, 1, CameraFacing::Front, 0),
                Instant::now(),
                true,
            ));
            assert_eq!(rig.runtime.state_code(), CAMERA_STATE_LIVE);

            // Capture t0 strictly before mute.
            let t0 = now_monotonic_us();
            std::thread::sleep(Duration::from_millis(2));

            // Mute -> unmute -> host acknowledges mute_gen=1.
            assert!(rig.runtime.set_enabled(false));
            assert_eq!(rig.runtime.state_code(), CAMERA_STATE_MUTED);
            std::thread::sleep(Duration::from_millis(2));
            assert!(rig.runtime.set_enabled(true));
            std::thread::sleep(Duration::from_millis(2));
            assert!(rig.grant.handle_control(
                &build_ucq1(rig.track, 2, CameraFacing::Front, 1),
                Instant::now(),
                true,
            ));
            assert_eq!(rig.runtime.state_code(), CAMERA_STATE_LIVE);

            // Zero timestamp must always be rejected.
            assert!(!rig.runtime.push_nv12(
                &rig.y,
                &rig.uv,
                TestRig::layout(CameraFacing::Front),
                0
            ));
            // Delayed pre-mute callback stamped with t0 must be rejected.
            assert!(!rig.runtime.push_nv12(
                &rig.y,
                &rig.uv,
                TestRig::layout(CameraFacing::Front),
                t0
            ));
            assert_eq!(rig.encoded_frames.load(Ordering::Acquire), 0);
            assert!(!rig.alive.load(Ordering::Acquire));

            // Fresh post-unmute frame encodes cleanly (advance past sub-microsecond grant Instant).
            std::thread::sleep(Duration::from_millis(2));
            let t2 = now_monotonic_us();
            assert!(rig.runtime.push_nv12(
                &rig.y,
                &rig.uv,
                TestRig::layout(CameraFacing::Front),
                t2
            ));
            assert_eq!(rig.encoded_frames.load(Ordering::Acquire), 1);
            assert!(rig.alive.load(Ordering::Acquire));
            assert_eq!(rig.reset_calls.load(Ordering::Acquire), 0);

            rig.runtime.revoke_and_drop();
        }

        #[test]
        fn local_flip_clears_queue_drops_encoder_fences_old_lens_and_syncs_host_flip() {
            let mut rig = TestRig::new(22);
            assert!(!rig.runtime.capture_wanted());
            assert!(rig.runtime.set_enabled(true));
            // Local enable without host grant reports AwaitingHost and MUST NOT start capture.
            assert_eq!(rig.runtime.state_code(), CAMERA_STATE_AWAITING_HOST);
            assert!(!rig.runtime.capture_wanted());
            assert!(rig.grant.handle_control(
                &build_ucq1(rig.track, 1, CameraFacing::Front, 0),
                Instant::now(),
                true,
            ));
            assert_eq!(rig.runtime.state_code(), CAMERA_STATE_LIVE);
            assert!(rig.runtime.capture_wanted());

            // Encode one Front frame so encoder is allocated and CameraSource has a queued frame.
            std::thread::sleep(Duration::from_millis(2));
            let t_front = now_monotonic_us();
            assert!(rig.runtime.push_nv12(
                &rig.y,
                &rig.uv,
                TestRig::layout(CameraFacing::Front),
                t_front,
            ));
            assert!(rig.alive.load(Ordering::Acquire));
            assert_eq!(rig.encoded_frames.load(Ordering::Acquire), 1);
            assert_eq!(rig.runtime.ctrl.source().queued_frame_count(), 1);

            // Local flip clears queued frames and drops encoder immediately without enc.reset().
            std::thread::sleep(Duration::from_millis(2));
            assert_eq!(rig.runtime.flip(), CameraFacing::Rear);
            assert_eq!(rig.runtime.facing_code(), CAMERA_FACING_BACK);
            assert_eq!(rig.runtime.ctrl.source().queued_frame_count(), 0);
            assert!(!rig.alive.load(Ordering::Acquire));
            assert!(!rig.runtime.is_encoder_allocated());
            assert_eq!(rig.reset_calls.load(Ordering::Acquire), 0);

            // Delayed Front frame is rejected.
            assert!(!rig.runtime.push_nv12(
                &rig.y,
                &rig.uv,
                TestRig::layout(CameraFacing::Front),
                t_front,
            ));
            // Rear frame is rejected while host still authorises Front.
            let t_rear_early = now_monotonic_us();
            assert!(!rig.runtime.push_nv12(
                &rig.y,
                &rig.uv,
                TestRig::layout(CameraFacing::Rear),
                t_rear_early,
            ));
            assert_eq!(rig.encoded_frames.load(Ordering::Acquire), 1);

            // Host sends UCF1 switching to Rear -> reconcile aligns and fresh Rear frame encodes.
            std::thread::sleep(Duration::from_millis(2));
            assert!(rig.grant.handle_control(
                &build_ucf1(rig.track, CameraFacing::Rear, 2),
                Instant::now(),
                true,
            ));
            std::thread::sleep(Duration::from_millis(2));
            let t_rear_live = now_monotonic_us();
            assert!(rig.runtime.push_nv12(
                &rig.y,
                &rig.uv,
                TestRig::layout(CameraFacing::Rear),
                t_rear_live,
            ));
            assert_eq!(rig.encoded_frames.load(Ordering::Acquire), 2);
            assert!(rig.alive.load(Ordering::Acquire));
            assert_eq!(rig.reset_calls.load(Ordering::Acquire), 0);

            rig.runtime.revoke_and_drop();
        }

        #[test]
        fn local_flip_persists_across_host_pause_resume_and_before_first_grant() {
            // Sequence A: flip BEFORE the first host grant arrives.
            let mut pre_rig = TestRig::new(55);
            assert!(pre_rig.runtime.set_enabled(true));
            assert_eq!(pre_rig.runtime.flip(), CameraFacing::Rear);
            assert_eq!(pre_rig.runtime.facing_code(), CAMERA_FACING_BACK);

            // First host grant arrives with Front: must NOT undo pending local Rear selection.
            assert!(pre_rig.grant.handle_control(
                &build_ucq1(pre_rig.track, 1, CameraFacing::Front, 0),
                Instant::now(),
                true,
            ));
            std::thread::sleep(Duration::from_millis(2));
            assert_eq!(pre_rig.runtime.facing_code(), CAMERA_FACING_BACK);
            let t_pre = now_monotonic_us();
            assert!(!pre_rig.runtime.push_nv12(
                &pre_rig.y,
                &pre_rig.uv,
                TestRig::layout(CameraFacing::Front),
                t_pre,
            ));
            assert_eq!(pre_rig.encoded_frames.load(Ordering::Acquire), 0);

            // Host switches to Rear -> local Rear now matches and encodes cleanly.
            assert!(pre_rig.grant.handle_control(
                &build_ucf1(pre_rig.track, CameraFacing::Rear, 2),
                Instant::now(),
                true,
            ));
            std::thread::sleep(Duration::from_millis(2));
            let t_pre_ok = now_monotonic_us();
            assert!(pre_rig.runtime.push_nv12(
                &pre_rig.y,
                &pre_rig.uv,
                TestRig::layout(CameraFacing::Rear),
                t_pre_ok,
            ));
            assert_eq!(pre_rig.encoded_frames.load(Ordering::Acquire), 1);
            pre_rig.runtime.revoke_and_drop();

            // Sequence B: flip while active on Front, then host pauses and resumes with unchanged Front.
            let mut pause_rig = TestRig::new(66);
            assert!(pause_rig.runtime.set_enabled(true));
            assert!(pause_rig.grant.handle_control(
                &build_ucq1(pause_rig.track, 1, CameraFacing::Front, 0),
                Instant::now(),
                true,
            ));
            std::thread::sleep(Duration::from_millis(2));
            let t1 = now_monotonic_us();
            assert!(pause_rig.runtime.push_nv12(
                &pause_rig.y,
                &pause_rig.uv,
                TestRig::layout(CameraFacing::Front),
                t1,
            ));
            assert_eq!(pause_rig.encoded_frames.load(Ordering::Acquire), 1);

            // Local flip to Rear, then host pauses (UCP1) and resumes with unchanged Front (UCQ1).
            assert_eq!(pause_rig.runtime.flip(), CameraFacing::Rear);
            assert!(pause_rig.grant.handle_control(
                &build_ucp1(pause_rig.track, 2),
                Instant::now(),
                true,
            ));
            assert_eq!(pause_rig.runtime.state_code(), CAMERA_STATE_AWAITING_HOST);
            assert_eq!(pause_rig.runtime.facing_code(), CAMERA_FACING_BACK);

            assert!(pause_rig.grant.handle_control(
                &build_ucq1(pause_rig.track, 3, CameraFacing::Front, 0),
                Instant::now(),
                true,
            ));
            std::thread::sleep(Duration::from_millis(2));
            // Unchanged Front resume must NOT overwrite pending local Rear selection or allow Front.
            assert_eq!(pause_rig.runtime.facing_code(), CAMERA_FACING_BACK);
            let t_front_after_resume = now_monotonic_us();
            assert!(!pause_rig.runtime.push_nv12(
                &pause_rig.y,
                &pause_rig.uv,
                TestRig::layout(CameraFacing::Front),
                t_front_after_resume,
            ));
            assert_eq!(pause_rig.encoded_frames.load(Ordering::Acquire), 1);

            // Once host flips to Rear, Rear frames resume cleanly.
            assert!(pause_rig.grant.handle_control(
                &build_ucf1(pause_rig.track, CameraFacing::Rear, 4),
                Instant::now(),
                true,
            ));
            std::thread::sleep(Duration::from_millis(2));
            let t_rear_after_resume = now_monotonic_us();
            assert!(pause_rig.runtime.push_nv12(
                &pause_rig.y,
                &pause_rig.uv,
                TestRig::layout(CameraFacing::Rear),
                t_rear_after_resume,
            ));
            assert_eq!(pause_rig.encoded_frames.load(Ordering::Acquire), 2);
            pause_rig.runtime.revoke_and_drop();
        }

        #[test]
        fn host_pause_and_revoke_drop_encoder_without_calling_reset() {
            // Pause case.
            let mut pause_rig = TestRig::new(33);
            assert!(pause_rig.runtime.set_enabled(true));
            assert!(pause_rig.grant.handle_control(
                &build_ucq1(pause_rig.track, 1, CameraFacing::Front, 0),
                Instant::now(),
                true,
            ));
            std::thread::sleep(Duration::from_millis(2));
            let ts = now_monotonic_us();
            assert!(pause_rig.runtime.push_nv12(
                &pause_rig.y,
                &pause_rig.uv,
                TestRig::layout(CameraFacing::Front),
                ts,
            ));
            assert!(pause_rig.alive.load(Ordering::Acquire));

            // Host pauses via UCP1; polling state_code drops encoder without another push or reset().
            assert!(pause_rig.grant.handle_control(
                &build_ucp1(pause_rig.track, 2),
                Instant::now(),
                true,
            ));
            assert_eq!(pause_rig.runtime.state_code(), CAMERA_STATE_AWAITING_HOST);
            assert!(!pause_rig.alive.load(Ordering::Acquire));
            assert!(!pause_rig.runtime.is_encoder_allocated());
            assert_eq!(pause_rig.reset_calls.load(Ordering::Acquire), 0);
            pause_rig.runtime.revoke_and_drop();

            // Revoke case.
            let mut revoke_rig = TestRig::new(44);
            assert!(revoke_rig.runtime.set_enabled(true));
            assert!(revoke_rig.grant.handle_control(
                &build_ucq1(revoke_rig.track, 1, CameraFacing::Front, 0),
                Instant::now(),
                true,
            ));
            std::thread::sleep(Duration::from_millis(2));
            let ts2 = now_monotonic_us();
            assert!(revoke_rig.runtime.push_nv12(
                &revoke_rig.y,
                &revoke_rig.uv,
                TestRig::layout(CameraFacing::Front),
                ts2,
            ));
            assert!(revoke_rig.alive.load(Ordering::Acquire));

            // Host revokes via UCX1; calling reconcile_lifecycle drops encoder without enc.reset().
            assert!(revoke_rig.grant.handle_control(
                &build_ucx1(revoke_rig.track),
                Instant::now(),
                true,
            ));
            assert!(revoke_rig.runtime.reconcile_lifecycle().is_none());
            assert!(!revoke_rig.alive.load(Ordering::Acquire));
            assert!(!revoke_rig.runtime.is_encoder_allocated());
            assert_eq!(revoke_rig.reset_calls.load(Ordering::Acquire), 0);
            revoke_rig.runtime.revoke_and_drop();
        }

        #[test]
        fn push_nv12_zero_copy_passes_borrowed_strided_planes_through() {
            let mut rig = TestRig::new(88);
            assert!(rig.runtime.set_enabled(true));
            assert!(rig.grant.handle_control(
                &build_ucq1(rig.track, 1, CameraFacing::Front, 0),
                Instant::now(),
                true,
            ));
            assert_eq!(rig.runtime.state_code(), CAMERA_STATE_LIVE);
            std::thread::sleep(Duration::from_millis(2));

            let width = 64i32;
            let height = 64i32;
            let y_stride = 80usize;
            let uv_stride = 80usize;
            let y: Vec<u8> = (0..y_stride * height as usize)
                .map(|i| (i % 251) as u8)
                .collect();
            let uv: Vec<u8> = (0..uv_stride * (height as usize / 2))
                .map(|i| (i % 241) as u8)
                .collect();
            let facing_code = i32::from(camera_facing_code(CameraFacing::Front));
            let layout = validate_camera_nv12_ffi(
                width,
                height,
                y_stride as i32,
                uv_stride as i32,
                y.len(),
                uv.len(),
                facing_code,
                0,
            )
            .expect("layout");
            assert!(rig.runtime.push_nv12(&y, &uv, layout, now_monotonic_us()));
            {
                let obs = rig.observed.lock().expect("observed lock");
                assert_eq!(obs.len(), 1);
                let o = obs[0];
                assert_eq!(o.y_stride, y_stride);
                assert_eq!(o.uv_stride, uv_stride);
                assert_eq!(o.y_len, y.len());
                assert_eq!(o.uv_len, uv.len());
                assert_eq!(
                    o.y_ptr,
                    y.as_ptr() as usize,
                    "zero-copy must pass the borrowed Y plane"
                );
                assert_eq!(
                    o.uv_ptr,
                    uv.as_ptr() as usize,
                    "zero-copy must pass the borrowed UV plane"
                );
            }

            // Trimmed-tail planes (only minimum strided length) still pack safely.
            let y_min = y_stride * (height as usize - 1) + width as usize;
            let uv_min = uv_stride * (height as usize / 2 - 1) + width as usize;
            let y_trim = &y[..y_min];
            let uv_trim = &uv[..uv_min];
            let trim_layout = validate_camera_nv12_ffi(
                width,
                height,
                y_stride as i32,
                uv_stride as i32,
                y_trim.len(),
                uv_trim.len(),
                facing_code,
                0,
            )
            .expect("trim layout");
            std::thread::sleep(Duration::from_millis(2));
            assert!(
                rig.runtime
                    .push_nv12(y_trim, uv_trim, trim_layout, now_monotonic_us())
            );
            {
                let obs = rig.observed.lock().expect("observed lock");
                assert_eq!(obs.len(), 2);
                let o = obs[1];
                assert_eq!(o.y_stride, width as usize);
                assert_eq!(o.uv_stride, width as usize);
                assert_eq!(o.y_len, width as usize * height as usize);
                assert_eq!(o.uv_len, width as usize * (height as usize / 2));
                assert_ne!(o.y_ptr, y_trim.as_ptr() as usize);
            }
            rig.runtime.revoke_and_drop();
        }

        #[test]
        fn older_host_ignoring_all_camf_retries_reverts_facing_and_resumes_streaming() {
            let mut rig = TestRig::new(77);
            let t0 = Instant::now();
            assert!(rig.runtime.set_enabled(true));
            assert!(rig.grant.handle_control(
                &build_ucq1(rig.track, 1, CameraFacing::Front, 0),
                t0,
                true,
            ));
            std::thread::sleep(Duration::from_millis(2));
            assert!(rig.runtime.push_nv12(
                &rig.y,
                &rig.uv,
                TestRig::layout(CameraFacing::Front),
                now_monotonic_us(),
            ));
            assert_eq!(rig.encoded_frames.load(Ordering::Acquire), 1);

            // Request flip to Rear.
            assert_eq!(rig.runtime.flip(), CameraFacing::Rear);
            assert_eq!(rig.runtime.facing_code(), CAMERA_FACING_BACK);

            // Simulate 8 CAMF retries every 250 ms while an older host keeps renewing UCQ1(Front).
            let mut sent = Vec::new();
            for i in 0..8 {
                let now = t0 + Duration::from_millis(250 * i);
                assert!(rig.grant.handle_control(
                    &build_ucq1(rig.track, 1, CameraFacing::Front, 0),
                    now,
                    true,
                ));
                if let Some(req) = rig.grant.step_flip_retry_at(now) {
                    sent.push(req);
                }
            }
            assert_eq!(sent.len(), 8);
            assert!(
                sent.iter()
                    .all(|(f, seq)| *f == CameraFacing::Rear && *seq == 1)
            );
            // Before the final 250 ms window elapses, the pending flip is still honoured.
            assert_eq!(rig.runtime.facing_code(), CAMERA_FACING_BACK);

            // Final 250 ms window elapses with host still on Front -> latches flip timeout.
            let t_done = t0 + Duration::from_millis(250 * 8);
            assert!(rig.grant.handle_control(
                &build_ucq1(rig.track, 1, CameraFacing::Front, 0),
                t_done,
                true,
            ));
            assert_eq!(rig.grant.step_flip_retry_at(t_done), None);

            // MobileCameraRuntime reverts to Front and resumes streaming immediately.
            assert_eq!(rig.runtime.facing_code(), CAMERA_FACING_FRONT);
            std::thread::sleep(Duration::from_millis(2));
            assert!(rig.runtime.push_nv12(
                &rig.y,
                &rig.uv,
                TestRig::layout(CameraFacing::Front),
                now_monotonic_us(),
            ));
            assert_eq!(rig.encoded_frames.load(Ordering::Acquire), 2);
            rig.runtime.revoke_and_drop();
        }
    }
}
