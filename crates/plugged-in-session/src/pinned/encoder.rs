//! Blocking capture + hardware encode loop for the pinned host streamer.

use std::sync::Arc;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::sync::atomic::Ordering;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::time::{Duration, Instant};

#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::capture_loop::check_encoded;
use crate::host_streamer::HostCursor;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use plugged_in_media::abr::AdaptiveFps;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use plugged_in_media::decoder::CodecHealBudget;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use plugged_in_media::{
    ColorMatrix, IdleDecision, IdleDetector, MediaError, RefineAction, RefineEligibilityInput,
    StaticRefinePolicy, StaticRefiner, is_refine_eligible, now_monotonic_us,
};
use plugged_in_media::{
    EncodedFrame, PixelFormat, ReceiverVideoCapability, VideoModeRequest,
    clamp_negotiated_video_mode,
};
use plugged_in_transport::BulkPressureFeed;

#[cfg(any(target_os = "macos", target_os = "linux"))]
use super::host::publish_abr_pressure;
use super::host::{PinnedHostStats, VtDataRateLimitsMode};
use crate::config::HostSourceMode;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use crate::recovery::GatePollAction;
use crate::recovery::GenerationFencedAbrGate;
use crate::relay_clamp::RelayClampGovernor;
use crate::stress::StressController;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use crate::telemetry;
use crate::telemetry_hub::TelemetryHub;

#[cfg(target_os = "linux")]
use plugged_in_media::linux::{LinuxEncoderSource, LinuxVaapiHevcEncoder};
#[cfg(target_os = "linux")]
use plugged_in_media::{EncoderConfig, VideoCodec};

#[cfg(target_os = "linux")]
const LINUX_STARTUP: EncoderConfig = EncoderConfig {
    width: 1920,
    height: 1080,
    fps: 60,
    target_bitrate_bps: 20_000_000,
    codec: VideoCodec::Hevc,
    pixel_format: PixelFormat::Nv12,
    matrix: ColorMatrix::Bt709Full,
    data_rate_limit_multiplier: None,
};

/// Owns an unused AppSrc pipeline. Cancellation and mismatches run the encoder's
/// normal Drop, which stops the pipeline and joins its reader.
#[cfg(target_os = "linux")]
pub(super) struct PrewarmedHostEncoder<E = LinuxVaapiHevcEncoder> {
    encoder: E,
    pixel_format: PixelFormat,
}

#[cfg(target_os = "linux")]
impl<E> PrewarmedHostEncoder<E> {
    fn into_matching(
        mut self,
        cfg: EncoderConfig,
        set_bitrate: impl FnOnce(&mut E, u32) -> Result<(), MediaError>,
    ) -> Option<E> {
        // AppSrc caps fix width, height, fps, and pixel format.
        if cfg.width != LINUX_STARTUP.width
            || cfg.height != LINUX_STARTUP.height
            || cfg.fps != LINUX_STARTUP.fps
            || cfg.pixel_format != self.pixel_format
        {
            return None;
        }
        if cfg.target_bitrate_bps != LINUX_STARTUP.target_bitrate_bps {
            set_bitrate(&mut self.encoder, cfg.target_bitrate_bps / 1_000).ok()?;
        }
        Some(self.encoder)
    }
}

#[cfg(target_os = "linux")]
pub(super) fn prewarm_host_encoder(
    source: HostSourceMode,
    pixel_format: PixelFormat,
) -> Option<PrewarmedHostEncoder> {
    plugged_in_media::linux::prewarm_vaapi_encoder_plugins();
    if source != HostSourceMode::Synthetic {
        return None;
    }
    let cfg = EncoderConfig {
        pixel_format,
        ..LINUX_STARTUP
    };
    // Request PLAYING but submit no pixels. The first real frame remains the initial IDR.
    LinuxVaapiHevcEncoder::new(cfg, LinuxEncoderSource::AppSrcNv12)
        .ok()
        .map(|encoder| PrewarmedHostEncoder {
            encoder,
            pixel_format,
        })
}

#[cfg(not(target_os = "linux"))]
pub(super) struct PrewarmedHostEncoder;
// The shared startup owner explicitly drops its slot on cancellation. Other
// platforms keep their warm encoder in the platform cache, outside this slot.
#[cfg(not(target_os = "linux"))]
impl Drop for PrewarmedHostEncoder {
    fn drop(&mut self) {}
}

#[cfg(target_os = "macos")]
pub(super) fn prewarm_host_encoder(
    _source: HostSourceMode,
    _pixel_format: PixelFormat,
) -> Option<PrewarmedHostEncoder> {
    plugged_in_media::macos::codec::rearm_hevc_encoder_prewarm();
    None
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(super) fn prewarm_host_encoder(
    _source: HostSourceMode,
    _pixel_format: PixelFormat,
) -> Option<PrewarmedHostEncoder> {
    plugged_in_media::prewarm_platform_encoder_async();
    None
}

/// Tracks requested vs successfully applied [`plugged_in_protocol::QualityPreset`] across
/// live changes, transient encoder errors, and encoder rebuilds/recoveries.
#[cfg(any(target_os = "macos", target_os = "linux", test))]
struct QualityPresetSync {
    policy_preset: plugged_in_protocol::QualityPreset,
    applied_preset: Option<plugged_in_protocol::QualityPreset>,
    retry_after_us: u64,
    failures: u32,
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
impl QualityPresetSync {
    const fn new(initial: plugged_in_protocol::QualityPreset) -> Self {
        Self {
            policy_preset: initial,
            applied_preset: None,
            retry_after_us: 0,
            failures: 0,
        }
    }

    /// Force the next sync pass to reapply the current requested preset after an encoder rebuild.
    fn on_encoder_rebuilt(&mut self) {
        self.applied_preset = None;
        self.retry_after_us = 0;
        self.failures = 0;
    }

    /// Update refiner policy immediately on preset change, and only mark `applied_preset` once
    /// the encoder confirms `Ok(())`. Failed applies retry with bounded exponential backoff.
    fn sync(
        &mut self,
        requested: plugged_in_protocol::QualityPreset,
        now_us: u64,
        on_policy: impl FnOnce(plugged_in_protocol::QualityPreset),
        apply: impl FnOnce(plugged_in_protocol::QualityPreset) -> Result<(), MediaError>,
    ) {
        if requested != self.policy_preset {
            self.policy_preset = requested;
            self.retry_after_us = 0;
            self.failures = 0;
            on_policy(requested);
        }
        if self.applied_preset != Some(requested) && now_us >= self.retry_after_us {
            match apply(requested) {
                Ok(()) => {
                    self.applied_preset = Some(requested);
                    self.failures = 0;
                    self.retry_after_us = 0;
                }
                Err(err) => {
                    self.failures = self.failures.saturating_add(1);
                    let delay_us =
                        (250_000u64 << self.failures.saturating_sub(1).min(4)).min(4_000_000);
                    self.retry_after_us = now_us.saturating_add(delay_us);
                    eprintln!(
                        "[plugged-in-session] failed to apply quality preset {requested:?} (attempt {}): {err}",
                        self.failures
                    );
                }
            }
        }
    }
}

/// Prebuilt Linux PipeWire encoder + `ScreenCast` session prepared during bind.
///
/// Field declaration order is load-bearing: `encoder` MUST remain declared before `session`
/// so Rust's deterministic drop order always transitions GStreamer to `STATE_NULL` and closes
/// the PipeWire FD before closing the underlying `xdg-desktop-portal` D-Bus session.
#[cfg(any(target_os = "linux", test))]
pub(super) struct PrebuiltPipeWire<E, S> {
    pub(super) encoder: E,
    pub(super) session: S,
    pub(super) width: u32,
    pub(super) height: u32,
    pub(super) fps: u32,
    pub(super) pixel_format: PixelFormat,
    pub(super) bitrate_kbps: u32,
}

#[cfg(target_os = "linux")]
pub(super) type LinuxPrebuiltPipeWire =
    PrebuiltPipeWire<LinuxVaapiHevcEncoder, plugged_in_platform::linux::LinuxScreenCastSession>;

#[cfg(any(target_os = "linux", test))]
impl<E, S> PrebuiltPipeWire<E, S> {
    /// Consume this prebuilt pair only if `(width, height, fps, pixel_format)` match the live negotiated mode.
    ///
    /// On ANY mismatch, returns `None` and drops `self` immediately, releasing `encoder` strictly
    /// before `session` so the PipeWire FD is never reused or duplicated across fallback.
    pub(super) fn into_matching(
        self,
        width: u32,
        height: u32,
        fps: u32,
        pixel_format: PixelFormat,
    ) -> Option<(E, S, u32)> {
        if self.width == width
            && self.height == height
            && self.fps == fps
            && self.pixel_format == pixel_format
        {
            Some((self.encoder, self.session, self.bitrate_kbps))
        } else {
            drop(self);
            None
        }
    }
}

/// Build a `PLAYING` PipeWire VA-API encoder with its post-frame-1 hold gate armed so frame #1
/// IDR encodes during handshake without advancing `capture_seq` on subsequent pre-release frames.
#[cfg(target_os = "linux")]
pub(super) fn prebuild_linux_pipewire(
    mut session: plugged_in_platform::linux::LinuxScreenCastSession,
    capability: Option<ReceiverVideoCapability>,
    pixel_format: PixelFormat,
    initial_bitrate_kbps: Option<u32>,
    cancel: &AtomicBool,
) -> Option<LinuxPrebuiltPipeWire> {
    if cancel.load(Ordering::Acquire) {
        drop(session);
        return None;
    }
    let (sw, sh) = session.size();
    let cap = super::host::resolve_receiver_video_capability(capability);
    let clamped = clamp_negotiated_video_mode(
        VideoModeRequest {
            width: sw,
            height: sh,
            fps: cap.max_fps.clamp(30, 120),
        },
        cap,
    );
    let bitrate_kbps = initial_bitrate_kbps.unwrap_or(20_000).clamp(750, 120_000);
    let node_id = session.node_id();
    let is_virtual = session.mode() == plugged_in_platform::linux::ScreenCastMode::Virtual;
    if is_virtual && !latest_enabled() {
        drop(session);
        return None;
    }
    let fd = session.take_pipewire_fd()?;
    let enc_cfg = EncoderConfig {
        width: clamped.width,
        height: clamped.height,
        fps: clamped.fps,
        pixel_format,
        target_bitrate_bps: bitrate_kbps.saturating_mul(1_000),
        ..LINUX_STARTUP
    };
    let built = if is_virtual {
        LinuxVaapiHevcEncoder::new_pipewire_virtual_latest(enc_cfg, fd, node_id, true)
    } else if latest_enabled() {
        LinuxVaapiHevcEncoder::new_pipewire_latest(enc_cfg, fd, node_id, true)
    } else {
        LinuxVaapiHevcEncoder::new_pipewire_held(enc_cfg, fd, node_id)
    };
    let encoder = match built {
        Ok(enc) => enc,
        Err(_) => {
            drop(session);
            return None;
        }
    };
    let prebuilt = PrebuiltPipeWire {
        encoder,
        session,
        width: clamped.width,
        height: clamped.height,
        fps: clamped.fps,
        pixel_format,
        bitrate_kbps,
    };
    if cancel.load(Ordering::Acquire) {
        // Struct field order drops `encoder` strictly before `session`.
        drop(prebuilt);
        return None;
    }
    Some(prebuilt)
}

#[cfg(any(target_os = "macos", test))]
fn reuse_prestarted_capture(
    stopped: bool,
    matches_config: bool,
    stop_cause: impl FnOnce() -> Option<plugged_in_media::MediaError>,
) -> Result<bool, String> {
    if !stopped {
        return Ok(matches_config);
    }
    if let Some(e @ plugged_in_media::MediaError::PermissionDenied(_)) = stop_cause() {
        return Err(e.to_string());
    }
    Ok(false)
}

/// Compute newly overwritten capture frames relative to a baseline established once the
/// encoder loop begins consuming frames (ignoring pre-release overwrites during handshake).
#[cfg(any(target_os = "macos", test))]
fn overwrite_delta(current: u64, baseline: u64) -> u64 {
    current.saturating_sub(baseline)
}

#[cfg(target_os = "linux")]
pub(super) fn latest_enabled() -> bool {
    std::env::var_os("PLUGGED_IN_RAW_ADMISSION").is_some_and(|v| v == "1")
}

/// Measure actual unsent datagram bytes relative to the empty media leg,
/// independent of the negotiated path's buffer size. Ignore brief bursts. Lift as soon as only a couple of slices remain.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct RawPressure {
    capacity: usize,
    high_since: Option<Instant>,
    previous: Option<Instant>,
    active: bool,
}

#[cfg(target_os = "linux")]
impl RawPressure {
    /// Trigger threshold (64 KiB = 50% of the 128 KiB Tailscale send buffer) so normal
    /// 15-35 Mbps WAN P-frames never false-trigger 30 fps raw-queue pacing.
    const HIGH_BYTES: usize = 64 * 1024;
    /// Sustained backlog window (40 ms) required before engaging raw-queue pressure.
    const HOLD_MS: u64 = 40;

    fn sample(&mut self, now: Instant, available: usize) -> bool {
        // Sparse samples on either side of a blocked encoder handoff do not
        // establish continuous pressure.
        if self
            .previous
            .replace(now)
            .is_some_and(|t| now.saturating_duration_since(t) > Duration::from_millis(9))
        {
            self.high_since = None;
        }
        self.capacity = self.capacity.max(available);
        let queued = self.capacity - available;
        if queued <= 2 * 1024 {
            self.active = false;
        }
        if queued >= Self::HIGH_BYTES {
            let since = self.high_since.get_or_insert(now);
            self.active |=
                now.saturating_duration_since(*since) >= Duration::from_millis(Self::HOLD_MS);
        } else {
            self.high_since = None;
        }
        self.active
    }
}

/// Keep sampling the media leg even when the bounded handoff is full.
/// Never discard a coded reference to make room for a later frame.
#[cfg(target_os = "linux")]
fn send_with_pressure<T>(
    tx: &tokio::sync::mpsc::Sender<T>,
    mut value: T,
    stop: &AtomicBool,
    mut observe: impl FnMut(),
) -> bool {
    use tokio::sync::mpsc::error::TrySendError;
    loop {
        match tx.try_send(value) {
            Ok(()) => return true,
            Err(TrySendError::Closed(_)) => return false,
            Err(TrySendError::Full(pending)) => value = pending,
        }
        if stop.load(Ordering::Acquire) {
            return false;
        }
        observe();
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Per-loop `CappedRecovery` + stress-sweep hooks shared by the macOS and Linux encoder loops.
pub(super) struct EncoderWanHooks {
    #[cfg(target_os = "linux")]
    pub(super) media_queue: Option<plugged_in_transport::PeerSession>,
    clamp: Arc<RelayClampGovernor>,
    stress: Arc<StressController>,
}

#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
impl EncoderWanHooks {
    pub(super) fn new(clamp: Arc<RelayClampGovernor>, stress: Arc<StressController>) -> Self {
        Self {
            clamp,
            stress,
            #[cfg(target_os = "linux")]
            media_queue: None,
        }
    }

    /// Effective encoder target: ABR `desired` capped by any stress sweep ceiling and the
    /// `<= 1.5 Mbps` relay clamp.
    pub(super) fn effective_kbps(&self, desired: u32) -> u32 {
        let mut kbps = desired;
        if self.stress.is_armed()
            && let Some(o) = self.stress.encoder_override()
        {
            kbps = kbps.min(o.max_bitrate_kbps).max(1);
        }
        self.clamp.clamp_kbps(kbps)
    }

    /// Consume one stress keyframe-storm request.
    pub(super) fn stress_keyframe(&self) -> bool {
        self.stress.is_armed() && self.stress.take_keyframe_request()
    }

    /// Apply the stress sweep before the wait checks the live relay clamp.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn base_period(&self, native: Duration) -> Duration {
        if self.stress.is_armed()
            && let Some(o) = self.stress.encoder_override()
        {
            native.max(frame_period(u32::from(o.fps)))
        } else {
            native
        }
    }

    /// Pre-encode frame admission (only paces while relayed; direct paths always pass).
    pub(super) fn admit(&self, now_us: u64, force_keyframe: bool) -> bool {
        !self.clamp.is_relayed() || self.clamp.admit_frame(now_us, true, force_keyframe)
    }

    /// Consume any forced keyframe deferred by the `<= 30 fps` relay clamp.
    pub(super) fn take_deferred_keyframe(&self) -> bool {
        self.clamp.take_deferred_keyframe()
    }

    /// Pre-encode minimum frame interval (nanoseconds) for live Linux PipeWire capture.
    ///
    /// - Legacy 60 Hz direct sessions keep the zero-overhead pass-through.
    /// - High-refresh (`> 60 fps`) and step-down sessions cap the independently negotiated
    ///   PipeWire source (`framerate=[0/1, fps/1]`) at `active_fps.min(native_fps)`.
    /// - Relayed `DirectOnlyPause`: `u64::MAX` (drop raw buffers before VA-API encode).
    /// - Relayed `CappedRecovery` (`<= 30 fps`) or stress FPS cap below `native_fps`: minimum
    ///   inter-frame interval in nanoseconds (e.g. `33_333_000` ns for `<= 30 fps`).
    #[cfg(any(target_os = "linux", test))]
    pub(super) fn live_pre_encode_min_interval_ns(&self, native_fps: u32, active_fps: u32) -> u64 {
        if self.clamp.video_paused() {
            return u64::MAX;
        }
        let mut min_interval_ns = if self.clamp.is_relayed_low_bandwidth() {
            crate::relay_clamp::RELAYED_MIN_FRAME_INTERVAL_US.saturating_mul(1_000)
        } else if native_fps == 60 && active_fps >= native_fps {
            0
        } else {
            frame_period(active_fps.min(native_fps)).as_nanos() as u64
        };
        if self.stress.is_armed()
            && let Some(o) = self.stress.encoder_override()
            && o.fps > 0
            && u32::from(o.fps) < native_fps
        {
            let stress_ns = 1_000_000_000u64 / u64::from(o.fps);
            min_interval_ns = min_interval_ns.max(stress_ns);
        }
        min_interval_ns
    }
}

/// Record a host-side encoder-thread drop into `telemetry` (no-op when `None`).
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn record_host_drop(
    telemetry: Option<&TelemetryHub>,
    prod: Option<&mut telemetry::FlightRecorderProducer>,
    stage: &'static str,
    capture_seq: u64,
    frame_id: Option<u32>,
    detail: &str,
) {
    if let Some(tele) = telemetry {
        tele.record_drop(
            prod,
            telemetry::TraceRole::Host,
            stage,
            capture_seq,
            frame_id,
            detail,
        );
    }
}

/// Map an encode failure onto its structured drop stage (`host_enc_dropped_flag` / `host_enc_err`).
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn record_encode_failure(
    telemetry: Option<&TelemetryHub>,
    prod: Option<&mut telemetry::FlightRecorderProducer>,
    err: &MediaError,
    capture_seq: u64,
    frame_id: u32,
) {
    match err {
        MediaError::FrameDropped(detail) => record_host_drop(
            telemetry,
            prod,
            "host_enc_dropped_flag",
            capture_seq,
            Some(frame_id),
            detail,
        ),
        e => record_host_drop(
            telemetry,
            prod,
            "host_enc_err",
            capture_seq,
            Some(frame_id),
            &e.to_string(),
        ),
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn frame_period(fps: u32) -> Duration {
    Duration::from_nanos(1_000_000_000 / u64::from(fps.max(1)))
}

/// Resolve the active encode rate from negotiated `native_fps`, `AdaptiveFps` ceiling, and
/// current `effective_kbps`.
///
/// - High-refresh hosts (`native_fps > 60`) always track `adaptive_ceiling`.
/// - Standard `60 Hz` hosts keep zero-overhead `60 fps` pass-through on healthy direct links,
///   and step down cleanly (`20` or `30 fps`) on constrained direct Near-3G links (`< 1_800 kbps`
///   or `adaptive_ceiling <= 20`).
#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn resolve_active_fps(native_fps: u32, adaptive_ceiling: u32, effective_kbps: u32) -> u32 {
    if native_fps > 60 || effective_kbps < 1_800 || adaptive_ceiling <= 20 {
        adaptive_ceiling.min(native_fps)
    } else {
        native_fps
    }
}

/// Return `true` only when a live paced capture source (PipeWire or ScreenCaptureKit) has gone
/// genuinely silent for at least `max(2.5 frame periods, 100 ms)`, rather than timing out a
/// `20 ms` receive poll between normal `20–30 fps` (`33.3–50 ms`) frames.
#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn is_paced_capture_idle(now_us: u64, last_frame_us: Option<u64>, active_fps: u32) -> bool {
    let idle_threshold_us = (1_000_000u64 / u64::from(active_fps.max(1)) * 5 / 2).max(100_000);
    last_frame_us.is_none_or(|t| now_us.saturating_sub(t) >= idle_threshold_us)
}

/// Poll the ABR gate and, when the session runs a bulk pressure feed, publish the fresh ABR
/// state (drain pause, stress window, EMA queue) so the `VO` bulk yielder backs off at once.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn poll_abr_and_publish(
    abr: &std::sync::Mutex<GenerationFencedAbrGate>,
    now_us: u64,
    is_idle: bool,
    bulk_pressure: Option<&BulkPressureFeed>,
    adaptive: &mut AdaptiveFps,
    relayed: bool,
) -> Option<GatePollAction> {
    abr.lock()
        .map(|mut gate| {
            let act = gate.poll_action(now_us, is_idle);
            adaptive.update(gate.abr(), now_us, relayed, is_idle);
            if let Some(feed) = bulk_pressure {
                publish_abr_pressure(feed, &gate, now_us, act.abr.drain_pause_ms);
            }
            act
        })
        .ok()
}

/// Coalescing window (250 ms) for small (`< 20%`) downward VA-API VBR bitrate cuts so rapid
/// minor ABR trims do not spam back-to-back full reconfig IDRs (~200–400 KB each).
#[cfg(any(target_os = "linux", test))]
const VAAPI_SMALL_CUT_COOLDOWN_US: u64 = 250_000;

/// Coalescing window (1.0 s) for upward VA-API VBR ceiling increases so rapid ABR recovery ramps
/// do not spam consecutive ~100–442 KB reconfig IDRs that re-congest a recovering WAN link.
#[cfg(any(target_os = "linux", test))]
const VAAPI_UPWARD_COOLDOWN_US: u64 = 1_000_000;

/// Settled convergence window (2.0 s) after which any remaining upward step above `initial_kbps`
/// (e.g. `30_900 -> 35_000 kbps`) applies so the encoder never strands below the ABR ceiling.
#[cfg(any(target_os = "linux", test))]
const VAAPI_TERMINAL_CONVERGE_COOLDOWN_US: u64 = 2_000_000;

/// Severe-congestion ceiling (4 Mbps) below which upward `>= 2x` ABR doublings bypass
/// `VAAPI_UPWARD_COOLDOWN_US` for fast escape from Near-3G / relay clamps.
#[cfg(any(target_os = "linux", test))]
const VAAPI_FAST_ESCAPE_CEILING_KBPS: u32 = 4_000;

/// Hard floor / relay clamp threshold below which downward VA-API reconfigurations always
/// apply immediately without waiting for `VAAPI_SMALL_CUT_COOLDOWN_US`.
#[cfg(any(target_os = "linux", test))]
const VAAPI_HARD_FLOOR_KBPS: u32 = 750;
#[cfg(any(target_os = "linux", test))]
const VAAPI_RELAY_CEILING_KBPS: u32 = 1_500;

/// Decide whether to apply a dynamic `vah265enc` VBR bitrate change, coalescing small (`< 20%`)
/// downward cuts within `250 ms` and upward increases within `1.0 s` (except `< 4 Mbps` fast
/// escape doublings).
///
/// GStreamer `vah265enc` triggers a full VA-API encoder reconfig + IDR keyframe (~200–442 KB on
/// 1080p high-contrast desktop text) on every `g_object_set("bitrate", ...)`. Under VBR:
/// - Steep congestion cuts (`>= 20%`), cuts hitting the `750 kbps` hard floor, or cuts hitting
///   the `1_500 kbps` relay cap while `relayed` is true always apply immediately; smaller `< 20%`
///   trims (including `750..=1_500 kbps` trims on direct LAN links) coalesce within `250 ms`.
/// - Severe-congestion recovery (`cur_kbps < 4_000`) escapes immediately when ABR doubles
///   (`>= 2x`) or reaches `initial_kbps`; smaller steps wait `1.0 s` and require `>= +50%`.
/// - Mid-range recovery (`4_000 <= cur_kbps < initial_kbps`) waits `1.0 s` and requires
///   `>= +50%` or reaching `initial_kbps`.
/// - Probing increases above `initial_kbps` wait `1.0 s`, require actual encoded throughput
///   `>= 50%` of the current ceiling, and require a meaningful step (`>= +25%` or `+5_000 kbps`),
///   or any remaining positive step once `2.0 s` elapses so convergence to the ABR ceiling never
///   strands permanently.
#[cfg(any(target_os = "linux", test))]
fn should_reconfigure_vaapi_vbr_bitrate_with_cooldown(
    cur_kbps: u32,
    target_kbps: u32,
    initial_kbps: u32,
    actual_1s_kbps: u32,
    since_last_reconfig_us: u64,
    relayed: bool,
) -> bool {
    if target_kbps == cur_kbps {
        return false;
    }
    if target_kbps < cur_kbps {
        let small_cut = target_kbps.saturating_mul(5) > cur_kbps.saturating_mul(4);
        let hits_hard_bound = target_kbps <= VAAPI_HARD_FLOOR_KBPS
            || (relayed && target_kbps <= VAAPI_RELAY_CEILING_KBPS);
        if small_cut && !hits_hard_bound && since_last_reconfig_us < VAAPI_SMALL_CUT_COOLDOWN_US {
            return false;
        }
        return true;
    }
    if cur_kbps < initial_kbps {
        if cur_kbps < VAAPI_FAST_ESCAPE_CEILING_KBPS
            && (target_kbps >= cur_kbps.saturating_mul(2) || target_kbps >= initial_kbps)
        {
            return true;
        }
        return since_last_reconfig_us >= VAAPI_UPWARD_COOLDOWN_US
            && (target_kbps >= initial_kbps
                || target_kbps.saturating_mul(2) >= cur_kbps.saturating_mul(3));
    }
    since_last_reconfig_us >= VAAPI_UPWARD_COOLDOWN_US
        && actual_1s_kbps.saturating_mul(2) >= cur_kbps
        && (target_kbps.saturating_mul(4) >= cur_kbps.saturating_mul(5)
            || target_kbps.saturating_sub(cur_kbps) >= 5_000
            || since_last_reconfig_us >= VAAPI_TERMINAL_CONVERGE_COOLDOWN_US)
}

#[cfg(test)]
fn should_reconfigure_vaapi_vbr_bitrate(
    cur_kbps: u32,
    target_kbps: u32,
    initial_kbps: u32,
    actual_1s_kbps: u32,
) -> bool {
    should_reconfigure_vaapi_vbr_bitrate_with_cooldown(
        cur_kbps,
        target_kbps,
        initial_kbps,
        actual_1s_kbps,
        u64::MAX,
        false,
    )
}

/// A successful AppSrc reconfiguration already starts a new GOP on the next
/// submission. Live PipeWire buffers may have crossed the boundary meanwhile.
#[cfg(any(target_os = "linux", test))]
fn needs_explicit_vaapi_idr(is_pipewire: bool, reconfigured: bool) -> bool {
    is_pipewire || !reconfigured
}

/// Minimum inter-frame interval honored when waking early on fresh host input injection
/// (caps transient input-driven re-phasing bursts at 240 Hz while steady state stays 60 Hz).
#[cfg(any(target_os = "macos", target_os = "linux", test))]
const MIN_INPUT_WAKE_INTERVAL: Duration = Duration::from_micros(4_166);

/// Input-wake minimum interval: only `60 fps` steady-state sessions re-phase down to
/// `MIN_INPUT_WAKE_INTERVAL`; high-refresh (`> 60 fps`) sessions pace cleanly at
/// `frame_period(active_fps)` so continuous input never exceeds the negotiated ceiling.
#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn input_wake_interval(fps: u32, active_fps: u32) -> Duration {
    if fps == 60 && active_fps == fps {
        MIN_INPUT_WAKE_INTERVAL
    } else {
        frame_period(active_fps)
    }
}

/// A lift removes only the relay extension. Only fresh input can advance the
/// next capture ahead of the native (or stress override) deadline.
#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn frame_wait_remaining(
    clamp: &RelayClampGovernor,
    base_period: Duration,
    min_wake_interval: Duration,
    fresh_input: bool,
    elapsed: Duration,
) -> Duration {
    let period = clamp.frame_period(base_period);
    let deadline = if fresh_input {
        period.min(min_wake_interval)
    } else {
        period
    };
    deadline.saturating_sub(elapsed)
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn wait_frame_period_or_input_wake(
    loop_start: Instant,
    base_period: Duration,
    clamp: &RelayClampGovernor,
    min_wake_interval: Duration,
    observed_input_seq: u64,
    input_wake: &(std::sync::Mutex<u64>, std::sync::Condvar),
    stop_flag: &AtomicBool,
) {
    // Check under the notifier's mutex, including before the first sleep, so
    // a lift cannot be lost between reading the clamp and parking.
    let mut seq = input_wake
        .0
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    while !stop_flag.load(Ordering::Relaxed) {
        let remaining = frame_wait_remaining(
            clamp,
            base_period,
            min_wake_interval,
            *seq > observed_input_seq,
            loop_start.elapsed(),
        );
        if remaining.is_zero() {
            break;
        }
        (seq, _) = input_wake
            .1
            .wait_timeout(seq, remaining)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
    }
}

/// Publish the new VACK fence only after the replacement has produced a
/// complete random-access frame. The sender must read wire_stream_gen from
/// this same gate when reannouncing VCFG.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn note_encoded(
    abr: &std::sync::Mutex<GenerationFencedAbrGate>,
    now_us: u64,
    frame: &EncodedFrame,
    replacement: bool,
) {
    if let Ok(mut gate) = abr.lock() {
        if replacement {
            gate.advance_generation(crate::recovery::next_stream_generation());
        }
        gate.note_frame_sent(now_us, frame.frame_id, frame.is_keyframe);
    }
}

/// Attempt to initialize a hardware encoder with `requested` pixel format; if `P010`
/// initialization fails, automatically fall back to `NV12` cleanly instead of failing the session.
#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
fn init_encoder_with_p010_fallback<E, Err, F>(
    requested: PixelFormat,
    mut build: F,
) -> Result<(E, PixelFormat), Err>
where
    Err: std::fmt::Display,
    F: FnMut(PixelFormat) -> Result<E, Err>,
{
    match build(requested) {
        Ok(enc) => Ok((enc, requested)),
        Err(err) if requested == PixelFormat::P010 => {
            eprintln!(
                "[plugged-in] late P010 encoder fallback after answer negotiation ({err}); falling back to NV12"
            );
            build(PixelFormat::Nv12).map(|enc| (enc, PixelFormat::Nv12))
        }
        Err(err) => Err(err),
    }
}

/// Resolve macOS capture & encoder dimensions for `source` without hardcoding `1920x1080` on
/// physical displays (`3440x1440` ultrawides, `3024x1964` Retina XDR, etc.).
///
/// - `Display`: prefers the display's real backing pixel dimensions (`native_display_pixels`) when
///   valid (`>= 16x16`), falling back to `1920x1080` if headless/unavailable.
/// - `Virtual`: honours ONLY explicit `requested_dims` (e.g. from `ScreenShareOffer::requested_width`
///   / `requested_height`), never mistaking `ReceiverVideoCapability` upper-bound ceilings such as
///   `3840x2160` for requested virtual display dimensions; falls back to `1920x1080` when `None`.
/// - `Synthetic`: preserves the `1920x1080` baseline unless constrained by `cap`.
///
/// Always clamps through [`plugged_in_media::clamp_negotiated_video_mode`] so aspect ratio, even
/// alignment, and receiver HEVC level ceilings (such as `hevc_1080p60()` on older mobile SoCs)
/// stay enforced.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(super) fn resolve_macos_capture_mode(
    source: HostSourceMode,
    native_display_pixels: Option<(u32, u32)>,
    requested_dims: Option<(u32, u32)>,
    cap: ReceiverVideoCapability,
) -> plugged_in_media::ClampedVideoMode {
    let (req_w, req_h) = match (source, native_display_pixels, requested_dims) {
        (HostSourceMode::Display, Some((w, h)), _) if w >= 16 && h >= 16 => (w, h),
        (HostSourceMode::Virtual, _, Some((w, h))) if w >= 320 && h >= 240 => (w, h),
        _ => (1920, 1080),
    };
    clamp_negotiated_video_mode(
        VideoModeRequest {
            width: req_w,
            height: req_h,
            fps: cap.max_fps.clamp(30, 120),
        },
        cap,
    )
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn refresh_captured_display_geometry(
    display_id: Option<u32>,
    captured_size: Option<(u32, u32)>,
    active_display_id: &AtomicU32,
    active_display_geometry: &std::sync::Mutex<
        Option<plugged_in_platform::CapturedDisplayGeometry>,
    >,
) {
    match plugged_in_platform::query_captured_display_geometry(display_id, captured_size) {
        Some(geom) => {
            active_display_id.store(geom.display_id, Ordering::Release);
            *active_display_geometry
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(geom);
        }
        None => {
            *active_display_geometry
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        }
    }
}

#[cfg(any(target_os = "macos", test))]
const VD_BOUNDS_RETRY_INTERVAL_US: u64 = 50_000;
#[cfg(any(target_os = "macos", test))]
const VD_BOUNDS_REFRESH_INTERVAL_US: u64 = 500_000;
#[cfg(any(target_os = "macos", test))]
const INVALIDATED_DISPLAY_BOUNDS: plugged_in_platform::DisplayBounds =
    plugged_in_platform::DisplayBounds {
        x: 0.0,
        y: 0.0,
        width: 0.0,
        height: 0.0,
    };

#[cfg(any(target_os = "macos", test))]
fn is_valid_display_bounds(b: plugged_in_platform::DisplayBounds) -> bool {
    b.x.is_finite()
        && b.y.is_finite()
        && b.width.is_finite()
        && b.height.is_finite()
        && b.width > 0.0
        && b.height > 0.0
}

#[cfg(any(target_os = "macos", test))]
fn should_refresh_virtual_display_bounds(
    has_bounds: bool,
    cap_size_changed: bool,
    elapsed_since_check_us: u64,
) -> bool {
    if cap_size_changed {
        return true;
    }
    let interval = if has_bounds {
        VD_BOUNDS_REFRESH_INTERVAL_US
    } else {
        VD_BOUNDS_RETRY_INTERVAL_US
    };
    elapsed_since_check_us >= interval
}

#[cfg(target_os = "macos")]
fn query_virtual_display_bounds_with_retry(
    display_id: u32,
    stop_flag: &AtomicBool,
) -> Option<plugged_in_platform::DisplayBounds> {
    for attempt in 0..10 {
        if stop_flag.load(Ordering::Acquire) {
            return None;
        }
        if let Some(b) = plugged_in_platform::query_captured_display_bounds(Some(display_id))
            && is_valid_display_bounds(b)
        {
            return Some(b);
        }
        if attempt < 9 {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    None
}

/// Dedicated-thread capture + encode loop. Sends `(frame, fec_group, enc_start_us)` so the
/// async sender can attribute every host stage.
///
/// Capture honours the single cursor owner in `cursor`, and a macOS virtual display
/// publishes its id into `active_display_id` so `PICR` sampling follows the captured display.
#[allow(clippy::too_many_arguments)]
pub(super) fn run_pinned_blocking_encoder(
    source: HostSourceMode,
    frame_tx: tokio::sync::mpsc::Sender<(EncodedFrame, usize, u64)>,
    abr: Arc<std::sync::Mutex<GenerationFencedAbrGate>>,
    last_injected_input_seq: Arc<AtomicU64>,
    input_wake: Arc<(std::sync::Mutex<u64>, std::sync::Condvar)>,
    telemetry: Option<Arc<TelemetryHub>>,
    stop_flag: Arc<AtomicBool>,
    stats: Arc<PinnedHostStats>,
    active_display_id: Arc<AtomicU32>,
    active_display_geometry: Arc<
        std::sync::Mutex<Option<plugged_in_platform::CapturedDisplayGeometry>>,
    >,
    active_display_bounds: Arc<super::host::ActiveDisplayBounds>,
    cursor: HostCursor,
    bulk_pressure: Option<BulkPressureFeed>,
    initial_bitrate_kbps: u32,
    high_entropy_synthetic: bool,
    vt_data_rate_limits_mode: VtDataRateLimitsMode,
    receiver_video_capability: ReceiverVideoCapability,
    requested_dims: Option<(u32, u32)>,
    pixel_format: PixelFormat,
    prestarted_capture: Option<super::host::PrestartedMonitorCapture>,
    wan_hooks: EncoderWanHooks,
    renderer: Option<super::host::SyntheticRenderer>,
    static_tile_hooks: Option<crate::tile_lane::StaticTileEncoderHooks>,
    #[cfg(target_os = "macos")] initial_vd_bounds_guard: Option<
        plugged_in_platform::macos::inject::VirtualDisplayBoundsGuard,
    >,
) -> Result<(), String> {
    #[cfg(not(target_os = "linux"))]
    let _ = renderer;
    #[cfg(not(target_os = "macos"))]
    let _ = &active_display_bounds;
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let _ = (
        receiver_video_capability,
        requested_dims,
        pixel_format,
        static_tile_hooks,
    );
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let mut auto_static_tiles =
        static_tile_hooks.map(crate::tile_lane::AutoStaticTileProducer::new);
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let tele = telemetry.as_deref();
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let mut enc_flight_prod = tele.map(TelemetryHub::create_producer);
    #[cfg(target_os = "macos")]
    {
        use plugged_in_media::macos::{
            MacCaptureConfig, MacHevcEncoder, MacPixelBuffer, MacScreenCapturer, MacVirtualDisplay,
            VirtualDisplayConfig,
        };
        use plugged_in_media::{
            EncoderConfig, FastTestCardNv12Generator, VideoCodec,
            generate_high_entropy_test_card_with_format, generate_test_card_with_format,
        };

        if stop_flag.load(Ordering::Acquire) {
            drop(prestarted_capture);
            return Ok(());
        }
        let mut prestarted_capture = prestarted_capture;
        let _latency_guard = plugged_in_platform::LatencyCriticalGuard::acquire();
        plugged_in_media::apple::elevate_media_thread_qos();

        let native_display_pixels = (source == HostSourceMode::Display)
            .then(|| plugged_in_platform::query_captured_display_pixel_size(None))
            .flatten();
        let clamped = resolve_macos_capture_mode(
            source,
            native_display_pixels,
            requested_dims,
            receiver_video_capability,
        );
        let width = clamped.width;
        let height = clamped.height;
        let fps = clamped.fps;
        let mut adaptive = AdaptiveFps::new(fps);
        stats.width.store(width, Ordering::Release);
        stats.height.store(height, Ordering::Release);
        stats
            .bitrate_kbps
            .store(initial_bitrate_kbps, Ordering::Release);

        let drl_mult = vt_data_rate_limits_mode.resolve();
        // Overlap synthetic test-card + IOSurface ring setup with any in-flight background
        // `prewarm_hevc_encoder_service` before taking the warmed 1080p VTCompressionSession.
        let mut fast_test_card = (source == HostSourceMode::Synthetic
            && !high_entropy_synthetic
            && pixel_format == PixelFormat::Nv12)
            .then(|| FastTestCardNv12Generator::new(width, height));
        let mut synth_pb_ring = if source == HostSourceMode::Synthetic {
            Some([
                MacPixelBuffer::new_with_format(
                    width,
                    height,
                    pixel_format,
                    ColorMatrix::Bt709Full,
                )
                .map_err(|e| format!("macOS synthetic pixel buffer[0] alloc failed: {e}"))?,
                MacPixelBuffer::new_with_format(
                    width,
                    height,
                    pixel_format,
                    ColorMatrix::Bt709Full,
                )
                .map_err(|e| format!("macOS synthetic pixel buffer[1] alloc failed: {e}"))?,
            ])
        } else {
            None
        };
        let enc_cfg = EncoderConfig {
            width,
            height,
            fps,
            target_bitrate_bps: initial_bitrate_kbps.saturating_mul(1_000),
            codec: VideoCodec::Hevc,
            pixel_format,
            matrix: ColorMatrix::Bt709Full,
            data_rate_limit_multiplier: drl_mult,
        };

        let mut _vd_bounds_guard: Option<
            plugged_in_platform::macos::inject::VirtualDisplayBoundsGuard,
        > = None;
        let mut last_vd_bounds: Option<plugged_in_platform::DisplayBounds> = None;
        let mut last_vd_bounds_check_us: u64 = 0;
        let _virtual_display = if source == HostSourceMode::Virtual {
            // Reuse the pre-bound guard from `host.rs` (or claim one here) and publish its
            // stamped `awaiting_gen` so this session's pinned injector binds to its own owner
            // before WindowServer publishes valid virtual display geometry (R42 #3).
            let vd_bounds_guard = initial_vd_bounds_guard.unwrap_or_else(
                plugged_in_platform::macos::inject::VirtualDisplayBoundsGuard::awaiting,
            );
            active_display_bounds
                .update_virtual(INVALIDATED_DISPLAY_BOUNDS, vd_bounds_guard.awaiting_gen());
            let (hi_dpi, logical_w, logical_h, scale_milli) =
                crate::capture_loop::resolve_virtual_display_geometry(width, height);
            let vd = MacVirtualDisplay::new(VirtualDisplayConfig {
                width,
                height,
                refresh_hz: f64::from(fps),
                hi_dpi,
                name: "Plugged-In Virtual Display".into(),
                serial_num: 1,
            })
            .map_err(|e| format!("macOS virtual display failed: {e}"))?;
            vd_bounds_guard.set_display_id(vd.display_id());
            // Cursor sampling and VGEO advertise logical HiDPI dimensions while `encoded_w`/`encoded_h`
            // stay at full physical backing pixels.
            active_display_id.store(vd.display_id(), Ordering::Release);
            *active_display_geometry
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                Some(plugged_in_platform::CapturedDisplayGeometry {
                    display_id: vd.display_id(),
                    logical_w,
                    logical_h,
                    scale_milli,
                });
            // Pin absolute pointer injection to the virtual display's global logical origin and size
            // (never defaulting to `(0, 0)` on the primary physical monitor). Keep bounds
            // invalidated if WindowServer has not published valid geometry yet.
            last_vd_bounds_check_us = now_monotonic_us();
            if let Some(bounds) =
                query_virtual_display_bounds_with_retry(vd.display_id(), &stop_flag)
                && let Some(pub_gen) = vd_bounds_guard.publish_returning_gen(bounds)
            {
                active_display_bounds.update_virtual(bounds, pub_gen);
                last_vd_bounds = Some(bounds);
            }
            _vd_bounds_guard = Some(vd_bounds_guard);
            Some(vd)
        } else {
            if source == HostSourceMode::Display {
                refresh_captured_display_geometry(
                    None,
                    Some((width, height)),
                    &active_display_id,
                    &active_display_geometry,
                );
            }
            None
        };

        let cap_cfg = (source != HostSourceMode::Synthetic).then(|| MacCaptureConfig {
            display_id: _virtual_display.as_ref().map(MacVirtualDisplay::display_id),
            width,
            height,
            fps,
            pixel_format,
            matrix: ColorMatrix::Bt709Full,
            // Single cursor owner: capture draws the cursor only when embedded in video.
            shows_cursor: cursor
                .decision()
                .expect("macOS cursor resolved")
                .capture_shows_cursor,
            queue_depth: 4,
        });

        let prestarted_cap = if let Some(expected) = cap_cfg
            && let Some(cap) = prestarted_capture
                .as_mut()
                .and_then(super::host::PrestartedMonitorCapture::take_mac_capturer)
        {
            reuse_prestarted_capture(cap.stats().stopped, cap.config() == expected, || {
                cap.stop_cause()
            })?
            .then_some(cap)
        } else {
            None
        };
        let mut prev_overwritten: u64 = prestarted_cap
            .as_ref()
            .map_or(0, MacScreenCapturer::frames_overwritten);
        drop(prestarted_capture);

        let orig_pixel_format = pixel_format;
        let mut pixel_format = pixel_format;
        let (mut encoder, mut capturer) = match (prestarted_cap, cap_cfg) {
            (Some(cap), _) => {
                let (enc, actual_fmt) = init_encoder_with_p010_fallback(pixel_format, |fmt| {
                    MacHevcEncoder::take_prewarmed_or_new(EncoderConfig {
                        pixel_format: fmt,
                        ..enc_cfg
                    })
                })
                .map_err(|e| format!("macOS VT encoder init failed: {e}"))?;
                pixel_format = actual_fmt;
                (enc, Some(cap))
            }
            (None, Some(cfg)) => {
                // Overlap ScreenCaptureKit startup with VideoToolbox session take/create.
                let (enc_res, cap_res) = std::thread::scope(|s| {
                    let cap_handle = s.spawn(|| {
                        plugged_in_media::apple::elevate_media_thread_qos();
                        MacScreenCapturer::start(cfg, None)
                    });
                    let enc_res = init_encoder_with_p010_fallback(pixel_format, |fmt| {
                        MacHevcEncoder::take_prewarmed_or_new(EncoderConfig {
                            pixel_format: fmt,
                            ..enc_cfg
                        })
                    });
                    let cap_res = cap_handle.join().unwrap_or_else(|_| {
                        Err(MediaError::Unavailable(
                            "macOS ScreenCaptureKit start thread panicked".into(),
                        ))
                    });
                    (enc_res, cap_res)
                });
                let (enc, actual_fmt) =
                    enc_res.map_err(|e| format!("macOS VT encoder init failed: {e}"))?;
                pixel_format = actual_fmt;
                let mut cap = cap_res.map_err(|e| format!("macOS ScreenCaptureKit failed: {e}"))?;
                if pixel_format != orig_pixel_format {
                    drop(cap);
                    cap = MacScreenCapturer::start(
                        MacCaptureConfig {
                            pixel_format,
                            ..cfg
                        },
                        None,
                    )
                    .map_err(|e| format!("macOS ScreenCaptureKit NV12 fallback failed: {e}"))?;
                }
                if let Some(ref vd) = _virtual_display {
                    cap.attach_virtual_display(vd);
                }
                (enc, Some(cap))
            }
            (None, None) => {
                let (enc, actual_fmt) = init_encoder_with_p010_fallback(pixel_format, |fmt| {
                    MacHevcEncoder::take_prewarmed_or_new(EncoderConfig {
                        pixel_format: fmt,
                        ..enc_cfg
                    })
                })
                .map_err(|e| format!("macOS VT encoder init failed: {e}"))?;
                pixel_format = actual_fmt;
                (enc, None)
            }
        };
        let enc_cfg = EncoderConfig {
            pixel_format,
            ..enc_cfg
        };
        if source == HostSourceMode::Synthetic && pixel_format != orig_pixel_format {
            if !high_entropy_synthetic && pixel_format == PixelFormat::Nv12 {
                fast_test_card = Some(FastTestCardNv12Generator::new(width, height));
            }
            synth_pb_ring = Some([
                MacPixelBuffer::new_with_format(
                    width,
                    height,
                    pixel_format,
                    ColorMatrix::Bt709Full,
                )
                .map_err(|e| format!("macOS synthetic pixel buffer[0] alloc failed: {e}"))?,
                MacPixelBuffer::new_with_format(
                    width,
                    height,
                    pixel_format,
                    ColorMatrix::Bt709Full,
                )
                .map_err(|e| format!("macOS synthetic pixel buffer[1] alloc failed: {e}"))?,
            ]);
        }

        stats
            .vt_hw_accel
            .store(encoder.is_hardware_accelerated(), Ordering::Release);
        stats
            .vt_data_rate_limits_enabled
            .store(encoder.data_rate_limits_active(), Ordering::Release);
        if let Some(m) = drl_mult.filter(|_| encoder.data_rate_limits_active()) {
            stats
                .vt_data_rate_limit_mult_milli
                .store((m * 1_000.0).round().max(0.0) as u32, Ordering::Release);
        }
        if let Some(st) = encoder.data_rate_limits_initial_status() {
            stats
                .vt_data_rate_limits_os_status
                .store(st, Ordering::Release);
            stats
                .vt_data_rate_limits_has_status
                .store(true, Ordering::Release);
        }
        if let Ok(Some(pairs)) = encoder.data_rate_limits_readback()
            && let Some(&(bytes_limit, window_secs)) = pairs.first()
        {
            stats
                .vt_data_rate_limits_readback_bytes
                .store(bytes_limit, Ordering::Release);
            stats.vt_data_rate_limits_readback_window_ms.store(
                (window_secs * 1_000.0).round().max(0.0) as u32,
                Ordering::Release,
            );
        }

        // Emit real frame #1 directly as the initial IDR instead of an unpresented dummy frame #0
        // so TTFF does not pay for encoding, sending, and discarding a throwaway warm-up AU.
        let mut idle_detector = IdleDetector::new();
        let initial_preset = stats.quality_preset();
        let mut preset_sync = QualityPresetSync::new(initial_preset);
        let mut static_refiner = StaticRefiner::new(StaticRefinePolicy::for_preset(initial_preset));
        preset_sync.sync(
            initial_preset,
            now_monotonic_us(),
            |p| static_refiner.set_policy(StaticRefinePolicy::for_preset(p)),
            |p| encoder.set_quality_preset(p),
        );
        let mut last_observed_input_seq = last_injected_input_seq.load(Ordering::Acquire);
        let mut heal = CodecHealBudget::default();
        let mut frame_id: u32 = 1;
        let mut synth_capture_seq: u64 = 0;
        let mut desired_kbps: u32 = initial_bitrate_kbps;
        let mut applied_kbps: u32 = initial_bitrate_kbps;
        let mut paced_pending = false;
        let mut next_capture_us = 0u64;
        let mut active_fps: u32 = adaptive.ceiling().min(fps);
        let mut last_active_frame_us: Option<u64> = None;
        let mut last_capture_size: Option<(u32, u32)> =
            (source != HostSourceMode::Synthetic).then_some((width, height));

        let mut failed_encoder = None;
        while !stop_flag.load(Ordering::Relaxed) {
            if let Some(e) = failed_encoder.take() {
                if stop_flag.load(Ordering::Acquire) {
                    return Ok(());
                }
                let Some(fresh) = crate::capture_loop::rebuild_mac(
                    &mut heal,
                    e,
                    encoder,
                    &mut capturer,
                    EncoderConfig {
                        target_bitrate_bps: applied_kbps.saturating_mul(1000),
                        ..enc_cfg
                    },
                    &stop_flag,
                    None,
                )?
                else {
                    return Ok(());
                };
                encoder = fresh;
                preset_sync.on_encoder_rebuilt();
                idle_detector.invalidate();
                static_refiner.cancel();
                paced_pending = false;
                next_capture_us = 0;
                last_active_frame_us = None;
                prev_overwritten = capturer
                    .as_ref()
                    .map_or(0, MacScreenCapturer::frames_overwritten);
                if source == HostSourceMode::Display {
                    last_capture_size = None;
                    refresh_captured_display_geometry(
                        capturer.as_ref().and_then(|c| c.config().display_id),
                        Some((width, height)),
                        &active_display_id,
                        &active_display_geometry,
                    );
                } else if source == HostSourceMode::Virtual
                    && let Some(ref vd) = _virtual_display
                {
                    last_capture_size = None;
                    last_vd_bounds_check_us = now_monotonic_us();
                    match query_virtual_display_bounds_with_retry(vd.display_id(), &stop_flag) {
                        Some(bounds) => {
                            if last_vd_bounds != Some(bounds) {
                                if let Some(pub_gen) = _vd_bounds_guard
                                    .as_ref()
                                    .and_then(|guard| guard.publish_returning_gen(bounds))
                                {
                                    active_display_bounds.update_virtual(bounds, pub_gen);
                                    last_vd_bounds = Some(bounds);
                                } else if last_vd_bounds.is_some() {
                                    if let Some(ref guard) = _vd_bounds_guard {
                                        active_display_bounds.update_virtual(
                                            INVALIDATED_DISPLAY_BOUNDS,
                                            guard.awaiting_gen(),
                                        );
                                    } else {
                                        active_display_bounds.update(INVALIDATED_DISPLAY_BOUNDS);
                                    }
                                    last_vd_bounds = None;
                                }
                            }
                        }
                        None => {
                            if last_vd_bounds.is_some() {
                                if let Some(ref guard) = _vd_bounds_guard {
                                    let awaiting_gen = guard.set_awaiting();
                                    active_display_bounds
                                        .update_virtual(INVALIDATED_DISPLAY_BOUNDS, awaiting_gen);
                                } else {
                                    active_display_bounds.update(INVALIDATED_DISPLAY_BOUNDS);
                                }
                                last_vd_bounds = None;
                            }
                        }
                    }
                }
            }
            let loop_start = Instant::now();
            let captured_frame = if let Some(ref cap) = capturer {
                let frame = cap.recv_timeout(Duration::from_millis(20));
                if let Some(e) = cap.stop_cause() {
                    failed_encoder = Some(e);
                    continue;
                }
                let now_overwritten = cap.frames_overwritten();
                let delta = overwrite_delta(now_overwritten, prev_overwritten);
                if delta > 0 {
                    prev_overwritten = now_overwritten;
                    let base_seq = frame.as_ref().map_or(0, |f| f.capture_seq);
                    for i in 0..delta {
                        record_host_drop(
                            tele,
                            enc_flight_prod.as_mut(),
                            "host_capture_overwritten",
                            base_seq.saturating_sub(delta - i),
                            None,
                            "ScreenCaptureKit latest-wins slot overwritten before encode",
                        );
                    }
                }

                frame
            } else {
                None
            };
            let now_us = now_monotonic_us();
            let vd_cap_size_changed = source == HostSourceMode::Virtual
                && captured_frame.as_ref().is_some_and(|c| {
                    let cap_size = (c.width, c.height);
                    if cap_size.0 > 0 && cap_size.1 > 0 && last_capture_size != Some(cap_size) {
                        last_capture_size = Some(cap_size);
                        true
                    } else {
                        false
                    }
                });
            if source == HostSourceMode::Virtual
                && let Some(ref vd) = _virtual_display
                && should_refresh_virtual_display_bounds(
                    last_vd_bounds.is_some(),
                    vd_cap_size_changed,
                    now_us.saturating_sub(last_vd_bounds_check_us),
                )
            {
                last_vd_bounds_check_us = now_us;
                match plugged_in_platform::query_captured_display_bounds(Some(vd.display_id()))
                    .filter(|&b| is_valid_display_bounds(b))
                {
                    Some(bounds) => {
                        if last_vd_bounds != Some(bounds) {
                            if let Some(pub_gen) = _vd_bounds_guard
                                .as_ref()
                                .and_then(|guard| guard.publish_returning_gen(bounds))
                            {
                                active_display_bounds.update_virtual(bounds, pub_gen);
                                last_vd_bounds = Some(bounds);
                            } else if last_vd_bounds.is_some() {
                                if let Some(ref guard) = _vd_bounds_guard {
                                    active_display_bounds.update_virtual(
                                        INVALIDATED_DISPLAY_BOUNDS,
                                        guard.awaiting_gen(),
                                    );
                                } else {
                                    active_display_bounds.update(INVALIDATED_DISPLAY_BOUNDS);
                                }
                                last_vd_bounds = None;
                            }
                        }
                    }
                    None => {
                        if last_vd_bounds.is_some() {
                            if let Some(ref guard) = _vd_bounds_guard {
                                let awaiting_gen = guard.set_awaiting();
                                active_display_bounds
                                    .update_virtual(INVALIDATED_DISPLAY_BOUNDS, awaiting_gen);
                            } else {
                                active_display_bounds.update(INVALIDATED_DISPLAY_BOUNDS);
                            }
                            last_vd_bounds = None;
                        }
                    }
                }
            }
            let is_idle = capturer.is_some()
                && captured_frame.is_none()
                && is_paced_capture_idle(now_us, last_active_frame_us, active_fps);
            let action = poll_abr_and_publish(
                &abr,
                now_us,
                is_idle,
                bulk_pressure.as_ref(),
                &mut adaptive,
                wan_hooks.clamp.is_relayed(),
            );
            if let Some(kbps) = action.and_then(|a| a.set_bitrate_kbps) {
                desired_kbps = kbps;
            }
            let effective_kbps = wan_hooks.effective_kbps(desired_kbps);
            if effective_kbps != applied_kbps {
                applied_kbps = effective_kbps;
                let kbps = effective_kbps;
                let _ = encoder.set_bitrate_kbps(kbps);
                stats.bitrate_kbps.store(kbps, Ordering::Release);
                if let Some(st) = encoder.data_rate_limits_last_status() {
                    stats
                        .vt_data_rate_limits_os_status
                        .store(st, Ordering::Release);
                    stats
                        .vt_data_rate_limits_has_status
                        .store(true, Ordering::Release);
                }
            }
            let requested_preset = stats.quality_preset();
            preset_sync.sync(
                requested_preset,
                now_us,
                |p| static_refiner.set_policy(StaticRefinePolicy::for_preset(p)),
                |p| encoder.set_quality_preset(p),
            );
            let stress_kf = wan_hooks.stress_keyframe();
            let action_kf = action.is_some_and(|a| a.force_keyframe);
            let mut force_kf = heal.needs_keyframe() || frame_id == 1 || action_kf || stress_kf;
            let is_recovery_idr = frame_id > 1 && (action_kf || stress_kf);
            let fec_group = action.map_or(8, |a| a.fec_group_size);
            let mut input_seq = last_injected_input_seq.load(Ordering::Acquire);
            let input_pending = input_seq != last_observed_input_seq;
            last_observed_input_seq = input_seq;
            if input_pending {
                static_refiner.cancel();
            }
            active_fps = resolve_active_fps(fps, adaptive.ceiling(), effective_kbps);
            let period_us = wan_hooks.base_period(frame_period(active_fps)).as_micros() as u64;
            let paced =
                period_us > frame_period(fps).as_micros() as u64 && !wan_hooks.clamp.is_relayed();
            let slot_ready = !paced || now_us.saturating_add(1_000) >= next_capture_us;
            // `CappedRecovery` <= 30 fps pre-encode pacing (never drops an encoded frame, so the
            // HEVC reference chain stays intact). A paced-out capture is refreshed from the
            // latest complete frame on the next admitted slot so a static screen still settles.
            let captured_frame = match captured_frame {
                Some(ref captured)
                    if (!slot_ready && !force_kf) || !wan_hooks.admit(now_us, force_kf) =>
                {
                    // Unlike PipeWire, SCK has already assigned this sequence.
                    record_host_drop(
                        tele,
                        enc_flight_prod.as_mut(),
                        "host_enc_queue_shed",
                        captured.capture_seq,
                        None,
                        "ScreenCaptureKit capture paced out before encode",
                    );
                    paced_pending = true;
                    None
                }
                other => other,
            };
            let refresh_paced = captured_frame.is_none()
                && slot_ready
                && paced_pending
                && capturer.is_some()
                && wan_hooks.admit(now_us, false);

            if captured_frame.is_some() || refresh_paced {
                force_kf |= wan_hooks.take_deferred_keyframe();
                paced_pending = false;
                next_capture_us = if !paced {
                    0
                } else if force_kf
                    || next_capture_us == 0
                    || now_us > next_capture_us.saturating_add(period_us)
                {
                    now_us.saturating_add(period_us)
                } else {
                    next_capture_us.saturating_add(period_us)
                };
            }
            let refine_eligible = is_refine_eligible(
                RefineEligibilityInput {
                    relayed: wan_hooks.clamp.is_relayed(),
                    video_paused: wan_hooks.clamp.video_paused(),
                    effective_kbps,
                    force_keyframe: force_kf,
                    stress_keyframe: stress_kf,
                    drain_active: action
                        .is_some_and(|a| a.abr.drain_pause_ms.is_some_and(|ms| ms > 0)),
                    input_pending,
                    new_capture_pending: captured_frame.is_some() || refresh_paced,
                },
                static_refiner.policy(),
            );
            let mut emitted_refine = false;
            let mut enc_start_us = now_monotonic_us();
            let encode_attempt: Option<(u64, Result<EncodedFrame, MediaError>)> =
                if let Some(captured) = captured_frame {
                    if source == HostSourceMode::Display {
                        let cap_size = (captured.width, captured.height);
                        if cap_size.0 > 0 && cap_size.1 > 0 && last_capture_size != Some(cap_size) {
                            last_capture_size = Some(cap_size);
                            refresh_captured_display_geometry(
                                capturer.as_ref().and_then(|c| c.config().display_id),
                                Some(cap_size),
                                &active_display_id,
                                &active_display_geometry,
                            );
                        }
                    }
                    let cap_seq = captured.capture_seq;
                    Some((
                        cap_seq,
                        encoder.encode_pixel_buffer_with_meta(
                            &captured.pixel_buffer,
                            frame_id,
                            cap_seq,
                            captured.capture_ts_us,
                            captured.source_pts_us,
                            input_seq,
                            force_kf,
                        ),
                    ))
                } else if capturer.is_some() {
                    let fallback_admit = refresh_paced
                        || (force_kf && !paced_pending && wan_hooks.admit(now_us, true));
                    if fallback_admit
                        && !wan_hooks.clamp.video_paused()
                        && let Some(ref cap) = capturer
                        && let Some(last_pb) = cap.last_complete_frame()
                    {
                        force_kf |= wan_hooks.take_deferred_keyframe();
                        paced_pending = false;
                        Some((
                            0,
                            encoder.encode_pixel_buffer_with_meta(
                                &last_pb, frame_id, 0, now_us, now_us, input_seq, force_kf,
                            ),
                        ))
                    } else if force_kf && !paced_pending && !wan_hooks.clamp.video_paused() {
                        // A forced keyframe on a static screen was paced out by the <= 30 fps
                        // relay clamp; mark `paced_pending` so `refresh_paced` emits the owed
                        // keyframe on the next admitted slot.
                        paced_pending = true;
                        None
                    } else if static_refiner.poll(now_us, refine_eligible)
                        == RefineAction::EmitRefine
                        && let Some(ref cap) = capturer
                        && let Some(last_pb) = cap.last_complete_frame()
                    {
                        emitted_refine = true;
                        Some((
                            0,
                            encoder.encode_pixel_buffer_with_meta(
                                &last_pb, frame_id, 0, now_us, now_us, input_seq, false,
                            ),
                        ))
                    } else {
                        if let Some(ref mut producer) = auto_static_tiles
                            && let Some(ref cap) = capturer
                            && let Some(last_pb) = cap.last_complete_frame()
                        {
                            let tile_blocked = wan_hooks.clamp.is_relayed()
                                || wan_hooks.clamp.video_paused()
                                || abr.lock().is_ok_and(|g| g.abr().is_stressed(now_us));
                            producer.poll_and_emit(now_us, tile_blocked, |out| {
                                last_pb
                                    .with_nv12_read(
                                        pixel_format,
                                        ColorMatrix::Bt709Full,
                                        |planes| {
                                            crate::tile_lane::nv12_planes_to_rgba(planes, out)
                                                .then_some((planes.width, planes.height))
                                        },
                                    )
                                    .ok()
                                    .flatten()
                            });
                        }
                        None
                    }
                } else if !wan_hooks.admit(now_us, force_kf) {
                    None
                } else {
                    force_kf |= wan_hooks.take_deferred_keyframe();
                    if force_kf {
                        idle_detector.invalidate();
                    }
                    let synth_buf = if high_entropy_synthetic {
                        Some(
                            generate_high_entropy_test_card_with_format(
                                width,
                                height,
                                frame_id,
                                pixel_format,
                            )
                            .0,
                        )
                    } else if fast_test_card.is_none() {
                        Some(
                            generate_test_card_with_format(width, height, frame_id, pixel_format).0,
                        )
                    } else {
                        None
                    };
                    let planes = if let Some(ref yuv) = synth_buf {
                        yuv.planes()
                    } else {
                        fast_test_card
                            .as_mut()
                            .expect("fast test card initialized for synthetic mode")
                            .render(frame_id)
                    };
                    let skip_idle =
                        idle_detector.inspect_nv12(planes, force_kf) == IdleDecision::SkipIdle;
                    let emit_now = if !skip_idle {
                        true
                    } else if static_refiner.poll(now_us, refine_eligible)
                        == RefineAction::EmitRefine
                    {
                        emitted_refine = true;
                        true
                    } else {
                        false
                    };
                    if !emit_now {
                        if let Some(ref mut producer) = auto_static_tiles {
                            let tile_blocked = wan_hooks.clamp.is_relayed()
                                || wan_hooks.clamp.video_paused()
                                || abr.lock().is_ok_and(|g| g.abr().is_stressed(now_us));
                            producer.poll_and_emit(now_us, tile_blocked, |out| {
                                crate::tile_lane::nv12_planes_to_rgba(planes, out)
                                    .then_some((planes.width, planes.height))
                            });
                        }
                        None
                    } else {
                        // Only frames that reach the encoder consume a capture sequence so idle
                        // skips never surface as unattributed capture gaps.
                        synth_capture_seq = synth_capture_seq.wrapping_add(1);
                        let cap_ts = now_monotonic_us();
                        input_seq = last_injected_input_seq.load(Ordering::Acquire);
                        enc_start_us = cap_ts;
                        let pb = &mut synth_pb_ring
                            .as_mut()
                            .expect("synthetic pixel buffer ring initialized")
                            [(synth_capture_seq as usize) & 1];
                        let encoded = pb.copy_from_nv12(planes).and_then(|()| {
                            encoder.encode_pixel_buffer_with_meta(
                                pb,
                                frame_id,
                                synth_capture_seq,
                                cap_ts,
                                cap_ts,
                                input_seq,
                                !emitted_refine && force_kf,
                            )
                        });
                        Some((synth_capture_seq, encoded))
                    }
                };

            if let Some((cap_seq, res)) = encode_attempt {
                let replacement = heal.needs_keyframe();
                match check_encoded(&mut heal, res) {
                    Ok(ef) => {
                        let encoded_len = ef.hvcc_payload.len();
                        let encoded_at = now_monotonic_us();
                        last_active_frame_us = Some(encoded_at);
                        if emitted_refine {
                            static_refiner.on_refine_encoded_for_kbps(
                                encoded_len,
                                encoded_at,
                                effective_kbps,
                            );
                        } else if !is_recovery_idr {
                            static_refiner.on_content(encoded_at);
                        }
                        note_encoded(&abr, encoded_at, &ef, replacement);
                        let fec_group = if ef.is_keyframe && fec_group == 0 {
                            abr.lock()
                                .map_or(8, |g| g.select_fec_group_size(encoded_at))
                        } else {
                            fec_group
                        };
                        let sent_frame_id = ef.frame_id;
                        let sent_stream_gen = abr.lock().map_or(1, |g| g.wire_stream_gen());
                        if frame_tx
                            .blocking_send((ef, fec_group, enc_start_us))
                            .is_err()
                        {
                            break;
                        }
                        if let Some(ref mut producer) = auto_static_tiles {
                            producer.on_frame_sent(encoded_at, sent_frame_id, sent_stream_gen);
                        }
                        frame_id = frame_id.wrapping_add(1).max(1);
                    }
                    Err(e) => {
                        record_encode_failure(
                            tele,
                            enc_flight_prod.as_mut(),
                            &e,
                            cap_seq,
                            frame_id,
                        );
                        if heal.should_recreate_encoder(&e) {
                            failed_encoder = Some(e);
                        }
                    }
                }
            }
            if capturer.is_none() {
                wait_frame_period_or_input_wake(
                    loop_start,
                    wan_hooks.base_period(frame_period(active_fps)),
                    &wan_hooks.clamp,
                    input_wake_interval(fps, active_fps),
                    input_seq,
                    &input_wake,
                    &stop_flag,
                );
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        use plugged_in_media::{
            FastTestCardNv12Generator, generate_high_entropy_test_card_with_format,
            generate_test_card_with_format,
        };
        use plugged_in_platform::linux::{LinuxScreenCastSession, ScreenCastMode};

        if stop_flag.load(Ordering::Acquire) {
            drop(prestarted_capture);
            return Ok(());
        }

        // Linux cursor sampling targets the captured physical display when geometry is known.
        let _ = vt_data_rate_limits_mode;
        let mut prestarted_capture = prestarted_capture;
        // Declared BEFORE `encoder` so Rust's reverse local drop order ALWAYS tears down
        // `LinuxVaapiHevcEncoder` (`STATE_NULL` + PipeWire FD close) before closing the portal.
        let mut capture: Option<LinuxScreenCastSession> = None;
        let startup_kbps = wan_hooks.effective_kbps(initial_bitrate_kbps);
        let is_pipewire = source != HostSourceMode::Synthetic;
        let mut pressure = RawPressure::default();

        let mut pixel_format = pixel_format;
        let (width, height, fps, mut encoder) = if is_pipewire {
            let mode = if source == HostSourceMode::Virtual {
                ScreenCastMode::Virtual
            } else {
                ScreenCastMode::Monitor
            };

            let linux_prestart_err = prestarted_capture
                .as_mut()
                .and_then(super::host::PrestartedMonitorCapture::take_linux_prestart_error);
            let prebuilt_match = if let Some(prebuilt) = prestarted_capture
                .as_mut()
                .and_then(super::host::PrestartedMonitorCapture::take_linux_prebuilt)
            {
                let (sw, sh) = if prebuilt.session.mode() == ScreenCastMode::Virtual {
                    resolve_linux_virtual_stream_dims(
                        prebuilt.session.reported_size(),
                        prebuilt.session.size(),
                        requested_dims,
                    )
                } else {
                    prebuilt.session.size()
                };
                let expected = clamp_negotiated_video_mode(
                    VideoModeRequest {
                        width: sw,
                        height: sh,
                        fps: receiver_video_capability.max_fps.clamp(30, 120),
                    },
                    receiver_video_capability,
                );
                // Frame #1 IDR was already encoded at `prebuilt.bitrate_kbps`. Never feed a
                // 20 Mbps prebuilt IDR onto a relayed or severely lower-bitrate link.
                let bitrate_compatible =
                    !wan_hooks.clamp.is_relayed() && startup_kbps >= prebuilt.bitrate_kbps / 2;
                let mode_compatible = prebuilt.session.mode() == mode;
                // Prebuild can run before the carrier is known. Discard a speculative
                // raw queue on non-Quinn legs and rebuild via the ordinary path.
                if mode_compatible
                    && bitrate_compatible
                    && prebuilt.encoder.has_raw_queue() == wan_hooks.media_queue.is_some()
                {
                    // Mismatch drops BOTH `encoder` and `session` cleanly before fallback.
                    prebuilt.into_matching(
                        expected.width,
                        expected.height,
                        expected.fps,
                        pixel_format,
                    )
                } else {
                    drop(prebuilt);
                    None
                }
            } else {
                None
            };
            let prestarted_session = if prebuilt_match.is_none() {
                prestarted_capture
                    .as_mut()
                    .and_then(super::host::PrestartedMonitorCapture::take_linux_session)
                    .filter(|s| s.mode() == mode)
            } else {
                None
            };
            drop(prestarted_capture);

            if let Some((mut enc, sc, prebuilt_kbps)) = prebuilt_match {
                let (sw, sh) = if sc.mode() == ScreenCastMode::Virtual {
                    resolve_linux_virtual_stream_dims(sc.reported_size(), sc.size(), requested_dims)
                } else {
                    sc.size()
                };
                let clamped = clamp_negotiated_video_mode(
                    VideoModeRequest {
                        width: sw,
                        height: sh,
                        fps: receiver_video_capability.max_fps.clamp(30, 120),
                    },
                    receiver_video_capability,
                );
                stats.store_cursor_decision(cursor.finish_linux(&sc));
                capture = Some(sc);
                if prebuilt_kbps != startup_kbps {
                    let _ = enc.set_bitrate_kbps(startup_kbps);
                }
                (clamped.width, clamped.height, clamped.fps, enc)
            } else if let Some(err) = linux_prestart_err {
                // Propagate explicit portal failure/denial from prestart without prompting twice.
                return Err(format!("Linux ScreenCast failed: {err}"));
            } else {
                // Reuse any prestarted portal session (e.g. non-raw Virtual mode) so we never
                // open a duplicate portal prompt or rotate a restore token twice.
                let mut sc = match prestarted_session {
                    Some(sc) => sc,
                    None => LinuxScreenCastSession::start_for_stream(
                        mode,
                        cursor.requested,
                        cursor.external,
                        Some(stop_flag.as_ref()),
                    )
                    .map_err(|e| format!("Linux ScreenCast failed: {e}"))?,
                };
                stats.store_cursor_decision(cursor.finish_linux(&sc));
                let (sw, sh) = if mode == ScreenCastMode::Virtual {
                    resolve_linux_virtual_stream_dims(sc.reported_size(), sc.size(), requested_dims)
                } else {
                    sc.size()
                };
                let node_id = sc.node_id();
                let fd = sc
                    .take_pipewire_fd()
                    .ok_or_else(|| "Linux ScreenCast missing PipeWire FD".to_owned())?;
                capture = Some(sc);
                let clamped = clamp_negotiated_video_mode(
                    VideoModeRequest {
                        width: sw,
                        height: sh,
                        fps: receiver_video_capability.max_fps.clamp(30, 120),
                    },
                    receiver_video_capability,
                );
                let enc_cfg = EncoderConfig {
                    width: clamped.width,
                    height: clamped.height,
                    fps: clamped.fps,
                    pixel_format,
                    target_bitrate_bps: startup_kbps.saturating_mul(1_000),
                    ..LINUX_STARTUP
                };
                let is_virtual = mode == ScreenCastMode::Virtual;
                let requested_fmt = pixel_format;
                let fd_backup = (requested_fmt == PixelFormat::P010)
                    .then(|| fd.try_clone().ok())
                    .flatten();
                let mut primary_fd = Some(fd);
                let mut fallback_fd = fd_backup;
                let (enc, actual_fmt) = init_encoder_with_p010_fallback(requested_fmt, |fmt| {
                    let use_fd = if fmt == requested_fmt {
                        primary_fd.take()
                    } else {
                        fallback_fd.take()
                    }
                    .ok_or_else(|| {
                        MediaError::Unavailable(
                            "PipeWire FD unavailable for NV12 encoder fallback".into(),
                        )
                    })?;
                    let cfg_for_fmt = EncoderConfig {
                        pixel_format: fmt,
                        ..enc_cfg
                    };
                    if wan_hooks.media_queue.is_some() {
                        if is_virtual {
                            LinuxVaapiHevcEncoder::new_pipewire_virtual_latest(
                                cfg_for_fmt,
                                use_fd,
                                node_id,
                                false,
                            )
                        } else {
                            LinuxVaapiHevcEncoder::new_pipewire_latest(
                                cfg_for_fmt,
                                use_fd,
                                node_id,
                                false,
                            )
                        }
                    } else if is_virtual {
                        LinuxVaapiHevcEncoder::new(
                            cfg_for_fmt,
                            LinuxEncoderSource::PipeWireVirtual {
                                fd: use_fd,
                                node_id,
                            },
                        )
                    } else {
                        LinuxVaapiHevcEncoder::new(
                            cfg_for_fmt,
                            LinuxEncoderSource::PipeWire {
                                fd: use_fd,
                                node_id,
                            },
                        )
                    }
                })
                .map_err(|e| format!("Linux VA-API encoder init failed: {e}"))?;
                pixel_format = actual_fmt;
                (clamped.width, clamped.height, clamped.fps, enc)
            }
        } else {
            let prewarmed = prestarted_capture
                .as_mut()
                .and_then(super::host::PrestartedMonitorCapture::take_prewarmed_encoder);
            drop(prestarted_capture);
            let clamped = clamp_negotiated_video_mode(
                VideoModeRequest {
                    width: LINUX_STARTUP.width,
                    height: LINUX_STARTUP.height,
                    fps: receiver_video_capability.max_fps.clamp(30, 120),
                },
                receiver_video_capability,
            );
            let enc_cfg = EncoderConfig {
                width: clamped.width,
                height: clamped.height,
                fps: clamped.fps,
                pixel_format,
                target_bitrate_bps: startup_kbps.saturating_mul(1_000),
                ..LINUX_STARTUP
            };
            // An idle AppSrc cannot have output. A queued error or a closed reader
            // means PLAYING failed asynchronously during the handshake.
            let mut warm_opt =
                prewarmed.filter(|warm| warm.encoder.recv_timeout(Duration::ZERO).is_none());
            let (enc, actual_fmt) = init_encoder_with_p010_fallback(pixel_format, |fmt| {
                let cfg_for_fmt = EncoderConfig {
                    pixel_format: fmt,
                    ..enc_cfg
                };
                if let Some(warm) = warm_opt.take()
                    && let Some(matched) =
                        warm.into_matching(cfg_for_fmt, LinuxVaapiHevcEncoder::set_bitrate_kbps)
                {
                    return Ok(matched);
                }
                LinuxVaapiHevcEncoder::new(cfg_for_fmt, LinuxEncoderSource::AppSrcNv12)
            })
            .map_err(|e| format!("Linux VA-API encoder init failed: {e}"))?;
            pixel_format = actual_fmt;
            (clamped.width, clamped.height, clamped.fps, enc)
        };

        let mut adaptive = AdaptiveFps::new(fps);
        stats.width.store(width, Ordering::Release);
        stats.height.store(height, Ordering::Release);
        stats.bitrate_kbps.store(startup_kbps, Ordering::Release);
        let pack_capture_size = |size: Option<(u32, u32)>| match size {
            Some((w, h)) if w > 0 && h > 0 => (u64::from(w) << 32) | u64::from(h),
            _ => 0,
        };
        let unpack_capture_size = |packed: u64| {
            if packed == 0 {
                return None;
            }
            let w = (packed >> 32) as u32;
            let h = packed as u32;
            (w > 0 && h > 0).then_some((w, h))
        };
        let read_live_cap_size =
            |enc: &LinuxVaapiHevcEncoder, cap: &Option<LinuxScreenCastSession>| {
                enc.negotiated_source_size()
                    .or_else(|| cap.as_ref().and_then(|sc| sc.reported_size()))
            };
        let live_cap_size = Arc::new(AtomicU64::new(0));
        let mut last_capture_size: Option<(u32, u32)> = None;
        struct MutterWatcherGuard(Arc<AtomicBool>);
        impl Drop for MutterWatcherGuard {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let _mutter_watcher_guard = if source == HostSourceMode::Display {
            let initial_cap_size = read_live_cap_size(&encoder, &capture);
            last_capture_size = initial_cap_size;
            live_cap_size.store(pack_capture_size(initial_cap_size), Ordering::Release);
            refresh_captured_display_geometry(
                None,
                initial_cap_size,
                &active_display_id,
                &active_display_geometry,
            );
            let mutter_stop = Arc::new(AtomicBool::new(false));
            let watcher_stop = Arc::clone(&mutter_stop);
            let watcher_cap_size = Arc::clone(&live_cap_size);
            let watcher_display_id = Arc::clone(&active_display_id);
            let watcher_display_geometry = Arc::clone(&active_display_geometry);
            let _watcher_handle =
                plugged_in_platform::linux::remote_desktop::spawn_mutter_display_change_watcher(
                    watcher_stop,
                    move || {
                        let cap_size =
                            unpack_capture_size(watcher_cap_size.load(Ordering::Acquire));
                        refresh_captured_display_geometry(
                            None,
                            cap_size,
                            &watcher_display_id,
                            &watcher_display_geometry,
                        );
                    },
                );
            Some(MutterWatcherGuard(mutter_stop))
        } else {
            None
        };

        let mut active_fps = fps.min(60);
        if is_pipewire {
            // Sample `last_injected_input_seq` at PipeWire buffer ingress (before encode).
            encoder.set_input_seq_source(Arc::clone(&last_injected_input_seq));
            // Enforce pre-encode relay FPS admission before `vapostproc` + `vah265enc`
            // (`0` on direct paths for zero-overhead 60 fps pass-through).
            encoder.set_pre_encode_min_interval_ns(
                wan_hooks.live_pre_encode_min_interval_ns(fps, active_fps),
            );
            // Release any prebuild post-frame-1 hold gate so the already-encoded frame #1 IDR
            // drains immediately and frame #2+ flows continuously with zero sequence gaps.
            encoder.release_hold();
        }

        // Emit real frame #1 directly as the initial IDR instead of dummy frame #0 `prewarm()`.
        let mut idle_detector = IdleDetector::new();
        let initial_preset = stats.quality_preset();
        let mut preset_sync = QualityPresetSync::new(initial_preset);
        let mut static_refiner = StaticRefiner::new(StaticRefinePolicy::for_preset(initial_preset));
        preset_sync.sync(
            initial_preset,
            now_monotonic_us(),
            |p| static_refiner.set_policy(StaticRefinePolicy::for_preset(p)),
            |p| encoder.set_quality_preset(p),
        );
        let mut last_observed_input_seq = last_injected_input_seq.load(Ordering::Acquire);
        let mut renderer = renderer;
        let mut fast_test_card = (!is_pipewire
            && !high_entropy_synthetic
            && renderer.is_none()
            && pixel_format == PixelFormat::Nv12)
            .then(|| FastTestCardNv12Generator::new(width, height));
        let mut heal = CodecHealBudget::default();
        let mut frame_id: u32 = 1;
        let mut synth_capture_seq: u64 = 0;
        let mut prev_pw_capture_seq: u64 = 0;
        // Rolling 1 s window of actual encoded bytes `(ts_us, wire_bytes)` used to avoid
        // destructive `vah265enc` VBR ceiling reconfig IDRs when actual rate is far below ceiling.
        let mut recent_encoded_bytes: std::collections::VecDeque<(u64, usize)> =
            std::collections::VecDeque::with_capacity(64);
        let mut recent_encoded_sum: usize = 0;
        let mut desired_abr_kbps: u32 = initial_bitrate_kbps;
        // Seed cooldown baseline to encoder start (initial IDR) so startup upward probes do not
        // bypass the 1.0 s / 2.0 s coalescing windows while steep downward cuts stay immediate.
        let mut last_vaapi_reconfig_us: u64 = now_monotonic_us().max(1);
        let mut pw_idr_guard = crate::capture_loop::PipeWireIdrGuard::new();
        let mut last_tick_idle = false;
        let mut last_active_frame_us: Option<u64> = None;
        const PW_REFINE_IN_FLIGHT_TIMEOUT_US: u64 = 200_000;
        let mut pw_refine_triggered_us: Option<u64> = None;

        // AppSrc can configure the next submission synchronously. PipeWire already owns
        // its buffers, so keep polling after receive and never discard an encoded frame.
        let apply_action = |action: Option<GatePollAction>,
                            encoder: &mut LinuxVaapiHevcEncoder,
                            idle: &mut IdleDetector,
                            recent_bytes: usize,
                            desired_abr_kbps: &mut u32,
                            last_vaapi_reconfig_us: &mut u64,
                            pw_idr_guard: &mut crate::capture_loop::PipeWireIdrGuard,
                            active_fps: &mut u32,
                            adaptive_ceiling: u32,
                            now_us: u64| {
            if let Some(kbps) = action.and_then(|act| act.set_bitrate_kbps) {
                *desired_abr_kbps = kbps;
            }
            let target = wan_hooks.effective_kbps(*desired_abr_kbps);
            *active_fps = resolve_active_fps(fps, adaptive_ceiling, target);
            let actual =
                ((recent_bytes as u64).saturating_mul(8) / 1_000).min(u64::from(u32::MAX)) as u32;
            let since_last_reconfig_us = if *last_vaapi_reconfig_us == 0 {
                u64::MAX
            } else {
                now_us.saturating_sub(*last_vaapi_reconfig_us)
            };
            let reconfigured = should_reconfigure_vaapi_vbr_bitrate_with_cooldown(
                encoder.current_bitrate_kbps(),
                target,
                initial_bitrate_kbps,
                actual,
                since_last_reconfig_us,
                wan_hooks.clamp.is_relayed(),
            ) && encoder.set_bitrate_kbps(target).is_ok();
            if reconfigured {
                *last_vaapi_reconfig_us = now_us;
                if is_pipewire {
                    pw_idr_guard.note_reconfig(now_us);
                }
                stats
                    .bitrate_kbps
                    .store(encoder.current_bitrate_kbps(), Ordering::Release);
            }
            if is_pipewire {
                // Keep the GStreamer `pwsrc:src` pre-encode admission gate synchronized with
                // live `RelayClampGovernor` clamp/lift transitions BEFORE recovery IDR arming.
                encoder.set_pre_encode_min_interval_ns(
                    wan_hooks.live_pre_encode_min_interval_ns(fps, *active_fps),
                );
            }
            let stress_idr = wan_hooks.stress_keyframe();
            let abr_idr = action.is_some_and(|act| act.force_keyframe);
            let recovery = stress_idr || abr_idr;
            if recovery {
                // A reconfiguration IDR still needs pixels on an unchanged desktop.
                idle.invalidate();
            }
            // Explicit stress keyframes (already counted by `stress_keyframe()`) always dispatch
            // so the keyframe-storm workload never loses accounted requests; ABR/manual recovery
            // requests pass through `PipeWireIdrGuard` so suppressed one-shot requests are
            // retained and retried if an in-flight reconfig produces no IDR within 150 ms.
            let dispatch = if is_pipewire {
                let guard_dispatch = pw_idr_guard.request_or_retry_dispatch(abr_idr, now_us);
                stress_idr || guard_dispatch
            } else {
                recovery && needs_explicit_vaapi_idr(false, reconfigured)
            };
            if dispatch {
                idle.invalidate();
                if encoder.force_keyframe().is_ok_and(|accepted| accepted) && is_pipewire {
                    pw_idr_guard.note_dispatched(now_us);
                }
            }
            recovery || dispatch
        };

        while !stop_flag.load(Ordering::Relaxed) {
            if capture
                .as_ref()
                .is_some_and(LinuxScreenCastSession::cursor_failed)
            {
                return Err("PipeWire cursor stream stopped".into());
            }
            let loop_start = Instant::now();
            let mut enc_start_us = now_monotonic_us();
            let requested_preset = stats.quality_preset();
            preset_sync.sync(
                requested_preset,
                enc_start_us,
                |p| static_refiner.set_policy(StaticRefinePolicy::for_preset(p)),
                |p| encoder.set_quality_preset(p),
            );
            let mut input_seq = last_injected_input_seq.load(Ordering::Acquire);
            let input_pending = input_seq != last_observed_input_seq;
            last_observed_input_seq = input_seq;
            if input_pending {
                static_refiner.cancel();
            }
            // AppSrc owns the next frame. Arm recovery before its idle check:
            // a force-key-unit event alone cannot make unchanged pixels flow.
            // Keep normal admission pacing even if the request arrived early.
            let poll_after = is_pipewire || frame_id == 1;
            let mut action = None;
            let mut recovery = false;
            if !poll_after {
                action = poll_abr_and_publish(
                    &abr,
                    enc_start_us,
                    last_tick_idle,
                    bulk_pressure.as_ref(),
                    &mut adaptive,
                    wan_hooks.clamp.is_relayed(),
                );
                recovery = apply_action(
                    action,
                    &mut encoder,
                    &mut idle_detector,
                    recent_encoded_sum,
                    &mut desired_abr_kbps,
                    &mut last_vaapi_reconfig_us,
                    &mut pw_idr_guard,
                    &mut active_fps,
                    adaptive.ceiling(),
                    enc_start_us,
                );
            }
            let encode_attempt: Option<
                Result<plugged_in_media::linux::LinuxEncodedOutput, MediaError>,
            > = if is_pipewire {
                // Pre-encode relay FPS admission runs inside the GStreamer `pwsrc:src` pad probe
                // BEFORE `vapostproc` + `vah265enc`; never drop already-encoded HEVC frames here.
                encoder.set_pre_encode_min_interval_ns(
                    wan_hooks.live_pre_encode_min_interval_ns(fps, active_fps),
                );
                let timeout = Duration::from_millis(20);
                if let Some(media) = &wan_hooks.media_queue {
                    // Poll more closely only while a backlog is possible. Keep
                    // the outer ABR and first-picture timeout unchanged.
                    let start = Instant::now();
                    loop {
                        let active =
                            pressure.sample(Instant::now(), media.datagram_send_buffer_space());
                        encoder.set_raw_queue_pressure(active);
                        let remaining = timeout.saturating_sub(start.elapsed());
                        let wait = if pressure.high_since.is_some() || active {
                            remaining.min(Duration::from_millis(4))
                        } else {
                            remaining
                        };
                        let result = encoder.recv_timeout_with_kind(wait);
                        if result.is_some() || wait == remaining {
                            break result;
                        }
                    }
                } else {
                    encoder.recv_timeout_with_kind(timeout)
                }
            } else if !wan_hooks.admit(now_monotonic_us(), heal.needs_keyframe() || frame_id == 1) {
                None
            } else {
                let deferred_kf = wan_hooks.take_deferred_keyframe();
                let force_kf = deferred_kf || heal.needs_keyframe() || frame_id == 1;
                if force_kf {
                    // Frame #1 is the first frame entering a fresh `vah265enc` pipeline and is
                    // already an IDR with VPS/SPS/PPS; skip redundant `force_keyframe()`.
                    idle_detector.invalidate();
                }
                let generated = if let Some(render) = &mut renderer {
                    // Input arriving during painting may be absent from these
                    // pixels. Leave it pending so it can wake the next render.
                    input_seq = last_injected_input_seq.load(Ordering::Acquire);
                    Some(render(width, height, frame_id))
                } else if high_entropy_synthetic {
                    Some(
                        generate_high_entropy_test_card_with_format(
                            width,
                            height,
                            frame_id,
                            pixel_format,
                        )
                        .0,
                    )
                } else if fast_test_card.is_none() {
                    Some(generate_test_card_with_format(width, height, frame_id, pixel_format).0)
                } else {
                    None
                };
                let planes = if let Some(ref yuv) = generated {
                    yuv.planes()
                } else {
                    fast_test_card
                        .as_mut()
                        .expect("fast test card initialized for synthetic mode")
                        .render(frame_id)
                };
                let skip_idle =
                    idle_detector.inspect_nv12(planes, force_kf) == IdleDecision::SkipIdle;
                let mut appsrc_refine = false;
                let emit_now = if !skip_idle {
                    true
                } else {
                    let refine_eligible = is_refine_eligible(
                        RefineEligibilityInput {
                            relayed: wan_hooks.clamp.is_relayed(),
                            video_paused: wan_hooks.clamp.video_paused(),
                            effective_kbps: wan_hooks
                                .effective_kbps(encoder.current_bitrate_kbps()),
                            force_keyframe: force_kf || recovery || encoder.has_pending_reconfig(),
                            stress_keyframe: recovery,
                            drain_active: action
                                .is_some_and(|a| a.abr.drain_pause_ms.is_some_and(|ms| ms > 0)),
                            input_pending,
                            new_capture_pending: false,
                        },
                        static_refiner.policy(),
                    );
                    if static_refiner.poll(enc_start_us, refine_eligible)
                        == RefineAction::EmitRefine
                    {
                        appsrc_refine = true;
                        true
                    } else {
                        false
                    }
                };
                if !emit_now {
                    if let Some(ref mut producer) = auto_static_tiles {
                        let tile_blocked = wan_hooks.clamp.is_relayed()
                            || wan_hooks.clamp.video_paused()
                            || abr.lock().is_ok_and(|g| g.abr().is_stressed(enc_start_us));
                        producer.poll_and_emit(enc_start_us, tile_blocked, |out| {
                            crate::tile_lane::nv12_planes_to_rgba(planes, out)
                                .then_some((planes.width, planes.height))
                        });
                    }
                    None
                } else {
                    synth_capture_seq = synth_capture_seq.wrapping_add(1);
                    let cap_ts = now_monotonic_us();
                    if renderer.is_none() {
                        input_seq = last_injected_input_seq.load(Ordering::Acquire);
                    }
                    enc_start_us = cap_ts;
                    let kind = if appsrc_refine {
                        plugged_in_media::linux::EncodedFrameKind::StaticRefine
                    } else {
                        plugged_in_media::linux::EncodedFrameKind::Content
                    };
                    Some(
                        encoder
                            .encode_nv12_with_meta(
                                planes,
                                frame_id,
                                synth_capture_seq,
                                cap_ts,
                                cap_ts,
                                input_seq,
                            )
                            .map(|frame| plugged_in_media::linux::LinuxEncodedOutput {
                                frame,
                                kind,
                            }),
                    )
                }
            };
            let replacement = heal.needs_keyframe();
            let encode_attempt = encode_attempt.map(|result| -> Result<_, MediaError> {
                match result {
                    Ok(mut out) => {
                        out.frame = check_encoded(&mut heal, Ok(out.frame))?;
                        // PipeWire restarts its internal counter at one. Wire IDs must not rewind.
                        if is_pipewire {
                            out.frame.frame_id = frame_id;
                        }
                        Ok(out)
                    }
                    Err(e) => match check_encoded(&mut heal, Err(e)) {
                        Err(err) => Err(err),
                        Ok(_) => unreachable!("check_encoded never turns Err into Ok"),
                    },
                }
            });
            let now_us = now_monotonic_us();
            last_tick_idle = !is_pipewire && encode_attempt.is_none();
            // Account for the pipeline's automatic first IDR before the first
            // poll so it does not trigger a duplicate IDR on frame two.
            // Static refinement P-frames are excluded from `recent_encoded_sum` so VA-API VBR
            // ceiling checks never see a phantom spike and trigger a spurious upward-probe IDR.
            if let Some(Ok(ref out)) = encode_attempt {
                let ef = &out.frame;
                last_active_frame_us = Some(now_us);
                let is_refine = out.kind == plugged_in_media::linux::EncodedFrameKind::StaticRefine;
                if is_refine {
                    pw_refine_triggered_us = None;
                }
                let wire_bytes = ef.hvcc_payload.len();
                if is_refine {
                    static_refiner.on_refine_encoded_for_kbps(
                        wire_bytes,
                        now_us,
                        wan_hooks.effective_kbps(encoder.current_bitrate_kbps()),
                    );
                } else {
                    recent_encoded_bytes.push_back((now_us, wire_bytes));
                    recent_encoded_sum = recent_encoded_sum.saturating_add(wire_bytes);
                    // Only genuine content frames arm `StaticRefiner`; PipeWire 1 s keepalives
                    // (`EncodedFrameKind::Keepalive`) and recovery IDRs must never re-arm it.
                    if !recovery && out.kind == plugged_in_media::linux::EncodedFrameKind::Content {
                        static_refiner.on_content(now_us);
                    }
                }
                if is_pipewire {
                    pw_idr_guard.note_frame_emitted(ef.is_keyframe);
                }
                note_encoded(&abr, now_us, ef, replacement);
            }
            while let Some(&(ts, bytes)) = recent_encoded_bytes.front() {
                if now_us.saturating_sub(ts) > 1_000_000 {
                    recent_encoded_bytes.pop_front();
                    recent_encoded_sum = recent_encoded_sum.saturating_sub(bytes);
                } else {
                    break;
                }
            }
            if poll_after {
                let is_idle = is_pipewire
                    && encode_attempt.is_none()
                    && is_paced_capture_idle(now_us, last_active_frame_us, active_fps);
                action = poll_abr_and_publish(
                    &abr,
                    now_us,
                    is_idle,
                    bulk_pressure.as_ref(),
                    &mut adaptive,
                    wan_hooks.clamp.is_relayed(),
                );
                let poll_recovery = apply_action(
                    action,
                    &mut encoder,
                    &mut idle_detector,
                    recent_encoded_sum,
                    &mut desired_abr_kbps,
                    &mut last_vaapi_reconfig_us,
                    &mut pw_idr_guard,
                    &mut active_fps,
                    adaptive.ceiling(),
                    now_us,
                );
                if poll_recovery {
                    pw_refine_triggered_us = None;
                }
                if is_pipewire && encode_attempt.is_none() {
                    if let Some(triggered_us) = pw_refine_triggered_us
                        && now_us.saturating_sub(triggered_us) >= PW_REFINE_IN_FLIGHT_TIMEOUT_US
                    {
                        pw_refine_triggered_us = None;
                    }
                    let refine_eligible = is_refine_eligible(
                        RefineEligibilityInput {
                            relayed: wan_hooks.clamp.is_relayed(),
                            video_paused: wan_hooks.clamp.video_paused(),
                            effective_kbps: wan_hooks
                                .effective_kbps(encoder.current_bitrate_kbps()),
                            force_keyframe: poll_recovery
                                || heal.needs_keyframe()
                                || encoder.has_pending_reconfig(),
                            stress_keyframe: poll_recovery,
                            drain_active: action
                                .is_some_and(|a| a.abr.drain_pause_ms.is_some_and(|ms| ms > 0)),
                            input_pending,
                            new_capture_pending: false,
                        },
                        static_refiner.policy(),
                    );
                    if !refine_eligible || poll_recovery || heal.needs_keyframe() {
                        pw_refine_triggered_us = None;
                    }
                    if pw_refine_triggered_us.is_none()
                        && static_refiner.poll(now_us, refine_eligible) == RefineAction::EmitRefine
                        && encoder.trigger_pipewire_refine().is_ok_and(|ok| ok)
                    {
                        pw_refine_triggered_us = Some(now_us);
                    }
                    if let Some(ref mut producer) = auto_static_tiles {
                        let tile_blocked = wan_hooks.clamp.is_relayed()
                            || wan_hooks.clamp.video_paused()
                            || abr.lock().is_ok_and(|g| g.abr().is_stressed(now_us));
                        producer.poll_and_emit(now_us, tile_blocked, |out| {
                            encoder.capture_settled_rgba(out)
                        });
                    }
                }
            } else if recovery
                && !matches!(&encode_attempt, Some(Ok(out)) if out.frame.is_keyframe)
                && let Ok(mut gate) = abr.lock()
            {
                // Admission can defer a frame, and a driver may ignore a reconfiguration
                // request. Retry on the next poll without dropping an encoded reference.
                gate.request_manual_keyframe();
            }
            let fec_group = action.map_or(8, |a| a.fec_group_size);

            if let Some(res) = encode_attempt {
                match res {
                    Ok(out) => {
                        let ef = out.frame;
                        if source == HostSourceMode::Display {
                            let cap_size = read_live_cap_size(&encoder, &capture);
                            if cap_size != last_capture_size {
                                last_capture_size = cap_size;
                                live_cap_size.store(pack_capture_size(cap_size), Ordering::Release);
                                refresh_captured_display_geometry(
                                    None,
                                    cap_size,
                                    &active_display_id,
                                    &active_display_geometry,
                                );
                            }
                        }
                        if is_pipewire {
                            if prev_pw_capture_seq > 0
                                && ef.capture_seq > prev_pw_capture_seq.saturating_add(1)
                            {
                                for dropped_seq in (prev_pw_capture_seq + 1)..ef.capture_seq {
                                    record_host_drop(
                                        tele,
                                        enc_flight_prod.as_mut(),
                                        "host_enc_queue_shed",
                                        dropped_seq,
                                        None,
                                        "PipeWire frame shed inside GStreamer appsink/encoder queue",
                                    );
                                }
                            }
                            if ef.capture_seq > prev_pw_capture_seq {
                                prev_pw_capture_seq = ef.capture_seq;
                            }
                        }
                        let frame_enc_start = if is_pipewire {
                            ef.capture_ts_us
                        } else {
                            enc_start_us
                        };
                        let fec_group = if ef.is_keyframe && fec_group == 0 {
                            abr.lock().map_or(8, |g| g.select_fec_group_size(now_us))
                        } else {
                            fec_group
                        };
                        let sent_frame_id = ef.frame_id;
                        let sent_stream_gen = abr.lock().map_or(1, |g| g.wire_stream_gen());
                        let message = (ef, fec_group, frame_enc_start);
                        let sent = if let Some(media) = &wan_hooks.media_queue {
                            send_with_pressure(&frame_tx, message, &stop_flag, || {
                                let active = pressure
                                    .sample(Instant::now(), media.datagram_send_buffer_space());
                                encoder.set_raw_queue_pressure(active);
                            })
                        } else {
                            frame_tx.blocking_send(message).is_ok()
                        };
                        if !sent {
                            break;
                        }
                        if let Some(ref mut producer) = auto_static_tiles {
                            producer.on_frame_sent(now_us, sent_frame_id, sent_stream_gen);
                        }
                        frame_id = frame_id.wrapping_add(1).max(1);
                    }
                    Err(e) => {
                        let cap_seq = if is_pipewire {
                            prev_pw_capture_seq
                        } else {
                            synth_capture_seq
                        };
                        record_encode_failure(
                            tele,
                            enc_flight_prod.as_mut(),
                            &e,
                            cap_seq,
                            frame_id,
                        );
                        if heal.should_recreate_encoder(&e) {
                            if stop_flag.load(Ordering::Acquire) {
                                return Ok(());
                            }
                            let Some(fresh) = crate::capture_loop::rebuild_linux(
                                &mut heal,
                                e,
                                encoder,
                                &mut capture,
                                EncoderConfig {
                                    width,
                                    height,
                                    fps,
                                    pixel_format,
                                    ..LINUX_STARTUP
                                },
                                &last_injected_input_seq,
                                &cursor,
                                &stop_flag,
                                None,
                                wan_hooks.live_pre_encode_min_interval_ns(fps, active_fps),
                            )?
                            else {
                                return Ok(());
                            };
                            encoder = fresh;
                            preset_sync.on_encoder_rebuilt();
                            idle_detector.invalidate();
                            static_refiner.cancel();
                            pw_refine_triggered_us = None;
                            recent_encoded_bytes.clear();
                            recent_encoded_sum = 0;
                            last_vaapi_reconfig_us = now_monotonic_us().max(1);
                            pw_idr_guard.note_encoder_rebuilt();
                            last_tick_idle = false;
                            last_active_frame_us = None;
                            prev_pw_capture_seq = 0;
                            if source == HostSourceMode::Display {
                                let cap_size = read_live_cap_size(&encoder, &capture);
                                last_capture_size = cap_size;
                                live_cap_size.store(pack_capture_size(cap_size), Ordering::Release);
                                refresh_captured_display_geometry(
                                    None,
                                    cap_size,
                                    &active_display_id,
                                    &active_display_geometry,
                                );
                            }
                        }
                    }
                }
            }
            if !is_pipewire {
                wait_frame_period_or_input_wake(
                    loop_start,
                    wan_hooks.base_period(frame_period(active_fps)),
                    &wan_hooks.clamp,
                    input_wake_interval(fps, active_fps),
                    input_seq,
                    &input_wake,
                    &stop_flag,
                );
            }
        }
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (
            source,
            frame_tx,
            abr,
            last_injected_input_seq,
            input_wake,
            telemetry,
            stop_flag,
            stats,
            active_display_id,
            active_display_geometry,
            cursor,
            bulk_pressure,
            initial_bitrate_kbps,
            high_entropy_synthetic,
            vt_data_rate_limits_mode,
            prestarted_capture,
            wan_hooks,
        );
        Err("Host streaming requires macOS or Linux".to_owned())
    }
}

/// Resolve Linux virtual ScreenCast dimensions: prefer an explicit size reported by the portal,
/// otherwise honour the viewer's requested virtual display dimensions (rounded down to even
/// encoder-safe dimensions) before falling back to the portal's default size (R47 L9).
#[cfg(any(target_os = "linux", test))]
const fn resolve_linux_virtual_stream_dims(
    reported_size: Option<(u32, u32)>,
    fallback_size: (u32, u32),
    requested_dims: Option<(u32, u32)>,
) -> (u32, u32) {
    if let Some((w, h)) = reported_size
        && w > 0
        && h > 0
    {
        return (w, h);
    }
    if let Some((rw, rh)) = requested_dims
        && rw > 0
        && rh > 0
    {
        let w = if rw < 2 { 2 } else { rw & !1 };
        let h = if rh < 2 { 2 } else { rh & !1 };
        return (w, h);
    }
    fallback_size
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    use super::{
        init_encoder_with_p010_fallback, resolve_linux_virtual_stream_dims,
        should_reconfigure_vaapi_vbr_bitrate, wait_frame_period_or_input_wake,
    };

    #[test]
    fn r47_l9_linux_virtual_stream_honours_requested_dims_when_portal_omits_size() {
        assert_eq!(
            resolve_linux_virtual_stream_dims(None, (1920, 1080), Some((2160, 1620))),
            (2160, 1620)
        );
        assert_eq!(
            resolve_linux_virtual_stream_dims(Some((0, 0)), (1920, 1080), Some((2160, 1620))),
            (2160, 1620)
        );
        assert_eq!(
            resolve_linux_virtual_stream_dims(None, (1920, 1080), Some((2161, 1621))),
            (2160, 1620)
        );
        assert_eq!(
            resolve_linux_virtual_stream_dims(Some((2560, 1440)), (1920, 1080), Some((2160, 1620))),
            (2560, 1440)
        );
        assert_eq!(
            resolve_linux_virtual_stream_dims(None, (1920, 1080), None),
            (1920, 1080)
        );
    }

    #[test]
    fn p010_encoder_init_failure_falls_back_gracefully_to_nv12() {
        use plugged_in_media::PixelFormat;
        let mut attempts = Vec::new();
        let (label, actual_fmt) = init_encoder_with_p010_fallback(PixelFormat::P010, |fmt| {
            attempts.push(fmt);
            match fmt {
                PixelFormat::P010 => Err("main-10 unsupported"),
                PixelFormat::Nv12 => Ok("nv12-encoder"),
                _ => Err("unexpected format"),
            }
        })
        .expect("fallback to NV12 must succeed");
        assert_eq!(attempts, vec![PixelFormat::P010, PixelFormat::Nv12]);
        assert_eq!(label, "nv12-encoder");
        assert_eq!(actual_fmt, PixelFormat::Nv12);

        // NV12 failures are returned directly without retrying.
        let mut nv12_attempts = 0;
        let err = init_encoder_with_p010_fallback(PixelFormat::Nv12, |_fmt| -> Result<(), _> {
            nv12_attempts += 1;
            Err("hardware missing")
        })
        .unwrap_err();
        assert_eq!(nv12_attempts, 1);
        assert_eq!(err, "hardware missing");
    }

    #[cfg(target_os = "linux")]
    mod prewarm {
        use super::super::{
            EncoderConfig, HostSourceMode, LINUX_STARTUP, MediaError, PrewarmedHostEncoder,
            prewarm_host_encoder,
        };
        use std::sync::Arc;

        #[test]
        fn matching_caps_reuse_and_apply_only_changed_bitrate() {
            let warm = PrewarmedHostEncoder {
                encoder: 20_000,
                pixel_format: plugged_in_media::PixelFormat::Nv12,
            };
            let unchanged = warm.into_matching(LINUX_STARTUP, |_, _| panic!("redundant update"));
            assert_eq!(unchanged, Some(20_000));
            let relay = EncoderConfig {
                target_bitrate_bps: 1_500_000,
                ..LINUX_STARTUP
            };
            let updated = PrewarmedHostEncoder {
                encoder: 20_000,
                pixel_format: plugged_in_media::PixelFormat::Nv12,
            }
            .into_matching(relay, |rate, kbps| {
                *rate = kbps;
                Ok(())
            });
            assert_eq!(updated, Some(1_500));
            assert!(
                PrewarmedHostEncoder {
                    encoder: (),
                    pixel_format: plugged_in_media::PixelFormat::Nv12,
                }
                .into_matching(relay, |_, _| {
                    Err(MediaError::Unavailable("update failed".into()))
                })
                .is_none()
            );
        }

        #[test]
        fn pixel_format_mismatch_releases_pipeline_before_fallback() {
            use plugged_in_media::PixelFormat;
            for (warm_fmt, req_fmt) in [
                (PixelFormat::Nv12, PixelFormat::P010),
                (PixelFormat::P010, PixelFormat::Nv12),
            ] {
                let owner = Arc::new(());
                let warm = PrewarmedHostEncoder {
                    encoder: Arc::clone(&owner),
                    pixel_format: warm_fmt,
                };
                let cfg = EncoderConfig {
                    pixel_format: req_fmt,
                    ..LINUX_STARTUP
                };
                let fresh = warm
                    .into_matching(cfg, |_, _| panic!("incompatible pixel format"))
                    .unwrap_or_else(|| {
                        assert_eq!(Arc::strong_count(&owner), 1);
                        Arc::new(())
                    });
                assert!(!Arc::ptr_eq(&fresh, &owner));
            }
        }

        #[test]
        fn fixed_caps_mismatch_releases_pipeline_before_fallback() {
            for (width, height, fps) in [(1280, 1080, 60), (1920, 720, 60), (1920, 1080, 120)] {
                let owner = Arc::new(());
                let warm = PrewarmedHostEncoder {
                    encoder: Arc::clone(&owner),
                    pixel_format: plugged_in_media::PixelFormat::Nv12,
                };
                let cfg = EncoderConfig {
                    width,
                    height,
                    fps,
                    ..LINUX_STARTUP
                };
                let fresh = warm
                    .into_matching(cfg, |_, _| panic!("incompatible caps"))
                    .unwrap_or_else(|| {
                        assert_eq!(Arc::strong_count(&owner), 1);
                        Arc::new(())
                    });
                assert!(!Arc::ptr_eq(&fresh, &owner));
            }
        }

        #[test]
        fn cancellation_releases_unused_pipeline() {
            fn assert_send<T: Send + 'static>() {}
            assert_send::<PrewarmedHostEncoder>();
            let owner = Arc::new(());
            drop(PrewarmedHostEncoder {
                encoder: Arc::clone(&owner),
                pixel_format: plugged_in_media::PixelFormat::Nv12,
            });
            assert_eq!(Arc::strong_count(&owner), 1);
        }

        #[test]
        fn startup_is_optional_on_headless_linux() {
            use plugged_in_media::PixelFormat;
            assert!(prewarm_host_encoder(HostSourceMode::Display, PixelFormat::Nv12).is_none());
            assert!(prewarm_host_encoder(HostSourceMode::Virtual, PixelFormat::Nv12).is_none());
            let warm = prewarm_host_encoder(HostSourceMode::Synthetic, PixelFormat::Nv12);
            if !std::path::Path::new("/dev/dri/renderD128").exists() {
                assert!(warm.is_none());
            }
            drop(warm);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn raw_pressure_observes_a_full_handoff_and_preserves_order() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        tx.try_send(1).unwrap();
        let mut gate = super::RawPressure::default();
        let start = Instant::now();
        gate.sample(start, 128 * 1024);
        let mut tick = 0;
        let stop = AtomicBool::new(false);
        assert!(super::send_with_pressure(&tx, 2, &stop, || {
            assert!(tick < 50);
            if gate.sample(start + Duration::from_millis(tick), 64 * 1024) {
                assert_eq!(rx.try_recv().unwrap(), 1);
            }
            tick += 1;
        }));
        assert!(gate.active);
        assert_eq!(rx.try_recv().unwrap(), 2);
        tx.try_send(3).unwrap();
        stop.store(true, std::sync::atomic::Ordering::Release);
        assert!(!super::send_with_pressure(&tx, 4, &stop, || panic!(
            "stopped"
        )));
        assert_eq!(rx.try_recv().unwrap(), 3);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn raw_pressure_requires_sustained_backlog_and_lifts_on_drain() {
        for capacity in [128usize, 256, 512] {
            let mut gate = super::RawPressure::default();
            let start = Instant::now();
            let mut sample = |ms, kib| {
                gate.sample(
                    start + Duration::from_millis(ms),
                    (capacity - kib) * 1024usize,
                )
            };
            assert!(!sample(0, 0));
            // Normal 15-35 Mbps WAN P-frames (< 64 KiB) never false-trigger pressure.
            for ms in (5..=65).step_by(5) {
                assert!(!sample(ms, 48));
            }
            assert!(!sample(70, 0));
            // A long observation gap (> 9 ms) resets the sustained-backlog timer.
            assert!(!sample(85, 64));
            for ms in [90, 95, 100, 105, 110, 115, 120] {
                assert!(!sample(ms, 64));
            }
            // Sustained >= 64 KiB for >= 40 ms engages pressure.
            assert!(sample(125, 64));
            assert!(sample(130, 10));
            // Draining to <= 2 KiB lifts pressure immediately.
            assert!(!sample(135, 2));
            assert!(!sample(140, 80));
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn only_a_complete_replacement_idr_advances_the_feedback_fence() {
        use crate::capture_loop::check_encoded;
        use crate::recovery::{GenerationFencedAbrGate, next_stream_generation};
        use plugged_in_media::decoder::CodecHealBudget;
        use plugged_in_media::{EncodedFrame, MediaError};

        let epoch = next_stream_generation();
        let abr = Mutex::new(GenerationFencedAbrGate::new(
            epoch,
            6000,
            750,
            20000,
            Default::default(),
        ));
        let mut budget = CodecHealBudget::default();
        budget
            .reserve(
                Instant::now(),
                &MediaError::Unavailable("encoder stopped".into()),
            )
            .expect("budget");
        let encode = |data: &[u8]| EncodedFrame::from_annex_b(data, 7, 42, 43, 1280, 720);
        assert!(check_encoded(&mut budget, encode(&[0, 0, 1, 0x02, 1])).is_err());
        assert_eq!(abr.lock().expect("gate").stream_generation(), epoch);
        let replacement = budget.needs_keyframe();
        let frame = check_encoded(
            &mut budget,
            encode(&[
                0, 0, 1, 0x40, 1, 0, 0, 1, 0x42, 1, 0, 0, 1, 0x44, 1, 0, 0, 1, 0x26, 1,
            ]),
        )
        .expect("fresh IDR");
        super::note_encoded(&abr, 44, &frame, replacement);
        let fresh = abr.lock().expect("gate").stream_generation();
        assert_ne!(fresh, epoch);
        assert!(!budget.needs_keyframe());
        super::note_encoded(&abr, 45, &frame, false);
        assert_eq!(abr.lock().expect("gate").stream_generation(), fresh);
    }

    #[test]
    fn high_refresh_negotiation_and_pacing() {
        use plugged_in_media::{
            ReceiverVideoCapability, VideoModeRequest, clamp_negotiated_video_mode,
        };
        let request = VideoModeRequest {
            width: 1920,
            height: 1080,
            fps: 120,
        };
        let mode = |cap| clamp_negotiated_video_mode(request, cap);
        assert_eq!(mode(ReceiverVideoCapability::hevc_1080p60()).fps, 60);
        let fast = mode(ReceiverVideoCapability::hevc_4k120());
        assert_eq!(fast.fps, 120);
        assert_eq!(
            super::frame_period(fast.fps),
            Duration::from_nanos(8_333_333)
        );
        // 60 fps sessions allow early input re-phasing; 120 fps sessions pace cleanly at 120 Hz
        // so continuous input never exceeds the negotiated ceiling.
        assert_eq!(
            super::input_wake_interval(60, 60),
            super::MIN_INPUT_WAKE_INTERVAL
        );
        assert_eq!(
            super::input_wake_interval(120, 120),
            super::frame_period(120)
        );
        assert_eq!(super::input_wake_interval(120, 60), super::frame_period(60));
    }

    #[test]
    fn vaapi_vbr_bitrate_reconfig_guard_allows_cuts_and_recovery_skips_idle_upscale() {
        // Unchanged bitrate never reconfigures.
        assert!(!should_reconfigure_vaapi_vbr_bitrate(
            20_000, 20_000, 20_000, 15_000
        ));
        // Congestion cuts ALWAYS apply immediately, even at low actual rate.
        assert!(should_reconfigure_vaapi_vbr_bitrate(
            20_000, 12_000, 20_000, 500
        ));
        // Recovery back up toward initial ceiling coalesces small +12% nibbles (<50%)
        // so `vah265enc` does not fire a full reconfig IDR every ~150 ms while recovering.
        assert!(!should_reconfigure_vaapi_vbr_bitrate(
            3_024, 3_624, 10_000, 500
        ));
        assert!(!should_reconfigure_vaapi_vbr_bitrate(
            3_024, 4_224, 10_000, 500
        ));
        assert!(!should_reconfigure_vaapi_vbr_bitrate(
            6_216, 6_962, 10_000, 500
        ));
        // Recovery jumps >= 50% (including fast false-alarm recovery) or reaching
        // `initial_kbps` apply immediately.
        assert!(should_reconfigure_vaapi_vbr_bitrate(
            750, 3_024, 10_000, 500
        ));
        assert!(should_reconfigure_vaapi_vbr_bitrate(
            3_024, 4_824, 10_000, 500
        ));
        assert!(should_reconfigure_vaapi_vbr_bitrate(
            6_962, 10_000, 10_000, 500
        ));
        assert!(should_reconfigure_vaapi_vbr_bitrate(
            12_000, 18_000, 20_000, 500
        ));
        // Probing above initial ceiling is skipped when actual VBR rate is far below ceiling (<50%).
        assert!(!should_reconfigure_vaapi_vbr_bitrate(
            20_000, 25_000, 20_000, 900
        ));
        assert!(!should_reconfigure_vaapi_vbr_bitrate(
            20_000, 35_000, 20_000, 9_999
        ));
        // Probing above initial ceiling applies as soon as actual rate reaches >= 50% of ceiling.
        assert!(should_reconfigure_vaapi_vbr_bitrate(
            20_000, 35_000, 20_000, 10_000
        ));
        assert!(should_reconfigure_vaapi_vbr_bitrate(
            20_000, 35_000, 20_000, 18_000
        ));
    }

    #[test]
    fn relay_recovery_uses_the_reconfiguration_idr_only_for_appsrc() {
        let changed = should_reconfigure_vaapi_vbr_bitrate(1500, 20000, 20000, 0);
        assert!(changed);
        assert!(!super::needs_explicit_vaapi_idr(false, changed));
        assert!(super::needs_explicit_vaapi_idr(true, changed));
        assert!(super::needs_explicit_vaapi_idr(false, false));
    }

    #[test]
    fn relay_lift_rechecks_the_original_deadline_without_faking_input() {
        use plugged_in_protocol::{CarrierTier, NetworkPath};

        let clamp = super::RelayClampGovernor::default();
        let relay = CarrierTier::IrohRelay {
            capped_recovery: false,
        };
        let ms = Duration::from_millis;
        let remaining = |base, elapsed, input| {
            super::frame_wait_remaining(&clamp, ms(base), ms(4), input, ms(elapsed))
        };
        let t0 = Instant::now();
        assert!(clamp.observe_at(relay, &NetworkPath::Idle, t0));
        assert_eq!(remaining(16, 20, false), Duration::from_micros(13_333));
        let direct = t0 + ms(1);
        assert!(!clamp.observe_at(CarrierTier::IrohDirect, &NetworkPath::DirectLan, direct));
        let lifted = direct + super::RelayClampGovernor::lift_stability();
        assert!(clamp.observe_at(CarrierTier::IrohDirect, &NetworkPath::DirectLan, lifted));
        // Lift before parking or during the wait uses the same loop start.
        assert_eq!(remaining(16, 20, false), Duration::ZERO);
        assert_eq!(remaining(16, 6, false), ms(10));
        assert_eq!(remaining(50, 20, false), ms(30));
        assert_eq!(remaining(16, 2, true), ms(2));
        assert_eq!(remaining(16, 6, true), Duration::ZERO);
        // A re-clamp before the waiter runs supersedes the earlier signal.
        assert!(clamp.observe_at(relay, &NetworkPath::Idle, lifted + ms(1)));
        assert_eq!(remaining(16, 20, false), Duration::from_micros(13_333));
    }

    #[test]
    fn input_wake_honors_min_interval_and_wakes_early_on_fresh_input() {
        let wake = Arc::new((Mutex::new(1u64), Condvar::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let wake_bg = Arc::clone(&wake);
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(12));
            if let Ok(mut seq) = wake_bg.0.lock() {
                *seq = 2;
                wake_bg.1.notify_one();
            }
        });
        let start = Instant::now();
        wait_frame_period_or_input_wake(
            start,
            Duration::from_millis(80),
            &super::RelayClampGovernor::default(),
            Duration::from_millis(10),
            1,
            &wake,
            &stop,
        );
        let elapsed = start.elapsed();
        let _ = t.join();
        assert!(
            elapsed >= Duration::from_millis(9) && elapsed < Duration::from_millis(60),
            "expected wake right after fresh input (10..60ms), got {elapsed:?}"
        );
    }

    #[test]
    fn pipewire_pre_encode_interval_tracks_relay_clamp_pause_lift_and_stress() {
        use plugged_in_protocol::{
            CarrierTier, NetworkPath, RelayFallbackPolicy, StressDirective, StressPreset,
        };

        let clamp = Arc::new(super::RelayClampGovernor::default());
        let stress = super::StressController::new_shared();
        let hooks = super::EncoderWanHooks::new(Arc::clone(&clamp), Arc::clone(&stress));

        assert_eq!(hooks.live_pre_encode_min_interval_ns(120, 120), 8_333_333);
        assert_eq!(hooks.live_pre_encode_min_interval_ns(120, 60), 16_666_666);
        assert_eq!(hooks.live_pre_encode_min_interval_ns(120, 30), 33_333_333);

        // Direct path: zero-overhead unclamped pass-through.
        assert_eq!(hooks.live_pre_encode_min_interval_ns(60, 60), 0);

        // Relayed CappedRecovery: <= 30 fps pre-encode interval (`33_333_000` ns).
        let relay = CarrierTier::IrohRelay {
            capped_recovery: false,
        };
        let t0 = Instant::now();
        assert!(clamp.observe_at(relay, &NetworkPath::Idle, t0));
        assert_eq!(
            hooks.live_pre_encode_min_interval_ns(60, 60),
            crate::relay_clamp::RELAYED_MIN_FRAME_INTERVAL_US * 1_000
        );

        assert_eq!(hooks.live_pre_encode_min_interval_ns(120, 120), 33_333_000);
        // Stable 5 s lift back to DirectLan restores unclamped pass-through.
        let direct = t0 + Duration::from_millis(1);
        assert!(!clamp.observe_at(CarrierTier::IrohDirect, &NetworkPath::DirectLan, direct));
        let lifted1 = direct + super::RelayClampGovernor::lift_stability();
        assert!(clamp.observe_at(CarrierTier::IrohDirect, &NetworkPath::DirectLan, lifted1));
        assert_eq!(hooks.live_pre_encode_min_interval_ns(60, 60), 0);

        // Tailscale DERP also engages pre-encode 30 fps clamp; 5 s direct lifts it.
        let derp_at = lifted1 + Duration::from_millis(1);
        assert!(clamp.observe_at(
            CarrierTier::TailscaleRelay,
            &NetworkPath::TailscaleDerp {
                region: "dub".into(),
            },
            derp_at,
        ));
        assert_eq!(
            hooks.live_pre_encode_min_interval_ns(60, 60),
            crate::relay_clamp::RELAYED_MIN_FRAME_INTERVAL_US * 1_000
        );
        let direct2 = derp_at + Duration::from_millis(1);
        assert!(!clamp.observe_at(
            CarrierTier::TailscaleDirect,
            &NetworkPath::TailscaleDirect,
            direct2,
        ));
        assert!(clamp.observe_at(
            CarrierTier::TailscaleDirect,
            &NetworkPath::TailscaleDirect,
            direct2 + super::RelayClampGovernor::lift_stability(),
        ));
        assert_eq!(hooks.live_pre_encode_min_interval_ns(60, 60), 0);

        // Stress sweep requesting 30 fps caps below native 60 fps; 60/120 fps stays unclamped.
        stress
            .apply_directive(
                StressDirective::Start {
                    preset: StressPreset::AbrKeyframeSweep,
                },
                true,
                1_000_000,
            )
            .expect("start ABR keyframe sweep");
        // Step 0 of ABR_SWEEP_STEPS is (1_500 kbps, 30 fps).
        assert_eq!(
            hooks.live_pre_encode_min_interval_ns(60, 60),
            1_000_000_000 / 30
        );
        // Advance to step 1: (5_000 kbps, 60 fps) -> not below native 60 fps, so unclamped.
        stress.tick(2_100_000);
        assert_eq!(hooks.live_pre_encode_min_interval_ns(60, 60), 0);

        // DirectOnlyPause drops raw frames before encode while relayed, then lifts cleanly.
        let pause_clamp = Arc::new(super::RelayClampGovernor::new(
            RelayFallbackPolicy::DirectOnlyPause,
        ));
        let pause_hooks = super::EncoderWanHooks::new(
            Arc::clone(&pause_clamp),
            super::StressController::new_shared(),
        );
        assert_eq!(pause_hooks.live_pre_encode_min_interval_ns(60, 60), 0);
        assert!(pause_clamp.observe(relay, &NetworkPath::Idle));
        assert_eq!(
            pause_hooks.live_pre_encode_min_interval_ns(60, 60),
            u64::MAX
        );
        assert_eq!(
            pause_hooks.live_pre_encode_min_interval_ns(120, 120),
            u64::MAX
        );
        let direct = Instant::now();
        assert!(!pause_clamp.observe_at(CarrierTier::DirectLan, &NetworkPath::DirectLan, direct));
        assert!(pause_clamp.observe_at(
            CarrierTier::DirectLan,
            &NetworkPath::DirectLan,
            direct + super::RelayClampGovernor::lift_stability()
        ));
        assert_eq!(pause_hooks.live_pre_encode_min_interval_ns(60, 60), 0);
    }

    #[test]
    fn vaapi_vbr_downward_small_cuts_coalesce_within_250ms_unless_steep_or_hard_bound() {
        use super::should_reconfigure_vaapi_vbr_bitrate_with_cooldown as reconfig;
        // Small (< 20%) downward trim within 250 ms coalesces to avoid back-to-back IDR storms.
        assert!(!reconfig(20_000, 17_000, 20_000, 12_000, 100_000, false));
        assert!(!reconfig(20_000, 16_001, 20_000, 12_000, 249_999, false));
        // Once 250 ms elapses, the small downward cut applies cleanly.
        assert!(reconfig(20_000, 17_000, 20_000, 12_000, 250_000, false));
        // Steep (>= 20%) cuts always apply immediately, even inside 250 ms.
        assert!(reconfig(20_000, 16_000, 20_000, 12_000, 50_000, false));
        assert!(reconfig(20_000, 12_000, 20_000, 12_000, 10_000, false));
        // Hard floor (750 kbps) always applies immediately regardless of relay state.
        assert!(reconfig(900, 750, 20_000, 500, 20_000, false));
        assert!(reconfig(900, 750, 20_000, 500, 20_000, true));
        // Relay ceiling (1_500 kbps) only bypasses cooldown when relayed == true; direct LAN
        // trims between 750 and 1_500 kbps coalesce within 250 ms to avoid reconfig IDR storms.
        assert!(!reconfig(1_800, 1_500, 20_000, 1_000, 20_000, false));
        assert!(!reconfig(1_400, 1_200, 20_000, 1_000, 20_000, false));
        assert!(reconfig(1_400, 1_200, 20_000, 1_000, 250_000, false));
        assert!(reconfig(1_800, 1_500, 20_000, 1_000, 20_000, true));
        assert!(reconfig(1_400, 1_200, 20_000, 1_000, 20_000, true));
    }

    #[test]
    fn vaapi_vbr_upward_ramp_coalesces_c3_opt2_700ms_storm_into_single_jump() {
        use super::should_reconfigure_vaapi_vbr_bitrate_with_cooldown as reconfig;

        // Exact Cycle 3 `c3_opt2` 700 ms recovery ramp (`5_613 -> 9_822 -> 15_348 -> 23_981 ->
        // 29_976 -> 35_000` kbps) with `initial_kbps = 20_000` and busy actual throughput.
        let initial_kbps = 20_000;
        let actual_1s_kbps = 18_000;
        let mut cur_kbps = 5_613;
        // Assume previous cut happened >= 1.0 s ago so the first upward step is eligible.
        let mut last_reconfig_us = 1_000_000u64;
        let start_us = 2_200_000u64;
        let steps = [
            (0u64, 9_822u32),
            (175_000, 15_348),
            (350_000, 23_981),
            (525_000, 29_976),
            (700_000, 35_000),
        ];

        let mut reconfigs_in_700ms = Vec::new();
        for (offset_us, target_kbps) in steps {
            let now_us = start_us + offset_us;
            if reconfig(
                cur_kbps,
                target_kbps,
                initial_kbps,
                actual_1s_kbps,
                now_us.saturating_sub(last_reconfig_us),
                false,
            ) {
                cur_kbps = target_kbps;
                last_reconfig_us = now_us;
                reconfigs_in_700ms.push((offset_us, target_kbps));
            }
        }
        assert!(
            reconfigs_in_700ms.len() <= 1,
            "expected at most 1 upward reconfig in 700 ms window, got {reconfigs_in_700ms:?}"
        );
        assert_eq!(reconfigs_in_700ms, vec![(0, 9_822)]);

        // Still coalesced at 999 ms after the `9_822` reconfig.
        assert!(!reconfig(
            cur_kbps,
            35_000,
            initial_kbps,
            actual_1s_kbps,
            999_999,
            false,
        ));
        // Once 1.0 s elapses, jumps straight from `9_822` to `35_000` in one reconfig.
        assert!(reconfig(
            cur_kbps,
            35_000,
            initial_kbps,
            actual_1s_kbps,
            1_000_000,
            false,
        ));

        // Above `initial_kbps`, small <25% / <5 Mbps steps coalesce inside 2.0 s, then converge
        // cleanly at 2.0 s so the encoder never strands below the configured ABR ceiling.
        assert!(!reconfig(
            20_000,
            22_500,
            initial_kbps,
            15_000,
            1_500_000,
            false
        ));
        assert!(!reconfig(
            20_000,
            24_999,
            initial_kbps,
            15_000,
            1_999_999,
            false
        ));
        assert!(reconfig(
            20_000,
            22_500,
            initial_kbps,
            15_000,
            2_000_000,
            false
        ));
        // Terminal ceiling convergence (`30_900 -> 35_000`, +13.3% / +4_100 kbps) coalesces at
        // 1.0–1.999 s and converges at 2.0 s when utilised (still skipped if idle).
        assert!(!reconfig(
            30_900,
            35_000,
            initial_kbps,
            30_000,
            1_999_999,
            false
        ));
        assert!(!reconfig(
            30_900,
            35_000,
            initial_kbps,
            10_000,
            2_000_000,
            false
        ));
        assert!(reconfig(
            30_900,
            35_000,
            initial_kbps,
            30_000,
            2_000_000,
            false
        ));
        // Meaningful >= +25% or >= +5 Mbps steps apply once 1.0 s elapses and actual >= 50%.
        assert!(!reconfig(
            20_000,
            25_000,
            initial_kbps,
            15_000,
            999_999,
            false
        ));
        assert!(reconfig(
            20_000,
            25_000,
            initial_kbps,
            15_000,
            1_000_000,
            false
        ));
        assert!(reconfig(
            30_000,
            35_000,
            initial_kbps,
            15_000,
            1_000_000,
            false
        ));
    }

    #[test]
    fn vaapi_vbr_near_3g_fast_escape_below_4mbps_coalesces_above_4mbps() {
        use super::should_reconfigure_vaapi_vbr_bitrate_with_cooldown as reconfig;

        let initial_kbps = 20_000;
        let actual_1s_kbps = 1_000;
        let mut cur_kbps = 750;
        let mut last_reconfig_us = 1_000_000u64;

        // Fast escape below 4 Mbps: each `>= 2x` doubling applies immediately (150 ms apart).
        for (now_us, target_kbps) in [
            (1_150_000u64, 1_500u32),
            (1_300_000, 3_000),
            (1_450_000, 6_000),
        ] {
            assert!(
                reconfig(
                    cur_kbps,
                    target_kbps,
                    initial_kbps,
                    actual_1s_kbps,
                    now_us.saturating_sub(last_reconfig_us),
                    false,
                ),
                "expected fast escape {cur_kbps} -> {target_kbps} kbps"
            );
            cur_kbps = target_kbps;
            last_reconfig_us = now_us;
        }
        assert_eq!(cur_kbps, 6_000);

        // Non-doubling step below 4 Mbps still waits for the 1.0 s upward cooldown.
        assert!(!reconfig(
            1_500,
            2_400,
            initial_kbps,
            actual_1s_kbps,
            150_000,
            false,
        ));
        assert!(reconfig(
            1_500,
            2_400,
            initial_kbps,
            actual_1s_kbps,
            1_000_000,
            false,
        ));

        // Once >= 4 Mbps (`cur_kbps = 6_000`), further upward recovery coalesces for 1.0 s.
        assert!(!reconfig(
            cur_kbps,
            20_000,
            initial_kbps,
            actual_1s_kbps,
            150_000,
            false,
        ));
        assert!(!reconfig(
            cur_kbps,
            20_000,
            initial_kbps,
            actual_1s_kbps,
            999_999,
            false,
        ));
        assert!(reconfig(
            cur_kbps,
            20_000,
            initial_kbps,
            actual_1s_kbps,
            1_000_000,
            false,
        ));
    }

    #[test]
    fn near_3g_60hz_step_down_paces_cleanly_while_healthy_60hz_stays_unclamped() {
        let clamp = Arc::new(super::RelayClampGovernor::default());
        let stress = super::StressController::new_shared();
        let hooks = super::EncoderWanHooks::new(clamp, stress);

        // Healthy 60 Hz direct link stays unclamped pass-through.
        assert_eq!(super::resolve_active_fps(60, 60, 12_000), 60);
        assert_eq!(super::resolve_active_fps(60, 30, 3_500), 60);
        assert_eq!(hooks.live_pre_encode_min_interval_ns(60, 60), 0);

        // Near-3G (< 1_800 kbps or 20 fps rung) steps down cleanly on 60 Hz direct links too.
        assert_eq!(super::resolve_active_fps(60, 30, 1_500), 30);
        assert_eq!(super::resolve_active_fps(60, 20, 1_000), 20);
        assert_eq!(hooks.live_pre_encode_min_interval_ns(60, 30), 33_333_333);
        assert_eq!(hooks.live_pre_encode_min_interval_ns(60, 20), 50_000_000);
        assert_eq!(hooks.live_pre_encode_min_interval_ns(120, 20), 50_000_000);
    }

    #[test]
    fn prebuilt_drop_order_encoder_before_session() {
        struct DropTag(&'static str, Arc<Mutex<Vec<&'static str>>>);
        impl Drop for DropTag {
            fn drop(&mut self) {
                self.1.lock().unwrap().push(self.0);
            }
        }

        let log = Arc::new(Mutex::new(Vec::new()));
        let prebuilt = super::PrebuiltPipeWire {
            encoder: DropTag("encoder", Arc::clone(&log)),
            session: DropTag("session", Arc::clone(&log)),
            width: 1920,
            height: 1080,
            fps: 60,
            pixel_format: plugged_in_media::PixelFormat::Nv12,
            bitrate_kbps: 20_000,
        };
        drop(prebuilt);
        assert_eq!(*log.lock().unwrap(), vec!["encoder", "session"]);
    }

    #[test]
    fn prebuilt_mismatch_drops_encoder_and_session() {
        use plugged_in_media::PixelFormat;
        struct DropTag(&'static str, Arc<Mutex<Vec<&'static str>>>);
        impl Drop for DropTag {
            fn drop(&mut self) {
                self.1.lock().unwrap().push(self.0);
            }
        }

        for (width, height, fps, fmt) in [
            (1280, 1080, 60, PixelFormat::Nv12),
            (1920, 720, 60, PixelFormat::Nv12),
            (1920, 1080, 120, PixelFormat::Nv12),
            (1920, 1080, 60, PixelFormat::P010),
        ] {
            let log = Arc::new(Mutex::new(Vec::new()));
            let prebuilt = super::PrebuiltPipeWire {
                encoder: DropTag("encoder", Arc::clone(&log)),
                session: DropTag("session", Arc::clone(&log)),
                width: 1920,
                height: 1080,
                fps: 60,
                pixel_format: PixelFormat::Nv12,
                bitrate_kbps: 20_000,
            };
            let matched = prebuilt.into_matching(width, height, fps, fmt);
            assert!(matched.is_none());
            // Both encoder and session MUST be dropped (encoder first) before fallback starts.
            assert_eq!(*log.lock().unwrap(), vec!["encoder", "session"]);
        }

        let log = Arc::new(Mutex::new(Vec::new()));
        let prebuilt = super::PrebuiltPipeWire {
            encoder: DropTag("encoder", Arc::clone(&log)),
            session: DropTag("session", Arc::clone(&log)),
            width: 1920,
            height: 1080,
            fps: 60,
            pixel_format: PixelFormat::Nv12,
            bitrate_kbps: 20_000,
        };
        let (enc, sess, kbps) = prebuilt
            .into_matching(1920, 1080, 60, PixelFormat::Nv12)
            .expect("matching geometry, fps, and pixel format must reuse prebuilt pair");
        assert_eq!(kbps, 20_000);
        assert!(log.lock().unwrap().is_empty());
        drop(enc);
        drop(sess);
        assert_eq!(*log.lock().unwrap(), vec!["encoder", "session"]);
    }

    #[test]
    fn quality_preset_sync_retries_errors_and_reapplies_after_rebuild() {
        use plugged_in_media::MediaError;
        use plugged_in_protocol::QualityPreset;

        let mut sync = super::QualityPresetSync::new(QualityPreset::Auto);
        let mut applied = Vec::new();
        let mut policies = Vec::new();

        // First apply fails -> applied_preset stays None and backs off for 250 ms.
        sync.sync(
            QualityPreset::CrispText,
            1_000,
            |p| policies.push(p),
            |_| Err(MediaError::Unavailable("transient".into())),
        );
        assert_eq!(policies, vec![QualityPreset::CrispText]);
        assert_eq!(sync.applied_preset, None);
        // Inside backoff window: does not hammer the encoder.
        let mut called = false;
        sync.sync(
            QualityPreset::CrispText,
            100_000,
            |p| policies.push(p),
            |_| {
                called = true;
                Ok(())
            },
        );
        assert!(!called);
        // After backoff expires: retries and records applied_preset on Ok(()).
        sync.sync(
            QualityPreset::CrispText,
            300_000,
            |p| policies.push(p),
            |p| {
                applied.push(p);
                Ok(())
            },
        );
        assert_eq!(applied, vec![QualityPreset::CrispText]);
        assert_eq!(sync.applied_preset, Some(QualityPreset::CrispText));

        // Encoder rebuild clears applied_preset and reapplies the requested preset immediately.
        sync.on_encoder_rebuilt();
        assert_eq!(sync.applied_preset, None);
        sync.sync(
            QualityPreset::CrispText,
            301_000,
            |p| policies.push(p),
            |p| {
                applied.push(p);
                Ok(())
            },
        );
        assert_eq!(
            applied,
            vec![QualityPreset::CrispText, QualityPreset::CrispText]
        );
        assert_eq!(sync.applied_preset, Some(QualityPreset::CrispText));
    }

    #[test]
    fn stopped_prestart_is_discarded_and_denial_stays_terminal() {
        use plugged_in_media::decoder::screen_capture_stop;
        assert_eq!(
            super::reuse_prestarted_capture(true, true, || Some(screen_capture_stop(
                Some(-3805),
                true
            ))),
            Ok(false)
        );
        assert!(
            super::reuse_prestarted_capture(true, true, || Some(screen_capture_stop(
                Some(-3817),
                true
            )))
            .is_err()
        );
        assert_eq!(
            super::reuse_prestarted_capture(false, true, || panic!("live")),
            Ok(true)
        );
    }

    #[test]
    fn overwrite_baseline_ignores_pre_release_frames() {
        // Pre-release overwrites during handshake (baseline == 7) produce zero drops at release.
        assert_eq!(super::overwrite_delta(7, 7), 0);
        assert_eq!(super::overwrite_delta(5, 7), 0);
        // Only post-release overwrites beyond the baseline are counted.
        assert_eq!(super::overwrite_delta(8, 7), 1);
        assert_eq!(super::overwrite_delta(12, 7), 5);
        // Fresh capturer without prestart starts from baseline 0.
        assert_eq!(super::overwrite_delta(0, 0), 0);
        assert_eq!(super::overwrite_delta(3, 0), 3);
    }

    #[test]
    fn paced_20fps_capture_does_not_mark_idle_or_suppress_silence_cut() {
        use plugged_in_media::LiveVideoAbr;

        // Threshold boundaries: 100 ms at 120/60/30 fps, 125 ms at 20 fps, true when None.
        assert!(super::is_paced_capture_idle(50_000, None, 60));
        for fps in [120u32, 60, 30] {
            assert!(!super::is_paced_capture_idle(199_999, Some(100_000), fps));
            assert!(super::is_paced_capture_idle(200_000, Some(100_000), fps));
        }
        assert!(!super::is_paced_capture_idle(224_999, Some(100_000), 20));
        assert!(super::is_paced_capture_idle(225_000, Some(100_000), 20));

        // Simulate continuous 20 fps capture (50 ms frame intervals) polled with 20 ms timeouts.
        // Phase 1: Establish clean 20 ms RTT baseline with feedback arriving on each frame.
        let mut abr = LiveVideoAbr::new(1, 10_000, 750, 35_000);
        let active_fps = 20u32;
        let frame_interval_us = 50_000u64;
        let poll_timeout_us = 20_000u64;
        let mut now_us = 1_000_000u64;
        let mut next_frame_us = now_us;
        let mut last_active_frame_us: Option<u64> = None;
        let mut ack_seq = 0u32;
        let mut frame_id = 0u32;

        while now_us < 1_500_000 {
            let produced = now_us >= next_frame_us;
            if produced {
                last_active_frame_us = Some(now_us);
                next_frame_us += frame_interval_us;
                frame_id += 1;
                abr.note_frame_sent(now_us);
                ack_seq += 1;
                abr.on_video_ack(
                    now_us,
                    1,
                    ack_seq,
                    frame_id,
                    0,
                    0,
                    false,
                    now_us - 20_000,
                    0,
                );
            }
            let is_idle =
                !produced && super::is_paced_capture_idle(now_us, last_active_frame_us, active_fps);
            assert!(
                !is_idle,
                "active 20 fps capture must not be marked idle at {now_us} us"
            );
            let _ = abr.poll_action(now_us, is_idle);
            now_us = next_frame_us.min(now_us + poll_timeout_us);
        }

        let pre_blackout_kbps = abr.current_kbps();
        assert!(pre_blackout_kbps >= 10_000);

        // Phase 2: Feedback disappears (blackout) while 20 fps frames continue every 50 ms
        // with 20 ms recv_timeout polls in between. Without `is_paced_capture_idle`, every 20 ms
        // timeout would toggle `is_idle = true` and re-arm the 250 ms resume grace on the next
        // frame, suppressing silence cuts indefinitely.
        let blackout_start = now_us;
        let mut saw_silence_drain = false;
        while now_us < blackout_start + 500_000 {
            let produced = now_us >= next_frame_us;
            if produced {
                last_active_frame_us = Some(now_us);
                next_frame_us += frame_interval_us;
                abr.note_frame_sent(now_us);
            }
            let is_idle =
                !produced && super::is_paced_capture_idle(now_us, last_active_frame_us, active_fps);
            assert!(
                !is_idle,
                "20 ms timeout between 20 fps frames must stay non-idle (now={now_us}, last={last_active_frame_us:?})"
            );
            let act = abr.poll_action(now_us, is_idle);
            if act.drain_pause_ms.is_some() {
                saw_silence_drain = true;
            }
            now_us = next_frame_us.min(now_us + poll_timeout_us);
        }

        assert!(
            saw_silence_drain,
            "LiveVideoAbr must fire a silence cliff cut during blackout at 20 fps"
        );
        assert!(
            abr.current_kbps() <= pre_blackout_kbps / 2,
            "blackout at 20 fps must cut bitrate sharply (got {} vs pre-blackout {pre_blackout_kbps})",
            abr.current_kbps()
        );
    }

    #[test]
    fn resolve_macos_capture_mode_preserves_native_display_pixels_and_clamps_for_receivers() {
        use plugged_in_media::ReceiverVideoCapability;

        // 3440x1440 ultrawide -> 4K-capable viewer (Mac / iPad A13+) stays native 1:1.
        let uw = super::resolve_macos_capture_mode(
            super::HostSourceMode::Display,
            Some((3440, 1440)),
            None,
            ReceiverVideoCapability::hevc_4k120(),
        );
        assert_eq!((uw.width, uw.height, uw.fps), (3440, 1440, 120));

        // 3024x1964 MacBook Pro Retina XDR stays native 1:1 for 4K viewers.
        let xdr = super::resolve_macos_capture_mode(
            super::HostSourceMode::Display,
            Some((3024, 1964)),
            None,
            ReceiverVideoCapability::hevc_4k120(),
        );
        assert_eq!((xdr.width, xdr.height), (3024, 1964));

        // 5K Studio Display clamps cleanly to 4K preserving 16:9 aspect ratio.
        let five_k = super::resolve_macos_capture_mode(
            super::HostSourceMode::Display,
            Some((5120, 2880)),
            None,
            ReceiverVideoCapability::hevc_4k120(),
        );
        assert_eq!((five_k.width, five_k.height), (3840, 2160));

        // 3440x1440 clamped for a 1080p60-only mobile receiver preserves 21:9 aspect ratio.
        let phone = super::resolve_macos_capture_mode(
            super::HostSourceMode::Display,
            Some((3440, 1440)),
            None,
            ReceiverVideoCapability::hevc_1080p60(),
        );
        assert_eq!((phone.width, phone.height, phone.fps), (1920, 802, 60));

        // Virtual display NEVER mistakes ReceiverVideoCapability ceilings (3840x2160@60 or @120)
        // for requested display dimensions when `requested_dims` is `None`.
        let virt_cap60 = super::resolve_macos_capture_mode(
            super::HostSourceMode::Virtual,
            Some((3440, 1440)),
            None,
            ReceiverVideoCapability::hevc_4k60(),
        );
        assert_eq!(
            (virt_cap60.width, virt_cap60.height, virt_cap60.fps),
            (1920, 1080, 60)
        );
        let virt_cap120 = super::resolve_macos_capture_mode(
            super::HostSourceMode::Virtual,
            Some((3440, 1440)),
            None,
            ReceiverVideoCapability::hevc_4k120(),
        );
        assert_eq!(
            (virt_cap120.width, virt_cap120.height, virt_cap120.fps),
            (1920, 1080, 120)
        );

        // Explicit 4K request with 4K120 cap yields 3840x2160@120.
        let virt_4k120 = super::resolve_macos_capture_mode(
            super::HostSourceMode::Virtual,
            Some((3440, 1440)),
            Some((3840, 2160)),
            ReceiverVideoCapability::hevc_4k120(),
        );
        assert_eq!(
            (virt_4k120.width, virt_4k120.height, virt_4k120.fps),
            (3840, 2160, 120)
        );

        // Explicit iPad landscape `2160x1620` and portrait `1620x2160` requests stay 1:1 HiDPI.
        let ipad_virt = super::resolve_macos_capture_mode(
            super::HostSourceMode::Virtual,
            Some((3440, 1440)),
            Some((2160, 1620)),
            ReceiverVideoCapability::hevc_4k60(),
        );
        assert_eq!(
            (ipad_virt.width, ipad_virt.height, ipad_virt.fps),
            (2160, 1620, 60)
        );
        assert_eq!(
            crate::capture_loop::resolve_virtual_display_geometry(
                ipad_virt.width,
                ipad_virt.height
            ),
            (true, 1080, 810, 2000)
        );

        let ipad_portrait = super::resolve_macos_capture_mode(
            super::HostSourceMode::Virtual,
            Some((3440, 1440)),
            Some((1620, 2160)),
            ReceiverVideoCapability::hevc_4k60(),
        );
        assert_eq!(
            (ipad_portrait.width, ipad_portrait.height, ipad_portrait.fps),
            (1620, 2160, 60)
        );
        assert_eq!(
            crate::capture_loop::resolve_virtual_display_geometry(
                ipad_portrait.width,
                ipad_portrait.height
            ),
            (true, 810, 1080, 2000)
        );

        // Explicit 4K request still clamps strictly against a 1080p60 receiver decoder ceiling.
        let clamped_virt = super::resolve_macos_capture_mode(
            super::HostSourceMode::Virtual,
            None,
            Some((3840, 2160)),
            ReceiverVideoCapability::hevc_1080p60(),
        );
        assert_eq!(
            (clamped_virt.width, clamped_virt.height, clamped_virt.fps),
            (1920, 1080, 60)
        );

        // Synthetic, unspecified Virtual, and headless Display fallback keep 1920x1080.
        for (src, px, req) in [
            (super::HostSourceMode::Display, None, None),
            (super::HostSourceMode::Display, Some((0, 0)), None),
            (
                super::HostSourceMode::Synthetic,
                Some((3440, 1440)),
                Some((2160, 1620)),
            ),
            (super::HostSourceMode::Virtual, Some((3440, 1440)), None),
        ] {
            let m = super::resolve_macos_capture_mode(
                src,
                px,
                req,
                ReceiverVideoCapability::hevc_4k120(),
            );
            assert_eq!(
                (m.width, m.height),
                (1920, 1080),
                "src={src:?} px={px:?} req={req:?}"
            );
        }
    }

    #[test]
    fn virtual_display_bounds_refresh_policy_retries_fast_when_missing() {
        assert!(!super::is_valid_display_bounds(
            super::INVALIDATED_DISPLAY_BOUNDS
        ));
        assert!(super::is_valid_display_bounds(
            plugged_in_platform::DisplayBounds {
                x: 3440.0,
                y: 0.0,
                width: 1080.0,
                height: 810.0,
            }
        ));
        // Missing bounds retry at 50 ms cadence.
        assert!(!super::should_refresh_virtual_display_bounds(
            false, false, 49_999
        ));
        assert!(super::should_refresh_virtual_display_bounds(
            false, false, 50_000
        ));
        // Ready bounds refresh on dimension change or every 500 ms.
        assert!(super::should_refresh_virtual_display_bounds(true, true, 0));
        assert!(!super::should_refresh_virtual_display_bounds(
            true, false, 499_999
        ));
        assert!(super::should_refresh_virtual_display_bounds(
            true, false, 500_000
        ));
    }
}
