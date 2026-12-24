//! Blocking host capture + hardware encode loop running on a dedicated OS thread.

use std::net::SocketAddr;
use std::sync::Arc;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::sync::atomic::Ordering;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::time::{Duration, Instant};

use crate::host_streamer::HostCursor;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use plugged_in_media::{
    ColorMatrix, MediaError, PixelFormat, clamp_negotiated_video_mode, now_monotonic_us,
};
use plugged_in_media::{EncodedFrame, ReceiverVideoCapability, VideoModeRequest};

use crate::config::{HostSourceMode, ScreenShareHost};
use crate::recovery::GenerationFencedAbrGate;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use crate::telemetry;
use crate::telemetry_hub::TelemetryHub;

#[cfg(any(target_os = "linux", target_os = "macos"))]
use plugged_in_media::decoder::CodecHealBudget;

/// Coalescing window (250 ms) for small (`< 20%`) downward VA-API bitrate trims in the legacy
/// capture loop.
#[cfg(any(target_os = "linux", test))]
const LEGACY_VAAPI_SMALL_CUT_COOLDOWN_US: u64 = 250_000;

/// Coalescing window (1.0 s) for upward VA-API bitrate increases in the legacy capture loop so
/// startup ramps and ABR recovery do not fire back-to-back ~200–330 KB reconfig IDRs.
#[cfg(any(target_os = "linux", test))]
const LEGACY_VAAPI_UPWARD_COOLDOWN_US: u64 = 1_000_000;

/// Settled convergence window (2.0 s) after which any remaining upward step above `initial_kbps`
/// (e.g. `30_900 -> 35_000 kbps`) applies so the encoder never strands below the ABR ceiling.
#[cfg(any(target_os = "linux", test))]
const LEGACY_VAAPI_TERMINAL_CONVERGE_COOLDOWN_US: u64 = 2_000_000;

/// Debounce guard for asynchronous Linux PipeWire `vah265enc` keyframe requests.
///
/// A fresh or rebuilt `vah265enc` pipeline emits its first frame as an automatic IDR, and both
/// `set_bitrate_kbps()` reconfigurations and `force_keyframe()` events take 1–2 frames (~16–35 ms)
/// to emerge from `appsink`. Without this guard:
/// - a `20 ms` `recv_timeout` during cold frame #1 encode dispatches a redundant `force_keyframe()`,
///   producing a ~400 KB double startup IDR on frames 1 and 2;
/// - polling ABR while an async `force_keyframe()` or VA-API reconfig IDR is still in flight
///   dispatches a second `force_keyframe()` ~16 ms later, producing 760–890 KB back-to-back IDRs.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug)]
pub(crate) struct PipeWireIdrGuard {
    awaiting_initial_idr: bool,
    in_flight_since_us: Option<u64>,
    pending_recovery: bool,
}

#[cfg(any(target_os = "linux", test))]
impl PipeWireIdrGuard {
    /// Fallback retry window (150 ms) if a `set_bitrate_kbps()` reconfig or `force_keyframe()`
    /// never produces an IDR from `appsink`.
    pub(crate) const IN_FLIGHT_TIMEOUT_US: u64 = 150_000;

    pub(crate) fn new() -> Self {
        Self {
            awaiting_initial_idr: true,
            in_flight_since_us: None,
            pending_recovery: false,
        }
    }

    pub(crate) fn note_encoder_rebuilt(&mut self) {
        self.awaiting_initial_idr = true;
        self.in_flight_since_us = None;
        self.pending_recovery = false;
    }

    pub(crate) fn note_frame_emitted(&mut self, is_keyframe: bool) {
        self.awaiting_initial_idr = false;
        if is_keyframe {
            self.in_flight_since_us = None;
            self.pending_recovery = false;
        }
    }

    pub(crate) fn note_reconfig(&mut self, now_us: u64) {
        self.in_flight_since_us = Some(now_us);
    }

    pub(crate) fn note_dispatched(&mut self, now_us: u64) {
        self.in_flight_since_us = Some(now_us);
        self.pending_recovery = false;
    }

    /// Record any newly requested recovery IDR and return `true` when an explicit
    /// `force_keyframe()` should be dispatched now.
    ///
    /// If a one-shot request arrives while the initial automatic IDR or an in-flight
    /// reconfiguration/forced IDR suppresses dispatch, `pending_recovery` retains the request
    /// until either a qualifying IDR emerges from `appsink` or `IN_FLIGHT_TIMEOUT_US` elapses
    /// and triggers an explicit retry (even if the caller's one-shot flag has already been
    /// consumed).
    pub(crate) fn request_or_retry_dispatch(&mut self, requested: bool, now_us: u64) -> bool {
        if requested {
            self.pending_recovery = true;
        }
        if !self.pending_recovery || self.awaiting_initial_idr {
            return false;
        }
        !self
            .in_flight_since_us
            .is_some_and(|since| now_us.saturating_sub(since) < Self::IN_FLIGHT_TIMEOUT_US)
    }
}

/// Hard floor / relay clamp threshold below which downward cuts always apply immediately.
#[cfg(any(target_os = "linux", test))]
const LEGACY_VAAPI_RELAY_CEILING_KBPS: u32 = 1_500;

/// Severe-congestion ceiling (4 Mbps) below which upward `>= 2x` ABR doublings (or reaching
/// `initial_kbps`) bypass `LEGACY_VAAPI_UPWARD_COOLDOWN_US` for fast escape.
#[cfg(any(target_os = "linux", test))]
const LEGACY_VAAPI_FAST_ESCAPE_CEILING_KBPS: u32 = 4_000;

/// Decide whether to apply a live VA-API `set_bitrate_kbps` reconfiguration in the legacy
/// capture loop, honoring cooldowns to prevent `vah265enc` reconfig IDR storms:
/// - Downward cuts: immediate on `>= 20%` cuts or hitting `<= 1_500 kbps`; `250 ms` cooldown on
///   `< 20%` small trims.
/// - Upward increases:
///   - Below `4_000 kbps`: immediate on `>= 2x` doubling (or reaching `initial_kbps`); otherwise
///     wait `1.0 s` and require `>= +50%`.
///   - `4_000 <= cur_kbps < initial_kbps`: wait `1.0 s` and require `>= +50%` or reaching
///     `initial_kbps`.
///   - `cur_kbps >= initial_kbps`: wait `1.0 s` and require `>= +25%` (or `+5_000 kbps`), or
///     converge on any remaining positive step once `2.0 s` elapses so the encoder never strands
///     below the configured ABR ceiling.
#[cfg(any(target_os = "linux", test))]
fn should_reconfigure_legacy_vaapi_bitrate_with_cooldown(
    cur_kbps: u32,
    target_kbps: u32,
    initial_kbps: u32,
    since_last_reconfig_us: u64,
) -> bool {
    if target_kbps == cur_kbps {
        return false;
    }
    if target_kbps < cur_kbps {
        let small_cut = target_kbps.saturating_mul(5) > cur_kbps.saturating_mul(4);
        let hits_hard_bound = target_kbps <= LEGACY_VAAPI_RELAY_CEILING_KBPS;
        if small_cut
            && !hits_hard_bound
            && since_last_reconfig_us < LEGACY_VAAPI_SMALL_CUT_COOLDOWN_US
        {
            return false;
        }
        return true;
    }
    if cur_kbps < initial_kbps {
        if cur_kbps < LEGACY_VAAPI_FAST_ESCAPE_CEILING_KBPS
            && (target_kbps >= cur_kbps.saturating_mul(2) || target_kbps >= initial_kbps)
        {
            return true;
        }
        return since_last_reconfig_us >= LEGACY_VAAPI_UPWARD_COOLDOWN_US
            && (target_kbps >= initial_kbps
                || target_kbps.saturating_mul(2) >= cur_kbps.saturating_mul(3));
    }
    since_last_reconfig_us >= LEGACY_VAAPI_UPWARD_COOLDOWN_US
        && (target_kbps.saturating_mul(4) >= cur_kbps.saturating_mul(5)
            || target_kbps.saturating_sub(cur_kbps) >= 5_000
            || since_last_reconfig_us >= LEGACY_VAAPI_TERMINAL_CONVERGE_COOLDOWN_US)
}

#[cfg(test)]
fn should_reconfigure_legacy_vaapi_bitrate(
    cur_kbps: u32,
    target_kbps: u32,
    initial_kbps: u32,
) -> bool {
    should_reconfigure_legacy_vaapi_bitrate_with_cooldown(
        cur_kbps,
        target_kbps,
        initial_kbps,
        LEGACY_VAAPI_UPWARD_COOLDOWN_US,
    )
}

#[cfg(any(target_os = "macos", test))]
const VD_BOUNDS_RETRY_INTERVAL_US: u64 = 50_000;
#[cfg(any(target_os = "macos", test))]
const VD_BOUNDS_REFRESH_INTERVAL_US: u64 = 500_000;

/// Polling cadence for macOS virtual display bounds discovery: 50 ms while awaiting valid
/// WindowServer bounds, relaxing to 500 ms once valid bounds are published.
#[cfg(any(target_os = "macos", test))]
pub(crate) const fn virtual_display_bounds_refresh_interval_us(has_valid_bounds: bool) -> u64 {
    if has_valid_bounds {
        VD_BOUNDS_REFRESH_INTERVAL_US
    } else {
        VD_BOUNDS_RETRY_INTERVAL_US
    }
}

/// Resolve `(hi_dpi, logical_w, logical_h, scale_milli)` for a macOS `CGVirtualDisplay`
/// from its backing physical pixel dimensions (orientation-independent).
///
/// Retina-class modes (`long >= 2000 && short >= 1200 && width % 4 == 0 && height % 4 == 0`,
/// e.g. iPad 9th Gen landscape `2160x1620 -> 1080x810 @ 2.0x` and portrait `1620x2160 -> 810x1080 @ 2.0x`,
/// iPad Air/Pro `2360x1640`, `2732x2048`, 4K `3840x2160`, Retina Mac `3024x1964`) enable native
/// `2.0x` HiDPI while keeping encoded frames at full physical pixels. `1920x1080` and smaller modes
/// (and dimensions not divisible by 4) stay at `1.0x` (`hi_dpi = false, scale_milli = 1000`).
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub(crate) const fn resolve_virtual_display_geometry(
    width: u32,
    height: u32,
) -> (bool, u32, u32, u32) {
    let (long, short) = if width >= height {
        (width, height)
    } else {
        (height, width)
    };
    if long >= 2000 && short >= 1200 && width.is_multiple_of(4) && height.is_multiple_of(4) {
        (true, width / 2, height / 2, 2000)
    } else {
        (false, width, height, 1000)
    }
}

/// Resolve the negotiated video mode for the legacy capture loop: honor
/// `receiver_video_capability.max_fps` (falling back to 60 fps when both are `None`), and honor
/// requested modes up to 120 fps cleanly.
#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn resolve_capture_video_mode(
    default_width: u32,
    default_height: u32,
    requested_video_mode: Option<VideoModeRequest>,
    receiver_video_capability: Option<ReceiverVideoCapability>,
) -> plugged_in_media::ClampedVideoMode {
    let req_mode = match requested_video_mode {
        Some(mut mode) => {
            mode.fps = mode.fps.min(120);
            mode
        }
        None => VideoModeRequest {
            width: default_width,
            height: default_height,
            fps: receiver_video_capability
                .map(|c| c.max_fps)
                .unwrap_or(60)
                .clamp(30, 120),
        },
    };
    clamp_negotiated_video_mode(req_mode, receiver_video_capability.unwrap_or_default())
}

/// Validate before publishing a generation. The legacy sender keeps its negotiated
/// wire epoch and monotonically increasing frame IDs across local codec changes.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn check_encoded(
    budget: &mut CodecHealBudget,
    result: Result<EncodedFrame, MediaError>,
) -> Result<EncodedFrame, MediaError> {
    let frame = result?;
    if !budget.accepts(&frame) {
        return Err(MediaError::Unavailable(
            "replacement encoder omitted IDR or VPS/SPS/PPS".into(),
        ));
    }
    budget.accepted();
    Ok(frame)
}

/// Keep native drops and both constructor attempts under one deadline. A late
/// result stays on the registered worker when the receiver has gone away.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn bounded_rebuild<T: Send + 'static>(
    budget: &mut CodecHealBudget,
    cause: MediaError,
    stop: &Arc<AtomicBool>,
    global: Option<&Arc<AtomicBool>>,
    mut build: impl FnMut(&dyn Fn() -> bool) -> Result<Option<T>, MediaError> + Send + 'static,
) -> Result<Option<T>, String> {
    let stopped =
        || stop.load(Ordering::Acquire) || global.is_some_and(|g| g.load(Ordering::Acquire));
    let cancelled = Arc::new(AtomicBool::new(false));
    let cancel = Arc::clone(&cancelled);
    let worker_stop = Arc::clone(stop);
    let worker_global = global.cloned();
    let mut window = std::mem::take(budget);
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let detail = cause.to_string();
    let outcome = plugged_in_media::bounded_native::run_bounded_teardown(
        "codec-recovery",
        Duration::from_millis(800),
        move || {
            let stopped = || {
                worker_stop.load(Ordering::Acquire)
                    || worker_global
                        .as_ref()
                        .is_some_and(|g| g.load(Ordering::Acquire))
                    || cancelled.load(Ordering::Acquire)
            };
            let mut error = cause;
            for attempt in 0..2 {
                if stopped() {
                    return;
                }
                if let Err(message) = window.reserve(Instant::now(), &error) {
                    let _ = tx.send((window, Err(message)));
                    return;
                }
                let result = build(&stopped);
                if stopped() {
                    return;
                }
                match result {
                    Err(e) if attempt == 0 => error = e,
                    result => {
                        let _ = tx.send((
                            window,
                            result.map_err(|e| {
                                format!("codec recreation failed twice after {error}: {e}")
                            }),
                        ));
                        return;
                    }
                }
            }
        },
    );
    cancel.store(true, Ordering::Release);
    if stopped() {
        return Ok(None);
    }
    if outcome == plugged_in_media::TeardownOutcome::Abandoned {
        return Err(format!("encoder recovery timed out after {detail}"));
    }
    let (window, result) = rx
        .try_recv()
        .map_err(|_| format!("recovery worker exited after {detail}"))?;
    *budget = window;
    result
}

#[cfg(target_os = "macos")]
pub(crate) fn rebuild_mac(
    budget: &mut CodecHealBudget,
    mut cause: MediaError,
    old: plugged_in_media::macos::MacHevcEncoder,
    capture: &mut Option<plugged_in_media::macos::MacScreenCapturer>,
    config: plugged_in_media::EncoderConfig,
    stop: &Arc<AtomicBool>,
    global: Option<&Arc<AtomicBool>>,
) -> Result<Option<plugged_in_media::macos::MacHevcEncoder>, String> {
    use plugged_in_media::macos::{MacHevcEncoder, MacScreenCapturer};
    let mut restart = None;
    if let Some(cap) = capture.as_ref()
        && let Some(stop) = cap.stop_cause()
    {
        cause = stop;
        restart = Some(cap.config());
    }
    let mut old = Some(old);
    let mut cap = capture.take();
    let result = bounded_rebuild(budget, cause, stop, global, move |stopped| {
        drop(old.take());
        if let Some(cfg) = restart {
            drop(cap.take());
            if stopped() {
                return Ok(None);
            }
            cap = Some(MacScreenCapturer::start(cfg, None)?);
            restart = None;
        }
        if let Some(stop) = cap.as_ref().and_then(MacScreenCapturer::stop_cause) {
            restart = cap.take().map(|cap| cap.config());
            return Err(stop);
        }
        if stopped() {
            return Ok(None);
        }
        Ok(Some((MacHevcEncoder::new(config)?, cap.take())))
    })?;
    Ok(result.map(|(fresh, cap)| {
        *capture = cap;
        fresh
    }))
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
pub(crate) fn rebuild_linux(
    budget: &mut CodecHealBudget,
    cause: MediaError,
    old: plugged_in_media::linux::LinuxVaapiHevcEncoder,
    capture: &mut Option<plugged_in_platform::linux::LinuxScreenCastSession>,
    mut config: plugged_in_media::EncoderConfig,
    input: &Arc<AtomicU64>,
    cursor: &HostCursor,
    stop: &Arc<AtomicBool>,
    global: Option<&Arc<AtomicBool>>,
    min_interval_ns: u64,
) -> Result<Option<plugged_in_media::linux::LinuxVaapiHevcEncoder>, String> {
    use plugged_in_media::linux::{LinuxEncoderSource, LinuxVaapiHevcEncoder};
    use plugged_in_platform::linux::{LinuxScreenCastSession, has_persisted_screencast_token_for};

    config.target_bitrate_bps = old.current_bitrate_kbps().saturating_mul(1000);
    let portal = capture.take();
    let mode = portal.as_ref().map(LinuxScreenCastSession::mode);
    let native_cursor = portal
        .as_ref()
        .is_some_and(|sc| sc.cursor_sampler().is_some());
    let cursor = cursor.clone();
    let input = Arc::clone(input);
    let mut old = Some(old);
    let mut portal = portal;
    let detail = cause.to_string();
    let portal_stop = Arc::clone(stop);
    let result = bounded_rebuild(budget, cause, stop, global, move |stopped| {
        drop(old.take());
        drop(portal.take());
        if stopped() {
            return Ok(None);
        }
        let mut session = None;
        let source = if let Some(mode) = mode {
            // HostCursor binds its sampler once. Never leave it pointing at a dead observer.
            if native_cursor || !has_persisted_screencast_token_for(mode) {
                return Err(MediaError::PermissionDenied(format!(
                    "ScreenCast needs a new cursor or portal grant after {detail}; restart sharing"
                )));
            }
            let mut sc = LinuxScreenCastSession::start_for_stream(
                mode,
                cursor.requested,
                cursor.external,
                Some(portal_stop.as_ref()),
            )
            .map_err(|e| {
                MediaError::PermissionDenied(format!(
                    "ScreenCast restart failed after {detail}: {e}"
                ))
            })?;
            if stopped() {
                return Ok(None);
            }
            if cursor
                .decision()
                .is_none_or(|d| d.owner != sc.cursor_owner())
                || sc.cursor_sampler().is_some()
            {
                return Err(MediaError::PermissionDenied(
                    "ScreenCast cursor ownership changed; restart sharing".into(),
                ));
            }
            let node_id = sc.node_id();
            let fd = sc.take_pipewire_fd().ok_or_else(|| {
                MediaError::Unavailable("ScreenCast restart missing PipeWire FD".into())
            })?;
            session = Some(sc);
            if mode == plugged_in_platform::linux::ScreenCastMode::Virtual {
                LinuxEncoderSource::PipeWireVirtual { fd, node_id }
            } else {
                LinuxEncoderSource::PipeWire { fd, node_id }
            }
        } else {
            LinuxEncoderSource::AppSrcNv12
        };
        let fresh = LinuxVaapiHevcEncoder::new(config, source)?;
        if mode.is_some() {
            fresh.set_input_seq_source(Arc::clone(&input));
            fresh.set_pre_encode_min_interval_ns(min_interval_ns);
        }
        if !fresh.force_keyframe()? {
            return Err(MediaError::Unavailable(
                "replacement encoder rejected IDR request".into(),
            ));
        }
        // Tuple field order also retires the encoder before its portal
        // if the caller has already timed out and dropped the receiver.
        Ok(Some((fresh, session)))
    })?;
    Ok(result.map(|(fresh, session)| {
        *capture = session;
        fresh
    }))
}

/// Decide whether a live capture source (`ScreenCaptureKit` / `PipeWire`) is truly idle
/// (silent for `max(2.5 frame periods, 100 ms)`) instead of treating a `20 ms` poll timeout
/// between normal 20–30 fps frames as desktop inactivity.
#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn is_paced_capture_idle(now_us: u64, last_frame_us: Option<u64>, fps: u32) -> bool {
    let idle_threshold_us = (1_000_000u64 / u64::from(fps.max(1)) * 5 / 2).max(100_000);
    last_frame_us.is_none_or(|t| now_us.saturating_sub(t) >= idle_threshold_us)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_blocking_host_encoder(
    target_ctrl: SocketAddr,
    source: HostSourceMode,
    frame_tx: tokio::sync::mpsc::Sender<(EncodedFrame, usize, u64)>,
    abr: Arc<std::sync::Mutex<GenerationFencedAbrGate>>,
    last_injected_input_seq: Arc<AtomicU64>,
    host_stop: Arc<AtomicBool>,
    global_stop: Arc<AtomicBool>,
    host: Arc<dyn ScreenShareHost>,
    telemetry: Arc<TelemetryHub>,
    requested_video_mode: Option<VideoModeRequest>,
    receiver_video_capability: Option<ReceiverVideoCapability>,
    active_display_id: Arc<AtomicU32>,
    cursor: HostCursor,
    #[cfg(target_os = "macos")] initial_vd_bounds_guard: Option<
        plugged_in_platform::macos::inject::VirtualDisplayBoundsGuard,
    >,
) {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let mut enc_flight_prod = telemetry.create_producer();
    #[cfg(target_os = "macos")]
    {
        use plugged_in_media::macos::{
            MacCaptureConfig, MacHevcEncoder, MacPixelBuffer, MacScreenCapturer, MacVirtualDisplay,
            VirtualDisplayConfig,
        };
        use plugged_in_media::{EncoderConfig, FastTestCardNv12Generator, VideoCodec};

        let clamped_mode =
            resolve_capture_video_mode(1920, 1080, requested_video_mode, receiver_video_capability);
        let width = clamped_mode.width;
        let height = clamped_mode.height;
        let fps = clamped_mode.fps;
        let enc_cfg = EncoderConfig {
            width,
            height,
            fps,
            target_bitrate_bps: 20_000_000,
            codec: VideoCodec::Hevc,
            pixel_format: PixelFormat::Nv12,
            matrix: ColorMatrix::Bt709Full,
            data_rate_limit_multiplier: EncoderConfig::default_vt_data_rate_limit_multiplier(),
        };
        let mut encoder = match MacHevcEncoder::new(enc_cfg) {
            Ok(enc) => enc,
            Err(e) => {
                host.on_host_state(
                    false,
                    Some(target_ctrl),
                    source,
                    format!("macOS VT encoder init failed: {e}"),
                );
                return;
            }
        };

        let (vd_bounds_guard, virtual_display, mut last_vd_bounds) = if source
            == HostSourceMode::Virtual
        {
            let vd_bounds_guard = initial_vd_bounds_guard.unwrap_or_else(
                plugged_in_platform::macos::inject::VirtualDisplayBoundsGuard::awaiting,
            );
            let (hi_dpi, _, _, _) = resolve_virtual_display_geometry(width, height);
            match MacVirtualDisplay::new(VirtualDisplayConfig {
                width,
                height,
                refresh_hz: f64::from(fps),
                hi_dpi,
                name: "Plugged-In Virtual Display".into(),
                serial_num: 1,
            }) {
                Ok(vd) => {
                    vd_bounds_guard.set_display_id(vd.display_id());
                    // Cursor sampling follows the captured virtual display.
                    active_display_id.store(vd.display_id(), Ordering::Release);
                    let mut found = None;
                    for attempt in 0..10 {
                        if host_stop.load(Ordering::Acquire) || global_stop.load(Ordering::Acquire)
                        {
                            break;
                        }
                        if let Some(b) = plugged_in_platform::query_captured_display_bounds(Some(
                            vd.display_id(),
                        )) && plugged_in_platform::macos::inject::validate_display_bounds(
                            b.x, b.y, b.width, b.height,
                        )
                        .is_some()
                        {
                            found = Some(b);
                            break;
                        }
                        if attempt < 9 {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                    }
                    if let Some(bounds) = found
                        && vd_bounds_guard.publish_returning_gen(bounds).is_none()
                    {
                        found = None;
                    }
                    (Some(vd_bounds_guard), Some(vd), found)
                }
                Err(e) => {
                    drop(vd_bounds_guard);
                    host.on_host_state(
                        false,
                        Some(target_ctrl),
                        source,
                        format!("macOS virtual display failed: {e}"),
                    );
                    return;
                }
            }
        } else {
            drop(initial_vd_bounds_guard);
            (None, None, None)
        };
        let mut last_vd_bounds_check_us: u64 = now_monotonic_us();
        // Local drop order is reverse declaration order: drop the virtual display before
        // releasing the process-global bounds guard.
        let _vd_bounds_guard = vd_bounds_guard;
        let _virtual_display = virtual_display;

        let mut capturer = if source != HostSourceMode::Synthetic {
            let cap_cfg = MacCaptureConfig {
                display_id: _virtual_display.as_ref().map(MacVirtualDisplay::display_id),
                width,
                height,
                fps,
                pixel_format: PixelFormat::Nv12,
                matrix: ColorMatrix::Bt709Full,
                // Single cursor owner: capture draws the cursor only when embedded in video.
                shows_cursor: cursor
                    .decision()
                    .expect("macOS cursor resolved")
                    .capture_shows_cursor,
                queue_depth: 4,
            };
            match MacScreenCapturer::start(cap_cfg, None) {
                Ok(cap) => {
                    if let Some(ref vd) = _virtual_display {
                        cap.attach_virtual_display(vd);
                    }
                    Some(cap)
                }
                Err(e) => {
                    host.on_host_state(
                        false,
                        Some(target_ctrl),
                        source,
                        format!("macOS ScreenCaptureKit failed: {e}"),
                    );
                    return;
                }
            }
        } else {
            None
        };

        // Emit frame #0 real-AU warm-up so viewer initializes VT/VA session before frame #1.
        let mut fast_test_card = FastTestCardNv12Generator::new(width, height);
        let warm_planes = fast_test_card.render(0);
        if let Ok(mut pb) = MacPixelBuffer::new_with_format(
            width,
            height,
            PixelFormat::Nv12,
            ColorMatrix::Bt709Full,
        ) && pb.copy_from_nv12(warm_planes).is_ok()
            && let Ok(warm) = encoder.encode_pixel_buffer(&pb, 0, now_monotonic_us(), true)
            && frame_tx
                .blocking_send((warm, 8, now_monotonic_us()))
                .is_err()
        {
            return;
        }

        let mut applied_kbps = enc_cfg.target_bitrate_bps / 1000;
        let mut heal = CodecHealBudget::default();
        let mut frame_id: u32 = 1;
        let mut synth_capture_seq: u64 = 0;
        let mut prev_overwritten: u64 = 0;
        let mut last_active_frame_us: Option<u64> = None;
        let frame_period = Duration::from_micros(1_000_000 / u64::from(fps.max(1)));

        let mut failed_encoder = None;
        while !host_stop.load(Ordering::Relaxed) && !global_stop.load(Ordering::Relaxed) {
            if let Some(e) = failed_encoder.take() {
                if host_stop.load(Ordering::Acquire) || global_stop.load(Ordering::Acquire) {
                    return;
                }
                encoder = match crate::capture_loop::rebuild_mac(
                    &mut heal,
                    e,
                    encoder,
                    &mut capturer,
                    EncoderConfig {
                        target_bitrate_bps: applied_kbps.saturating_mul(1000),
                        ..enc_cfg
                    },
                    &host_stop,
                    Some(&global_stop),
                ) {
                    Ok(Some(fresh)) => fresh,
                    Ok(None) => return,
                    Err(msg) => {
                        host.on_host_state(false, Some(target_ctrl), source, msg);
                        return;
                    }
                };
                prev_overwritten = capturer
                    .as_ref()
                    .map_or(0, MacScreenCapturer::frames_overwritten);
            }
            let loop_start = Instant::now();
            let captured_frame = if let Some(ref cap) = capturer {
                let frame = cap.recv_timeout(Duration::from_millis(20));
                if let Some(e) = cap.stop_cause() {
                    failed_encoder = Some(e);
                    continue;
                }
                let now_overwritten = cap.frames_overwritten();
                if now_overwritten > prev_overwritten {
                    let delta = now_overwritten - prev_overwritten;
                    prev_overwritten = now_overwritten;
                    let base_seq = frame.as_ref().map_or(0, |f| f.capture_seq);
                    for i in 0..delta {
                        let dropped_seq = base_seq.saturating_sub(delta - i);
                        host.on_drop_event(
                            "host_capture_overwritten",
                            dropped_seq,
                            None,
                            "ScreenCaptureKit latest-wins slot overwritten before encode",
                        );
                        telemetry.record_drop(
                            Some(&mut enc_flight_prod),
                            telemetry::TraceRole::Host,
                            "host_capture_overwritten",
                            dropped_seq,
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
            if let (Some(vd), Some(guard)) = (_virtual_display.as_ref(), _vd_bounds_guard.as_ref())
                && now_us.saturating_sub(last_vd_bounds_check_us)
                    >= virtual_display_bounds_refresh_interval_us(last_vd_bounds.is_some())
            {
                last_vd_bounds_check_us = now_us;
                match plugged_in_platform::query_captured_display_bounds(Some(vd.display_id()))
                    .filter(|b| {
                        plugged_in_platform::macos::inject::validate_display_bounds(
                            b.x, b.y, b.width, b.height,
                        )
                        .is_some()
                    }) {
                    Some(bounds) => {
                        if last_vd_bounds != Some(bounds) {
                            if guard.publish_returning_gen(bounds).is_some() {
                                last_vd_bounds = Some(bounds);
                            } else {
                                last_vd_bounds = None;
                            }
                        }
                    }
                    None => {
                        if last_vd_bounds.is_some() {
                            let _awaiting_gen = guard.set_awaiting();
                            last_vd_bounds = None;
                        }
                    }
                }
            }
            let is_idle = capturer.is_some()
                && captured_frame.is_none()
                && is_paced_capture_idle(now_us, last_active_frame_us, fps);
            let action = abr.lock().map(|mut a| a.poll_action(now_us, is_idle)).ok();
            if let Some(act) = action
                && let Some(kbps) = act.set_bitrate_kbps
            {
                applied_kbps = kbps;
                let _ = encoder.set_bitrate_kbps(kbps);
                host.on_host_abr(kbps, act.fec_group_size);
            }
            let force_kf =
                heal.needs_keyframe() || frame_id == 1 || action.is_some_and(|a| a.force_keyframe);
            let fec_group = action.map_or(8, |a| a.fec_group_size);
            let input_seq = last_injected_input_seq.load(Ordering::Acquire);

            let enc_start_us = now_monotonic_us();
            let encode_attempt: Option<(u64, Result<EncodedFrame, MediaError>)> =
                if let Some(captured) = captured_frame {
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
                    if force_kf
                        && let Some(ref cap) = capturer
                        && let Some(last_pb) = cap.last_complete_frame()
                    {
                        Some((
                            0,
                            encoder.encode_pixel_buffer_with_meta(
                                &last_pb, frame_id, 0, now_us, now_us, input_seq, true,
                            ),
                        ))
                    } else {
                        None
                    }
                } else {
                    synth_capture_seq = synth_capture_seq.wrapping_add(1);
                    let cap_ts = now_monotonic_us();
                    let planes = fast_test_card.render(frame_id);
                    match MacPixelBuffer::new_with_format(
                        width,
                        height,
                        PixelFormat::Nv12,
                        ColorMatrix::Bt709Full,
                    ) {
                        Ok(mut pb) => match pb.copy_from_nv12(planes) {
                            Ok(()) => Some((
                                synth_capture_seq,
                                encoder.encode_pixel_buffer_with_meta(
                                    &pb,
                                    frame_id,
                                    synth_capture_seq,
                                    cap_ts,
                                    cap_ts,
                                    input_seq,
                                    force_kf,
                                ),
                            )),
                            Err(e) => Some((synth_capture_seq, Err(e))),
                        },
                        Err(e) => Some((synth_capture_seq, Err(e))),
                    }
                };

            if let Some((cap_seq, res)) = encode_attempt {
                match check_encoded(&mut heal, res) {
                    Ok(ef) => {
                        let sent_id = ef.frame_id;
                        let sent_kf = ef.is_keyframe;
                        let encoded_at = now_monotonic_us();
                        last_active_frame_us = Some(encoded_at);
                        let fec_group = if sent_kf && fec_group == 0 {
                            abr.lock()
                                .map_or(8, |g| g.select_fec_group_size(encoded_at))
                        } else {
                            fec_group
                        };
                        if frame_tx
                            .blocking_send((ef, fec_group, enc_start_us))
                            .is_err()
                        {
                            break;
                        }
                        if let Ok(mut g) = abr.lock() {
                            g.note_frame_sent(encoded_at, sent_id, sent_kf);
                        }
                        frame_id = frame_id.wrapping_add(1).max(1);
                    }
                    Err(e) => {
                        let stage = if matches!(e, MediaError::FrameDropped(_)) {
                            "host_enc_dropped_flag"
                        } else {
                            "host_enc_err"
                        };
                        let msg = e.to_string();
                        host.on_drop_event(stage, cap_seq, Some(frame_id), &msg);
                        telemetry.record_drop(
                            Some(&mut enc_flight_prod),
                            telemetry::TraceRole::Host,
                            stage,
                            cap_seq,
                            Some(frame_id),
                            &msg,
                        );
                        if heal.should_recreate_encoder(&e) {
                            failed_encoder = Some(e);
                        }
                    }
                }
            }
            if capturer.is_none() {
                let elapsed = loop_start.elapsed();
                if let Some(rem) = frame_period.checked_sub(elapsed) {
                    std::thread::sleep(rem);
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        use plugged_in_media::linux::{LinuxEncoderSource, LinuxVaapiHevcEncoder};
        use plugged_in_media::{EncoderConfig, FastTestCardNv12Generator, VideoCodec};
        use plugged_in_platform::linux::{LinuxScreenCastSession, ScreenCastMode};

        // Linux cursor sampling always targets the default display.
        let _ = &active_display_id;
        let mut capture: Option<LinuxScreenCastSession> = None;
        let (width, height, enc_source) = if source != HostSourceMode::Synthetic {
            let mode = if source == HostSourceMode::Virtual {
                ScreenCastMode::Virtual
            } else {
                ScreenCastMode::Monitor
            };
            // Single cursor owner: `EMBEDDED` when embedded in video, `HIDDEN`/`METADATA` only
            // when the `PICR` overlay owns the cursor.
            match LinuxScreenCastSession::start_for_stream(
                mode,
                cursor.requested,
                cursor.external,
                Some(host_stop.as_ref()),
            ) {
                Ok(mut sc) => {
                    cursor.finish_linux(&sc);
                    let (sw, sh) = sc.size();
                    let node_id = sc.node_id();
                    if let Some(fd) = sc.take_pipewire_fd() {
                        capture = Some(sc);
                        let enc_src = if mode == ScreenCastMode::Virtual {
                            LinuxEncoderSource::PipeWireVirtual { fd, node_id }
                        } else {
                            LinuxEncoderSource::PipeWire { fd, node_id }
                        };
                        (sw, sh, enc_src)
                    } else {
                        host.on_host_state(
                            false,
                            Some(target_ctrl),
                            source,
                            "Linux ScreenCast missing PipeWire FD".into(),
                        );
                        return;
                    }
                }
                Err(e) => {
                    host.on_host_state(
                        false,
                        Some(target_ctrl),
                        source,
                        format!("Linux ScreenCast failed: {e}"),
                    );
                    return;
                }
            }
        } else {
            (1920, 1080, LinuxEncoderSource::AppSrcNv12)
        };

        let is_pipewire = matches!(
            enc_source,
            LinuxEncoderSource::PipeWire { .. } | LinuxEncoderSource::PipeWireVirtual { .. }
        );
        let clamped_mode = resolve_capture_video_mode(
            width,
            height,
            requested_video_mode,
            receiver_video_capability,
        );
        let width = clamped_mode.width;
        let height = clamped_mode.height;
        let fps = clamped_mode.fps;
        let initial_bitrate_kbps: u32 = 20_000;
        let enc_cfg = EncoderConfig {
            width,
            height,
            fps,
            target_bitrate_bps: initial_bitrate_kbps.saturating_mul(1_000),
            codec: VideoCodec::Hevc,
            pixel_format: PixelFormat::Nv12,
            matrix: ColorMatrix::Bt709Full,
            data_rate_limit_multiplier: EncoderConfig::default_vt_data_rate_limit_multiplier(),
        };
        let mut encoder = match LinuxVaapiHevcEncoder::new(enc_cfg, enc_source) {
            Ok(enc) => enc,
            Err(e) => {
                host.on_host_state(
                    false,
                    Some(target_ctrl),
                    source,
                    format!("Linux VA-API encoder init failed: {e}"),
                );
                return;
            }
        };
        if is_pipewire {
            // Sample `last_injected_input_seq` at PipeWire buffer ingress (before encode).
            encoder.set_input_seq_source(Arc::clone(&last_injected_input_seq));
        }
        if let Ok(Some(warm)) = encoder.prewarm()
            && frame_tx
                .blocking_send((warm, 8, now_monotonic_us()))
                .is_err()
        {
            return;
        }

        let mut fast_test_card =
            (!is_pipewire).then(|| FastTestCardNv12Generator::new(width, height));
        let mut heal = CodecHealBudget::default();
        let mut frame_id: u32 = 1;
        let mut synth_capture_seq: u64 = 0;
        let mut prev_pw_capture_seq: u64 = 0;
        let mut desired_abr_kbps: u32 = initial_bitrate_kbps;
        // Seed cooldown baseline to encoder start (initial IDR) so startup upward probes do not
        // bypass the 1.0 s / 2.0 s coalescing windows while steep downward cuts stay immediate.
        let mut last_vaapi_reconfig_us: u64 = now_monotonic_us().max(1);
        let mut pw_idr_guard = PipeWireIdrGuard::new();
        let mut last_active_frame_us: Option<u64> = None;
        let frame_period = Duration::from_micros(1_000_000 / u64::from(fps.max(1)));

        while !host_stop.load(Ordering::Relaxed) && !global_stop.load(Ordering::Relaxed) {
            if capture
                .as_ref()
                .is_some_and(LinuxScreenCastSession::cursor_failed)
            {
                host.on_host_state(
                    false,
                    Some(target_ctrl),
                    source,
                    "PipeWire cursor stream stopped".into(),
                );
                return;
            }
            let loop_start = Instant::now();
            let input_seq = last_injected_input_seq.load(Ordering::Acquire);
            let mut enc_start_us = now_monotonic_us();
            let encode_attempt: Option<Result<EncodedFrame, MediaError>> = if is_pipewire {
                encoder.recv_timeout(Duration::from_millis(20))
            } else {
                if frame_id == 1 {
                    let _ = encoder.force_keyframe();
                }
                synth_capture_seq = synth_capture_seq.wrapping_add(1);
                let planes = fast_test_card
                    .as_mut()
                    .expect("fast test card initialized for synthetic mode")
                    .render(frame_id);
                let cap_ts = now_monotonic_us();
                enc_start_us = cap_ts;
                Some(encoder.encode_nv12_with_meta(
                    planes,
                    frame_id,
                    synth_capture_seq,
                    cap_ts,
                    cap_ts,
                    input_seq,
                ))
            };
            let encode_attempt = encode_attempt.map(|result| -> Result<_, MediaError> {
                let mut frame = check_encoded(&mut heal, result)?;
                // PipeWire restarts its internal counter at one. Wire IDs must not rewind.
                if is_pipewire {
                    frame.frame_id = frame_id;
                }
                Ok(frame)
            });
            let now_us = now_monotonic_us();
            // Account for the newly encoded frame (especially automatic frame #1 IDR and async
            // PipeWire recovery IDRs) BEFORE polling ABR so `poll_action` never sees a stale
            // keyframe latch and dispatches a duplicate back-to-back IDR.
            if let Some(Ok(ref ef)) = encode_attempt {
                last_active_frame_us = Some(now_us);
                if is_pipewire {
                    pw_idr_guard.note_frame_emitted(ef.is_keyframe);
                }
                if let Ok(mut g) = abr.lock() {
                    g.note_frame_sent(now_us, ef.frame_id, ef.is_keyframe);
                }
            }
            let is_idle = is_pipewire
                && encode_attempt.is_none()
                && is_paced_capture_idle(now_us, last_active_frame_us, fps);
            let action = abr.lock().map(|mut a| a.poll_action(now_us, is_idle)).ok();
            if let Some(act) = action {
                if let Some(kbps) = act.set_bitrate_kbps {
                    desired_abr_kbps = kbps;
                }
                let since_last_reconfig_us = if last_vaapi_reconfig_us == 0 {
                    u64::MAX
                } else {
                    now_us.saturating_sub(last_vaapi_reconfig_us)
                };
                let mut reconfigured = false;
                if should_reconfigure_legacy_vaapi_bitrate_with_cooldown(
                    encoder.current_bitrate_kbps(),
                    desired_abr_kbps,
                    initial_bitrate_kbps,
                    since_last_reconfig_us,
                ) && encoder.set_bitrate_kbps(desired_abr_kbps).is_ok()
                {
                    reconfigured = true;
                    last_vaapi_reconfig_us = now_us;
                    if is_pipewire {
                        pw_idr_guard.note_reconfig(now_us);
                    }
                    host.on_host_abr(encoder.current_bitrate_kbps(), act.fec_group_size);
                }
                let dispatch = if is_pipewire {
                    pw_idr_guard.request_or_retry_dispatch(act.force_keyframe, now_us)
                } else {
                    act.force_keyframe && !reconfigured
                };
                if dispatch
                    && encoder.force_keyframe().is_ok_and(|accepted| accepted)
                    && is_pipewire
                {
                    pw_idr_guard.note_dispatched(now_us);
                }
            }
            let fec_group = action.map_or(8, |a| a.fec_group_size);

            if let Some(res) = encode_attempt {
                match res {
                    Ok(ef) => {
                        if is_pipewire {
                            if prev_pw_capture_seq > 0
                                && ef.capture_seq > prev_pw_capture_seq.saturating_add(1)
                            {
                                for dropped_seq in (prev_pw_capture_seq + 1)..ef.capture_seq {
                                    host.on_drop_event(
                                        "host_enc_queue_shed",
                                        dropped_seq,
                                        None,
                                        "PipeWire frame shed inside GStreamer appsink/encoder queue",
                                    );
                                    telemetry.record_drop(
                                        Some(&mut enc_flight_prod),
                                        telemetry::TraceRole::Host,
                                        "host_enc_queue_shed",
                                        dropped_seq,
                                        None,
                                        "PipeWire frame shed inside GStreamer appsink/encoder queue",
                                    );
                                }
                            }
                            if ef.capture_seq > 0 {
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
                        if frame_tx
                            .blocking_send((ef, fec_group, frame_enc_start))
                            .is_err()
                        {
                            break;
                        }
                        frame_id = frame_id.wrapping_add(1).max(1);
                    }
                    Err(e) => {
                        let stage = if matches!(e, MediaError::FrameDropped(_)) {
                            "host_enc_dropped_flag"
                        } else {
                            "host_enc_err"
                        };
                        let msg = e.to_string();
                        host.on_drop_event(stage, prev_pw_capture_seq, Some(frame_id), &msg);
                        telemetry.record_drop(
                            Some(&mut enc_flight_prod),
                            telemetry::TraceRole::Host,
                            stage,
                            prev_pw_capture_seq,
                            Some(frame_id),
                            &msg,
                        );
                        if heal.should_recreate_encoder(&e) {
                            if host_stop.load(Ordering::Acquire)
                                || global_stop.load(Ordering::Acquire)
                            {
                                return;
                            }
                            encoder = match crate::capture_loop::rebuild_linux(
                                &mut heal,
                                e,
                                encoder,
                                &mut capture,
                                enc_cfg,
                                &last_injected_input_seq,
                                &cursor,
                                &host_stop,
                                Some(&global_stop),
                                0,
                            ) {
                                Ok(Some(fresh)) => fresh,
                                Ok(None) => return,
                                Err(msg) => {
                                    host.on_host_state(false, Some(target_ctrl), source, msg);
                                    return;
                                }
                            };
                            prev_pw_capture_seq = 0;
                            last_vaapi_reconfig_us = now_monotonic_us().max(1);
                            pw_idr_guard.note_encoder_rebuilt();
                        }
                    }
                }
            }
            if !is_pipewire {
                let elapsed = loop_start.elapsed();
                if let Some(rem) = frame_period.checked_sub(elapsed) {
                    std::thread::sleep(rem);
                }
            }
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (
            frame_tx,
            abr,
            last_injected_input_seq,
            host_stop,
            global_stop,
            telemetry,
            requested_video_mode,
            receiver_video_capability,
            active_display_id,
            cursor,
        );
        host.on_host_state(
            false,
            Some(target_ctrl),
            source,
            "Host streaming requires macOS or Linux".into(),
        );
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
#[test]
fn stop_during_blocked_constructor_finishes_within_join_budget() {
    use std::sync::mpsc::channel;
    let stop = Arc::new(AtomicBool::new(false));
    let worker_stop = Arc::clone(&stop);
    let (started, ready) = channel();
    let (release, blocked) = channel();
    let worker = std::thread::spawn(move || {
        bounded_rebuild(
            &mut CodecHealBudget::default(),
            MediaError::Unavailable("dead encoder".into()),
            &worker_stop,
            None,
            move |_| {
                started.send(()).expect("signal start");
                let _ = blocked.recv_timeout(Duration::from_secs(3));
                Ok(Some(()))
            },
        )
    });
    ready
        .recv_timeout(Duration::from_secs(2))
        .expect("constructor started");
    let start = Instant::now();
    stop.store(true, Ordering::Release);
    let outcome = worker.join().expect("encoder thread");
    let elapsed = start.elapsed();
    let _ = release.send(());
    assert_eq!(outcome, Ok(None));
    assert!(elapsed < Duration::from_secs(1), "stop took {elapsed:?}");
}

#[cfg(test)]
#[test]
fn legacy_vaapi_bitrate_reconfig_is_immediate_down_and_coalesced_up() {
    let init = 20_000;
    // Unchanged bitrate never reconfigures.
    assert!(!should_reconfigure_legacy_vaapi_bitrate(init, init, init));
    // Downward cuts apply once cooldown allows (or immediately when >= 20% or <= 1_500 kbps).
    assert!(should_reconfigure_legacy_vaapi_bitrate(init, 19_900, init));
    assert!(should_reconfigure_legacy_vaapi_bitrate(init, 750, init));
    // Mid-range recovery (4_000..initial) coalesces < +50% nibbles until reaching initial.
    assert!(!should_reconfigure_legacy_vaapi_bitrate(
        12_000, 12_400, init
    ));
    assert!(!should_reconfigure_legacy_vaapi_bitrate(
        12_000, 17_999, init
    ));
    assert!(should_reconfigure_legacy_vaapi_bitrate(
        12_000, 18_000, init
    ));
    assert!(should_reconfigure_legacy_vaapi_bitrate(
        19_000, 20_000, init
    ));
    // Above initial bitrate requires >= +25% (or >= +5_000 kbps).
    assert!(!should_reconfigure_legacy_vaapi_bitrate(
        20_000, 22_500, init
    ));
    assert!(!should_reconfigure_legacy_vaapi_bitrate(
        20_000, 24_999, init
    ));
    assert!(should_reconfigure_legacy_vaapi_bitrate(
        20_000, 25_000, init
    ));
    // Deep congestion recovery (< 4_000 kbps) coalesces tiny ticks and accepts >= +50% jumps.
    assert!(!should_reconfigure_legacy_vaapi_bitrate(750, 900, init));
    assert!(should_reconfigure_legacy_vaapi_bitrate(750, 1_200, init));
    assert!(!should_reconfigure_legacy_vaapi_bitrate(
        7_000, 10_000, init
    ));
    assert!(should_reconfigure_legacy_vaapi_bitrate(7_000, 10_500, init));
}

#[cfg(test)]
#[test]
fn legacy_vaapi_startup_ramp_coalesces_300ms_burst() {
    use should_reconfigure_legacy_vaapi_bitrate_with_cooldown as reconfig;

    let init = 20_000;
    let mut cur = init;
    // Initial IDR fired at t = 1 us; startup ramp arrives at 1.0 s .. 1.2 s after encoder start.
    let mut last_reconfig_us = 1u64;
    let steps = [
        (1_000_001u64, 22_500u32),
        (1_100_001, 28_100),
        (1_200_001, 35_000),
    ];
    let mut fired = Vec::new();
    for (now_us, target) in steps {
        let since = now_us.saturating_sub(last_reconfig_us);
        if reconfig(cur, target, init, since) {
            cur = target;
            last_reconfig_us = now_us;
            fired.push((now_us, target));
        }
    }
    // Eliminates the 3-IDR `20 -> 22.5 -> 28.1 -> 35 Mbps` burst in 280-300 ms: at most 1 fires.
    assert_eq!(fired, vec![(1_100_001, 28_100)]);
    // Remaining climb to 35 Mbps waits a full 1.0 s cooldown before applying.
    assert!(!reconfig(cur, 35_000, init, 999_999));
    assert!(reconfig(cur, 35_000, init, 1_000_000));
    // Terminal ceiling step (`30_900 -> 35_000`, +13.3% / +4_100 kbps) coalesces inside 2.0 s
    // and converges cleanly at 2.0 s instead of stranding below the configured ABR ceiling.
    assert!(!reconfig(30_900, 35_000, init, 1_999_999));
    assert!(reconfig(30_900, 35_000, init, 2_000_000));
}

#[cfg(test)]
#[test]
fn legacy_vaapi_recovery_5_4_to_35_mbps_coalesces_no_6_idr_storm() {
    use should_reconfigure_legacy_vaapi_bitrate_with_cooldown as reconfig;

    let init = 20_000;
    let mut cur = 5_400;
    // Cut to 5.4 Mbps just occurred at t = 1.0 s.
    let mut last_reconfig_us = 1_000_000u64;
    let steps = [
        (1_150_000u64, 9_500u32),
        (1_300_000, 11_900),
        (1_450_000, 14_800),
        (1_600_000, 18_500),
        (1_750_000, 23_200),
        (1_900_000, 30_900),
        (2_000_000, 35_000),
    ];
    let mut fired = Vec::new();
    for (now_us, target) in steps {
        if reconfig(cur, target, init, now_us.saturating_sub(last_reconfig_us)) {
            cur = target;
            last_reconfig_us = now_us;
            fired.push((now_us, target));
        }
    }
    // Instead of a 6-IDR storm across 1.0 s, everything coalesces into a single jump to 35 Mbps.
    assert_eq!(fired, vec![(2_000_000, 35_000)]);
}

#[cfg(test)]
#[test]
fn legacy_vaapi_small_downward_cut_coalescing_and_fast_escape_below_4mbps() {
    use should_reconfigure_legacy_vaapi_bitrate_with_cooldown as reconfig;

    let init = 20_000;
    // Small (< 20%) downward trims coalesce inside 250 ms.
    assert!(!reconfig(20_000, 17_000, init, 100_000));
    assert!(!reconfig(20_000, 16_001, init, 249_999));
    assert!(reconfig(20_000, 17_000, init, 250_000));
    // Steep (>= 20%) cuts or hitting <= 1_500 kbps apply immediately inside 250 ms.
    assert!(reconfig(20_000, 16_000, init, 20_000));
    assert!(reconfig(1_800, 1_500, init, 20_000));
    assert!(reconfig(900, 750, init, 20_000));

    // Fast escape below 4 Mbps: >= 2x doubling bypasses 1.0 s cooldown; non-doubling waits 1.0 s.
    assert!(reconfig(750, 1_500, init, 100_000));
    assert!(reconfig(1_500, 3_000, init, 100_000));
    assert!(reconfig(3_000, 6_000, init, 100_000));
    assert!(reconfig(3_500, 20_000, init, 100_000));
    assert!(!reconfig(1_500, 2_400, init, 100_000));
    assert!(reconfig(1_500, 2_400, init, 1_000_000));
    // Above 4 Mbps, even >= 2x waits 1.0 s cooldown.
    assert!(!reconfig(6_000, 20_000, init, 100_000));
    assert!(reconfig(6_000, 20_000, init, 1_000_000));
}

#[cfg(test)]
#[test]
fn resolve_capture_video_mode_defaults_to_60_and_honors_up_to_120_fps() {
    let default_mode = resolve_capture_video_mode(1920, 1080, None, None);
    assert_eq!(
        (default_mode.width, default_mode.height, default_mode.fps),
        (1920, 1080, 60)
    );

    let cap_120_default = resolve_capture_video_mode(
        1920,
        1080,
        None,
        Some(ReceiverVideoCapability::hevc_4k120()),
    );
    assert_eq!(
        (
            cap_120_default.width,
            cap_120_default.height,
            cap_120_default.fps
        ),
        (1920, 1080, 120)
    );

    let req_120 = VideoModeRequest {
        width: 1920,
        height: 1080,
        fps: 120,
    };
    let mode_120 = resolve_capture_video_mode(1920, 1080, Some(req_120), None);
    assert_eq!(
        (mode_120.width, mode_120.height, mode_120.fps),
        (1920, 1080, 120)
    );

    let clamped_60 = resolve_capture_video_mode(
        1920,
        1080,
        Some(req_120),
        Some(ReceiverVideoCapability::hevc_1080p60()),
    );
    assert_eq!(
        (clamped_60.width, clamped_60.height, clamped_60.fps),
        (1920, 1080, 60)
    );

    let req_240 = VideoModeRequest {
        width: 1920,
        height: 1080,
        fps: 240,
    };
    let capped_120 = resolve_capture_video_mode(1920, 1080, Some(req_240), None);
    assert_eq!(
        (capped_120.width, capped_120.height, capped_120.fps),
        (1920, 1080, 120)
    );
}

#[cfg(test)]
#[test]
fn pipewire_idr_guard_prevents_startup_and_async_double_idrs_with_timeout_fallback() {
    let mut guard = PipeWireIdrGuard::new();
    // 1. Fresh pipeline emits frame #1 as an automatic IDR: a 20 ms recv_timeout poll before
    //    frame #1 exits `appsink` must NEVER dispatch a duplicate startup IDR on frame #2.
    assert!(!guard.request_or_retry_dispatch(true, 20_000));
    assert!(!guard.request_or_retry_dispatch(false, 200_000));

    // Once frame #1 (IDR) exits `appsink`, the startup request is satisfied and cleared.
    guard.note_frame_emitted(true);
    assert!(!guard.request_or_retry_dispatch(false, 220_000));
    assert!(guard.request_or_retry_dispatch(true, 300_000));

    // 2. Async `force_keyframe()` takes ~16–35 ms to exit `appsink`: intervening P-frame polls
    //    within 150 ms must not dispatch a second back-to-back IDR.
    guard.note_dispatched(300_000);
    assert!(!guard.request_or_retry_dispatch(true, 316_000));
    guard.note_frame_emitted(false); // pre-queued P-frame exits `appsink`
    assert!(!guard.request_or_retry_dispatch(false, 333_000));
    assert!(!guard.request_or_retry_dispatch(false, 449_999));

    // Once the single requested IDR emerges, the in-flight guard and pending request clear.
    guard.note_frame_emitted(true);
    assert!(!guard.request_or_retry_dispatch(false, 340_000));

    // 3. One-shot manual recovery request suppressed by an upward reconfig on an idle desktop
    //    (where `mem::take` already consumed the one-shot request and no IDR emerges): the
    //    pending request MUST be preserved and trigger an explicit retry once 150 ms elapses.
    guard.note_reconfig(500_000);
    assert!(!guard.request_or_retry_dispatch(true, 510_000)); // one-shot arrives and is retained
    assert!(!guard.request_or_retry_dispatch(false, 649_999)); // still in 150 ms reconfig window
    assert!(guard.request_or_retry_dispatch(false, 650_000)); // fires retry without re-request!
    // If encoder accepts the retry, `note_dispatched` clears pending so idle polls don't spam.
    guard.note_dispatched(650_000);
    assert!(!guard.request_or_retry_dispatch(false, 900_000));

    // 4. Rebuilt encoder re-arms the initial automatic IDR suppression and clears stale pending.
    guard.note_reconfig(950_000);
    assert!(!guard.request_or_retry_dispatch(true, 960_000));
    guard.note_encoder_rebuilt();
    assert!(!guard.request_or_retry_dispatch(false, 1_200_000));
    guard.note_frame_emitted(true);
    assert!(!guard.request_or_retry_dispatch(false, 1_220_000));
    assert!(guard.request_or_retry_dispatch(true, 1_220_000));
}

#[cfg(test)]
#[test]
fn resolve_virtual_display_geometry_selects_hidpi_for_retina_modes() {
    // Retina-class multiples of 4 run at native 2.0x HiDPI in both landscape and portrait.
    assert_eq!(
        resolve_virtual_display_geometry(2160, 1620),
        (true, 1080, 810, 2000)
    );
    assert_eq!(
        resolve_virtual_display_geometry(1620, 2160),
        (true, 810, 1080, 2000)
    );
    assert_eq!(
        resolve_virtual_display_geometry(2360, 1640),
        (true, 1180, 820, 2000)
    );
    assert_eq!(
        resolve_virtual_display_geometry(2732, 2048),
        (true, 1366, 1024, 2000)
    );
    assert_eq!(
        resolve_virtual_display_geometry(3024, 1964),
        (true, 1512, 982, 2000)
    );
    assert_eq!(
        resolve_virtual_display_geometry(3840, 2160),
        (true, 1920, 1080, 2000)
    );
    assert_eq!(
        resolve_virtual_display_geometry(2000, 1200),
        (true, 1000, 600, 2000)
    );
    assert_eq!(
        resolve_virtual_display_geometry(1200, 2000),
        (true, 600, 1000, 2000)
    );

    // 1080p (landscape & portrait), smaller modes, and non-multiples-of-4 stay at 1.0x.
    assert_eq!(
        resolve_virtual_display_geometry(1920, 1080),
        (false, 1920, 1080, 1000)
    );
    assert_eq!(
        resolve_virtual_display_geometry(1080, 1920),
        (false, 1080, 1920, 1000)
    );
    assert_eq!(
        resolve_virtual_display_geometry(1280, 720),
        (false, 1280, 720, 1000)
    );
    assert_eq!(
        resolve_virtual_display_geometry(2002, 1200),
        (false, 2002, 1200, 1000)
    );
    assert_eq!(
        resolve_virtual_display_geometry(2000, 1202),
        (false, 2000, 1202, 1000)
    );
    assert_eq!(
        resolve_virtual_display_geometry(2161, 1620),
        (false, 2161, 1620, 1000)
    );
    assert_eq!(
        resolve_virtual_display_geometry(2160, 1621),
        (false, 2160, 1621, 1000)
    );
}

#[cfg(test)]
#[test]
fn virtual_display_bounds_refresh_interval_uses_50ms_retry_and_500ms_refresh() {
    assert_eq!(virtual_display_bounds_refresh_interval_us(false), 50_000);
    assert_eq!(virtual_display_bounds_refresh_interval_us(true), 500_000);
}
