//! Blocking capture + hardware encode loop for the pinned host streamer.

use std::sync::Arc;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::sync::atomic::Ordering;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::time::{Duration, Instant};

use crate::host_streamer::HostCursor;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use plugged_in_media::abr::AdaptiveFps;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use plugged_in_media::{
    ColorMatrix, IdleDecision, IdleDetector, MediaError, PixelFormat, VideoModeRequest,
    clamp_negotiated_video_mode, now_monotonic_us,
};
use plugged_in_media::{EncodedFrame, ReceiverVideoCapability};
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
pub(super) struct PrewarmedHostEncoder<E = LinuxVaapiHevcEncoder>(E);

#[cfg(target_os = "linux")]
impl<E> PrewarmedHostEncoder<E> {
    fn into_matching(
        mut self,
        cfg: EncoderConfig,
        set_bitrate: impl FnOnce(&mut E, u32) -> Result<(), MediaError>,
    ) -> Option<E> {
        // AppSrc caps fix all three values, including the framerate.
        if cfg.width != LINUX_STARTUP.width
            || cfg.height != LINUX_STARTUP.height
            || cfg.fps != LINUX_STARTUP.fps
        {
            return None;
        }
        if cfg.target_bitrate_bps != LINUX_STARTUP.target_bitrate_bps {
            set_bitrate(&mut self.0, cfg.target_bitrate_bps / 1_000).ok()?;
        }
        Some(self.0)
    }
}

#[cfg(target_os = "linux")]
pub(super) fn prewarm_host_encoder(source: HostSourceMode) -> Option<PrewarmedHostEncoder> {
    plugged_in_media::linux::prewarm_vaapi_encoder_plugins();
    if source != HostSourceMode::Synthetic {
        return None;
    }
    // Request PLAYING but submit no pixels. The first real frame remains the initial IDR.
    LinuxVaapiHevcEncoder::new(LINUX_STARTUP, LinuxEncoderSource::AppSrcNv12)
        .ok()
        .map(PrewarmedHostEncoder)
}

#[cfg(not(target_os = "linux"))]
pub(super) struct PrewarmedHostEncoder;
// The shared startup owner explicitly drops its slot on cancellation. Other
// platforms keep their warm encoder in the platform cache, outside this slot.
#[cfg(not(target_os = "linux"))]
impl Drop for PrewarmedHostEncoder {
    fn drop(&mut self) {}
}

#[cfg(not(target_os = "linux"))]
pub(super) fn prewarm_host_encoder(_source: HostSourceMode) -> Option<PrewarmedHostEncoder> {
    plugged_in_media::prewarm_platform_encoder_async();
    None
}

/// Per-loop `CappedRecovery` + stress-sweep hooks shared by the macOS and Linux encoder loops.
pub(super) struct EncoderWanHooks {
    clamp: Arc<RelayClampGovernor>,
    stress: Arc<StressController>,
}

#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
impl EncoderWanHooks {
    pub(super) fn new(clamp: Arc<RelayClampGovernor>, stress: Arc<StressController>) -> Self {
        Self { clamp, stress }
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

    /// Pre-encode minimum frame interval (nanoseconds) for live Linux PipeWire capture.
    ///
    /// - Legacy 60 Hz direct sessions keep the zero-overhead pass-through.
    /// - Otherwise cap the independently negotiated PipeWire source at the active rate.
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
        } else if native_fps == 60 {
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

/// Decide whether to apply a dynamic `vah265enc` VBR bitrate change.
///
/// GStreamer `vah265enc` triggers a full VA-API encoder reconfig + IDR keyframe (~100+ KB on
/// 1080p desktop) on every `g_object_set("bitrate", ...)`. Under VBR, congestion step-downs and
/// recovery back up to `initial_kbps` always apply immediately, while probing increases above
/// `initial_kbps` defer until actual encoded throughput approaches the current VBR ceiling
/// (`>= 50%` utilized).
#[cfg(any(target_os = "linux", test))]
fn should_reconfigure_vaapi_vbr_bitrate(
    cur_kbps: u32,
    target_kbps: u32,
    initial_kbps: u32,
    actual_1s_kbps: u32,
) -> bool {
    if target_kbps == cur_kbps {
        return false;
    }
    if target_kbps < cur_kbps || cur_kbps < initial_kbps {
        return true;
    }
    actual_1s_kbps.saturating_mul(2) >= cur_kbps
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
    cursor: HostCursor,
    bulk_pressure: Option<BulkPressureFeed>,
    initial_bitrate_kbps: u32,
    high_entropy_synthetic: bool,
    vt_data_rate_limits_mode: VtDataRateLimitsMode,
    receiver_video_capability: ReceiverVideoCapability,
    prestarted_capture: Option<super::host::PrestartedMonitorCapture>,
    wan_hooks: EncoderWanHooks,
    renderer: Option<super::host::SyntheticRenderer>,
) -> Result<(), String> {
    #[cfg(not(target_os = "linux"))]
    let _ = renderer;
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let _ = receiver_video_capability;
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
            generate_high_entropy_test_card_with_format,
        };

        let _ = prestarted_capture;
        let _latency_guard = plugged_in_platform::LatencyCriticalGuard::acquire();
        plugged_in_media::apple::elevate_media_thread_qos();

        let clamped = clamp_negotiated_video_mode(
            VideoModeRequest {
                width: 1920,
                height: 1080,
                fps: receiver_video_capability.max_fps.clamp(30, 120),
            },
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
        let mut fast_test_card = (source == HostSourceMode::Synthetic && !high_entropy_synthetic)
            .then(|| FastTestCardNv12Generator::new(width, height));
        let mut synth_pb_ring = if source == HostSourceMode::Synthetic {
            Some([
                MacPixelBuffer::new_with_format(
                    width,
                    height,
                    PixelFormat::Nv12,
                    ColorMatrix::Bt709Full,
                )
                .map_err(|e| format!("macOS synthetic pixel buffer[0] alloc failed: {e}"))?,
                MacPixelBuffer::new_with_format(
                    width,
                    height,
                    PixelFormat::Nv12,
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
            pixel_format: PixelFormat::Nv12,
            matrix: ColorMatrix::Bt709Full,
            data_rate_limit_multiplier: drl_mult,
        };
        let mut encoder = MacHevcEncoder::take_prewarmed_or_new(enc_cfg)
            .map_err(|e| format!("macOS VT encoder init failed: {e}"))?;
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

        let _virtual_display = if source == HostSourceMode::Virtual {
            let vd = MacVirtualDisplay::new(VirtualDisplayConfig {
                width,
                height,
                refresh_hz: f64::from(fps),
                hi_dpi: false,
                name: "Plugged-In Virtual Display".into(),
                serial_num: 1,
            })
            .map_err(|e| format!("macOS virtual display failed: {e}"))?;
            // Cursor sampling follows the captured virtual display.
            active_display_id.store(vd.display_id(), Ordering::Release);
            Some(vd)
        } else {
            None
        };

        let capturer = if source != HostSourceMode::Synthetic {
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
            let cap = MacScreenCapturer::start(cap_cfg, None)
                .map_err(|e| format!("macOS ScreenCaptureKit failed: {e}"))?;
            Some(cap)
        } else {
            None
        };

        // Emit real frame #1 directly as the initial IDR instead of an unpresented dummy frame #0
        // so TTFF does not pay for encoding, sending, and discarding a throwaway warm-up AU.
        let mut idle_detector = IdleDetector::new();
        let mut frame_id: u32 = 1;
        let mut synth_capture_seq: u64 = 0;
        let mut prev_overwritten: u64 = 0;
        let mut desired_kbps: u32 = initial_bitrate_kbps;
        let mut applied_kbps: u32 = initial_bitrate_kbps;
        let mut paced_pending = false;
        let mut next_capture_us = 0u64;

        while !stop_flag.load(Ordering::Relaxed) {
            let loop_start = Instant::now();
            let captured_frame = if let Some(ref cap) = capturer {
                let frame = cap.recv_timeout(Duration::from_millis(20));
                let now_overwritten = cap.frames_overwritten();
                if now_overwritten > prev_overwritten {
                    let delta = now_overwritten - prev_overwritten;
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
            let is_idle = capturer.is_some() && captured_frame.is_none();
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
            let force_kf = frame_id == 1
                || action.is_some_and(|a| a.force_keyframe)
                || wan_hooks.stress_keyframe();
            let fec_group = action.map_or(8, |a| a.fec_group_size);
            let mut input_seq = last_injected_input_seq.load(Ordering::Acquire);
            let active_fps = if fps > 60 { adaptive.ceiling() } else { fps };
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
            let mut enc_start_us = now_monotonic_us();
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
                    if (force_kf || refresh_paced)
                        && !wan_hooks.clamp.video_paused()
                        && let Some(ref cap) = capturer
                        && let Some(last_pb) = cap.last_complete_frame()
                    {
                        paced_pending = false;
                        Some((
                            0,
                            encoder.encode_pixel_buffer_with_meta(
                                &last_pb, frame_id, 0, now_us, now_us, input_seq, force_kf,
                            ),
                        ))
                    } else {
                        None
                    }
                } else if !wan_hooks.admit(now_us, force_kf) {
                    None
                } else {
                    if force_kf {
                        idle_detector.invalidate();
                    }
                    let high_entropy_buf = high_entropy_synthetic.then(|| {
                        generate_high_entropy_test_card_with_format(
                            width,
                            height,
                            frame_id,
                            PixelFormat::Nv12,
                        )
                        .0
                    });
                    let planes = if let Some(ref yuv) = high_entropy_buf {
                        yuv.planes()
                    } else {
                        fast_test_card
                            .as_mut()
                            .expect("fast test card initialized for synthetic mode")
                            .render(frame_id)
                    };
                    if idle_detector.inspect_nv12(planes, force_kf) == IdleDecision::SkipIdle {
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
                                force_kf,
                            )
                        });
                        Some((synth_capture_seq, encoded))
                    }
                };

            if let Some((cap_seq, res)) = encode_attempt {
                match res {
                    Ok(ef) => {
                        let sent_id = ef.frame_id;
                        let sent_kf = ef.is_keyframe;
                        if frame_tx
                            .blocking_send((ef, fec_group, enc_start_us))
                            .is_err()
                        {
                            break;
                        }
                        if let Ok(mut g) = abr.lock() {
                            g.note_frame_sent(now_monotonic_us(), sent_id, sent_kf);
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
                    }
                }
            }
            if capturer.is_none() {
                wait_frame_period_or_input_wake(
                    loop_start,
                    wan_hooks.base_period(frame_period(active_fps)),
                    &wan_hooks.clamp,
                    if fps == 60 {
                        MIN_INPUT_WAKE_INTERVAL
                    } else {
                        frame_period(active_fps)
                    },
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
        };
        use plugged_in_platform::linux::{LinuxScreenCastSession, ScreenCastMode};

        // Linux cursor sampling always targets the default display.
        let _ = &active_display_id;
        let mut prestarted_capture = prestarted_capture;
        let mut prewarmed = None;
        let mut capture: Option<LinuxScreenCastSession> = None;
        let (width, height, enc_source) = if source != HostSourceMode::Synthetic {
            let mode = if source == HostSourceMode::Virtual {
                ScreenCastMode::Virtual
            } else {
                ScreenCastMode::Monitor
            };
            // Single cursor owner: `EMBEDDED` when embedded in video, `HIDDEN`/`METADATA` only
            // when the `PICR` overlay owns the cursor.
            let mut sc = if mode == ScreenCastMode::Monitor
                && let Some(pending) = prestarted_capture.and_then(|p| p.into_linux_pending())
            {
                pending
                    .finish(Some(stop_flag.as_ref()))
                    .map_err(|e| format!("Linux ScreenCast failed: {e}"))?
            } else {
                LinuxScreenCastSession::start_for_stream(
                    mode,
                    cursor.requested,
                    cursor.external,
                    Some(stop_flag.as_ref()),
                )
                .map_err(|e| format!("Linux ScreenCast failed: {e}"))?
            };
            stats.store_cursor_decision(cursor.finish_linux(&sc));
            let (sw, sh) = sc.size();
            let node_id = sc.node_id();
            let fd = sc
                .take_pipewire_fd()
                .ok_or_else(|| "Linux ScreenCast missing PipeWire FD".to_owned())?;
            capture = Some(sc);
            (sw, sh, LinuxEncoderSource::PipeWire { fd, node_id })
        } else {
            prewarmed = prestarted_capture
                .as_mut()
                .and_then(|p| p.take_prewarmed_encoder());
            (
                LINUX_STARTUP.width,
                LINUX_STARTUP.height,
                LinuxEncoderSource::AppSrcNv12,
            )
        };

        let clamped = clamp_negotiated_video_mode(
            VideoModeRequest {
                width,
                height,
                fps: receiver_video_capability.max_fps.clamp(30, 120),
            },
            receiver_video_capability,
        );
        let width = clamped.width;
        let height = clamped.height;
        let fps = clamped.fps;
        let mut adaptive = AdaptiveFps::new(fps);
        stats.width.store(width, Ordering::Release);
        stats.height.store(height, Ordering::Release);
        let startup_kbps = wan_hooks.effective_kbps(initial_bitrate_kbps);
        stats.bitrate_kbps.store(startup_kbps, Ordering::Release);

        let is_pipewire = matches!(enc_source, LinuxEncoderSource::PipeWire { .. });
        let enc_cfg = EncoderConfig {
            width,
            height,
            fps,
            target_bitrate_bps: startup_kbps.saturating_mul(1_000),
            ..LINUX_STARTUP
        };
        let _ = vt_data_rate_limits_mode;
        // An idle AppSrc cannot have output. A queued error or a closed reader
        // means PLAYING failed asynchronously during the handshake.
        let mut encoder = prewarmed
            .filter(|warm| warm.0.recv_timeout(Duration::ZERO).is_none())
            .and_then(|warm| warm.into_matching(enc_cfg, LinuxVaapiHevcEncoder::set_bitrate_kbps))
            .map_or_else(|| LinuxVaapiHevcEncoder::new(enc_cfg, enc_source), Ok)
            .map_err(|e| format!("Linux VA-API encoder init failed: {e}"))?;
        let mut active_fps = fps.min(60);
        if is_pipewire {
            // Sample `last_injected_input_seq` at PipeWire buffer ingress (before encode).
            encoder.set_input_seq_source(Arc::clone(&last_injected_input_seq));
            // Enforce pre-encode relay FPS admission before `vapostproc` + `vah265enc`
            // (`0` on direct paths for zero-overhead 60 fps pass-through).
            encoder.set_pre_encode_min_interval_ns(
                wan_hooks.live_pre_encode_min_interval_ns(fps, active_fps),
            );
        }

        // Emit real frame #1 directly as the initial IDR instead of dummy frame #0 `prewarm()`.
        let mut idle_detector = IdleDetector::new();
        let mut renderer = renderer;
        let mut fast_test_card = (!is_pipewire && !high_entropy_synthetic && renderer.is_none())
            .then(|| FastTestCardNv12Generator::new(width, height));
        let mut frame_id: u32 = 1;
        let mut synth_capture_seq: u64 = 0;
        let mut prev_pw_capture_seq: u64 = 0;
        // Rolling 1 s window of actual encoded bytes `(ts_us, wire_bytes)` used to avoid
        // destructive `vah265enc` VBR ceiling reconfig IDRs when actual rate is far below ceiling.
        let mut recent_encoded_bytes: std::collections::VecDeque<(u64, usize)> =
            std::collections::VecDeque::with_capacity(64);
        let mut recent_encoded_sum: usize = 0;
        let mut desired_abr_kbps: u32 = initial_bitrate_kbps;

        // AppSrc can configure the next submission synchronously. PipeWire already owns
        // its buffers, so keep polling after receive and never discard an encoded frame.
        let mut apply_action = |action: Option<GatePollAction>,
                                encoder: &mut LinuxVaapiHevcEncoder,
                                idle: &mut IdleDetector,
                                recent_bytes: usize,
                                active_fps: u32| {
            if let Some(kbps) = action.and_then(|act| act.set_bitrate_kbps) {
                desired_abr_kbps = kbps;
            }
            let target = wan_hooks.effective_kbps(desired_abr_kbps);
            let actual =
                ((recent_bytes as u64).saturating_mul(8) / 1_000).min(u64::from(u32::MAX)) as u32;
            let reconfigured = should_reconfigure_vaapi_vbr_bitrate(
                encoder.current_bitrate_kbps(),
                target,
                initial_bitrate_kbps,
                actual,
            ) && encoder.set_bitrate_kbps(target).is_ok();
            if reconfigured {
                stats
                    .bitrate_kbps
                    .store(encoder.current_bitrate_kbps(), Ordering::Release);
            }
            if is_pipewire {
                // Keep the GStreamer `pwsrc:src` pre-encode admission gate synchronized with
                // live `RelayClampGovernor` clamp/lift transitions BEFORE recovery IDR arming.
                encoder.set_pre_encode_min_interval_ns(
                    wan_hooks.live_pre_encode_min_interval_ns(fps, active_fps),
                );
            }
            let stress_idr = wan_hooks.stress_keyframe();
            let recovery = stress_idr || action.is_some_and(|act| act.force_keyframe);
            if recovery {
                // A reconfiguration IDR still needs pixels on an unchanged desktop.
                idle.invalidate();
                if needs_explicit_vaapi_idr(is_pipewire, reconfigured) {
                    let _ = encoder.force_keyframe();
                }
            }
            recovery
        };

        while !stop_flag.load(Ordering::Relaxed) {
            if capture
                .as_ref()
                .is_some_and(LinuxScreenCastSession::cursor_failed)
            {
                return Err("PipeWire cursor stream stopped".into());
            }
            let loop_start = Instant::now();
            let mut input_seq = last_injected_input_seq.load(Ordering::Acquire);
            let mut enc_start_us = now_monotonic_us();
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
                    false,
                    bulk_pressure.as_ref(),
                    &mut adaptive,
                    wan_hooks.clamp.is_relayed(),
                );
                if fps > 60 {
                    active_fps = adaptive.ceiling();
                }
                recovery = apply_action(
                    action,
                    &mut encoder,
                    &mut idle_detector,
                    recent_encoded_sum,
                    active_fps,
                );
            }
            let encode_attempt: Option<Result<EncodedFrame, MediaError>> = if is_pipewire {
                // Pre-encode relay FPS admission runs inside the GStreamer `pwsrc:src` pad probe
                // BEFORE `vapostproc` + `vah265enc`; never drop already-encoded HEVC frames here.
                encoder.set_pre_encode_min_interval_ns(
                    wan_hooks.live_pre_encode_min_interval_ns(fps, active_fps),
                );
                encoder.recv_timeout(Duration::from_millis(20))
            } else if !wan_hooks.admit(now_monotonic_us(), frame_id == 1) {
                None
            } else {
                let force_kf = frame_id == 1;
                if force_kf {
                    // Frame #1 is the first frame entering a fresh `vah265enc` pipeline and is
                    // already an IDR with VPS/SPS/PPS; skip redundant `force_keyframe()`.
                    idle_detector.invalidate();
                }
                let generated = if let Some(render) = &mut renderer {
                    Some(render(width, height, frame_id))
                } else {
                    high_entropy_synthetic.then(|| {
                        generate_high_entropy_test_card_with_format(
                            width,
                            height,
                            frame_id,
                            PixelFormat::Nv12,
                        )
                        .0
                    })
                };
                let planes = if let Some(ref yuv) = generated {
                    yuv.planes()
                } else {
                    fast_test_card
                        .as_mut()
                        .expect("fast test card initialized for synthetic mode")
                        .render(frame_id)
                };
                if idle_detector.inspect_nv12(planes, force_kf) == IdleDecision::SkipIdle {
                    None
                } else {
                    synth_capture_seq = synth_capture_seq.wrapping_add(1);
                    let cap_ts = now_monotonic_us();
                    input_seq = last_injected_input_seq.load(Ordering::Acquire);
                    enc_start_us = cap_ts;
                    Some(encoder.encode_nv12_with_meta(
                        planes,
                        frame_id,
                        synth_capture_seq,
                        cap_ts,
                        cap_ts,
                        input_seq,
                    ))
                }
            };
            let now_us = now_monotonic_us();
            // Account for the pipeline's automatic first IDR before the first
            // poll so it does not trigger a duplicate IDR on frame two.
            if let Some(Ok(ref ef)) = encode_attempt {
                let wire_bytes = ef.hvcc_payload.len();
                recent_encoded_bytes.push_back((now_us, wire_bytes));
                recent_encoded_sum = recent_encoded_sum.saturating_add(wire_bytes);
                if let Ok(mut g) = abr.lock() {
                    g.note_frame_sent(now_us, ef.frame_id, ef.is_keyframe);
                }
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
                let is_idle = is_pipewire && encode_attempt.is_none();
                action = poll_abr_and_publish(
                    &abr,
                    now_us,
                    is_idle,
                    bulk_pressure.as_ref(),
                    &mut adaptive,
                    wan_hooks.clamp.is_relayed(),
                );
                if fps > 60 {
                    active_fps = adaptive.ceiling();
                }
                apply_action(
                    action,
                    &mut encoder,
                    &mut idle_detector,
                    recent_encoded_sum,
                    active_fps,
                );
            } else if recovery
                && !matches!(&encode_attempt, Some(Ok(ef)) if ef.is_keyframe)
                && let Ok(mut gate) = abr.lock()
            {
                // Admission can defer a frame, and a driver may ignore a reconfiguration
                // request. Retry on the next poll without dropping an encoded reference.
                gate.request_manual_keyframe();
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
                            if ef.capture_seq > 0 {
                                prev_pw_capture_seq = ef.capture_seq;
                            }
                        }
                        let frame_enc_start = if is_pipewire {
                            ef.capture_ts_us
                        } else {
                            enc_start_us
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
                        if is_pipewire && matches!(e, MediaError::Unavailable(_)) {
                            return Err(format!("Linux VA-API encoder pipeline failed: {e}"));
                        }
                    }
                }
            }
            if !is_pipewire {
                wait_frame_period_or_input_wake(
                    loop_start,
                    wan_hooks.base_period(frame_period(active_fps)),
                    &wan_hooks.clamp,
                    if fps == 60 {
                        MIN_INPUT_WAKE_INTERVAL
                    } else {
                        frame_period(active_fps)
                    },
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

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    use super::{should_reconfigure_vaapi_vbr_bitrate, wait_frame_period_or_input_wake};

    #[cfg(target_os = "linux")]
    mod prewarm {
        use super::super::{
            EncoderConfig, HostSourceMode, LINUX_STARTUP, MediaError, PrewarmedHostEncoder,
            prewarm_host_encoder,
        };
        use std::sync::Arc;

        #[test]
        fn matching_caps_reuse_and_apply_only_changed_bitrate() {
            let warm = PrewarmedHostEncoder(20_000);
            let unchanged = warm.into_matching(LINUX_STARTUP, |_, _| panic!("redundant update"));
            assert_eq!(unchanged, Some(20_000));
            let relay = EncoderConfig {
                target_bitrate_bps: 1_500_000,
                ..LINUX_STARTUP
            };
            let updated = PrewarmedHostEncoder(20_000).into_matching(relay, |rate, kbps| {
                *rate = kbps;
                Ok(())
            });
            assert_eq!(updated, Some(1_500));
            assert!(
                PrewarmedHostEncoder(())
                    .into_matching(relay, |_, _| {
                        Err(MediaError::Unavailable("update failed".into()))
                    })
                    .is_none()
            );
        }

        #[test]
        fn fixed_caps_mismatch_releases_pipeline_before_fallback() {
            for (width, height, fps) in [(1280, 1080, 60), (1920, 720, 60), (1920, 1080, 120)] {
                let owner = Arc::new(());
                let warm = PrewarmedHostEncoder(Arc::clone(&owner));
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
            drop(PrewarmedHostEncoder(Arc::clone(&owner)));
            assert_eq!(Arc::strong_count(&owner), 1);
        }

        #[test]
        fn startup_is_optional_on_headless_linux() {
            assert!(prewarm_host_encoder(HostSourceMode::Display).is_none());
            assert!(prewarm_host_encoder(HostSourceMode::Virtual).is_none());
            let warm = prewarm_host_encoder(HostSourceMode::Synthetic);
            if !std::path::Path::new("/dev/dri/renderD128").exists() {
                assert!(warm.is_none());
            }
            drop(warm);
        }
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
        // Recovery back up toward initial ceiling ALWAYS applies immediately.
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
        assert!(clamp.observe(relay, &NetworkPath::Idle));
        assert_eq!(remaining(16, 20, false), Duration::from_micros(13_333));
        assert!(clamp.observe(CarrierTier::IrohDirect, &NetworkPath::DirectLan));
        // Lift before parking or during the wait uses the same loop start.
        assert_eq!(remaining(16, 20, false), Duration::ZERO);
        assert_eq!(remaining(16, 6, false), ms(10));
        assert_eq!(remaining(50, 20, false), ms(30));
        assert_eq!(remaining(16, 2, true), ms(2));
        assert_eq!(remaining(16, 6, true), Duration::ZERO);
        // A re-clamp before the waiter runs supersedes the earlier signal.
        assert!(clamp.observe(relay, &NetworkPath::Idle));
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
        assert!(clamp.observe(relay, &NetworkPath::Idle));
        assert_eq!(
            hooks.live_pre_encode_min_interval_ns(60, 60),
            crate::relay_clamp::RELAYED_MIN_FRAME_INTERVAL_US * 1_000
        );

        assert_eq!(hooks.live_pre_encode_min_interval_ns(120, 120), 33_333_000);
        // Immediate lift back to DirectLan restores unclamped pass-through.
        assert!(clamp.observe(CarrierTier::IrohDirect, &NetworkPath::DirectLan));
        assert_eq!(hooks.live_pre_encode_min_interval_ns(60, 60), 0);

        // Tailscale DERP also engages pre-encode 30 fps clamp; direct lifts immediately.
        assert!(clamp.observe(
            CarrierTier::TailscaleRelay,
            &NetworkPath::TailscaleDerp {
                region: "dub".into(),
            }
        ));
        assert_eq!(
            hooks.live_pre_encode_min_interval_ns(60, 60),
            crate::relay_clamp::RELAYED_MIN_FRAME_INTERVAL_US * 1_000
        );
        assert!(clamp.observe(CarrierTier::TailscaleDirect, &NetworkPath::TailscaleDirect));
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
        assert!(pause_clamp.observe(CarrierTier::DirectLan, &NetworkPath::DirectLan));
        assert_eq!(pause_hooks.live_pre_encode_min_interval_ns(60, 60), 0);
    }
}
