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

/// Decide whether to apply a live VA-API `set_bitrate_kbps` reconfiguration in the legacy
/// capture loop. Downward cuts apply immediately (congestion protection); upward ramps are
/// coalesced when already at or above 50% of `initial_kbps` so tiny `< 15%` / `< 500 kbps`
/// ticks do not trigger unnecessary `vah265enc` reconfig IDRs.
#[cfg(any(target_os = "linux", test))]
fn should_reconfigure_legacy_vaapi_bitrate(
    cur_kbps: u32,
    target_kbps: u32,
    initial_kbps: u32,
) -> bool {
    if target_kbps == cur_kbps {
        return false;
    }
    if target_kbps < cur_kbps {
        return true;
    }
    if cur_kbps < initial_kbps / 2 {
        return target_kbps >= initial_kbps / 2
            || target_kbps.saturating_mul(2) >= cur_kbps.saturating_mul(3);
    }
    let delta = target_kbps.saturating_sub(cur_kbps);
    (delta >= 500 && target_kbps.saturating_mul(100) >= cur_kbps.saturating_mul(115))
        || (cur_kbps < initial_kbps && target_kbps >= initial_kbps && delta >= 500)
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
            LinuxEncoderSource::PipeWire { fd, node_id }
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

        let clamped_mode = resolve_capture_video_mode(
            1920,
            1080,
            requested_video_mode,
            receiver_video_capability,
        );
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

        let _virtual_display = if source == HostSourceMode::Virtual {
            match MacVirtualDisplay::new(VirtualDisplayConfig {
                width,
                height,
                refresh_hz: f64::from(fps),
                hi_dpi: false,
                name: "Plugged-In Virtual Display".into(),
                serial_num: 1,
            }) {
                Ok(vd) => {
                    // Cursor sampling follows the captured virtual display.
                    active_display_id.store(vd.display_id(), Ordering::Release);
                    Some(vd)
                }
                Err(e) => {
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
            None
        };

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
                Ok(cap) => Some(cap),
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
            let is_idle = capturer.is_some() && captured_frame.is_none();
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
                        (sw, sh, LinuxEncoderSource::PipeWire { fd, node_id })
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

        let is_pipewire = matches!(enc_source, LinuxEncoderSource::PipeWire { .. });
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
            let is_idle = is_pipewire && encode_attempt.is_none();
            let action = abr.lock().map(|mut a| a.poll_action(now_us, is_idle)).ok();
            if let Some(act) = action {
                let mut reconfigured = false;
                if let Some(kbps) = act.set_bitrate_kbps
                    && should_reconfigure_legacy_vaapi_bitrate(
                        encoder.current_bitrate_kbps(),
                        kbps,
                        initial_bitrate_kbps,
                    )
                    && encoder.set_bitrate_kbps(kbps).is_ok()
                {
                    reconfigured = true;
                    host.on_host_abr(encoder.current_bitrate_kbps(), act.fec_group_size);
                }
                if act.force_keyframe && (is_pipewire || !reconfigured) {
                    let _ = encoder.force_keyframe();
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
                        let sent_id = ef.frame_id;
                        let sent_kf = ef.is_keyframe;
                        if frame_tx
                            .blocking_send((ef, fec_group, frame_enc_start))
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
    // Any downward cut applies immediately for congestion protection.
    assert!(should_reconfigure_legacy_vaapi_bitrate(init, 19_900, init));
    assert!(should_reconfigure_legacy_vaapi_bitrate(init, 750, init));
    // When >= 50% of initial bitrate, tiny upward ticks (< 15% or < 500 kbps) are coalesced.
    assert!(!should_reconfigure_legacy_vaapi_bitrate(12_000, 12_400, init));
    assert!(!should_reconfigure_legacy_vaapi_bitrate(12_000, 13_500, init));
    assert!(!should_reconfigure_legacy_vaapi_bitrate(19_700, 20_000, init));
    // Significant upward jumps (>= 15% and >= 500 kbps) apply.
    assert!(should_reconfigure_legacy_vaapi_bitrate(12_000, 13_800, init));
    assert!(should_reconfigure_legacy_vaapi_bitrate(20_000, 23_000, init));
    assert!(should_reconfigure_legacy_vaapi_bitrate(19_000, 20_000, init));
    // Deep congestion recovery (< 50% of initial) coalesces tiny ticks and accepts rung jumps.
    assert!(!should_reconfigure_legacy_vaapi_bitrate(750, 900, init));
    assert!(should_reconfigure_legacy_vaapi_bitrate(750, 1_200, init));
    assert!(should_reconfigure_legacy_vaapi_bitrate(7_000, 10_000, init));
}

#[cfg(test)]
#[test]
fn resolve_capture_video_mode_defaults_to_60_and_honors_up_to_120_fps() {
    let default_mode = resolve_capture_video_mode(1920, 1080, None, None);
    assert_eq!((default_mode.width, default_mode.height, default_mode.fps), (1920, 1080, 60));

    let cap_120_default = resolve_capture_video_mode(
        1920,
        1080,
        None,
        Some(ReceiverVideoCapability::hevc_4k120()),
    );
    assert_eq!(
        (cap_120_default.width, cap_120_default.height, cap_120_default.fps),
        (1920, 1080, 120)
    );

    let req_120 = VideoModeRequest {
        width: 1920,
        height: 1080,
        fps: 120,
    };
    let mode_120 = resolve_capture_video_mode(1920, 1080, Some(req_120), None);
    assert_eq!((mode_120.width, mode_120.height, mode_120.fps), (1920, 1080, 120));

    let clamped_60 = resolve_capture_video_mode(
        1920,
        1080,
        Some(req_120),
        Some(ReceiverVideoCapability::hevc_1080p60()),
    );
    assert_eq!((clamped_60.width, clamped_60.height, clamped_60.fps), (1920, 1080, 60));

    let req_240 = VideoModeRequest {
        width: 1920,
        height: 1080,
        fps: 240,
    };
    let capped_120 = resolve_capture_video_mode(1920, 1080, Some(req_240), None);
    assert_eq!((capped_120.width, capped_120.height, capped_120.fps), (1920, 1080, 120));
}
