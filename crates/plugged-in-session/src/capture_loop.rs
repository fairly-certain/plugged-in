//! Blocking host capture + hardware encode loop running on a dedicated OS thread.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::sync::atomic::Ordering;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::time::{Duration, Instant};

#[cfg(any(target_os = "macos", target_os = "linux"))]
use plugged_in_media::{
    ColorMatrix, MediaError, PixelFormat, clamp_negotiated_video_mode, now_monotonic_us,
};
use plugged_in_media::{EncodedFrame, ReceiverVideoCapability, VideoModeRequest};
use crate::host_streamer::HostCursor;

use crate::config::{HostSourceMode, ScreenShareHost};
use crate::recovery::GenerationFencedAbrGate;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use crate::telemetry;
use crate::telemetry_hub::TelemetryHub;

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

        let req_mode = requested_video_mode.unwrap_or(VideoModeRequest {
            width: 1920,
            height: 1080,
            fps: 60,
        });
        let clamped_mode = clamp_negotiated_video_mode(
            req_mode,
            receiver_video_capability.unwrap_or_default(),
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

        let capturer = if source != HostSourceMode::Synthetic {
            let cap_cfg = MacCaptureConfig {
                display_id: _virtual_display
                    .as_ref()
                    .map(MacVirtualDisplay::display_id),
                width,
                height,
                fps,
                pixel_format: PixelFormat::Nv12,
                matrix: ColorMatrix::Bt709Full,
                // Single cursor owner: capture draws the cursor only when embedded in video.
                shows_cursor: cursor.decision().expect("macOS cursor resolved").capture_shows_cursor,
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
            && frame_tx.blocking_send((warm, 8, now_monotonic_us())).is_err()
        {
            return;
        }

        let mut frame_id: u32 = 1;
        let mut synth_capture_seq: u64 = 0;
        let mut prev_overwritten: u64 = 0;
        let frame_period = Duration::from_micros(1_000_000 / u64::from(fps.max(1)));

        while !host_stop.load(Ordering::Relaxed) && !global_stop.load(Ordering::Relaxed) {
            let loop_start = Instant::now();
            let captured_frame = if let Some(ref cap) = capturer {
                let frame = cap.recv_timeout(Duration::from_millis(20));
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
                let _ = encoder.set_bitrate_kbps(kbps);
                host.on_host_abr(kbps, act.fec_group_size);
            }
            let force_kf = frame_id == 1 || action.is_some_and(|a| a.force_keyframe);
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
                match res {
                    Ok(ef) => {
                        let sent_id = ef.frame_id;
                        let sent_kf = ef.is_keyframe;
                        if frame_tx.blocking_send((ef, fec_group, enc_start_us)).is_err() {
                            break;
                        }
                        if let Ok(mut g) = abr.lock() {
                            g.note_frame_sent(now_monotonic_us(), sent_id, sent_kf);
                        }
                        frame_id = frame_id.wrapping_add(1).max(1);
                    }
                    Err(MediaError::FrameDropped(detail)) => {
                        host.on_drop_event(
                            "host_enc_dropped_flag",
                            cap_seq,
                            Some(frame_id),
                            &detail,
                        );
                        telemetry.record_drop(
                            Some(&mut enc_flight_prod),
                            telemetry::TraceRole::Host,
                            "host_enc_dropped_flag",
                            cap_seq,
                            Some(frame_id),
                            &detail,
                        );
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        host.on_drop_event("host_enc_err", cap_seq, Some(frame_id), &msg);
                        telemetry.record_drop(
                            Some(&mut enc_flight_prod),
                            telemetry::TraceRole::Host,
                            "host_enc_err",
                            cap_seq,
                            Some(frame_id),
                            &msg,
                        );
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
        let req_mode = requested_video_mode.unwrap_or(VideoModeRequest {
            width,
            height,
            fps: 60,
        });
        let clamped_mode = clamp_negotiated_video_mode(
            req_mode,
            receiver_video_capability.unwrap_or_default(),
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
            && frame_tx.blocking_send((warm, 8, now_monotonic_us())).is_err()
        {
            return;
        }

        let mut fast_test_card = (!is_pipewire).then(|| FastTestCardNv12Generator::new(width, height));
        let mut frame_id: u32 = 1;
        let mut synth_capture_seq: u64 = 0;
        let mut prev_pw_capture_seq: u64 = 0;
        let frame_period = Duration::from_micros(1_000_000 / u64::from(fps.max(1)));

        while !host_stop.load(Ordering::Relaxed) && !global_stop.load(Ordering::Relaxed) {
            if capture.as_ref().is_some_and(LinuxScreenCastSession::cursor_failed) {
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
            let encode_attempt: Option<Result<EncodedFrame, MediaError>> = if is_pipewire {
                encoder.recv_timeout(Duration::from_millis(20))
            } else {
                if frame_id == 1 {
                    let _ = encoder.force_keyframe();
                }
                synth_capture_seq = synth_capture_seq.wrapping_add(1);
                let cap_ts = now_monotonic_us();
                let planes = fast_test_card
                    .as_mut()
                    .expect("fast test card initialized for synthetic mode")
                    .render(frame_id);
                Some(encoder.encode_nv12_with_meta(
                    planes,
                    frame_id,
                    synth_capture_seq,
                    cap_ts,
                    cap_ts,
                    input_seq,
                ))
            };
            let now_us = now_monotonic_us();
            let is_idle = is_pipewire && encode_attempt.is_none();
            let action = abr.lock().map(|mut a| a.poll_action(now_us, is_idle)).ok();
            if let Some(act) = action {
                if let Some(kbps) = act.set_bitrate_kbps {
                    let _ = encoder.set_bitrate_kbps(kbps);
                    host.on_host_abr(kbps, act.fec_group_size);
                }
                if act.force_keyframe {
                    let _ = encoder.force_keyframe();
                }
            }
            let fec_group = action.map_or(8, |a| a.fec_group_size);

            let enc_start_us = now_monotonic_us();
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
                        if frame_tx.blocking_send((ef, fec_group, frame_enc_start)).is_err() {
                            break;
                        }
                        if let Ok(mut g) = abr.lock() {
                            g.note_frame_sent(now_monotonic_us(), sent_id, sent_kf);
                        }
                        frame_id = frame_id.wrapping_add(1).max(1);
                    }
                    Err(MediaError::FrameDropped(detail)) => {
                        host.on_drop_event(
                            "host_enc_dropped_flag",
                            prev_pw_capture_seq,
                            Some(frame_id),
                            &detail,
                        );
                        telemetry.record_drop(
                            Some(&mut enc_flight_prod),
                            telemetry::TraceRole::Host,
                            "host_enc_dropped_flag",
                            prev_pw_capture_seq,
                            Some(frame_id),
                            &detail,
                        );
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        host.on_drop_event(
                            "host_enc_err",
                            prev_pw_capture_seq,
                            Some(frame_id),
                            &msg,
                        );
                        telemetry.record_drop(
                            Some(&mut enc_flight_prod),
                            telemetry::TraceRole::Host,
                            "host_enc_err",
                            prev_pw_capture_seq,
                            Some(frame_id),
                            &msg,
                        );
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
