//! Blocking capture + hardware encode loop for the pinned host streamer.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[cfg(any(target_os = "macos", target_os = "linux"))]
use plugged_in_media::{
    ColorMatrix, IdleDecision, IdleDetector, PixelFormat, ReceiverVideoCapability,
    VideoModeRequest, clamp_negotiated_video_mode, now_monotonic_us,
};
use plugged_in_media::EncodedFrame;

use super::host::PinnedHostStats;
use crate::config::HostSourceMode;
use crate::recovery::GenerationFencedAbrGate;

pub(super) fn run_pinned_blocking_encoder(
    source: HostSourceMode,
    frame_tx: tokio::sync::mpsc::Sender<(EncodedFrame, usize)>,
    abr: Arc<std::sync::Mutex<GenerationFencedAbrGate>>,
    stop_flag: Arc<AtomicBool>,
    stats: Arc<PinnedHostStats>,
) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        use plugged_in_media::macos::{
            MacCaptureConfig, MacHevcEncoder, MacPixelBuffer, MacScreenCapturer, MacVirtualDisplay,
            VirtualDisplayConfig,
        };
        use plugged_in_media::{EncoderConfig, VideoCodec, generate_test_card_with_format};

        let clamped = clamp_negotiated_video_mode(
            VideoModeRequest {
                width: 1920,
                height: 1080,
                fps: 60,
            },
            ReceiverVideoCapability::default(),
        );
        let width = clamped.width;
        let height = clamped.height;
        let fps = clamped.fps;
        stats.width.store(width, Ordering::Release);
        stats.height.store(height, Ordering::Release);
        stats.bitrate_kbps.store(20_000, Ordering::Release);

        let enc_cfg = EncoderConfig {
            width,
            height,
            fps,
            target_bitrate_bps: 20_000_000,
            codec: VideoCodec::Hevc,
            pixel_format: PixelFormat::Nv12,
            matrix: ColorMatrix::Bt709Full,
        };
        let mut encoder = MacHevcEncoder::new(enc_cfg)
            .map_err(|e| format!("macOS VT encoder init failed: {e}"))?;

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
            Some(vd)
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
                shows_cursor: false,
                queue_depth: 4,
            };
            let cap = MacScreenCapturer::start(cap_cfg, None)
                .map_err(|e| format!("macOS ScreenCaptureKit failed: {e}"))?;
            Some(cap)
        } else {
            None
        };

        // Emit frame #0 real-AU warm-up so viewer initializes VT/VA session before frame #1.
        let (warm_yuv, _) = generate_test_card_with_format(width, height, 0, PixelFormat::Nv12);
        if let Ok(mut pb) = MacPixelBuffer::new_with_format(
            width,
            height,
            PixelFormat::Nv12,
            ColorMatrix::Bt709Full,
        ) && pb.copy_from_nv12(warm_yuv.planes()).is_ok()
            && let Ok(warm) = encoder.encode_pixel_buffer(&pb, 0, now_monotonic_us(), true)
            && frame_tx.blocking_send((warm, 8)).is_err()
        {
            return Ok(());
        }

        let mut idle_detector = IdleDetector::new();
        let mut frame_id: u32 = 1;
        let frame_period = Duration::from_micros(1_000_000 / u64::from(fps.max(1)));

        while !stop_flag.load(Ordering::Relaxed) {
            let loop_start = Instant::now();
            let captured_frame = if let Some(ref cap) = capturer {
                cap.recv_timeout(Duration::from_millis(20))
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
                stats.bitrate_kbps.store(kbps, Ordering::Release);
            }
            let force_kf = frame_id == 1 || action.is_some_and(|a| a.force_keyframe);
            let fec_group = action.map_or(8, |a| a.fec_group_size);

            let encoded = if let Some(captured) = captured_frame {
                encoder
                    .encode_pixel_buffer(&captured.pixel_buffer, frame_id, now_us, force_kf)
                    .ok()
            } else if capturer.is_some() {
                if force_kf
                    && let Some(ref cap) = capturer
                    && let Some(last_pb) = cap.last_complete_frame()
                {
                    encoder
                        .encode_pixel_buffer(&last_pb, frame_id, now_us, true)
                        .ok()
                } else {
                    None
                }
            } else {
                if force_kf {
                    idle_detector.invalidate();
                }
                let (yuv, _) =
                    generate_test_card_with_format(width, height, frame_id, PixelFormat::Nv12);
                if idle_detector.inspect_nv12(yuv.planes(), force_kf) == IdleDecision::SkipIdle {
                    None
                } else if let Ok(mut pb) = MacPixelBuffer::new_with_format(
                    width,
                    height,
                    PixelFormat::Nv12,
                    ColorMatrix::Bt709Full,
                ) && pb.copy_from_nv12(yuv.planes()).is_ok()
                {
                    encoder
                        .encode_pixel_buffer(&pb, frame_id, now_us, force_kf)
                        .ok()
                } else {
                    None
                }
            };

            if let Some(ef) = encoded {
                let sent_id = ef.frame_id;
                let sent_kf = ef.is_keyframe;
                if frame_tx.blocking_send((ef, fec_group)).is_err() {
                    break;
                }
                if let Ok(mut g) = abr.lock() {
                    g.note_frame_sent(now_monotonic_us(), sent_id, sent_kf);
                }
                frame_id = frame_id.wrapping_add(1).max(1);
            }
            if capturer.is_none() {
                let elapsed = loop_start.elapsed();
                if let Some(rem) = frame_period.checked_sub(elapsed) {
                    std::thread::sleep(rem);
                }
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        use plugged_in_media::linux::{LinuxEncoderSource, LinuxVaapiHevcEncoder};
        use plugged_in_media::{EncoderConfig, VideoCodec, generate_test_card_with_format};
        use plugged_in_platform::linux::{LinuxScreenCastSession, ScreenCastMode};

        let mut _sc_guard: Option<LinuxScreenCastSession> = None;
        let (width, height, enc_source) = if source != HostSourceMode::Synthetic {
            let mode = if source == HostSourceMode::Virtual {
                ScreenCastMode::Virtual
            } else {
                ScreenCastMode::Monitor
            };
            let mut sc = LinuxScreenCastSession::start_with_mode(mode, true)
                .map_err(|e| format!("Linux ScreenCast failed: {e}"))?;
            let (sw, sh) = sc.size();
            let node_id = sc.node_id();
            let fd = sc
                .take_pipewire_fd()
                .ok_or_else(|| "Linux ScreenCast missing PipeWire FD".to_owned())?;
            _sc_guard = Some(sc);
            (sw, sh, LinuxEncoderSource::PipeWire { fd, node_id })
        } else {
            (1920, 1080, LinuxEncoderSource::AppSrcNv12)
        };

        let clamped = clamp_negotiated_video_mode(
            VideoModeRequest {
                width,
                height,
                fps: 60,
            },
            ReceiverVideoCapability::default(),
        );
        let width = clamped.width;
        let height = clamped.height;
        let fps = clamped.fps;
        stats.width.store(width, Ordering::Release);
        stats.height.store(height, Ordering::Release);
        stats.bitrate_kbps.store(20_000, Ordering::Release);

        let is_pipewire = matches!(enc_source, LinuxEncoderSource::PipeWire { .. });
        let enc_cfg = EncoderConfig {
            width,
            height,
            fps,
            target_bitrate_bps: 20_000_000,
            codec: VideoCodec::Hevc,
            pixel_format: PixelFormat::Nv12,
            matrix: ColorMatrix::Bt709Full,
        };
        let mut encoder = LinuxVaapiHevcEncoder::new(enc_cfg, enc_source)
            .map_err(|e| format!("Linux VA-API encoder init failed: {e}"))?;
        if let Ok(Some(warm)) = encoder.prewarm()
            && frame_tx.blocking_send((warm, 8)).is_err()
        {
            return Ok(());
        }

        let mut idle_detector = IdleDetector::new();
        let mut frame_id: u32 = 1;
        let frame_period = Duration::from_micros(1_000_000 / u64::from(fps.max(1)));

        while !stop_flag.load(Ordering::Relaxed) {
            let loop_start = Instant::now();
            let encoded = if is_pipewire {
                encoder
                    .recv_timeout(Duration::from_millis(20))
                    .and_then(Result::ok)
            } else {
                let force_kf = frame_id == 1;
                if force_kf {
                    idle_detector.invalidate();
                    let _ = encoder.force_keyframe();
                }
                let (yuv, _) =
                    generate_test_card_with_format(width, height, frame_id, PixelFormat::Nv12);
                if idle_detector.inspect_nv12(yuv.planes(), force_kf) == IdleDecision::SkipIdle {
                    None
                } else {
                    encoder
                        .encode_nv12(yuv.planes(), frame_id, now_monotonic_us())
                        .ok()
                }
            };
            let now_us = now_monotonic_us();
            let is_idle = is_pipewire && encoded.is_none();
            let action = abr.lock().map(|mut a| a.poll_action(now_us, is_idle)).ok();
            if let Some(act) = action {
                if let Some(kbps) = act.set_bitrate_kbps {
                    let _ = encoder.set_bitrate_kbps(kbps);
                    stats.bitrate_kbps.store(kbps, Ordering::Release);
                }
                if act.force_keyframe {
                    let _ = encoder.force_keyframe();
                }
            }
            let fec_group = action.map_or(8, |a| a.fec_group_size);

            if let Some(ef) = encoded {
                let sent_id = ef.frame_id;
                let sent_kf = ef.is_keyframe;
                if frame_tx.blocking_send((ef, fec_group)).is_err() {
                    break;
                }
                if let Ok(mut g) = abr.lock() {
                    g.note_frame_sent(now_monotonic_us(), sent_id, sent_kf);
                }
                frame_id = frame_id.wrapping_add(1).max(1);
            }
            if !is_pipewire {
                let elapsed = loop_start.elapsed();
                if let Some(rem) = frame_period.checked_sub(elapsed) {
                    std::thread::sleep(rem);
                }
            }
        }
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (source, frame_tx, abr, stop_flag, stats);
        Err("Host streaming requires macOS or Linux".to_owned())
    }
}
