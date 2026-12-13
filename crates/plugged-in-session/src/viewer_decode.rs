//! Viewer decode drain and per-frame telemetry recording.

use std::collections::HashMap;

use bytes::Bytes;
use plugged_in_media::{DecodedOutput, FrameReassembler, VideoDecoder, now_monotonic_us};

use crate::config::ScreenShareHost;
use crate::telemetry_hub::TelemetryHub;
use crate::{MAGIC_RDY0, telemetry};

/// Per-frame viewer metadata keyed by `frame_id` so async decoders and delayed `FramePresented`
/// compositor callbacks always join against the exact matching frame.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PendingViewerFrameMeta {
    pub(crate) last_injected_input_seq: u64,
    pub(crate) host_capture_ts_us: u64,
    pub(crate) first_slice_rx_us: u64,
    pub(crate) dec_submit_us: u64,
    pub(crate) fec_recovered: bool,
    pub(crate) present_call_us: u64,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn record_viewer_frame_telemetry(
    host: &dyn ScreenShareHost,
    telemetry: &TelemetryHub,
    flight_prod: &mut telemetry::FlightRecorderProducer,
    anomaly_detector: &mut telemetry::AnomalyDetector,
    pending_meta: &mut HashMap<u32, PendingViewerFrameMeta>,
    prev_viewer_present_us: &mut u64,
    prev_host_capture_us: &mut u64,
    frame_id: u32,
    zero_copy: bool,
    decode_done_us: u64,
    reasm_done_us: u64,
    before_present_us: u64,
    present_call_us: u64,
    fallback_host_capture_us: u64,
) {
    let meta = pending_meta.get_mut(&frame_id).map(|m| {
        m.present_call_us = present_call_us;
        *m
    });
    let first_slice_rx_us = meta.map_or(reasm_done_us, |m| {
        if m.first_slice_rx_us > 0 {
            m.first_slice_rx_us.min(reasm_done_us)
        } else {
            reasm_done_us
        }
    });
    let dec_submit_us = meta.map_or(reasm_done_us, |m| m.dec_submit_us.max(reasm_done_us));
    let host_capture_ts_us = meta.map_or(fallback_host_capture_us, |m| m.host_capture_ts_us);
    let input_seq = meta.map_or(0, |m| m.last_injected_input_seq);
    let fec_recovered = meta.is_some_and(|m| m.fec_recovered);

    let wire_span_us = reasm_done_us.saturating_sub(first_slice_rx_us);
    let reasm_to_dec_us = dec_submit_us.saturating_sub(reasm_done_us);
    let decode_us = decode_done_us.saturating_sub(dec_submit_us);
    let gpu_upload_us = before_present_us.saturating_sub(decode_done_us);
    let to_present_us = present_call_us.saturating_sub(before_present_us);
    let viewer_total_us = present_call_us.saturating_sub(first_slice_rx_us);

    let inter_frame_gap_us = if *prev_viewer_present_us > 0 {
        present_call_us.saturating_sub(*prev_viewer_present_us)
    } else {
        0
    };
    let host_gap_us = if *prev_host_capture_us > 0 {
        host_capture_ts_us.saturating_sub(*prev_host_capture_us)
    } else {
        0
    };
    let pacing_error_us = if *prev_viewer_present_us > 0 && *prev_host_capture_us > 0 {
        inter_frame_gap_us as i64 - host_gap_us as i64
    } else {
        0
    };
    *prev_viewer_present_us = present_call_us;
    *prev_host_capture_us = host_capture_ts_us;

    let freeze_ms = if pacing_error_us > 250_000 {
        (pacing_error_us / 1_000) as u64
    } else {
        0
    };
    if let Some(trig) =
        anomaly_detector.observe_viewer_frame(present_call_us, pacing_error_us, freeze_ms)
    {
        host.on_notice(format!("flight recorder anomaly: {}", trig.reason_label()));
    }

    let rec = telemetry::FlightRecord::frame_viewer(
        present_call_us,
        frame_id,
        input_seq,
        zero_copy,
        fec_recovered,
        0,
        inter_frame_gap_us,
        pacing_error_us,
        viewer_total_us,
        host_capture_ts_us,
        first_slice_rx_us,
        present_call_us,
    );
    let stages_rec = telemetry::FlightRecord::viewer_stages(
        present_call_us,
        frame_id,
        wire_span_us.min(u64::from(u32::MAX)) as u32,
        reasm_to_dec_us.min(u64::from(u32::MAX)) as u32,
        decode_us.min(u64::from(u32::MAX)) as u32,
        gpu_upload_us.min(u64::from(u32::MAX)) as u32,
        to_present_us.min(u64::from(u32::MAX)) as u32,
    );
    if !flight_prod.record(rec) {
        telemetry.record_flight(rec);
    }
    if !flight_prod.record(stages_rec) {
        telemetry.record_flight(stages_rec);
    }
    if telemetry.has_writer()
        && let Some(mut ev) = rec.to_trace_event()
    {
        ev = ev
            .with_stage(
                telemetry::viewer_stages::WIRE_FIRST_TO_LAST_SLICE,
                wire_span_us,
            )
            .with_stage(telemetry::viewer_stages::REASM_TO_DEC_IN, reasm_to_dec_us)
            .with_stage(telemetry::viewer_stages::DECODE, decode_us)
            .with_stage(telemetry::viewer_stages::GPU_UPLOAD, gpu_upload_us)
            .with_stage(telemetry::viewer_stages::TO_PRESENT_CALL, to_present_us);
        telemetry.emit_trace(ev);
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn drain_decoder_outputs<S: plugged_in_transport::TransportSession>(
    dec: &mut dyn VideoDecoder,
    host: &dyn ScreenShareHost,
    telemetry: &TelemetryHub,
    flight_prod: &mut telemetry::FlightRecorderProducer,
    anomaly_detector: &mut telemetry::AnomalyDetector,
    pending_meta: &mut HashMap<u32, PendingViewerFrameMeta>,
    ctrl_for_ack: &S,
    reassembler: &mut FrameReassembler,
    last_decoded_frame: &mut u32,
    last_presented_frame: &mut u32,
    frames_rendered: &mut u64,
    win_frames: &mut u64,
    last_dec_ms: &mut f64,
    last_gpu_ms: &mut f64,
    last_zero_copy: &mut bool,
    last_nv12_renderer: &mut bool,
    last_dims: &mut (u32, u32),
    prev_viewer_present_us: &mut u64,
    prev_host_capture_us: &mut u64,
) -> bool {
    let (decoded_any, had_error) = drain_decoder_outputs_core(
        dec,
        host,
        telemetry,
        flight_prod,
        anomaly_detector,
        pending_meta,
        ctrl_for_ack,
        last_decoded_frame,
        last_presented_frame,
        frames_rendered,
        win_frames,
        last_dec_ms,
        last_gpu_ms,
        last_zero_copy,
        last_nv12_renderer,
        last_dims,
        prev_viewer_present_us,
        prev_host_capture_us,
    );
    if had_error {
        reassembler.mark_decode_error();
    }
    decoded_any
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn drain_decoder_outputs_core<S: plugged_in_transport::TransportSession>(
    dec: &mut dyn VideoDecoder,
    host: &dyn ScreenShareHost,
    telemetry: &TelemetryHub,
    flight_prod: &mut telemetry::FlightRecorderProducer,
    anomaly_detector: &mut telemetry::AnomalyDetector,
    pending_meta: &mut HashMap<u32, PendingViewerFrameMeta>,
    ctrl_for_ack: &S,
    last_decoded_frame: &mut u32,
    last_presented_frame: &mut u32,
    frames_rendered: &mut u64,
    win_frames: &mut u64,
    last_dec_ms: &mut f64,
    last_gpu_ms: &mut f64,
    last_zero_copy: &mut bool,
    last_nv12_renderer: &mut bool,
    last_dims: &mut (u32, u32),
    prev_viewer_present_us: &mut u64,
    prev_host_capture_us: &mut u64,
) -> (bool, bool) {
    let mut decoded_any = false;
    let mut had_error = false;
    while let Some(res) = dec.poll() {
        match res {
            Ok(DecodedOutput::Frame {
                frame: vf,
                reasm_done_us,
            }) => {
                if vf.frame_id == 0 {
                    let _ = host.on_video_frame(&vf, true);
                    let _ = ctrl_for_ack.send_raw_datagram(Bytes::copy_from_slice(&MAGIC_RDY0));
                    pending_meta.remove(&0);
                    dec.recycle(vf);
                    continue;
                }
                decoded_any = true;
                let decode_us = vf.decode_done_us.saturating_sub(reasm_done_us);
                *last_decoded_frame = vf.frame_id;
                *last_dec_ms = decode_us as f64 / 1000.0;
                *last_dims = (vf.width, vf.height);
                let before_present_us = now_monotonic_us();
                let pres = host.on_video_frame(&vf, false);
                let present_call_us = now_monotonic_us();
                if pres.presented {
                    *last_presented_frame = vf.frame_id;
                    *frames_rendered += 1;
                    *win_frames += 1;
                    *last_zero_copy = pres.zero_copy;
                    *last_nv12_renderer = pres.used_nv12_renderer;
                    *last_gpu_ms = pres.gpu_ms;
                    record_viewer_frame_telemetry(
                        host,
                        telemetry,
                        flight_prod,
                        anomaly_detector,
                        pending_meta,
                        prev_viewer_present_us,
                        prev_host_capture_us,
                        vf.frame_id,
                        pres.zero_copy,
                        vf.decode_done_us,
                        reasm_done_us,
                        before_present_us,
                        present_call_us,
                        vf.capture_ts_us,
                    );
                } else {
                    host.on_drop_event(
                        "viewer_surface_overwritten",
                        0,
                        Some(vf.frame_id),
                        "host on_video_frame returned presented=false",
                    );
                    telemetry.record_drop(
                        Some(flight_prod),
                        telemetry::TraceRole::Viewer,
                        "viewer_surface_overwritten",
                        0,
                        Some(vf.frame_id),
                        "host on_video_frame returned presented=false",
                    );
                    pending_meta.remove(&vf.frame_id);
                }
                dec.recycle(vf);
            }
            Ok(DecodedOutput::RenderedToSurface {
                frame_id,
                width,
                height,
                decode_done_us,
                reasm_done_us,
            }) => {
                if frame_id == 0 {
                    let _ = ctrl_for_ack.send_raw_datagram(Bytes::copy_from_slice(&MAGIC_RDY0));
                    pending_meta.remove(&0);
                    continue;
                }
                decoded_any = true;
                let decode_us = decode_done_us.saturating_sub(reasm_done_us);
                *last_decoded_frame = frame_id;
                *last_dec_ms = decode_us as f64 / 1000.0;
                *last_dims = (width, height);
                *last_presented_frame = frame_id;
                *frames_rendered += 1;
                *win_frames += 1;
                *last_zero_copy = true;
                *last_nv12_renderer = false;
                *last_gpu_ms = 0.0;
                let before_cb_us = now_monotonic_us();
                host.on_surface_rendered(frame_id, width, height, decode_done_us);
                let present_call_us = now_monotonic_us();
                record_viewer_frame_telemetry(
                    host,
                    telemetry,
                    flight_prod,
                    anomaly_detector,
                    pending_meta,
                    prev_viewer_present_us,
                    prev_host_capture_us,
                    frame_id,
                    true,
                    decode_done_us,
                    reasm_done_us,
                    before_cb_us,
                    present_call_us,
                    0,
                );
            }
            Ok(DecodedOutput::Discarded {
                frame_id,
                width,
                height,
                decode_done_us,
                reasm_done_us,
            }) => {
                if frame_id == 0 {
                    let _ = ctrl_for_ack.send_raw_datagram(Bytes::copy_from_slice(&MAGIC_RDY0));
                    pending_meta.remove(&0);
                    continue;
                }
                decoded_any = true;
                let decode_us = decode_done_us.saturating_sub(reasm_done_us);
                *last_decoded_frame = frame_id;
                *last_dec_ms = decode_us as f64 / 1000.0;
                *last_dims = (width, height);
                *last_presented_frame = frame_id;
                *frames_rendered += 1;
                *win_frames += 1;
                *last_zero_copy = false;
                *last_nv12_renderer = false;
                *last_gpu_ms = 0.0;
                let before_cb_us = now_monotonic_us();
                host.on_surface_rendered(frame_id, width, height, decode_done_us);
                let present_call_us = now_monotonic_us();
                record_viewer_frame_telemetry(
                    host,
                    telemetry,
                    flight_prod,
                    anomaly_detector,
                    pending_meta,
                    prev_viewer_present_us,
                    prev_host_capture_us,
                    frame_id,
                    false,
                    decode_done_us,
                    reasm_done_us,
                    before_cb_us,
                    present_call_us,
                    0,
                );
            }
            Err(e) => {
                let msg = e.to_string();
                // A fence timeout loses presentation only. The decoder still
                // owns the references needed for the next dependent frame.
                if !matches!(e, plugged_in_media::MediaError::FrameDropped(_)) {
                    had_error = true;
                    clear_decode_metadata(
                        pending_meta,
                        prev_viewer_present_us,
                        prev_host_capture_us,
                    );
                }
                host.on_drop_event("viewer_decode_err", 0, None, &msg);
                telemetry.record_drop(
                    Some(flight_prod),
                    telemetry::TraceRole::Viewer,
                    "viewer_decode_err",
                    0,
                    None,
                    &msg,
                );
                // A failed reader may repeatedly report the same error. Return
                // immediately so the caller can send its recovery VACK.
                break;
            }
        }
    }
    (decoded_any, had_error)
}

/// Also call on synchronous submit failure. The decoder owns the retry window
/// and IDR gate. The caller owns PLI signalling and terminal session shutdown.
pub(crate) fn reset_decode_chain(
    decoder: &dyn VideoDecoder,
    pending_meta: &mut HashMap<u32, PendingViewerFrameMeta>,
    prev_viewer_present_us: &mut u64,
    prev_host_capture_us: &mut u64,
    host: &dyn ScreenShareHost,
) {
    clear_decode_metadata(pending_meta, prev_viewer_present_us, prev_host_capture_us);
    if let Some(reason) = decoder.terminal_error() {
        host.on_notice(format!("Video decoding stopped: {reason}"));
    }
}

fn clear_decode_metadata(
    pending_meta: &mut HashMap<u32, PendingViewerFrameMeta>,
    prev_viewer_present_us: &mut u64,
    prev_host_capture_us: &mut u64,
) {
    pending_meta.clear();
    *prev_viewer_present_us = 0;
    *prev_host_capture_us = 0;
}

#[cfg(test)]
#[test]
fn drain_then_terminal_reset_reports_once() {
    use plugged_in_media::{MediaError, NullVideoDecoder, decoder::RecoveringDecoder};
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Host(AtomicUsize);
    impl ScreenShareHost for Host {
        fn on_video_frame(
            &self,
            _: &plugged_in_media::VideoFrame,
            _: bool,
        ) -> crate::config::FramePresentation {
            panic!("unexpected presentation")
        }
        fn on_notice(&self, message: String) {
            assert!(message.contains("Video decoding stopped"));
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    let host = Host(AtomicUsize::new(0));
    let mut dec = RecoveringDecoder::new(Box::<NullVideoDecoder>::default(), || {
        Err(MediaError::Unavailable("offline".into()))
    });
    dec.reset();
    let mut meta = HashMap::new();
    let (mut viewer, mut capture) = (10, 20);
    clear_decode_metadata(&mut meta, &mut viewer, &mut capture);
    reset_decode_chain(&dec, &mut meta, &mut viewer, &mut capture, &host);
    assert_eq!(host.0.load(Ordering::Relaxed), 1);
    assert_eq!((viewer, capture), (0, 0));
}
