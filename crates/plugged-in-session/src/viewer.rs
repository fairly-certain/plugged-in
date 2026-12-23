//! Viewer receive loop, VACK feedback, and cursor datagram handling.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use plugged_in_media::{
    CursorDatagram, CursorDatagramFilter, DecoderFactory, FrameReassembler, PixelFormat,
    ReassemblerDropReason, VideoDecoder, now_monotonic_us,
};
use plugged_in_platform::BufferProfile;
use plugged_in_protocol::{
    ControlMessage, INPUT_EVENT_WIRE_LEN, InputEvent, InputKind, VideoAckData,
};
use plugged_in_transport::{PathKind, PeerSession, QuicPeer, SessionRole, TrafficClass};

use crate::binding::{BindLegRole, absorb_post_bind_datagram};
use crate::config::{CursorUpdate, ScreenShareHost, SessionLinkStatus, SessionStats};
use crate::directory::{PeerDirectory, spawn_transport_probe};
use crate::pairing::{MEDIA_PAIRING_TIMEOUT, dialer_pair_media, listener_pair_media};
use crate::runtime::{
    RebindSources, emit_rebind_trace, network_path_code, rebind_endpoints, rebind_notice,
};
use crate::telemetry_hub::{TelemetryHub, input_kind_code};
use crate::viewer_decode::{
    PendingViewerFrameMeta, drain_decoder_outputs, drain_decoder_outputs_core,
};
use crate::{
    MAGIC_CLKP, MAGIC_CLKR, MAGIC_EXTM, MAGIC_SFEC, MAGIC_SYNC, MAGIC_VCFG, MAX_HOLD_US,
    PROMPT_VACK_MIN_INTERVAL_US, encode_vack_datagram, ephemeral_bind_for, telemetry,
};

/// Production viewer reassembler in-flight frame budget (`10` frames = ~83 ms at 120 Hz,
/// matching the ~100 ms window at 60 Hz so trailing recovery-IDR bursts are not evicted early).
pub(crate) const REASSEMBLER_MAX_IN_FLIGHT_FRAMES: usize = 10;

/// Construct a production [`FrameReassembler`] with the shared in-flight capacity and canonical
/// reorder grace window ([`plugged_in_media::DEFAULT_REORDER_GRACE_US`]).
pub(crate) fn new_viewer_reassembler() -> FrameReassembler {
    FrameReassembler::new(REASSEMBLER_MAX_IN_FLIGHT_FRAMES)
        .with_reorder_grace_us(plugged_in_media::DEFAULT_REORDER_GRACE_US)
}

/// Guards a drained reorder batch against submitting dependent non-keyframes after an
/// earlier frame in the same batch triggered a decode error or decode-queue overflow.
///
/// Only an independent keyframe (`is_keyframe == true`) clears the failure latch within
/// the same batch.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BatchDecodeGuard {
    failed: bool,
}

impl BatchDecodeGuard {
    /// Returns `true` if the frame may be submitted; returns `false` if a prior frame in
    /// this batch failed/overflowed and this frame is a dependent non-keyframe.
    /// An independent keyframe clears the failure latch and is always admitted.
    #[inline]
    pub(crate) fn admit(&mut self, is_keyframe: bool) -> bool {
        if self.failed {
            if is_keyframe {
                self.failed = false;
                true
            } else {
                false
            }
        } else {
            true
        }
    }

    /// Latch decode failure / queue overflow for remaining non-keyframes in this batch.
    #[inline]
    pub(crate) fn mark_failed(&mut self) {
        self.failed = true;
    }
}

// A media loss may suppress the entire frame, leaving no decoder notification.
// Only the rising edge bypasses pacing. Subsequent packets alone never retry.
fn vack_interval_us(was_waiting: bool, waiting: bool, scheduled: Option<u64>) -> Option<u64> {
    if waiting && !was_waiting {
        Some(0)
    } else {
        scheduled
    }
}

/// Choose the receiver-side arrival anchor used to compute `VideoAckData::receiver_hold_us`.
///
/// Prefer the frame's first-slice arrival timestamp (`first_slice_rx_us`) over post-reassembly
/// completion (`reasm_us`) so host TX burst pacing and multi-slice serialization spread on wired
/// LAN / USB-C links do not inflate measured network RTT or fabricate radio jitter, while genuine
/// standing bottleneck queues still delay slice 0 and remain fully visible to ABR.
#[inline]
pub(crate) fn probe_rx_timestamp_us(first_slice_rx_us: u64, reasm_us: u64) -> u64 {
    if first_slice_rx_us > 0 {
        first_slice_rx_us.min(reasm_us)
    } else {
        reasm_us
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn maybe_send_vack<S: plugged_in_transport::TransportSession>(
    ctrl_for_ack: &S,
    reassembler: &FrameReassembler,
    stream_gen: u32,
    manual_keyframe_req: &mut bool,
    ack_seq: &mut u32,
    last_vack_sent_us: &mut u64,
    last_decoded_frame: u32,
    last_presented_frame: u32,
    last_probe_ts_us: u64,
    last_probe_rx_us: u64,
    win_bytes: u64,
    last_hud: Instant,
    min_interval_us: u64,
) -> bool {
    let stats = reassembler.stats();
    let needs_kf = reassembler.needs_keyframe() || *manual_keyframe_req;
    if last_probe_rx_us == 0 && !needs_kf {
        return false;
    }
    let now_us = now_monotonic_us();
    if min_interval_us > 0
        && *last_vack_sent_us > 0
        && now_us.saturating_sub(*last_vack_sent_us) < min_interval_us
    {
        return false;
    }
    *manual_keyframe_req = false;
    *ack_seq = ack_seq.wrapping_add(1);
    *last_vack_sent_us = now_us;
    let hold_us = if last_probe_rx_us > 0 {
        now_us
            .saturating_sub(last_probe_rx_us)
            .min(u64::from(MAX_HOLD_US)) as u32
    } else {
        0
    };
    let ack = VideoAckData {
        stream_gen,
        ack_seq: *ack_seq,
        last_decoded_frame,
        last_presented_frame,
        frames_fec_recovered: stats.frames_fec_recovered as u32,
        frames_dropped: stats.frames_dropped_incomplete as u32,
        needs_keyframe: needs_kf,
        echo_probe_us: last_probe_ts_us,
        receiver_hold_us: hold_us,
        active_bitrate_kbps: ((win_bytes as f64 * 8.0)
            / last_hud.elapsed().as_secs_f64().max(0.05)
            / 1000.0) as u32,
    };
    if let Some(pkt) = encode_vack_datagram(&ack) {
        let _ = ctrl_for_ack.send_raw_datagram(pkt);
        return true;
    }
    false
}

fn send_redundant_release_all(ctrl: &PeerSession) {
    let ts = now_monotonic_us();
    for i in 1..=3u64 {
        let ev = InputEvent::new(i, ts, InputKind::ReleaseAll, 0, 0, 0);
        let mut wire = [0u8; INPUT_EVENT_WIRE_LEN];
        ev.encode(&mut wire);
        let _ = ctrl.send_raw_datagram(Bytes::copy_from_slice(&wire));
    }
}

fn handle_cursor_datagram(
    pkt: CursorDatagram,
    filter: &std::sync::Mutex<CursorDatagramFilter>,
    host: &dyn ScreenShareHost,
    telemetry: &TelemetryHub,
    flight_prod: &mut telemetry::FlightRecorderProducer,
) {
    let accepted = filter.lock().map(|mut f| f.accept(pkt)).unwrap_or(false);
    if accepted {
        let rx_us = now_monotonic_us();
        host.on_cursor(CursorUpdate::from_datagram(pkt));
        let apply_us = now_monotonic_us();
        let rec = telemetry::FlightRecord::cursor_trace(
            apply_us,
            telemetry::TraceRole::Viewer,
            u64::from(pkt.seq),
            0,
            rx_us,
            apply_us,
            0,
        );
        if !flight_prod.record(rec) {
            telemetry.record_flight(rec);
        }
        telemetry.emit_record_if_tracing(rec);
    }
}

/// Send one `CLKP` RTT probe on the control leg.
fn send_clkp_probe(ctrl: &PeerSession) {
    let mut ping = [0u8; 12];
    ping[0..4].copy_from_slice(&MAGIC_CLKP);
    ping[4..12].copy_from_slice(&now_monotonic_us().to_le_bytes());
    let _ = ctrl.send_raw_datagram(Bytes::copy_from_slice(&ping));
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_receiver_loop(
    bind_addr: SocketAddr,
    media_bind_addr: Option<SocketAddr>,
    viewer_dial_target: Option<SocketAddr>,
    viewer_dial_media_target: Option<SocketAddr>,
    host: Arc<dyn ScreenShareHost>,
    decoder_factory: Arc<dyn DecoderFactory>,
    peer_directory: Arc<dyn PeerDirectory>,
    telemetry: Arc<TelemetryHub>,
    mut input_rx: tokio::sync::mpsc::UnboundedReceiver<InputEvent>,
    mut release_all_rx: tokio::sync::mpsc::UnboundedReceiver<()>,
    mut force_kf_rx: tokio::sync::mpsc::UnboundedReceiver<()>,
    mut presented_rx: tokio::sync::mpsc::UnboundedReceiver<(u32, u64)>,
    stop: Arc<AtomicBool>,
    shutdown_notify: Arc<tokio::sync::Notify>,
    rebind_sources: RebindSources,
) {
    // Pre-warm platform hardware decoder services (e.g. macOS `VTDecoderXPCService`) in
    // parallel with socket setup and QUIC handshake so Frame #1 avoids cold decoder init spikes.
    plugged_in_media::prewarm_platform_decoder_async();

    // ~75 ms debounced wake / network-change rebind of both viewer endpoints (`W3-03`).
    let mut rebind = rebind_sources.coordinator();
    let (ctrl_peer, media_peer, disconnect_label_addr) =
        if let Some(target_ctrl) = viewer_dial_target {
            let bind_any = ephemeral_bind_for(target_ctrl);
            let path = PathKind::classify_ip(target_ctrl.ip());
            let ctrl_peer = match QuicPeer::bind_with_options(
                bind_any,
                path,
                TrafficClass::InteractiveVoice,
                BufferProfile::Input,
            ) {
                Ok(p) => p,
                Err(e) => {
                    host.on_notice(format!("viewer dial ctrl bind error: {e}"));
                    return;
                }
            };
            let media_peer = match QuicPeer::bind_with_options(
                bind_any,
                path,
                TrafficClass::InteractiveVideo,
                BufferProfile::Media,
            ) {
                Ok(p) => p,
                Err(e) => {
                    host.on_notice(format!("viewer dial media bind error: {e}"));
                    return;
                }
            };
            (ctrl_peer, media_peer, target_ctrl)
        } else {
            // Media leg binds an OS-assigned ephemeral port on the control IP (announced to the
            // dialer via `MAGIC_MEDI`) unless an explicit media address is configured.
            let media_addr = media_bind_addr.unwrap_or_else(|| SocketAddr::new(bind_addr.ip(), 0));
            let bind_path = PathKind::classify_ip(bind_addr.ip());

            let ctrl_peer = match QuicPeer::bind_with_options(
                bind_addr,
                bind_path,
                TrafficClass::InteractiveVoice,
                BufferProfile::Input,
            ) {
                Ok(p) => p,
                Err(e) => {
                    host.on_notice(format!("bind error ({bind_addr}): {e}"));
                    return;
                }
            };
            let media_peer = match QuicPeer::bind_with_options(
                media_addr,
                bind_path,
                TrafficClass::InteractiveVideo,
                BufferProfile::Media,
            ) {
                Ok(p) => p,
                Err(e) => {
                    host.on_notice(format!("media bind error ({media_addr}): {e}"));
                    return;
                }
            };
            (ctrl_peer, media_peer, bind_addr)
        };

    while !stop.load(Ordering::Relaxed) {
        let (ctrl_session, media_session) = if let Some(target_ctrl) = viewer_dial_target {
            let path = PathKind::classify_ip(target_ctrl.ip());
            let ctrl_session = tokio::select! {
                _ = shutdown_notify.notified() => break,
                res = ctrl_peer.connect_with_role(target_ctrl, path, SessionRole::Input) => match res {
                    Ok(s) => s,
                    Err(_) => {
                        tokio::select! {
                            _ = shutdown_notify.notified() => break,
                            _ = tokio::time::sleep(Duration::from_millis(100)) => continue,
                        }
                    }
                }
            };
            // Media leg: dial the host-announced (`MAGIC_MEDI`) or explicit media address and
            // prove the single-use binding token (`MAGIC_BIND`).
            let media_session = tokio::select! {
                _ = shutdown_notify.notified() => break,
                res = dialer_pair_media(
                    &ctrl_session,
                    &media_peer,
                    target_ctrl,
                    viewer_dial_media_target,
                    path,
                    MEDIA_PAIRING_TIMEOUT,
                ) => match res {
                    Ok(s) => s,
                    Err(_) => {
                        ctrl_session.close();
                        tokio::select! {
                            _ = shutdown_notify.notified() => break,
                            _ = tokio::time::sleep(Duration::from_millis(100)) => continue,
                        }
                    }
                }
            };
            (ctrl_session, media_session)
        } else {
            let ctrl_session = tokio::select! {
                _ = shutdown_notify.notified() => break,
                res = ctrl_peer.accept() => match res {
                    Ok(Some(s)) => s,
                    Ok(None) => break,
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                }
            };

            // Pair the media leg via `MAGIC_MEDI` + single-use `MAGIC_BIND` within 5 s so a stray
            // control-only client cannot wedge the viewer or cross-pair with another peer
            // (never by `remote_addr().ip()`).
            let media_session = tokio::select! {
                _ = shutdown_notify.notified() => break,
                res = listener_pair_media(&ctrl_session, &media_peer, MEDIA_PAIRING_TIMEOUT) => match res {
                    Ok(s) => s,
                    Err(_) => {
                        ctrl_session.close();
                        continue;
                    }
                }
            };
            (ctrl_session, media_session)
        };

        let remote_addr = media_session.remote_addr();
        host.on_peer_connected(remote_addr);
        // Announce extended metadata and strided FEC support immediately on connect so modern
        // hosts opt into 32-byte `FLAG_HAS_EXT_META` and `FLAG_FEC_STRIDED` while legacy peers
        // stay 100% compatible.
        let _ = ctrl_session.send_raw_datagram(Bytes::from_static(&MAGIC_EXTM));
        let _ = ctrl_session.send_raw_datagram(Bytes::from_static(&MAGIC_SFEC));
        spawn_transport_probe(
            Arc::clone(&peer_directory),
            Arc::clone(&host),
            Some(remote_addr.ip()),
        );

        let active_stream_gen = Arc::new(AtomicU32::new(1));
        let ctrl_stream_gen = Arc::clone(&active_stream_gen);
        let cursor_filter = Arc::new(std::sync::Mutex::new(CursorDatagramFilter::default()));
        let ctrl_cursor_filter = Arc::clone(&cursor_filter);
        let ctrl_for_ack = ctrl_session.clone();
        let ctrl_for_input = ctrl_session.clone();
        let ctrl_host = Arc::clone(&host);
        let ctrl_tele = Arc::clone(&telemetry);
        let mut ctrl_flight_prod = telemetry.create_producer();
        let ctrl_task = tokio::spawn(async move {
            while let Ok(dgram) = ctrl_session.recv_raw_datagram().await {
                if let Some(pkt) = CursorDatagram::decode(&dgram) {
                    // Immediate 120 Hz cursor delivery over InteractiveVoice control plane.
                    handle_cursor_datagram(
                        pkt,
                        ctrl_cursor_filter.as_ref(),
                        ctrl_host.as_ref(),
                        ctrl_tele.as_ref(),
                        &mut ctrl_flight_prod,
                    );
                } else if dgram.len() > 4
                    && dgram[0..4] == MAGIC_VCFG
                    && let Ok(ControlMessage::VideoStreamConfig {
                        stream_gen,
                        cursor_separated,
                        ..
                    }) = ControlMessage::from_bytes(&dgram[4..])
                {
                    if stream_gen > 0 {
                        ctrl_stream_gen.store(stream_gen, Ordering::Release);
                    }
                    if !cursor_separated {
                        // Host capture embeds the cursor: suppress any overlay cursor at once.
                        ctrl_host.on_cursor(CursorUpdate::embedded_in_video(0));
                    }
                } else if dgram.len() >= 12 && dgram[0..4] == MAGIC_CLKP {
                    let t2_rx = now_monotonic_us();
                    let mut reply = [0u8; 28];
                    reply[0..4].copy_from_slice(&MAGIC_CLKR);
                    reply[4..12].copy_from_slice(&dgram[4..12]);
                    reply[12..20].copy_from_slice(&t2_rx.to_le_bytes());
                    let t3_tx = now_monotonic_us();
                    reply[20..28].copy_from_slice(&t3_tx.to_le_bytes());
                    let _ = ctrl_session.send_raw_datagram(Bytes::copy_from_slice(&reply));
                } else if dgram.len() >= 20 && dgram[0..4] == MAGIC_CLKR {
                    let t4_rx = now_monotonic_us();
                    let t1_tx = u64::from_le_bytes(dgram[4..12].try_into().unwrap_or([0; 8]));
                    let t2_rx = u64::from_le_bytes(dgram[12..20].try_into().unwrap_or([0; 8]));
                    let t3_tx = if dgram.len() >= 28 {
                        u64::from_le_bytes(dgram[20..28].try_into().unwrap_or([0; 8]))
                    } else {
                        t2_rx
                    };
                    let rtt_ms = t4_rx.saturating_sub(t1_tx) as f64 / 1000.0;
                    if rtt_ms.is_finite() && rtt_ms < 5_000.0 {
                        ctrl_host.on_rtt_ms(rtt_ms);
                        ctrl_host.on_clock_sync(t1_tx, t2_rx, t3_tx, t4_rx);
                        ctrl_tele.record_clock_sync(
                            &mut ctrl_flight_prod,
                            telemetry::TraceRole::Viewer,
                            t1_tx,
                            t2_rx,
                            t3_tx,
                            t4_rx,
                        );
                    }
                } else if dgram.len() >= 16 && dgram[0..4] == MAGIC_SYNC {
                    let _ = ctrl_session.send_raw_datagram(Bytes::copy_from_slice(&MAGIC_SYNC));
                }
            }
        });

        let mut reassembler = new_viewer_reassembler();
        let dec_notify = Arc::new(tokio::sync::Notify::new());
        let mut decoder: Option<Box<dyn VideoDecoder>> = None;
        let mut decoder_dims: Option<(u32, u32)> = None;

        let mut frames_rendered: u64 = 0;
        let mut win_frames: u64 = 0;
        let mut win_bytes: u64 = 0;
        let mut prev_fec_recovered: u64 = 0;
        let mut prev_presented: u64 = host.presented_frame_count().unwrap_or(0);
        let mut last_hud = Instant::now();
        let mut hud_tick = tokio::time::interval(Duration::from_millis(250));
        let mut ack_tick = tokio::time::interval(Duration::from_millis(50));
        let mut ack_seq: u32 = 0;
        let mut last_vack_sent_us: u64 = 0;
        let mut hud_ticks: u64 = 0;
        let mut last_decoded_frame: u32 = 0;
        let mut last_presented_frame: u32 = 0;
        let mut last_probe_ts_us: u64 = 0;
        let mut last_probe_rx_us: u64 = 0;
        let mut last_dec_ms = 0.0f64;
        let mut last_gpu_ms = 0.0f64;
        let mut last_zero_copy = false;
        let mut last_nv12_renderer = false;
        let mut last_dims = (0u32, 0u32);
        let mut manual_keyframe_req = false;
        let mut prev_viewer_present_us: u64 = 0;
        let mut prev_host_capture_us: u64 = 0;
        let mut pending_meta: HashMap<u32, PendingViewerFrameMeta> = HashMap::with_capacity(64);
        let mut viewer_flight_prod = telemetry.create_producer();
        let mut anomaly_detector = telemetry::AnomalyDetector::new();

        // Unified platform-agnostic receiver loop driven by `VideoDecoder` + `DecoderFactory`.
        let decoder_failure = loop {
            // Both the asynchronous drain and synchronous submit return here.
            if let Some(reason) = viewer_decoder_failure(decoder.as_deref()) {
                break Some(reason);
            }
            let was_waiting = reassembler.needs_keyframe();
            let mut scheduled_vack: Option<u64> = None;
            let mut ready_frames = Vec::new();
            let grace_wait = reassembler.next_grace_deadline_us().map(|deadline_us| {
                Duration::from_micros(deadline_us.saturating_sub(now_monotonic_us()))
            });
            tokio::select! {
                _ = shutdown_notify.notified() => {
                    send_redundant_release_all(&ctrl_for_input);
                    break None;
                }
                Some(()) = release_all_rx.recv() => {
                    send_redundant_release_all(&ctrl_for_input);
                }
                Some(ev) = input_rx.recv() => {
                    let tx_us = now_monotonic_us();
                    let mut wire = [0u8; INPUT_EVENT_WIRE_LEN];
                    ev.encode(&mut wire);
                    let _ = ctrl_for_input.send_raw_datagram(Bytes::copy_from_slice(&wire));
                    let rec = telemetry::FlightRecord::input_trace(
                        tx_us,
                        telemetry::TraceRole::Viewer,
                        ev.seq,
                        input_kind_code(ev.kind),
                        ev.code,
                        ev.ts_us,
                        tx_us,
                        tx_us,
                        0,
                        0,
                    );
                    if !viewer_flight_prod.record(rec) {
                        telemetry.record_flight(rec);
                    }
                    telemetry.emit_record_if_tracing(rec);
                }
                Some(()) = force_kf_rx.recv() => {
                    manual_keyframe_req = true;
                    reassembler.mark_decode_error();
                    scheduled_vack = Some(0);
                }
                Some((presented_id, present_ts_us)) = presented_rx.recv() => {
                    if presented_id > last_presented_frame {
                        last_presented_frame = presented_id;
                    }
                    // Join against the exact matching `frame_id`'s recorded `present_call_us`.
                    let call_us = pending_meta
                        .remove(&presented_id)
                        .map(|m| m.present_call_us)
                        .filter(|&c| c > 0)
                        .unwrap_or(present_ts_us);
                    let delta_us = present_ts_us.saturating_sub(call_us);
                    let rec = telemetry::FlightRecord::frame_present(
                        present_ts_us,
                        presented_id,
                        call_us,
                        present_ts_us,
                        delta_us,
                        false,
                    );
                    if !viewer_flight_prod.record(rec) {
                        telemetry.record_flight(rec);
                    }
                    telemetry.emit_record_if_tracing(rec);
                }
                _ = ack_tick.tick() => {
                    // 50 ms idle fallback timer: fires immediately if keyframe recovery is needed
                    // or whenever no prompt per-frame VACK has been sent in the last ~45 ms.
                    scheduled_vack = Some(if reassembler.needs_keyframe() || manual_keyframe_req {
                        0
                    } else {
                        45_000
                    });
                }
                ev = rebind.next_rebind() => {
                    // Port-preserving rebind of both legs, then an immediate `CLKP` so the
                    // host sees the (possibly migrated) path at once.
                    let started = Instant::now();
                    let failures = rebind_endpoints(&[&ctrl_peer, &media_peer]).await;
                    send_clkp_probe(&ctrl_for_ack);
                    let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
                    emit_rebind_trace(
                        &telemetry,
                        telemetry::TraceRole::Viewer,
                        network_path_code(&media_session.network_path()),
                        &ev,
                        elapsed_us,
                        failures.len(),
                    );
                    host.on_notice(rebind_notice(&ev, elapsed_us, &failures));
                }
                _ = hud_tick.tick() => {
                    send_clkp_probe(&ctrl_for_ack);

                    let dt = last_hud.elapsed().as_secs_f64().max(1e-3);
                    let presented_now = host.presented_frame_count().unwrap_or(frames_rendered);
                    let presented_delta = presented_now.saturating_sub(prev_presented);
                    prev_presented = presented_now;
                    let fps = if presented_delta > 0 {
                        presented_delta as f64 / dt
                    } else {
                        win_frames as f64 / dt
                    };
                    let mbps = (win_bytes as f64 * 8.0) / (dt * 1_000_000.0);
                    let stats = reassembler.stats();
                    let needs_kf = reassembler.needs_keyframe();
                    let fec_delta = stats.frames_fec_recovered.saturating_sub(prev_fec_recovered);
                    prev_fec_recovered = stats.frames_fec_recovered;
                    let status = if frames_rendered == 0 {
                        SessionLinkStatus::Waiting
                    } else if win_frames == 0 && win_bytes == 0 {
                        SessionLinkStatus::IdleSkipping
                    } else if fec_delta > 0 || needs_kf {
                        SessionLinkStatus::Degraded
                    } else {
                        SessionLinkStatus::Live
                    };
                    let notice = if frames_rendered == 0 && hud_ticks >= 12 {
                        Some(
                            "Waiting for remote video stream — if sharing a Linux screen or Sidecar Display for the first time, approve the ScreenCast prompt on the remote host."
                                .into(),
                        )
                    } else {
                        None
                    };
                    host.on_stats(SessionStats {
                        status,
                        width: last_dims.0,
                        height: last_dims.1,
                        fps,
                        bitrate_mbps: mbps,
                        decode_ms: last_dec_ms,
                        gpu_ms: last_gpu_ms,
                        zero_copy: last_zero_copy,
                        used_nv12_renderer: last_nv12_renderer,
                        frames_rendered,
                        fec_recovered: stats.frames_fec_recovered,
                        needs_keyframe: needs_kf,
                        notice,
                    });
                    telemetry.drain_producers();
                    hud_ticks = hud_ticks.wrapping_add(1);
                    if hud_ticks.is_multiple_of(4) {
                        let path_code = network_path_code(&media_session.network_path());
                        let net_rec = telemetry::FlightRecord::net_window(
                            now_monotonic_us(),
                            telemetry::TraceRole::Viewer,
                            path_code,
                            false,
                            media_session.max_datagram_size().unwrap_or(1162) as u16,
                            0.0,
                            0.0,
                            0,
                            0.0,
                            0,
                            0,
                            0,
                            0,
                            mbps,
                        );
                        if !viewer_flight_prod.record(net_rec) {
                            telemetry.record_flight(net_rec);
                        }
                        telemetry.emit_record_if_tracing(net_rec);
                    }
                    win_frames = 0;
                    win_bytes = 0;
                    last_hud = Instant::now();
                }
                _ = dec_notify.notified() => {
                    if let Some(ref mut dec) = decoder
                        && drain_decoder_outputs(
                            dec.as_mut(),
                            host.as_ref(),
                            telemetry.as_ref(),
                            &mut viewer_flight_prod,
                            &mut anomaly_detector,
                            &mut pending_meta,
                            &ctrl_for_ack,
                            &mut reassembler,
                            &mut last_decoded_frame,
                            &mut last_presented_frame,
                            &mut frames_rendered,
                            &mut win_frames,
                            &mut last_dec_ms,
                            &mut last_gpu_ms,
                            &mut last_zero_copy,
                            &mut last_nv12_renderer,
                            &mut last_dims,
                            &mut prev_viewer_present_us,
                            &mut prev_host_capture_us,
                        )
                    {
                        scheduled_vack = Some(PROMPT_VACK_MIN_INTERVAL_US);
                    }
                }
                () = async {
                    match grace_wait {
                        Some(d) => tokio::time::sleep(d).await,
                        None => std::future::pending::<()>().await,
                    }
                }, if grace_wait.is_some() => {
                    loop {
                        match reassembler.poll_ready() {
                            Ok(Some(ef)) => ready_frames.push(ef),
                            Ok(None) => break,
                            Err(e) => {
                                let msg = e.to_string();
                                host.on_drop_event("wire_reasm_incomplete", 0, None, &msg);
                                telemetry.record_drop(
                                    Some(&mut viewer_flight_prod),
                                    telemetry::TraceRole::Viewer,
                                    "wire_reasm_incomplete",
                                    0,
                                    None,
                                    &msg,
                                );
                                break;
                            }
                        }
                    }
                }
                res = media_session.recv_raw_datagram() => {
                    let Ok(dgram) = res else { break None };
                    // Late `MAGIC_BIND` retransmits / duplicate `MAGIC_BOK`s from pairing.
                    if absorb_post_bind_datagram(&media_session, &dgram, BindLegRole::Media) {
                        continue;
                    }
                    if let Some(pkt) = CursorDatagram::decode(&dgram) {
                        // Backwards-compatible immediate cursor delivery if a legacy host sends
                        // `PICR` on the Media connection.
                        handle_cursor_datagram(
                            pkt,
                            cursor_filter.as_ref(),
                            host.as_ref(),
                            telemetry.as_ref(),
                            &mut viewer_flight_prod,
                        );
                        continue;
                    }
                    win_bytes += dgram.len() as u64;
                    match reassembler.push_datagram_bytes(dgram) {
                        Ok(Some(ef)) => {
                            ready_frames.push(ef);
                            while let Ok(Some(next_ef)) = reassembler.poll_ready() {
                                ready_frames.push(next_ef);
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            let msg = e.to_string();
                            host.on_drop_event("wire_reasm_incomplete", 0, None, &msg);
                            telemetry.record_drop(
                                Some(&mut viewer_flight_prod),
                                telemetry::TraceRole::Viewer,
                                "wire_reasm_incomplete",
                                0,
                                None,
                                &msg,
                            );
                        }
                    }
                }
            }

            for drop_rec in reassembler.drain_drops() {
                let (stage, detail) = match drop_rec.reason {
                    ReassemblerDropReason::IncompleteEvicted => (
                        "wire_reasm_incomplete",
                        "incomplete frame evicted by reassembler",
                    ),
                    ReassemblerDropReason::WholeFrameLost => (
                        "wire_whole_frame_lost",
                        "all slices of intervening frame lost on wire",
                    ),
                    ReassemblerDropReason::SuppressedAwaitingKeyframe => (
                        "viewer_keyframe_wait_suppressed",
                        "dependent P-frame suppressed while awaiting recovery IDR",
                    ),
                };
                host.on_drop_event(stage, 0, Some(drop_rec.frame_id), detail);
                telemetry.record_drop(
                    Some(&mut viewer_flight_prod),
                    telemetry::TraceRole::Viewer,
                    stage,
                    0,
                    Some(drop_rec.frame_id),
                    detail,
                );
                pending_meta.remove(&drop_rec.frame_id);
            }

            let mut fatal_decode_err = None;
            let mut batch_decode_failed = BatchDecodeGuard::default();
            for encoded in ready_frames {
                if !batch_decode_failed.admit(encoded.is_keyframe) {
                    let detail = "dependent P-frame suppressed after batch decode failure awaiting recovery IDR";
                    host.on_drop_event(
                        "viewer_keyframe_wait_suppressed",
                        encoded.capture_seq,
                        Some(encoded.frame_id),
                        detail,
                    );
                    telemetry.record_drop(
                        Some(&mut viewer_flight_prod),
                        telemetry::TraceRole::Viewer,
                        "viewer_keyframe_wait_suppressed",
                        encoded.capture_seq,
                        Some(encoded.frame_id),
                        detail,
                    );
                    pending_meta.remove(&encoded.frame_id);
                    continue;
                }
                let reasm_us = now_monotonic_us();
                // Echo dedicated send-time probe when present so encode/queue jitter never
                // pollutes ABR RTT estimates (falling back to `capture_ts_us` for legacy hosts).
                last_probe_ts_us = if encoded.send_ts_us > 0 {
                    encoded.send_ts_us
                } else {
                    encoded.capture_ts_us
                };
                last_probe_rx_us = probe_rx_timestamp_us(encoded.first_slice_rx_us, reasm_us);
                host.on_frame_meta(
                    encoded.frame_id,
                    encoded.capture_seq,
                    encoded.source_pts_us,
                    encoded.last_injected_input_seq,
                );

                let dims = (encoded.width.max(16), encoded.height.max(16));
                if decoder.is_none() || decoder_dims != Some(dims) {
                    let cb = Arc::clone(&dec_notify);
                    match decoder_factory.create(
                        dims.0,
                        dims.1,
                        PixelFormat::Nv12,
                        crate::HEVC_DECODE_FALLBACK,
                        Some(Arc::new(move || cb.notify_one())),
                    ) {
                        Ok(d) => {
                            decoder = Some(d);
                            decoder_dims = Some(dims);
                        }
                        Err(e) => {
                            let msg =
                                format!("Video decoder init failed ({}x{}): {e}", dims.0, dims.1);
                            host.on_drop_event(
                                "viewer_decode_err",
                                encoded.capture_seq,
                                Some(encoded.frame_id),
                                &msg,
                            );
                            telemetry.record_drop(
                                Some(&mut viewer_flight_prod),
                                telemetry::TraceRole::Viewer,
                                "viewer_decode_err",
                                encoded.capture_seq,
                                Some(encoded.frame_id),
                                &msg,
                            );
                            fatal_decode_err = Some(msg);
                            break;
                        }
                    }
                }

                if let Some(ref mut dec) = decoder {
                    let dec_submit_us = now_monotonic_us();
                    if pending_meta.len() >= 128 {
                        let min_keep = encoded.frame_id.saturating_sub(64);
                        pending_meta.retain(|&fid, _| fid >= min_keep);
                    }
                    pending_meta.insert(
                        encoded.frame_id,
                        PendingViewerFrameMeta {
                            last_injected_input_seq: encoded.last_injected_input_seq,
                            host_capture_ts_us: if encoded.source_pts_us > 0 {
                                encoded.source_pts_us
                            } else {
                                encoded.capture_ts_us
                            },
                            first_slice_rx_us: encoded.first_slice_rx_us,
                            dec_submit_us,
                            fec_recovered: encoded.fec_recovered,
                            present_call_us: 0,
                        },
                    );
                    match dec.submit(&encoded, reasm_us) {
                        Ok(()) => {
                            let (decoded_any, had_error) = drain_decoder_outputs_core(
                                dec.as_mut(),
                                host.as_ref(),
                                telemetry.as_ref(),
                                &mut viewer_flight_prod,
                                &mut anomaly_detector,
                                &mut pending_meta,
                                &ctrl_for_ack,
                                &mut last_decoded_frame,
                                &mut last_presented_frame,
                                &mut frames_rendered,
                                &mut win_frames,
                                &mut last_dec_ms,
                                &mut last_gpu_ms,
                                &mut last_zero_copy,
                                &mut last_nv12_renderer,
                                &mut last_dims,
                                &mut prev_viewer_present_us,
                                &mut prev_host_capture_us,
                            );
                            if had_error {
                                reassembler.mark_decode_error();
                                batch_decode_failed.mark_failed();
                            }
                            if decoded_any {
                                scheduled_vack = Some(PROMPT_VACK_MIN_INTERVAL_US);
                            }
                        }
                        Err(e) => {
                            let msg = e.to_string();
                            reassembler.mark_decode_error();
                            batch_decode_failed.mark_failed();
                            pending_meta.remove(&encoded.frame_id);
                            host.on_drop_event(
                                "viewer_decode_err",
                                encoded.capture_seq,
                                Some(encoded.frame_id),
                                &msg,
                            );
                            telemetry.record_drop(
                                Some(&mut viewer_flight_prod),
                                telemetry::TraceRole::Viewer,
                                "viewer_decode_err",
                                encoded.capture_seq,
                                Some(encoded.frame_id),
                                &msg,
                            );
                        }
                    }
                }
            }
            if let Some(msg) = fatal_decode_err {
                break Some(msg);
            }
            if let Some(interval) =
                vack_interval_us(was_waiting, reassembler.needs_keyframe(), scheduled_vack)
            {
                let _ = maybe_send_vack(
                    &ctrl_for_ack,
                    &reassembler,
                    active_stream_gen.load(Ordering::Acquire),
                    &mut manual_keyframe_req,
                    &mut ack_seq,
                    &mut last_vack_sent_us,
                    last_decoded_frame,
                    last_presented_frame,
                    last_probe_ts_us,
                    last_probe_rx_us,
                    win_bytes,
                    last_hud,
                    interval,
                );
            }
        };

        send_redundant_release_all(&ctrl_for_input);
        ctrl_task.abort();
        if finish_viewer_session(host.as_ref(), disconnect_label_addr, decoder_failure).is_break() {
            return;
        }
    }
}

fn viewer_decoder_failure(decoder: Option<&dyn VideoDecoder>) -> Option<String> {
    decoder?
        .terminal_error()
        .map(|reason| format!("Video decoding stopped: {reason}"))
}

fn finish_viewer_session(
    host: &dyn ScreenShareHost,
    address: SocketAddr,
    decoder_failure: Option<String>,
) -> std::ops::ControlFlow<()> {
    host.on_peer_disconnected(address);
    if let Some(reason) = decoder_failure {
        host.on_notice(reason);
        return std::ops::ControlFlow::Break(());
    }
    std::ops::ControlFlow::Continue(())
}

#[cfg(test)]
#[test]
fn legacy_viewer_exits_when_decoder_factory_cannot_recover() {
    use plugged_in_media::{MediaError, NullVideoDecoder, decoder::RecoveringDecoder};
    let mut decoder = RecoveringDecoder::new(Box::<NullVideoDecoder>::default(), || {
        Err(MediaError::Unavailable("GPU offline".into()))
    });
    assert!(viewer_decoder_failure(Some(&decoder)).is_none());
    decoder.reset();
    #[derive(Default)]
    struct Host(std::sync::Mutex<Vec<String>>);
    impl ScreenShareHost for Host {
        fn on_video_frame(
            &self,
            _: &plugged_in_media::VideoFrame,
            _: bool,
        ) -> crate::config::FramePresentation {
            panic!("terminal decoder produced a frame")
        }
        fn on_notice(&self, msg: String) {
            self.0.lock().expect("events").push(msg);
        }
        fn on_peer_disconnected(&self, _: SocketAddr) {
            self.0.lock().expect("events").push("disconnected".into());
        }
    }
    let host = Host::default();
    let failure = viewer_decoder_failure(Some(&decoder));
    assert!(finish_viewer_session(&host, ([127, 0, 0, 1], 1234).into(), failure).is_break());
    let events = host.0.lock().expect("events");
    assert_eq!(events.len(), 2);
    assert_eq!(events[0], "disconnected");
    assert!(events[1].contains("GPU offline"));
}

#[cfg(test)]
#[test]
fn drained_batch_suppresses_dependent_p_frames_after_failure_until_keyframe() {
    use plugged_in_media::{EncodedFrame, VideoCodec};

    let make_frame = |frame_id: u32, is_keyframe: bool| EncodedFrame {
        frame_id,
        capture_seq: u64::from(frame_id),
        capture_ts_us: u64::from(frame_id) * 16_666,
        source_pts_us: 0,
        encode_done_us: 0,
        last_injected_input_seq: 0,
        send_ts_us: 0,
        first_slice_rx_us: 0,
        fec_recovered: false,
        width: 1920,
        height: 1080,
        codec: VideoCodec::Hevc,
        is_keyframe,
        param_sets: None,
        hvcc_payload: vec![0u8; 32],
    };

    let batch = vec![
        make_frame(1, false), // P(1): triggers decode failure
        make_frame(2, false), // P(2): dependent P-frame, must be suppressed
        make_frame(3, true),  // I(3): independent keyframe, must resume submission
        make_frame(4, false), // P(4): depends on I(3), must be submitted
    ];

    let mut guard = BatchDecodeGuard::default();
    let mut reassembler = FrameReassembler::default();
    let mut submitted = Vec::new();
    let mut suppressed = Vec::new();

    for frame in batch {
        if !guard.admit(frame.is_keyframe) {
            suppressed.push(frame.frame_id);
            continue;
        }
        submitted.push(frame.frame_id);
        if frame.frame_id == 1 {
            reassembler.mark_decode_error();
            guard.mark_failed();
        }
    }

    assert!(reassembler.needs_keyframe());
    assert_eq!(
        submitted,
        vec![1, 3, 4],
        "P(2) must not be submitted after P(1) failed, while I(3) and following P(4) resume"
    );
    assert_eq!(suppressed, vec![2]);
}

#[test]
fn probe_rx_timestamp_prefers_first_slice_arrival_and_clamps_to_reasm() {
    // Normal multi-slice frame: 4.2 ms wire/pacing spread is subtracted from ABR RTT via hold_us.
    assert_eq!(probe_rx_timestamp_us(1_000_500, 1_004_700), 1_000_500);
    // Single-slice or zero-spread frame: identical.
    assert_eq!(probe_rx_timestamp_us(1_004_700, 1_004_700), 1_004_700);
    // Missing first-slice timestamp (legacy/synthetic test): falls back to reasm_us.
    assert_eq!(probe_rx_timestamp_us(0, 1_004_700), 1_004_700);
    // Out-of-order / inverted clock guard: never exceeds reasm_us.
    assert_eq!(probe_rx_timestamp_us(1_005_000, 1_004_700), 1_004_700);
}
