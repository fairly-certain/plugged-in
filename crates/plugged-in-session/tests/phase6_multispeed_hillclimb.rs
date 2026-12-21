//! Deterministic 5-tier network speed matrix integration suite (`Phase 6`).
//!
//! Exercises the real production sender/receiver media control plane (`LiveVideoAbr`,
//! `AdaptiveFps`, `StaticRefiner`, `hillclimb_support::send_scheduled`,
//! `hillclimb_support::compute_slice_config`, and `FrameReassembler`) through a strictly
//! chronological per-datagram discrete-event link model that preserves real production TX pacing
//! offsets across:
//! 1. Gigabit LAN (`1 ms` RTT, `0%` loss, `0 ms` jitter, `120 Hz`, zero FEC).
//! 2. Fast WAN (`55 ms` Tailscale Direct, `47–57 ms` RTT, isolated QUIC `ce`, `FLAG_FEC_STRIDED`
//!    with 4-packet consecutive burst recovery, and `4 ms` reorder grace rescuing a `2 ms` late
//!    slice chronologically across frames 120 and 121).
//! 3. Constrained 4G/LTE (`100 ms` RTT, `20 ms` jitter, `~1%` loss, `12 Mbps` PHY bearer for
//!    `8.5 Mbps` video ceiling + FEC, `60 fps` hold, per-datagram bottleneck admission).
//! 4. Near-3G Mobile (`230 ms` RTT, `40 ms` jitter, `2%` loss, `1.2 Mbps` per-datagram tail-drop
//!    bottleneck, budget-aware wire sizing, direct-only `<= 16 KiB` static refinement, and
//!    `<= 5.0 s` recovery to Fast WAN).
//! 5. Direct LAN Wi-Fi ISP off-channel scan (`5 ms` clean LAN baseline, periodic `120–200 ms`
//!    off-channel scan delay spikes with `~10–15%` burst loss, zero deadlock/collapse trap, and
//!    prompt `<= 5.0 s` recovery to `>= 15 Mbps` with `0%` post-recovery loss).
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use plugged_in_media::abr::{AdaptiveFps, LiveVideoAbr};
use plugged_in_media::idle::{
    RefineAction, RefineEligibilityInput, StaticRefinePolicy, StaticRefiner, is_refine_eligible,
};
use plugged_in_media::types::{EncodedFrame, HevcParamSets, VideoCodec};
use plugged_in_media::wire::{
    DEFAULT_REORDER_GRACE_US, FLAG_FEC_STRIDED, FrameReassembler, SliceConfig, VIDEO_SLICE_HDR_LEN,
    VideoSliceHeader, slice_encoded_frame,
};
use plugged_in_protocol::{ControlMessage, InputEvent, NetworkPath};
use plugged_in_session::hillclimb_support::{
    DEFERRED_PARITY_IDLE_FLUSH, DEFERRED_PARITY_SECOND_FLUSH, DeferredParityQueue, SliceRetxCache,
    SlicedSendReport, TX_PACING_QUANTUM_US, compute_slice_config, compute_tx_pacing_plan,
    flush_deferred_parity, send_scheduled,
};
use plugged_in_transport::{
    BulkTransferStats, NetProfile, PerPathBulkYielder, SimSession, TransportError,
    TransportSession, TransportStats,
};

/// Maximum safe QUIC media datagram payload over Tailscale's 1280 B IPv6/WireGuard floor
/// (matches `plugged_in_session::TAILSCALE_SAFE_MAX_DGRAM`).
const TAILSCALE_SAFE_MAX_DGRAM: usize = 1162;

/// Typical LAN QUIC datagram ceiling (1500 B Ethernet MTU minus IP/UDP/QUIC framing).
const LAN_MAX_DGRAM: usize = 1452;

/// Maximum per-slice payload bytes under [`TAILSCALE_SAFE_MAX_DGRAM`] after the 16 B QUIC margin
/// and 32 B [`VIDEO_SLICE_HDR_LEN`].
const TAILSCALE_MAX_SLICE_PAYLOAD: usize = (TAILSCALE_SAFE_MAX_DGRAM - 16) - VIDEO_SLICE_HDR_LEN;

/// Recording [`TransportSession`] wrapper over [`SimSession`] that validates live path MTU and
/// captures every `(Instant, Bytes)` emitted by production [`send_scheduled`].
#[derive(Clone)]
struct RecordingTransportSession {
    inner: SimSession,
    max_dgram: usize,
    sent: Arc<Mutex<Vec<(Instant, Bytes)>>>,
}

impl RecordingTransportSession {
    fn new(max_dgram: usize, seed: u64) -> Self {
        let (tx, _rx) = SimSession::pair(NetProfile::LAN_CLEAN, seed);
        Self {
            inner: tx,
            max_dgram,
            sent: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn take_sent(&self) -> Vec<(Instant, Bytes)> {
        std::mem::take(&mut *self.sent.lock().expect("recording lock"))
    }
}

impl TransportSession for RecordingTransportSession {
    fn remote_addr(&self) -> SocketAddr {
        self.inner.remote_addr()
    }
    fn rtt(&self) -> Duration {
        self.inner.rtt()
    }
    fn max_datagram_size(&self) -> Option<usize> {
        Some(self.max_dgram)
    }
    fn datagram_send_buffer_space(&self) -> usize {
        self.inner.datagram_send_buffer_space()
    }
    fn stats(&self) -> TransportStats {
        self.inner.stats()
    }
    fn network_path(&self) -> NetworkPath {
        self.inner.network_path()
    }
    fn send_raw_datagram(&self, payload: Bytes) -> Result<(), TransportError> {
        if payload.len() > self.max_dgram {
            return Err(TransportError::OversizedDatagram {
                attempted: payload.len(),
                max_allowed: Some(self.max_dgram),
            });
        }
        self.sent
            .lock()
            .expect("recording lock")
            .push((Instant::now(), payload));
        Ok(())
    }
    fn recv_raw_datagram(
        &self,
    ) -> impl std::future::Future<Output = Result<Bytes, TransportError>> + Send {
        self.inner.recv_raw_datagram()
    }
    fn send_input_datagram(&self, event: &InputEvent) -> Result<(), TransportError> {
        self.inner.send_input_datagram(event)
    }
    fn recv_input_datagram(
        &self,
    ) -> impl std::future::Future<Output = Result<InputEvent, TransportError>> + Send {
        self.inner.recv_input_datagram()
    }
    fn send_control<'a>(
        &'a self,
        msg: &'a ControlMessage,
    ) -> impl std::future::Future<Output = Result<(), TransportError>> + Send + 'a {
        self.inner.send_control(msg)
    }
    fn recv_control(
        &self,
    ) -> impl std::future::Future<Output = Result<ControlMessage, TransportError>> + Send {
        self.inner.recv_control()
    }
    fn send_clipboard_bulk<'a>(
        &'a self,
        offer_id: u64,
        mime_type: &'a str,
        data: &'a [u8],
    ) -> impl std::future::Future<Output = Result<(), TransportError>> + Send + 'a {
        self.inner.send_clipboard_bulk(offer_id, mime_type, data)
    }
    fn send_clipboard_bulk_paced<'a>(
        &'a self,
        offer_id: u64,
        mime_type: &'a str,
        data: &'a [u8],
        yielder: &'a mut PerPathBulkYielder,
    ) -> impl std::future::Future<Output = Result<BulkTransferStats, TransportError>> + Send + 'a
    {
        self.inner
            .send_clipboard_bulk_paced(offer_id, mime_type, data, yielder)
    }
    fn recv_clipboard_bulk(
        &self,
    ) -> impl std::future::Future<Output = Result<(u64, String, Vec<u8>), TransportError>> + Send
    {
        self.inner.recv_clipboard_bulk()
    }
    fn close(&self) {
        self.inner.close();
    }
    fn closed(&self) -> impl std::future::Future<Output = ()> + Send {
        self.inner.closed()
    }
    fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }
}

/// Transmit `frame` through real production [`send_scheduled`] plus the real production
/// [`DeferredParityQueue`] (stage 1 at `+4 ms`, optional stage 2 repeat at `+8 ms` for tiny
/// `1–2` slice fast-WAN frames) and return `(SlicedSendReport, Vec<(relative_send_offset_us, Bytes)>)`.
async fn send_frame_and_capture(
    rec: &RecordingTransportSession,
    frame: &EncodedFrame,
    max_dgram: usize,
    fec_group_size: usize,
    strided_fec: bool,
    target_bitrate_kbps: Option<u32>,
) -> (SlicedSendReport, Vec<(u64, Bytes)>) {
    let mut rep = send_scheduled(
        rec,
        frame,
        max_dgram,
        fec_group_size,
        false,
        strided_fec,
        target_bitrate_kbps,
    )
    .await
    .expect("production send_scheduled must succeed");
    let primary_emitted = rec.take_sent();
    let pacing_burst = primary_emitted
        .first()
        .and_then(|(_, first)| VideoSliceHeader::decode(first))
        .and_then(|hdr| {
            let fec_slices = usize::from(hdr.fec_slices);
            let total_slices = usize::from(hdr.data_slices) + fec_slices;
            compute_tx_pacing_plan(max_dgram, total_slices, fec_slices, target_bitrate_kbps)
        })
        .map(|(burst_slices, _)| burst_slices);
    // Derive deterministic relative TX offsets from the exact production `compute_tx_pacing_plan`
    // schedule rather than wall-clock `Instant::now()` deltas so OS scheduler jitter during
    // parallel CI runs cannot flake bottleneck admission tests (real timer spacing is covered
    // directly by `media_send::tests::wan_timer_aligned_burst_pacing_spaces_24_slice_frame`).
    let mut paced_datagrams: Vec<(u64, Bytes)> = primary_emitted
        .into_iter()
        .enumerate()
        .map(|(idx, (_, bytes))| {
            let offset_us = pacing_burst.map_or(0, |burst| {
                ((idx / burst) as u64).saturating_mul(TX_PACING_QUANTUM_US)
            });
            (offset_us, bytes)
        })
        .collect();

    let mut repeat_slices_sent: u16 = 0;
    let mut repeat_bytes_sent: u32 = 0;
    if !rep.deferred_parity.is_empty() {
        let t0 = tokio::time::Instant::now();
        let mut queue = DeferredParityQueue::default();
        queue.schedule(
            t0,
            std::mem::take(&mut rep.deferred_parity),
            rep.deferred_parity_repeat,
        );
        // Stage 1 at +4 ms.
        if let Some(stage1) = queue.take_due_stage(t0 + DEFERRED_PARITY_IDLE_FLUSH) {
            assert!(!stage1.is_repeat);
            let _ = flush_deferred_parity(rec, stage1.slices).await;
            queue.note_stage1_completed(t0 + DEFERRED_PARITY_IDLE_FLUSH);
            for (_, bytes) in rec.take_sent() {
                paced_datagrams.push((DEFERRED_PARITY_IDLE_FLUSH.as_micros() as u64, bytes));
            }
        }
        // Optional stage 2 repeat at +8 ms (only armed on >= 12 Mbps WAN 1–2 slice P-frames).
        if let Some(stage2) = queue.take_due_stage(t0 + DEFERRED_PARITY_SECOND_FLUSH) {
            assert!(stage2.is_repeat);
            let stats = flush_deferred_parity(rec, stage2.slices).await;
            repeat_slices_sent = repeat_slices_sent.saturating_add(stats.slices_sent);
            repeat_bytes_sent = repeat_bytes_sent.saturating_add(stats.bytes_sent);
            for (_, bytes) in rec.take_sent() {
                paced_datagrams.push((DEFERRED_PARITY_SECOND_FLUSH.as_micros() as u64, bytes));
            }
        }
        assert!(queue.is_empty());
    }
    assert_eq!(
        repeat_bytes_sent, rep.deferred_parity_repeat_bytes,
        "actual stage-2 repeat bytes must match SlicedSendReport::deferred_parity_repeat_bytes on frame {}",
        frame.frame_id
    );
    assert_eq!(
        paced_datagrams.len(),
        usize::from(rep.slice_count) + usize::from(repeat_slices_sent),
        "captured datagram count must match SlicedSendReport::slice_count + repeat slices on frame {}",
        frame.frame_id
    );
    let actual_wire_bytes: u32 = paced_datagrams
        .iter()
        .map(|(_, b)| u32::try_from(b.len()).expect("slice len fits u32"))
        .sum();
    assert_eq!(
        actual_wire_bytes,
        rep.wire_with_fec_bytes + repeat_bytes_sent,
        "captured datagram byte sum must match wire_with_fec_bytes + repeat_bytes on frame {}",
        frame.frame_id
    );
    (rep, paced_datagrams)
}

/// Per-datagram FIFO bottleneck queue with explicit tail-drop overflow (never clamps `queue_bytes`).
struct BottleneckQueue {
    cap_bps: u64,
    max_queue_bytes: u64,
    queue_bytes: u64,
    last_drain_us: u64,
}

impl BottleneckQueue {
    fn new(cap_bps: u64, max_queue_bytes: u64, start_us: u64) -> Self {
        Self {
            cap_bps,
            max_queue_bytes,
            queue_bytes: 0,
            last_drain_us: start_us,
        }
    }

    fn drain_to(&mut self, now_us: u64) {
        if now_us <= self.last_drain_us {
            return;
        }
        let dt_us = u128::from(now_us - self.last_drain_us);
        let drained = (dt_us * u128::from(self.cap_bps)) / 8_000_000;
        self.queue_bytes = self
            .queue_bytes
            .saturating_sub(u64::try_from(drained).unwrap_or(u64::MAX));
        self.last_drain_us = now_us;
    }

    /// Admit one datagram of `wire_bytes` at its paced send instant `now_us`.
    /// Returns `Some(queue_delay_us)` if admitted, or `None` on tail-drop overflow.
    fn try_enqueue(&mut self, now_us: u64, wire_bytes: u64) -> Option<u64> {
        self.drain_to(now_us);
        if self.queue_bytes.saturating_add(wire_bytes) > self.max_queue_bytes {
            return None;
        }
        self.queue_bytes = self.queue_bytes.saturating_add(wire_bytes);
        let delay_us = (u128::from(self.queue_bytes) * 8_000_000) / u128::from(self.cap_bps);
        Some(u64::try_from(delay_us).unwrap_or(u64::MAX))
    }
}

struct InFlightDatagram {
    rx_arrive_us: u64,
    rev_delay_us: u64,
    send_us: u64,
    bytes: Bytes,
}

#[derive(Clone, Copy, Debug)]
struct InFlightAck {
    ack_arrive_us: u64,
    ack_seq: u32,
    last_decoded_frame: u32,
    frames_fec_recovered: u32,
    frames_dropped: u32,
    needs_keyframe: bool,
    echo_probe_us: u64,
}

/// Strict chronological per-datagram two-stage event queue (`datagram rx -> grace -> ack rx`).
/// Never delivers a receiver datagram, grace expiration, or sender ACK before its arrival time.
struct ChronologicalPipeline {
    rx_queue: BTreeMap<(u64, u64), InFlightDatagram>,
    ack_queue: BTreeMap<(u64, u64), InFlightAck>,
    expected_frames: BTreeMap<u32, (Vec<u8>, Option<HevcParamSets>)>,
    completed_frames: Vec<(u32, bool)>,
    next_event_id: u64,
    next_ack_seq: u32,
    last_decoded_frame: u32,
    last_completed_send_us: u64,
    last_rx_us: u64,
    last_ack_us: u64,
    saw_grace_armed: bool,
}

impl ChronologicalPipeline {
    fn new() -> Self {
        Self {
            rx_queue: BTreeMap::new(),
            ack_queue: BTreeMap::new(),
            expected_frames: BTreeMap::new(),
            completed_frames: Vec::new(),
            next_event_id: 0,
            next_ack_seq: 0,
            last_decoded_frame: 0,
            last_completed_send_us: 0,
            last_rx_us: 0,
            last_ack_us: 0,
            saw_grace_armed: false,
        }
    }

    fn register_frame(&mut self, frame: &EncodedFrame) {
        self.expected_frames.insert(
            frame.frame_id,
            (frame.hvcc_payload.clone(), frame.param_sets.clone()),
        );
    }

    fn push_datagram(&mut self, rx_arrive_us: u64, rev_delay_us: u64, send_us: u64, bytes: Bytes) {
        assert!(
            rx_arrive_us >= send_us,
            "RX arrival ({rx_arrive_us}) cannot precede send time ({send_us})"
        );
        self.next_event_id += 1;
        self.rx_queue.insert(
            (rx_arrive_us, self.next_event_id),
            InFlightDatagram {
                rx_arrive_us,
                rev_delay_us,
                send_us,
                bytes,
            },
        );
    }

    fn schedule_ack(&mut self, ack_arrive_us: u64, reasm: &FrameReassembler, echo_probe_us: u64) {
        self.next_event_id += 1;
        self.next_ack_seq += 1;
        let stats = reasm.stats();
        self.ack_queue.insert(
            (ack_arrive_us, self.next_event_id),
            InFlightAck {
                ack_arrive_us,
                ack_seq: self.next_ack_seq,
                last_decoded_frame: self.last_decoded_frame,
                frames_fec_recovered: stats.frames_fec_recovered as u32,
                frames_dropped: (stats.frames_dropped_incomplete + stats.frames_lost_whole) as u32,
                needs_keyframe: reasm.needs_keyframe(),
                echo_probe_us,
            },
        );
    }

    fn record_completed(&mut self, assembled: EncodedFrame) {
        if let Some((expected_payload, expected_ps)) =
            self.expected_frames.remove(&assembled.frame_id)
        {
            assert_eq!(assembled.hvcc_payload, expected_payload);
            assert_eq!(assembled.param_sets, expected_ps);
        }
        self.last_decoded_frame = assembled.frame_id;
        self.last_completed_send_us = assembled.capture_ts_us;
        self.completed_frames
            .push((assembled.frame_id, assembled.fec_recovered));
    }

    fn next_event_time_us(&self, reasm: &FrameReassembler) -> Option<u64> {
        let next_rx = self.rx_queue.first_key_value().map(|(&(t, _), _)| t);
        let next_grace = reasm.next_grace_deadline_us();
        let next_ack = self.ack_queue.first_key_value().map(|(&(t, _), _)| t);
        [next_rx, next_grace, next_ack].into_iter().flatten().min()
    }

    /// Process all datagram arrivals, reorder-grace expirations, and reverse `VACK` arrivals
    /// strictly chronologically up to `until_us`.
    fn advance_to<F>(&mut self, until_us: u64, reasm: &mut FrameReassembler, mut on_ack: F)
    where
        F: FnMut(InFlightAck),
    {
        loop {
            let next_rx = self.rx_queue.first_key_value().map(|(&(t, _), _)| t);
            let next_grace = reasm.next_grace_deadline_us();
            let next_ack = self.ack_queue.first_key_value().map(|(&(t, _), _)| t);
            let Some(t) = [next_rx, next_grace, next_ack].into_iter().flatten().min() else {
                break;
            };
            if t > until_us {
                break;
            }

            if next_rx == Some(t) {
                let (_, dg) = self.rx_queue.pop_first().expect("peeked datagram");
                assert!(
                    dg.rx_arrive_us >= self.last_rx_us,
                    "RX datagrams must be processed chronologically ({} < {})",
                    dg.rx_arrive_us,
                    self.last_rx_us
                );
                self.last_rx_us = dg.rx_arrive_us;
                let had_need_kf = reasm.needs_keyframe();
                let mut completed_any = false;
                if let Some(assembled) = reasm
                    .push_datagram_bytes_at(dg.bytes, t)
                    .expect("chronological datagram reassembly")
                {
                    let send_ts = assembled.capture_ts_us;
                    self.record_completed(assembled);
                    completed_any = true;
                    self.schedule_ack(t.saturating_add(dg.rev_delay_us), reasm, send_ts);
                    while let Some(unblocked) = reasm
                        .poll_ready_at(t)
                        .expect("chronological poll_ready after completion")
                    {
                        let u_send_ts = unblocked.capture_ts_us;
                        self.record_completed(unblocked);
                        self.schedule_ack(t.saturating_add(dg.rev_delay_us), reasm, u_send_ts);
                    }
                }
                if reasm.next_grace_deadline_us().is_some() {
                    self.saw_grace_armed = true;
                }
                if !completed_any && !had_need_kf && reasm.needs_keyframe() {
                    self.schedule_ack(t.saturating_add(dg.rev_delay_us), reasm, dg.send_us);
                }
            } else if next_grace == Some(t) {
                let had_need_kf = reasm.needs_keyframe();
                let mut completed_any = false;
                while let Some(unblocked) = reasm
                    .poll_ready_at(t)
                    .expect("chronological reorder grace poll")
                {
                    let u_send_ts = unblocked.capture_ts_us;
                    self.record_completed(unblocked);
                    completed_any = true;
                    self.schedule_ack(t, reasm, u_send_ts);
                }
                if !completed_any && !had_need_kf && reasm.needs_keyframe() {
                    self.schedule_ack(t, reasm, self.last_completed_send_us);
                }
            } else if next_ack == Some(t) {
                let (_, ack) = self.ack_queue.pop_first().expect("peeked ack");
                assert!(
                    ack.ack_arrive_us >= self.last_ack_us,
                    "ACKs must be delivered chronologically ({} < {})",
                    ack.ack_arrive_us,
                    self.last_ack_us
                );
                self.last_ack_us = ack.ack_arrive_us;
                on_ack(ack);
            }
        }
    }
}

fn make_frame(
    frame_id: u32,
    payload_len: usize,
    is_keyframe: bool,
    capture_ts_us: u64,
) -> EncodedFrame {
    let hvcc_payload: Vec<u8> = (0..payload_len)
        .map(|i| ((i.wrapping_mul(31) ^ (frame_id as usize)) & 0xFF) as u8)
        .collect();
    EncodedFrame {
        frame_id,
        capture_seq: 0,
        capture_ts_us,
        source_pts_us: 0,
        encode_done_us: capture_ts_us.saturating_add(500),
        last_injected_input_seq: 0,
        send_ts_us: 0,
        first_slice_rx_us: 0,
        fec_recovered: false,
        width: 1920,
        height: 1080,
        codec: VideoCodec::Hevc,
        is_keyframe,
        param_sets: if is_keyframe {
            Some(HevcParamSets {
                vps: vec![0x40, 0x01, 0x0c, 0x01],
                sps: vec![0x42, 0x01, 0x01, 0x01, 0x60],
                pps: vec![0x44, 0x01, 0xc1, 0x72],
            })
        } else {
            None
        },
        hvcc_payload,
    }
}

#[tokio::test]
async fn tier1_lan_120hz_zero_fec_and_full_rate() {
    let mut abr = LiveVideoAbr::new(1, 6_000, 750, 35_000);
    let mut fps = AdaptiveFps::new(120);
    let mut reasm = FrameReassembler::default();
    let rec = RecordingTransportSession::new(LAN_MAX_DGRAM, 1);
    let mut pipe = ChronologicalPipeline::new();

    let start_us: u64 = 1_000_000;
    let end_us: u64 = start_us + 3_000_000;
    let mut send_us = start_us;
    let mut frame_id: u32 = 0;
    let mut current_fec_group: usize = abr.poll_action(start_us, false).fec_group_size;

    while send_us < end_us {
        pipe.advance_to(send_us, &mut reasm, |ack| {
            let cliff = abr.on_video_ack(
                ack.ack_arrive_us,
                1,
                ack.ack_seq,
                ack.last_decoded_frame,
                ack.frames_fec_recovered,
                ack.frames_dropped,
                ack.needs_keyframe,
                ack.echo_probe_us,
                0,
            );
            assert!(cliff.is_none(), "clean LAN must never trigger a cliff cut");
            let act = abr.poll_action(ack.ack_arrive_us, false);
            assert_eq!(
                act.fec_group_size, 0,
                "clean 1 ms LAN must keep fec_group_size == 0"
            );
            assert!(act.drain_pause_ms.is_none());
            assert!(!act.force_keyframe);
            current_fec_group = act.fec_group_size;
            fps.update(&abr, ack.ack_arrive_us, false, false);
        });

        let pre_act = abr.poll_action(send_us, false);
        assert_eq!(
            pre_act.fec_group_size, 0,
            "clean 1 ms LAN must keep fec_group_size == 0 at send_us={send_us}"
        );
        current_fec_group = pre_act.fec_group_size;

        frame_id += 1;
        let current_fps = fps.ceiling();
        let frame_interval_us = 1_000_000 / u64::from(current_fps);
        let target_kbps = abr.current_kbps();
        let payload_len =
            ((u64::from(target_kbps) * 1_000 / 8) / u64::from(current_fps)).max(2_000) as usize;
        let frame = make_frame(frame_id, payload_len, frame_id == 1, send_us);
        pipe.register_frame(&frame);

        let (_rep, paced_slices) = send_frame_and_capture(
            &rec,
            &frame,
            LAN_MAX_DGRAM,
            current_fec_group,
            true,
            Some(target_kbps),
        )
        .await;
        assert!(!paced_slices.is_empty());

        for (offset_us, slice) in paced_slices {
            let hdr = VideoSliceHeader::decode(&slice).expect("valid video slice header");
            assert_eq!(
                hdr.fec_slices, 0,
                "clean LAN must emit zero FEC parity slices on frame {frame_id}"
            );
            assert!(!hdr.is_parity());
            // Clean 1 ms RTT (500 us forward + 500 us reverse), zero pacing delay on LAN.
            pipe.push_datagram(send_us + offset_us + 500, 500, send_us, slice);
        }

        send_us += frame_interval_us;
    }

    while let Some(t) = pipe.next_event_time_us(&reasm) {
        pipe.advance_to(t, &mut reasm, |ack| {
            let cliff = abr.on_video_ack(
                ack.ack_arrive_us,
                1,
                ack.ack_seq,
                ack.last_decoded_frame,
                ack.frames_fec_recovered,
                ack.frames_dropped,
                ack.needs_keyframe,
                ack.echo_probe_us,
                0,
            );
            assert!(cliff.is_none());
            let act = abr.poll_action(ack.ack_arrive_us, false);
            assert_eq!(act.fec_group_size, 0);
            assert!(act.drain_pause_ms.is_none());
            assert!(!act.force_keyframe);
            current_fec_group = act.fec_group_size;
            fps.update(&abr, ack.ack_arrive_us, false, false);
        });
    }

    let stats = reasm.stats();
    assert_eq!(current_fec_group, 0);
    assert!(
        abr.current_kbps() >= 20_000,
        "clean LAN bitrate must reach >= 20 Mbps (got {} kbps)",
        abr.current_kbps()
    );
    assert_eq!(
        fps.ceiling(),
        120,
        "clean LAN AdaptiveFps must promote to 120 fps (got {})",
        fps.ceiling()
    );
    assert_eq!(
        stats.frames_completed,
        u64::from(frame_id),
        "100% of LAN frames must reassemble"
    );
    assert_eq!(stats.parity_slices_received, 0);
    assert_eq!(stats.frames_fec_recovered, 0);
    assert_eq!(stats.frames_dropped_incomplete, 0);
    assert_eq!(stats.frames_lost_whole, 0);
    assert_eq!(stats.frames_suppressed_awaiting_keyframe, 0);
    assert!(!reasm.needs_keyframe());
    assert!(reasm.drain_drops().is_empty());
}

#[tokio::test]
async fn tier2_fast_wan_55ms_holds_high_bitrate_and_recovers_4pkt_bursts() {
    let mut abr = LiveVideoAbr::new(1, 20_000, 750, 35_000);
    abr.seed_initial_rtt_ms(50.0, 990_000);
    let mut current_fec_group = abr.poll_action(990_000, false).fec_group_size;
    let mut reasm = FrameReassembler::new(8).with_reorder_grace_us(DEFAULT_REORDER_GRACE_US);
    let rec = RecordingTransportSession::new(TAILSCALE_SAFE_MAX_DGRAM, 2);
    let mut pipe = ChronologicalPipeline::new();

    let start_us: u64 = 1_000_000;
    let step_us: u64 = 16_667; // 60 Hz
    let total_frames: u32 = 240;
    let mut ce: u64 = 0;
    let mut min_kbps = abr.current_kbps();

    // 47–57 ms Tailscale Direct RTT pattern (zero sustained queue, 10 ms peak-to-peak spread).
    const WAN_RTTS_MS: [u64; 6] = [47, 52, 57, 54, 49, 55];

    for frame_id in 1..=total_frames {
        let send_us = start_us + u64::from(frame_id - 1) * step_us;

        // Strictly chronological: process all due receiver datagrams, grace expirations, and
        // sender ACKs (`<= send_us`) before sending EVERY frame (including frames 120 and 121).
        pipe.advance_to(send_us, &mut reasm, |ack| {
            let cliff = abr.on_video_ack(
                ack.ack_arrive_us,
                1,
                ack.ack_seq,
                ack.last_decoded_frame,
                ack.frames_fec_recovered,
                ack.frames_dropped,
                ack.needs_keyframe,
                ack.echo_probe_us,
                0,
            );
            assert!(
                cliff.is_none(),
                "55 ms Fast WAN must not false-trigger a fast cliff cut (ack_seq={})",
                ack.ack_seq
            );
            let act = abr.poll_action(ack.ack_arrive_us, false);
            assert!(!act.force_keyframe);
            assert!(act.drain_pause_ms.is_none());
            current_fec_group = act.fec_group_size;
            min_kbps = min_kbps.min(abr.current_kbps());
        });

        // Inject isolated QUIC congestion events periodically (must not collapse bitrate).
        if frame_id > 1 && frame_id.is_multiple_of(60) {
            ce += 1;
            abr.set_quic_congestion_events(ce);
        }

        let pre_act = abr.poll_action(send_us, false);
        assert!(!pre_act.force_keyframe);
        assert!(pre_act.drain_pause_ms.is_none());
        current_fec_group = pre_act.fec_group_size;

        let is_burst_frame = frame_id == 30 || frame_id == 90;
        let is_reorder_frame = frame_id == 120;
        let is_micro_fade_frame = frame_id == 150;
        let is_four_slice_fade_frame = frame_id == 180;
        let payload_len = if is_burst_frame || is_reorder_frame {
            40 * TAILSCALE_MAX_SLICE_PAYLOAD
        } else if is_micro_fade_frame {
            500
        } else if is_four_slice_fade_frame {
            4 * TAILSCALE_MAX_SLICE_PAYLOAD
        } else {
            16 * TAILSCALE_MAX_SLICE_PAYLOAD
        };
        let frame = make_frame(frame_id, payload_len, frame_id == 1, send_us);
        pipe.register_frame(&frame);

        // Route directly through real production `send_scheduled` + `DeferredParityQueue` with
        // ABR's exact `fec_group_size` and `strided_fec = true`.
        let (rep, paced_slices) = send_frame_and_capture(
            &rec,
            &frame,
            TAILSCALE_SAFE_MAX_DGRAM,
            current_fec_group,
            true,
            Some(abr.current_kbps()),
        )
        .await;
        assert!(rep.deferred_parity.is_empty());

        let first_hdr = VideoSliceHeader::decode(&paced_slices[0].1).expect("valid slice header");
        assert_ne!(
            first_hdr.flags & FLAG_FEC_STRIDED,
            0,
            "production send_scheduled must emit FLAG_FEC_STRIDED on frame {frame_id}"
        );
        if is_micro_fade_frame {
            assert_eq!(first_hdr.data_slices, 1);
            assert_eq!(first_hdr.fec_slices, 1);
            assert!(
                rep.deferred_parity_repeat,
                "1-slice fast-WAN frame 150 must arm two-stage deferred parity repeat"
            );
            assert_eq!(
                paced_slices.len(),
                3,
                "1-slice fast-WAN frame 150 must emit data (0 ms) + stage1 (+4 ms) + stage2 (+8 ms)"
            );
        } else if is_four_slice_fade_frame {
            assert_eq!(first_hdr.data_slices, 4);
            assert_eq!(first_hdr.fec_slices, 4);
            assert!(
                !rep.deferred_parity_repeat,
                "4-slice fast-WAN frame 180 must use stage-1 deferred parity only (zero extra repeat bytes)"
            );
            assert_eq!(
                paced_slices.len(),
                8,
                "4-slice fast-WAN frame 180 must emit 4 data (0 ms) + 4 deferred parity (+4 ms)"
            );
            assert_eq!(paced_slices.iter().filter(|(off, _)| *off == 0).count(), 4);
            assert_eq!(
                paced_slices
                    .iter()
                    .filter(|(off, _)| *off == DEFERRED_PARITY_IDLE_FLUSH.as_micros() as u64)
                    .count(),
                4
            );
        } else {
            assert!(
                first_hdr.fec_slices >= 4,
                "production send_scheduled must emit >= 4 strided parity groups on frame {frame_id} (got {})",
                first_hdr.fec_slices
            );
        }
        if is_burst_frame || is_reorder_frame {
            assert_eq!(
                first_hdr.data_slices, 40,
                "40-slice test frame {frame_id} must carry exactly 40 data slices"
            );
        }

        let rtt_us = WAN_RTTS_MS[(frame_id as usize) % WAN_RTTS_MS.len()] * 1_000;
        let fwd_prop_us = rtt_us / 2;
        let rev_delay_us = rtt_us - fwd_prop_us;

        if is_reorder_frame {
            // Exercise the 4 ms reorder grace window strictly chronologically:
            // Frame 120 experiences a forward delay so its main slices arrive 1 ms BEFORE frame 121
            // (sent at `send_us + step_us`), while data slice 5 arrives 2 ms after frame 120's main
            // slices (1 ms AFTER frame 121 completes, inside the 4 ms grace window) and its matching
            // strided parity slice is dropped so only reorder grace can rescue frame 120.
            let fec_k = first_hdr.fec_slices;
            let delayed_data_idx: u16 = 5;
            let matching_parity_idx: u16 = first_hdr.data_slices + (delayed_data_idx % fec_k);
            let f121_fwd_prop_us = WAN_RTTS_MS[121 % WAN_RTTS_MS.len()] * 1_000 / 2;
            let f120_target_rx_us = send_us + step_us + f121_fwd_prop_us - 1_000;
            for (_offset_us, slice) in paced_slices {
                let hdr = VideoSliceHeader::decode(&slice).expect("valid header");
                if hdr.slice_idx == matching_parity_idx {
                    continue;
                }
                let rx_us = if hdr.slice_idx == delayed_data_idx {
                    f120_target_rx_us + 2_000
                } else {
                    f120_target_rx_us
                };
                pipe.push_datagram(rx_us, rev_delay_us, send_us, slice);
            }
            continue;
        }

        // Drop two 4-packet consecutive bursts on 40-slice frames:
        // - Frame 30: mid-frame consecutive data slices (wire indices 10..14)
        // - Frame 90: consecutive slices straddling the data-to-parity boundary (wire indices 38..42)
        let drop_range = match frame_id {
            30 => Some(10..14),
            90 => Some(38..42),
            _ => None,
        };

        for (wire_idx, (offset_us, slice)) in paced_slices.into_iter().enumerate() {
            if drop_range
                .as_ref()
                .is_some_and(|range| range.contains(&wire_idx))
            {
                continue;
            }
            // Frame 150: simulate a 6 ms Wi-Fi micro-fade wiping BOTH the 0 ms data slice and the
            // +4 ms stage-1 parity slice; only the +8 ms stage-2 repeat copy survives and rescues.
            if is_micro_fade_frame && offset_us < 6_000 {
                continue;
            }
            // Frame 180 (Cycle 11): simulate a 3 ms Wi-Fi burst wiping ALL 4 initial data slices
            // of a 4-slice WAN frame; only the +4 ms deferred 1:1 parity slices survive and rescue.
            if is_four_slice_fade_frame && offset_us < 3_000 {
                continue;
            }
            // Frame 121 completes cleanly at `send_us + fwd_prop_us` so it lands exactly 1 ms after
            // frame 120's main slices and 1 ms before frame 120's delayed slice inside reorder grace.
            let rx_us = if frame_id == 121 {
                send_us + fwd_prop_us
            } else {
                send_us + offset_us + fwd_prop_us
            };
            pipe.push_datagram(rx_us, rev_delay_us, send_us, slice);
        }
    }

    // Drain remaining in-flight datagrams, grace timers, and ACKs strictly chronologically.
    while let Some(t) = pipe.next_event_time_us(&reasm) {
        pipe.advance_to(t, &mut reasm, |ack| {
            let cliff = abr.on_video_ack(
                ack.ack_arrive_us,
                1,
                ack.ack_seq,
                ack.last_decoded_frame,
                ack.frames_fec_recovered,
                ack.frames_dropped,
                ack.needs_keyframe,
                ack.echo_probe_us,
                0,
            );
            assert!(cliff.is_none());
            let act = abr.poll_action(ack.ack_arrive_us, false);
            assert!(!act.force_keyframe);
            assert!(act.drain_pause_ms.is_none());
            current_fec_group = act.fec_group_size;
            min_kbps = min_kbps.min(abr.current_kbps());
        });
    }

    assert_eq!(pipe.completed_frames.len(), total_frames as usize);
    let mut burst_recovered_frames: u32 = 0;
    let mut reorder_rescued = false;
    for (idx, &(fid, fec_recovered)) in pipe.completed_frames.iter().enumerate() {
        let expected_id = (idx + 1) as u32;
        assert_eq!(
            fid, expected_id,
            "all Fast WAN frames must complete in strict order (including deferred 120 -> 121)"
        );
        if expected_id == 30 || expected_id == 90 || expected_id == 150 || expected_id == 180 {
            assert!(
                fec_recovered,
                "burst/micro-fade frame {expected_id} must report fec_recovered == true"
            );
            burst_recovered_frames += 1;
        }
        if expected_id == 120 {
            assert!(
                !fec_recovered,
                "frame 120 must be rescued by 4 ms reorder grace, not FEC"
            );
            reorder_rescued = true;
        }
    }

    let stats = reasm.stats();
    assert!(
        pipe.saw_grace_armed,
        "frame 121 must arm reorder grace while waiting for frame 120's 2 ms late slice"
    );
    assert!(
        min_kbps >= 15_000,
        "55 ms Fast WAN must hold >= 15 Mbps without collapsing (min={min_kbps} kbps, end={} kbps)",
        abr.current_kbps()
    );
    assert!(
        abr.current_kbps() >= 15_000,
        "55 ms Fast WAN end bitrate must stay >= 15 Mbps (got {} kbps)",
        abr.current_kbps()
    );
    assert_eq!(burst_recovered_frames, 4);
    assert_eq!(stats.frames_fec_recovered, 4);
    assert!(reorder_rescued);
    assert_eq!(stats.frames_completed, u64::from(total_frames));
    assert_eq!(stats.frames_dropped_incomplete, 0);
    assert_eq!(stats.frames_lost_whole, 0);
    assert_eq!(stats.frames_suppressed_awaiting_keyframe, 0);
    assert!(!reasm.needs_keyframe());
    assert!(!abr.is_keyframe_pending());
    assert!(reasm.drain_drops().is_empty());
}

#[tokio::test]
async fn tier3_constrained_4g_lte_holds_bitrate_and_60fps_under_20ms_jitter() {
    // 12 Mbps raw 4G/LTE PHY bearer (carrying ~8.5 Mbps video + FEC + slice headers),
    // 100 ms base RTT, 20 ms FIFO-causal radio jitter spread, ~1% loss.
    let mut abr = LiveVideoAbr::new(1, 6_500, 750, 8_500);
    let mut fps = AdaptiveFps::new(60);
    let mut reasm = FrameReassembler::new(8).with_reorder_grace_us(DEFAULT_REORDER_GRACE_US);
    let rec = RecordingTransportSession::new(TAILSCALE_SAFE_MAX_DGRAM, 3);
    let mut pipe = ChronologicalPipeline::new();

    let start_us: u64 = 1_000_000;
    let step_us: u64 = 16_667; // 60 Hz
    let total_frames: u32 = 300; // 5.0 seconds
    let base_rtt_us: u64 = 100_000;
    let mut bottleneck = BottleneckQueue::new(12_000_000, 300_000, start_us);
    let mut current_fec_group: usize = abr.poll_action(start_us, false).fec_group_size;
    let mut min_kbps = abr.current_kbps();
    let mut max_kbps = abr.current_kbps();
    let mut steady_fec_group: usize = 0;

    // Periodic 20 ms peak-to-peak radio jitter wave whose step-down (`<= 10 ms`) never overtakes
    // the prior `16.667 ms`-earlier frame, keeping FIFO arrival order causal.
    const LTE_JITTER_US: [u64; 4] = [0, 10_000, 20_000, 10_000];

    for frame_id in 1..=total_frames {
        let send_us = start_us + u64::from(frame_id - 1) * step_us;

        pipe.advance_to(send_us, &mut reasm, |ack| {
            let cliff = abr.on_video_ack(
                ack.ack_arrive_us,
                1,
                ack.ack_seq,
                ack.last_decoded_frame,
                ack.frames_fec_recovered,
                ack.frames_dropped,
                ack.needs_keyframe,
                ack.echo_probe_us,
                0,
            );
            assert!(
                cliff.is_none(),
                "20 ms 4G/LTE jitter must never trip a fast cliff cut (ack_seq={})",
                ack.ack_seq
            );
            let act = abr.poll_action(ack.ack_arrive_us, false);
            fps.update(&abr, ack.ack_arrive_us, false, false);
            current_fec_group = act.fec_group_size;
            let kbps = abr.current_kbps();
            min_kbps = min_kbps.min(kbps);
            max_kbps = max_kbps.max(kbps);
        });

        let target_kbps = abr.current_kbps();
        let payload_len = ((u64::from(target_kbps) * 1_000 / 8) / 60).max(4_000) as usize;
        let frame = make_frame(frame_id, payload_len, frame_id == 1, send_us);
        pipe.register_frame(&frame);

        let (_rep, paced_slices) = send_frame_and_capture(
            &rec,
            &frame,
            TAILSCALE_SAFE_MAX_DGRAM,
            current_fec_group,
            true,
            Some(target_kbps),
        )
        .await;
        let first_hdr = VideoSliceHeader::decode(&paced_slices[0].1).expect("4G slice header");

        if frame_id >= 70 {
            steady_fec_group = current_fec_group;
            assert!(
                !abr.is_stressed(send_us),
                "20 ms 4G radio jitter alone must not set congestion stress (frame {frame_id})"
            );
            assert!(
                abr.is_jittery(send_us),
                "20 ms 4G radio jitter must mark link jittery for FEC boost (frame {frame_id})"
            );
            assert_eq!(
                fps.ceiling(),
                60,
                "4G/LTE with 20 ms jitter and ~1% loss must hold 60 fps (frame {frame_id}, kbps={target_kbps})"
            );
            assert!(
                steady_fec_group > 0 && steady_fec_group <= 8,
                "4G/LTE ABR must adapt fec_group_size to <= 8 (>= 12.5% parity), got {steady_fec_group} at frame {frame_id}"
            );
            assert_ne!(
                first_hdr.flags & FLAG_FEC_STRIDED,
                0,
                "4G/LTE slices must carry FLAG_FEC_STRIDED at frame {frame_id}"
            );
            assert!(
                usize::from(first_hdr.fec_slices) >= usize::from(first_hdr.data_slices).div_ceil(8),
                "real send_scheduled must emit fec_slices >= data_slices.div_ceil(8) from ABR fec_group_size={steady_fec_group} (data={}, fec={}, frame={frame_id})",
                first_hdr.data_slices,
                first_hdr.fec_slices
            );
        }

        // Per-datagram bottleneck admission using real relative pacing offsets from `send_scheduled`.
        let jitter_us = LTE_JITTER_US[((frame_id - 1) as usize) % LTE_JITTER_US.len()];
        let drop_slice_idx = (frame_id > 1 && frame_id.is_multiple_of(100)).then_some(2usize);
        for (idx, (offset_us, slice)) in paced_slices.into_iter().enumerate() {
            let paced_send_us = send_us.saturating_add(offset_us);
            let queue_delay_us = bottleneck
                .try_enqueue(paced_send_us, slice.len() as u64)
                .expect("4G/LTE bearer must not tail-drop within 8.5 Mbps video ceiling");
            if drop_slice_idx == Some(idx) {
                continue;
            }
            let rx_arrive_us = paced_send_us + base_rtt_us / 2 + queue_delay_us;
            let rev_delay_us = base_rtt_us / 2 + jitter_us;
            pipe.push_datagram(rx_arrive_us, rev_delay_us, send_us, slice);
        }
    }

    while let Some(t) = pipe.next_event_time_us(&reasm) {
        pipe.advance_to(t, &mut reasm, |ack| {
            let cliff = abr.on_video_ack(
                ack.ack_arrive_us,
                1,
                ack.ack_seq,
                ack.last_decoded_frame,
                ack.frames_fec_recovered,
                ack.frames_dropped,
                ack.needs_keyframe,
                ack.echo_probe_us,
                0,
            );
            assert!(cliff.is_none());
            let act = abr.poll_action(ack.ack_arrive_us, false);
            fps.update(&abr, ack.ack_arrive_us, false, false);
            current_fec_group = act.fec_group_size;
            steady_fec_group = act.fec_group_size;
            let kbps = abr.current_kbps();
            min_kbps = min_kbps.min(kbps);
            max_kbps = max_kbps.max(kbps);
        });
    }

    assert_eq!(fps.ceiling(), 60);
    assert!(
        steady_fec_group > 0 && steady_fec_group <= 8,
        "expected FEC group <= 8 on 4G/LTE, got {steady_fec_group}"
    );
    assert!(
        min_kbps >= 4_000 && max_kbps <= 9_000,
        "4G/LTE bitrate must stay smoothly inside 4–9 Mbps without 750 kbps collapse (min={min_kbps}, max={max_kbps}, end={})",
        abr.current_kbps()
    );
    assert_eq!(reasm.stats().frames_completed, u64::from(total_frames));
    assert_eq!(reasm.stats().frames_fec_recovered, 3);
    assert_eq!(reasm.stats().frames_dropped_incomplete, 0);
    assert!(!reasm.needs_keyframe());
}

#[tokio::test]
async fn tier4_near_3g_mobile_wire_budget_refinement_and_5s_recovery() {
    let mut abr = LiveVideoAbr::new(1, 6_000, 750, 35_000);
    let mut fps = AdaptiveFps::new(60);
    let mut reasm = FrameReassembler::new(8).with_reorder_grace_us(DEFAULT_REORDER_GRACE_US);
    let rec = RecordingTransportSession::new(TAILSCALE_SAFE_MAX_DGRAM, 4);
    let mut pipe = ChronologicalPipeline::new();

    // -------------------------------------------------------------------------
    // Phase 1: Near-3G Mobile (230 ms RTT, 40 ms jitter, ~2% loss, 1.2 Mbps per-datagram bottleneck)
    // -------------------------------------------------------------------------
    let start_us: u64 = 1_000_000;
    let steady_start_us: u64 = start_us + 5_000_000;
    let phase1_end_us: u64 = start_us + 10_000_000;
    let base_rtt_us: u64 = 230_000;
    // Real 1.2 Mbps bottleneck with 350 ms tail-drop FIFO buffer (52_500 bytes).
    let mut bottleneck = BottleneckQueue::new(1_200_000, 52_500, start_us);

    let mut send_us = start_us;
    let mut frame_id: u32 = 0;
    let mut current_fec_group: usize = abr.poll_action(start_us, false).fec_group_size;
    let mut pending_keyframe = false;
    let mut drain_until_us: u64 = 0;

    let mut steady_kbps_sum: u64 = 0;
    let mut steady_kbps_count: u64 = 0;
    let mut steady_wire_bytes: u64 = 0;
    let mut steady_duration_us: u64 = 0;
    let mut steady_min_kbps: u32 = u32::MAX;
    let mut steady_fec_group: usize = 0;
    let mut steady_tail_dropped_datagrams: u64 = 0;
    let mut total_tail_dropped_datagrams: u64 = 0;

    // 40 ms peak-to-peak Near-3G radio jitter wave (`0 -> 20 -> 40 -> 20 ms`), causal across
    // `>= 33 ms` (30 fps) and `50 ms` (20 fps) intervals.
    const MOBILE_3G_JITTER_US: [u64; 4] = [0, 20_000, 40_000, 20_000];

    while send_us < phase1_end_us {
        pipe.advance_to(send_us, &mut reasm, |ack| {
            let _ = abr.on_video_ack(
                ack.ack_arrive_us,
                1,
                ack.ack_seq,
                ack.last_decoded_frame,
                ack.frames_fec_recovered,
                ack.frames_dropped,
                ack.needs_keyframe,
                ack.echo_probe_us,
                0,
            );
            let act = abr.poll_action(ack.ack_arrive_us, false);
            fps.update(&abr, ack.ack_arrive_us, false, false);
            current_fec_group = act.fec_group_size;
            if act.force_keyframe {
                pending_keyframe = true;
            }
            if let Some(pause_ms) = act.drain_pause_ms {
                drain_until_us = drain_until_us.max(ack.ack_arrive_us + pause_ms * 1_000);
            }
        });

        let pre_act = abr.poll_action(send_us, false);
        current_fec_group = pre_act.fec_group_size;
        if pre_act.force_keyframe {
            pending_keyframe = true;
        }
        if let Some(pause_ms) = pre_act.drain_pause_ms {
            drain_until_us = drain_until_us.max(send_us + pause_ms * 1_000);
        }

        let current_fps = fps.ceiling();
        let frame_interval_us = 1_000_000 / u64::from(current_fps);
        if send_us < drain_until_us {
            send_us += frame_interval_us;
            continue;
        }

        frame_id += 1;
        let is_keyframe = frame_id == 1 || pending_keyframe;
        pending_keyframe = false;
        let target_kbps = abr.current_kbps();
        let payload_len =
            ((u64::from(target_kbps) * 1_000 / 8) / u64::from(current_fps)).max(1_200) as usize;
        let frame = make_frame(frame_id, payload_len, is_keyframe, send_us);
        pipe.register_frame(&frame);

        let (rep, paced_slices) = send_frame_and_capture(
            &rec,
            &frame,
            TAILSCALE_SAFE_MAX_DGRAM,
            current_fec_group,
            true,
            Some(target_kbps),
        )
        .await;
        if is_keyframe {
            abr.note_keyframe_sent(send_us, frame_id);
        }
        let frame_wire_bytes = u64::from(rep.wire_with_fec_bytes);

        // Per-datagram bottleneck admission using real relative pacing offsets from `send_scheduled`.
        let jitter_us = MOBILE_3G_JITTER_US[((frame_id - 1) as usize) % MOBILE_3G_JITTER_US.len()];
        let drop_slice_idx =
            (!is_keyframe && frame_id > 1 && frame_id.is_multiple_of(10)).then_some(1usize);
        for (idx, (offset_us, slice)) in paced_slices.into_iter().enumerate() {
            let paced_send_us = send_us.saturating_add(offset_us);
            let Some(queue_delay_us) = bottleneck.try_enqueue(paced_send_us, slice.len() as u64)
            else {
                // Genuine per-datagram tail-drop overflow: partial frame slices drop individually
                // instead of atomic whole-frame loss.
                total_tail_dropped_datagrams += 1;
                if send_us >= steady_start_us {
                    steady_tail_dropped_datagrams += 1;
                }
                continue;
            };
            if drop_slice_idx == Some(idx) {
                continue;
            }
            let rx_arrive_us = paced_send_us + base_rtt_us / 2 + queue_delay_us;
            let rev_delay_us = base_rtt_us / 2 + jitter_us;
            pipe.push_datagram(rx_arrive_us, rev_delay_us, send_us, slice);
        }

        if send_us >= steady_start_us {
            let kbps = abr.current_kbps();
            steady_kbps_sum += u64::from(kbps);
            steady_kbps_count += 1;
            steady_min_kbps = steady_min_kbps.min(kbps);
            steady_wire_bytes += frame_wire_bytes;
            steady_duration_us += frame_interval_us;
            steady_fec_group = current_fec_group;

            let f = fps.ceiling();
            assert!(
                f == 20 || f == 30,
                "Near-3G AdaptiveFps must step down cleanly to 20–30 fps (got {f} fps at {kbps} kbps)"
            );
        }

        send_us += frame_interval_us;
    }

    // Drain all remaining Phase 1 in-flight datagrams and ACKs chronologically before Phase 2.
    let mut last_phase1_ts_us = phase1_end_us;
    while let Some(t) = pipe.next_event_time_us(&reasm) {
        last_phase1_ts_us = last_phase1_ts_us.max(t);
        pipe.advance_to(t, &mut reasm, |ack| {
            let _ = abr.on_video_ack(
                ack.ack_arrive_us,
                1,
                ack.ack_seq,
                ack.last_decoded_frame,
                ack.frames_fec_recovered,
                ack.frames_dropped,
                ack.needs_keyframe,
                ack.echo_probe_us,
                0,
            );
            let act = abr.poll_action(ack.ack_arrive_us, false);
            fps.update(&abr, ack.ack_arrive_us, false, false);
            current_fec_group = act.fec_group_size;
            if act.force_keyframe {
                pending_keyframe = true;
            }
        });
    }

    assert!(steady_kbps_count > 0);
    let avg_settled_kbps = (steady_kbps_sum / steady_kbps_count) as u32;
    let avg_settled_wire_bps = (steady_wire_bytes * 8 * 1_000_000) / steady_duration_us;
    let phase1_fps = fps.ceiling();

    assert!(
        total_tail_dropped_datagrams > 0,
        "initial 6 Mbps startup over a 1.2 Mbps Near-3G bearer must exercise real per-datagram tail-drop overflow"
    );
    assert_eq!(
        steady_tail_dropped_datagrams, 0,
        "once settled under 1.2 Mbps, budget-aware Near-3G must incur 0 steady-state tail-dropped datagrams"
    );
    assert!(
        (750..=1_200).contains(&avg_settled_kbps),
        "Near-3G bitrate must settle gracefully near 750–1,200 kbps (avg={avg_settled_kbps} kbps, min={steady_min_kbps} kbps, end={} kbps)",
        abr.current_kbps()
    );
    assert!(
        phase1_fps == 20 || phase1_fps == 30,
        "Near-3G must stabilize at 20–30 fps (got {phase1_fps})"
    );
    assert!(
        avg_settled_wire_bps < 1_200_000,
        "Near-3G actual emitted wire throughput (headers + FEC) must stay strictly < 1.2 Mbps (got {avg_settled_wire_bps} bps)"
    );
    assert_eq!(
        steady_fec_group, 4,
        "Near-3G 2% loss + 40 ms jitter should escalate nominal ABR FEC to group 4"
    );
    assert_eq!(
        abr.idr_retry_cooldown_us(),
        180_000,
        "230 ms Near-3G RTT must clamp IDR retry cooldown to 180 ms"
    );

    // Explicitly verify 1 second of 750 kbps @ 20 fps through real production `send_scheduled`
    // and `compute_slice_config` vs unbudgeted 4-group FEC.
    let mut budget_aware_bytes_1s: u64 = 0;
    let mut naive_4group_bytes_1s: u64 = 0;
    for i in 1..=20u32 {
        let f = make_frame(10_000 + i, 750_000 / 8 / 20, false, u64::from(i) * 50_000);
        let est_data = f
            .to_wire_payload()
            .len()
            .div_ceil(TAILSCALE_MAX_SLICE_PAYLOAD)
            .max(1);
        let prod_cfg = compute_slice_config(4, est_data, false, true, Some(750));
        assert_eq!(
            prod_cfg.min_parity_groups, 1,
            "production compute_slice_config at 750 kbps must cap min_parity_groups to 1"
        );
        let (rep, budget_slices) =
            send_frame_and_capture(&rec, &f, TAILSCALE_SAFE_MAX_DGRAM, 4, true, Some(750)).await;
        assert_eq!(
            budget_slices.len(),
            est_data + 1,
            "production send_scheduled on Near-3G 5-slice frame must add exactly 1 parity slice"
        );
        budget_aware_bytes_1s += u64::from(rep.wire_with_fec_bytes);

        let naive_cfg = SliceConfig {
            fec_group_size: 4,
            min_parity_groups: 4,
            interleave: false,
            strided_fec: true,
        };
        let naive_slices = slice_encoded_frame(&f, TAILSCALE_SAFE_MAX_DGRAM, naive_cfg);
        naive_4group_bytes_1s += naive_slices.iter().map(|s| s.len() as u64).sum::<u64>();
    }
    assert!(
        budget_aware_bytes_1s * 8 < 1_200_000,
        "budget-aware Near-3G wire rate must stay strictly < 1.2 Mbps (got {} bps)",
        budget_aware_bytes_1s * 8
    );
    assert!(
        naive_4group_bytes_1s * 8 > 1_200_000,
        "unbudgeted 4-group FEC would blow past the 1.2 Mbps Near-3G link (got {} bps)",
        naive_4group_bytes_1s * 8
    );

    // -------------------------------------------------------------------------
    // Phase 1b: StaticRefiner permits <= 16 KiB pause refinement on direct Near-3G
    //           at 750–1,200 kbps while strictly blocking relayed links.
    // -------------------------------------------------------------------------
    let refine_policy = StaticRefinePolicy::default();
    assert_eq!(refine_policy.min_kbps, 750);
    assert_eq!(
        refine_policy.max_bytes_for_kbps(avg_settled_kbps),
        16 * 1024,
        "Near-3G (< 2 Mbps) must cap static refinement at 16 KiB"
    );

    let direct_3g_input = RefineEligibilityInput {
        relayed: false,
        effective_kbps: avg_settled_kbps,
        ..RefineEligibilityInput::default()
    };
    let relayed_3g_input = RefineEligibilityInput {
        relayed: true,
        effective_kbps: avg_settled_kbps.max(1_200),
        ..RefineEligibilityInput::default()
    };
    assert!(is_refine_eligible(direct_3g_input, &refine_policy));
    assert!(!is_refine_eligible(relayed_3g_input, &refine_policy));

    let mut direct_refiner = StaticRefiner::new(refine_policy);
    let pause_t: u64 = 1_000_000;
    direct_refiner.on_content(pause_t);
    let t_pass1 = pause_t + refine_policy.settle_us;
    assert_eq!(
        direct_refiner.poll(t_pass1, is_refine_eligible(direct_3g_input, &refine_policy)),
        RefineAction::EmitRefine
    );
    direct_refiner.on_refine_encoded_for_kbps(12 * 1024, t_pass1, avg_settled_kbps);
    assert_eq!(direct_refiner.stats().suppressed_overshoot, 0);

    let t_pass2 = t_pass1 + refine_policy.pass_interval_us;
    assert_eq!(
        direct_refiner.poll(t_pass2, is_refine_eligible(direct_3g_input, &refine_policy)),
        RefineAction::EmitRefine
    );
    direct_refiner.on_refine_encoded_for_kbps(16 * 1024, t_pass2, avg_settled_kbps);
    assert_eq!(direct_refiner.stats().refine_frames, 2);
    assert_eq!(direct_refiner.stats().suppressed_overshoot, 0);
    assert!(direct_refiner.is_idle());

    // Overshooting the 16 KiB Near-3G cap triggers backoff and cancels pass 2.
    let mut overshoot_refiner = StaticRefiner::new(refine_policy);
    overshoot_refiner.on_content(pause_t);
    assert_eq!(
        overshoot_refiner.poll(t_pass1, is_refine_eligible(direct_3g_input, &refine_policy)),
        RefineAction::EmitRefine
    );
    overshoot_refiner.on_refine_encoded_for_kbps(16 * 1024 + 1, t_pass1, avg_settled_kbps);
    assert_eq!(overshoot_refiner.stats().suppressed_overshoot, 1);
    assert!(overshoot_refiner.is_idle());
    assert_eq!(
        overshoot_refiner.poll(t_pass2, is_refine_eligible(direct_3g_input, &refine_policy)),
        RefineAction::None
    );

    // Relayed links remain strictly blocked from static refinement.
    let mut relayed_refiner = StaticRefiner::new(refine_policy);
    relayed_refiner.on_content(pause_t);
    assert_eq!(
        relayed_refiner.poll(
            t_pass1,
            is_refine_eligible(relayed_3g_input, &refine_policy)
        ),
        RefineAction::None
    );
    assert_eq!(relayed_refiner.stats().refine_frames, 0);
    assert_eq!(relayed_refiner.stats().suppressed_ineligible, 1);
    assert!(relayed_refiner.is_idle());

    // -------------------------------------------------------------------------
    // Phase 2: Link clears back to Fast WAN (50 ms RTT, < 3 ms jitter, 0% loss, 100 Mbps)
    //          -> recover to >= 15 Mbps AND >= 60 fps within <= 5.0 s chronologically!
    // -------------------------------------------------------------------------
    let recovery_start_us = last_phase1_ts_us + 50_000;
    let recovery_deadline_us = recovery_start_us + 5_000_000;
    let p2_base_rtt_us: u64 = 50_000;
    let mut p2_bottleneck = BottleneckQueue::new(100_000_000, 1_250_000, recovery_start_us);
    let mut p2_send_us = recovery_start_us;
    let mut p2_idx: u32 = 0;
    let mut bitrate_recovered_at_us: Option<u64> = None;
    let mut fps_recovered_at_us: Option<u64> = None;

    while p2_send_us < recovery_deadline_us {
        pipe.advance_to(p2_send_us, &mut reasm, |ack| {
            let _ = abr.on_video_ack(
                ack.ack_arrive_us,
                1,
                ack.ack_seq,
                ack.last_decoded_frame,
                ack.frames_fec_recovered,
                ack.frames_dropped,
                ack.needs_keyframe,
                ack.echo_probe_us,
                0,
            );
            let act = abr.poll_action(ack.ack_arrive_us, false);
            fps.update(&abr, ack.ack_arrive_us, false, false);
            current_fec_group = act.fec_group_size;
            if act.force_keyframe {
                pending_keyframe = true;
            }
            if bitrate_recovered_at_us.is_none() && abr.current_kbps() >= 15_000 {
                bitrate_recovered_at_us = Some(ack.ack_arrive_us - recovery_start_us);
            }
            if fps_recovered_at_us.is_none() && fps.ceiling() >= 60 {
                fps_recovered_at_us = Some(ack.ack_arrive_us - recovery_start_us);
            }
        });

        p2_idx += 1;
        frame_id += 1;
        let current_fps = fps.ceiling();
        let frame_interval_us = 1_000_000 / u64::from(current_fps);
        let is_keyframe = pending_keyframe;
        pending_keyframe = false;
        let target_kbps = abr.current_kbps();
        let payload_len =
            ((u64::from(target_kbps) * 1_000 / 8) / u64::from(current_fps)).max(2_000) as usize;
        let frame = make_frame(frame_id, payload_len, is_keyframe, p2_send_us);
        pipe.register_frame(&frame);

        let (_rep, paced_slices) = send_frame_and_capture(
            &rec,
            &frame,
            TAILSCALE_SAFE_MAX_DGRAM,
            current_fec_group,
            true,
            Some(target_kbps),
        )
        .await;
        if is_keyframe {
            abr.note_keyframe_sent(p2_send_us, frame_id);
        }

        let jitter_us = if p2_idx.is_multiple_of(2) { 0 } else { 2_000 }; // < 3 ms jitter
        for (offset_us, slice) in paced_slices {
            let paced_send_us = p2_send_us.saturating_add(offset_us);
            let queue_delay_us = p2_bottleneck
                .try_enqueue(paced_send_us, slice.len() as u64)
                .expect("cleared 100 Mbps Fast WAN must not tail-drop");
            let rx_arrive_us = paced_send_us + p2_base_rtt_us / 2 + queue_delay_us;
            let rev_delay_us = p2_base_rtt_us / 2 + jitter_us;
            pipe.push_datagram(rx_arrive_us, rev_delay_us, p2_send_us, slice);
        }

        p2_send_us += frame_interval_us;
    }

    // Drain any Phase 2 events that arrive on or before `recovery_deadline_us`.
    pipe.advance_to(recovery_deadline_us, &mut reasm, |ack| {
        let _ = abr.on_video_ack(
            ack.ack_arrive_us,
            1,
            ack.ack_seq,
            ack.last_decoded_frame,
            ack.frames_fec_recovered,
            ack.frames_dropped,
            ack.needs_keyframe,
            ack.echo_probe_us,
            0,
        );
        let _ = abr.poll_action(ack.ack_arrive_us, false);
        fps.update(&abr, ack.ack_arrive_us, false, false);
        if bitrate_recovered_at_us.is_none() && abr.current_kbps() >= 15_000 {
            bitrate_recovered_at_us = Some(ack.ack_arrive_us - recovery_start_us);
        }
        if fps_recovered_at_us.is_none() && fps.ceiling() >= 60 {
            fps_recovered_at_us = Some(ack.ack_arrive_us - recovery_start_us);
        }
    });

    assert!(
        abr.current_kbps() >= 15_000,
        "Fast WAN recovery must reach >= 15 Mbps within <= 5.0 s (got {} kbps)",
        abr.current_kbps()
    );
    assert!(
        fps.ceiling() >= 60,
        "Fast WAN recovery must restore >= 60 fps within <= 5.0 s (got {} fps)",
        fps.ceiling()
    );
    assert!(
        bitrate_recovered_at_us.is_some_and(|dt| dt <= 5_000_000),
        "bitrate recovery time must be <= 5.0 s (got {bitrate_recovered_at_us:?})"
    );
    assert!(
        fps_recovered_at_us.is_some_and(|dt| dt <= 5_000_000),
        "AdaptiveFps recovery time must be <= 5.0 s (got {fps_recovered_at_us:?})"
    );
}

#[tokio::test]
async fn tier5_lan_wifi_isp_off_channel_scan() {
    let mut abr = LiveVideoAbr::new(1, 6_000, 750, 35_000);
    let mut fps = AdaptiveFps::new(120);
    let mut reasm = FrameReassembler::new(8).with_reorder_grace_us(DEFAULT_REORDER_GRACE_US);
    let rec = RecordingTransportSession::new(LAN_MAX_DGRAM, 5);
    let mut pipe = ChronologicalPipeline::new();

    // -------------------------------------------------------------------------
    // Phase 1: Clean Direct LAN Wi-Fi (5 ms RTT, 0% loss, 0 ms jitter, 300 Mbps)
    //          Ramps to >= 20 Mbps with zero false ABR cuts and zero FEC.
    // -------------------------------------------------------------------------
    let start_us: u64 = 1_000_000;
    let phase1_end_us: u64 = start_us + 3_000_000;
    let base_rtt_us: u64 = 5_000;
    // 300 Mbps 5 GHz LAN Wi-Fi bearer (100 ms FIFO buffer = 3.75 MB).
    let mut bottleneck = BottleneckQueue::new(300_000_000, 3_750_000, start_us);

    let mut send_us = start_us;
    let mut frame_id: u32 = 0;
    let mut current_fec_group: usize = abr.poll_action(start_us, false).fec_group_size;
    let mut pending_keyframe = false;
    let mut drain_until_us: u64 = 0;

    while send_us < phase1_end_us {
        pipe.advance_to(send_us, &mut reasm, |ack| {
            let cliff = abr.on_video_ack(
                ack.ack_arrive_us,
                1,
                ack.ack_seq,
                ack.last_decoded_frame,
                ack.frames_fec_recovered,
                ack.frames_dropped,
                ack.needs_keyframe,
                ack.echo_probe_us,
                0,
            );
            assert!(
                cliff.is_none(),
                "clean 5 ms LAN Wi-Fi must never trigger a cliff cut (ack_seq={})",
                ack.ack_seq
            );
            let act = abr.poll_action(ack.ack_arrive_us, false);
            assert_eq!(
                act.fec_group_size, 0,
                "clean 5 ms LAN Wi-Fi must keep fec_group_size == 0"
            );
            assert!(act.drain_pause_ms.is_none());
            assert!(!act.force_keyframe);
            current_fec_group = act.fec_group_size;
            fps.update(&abr, ack.ack_arrive_us, false, false);
        });

        let pre_act = abr.poll_action(send_us, false);
        assert_eq!(pre_act.fec_group_size, 0);
        current_fec_group = pre_act.fec_group_size;

        frame_id += 1;
        let current_fps = fps.ceiling();
        let frame_interval_us = 1_000_000 / u64::from(current_fps);
        let target_kbps = abr.current_kbps();
        let payload_len =
            ((u64::from(target_kbps) * 1_000 / 8) / u64::from(current_fps)).max(2_000) as usize;
        let frame = make_frame(frame_id, payload_len, frame_id == 1, send_us);
        pipe.register_frame(&frame);

        let (_rep, paced_slices) = send_frame_and_capture(
            &rec,
            &frame,
            LAN_MAX_DGRAM,
            current_fec_group,
            true,
            Some(target_kbps),
        )
        .await;
        for (offset_us, slice) in paced_slices {
            let paced_send_us = send_us.saturating_add(offset_us);
            let queue_delay_us = bottleneck
                .try_enqueue(paced_send_us, slice.len() as u64)
                .expect("clean 300 Mbps LAN Wi-Fi must not tail-drop");
            let rx_arrive_us = paced_send_us + base_rtt_us / 2 + queue_delay_us;
            pipe.push_datagram(rx_arrive_us, base_rtt_us / 2, send_us, slice);
        }

        send_us += frame_interval_us;
    }

    let mut last_phase1_ts_us = phase1_end_us;
    while let Some(t) = pipe.next_event_time_us(&reasm) {
        last_phase1_ts_us = last_phase1_ts_us.max(t);
        pipe.advance_to(t, &mut reasm, |ack| {
            let cliff = abr.on_video_ack(
                ack.ack_arrive_us,
                1,
                ack.ack_seq,
                ack.last_decoded_frame,
                ack.frames_fec_recovered,
                ack.frames_dropped,
                ack.needs_keyframe,
                ack.echo_probe_us,
                0,
            );
            assert!(cliff.is_none());
            let act = abr.poll_action(ack.ack_arrive_us, false);
            assert_eq!(act.fec_group_size, 0);
            assert!(act.drain_pause_ms.is_none());
            assert!(!act.force_keyframe);
            current_fec_group = act.fec_group_size;
            fps.update(&abr, ack.ack_arrive_us, false, false);
        });
    }

    let p1_stats = reasm.stats();
    assert!(
        abr.current_kbps() >= 20_000,
        "Phase 1 clean 5 ms LAN Wi-Fi must reach >= 20 Mbps (got {} kbps)",
        abr.current_kbps()
    );
    assert_eq!(p1_stats.frames_completed, u64::from(frame_id));
    assert_eq!(p1_stats.frames_dropped_incomplete, 0);
    assert_eq!(p1_stats.frames_lost_whole, 0);
    assert_eq!(p1_stats.frames_suppressed_awaiting_keyframe, 0);

    // -------------------------------------------------------------------------
    // Phase 2: ISP Off-Channel 5 GHz Scan Burst Window (3.0 s)
    //          Periodic 120–200 ms delay spikes + ~10–15% burst slice loss
    //          (modelled on `PLAY_Swiatlowod_88CE_5G`). Verifies ABR reacts
    //          without deadlocking or staying trapped at 0.75 Mbps / 20 fps.
    // -------------------------------------------------------------------------
    let p2_start_us = last_phase1_ts_us + 10_000;
    let p2_end_us = p2_start_us + 3_000_000;
    let mut p2_send_us = p2_start_us;
    let mut p2_total_slices: u64 = 0;
    let mut p2_dropped_slices: u64 = 0;
    let mut p2_burst_slices: u64 = 0;
    let mut p2_burst_dropped: u64 = 0;
    let mut p2_min_kbps = abr.current_kbps();
    let mut p2_min_fps = fps.ceiling();
    let mut p2_completed_before = reasm.stats().frames_completed;
    let mut p2_idr_count: u32 = 0;

    // 4 scan delay spike amplitudes (ms) inside the 120–200 ms off-channel range.
    const SCAN_SPIKE_RTT_US: [u64; 4] = [120_000, 160_000, 200_000, 150_000];
    // Deterministic burst drop cadence inside each scan window: drops ~12.5% of slices
    // (1 in 8 contiguous runs of 2 slices every 16 slices).
    let mut burst_slice_counter: u64 = 0;

    while p2_send_us < p2_end_us {
        pipe.advance_to(p2_send_us, &mut reasm, |ack| {
            let _ = abr.on_video_ack(
                ack.ack_arrive_us,
                1,
                ack.ack_seq,
                ack.last_decoded_frame,
                ack.frames_fec_recovered,
                ack.frames_dropped,
                ack.needs_keyframe,
                ack.echo_probe_us,
                0,
            );
            let act = abr.poll_action(ack.ack_arrive_us, false);
            fps.update(&abr, ack.ack_arrive_us, false, false);
            current_fec_group = act.fec_group_size;
            if act.force_keyframe {
                pending_keyframe = true;
            }
            if let Some(pause_ms) = act.drain_pause_ms {
                drain_until_us = drain_until_us.max(ack.ack_arrive_us + pause_ms * 1_000);
            }
            p2_min_kbps = p2_min_kbps.min(abr.current_kbps());
            p2_min_fps = p2_min_fps.min(fps.ceiling());
        });

        let pre_act = abr.poll_action(p2_send_us, false);
        current_fec_group = pre_act.fec_group_size;
        if pre_act.force_keyframe {
            pending_keyframe = true;
        }
        if let Some(pause_ms) = pre_act.drain_pause_ms {
            drain_until_us = drain_until_us.max(p2_send_us + pause_ms * 1_000);
        }

        let current_fps = fps.ceiling();
        let frame_interval_us = 1_000_000 / u64::from(current_fps);
        if p2_send_us < drain_until_us {
            p2_send_us += frame_interval_us;
            continue;
        }

        frame_id += 1;
        let is_keyframe = pending_keyframe;
        pending_keyframe = false;
        let target_kbps = abr.current_kbps();
        let payload_len =
            ((u64::from(target_kbps) * 1_000 / 8) / u64::from(current_fps)).max(2_000) as usize;
        let frame = make_frame(frame_id, payload_len, is_keyframe, p2_send_us);
        pipe.register_frame(&frame);

        let (_rep, paced_slices) = send_frame_and_capture(
            &rec,
            &frame,
            LAN_MAX_DGRAM,
            current_fec_group,
            true,
            Some(target_kbps),
        )
        .await;
        if is_keyframe {
            abr.note_keyframe_sent(p2_send_us, frame_id);
            p2_idr_count += 1;
        }

        // Periodic 500 ms scan cycle: 80 ms off-channel burst window, 420 ms clean 5 ms LAN.
        let rel_us = p2_send_us - p2_start_us;
        let cycle_idx = (rel_us / 500_000) as usize;
        let cycle_phase_us = rel_us % 500_000;
        let in_scan_burst = cycle_phase_us < 80_000;
        let rtt_us = if in_scan_burst {
            SCAN_SPIKE_RTT_US[cycle_idx % SCAN_SPIKE_RTT_US.len()]
        } else {
            base_rtt_us
        };

        for (offset_us, slice) in paced_slices {
            p2_total_slices += 1;
            let paced_send_us = p2_send_us.saturating_add(offset_us);
            if in_scan_burst {
                p2_burst_slices += 1;
                let slot = burst_slice_counter % 16;
                burst_slice_counter += 1;
                if slot == 3 || slot == 4 {
                    p2_dropped_slices += 1;
                    p2_burst_dropped += 1;
                    continue;
                }
            }
            let queue_delay_us = bottleneck
                .try_enqueue(paced_send_us, slice.len() as u64)
                .expect("300 Mbps LAN Wi-Fi must not overflow during off-channel scan");
            let rx_arrive_us = paced_send_us + rtt_us / 2 + queue_delay_us;
            let rev_delay_us = rtt_us - rtt_us / 2;
            pipe.push_datagram(rx_arrive_us, rev_delay_us, p2_send_us, slice);
        }

        p2_send_us += frame_interval_us;
    }

    let mut last_phase2_ts_us = p2_end_us;
    while let Some(t) = pipe.next_event_time_us(&reasm) {
        last_phase2_ts_us = last_phase2_ts_us.max(t);
        pipe.advance_to(t, &mut reasm, |ack| {
            let _ = abr.on_video_ack(
                ack.ack_arrive_us,
                1,
                ack.ack_seq,
                ack.last_decoded_frame,
                ack.frames_fec_recovered,
                ack.frames_dropped,
                ack.needs_keyframe,
                ack.echo_probe_us,
                0,
            );
            let act = abr.poll_action(ack.ack_arrive_us, false);
            fps.update(&abr, ack.ack_arrive_us, false, false);
            current_fec_group = act.fec_group_size;
            if act.force_keyframe {
                pending_keyframe = true;
            }
        });
    }

    let p2_burst_loss_pct = (p2_burst_dropped as f64 / p2_burst_slices.max(1) as f64) * 100.0;
    let p2_completed_frames = reasm.stats().frames_completed - p2_completed_before;
    assert!(
        p2_total_slices > 0 && p2_burst_dropped > 0,
        "Phase 2 must inject real burst drops during scan windows"
    );
    assert!(
        (10.0..=15.0).contains(&p2_burst_loss_pct),
        "Phase 2 burst-window loss must be within 10–15% (got {p2_burst_loss_pct:.2}% = {p2_burst_dropped}/{p2_burst_slices})"
    );
    assert!(
        p2_completed_frames >= 30,
        "Phase 2 must keep delivering frames with zero deadlock (completed={p2_completed_frames}, idrs={p2_idr_count}, total_drops={p2_dropped_slices})"
    );
    // Clear Phase 2's recorded drop events before entering Phase 3 so the final
    // `reasm.drain_drops().is_empty()` strictly verifies zero post-recovery drops.
    let _ = reasm.drain_drops();
    assert!(
        p2_min_kbps > 750 && p2_min_fps >= 30,
        "Phase 2 ISP scan must not collapse into a 0.75 Mbps / 20 fps trap (min_kbps={p2_min_kbps}, min_fps={p2_min_fps})"
    );
    p2_completed_before = reasm.stats().frames_completed;

    // -------------------------------------------------------------------------
    // Phase 3: Post-Scan Recovery (up to 5.0 s, clean 5 ms LAN, 0% loss)
    //          Must recover >= 15 Mbps within <= 5.0 s with 0% post-recovery loss.
    // -------------------------------------------------------------------------
    let p3_start_us = last_phase2_ts_us + 20_000;
    let p3_deadline_us = p3_start_us + 5_000_000;
    let p3_drops_before = reasm.stats().frames_dropped_incomplete + reasm.stats().frames_lost_whole;
    let p3_suppressed_before = reasm.stats().frames_suppressed_awaiting_keyframe;
    let mut p3_send_us = p3_start_us;
    let mut p3_frames_sent: u64 = 0;
    let mut bitrate_recovered_at_us: Option<u64> = None;
    let mut fps_recovered_at_us: Option<u64> = None;

    while p3_send_us < p3_deadline_us {
        pipe.advance_to(p3_send_us, &mut reasm, |ack| {
            let _ = abr.on_video_ack(
                ack.ack_arrive_us,
                1,
                ack.ack_seq,
                ack.last_decoded_frame,
                ack.frames_fec_recovered,
                ack.frames_dropped,
                ack.needs_keyframe,
                ack.echo_probe_us,
                0,
            );
            let act = abr.poll_action(ack.ack_arrive_us, false);
            fps.update(&abr, ack.ack_arrive_us, false, false);
            current_fec_group = act.fec_group_size;
            if act.force_keyframe {
                pending_keyframe = true;
            }
            if let Some(pause_ms) = act.drain_pause_ms {
                drain_until_us = drain_until_us.max(ack.ack_arrive_us + pause_ms * 1_000);
            }
            if bitrate_recovered_at_us.is_none() && abr.current_kbps() >= 15_000 {
                bitrate_recovered_at_us = Some(ack.ack_arrive_us - p3_start_us);
            }
            if fps_recovered_at_us.is_none() && fps.ceiling() >= 60 {
                fps_recovered_at_us = Some(ack.ack_arrive_us - p3_start_us);
            }
        });

        let pre_act = abr.poll_action(p3_send_us, false);
        current_fec_group = pre_act.fec_group_size;
        if pre_act.force_keyframe {
            pending_keyframe = true;
        }
        if let Some(pause_ms) = pre_act.drain_pause_ms {
            drain_until_us = drain_until_us.max(p3_send_us + pause_ms * 1_000);
        }

        let current_fps = fps.ceiling();
        let frame_interval_us = 1_000_000 / u64::from(current_fps);
        if p3_send_us < drain_until_us {
            p3_send_us += frame_interval_us;
            continue;
        }

        frame_id += 1;
        p3_frames_sent += 1;
        let is_keyframe = pending_keyframe;
        pending_keyframe = false;
        let target_kbps = abr.current_kbps();
        let payload_len =
            ((u64::from(target_kbps) * 1_000 / 8) / u64::from(current_fps)).max(2_000) as usize;
        let frame = make_frame(frame_id, payload_len, is_keyframe, p3_send_us);
        pipe.register_frame(&frame);

        let (_rep, paced_slices) = send_frame_and_capture(
            &rec,
            &frame,
            LAN_MAX_DGRAM,
            current_fec_group,
            true,
            Some(target_kbps),
        )
        .await;
        if is_keyframe {
            abr.note_keyframe_sent(p3_send_us, frame_id);
        }

        for (offset_us, slice) in paced_slices {
            let paced_send_us = p3_send_us.saturating_add(offset_us);
            let queue_delay_us = bottleneck
                .try_enqueue(paced_send_us, slice.len() as u64)
                .expect("clean 300 Mbps recovery LAN must not tail-drop");
            let rx_arrive_us = paced_send_us + base_rtt_us / 2 + queue_delay_us;
            pipe.push_datagram(rx_arrive_us, base_rtt_us / 2, p3_send_us, slice);
        }

        p3_send_us += frame_interval_us;
    }

    while let Some(t) = pipe.next_event_time_us(&reasm) {
        pipe.advance_to(t, &mut reasm, |ack| {
            let _ = abr.on_video_ack(
                ack.ack_arrive_us,
                1,
                ack.ack_seq,
                ack.last_decoded_frame,
                ack.frames_fec_recovered,
                ack.frames_dropped,
                ack.needs_keyframe,
                ack.echo_probe_us,
                0,
            );
            let _ = abr.poll_action(ack.ack_arrive_us, false);
            fps.update(&abr, ack.ack_arrive_us, false, false);
            if bitrate_recovered_at_us.is_none()
                && ack.ack_arrive_us <= p3_deadline_us
                && abr.current_kbps() >= 15_000
            {
                bitrate_recovered_at_us = Some(ack.ack_arrive_us - p3_start_us);
            }
            if fps_recovered_at_us.is_none()
                && ack.ack_arrive_us <= p3_deadline_us
                && fps.ceiling() >= 60
            {
                fps_recovered_at_us = Some(ack.ack_arrive_us - p3_start_us);
            }
        });
    }

    let p3_stats = reasm.stats();
    let p3_completed = p3_stats.frames_completed - p2_completed_before;
    let p3_drops = (p3_stats.frames_dropped_incomplete + p3_stats.frames_lost_whole)
        .saturating_sub(p3_drops_before);
    let p3_suppressed = p3_stats
        .frames_suppressed_awaiting_keyframe
        .saturating_sub(p3_suppressed_before);

    eprintln!(
        "tier5_lan_wifi_isp_off_channel_scan: p2_burst_loss={p2_burst_loss_pct:.2}% p2_min_kbps={p2_min_kbps} p2_min_fps={p2_min_fps} p2_completed={p2_completed_frames} p2_idrs={p2_idr_count} | p3_sent={p3_frames_sent} p3_completed={p3_completed} p3_drops={p3_drops} p3_suppressed={p3_suppressed} end_kbps={} end_fps={} ema_rtt={:.2}ms min_rtt={:.2}ms ema_q={:.2}ms stressed={} fec_grp={current_fec_group} bitrate_recov_us={bitrate_recovered_at_us:?} fps_recov_us={fps_recovered_at_us:?}",
        abr.current_kbps(),
        fps.ceiling(),
        abr.ema_rtt_ms(),
        abr.min_rtt_ms(),
        abr.ema_queue_ms(),
        abr.is_stressed(p3_deadline_us),
    );

    assert!(
        abr.current_kbps() >= 15_000,
        "post-scan recovery must reach >= 15 Mbps (got {} kbps)",
        abr.current_kbps()
    );
    assert!(
        bitrate_recovered_at_us.is_some_and(|dt| dt <= 5_000_000),
        "post-scan bitrate recovery must complete in <= 5.0 s (got {bitrate_recovered_at_us:?})"
    );
    assert!(
        fps.ceiling() >= 60,
        "post-scan recovery must restore >= 60 fps (got {} fps)",
        fps.ceiling()
    );
    assert!(
        fps_recovered_at_us.is_some_and(|dt| dt <= 5_000_000),
        "post-scan fps recovery must complete in <= 5.0 s (got {fps_recovered_at_us:?})"
    );
    assert_eq!(
        p3_drops, 0,
        "post-recovery clean 5 ms LAN must have 0% frame loss (drops={p3_drops})"
    );
    assert_eq!(
        p3_suppressed, 0,
        "post-recovery clean 5 ms LAN must not suppress frames awaiting keyframe"
    );
    assert_eq!(
        p3_completed, p3_frames_sent,
        "100% of post-recovery frames must complete"
    );
    assert!(!reasm.needs_keyframe());
    assert!(!abr.is_keyframe_pending());
    assert!(reasm.drain_drops().is_empty());
}

/// Companion Direct-LAN hill-climb comparing clean 5 ms Wi-Fi with periodic 2-slice drops
/// (zero FEC, typical of clean Direct LAN): without NACK, every drop forces an IDR and
/// drops frames; with `SliceRetxCache` + `FrameReassembler::poll_nacks` (`SNK1`), drops recover
/// inside 1 LAN RTT with 0 IDRs forced and 0 frames dropped.
#[tokio::test]
async fn tier5_lan_wifi_burst_drop_nack_recovery() {
    async fn run_scenario(enable_nack: bool) -> (u64, u64, u64, u64, u64, u64, Vec<u64>) {
        let mut reasm = FrameReassembler::new(8).with_reorder_grace_us(DEFAULT_REORDER_GRACE_US);
        let rec = RecordingTransportSession::new(LAN_MAX_DGRAM, 55);
        let mut retx_cache = SliceRetxCache::new();
        let stream_gen = 1u32;
        let base_rtt_us: u64 = 5_000;
        let half_rtt_us: u64 = base_rtt_us / 2;
        let mut rx_queue: BTreeMap<(u64, u64), Bytes> = BTreeMap::new();
        let mut nack_queue: BTreeMap<(u64, u64), Bytes> = BTreeMap::new();
        let mut event_id: u64 = 0;
        let mut total_sent: u64 = 0;
        let mut idrs_forced: u64 = 0;
        let mut nacks_sent: u64 = 0;
        let mut nack_slices_resent: u64 = 0;
        let mut frame_send_times: BTreeMap<u32, u64> = BTreeMap::new();
        let mut recovery_latencies_us: Vec<u64> = Vec::new();
        let mut drop_frames = std::collections::BTreeSet::new();

        for fid in 1..=60u32 {
            let send_us = 1_000_000 + u64::from(fid) * 8_333;
            let is_kf = fid == 1 || reasm.needs_keyframe();
            if fid > 1 && is_kf {
                idrs_forced += 1;
            }
            let frame = make_frame(fid, 12_000, is_kf, send_us);
            frame_send_times.insert(fid, send_us);
            total_sent += 1;

            let (_rep, paced_slices) =
                send_frame_and_capture(&rec, &frame, LAN_MAX_DGRAM, 0, true, Some(25_000)).await;

            // Record data slices into production `SliceRetxCache`.
            let data_slices: Vec<Bytes> = paced_slices
                .iter()
                .filter(|(_, b)| VideoSliceHeader::decode(b).is_some_and(|h| !h.is_parity()))
                .map(|(_, b)| b.clone())
                .collect();
            retx_cache.record_frame(stream_gen, fid, data_slices.len() as u16, data_slices);

            // Inject deterministic 2-slice drops on every 10th P-frame (1 interior + 1 tail).
            let inject_drop = !is_kf && fid % 10 == 0 && paced_slices.len() >= 5;
            if inject_drop {
                drop_frames.insert(fid);
            }
            let last_idx = paced_slices.len().saturating_sub(1);
            for (idx, (offset_us, slice)) in paced_slices.into_iter().enumerate() {
                if inject_drop && (idx == 1 || idx == last_idx) {
                    continue;
                }
                event_id += 1;
                let arrive_us = send_us + offset_us + half_rtt_us;
                rx_queue.insert((arrive_us, event_id), slice);
            }

            // Chronologically drain RX datagrams, NACK checks, grace deadlines, and SNK1 replies
            // up to the next frame send time (and fully drain after the final frame).
            let until_us = if fid == 60 { u64::MAX } else { send_us + 8_333 };
            let mut cur_us = send_us;
            loop {
                let next_rx = rx_queue.first_key_value().map(|(&(t, _), _)| t);
                let next_nack_evt = nack_queue.first_key_value().map(|(&(t, _), _)| t);
                let next_grace = reasm.next_grace_deadline_us();
                let next_poll = reasm.next_nack_check_us(cur_us, base_rtt_us, 1, enable_nack);
                let Some(t) = [next_rx, next_nack_evt, next_grace, next_poll]
                    .into_iter()
                    .flatten()
                    .min()
                else {
                    break;
                };
                if t >= until_us {
                    break;
                }
                cur_us = t;

                if next_rx == Some(t) {
                    let (_, bytes) = rx_queue.pop_first().expect("rx event");
                    if let Some(done) = reasm.push_datagram_bytes_at(bytes, t).unwrap() {
                        if drop_frames.contains(&done.frame_id)
                            && let Some(&fs) = frame_send_times.get(&done.frame_id)
                        {
                            recovery_latencies_us.push(t.saturating_sub(fs));
                        }
                        while let Some(u) = reasm.poll_ready_at(t).unwrap() {
                            if drop_frames.contains(&u.frame_id)
                                && let Some(&fs) = frame_send_times.get(&u.frame_id)
                            {
                                recovery_latencies_us.push(t.saturating_sub(fs));
                            }
                        }
                    }
                    if enable_nack {
                        for req in reasm.poll_nacks(t, base_rtt_us, stream_gen, true) {
                            nacks_sent += 1;
                            let pkt = req.encode().expect("valid SNK1");
                            event_id += 1;
                            nack_queue.insert((t + half_rtt_us, event_id), pkt);
                        }
                    }
                } else if next_nack_evt == Some(t) {
                    let (_, pkt) = nack_queue.pop_first().expect("nack event");
                    let req =
                        plugged_in_session::SliceNackRequest::decode(&pkt).expect("decode SNK1");
                    let slices =
                        retx_cache.lookup_slices(req.stream_gen, req.frame_id, &req.indices);
                    for s in slices {
                        nack_slices_resent += 1;
                        event_id += 1;
                        rx_queue.insert((t + half_rtt_us, event_id), s);
                    }
                } else if next_grace == Some(t) {
                    while let Some(u) = reasm.poll_ready_at(t).unwrap() {
                        if drop_frames.contains(&u.frame_id)
                            && let Some(&fs) = frame_send_times.get(&u.frame_id)
                        {
                            recovery_latencies_us.push(t.saturating_sub(fs));
                        }
                    }
                } else if next_poll == Some(t) && enable_nack {
                    for req in reasm.poll_nacks(t, base_rtt_us, stream_gen, true) {
                        nacks_sent += 1;
                        let pkt = req.encode().expect("valid SNK1");
                        event_id += 1;
                        nack_queue.insert((t + half_rtt_us, event_id), pkt);
                    }
                }
            }
        }

        let st = reasm.stats();
        let drops = st.frames_dropped_incomplete + st.frames_lost_whole;
        (
            total_sent,
            st.frames_completed,
            drops,
            idrs_forced,
            nacks_sent,
            nack_slices_resent,
            recovery_latencies_us,
        )
    }

    let (off_sent, off_completed, off_drops, off_idrs, _, _, _) = run_scenario(false).await;
    let (on_sent, on_completed, on_drops, on_idrs, on_nacks, on_resent, on_lat) =
        run_scenario(true).await;

    eprintln!(
        "tier5_lan_wifi_burst_drop_nack_recovery: OFF(sent={off_sent} completed={off_completed} drops={off_drops} idrs={off_idrs}) | ON(sent={on_sent} completed={on_completed} drops={on_drops} idrs={on_idrs} nacks={on_nacks} resent={on_resent} recov_us={on_lat:?})"
    );

    assert!(
        off_drops > 0 && off_idrs > 0,
        "baseline without NACK must drop frames and force IDRs"
    );
    assert_eq!(
        on_drops, 0,
        "Direct-LAN NACK must recover every 2-slice drop with 0 frames dropped"
    );
    assert_eq!(
        on_idrs, 0,
        "Direct-LAN NACK must recover every 2-slice drop with 0 IDRs forced"
    );
    assert_eq!(
        on_completed, on_sent,
        "100% of frames must complete with NACK enabled"
    );
    assert!(
        !on_lat.is_empty(),
        "must measure recovery latencies for dropped frames"
    );
}
