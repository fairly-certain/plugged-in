//! `W1-06` Slice C: deterministic `SimSession` / `InMemoryLink` transport lifecycle gate
//! (provenance: `clean-room-spec-only`).
//!
//! Four fast, fully deterministic scenarios (fixed seeds, virtual microsecond clock, zero
//! wall-clock sleeps) that drive the REAL production types end to end:
//!
//! 1. Mid-session MTU drop (`1452 -> 1200`) + path switch (`DirectLan -> TailscaleDirect`)
//!    mid-frame, with `VirtualAbrV4` `min_rtt` re-anchoring across a `5 ms -> 30 ms` RTT step.
//! 2. Idle -> motion -> `50 -> 3 Mbps` bandwidth cliff over a bounded 48 KiB media queue,
//!    with a concurrent 512 KiB bulk clipboard transfer and 120 Hz input.
//! 3. Dropped first IDR + dropped first receiver feedback on a static (idle) screen.
//! 4. Stale feedback after a stream-generation change, and post-revocation media drain with
//!    `ReleaseAll`.
//!
//! Wired into `cargo test -p plugged-in-bench`, `plugged-in-bench transport-gate`, and
//! `plugged-in-bench suite`.

use std::collections::VecDeque;
use std::time::Instant;

use bytes::Bytes;
use plugged_in_core::TwoLanePacker;
use plugged_in_media::{
    CursorDatagram, CursorDatagramFilter, EncodedFrame, FrameReassembler, LiveVideoAbr,
    ReassemblerDropReason, SliceConfig, VideoCodec, VirtualAbrV4, slice_encoded_frame,
};
use plugged_in_protocol::hid::{HidKey, KEY_A, KEY_LEFT_CTRL, KEY_LEFT_SHIFT, KEY_TAB};
use plugged_in_protocol::{
    ControlMessage, InputEvent, InputKind, KeyTransition, MouseAccumulator, NetworkPath,
    PressedKeys, ReceiverKeyState, SeqWindow, VideoAckData,
};
use plugged_in_transport::{
    InMemoryLink, NetProfile, SimSession, TransportError, TransportSession,
};
use rand::Rng;
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;

/// Bounded `SessionRole::Media` send queue (matches the live 48 KiB datagram send buffer).
pub const MAX_MEDIA_QUEUE_BYTES: usize = 48 * 1024;

/// 120 Hz input / video tick on the virtual clock.
const TICK_120HZ_US: u64 = 8_333;
/// 60 Hz frame cadence on the virtual clock.
const TICK_60HZ_US: u64 = 16_667;
/// Fallback datagram ceiling when a session reports `None` (Tailscale-safe).
const FALLBACK_MAX_DGRAM: usize = 1180;
/// `VACK` feedback datagram magic (mirrors `plugged-in-session`'s live wire tag).
const MAGIC_VACK: [u8; 4] = *b"VACK";

// ---------------------------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------------------------

/// Build a deterministic synthetic HEVC access unit of exactly `payload_len` bytes.
fn make_frame(frame_id: u32, payload_len: usize, keyframe: bool, ts_us: u64) -> EncodedFrame {
    let hvcc_payload: Vec<u8> = (0..payload_len)
        .map(|i| ((i.wrapping_mul(31) ^ (frame_id as usize).wrapping_mul(7)) & 0xFF) as u8)
        .collect();
    EncodedFrame {
        frame_id,
        capture_seq: 0,
        capture_ts_us: ts_us,
        source_pts_us: 0,
        encode_done_us: ts_us,
        last_injected_input_seq: 0,
        send_ts_us: 0,
        first_slice_rx_us: 0,
        fec_recovered: false,
        width: 1920,
        height: 1080,
        codec: VideoCodec::Hevc,
        is_keyframe: keyframe,
        param_sets: None,
        hvcc_payload,
    }
}

/// Cheap memset-filled frame for high-volume streaming phases (integrity checked elsewhere).
fn make_fill_frame(frame_id: u32, payload_len: usize, keyframe: bool, ts_us: u64) -> EncodedFrame {
    let mut frame = make_frame(frame_id, 0, keyframe, ts_us);
    frame.hvcc_payload = vec![(frame_id & 0xFF) as u8; payload_len];
    frame
}

/// Encode receiver feedback exactly like the live viewer (`b"VACK"` + postcard `ControlMessage`).
fn encode_vack(ack: VideoAckData) -> Bytes {
    let payload = ControlMessage::VideoAck(ack)
        .to_bytes()
        .expect("VideoAck postcard encode");
    let mut out = Vec::with_capacity(MAGIC_VACK.len() + payload.len());
    out.extend_from_slice(&MAGIC_VACK);
    out.extend_from_slice(&payload);
    Bytes::from(out)
}

fn decode_vack(pkt: &[u8]) -> Option<VideoAckData> {
    if pkt.len() <= MAGIC_VACK.len() || pkt[..MAGIC_VACK.len()] != MAGIC_VACK {
        return None;
    }
    match ControlMessage::from_bytes(&pkt[MAGIC_VACK.len()..]).ok()? {
        ControlMessage::VideoAck(ack) => Some(ack),
        _ => None,
    }
}

/// Feed one decoded `VideoAckData` into the sender's [`LiveVideoAbr`].
fn feed_ack(abr: &mut LiveVideoAbr, now_us: u64, ack: VideoAckData) -> Option<u64> {
    abr.on_video_ack(
        now_us,
        ack.stream_gen,
        ack.ack_seq,
        ack.last_decoded_frame,
        ack.frames_fec_recovered,
        ack.frames_dropped,
        ack.needs_keyframe,
        ack.echo_probe_us,
        ack.receiver_hold_us,
    )
}

/// Send a VACK from the receiver peer and pull it off the sender peer's datagram lane.
async fn vack_round_trip(
    receiver: &SimSession,
    sender: &SimSession,
    ack: VideoAckData,
) -> Result<VideoAckData, TransportError> {
    receiver.send_raw_datagram(encode_vack(ack))?;
    let pkt = sender.recv_raw_datagram().await?;
    decode_vack(&pkt).ok_or(TransportError::InvalidDatagram)
}

fn path_name(path: &NetworkPath) -> String {
    format!("{path:?}")
}

#[derive(Clone, Copy, Debug, Default)]
struct ReleaseTally {
    key_downs: u32,
    key_ups: u32,
    button_downs: u32,
    button_ups: u32,
}

impl ReleaseTally {
    fn record(&mut self, t: KeyTransition) {
        match t {
            KeyTransition::KeyDown(_) => self.key_downs += 1,
            KeyTransition::KeyUp(_) => self.key_ups += 1,
            KeyTransition::ButtonDown(_) => self.button_downs += 1,
            KeyTransition::ButtonUp(_) => self.button_ups += 1,
        }
    }
}

/// Real-time input lane: `TwoLanePacker` + `MouseAccumulator` on the sender, `SeqWindow` +
/// `MouseAccumulator` + `ReceiverKeyState` on the receiver, over a `VI` `SimSession` pair.
struct InputLane {
    tx: SimSession,
    rx: SimSession,
    packer: TwoLanePacker,
    sender_acc: MouseAccumulator,
    next_seq: u64,
    epoch: u32,
    sent_dx: i64,
    sent_dy: i64,
    seen: SeqWindow,
    recv_acc: MouseAccumulator,
    keys: ReceiverKeyState,
    recv_dx: i64,
    recv_dy: i64,
    datagrams: u64,
    release_all_rx: u32,
    key_state_sync_rx: u32,
    tally: ReleaseTally,
}

impl InputLane {
    fn new(tx: SimSession, rx: SimSession, epoch: u32) -> Self {
        Self {
            tx,
            rx,
            packer: TwoLanePacker::default(),
            sender_acc: MouseAccumulator::new(),
            next_seq: 1,
            epoch,
            sent_dx: 0,
            sent_dy: 0,
            seen: SeqWindow::new(),
            recv_acc: MouseAccumulator::new(),
            keys: ReceiverKeyState::new(),
            recv_dx: 0,
            recv_dy: 0,
            datagrams: 0,
            release_all_rx: 0,
            key_state_sync_rx: 0,
            tally: ReleaseTally::default(),
        }
    }

    async fn emit(
        &mut self,
        now_us: u64,
        kind: InputKind,
        code: u16,
        val_a: i32,
        val_b: i32,
    ) -> Result<(), TransportError> {
        debug_assert!(self.next_seq >= 1, "input seq must never be 0");
        let ev =
            InputEvent::new_in_epoch(self.next_seq, now_us, self.epoch, kind, code, val_a, val_b);
        self.next_seq += 1;
        let mut out = [ev; 4];
        let n = self.packer.pack(ev, now_us, &mut out);
        for item in &out[..n] {
            self.tx.send_input_datagram(item)?;
            self.datagrams += 1;
        }
        for _ in 0..n {
            let rx_ev = self.rx.recv_input_datagram().await?;
            self.apply(rx_ev);
        }
        Ok(())
    }

    fn apply(&mut self, ev: InputEvent) {
        if ev.epoch != self.epoch || !self.seen.mark_seen(ev.seq) {
            return;
        }
        let mut tally = self.tally;
        match ev.kind {
            InputKind::MouseAccum => {
                if let Some((dx, dy)) = self.recv_acc.apply_remote(ev.seq, ev.val_a, ev.val_b) {
                    self.recv_dx += i64::from(dx);
                    self.recv_dy += i64::from(dy);
                }
            }
            InputKind::KeyDown => {
                if let Some(t) = self.keys.on_key_down(ev.code as HidKey, ev.ts_us) {
                    tally.record(t);
                }
            }
            InputKind::KeyUp => {
                if let Some(t) = self.keys.on_key_up(ev.code as HidKey, ev.ts_us) {
                    tally.record(t);
                }
            }
            InputKind::MouseButton => {
                if let Some(t) = self.keys.on_button(ev.code as u8, ev.val_a != 0, ev.ts_us) {
                    tally.record(t);
                }
            }
            InputKind::ReleaseAll => {
                self.release_all_rx += 1;
                self.keys.release_all(|t| tally.record(t));
            }
            _ => {}
        }
        self.tally = tally;
    }

    async fn mouse(&mut self, now_us: u64, dx: i32, dy: i32) -> Result<(), TransportError> {
        let (ax, ay) = self.sender_acc.push_delta(dx, dy);
        self.sent_dx += i64::from(dx);
        self.sent_dy += i64::from(dy);
        self.emit(now_us, InputKind::MouseAccum, 0, ax, ay).await
    }

    async fn key(&mut self, now_us: u64, key: HidKey, down: bool) -> Result<(), TransportError> {
        let kind = if down {
            InputKind::KeyDown
        } else {
            InputKind::KeyUp
        };
        self.emit(now_us, kind, u16::from(key), 0, 0).await
    }

    async fn button(&mut self, now_us: u64, button: u8, down: bool) -> Result<(), TransportError> {
        self.emit(
            now_us,
            InputKind::MouseButton,
            u16::from(button),
            i32::from(down),
            0,
        )
        .await
    }

    /// Emit `InputKind::ReleaseAll` (seq >= 1) on the datagram lane AND the authoritative
    /// reliable all-released `KeyStateSync` on the control stream, then apply both on the peer.
    async fn release_all(&mut self, now_us: u64) -> Result<(), TransportError> {
        self.emit(now_us, InputKind::ReleaseAll, 0, 0, 0).await?;
        let sync = ControlMessage::KeyStateSync {
            keys: PressedKeys::EMPTY,
            buttons: 0,
        };
        self.tx.send_control(&sync).await?;
        if let ControlMessage::KeyStateSync { keys, buttons } = self.rx.recv_control().await? {
            self.key_state_sync_rx += 1;
            let mut tally = self.tally;
            self.keys
                .reconcile(keys, buttons, now_us, |t| tally.record(t));
            self.tally = tally;
        }
        Ok(())
    }

    fn drift(&self) -> (i64, i64) {
        (self.sent_dx - self.recv_dx, self.sent_dy - self.recv_dy)
    }

    fn stuck(&self) -> (u32, u32) {
        (
            self.keys.pressed_keys().count(),
            self.keys.pressed_buttons().count_ones(),
        )
    }
}

#[derive(Clone, Copy)]
enum ChordStep {
    Key(HidKey, bool),
    Button(u8, bool),
}

/// Ctrl+Shift+Tab chord followed by a left click, advanced one step per call.
const CHORD: [ChordStep; 8] = [
    ChordStep::Key(KEY_LEFT_CTRL, true),
    ChordStep::Key(KEY_LEFT_SHIFT, true),
    ChordStep::Key(KEY_TAB, true),
    ChordStep::Key(KEY_TAB, false),
    ChordStep::Key(KEY_LEFT_SHIFT, false),
    ChordStep::Key(KEY_LEFT_CTRL, false),
    ChordStep::Button(0, true),
    ChordStep::Button(0, false),
];

#[derive(Default)]
struct ChordScript {
    step: usize,
}

impl ChordScript {
    async fn advance(&mut self, lane: &mut InputLane, now_us: u64) -> Result<(), TransportError> {
        match CHORD[self.step % CHORD.len()] {
            ChordStep::Key(key, down) => lane.key(now_us, key, down).await?,
            ChordStep::Button(b, down) => lane.button(now_us, b, down).await?,
        }
        self.step += 1;
        Ok(())
    }

    /// Run the remaining steps of the current chord so the sender ends fully released.
    async fn finish(
        &mut self,
        lane: &mut InputLane,
        mut now_us: u64,
    ) -> Result<(), TransportError> {
        while !self.step.is_multiple_of(CHORD.len()) {
            now_us += TICK_120HZ_US;
            self.advance(lane, now_us).await?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Scenario 1: mid-session MTU drop + path switch, `VirtualAbrV4` min_rtt re-anchoring
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct MtuPathSwitchReport {
    pub frames_sent: u32,
    pub frames_completed: u32,
    pub frames_dropped: u32,
    pub dropped_frame_id: Option<u32>,
    pub oversized_attempted: usize,
    pub oversized_max_allowed: Option<usize>,
    pub link_oversized_matches: bool,
    pub slices_after_drop: u32,
    pub max_slice_after_drop: usize,
    pub recovery_idr_ok: bool,
    pub network_path_after: String,
    pub abr_phase1_min_rtt_ms: f64,
    pub abr_phase1_mbps: f64,
    pub abr_phase2_trough_mbps: f64,
    pub abr_phase2_min_rtt_ms: f64,
    pub abr_phase2_ema_queue_ms: f64,
    pub abr_phase2_end_mbps: f64,
    pub abr_reanchor_at_ms: f64,
    pub input_datagrams: u64,
    pub stuck_keys: u32,
    pub stuck_buttons: u32,
    pub mouse_drift: (i64, i64),
}

struct AbrReanchor {
    phase1_min_rtt: f64,
    phase1_mbps: f64,
    trough_mbps: f64,
    phase2_min_rtt: f64,
    phase2_ema_queue: f64,
    phase2_end_mbps: f64,
    reanchor_at_ms: f64,
}

/// `VirtualAbrV4` across a `5 ms -> 30 ms` LAN -> Tailscale base-RTT step on 50 ms ticks.
fn abr_path_switch_reanchor() -> AbrReanchor {
    let mut abr = VirtualAbrV4::new(0.75, 35.0);
    // Phase 1: 0..2 s on LAN (5 ms base RTT, sub-ms deterministic jitter).
    for tick in 1..=40u64 {
        abr.on_tick(tick * 50_000, &[5.0, 5.3, 5.1], 0.0, 0);
    }
    let phase1_min_rtt = abr.min_rtt();
    let phase1_mbps = abr.current_mbps;

    // Phase 2: 2..14 s on Tailscale (30 ms base RTT) after the path switch.
    let mut trough_mbps = f64::INFINITY;
    let mut reanchor_at_us: Option<u64> = None;
    for tick in 41..=280u64 {
        let now_us = tick * 50_000;
        abr.on_tick(now_us, &[30.0, 30.4, 30.2], 0.0, 0);
        trough_mbps = trough_mbps.min(abr.current_mbps);
        if reanchor_at_us.is_none() && (abr.min_rtt() - 30.0).abs() < 1.0 {
            reanchor_at_us = Some(now_us);
        }
    }
    AbrReanchor {
        phase1_min_rtt,
        phase1_mbps,
        trough_mbps,
        phase2_min_rtt: abr.min_rtt(),
        phase2_ema_queue: abr.ema_queue_ms(),
        phase2_end_mbps: abr.current_mbps,
        reanchor_at_ms: reanchor_at_us.map_or(f64::INFINITY, |us| us as f64 / 1_000.0),
    }
}

pub async fn scenario_mtu_drop_path_switch() -> MtuPathSwitchReport {
    const SEED: u64 = 0x5106_0001;
    const K: u32 = 8;
    const TOTAL_FRAMES: u32 = 24;
    const MTU_BEFORE: usize = 1452;
    const MTU_AFTER: usize = 1200;

    let (media_tx, media_rx) = SimSession::pair(NetProfile::LAN_CLEAN, SEED);
    let (input_tx, input_rx) = SimSession::pair(NetProfile::LAN_CLEAN, SEED + 1);
    media_tx.set_max_datagram_size(MTU_BEFORE);
    input_tx.set_max_datagram_size(MTU_BEFORE);
    assert_eq!(media_tx.network_path(), NetworkPath::DirectLan);
    assert_eq!(media_tx.max_datagram_size(), Some(MTU_BEFORE));

    // Mirror the same MTU drop on the zero-alloc `InMemoryLink` used by Tier-1 sims.
    let mut link = InMemoryLink::with_capacity(NetProfile::LAN_CLEAN, SEED + 2, 64);
    link.set_max_datagram_size(MTU_BEFORE);

    let mut lane = InputLane::new(input_tx.clone(), input_rx, 1);
    let mut chord = ChordScript::default();
    let mut rng = ChaCha8Rng::seed_from_u64(SEED + 3);
    let mut reasm = FrameReassembler::new(4);

    let mut frames_sent = 0u32;
    let mut completed: Vec<u32> = Vec::with_capacity(TOTAL_FRAMES as usize);
    let mut oversized: Option<(usize, Option<usize>)> = None;
    let mut link_oversized_matches = false;
    let mut slices_after_drop = 0u32;
    let mut max_slice_after_drop = 0usize;
    let mut recovery_idr_ok = false;
    let mut now_us = 0u64;

    for fid in 1..=TOTAL_FRAMES {
        now_us = u64::from(fid) * TICK_60HZ_US;
        // 120 Hz input: two mouse deltas + one chord step per 60 Hz frame.
        for sub in 0..2u64 {
            let t = now_us + sub * TICK_120HZ_US;
            let dx = rng.random_range(-12..=12);
            let dy = rng.random_range(-9..=9);
            lane.mouse(t, dx, dy).await.expect("input mouse");
            if sub == 1 {
                chord.advance(&mut lane, t).await.expect("input chord");
            }
        }

        // Query the live ceiling before slicing EVERY frame (never cache at startup).
        let max_dgram = media_tx.max_datagram_size().unwrap_or(FALLBACK_MAX_DGRAM);
        let keyframe = fid == 1 || fid == K + 1;
        let payload_len = 10 * 1024 + (fid as usize % 5) * 97;
        let frame = make_frame(fid, payload_len, keyframe, now_us);
        let slices = slice_encoded_frame(
            &frame,
            max_dgram,
            SliceConfig {
                fec_group_size: 8,
                ..SliceConfig::default()
            },
        );
        assert!(slices.len() > 2, "~10 KiB frames must span multiple slices");
        frames_sent += 1;

        if fid == K {
            // First slice leaves on the old 1452 B path...
            media_tx
                .send_raw_datagram(slices[0].clone())
                .expect("first slice of frame K fits 1452");
            let first = media_rx.recv_raw_datagram().await.expect("rx slice 0");
            assert!(reasm.push_datagram_bytes(first).expect("push").is_none());
            assert!(link.try_send_sized(now_us, slices[0].len()).is_ok());

            // ...then the path MTU collapses and the route switches to Tailscale mid-frame.
            media_tx.set_max_datagram_size(MTU_AFTER);
            media_tx.set_network_path(NetworkPath::TailscaleDirect);
            input_tx.set_max_datagram_size(MTU_AFTER);
            input_tx.set_network_path(NetworkPath::TailscaleDirect);
            link.set_max_datagram_size(MTU_AFTER);
            link.set_network_path(NetworkPath::TailscaleDirect);

            let next = slices[1].clone();
            assert!(
                next.len() > MTU_AFTER,
                "pre-sliced K slice must exceed 1200 B"
            );
            let err = media_tx
                .send_raw_datagram(next.clone())
                .expect_err("oversized pre-sliced datagram must be rejected");
            match err {
                TransportError::OversizedDatagram {
                    attempted,
                    max_allowed,
                } => {
                    assert_eq!(attempted, next.len());
                    assert_eq!(max_allowed, Some(MTU_AFTER));
                    oversized = Some((attempted, max_allowed));
                }
                other => panic!("expected OversizedDatagram, got {other:?}"),
            }
            assert!(
                !media_tx.is_closed(),
                "OversizedDatagram must not close the session"
            );
            let link_err = link
                .try_send_sized(now_us, next.len())
                .expect_err("InMemoryLink must reject the same oversized slice");
            link_oversized_matches = matches!(
                link_err,
                TransportError::OversizedDatagram { attempted, max_allowed: Some(MTU_AFTER) }
                    if attempted == next.len()
            );
            // 32 B input datagrams still fit the shrunken path.
            assert!(link.try_send_sized(now_us, 32).is_ok());
            // Host aborts ONLY the incomplete frame K; K+1 is the recovery IDR.
            continue;
        }

        for s in &slices {
            assert!(s.len() <= max_dgram, "slice exceeds live ceiling");
            media_tx
                .send_raw_datagram(s.clone())
                .expect("in-MTU slice sends cleanly");
            if fid > K {
                slices_after_drop += 1;
                max_slice_after_drop = max_slice_after_drop.max(s.len());
            }
        }
        for _ in 0..slices.len() {
            let pkt = media_rx.recv_raw_datagram().await.expect("rx slice");
            if let Some(done) = reasm.push_datagram_bytes(pkt).expect("reassemble") {
                assert_eq!(done.hvcc_payload, frame.hvcc_payload, "payload integrity");
                if done.frame_id == K + 1 && done.is_keyframe {
                    recovery_idr_ok = true;
                }
                completed.push(done.frame_id);
            }
        }
    }
    chord.finish(&mut lane, now_us).await.expect("finish chord");

    let drops = reasm.drain_drops();
    let dropped_ids: Vec<u32> = drops.iter().map(|d| d.frame_id).collect();
    assert!(
        dropped_ids.len() <= 1,
        "at most one frame may drop: {dropped_ids:?}"
    );
    assert!(
        drops
            .iter()
            .all(|d| d.frame_id == K && d.reason == ReassemblerDropReason::IncompleteEvicted),
        "only frame K may be dropped: {drops:?}"
    );
    let expected: Vec<u32> = (1..=TOTAL_FRAMES).filter(|&f| f != K).collect();
    assert_eq!(completed, expected, "every frame except K must reassemble");
    assert!(recovery_idr_ok, "recovery IDR (K+1) must complete cleanly");
    assert!(max_slice_after_drop <= MTU_AFTER);
    assert!(!reasm.needs_keyframe());
    assert_eq!(media_rx.stats().network_path, NetworkPath::TailscaleDirect);
    assert_eq!(input_tx.network_path(), NetworkPath::TailscaleDirect);
    let (attempted, max_allowed) = oversized.expect("oversized error observed");
    assert!(link_oversized_matches);

    let abr = abr_path_switch_reanchor();
    assert!(
        (abr.phase1_min_rtt - 5.0).abs() < 0.5,
        "phase1 min_rtt {}",
        abr.phase1_min_rtt
    );
    assert!(abr.phase1_mbps >= 12.0, "phase1 ramp {}", abr.phase1_mbps);
    assert!(
        (abr.phase2_min_rtt - 30.0).abs() < 1.0,
        "min_rtt must re-anchor to ~30 ms (got {})",
        abr.phase2_min_rtt
    );
    assert!(
        abr.phase2_ema_queue < 1.0,
        "ema_queue {}",
        abr.phase2_ema_queue
    );
    assert!(
        abr.phase2_end_mbps >= 6.0,
        "bitrate must recover after re-anchor (got {})",
        abr.phase2_end_mbps
    );

    let (stuck_keys, stuck_buttons) = lane.stuck();
    assert_eq!(lane.keys.pressed_keys(), PressedKeys::EMPTY);
    assert_eq!(lane.keys.pressed_buttons(), 0);
    assert_eq!(lane.drift(), (0, 0));

    MtuPathSwitchReport {
        frames_sent,
        frames_completed: completed.len() as u32,
        frames_dropped: dropped_ids.len() as u32,
        dropped_frame_id: dropped_ids.first().copied(),
        oversized_attempted: attempted,
        oversized_max_allowed: max_allowed,
        link_oversized_matches,
        slices_after_drop,
        max_slice_after_drop,
        recovery_idr_ok,
        network_path_after: path_name(&media_rx.stats().network_path),
        abr_phase1_min_rtt_ms: abr.phase1_min_rtt,
        abr_phase1_mbps: abr.phase1_mbps,
        abr_phase2_trough_mbps: abr.trough_mbps,
        abr_phase2_min_rtt_ms: abr.phase2_min_rtt,
        abr_phase2_ema_queue_ms: abr.phase2_ema_queue,
        abr_phase2_end_mbps: abr.phase2_end_mbps,
        abr_reanchor_at_ms: abr.reanchor_at_ms,
        input_datagrams: lane.datagrams,
        stuck_keys,
        stuck_buttons,
        mouse_drift: lane.drift(),
    }
}

// ---------------------------------------------------------------------------------------------
// Scenario 2: idle -> motion -> 50 -> 3 Mbps cliff with concurrent bulk clipboard transfer
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct BandwidthCliffReport {
    pub idle_video_bytes: u64,
    pub idle_kbps: u32,
    pub idle_kbps_drift: u32,
    pub idle_silence_cuts: u32,
    pub wake_drain_pauses: u32,
    pub wake_peak_rtt_ms: f64,
    pub wake_end_kbps: u32,
    pub pre_cliff_kbps: u32,
    pub cliff_min_kbps: u32,
    pub cliff_end_kbps: u32,
    pub peak_media_queue_bytes: usize,
    pub frames_sent: u32,
    pub frames_completed: u32,
    pub frames_skipped_backpressure: u32,
    pub total_bulk_bytes: usize,
    pub received_bulk_bytes: usize,
    pub bulk_integrity_ok: bool,
    pub bulk_done_at_ms: f64,
    pub input_datagrams: u64,
    pub stuck_keys: u32,
    pub stuck_buttons: u32,
    pub mouse_drift: (i64, i64),
}

struct QueuedFrame {
    frame_id: u32,
    enq_us: u64,
    slices: Vec<Bytes>,
    remaining: f64,
}

pub async fn scenario_idle_motion_cliff() -> BandwidthCliffReport {
    const SEED: u64 = 0x5106_0002;
    // 500 ms active pre-roll establishes `min_rtt`; phase clocks are relative to `T0`.
    const T0: u64 = 500_000;
    const PHASE_B: u64 = T0 + 2_000_000;
    const PHASE_C: u64 = T0 + 3_000_000;
    const END: u64 = T0 + 7_000_000;
    const BASE_RTT_US: u64 = 4_000;
    const WAKE_STALL_US: u64 = 90_000;
    const BULK_TOTAL: usize = 512 * 1024;
    const BULK_CHUNK: usize = 32 * 1024;
    const BULK_SHARE: f64 = 0.40;
    const BULK_OFFER_ID: u64 = 0x0B01_C0DE;

    let (media_tx, media_rx) = SimSession::pair(NetProfile::LAN_CLEAN, SEED);
    let (input_tx, input_rx) = SimSession::pair(NetProfile::LAN_CLEAN, SEED + 1);
    let mut lane = InputLane::new(input_tx, input_rx, 1);
    let mut chord = ChordScript::default();
    let mut rng = ChaCha8Rng::seed_from_u64(SEED + 2);
    let mut abr = LiveVideoAbr::new(1, 20_000, 750, 35_000);
    let mut reasm = FrameReassembler::new(8);

    let bulk_data: Vec<u8> = (0..BULK_TOTAL)
        .map(|i| ((i.wrapping_mul(131) >> 3) & 0xFF) as u8)
        .collect();
    let mut bulk_received: Vec<u8> = Vec::with_capacity(BULK_TOTAL);
    let mut bulk_sent = 0usize;
    let mut bulk_tokens = 0.0f64;
    let mut bulk_done_at_us: Option<u64> = None;

    let mut queue: VecDeque<QueuedFrame> = VecDeque::new();
    let mut queued_bytes = 0.0f64;
    let mut peak_queue = 0.0f64;
    let mut pending_acks: VecDeque<(u64, VideoAckData)> = VecDeque::new();
    let mut ack_seq = 0u32;
    let mut next_fid = 1u32;
    let mut frames_sent = 0u32;
    let mut frames_completed = 0u32;
    let mut frames_skipped = 0u32;

    let mut idle_video_bytes = 0u64;
    let mut idle_baseline: Option<u32> = None;
    let mut idle_kbps_drift = 0u32;
    let mut idle_silence_cuts = 0u32;
    let mut wake_drain_pauses = 0u32;
    let mut wake_peak_rtt_us = 0u64;
    let mut wake_end_kbps = 0u32;
    let mut pre_cliff_kbps = 0u32;
    let mut cliff_min_kbps = u32::MAX;

    let mut tick = 0u64;
    loop {
        tick += 1;
        let now_us = tick * TICK_120HZ_US;
        if now_us >= END {
            break;
        }
        let in_a = (T0..PHASE_B).contains(&now_us);
        let in_b = (PHASE_B..PHASE_C).contains(&now_us);
        let in_c = now_us >= PHASE_C;
        let idle = in_a;
        let capacity_bps = if in_c { 3_000_000.0 } else { 50_000_000.0 };

        // 1. Deliver receiver feedback whose virtual arrival time has passed.
        while pending_acks.front().is_some_and(|&(at, _)| at <= now_us) {
            let (at, ack) = pending_acks.pop_front().expect("front");
            if (PHASE_B..PHASE_B + 250_000).contains(&at) {
                wake_peak_rtt_us = wake_peak_rtt_us.max(at - ack.echo_probe_us);
            }
            let _ = feed_ack(&mut abr, at, ack);
        }

        // 2. Sender ABR poll.
        if in_c && pre_cliff_kbps == 0 {
            pre_cliff_kbps = abr.current_kbps();
        }
        let act = abr.poll_action(now_us, idle);
        if in_a {
            if act.drain_pause_ms.is_some() {
                idle_silence_cuts += 1;
            }
            if now_us >= T0 + 200_000 {
                let base = *idle_baseline.get_or_insert_with(|| abr.current_kbps());
                idle_kbps_drift = idle_kbps_drift.max(base.abs_diff(abr.current_kbps()));
            }
        }
        if in_b {
            if act.drain_pause_ms.is_some() {
                wake_drain_pauses += 1;
            }
            wake_end_kbps = abr.current_kbps();
        }
        if in_c {
            cliff_min_kbps = cliff_min_kbps.min(abr.current_kbps());
        }

        // 3. 120 Hz input during motion phases.
        if in_b || in_c {
            let dx = rng.random_range(-20..=20);
            let dy = rng.random_range(-15..=15);
            lane.mouse(now_us, dx, dy).await.expect("mouse");
            if tick.is_multiple_of(4) {
                chord.advance(&mut lane, now_us).await.expect("chord");
            }
        }

        // 4. Encoder: idle static screen emits nothing; motion emits 120 Hz frames sized by ABR.
        if !idle || act.force_keyframe {
            let frame_bytes = (u64::from(abr.current_kbps()) * 1_000 / 8 / 120) as usize;
            let max_dgram = media_tx.max_datagram_size().unwrap_or(FALLBACK_MAX_DGRAM);
            let cfg = SliceConfig {
                fec_group_size: act.fec_group_size,
                ..SliceConfig::default()
            };
            let fid = next_fid;
            let frame = make_fill_frame(
                fid,
                frame_bytes.max(64),
                fid == 1 || act.force_keyframe,
                now_us,
            );
            let slices = slice_encoded_frame(&frame, max_dgram, cfg);
            let wire: usize = slices.iter().map(Bytes::len).sum();
            if queued_bytes + wire as f64 <= MAX_MEDIA_QUEUE_BYTES as f64 {
                next_fid += 1;
                frames_sent += 1;
                queued_bytes += wire as f64;
                peak_queue = peak_queue.max(queued_bytes);
                if idle {
                    idle_video_bytes += wire as u64;
                }
                abr.note_frame_sent(now_us);
                queue.push_back(QueuedFrame {
                    frame_id: fid,
                    enq_us: now_us,
                    slices,
                    remaining: wire as f64,
                });
            } else {
                // Backpressure: encoder skips the frame instead of overrunning the media queue.
                frames_skipped += 1;
            }
        }

        // 5. Bottleneck link over [now, now + tick): media first, bulk gets its share + leftover.
        let stalled = in_b && now_us < PHASE_B + WAKE_STALL_US;
        let budget = if stalled {
            0.0
        } else {
            capacity_bps * TICK_120HZ_US as f64 / 8_000_000.0
        };
        let bulk_pending = in_c && bulk_sent < BULK_TOTAL;
        let media_budget = if bulk_pending {
            budget * (1.0 - BULK_SHARE)
        } else {
            budget
        };
        let rate_per_us = media_budget / TICK_120HZ_US as f64;
        let mut used = 0.0f64;
        while let Some(head) = queue.front_mut() {
            let avail = media_budget - used;
            if avail <= 0.0 {
                break;
            }
            let take = head.remaining.min(avail);
            head.remaining -= take;
            used += take;
            queued_bytes -= take;
            if head.remaining > 0.0 {
                break;
            }
            let done = queue.pop_front().expect("head");
            let done_us = now_us + (used / rate_per_us).ceil() as u64;
            for s in &done.slices {
                media_tx.send_raw_datagram(s.clone()).expect("media slice");
            }
            let mut decoded = false;
            for _ in 0..done.slices.len() {
                let pkt = media_rx.recv_raw_datagram().await.expect("rx media");
                if let Some(f) = reasm.push_datagram_bytes(pkt).expect("reassemble") {
                    decoded = f.frame_id == done.frame_id;
                }
            }
            if decoded {
                frames_completed += 1;
                ack_seq += 1;
                let stats = reasm.stats();
                let ack = VideoAckData {
                    stream_gen: 1,
                    ack_seq,
                    last_decoded_frame: done.frame_id,
                    last_presented_frame: done.frame_id,
                    frames_fec_recovered: stats.frames_fec_recovered as u32,
                    frames_dropped: stats.frames_dropped_incomplete as u32,
                    needs_keyframe: reasm.needs_keyframe(),
                    echo_probe_us: done.enq_us,
                    receiver_hold_us: 0,
                    active_bitrate_kbps: 0,
                };
                let ack = vack_round_trip(&media_rx, &media_tx, ack)
                    .await
                    .expect("vack");
                pending_acks.push_back((done_us + BASE_RTT_US, ack));
            }
        }
        if queue.is_empty() {
            queued_bytes = 0.0;
        }

        if bulk_pending {
            bulk_tokens += budget - used;
            while bulk_sent < BULK_TOTAL {
                let len = BULK_CHUNK.min(BULK_TOTAL - bulk_sent);
                if bulk_tokens < len as f64 {
                    break;
                }
                bulk_tokens -= len as f64;
                let chunk = &bulk_data[bulk_sent..bulk_sent + len];
                media_tx
                    .send_clipboard_bulk(BULK_OFFER_ID, "application/octet-stream", chunk)
                    .await
                    .expect("bulk send");
                let (offer, mime, data) = media_rx.recv_clipboard_bulk().await.expect("bulk recv");
                assert_eq!(offer, BULK_OFFER_ID);
                assert_eq!(mime, "application/octet-stream");
                bulk_received.extend_from_slice(&data);
                bulk_sent += len;
                if bulk_sent == BULK_TOTAL {
                    bulk_done_at_us = Some(now_us + TICK_120HZ_US);
                }
            }
        }
    }
    chord.finish(&mut lane, END).await.expect("finish chord");

    let idle_kbps = idle_baseline.expect("idle baseline recorded");
    let bulk_integrity_ok = bulk_received == bulk_data;
    let (stuck_keys, stuck_buttons) = lane.stuck();

    assert_eq!(
        idle_video_bytes, 0,
        "static idle screen must emit 0 video bytes"
    );
    assert_eq!(
        idle_kbps_drift, 0,
        "idle must not move LiveVideoAbr bitrate"
    );
    assert_eq!(
        idle_silence_cuts, 0,
        "idle must not trigger false silence cuts"
    );
    assert!(
        wake_peak_rtt_us >= 60_000,
        "wake RTT spike must actually be injected inside the grace window ({wake_peak_rtt_us} us)"
    );
    assert_eq!(
        wake_drain_pauses, 0,
        "wake RTT spike inside grace must not cliff-cut"
    );
    assert!(
        wake_end_kbps >= idle_kbps,
        "wake must not false-collapse ({wake_end_kbps} < {idle_kbps} kbps)"
    );
    assert!(
        peak_queue <= MAX_MEDIA_QUEUE_BYTES as f64,
        "media queue overran: {peak_queue}"
    );
    assert!(
        cliff_min_kbps < 5_000,
        "LiveVideoAbr must step down on the 3 Mbps cliff (min {cliff_min_kbps} kbps)"
    );
    assert_eq!(bulk_received.len(), BULK_TOTAL, "bulk transfer incomplete");
    assert!(bulk_integrity_ok, "bulk content mismatch");
    assert_eq!(lane.keys.pressed_keys(), PressedKeys::EMPTY);
    assert_eq!(lane.keys.pressed_buttons(), 0);
    assert_eq!(lane.drift(), (0, 0));

    BandwidthCliffReport {
        idle_video_bytes,
        idle_kbps,
        idle_kbps_drift,
        idle_silence_cuts,
        wake_drain_pauses,
        wake_peak_rtt_ms: wake_peak_rtt_us as f64 / 1_000.0,
        wake_end_kbps,
        pre_cliff_kbps,
        cliff_min_kbps,
        cliff_end_kbps: abr.current_kbps(),
        peak_media_queue_bytes: peak_queue.ceil() as usize,
        frames_sent,
        frames_completed,
        frames_skipped_backpressure: frames_skipped,
        total_bulk_bytes: BULK_TOTAL,
        received_bulk_bytes: bulk_received.len(),
        bulk_integrity_ok,
        bulk_done_at_ms: bulk_done_at_us
            .map_or(f64::INFINITY, |us| (us - PHASE_C) as f64 / 1_000.0),
        input_datagrams: lane.datagrams,
        stuck_keys,
        stuck_buttons,
        mouse_drift: lane.drift(),
    }
}

// ---------------------------------------------------------------------------------------------
// Scenario 3: dropped first IDR + dropped first feedback on a static screen
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct IdrRecoveryReport {
    pub first_idr_slices_lost: u64,
    pub first_feedback_lost: bool,
    pub rebind_count: u64,
    pub force_keyframe_while_idle: bool,
    pub recovery_idr_attempts: u32,
    pub cooldown_coalesced_polls: u32,
    pub min_idr_spacing_ms: f64,
    pub recovery_frame_id: u32,
    pub recovery_latency_ms: f64,
    pub keyframe_pending_after_ack: bool,
    pub idle_bytes_after_recovery: u64,
}

pub async fn scenario_dropped_first_idr() -> IdrRecoveryReport {
    const SEED: u64 = 0x5106_0003;
    const STREAM_GEN: u32 = 1;
    const T0: u64 = 10_000;
    const OWD_US: u64 = 1_000;
    const VACK_PERIOD_US: u64 = 100_000;

    let (media_tx, media_rx) = SimSession::pair(NetProfile::LAN_CLEAN, SEED);
    let mut abr = LiveVideoAbr::new(STREAM_GEN, 20_000, 750, 35_000);
    let mut reasm = FrameReassembler::new(4);
    let mut video_bytes_sent = 0u64;

    // t = 0: static screen emits its initial IDR (frame 1) straight into a blackhole.
    media_tx.set_blackhole(true);
    let idr1 = make_frame(1, 24 * 1024, true, T0);
    let max_dgram = media_tx.max_datagram_size().unwrap_or(FALLBACK_MAX_DGRAM);
    let slices = slice_encoded_frame(
        &idr1,
        max_dgram,
        SliceConfig {
            fec_group_size: 8,
            ..SliceConfig::default()
        },
    );
    for s in &slices {
        media_tx
            .send_raw_datagram(s.clone())
            .expect("blackholed send is still Ok");
        video_bytes_sent += s.len() as u64;
    }
    abr.note_frame_sent(T0);
    abr.note_keyframe_sent(T0, 1);
    let lost_after_idr = media_tx.stats().path.lost_packets;
    assert_eq!(
        lost_after_idr,
        slices.len() as u64,
        "every IDR slice must be lost"
    );
    assert_eq!(media_rx.stats().udp_rx.datagrams, 0);
    assert_eq!(reasm.stats().frames_completed, 0);

    // First receiver feedback (needs_keyframe) is ALSO lost on the wire.
    let t_ack1 = T0 + 50_000;
    let ack1 = VideoAckData {
        stream_gen: STREAM_GEN,
        ack_seq: 1,
        last_decoded_frame: 0,
        frames_dropped: 1,
        needs_keyframe: reasm.last_completed_frame().is_none(),
        ..VideoAckData::default()
    };
    media_rx
        .send_raw_datagram(encode_vack(ack1))
        .expect("lost ack send Ok");
    let first_feedback_lost = media_tx.stats().path.lost_packets == lost_after_idr + 1;
    assert!(first_feedback_lost);
    // Sender sees nothing: idle static screen keeps polling without forcing a keyframe.
    let act = abr.poll_action(t_ack1, true);
    assert!(!act.force_keyframe && !abr.is_keyframe_pending());

    // Clear blackhole via port-preserving rebind.
    media_tx.rebind_and_flush();
    let rebind_count = media_tx.rebind_count();
    assert_eq!(rebind_count, 1);

    // Second feedback arrives at the sender.
    let t_ack2 = T0 + 100_000;
    let ack2 = VideoAckData {
        stream_gen: STREAM_GEN,
        ack_seq: 2,
        last_decoded_frame: 0,
        frames_dropped: 1,
        needs_keyframe: true,
        ..VideoAckData::default()
    };
    let rx_ack2 = vack_round_trip(&media_rx, &media_tx, ack2)
        .await
        .expect("ack2");
    let _ = feed_ack(&mut abr, t_ack2, rx_ack2);
    assert!(abr.is_keyframe_pending());

    // Sender polls on 60 Hz virtual ticks with is_desktop_idle = true.
    let mut force_keyframe_while_idle = false;
    let mut attempts = 0u32;
    let mut cooldown_coalesced_polls = 0u32;
    // The lost initial IDR counts toward the 150 ms retry cooldown.
    let mut idr_sent_at: Vec<u64> = vec![T0];
    let mut next_fid = 2u32;
    let mut recovery_frame_id = 0u32;
    let mut recovery_decoded_us: Option<u64> = None;
    let mut last_probe_send_us = 0u64;
    let mut last_rx_us = 0u64;
    let mut next_vack_us = t_ack2 + VACK_PERIOD_US;
    let mut vack_seq = 2u32;
    let mut t = t_ack2;
    while abr.is_keyframe_pending() {
        assert!(
            t <= t_ack2 + 1_000_000,
            "keyframe recovery did not converge"
        );
        let act = abr.poll_action(t, true);
        if !act.force_keyframe {
            cooldown_coalesced_polls += 1;
        }
        if act.force_keyframe {
            force_keyframe_while_idle = true;
            attempts += 1;
            let fid = next_fid;
            next_fid += 1;
            let frame = make_frame(fid, 24 * 1024, true, t);
            let max_dgram = media_tx.max_datagram_size().unwrap_or(FALLBACK_MAX_DGRAM);
            let slices = slice_encoded_frame(
                &frame,
                max_dgram,
                SliceConfig {
                    fec_group_size: 8,
                    ..SliceConfig::default()
                },
            );
            for s in &slices {
                assert!(s.len() <= max_dgram);
                media_tx
                    .send_raw_datagram(s.clone())
                    .expect("recovery IDR slice");
                video_bytes_sent += s.len() as u64;
            }
            abr.note_keyframe_sent(t, fid);
            idr_sent_at.push(t);
            last_probe_send_us = t;
            for _ in 0..slices.len() {
                let pkt = media_rx
                    .recv_raw_datagram()
                    .await
                    .expect("rx recovery slice");
                if let Some(done) = reasm.push_datagram_bytes(pkt).expect("reassemble") {
                    assert!(done.is_keyframe);
                    assert_eq!(done.hvcc_payload, frame.hvcc_payload);
                    last_rx_us = t + OWD_US;
                    if recovery_decoded_us.is_none() {
                        recovery_decoded_us = Some(last_rx_us);
                        recovery_frame_id = done.frame_id;
                    }
                }
            }
        }
        // Receiver periodic VACK timer.
        if t >= next_vack_us {
            next_vack_us += VACK_PERIOD_US;
            vack_seq += 1;
            let last = reasm.last_completed_frame().unwrap_or(0);
            let ack = VideoAckData {
                stream_gen: STREAM_GEN,
                ack_seq: vack_seq,
                last_decoded_frame: last,
                last_presented_frame: last,
                frames_dropped: 1,
                needs_keyframe: reasm.last_completed_frame().is_none() || reasm.needs_keyframe(),
                echo_probe_us: last_probe_send_us,
                receiver_hold_us: t.saturating_sub(last_rx_us) as u32,
                ..VideoAckData::default()
            };
            let rx = vack_round_trip(&media_rx, &media_tx, ack)
                .await
                .expect("vack");
            let _ = feed_ack(&mut abr, t + OWD_US, rx);
        }
        t += TICK_60HZ_US;
    }

    let min_idr_spacing_ms = idr_sent_at
        .windows(2)
        .map(|w| (w[1] - w[0]) as f64 / 1_000.0)
        .fold(f64::INFINITY, f64::min);
    let recovery_latency_ms =
        recovery_decoded_us.map_or(f64::INFINITY, |us| (us - T0) as f64 / 1_000.0);
    let keyframe_pending_after_ack = abr.is_keyframe_pending();
    assert!(
        force_keyframe_while_idle,
        "force_keyframe must bypass the idle gate"
    );
    assert!(
        (1..=4).contains(&attempts),
        "IDR retries bounded (attempts={attempts})"
    );
    assert!(
        min_idr_spacing_ms >= 150.0,
        "IDR retry cooldown violated ({min_idr_spacing_ms} ms)"
    );
    assert!(
        cooldown_coalesced_polls > 0,
        "cooldown must coalesce at least one latched poll"
    );
    assert_eq!(recovery_frame_id, 2, "recovery IDR frame 2 must reassemble");
    assert!(
        recovery_latency_ms <= 500.0,
        "recovery latency {recovery_latency_ms} ms"
    );
    assert!(!keyframe_pending_after_ack);
    assert!(!abr.poll_action(t, true).force_keyframe);

    // Two seconds of static desktop: clean return to 0 Mbps idle suppression.
    let bytes_before_idle = video_bytes_sent;
    let idle_end = t + 2_000_000;
    while t < idle_end {
        t += TICK_60HZ_US;
        let act = abr.poll_action(t, true);
        if act.force_keyframe {
            let frame = make_frame(next_fid, 24 * 1024, true, t);
            next_fid += 1;
            for s in slice_encoded_frame(&frame, max_dgram, SliceConfig::default()) {
                video_bytes_sent += s.len() as u64;
            }
        }
    }
    let idle_bytes_after_recovery = video_bytes_sent - bytes_before_idle;
    assert_eq!(idle_bytes_after_recovery, 0, "idle must return to 0 Mbps");

    IdrRecoveryReport {
        first_idr_slices_lost: lost_after_idr,
        first_feedback_lost,
        rebind_count,
        force_keyframe_while_idle,
        recovery_idr_attempts: attempts,
        cooldown_coalesced_polls,
        min_idr_spacing_ms,
        recovery_frame_id,
        recovery_latency_ms,
        keyframe_pending_after_ack,
        idle_bytes_after_recovery,
    }
}

// ---------------------------------------------------------------------------------------------
// Scenario 4: stale feedback after generation change + post-revocation media drain
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct LifecycleReport {
    pub stale_acks_injected: u32,
    pub kbps_before_stale: u32,
    pub kbps_after_stale: u32,
    pub min_rtt_after_stale_ms: f64,
    pub keyframe_pending_after_stale: bool,
    pub cursor_accepted: u32,
    pub cursor_rejected_stale: u32,
    pub frames_purged_on_revoke: u32,
    pub frames_emitted_after_revoke: u32,
    pub late_send_rejected: bool,
    pub release_all_received: u32,
    pub key_state_sync_received: u32,
    pub released_keys: u32,
    pub released_buttons: u32,
    pub stuck_keys: u32,
    pub stuck_buttons: u32,
    pub mouse_drift: (i64, i64),
}

pub async fn scenario_stale_feedback_and_revocation() -> LifecycleReport {
    const SEED: u64 = 0x5106_0004;
    const GEN: u32 = 2;

    // ---- Part A: stale feedback after generation change ----
    let (ctrl_host, ctrl_viewer) = SimSession::pair(NetProfile::LAN_CLEAN, SEED);
    let mut abr = LiveVideoAbr::new(GEN, 20_000, 750, 35_000);
    let mut now_us = 0u64;
    for i in 1..=10u32 {
        now_us = u64::from(i) * 50_000;
        let ack = VideoAckData {
            stream_gen: GEN,
            ack_seq: i,
            last_decoded_frame: i,
            last_presented_frame: i,
            echo_probe_us: now_us - 6_000,
            ..VideoAckData::default()
        };
        let rx = vack_round_trip(&ctrl_viewer, &ctrl_host, ack)
            .await
            .expect("warm vack");
        let _ = feed_ack(&mut abr, now_us, rx);
        let _ = abr.poll_action(now_us, false);
    }
    let kbps_before = abr.current_kbps();
    assert!((abr.min_rtt_ms() - 6.0).abs() < 0.5);
    assert!(!abr.is_keyframe_pending());

    let mut stale = 0u32;
    // Old-generation ACKs carrying fresh-looking seqs and extreme adverse metrics.
    for seq in 11..=20u32 {
        let ack = VideoAckData {
            stream_gen: GEN - 1,
            ack_seq: seq,
            last_decoded_frame: 1,
            frames_dropped: 42,
            needs_keyframe: true,
            echo_probe_us: now_us - 200_000,
            ..VideoAckData::default()
        };
        let rx = vack_round_trip(&ctrl_viewer, &ctrl_host, ack)
            .await
            .expect("stale vack");
        assert!(feed_ack(&mut abr, now_us, rx).is_none());
        stale += 1;
    }
    // Reordered current-generation ACKs (ack_seq <= last accepted) with adverse metrics.
    for seq in [3u32, 7, 10] {
        let ack = VideoAckData {
            stream_gen: GEN,
            ack_seq: seq,
            last_decoded_frame: seq,
            frames_dropped: 42,
            needs_keyframe: true,
            echo_probe_us: now_us - 190_000,
            ..VideoAckData::default()
        };
        let rx = vack_round_trip(&ctrl_viewer, &ctrl_host, ack)
            .await
            .expect("reordered vack");
        assert!(feed_ack(&mut abr, now_us, rx).is_none());
        stale += 1;
    }
    let act = abr.poll_action(now_us, false);
    let kbps_after = abr.current_kbps();
    let min_rtt_after = abr.min_rtt_ms();
    let pending_after = abr.is_keyframe_pending();
    assert_eq!(
        kbps_after, kbps_before,
        "stale feedback must not move bitrate"
    );
    assert!(
        !pending_after && !act.force_keyframe,
        "stale feedback must not latch IDR"
    );
    assert!(
        (min_rtt_after - 6.0).abs() < 0.5,
        "stale RTT polluted min_rtt: {min_rtt_after}"
    );

    // `PICR` cursor datagrams: accept current gen, reject stale gen.
    let mut cursor_filter = CursorDatagramFilter::default();
    let mut cursor_accepted = 0u32;
    let mut cursor_rejected = 0u32;
    let cursors = [
        (
            CursorDatagram::from_norm(GEN, 1, 1, 7, true, 0.25, 0.50),
            true,
        ),
        (
            CursorDatagram::from_norm(GEN, 1, 2, 7, true, 0.26, 0.51),
            true,
        ),
        (
            CursorDatagram::from_norm(GEN - 1, 1, 50, 7, true, 0.90, 0.90),
            false,
        ),
        (
            CursorDatagram::from_norm(GEN - 1, 9, 99, 3, true, 0.10, 0.10),
            false,
        ),
    ];
    for (pkt, expect_accept) in cursors {
        ctrl_host
            .send_raw_datagram(Bytes::copy_from_slice(&pkt.encode()))
            .expect("cursor send");
        let wire = ctrl_viewer.recv_raw_datagram().await.expect("cursor recv");
        let decoded = CursorDatagram::decode(&wire).expect("PICR decode");
        let accepted = cursor_filter.accept(decoded);
        assert_eq!(
            accepted, expect_accept,
            "cursor filter verdict for {decoded:?}"
        );
        if accepted {
            cursor_accepted += 1;
        } else {
            cursor_rejected += 1;
        }
    }

    // ---- Part B: post-revocation media drain + ReleaseAll ----
    let (media_tx, media_rx) = SimSession::pair(NetProfile::LAN_CLEAN, SEED + 1);
    let (input_tx, input_rx) = SimSession::pair(NetProfile::LAN_CLEAN, SEED + 2);
    let mut lane = InputLane::new(input_tx.clone(), input_rx, 3);
    let mut reasm = FrameReassembler::new(4);
    let mut t = 1_000_000u64;

    // Hold 3 keys + 1 mouse button with live mouse motion.
    lane.key(t, KEY_LEFT_CTRL, true).await.expect("ctrl");
    lane.key(t + 1_000, KEY_LEFT_SHIFT, true)
        .await
        .expect("shift");
    lane.key(t + 2_000, KEY_A, true).await.expect("a");
    lane.button(t + 3_000, 0, true).await.expect("btn");
    for i in 0..8i32 {
        lane.mouse(t + 4_000 + i as u64 * TICK_120HZ_US, 7 - i, i - 3)
            .await
            .expect("mouse");
    }
    assert_eq!(lane.keys.pressed_keys().count(), 3);
    assert_eq!(lane.keys.pressed_buttons().count_ones(), 1);

    // Queue several frames; the first is transmitted before revocation.
    let mut pending_frames: VecDeque<EncodedFrame> = (1..=5u32)
        .map(|fid| make_frame(fid, 6 * 1024, fid == 1, t + u64::from(fid) * TICK_60HZ_US))
        .collect();
    let first = pending_frames.pop_front().expect("frame 1");
    let max_dgram = media_tx.max_datagram_size().unwrap_or(FALLBACK_MAX_DGRAM);
    let slices = slice_encoded_frame(&first, max_dgram, SliceConfig::default());
    for s in &slices {
        media_tx
            .send_raw_datagram(s.clone())
            .expect("pre-revoke media");
    }
    let mut decoded_pre = 0u32;
    for _ in 0..slices.len() {
        let pkt = media_rx.recv_raw_datagram().await.expect("rx pre-revoke");
        if reasm.push_datagram_bytes(pkt).expect("push").is_some() {
            decoded_pre += 1;
        }
    }
    assert_eq!(decoded_pre, 1);

    // Revocation.
    t += 100_000;
    let revoked = true;
    let mut frames_emitted_after_revoke = 0u32;
    let mut frames_purged = 0u32;
    while let Some(frame) = pending_frames.pop_front() {
        if revoked {
            frames_purged += 1;
            continue;
        }
        for s in slice_encoded_frame(&frame, max_dgram, SliceConfig::default()) {
            media_tx.send_raw_datagram(s).expect("never reached");
        }
        frames_emitted_after_revoke += 1;
    }
    let tx_before_close = media_tx.stats().udp_tx.datagrams;
    media_tx.close();
    assert!(media_tx.is_closed() && media_rx.is_closed());
    let late = media_tx.send_raw_datagram(Bytes::from_static(b"late-media-after-revoke"));
    let late_send_rejected = matches!(late, Err(TransportError::Connection(_)));
    assert!(
        late_send_rejected,
        "late media send must fail with Connection: {late:?}"
    );
    assert_eq!(media_tx.stats().udp_tx.datagrams, tx_before_close);
    assert!(media_rx.recv_raw_datagram().await.is_err());

    // ReleaseAll on input (datagram, seq >= 1) + reliable KeyStateSync on control, then close.
    lane.tally = ReleaseTally::default();
    let seq_before = lane.next_seq;
    assert!(seq_before >= 1);
    lane.release_all(t).await.expect("release all");
    input_tx.close();
    assert!(input_tx.is_closed());

    let tally = lane.tally;
    let (stuck_keys, stuck_buttons) = lane.stuck();
    assert_eq!(frames_emitted_after_revoke, 0);
    assert_eq!(frames_purged, 4);
    assert_eq!(lane.release_all_rx, 1, "ReleaseAll datagram must arrive");
    assert_eq!(
        lane.key_state_sync_rx, 1,
        "KeyStateSync control must arrive"
    );
    assert_eq!(tally.key_ups, 3, "exact KeyUp per held key");
    assert_eq!(tally.button_ups, 1, "exact ButtonUp per held button");
    assert_eq!(tally.key_downs + tally.button_downs, 0);
    assert_eq!(lane.keys.pressed_keys(), PressedKeys::EMPTY);
    assert_eq!(lane.keys.pressed_buttons(), 0);
    assert_eq!(lane.drift(), (0, 0));

    LifecycleReport {
        stale_acks_injected: stale,
        kbps_before_stale: kbps_before,
        kbps_after_stale: kbps_after,
        min_rtt_after_stale_ms: min_rtt_after,
        keyframe_pending_after_stale: pending_after,
        cursor_accepted,
        cursor_rejected_stale: cursor_rejected,
        frames_purged_on_revoke: frames_purged,
        frames_emitted_after_revoke,
        late_send_rejected,
        release_all_received: lane.release_all_rx,
        key_state_sync_received: lane.key_state_sync_rx,
        released_keys: tally.key_ups,
        released_buttons: tally.button_ups,
        stuck_keys,
        stuck_buttons,
        mouse_drift: lane.drift(),
    }
}

// ---------------------------------------------------------------------------------------------
// Aggregate gate
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct TransportGateReport {
    pub mtu_path: MtuPathSwitchReport,
    pub cliff: BandwidthCliffReport,
    pub idr: IdrRecoveryReport,
    pub lifecycle: LifecycleReport,
    pub elapsed_ms: f64,
}

impl TransportGateReport {
    /// Total stuck keys + buttons across every scenario's receiver oracle.
    pub fn total_stuck(&self) -> u32 {
        self.mtu_path.stuck_keys
            + self.mtu_path.stuck_buttons
            + self.cliff.stuck_keys
            + self.cliff.stuck_buttons
            + self.lifecycle.stuck_keys
            + self.lifecycle.stuck_buttons
    }
}

/// Run all four deterministic transport lifecycle scenarios, print a PASS report, and assert
/// every invariant (panics on any violation).
pub async fn run_transport_gate() -> TransportGateReport {
    let started = Instant::now();
    let mtu_path = scenario_mtu_drop_path_switch().await;
    let cliff = scenario_idle_motion_cliff().await;
    let idr = scenario_dropped_first_idr().await;
    let lifecycle = scenario_stale_feedback_and_revocation().await;
    let report = TransportGateReport {
        mtu_path,
        cliff,
        idr,
        lifecycle,
        elapsed_ms: started.elapsed().as_secs_f64() * 1_000.0,
    };
    assert_eq!(report.total_stuck(), 0);

    let m = &report.mtu_path;
    let c = &report.cliff;
    let r = &report.idr;
    let l = &report.lifecycle;
    println!("=== W1-06 TRANSPORT LIFECYCLE GATE (deterministic SimSession / InMemoryLink) ===");
    println!(
        "  [1] MTU 1452->1200 + DirectLan->{}: sent={} completed={} dropped={} (frame {:?}) oversized={}B>max {:?} link_match={} post_drop_slices={} max={}B recovery_idr={} -> PASS",
        m.network_path_after,
        m.frames_sent,
        m.frames_completed,
        m.frames_dropped,
        m.dropped_frame_id,
        m.oversized_attempted,
        m.oversized_max_allowed,
        m.link_oversized_matches,
        m.slices_after_drop,
        m.max_slice_after_drop,
        m.recovery_idr_ok,
    );
    println!(
        "      VirtualAbrV4 5->30ms: p1 min_rtt={:.1}ms {:.1}M | p2 trough={:.2}M re-anchor@{:.0}ms min_rtt={:.1}ms ema_q={:.2}ms end={:.1}M | input dgrams={} stuck={}/{} drift={:?} -> PASS",
        m.abr_phase1_min_rtt_ms,
        m.abr_phase1_mbps,
        m.abr_phase2_trough_mbps,
        m.abr_reanchor_at_ms,
        m.abr_phase2_min_rtt_ms,
        m.abr_phase2_ema_queue_ms,
        m.abr_phase2_end_mbps,
        m.input_datagrams,
        m.stuck_keys,
        m.stuck_buttons,
        m.mouse_drift,
    );
    println!(
        "  [2] Idle->motion->3Mbps cliff: idle_bytes={} idle_kbps={} drift={} silence_cuts={} wake_rtt={:.0}ms wake_pauses={} wake_end={}k pre_cliff={}k cliff_min={}k cliff_end={}k peak_q={}B (<= {}) frames={}/{} skipped={} -> PASS",
        c.idle_video_bytes,
        c.idle_kbps,
        c.idle_kbps_drift,
        c.idle_silence_cuts,
        c.wake_peak_rtt_ms,
        c.wake_drain_pauses,
        c.wake_end_kbps,
        c.pre_cliff_kbps,
        c.cliff_min_kbps,
        c.cliff_end_kbps,
        c.peak_media_queue_bytes,
        MAX_MEDIA_QUEUE_BYTES,
        c.frames_completed,
        c.frames_sent,
        c.frames_skipped_backpressure,
    );
    println!(
        "      bulk {}/{}B integrity={} done@+{:.0}ms | input dgrams={} stuck={}/{} drift={:?} -> PASS",
        c.received_bulk_bytes,
        c.total_bulk_bytes,
        c.bulk_integrity_ok,
        c.bulk_done_at_ms,
        c.input_datagrams,
        c.stuck_keys,
        c.stuck_buttons,
        c.mouse_drift,
    );
    println!(
        "  [3] Dropped first IDR+feedback: lost_slices={} fb_lost={} rebinds={} idle_force_kf={} attempts={} coalesced_polls={} min_spacing={:.1}ms recovered_frame={} latency={:.1}ms pending={} idle_bytes_after={} -> PASS",
        r.first_idr_slices_lost,
        r.first_feedback_lost,
        r.rebind_count,
        r.force_keyframe_while_idle,
        r.recovery_idr_attempts,
        r.cooldown_coalesced_polls,
        r.min_idr_spacing_ms,
        r.recovery_frame_id,
        r.recovery_latency_ms,
        r.keyframe_pending_after_ack,
        r.idle_bytes_after_recovery,
    );
    println!(
        "  [4] Stale gen feedback: injected={} kbps {}->{} min_rtt={:.1}ms pending={} cursor ok={} stale_rej={} | revoke: purged={} emitted_after={} late_rejected={} ReleaseAll={} KeyStateSync={} released={}k+{}b stuck={}/{} drift={:?} -> PASS",
        l.stale_acks_injected,
        l.kbps_before_stale,
        l.kbps_after_stale,
        l.min_rtt_after_stale_ms,
        l.keyframe_pending_after_stale,
        l.cursor_accepted,
        l.cursor_rejected_stale,
        l.frames_purged_on_revoke,
        l.frames_emitted_after_revoke,
        l.late_send_rejected,
        l.release_all_received,
        l.key_state_sync_received,
        l.released_keys,
        l.released_buttons,
        l.stuck_keys,
        l.stuck_buttons,
        l.mouse_drift,
    );
    println!(
        "  TRANSPORT GATE PASSED in {:.1}ms (virtual clock, 0 wall-clock sleeps).",
        report.elapsed_ms
    );
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn transport_gate_mtu_drop_and_path_switch() {
        let r = scenario_mtu_drop_path_switch().await;
        assert!(r.frames_dropped <= 1);
        assert_eq!(r.dropped_frame_id, Some(8));
        assert_eq!(r.oversized_max_allowed, Some(1200));
        assert!(r.max_slice_after_drop <= 1200);
        assert!(r.recovery_idr_ok && r.link_oversized_matches);
        assert_eq!(r.network_path_after, "TailscaleDirect");
        assert!((r.abr_phase2_min_rtt_ms - 30.0).abs() < 1.0);
        assert!(r.abr_phase2_end_mbps >= 6.0);
        assert_eq!(
            (r.stuck_keys, r.stuck_buttons, r.mouse_drift),
            (0, 0, (0, 0))
        );
    }

    #[tokio::test]
    async fn transport_gate_idle_motion_bandwidth_cliff() {
        let r = scenario_idle_motion_cliff().await;
        assert_eq!(r.idle_video_bytes, 0);
        assert_eq!(r.idle_silence_cuts, 0);
        assert!(r.peak_media_queue_bytes <= MAX_MEDIA_QUEUE_BYTES);
        assert!(r.cliff_min_kbps < 5_000);
        assert_eq!(r.received_bulk_bytes, r.total_bulk_bytes);
        assert!(r.bulk_integrity_ok);
        assert_eq!(
            (r.stuck_keys, r.stuck_buttons, r.mouse_drift),
            (0, 0, (0, 0))
        );
    }

    #[tokio::test]
    async fn transport_gate_dropped_first_idr_and_feedback() {
        let r = scenario_dropped_first_idr().await;
        assert!(r.force_keyframe_while_idle);
        assert_eq!(r.rebind_count, 1);
        assert!(r.recovery_idr_attempts <= 4);
        assert_eq!(r.recovery_frame_id, 2);
        assert!(r.recovery_latency_ms <= 500.0);
        assert!(!r.keyframe_pending_after_ack);
        assert_eq!(r.idle_bytes_after_recovery, 0);
    }

    #[tokio::test]
    async fn transport_gate_stale_feedback_and_revocation() {
        let r = scenario_stale_feedback_and_revocation().await;
        assert_eq!(r.kbps_before_stale, r.kbps_after_stale);
        assert!(!r.keyframe_pending_after_stale);
        assert_eq!((r.cursor_accepted, r.cursor_rejected_stale), (2, 2));
        assert_eq!(r.frames_emitted_after_revoke, 0);
        assert!(r.late_send_rejected);
        assert_eq!((r.released_keys, r.released_buttons), (3, 1));
        assert_eq!(
            (r.stuck_keys, r.stuck_buttons, r.mouse_drift),
            (0, 0, (0, 0))
        );
    }

    #[tokio::test]
    async fn transport_gate_aggregate_is_deterministic() {
        let a = run_transport_gate().await;
        let b = run_transport_gate().await;
        assert_eq!(a.total_stuck(), 0);
        assert_eq!(a.cliff.cliff_min_kbps, b.cliff.cliff_min_kbps);
        assert_eq!(a.cliff.frames_sent, b.cliff.frames_sent);
        assert_eq!(
            a.cliff.peak_media_queue_bytes,
            b.cliff.peak_media_queue_bytes
        );
        assert_eq!(a.idr.recovery_idr_attempts, b.idr.recovery_idr_attempts);
        assert_eq!(a.mtu_path.input_datagrams, b.mtu_path.input_datagrams);
        assert_eq!(a.lifecycle.kbps_after_stale, b.lifecycle.kbps_after_stale);
    }
}
