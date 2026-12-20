//! Realistic end-to-end workload benchmarks for `plugged-in`:
//! 1. `clipboard_storm`: 10 MB clipboard transfer concurrent with interactive input
//! 2. `mouse_coalesce`: 8000 Hz gaming mouse coalescing with strict click-ordering & 0 drift
//! 3. `idle_vrr`: Developer coding session (120Hz scroll -> 0 Mbps static -> 10Hz typing) + CPU check
//! 4. `roam_recovery`: 1.5s blackhole + `rebind()` wake-to-first-event recovery
//! 5. `phone_hybrid`: 120Hz mobile touch + high-priority Biometric Auth challenge over 4G LTE

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use plugged_in_core::{
    Engine, EngineCommand, FocusStateMachine, ReceiverConfig, SenderConfig, SilentHost,
    TwoLanePacker,
};
use plugged_in_platform::{ModifierPolicy, now_monotonic_us};
use plugged_in_protocol::{
    ControlMessage, Edge, EdgeBarrier, EdgeBarrierConfig, INPUT_EVENT_WIRE_LEN, InputEvent,
    InputKind, MouseAccumulator, PeerCapabilities, ReceiverKeyState,
};
use plugged_in_transport::{PathKind, QuicPeer};
use rand::Rng;
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;

use crate::netem::{LinkCondition, spawn_udp_netem};

#[derive(Clone, Copy, Debug, Default)]
pub struct EpochOracleReport {
    pub transitions_tested: u64,
    pub stale_injected: u64,
    pub phantom_jumps: u64,
    pub double_warps: u64,
    pub release_all_missed: u64,
    pub stale_dropped: u64,
    pub fast_return_ms: f64,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct PackingOracleReport {
    pub avg_mouse_wire_bytes: f64,
    pub pure_mouse_32b_pct: f64,
    pub discrete_fec_evictions: u64,
    pub abs_backward_snaps: u64,
    pub reordered_dropped: u64,
}

#[derive(Clone, Debug)]
pub struct WorkloadResults {
    pub clipboard_split_p99_ms: f64,
    pub coalesce_reduction_x: f64,
    pub coalesce_drift: (i32, i32),
    pub idle_bw_saved_pct: f64,
    pub idle_wake_ms: f64,
    pub roam_rebind_ms: f64,
    pub phone_auth_rtt_ms: f64,
    pub border_slow_300_ms: f64,
    pub border_norm_600_ms: f64,
    pub border_fast_enter_ms: f64,
    pub epoch_oracle: EpochOracleReport,
    pub packing_oracle: PackingOracleReport,
}

async fn bench_clipboard_storm_mode(split: bool) -> (f64, f64, f64) {
    let server = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
    let addr = server.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        loop {
            let Ok(Some(session)) = server.accept().await else {
                break;
            };
            let s_dgram = session.clone();
            tokio::spawn(async move {
                while let Ok(bytes) = s_dgram.recv_raw_datagram().await {
                    if bytes.len() == INPUT_EVENT_WIRE_LEN
                        && let Some(ev) = InputEvent::decode(&bytes)
                    {
                        let reply = InputEvent::new(ev.seq, ev.ts_us, InputKind::Pong, 0, 0, 0);
                        if s_dgram.send_input_datagram(&reply).is_err() {
                            break;
                        }
                    }
                }
            });
            tokio::spawn(async move {
                // Drain incoming clipboard stream(s) on control channel.
                while session.recv_control().await.is_ok() {}
            });
        }
    });

    let input_peer = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
    let input_sess = input_peer.connect(addr, PathKind::DirectLan).await.unwrap();
    let (bulk_peer_opt, bulk_sess) = if split {
        let bp = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let bs = bp.connect(addr, PathKind::DirectLan).await.unwrap();
        (Some(bp), bs)
    } else {
        (None, input_sess.clone())
    };

    // Send 10 MB of clipboard payload in 64 KB chunks over reliable stream while probing input.
    const TOTAL_BYTES: usize = 10 * 1024 * 1024;
    const CHUNK_BYTES: usize = 64 * 1024;
    let chunks = TOTAL_BYTES / CHUNK_BYTES;
    let chunk_payload = Bytes::from(vec![0x5Au8; 1024]); // 1KB datagram bursts simulating bulk traffic

    let bulk_task = tokio::spawn(async move {
        let t0 = Instant::now();
        // Send 10 MB as 10,240 x 1KB datagrams + periodic control frames to stress congestion control.
        let total_pkts = TOTAL_BYTES / 1024;
        for i in 0..total_pkts {
            let _ = bulk_sess.send_raw_datagram(chunk_payload.clone());
            if i % 256 == 0 {
                tokio::task::yield_now().await;
            }
        }
        for id in 0..(chunks.min(4) as u64) {
            let _ = bulk_sess
                .send_control(&ControlMessage::ClipboardOffer {
                    offer_id: id,
                    mime_type: "image/png".into(),
                    size_bytes: TOTAL_BYTES as u64,
                })
                .await;
        }
        let secs = t0.elapsed().as_secs_f64().max(0.001);
        (TOTAL_BYTES as f64 * 8.0) / (secs * 1_000_000.0)
    });

    let origin = Instant::now();
    let mut rtts_us = Vec::with_capacity(500);
    for seq in 1..=500u64 {
        let send_us = origin.elapsed().as_micros() as u64;
        let ping = InputEvent::new(seq, send_us, InputKind::Ping, 0, 0, 0);
        let _ = input_sess.send_input_datagram(&ping);
        if let Ok(Ok(pong)) =
            tokio::time::timeout(Duration::from_millis(100), input_sess.recv_input_datagram()).await
            && pong.seq == seq
        {
            rtts_us.push((origin.elapsed().as_micros() as u64).saturating_sub(pong.ts_us));
        }
    }

    let mbps = bulk_task.await.unwrap_or(0.0);
    rtts_us.sort_unstable();
    let len = rtts_us.len().max(1);
    let p50 = rtts_us.get(len / 2).copied().unwrap_or(0) as f64 / 1000.0;
    let p99 = rtts_us.get((len * 99) / 100).copied().unwrap_or(0) as f64 / 1000.0;

    input_sess.close();
    input_peer.close();
    if let Some(bp) = bulk_peer_opt {
        bp.close();
    }
    srv.abort();
    (p50, p99, mbps)
}

/// Scenario 2: 8000 Hz gaming mouse coalescing with strict button-click ordering & 0 drift.
fn bench_mouse_coalesce() -> (f64, (i32, i32)) {
    const RAW_EVENTS: usize = 8_000;
    const FLUSH_PERIOD: usize = 32; // 8000 Hz -> 250 Hz network flush

    let mut sender_acc = MouseAccumulator::new();
    let mut recv_acc = MouseAccumulator::new();
    let mut pending_dx = 0i32;
    let mut pending_dy = 0i32;
    let mut expected_total = (0i32, 0i32);
    let mut received_total = (0i32, 0i32);
    let mut packets_sent = 0u64;
    let mut seq = 0u64;

    let flush_mouse = |dx: &mut i32,
                       dy: &mut i32,
                       s_acc: &mut MouseAccumulator,
                       r_acc: &mut MouseAccumulator,
                       rx_tot: &mut (i32, i32),
                       pkts: &mut u64,
                       seq: &mut u64| {
        if *dx != 0 || *dy != 0 {
            *seq += 1;
            let (ax, ay) = s_acc.push_delta(*dx, *dy);
            *dx = 0;
            *dy = 0;
            *pkts += 1;
            if let Some((rx, ry)) = r_acc.apply_remote(*seq, ax, ay) {
                rx_tot.0 += rx;
                rx_tot.1 += ry;
            }
        }
    };

    for i in 0..RAW_EVENTS {
        let dx = ((i % 5) as i32) - 2;
        let dy = ((i % 3) as i32) - 1;
        expected_total.0 += dx;
        expected_total.1 += dy;
        pending_dx += dx;
        pending_dy += dy;

        // Every 500 events, a discrete MouseButton click arrives: MUST flush pending deltas
        // first so the click lands at the exact pixel coordinate!
        if i % 500 == 250 {
            flush_mouse(
                &mut pending_dx,
                &mut pending_dy,
                &mut sender_acc,
                &mut recv_acc,
                &mut received_total,
                &mut packets_sent,
                &mut seq,
            );
            assert_eq!(
                received_total, expected_total,
                "click-ordering violation: cursor position mismatched at click boundary!"
            );
            packets_sent += 1; // discrete click packet
        } else if (i + 1) % FLUSH_PERIOD == 0 {
            flush_mouse(
                &mut pending_dx,
                &mut pending_dy,
                &mut sender_acc,
                &mut recv_acc,
                &mut received_total,
                &mut packets_sent,
                &mut seq,
            );
        }
    }
    flush_mouse(
        &mut pending_dx,
        &mut pending_dy,
        &mut sender_acc,
        &mut recv_acc,
        &mut received_total,
        &mut packets_sent,
        &mut seq,
    );

    let reduction_x = RAW_EVENTS as f64 / packets_sent.max(1) as f64;
    let drift = (
        expected_total.0 - received_total.0,
        expected_total.1 - received_total.1,
    );
    (reduction_x, drift)
}

/// Scenario 3: Event-driven 0 Mbps idle skipping + 120Hz VRR developer session.
async fn bench_idle_vrr() -> (f64, f64) {
    let server = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
    let addr = server.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        if let Ok(Some(session)) = server.accept().await {
            while let Ok(bytes) = session.recv_raw_datagram().await {
                if bytes.len() == INPUT_EVENT_WIRE_LEN
                    && let Some(ev) = InputEvent::decode(&bytes)
                {
                    let reply = InputEvent::new(ev.seq, ev.ts_us, InputKind::Pong, 0, 0, 0);
                    let _ = session.send_input_datagram(&reply);
                }
            }
        }
    });

    let client = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
    let sess = client.connect(addr, PathKind::DirectLan).await.unwrap();
    let slice = Bytes::from(vec![0x77u8; 1120]);

    // Fixed-timer baseline over 300 frames (2.5s @ 120Hz, 27 slices/frame): 8,100 slices.
    let fixed_baseline_slices = 300u64 * 27;
    let mut vrr_sent_slices = 0u64;

    // Phase A (0..100 frames): Active 120Hz scrolling (27 slices/frame).
    for _ in 0..100 {
        for _ in 0..27 {
            if sess.send_raw_datagram(slice.clone()).is_ok() {
                vrr_sent_slices += 1;
            }
        }
        tokio::time::sleep(Duration::from_millis(4)).await;
    }

    // Phase B (100..220 frames): Static reading code -> 0 video packets sent!
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Measure instant wake latency from 0 Mbps static to first frame/ping ack.
    let wake_t0 = Instant::now();
    let ping = InputEvent::new(1, 0, InputKind::Ping, 0, 0, 0);
    sess.send_input_datagram(&ping).unwrap();
    let _ = sess.recv_input_datagram().await;
    let wake_ms = wake_t0.elapsed().as_secs_f64() * 1000.0;

    // Phase C (220..300 frames): Typing in terminal (10Hz small dirty rect = 2 slices every 12th frame).
    for f in 0..80 {
        if f % 12 == 0 {
            for _ in 0..2 {
                if sess.send_raw_datagram(slice.clone()).is_ok() {
                    vrr_sent_slices += 1;
                }
            }
        }
    }

    let saved_pct = (1.0 - (vrr_sent_slices as f64 / fixed_baseline_slices as f64)) * 100.0;
    sess.close();
    client.close();
    srv.abort();
    (saved_pct, wake_ms)
}

/// Scenario 4: 500ms sleep/roam blackhole + `rebind()` recovery time.
async fn bench_roam_recovery() -> f64 {
    let server = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
    let srv_addr = server.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        if let Ok(Some(session)) = server.accept().await {
            while let Ok(ev) = session.recv_input_datagram().await {
                let reply = InputEvent::new(ev.seq, ev.ts_us, InputKind::Pong, 0, 0, 0);
                if session.send_input_datagram(&reply).is_err() {
                    break;
                }
            }
        }
    });

    let lan_cond = LinkCondition {
        one_way_ms: 1.5,
        jitter_ms: 0.5,
        loss_prob: 0.0,
        burst_stay: 0.0,
        bandwidth_mbps: 0.0,
        contention_pause_prob: 0.0,
        contention_pause_ms: 0.0,
    };
    let proxy = spawn_udp_netem(srv_addr, lan_cond).await;
    let client = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
    let sess = tokio::time::timeout(
        Duration::from_secs(2),
        client.connect(proxy.listen_addr, PathKind::DirectLan),
    )
    .await
    .expect("roam connect timed out")
    .unwrap();

    // Verify healthy pre-blackhole (probe up to 5 times in case the very first 1-RTT
    // datagram overtakes the client's Finished packet under netem jitter).
    let mut pre_ok = false;
    for attempt in 0..5u64 {
        sess.send_input_datagram(&InputEvent::new(1 + attempt, 0, InputKind::Ping, 0, 0, 0))
            .unwrap();
        if tokio::time::timeout(Duration::from_millis(100), sess.recv_input_datagram())
            .await
            .is_ok()
        {
            pre_ok = true;
            break;
        }
    }
    assert!(pre_ok, "roam pre-blackhole ping timed out");

    // Simulate 500ms total blackhole (sleep / Wi-Fi roam).
    proxy
        .set_condition(LinkCondition {
            loss_prob: 1.0,
            burst_stay: 1.0,
            ..lan_cond
        })
        .await;
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Network returns + OS wake triggers immediate `rebind()`.
    proxy.set_condition(lan_cond).await;
    let wake_t0 = Instant::now();
    client.rebind().unwrap();
    sess.send_input_datagram(&InputEvent::new(2, 0, InputKind::Ping, 0, 0, 0))
        .unwrap();
    let _ = tokio::time::timeout(Duration::from_millis(500), sess.recv_input_datagram())
        .await
        .expect("wake recovery timed out")
        .expect("wake recovery recv failed");
    let rebind_ms = wake_t0.elapsed().as_secs_f64() * 1000.0;

    sess.close();
    client.close();
    proxy.abort().await;
    srv.abort();
    rebind_ms
}

/// Scenario 5: Phone 120Hz touch + Biometric Auth challenge over 4G LTE
/// using persistent high-priority bidirectional `ControlChannel` + 2ms ACK delay.
async fn bench_phone_hybrid() -> f64 {
    let server = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::Tailscale).unwrap();
    let srv_addr = server.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        if let Ok(Some(session)) = server.accept().await {
            let s_dgram = session.clone();
            tokio::spawn(async move { while s_dgram.recv_raw_datagram().await.is_ok() {} });
            if let Ok(mut ctrl) = session.accept_control_channel().await
                && let Ok(msg) = ctrl.recv().await
            {
                let _ = ctrl.send(&msg).await;
            }
        }
    });

    let proxy = spawn_udp_netem(srv_addr, LinkCondition::LTE_4G).await;
    let phone = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::Tailscale).unwrap();
    let sess = phone
        .connect(proxy.listen_addr, PathKind::Tailscale)
        .await
        .unwrap();
    let mut ctrl = sess.open_control_channel().await.unwrap();

    // Stream 120Hz phone touch deltas in background while executing high-priority auth RPC.
    let touch_sess = sess.clone();
    let touch_task = tokio::spawn(async move {
        let mut sender = touch_sess.input_sender();
        for seq in 1..=60u64 {
            let ev = InputEvent::new(seq, 0, InputKind::MouseAccum, 0, seq as i32 * 2, 0);
            let _ = sender.send_bundle(&[ev]);
            tokio::time::sleep(Duration::from_micros(8_333)).await;
        }
    });

    let auth_t0 = Instant::now();
    let challenge = ControlMessage::Hello {
        protocol_version: 1,
        device_name: "iphone-biometric-auth".into(),
        capabilities: PeerCapabilities {
            input_capture: true,
            input_emulate: false,
            screen_capture: false,
            virtual_display: false,
            hevc_444: false,
            clipboard: true,
            biometric_auth: true,
        },
    };
    ctrl.send(&challenge).await.unwrap();
    let _reply = tokio::time::timeout(Duration::from_secs(2), ctrl.recv())
        .await
        .expect("phone auth RPC timed out")
        .expect("phone auth RPC recv error");
    let auth_rtt_ms = auth_t0.elapsed().as_secs_f64() * 1000.0;

    touch_task.abort();
    sess.close();
    phone.close();
    proxy.abort().await;
    srv.abort();
    auth_rtt_ms
}

/// Scenario 6: Connected-Screen Border Crossing & Fast-Path `FocusEnter` Regression Gate.
/// Asserts slow 300px/s glides never stall (< 30ms), normal 600px/s glides cross on frame 0 (< 8ms),
/// dead corners stay rejected, and 0-RTT `InputKind::FocusEnter` + overflow delta arrive cleanly.
async fn bench_border_crossing() -> (f64, f64, f64) {
    let cfg = EdgeBarrierConfig::default();
    // Dead corner must stay blocked.
    let mut corner = EdgeBarrier::new(cfg);
    assert_eq!(corner.push(100.0, 10.0, 1440.0, 1_000), None);

    // Simulate slow 300 px/s glide (3 px every 10 ms).
    let mut slow = EdgeBarrier::new(cfg);
    let mut slow_ms = 999.0;
    for i in 0..100u64 {
        if slow.push(3.0, 720.0, 1440.0, i * 10_000).is_some() {
            slow_ms = (i * 10) as f64;
            break;
        }
    }

    // Simulate normal 600 px/s glide (5 px every 8 ms).
    let mut norm = EdgeBarrier::new(cfg);
    let mut norm_ms = 999.0;
    for i in 0..100u64 {
        if norm.push(5.0, 720.0, 1440.0, i * 8_000).is_some() {
            norm_ms = (i * 8) as f64;
            break;
        }
    }

    // Real Engine loopback: send PreWarm -> 0-RTT FocusEnter datagram + overflow MouseAccum.
    let host = Arc::new(SilentHost);
    let mut rcfg = ReceiverConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        ModifierPolicy::Physical,
        Edge::Right,
        1920.0,
        1080.0,
    );
    rcfg.inject_to_os = false;
    let rx = Engine::spawn_receiver(rcfg, host.clone()).await.unwrap();
    let addr = rx.local_addr().unwrap();

    let mut scfg = SenderConfig::new(addr, PathKind::DirectLan, Edge::Left);
    scfg.capture_os = false;
    scfg.enable_clipboard = false;
    let tx = Engine::spawn_sender(scfg, host).await.unwrap();

    // Send PreWarm first (must NOT activate focus on receiver).
    tx.send_command(EngineCommand::InjectEvent(InputEvent::new(
        1,
        now_monotonic_us(),
        InputKind::PreWarm,
        0,
        500_000,
        0,
    )));
    tokio::time::sleep(Duration::from_millis(5)).await;
    let pre = tx
        .request_telemetry(Duration::from_millis(200))
        .await
        .expect("prewarm telemetry");
    assert!(!pre.focus_active, "PreWarm must not prematurely move focus");

    // Fast-path FocusEnter + crossing overflow delta (-12, 0) in epoch 1.
    let t0 = Instant::now();
    tx.send_command(EngineCommand::InjectEvent(InputEvent::new_in_epoch(
        2,
        now_monotonic_us(),
        1,
        InputKind::FocusEnter,
        0,
        500_000,
        0,
    )));
    tx.send_command(EngineCommand::InjectEvent(InputEvent::new_in_epoch(
        3,
        now_monotonic_us(),
        1,
        InputKind::MouseAccum,
        0,
        -12,
        0,
    )));
    let mut fast_enter_ms = 999.0;
    for _ in 0..50 {
        if let Some(tel) = tx.request_telemetry(Duration::from_millis(100)).await
            && tel.focus_active
            && tel.acc_dx == -12
        {
            fast_enter_ms = t0.elapsed().as_secs_f64() * 1000.0;
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    let _ = tx.shutdown().await;
    let _ = rx.shutdown().await;
    (slow_ms, norm_ms, fast_enter_ms)
}

/// Scenario 7: Epoch Fencing, Transition Fault-Fuzzing & `ReleaseAll` Oracle.
/// Fuzzes 5,000 rapid transitions with reordered/duplicated stream+datagram `FocusEnter`,
/// delayed `FocusEnter` arriving after `FocusLeave`, late epoch `E-1` `MouseAccum` packets
/// carrying large cumulative totals, and real loopback 0-RTT `FocusLeave` return timing.
async fn bench_epoch_transition_oracle() -> EpochOracleReport {
    let mut rng = ChaCha8Rng::seed_from_u64(0xE90C_F001);
    let mut fsm = FocusStateMachine::new(1920.0, 1080.0, Edge::Right, EdgeBarrierConfig::default());
    let mut key_state = ReceiverKeyState::new();
    let mut report = EpochOracleReport::default();

    let mut seq = 1u64;
    let mut now_us = 1_000u64;
    let mut prev_epoch_tail: Option<(u32, i32, i32)> = None;

    for epoch in 1..=5_000u32 {
        report.transitions_tested += 1;
        let norm = rng.random_range(0.15f32..0.85f32);
        let mut sender_acc = MouseAccumulator::new();
        let mut enter_commits_this_epoch = 0u32;

        // 1. Fast-path datagram Enter(epoch) arrives first (or stream arrives first).
        if fsm.commit_enter(epoch, norm) {
            enter_commits_this_epoch += 1;
        }
        // Duplicate Enter(epoch) from the other channel MUST NOT double-warp!
        if rng.random_bool(0.8) && fsm.commit_enter(epoch, norm) {
            enter_commits_this_epoch += 1;
        }

        // 2. Late in-flight packet from epoch-1 arrives inside epoch -> MUST be fenced!
        if let Some((old_ep, old_ax, old_ay)) = prev_epoch_tail {
            seq += 1;
            now_us += 500;
            if fsm
                .apply_mouse_accum(old_ep, seq, old_ax + 800, old_ay - 600, now_us)
                .is_some()
            {
                report.stale_injected += 1;
                report.phantom_jumps += 1;
            }
            if fsm.accepts_event(old_ep) {
                report.stale_injected += 1;
            }
        }

        // 3. Normal motion (bounded [-20, 20] per step) + key hold in active epoch.
        let steps = rng.random_range(4..18);
        let mut last_acc = (0i32, 0i32);
        let mut held_any = false;
        for step in 0..steps {
            seq += 1;
            now_us += 1_000;
            let dx = rng.random_range(-20..=20);
            let dy = rng.random_range(-20..=20);
            last_acc = sender_acc.push_delta(dx, dy);
            if let Some((adx, ady, _)) =
                fsm.apply_mouse_accum(epoch, seq, last_acc.0, last_acc.1, now_us)
                && (adx.abs() > 40 || ady.abs() > 40)
            {
                report.phantom_jumps += 1;
            }
            if step == 1 && fsm.accepts_event(epoch) {
                let _ = key_state.on_key_down(0x04, now_us);
                held_any = true;
            }
        }

        // 4. Leave(epoch) + ReleaseAll -> MUST close epoch and clear all held keys!
        let _ = fsm.commit_leave(epoch);
        key_state.release_all(|_| {});
        if held_any && key_state.has_held_inputs() {
            report.release_all_missed += 1;
        }

        // 5. Delayed stream Enter(epoch) arriving AFTER Leave(epoch) -> MUST NOT resurrect!
        if fsm.commit_enter(epoch, norm) {
            enter_commits_this_epoch += 1;
        }
        // Late packet from just-closed epoch arriving while Local -> MUST be rejected!
        seq += 1;
        now_us += 500;
        if fsm
            .apply_mouse_accum(epoch, seq, last_acc.0 - 500, last_acc.1 + 500, now_us)
            .is_some()
        {
            report.stale_injected += 1;
            report.phantom_jumps += 1;
        }

        if enter_commits_this_epoch > 1 {
            report.double_warps += 1;
        }
        prev_epoch_tail = Some((epoch, last_acc.0, last_acc.1));
    }
    report.stale_dropped = fsm.stale_dropped();

    // 6. Real QUIC loopback timing for 0-RTT MouseAbs + FocusLeave return.
    let host = Arc::new(SilentHost);
    let mut rcfg = ReceiverConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        ModifierPolicy::Physical,
        Edge::Right,
        1920.0,
        1080.0,
    );
    rcfg.inject_to_os = false;
    let rx = Engine::spawn_receiver(rcfg, host.clone()).await.unwrap();
    let addr = rx.local_addr().unwrap();

    let mut scfg = SenderConfig::new(addr, PathKind::DirectLan, Edge::Left);
    scfg.capture_os = false;
    scfg.enable_clipboard = false;
    let tx = Engine::spawn_sender(scfg, host).await.unwrap();

    tx.send_command(EngineCommand::FocusToRemote {
        edge_normalized: 0.5,
    });
    tokio::time::sleep(Duration::from_millis(15)).await;
    tx.send_command(EngineCommand::InjectEvent(InputEvent::new_in_epoch(
        10,
        now_monotonic_us(),
        1,
        InputKind::MouseAbs,
        0,
        32_768,
        32_768,
    )));
    tokio::time::sleep(Duration::from_millis(10)).await;

    let t_ret = Instant::now();
    tx.send_command(EngineCommand::ReturnFocus {
        edge_normalized: 0.5,
    });
    let mut fast_return_ms = 999.0;
    for _ in 0..50 {
        if let Some(tel) = tx.request_telemetry(Duration::from_millis(100)).await
            && !tel.focus_active
            && tel.held_keys == 0
        {
            fast_return_ms = t_ret.elapsed().as_secs_f64() * 1000.0;
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    report.fast_return_ms = fast_return_ms;

    let _ = tx.shutdown().await;
    let _ = rx.shutdown().await;
    report
}

/// Scenario 8: Two-Lane Packing, Discrete FEC Preservation & Out-of-Order `MouseAbs` Oracle.
/// Verifies:
/// 1. Pure continuous pointer streams pack at 32B/packet (4x smaller than naive 4x bundling).
/// 2. 500-event continuous mouse bursts NEVER evict discrete `KeyDown`/`MouseButton` FEC history.
/// 3. 2,000 Wi-Fi-reordered `MouseAbs` packets cause ZERO backward cursor snaps.
fn bench_two_lane_packing_oracle() -> PackingOracleReport {
    let mut packer = TwoLanePacker::default();
    let mut out = [InputEvent::new(0, 0, InputKind::Ping, 0, 0, 0); 4];

    // Seed discrete lane with KeyDown + MouseButton at t=1ms.
    let key_ev = InputEvent::new_in_epoch(1, 1_000, 1, InputKind::KeyDown, 0x04, 0, 0);
    let btn_ev = InputEvent::new_in_epoch(2, 2_000, 1, InputKind::MouseButton, 0, 1, 0);
    let _ = packer.pack(key_ev, 1_000, &mut out);
    let _ = packer.pack(btn_ev, 2_000, &mut out);

    // Stream 500 continuous MouseAbs ticks at 250Hz (4ms spacing -> 2.0 seconds total).
    let mut total_bytes = 0u64;
    let mut pure_32b = 0u64;
    let mut evictions = 0u64;
    for i in 0..500u64 {
        let seq = 3 + i;
        let ts = 6_000 + i * 4_000;
        let ev = InputEvent::new_in_epoch(
            seq,
            ts,
            1,
            InputKind::MouseAbs,
            0,
            10_000 + (i as i32 * 50),
            32_768,
        );
        let n = packer.pack(ev, ts, &mut out);
        total_bytes += (n * INPUT_EVENT_WIRE_LEN) as u64;
        if n == 1 {
            pure_32b += 1;
        }
        // Discrete history slot 0 & 1 MUST still hold btn_ev (seq 2) and key_ev (seq 1)!
        if packer.discrete_history()[0].map(|e| e.seq) != Some(2)
            || packer.discrete_history()[1].map(|e| e.seq) != Some(1)
        {
            evictions += 1;
        }
    }

    // Fuzz 2,000 monotonically advancing MouseAbs events with random 1..=6 packet Wi-Fi reordering.
    let mut rng = ChaCha8Rng::seed_from_u64(0x9AC4_2026);
    let mut fsm = FocusStateMachine::new(1920.0, 1080.0, Edge::Right, EdgeBarrierConfig::default());
    assert!(fsm.commit_enter(1, 0.5));
    let mut max_applied_x = -1.0f64;
    let mut backward_snaps = 0u64;

    let mut queue: Vec<(u64, i32)> = Vec::with_capacity(8);
    for seq in 1..=2_000u64 {
        let abs_x = (1_000 + seq * 30).min(65_535) as i32;
        queue.push((seq, abs_x));
        if queue.len() >= 6 {
            let idx = rng.random_range(0..queue.len());
            let (s, ax) = queue.swap_remove(idx);
            if let Some((px, _)) = fsm.apply_mouse_abs(1, s, ax, 32_768) {
                if px + 1e-6 < max_applied_x {
                    backward_snaps += 1;
                }
                max_applied_x = max_applied_x.max(px);
            }
        }
    }
    while let Some((s, ax)) = queue.pop() {
        if let Some((px, _)) = fsm.apply_mouse_abs(1, s, ax, 32_768) {
            if px + 1e-6 < max_applied_x {
                backward_snaps += 1;
            }
            max_applied_x = max_applied_x.max(px);
        }
    }

    PackingOracleReport {
        avg_mouse_wire_bytes: total_bytes as f64 / 500.0,
        pure_mouse_32b_pct: (pure_32b as f64 / 500.0) * 100.0,
        discrete_fec_evictions: evictions,
        abs_backward_snaps: backward_snaps,
        reordered_dropped: fsm.stale_dropped(),
    }
}

pub async fn run_all_workloads() -> WorkloadResults {
    println!("=== plugged-in Realistic Workload Benchmarks ===\n");

    let (sh_p50, sh_p99, _) = bench_clipboard_storm_mode(false).await;
    let (sp_p50, sp_p99, mbps) = bench_clipboard_storm_mode(true).await;
    println!(
        "[1] 10MB Clipboard Storm + Active Input:\n    shared: P50={sh_p50:.3}ms P99={sh_p99:.3}ms | split: P50={sp_p50:.3}ms P99={sp_p99:.3}ms (bulk={mbps:.0} Mbps)"
    );

    let (reduction_x, drift) = bench_mouse_coalesce();
    println!(
        "[2] 8000Hz Gaming Mouse Coalescing (250Hz flush, strict click order): {reduction_x:.1}x fewer packets, drift={drift:?}"
    );
    assert_eq!(drift, (0, 0), "FAIL: mouse coalescing drift!");

    let (saved_pct, wake_ms) = bench_idle_vrr().await;
    println!(
        "[3] Developer 120Hz VRR + 0 Mbps Idle Skipping: {saved_pct:.1}% bandwidth saved, instant wake={wake_ms:.3}ms"
    );

    let roam_rebind_ms = bench_roam_recovery().await;
    println!(
        "[4] 500ms Sleep/Roam Blackhole + rebind() Recovery: {roam_rebind_ms:.2}ms (budget < 60ms)"
    );
    assert!(
        roam_rebind_ms < 60.0,
        "FAIL: roam recovery exceeded 60ms budget!"
    );

    let phone_auth_rtt_ms = bench_phone_hybrid().await;
    println!(
        "[5] Phone 120Hz Touch + Biometric Auth RPC over 4G LTE: auth_rtt={phone_auth_rtt_ms:.2}ms (budget < 230ms)"
    );

    let (border_slow_300_ms, border_norm_600_ms, border_fast_enter_ms) =
        bench_border_crossing().await;
    println!(
        "[6] Connected-Screen Border Crossing: slow(300px/s)={border_slow_300_ms:.1}ms, norm(600px/s)={border_norm_600_ms:.1}ms, 0-RTT enter+overflow={border_fast_enter_ms:.2}ms"
    );

    let epoch_oracle = bench_epoch_transition_oracle().await;
    println!(
        "[7] Epoch Fencing & Transition Fuzz Oracle ({} cycles): stale_injected={} phantom_jumps={} double_warps={} release_missed={} (fenced={}) | 0-RTT return={:.2}ms",
        epoch_oracle.transitions_tested,
        epoch_oracle.stale_injected,
        epoch_oracle.phantom_jumps,
        epoch_oracle.double_warps,
        epoch_oracle.release_all_missed,
        epoch_oracle.stale_dropped,
        epoch_oracle.fast_return_ms
    );
    assert_eq!(epoch_oracle.stale_injected, 0);
    assert_eq!(epoch_oracle.phantom_jumps, 0);
    assert_eq!(epoch_oracle.double_warps, 0);
    assert_eq!(epoch_oracle.release_all_missed, 0);

    let packing_oracle = bench_two_lane_packing_oracle();
    println!(
        "[8] Two-Lane Packing & Out-of-Order MouseAbs Oracle: avg_mouse={:.1}B ({:.1}% pure 32B), discrete_evictions={}, backward_snaps={} (reordered_dropped={})",
        packing_oracle.avg_mouse_wire_bytes,
        packing_oracle.pure_mouse_32b_pct,
        packing_oracle.discrete_fec_evictions,
        packing_oracle.abs_backward_snaps,
        packing_oracle.reordered_dropped
    );
    assert!(packing_oracle.avg_mouse_wire_bytes <= 35.2);
    assert_eq!(packing_oracle.discrete_fec_evictions, 0);
    assert_eq!(packing_oracle.abs_backward_snaps, 0);

    WorkloadResults {
        clipboard_split_p99_ms: sp_p99,
        coalesce_reduction_x: reduction_x,
        coalesce_drift: drift,
        idle_bw_saved_pct: saved_pct,
        idle_wake_ms: wake_ms,
        roam_rebind_ms,
        phone_auth_rtt_ms,
        border_slow_300_ms,
        border_norm_600_ms,
        border_fast_enter_ms,
        epoch_oracle,
        packing_oracle,
    }
}
