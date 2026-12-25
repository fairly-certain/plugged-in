//! Tier-1 deterministic sim + Tier-2 real QUIC hardware benchmark harness for `plugged-in`.
//!
//! Subcommands:
//!   plugged-in-bench sim                                  # Tier-1 zero-alloc, netem soak, 10k stuck-keys
//!   plugged-in-bench tailscale                            # Discover Tailscale peers & direct-vs-DERP paths
//!   plugged-in-bench loopback [count]                     # Real quinn QUIC loopback RTT + rebind bench
//!   plugged-in-bench serve [bind_addr]                    # Run QUIC datagram echo server (default 0.0.0.0:24900)
//!   plugged-in-bench client <addr> [lan|tailscale] [n]    # Benchmark live peer over LAN or Tailscale
//!   plugged-in-bench transport-gate                       # W1-06 deterministic MTU/path/lifecycle sim gate

mod analyze;
mod chain_e2e;
mod diagnose;
mod kvm;
mod kvm_e2e;
mod netem;
mod oracles;
mod perfetto_export;
mod pifs_bench;
mod session_e2e;
mod sim_gen;
mod trace;
mod transport_gate;
#[cfg(feature = "gpu-bench")]
mod video_e2e;
mod workloads;

use std::alloc::{GlobalAlloc, Layout, System};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use netem::{LinkCondition, VideoAbr, spawn_udp_netem};
use plugged_in_protocol::{
    INPUT_EVENT_WIRE_LEN, InputEvent, InputKind, MouseAccumulator, PressedKeys, ReceiverKeyState,
};
use plugged_in_transport::{
    InMemoryLink, NetProfile, PathKind, QuicPeer, SessionRole, TailscalePath, TrafficClass,
    discover_tailscale,
};
use rand::Rng;
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use rtrb::RingBuffer;

struct CountingAlloc;

static COUNTING: AtomicBool = AtomicBool::new(false);
static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);

// SAFETY: Delegates directly to the OS `System` allocator while atomically counting allocations
// when `COUNTING` is enabled on the benchmark thread.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: Forwarding unchanged layout to System allocator.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Forwarding unchanged pointer and layout to System allocator.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

fn bench_hot_path_allocs() -> (usize, f64) {
    const N: usize = 100_000;
    let (mut prod, mut cons) = RingBuffer::<InputEvent>::new(4096);
    let mut link = InMemoryLink::with_capacity(NetProfile::LAN_CLEAN, 42, 4096);
    let mut sender_acc = MouseAccumulator::new();
    let mut packer = plugged_in_core::TwoLanePacker::default();
    let mut fsm = plugged_in_core::FocusStateMachine::new(
        1920.0,
        1080.0,
        plugged_in_protocol::Edge::Right,
        plugged_in_protocol::EdgeBarrierConfig::default(),
    );
    fsm.commit_enter(1, 0.5);
    let mut key_state = ReceiverKeyState::new();

    let mut wire = [0u8; INPUT_EVENT_WIRE_LEN];
    let mut bundle = [InputEvent::new(0, 0, InputKind::Ping, 0, 0, 0); 4];
    let mut sink: i64 = 0;

    ALLOC_COUNT.store(0, Ordering::SeqCst);
    COUNTING.store(true, Ordering::SeqCst);
    let start = Instant::now();

    for i in 1..=(N as u64) {
        let now_us = i * 1000;
        let ev = if i.is_multiple_of(2) {
            let (ax, ay) = sender_acc.push_delta(0, 0);
            InputEvent::new_in_epoch(i, now_us, 1, InputKind::MouseAccum, 0, ax, ay)
        } else {
            InputEvent::new_in_epoch(
                i,
                now_us,
                1,
                InputKind::MouseAbs,
                0,
                32_000 + (i % 100) as i32,
                32_000,
            )
        };
        let _ = prod.push(ev);

        while let Ok(item) = cons.pop() {
            let n = packer.pack(item, now_us, &mut bundle);
            for packed in &bundle[..n] {
                packed.encode(&mut wire);
                link.send(now_us, wire);
            }
        }

        while let Some(pkt) = link.poll_ready(now_us + 500) {
            if let Some(decoded) = InputEvent::decode(&pkt.payload) {
                match decoded.kind {
                    InputKind::MouseAccum => {
                        if let Some((dx, dy, _)) = fsm.apply_mouse_accum(
                            decoded.epoch,
                            decoded.seq,
                            decoded.val_a,
                            decoded.val_b,
                            pkt.deliver_at_us,
                        ) {
                            sink += (dx as i64) + (dy as i64);
                        }
                    }
                    InputKind::MouseAbs => {
                        if let Some((px, py)) = fsm.apply_mouse_abs(
                            decoded.epoch,
                            decoded.seq,
                            decoded.val_a,
                            decoded.val_b,
                        ) {
                            sink += (px as i64) + (py as i64);
                        }
                    }
                    InputKind::KeyDown => {
                        let _ = key_state.on_key_down(decoded.code as u8, pkt.deliver_at_us);
                    }
                    InputKind::KeyUp => {
                        let _ = key_state.on_key_up(decoded.code as u8, pkt.deliver_at_us);
                    }
                    _ => {}
                }
            }
        }
    }

    let elapsed = start.elapsed();
    COUNTING.store(false, Ordering::SeqCst);
    let allocs = ALLOC_COUNT.load(Ordering::SeqCst);

    std::hint::black_box(sink);
    (allocs, elapsed.as_nanos() as f64 / N as f64)
}

struct SoakReport {
    profile: &'static str,
    sent: u64,
    delivered: u64,
    dropped: u64,
    reordered: u64,
    p50_us: u64,
    p99_us: u64,
    mouse_drift: (i32, i32),
}

fn bench_netem_soak(profile: NetProfile) -> SoakReport {
    const N: u64 = 10_000;
    let mut link = InMemoryLink::with_capacity(profile, 0xC0FFEE, 8192);
    let mut sender_acc = MouseAccumulator::new();
    let mut recv_acc = MouseAccumulator::new();
    let mut latencies = Vec::with_capacity(N as usize);
    let mut expected_total = (0i32, 0i32);
    let mut injected_total = (0i32, 0i32);
    let mut wire = [0u8; INPUT_EVENT_WIRE_LEN];

    for seq in 1..=N {
        let now_us = seq * 1_000;
        let dx = ((seq % 7) as i32) - 3;
        let dy = ((seq % 5) as i32) - 2;
        expected_total.0 += dx;
        expected_total.1 += dy;
        let (ax, ay) = sender_acc.push_delta(dx, dy);
        let ev = InputEvent::new(seq, now_us, InputKind::MouseAccum, 0, ax, ay);
        ev.encode(&mut wire);
        link.send(now_us, wire);

        while let Some(pkt) = link.poll_ready(now_us) {
            if let Some(decoded) = InputEvent::decode(&pkt.payload) {
                latencies.push(pkt.deliver_at_us.saturating_sub(decoded.ts_us));
                if let Some((rx, ry)) =
                    recv_acc.apply_remote(decoded.seq, decoded.val_a, decoded.val_b)
                {
                    injected_total.0 += rx;
                    injected_total.1 += ry;
                }
            }
        }
    }

    let final_seq = N + 1;
    let final_ts = final_seq * 1_000 + 50_000;
    let (ax, ay) = sender_acc.push_delta(0, 0);
    let sentinel = InputEvent::new(final_seq, final_ts, InputKind::MouseAccum, 0, ax, ay);
    while let Some(pkt) = link.poll_next() {
        if let Some(decoded) = InputEvent::decode(&pkt.payload) {
            latencies.push(pkt.deliver_at_us.saturating_sub(decoded.ts_us));
            if let Some((rx, ry)) = recv_acc.apply_remote(decoded.seq, decoded.val_a, decoded.val_b)
            {
                injected_total.0 += rx;
                injected_total.1 += ry;
            }
        }
    }
    if let Some((rx, ry)) = recv_acc.apply_remote(sentinel.seq, sentinel.val_a, sentinel.val_b) {
        injected_total.0 += rx;
        injected_total.1 += ry;
    }

    latencies.sort_unstable();
    let stats = link.stats();
    SoakReport {
        profile: profile.name,
        sent: stats.sent,
        delivered: stats.delivered,
        dropped: stats.dropped,
        reordered: stats.reordered,
        p50_us: latencies[latencies.len() / 2],
        p99_us: latencies[(latencies.len() * 99) / 100],
        mouse_drift: (
            expected_total.0 - injected_total.0,
            expected_total.1 - injected_total.1,
        ),
    }
}

fn oracle_zero_stuck_keys(scenarios: usize) -> usize {
    let mut rng = ChaCha8Rng::seed_from_u64(0x510F_1000);
    let mut total_stuck = 0usize;

    for _ in 0..scenarios {
        let mut sender_keys = PressedKeys::EMPTY;
        let mut sender_buttons: u16 = 0;
        let mut receiver = ReceiverKeyState::new();
        let mut now_us: u64 = 1_000;

        let steps = rng.random_range(10..60);
        for _ in 0..steps {
            now_us += rng.random_range(1_000..40_000);
            let op: u8 = rng.random_range(0..10);
            let dropped = rng.random::<f64>() < 0.15;

            match op {
                0..=3 => {
                    let key = rng.random_range(0x04..=0xE7u8);
                    sender_keys.insert(key);
                    if !dropped {
                        let _ = receiver.on_key_down(key, now_us);
                    }
                }
                4..=6 => {
                    let key = rng.random_range(0x04..=0xE7u8);
                    sender_keys.remove(key);
                    if !dropped {
                        let _ = receiver.on_key_up(key, now_us);
                    }
                }
                7 => {
                    let btn = rng.random_range(0..5u8);
                    let down = rng.random_bool(0.5);
                    if down {
                        sender_buttons |= 1u16 << btn;
                    } else {
                        sender_buttons &= !(1u16 << btn);
                    }
                    if !dropped {
                        let _ = receiver.on_button(btn, down, now_us);
                    }
                }
                8 => {
                    receiver.reconcile(sender_keys, sender_buttons, now_us, |_| {});
                }
                _ => {
                    sender_keys.clear();
                    sender_buttons = 0;
                    receiver.release_all(|_| {});
                }
            }
        }

        if rng.random_bool(0.5) {
            receiver.reconcile(sender_keys, sender_buttons, now_us + 1_000, |_| {});
            if receiver.pressed_keys() != sender_keys
                || receiver.pressed_buttons() != sender_buttons
            {
                total_stuck += 1;
            }
        } else {
            let _ = receiver.check_deadman(now_us + 500_000, 350_000, |_| {});
            if receiver.has_held_inputs() {
                total_stuck += 1;
            }
        }
    }

    total_stuck
}

fn run_sim() {
    println!("=== plugged-in Tier-1 Hill-Climbing Benchmark Harness ===\n");

    let (hot_allocs, ns_per_event) = bench_hot_path_allocs();
    println!(
        "[1] Hot-path 100k InputEvents (rtrb -> encode -> sim -> decode): {:.1} ns/event, heap_allocs = {}",
        ns_per_event, hot_allocs
    );
    assert_eq!(
        hot_allocs, 0,
        "FAIL: hot path must perform 0 heap allocations!"
    );

    println!("\n[2] Network Fault-Injection Soak (10,000 events @ 1000Hz):");
    for profile in [
        NetProfile::LAN_CLEAN,
        NetProfile::TAILSCALE_DIRECT,
        NetProfile::WIFI_NOISY,
    ] {
        let r = bench_netem_soak(profile);
        println!(
            "  - {:16} | sent={} delivered={} dropped={} reordered={} | P50={:.2}ms P99={:.2}ms | mouse_drift={:?}",
            r.profile,
            r.sent,
            r.delivered,
            r.dropped,
            r.reordered,
            r.p50_us as f64 / 1000.0,
            r.p99_us as f64 / 1000.0,
            r.mouse_drift
        );
        assert_eq!(r.mouse_drift, (0, 0));
    }

    let stuck = oracle_zero_stuck_keys(10_000);
    println!(
        "\n[3] Zero-Stuck-Keys Oracle (10,000 fuzzed fault scenarios @ 15% drop): stuck_keys = {}",
        stuck
    );
    assert_eq!(stuck, 0);

    println!("\nALL TIER-1 INVARIANTS PASSED.");
}

async fn run_tailscale_discovery() {
    match discover_tailscale().await {
        Ok(status) => {
            println!(
                "Self: {} ({}, OS={}) IPs={:?}",
                status.self_peer.host_name,
                status.self_peer.dns_name,
                status.self_peer.os,
                status.self_peer.tailscale_ips
            );
            println!("Peers ({}):", status.peers.len());
            for peer in status.peers {
                let path_str = match &peer.path {
                    TailscalePath::Direct(addr) => format!("DIRECT({addr})"),
                    TailscalePath::Relayed(code) => format!("DERP({code})"),
                    TailscalePath::Inactive => "OFFLINE/IDLE".to_string(),
                };
                println!(
                    "  - {:22} | {:7} | online={:<5} | ip={:<15} | {}",
                    peer.host_name,
                    peer.os,
                    peer.online,
                    peer.ipv4().map(|ip| ip.to_string()).unwrap_or_default(),
                    path_str
                );
            }
        }
        Err(err) => {
            eprintln!("Tailscale discovery failed: {err}");
            std::process::exit(1);
        }
    }
}

async fn run_serve(bind_addr: SocketAddr, tc: TrafficClass) {
    let server = QuicPeer::bind_with_traffic_class(bind_addr, PathKind::DirectLan, tc)
        .expect("bind QUIC server");
    println!(
        "plugged-in QUIC echo+video sink listening on {} (NodeId={}, traffic_class={:?})",
        server.local_addr().unwrap(),
        server.node_id(),
        tc
    );
    loop {
        let session = match server.accept().await {
            Ok(Some(s)) => s,
            Ok(None) => break,
            Err(e) => {
                eprintln!("Accept error (continuing): {e}");
                continue;
            }
        };
        println!("Accepted peer from {}", session.remote_addr());
        tokio::spawn(async move {
            let mut rx_video_slices = 0u64;
            let mut rx_video_bytes = 0u64;
            let mut last_vack = Instant::now();
            while let Ok(bytes) = session.recv_raw_datagram().await {
                let len = bytes.len();
                if len == 16 && &bytes[..4] == b"VFIN" {
                    let mut ack = [0u8; 20];
                    ack[..4].copy_from_slice(b"VACK");
                    ack[4..12].copy_from_slice(&rx_video_slices.to_le_bytes());
                    ack[12..20].copy_from_slice(&rx_video_bytes.to_le_bytes());
                    let _ = session.send_raw_datagram(Bytes::copy_from_slice(&ack));
                } else if (INPUT_EVENT_WIRE_LEN..=INPUT_EVENT_WIRE_LEN * 4).contains(&len)
                    && len.is_multiple_of(INPUT_EVENT_WIRE_LEN)
                {
                    if let Some(ev) = InputEvent::decode(&bytes[..INPUT_EVENT_WIRE_LEN]) {
                        let reply = InputEvent::new(
                            ev.seq,
                            ev.ts_us,
                            InputKind::Pong,
                            ev.code,
                            ev.val_a,
                            ev.val_b,
                        );
                        if session.send_input_datagram(&reply).is_err() {
                            break;
                        }
                    }
                } else if len > INPUT_EVENT_WIRE_LEN * 4 {
                    rx_video_slices += 1;
                    rx_video_bytes += len as u64;
                    if last_vack.elapsed() >= Duration::from_millis(100) {
                        last_vack = Instant::now();
                        let mut ack = [0u8; 20];
                        ack[..4].copy_from_slice(b"VACK");
                        ack[4..12].copy_from_slice(&rx_video_slices.to_le_bytes());
                        ack[12..20].copy_from_slice(&rx_video_bytes.to_le_bytes());
                        let _ = session.send_raw_datagram(Bytes::copy_from_slice(&ack));
                    }
                }
            }
        });
    }
}

async fn run_client_bench(target: SocketAddr, path: PathKind, count: u64, tc: TrafficClass) {
    let bind_port: u16 = std::env::var("PLUGGED_IN_BIND_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let bind: SocketAddr = if target.is_ipv6() {
        SocketAddr::from(([0u16; 8], bind_port))
    } else {
        SocketAddr::from(([0, 0, 0, 0], bind_port))
    };
    let client = QuicPeer::bind_with_traffic_class(bind, path, tc).expect("bind QUIC client");
    let t0 = Instant::now();
    let session = client
        .connect(target, path)
        .await
        .expect("connect QUIC peer");
    let handshake_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let max_dgram = session.max_datagram_size();

    let mut rtts_us = Vec::with_capacity(count as usize);
    let origin = Instant::now();
    let mut dropped = 0u64;

    for seq in 1..=count {
        let send_us = origin.elapsed().as_micros() as u64;
        let ping = InputEvent::new(seq, send_us, InputKind::Ping, 0, 0, 0);
        session.send_input_datagram(&ping).expect("send datagram");
        match tokio::time::timeout(Duration::from_millis(250), session.recv_input_datagram()).await
        {
            Ok(Ok(pong)) if pong.seq == seq => {
                let now_us = origin.elapsed().as_micros() as u64;
                rtts_us.push(now_us.saturating_sub(pong.ts_us));
            }
            _ => dropped += 1,
        }
    }

    // Measure sleep/wake port-preserving rebind + first post-rebind datagram RTT
    // (probing at 10ms cadence like real 100Hz input so a single swap-window drop doesn't stall 500ms).
    let rebind_t0 = Instant::now();
    client.rebind_and_flush().await.expect("rebind UDP socket");
    let mut wake_ok = false;
    for attempt in 0..50u64 {
        let wake_ping = InputEvent::new(
            count + 1 + attempt,
            origin.elapsed().as_micros() as u64,
            InputKind::Ping,
            0,
            0,
            0,
        );
        let _ = session.send_input_datagram(&wake_ping);
        if tokio::time::timeout(Duration::from_millis(10), session.recv_input_datagram())
            .await
            .is_ok()
        {
            wake_ok = true;
            break;
        }
    }
    let rebind_ms = rebind_t0.elapsed().as_secs_f64() * 1000.0;

    // Measure TLS 1.3 1-RTT reconnect + first pong (0-RTT early data disabled for replay safety).
    session.close();
    let z_t0 = Instant::now();
    let (z_ms, used_0rtt, z_ok) = match client
        .connect_0rtt_with_role(target, path, SessionRole::Input)
        .await
    {
        Ok((s2, used_0rtt)) => {
            let mut ok = false;
            for attempt in 0..50u64 {
                let zp = InputEvent::new(
                    count + 100 + attempt,
                    origin.elapsed().as_micros() as u64,
                    InputKind::Ping,
                    0,
                    0,
                    0,
                );
                let _ = s2.send_input_datagram(&zp);
                if tokio::time::timeout(Duration::from_millis(10), s2.recv_input_datagram())
                    .await
                    .is_ok()
                {
                    ok = true;
                    break;
                }
            }
            let ms = z_t0.elapsed().as_secs_f64() * 1000.0;
            s2.close();
            (ms, used_0rtt, ok)
        }
        Err(_) => (z_t0.elapsed().as_secs_f64() * 1000.0, false, false),
    };

    rtts_us.sort_unstable();
    let len = rtts_us.len().max(1);
    let p50 = rtts_us[len / 2] as f64 / 1000.0;
    let p95 = rtts_us[(len * 95) / 100] as f64 / 1000.0;
    let p99 = rtts_us[(len * 99) / 100] as f64 / 1000.0;

    println!("=== plugged-in QUIC Hardware Benchmark ===");
    println!(
        "Target: {} ({:?}) | max_datagram={:?}B | handshake={:.2}ms",
        target, path, max_dgram, handshake_ms
    );
    println!(
        "Samples: {}/{} (dropped={}) | RTT P50={:.3}ms P95={:.3}ms P99={:.3}ms | Est. 1-way P50={:.3}ms P99={:.3}ms",
        rtts_us.len(),
        count,
        dropped,
        p50,
        p95,
        p99,
        p50 / 2.0,
        p99 / 2.0
    );
    println!(
        "Wake rebind() + first acked datagram: {:.2}ms (ok={}) | 1-RTT reconnect+pong: {:.2}ms (0rtt={} ok={})",
        rebind_ms, wake_ok, z_ms, used_0rtt, z_ok
    );

    client.close();
}

async fn run_loopback_on_current_rt(count: u64, label: &str) {
    let server = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan)
        .expect("bind loopback server");
    let addr = server.local_addr().unwrap();
    let srv_handle = tokio::spawn(async move {
        while let Ok(Some(session)) = server.accept().await {
            tokio::spawn(async move {
                while let Ok(ev) = session.recv_input_datagram().await {
                    let reply = InputEvent::new(ev.seq, ev.ts_us, InputKind::Pong, 0, 0, 0);
                    if session.send_input_datagram(&reply).is_err() {
                        break;
                    }
                }
            });
        }
    });
    println!("--- {label} ---");
    run_client_bench(addr, PathKind::DirectLan, count, TrafficClass::BestEffort).await;
    srv_handle.abort();
}

/// Realistic 120Hz screen-share + concurrent interactive input benchmark.
/// Sends `mbps` of simulated 120Hz video slices (1120B datagrams every 8.333ms)
/// while simultaneously probing input latency at ~200Hz.
#[allow(clippy::too_many_arguments)]
async fn run_load_bench(
    target: SocketAddr,
    path: PathKind,
    mbps: f64,
    duration_secs: u64,
    split_conns: bool,
    input_tc: TrafficClass,
    video_tc: TrafficClass,
    paced: bool,
    use_abr: bool,
) {
    let input_port: u16 = std::env::var("PLUGGED_IN_BIND_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let video_port: u16 = std::env::var("PLUGGED_IN_VIDEO_BIND_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mk_bind = |port: u16| -> SocketAddr {
        if target.is_ipv6() {
            SocketAddr::from(([0u16; 8], port))
        } else {
            SocketAddr::from(([0, 0, 0, 0], port))
        }
    };
    let input_peer =
        QuicPeer::bind_with_traffic_class(mk_bind(input_port), path, input_tc).expect("bind input");
    let input_sess = input_peer
        .connect(target, path)
        .await
        .expect("connect input");

    let (video_peer_opt, video_sess) = if split_conns {
        let vp = QuicPeer::bind_with_traffic_class(mk_bind(video_port), path, video_tc)
            .expect("bind video");
        let role = if use_abr {
            SessionRole::Media
        } else {
            SessionRole::Input
        };
        let vs = vp
            .connect_with_role(target, path, role)
            .await
            .expect("connect video");
        (Some(vp), vs)
    } else {
        (None, input_sess.clone())
    };

    // Dynamically clamp slice size to the connection's live max_datagram_size()
    // so we never hit SendDatagramError::TooLarge before DPLPMTUD completes.
    let live_max = video_sess.max_datagram_size().unwrap_or(1120);
    let slice_bytes: usize = live_max.saturating_sub(16).clamp(512, 1380);
    let bytes_per_frame = ((mbps * 1_000_000.0 / 8.0) / 120.0).round() as usize;
    let slices_per_frame = (bytes_per_frame / slice_bytes).max(1);
    let total_frames = duration_secs * 120;
    let slice_payload = Bytes::from(vec![0xABu8; slice_bytes]);

    let live_mbps_bits = Arc::new(AtomicU64::new(
        if use_abr { 6.0f64.min(mbps) } else { mbps }.to_bits(),
    ));
    let drain_until_us = Arc::new(AtomicU64::new(0));
    let vid_mbps_reader = live_mbps_bits.clone();
    let vid_drain_reader = drain_until_us.clone();
    let video_sess_rx = video_sess.clone();
    let video_sess_stats = video_sess.clone();

    // Background listener for server `VACK` video-receiver telemetry (only on split video socket
    // so we don't contend with input `Pong` reads on shared socket).
    let rx_video_slices = Arc::new(AtomicU64::new(0));
    let rx_video_bytes = Arc::new(AtomicU64::new(0));
    let rx_slices_w = rx_video_slices.clone();
    let rx_bytes_w = rx_video_bytes.clone();
    let vack_handle = if split_conns {
        Some(tokio::spawn(async move {
            while let Ok(dgram) = video_sess_rx.recv_raw_datagram().await {
                if dgram.len() == 20 && &dgram[..4] == b"VACK" {
                    let s = u64::from_le_bytes(dgram[4..12].try_into().unwrap());
                    let b = u64::from_le_bytes(dgram[12..20].try_into().unwrap());
                    rx_slices_w.store(s, Ordering::Relaxed);
                    rx_bytes_w.store(b, Ordering::Relaxed);
                }
            }
        }))
    } else {
        None
    };

    // Spawn 120Hz video producer task with micro-batch pacing (~1ms cadence, 8 ticks/frame)
    // and optional live VideoAbrV4 rate + local send-buffer backpressure.
    let video_handle = tokio::spawn(async move {
        let mut sent_slices = 0u64;
        let mut send_errs = 0u64;
        let start = Instant::now();
        let frame_us: u64 = 8_333; // 120 Hz
        const SUB_TICKS: usize = 8; // ~1.04ms per micro-batch

        for frame_idx in 0..total_frames {
            let frame_target = Duration::from_micros(frame_idx * frame_us);
            if let Some(wait) = frame_target.checked_sub(start.elapsed()) {
                tokio::time::sleep(wait).await;
            }
            let cur_mbps = f64::from_bits(vid_mbps_reader.load(Ordering::Relaxed));
            let cur_slices =
                (((cur_mbps * 1_000_000.0 / 8.0) / 120.0).round() as usize / slice_bytes).max(1);
            if (paced || use_abr) && cur_slices > 1 {
                let mut sent_in_frame = 0usize;
                for tick in 0..SUB_TICKS {
                    let target_sent = ((tick + 1) * cur_slices) / SUB_TICKS;
                    while sent_in_frame < target_sent {
                        let now_us = start.elapsed().as_micros() as u64;
                        let paused = use_abr && now_us < vid_drain_reader.load(Ordering::Relaxed);
                        let backpressured =
                            use_abr && video_sess.datagram_send_buffer_space() < 24 * 1024;
                        if !paused && !backpressured {
                            if video_sess.send_raw_datagram(slice_payload.clone()).is_ok() {
                                sent_slices += 1;
                            } else {
                                send_errs += 1;
                            }
                        }
                        sent_in_frame += 1;
                    }
                    if tick + 1 < SUB_TICKS {
                        let sub_target = Duration::from_micros(
                            frame_idx * frame_us
                                + ((tick as u64 + 1) * frame_us) / SUB_TICKS as u64,
                        );
                        if let Some(wait) = sub_target.checked_sub(start.elapsed()) {
                            tokio::time::sleep(wait).await;
                        }
                    }
                }
            } else {
                for _ in 0..cur_slices {
                    if video_sess.send_raw_datagram(slice_payload.clone()).is_ok() {
                        sent_slices += 1;
                    } else {
                        send_errs += 1;
                    }
                }
            }
        }
        let elapsed = start.elapsed().as_secs_f64();
        // Request final VACK telemetry from server.
        let mut vfin = [0u8; 16];
        vfin[..4].copy_from_slice(b"VFIN");
        let _ = video_sess.send_raw_datagram(Bytes::copy_from_slice(&vfin));
        tokio::time::sleep(Duration::from_millis(120)).await;
        (sent_slices, send_errs, elapsed)
    });

    // Concurrently probe interactive input RTT while 120Hz video is flowing.
    // Send 64B redundant input datagrams ([current | prev]) to survive single-packet Wi-Fi drops.
    let origin = Instant::now();
    let deadline = Duration::from_secs(duration_secs);
    let mut rtts_us = Vec::with_capacity((duration_secs * 250) as usize);
    let mut dropped = 0u64;
    let mut seq = 0u64;
    let mut prev_ev: Option<InputEvent> = None;
    let mut abr = diagnose::VideoAbrV4::new(1.0, mbps);
    let mut abr_batch: Vec<f64> = Vec::with_capacity(32);
    let mut last_abr_tick = Instant::now();
    let mut last_pong_at = Instant::now();

    while origin.elapsed() < deadline {
        seq += 1;
        let send_us = origin.elapsed().as_micros() as u64;
        let ping = InputEvent::new(seq, send_us, InputKind::Ping, 0, 0, 0);
        if input_sess
            .send_redundant_input_datagram(&ping, prev_ev.as_ref())
            .is_err()
        {
            dropped += 1;
            continue;
        }
        prev_ev = Some(ping);
        match tokio::time::timeout(Duration::from_millis(250), input_sess.recv_input_datagram())
            .await
        {
            Ok(Ok(pong)) if pong.seq == seq => {
                let now_us = origin.elapsed().as_micros() as u64;
                let rtt_us = now_us.saturating_sub(pong.ts_us);
                rtts_us.push(rtt_us);
                last_pong_at = Instant::now();
                if use_abr {
                    let rtt_ms = rtt_us as f64 / 1000.0;
                    abr_batch.push(rtt_ms);
                    if let Some(drain_ms) = abr.check_fast_cliff(last_pong_at, Some(rtt_ms), 0.0) {
                        live_mbps_bits.store(abr.current_mbps.to_bits(), Ordering::Relaxed);
                        drain_until_us.store(now_us + drain_ms * 1000, Ordering::Relaxed);
                    }
                }
            }
            _ => dropped += 1,
        }
        if use_abr && last_abr_tick.elapsed() >= Duration::from_millis(50) {
            last_abr_tick = Instant::now();
            let silence_ms = last_pong_at.elapsed().as_secs_f64() * 1000.0;
            let ce = video_sess_stats.stats().path.congestion_events;
            let next = abr.on_tick(last_abr_tick, &abr_batch, silence_ms, ce);
            abr_batch.clear();
            live_mbps_bits.store(next.to_bits(), Ordering::Relaxed);
        }
    }

    let (sent_slices, send_errs, vid_secs) = video_handle.await.unwrap();
    if let Some(vh) = vack_handle {
        vh.abort();
    }
    let actual_mbps = (sent_slices as f64 * slice_bytes as f64 * 8.0) / (vid_secs * 1_000_000.0);
    let rx_s = rx_video_slices.load(Ordering::Relaxed);
    let rx_b = rx_video_bytes.load(Ordering::Relaxed);
    let rx_mbps = (rx_b as f64 * 8.0) / (vid_secs * 1_000_000.0);
    let vid_loss_pct = if sent_slices > 0 && rx_s > 0 {
        (sent_slices.saturating_sub(rx_s) as f64 / sent_slices as f64) * 100.0
    } else {
        0.0
    };

    rtts_us.sort_unstable();
    let len = rtts_us.len().max(1);
    let p50 = rtts_us[len / 2] as f64 / 1000.0;
    let p95 = rtts_us[(len * 95) / 100] as f64 / 1000.0;
    let p99 = rtts_us[(len * 99) / 100] as f64 / 1000.0;
    let max_ms = *rtts_us.last().unwrap_or(&0) as f64 / 1000.0;

    println!(
        "120Hz Load ({:.1} Mbps target -> {:.1} Mbps sent, {} slices/frame, errs={}) | mode={} qos={:?}/{:?} pacing={}",
        mbps,
        actual_mbps,
        slices_per_frame,
        send_errs,
        if split_conns { "split" } else { "shared" },
        input_tc,
        video_tc,
        if use_abr {
            "abr"
        } else if paced {
            "paced"
        } else {
            "burst"
        }
    );
    if split_conns && rx_s > 0 {
        println!(
            "  Video RX Telemetry: {:.1} Mbps delivered ({}/{} slices, loss={:.2}%)",
            rx_mbps, rx_s, sent_slices, vid_loss_pct
        );
    }
    println!(
        "  Input RTT ({} samples, dropped={}): P50={:.3}ms P95={:.3}ms P99={:.3}ms Max={:.3}ms | Est. 1-way P50={:.3}ms P99={:.3}ms",
        rtts_us.len(),
        dropped,
        p50,
        p95,
        p99,
        max_ms,
        p50 / 2.0,
        p99 / 2.0
    );

    input_sess.close();
    input_peer.close();
    if let Some(vp) = video_peer_opt {
        vp.close();
    }
}

async fn run_degrade_scenario(
    label: &str,
    initial: LinkCondition,
    dynamic_collapse: bool,
    use_abr: bool,
    target_mbps: f64,
    duration_secs: u64,
) {
    let server = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::Tailscale)
        .expect("bind degrade server");
    let srv_addr = server.local_addr().unwrap();
    let srv_task = tokio::spawn(async move {
        loop {
            let Ok(Some(session)) = server.accept().await else {
                break;
            };
            tokio::spawn(async move {
                while let Ok(bytes) = session.recv_raw_datagram().await {
                    if (bytes.len() == INPUT_EVENT_WIRE_LEN
                        || bytes.len() == INPUT_EVENT_WIRE_LEN * 2)
                        && let Some(ev) = InputEvent::decode(&bytes[..INPUT_EVENT_WIRE_LEN])
                    {
                        let reply = InputEvent::new(ev.seq, ev.ts_us, InputKind::Pong, 0, 0, 0);
                        if session.send_input_datagram(&reply).is_err() {
                            break;
                        }
                    }
                }
            });
        }
    });

    // Separate netem pipes for input & video? No — in real life BOTH share the SAME physical
    // mobile/Wi-Fi bottleneck pipe! Putting both connections through ONE netem pipe tests
    // true bufferbloat & ABR protection.
    let proxy = spawn_udp_netem(srv_addr, initial).await;
    let proxy_addr = proxy.listen_addr;

    let input_peer = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::Tailscale).unwrap();
    let video_peer = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::Tailscale).unwrap();
    let input_sess = input_peer
        .connect(proxy_addr, PathKind::Tailscale)
        .await
        .unwrap();
    let video_sess = video_peer
        .connect(proxy_addr, PathKind::Tailscale)
        .await
        .unwrap();

    let live_mbps_bits = Arc::new(AtomicU64::new(target_mbps.to_bits()));
    let vid_mbps_reader = live_mbps_bits.clone();
    let slice_bytes = video_sess
        .max_datagram_size()
        .unwrap_or(1120)
        .saturating_sub(16)
        .min(1120);
    let slice_payload = Bytes::from(vec![0xCDu8; slice_bytes]);

    let video_task = tokio::spawn(async move {
        let mut sent_slices = 0u64;
        let start = Instant::now();
        let frame_us: u64 = 8_333;
        let total_frames = duration_secs * 120;
        const SUB_TICKS: usize = 8;

        for frame_idx in 0..total_frames {
            let frame_target = Duration::from_micros(frame_idx * frame_us);
            if let Some(wait) = frame_target.checked_sub(start.elapsed()) {
                tokio::time::sleep(wait).await;
            }
            let mbps = f64::from_bits(vid_mbps_reader.load(Ordering::Relaxed));
            let bytes_per_frame = ((mbps * 1_000_000.0 / 8.0) / 120.0).round() as usize;
            let slices = (bytes_per_frame / slice_bytes).max(1);
            let mut sent_in_frame = 0usize;
            for tick in 0..SUB_TICKS {
                let target_sent = ((tick + 1) * slices) / SUB_TICKS;
                while sent_in_frame < target_sent {
                    if video_sess.send_raw_datagram(slice_payload.clone()).is_ok() {
                        sent_slices += 1;
                    }
                    sent_in_frame += 1;
                }
                if tick + 1 < SUB_TICKS {
                    let sub_target = Duration::from_micros(
                        frame_idx * frame_us + ((tick as u64 + 1) * frame_us) / SUB_TICKS as u64,
                    );
                    if let Some(wait) = sub_target.checked_sub(start.elapsed()) {
                        tokio::time::sleep(wait).await;
                    }
                }
            }
        }
        (sent_slices, start.elapsed().as_secs_f64())
    });

    // Optional mid-session link collapse & recovery (simulating elevator / cell handoff).
    let proxy_cond_ref = if dynamic_collapse {
        Some((proxy.dropped_bw.clone(), proxy.dropped_loss.clone()))
    } else {
        None
    };
    let _ = proxy_cond_ref;

    let origin = Instant::now();
    let deadline = Duration::from_secs(duration_secs);
    let mut abr = VideoAbr::new(target_mbps, 1.5, target_mbps);
    let mut rtts_us = Vec::new();
    let mut dropped = 0u64;
    let mut seq = 0u64;
    let mut prev_ev: Option<InputEvent> = None;
    let mut phase = 0u8;

    while origin.elapsed() < deadline {
        if dynamic_collapse {
            let secs = origin.elapsed().as_secs_f64();
            if phase == 0 && secs >= 2.0 {
                proxy.set_condition(LinkCondition::POOR_ELEVATOR).await;
                phase = 1;
            } else if phase == 1 && secs >= 4.5 {
                proxy.set_condition(LinkCondition::MOBILE_5G).await;
                phase = 2;
            }
        }

        seq += 1;
        let send_us = origin.elapsed().as_micros() as u64;
        let ping = InputEvent::new(seq, send_us, InputKind::Ping, 0, 0, 0);
        let _ = input_sess.send_redundant_input_datagram(&ping, prev_ev.as_ref());
        prev_ev = Some(ping);

        match tokio::time::timeout(Duration::from_millis(250), input_sess.recv_input_datagram())
            .await
        {
            Ok(Ok(pong)) if pong.seq == seq => {
                let rtt_us = (origin.elapsed().as_micros() as u64).saturating_sub(pong.ts_us);
                rtts_us.push(rtt_us);
                if use_abr {
                    let next = abr.on_sample(Some(rtt_us as f64 / 1000.0));
                    live_mbps_bits.store(next.to_bits(), Ordering::Relaxed);
                }
            }
            _ => {
                dropped += 1;
                if use_abr {
                    let next = abr.on_sample(None);
                    live_mbps_bits.store(next.to_bits(), Ordering::Relaxed);
                }
            }
        }
    }

    let (sent_slices, elapsed) = video_task.await.unwrap();
    let avg_mbps = (sent_slices as f64 * slice_bytes as f64 * 8.0) / (elapsed * 1_000_000.0);
    let final_mbps = f64::from_bits(live_mbps_bits.load(Ordering::Relaxed));
    let bw_drops = proxy.dropped_bw.load(Ordering::Relaxed);

    rtts_us.sort_unstable();
    let len = rtts_us.len().max(1);
    let p50 = rtts_us.get(len / 2).copied().unwrap_or(0) as f64 / 1000.0;
    let p99 = rtts_us.get((len * 99) / 100).copied().unwrap_or(0) as f64 / 1000.0;

    println!(
        "  {:28} | ABR={:<3} | vid_avg={:4.1}Mbps (end={:4.1}) bw_drops={:<5} | input ok={:<3} drop={:<2} | RTT P50={:5.1}ms P99={:5.1}ms",
        label,
        if use_abr { "ON" } else { "OFF" },
        avg_mbps,
        final_mbps,
        bw_drops,
        rtts_us.len(),
        dropped,
        p50,
        p99,
    );

    input_sess.close();
    input_peer.close();
    video_peer.close();
    proxy.abort().await;
    srv_task.abort();
}

async fn run_degrade_suite() {
    println!("=== plugged-in Degraded / Mobile Link & Adaptive Bitrate (ABR) Suite ===\n");
    run_degrade_scenario(
        "cafe_wifi (25M, 2% loss)",
        LinkCondition::CAFE_WIFI,
        false,
        false,
        30.0,
        4,
    )
    .await;
    run_degrade_scenario(
        "cafe_wifi (25M, 2% loss)",
        LinkCondition::CAFE_WIFI,
        false,
        true,
        30.0,
        4,
    )
    .await;
    run_degrade_scenario(
        "lte_4g (12M, 32ms, 1.5%)",
        LinkCondition::LTE_4G,
        false,
        false,
        30.0,
        4,
    )
    .await;
    run_degrade_scenario(
        "lte_4g (12M, 32ms, 1.5%)",
        LinkCondition::LTE_4G,
        false,
        true,
        30.0,
        4,
    )
    .await;
    run_degrade_scenario(
        "derp_relay (40M, 42ms)",
        LinkCondition::DERP_RELAY,
        false,
        true,
        30.0,
        4,
    )
    .await;
    run_degrade_scenario(
        "elevator (50M->3M->50M)",
        LinkCondition::MOBILE_5G,
        true,
        false,
        30.0,
        6,
    )
    .await;
    run_degrade_scenario(
        "elevator (50M->3M->50M)",
        LinkCondition::MOBILE_5G,
        true,
        true,
        30.0,
        6,
    )
    .await;
}

fn run_raw_udp_loopback(count: u64) {
    use std::net::UdpSocket;
    let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = srv.local_addr().unwrap();
    let cli = UdpSocket::bind("127.0.0.1:0").unwrap();
    cli.connect(addr).unwrap();
    let handle = std::thread::spawn(move || {
        let mut buf = [0u8; INPUT_EVENT_WIRE_LEN];
        for _ in 0..count {
            let (_, peer) = srv.recv_from(&mut buf).unwrap();
            srv.send_to(&buf, peer).unwrap();
        }
    });
    let mut rtts_us = Vec::with_capacity(count as usize);
    let mut buf = [0u8; INPUT_EVENT_WIRE_LEN];
    let mut recv = [0u8; INPUT_EVENT_WIRE_LEN];
    for seq in 1..=count {
        let t0 = Instant::now();
        InputEvent::new(seq, 0, InputKind::Ping, 0, 0, 0).encode(&mut buf);
        cli.send(&buf).unwrap();
        cli.recv(&mut recv).unwrap();
        rtts_us.push(t0.elapsed().as_micros() as u64);
    }
    let _ = handle.join();
    rtts_us.sort_unstable();
    let len = rtts_us.len();
    println!("--- Raw UDP loopback (macOS kernel floor, 2 threads) ---");
    println!(
        "Samples: {len}/{count} | RTT P50={:.3}ms P95={:.3}ms P99={:.3}ms | Est. 1-way P50={:.3}ms P99={:.3}ms",
        rtts_us[len / 2] as f64 / 1000.0,
        rtts_us[(len * 95) / 100] as f64 / 1000.0,
        rtts_us[(len * 99) / 100] as f64 / 1000.0,
        rtts_us[len / 2] as f64 / 2000.0,
        rtts_us[(len * 99) / 100] as f64 / 2000.0,
    );
}

fn run_udp_echo_server(bind_addr: SocketAddr) {
    use std::net::UdpSocket;
    let sock = UdpSocket::bind(bind_addr).expect("bind raw UDP echo");
    let _ = plugged_in_platform::apply_udp_qos(&sock, TrafficClass::InteractiveVoice);
    println!(
        "plugged-in raw UDP echo listening on {}",
        sock.local_addr().unwrap()
    );
    let mut buf = [0u8; 2048];
    loop {
        if let Ok((n, peer)) = sock.recv_from(&mut buf) {
            let _ = sock.send_to(&buf[..n], peer);
        }
    }
}

fn run_wire_floor_probe(
    target: SocketAddr,
    label: &str,
    size: usize,
    hz: u32,
    count: usize,
    tc: TrafficClass,
) {
    use std::collections::HashMap;
    use std::net::UdpSocket;

    let sock = UdpSocket::bind("0.0.0.0:0").expect("bind UDP client");
    let _ = plugged_in_platform::apply_udp_qos(&sock, tc);
    sock.connect(target).expect("connect UDP target");
    sock.set_nonblocking(true).expect("nonblocking");

    let mut payload = vec![0u8; size.max(16)];
    let mut recv_buf = [0u8; 2048];
    let mut inflight: HashMap<u64, u64> = HashMap::with_capacity(count);
    let mut rtts_us: Vec<u64> = Vec::with_capacity(count);
    let origin = Instant::now();
    let interval_us = 1_000_000u64 / u64::from(hz.max(1));

    for seq in 0..count as u64 {
        let sched_us = seq * interval_us;
        loop {
            while let Ok(n) = sock.recv(&mut recv_buf) {
                if n >= 16 {
                    let rseq = u64::from_le_bytes(recv_buf[0..8].try_into().unwrap());
                    let rts = u64::from_le_bytes(recv_buf[8..16].try_into().unwrap());
                    if inflight.remove(&rseq).is_some() {
                        let now_us = origin.elapsed().as_micros() as u64;
                        rtts_us.push(now_us.saturating_sub(rts));
                    }
                }
            }
            let now_us = origin.elapsed().as_micros() as u64;
            if now_us >= sched_us {
                break;
            }
            if sched_us - now_us > 400 {
                std::thread::sleep(Duration::from_micros(250));
            }
        }
        let now_us = origin.elapsed().as_micros() as u64;
        payload[0..8].copy_from_slice(&seq.to_le_bytes());
        payload[8..16].copy_from_slice(&now_us.to_le_bytes());
        if sock.send(&payload).is_ok() {
            inflight.insert(seq, now_us);
        }
    }

    let drain_end = Instant::now() + Duration::from_millis(80);
    while Instant::now() < drain_end && !inflight.is_empty() {
        while let Ok(n) = sock.recv(&mut recv_buf) {
            if n >= 16 {
                let rseq = u64::from_le_bytes(recv_buf[0..8].try_into().unwrap());
                let rts = u64::from_le_bytes(recv_buf[8..16].try_into().unwrap());
                if inflight.remove(&rseq).is_some() {
                    let now_us = origin.elapsed().as_micros() as u64;
                    rtts_us.push(now_us.saturating_sub(rts));
                }
            }
        }
        std::thread::sleep(Duration::from_micros(400));
    }

    rtts_us.sort_unstable();
    let n = rtts_us.len().max(1);
    let min_ms = rtts_us.first().copied().unwrap_or(0) as f64 / 1000.0;
    let p50_ms = rtts_us.get(n / 2).copied().unwrap_or(0) as f64 / 1000.0;
    let p95_ms = rtts_us.get((n * 95) / 100).copied().unwrap_or(0) as f64 / 1000.0;
    let p99_ms = rtts_us.get((n * 99) / 100).copied().unwrap_or(0) as f64 / 1000.0;
    let max_ms = rtts_us.last().copied().unwrap_or(0) as f64 / 1000.0;
    println!(
        "  {:24} | ok={:4}/{:<4} drop={:2} | min={:5.2} P50={:5.2} P95={:5.2} P99={:5.2} max={:5.2} ms",
        label,
        rtts_us.len(),
        count,
        inflight.len(),
        min_ms,
        p50_ms,
        p95_ms,
        p99_ms,
        max_ms,
    );
}

fn run_wire_floor_suite(target: SocketAddr) {
    println!("=== plugged-in Physical Wire-Floor Matrix (target={target}) ===");
    run_wire_floor_probe(
        target,
        "32B  250Hz BE",
        32,
        250,
        250,
        TrafficClass::BestEffort,
    );
    run_wire_floor_probe(
        target,
        "32B  250Hz VI",
        32,
        250,
        250,
        TrafficClass::InteractiveVideo,
    );
    run_wire_floor_probe(
        target,
        "32B  250Hz VO",
        32,
        250,
        250,
        TrafficClass::InteractiveVoice,
    );
    run_wire_floor_probe(
        target,
        "128B 250Hz VO",
        128,
        250,
        250,
        TrafficClass::InteractiveVoice,
    );
    run_wire_floor_probe(
        target,
        "32B 1000Hz VO",
        32,
        1000,
        600,
        TrafficClass::InteractiveVoice,
    );
    run_wire_floor_probe(
        target,
        "128B 1000Hz VO",
        128,
        1000,
        600,
        TrafficClass::InteractiveVoice,
    );
    run_wire_floor_probe(
        target,
        "32B 1000Hz BE",
        32,
        1000,
        600,
        TrafficClass::BestEffort,
    );
}

fn run_breakdown(count: u64) {
    run_raw_udp_loopback(count);
    let rt_single = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt_single.block_on(run_loopback_on_current_rt(
        count,
        "QUIC loopback (single-thread Tokio, zero cross-core hops)",
    ));
    let rt_multi = tokio::runtime::Runtime::new().unwrap();
    rt_multi.block_on(run_loopback_on_current_rt(
        count,
        "QUIC loopback (multi-thread Tokio, 12 workers)",
    ));
}

/// Single-thread interactive Tokio runtime (elevated to `QOS_CLASS_USER_INTERACTIVE` on
/// macOS Apple Silicon for P-core scheduling and zero cross-core task migration hops!).
fn interactive_current_thread_rt() -> tokio::runtime::Runtime {
    plugged_in_platform::elevate_current_thread_interactive();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("interactive current_thread rt")
}

fn main() {
    plugged_in_platform::configure_low_latency_gpu_env();
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("sim");

    match cmd {
        "sim" => run_sim(),
        "tailscale" => {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(run_tailscale_discovery());
        }
        "loopback" => {
            let count = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(2_000);
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(run_loopback_on_current_rt(
                count,
                "QUIC loopback (current_thread)",
            ));
        }
        "breakdown" => {
            let count = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(2_000);
            run_breakdown(count);
        }
        "udp-echo" => {
            let bind: SocketAddr = args
                .get(2)
                .map(String::as_str)
                .unwrap_or("0.0.0.0:24999")
                .parse()
                .expect("valid bind SocketAddr");
            run_udp_echo_server(bind);
        }
        "wire-floor" => {
            let target: SocketAddr = args
                .get(2)
                .expect("usage: plugged-in-bench wire-floor <ip:port>")
                .parse()
                .expect("valid target SocketAddr");
            run_wire_floor_suite(target);
        }
        "serve" => {
            let bind: SocketAddr = args
                .get(2)
                .map(String::as_str)
                .unwrap_or("0.0.0.0:24900")
                .parse()
                .expect("valid bind SocketAddr");
            let tc = match args.get(3).map(String::as_str).unwrap_or("be") {
                "vo" => TrafficClass::InteractiveVoice,
                "vi" => TrafficClass::InteractiveVideo,
                _ => TrafficClass::BestEffort,
            };
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(run_serve(bind, tc));
        }
        "client" => {
            let target: SocketAddr = args
                .get(2)
                .expect(
                    "usage: plugged-in-bench client <ip:port> [lan|tailscale] [count] [be|vi|vo]",
                )
                .parse()
                .expect("valid target SocketAddr");
            let path = match args.get(3).map(String::as_str).unwrap_or("lan") {
                "tailscale" | "ts" => PathKind::Tailscale,
                _ => PathKind::DirectLan,
            };
            let count = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(1_000);
            let tc = match args.get(5).map(String::as_str).unwrap_or("be") {
                "vo" => TrafficClass::InteractiveVoice,
                "vi" => TrafficClass::InteractiveVideo,
                _ => TrafficClass::BestEffort,
            };
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(run_client_bench(target, path, count, tc));
        }
        "load" => {
            let target: SocketAddr = args
                .get(2)
                .expect("usage: plugged-in-bench load <ip:port> [lan|ts] [mbps] [secs] [shared|split] [be|vo] [burst|paced]")
                .parse()
                .expect("valid target SocketAddr");
            let path = match args.get(3).map(String::as_str).unwrap_or("lan") {
                "tailscale" | "ts" => PathKind::Tailscale,
                _ => PathKind::DirectLan,
            };
            let mbps: f64 = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(30.0);
            let secs: u64 = args.get(5).and_then(|s| s.parse().ok()).unwrap_or(5);
            let split = args.get(6).map(String::as_str) == Some("split");
            let (input_tc, video_tc) = match args.get(7).map(String::as_str).unwrap_or("be") {
                "vo" => (
                    TrafficClass::InteractiveVoice,
                    TrafficClass::InteractiveVideo,
                ),
                _ => (TrafficClass::BestEffort, TrafficClass::BestEffort),
            };
            let pacing_arg = args.get(8).map(String::as_str).unwrap_or("burst");
            let paced = pacing_arg == "paced";
            let use_abr = pacing_arg == "abr";
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(run_load_bench(
                target, path, mbps, secs, split, input_tc, video_tc, paced, use_abr,
            ));
        }
        "degrade" => {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(run_degrade_suite());
        }
        "workloads" => {
            let rt = tokio::runtime::Runtime::new().unwrap();
            let _ = rt.block_on(workloads::run_all_workloads());
        }
        "kvm-probe" => {
            kvm::run_kvm_probe();
        }
        "kvm-recv" => {
            let bind: SocketAddr = args
                .get(2)
                .map(String::as_str)
                .unwrap_or("0.0.0.0:24910")
                .parse()
                .expect("valid bind SocketAddr");
            let policy = match args.get(3).map(String::as_str).unwrap_or("physical") {
                "swap-cmd-ctrl" | "swap" => plugged_in_platform::ModifierPolicy::SwapGuiCtrl,
                _ => plugged_in_platform::ModifierPolicy::Physical,
            };
            let return_edge = match args.get(4).map(String::as_str).unwrap_or("left") {
                "right" => plugged_in_protocol::Edge::Right,
                "top" => plugged_in_protocol::Edge::Top,
                "bottom" => plugged_in_protocol::Edge::Bottom,
                _ => plugged_in_protocol::Edge::Left,
            };
            let w: f64 = args.get(5).and_then(|s| s.parse().ok()).unwrap_or(0.0);
            let h: f64 = args.get(6).and_then(|s| s.parse().ok()).unwrap_or(0.0);
            let rt = interactive_current_thread_rt();
            rt.block_on(kvm::run_kvm_recv(bind, policy, return_edge, w, h));
        }
        "kvm-send" => {
            let target: SocketAddr = args
                .get(2)
                .expect("usage: plugged-in-bench kvm-send <ip:port> [lan|ts] [right|left|top|bottom] [--relative]")
                .parse()
                .expect("valid target SocketAddr");
            let path = match args.get(3).map(String::as_str).unwrap_or("lan") {
                "tailscale" | "ts" => PathKind::Tailscale,
                _ => PathKind::DirectLan,
            };
            let edge = match args.get(4).map(String::as_str).unwrap_or("right") {
                "left" => plugged_in_protocol::Edge::Left,
                "top" => plugged_in_protocol::Edge::Top,
                "bottom" => plugged_in_protocol::Edge::Bottom,
                _ => plugged_in_protocol::Edge::Right,
            };
            let source_owned = !args.iter().any(|a| a == "--relative");
            let rt = interactive_current_thread_rt();
            rt.block_on(kvm::run_kvm_send(target, path, edge, source_owned));
        }
        "doctor" | "permissions" => {
            let fix = args.iter().any(|a| a == "--fix" || a == "--open");
            kvm::run_doctor(fix);
        }
        "kvm-e2e" => {
            let opts = kvm_e2e::parse_kvm_e2e_args(&args[2..]);
            let rt = interactive_current_thread_rt();
            let report = rt.block_on(kvm_e2e::run_kvm_e2e(opts));
            if !report.passed {
                std::process::exit(1);
            }
        }
        "kvm-drive" => {
            let rt = interactive_current_thread_rt();
            rt.block_on(kvm_e2e::run_kvm_drive(&args[2..]));
        }
        "kvm-border" => {
            let target: SocketAddr = args
                .get(2)
                .expect("usage: plugged-in-bench kvm-border <ip:port> [lan|ts] [left|right|top|bottom] [idle_ms]")
                .parse()
                .expect("valid target SocketAddr");
            let path = match args.get(3).map(String::as_str).unwrap_or("lan") {
                "tailscale" | "ts" => PathKind::Tailscale,
                _ => PathKind::DirectLan,
            };
            let edge = match args.get(4).map(String::as_str).unwrap_or("left") {
                "right" => plugged_in_protocol::Edge::Right,
                "top" => plugged_in_protocol::Edge::Top,
                "bottom" => plugged_in_protocol::Edge::Bottom,
                _ => plugged_in_protocol::Edge::Left,
            };
            let idle_ms: u64 = args.get(5).and_then(|s| s.parse().ok()).unwrap_or(1500);
            let rt = interactive_current_thread_rt();
            rt.block_on(kvm_e2e::run_kvm_border_bench(target, path, edge, idle_ms));
        }
        "transport-gate" => {
            let _report = tokio::runtime::Runtime::new()
                .unwrap()
                .block_on(transport_gate::run_transport_gate());
        }
        "diagnose" => {
            let rt = tokio::runtime::Runtime::new().unwrap();
            let (lte, wifi, chan, elev) = rt.block_on(diagnose::run_diagnose_suite());
            println!("\n=== OPTv4 TIGHTENED GATE CHECK ===");
            println!(
                "  lte_4g:         vid={:.1}M (>= 5.4M), loss={:.2}% (<= 0.40%), bw_drops={}, P99={:.1}ms",
                lte.vid_mbps, lte.unrecovered_loss_pct, lte.bw_drops, lte.p99_ms
            );
            println!(
                "  wifi+15M_bg:    vid={:.4}M (>= 5.2M), loss={:.2}% (<= 0.10%), bw_drops={}, P99={:.1}ms",
                wifi.vid_mbps, wifi.unrecovered_loss_pct, wifi.bw_drops, wifi.p99_ms
            );
            println!(
                "  shared_ch_awdl: vid={:.1}M (>= 17.5M), loss={:.2}% (<= 0.10%), bw_drops={}, P99={:.1}ms",
                chan.vid_mbps, chan.unrecovered_loss_pct, chan.bw_drops, chan.p99_ms
            );
            println!(
                "  elevator:       vid={:.1}M, loss={:.2}% (<= 0.25%), bw_drops={}, P99={:.1}ms",
                elev.vid_mbps, elev.unrecovered_loss_pct, elev.bw_drops, elev.p99_ms
            );
            assert!(lte.vid_mbps >= 5.4 && lte.unrecovered_loss_pct <= 0.40);
            assert!(wifi.vid_mbps >= 5.2 && wifi.unrecovered_loss_pct <= 0.10);
            assert!(chan.vid_mbps >= 17.5 && chan.unrecovered_loss_pct <= 0.10);
            assert!(elev.unrecovered_loss_pct <= 0.25);
            println!("ALL OPTv4 GATES PASSED.");
        }
        #[cfg(feature = "gpu-bench")]
        "video-e2e" => {
            let cfg = video_e2e::parse_args(&args[2..]);
            #[cfg(target_os = "macos")]
            {
                plugged_in_media::macos::elevate_media_thread_qos();
                plugged_in_media::macos::elevate_media_thread_realtime();
            }
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .on_thread_start(|| {
                    #[cfg(target_os = "macos")]
                    {
                        plugged_in_media::macos::elevate_media_thread_qos();
                        plugged_in_media::macos::elevate_media_thread_realtime();
                    }
                })
                .build()
                .unwrap();
            rt.block_on(video_e2e::run_video_e2e(cfg));
        }
        #[cfg(feature = "gpu-bench")]
        "video-serve" => {
            let bind_str = args
                .get(2)
                .filter(|s| !s.starts_with("--"))
                .map(String::as_str)
                .unwrap_or("0.0.0.0:24920");
            let bind_addr: SocketAddr = bind_str.parse().expect("valid bind addr");
            let flag_start = if args.get(2).is_some_and(|s| !s.starts_with("--")) {
                3
            } else {
                2
            };
            let cfg = video_e2e::parse_args(&args[flag_start..]);
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(video_e2e::run_video_serve(bind_addr, cfg));
        }
        #[cfg(feature = "gpu-bench")]
        "video-send" => {
            let target_str = args
                .get(2)
                .expect("Usage: plugged-in-bench video-send <target_ip:port> [flags]");
            let target_addr: SocketAddr = target_str.parse().expect("valid target addr");
            let cfg = video_e2e::parse_args(&args[3..]);
            #[cfg(target_os = "macos")]
            {
                plugged_in_media::macos::elevate_media_thread_qos();
                plugged_in_media::macos::elevate_media_thread_realtime();
            }
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .on_thread_start(|| {
                    #[cfg(target_os = "macos")]
                    {
                        plugged_in_media::macos::elevate_media_thread_qos();
                        plugged_in_media::macos::elevate_media_thread_realtime();
                    }
                })
                .build()
                .unwrap();
            rt.block_on(video_e2e::run_video_send(target_addr, cfg));
        }
        #[cfg(not(feature = "gpu-bench"))]
        "video-e2e" | "video-serve" | "video-send" => {
            eprintln!(
                "error: '{cmd}' requires the `gpu-bench` feature (disabled for headless/mobile builds)"
            );
            std::process::exit(2);
        }
        "suite" => {
            run_sim();
            println!();
            run_breakdown(2_000);
            println!();
            let rt = tokio::runtime::Runtime::new().unwrap();
            let res = rt.block_on(workloads::run_all_workloads());
            println!();
            rt.block_on(run_degrade_suite());
            println!();
            let tg = rt.block_on(transport_gate::run_transport_gate());
            println!("\n=== REGRESSION BUDGET GATE SUMMARY ===");
            println!(
                "  Clipboard split P99: {:.3}ms (budget < 1.0ms)",
                res.clipboard_split_p99_ms
            );
            println!(
                "  8000Hz mouse coalesce: {:.1}x packet reduction, drift={:?}",
                res.coalesce_reduction_x, res.coalesce_drift
            );
            println!(
                "  Idle VRR bandwidth saved: {:.1}%, wake={:.3}ms",
                res.idle_bw_saved_pct, res.idle_wake_ms
            );
            println!(
                "  Blackhole roam rebind(): {:.2}ms (budget < 60ms)",
                res.roam_rebind_ms
            );
            println!(
                "  Phone LTE Biometric Auth RTT: {:.2}ms (budget < 230ms)",
                res.phone_auth_rtt_ms
            );
            println!(
                "  Border Crossing (300/600px/s, 0-RTT): {:.1}ms / {:.1}ms / {:.2}ms (budgets <=18 / <=4 / <4ms)",
                res.border_slow_300_ms, res.border_norm_600_ms, res.border_fast_enter_ms
            );
            println!(
                "  Epoch Fencing & Transition Fuzz ({} cycles, 0-RTT ret={:.2}ms, budget < 1.5ms): stale={} phantom={} dwarp={} rel_miss={}",
                res.epoch_oracle.transitions_tested,
                res.epoch_oracle.fast_return_ms,
                res.epoch_oracle.stale_injected,
                res.epoch_oracle.phantom_jumps,
                res.epoch_oracle.double_warps,
                res.epoch_oracle.release_all_missed,
            );
            println!(
                "  Two-Lane Packing & MouseAbs Order: avg_mouse={:.1}B (budget <=35.2B), evictions={}, backward_snaps={}",
                res.packing_oracle.avg_mouse_wire_bytes,
                res.packing_oracle.discrete_fec_evictions,
                res.packing_oracle.abs_backward_snaps,
            );
            println!(
                "  Transport Lifecycle Gate (W1-06): mtu_drops={} (frame {:?}) cliff_min={}k peak_q={}B bulk={}/{}B idr_latency={:.1}ms stale_kbps {}->{} stuck={}",
                tg.mtu_path.frames_dropped,
                tg.mtu_path.dropped_frame_id,
                tg.cliff.cliff_min_kbps,
                tg.cliff.peak_media_queue_bytes,
                tg.cliff.received_bulk_bytes,
                tg.cliff.total_bulk_bytes,
                tg.idr.recovery_latency_ms,
                tg.lifecycle.kbps_before_stale,
                tg.lifecycle.kbps_after_stale,
                tg.total_stuck(),
            );
            assert!(res.clipboard_split_p99_ms < 1.0);
            assert_eq!(res.coalesce_drift, (0, 0));
            assert!(tg.mtu_path.frames_dropped <= 1);
            assert!(tg.cliff.peak_media_queue_bytes <= transport_gate::MAX_MEDIA_QUEUE_BYTES);
            assert_eq!(tg.total_stuck(), 0);
            assert!(res.roam_rebind_ms < 60.0);
            assert!(res.phone_auth_rtt_ms < 230.0);
            assert!(res.border_slow_300_ms <= 18.0);
            assert!(res.border_norm_600_ms <= 4.0);
            assert!(res.border_fast_enter_ms < 4.0);
            assert_eq!(res.epoch_oracle.stale_injected, 0);
            assert_eq!(res.epoch_oracle.phantom_jumps, 0);
            assert_eq!(res.epoch_oracle.double_warps, 0);
            assert_eq!(res.epoch_oracle.release_all_missed, 0);
            assert!(res.epoch_oracle.fast_return_ms < 1.5);
            assert!(res.packing_oracle.avg_mouse_wire_bytes <= 35.2);
            assert_eq!(res.packing_oracle.discrete_fec_evictions, 0);
            assert_eq!(res.packing_oracle.abs_backward_snaps, 0);
            println!("\nALL REGRESSION BUDGETS PASSED.");
        }
        "fuzz-netem" => {
            const USAGE: &str = "Usage: plugged-in-bench fuzz-netem [--seeds N>=1] [--duration-s S>=1] [--seed U64] [--gate]";
            let usage_err = |msg: &str| -> ! {
                eprintln!("fuzz-netem: {msg}\n{USAGE}");
                std::process::exit(2);
            };
            let mut seeds_opt: Option<usize> = None;
            let mut duration_s: u64 = 10;
            let mut base_seed_opt: Option<u64> = None;
            let mut gate = false;
            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--seeds" => {
                        i += 1;
                        let val: usize = args
                            .get(i)
                            .and_then(|s| s.parse().ok())
                            .unwrap_or_else(|| usage_err("--seeds requires an integer >= 1"));
                        if val == 0 {
                            usage_err("--seeds must be >= 1");
                        }
                        seeds_opt = Some(val);
                    }
                    "--duration-s" => {
                        i += 1;
                        let val: u64 = args
                            .get(i)
                            .and_then(|s| s.parse().ok())
                            .unwrap_or_else(|| usage_err("--duration-s requires an integer >= 1"));
                        if val == 0 {
                            usage_err("--duration-s must be >= 1");
                        }
                        duration_s = val;
                    }
                    "--seed" => {
                        i += 1;
                        let val: u64 = args
                            .get(i)
                            .and_then(|s| s.parse().ok())
                            .unwrap_or_else(|| usage_err("--seed requires a u64"));
                        base_seed_opt = Some(val);
                    }
                    "--gate" => gate = true,
                    other => usage_err(&format!("unknown flag '{other}'")),
                }
                i += 1;
            }
            let base_seed = base_seed_opt.unwrap_or(1);
            let seeds = seeds_opt.unwrap_or_else(|| if base_seed_opt.is_some() { 1 } else { 50 });
            let summary = sim_gen::run_fuzz_netem(seeds, duration_s, base_seed, gate);
            if gate && !summary.passed {
                std::process::exit(1);
            }
        }
        "record-trace" => {
            const USAGE: &str = "Usage: plugged-in-bench record-trace <ip:port> [--duration-s S>=1] [--tag TAG] [--out PATH]";
            let usage_err = |msg: &str| -> ! {
                eprintln!("record-trace: {msg}\n{USAGE}");
                std::process::exit(2);
            };
            let target: SocketAddr = args
                .get(2)
                .and_then(|s| s.parse().ok())
                .unwrap_or_else(|| usage_err("expected valid target <ip:port>"));
            let mut duration_s: u64 = 10;
            let mut tag = String::from("live");
            let mut out_path: Option<std::path::PathBuf> = None;
            let mut i = 3usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--duration-s" => {
                        i += 1;
                        let val: u64 = args
                            .get(i)
                            .and_then(|s| s.parse().ok())
                            .unwrap_or_else(|| usage_err("--duration-s requires an integer >= 1"));
                        if val == 0 {
                            usage_err("--duration-s must be >= 1");
                        }
                        duration_s = val;
                    }
                    "--tag" => {
                        i += 1;
                        tag = args
                            .get(i)
                            .cloned()
                            .unwrap_or_else(|| usage_err("--tag requires a value"));
                    }
                    "--out" => {
                        i += 1;
                        let p = args
                            .get(i)
                            .unwrap_or_else(|| usage_err("--out requires a file path"));
                        out_path = Some(std::path::PathBuf::from(p));
                    }
                    other => usage_err(&format!("unknown flag '{other}'")),
                }
                i += 1;
            }
            let out_path =
                out_path.unwrap_or_else(|| std::path::PathBuf::from(format!("{tag}.trace.jsonl")));
            match trace::record_live_trace(target, duration_s, &tag, &out_path) {
                Ok(tr) => {
                    let tx: u32 = tr.samples.iter().map(|s| s.tx_packets).sum();
                    let rx: u32 = tr.samples.iter().map(|s| s.rx_packets).sum();
                    let lost: u32 = tr.samples.iter().map(|s| s.lost_packets).sum();
                    println!(
                        "Recorded trace -> {} (tag={}, target={}, buckets={}, tx={}, rx={}, lost={})",
                        out_path.display(),
                        tr.header.tag,
                        tr.header.target,
                        tr.samples.len(),
                        tx,
                        rx,
                        lost
                    );
                }
                Err(err) => {
                    eprintln!("record-trace failed: {err}");
                    std::process::exit(1);
                }
            }
        }
        "replay-trace" => {
            const USAGE: &str = "Usage: plugged-in-bench replay-trace <path> [--ab-compare]";
            let usage_err = |msg: &str| -> ! {
                eprintln!("replay-trace: {msg}\n{USAGE}");
                std::process::exit(2);
            };
            let path = std::path::PathBuf::from(
                args.get(2)
                    .unwrap_or_else(|| usage_err("missing trace <path>")),
            );
            let mut ab_compare = false;
            for flag in &args[3..] {
                match flag.as_str() {
                    "--ab-compare" => ab_compare = true,
                    other => usage_err(&format!("unknown flag '{other}'")),
                }
            }
            if let Err(err) = trace::replay_trace_file(&path, ab_compare) {
                eprintln!("replay-trace failed: {err}");
                std::process::exit(1);
            }
        }
        "export-dataset" => {
            const USAGE: &str = "Usage: plugged-in-bench export-dataset [--seeds N>=1] [--duration-s S>=1] [--seed U64] [--out DIR]";
            let usage_err = |msg: &str| -> ! {
                eprintln!("export-dataset: {msg}\n{USAGE}");
                std::process::exit(2);
            };
            let mut seeds: usize = 50;
            let mut duration_s: u64 = 10;
            let mut base_seed: u64 = 1;
            let mut out_dir = std::path::PathBuf::from("dataset");
            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--seeds" => {
                        i += 1;
                        let val: usize = args
                            .get(i)
                            .and_then(|s| s.parse().ok())
                            .unwrap_or_else(|| usage_err("--seeds requires an integer >= 1"));
                        if val == 0 {
                            usage_err("--seeds must be >= 1");
                        }
                        seeds = val;
                    }
                    "--duration-s" => {
                        i += 1;
                        let val: u64 = args
                            .get(i)
                            .and_then(|s| s.parse().ok())
                            .unwrap_or_else(|| usage_err("--duration-s requires an integer >= 1"));
                        if val == 0 {
                            usage_err("--duration-s must be >= 1");
                        }
                        duration_s = val;
                    }
                    "--seed" => {
                        i += 1;
                        base_seed = args
                            .get(i)
                            .and_then(|s| s.parse().ok())
                            .unwrap_or_else(|| usage_err("--seed requires a u64"));
                    }
                    "--out" => {
                        i += 1;
                        let p = args
                            .get(i)
                            .unwrap_or_else(|| usage_err("--out requires a directory path"));
                        out_dir = std::path::PathBuf::from(p);
                    }
                    other => usage_err(&format!("unknown flag '{other}'")),
                }
                i += 1;
            }
            match trace::export_dataset(seeds, duration_s, base_seed, &out_dir) {
                Ok(summary) => {
                    println!(
                        "Exported dataset -> {} (seeds={}, train_rows={}, val_rows={})",
                        summary.out_dir.display(),
                        summary.seeds,
                        summary.train_rows,
                        summary.val_rows
                    );
                }
                Err(err) => {
                    eprintln!("export-dataset failed: {err}");
                    std::process::exit(1);
                }
            }
        }
        "analyze-trace" => match analyze::run_analyze_cli(&args[2..]) {
            Ok(code) => {
                if code != 0 {
                    std::process::exit(code);
                }
            }
            Err(err) => {
                eprintln!("analyze-trace failed: {err}");
                std::process::exit(2);
            }
        },
        "session-e2e" => match session_e2e::run_session_e2e_cli(&args[2..]) {
            Ok(code) => {
                if code != 0 {
                    std::process::exit(code);
                }
            }
            Err(err) => {
                eprintln!("session-e2e failed: {err}");
                std::process::exit(2);
            }
        },
        "chain-e2e" => match chain_e2e::run_chain_e2e_cli(&args[2..]) {
            Ok(code) => {
                if code != 0 {
                    std::process::exit(code);
                }
            }
            Err(err) => {
                eprintln!("chain-e2e failed: {err}");
                std::process::exit(2);
            }
        },
        "pifs-load" => match pifs_bench::run_pifs_load_cli(&args[2..]) {
            Ok(code) => {
                if code != 0 {
                    std::process::exit(code);
                }
            }
            Err(err) => {
                eprintln!("pifs-load failed: {err}");
                std::process::exit(2);
            }
        },
        other => {
            eprintln!("Unknown subcommand: {other}");
            eprintln!(
                "Usage: plugged-in-bench [sim|tailscale|loopback|breakdown|udp-echo|wire-floor|serve|client|load|degrade|workloads|kvm-probe|kvm-recv|kvm-send|kvm-e2e|kvm-drive|kvm-border|diagnose|transport-gate|fuzz-netem|record-trace|replay-trace|export-dataset|analyze-trace|session-e2e|chain-e2e|pifs-load|video-e2e|video-serve|video-send|suite]"
            );
            std::process::exit(2);
        }
    }
}
