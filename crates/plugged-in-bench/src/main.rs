//! Tier-1 deterministic sim + Tier-2 real QUIC hardware benchmark harness for `plugged-in`.
//!
//! Subcommands:
//!   plugged-in-bench sim                                  # Tier-1 zero-alloc, netem soak, 10k stuck-keys
//!   plugged-in-bench tailscale                            # Discover Tailscale peers & direct-vs-DERP paths
//!   plugged-in-bench loopback [count]                     # Real quinn QUIC loopback RTT + rebind bench
//!   plugged-in-bench serve [bind_addr]                    # Run QUIC datagram echo server (default 0.0.0.0:24900)
//!   plugged-in-bench client <addr> [lan|tailscale] [n]    # Benchmark live peer over LAN or Tailscale

use std::alloc::{GlobalAlloc, Layout, System};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use plugged_in_protocol::{
    INPUT_EVENT_WIRE_LEN, InputEvent, InputKind, MouseAccumulator, PressedKeys, ReceiverKeyState,
};
use plugged_in_transport::{
    InMemoryLink, NetProfile, PathKind, QuicPeer, TailscalePath, discover_tailscale,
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
    let mut recv_acc = MouseAccumulator::new();
    let mut key_state = ReceiverKeyState::new();

    let mut wire = [0u8; INPUT_EVENT_WIRE_LEN];
    let mut sink: i64 = 0;

    ALLOC_COUNT.store(0, Ordering::SeqCst);
    COUNTING.store(true, Ordering::SeqCst);
    let start = Instant::now();

    for i in 1..=(N as u64) {
        let now_us = i * 1000;
        let (ax, ay) = sender_acc.push_delta(3, -2);
        let ev = InputEvent::new(i, now_us, InputKind::MouseAccum, 0, ax, ay);
        let _ = prod.push(ev);

        while let Ok(item) = cons.pop() {
            item.encode(&mut wire);
            link.send(now_us, wire);
        }

        while let Some(pkt) = link.poll_ready(now_us + 500) {
            if let Some(decoded) = InputEvent::decode(&pkt.payload) {
                match decoded.kind {
                    InputKind::MouseAccum => {
                        if let Some((dx, dy)) =
                            recv_acc.apply_remote(decoded.seq, decoded.val_a, decoded.val_b)
                        {
                            sink += (dx as i64) + (dy as i64);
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
            if receiver.pressed_keys() != sender_keys || receiver.pressed_buttons() != sender_buttons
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
    assert_eq!(hot_allocs, 0, "FAIL: hot path must perform 0 heap allocations!");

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

async fn run_serve(bind_addr: SocketAddr, qos: bool) {
    let server = QuicPeer::bind_with_qos(bind_addr, PathKind::DirectLan, qos).expect("bind QUIC server");
    println!(
        "plugged-in QUIC echo server listening on {} (NodeId={}, qos_ac_vo={})",
        server.local_addr().unwrap(),
        server.node_id(),
        qos
    );
    while let Ok(Some(session)) = server.accept().await {
        println!("Accepted peer from {}", session.remote_addr());
        tokio::spawn(async move {
            loop {
                match session.recv_input_datagram().await {
                    Ok(ev) => {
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
                    Err(_) => break,
                }
            }
        });
    }
}

async fn run_client_bench(target: SocketAddr, path: PathKind, count: u64, qos: bool) {
    let bind: SocketAddr = if target.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let client = QuicPeer::bind_with_qos(bind, path, qos).expect("bind QUIC client");
    let t0 = Instant::now();
    let session = client.connect(target, path).await.expect("connect QUIC peer");
    let handshake_ms = t0.elapsed().as_secs_f64() * 1000.0;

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

    // Measure sleep/wake rebind + first post-rebind datagram RTT.
    let rebind_t0 = Instant::now();
    client.rebind().expect("rebind UDP socket");
    let wake_ping = InputEvent::new(count + 1, origin.elapsed().as_micros() as u64, InputKind::Ping, 0, 0, 0);
    session.send_input_datagram(&wake_ping).expect("send wake ping");
    let wake_ok = tokio::time::timeout(Duration::from_millis(500), session.recv_input_datagram())
        .await
        .is_ok();
    let rebind_ms = rebind_t0.elapsed().as_secs_f64() * 1000.0;

    rtts_us.sort_unstable();
    let len = rtts_us.len().max(1);
    let p50 = rtts_us[len / 2] as f64 / 1000.0;
    let p95 = rtts_us[(len * 95) / 100] as f64 / 1000.0;
    let p99 = rtts_us[(len * 99) / 100] as f64 / 1000.0;

    println!("=== plugged-in QUIC Hardware Benchmark ===");
    println!(
        "Target: {} ({:?}) | max_datagram={:?}B | handshake={:.2}ms",
        target,
        path,
        session.max_datagram_size(),
        handshake_ms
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
        "Wake rebind() + first acked datagram: {:.2}ms (ok={})",
        rebind_ms, wake_ok
    );

    session.close();
    client.close();
}

async fn run_loopback_on_current_rt(count: u64, label: &str) {
    let server = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan)
        .expect("bind loopback server");
    let addr = server.local_addr().unwrap();
    let srv_handle = tokio::spawn(async move {
        if let Ok(Some(session)) = server.accept().await {
            while let Ok(ev) = session.recv_input_datagram().await {
                let reply = InputEvent::new(ev.seq, ev.ts_us, InputKind::Pong, 0, 0, 0);
                if session.send_input_datagram(&reply).is_err() {
                    break;
                }
            }
        }
    });
    println!("--- {label} ---");
    run_client_bench(addr, PathKind::DirectLan, count, true).await;
    srv_handle.abort();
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

fn main() {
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
            rt.block_on(run_loopback_on_current_rt(count, "QUIC loopback (current_thread)"));
        }
        "breakdown" => {
            let count = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(2_000);
            run_breakdown(count);
        }
        "serve" => {
            let bind: SocketAddr = args
                .get(2)
                .map(String::as_str)
                .unwrap_or("0.0.0.0:24900")
                .parse()
                .expect("valid bind SocketAddr");
            let qos = args.get(3).map(String::as_str) != Some("no-qos");
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(run_serve(bind, qos));
        }
        "client" => {
            let target: SocketAddr = args
                .get(2)
                .expect("usage: plugged-in-bench client <ip:port> [lan|tailscale] [count] [qos|no-qos]")
                .parse()
                .expect("valid target SocketAddr");
            let path = match args.get(3).map(String::as_str).unwrap_or("lan") {
                "tailscale" | "ts" => PathKind::Tailscale,
                _ => PathKind::DirectLan,
            };
            let count = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(1_000);
            let qos = args.get(5).map(String::as_str) != Some("no-qos");
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(run_client_bench(target, path, count, qos));
        }
        other => {
            eprintln!("Unknown subcommand: {other}");
            eprintln!("Usage: plugged-in-bench [sim|tailscale|loopback|serve|client]");
            std::process::exit(2);
        }
    }
}
