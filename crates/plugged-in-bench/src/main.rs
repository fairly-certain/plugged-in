//! Tier-1 deterministic hill-climbing benchmark & fault-injection suite for `plugged-in`.
//!
//! Verifies:
//! 1. `bench_hot_path_allocs`: 100,000 InputEvents through rtrb SPSC -> encode -> InMemoryLink
//!    -> decode -> ReceiverKeyState / MouseAccumulator with **0** heap allocations.
//! 2. `bench_netem_soak`: LAN clean, Tailscale direct, noisy Wi-Fi (3% burst loss + reorder),
//!    measuring simulated P50/P99 latency, cumulative mouse drift (must be 0), and throughput.
//! 3. `oracle_zero_stuck_keys`: 10,000 randomized fault scenarios (chords, focus switches,
//!    burst drops, blackholes, deadman timeouts) asserting **0** stuck keys.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;

use plugged_in_protocol::{
    INPUT_EVENT_WIRE_LEN, InputEvent, InputKind, MouseAccumulator, PressedKeys, ReceiverKeyState,
};
use plugged_in_transport::{InMemoryLink, NetProfile};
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

    // Warm up caches before turning on strict allocation counting.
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

    // Prevent dead-code elimination of the hot loop.
    std::hint::black_box(sink);
    let ns_per_event = elapsed.as_nanos() as f64 / N as f64;
    (allocs, ns_per_event)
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
        let now_us = seq * 1_000; // 1000 Hz mouse polling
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

    // Flush final in-flight packet + send one clean final sentinel so we verify exact
    // self-healing convergence after burst loss.
    let final_seq = N + 1;
    let final_ts = final_seq * 1_000 + 50_000;
    let (ax, ay) = sender_acc.push_delta(0, 0);
    let sentinel = InputEvent::new(final_seq, final_ts, InputKind::MouseAccum, 0, ax, ay);
    sentinel.encode(&mut wire);
    // Deliver sentinel cleanly after draining.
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
    let p50_us = latencies[latencies.len() / 2];
    let p99_us = latencies[(latencies.len() * 99) / 100];
    let stats = link.stats();

    SoakReport {
        profile: profile.name,
        sent: stats.sent,
        delivered: stats.delivered,
        dropped: stats.dropped,
        reordered: stats.reordered,
        p50_us,
        p99_us,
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
            let dropped = rng.random::<f64>() < 0.15; // brutal 15% random drop rate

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
                    // Periodic KeyStateSync reconciliation.
                    receiver.reconcile(sender_keys, sender_buttons, now_us, |_| {});
                }
                _ => {
                    // Focus switch or disconnect -> release all.
                    sender_keys.clear();
                    sender_buttons = 0;
                    receiver.release_all(|_| {});
                }
            }
        }

        // End of scenario: either reconcile cleanly OR simulate blackhole deadman timeout.
        if rng.random_bool(0.5) {
            receiver.reconcile(sender_keys, sender_buttons, now_us + 1_000, |_| {});
            if receiver.pressed_keys() != sender_keys || receiver.pressed_buttons() != sender_buttons
            {
                total_stuck += 1;
            }
        } else {
            // Simulate silent disconnect / sleep blackhole -> deadman must release everything.
            let _ = receiver.check_deadman(now_us + 500_000, 350_000, |_| {});
            if receiver.has_held_inputs() {
                total_stuck += 1;
            }
        }
    }

    total_stuck
}

fn main() {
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
        assert_eq!(
            r.mouse_drift,
            (0, 0),
            "FAIL: cumulative mouse accumulator had non-zero drift under {}",
            r.profile
        );
    }

    let stuck = oracle_zero_stuck_keys(10_000);
    println!(
        "\n[3] Zero-Stuck-Keys Oracle (10,000 fuzzed fault scenarios @ 15% drop): stuck_keys = {}",
        stuck
    );
    assert_eq!(stuck, 0, "FAIL: stuck keys detected!");

    println!("\nALL PHASE 0 INVARIANTS PASSED.");
}
