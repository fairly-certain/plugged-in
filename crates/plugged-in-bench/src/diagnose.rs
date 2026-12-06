//! Deep drop-cause decomposition, cross-traffic interference simulation, and
//! A/B hill-climbing for redundant 64B input recovery + `VideoAbrV2`.

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use plugged_in_protocol::{INPUT_EVENT_WIRE_LEN, InputEvent, InputKind};
use plugged_in_transport::{PathKind, QuicPeer};
use tokio::sync::Mutex;

use crate::netem::{LinkCondition, VideoAbr, spawn_udp_netem};

/// Upgraded AIMD + Queue-Gradient Adaptive Bitrate controller (`VideoAbrV2`):
/// - Reacts on tighter queue-inflation threshold (>10ms instead of >18ms)
/// - Emergency 50% multiplicative cut on severe inflation (>30ms) or packet drop
/// - Consecutive-drop fast-floor to protect interactive input during sudden link collapse
pub struct VideoAbrV2 {
    pub current_mbps: f64,
    pub min_mbps: f64,
    pub max_mbps: f64,
    baseline_rtt_ms: f64,
    clean_streak: u32,
    consec_drops: u32,
}

impl VideoAbrV2 {
    pub fn new(initial_mbps: f64, min_mbps: f64, max_mbps: f64) -> Self {
        Self {
            current_mbps: initial_mbps.clamp(min_mbps, max_mbps),
            min_mbps,
            max_mbps,
            baseline_rtt_ms: f64::INFINITY,
            clean_streak: 0,
            consec_drops: 0,
        }
    }

    pub fn on_sample(&mut self, rtt_ms: Option<f64>) -> f64 {
        match rtt_ms {
            None => {
                self.clean_streak = 0;
                self.consec_drops += 1;
                let factor = if self.consec_drops >= 2 { 0.35 } else { 0.50 };
                self.current_mbps = (self.current_mbps * factor).max(self.min_mbps);
            }
            Some(rtt) => {
                self.consec_drops = 0;
                if rtt < self.baseline_rtt_ms {
                    self.baseline_rtt_ms = rtt;
                } else {
                    self.baseline_rtt_ms = self.baseline_rtt_ms * 0.995 + rtt * 0.005;
                }
                let inflation = rtt - self.baseline_rtt_ms;
                if inflation > 30.0 {
                    self.clean_streak = 0;
                    self.current_mbps = (self.current_mbps * 0.50).max(self.min_mbps);
                } else if inflation > 10.0 {
                    self.clean_streak = 0;
                    self.current_mbps = (self.current_mbps * 0.72).max(self.min_mbps);
                } else if inflation < 6.0 {
                    self.clean_streak += 1;
                    if self.clean_streak >= 8 {
                        self.clean_streak = 0;
                        self.current_mbps = (self.current_mbps + 2.5).min(self.max_mbps);
                    }
                }
            }
        }
        self.current_mbps
    }
}

#[derive(Default)]
struct ServerInputStats {
    seen_seqs: HashSet<u64>,
    direct_hits: u64,
    recovered_hits: u64,
}

#[allow(clippy::too_many_arguments)]
async fn run_diagnosed_case(
    label: &str,
    initial: LinkCondition,
    dynamic_collapse: bool,
    interference_mbps: f64,
    redundant_recovery: bool,
    use_abr_v2: bool,
    duration_secs: u64,
) {
    let srv_stats = Arc::new(Mutex::new(ServerInputStats::default()));
    let srv_stats_clone = srv_stats.clone();

    let server = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::Tailscale).unwrap();
    let srv_addr = server.local_addr().unwrap();
    let srv_task = tokio::spawn(async move {
        loop {
            let Ok(Some(session)) = server.accept().await else {
                break;
            };
            let stats = srv_stats_clone.clone();
            tokio::spawn(async move {
                while let Ok(bytes) = session.recv_raw_datagram().await {
                    if bytes.len() == INPUT_EVENT_WIRE_LEN
                        || bytes.len() == INPUT_EVENT_WIRE_LEN * 2
                    {
                        if let Some(ev) = InputEvent::decode(&bytes[..INPUT_EVENT_WIRE_LEN]) {
                            {
                                let mut st = stats.lock().await;
                                if st.seen_seqs.insert(ev.seq) {
                                    st.direct_hits += 1;
                                }
                                // Decode redundant backup slot `[32..64]` if enabled!
                                if redundant_recovery && bytes.len() == INPUT_EVENT_WIRE_LEN * 2 {
                                    if let Some(prev) =
                                        InputEvent::decode(&bytes[INPUT_EVENT_WIRE_LEN..])
                                    {
                                        if st.seen_seqs.insert(prev.seq) {
                                            st.recovered_hits += 1;
                                        }
                                    }
                                }
                            }
                            let reply =
                                InputEvent::new(ev.seq, ev.ts_us, InputKind::Pong, 0, 0, 0);
                            let _ = session.send_input_datagram(&reply);
                        }
                    }
                }
            });
        }
    });

    let proxy = spawn_udp_netem(srv_addr, initial).await;
    let proxy_addr = proxy.listen_addr;

    let input_peer = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::Tailscale).unwrap();
    let video_peer = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::Tailscale).unwrap();
    let input_sess = input_peer.connect(proxy_addr, PathKind::Tailscale).await.unwrap();
    let video_sess = video_peer.connect(proxy_addr, PathKind::Tailscale).await.unwrap();

    // Optional competing household cross-traffic flow sharing the EXACT same bottleneck!
    let cross_peer_opt = if interference_mbps > 0.0 {
        let cp = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::Tailscale).unwrap();
        let cs = cp.connect(proxy_addr, PathKind::Tailscale).await.unwrap();
        let payload = Bytes::from(vec![0xEEu8; 1100]);
        let task = tokio::spawn(async move {
            let start = Instant::now();
            let slices_per_tick =
                (((interference_mbps * 1_000_000.0 / 8.0) / 100.0) / 1100.0).round() as usize;
            for tick in 0..(duration_secs * 100) {
                let target = Duration::from_millis(tick * 10);
                if let Some(w) = target.checked_sub(start.elapsed()) {
                    tokio::time::sleep(w).await;
                }
                for _ in 0..slices_per_tick.max(1) {
                    let _ = cs.send_raw_datagram(payload.clone());
                }
            }
        });
        Some((cp, task))
    } else {
        None
    };

    let target_mbps = 30.0f64;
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

    // Dedicated async pong receiver so late pongs NEVER desync the sender!
    let origin = Instant::now();
    let rtts_us = Arc::new(Mutex::new(Vec::<u64>::new()));
    let latest_rtt_bits = Arc::new(AtomicU64::new(0));
    let pong_count = Arc::new(AtomicU64::new(0));

    let recv_sess = input_sess.clone();
    let rtts_writer = rtts_us.clone();
    let latest_rtt_writer = latest_rtt_bits.clone();
    let pong_counter = pong_count.clone();
    let pong_task = tokio::spawn(async move {
        while let Ok(pong) = recv_sess.recv_input_datagram().await {
            let now_us = origin.elapsed().as_micros() as u64;
            let rtt_us = now_us.saturating_sub(pong.ts_us);
            rtts_writer.lock().await.push(rtt_us);
            latest_rtt_writer.store((rtt_us as f64 / 1000.0).to_bits(), Ordering::Relaxed);
            pong_counter.fetch_add(1, Ordering::Relaxed);
        }
    });

    // Realistic 100 Hz fire-and-forget input stream (does not stall on RTT!).
    let mut abr_v1 = VideoAbr::new(target_mbps, 1.5, target_mbps);
    let mut abr_v2 = VideoAbrV2::new(target_mbps, 1.5, target_mbps);
    let total_input_pkts = duration_secs * 100;
    let mut prev_ev: Option<InputEvent> = None;
    let mut last_pong_seen = 0u64;
    let mut phase = 0u8;

    for seq in 1..=total_input_pkts {
        let tick_target = Duration::from_millis(seq * 10);
        if let Some(wait) = tick_target.checked_sub(origin.elapsed()) {
            tokio::time::sleep(wait).await;
        }
        if dynamic_collapse {
            let secs = origin.elapsed().as_secs_f64();
            if phase == 0 && secs >= 1.5 {
                proxy.set_condition(LinkCondition::POOR_ELEVATOR).await;
                phase = 1;
            } else if phase == 1 && secs >= 3.5 {
                proxy.set_condition(LinkCondition::MOBILE_5G).await;
                phase = 2;
            }
        }

        let send_us = origin.elapsed().as_micros() as u64;
        let ev = InputEvent::new(seq, send_us, InputKind::Ping, 0, 0, 0);
        if redundant_recovery {
            let _ = input_sess.send_redundant_input_datagram(&ev, prev_ev.as_ref());
        } else {
            let _ = input_sess.send_input_datagram(&ev);
        }
        prev_ev = Some(ev);

        // Update ABR every 50ms (every 5th input tick).
        if seq % 5 == 0 {
            let cur_pongs = pong_count.load(Ordering::Relaxed);
            let sample = if cur_pongs > last_pong_seen {
                last_pong_seen = cur_pongs;
                Some(f64::from_bits(latest_rtt_bits.load(Ordering::Relaxed)))
            } else if seq > 15 {
                None
            } else {
                continue;
            };
            let next_mbps = if use_abr_v2 {
                abr_v2.on_sample(sample)
            } else {
                abr_v1.on_sample(sample)
            };
            live_mbps_bits.store(next_mbps.to_bits(), Ordering::Relaxed);
        }
    }

    // Drain in-flight pongs for 250ms.
    tokio::time::sleep(Duration::from_millis(250)).await;
    let (sent_slices, elapsed) = video_task.await.unwrap();
    let avg_mbps = (sent_slices as f64 * slice_bytes as f64 * 8.0) / (elapsed * 1_000_000.0);

    let st = srv_stats.lock().await;
    let direct = st.direct_hits;
    let recovered = st.recovered_hits;
    let delivered = direct + recovered;
    let unrecovered = total_input_pkts.saturating_sub(delivered);
    let loss_pct = (unrecovered as f64 / total_input_pkts as f64) * 100.0;

    let mut rtts = rtts_us.lock().await.clone();
    rtts.sort_unstable();
    let len = rtts.len().max(1);
    let p50 = rtts.get(len / 2).copied().unwrap_or(0) as f64 / 1000.0;
    let p99 = rtts.get((len * 99) / 100).copied().unwrap_or(0) as f64 / 1000.0;

    let bw_drops = proxy.dropped_bw.load(Ordering::Relaxed);
    let radio_c2s = proxy.dropped_loss.load(Ordering::Relaxed);
    let radio_s2c = proxy.dropped_loss_s2c.load(Ordering::Relaxed);

    println!(
        "  {:34} | vid={:4.1}M bw_drop={:<4} radio={}/{} | input: direct={:<3} recov={:<2} LOST={:<2} ({:4.2}%) | RTT P50={:5.1}ms P99={:5.1}ms",
        label,
        avg_mbps,
        bw_drops,
        radio_c2s,
        radio_s2c,
        direct,
        recovered,
        unrecovered,
        loss_pct,
        p50,
        p99,
    );

    pong_task.abort();
    if let Some((cp, ct)) = cross_peer_opt {
        ct.abort();
        cp.close();
    }
    input_sess.close();
    input_peer.close();
    video_peer.close();
    proxy.abort().await;
    srv_task.abort();
}

pub async fn run_diagnose_suite() {
    println!("=== plugged-in Drop-Decomposition, Cross-Traffic Interference & Hill-Climb A/B ===\n");

    // 1. 4G LTE (12 Mbps, 32ms 1-way, 1.5% burst loss)
    run_diagnosed_case("lte_4g       | BASE (32B + ABRv1)", LinkCondition::LTE_4G, false, 0.0, false, false, 5).await;
    run_diagnosed_case("lte_4g       | OPT  (64B + ABRv2)", LinkCondition::LTE_4G, false, 0.0, true, true, 5).await;

    // 2. Café Wi-Fi + 15 Mbps Competing Household Download Interference (25M link!)
    run_diagnosed_case("wifi+15M_bg  | BASE (32B + ABRv1)", LinkCondition::CAFE_WIFI, false, 15.0, false, false, 5).await;
    run_diagnosed_case("wifi+15M_bg  | OPT  (64B + ABRv2)", LinkCondition::CAFE_WIFI, false, 15.0, true, true, 5).await;

    // 3. Elevator Collapse (50M -> 3M @ 4.5% burst loss -> 50M)
    run_diagnosed_case("elevator     | BASE (32B + ABRv1)", LinkCondition::MOBILE_5G, true, 0.0, false, false, 5).await;
    run_diagnosed_case("elevator     | OPT  (64B + ABRv2)", LinkCondition::MOBILE_5G, true, 0.0, true, true, 5).await;
}
