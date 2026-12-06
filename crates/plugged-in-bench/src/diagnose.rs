//! Deep drop-cause decomposition, shared-channel Wi-Fi/AWDL contention, and
//! A/B hill-climbing comparing:
//! - BASE: 32B input + 1MB video send buffer + 30M cold start + ABRv1
//! - OPT (v4): 4x stride-interleaved `[t, t-1, t-3, t-6]` via amortized zero-alloc `InputSender`
//!   + `SeqWindow` + 48KB `SessionRole::Media` send buffer + `datagram_send_buffer_space()` backpressure
//!   + `VideoAbrV4` (jitter-floor-aware `excess_q`, silence grace window, 10ms fast cliff detector
//!   with BDP/RTT-ratio cut + `drain_until_us` pause, path-handoff `min_rtt` re-anchoring, 120/60/30 fps).

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use plugged_in_protocol::{INPUT_EVENT_WIRE_LEN, InputEvent, InputKind, SeqWindow};
use plugged_in_transport::{PathKind, QuicPeer, SessionRole};
use tokio::sync::Mutex;

use crate::netem::{LinkCondition, VideoAbr, spawn_udp_netem};

/// Jitter-floor-aware, cliff-protected Adaptive Bitrate controller (`VideoAbrV4`).
pub struct VideoAbrV4 {
    pub current_mbps: f64,
    pub min_mbps: f64,
    pub max_mbps: f64,
    in_startup: bool,
    min_rtt_window: VecDeque<(Instant, f64)>,
    ema_queue_ms: f64,
    ema_jitter_ms: f64,
    hold_until: Instant,
    clean_ticks: u32,
    prev_ce: u64,
    elevated_since: Option<Instant>,
    last_cliff_cut: Instant,
    stress_until: Instant,
}

impl VideoAbrV4 {
    pub fn new(min_mbps: f64, max_mbps: f64) -> Self {
        let now = Instant::now();
        Self {
            current_mbps: 6.0f64.clamp(min_mbps, max_mbps),
            min_mbps,
            max_mbps,
            in_startup: true,
            min_rtt_window: VecDeque::with_capacity(64),
            ema_queue_ms: 0.0,
            ema_jitter_ms: 0.0,
            hold_until: now,
            clean_ticks: 0,
            prev_ce: 0,
            elevated_since: None,
            last_cliff_cut: now - Duration::from_secs(1),
            stress_until: now,
        }
    }

    /// True while link is experiencing queue spikes, cliff collapse, or radio fades;
    /// signals the input sender to widen its 4-slot redundancy stride (`[0,2,6,14]`).
    pub fn is_stressed(&self, now: Instant) -> bool {
        now < self.stress_until
    }

    fn min_rtt(&self) -> f64 {
        self.min_rtt_window
            .iter()
            .map(|&(_, v)| v)
            .fold(f64::INFINITY, f64::min)
    }

    /// 10ms fast cliff detector: runs on every input tick (bypassing 50ms batch & EMA lag).
    /// Returns `Some(drain_pause_ms)` when an emergency BDP/RTT-ratio cut fires.
    pub fn check_fast_cliff(
        &mut self,
        now: Instant,
        latest_rtt_ms: Option<f64>,
        silence_ms: f64,
    ) -> Option<u64> {
        let min_rtt = self.min_rtt();
        if !min_rtt.is_finite() || now.duration_since(self.last_cliff_cut) < Duration::from_millis(60) {
            return None;
        }
        let q_inst = latest_rtt_ms.map(|r| (r - min_rtt).max(0.0)).unwrap_or(0.0);
        let cliff_q = (0.8 * min_rtt).max(35.0);
        let cliff_silence = min_rtt + (0.6 * min_rtt).max(45.0);

        if q_inst > cliff_q || silence_ms > cliff_silence {
            self.in_startup = false;
            self.clean_ticks = 0;
            self.last_cliff_cut = now;
            self.stress_until = now + Duration::from_millis(1500);
            let eff_q = q_inst.max(silence_ms - min_rtt).max(35.0);
            let severe = q_inst > cliff_q * 1.4 || silence_ms > cliff_silence;
            let ratio = if severe {
                (min_rtt / (min_rtt + eff_q * 1.6)).clamp(0.12, 0.35)
            } else {
                (min_rtt / (min_rtt + eff_q)).clamp(0.18, 0.48)
            };
            self.current_mbps = (self.current_mbps * ratio).max(self.min_mbps);
            let hold_ms = (2.0 * min_rtt).clamp(200.0, 450.0) as u64;
            self.hold_until = now + Duration::from_millis(hold_ms);
            let drain_ms = if severe {
                (eff_q * 0.90).clamp(40.0, 100.0) as u64
            } else {
                (eff_q * 0.75).clamp(25.0, 75.0) as u64
            };
            return Some(drain_ms);
        }
        None
    }

    /// 50ms normal ABR tick with jitter-floor subtraction, silence grace window,
    /// and cellular path-handoff `min_rtt` re-anchoring.
    pub fn on_tick(
        &mut self,
        now: Instant,
        batch: &[f64],
        silence_ms: f64,
        congestion_events: u64,
    ) -> f64 {
        let delta_ce = congestion_events.saturating_sub(self.prev_ce);
        self.prev_ce = congestion_events;

        if !batch.is_empty() {
            let batch_min = batch.iter().copied().fold(f64::INFINITY, f64::min);
            let batch_max = batch.iter().copied().fold(0.0f64, f64::max);
            let spread = (batch_max - batch_min).max(0.0);
            self.ema_jitter_ms = if self.ema_jitter_ms == 0.0 {
                spread
            } else {
                0.85 * self.ema_jitter_ms + 0.15 * spread
            };

            self.min_rtt_window.push_back((now, batch_min));
            while let Some(&(ts, _)) = self.min_rtt_window.front() {
                if now.duration_since(ts) > Duration::from_secs(10) {
                    self.min_rtt_window.pop_front();
                } else {
                    break;
                }
            }

            let mut min_rtt = self.min_rtt();

            // Path-handoff `min_rtt` re-anchoring: if base RTT jumped >40ms for >600ms
            // while video is already near floor, the physical link changed (e.g., 5G -> elevator).
            if batch_min > min_rtt + 40.0 && self.current_mbps <= self.min_mbps * 1.5 {
                let since = *self.elevated_since.get_or_insert(now);
                if now.duration_since(since) > Duration::from_millis(600) {
                    self.min_rtt_window.clear();
                    self.min_rtt_window.push_back((now, batch_min));
                    min_rtt = batch_min;
                    self.ema_queue_ms = 0.0;
                    self.elevated_since = None;
                }
            } else {
                self.elevated_since = None;
            }

            let q = (batch_min - min_rtt).max(0.0);
            self.ema_queue_ms = 0.70 * self.ema_queue_ms + 0.30 * q;
            // Subtract half of measured radio jitter spread so normal LTE/Wi-Fi jitter
            // does not trigger false cuts or block ramp-up!
            let excess_q = (self.ema_queue_ms - 0.5 * self.ema_jitter_ms).max(0.0);

            if excess_q > 22.0 || (delta_ce > 0 && excess_q > 12.0) {
                self.in_startup = false;
                self.clean_ticks = 0;
                self.stress_until = now + Duration::from_millis(1200);
                let beta = if excess_q > 40.0 { 0.50 } else { 0.78 };
                self.current_mbps = (self.current_mbps * beta).max(self.min_mbps);
                let hold_ms = (2.0 * min_rtt).clamp(180.0, 400.0) as u64;
                self.hold_until = now + Duration::from_millis(hold_ms);
            } else if now >= self.hold_until && excess_q < 10.0 {
                self.clean_ticks += 1;
                if self.in_startup && self.clean_ticks >= 2 {
                    self.clean_ticks = 0;
                    self.current_mbps = (self.current_mbps * 1.25).min(self.max_mbps);
                } else if !self.in_startup && excess_q < 6.0 && self.clean_ticks >= 3 {
                    self.clean_ticks = 0;
                    let step = (0.12 * self.current_mbps).clamp(0.6, 1.5);
                    self.current_mbps = (self.current_mbps + step).min(self.max_mbps);
                }
            }
        } else {
            // Silence grace window: ignore a single empty 50ms jitter-bunched tick!
            let min_rtt = self.min_rtt();
            let grace_ms = if min_rtt.is_finite() {
                (min_rtt * 1.6).max(120.0)
            } else {
                160.0
            };
            if silence_ms > grace_ms {
                self.in_startup = false;
                self.clean_ticks = 0;
                self.stress_until = now + Duration::from_millis(1500);
                self.current_mbps = (self.current_mbps * 0.50).max(self.min_mbps);
                self.hold_until = now + Duration::from_millis(250);
            }
        }

        self.current_mbps
    }
}

#[derive(Default)]
struct ServerInputStats {
    seen: SeqWindow,
    direct_hits: u64,
    recovered_hits: u64,
}

#[derive(Clone, Debug)]
pub struct DiagnoseResult {
    pub vid_mbps: f64,
    pub bw_drops: u64,
    pub unrecovered_loss_pct: f64,
    pub p99_ms: f64,
}

#[allow(clippy::too_many_arguments)]
async fn run_diagnosed_case(
    label: &str,
    initial: LinkCondition,
    dynamic_collapse: bool,
    interference_mbps: f64,
    opt_v4: bool,
    duration_secs: u64,
) -> DiagnoseResult {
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
                    let len = bytes.len();
                    if (INPUT_EVENT_WIRE_LEN..=INPUT_EVENT_WIRE_LEN * 4).contains(&len)
                        && len % INPUT_EVENT_WIRE_LEN == 0
                    {
                        if let Some(primary) = InputEvent::decode(&bytes[..INPUT_EVENT_WIRE_LEN]) {
                            {
                                let mut st = stats.lock().await;
                                if opt_v4 && len > INPUT_EVENT_WIRE_LEN {
                                    for chunk in bytes[INPUT_EVENT_WIRE_LEN..]
                                        .chunks_exact(INPUT_EVENT_WIRE_LEN)
                                        .rev()
                                    {
                                        if let Some(prev) = InputEvent::decode(chunk) {
                                            if st.seen.mark_seen(prev.seq) {
                                                st.recovered_hits += 1;
                                            }
                                        }
                                    }
                                }
                                if st.seen.mark_seen(primary.seq) {
                                    st.direct_hits += 1;
                                }
                            }
                            let reply = InputEvent::new(
                                primary.seq,
                                primary.ts_us,
                                InputKind::Pong,
                                0,
                                0,
                                0,
                            );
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
    let input_sess = input_peer
        .connect_with_role(proxy_addr, PathKind::Tailscale, SessionRole::Input)
        .await
        .unwrap();
    let video_role = if opt_v4 {
        SessionRole::Media
    } else {
        SessionRole::Input
    };
    let video_sess = video_peer
        .connect_with_role(proxy_addr, PathKind::Tailscale, video_role)
        .await
        .unwrap();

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

    let origin = Instant::now();
    let max_mbps = 30.0f64;
    let init_mbps = if opt_v4 { 6.0 } else { max_mbps };
    let live_mbps_bits = Arc::new(AtomicU64::new(init_mbps.to_bits()));
    let drain_until_us = Arc::new(AtomicU64::new(0));
    let vid_mbps_reader = live_mbps_bits.clone();
    let vid_drain_reader = drain_until_us.clone();
    let slice_bytes = video_sess
        .max_datagram_size()
        .unwrap_or(1120)
        .saturating_sub(16)
        .min(1120);
    let slice_payload = Bytes::from(vec![0xCDu8; slice_bytes]);
    let video_sess_stats = video_sess.clone();

    let video_task = tokio::spawn(async move {
        let mut sent_slices = 0u64;
        let end_at = Duration::from_secs(duration_secs);
        let mut next_frame = Duration::ZERO;

        while origin.elapsed() < end_at {
            if let Some(wait) = next_frame.checked_sub(origin.elapsed()) {
                tokio::time::sleep(wait).await;
            }
            let mbps = f64::from_bits(vid_mbps_reader.load(Ordering::Relaxed));
            let (fps, sub_ticks) = if opt_v4 {
                if mbps >= 10.0 {
                    (120.0, 8usize)
                } else if mbps >= 4.0 {
                    (60.0, 4usize)
                } else {
                    (30.0, 2usize)
                }
            } else {
                (120.0, 8usize)
            };
            let frame_us = (1_000_000.0 / fps) as u64;
            let bytes_per_frame = ((mbps * 1_000_000.0 / 8.0) / fps).round() as usize;
            let slices = (bytes_per_frame / slice_bytes).max(1);

            let mut sent_in_frame = 0usize;
            for tick in 0..sub_ticks {
                let target_sent = ((tick + 1) * slices) / sub_ticks;
                while sent_in_frame < target_sent {
                    // Respect cliff drain pause + local 48KB send-buffer backpressure!
                    let now_us = origin.elapsed().as_micros() as u64;
                    let paused = opt_v4 && now_us < vid_drain_reader.load(Ordering::Relaxed);
                    let backpressured =
                        opt_v4 && video_sess.datagram_send_buffer_space() < 24 * 1024;
                    if !paused && !backpressured {
                        if video_sess.send_raw_datagram(slice_payload.clone()).is_ok() {
                            sent_slices += 1;
                        }
                    }
                    sent_in_frame += 1;
                }
                if tick + 1 < sub_ticks {
                    let sub_target = next_frame
                        + Duration::from_micros(((tick as u64 + 1) * frame_us) / sub_ticks as u64);
                    if let Some(wait) = sub_target.checked_sub(origin.elapsed()) {
                        tokio::time::sleep(wait).await;
                    }
                }
            }
            next_frame += Duration::from_micros(frame_us);
        }
        (sent_slices, origin.elapsed().as_secs_f64())
    });

    let rtts_us = Arc::new(Mutex::new(Vec::<u64>::new()));
    let recent_batch = Arc::new(Mutex::new(Vec::<f64>::new()));
    let latest_rtt_bits = Arc::new(AtomicU64::new(0));
    let last_pong_us = Arc::new(AtomicU64::new(0));

    let recv_sess = input_sess.clone();
    let rtts_writer = rtts_us.clone();
    let batch_writer = recent_batch.clone();
    let latest_writer = latest_rtt_bits.clone();
    let last_pong_writer = last_pong_us.clone();
    let pong_task = tokio::spawn(async move {
        while let Ok(pong) = recv_sess.recv_input_datagram().await {
            let now_us = origin.elapsed().as_micros() as u64;
            let rtt_us = now_us.saturating_sub(pong.ts_us);
            let rtt_ms = rtt_us as f64 / 1000.0;
            rtts_writer.lock().await.push(rtt_us);
            batch_writer.lock().await.push(rtt_ms);
            latest_writer.store(rtt_ms.to_bits(), Ordering::Relaxed);
            last_pong_writer.store(now_us, Ordering::Relaxed);
        }
    });

    let mut abr_v1 = VideoAbr::new(max_mbps, 1.5, max_mbps);
    let mut abr_v4 = VideoAbrV4::new(0.75, max_mbps);
    let mut input_sender = input_sess.input_sender();
    let total_input_pkts = duration_secs * 100;
    let mut history: [Option<InputEvent>; 16] = [None; 16];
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

        let now_us = origin.elapsed().as_micros() as u64;
        let ev = InputEvent::new(seq, now_us, InputKind::Ping, 0, 0, 0);

        for i in (1..16).rev() {
            history[i] = history[i - 1];
        }
        history[0] = Some(ev);

        if opt_v4 {
            let offsets = if abr_v4.is_stressed(Instant::now()) {
                [0, 2, 6, 14]
            } else {
                [0, 1, 3, 6]
            };
            let mut bundle = Vec::with_capacity(4);
            for offset in offsets {
                if let Some(item) = history[offset] {
                    bundle.push(item);
                }
            }
            let _ = input_sender.send_bundle(&bundle);

            // 10ms fast cliff watchdog!
            let lp = last_pong_us.load(Ordering::Relaxed);
            let silence_ms = if lp > 0 {
                now_us.saturating_sub(lp) as f64 / 1000.0
            } else {
                0.0
            };
            let latest_bits = latest_rtt_bits.load(Ordering::Relaxed);
            let latest = (latest_bits != 0).then(|| f64::from_bits(latest_bits));
            if let Some(drain_ms) = abr_v4.check_fast_cliff(Instant::now(), latest, silence_ms) {
                live_mbps_bits.store(abr_v4.current_mbps.to_bits(), Ordering::Relaxed);
                drain_until_us.store(now_us + drain_ms * 1000, Ordering::Relaxed);
            }
        } else {
            let _ = input_sess.send_input_datagram(&ev);
        }

        // 50ms normal ABR tick.
        if seq % 5 == 0 {
            let batch: Vec<f64> = {
                let mut guard = recent_batch.lock().await;
                std::mem::take(&mut *guard)
            };
            let lp = last_pong_us.load(Ordering::Relaxed);
            let silence_ms = if lp > 0 {
                now_us.saturating_sub(lp) as f64 / 1000.0
            } else {
                0.0
            };
            let next_mbps = if opt_v4 {
                let st = video_sess_stats.stats();
                abr_v4.on_tick(Instant::now(), &batch, silence_ms, st.path.congestion_events)
            } else {
                if batch.is_empty() && seq <= 15 {
                    continue;
                }
                abr_v1.on_sample(batch.last().copied())
            };
            live_mbps_bits.store(next_mbps.to_bits(), Ordering::Relaxed);
        }
    }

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

    DiagnoseResult {
        vid_mbps: avg_mbps,
        bw_drops,
        unrecovered_loss_pct: loss_pct,
        p99_ms: p99,
    }
}

pub async fn run_diagnose_suite() -> (DiagnoseResult, DiagnoseResult, DiagnoseResult, DiagnoseResult) {
    println!("=== plugged-in Drop-Decomposition, Shared-Channel Contention & Hill-Climb A/B (v4) ===\n");

    let probe_in = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
    let probe_vid = QuicPeer::bind_with_traffic_class(
        "127.0.0.1:0".parse().unwrap(),
        PathKind::DirectLan,
        plugged_in_transport::TrafficClass::InteractiveVideo,
    )
    .unwrap();
    println!(
        "  OS Kernel Buffer Probe -> Input: snd={}KB rcv={}KB | Media: snd={}KB rcv={}KB\n",
        probe_in.granted_buffers().send_bytes / 1024,
        probe_in.granted_buffers().recv_bytes / 1024,
        probe_vid.granted_buffers().send_bytes / 1024,
        probe_vid.granted_buffers().recv_bytes / 1024,
    );
    probe_in.close();
    probe_vid.close();

    let _ = run_diagnosed_case("lte_4g        | BASE (32B + ABRv1)", LinkCondition::LTE_4G, false, 0.0, false, 5).await;
    let lte_opt = run_diagnosed_case("lte_4g        | OPTv4(4xStr+ABRv4)", LinkCondition::LTE_4G, false, 0.0, true, 5).await;

    let _ = run_diagnosed_case("wifi+15M_bg   | BASE (32B + ABRv1)", LinkCondition::CAFE_WIFI, false, 15.0, false, 5).await;
    let wifi_opt = run_diagnosed_case("wifi+15M_bg   | OPTv4(4xStr+ABRv4)", LinkCondition::CAFE_WIFI, false, 15.0, true, 5).await;

    let _ = run_diagnosed_case("shared_ch_awdl| BASE (32B + ABRv1)", LinkCondition::SHARED_CHANNEL_AWDL, false, 8.0, false, 5).await;
    let chan_opt = run_diagnosed_case("shared_ch_awdl| OPTv4(4xStr+ABRv4)", LinkCondition::SHARED_CHANNEL_AWDL, false, 8.0, true, 5).await;

    let _ = run_diagnosed_case("elevator      | BASE (32B + ABRv1)", LinkCondition::MOBILE_5G, true, 0.0, false, 5).await;
    let elev_opt = run_diagnosed_case("elevator      | OPTv4(4xStr+ABRv4)", LinkCondition::MOBILE_5G, true, 0.0, true, 5).await;

    (lte_opt, wifi_opt, chan_opt, elev_opt)
}
