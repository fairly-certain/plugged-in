//! In-process multi-flow bidirectional UDP fault-injection proxy (`UdpNetemProxy`)
//! for benchmarking real `quinn` QUIC endpoints under degraded, mobile (4G/5G),
//! café Wi-Fi, Tailscale DERP, and dynamically collapsing links — with zero sudo.
//!
//! Multiple UDP client flows (e.g. split Input + Video QUIC connections) share ONE
//! physical bottleneck token-bucket queue, accurately modeling router/cell-tower bufferbloat.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rand::Rng;
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use tokio::net::UdpSocket;
use tokio::sync::Mutex;

#[derive(Clone, Copy, Debug)]
pub struct LinkCondition {
    pub one_way_ms: f64,
    pub jitter_ms: f64,
    pub loss_prob: f64,
    pub burst_stay: f64,
    pub bandwidth_mbps: f64,
    /// Shared-channel wireless contention or deterministic periodic radio hold:
    /// - `> 0.0`: probability per packet of hitting a CSMA/CA TXOP steal or AWDL off-channel
    ///   scan pause lasting `contention_pause_ms`.
    /// - `< 0.0`: deterministic periodic radio hold/stall every `(-contention_pause_prob)` ms
    ///   lasting `contention_pause_ms` ms (e.g. `-500.0` / `100.0` for Qualcomm Wi-Fi DTIM).
    /// - `0.0`: disabled.
    pub contention_pause_prob: f64,
    /// Duration of a shared-channel contention/AWDL or periodic DTIM radio pause in milliseconds.
    pub contention_pause_ms: f64,
}

impl LinkCondition {
    pub const CAFE_WIFI: Self = Self {
        one_way_ms: 14.0,
        jitter_ms: 10.0,
        loss_prob: 0.02,
        burst_stay: 0.30,
        bandwidth_mbps: 25.0,
        contention_pause_prob: 0.0,
        contention_pause_ms: 0.0,
    };

    /// Models two+ devices / neighbor APs sharing one 5GHz Wi-Fi channel + macOS AWDL scans:
    /// periodic 6-10ms airtime freezes (CSMA/CA TXOP steals) + collision burst loss.
    pub const SHARED_CHANNEL_AWDL: Self = Self {
        one_way_ms: 4.0,
        jitter_ms: 3.0,
        loss_prob: 0.015,
        burst_stay: 0.30,
        bandwidth_mbps: 35.0,
        contention_pause_prob: 0.02,
        contention_pause_ms: 8.0,
    };

    pub const MOBILE_5G: Self = Self {
        one_way_ms: 16.0,
        jitter_ms: 6.0,
        loss_prob: 0.005,
        burst_stay: 0.20,
        bandwidth_mbps: 50.0,
        contention_pause_prob: 0.0,
        contention_pause_ms: 0.0,
    };

    pub const LTE_4G: Self = Self {
        one_way_ms: 32.0,
        jitter_ms: 16.0,
        loss_prob: 0.015,
        burst_stay: 0.25,
        bandwidth_mbps: 12.0,
        contention_pause_prob: 0.0,
        contention_pause_ms: 0.0,
    };

    pub const DERP_RELAY: Self = Self {
        one_way_ms: 42.0,
        jitter_ms: 5.0,
        loss_prob: 0.002,
        burst_stay: 0.10,
        bandwidth_mbps: 40.0,
        contention_pause_prob: 0.0,
        contention_pause_ms: 0.0,
    };

    pub const POOR_ELEVATOR: Self = Self {
        one_way_ms: 75.0,
        jitter_ms: 25.0,
        loss_prob: 0.045,
        burst_stay: 0.35,
        bandwidth_mbps: 3.0,
        contention_pause_prob: 0.03,
        contention_pause_ms: 12.0,
    };

    /// Models Qualcomm Android Wi-Fi DTIM power-save (measured on Motorola Edge 30 Neo):
    /// base 8 ms RTT (4 ms each way), 25 Mbps cap, 0% packet loss, plus periodic 100 ms
    /// radio hold/stall every 500 ms (reproducing the 95–165 ms P99 beacon cliff).
    pub const DTIM_WIFI: Self = Self {
        one_way_ms: 4.0,
        jitter_ms: 0.0,
        loss_prob: 0.0,
        burst_stay: 0.0,
        bandwidth_mbps: 25.0,
        contention_pause_prob: -500.0,
        contention_pause_ms: 100.0,
    };

    /// Convenience constructor returning the [`Self::DTIM_WIFI`] preset.
    #[allow(dead_code)]
    #[must_use]
    pub const fn dtim_wifi() -> Self {
        Self::DTIM_WIFI
    }

    /// Look up a built-in netem preset by CLI profile name.
    #[allow(dead_code)]
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "dtim" | "dtim_wifi" => Some(Self::DTIM_WIFI),
            "cafe_wifi" | "wifi_noisy" => Some(Self::CAFE_WIFI),
            "shared_channel_awdl" | "awdl" => Some(Self::SHARED_CHANNEL_AWDL),
            "mobile_5g" | "5g" => Some(Self::MOBILE_5G),
            "lte_4g" | "lte" | "4g" => Some(Self::LTE_4G),
            "derp_relay" | "derp" => Some(Self::DERP_RELAY),
            "poor_elevator" | "elevator" => Some(Self::POOR_ELEVATOR),
            _ => None,
        }
    }

    /// If this condition configures a deterministic periodic radio hold/stall,
    /// returns `Some((period, hold))`.
    #[must_use]
    pub fn periodic_hold_spec(&self) -> Option<(Duration, Duration)> {
        if self.contention_pause_prob < 0.0 && self.contention_pause_ms > 0.0 {
            let period_us = ((-self.contention_pause_prob) * 1_000.0).round() as u64;
            let hold_us = (self.contention_pause_ms * 1_000.0).round() as u64;
            if period_us > 0 && hold_us > 0 && hold_us < period_us {
                return Some((
                    Duration::from_micros(period_us),
                    Duration::from_micros(hold_us),
                ));
            }
        }
        None
    }
}

/// Returns the wake `Instant` when `now` falls inside a deterministic periodic radio hold window
/// `[period - hold, period)` of the current cycle.
fn periodic_hold_wake_at(origin: Instant, now: Instant, cond: LinkCondition) -> Option<Instant> {
    let (period, hold) = cond.periodic_hold_spec()?;
    let period_us = period.as_micros() as u64;
    let hold_us = hold.as_micros() as u64;
    let elapsed_us = now.saturating_duration_since(origin).as_micros() as u64;
    let cycle = elapsed_us / period_us;
    let phase_us = elapsed_us % period_us;
    let hold_start_us = period_us - hold_us;
    if phase_us >= hold_start_us {
        Some(origin + Duration::from_micros((cycle + 1).saturating_mul(period_us)))
    } else {
        None
    }
}

pub struct NetemHandle {
    pub listen_addr: SocketAddr,
    condition: Arc<Mutex<LinkCondition>>,
    pub dropped_bw: Arc<AtomicU64>,
    pub dropped_loss: Arc<AtomicU64>,
    pub dropped_loss_s2c: Arc<AtomicU64>,
    tasks: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
}

impl NetemHandle {
    pub async fn set_condition(&self, cond: LinkCondition) {
        *self.condition.lock().await = cond;
    }

    pub async fn abort(self) {
        let handles = self.tasks.lock().await;
        for h in handles.iter() {
            h.abort();
        }
    }
}

pub async fn spawn_udp_netem(upstream: SocketAddr, initial: LinkCondition) -> NetemHandle {
    let front = Arc::new(
        UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind netem front"),
    );
    let listen_addr = front.local_addr().unwrap();

    let condition = Arc::new(Mutex::new(initial));
    let dropped_bw = Arc::new(AtomicU64::new(0));
    let dropped_loss = Arc::new(AtomicU64::new(0));
    let dropped_loss_s2c = Arc::new(AtomicU64::new(0));
    let tasks = Arc::new(Mutex::new(Vec::new()));

    let cond_c2s = condition.clone();
    let drop_bw_c2s = dropped_bw.clone();
    let drop_loss_c2s = dropped_loss.clone();
    let drop_loss_s2c_ref = dropped_loss_s2c.clone();
    let tasks_c2s = tasks.clone();

    let main_task = tokio::spawn(async move {
        let origin = Instant::now();
        let mut rng = ChaCha8Rng::seed_from_u64(0xDEADBEEF);
        let mut in_burst = false;
        let mut next_free_tx = Instant::now();
        let mut flows: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
        let mut buf = vec![0u8; 2048];

        while let Ok((n, peer)) = front.recv_from(&mut buf).await {
            let back = if let Some(sock) = flows.get(&peer) {
                sock.clone()
            } else {
                let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                sock.connect(upstream).await.unwrap();
                let back_r = sock.clone();
                let front_r = front.clone();
                let cond_r = cond_c2s.clone();
                let drop_s2c = drop_loss_s2c_ref.clone();
                // Keep reverse-path loss and jitter independent per flow and
                // reproducible across ephemeral port assignments.
                let flow_id = flows.len() as u64;
                let rev_task = tokio::spawn(async move {
                    let mut r_rng = ChaCha8Rng::seed_from_u64(0xCAFEBABE ^ flow_id);
                    let mut rbuf = vec![0u8; 2048];
                    while let Ok(rn) = back_r.recv(&mut rbuf).await {
                        let cond = *cond_r.lock().await;
                        if cond.loss_prob > 0.0 && r_rng.random::<f64>() < cond.loss_prob * 0.5 {
                            drop_s2c.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        let jitter_us = if cond.jitter_ms > 0.0 {
                            r_rng.random_range(0.0..=(cond.jitter_ms * 1000.0)) as u64
                        } else {
                            0
                        };
                        let now_r = Instant::now();
                        let hold_delay = periodic_hold_wake_at(origin, now_r, cond)
                            .map_or(Duration::ZERO, |wake_at| {
                                wake_at.saturating_duration_since(now_r)
                            });
                        let prop =
                            Duration::from_micros((cond.one_way_ms * 1000.0) as u64 + jitter_us)
                                + hold_delay;
                        let pkt = rbuf[..rn].to_vec();
                        let dst = front_r.clone();
                        tokio::spawn(async move {
                            if !prop.is_zero() {
                                tokio::time::sleep(prop).await;
                            }
                            let _ = dst.send_to(&pkt, peer).await;
                        });
                    }
                });
                tasks_c2s.lock().await.push(rev_task);
                flows.insert(peer, sock.clone());
                sock
            };

            let cond = *cond_c2s.lock().await;

            // Gilbert-Elliott burst loss.
            if in_burst {
                if rng.random::<f64>() >= cond.burst_stay {
                    in_burst = false;
                }
            } else if cond.loss_prob > 0.0 && rng.random::<f64>() < cond.loss_prob {
                in_burst = true;
            }
            if in_burst {
                drop_loss_c2s.fetch_add(1, Ordering::Relaxed);
                continue;
            }

            // Shared-channel CSMA/CA TXOP steal / AWDL off-channel freeze OR deterministic
            // periodic DTIM radio hold: advances `next_free_tx` so ALL flows pause together!
            let now = Instant::now();
            if let Some(wake_at) = periodic_hold_wake_at(origin, now, cond) {
                if next_free_tx < wake_at {
                    next_free_tx = wake_at;
                }
            } else if cond.contention_pause_prob > 0.0
                && rng.random::<f64>() < cond.contention_pause_prob
                && next_free_tx <= now
            {
                let pause_us = (cond.contention_pause_ms * 1000.0) as u64;
                next_free_tx = now + Duration::from_micros(pause_us);
            }

            // Shared physical bottleneck token-bucket + finite 120ms router/cell queue
            // (extended by the radio hold duration during deterministic DTIM sleep so
            // buffered AP frames drain losslessly on beacon wake).
            let queue_delay = if cond.bandwidth_mbps > 0.0 {
                let tx_us = ((n as f64 * 8.0) / cond.bandwidth_mbps).max(1.0);
                let start = next_free_tx.max(now);
                let queued = start.saturating_duration_since(now);
                let max_queue = cond
                    .periodic_hold_spec()
                    .map_or(Duration::from_millis(120), |(_, hold)| {
                        hold + Duration::from_millis(120)
                    });
                if queued > max_queue {
                    drop_bw_c2s.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                next_free_tx = start + Duration::from_micros(tx_us as u64);
                queued
            } else {
                Duration::ZERO
            };

            let jitter_us = if cond.jitter_ms > 0.0 {
                rng.random_range(0.0..=(cond.jitter_ms * 1000.0)) as u64
            } else {
                0
            };
            let prop = Duration::from_micros((cond.one_way_ms * 1000.0) as u64 + jitter_us);
            let total_delay = queue_delay + prop;
            let pkt = buf[..n].to_vec();
            tokio::spawn(async move {
                if !total_delay.is_zero() {
                    tokio::time::sleep(total_delay).await;
                }
                let _ = back.send(&pkt).await;
            });
        }
    });

    tasks.lock().await.push(main_task);

    NetemHandle {
        listen_addr,
        condition,
        dropped_bw,
        dropped_loss,
        dropped_loss_s2c,
        tasks,
    }
}

/// RTT-driven AIMD Adaptive Bitrate (ABR) controller that protects interactive input
/// latency by backing off video bitrate the moment queueing delay or loss appears.
pub struct VideoAbr {
    pub current_mbps: f64,
    pub min_mbps: f64,
    pub max_mbps: f64,
    baseline_rtt_ms: f64,
    clean_streak: u32,
}

impl VideoAbr {
    pub fn new(initial_mbps: f64, min_mbps: f64, max_mbps: f64) -> Self {
        Self {
            current_mbps: initial_mbps.clamp(min_mbps, max_mbps),
            min_mbps,
            max_mbps,
            baseline_rtt_ms: f64::INFINITY,
            clean_streak: 0,
        }
    }

    pub fn on_sample(&mut self, rtt_ms: Option<f64>) -> f64 {
        match rtt_ms {
            None => {
                self.clean_streak = 0;
                self.current_mbps = (self.current_mbps * 0.6).max(self.min_mbps);
            }
            Some(rtt) => {
                if rtt < self.baseline_rtt_ms {
                    self.baseline_rtt_ms = rtt;
                } else {
                    self.baseline_rtt_ms = self.baseline_rtt_ms * 0.995 + rtt * 0.005;
                }
                let queue_inflation = rtt - self.baseline_rtt_ms;
                if queue_inflation > 18.0 {
                    self.clean_streak = 0;
                    self.current_mbps = (self.current_mbps * 0.65).max(self.min_mbps);
                } else if queue_inflation < 8.0 {
                    self.clean_streak += 1;
                    if self.clean_streak >= 10 {
                        self.clean_streak = 0;
                        self.current_mbps = (self.current_mbps + 2.0).min(self.max_mbps);
                    }
                }
            }
        }
        self.current_mbps
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dtim_wifi_periodic_100ms_hold_has_zero_packet_loss() {
        let cond = LinkCondition::dtim_wifi();
        assert_eq!(cond.loss_prob, 0.0);
        assert_eq!(cond.bandwidth_mbps, 25.0);
        assert_eq!(
            cond.periodic_hold_spec(),
            Some((Duration::from_millis(500), Duration::from_millis(100)))
        );
        assert!(LinkCondition::from_name("dtim").is_some());
        assert!(LinkCondition::from_name("dtim_wifi").is_some());

        // Spawn a lightweight UDP echo server behind `DTIM_WIFI` netem proxy.
        let echo_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind echo"));
        let echo_addr = echo_sock.local_addr().expect("echo addr");
        let echo_r = echo_sock.clone();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            while let Ok((n, peer)) = echo_r.recv_from(&mut buf).await {
                let _ = echo_r.send_to(&buf[..n], peer).await;
            }
        });

        let proxy = spawn_udp_netem(echo_addr, cond).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind client");
        client
            .connect(proxy.listen_addr)
            .await
            .expect("connect proxy");

        // Probe every 25 ms over ~1.15 s (spanning two full 500 ms DTIM cycles) using
        // concurrent send/recv so packets sent during the 100 ms radio hold queue cleanly.
        let start = Instant::now();
        let total_probes: u32 = 46;
        let mut send_times: Vec<Instant> = Vec::with_capacity(total_probes as usize);
        let mut rtts_ms: Vec<(u32, f64, u64)> = Vec::with_capacity(total_probes as usize);

        let recv_sock = Arc::new(client);
        let send_sock = recv_sock.clone();
        let mut send_times_tx = Vec::with_capacity(total_probes as usize);
        for seq in 0..total_probes {
            let target = Duration::from_millis(u64::from(seq) * 25);
            if let Some(wait) = target.checked_sub(start.elapsed()) {
                tokio::time::sleep(wait).await;
            }
            let sent_at = Instant::now();
            send_times_tx.push(sent_at);
            let _ = send_sock
                .send(&seq.to_le_bytes())
                .await
                .expect("send probe");
            // Drain any replies ready so far.
            let mut buf = [0u8; 16];
            while let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_millis(1), recv_sock.recv(&mut buf)).await
            {
                if n == 4 {
                    let rx_seq = u32::from_le_bytes(buf[..4].try_into().unwrap());
                    let rtt = sent_at
                        .max(Instant::now())
                        .saturating_duration_since(send_times_tx[rx_seq as usize])
                        .as_secs_f64()
                        * 1_000.0;
                    let sent_ms = send_times_tx[rx_seq as usize]
                        .saturating_duration_since(start)
                        .as_millis() as u64;
                    rtts_ms.push((rx_seq, rtt, sent_ms));
                }
            }
        }
        send_times.extend(send_times_tx);

        // Drain remaining in-flight replies.
        let drain_deadline = Instant::now() + Duration::from_millis(400);
        let mut buf = [0u8; 16];
        while rtts_ms.len() < total_probes as usize && Instant::now() < drain_deadline {
            if let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_millis(20), recv_sock.recv(&mut buf)).await
                && n == 4
            {
                let rx_seq = u32::from_le_bytes(buf[..4].try_into().unwrap());
                let rtt = Instant::now()
                    .saturating_duration_since(send_times[rx_seq as usize])
                    .as_secs_f64()
                    * 1_000.0;
                let sent_ms = send_times[rx_seq as usize]
                    .saturating_duration_since(start)
                    .as_millis() as u64;
                rtts_ms.push((rx_seq, rtt, sent_ms));
            }
        }

        let drop_loss = proxy.dropped_loss.load(Ordering::Relaxed);
        let drop_s2c = proxy.dropped_loss_s2c.load(Ordering::Relaxed);
        let drop_bw = proxy.dropped_bw.load(Ordering::Relaxed);

        proxy.abort().await;
        echo_task.abort();

        assert_eq!(drop_loss, 0, "DTIM_WIFI must have 0% c2s loss");
        assert_eq!(drop_s2c, 0, "DTIM_WIFI must have 0% s2c loss");
        assert_eq!(drop_bw, 0, "DTIM_WIFI must have 0 bw drops at probe rate");
        assert_eq!(
            rtts_ms.len(),
            total_probes as usize,
            "all {} probes must be received with zero packet loss",
            total_probes
        );

        let mut sorted_rtts: Vec<f64> = rtts_ms.iter().map(|&(_, r, _)| r).collect();
        sorted_rtts.sort_by(f64::total_cmp);
        let p50 = sorted_rtts[sorted_rtts.len() / 2];
        let max_rtt = *sorted_rtts.last().unwrap();

        assert!(
            (6.0..=30.0).contains(&p50),
            "expected base P50 RTT near 8 ms, got {p50:.2} ms"
        );
        assert!(
            max_rtt >= 80.0,
            "expected periodic ~100 ms radio hold cliff, got max RTT {max_rtt:.2} ms"
        );

        // Verify at least two distinct periodic hold spikes occurred in separate 500 ms cycles.
        let mut spike_cycles: Vec<u64> = rtts_ms
            .iter()
            .filter(|&&(_, rtt, _)| rtt >= 70.0)
            .map(|&(_, _, sent_ms)| sent_ms / 500)
            .collect();
        spike_cycles.sort_unstable();
        spike_cycles.dedup();
        assert!(
            spike_cycles.len() >= 2,
            "expected periodic holds in >= 2 distinct 500 ms cycles, got cycles {spike_cycles:?}"
        );
    }
}
