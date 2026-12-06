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
    /// Shared-channel wireless contention: probability per packet of hitting a CSMA/CA
    /// TXOP steal or periodic AWDL off-channel scan pause (0.0 = none).
    pub contention_pause_prob: f64,
    /// Duration of a shared-channel contention/AWDL airtime pause in milliseconds.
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
    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind netem front"));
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
                let rev_task = tokio::spawn(async move {
                    let mut r_rng = ChaCha8Rng::seed_from_u64(0xCAFEBABE ^ peer.port() as u64);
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
                        let prop = Duration::from_micros((cond.one_way_ms * 1000.0) as u64 + jitter_us);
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

            // Shared-channel CSMA/CA TXOP steal / AWDL off-channel freeze: advances
            // `next_free_tx` so ALL flows on this wireless channel pause together!
            let now = Instant::now();
            if cond.contention_pause_prob > 0.0
                && rng.random::<f64>() < cond.contention_pause_prob
                && next_free_tx <= now
            {
                let pause_us = (cond.contention_pause_ms * 1000.0) as u64;
                next_free_tx = now + Duration::from_micros(pause_us);
            }

            // Shared physical bottleneck token-bucket + finite 120ms router/cell queue.
            let queue_delay = if cond.bandwidth_mbps > 0.0 {
                let tx_us = ((n as f64 * 8.0) / cond.bandwidth_mbps).max(1.0);
                let start = next_free_tx.max(now);
                let queued = start.saturating_duration_since(now);
                if queued > Duration::from_millis(120) {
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
