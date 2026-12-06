//! Zero-allocation deterministic network fault-injection simulator (`InMemoryLink`).
//!
//! Models LAN, Tailscale direct, noisy Wi-Fi (burst loss + jitter + reordering),
//! and sleep/wake blackholes without spawning threads or allocating on the hot path.

use plugged_in_protocol::INPUT_EVENT_WIRE_LEN;
use rand::Rng;
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;

/// Pre-defined network condition profiles for Tier-1 hill-climbing.
#[derive(Clone, Copy, Debug)]
pub struct NetProfile {
    pub name: &'static str,
    /// Base one-way propagation latency in microseconds.
    pub base_latency_us: u64,
    /// Maximum uniform jitter added on top of base latency in microseconds.
    pub jitter_us: u64,
    /// Probability (0.0..=1.0) of entering a packet-loss burst.
    pub loss_prob: f64,
    /// Probability (0.0..=1.0) of staying in a burst drop state (Gilbert-Elliott).
    pub burst_stay_prob: f64,
    /// Probability (0.0..=1.0) that a packet is delayed extra so it arrives reordered.
    pub reorder_prob: f64,
}

impl NetProfile {
    pub const LAN_CLEAN: Self = Self {
        name: "lan_clean",
        base_latency_us: 150,
        jitter_us: 80,
        loss_prob: 0.0,
        burst_stay_prob: 0.0,
        reorder_prob: 0.0,
    };

    pub const TAILSCALE_DIRECT: Self = Self {
        name: "tailscale_direct",
        base_latency_us: 900,
        jitter_us: 350,
        loss_prob: 0.001,
        burst_stay_prob: 0.1,
        reorder_prob: 0.001,
    };

    pub const WIFI_NOISY: Self = Self {
        name: "wifi_noisy",
        base_latency_us: 3_500,
        jitter_us: 4_500,
        loss_prob: 0.03,
        burst_stay_prob: 0.35,
        reorder_prob: 0.015,
    };
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SimStats {
    pub sent: u64,
    pub delivered: u64,
    pub dropped: u64,
    pub reordered: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct PacketDelivery {
    pub deliver_at_us: u64,
    pub payload: [u8; INPUT_EVENT_WIRE_LEN],
}

/// Fixed-capacity, zero-allocation in-memory datagram link with deterministic RNG.
pub struct InMemoryLink {
    profile: NetProfile,
    rng: ChaCha8Rng,
    in_burst_drop: bool,
    blackhole_until_us: u64,
    queue: Vec<PacketDelivery>,
    stats: SimStats,
}

impl InMemoryLink {
    /// Allocate queue capacity up front so subsequent `send`/`poll` calls perform 0 heap allocs.
    pub fn with_capacity(profile: NetProfile, seed: u64, capacity: usize) -> Self {
        Self {
            profile,
            rng: ChaCha8Rng::seed_from_u64(seed),
            in_burst_drop: false,
            blackhole_until_us: 0,
            queue: Vec::with_capacity(capacity),
            stats: SimStats::default(),
        }
    }

    pub const fn profile(&self) -> NetProfile {
        self.profile
    }

    pub const fn stats(&self) -> SimStats {
        self.stats
    }

    /// Drop 100% of packets until `until_us` (simulates OS sleep or Wi-Fi roam blackhole).
    pub fn set_blackhole_until(&mut self, until_us: u64) {
        self.blackhole_until_us = until_us;
    }

    /// Enqueue a 32-byte datagram at `now_us`. Never allocates when within initial capacity.
    #[inline]
    pub fn send(&mut self, now_us: u64, payload: [u8; INPUT_EVENT_WIRE_LEN]) {
        self.stats.sent += 1;

        if now_us < self.blackhole_until_us {
            self.stats.dropped += 1;
            return;
        }

        // Gilbert-Elliott 2-state burst loss model.
        if self.in_burst_drop {
            if self.rng.random::<f64>() >= self.profile.burst_stay_prob {
                self.in_burst_drop = false;
            }
        } else if self.profile.loss_prob > 0.0 && self.rng.random::<f64>() < self.profile.loss_prob {
            self.in_burst_drop = true;
        }

        if self.in_burst_drop {
            self.stats.dropped += 1;
            return;
        }

        let jitter = if self.profile.jitter_us > 0 {
            self.rng.random_range(0..=self.profile.jitter_us)
        } else {
            0
        };
        let mut delay = self.profile.base_latency_us + jitter;

        if self.profile.reorder_prob > 0.0 && self.rng.random::<f64>() < self.profile.reorder_prob {
            delay += self.profile.jitter_us.max(500) * 2;
            self.stats.reordered += 1;
        }

        if self.queue.len() < self.queue.capacity() {
            self.queue.push(PacketDelivery {
                deliver_at_us: now_us + delay,
                payload,
            });
        } else {
            self.stats.dropped += 1;
        }
    }

    /// Pop the next ready packet whose `deliver_at_us <= now_us` (zero heap allocations).
    #[inline]
    pub fn poll_ready(&mut self, now_us: u64) -> Option<PacketDelivery> {
        let mut best_idx: Option<usize> = None;
        let mut best_ts = u64::MAX;
        for (idx, item) in self.queue.iter().enumerate() {
            if item.deliver_at_us <= now_us && item.deliver_at_us < best_ts {
                best_ts = item.deliver_at_us;
                best_idx = Some(idx);
            }
        }
        if let Some(idx) = best_idx {
            self.stats.delivered += 1;
            Some(self.queue.swap_remove(idx))
        } else {
            None
        }
    }

    /// Drain all remaining queued packets in delivery order (advancing virtual clock).
    pub fn poll_next(&mut self) -> Option<PacketDelivery> {
        let mut best_idx: Option<usize> = None;
        let mut best_ts = u64::MAX;
        for (idx, item) in self.queue.iter().enumerate() {
            if item.deliver_at_us < best_ts {
                best_ts = item.deliver_at_us;
                best_idx = Some(idx);
            }
        }
        if let Some(idx) = best_idx {
            self.stats.delivered += 1;
            Some(self.queue.swap_remove(idx))
        } else {
            None
        }
    }
}
