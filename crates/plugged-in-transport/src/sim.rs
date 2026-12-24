//! Zero-allocation deterministic network fault-injection simulator (`InMemoryLink`)
//! and [`TransportSession`]-aligned async simulator pair (`SimSession`).
//!
//! Models LAN, Tailscale direct, noisy Wi-Fi (burst loss + jitter + reordering),
//! mid-session MTU drops, canonical [`NetworkPath`] switches, and sleep/wake blackholes
//! without spawning threads or allocating on the [`InMemoryLink`] hot path.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use bytes::Bytes;
use plugged_in_protocol::{ControlMessage, INPUT_EVENT_WIRE_LEN, InputEvent, NetworkPath};
use rand::Rng;
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use tokio::sync::{Mutex as AsyncMutex, mpsc, watch};

use crate::bulk::{BulkTransferStats, PerPathBulkYielder};
use crate::quic::{ConnectionFailure, TransportError};
use crate::traits::{TransportPathStats, TransportSession, TransportStats, TransportUdpStats};

const DEFAULT_LAN_DATAGRAM_MTU: usize = 1400;
const DEFAULT_TAILSCALE_DATAGRAM_MTU: usize = 1180;
const DEFAULT_SIM_BUFFER_BYTES: usize = 48 * 1024;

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

    fn default_network_path(self) -> NetworkPath {
        if self.name.contains("tailscale") {
            NetworkPath::TailscaleDirect
        } else {
            NetworkPath::DirectLan
        }
    }

    const fn default_max_datagram_size(self) -> usize {
        // Tailscale enforces the 1280 IPv6 tunnel floor (~1180B QUIC datagram payload).
        if self.base_latency_us == Self::TAILSCALE_DIRECT.base_latency_us
            && self.jitter_us == Self::TAILSCALE_DIRECT.jitter_us
        {
            DEFAULT_TAILSCALE_DATAGRAM_MTU
        } else {
            DEFAULT_LAN_DATAGRAM_MTU
        }
    }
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
    max_datagram_size: usize,
    network_path: NetworkPath,
    rebind_count: u64,
    closed: bool,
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
            max_datagram_size: profile.default_max_datagram_size(),
            network_path: profile.default_network_path(),
            rebind_count: 0,
            closed: false,
        }
    }

    pub const fn profile(&self) -> NetProfile {
        self.profile
    }

    pub const fn stats(&self) -> SimStats {
        self.stats
    }

    /// Current simulated maximum datagram payload size in bytes.
    #[must_use]
    pub const fn max_datagram_size(&self) -> Option<usize> {
        Some(self.max_datagram_size)
    }

    /// Dynamically shrink or grow the simulated path MTU mid-session (e.g. `1400 -> 1180`).
    pub fn set_max_datagram_size(&mut self, max_bytes: usize) {
        self.max_datagram_size = max_bytes;
    }

    /// Remaining simulated datagram send buffer space in bytes.
    #[must_use]
    pub fn datagram_send_buffer_space(&self) -> usize {
        self.queue
            .capacity()
            .saturating_sub(self.queue.len())
            .saturating_mul(INPUT_EVENT_WIRE_LEN)
    }

    /// Canonical 6-state [`NetworkPath`] currently modeled by this link.
    #[must_use]
    pub fn network_path(&self) -> NetworkPath {
        self.network_path.clone()
    }

    /// Switch the canonical [`NetworkPath`] modeled by this link (e.g. LAN -> Tailscale DERP).
    pub fn set_network_path(&mut self, path: NetworkPath) {
        self.network_path = path;
    }

    /// Simulate port-preserving `rebind_and_flush()`: clears active blackhole / burst state
    /// and flushes stale queued packets without releasing pre-allocated queue capacity.
    pub fn rebind_and_flush(&mut self) {
        self.blackhole_until_us = 0;
        self.in_burst_drop = false;
        self.queue.clear();
        self.rebind_count += 1;
    }

    #[must_use]
    pub const fn rebind_count(&self) -> u64 {
        self.rebind_count
    }

    pub fn close(&mut self) {
        self.closed = true;
    }

    #[must_use]
    pub const fn is_closed(&self) -> bool {
        self.closed
    }

    /// Export a [`TransportStats`] snapshot aligned with [`crate::PeerSession::stats`].
    #[must_use]
    pub fn transport_stats(&self) -> TransportStats {
        let rtt = Duration::from_micros(
            self.profile
                .base_latency_us
                .saturating_mul(2)
                .saturating_add(self.profile.jitter_us),
        );
        let mtu_u16 = u16::try_from(self.max_datagram_size.saturating_add(52)).unwrap_or(u16::MAX);
        TransportStats {
            path: TransportPathStats {
                rtt,
                cwnd: u64::try_from(self.queue.capacity().saturating_mul(self.max_datagram_size))
                    .unwrap_or(u64::MAX),
                congestion_events: self.stats.dropped,
                lost_packets: self.stats.dropped,
                lost_bytes: self
                    .stats
                    .dropped
                    .saturating_mul(INPUT_EVENT_WIRE_LEN as u64),
                sent_packets: self.stats.sent,
                current_mtu: mtu_u16,
            },
            udp_tx: TransportUdpStats {
                datagrams: self.stats.sent,
                bytes: self.stats.sent.saturating_mul(INPUT_EVENT_WIRE_LEN as u64),
            },
            udp_rx: TransportUdpStats {
                datagrams: self.stats.delivered,
                bytes: self
                    .stats
                    .delivered
                    .saturating_mul(INPUT_EVENT_WIRE_LEN as u64),
            },
            carrier_tier: plugged_in_protocol::CarrierTier::from_network_path(
                &self.network_path.clone(),
            ),
            network_path: self.network_path.clone(),
        }
    }

    /// Validate a variable-sized datagram against the live `max_datagram_size()` and closed state.
    pub fn try_send_sized(
        &mut self,
        now_us: u64,
        payload_len: usize,
    ) -> Result<(), TransportError> {
        if self.closed {
            return Err(TransportError::Connection(ConnectionFailure::new(
                "simulated in-memory link closed",
                true,
            )));
        }
        if payload_len > self.max_datagram_size {
            return Err(TransportError::OversizedDatagram {
                attempted: payload_len,
                max_allowed: Some(self.max_datagram_size),
            });
        }
        self.stats.sent += 1;
        if now_us < self.blackhole_until_us {
            self.stats.dropped += 1;
        }
        Ok(())
    }

    /// Drop 100% of packets until `until_us` (simulates OS sleep or Wi-Fi roam blackhole).
    pub fn set_blackhole_until(&mut self, until_us: u64) {
        self.blackhole_until_us = until_us;
    }

    /// Enqueue a 32-byte datagram at `now_us`. Never allocates when within initial capacity.
    #[inline]
    pub fn send(&mut self, now_us: u64, payload: [u8; INPUT_EVENT_WIRE_LEN]) {
        self.stats.sent += 1;

        if self.closed || now_us < self.blackhole_until_us {
            self.stats.dropped += 1;
            return;
        }

        // Gilbert-Elliott 2-state burst loss model.
        if self.in_burst_drop {
            if self.rng.random::<f64>() >= self.profile.burst_stay_prob {
                self.in_burst_drop = false;
            }
        } else if self.profile.loss_prob > 0.0 && self.rng.random::<f64>() < self.profile.loss_prob
        {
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

type BulkMessage = (u64, String, Vec<u8>);

struct SimLossState {
    profile: NetProfile,
    rng: ChaCha8Rng,
    in_burst_drop: bool,
}

impl SimLossState {
    fn should_drop(&mut self) -> bool {
        if self.in_burst_drop {
            if self.rng.random::<f64>() >= self.profile.burst_stay_prob {
                self.in_burst_drop = false;
            }
        } else if self.profile.loss_prob > 0.0 && self.rng.random::<f64>() < self.profile.loss_prob
        {
            self.in_burst_drop = true;
        }
        self.in_burst_drop
    }
}

struct SimSharedState {
    profile: NetProfile,
    max_datagram_size: AtomicUsize,
    buffer_space: AtomicUsize,
    blackhole: AtomicBool,
    rebind_count: AtomicU64,
    closed: AtomicBool,
    close_tx: watch::Sender<bool>,
    network_path: RwLock<NetworkPath>,
    loss_state: Mutex<SimLossState>,
    tx_datagrams: AtomicU64,
    tx_bytes: AtomicU64,
    rx_datagrams: AtomicU64,
    rx_bytes: AtomicU64,
    lost_packets: AtomicU64,
    lost_bytes: AtomicU64,
    /// Injected RTT override in microseconds (`0` = use the profile RTT).
    rtt_override_us: AtomicU64,
    /// Injected congestion events added on top of simulated datagram drops.
    injected_congestion_events: AtomicU64,
}

/// Deterministic in-memory async peer session implementing [`TransportSession`].
///
/// Paired via [`SimSession::pair`], exposing live mid-session MTU drops
/// ([`SimSession::set_max_datagram_size`]), [`NetworkPath`] transitions
/// ([`SimSession::set_network_path`]), blackhole/rebind lifecycle ([`SimSession::rebind_and_flush`]),
/// control messages, and bulk clipboard streams for `W1-02`, `W1-06`, and `W3-05`.
#[derive(Clone)]
pub struct SimSession {
    remote_addr: SocketAddr,
    shared: Arc<SimSharedState>,
    dgram_tx: mpsc::UnboundedSender<Bytes>,
    dgram_rx: Arc<AsyncMutex<mpsc::UnboundedReceiver<Bytes>>>,
    ctrl_tx: mpsc::UnboundedSender<ControlMessage>,
    ctrl_rx: Arc<AsyncMutex<mpsc::UnboundedReceiver<ControlMessage>>>,
    bulk_tx: mpsc::UnboundedSender<BulkMessage>,
    bulk_rx: Arc<AsyncMutex<mpsc::UnboundedReceiver<BulkMessage>>>,
}

impl SimSession {
    /// Create a connected full-duplex pair of deterministic [`SimSession`]s.
    #[must_use]
    pub fn pair(profile: NetProfile, seed: u64) -> (Self, Self) {
        let (close_tx, _) = watch::channel(false);
        let shared = Arc::new(SimSharedState {
            profile,
            max_datagram_size: AtomicUsize::new(profile.default_max_datagram_size()),
            buffer_space: AtomicUsize::new(DEFAULT_SIM_BUFFER_BYTES),
            blackhole: AtomicBool::new(false),
            rebind_count: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            close_tx,
            network_path: RwLock::new(profile.default_network_path()),
            loss_state: Mutex::new(SimLossState {
                profile,
                rng: ChaCha8Rng::seed_from_u64(seed),
                in_burst_drop: false,
            }),
            tx_datagrams: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            rx_datagrams: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            lost_packets: AtomicU64::new(0),
            lost_bytes: AtomicU64::new(0),
            rtt_override_us: AtomicU64::new(0),
            injected_congestion_events: AtomicU64::new(0),
        });

        let (a_dgram_tx, b_dgram_rx) = mpsc::unbounded_channel();
        let (b_dgram_tx, a_dgram_rx) = mpsc::unbounded_channel();
        let (a_ctrl_tx, b_ctrl_rx) = mpsc::unbounded_channel();
        let (b_ctrl_tx, a_ctrl_rx) = mpsc::unbounded_channel();
        let (a_bulk_tx, b_bulk_rx) = mpsc::unbounded_channel();
        let (b_bulk_tx, a_bulk_rx) = mpsc::unbounded_channel();

        let peer_a = Self {
            remote_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40002),
            shared: Arc::clone(&shared),
            dgram_tx: a_dgram_tx,
            dgram_rx: Arc::new(AsyncMutex::new(a_dgram_rx)),
            ctrl_tx: a_ctrl_tx,
            ctrl_rx: Arc::new(AsyncMutex::new(a_ctrl_rx)),
            bulk_tx: a_bulk_tx,
            bulk_rx: Arc::new(AsyncMutex::new(a_bulk_rx)),
        };
        let peer_b = Self {
            remote_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40001),
            shared,
            dgram_tx: b_dgram_tx,
            dgram_rx: Arc::new(AsyncMutex::new(b_dgram_rx)),
            ctrl_tx: b_ctrl_tx,
            ctrl_rx: Arc::new(AsyncMutex::new(b_ctrl_rx)),
            bulk_tx: b_bulk_tx,
            bulk_rx: Arc::new(AsyncMutex::new(b_bulk_rx)),
        };
        (peer_a, peer_b)
    }

    /// Dynamically adjust the live path `max_datagram_size()` mid-session.
    pub fn set_max_datagram_size(&self, max_bytes: usize) {
        self.shared
            .max_datagram_size
            .store(max_bytes, Ordering::Release);
    }

    /// Dynamically update the canonical 6-state [`NetworkPath`] mid-session.
    pub fn set_network_path(&self, path: NetworkPath) {
        *self
            .shared
            .network_path
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = path;
    }

    /// Toggle simulated blackhole (100% datagram drop until cleared or `rebind_and_flush()`).
    pub fn set_blackhole(&self, active: bool) {
        self.shared.blackhole.store(active, Ordering::Release);
    }

    /// Simulate `rebind_and_flush()`: clears blackhole/burst-drop state and increments counter.
    pub fn rebind_and_flush(&self) {
        self.shared.blackhole.store(false, Ordering::Release);
        {
            let mut guard = self
                .shared
                .loss_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.in_burst_drop = false;
        }
        self.shared.rebind_count.fetch_add(1, Ordering::AcqRel);
    }

    /// Override the reported RTT (`None` restores the profile RTT). Applies to this pair only.
    pub fn set_rtt_override(&self, rtt: Option<Duration>) {
        let us = rtt.map_or(0, |d| {
            u64::try_from(d.as_micros()).unwrap_or(u64::MAX).max(1)
        });
        self.shared.rtt_override_us.store(us, Ordering::Release);
    }

    /// Add `delta` congestion events to the cumulative `path.congestion_events` counter.
    pub fn inject_congestion_events(&self, delta: u64) {
        self.shared
            .injected_congestion_events
            .fetch_add(delta, Ordering::AcqRel);
    }

    /// Add to the cumulative `path.lost_packets` / `path.lost_bytes` counters.
    pub fn inject_packet_loss(&self, packets: u64, bytes: u64) {
        self.shared
            .lost_packets
            .fetch_add(packets, Ordering::AcqRel);
        self.shared.lost_bytes.fetch_add(bytes, Ordering::AcqRel);
    }

    /// Set the reported datagram send-buffer headroom.
    pub fn set_datagram_send_buffer_space(&self, bytes: usize) {
        self.shared.buffer_space.store(bytes, Ordering::Release);
    }

    #[must_use]
    pub fn rebind_count(&self) -> u64 {
        self.shared.rebind_count.load(Ordering::Acquire)
    }

    fn closed_error() -> TransportError {
        TransportError::Connection(ConnectionFailure::new("simulated session closed", true))
    }
}

impl TransportSession for SimSession {
    fn remote_addr(&self) -> SocketAddr {
        self.remote_addr
    }

    fn rtt(&self) -> Duration {
        let override_us = self.shared.rtt_override_us.load(Ordering::Acquire);
        if override_us != 0 {
            return Duration::from_micros(override_us);
        }
        Duration::from_micros(
            self.shared
                .profile
                .base_latency_us
                .saturating_mul(2)
                .saturating_add(self.shared.profile.jitter_us),
        )
    }

    fn max_datagram_size(&self) -> Option<usize> {
        Some(self.shared.max_datagram_size.load(Ordering::Acquire))
    }

    fn datagram_send_buffer_space(&self) -> usize {
        self.shared.buffer_space.load(Ordering::Acquire)
    }

    fn stats(&self) -> TransportStats {
        let max_dgram = self.shared.max_datagram_size.load(Ordering::Acquire);
        let tx_pkts = self.shared.tx_datagrams.load(Ordering::Acquire);
        let tx_bytes = self.shared.tx_bytes.load(Ordering::Acquire);
        let rx_pkts = self.shared.rx_datagrams.load(Ordering::Acquire);
        let rx_bytes = self.shared.rx_bytes.load(Ordering::Acquire);
        let lost_pkts = self.shared.lost_packets.load(Ordering::Acquire);
        let lost_bytes = self.shared.lost_bytes.load(Ordering::Acquire);
        TransportStats {
            path: TransportPathStats {
                rtt: self.rtt(),
                cwnd: self.shared.buffer_space.load(Ordering::Acquire) as u64,
                congestion_events: lost_pkts.saturating_add(
                    self.shared
                        .injected_congestion_events
                        .load(Ordering::Acquire),
                ),
                lost_packets: lost_pkts,
                lost_bytes,
                sent_packets: tx_pkts,
                current_mtu: u16::try_from(max_dgram.saturating_add(52)).unwrap_or(u16::MAX),
            },
            udp_tx: TransportUdpStats {
                datagrams: tx_pkts,
                bytes: tx_bytes,
            },
            udp_rx: TransportUdpStats {
                datagrams: rx_pkts,
                bytes: rx_bytes,
            },
            carrier_tier: plugged_in_protocol::CarrierTier::from_network_path(&self.network_path()),
            network_path: self.network_path(),
        }
    }

    fn network_path(&self) -> NetworkPath {
        self.shared
            .network_path
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn is_relayed(&self) -> bool {
        self.shared
            .network_path
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_relayed()
    }

    fn send_raw_datagram(&self, payload: Bytes) -> Result<(), TransportError> {
        if self.is_closed() {
            return Err(Self::closed_error());
        }
        let max_allowed = self.shared.max_datagram_size.load(Ordering::Acquire);
        if payload.len() > max_allowed {
            return Err(TransportError::OversizedDatagram {
                attempted: payload.len(),
                max_allowed: Some(max_allowed),
            });
        }
        let len_u64 = payload.len() as u64;
        self.shared.tx_datagrams.fetch_add(1, Ordering::AcqRel);
        self.shared.tx_bytes.fetch_add(len_u64, Ordering::AcqRel);

        let dropped = self.shared.blackhole.load(Ordering::Acquire)
            || self
                .shared
                .loss_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .should_drop();
        if dropped {
            self.shared.lost_packets.fetch_add(1, Ordering::AcqRel);
            self.shared.lost_bytes.fetch_add(len_u64, Ordering::AcqRel);
            return Ok(());
        }

        self.dgram_tx
            .send(payload)
            .map_err(|_| Self::closed_error())
    }

    fn recv_raw_datagram(&self) -> impl Future<Output = Result<Bytes, TransportError>> + Send {
        let rx = Arc::clone(&self.dgram_rx);
        let shared = Arc::clone(&self.shared);
        let mut close_rx = self.shared.close_tx.subscribe();
        async move {
            if shared.closed.load(Ordering::Acquire) {
                return Err(Self::closed_error());
            }
            let mut guard = rx.lock().await;
            tokio::select! {
                biased;
                res = close_rx.changed() => {
                    let _ = res;
                    Err(Self::closed_error())
                }
                item = guard.recv() => match item {
                    Some(bytes) => {
                        shared.rx_datagrams.fetch_add(1, Ordering::AcqRel);
                        shared.rx_bytes.fetch_add(bytes.len() as u64, Ordering::AcqRel);
                        Ok(bytes)
                    }
                    None => Err(Self::closed_error()),
                }
            }
        }
    }

    fn send_input_datagram(&self, event: &InputEvent) -> Result<(), TransportError> {
        let mut buf = [0u8; INPUT_EVENT_WIRE_LEN];
        event.encode(&mut buf);
        self.send_raw_datagram(Bytes::copy_from_slice(&buf))
    }

    fn recv_input_datagram(
        &self,
    ) -> impl Future<Output = Result<InputEvent, TransportError>> + Send {
        let fut = self.recv_raw_datagram();
        async move {
            let bytes = fut.await?;
            InputEvent::decode(&bytes).ok_or(TransportError::InvalidDatagram)
        }
    }

    async fn send_control(&self, msg: &ControlMessage) -> Result<(), TransportError> {
        if self.is_closed() {
            return Err(Self::closed_error());
        }
        self.ctrl_tx
            .send(msg.clone())
            .map_err(|_| Self::closed_error())
    }

    fn recv_control(&self) -> impl Future<Output = Result<ControlMessage, TransportError>> + Send {
        let rx = Arc::clone(&self.ctrl_rx);
        let shared = Arc::clone(&self.shared);
        let mut close_rx = self.shared.close_tx.subscribe();
        async move {
            if shared.closed.load(Ordering::Acquire) {
                return Err(Self::closed_error());
            }
            let mut guard = rx.lock().await;
            tokio::select! {
                biased;
                res = close_rx.changed() => {
                    let _ = res;
                    Err(Self::closed_error())
                }
                item = guard.recv() => item.ok_or_else(Self::closed_error),
            }
        }
    }

    async fn send_clipboard_bulk(
        &self,
        offer_id: u64,
        mime_type: &str,
        data: &[u8],
    ) -> Result<(), TransportError> {
        if self.is_closed() {
            return Err(Self::closed_error());
        }
        self.bulk_tx
            .send((offer_id, mime_type.to_owned(), data.to_vec()))
            .map_err(|_| Self::closed_error())
    }

    async fn send_clipboard_bulk_paced(
        &self,
        offer_id: u64,
        mime_type: &str,
        data: &[u8],
        yielder: &mut PerPathBulkYielder,
    ) -> Result<BulkTransferStats, TransportError> {
        let started = std::time::Instant::now();
        let mut transfer = BulkTransferStats::default();
        let mut offset = 0usize;
        while offset < data.len() {
            if self.is_closed() {
                return Err(Self::closed_error());
            }
            let decision = yielder.decide_next_chunk(
                yielder.now_us(),
                &self.stats(),
                self.datagram_send_buffer_space(),
                None,
            );
            if !decision.yield_delay.is_zero() {
                tokio::time::sleep(decision.yield_delay).await;
            }
            let end = offset
                .saturating_add(decision.chunk_bytes.max(1))
                .min(data.len());
            let len = end - offset;
            yielder.record_chunk_sent(len, &decision);
            transfer.record_chunk(len, &decision);
            offset = end;
        }
        if self.is_closed() {
            return Err(Self::closed_error());
        }
        self.bulk_tx
            .send((offer_id, mime_type.to_owned(), data.to_vec()))
            .map_err(|_| Self::closed_error())?;
        transfer.duration_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        Ok(transfer)
    }

    fn recv_clipboard_bulk(
        &self,
    ) -> impl Future<Output = Result<(u64, String, Vec<u8>), TransportError>> + Send {
        let rx = Arc::clone(&self.bulk_rx);
        let shared = Arc::clone(&self.shared);
        let mut close_rx = self.shared.close_tx.subscribe();
        async move {
            if shared.closed.load(Ordering::Acquire) {
                return Err(Self::closed_error());
            }
            let mut guard = rx.lock().await;
            tokio::select! {
                biased;
                res = close_rx.changed() => {
                    let _ = res;
                    Err(Self::closed_error())
                }
                item = guard.recv() => item.ok_or_else(Self::closed_error),
            }
        }
    }

    fn close(&self) {
        self.shared.closed.store(true, Ordering::Release);
        let _ = self.shared.close_tx.send(true);
    }

    fn closed(&self) -> impl Future<Output = ()> + Send {
        let shared = Arc::clone(&self.shared);
        let mut close_rx = self.shared.close_tx.subscribe();
        async move {
            if shared.closed.load(Ordering::Acquire) {
                return;
            }
            let _ = close_rx.wait_for(|v| *v).await;
        }
    }

    fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugged_in_protocol::{InputKind, PeerCapabilities};

    #[test]
    fn in_memory_link_mtu_drop_path_switch_and_rebind() {
        let mut link = InMemoryLink::with_capacity(NetProfile::LAN_CLEAN, 7, 16);
        assert_eq!(link.network_path(), NetworkPath::DirectLan);
        assert_eq!(link.max_datagram_size(), Some(DEFAULT_LAN_DATAGRAM_MTU));
        assert!(link.try_send_sized(10, 1400).is_ok());

        // Mid-session MTU shrink + path switch to Tailscale DERP.
        link.set_max_datagram_size(1180);
        link.set_network_path(NetworkPath::TailscaleDerp {
            region: "fra".into(),
        });
        let err = link
            .try_send_sized(20, 1300)
            .expect_err("oversized datagram must fail cleanly");
        assert!(matches!(
            err,
            TransportError::OversizedDatagram {
                attempted: 1300,
                max_allowed: Some(1180)
            }
        ));
        assert!(link.try_send_sized(30, 1180).is_ok());

        // Blackhole -> rebind_and_flush restores delivery without dropping capacity.
        link.set_blackhole_until(1_000);
        link.send(500, [1u8; INPUT_EVENT_WIRE_LEN]);
        assert!(link.poll_ready(500).is_none());
        link.rebind_and_flush();
        assert_eq!(link.rebind_count(), 1);
        link.send(600, [2u8; INPUT_EVENT_WIRE_LEN]);
        let delivered = link.poll_next().expect("packet delivered after rebind");
        assert_eq!(delivered.payload, [2u8; INPUT_EVENT_WIRE_LEN]);

        let st = link.transport_stats();
        assert_eq!(
            st.network_path,
            NetworkPath::TailscaleDerp {
                region: "fra".into()
            }
        );
        assert!(st.udp_rx.datagrams >= 1);
    }

    #[tokio::test]
    async fn sim_session_implements_transport_session_with_mtu_drop_and_path_switch() {
        let (a, b) = SimSession::pair(NetProfile::LAN_CLEAN, 99);
        assert_eq!(a.network_path(), NetworkPath::DirectLan);
        assert_eq!(a.max_datagram_size(), Some(DEFAULT_LAN_DATAGRAM_MTU));

        // Input datagram round-trip.
        let ev = InputEvent::new(1, 42, InputKind::Ping, 0, 5, -5);
        a.send_input_datagram(&ev).unwrap();
        assert_eq!(b.recv_input_datagram().await.unwrap(), ev);

        // Dynamic MTU shrink triggers typed OversizedDatagram without breaking session.
        a.set_max_datagram_size(1100);
        a.set_network_path(NetworkPath::TailscalePeerRelay);
        let err = a
            .send_raw_datagram(Bytes::from(vec![0xCC; 1200]))
            .expect_err("must reject oversized datagram");
        assert!(matches!(
            err,
            TransportError::OversizedDatagram {
                attempted: 1200,
                max_allowed: Some(1100)
            }
        ));
        assert_eq!(b.stats().network_path, NetworkPath::TailscalePeerRelay);

        // Smaller datagram, control stream, and bulk clipboard stream still succeed.
        a.send_raw_datagram(Bytes::from(vec![0xDD; 900])).unwrap();
        assert_eq!(b.recv_raw_datagram().await.unwrap().len(), 900);

        let hello = ControlMessage::Hello {
            protocol_version: 2,
            device_name: "sim".into(),
            capabilities: PeerCapabilities {
                input_capture: true,
                input_emulate: true,
                screen_capture: true,
                virtual_display: false,
                hevc_444: false,
                clipboard: true,
                biometric_auth: false,
            },
        };
        a.send_control(&hello).await.unwrap();
        assert_eq!(b.recv_control().await.unwrap(), hello);

        a.send_clipboard_bulk(7, "text/plain", b"hello-sim")
            .await
            .unwrap();
        assert_eq!(
            b.recv_clipboard_bulk().await.unwrap(),
            (7, "text/plain".into(), b"hello-sim".to_vec())
        );

        a.set_blackhole(true);
        a.rebind_and_flush();
        assert_eq!(a.rebind_count(), 1);

        a.close();
        b.closed().await;
        assert!(b.is_closed());
    }

    #[tokio::test]
    async fn sim_paced_bulk_yields_under_injected_pressure_and_clean_path_does_not() {
        use crate::bulk::{BulkYieldPolicy, PerPathBulkYielder};

        let (a, b) = SimSession::pair(NetProfile::LAN_CLEAN, 3);
        let payload = vec![0xA5u8; 1024 * 1024];

        let mut clean = PerPathBulkYielder::new(BulkYieldPolicy::default());
        let stats = a
            .send_clipboard_bulk_paced(1, "text/plain", &payload, &mut clean)
            .await
            .unwrap();
        assert_eq!(stats.yield_events, 0);
        assert_eq!(stats.chunks_sent, 16);
        assert_eq!(stats.max_chunk_bytes, 64 * 1024);
        assert_eq!(
            b.recv_clipboard_bulk().await.unwrap(),
            (1, "text/plain".to_owned(), payload.clone())
        );

        // Fault injection: RTT spike, CE, loss, and a starved datagram buffer.
        let mut congested = PerPathBulkYielder::new(BulkYieldPolicy::default());
        let first = congested.decide_next_chunk(
            congested.now_us(),
            &a.stats(),
            a.datagram_send_buffer_space(),
            None,
        );
        assert!(!first.yielded);
        a.set_rtt_override(Some(Duration::from_millis(40)));
        a.inject_congestion_events(2);
        a.inject_packet_loss(3, 3_000);
        a.set_datagram_send_buffer_space(1024);
        let st = a.stats();
        assert_eq!(st.path.rtt, Duration::from_millis(40));
        assert_eq!(st.path.congestion_events, 5);
        assert_eq!(st.path.lost_packets, 3);
        assert_eq!(st.path.lost_bytes, 3_000);
        assert_eq!(a.datagram_send_buffer_space(), 1024);

        let stats = a
            .send_clipboard_bulk_paced(2, "text/plain", &payload[..64 * 1024], &mut congested)
            .await
            .unwrap();
        assert!(stats.yield_events >= 1);
        assert_eq!(stats.min_chunk_bytes, 16 * 1024);
        assert_eq!(clean.total_yield_events(), 0, "yielders must stay isolated");
        assert_eq!(b.recv_clipboard_bulk().await.unwrap().1, "text/plain");

        a.set_rtt_override(None);
        assert_ne!(a.stats().path.rtt, Duration::from_millis(40));

        a.close();
        let mut y = PerPathBulkYielder::new(BulkYieldPolicy::default());
        assert!(
            a.send_clipboard_bulk_paced(3, "x", b"abc", &mut y)
                .await
                .is_err()
        );
    }
}
