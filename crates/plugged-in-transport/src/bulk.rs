//! Per-path adaptive bulk yielding (`W3-05`, `clean-room-spec-only`, ADR-001).
//!
//! Low-priority bulk transfers (lazy clipboard payloads, synthetic benchmark streams) are
//! split into adaptive chunks whose size and inter-chunk yield are chosen by a strictly
//! per-session [`PerPathBulkYielder`]. The yielder watches the bulk path's own
//! [`TransportStats`] (standing queue above a sliding `min_rtt`, congestion and loss deltas,
//! datagram send-buffer headroom) plus an optional per-session [`BulkPressureFeed`] carrying
//! media-side pressure (ABR drain pauses, ABR stress, ABR queue estimate, paired media path
//! RTT/CE/loss).
//!
//! Invariants:
//! - No process-global statics, atomics, semaphores, or shared rate limiters. Every peer
//!   session owns its own yielder and (optionally) its own feed.
//! - Every feed and yielder owns its own monotonic `origin`, so callers never need to agree
//!   on a process-wide clock epoch (`plugged_in_media` and `plugged_in_platform` each keep a
//!   separate one). Use [`BulkPressureFeed::now_us`] / [`PerPathBulkYielder::now_us`].
//! - On a clean path the yielder emits `max_chunk_bytes` chunks with zero yield.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use plugged_in_protocol::NetworkPath;

use crate::traits::TransportStats;

/// QUIC application error code (`"CBCN"`, clipboard bulk cancel) carried by `RESET_STREAM`
/// and `STOP_SENDING` when a bulk clipboard stream is abandoned by ADR-006 `HardNoRelay`
/// policy (relay entry) or any other local cancellation. Peers surface it as
/// [`crate::TransportError::BulkCancelled`]: a retryable cancellation, never a terminal
/// failure.
pub const BULK_POLICY_CANCEL_CODE: u32 = 0x4342_434E;

/// RAII guard for a bulk clipboard `SendStream`: if dropped before [`Self::complete`] (the
/// transfer future was cancelled mid-flight, or it failed), it resets the stream with
/// [`BULK_POLICY_CANCEL_CODE`] so no queued bytes keep draining. Plain `quinn` drop would
/// `finish()` the stream instead and keep sending buffered data (possibly over a relay).
pub(crate) struct ResetOnDropSend {
    stream: quinn::SendStream,
    armed: bool,
}

impl ResetOnDropSend {
    pub(crate) fn new(stream: quinn::SendStream) -> Self {
        Self {
            stream,
            armed: true,
        }
    }

    pub(crate) fn stream(&mut self) -> &mut quinn::SendStream {
        &mut self.stream
    }

    /// The peer acknowledged every byte: drop normally from now on.
    pub(crate) fn complete(&mut self) {
        self.armed = false;
    }
}

impl Drop for ResetOnDropSend {
    fn drop(&mut self) {
        if self.armed {
            // `ClosedStream` (already reset or fully acknowledged) is harmless.
            let _ = self
                .stream
                .reset(quinn::VarInt::from_u32(BULK_POLICY_CANCEL_CODE));
        }
    }
}

/// RAII guard for a bulk clipboard `RecvStream`: if dropped before [`Self::complete`] (EOF
/// read), it sends `STOP_SENDING` with [`BULK_POLICY_CANCEL_CODE`] so the sender stops at
/// once and sees a policy cancel rather than a generic stream error.
pub(crate) struct StopOnDropRecv {
    stream: quinn::RecvStream,
    armed: bool,
}

impl StopOnDropRecv {
    pub(crate) fn new(stream: quinn::RecvStream) -> Self {
        Self {
            stream,
            armed: true,
        }
    }

    pub(crate) fn stream(&mut self) -> &mut quinn::RecvStream {
        &mut self.stream
    }

    /// The stream was read to EOF: drop normally from now on.
    pub(crate) fn complete(&mut self) {
        self.armed = false;
    }
}

impl Drop for StopOnDropRecv {
    fn drop(&mut self) {
        if self.armed {
            let _ = self
                .stream
                .stop(quinn::VarInt::from_u32(BULK_POLICY_CANCEL_CODE));
        }
    }
}

/// `true` when a QUIC stream error code is [`BULK_POLICY_CANCEL_CODE`].
pub(crate) fn is_bulk_cancel_code(code: quinn::VarInt) -> bool {
    code == quinn::VarInt::from_u32(BULK_POLICY_CANCEL_CODE)
}

/// Whether adaptive bulk yielding is active for a session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BulkYieldMode {
    /// Adapt chunk size and yield to media/path pressure.
    #[default]
    Enabled,
    /// Always send `max_chunk_bytes` chunks back-to-back with no yield.
    Disabled,
}

/// Tunables for [`PerPathBulkYielder`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BulkYieldPolicy {
    pub mode: BulkYieldMode,
    /// Smallest chunk emitted under pressure.
    pub min_chunk_bytes: usize,
    /// Chunk size on a clean path (and always when [`BulkYieldMode::Disabled`]).
    pub max_chunk_bytes: usize,
    /// Standing queue at or above which the yielder applies moderate back-off.
    pub queue_delay_low: Duration,
    /// Standing queue at or above which the yielder applies severe back-off.
    pub queue_delay_high: Duration,
    /// Lower bound on any non-zero yield.
    pub min_yield: Duration,
    /// Upper bound on any yield.
    pub max_yield: Duration,
    /// Sliding window over which `min_rtt` is tracked.
    pub min_rtt_window: Duration,
    /// Datagram send-buffer headroom below which the yielder applies moderate back-off.
    pub min_dgram_buffer_bytes: usize,
    /// Age after which ABR pressure published on a [`BulkPressureFeed`] is ignored.
    pub pressure_stale_after: Duration,
    /// Consecutive clean chunks required before growing the chunk size by one step.
    pub clean_chunks_to_grow: u32,
}

impl Default for BulkYieldPolicy {
    fn default() -> Self {
        Self {
            mode: BulkYieldMode::Enabled,
            min_chunk_bytes: 16 * 1024,
            max_chunk_bytes: 64 * 1024,
            queue_delay_low: Duration::from_millis(3),
            queue_delay_high: Duration::from_millis(10),
            min_yield: Duration::from_millis(2),
            max_yield: Duration::from_millis(25),
            min_rtt_window: Duration::from_secs(10),
            min_dgram_buffer_bytes: 24 * 1024,
            pressure_stale_after: Duration::from_millis(500),
            clean_chunks_to_grow: 4,
        }
    }
}

impl BulkYieldPolicy {
    /// Default tunables with yielding switched off.
    #[must_use]
    pub fn disabled() -> Self {
        Self::for_mode(BulkYieldMode::Disabled)
    }

    /// Default tunables with the given mode.
    #[must_use]
    pub fn for_mode(mode: BulkYieldMode) -> Self {
        Self {
            mode,
            ..Self::default()
        }
    }

    /// Chunk bounds with `1 <= min <= max` so a misconfigured policy can never stall a sender.
    fn chunk_bounds(&self) -> (usize, usize) {
        let min = self.min_chunk_bytes.max(1);
        (min, self.max_chunk_bytes.max(min))
    }

    /// Yield bounds with `min <= max` so `Duration::clamp` can never panic.
    fn yield_bounds(&self) -> (Duration, Duration) {
        (self.min_yield, self.max_yield.max(self.min_yield))
    }
}

/// Point-in-time view of the media-side pressure published on a [`BulkPressureFeed`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BulkPressureSnapshot {
    /// ABR drain pause request in milliseconds (`0` = none or stale).
    pub drain_pause_ms: u64,
    /// ABR reports it is in a stress window (`false` when stale).
    pub abr_stressed: bool,
    /// ABR EMA queue estimate in microseconds (`0` when stale).
    pub abr_queue_us: u64,
    /// Smoothed RTT of the paired media path in microseconds (`0` = unknown or stale).
    pub paired_media_rtt_us: u64,
    /// Cumulative congestion events on the paired media path.
    pub paired_media_congestion_events: u64,
    /// Cumulative lost packets on the paired media path.
    pub paired_media_lost_packets: u64,
    /// Feed-clock timestamp of the most recent update of any kind (`0` = never).
    pub updated_at_us: u64,
}

#[derive(Debug)]
struct BulkPressureInner {
    origin: Instant,
    drain_pause_ms: AtomicU64,
    abr_stressed: AtomicBool,
    abr_queue_us: AtomicU64,
    abr_updated_at_us: AtomicU64,
    media_rtt_us: AtomicU64,
    media_congestion_events: AtomicU64,
    media_lost_packets: AtomicU64,
    media_updated_at_us: AtomicU64,
}

impl Default for BulkPressureInner {
    fn default() -> Self {
        Self {
            origin: Instant::now(),
            drain_pause_ms: AtomicU64::new(0),
            abr_stressed: AtomicBool::new(false),
            abr_queue_us: AtomicU64::new(0),
            abr_updated_at_us: AtomicU64::new(0),
            media_rtt_us: AtomicU64::new(0),
            media_congestion_events: AtomicU64::new(0),
            media_lost_packets: AtomicU64::new(0),
            media_updated_at_us: AtomicU64::new(0),
        }
    }
}

/// Per-session, lock-free handle through which the media pipeline publishes pressure to the
/// session's bulk sender. Clones share the same session state. Create one per peer session;
/// never share one across sessions.
#[derive(Clone, Debug, Default)]
pub struct BulkPressureFeed {
    inner: Arc<BulkPressureInner>,
}

fn is_fresh(updated_at_us: u64, now_us: u64, stale_after: Duration) -> bool {
    let stale_after_us = u64::try_from(stale_after.as_micros()).unwrap_or(u64::MAX);
    updated_at_us != 0 && now_us.saturating_sub(updated_at_us) <= stale_after_us
}

fn duration_us(d: Duration) -> u64 {
    u64::try_from(d.as_micros()).unwrap_or(u64::MAX)
}

impl BulkPressureFeed {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Microseconds since this feed was created (the feed's own monotonic clock).
    #[must_use]
    pub fn now_us(&self) -> u64 {
        duration_us(self.inner.origin.elapsed())
    }

    /// Publish the latest ABR state at feed-clock time `now_us`.
    pub fn update_abr(
        &self,
        now_us: u64,
        drain_pause_ms: Option<u64>,
        abr_stressed: bool,
        abr_queue_us: u64,
    ) {
        let inner = &self.inner;
        inner
            .drain_pause_ms
            .store(drain_pause_ms.unwrap_or(0), Ordering::Relaxed);
        inner.abr_stressed.store(abr_stressed, Ordering::Relaxed);
        inner.abr_queue_us.store(abr_queue_us, Ordering::Relaxed);
        // `0` means "never updated", so clamp a t=0 update to 1 us.
        inner
            .abr_updated_at_us
            .store(now_us.max(1), Ordering::Release);
    }

    /// [`Self::update_abr`] stamped with the feed's own clock.
    pub fn update_abr_now(
        &self,
        drain_pause_ms: Option<u64>,
        abr_stressed: bool,
        abr_queue_us: u64,
    ) {
        self.update_abr(self.now_us(), drain_pause_ms, abr_stressed, abr_queue_us);
    }

    /// Publish the paired media path's latest [`TransportStats`] at feed-clock time `now_us`.
    pub fn update_paired_media_stats(&self, now_us: u64, stats: &TransportStats) {
        let inner = &self.inner;
        inner
            .media_rtt_us
            .store(duration_us(stats.path.rtt), Ordering::Relaxed);
        inner
            .media_congestion_events
            .store(stats.path.congestion_events, Ordering::Relaxed);
        inner
            .media_lost_packets
            .store(stats.path.lost_packets, Ordering::Relaxed);
        inner
            .media_updated_at_us
            .store(now_us.max(1), Ordering::Release);
    }

    /// [`Self::update_paired_media_stats`] stamped with the feed's own clock.
    pub fn update_paired_media_stats_now(&self, stats: &TransportStats) {
        self.update_paired_media_stats(self.now_us(), stats);
    }

    /// Read the current pressure at feed-clock time `now_us`.
    ///
    /// ABR fields (`drain_pause_ms`, `abr_stressed`, `abr_queue_us`) read as zero once older
    /// than `stale_after` (or if never published). `paired_media_rtt_us` reads as zero once
    /// the paired media stats are stale. The cumulative paired media congestion and loss
    /// counters are always preserved so deltas stay correct across gaps.
    #[must_use]
    pub fn snapshot(&self, now_us: u64, stale_after: Duration) -> BulkPressureSnapshot {
        let inner = &self.inner;
        let abr_at = inner.abr_updated_at_us.load(Ordering::Acquire);
        let media_at = inner.media_updated_at_us.load(Ordering::Acquire);
        let mut snap = BulkPressureSnapshot {
            paired_media_congestion_events: inner.media_congestion_events.load(Ordering::Relaxed),
            paired_media_lost_packets: inner.media_lost_packets.load(Ordering::Relaxed),
            updated_at_us: abr_at.max(media_at),
            ..BulkPressureSnapshot::default()
        };
        if is_fresh(abr_at, now_us, stale_after) {
            snap.drain_pause_ms = inner.drain_pause_ms.load(Ordering::Relaxed);
            snap.abr_stressed = inner.abr_stressed.load(Ordering::Relaxed);
            snap.abr_queue_us = inner.abr_queue_us.load(Ordering::Relaxed);
        }
        if is_fresh(media_at, now_us, stale_after) {
            snap.paired_media_rtt_us = inner.media_rtt_us.load(Ordering::Relaxed);
        }
        snap
    }

    /// [`Self::snapshot`] at the feed's own clock.
    #[must_use]
    pub fn snapshot_now(&self, stale_after: Duration) -> BulkPressureSnapshot {
        self.snapshot(self.now_us(), stale_after)
    }
}

/// What the sender should do for the next chunk.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BulkChunkDecision {
    /// Maximum bytes to write in the next chunk.
    pub chunk_bytes: usize,
    /// Pause to take before writing the chunk (`ZERO` on a clean path).
    pub yield_delay: Duration,
    /// `true` when the yielder asked the sender to back off.
    pub yielded: bool,
    /// Effective standing queue that drove the decision.
    pub standing_queue: Duration,
}

/// Summary of one paced bulk transfer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BulkTransferStats {
    /// Payload bytes written (excludes the wire header).
    pub bytes_sent: u64,
    pub chunks_sent: u64,
    pub yield_events: u64,
    pub total_yield_us: u64,
    pub duration_us: u64,
    /// Smallest chunk size the yielder chose during the transfer (`0` if no chunks).
    pub min_chunk_bytes: usize,
    /// Largest chunk size the yielder chose during the transfer.
    pub max_chunk_bytes: usize,
    pub peak_standing_queue_us: u64,
}

impl BulkTransferStats {
    /// Fold one sent chunk into the transfer summary.
    pub fn record_chunk(&mut self, bytes: usize, decision: &BulkChunkDecision) {
        self.bytes_sent = self.bytes_sent.saturating_add(bytes as u64);
        self.min_chunk_bytes = if self.chunks_sent == 0 {
            decision.chunk_bytes
        } else {
            self.min_chunk_bytes.min(decision.chunk_bytes)
        };
        self.max_chunk_bytes = self.max_chunk_bytes.max(decision.chunk_bytes);
        self.chunks_sent += 1;
        if decision.yielded {
            self.yield_events += 1;
            self.total_yield_us = self
                .total_yield_us
                .saturating_add(duration_us(decision.yield_delay));
        }
        self.peak_standing_queue_us = self
            .peak_standing_queue_us
            .max(duration_us(decision.standing_queue));
    }
}

/// Strictly per-session adaptive chunk sizer and yield scheduler for one bulk path.
#[derive(Clone, Debug)]
pub struct PerPathBulkYielder {
    policy: BulkYieldPolicy,
    origin: Instant,
    min_rtt_window: VecDeque<(u64, Duration)>,
    media_min_rtt_window: VecDeque<(u64, Duration)>,
    last_network_path: Option<NetworkPath>,
    counters_seeded: bool,
    prev_congestion_events: u64,
    prev_lost_packets: u64,
    media_counters_seeded: bool,
    prev_media_congestion_events: u64,
    prev_media_lost_packets: u64,
    current_chunk_bytes: usize,
    clean_chunks: u32,
    total_yield_events: u64,
    total_bytes_sent: u64,
    pressure: Option<BulkPressureFeed>,
}

/// Push a sample, expire samples older than `window`, and return the window minimum.
fn windowed_min(
    window: &mut VecDeque<(u64, Duration)>,
    now_us: u64,
    sample: Duration,
    span: Duration,
) -> Duration {
    // Monotonic deque: drop samples that can never be the minimum again.
    while window.back().is_some_and(|&(_, v)| v >= sample) {
        window.pop_back();
    }
    window.push_back((now_us, sample));
    let span_us = duration_us(span);
    while window
        .front()
        .is_some_and(|&(t, _)| now_us.saturating_sub(t) > span_us)
    {
        window.pop_front();
    }
    window.front().map_or(sample, |&(_, v)| v)
}

/// Delta of a cumulative counter, re-seeding if it went backwards (new connection).
fn counter_delta(prev: &mut u64, current: u64) -> u64 {
    let delta = current.saturating_sub(*prev);
    *prev = current;
    delta
}

impl PerPathBulkYielder {
    #[must_use]
    pub fn new(policy: BulkYieldPolicy) -> Self {
        let (_, max_chunk) = policy.chunk_bounds();
        Self {
            policy,
            origin: Instant::now(),
            min_rtt_window: VecDeque::new(),
            media_min_rtt_window: VecDeque::new(),
            last_network_path: None,
            counters_seeded: false,
            prev_congestion_events: 0,
            prev_lost_packets: 0,
            media_counters_seeded: false,
            prev_media_congestion_events: 0,
            prev_media_lost_packets: 0,
            current_chunk_bytes: max_chunk,
            clean_chunks: 0,
            total_yield_events: 0,
            total_bytes_sent: 0,
            pressure: None,
        }
    }

    #[must_use]
    pub fn with_pressure_feed(mut self, feed: BulkPressureFeed) -> Self {
        self.set_pressure_feed(Some(feed));
        self
    }

    /// Attach or detach this session's pressure feed. Switching feeds switches the clock
    /// returned by [`Self::now_us`], so RTT windows are reset.
    pub fn set_pressure_feed(&mut self, feed: Option<BulkPressureFeed>) {
        self.pressure = feed;
        self.min_rtt_window.clear();
        self.media_min_rtt_window.clear();
        self.media_counters_seeded = false;
    }

    /// Clock to pass as `now_us` to [`Self::decide_next_chunk`]: the attached feed's clock,
    /// or this yielder's own monotonic clock when no feed is attached.
    #[must_use]
    pub fn now_us(&self) -> u64 {
        match &self.pressure {
            Some(feed) => feed.now_us(),
            None => duration_us(self.origin.elapsed()),
        }
    }

    #[must_use]
    pub fn policy(&self) -> BulkYieldPolicy {
        self.policy
    }

    #[must_use]
    pub fn current_chunk_bytes(&self) -> usize {
        self.current_chunk_bytes
    }

    #[must_use]
    pub fn total_yield_events(&self) -> u64 {
        self.total_yield_events
    }

    #[must_use]
    pub fn total_bytes_sent(&self) -> u64 {
        self.total_bytes_sent
    }

    /// Choose the size of and pause before the next chunk.
    ///
    /// `stats` is the bulk session's live telemetry; `dgram_buffer_space` its datagram send
    /// headroom. `explicit_pressure` overrides the attached [`BulkPressureFeed`] when given.
    pub fn decide_next_chunk(
        &mut self,
        now_us: u64,
        stats: &TransportStats,
        dgram_buffer_space: usize,
        explicit_pressure: Option<&BulkPressureSnapshot>,
    ) -> BulkChunkDecision {
        let (min_chunk, max_chunk) = self.policy.chunk_bounds();
        if self.policy.mode == BulkYieldMode::Disabled {
            self.current_chunk_bytes = max_chunk;
            return BulkChunkDecision {
                chunk_bytes: max_chunk,
                ..BulkChunkDecision::default()
            };
        }
        let (min_yield, max_yield) = self.policy.yield_bounds();

        let pressure = match explicit_pressure {
            Some(snap) => *snap,
            None => self
                .pressure
                .as_ref()
                .map(|f| f.snapshot(now_us, self.policy.pressure_stale_after))
                .unwrap_or_default(),
        };

        // A path switch (e.g. LAN -> Tailscale) changes the RTT floor; stale samples from the
        // old path would read as a phantom standing queue.
        if self.last_network_path.as_ref() != Some(&stats.network_path) {
            if self.last_network_path.is_some() {
                self.min_rtt_window.clear();
                self.media_min_rtt_window.clear();
            }
            self.last_network_path = Some(stats.network_path.clone());
        }

        let window = self.policy.min_rtt_window;
        let bulk_queue = if stats.path.rtt.is_zero() {
            Duration::ZERO
        } else {
            let min_rtt = windowed_min(&mut self.min_rtt_window, now_us, stats.path.rtt, window);
            stats.path.rtt.saturating_sub(min_rtt)
        };
        let media_queue = if pressure.paired_media_rtt_us == 0 {
            Duration::ZERO
        } else {
            let media_rtt = Duration::from_micros(pressure.paired_media_rtt_us);
            let min_rtt = windowed_min(&mut self.media_min_rtt_window, now_us, media_rtt, window);
            media_rtt.saturating_sub(min_rtt)
        };
        let effective_queue = bulk_queue
            .max(media_queue)
            .max(Duration::from_micros(pressure.abr_queue_us));

        // Seed cumulative counters on first sight so a long-lived connection's history does
        // not read as fresh congestion.
        if !self.counters_seeded {
            self.counters_seeded = true;
            self.prev_congestion_events = stats.path.congestion_events;
            self.prev_lost_packets = stats.path.lost_packets;
        }
        if !self.media_counters_seeded && pressure.updated_at_us != 0 {
            self.media_counters_seeded = true;
            self.prev_media_congestion_events = pressure.paired_media_congestion_events;
            self.prev_media_lost_packets = pressure.paired_media_lost_packets;
        }
        let delta_ce = counter_delta(
            &mut self.prev_congestion_events,
            stats.path.congestion_events,
        )
        .saturating_add(counter_delta(
            &mut self.prev_media_congestion_events,
            pressure.paired_media_congestion_events,
        ));
        let delta_lost = counter_delta(&mut self.prev_lost_packets, stats.path.lost_packets)
            .saturating_add(counter_delta(
                &mut self.prev_media_lost_packets,
                pressure.paired_media_lost_packets,
            ));

        let severe = pressure.drain_pause_ms > 0
            || effective_queue >= self.policy.queue_delay_high
            || delta_ce > 0
            || delta_lost > 0;
        let moderate = effective_queue >= self.policy.queue_delay_low
            || pressure.abr_stressed
            || dgram_buffer_space < self.policy.min_dgram_buffer_bytes;

        let yield_delay = if severe {
            self.current_chunk_bytes = min_chunk;
            self.clean_chunks = 0;
            if pressure.drain_pause_ms > 0 {
                Duration::from_millis(pressure.drain_pause_ms).clamp(min_yield, max_yield)
            } else {
                (effective_queue / 2)
                    .max(min_yield.saturating_mul(2))
                    .min(max_yield)
            }
        } else if moderate {
            self.current_chunk_bytes = (self.current_chunk_bytes / 2).max(min_chunk);
            self.clean_chunks = 0;
            (effective_queue / 2).clamp(min_yield, (max_yield / 2).max(min_yield))
        } else {
            self.clean_chunks = self.clean_chunks.saturating_add(1);
            if self.clean_chunks >= self.policy.clean_chunks_to_grow
                && self.current_chunk_bytes < max_chunk
            {
                self.clean_chunks = 0;
                self.current_chunk_bytes = (self.current_chunk_bytes + min_chunk).min(max_chunk);
            }
            Duration::ZERO
        };
        self.current_chunk_bytes = self.current_chunk_bytes.clamp(min_chunk, max_chunk);

        BulkChunkDecision {
            chunk_bytes: self.current_chunk_bytes,
            yield_delay,
            yielded: !yield_delay.is_zero(),
            standing_queue: effective_queue,
        }
    }

    /// Update lifetime counters after a chunk decided by [`Self::decide_next_chunk`] was sent.
    pub fn record_chunk_sent(&mut self, bytes: usize, decision: &BulkChunkDecision) {
        self.total_bytes_sent = self.total_bytes_sent.saturating_add(bytes as u64);
        if decision.yielded {
            self.total_yield_events = self.total_yield_events.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traits::TransportPathStats;

    const KIB: usize = 1024;

    fn stats_with(rtt_ms: u64, ce: u64, lost: u64, path: NetworkPath) -> TransportStats {
        TransportStats {
            path: TransportPathStats {
                rtt: Duration::from_millis(rtt_ms),
                congestion_events: ce,
                lost_packets: lost,
                ..TransportPathStats::default()
            },
            network_path: path,
            ..TransportStats::default()
        }
    }

    fn lan(rtt_ms: u64) -> TransportStats {
        stats_with(rtt_ms, 0, 0, NetworkPath::DirectLan)
    }

    const AMPLE: usize = 1024 * 1024;

    fn step(
        y: &mut PerPathBulkYielder,
        now_us: u64,
        stats: &TransportStats,
        dgram: usize,
        pressure: Option<&BulkPressureSnapshot>,
    ) -> BulkChunkDecision {
        let d = y.decide_next_chunk(now_us, stats, dgram, pressure);
        y.record_chunk_sent(d.chunk_bytes, &d);
        d
    }

    fn assert_bounded_yield(d: &BulkChunkDecision, policy: &BulkYieldPolicy) {
        assert!(d.yielded, "expected a yield: {d:?}");
        assert!(
            (policy.min_yield..=policy.max_yield).contains(&d.yield_delay),
            "yield out of bounds: {d:?}"
        );
    }

    /// Drive a clean path until the chunk size is back at `max_chunk_bytes`.
    fn ramp_to_max(y: &mut PerPathBulkYielder, mut now_us: u64) -> u64 {
        for _ in 0..64 {
            now_us += 1_000;
            let d = step(y, now_us, &lan(1), AMPLE, None);
            assert!(!d.yielded);
            if d.chunk_bytes == 64 * KIB {
                return now_us;
            }
        }
        panic!("chunk size never ramped back to 64 KiB");
    }

    #[test]
    fn clean_path_never_yields_and_stays_at_max_chunk() {
        let mut y = PerPathBulkYielder::new(BulkYieldPolicy::default());
        for i in 0..512u64 {
            let d = step(&mut y, i * 1_000, &lan(1), AMPLE, None);
            assert_eq!(d.chunk_bytes, 64 * KIB);
            assert_eq!(d.yield_delay, Duration::ZERO);
            assert!(!d.yielded);
        }
        assert_eq!(y.total_yield_events(), 0);
        assert_eq!(y.total_bytes_sent(), 512 * 64 * KIB as u64);
    }

    #[test]
    fn severe_pressure_shrinks_to_min_chunk_with_bounded_yield_then_recovers() {
        let policy = BulkYieldPolicy::default();
        let mut y = PerPathBulkYielder::new(policy);
        let mut now = 0;
        step(&mut y, now, &lan(1), AMPLE, None);

        // Standing queue: rtt climbs 1 ms -> 30 ms above the windowed min.
        now += 1_000;
        let d = step(&mut y, now, &lan(30), AMPLE, None);
        assert_eq!(d.chunk_bytes, 16 * KIB);
        assert_bounded_yield(&d, &policy);
        assert_eq!(d.standing_queue, Duration::from_millis(29));
        now = ramp_to_max(&mut y, now);

        // Loss delta.
        now += 1_000;
        let d = step(
            &mut y,
            now,
            &stats_with(1, 0, 3, NetworkPath::DirectLan),
            AMPLE,
            None,
        );
        assert_eq!(d.chunk_bytes, 16 * KIB);
        assert_bounded_yield(&d, &policy);
        // Same cumulative counter is not a new delta.
        now += 1_000;
        let d = step(
            &mut y,
            now,
            &stats_with(1, 0, 3, NetworkPath::DirectLan),
            AMPLE,
            None,
        );
        assert!(!d.yielded);
        now = ramp_to_max(&mut y, now);

        // Congestion-event delta (lost counter carried forward from above).
        now += 1_000;
        let d = step(
            &mut y,
            now,
            &stats_with(1, 2, 3, NetworkPath::DirectLan),
            AMPLE,
            None,
        );
        assert_eq!(d.chunk_bytes, 16 * KIB);
        assert_bounded_yield(&d, &policy);
        now += 1_000;
        let d = step(
            &mut y,
            now,
            &stats_with(1, 2, 3, NetworkPath::DirectLan),
            AMPLE,
            None,
        );
        assert!(!d.yielded);
        // Counters going backwards (lan() reports zero) re-seed instead of underflowing.
        now = ramp_to_max(&mut y, now);

        // ABR drain pause via the feed, clamped into [min_yield, max_yield].
        let feed = BulkPressureFeed::new();
        y.set_pressure_feed(Some(feed.clone()));
        feed.update_abr(now + 1_000, Some(200), false, 0);
        now += 1_000;
        let d = step(&mut y, now, &lan(1), AMPLE, None);
        assert_eq!(d.chunk_bytes, 16 * KIB);
        assert_bounded_yield(&d, &policy);
        assert_eq!(d.yield_delay, policy.max_yield);
        feed.update_abr(now, None, false, 0);
        ramp_to_max(&mut y, now);
        assert_eq!(y.total_yield_events(), 4);
    }

    #[test]
    fn moderate_pressure_halves_chunk_down_to_min_then_recovers() {
        let policy = BulkYieldPolicy::default();
        let mut y = PerPathBulkYielder::new(policy);
        let stressed = BulkPressureSnapshot {
            abr_stressed: true,
            updated_at_us: 1,
            ..BulkPressureSnapshot::default()
        };
        let d = step(&mut y, 1_000, &lan(1), AMPLE, Some(&stressed));
        assert_eq!(d.chunk_bytes, 32 * KIB);
        assert_bounded_yield(&d, &policy);
        let d = step(&mut y, 2_000, &lan(1), AMPLE, Some(&stressed));
        assert_eq!(d.chunk_bytes, 16 * KIB);
        assert_bounded_yield(&d, &policy);
        let d = step(&mut y, 3_000, &lan(1), AMPLE, Some(&stressed));
        assert_eq!(d.chunk_bytes, 16 * KIB);
        let mut now = ramp_to_max(&mut y, 3_000);

        // Datagram send-buffer starvation is moderate pressure too.
        now += 1_000;
        let d = step(&mut y, now, &lan(1), 8 * KIB, None);
        assert_eq!(d.chunk_bytes, 32 * KIB);
        assert_bounded_yield(&d, &policy);

        // ABR queue estimate between low and high thresholds.
        now += 1_000;
        let queued = BulkPressureSnapshot {
            abr_queue_us: 6_000,
            updated_at_us: 1,
            ..BulkPressureSnapshot::default()
        };
        let d = step(&mut y, now, &lan(1), AMPLE, Some(&queued));
        assert_eq!(d.chunk_bytes, 16 * KIB);
        assert_eq!(d.yield_delay, Duration::from_millis(3));
        ramp_to_max(&mut y, now);
    }

    #[test]
    fn disabled_mode_never_yields_even_under_severe_congestion() {
        let mut y = PerPathBulkYielder::new(BulkYieldPolicy::disabled());
        let feed = BulkPressureFeed::new();
        feed.update_abr(1, Some(500), true, 50_000);
        y.set_pressure_feed(Some(feed));
        let mut stats = lan(1);
        for i in 0..64u64 {
            stats.path.rtt = Duration::from_millis(1 + i * 10);
            stats.path.congestion_events = i;
            stats.path.lost_packets = i * 2;
            let d = step(&mut y, i * 1_000, &stats, 0, None);
            assert_eq!(d.chunk_bytes, 64 * KIB);
            assert_eq!(d.yield_delay, Duration::ZERO);
            assert!(!d.yielded);
        }
        assert_eq!(y.total_yield_events(), 0);
    }

    #[test]
    fn network_path_switch_resets_min_rtt_window() {
        let mut y = PerPathBulkYielder::new(BulkYieldPolicy::default());
        for i in 0..32u64 {
            let d = step(&mut y, i * 1_000, &lan(1), AMPLE, None);
            assert!(!d.yielded);
        }
        // LAN (1 ms) -> Tailscale direct (30 ms): a new floor, not a 29 ms standing queue.
        let ts = stats_with(30, 0, 0, NetworkPath::TailscaleDirect);
        for i in 32..64u64 {
            let d = step(&mut y, i * 1_000, &ts, AMPLE, None);
            assert!(!d.yielded, "path switch false-triggered: {d:?}");
            assert_eq!(d.standing_queue, Duration::ZERO);
            assert_eq!(d.chunk_bytes, 64 * KIB);
        }
        assert_eq!(y.total_yield_events(), 0);

        // Without a path change the same jump is a real standing queue.
        let mut control = PerPathBulkYielder::new(BulkYieldPolicy::default());
        step(&mut control, 0, &lan(1), AMPLE, None);
        let d = step(&mut control, 1_000, &lan(30), AMPLE, None);
        assert!(d.yielded);
    }

    #[test]
    fn min_rtt_window_expires_old_samples() {
        let mut y = PerPathBulkYielder::new(BulkYieldPolicy::default());
        step(&mut y, 0, &lan(1), AMPLE, None);
        // 11 s later the 1 ms floor has aged out; 30 ms is the new floor.
        let d = step(&mut y, 11_000_000, &lan(30), AMPLE, None);
        assert!(!d.yielded);
        assert_eq!(d.standing_queue, Duration::ZERO);
    }

    #[test]
    fn yielders_are_isolated_per_session() {
        let feed_a = BulkPressureFeed::new();
        let feed_b = BulkPressureFeed::new();
        let mut a =
            PerPathBulkYielder::new(BulkYieldPolicy::default()).with_pressure_feed(feed_a.clone());
        let mut b = PerPathBulkYielder::new(BulkYieldPolicy::default()).with_pressure_feed(feed_b);
        step(&mut a, 1, &lan(1), AMPLE, None);
        step(&mut b, 1, &lan(1), AMPLE, None);
        feed_a.update_abr(1_000, Some(20), true, 15_000);
        for i in 1..32u64 {
            let now = i * 1_000;
            let ce = stats_with(40, i, i, NetworkPath::DirectLan);
            let da = step(&mut a, now, &ce, 0, None);
            assert!(da.yielded);
            let db = step(&mut b, now, &lan(1), AMPLE, None);
            assert!(!db.yielded);
            assert_eq!(db.chunk_bytes, 64 * KIB);
        }
        assert_eq!(a.total_yield_events(), 31);
        assert_eq!(a.current_chunk_bytes(), 16 * KIB);
        assert_eq!(b.total_yield_events(), 0);
        assert_eq!(b.current_chunk_bytes(), 64 * KIB);
    }

    #[test]
    fn paired_media_queue_and_loss_drive_pressure() {
        let policy = BulkYieldPolicy::default();
        let feed = BulkPressureFeed::new();
        let mut y = PerPathBulkYielder::new(policy).with_pressure_feed(feed.clone());
        let mut media = lan(2);
        feed.update_paired_media_stats(1_000, &media);
        assert!(!step(&mut y, 1_000, &lan(1), AMPLE, None).yielded);

        media.path.rtt = Duration::from_millis(20);
        feed.update_paired_media_stats(2_000, &media);
        let d = step(&mut y, 2_000, &lan(1), AMPLE, None);
        assert_eq!(d.standing_queue, Duration::from_millis(18));
        assert_eq!(d.chunk_bytes, 16 * KIB);
        assert_bounded_yield(&d, &policy);

        media.path.rtt = Duration::from_millis(2);
        media.path.lost_packets = 4;
        feed.update_paired_media_stats(3_000, &media);
        let d = step(&mut y, 3_000, &lan(1), AMPLE, None);
        assert_bounded_yield(&d, &policy);
        feed.update_paired_media_stats(4_000, &media);
        assert!(!step(&mut y, 4_000, &lan(1), AMPLE, None).yielded);
    }

    #[test]
    fn pressure_feed_expires_stale_abr_state() {
        let stale = Duration::from_millis(500);
        let feed = BulkPressureFeed::new();
        assert_eq!(
            feed.snapshot(1_000_000, stale),
            BulkPressureSnapshot::default()
        );

        feed.update_abr(1_000, Some(40), true, 7_000);
        let mut media = lan(9);
        media.path.congestion_events = 5;
        media.path.lost_packets = 11;
        feed.update_paired_media_stats(1_000, &media);

        let fresh = feed.snapshot(500_000, stale);
        assert_eq!(fresh.drain_pause_ms, 40);
        assert!(fresh.abr_stressed);
        assert_eq!(fresh.abr_queue_us, 7_000);
        assert_eq!(fresh.paired_media_rtt_us, 9_000);
        assert_eq!(fresh.updated_at_us, 1_000);

        // Exactly at the boundary is still fresh; one microsecond later it is stale.
        assert!(feed.snapshot(501_000, stale).abr_stressed);
        let expired = feed.snapshot(501_001, stale);
        assert_eq!(expired.drain_pause_ms, 0);
        assert!(!expired.abr_stressed);
        assert_eq!(expired.abr_queue_us, 0);
        assert_eq!(expired.paired_media_rtt_us, 0);
        assert_eq!(expired.paired_media_congestion_events, 5);
        assert_eq!(expired.paired_media_lost_packets, 11);

        // A stale drain pause no longer makes a yielder back off.
        let mut y =
            PerPathBulkYielder::new(BulkYieldPolicy::default()).with_pressure_feed(feed.clone());
        let d = step(&mut y, 2_000_000, &lan(1), AMPLE, None);
        assert!(!d.yielded);
        assert_eq!(d.chunk_bytes, 64 * KIB);

        // Feed-clock helpers stamp with the feed's own origin.
        feed.update_abr_now(Some(3), false, 0);
        assert_eq!(feed.snapshot_now(stale).drain_pause_ms, 3);
    }

    #[test]
    fn misconfigured_policy_never_panics_or_stalls() {
        let policy = BulkYieldPolicy {
            min_chunk_bytes: 0,
            max_chunk_bytes: 0,
            min_yield: Duration::from_millis(30),
            max_yield: Duration::from_millis(1),
            ..BulkYieldPolicy::default()
        };
        let mut y = PerPathBulkYielder::new(policy);
        let snap = BulkPressureSnapshot {
            drain_pause_ms: 5,
            updated_at_us: 1,
            ..BulkPressureSnapshot::default()
        };
        let d = y.decide_next_chunk(1, &lan(1), 0, Some(&snap));
        assert_eq!(d.chunk_bytes, 1);
        assert_eq!(d.yield_delay, Duration::from_millis(30));
    }

    #[test]
    fn transfer_stats_accumulate() {
        let mut s = BulkTransferStats::default();
        let big = BulkChunkDecision {
            chunk_bytes: 64 * KIB,
            ..BulkChunkDecision::default()
        };
        let small = BulkChunkDecision {
            chunk_bytes: 16 * KIB,
            yield_delay: Duration::from_millis(5),
            yielded: true,
            standing_queue: Duration::from_millis(12),
        };
        s.record_chunk(64 * KIB, &big);
        s.record_chunk(10, &small);
        assert_eq!(s.bytes_sent, 64 * KIB as u64 + 10);
        assert_eq!(s.chunks_sent, 2);
        assert_eq!(s.yield_events, 1);
        assert_eq!(s.total_yield_us, 5_000);
        assert_eq!(s.min_chunk_bytes, 16 * KIB);
        assert_eq!(s.max_chunk_bytes, 64 * KIB);
        assert_eq!(s.peak_standing_queue_us, 12_000);
    }
}
