//! OS-agnostic audio playback runner, bounded drop-oldest ingress queue,
//! single-clock receiver telemetry, and device-warmup state machine.
#![forbid(unsafe_code)]

use crate::audio::{AudioPlayback, AudioSink};
use plugged_in_media::audio::{
    AudioPlaybackTelemetry, Counts, DeviceClockMetrics, MAX_DATAGRAM, PERIOD_US, Playout, Tick,
    Track,
};
use plugged_in_media::now_monotonic_us;
use std::collections::VecDeque;
use std::sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
    mpsc,
};
use std::thread;
use std::time::{Duration, Instant};

/// Bounded drop-oldest ingress buffer (64 * 5 ms = 320 ms) so Wi-Fi scan
/// bursts evict stale queued audio instead of discarding the live edge.
const INGRESS_CAPACITY: usize = 64;
const STALE_CHANNEL_AGE_US: u64 = 35_000;
/// Bound stale queued or unprimed playout independently of packet arrival or
/// `AudioPlayback`'s lease. Keeps host-loss audio strictly well under 1.2 s.
pub const STALE_PLAYOUT_TIMEOUT: Duration = Duration::from_millis(250);
/// Sustained silence limit before stopping and disposing the CoreAudio unit.
/// Short pauses (e.g. 250–700 ms Wi-Fi scans) silence the ring without tearing
/// down Bluetooth A2DP.
const DEVICE_IDLE_STOP_TIMEOUT: Duration = Duration::from_millis(900);
/// If `output.play()` blocks for at least this long (e.g. Bluetooth A2DP
/// `AudioOutputUnitStart`), refresh the stale timer so the blocking open itself
/// cannot immediately trigger `flush_stale()`.
const BLOCKING_PLAY_REFRESH_THRESHOLD: Duration = Duration::from_millis(50);
/// Inter-packet arrival gap threshold (5x the 5 ms packet period) recorded as
/// an active delivery gap on the single receiver monotonic clock.
const ARRIVAL_GAP_THRESHOLD_US: u64 = 25_000;

pub trait PlaybackOutput {
    fn is_open(&self) -> bool {
        true
    }
    fn warm(&mut self) -> bool {
        true
    }
    fn silence_buffer(&mut self) -> Result<(), String>;
    fn clear(&mut self) -> Result<(), String>;
    fn concealment_wait(&self) -> Option<Duration>;
    fn conceal_if_due(&mut self) -> Result<(), String>;
    fn writable_reserve(&mut self) -> Result<Option<usize>, String>;
    fn target_blocks(&self) -> usize {
        0
    }
    fn observe_arrival_gap_us(&mut self, _gap_us: u64) {}
    fn play(&mut self, tick: Tick) -> Result<(), String>;
}

struct ReceiverTelemetry {
    packets_received: AtomicU64,
    channel_dropped_full: AtomicU64,
    channel_dropped_stale: AtomicU64,
    channel_dropped_muted: AtomicU64,
    arrival_gaps: AtomicU64,
    max_arrival_gap_us: AtomicU64,
    window_max_arrival_gap_us: AtomicU64,
    last_packet_us: AtomicU64,
    stale_flushes: AtomicU64,
    playout_invalid: AtomicU64,
    playout_duplicate: AtomicU64,
    playout_late: AtomicU64,
    playout_skipped: AtomicU64,
    playout_missing: AtomicU64,
    playout_rebuffered: AtomicU64,
    playout_delivered: AtomicU64,
    playout_peak: AtomicU64,
    highest_seen_next: AtomicU64,
    device: Arc<DeviceClockMetrics>,
}

impl ReceiverTelemetry {
    fn new(device: Arc<DeviceClockMetrics>) -> Self {
        Self {
            packets_received: AtomicU64::new(0),
            channel_dropped_full: AtomicU64::new(0),
            channel_dropped_stale: AtomicU64::new(0),
            channel_dropped_muted: AtomicU64::new(0),
            arrival_gaps: AtomicU64::new(0),
            max_arrival_gap_us: AtomicU64::new(0),
            window_max_arrival_gap_us: AtomicU64::new(0),
            last_packet_us: AtomicU64::new(0),
            stale_flushes: AtomicU64::new(0),
            playout_invalid: AtomicU64::new(0),
            playout_duplicate: AtomicU64::new(0),
            playout_late: AtomicU64::new(0),
            playout_skipped: AtomicU64::new(0),
            playout_missing: AtomicU64::new(0),
            playout_rebuffered: AtomicU64::new(0),
            playout_delivered: AtomicU64::new(0),
            playout_peak: AtomicU64::new(0),
            highest_seen_next: AtomicU64::new(0),
            device,
        }
    }

    fn record_seen_index(&self, index: u64) {
        self.highest_seen_next
            .fetch_max(index.saturating_add(1), Ordering::AcqRel);
    }

    fn highest_seen_next(&self) -> u64 {
        self.highest_seen_next.load(Ordering::Acquire)
    }

    fn record_packet_received(&self) {
        self.packets_received.fetch_add(1, Ordering::Relaxed);
    }

    fn record_channel_dropped_full(&self) {
        self.channel_dropped_full.fetch_add(1, Ordering::Relaxed);
    }

    fn record_channel_dropped_stale(&self) {
        self.channel_dropped_stale.fetch_add(1, Ordering::Relaxed);
    }

    fn record_channel_dropped_muted(&self) {
        self.channel_dropped_muted.fetch_add(1, Ordering::Relaxed);
    }

    fn record_stale_flush(&self) {
        self.stale_flushes.fetch_add(1, Ordering::Relaxed);
    }

    fn record_arrival(&self, rx_us: u64, prev_arrival_us: &mut Option<u64>) -> Option<u64> {
        let gap = prev_arrival_us.map(|prev| {
            let gap_us = rx_us.saturating_sub(prev);
            self.max_arrival_gap_us.fetch_max(gap_us, Ordering::Relaxed);
            self.window_max_arrival_gap_us
                .fetch_max(gap_us, Ordering::Relaxed);
            if gap_us > ARRIVAL_GAP_THRESHOLD_US {
                self.arrival_gaps.fetch_add(1, Ordering::Relaxed);
            }
            gap_us
        });
        *prev_arrival_us = Some(rx_us);
        self.last_packet_us.store(rx_us, Ordering::Relaxed);
        gap
    }

    fn take_window_max_arrival_gap_us(&self) -> u64 {
        self.window_max_arrival_gap_us.swap(0, Ordering::AcqRel)
    }

    fn sync_playout(&self, prev: &mut Counts, cur: Counts) {
        let add = |dst: &AtomicU64, before: u64, after: u64| {
            let delta = after.saturating_sub(before);
            if delta > 0 {
                dst.fetch_add(delta, Ordering::Relaxed);
            }
        };
        add(&self.playout_invalid, prev.invalid, cur.invalid);
        add(&self.playout_duplicate, prev.duplicate, cur.duplicate);
        add(&self.playout_late, prev.late, cur.late);
        add(&self.playout_skipped, prev.skipped, cur.skipped);
        add(&self.playout_missing, prev.missing, cur.missing);
        add(&self.playout_rebuffered, prev.rebuffered, cur.rebuffered);
        add(&self.playout_delivered, prev.delivered, cur.delivered);
        self.playout_peak
            .fetch_max(cur.peak as u64, Ordering::Relaxed);
        *prev = cur;
    }

    fn snapshot(&self) -> AudioPlaybackTelemetry {
        AudioPlaybackTelemetry {
            packets_received: self.packets_received.load(Ordering::Relaxed),
            channel_dropped_full: self.channel_dropped_full.load(Ordering::Relaxed),
            channel_dropped_stale: self.channel_dropped_stale.load(Ordering::Relaxed),
            channel_dropped_muted: self.channel_dropped_muted.load(Ordering::Relaxed),
            arrival_gaps: self.arrival_gaps.load(Ordering::Relaxed),
            max_arrival_gap_us: self.max_arrival_gap_us.load(Ordering::Relaxed),
            last_packet_us: self.last_packet_us.load(Ordering::Relaxed),
            stale_flushes: self.stale_flushes.load(Ordering::Relaxed),
            playout: Counts {
                invalid: self.playout_invalid.load(Ordering::Relaxed),
                duplicate: self.playout_duplicate.load(Ordering::Relaxed),
                late: self.playout_late.load(Ordering::Relaxed),
                skipped: self.playout_skipped.load(Ordering::Relaxed),
                missing: self.playout_missing.load(Ordering::Relaxed),
                rebuffered: self.playout_rebuffered.load(Ordering::Relaxed),
                delivered: self.playout_delivered.load(Ordering::Relaxed),
                peak: self.playout_peak.load(Ordering::Relaxed) as usize,
            },
            device: self.device.snapshot(),
        }
    }
}

pub fn playback_with_output<O, F>(
    track: Track,
    stale_timeout: Duration,
    open: F,
) -> Result<AudioPlayback, String>
where
    O: PlaybackOutput + 'static,
    F: FnOnce(Arc<AtomicBool>, Arc<DeviceClockMetrics>) -> Result<O, String> + Send + 'static,
{
    playback_with_output_and_timeout(track, stale_timeout, Duration::from_secs(3), open)
}

pub fn playback_with_output_and_timeout<O, F>(
    track: Track,
    stale_timeout: Duration,
    startup_timeout: Duration,
    open: F,
) -> Result<AudioPlayback, String>
where
    O: PlaybackOutput + 'static,
    F: FnOnce(Arc<AtomicBool>, Arc<DeviceClockMetrics>) -> Result<O, String> + Send + 'static,
{
    let ingress = Arc::new(IngressQueue::new(INGRESS_CAPACITY));
    let worker_ingress = Arc::clone(&ingress);
    let (ready, wait) = mpsc::channel();
    let paused = Arc::new(AtomicBool::new(false));
    let gate = paused.clone();
    let shutdown = Arc::new(AtomicBool::new(false));
    let exiting = shutdown.clone();
    let device_metrics = Arc::new(DeviceClockMetrics::new());
    let telemetry = Arc::new(ReceiverTelemetry::new(Arc::clone(&device_metrics)));
    let worker_telemetry = Arc::clone(&telemetry);
    let worker = thread::Builder::new()
        .name("screen-audio".into())
        .spawn(move || {
            let output = match open(gate.clone(), device_metrics) {
                Ok(output) => output,
                Err(error) => {
                    let _ = ready.send(Err(error));
                    return;
                }
            };
            if !exiting.load(Ordering::Acquire)
                && ready.send(Ok(())).is_ok()
                && let Err(error) = run(
                    track,
                    &worker_ingress,
                    &gate,
                    &exiting,
                    &worker_telemetry,
                    output,
                    stale_timeout,
                )
            {
                exiting.store(true, Ordering::Release);
                eprintln!("screen audio stopped: {error}");
            }
            worker_ingress.close();
        })
        .map_err(|e| e.to_string())?;
    match wait.recv_timeout(startup_timeout) {
        Ok(Ok(())) => Ok(AudioPlayback::new(
            track,
            Arc::new(Sink {
                track,
                ingress,
                paused,
                shutdown,
                telemetry,
                worker: Mutex::new(Some(worker)),
            }),
        )),
        Ok(Err(error)) => {
            shutdown.store(true, Ordering::Release);
            ingress.stop();
            Err(error)
        }
        Err(error) => {
            shutdown.store(true, Ordering::Release);
            ingress.stop();
            Err(error.to_string())
        }
    }
}

enum PushOutcome {
    Queued,
    EvictedOldest,
    Closed,
}

enum MuteRequest {
    DeferredDuringOpen,
    FlushAck(mpsc::Receiver<()>),
    Closed,
}

enum IngressBatch {
    Stopped,
    Flush(Vec<mpsc::Sender<()>>),
    Warm(u64),
    Packets(Vec<(u64, Vec<u8>)>),
    Timeout,
}

struct IngressState {
    packets: VecDeque<(u64, Vec<u8>)>,
    flush_waiters: Vec<mpsc::Sender<()>>,
    warm_requested: bool,
    warm_gen: u64,
    desired_muted: bool,
    muted_during_open: bool,
    opening: bool,
    stopped: bool,
    closed: bool,
}

struct IngressQueue {
    state: Mutex<IngressState>,
    ready: Condvar,
    warm_ready: AtomicBool,
    adaptive_pcm: AtomicBool,
    capacity: usize,
}

impl IngressQueue {
    fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new(IngressState {
                packets: VecDeque::with_capacity(capacity),
                flush_waiters: Vec::new(),
                warm_requested: false,
                warm_gen: 0,
                desired_muted: false,
                muted_during_open: false,
                opening: false,
                stopped: false,
                closed: false,
            }),
            ready: Condvar::new(),
            warm_ready: AtomicBool::new(false),
            adaptive_pcm: AtomicBool::new(false),
            capacity: capacity.max(1),
        }
    }

    fn push_packet(&self, rx_us: u64, packet: Vec<u8>) -> PushOutcome {
        let mut state = self.state.lock().unwrap();
        if state.stopped || state.closed {
            return PushOutcome::Closed;
        }
        let outcome = if state.packets.len() >= self.capacity {
            state.packets.pop_front();
            PushOutcome::EvictedOldest
        } else {
            PushOutcome::Queued
        };
        state.packets.push_back((rx_us, packet));
        self.ready.notify_one();
        outcome
    }

    fn request_warm(&self, paused: &AtomicBool) -> bool {
        let mut state = self.state.lock().unwrap();
        if state.stopped || state.closed {
            return false;
        }
        state.desired_muted = false;
        state.warm_gen = state.warm_gen.wrapping_add(1);
        state.warm_requested = true;
        state.muted_during_open = false;
        if !state.opening {
            paused.store(false, Ordering::Release);
        }
        self.ready.notify_one();
        true
    }

    fn finish_clear_after_open(&self, paused: &AtomicBool, shutdown: &AtomicBool) {
        let mut state = self.state.lock().unwrap();
        state.opening = false;
        if !state.desired_muted
            && !state.stopped
            && !state.closed
            && !shutdown.load(Ordering::Acquire)
        {
            paused.store(false, Ordering::Release);
        }
    }

    fn request_warm_if_idle(&self, paused: &AtomicBool, shutdown: &AtomicBool) -> bool {
        if self.warm_ready.load(Ordering::Acquire)
            || paused.load(Ordering::Acquire)
            || shutdown.load(Ordering::Acquire)
        {
            return false;
        }
        let mut state = self.state.lock().unwrap();
        if state.stopped
            || state.closed
            || state.opening
            || state.warm_requested
            || self.warm_ready.load(Ordering::Acquire)
            || paused.load(Ordering::Acquire)
            || shutdown.load(Ordering::Acquire)
        {
            return false;
        }
        state.warm_gen = state.warm_gen.wrapping_add(1);
        state.warm_requested = true;
        state.muted_during_open = false;
        self.ready.notify_one();
        true
    }

    fn request_mute_or_flush(&self) -> MuteRequest {
        let mut state = self.state.lock().unwrap();
        if state.stopped || state.closed {
            return MuteRequest::Closed;
        }
        state.desired_muted = true;
        state.warm_gen = state.warm_gen.wrapping_add(1);
        state.packets.clear();
        if state.opening || state.warm_requested {
            state.warm_requested = false;
            state.muted_during_open = true;
            self.ready.notify_one();
            return MuteRequest::DeferredDuringOpen;
        }
        let (ack, done) = mpsc::channel();
        state.flush_waiters.push(ack);
        self.ready.notify_one();
        MuteRequest::FlushAck(done)
    }

    fn begin_opening_play(&self) -> u64 {
        let mut state = self.state.lock().unwrap();
        state.opening = true;
        state.warm_gen
    }

    fn finish_opening_play(&self, open_gen: u64, will_clear: bool) -> bool {
        let mut state = self.state.lock().unwrap();
        let cancelled =
            state.stopped || state.closed || state.muted_during_open || state.warm_gen != open_gen;
        if state.warm_gen == open_gen {
            state.muted_during_open = false;
        }
        if cancelled || will_clear {
            // Keep `opening = true` until `output.clear()` completes so an unmute
            // racing before `clear()` cannot drop the CoreAudio silence gate early.
            self.warm_ready.store(false, Ordering::Release);
        } else {
            state.opening = false;
        }
        cancelled
    }

    fn finish_warm(
        &self,
        warm_gen: u64,
        warm_ok: bool,
        paused: &AtomicBool,
        shutdown: &AtomicBool,
    ) -> bool {
        let mut state = self.state.lock().unwrap();
        if !warm_ok {
            state.opening = false;
            if warm_gen == state.warm_gen {
                state.muted_during_open = false;
            }
            self.warm_ready.store(false, Ordering::Release);
            shutdown.store(true, Ordering::Release);
            return false;
        }
        let cancelled = state.muted_during_open
            || state.stopped
            || state.closed
            || !state.flush_waiters.is_empty()
            || warm_gen != state.warm_gen
            || paused.load(Ordering::Acquire)
            || shutdown.load(Ordering::Acquire);
        if cancelled {
            // Keep `opening = true` through `output.clear()` in `run()`.
            if warm_gen == state.warm_gen {
                state.muted_during_open = false;
            }
            self.warm_ready.store(false, Ordering::Release);
            false
        } else {
            state.opening = false;
            self.warm_ready.store(true, Ordering::Release);
            true
        }
    }

    fn stop(&self) {
        let mut state = self.state.lock().unwrap();
        state.warm_gen = state.warm_gen.wrapping_add(1);
        state.stopped = true;
        state.warm_requested = false;
        state.muted_during_open = true;
        state.packets.clear();
        state.flush_waiters.clear();
        self.warm_ready.store(false, Ordering::Release);
        self.ready.notify_all();
    }

    fn close(&self) {
        let mut state = self.state.lock().unwrap();
        state.closed = true;
        state.warm_requested = false;
        state.muted_during_open = true;
        state.packets.clear();
        state.flush_waiters.clear();
        self.warm_ready.store(false, Ordering::Release);
        self.ready.notify_all();
    }

    fn has_work(state: &IngressState) -> bool {
        state.stopped
            || state.closed
            || !state.flush_waiters.is_empty()
            || state.warm_requested
            || !state.packets.is_empty()
    }

    fn drain_timeout(&self, timeout: Duration, max_packets: usize) -> IngressBatch {
        let mut state = self.state.lock().unwrap();
        if !Self::has_work(&state) && !timeout.is_zero() {
            let (guard, _) = self
                .ready
                .wait_timeout_while(state, timeout, |s| !Self::has_work(s))
                .unwrap();
            state = guard;
        }
        if state.stopped {
            return IngressBatch::Stopped;
        }
        if !state.flush_waiters.is_empty() {
            state.packets.clear();
            state.warm_requested = false;
            return IngressBatch::Flush(std::mem::take(&mut state.flush_waiters));
        }
        if state.warm_requested {
            state.warm_requested = false;
            state.muted_during_open = false;
            state.opening = true;
            return IngressBatch::Warm(state.warm_gen);
        }
        if !state.packets.is_empty() {
            let count = state.packets.len().min(max_packets);
            let packets = state.packets.drain(..count).collect();
            return IngressBatch::Packets(packets);
        }
        if state.closed {
            return IngressBatch::Stopped;
        }
        IngressBatch::Timeout
    }

    fn drain_ready(&self, max_packets: usize) -> IngressBatch {
        self.drain_timeout(Duration::ZERO, max_packets)
    }
}

struct Sink {
    track: Track,
    ingress: Arc<IngressQueue>,
    paused: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    telemetry: Arc<ReceiverTelemetry>,
    worker: Mutex<Option<thread::JoinHandle<()>>>,
}

impl Drop for Sink {
    fn drop(&mut self) {
        self.ingress.stop();
    }
}

impl AudioSink for Sink {
    fn failed(&self) -> bool {
        self.shutdown.load(Ordering::Acquire)
            || self
                .worker
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(thread::JoinHandle::is_finished)
    }

    fn ready_for_stream(&self) -> bool {
        self.ingress.warm_ready.load(Ordering::Acquire)
    }

    fn ensure_warm(&self) {
        self.ingress
            .request_warm_if_idle(&self.paused, &self.shutdown);
    }

    fn telemetry(&self) -> Option<AudioPlaybackTelemetry> {
        Some(self.telemetry.snapshot())
    }

    fn take_window_max_arrival_gap_us(&self) -> u64 {
        self.telemetry.take_window_max_arrival_gap_us()
    }

    fn enable_adaptive_pcm(&self) {
        self.ingress.adaptive_pcm.store(true, Ordering::Release);
    }

    fn packet(&self, bytes: &[u8]) {
        if bytes.len() > MAX_DATAGRAM {
            return;
        }
        // Record the highest validated sequence index before any channel/mute discard so
        // a later flush cannot let delayed older packets reprime the ring.
        let parsed_index = if self.ingress.adaptive_pcm.load(Ordering::Acquire) {
            self.track.parse_adaptive(bytes).map(|(idx, _, _)| idx)
        } else {
            self.track.parse(bytes).map(|(idx, _)| idx)
        };
        if let Some(index) = parsed_index {
            self.telemetry.record_seen_index(index);
        }
        if self.paused.load(Ordering::Acquire) || self.shutdown.load(Ordering::Acquire) {
            self.telemetry.record_channel_dropped_muted();
            return;
        }
        match self.ingress.push_packet(now_monotonic_us(), bytes.to_vec()) {
            PushOutcome::Queued => {
                self.telemetry.record_packet_received();
            }
            PushOutcome::EvictedOldest => {
                self.telemetry.record_packet_received();
                self.telemetry.record_channel_dropped_full();
            }
            PushOutcome::Closed => self.telemetry.record_channel_dropped_muted(),
        }
    }

    fn mute(&self, muted: bool) {
        let guard = self.worker.lock().unwrap();
        if guard.is_none() {
            return;
        }
        if muted {
            self.paused.store(true, Ordering::Release);
            self.ingress.warm_ready.store(false, Ordering::Release);
            match self.ingress.request_mute_or_flush() {
                MuteRequest::DeferredDuringOpen => {}
                MuteRequest::FlushAck(done) => {
                    if done.recv_timeout(Duration::from_millis(100)).is_err() {
                        // Refuse to resume after a failed flush. A stalled output
                        // device must not wedge the video and input tasks.
                        self.shutdown.store(true, Ordering::Release);
                        self.ingress.stop();
                    }
                }
                MuteRequest::Closed => {
                    self.shutdown.store(true, Ordering::Release);
                    self.ingress.stop();
                }
            }
        } else if !self.shutdown.load(Ordering::Acquire) {
            self.ingress.request_warm(&self.paused);
        }
    }

    fn stop(&self) {
        if let Some(worker) = self.worker.lock().unwrap().take() {
            self.paused.store(true, Ordering::Release);
            self.ingress.warm_ready.store(false, Ordering::Release);
            self.shutdown.store(true, Ordering::Release);
            self.ingress.stop();
            if worker.is_finished() {
                let _ = worker.join();
            }
        }
    }
}

fn run<O: PlaybackOutput>(
    track: Track,
    ingress: &IngressQueue,
    paused: &AtomicBool,
    shutdown: &AtomicBool,
    telemetry: &ReceiverTelemetry,
    mut output: O,
    stale_timeout: Duration,
) -> Result<(), String> {
    let new_queue = || Playout::new(track, 3).expect("15 ms fits the playout queue");
    let mut queue = new_queue();
    let mut prev_counts = Counts::default();
    let idle = Duration::from_secs(60);
    let mut wait = idle;
    let idle_stop_timeout = (stale_timeout * 3).min(DEVICE_IDLE_STOP_TIMEOUT);
    let mut last_fresh_packet: Option<Instant> = None;
    let mut silenced_since: Option<Instant> = None;
    let mut prev_arrival_us: Option<u64> = None;

    let flush_stale = |queue: &mut Playout,
                       prev_counts: &mut Counts,
                       output: &mut O,
                       last_fresh_packet: &mut Option<Instant>,
                       silenced_since: &mut Option<Instant>,
                       prev_arrival_us: Option<u64>|
     -> Result<(), String> {
        // Preserve the arrival clock across starvation. Only deliberate mute
        // resets it. Otherwise every gap above the stale limit disappears.
        if let Some(last_us) = prev_arrival_us {
            queue.flush_after_gap_at(telemetry.highest_seen_next(), last_us);
        } else {
            queue.flush_preserving_fence_at(telemetry.highest_seen_next());
        }
        telemetry.sync_playout(prev_counts, queue.counts());
        // Silence the ring in place without stopping the AudioUnit or tearing
        // down Bluetooth A2DP. Sustained silence stops the device later.
        output.silence_buffer()?;
        *silenced_since = *last_fresh_packet;
        *last_fresh_packet = None;
        telemetry.record_stale_flush();
        Ok(())
    };

    let res: Result<(), String> = (|| {
        loop {
            if shutdown.load(Ordering::Acquire) {
                return Ok(());
            }
            // Drain all ready ingress packets up to INGRESS_CAPACITY before
            // deciding a packet was lost so bursts reveal the live edge cleanly.
            let timed_out = match ingress.drain_timeout(wait, INGRESS_CAPACITY) {
                IngressBatch::Stopped => return Ok(()),
                IngressBatch::Timeout => true,
                IngressBatch::Flush(waiters) => {
                    queue.flush_preserving_fence_at(telemetry.highest_seen_next());
                    telemetry.sync_playout(&mut prev_counts, queue.counts());
                    output.clear()?;
                    ingress.warm_ready.store(false, Ordering::Release);
                    last_fresh_packet = None;
                    silenced_since = None;
                    prev_arrival_us = None;
                    for ack in waiters {
                        let _ = ack.send(());
                    }
                    false
                }
                IngressBatch::Warm(warm_gen) => {
                    let warm_ok = output.warm();
                    let keep = ingress.finish_warm(warm_gen, warm_ok, paused, shutdown);
                    if !warm_ok {
                        let _ = output.clear();
                        return Err("audio output warm-up failed".into());
                    }
                    if !keep {
                        queue.flush_preserving_fence_at(telemetry.highest_seen_next());
                        telemetry.sync_playout(&mut prev_counts, queue.counts());
                        output.clear()?;
                        ingress.finish_clear_after_open(paused, shutdown);
                        last_fresh_packet = None;
                        silenced_since = None;
                        prev_arrival_us = None;
                    } else {
                        last_fresh_packet = None;
                        silenced_since = None;
                        prev_arrival_us = None;
                    }
                    false
                }
                IngressBatch::Packets(packets) => {
                    let allow_pcm = ingress.adaptive_pcm.load(Ordering::Acquire);
                    queue.set_allow_adaptive_pcm(allow_pcm);
                    for (rx_us, packet) in packets {
                        if paused.load(Ordering::Acquire) || shutdown.load(Ordering::Acquire) {
                            telemetry.record_channel_dropped_muted();
                            continue;
                        }
                        let parsed_index = if allow_pcm {
                            track.parse_adaptive(&packet).map(|(idx, _, _)| idx)
                        } else {
                            track.parse(&packet).map(|(idx, _)| idx)
                        };
                        if let Some(index) = parsed_index {
                            telemetry.record_seen_index(index);
                        }
                        let now_us = now_monotonic_us();
                        if now_us.saturating_sub(rx_us) >= STALE_CHANNEL_AGE_US {
                            telemetry.record_channel_dropped_stale();
                            continue;
                        }
                        if last_fresh_packet.is_some_and(|at| at.elapsed() >= stale_timeout) {
                            flush_stale(
                                &mut queue,
                                &mut prev_counts,
                                &mut output,
                                &mut last_fresh_packet,
                                &mut silenced_since,
                                prev_arrival_us,
                            )?;
                        }
                        if queue.push(rx_us, &packet) {
                            last_fresh_packet = Some(Instant::now());
                            silenced_since = None;
                            if let Some(gap_us) =
                                telemetry.record_arrival(rx_us, &mut prev_arrival_us)
                            {
                                output.observe_arrival_gap_us(gap_us);
                            }
                        }
                    }
                    false
                }
            };
            if !paused.load(Ordering::Acquire) && !shutdown.load(Ordering::Acquire) {
                if last_fresh_packet.is_some_and(|at| at.elapsed() >= stale_timeout) {
                    flush_stale(
                        &mut queue,
                        &mut prev_counts,
                        &mut output,
                        &mut last_fresh_packet,
                        &mut silenced_since,
                        prev_arrival_us,
                    )?;
                }
                if silenced_since.is_some_and(|at| at.elapsed() >= idle_stop_timeout) {
                    output.clear()?;
                    ingress.warm_ready.store(false, Ordering::Release);
                    silenced_since = None;
                }
            }
            wait = idle;
            for _ in 0..8 {
                if paused.load(Ordering::Acquire) || shutdown.load(Ordering::Acquire) {
                    break;
                }
                let Some(buffered) = output.writable_reserve()? else {
                    if !output.is_open() {
                        ingress.warm_ready.store(false, Ordering::Release);
                    }
                    break;
                };
                let tick = queue.pull_for_device_at_with_target(
                    buffered,
                    now_monotonic_us(),
                    output.target_blocks(),
                );
                if matches!(tick, Tick::Wait) {
                    break;
                }
                let pre_block_fence = telemetry.highest_seen_next();
                let was_open = output.is_open();
                let open_gen = if !was_open {
                    Some(ingress.begin_opening_play())
                } else {
                    None
                };
                let play_start = Instant::now();
                let play_res = output.play(tick);
                let post_play_paused = !was_open
                    && (paused.load(Ordering::Acquire) || shutdown.load(Ordering::Acquire));
                let muted_during_play = if let Some(open_gen) = open_gen {
                    ingress.finish_opening_play(open_gen, play_res.is_ok() && post_play_paused)
                } else {
                    false
                };
                if !output.is_open() {
                    ingress.warm_ready.store(false, Ordering::Release);
                }
                play_res?;
                if muted_during_play || post_play_paused {
                    queue.flush_preserving_fence_at(telemetry.highest_seen_next());
                    telemetry.sync_playout(&mut prev_counts, queue.counts());
                    output.clear()?;
                    ingress.warm_ready.store(false, Ordering::Release);
                    ingress.finish_clear_after_open(paused, shutdown);
                    last_fresh_packet = None;
                    silenced_since = None;
                    prev_arrival_us = None;
                    break;
                }
                if play_start.elapsed() >= BLOCKING_PLAY_REFRESH_THRESHOLD {
                    // Discard the stale PCM pushed before a blocking device open
                    // (e.g. Bluetooth A2DP startup) and flush only pre-block queued
                    // packets without stopping the newly started AudioUnit; preserve
                    // fresh packets that arrived in `ingress` while blocked.
                    queue.flush_preserving_fence_at(pre_block_fence);
                    telemetry.sync_playout(&mut prev_counts, queue.counts());
                    output.silence_buffer()?;
                    last_fresh_packet = Some(Instant::now());
                    silenced_since = None;
                    let drain_now_us = now_monotonic_us();
                    match ingress.drain_ready(INGRESS_CAPACITY) {
                        IngressBatch::Stopped => return Ok(()),
                        IngressBatch::Timeout => {}
                        IngressBatch::Warm(warm_gen) => {
                            let warm_ok = output.warm();
                            let keep = ingress.finish_warm(warm_gen, warm_ok, paused, shutdown);
                            if !warm_ok {
                                let _ = output.clear();
                                return Err("audio output warm-up failed".into());
                            }
                            if !keep {
                                queue.flush_preserving_fence_at(telemetry.highest_seen_next());
                                telemetry.sync_playout(&mut prev_counts, queue.counts());
                                output.clear()?;
                                ingress.finish_clear_after_open(paused, shutdown);
                                last_fresh_packet = None;
                                silenced_since = None;
                                prev_arrival_us = None;
                            }
                        }
                        IngressBatch::Flush(waiters) => {
                            queue.flush_preserving_fence_at(telemetry.highest_seen_next());
                            telemetry.sync_playout(&mut prev_counts, queue.counts());
                            output.clear()?;
                            ingress.warm_ready.store(false, Ordering::Release);
                            last_fresh_packet = None;
                            silenced_since = None;
                            prev_arrival_us = None;
                            for ack in waiters {
                                let _ = ack.send(());
                            }
                        }
                        IngressBatch::Packets(packets) => {
                            for (rx_us, packet) in packets {
                                if paused.load(Ordering::Acquire)
                                    || shutdown.load(Ordering::Acquire)
                                {
                                    telemetry.record_channel_dropped_muted();
                                    continue;
                                }
                                if let Some((index, _)) = track.parse(&packet) {
                                    telemetry.record_seen_index(index);
                                }
                                if drain_now_us.saturating_sub(rx_us) >= STALE_CHANNEL_AGE_US {
                                    telemetry.record_channel_dropped_stale();
                                    continue;
                                }
                                if queue.push(rx_us, &packet) {
                                    last_fresh_packet = Some(Instant::now());
                                    if let Some(gap_us) =
                                        telemetry.record_arrival(rx_us, &mut prev_arrival_us)
                                    {
                                        output.observe_arrival_gap_us(gap_us);
                                    }
                                }
                            }
                        }
                    }
                    break;
                }
            }
            telemetry.sync_playout(&mut prev_counts, queue.counts());
            if !paused.load(Ordering::Acquire) && !shutdown.load(Ordering::Acquire) {
                if queue.has_pending() {
                    wait = Duration::from_micros(PERIOD_US);
                } else {
                    if timed_out {
                        output.conceal_if_due()?;
                        if !output.is_open() {
                            ingress.warm_ready.store(false, Ordering::Release);
                        }
                    }
                    wait = output.concealment_wait().unwrap_or(idle);
                }
                if let Some(at) = last_fresh_packet {
                    wait = wait.min(stale_timeout.saturating_sub(at.elapsed()));
                } else if let Some(at) = silenced_since {
                    wait = wait.min(idle_stop_timeout.saturating_sub(at.elapsed()));
                }
            }
        }
    })();
    telemetry.sync_playout(&mut prev_counts, queue.counts());
    let _ = output.clear();
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audio::SoundState;
    use plugged_in_media::audio::{Codec, FRAMES};
    use std::num::NonZeroU64;
    use std::sync::atomic::AtomicUsize;

    const TRACK: Track = Track {
        generation: NonZeroU64::MIN,
        codec: Codec::Opus,
    };
    const RING_CAPACITY: usize = 4096;

    fn packet(id: u64) -> Vec<u8> {
        TRACK.packet(id, &[id as u8]).unwrap()
    }

    struct FakeDeviceState {
        buffered_frames: AtomicUsize,
        primed: AtomicBool,
        running: AtomicBool,
        silence_calls: AtomicUsize,
        clear_calls: AtomicUsize,
        played_ticks: AtomicUsize,
        warm_calls: AtomicUsize,
        warm_delay: Mutex<Option<Duration>>,
        first_play_delay: Mutex<Option<Duration>>,
        silenced: Arc<AtomicBool>,
        metrics: Arc<DeviceClockMetrics>,
    }

    impl FakeDeviceState {
        fn pull_device(&self, wanted: usize, now_us: u64) -> usize {
            if self.silenced.load(Ordering::Acquire) || !self.running.load(Ordering::Acquire) {
                self.primed.store(false, Ordering::Relaxed);
                self.metrics.record_silenced_pull(now_us);
                return 0;
            }
            let ready = self.buffered_frames.load(Ordering::Acquire);
            let threshold = wanted.clamp(4 * FRAMES, RING_CAPACITY - FRAMES);
            if !self.primed.load(Ordering::Relaxed) && ready < threshold {
                self.metrics.record_priming_pull(now_us);
                return 0;
            }
            let count = ready.min(wanted);
            self.buffered_frames.fetch_sub(count, Ordering::AcqRel);
            if count < wanted {
                self.primed.store(false, Ordering::Relaxed);
                self.metrics.record_underrun(count, wanted - count, now_us);
            } else {
                self.primed.store(true, Ordering::Relaxed);
                self.metrics.record_consumed(count, now_us);
            }
            count
        }
    }

    struct FakeOutput {
        state: Arc<FakeDeviceState>,
        conceal_budget: usize,
    }

    impl PlaybackOutput for FakeOutput {
        fn is_open(&self) -> bool {
            self.state.running.load(Ordering::Acquire)
        }

        fn warm(&mut self) -> bool {
            if self.state.running.load(Ordering::Acquire) {
                return true;
            }
            if let Some(delay) = self.state.warm_delay.lock().unwrap().take() {
                thread::sleep(delay);
            }
            self.state.warm_calls.fetch_add(1, Ordering::AcqRel);
            self.state.running.store(true, Ordering::Release);
            true
        }

        fn silence_buffer(&mut self) -> Result<(), String> {
            self.state.primed.store(false, Ordering::Release);
            self.state.buffered_frames.store(0, Ordering::Release);
            self.state.silence_calls.fetch_add(1, Ordering::AcqRel);
            self.conceal_budget = 0;
            Ok(())
        }

        fn clear(&mut self) -> Result<(), String> {
            self.state.running.store(false, Ordering::Release);
            self.state.primed.store(false, Ordering::Release);
            self.state.buffered_frames.store(0, Ordering::Release);
            self.state.clear_calls.fetch_add(1, Ordering::AcqRel);
            self.conceal_budget = 0;
            Ok(())
        }

        fn concealment_wait(&self) -> Option<Duration> {
            if !self.state.primed.load(Ordering::Acquire) || self.conceal_budget >= 2 {
                return None;
            }
            Some(Duration::from_millis(5))
        }

        fn conceal_if_due(&mut self) -> Result<(), String> {
            if self.state.primed.load(Ordering::Acquire) && self.conceal_budget < 2 {
                self.conceal_budget += 1;
                self.state.metrics.record_concealed_block();
                self.state
                    .buffered_frames
                    .fetch_add(FRAMES, Ordering::AcqRel);
            }
            Ok(())
        }

        fn writable_reserve(&mut self) -> Result<Option<usize>, String> {
            let ready = self.state.buffered_frames.load(Ordering::Acquire);
            if ready >= RING_CAPACITY - FRAMES {
                return Ok(None);
            }
            Ok(Some(ready))
        }

        fn play(&mut self, tick: Tick) -> Result<(), String> {
            if matches!(tick, Tick::Wait) {
                return Ok(());
            }
            if let Some(delay) = self.state.first_play_delay.lock().unwrap().take() {
                thread::sleep(delay);
            }
            self.conceal_budget = 0;
            self.state.running.store(true, Ordering::Release);
            self.state
                .buffered_frames
                .fetch_add(FRAMES, Ordering::AcqRel);
            self.state.played_ticks.fetch_add(1, Ordering::AcqRel);
            Ok(())
        }
    }

    fn spawn_fake(stale_timeout: Duration) -> (AudioPlayback, Arc<FakeDeviceState>) {
        spawn_fake_with_delay(stale_timeout, None)
    }

    fn spawn_fake_with_delay(
        stale_timeout: Duration,
        first_play_delay: Option<Duration>,
    ) -> (AudioPlayback, Arc<FakeDeviceState>) {
        spawn_fake_with_delays(stale_timeout, None, first_play_delay)
    }

    fn spawn_fake_with_delays(
        stale_timeout: Duration,
        warm_delay: Option<Duration>,
        first_play_delay: Option<Duration>,
    ) -> (AudioPlayback, Arc<FakeDeviceState>) {
        let holder: Arc<Mutex<Option<Arc<FakeDeviceState>>>> = Arc::new(Mutex::new(None));
        let slot = Arc::clone(&holder);
        let playback = playback_with_output(TRACK, stale_timeout, move |silenced, metrics| {
            let state = Arc::new(FakeDeviceState {
                buffered_frames: AtomicUsize::new(0),
                primed: AtomicBool::new(false),
                running: AtomicBool::new(false),
                silence_calls: AtomicUsize::new(0),
                clear_calls: AtomicUsize::new(0),
                played_ticks: AtomicUsize::new(0),
                warm_calls: AtomicUsize::new(0),
                warm_delay: Mutex::new(warm_delay),
                first_play_delay: Mutex::new(first_play_delay),
                silenced,
                metrics,
            });
            *slot.lock().unwrap() = Some(Arc::clone(&state));
            Ok(FakeOutput {
                state,
                conceal_budget: 0,
            })
        })
        .expect("fake playback opens");
        let state = holder.lock().unwrap().take().expect("fake device created");
        (playback, state)
    }

    fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if pred() {
                return true;
            }
            thread::sleep(Duration::from_millis(5));
        }
        pred()
    }

    #[test]
    fn host_loss_flushes_stale_unprimed_audio_within_bound_and_prevents_regrant() {
        assert!(
            STALE_PLAYOUT_TIMEOUT <= Duration::from_millis(1200),
            "production stale flush timeout must stay strictly within 1.2 s"
        );
        let stale_timeout = Duration::from_millis(60);
        let (mut playback, device) = spawn_fake(stale_timeout);
        playback.mark_request_issued_for_test();
        let now = Instant::now();

        // Push 2 packets (10 ms = 480 frames, below the 20 ms priming threshold).
        playback.receive(&packet(0), now);
        playback.receive(&packet(1), now + Duration::from_millis(5));
        assert!(wait_until(Duration::from_millis(200), || {
            device.buffered_frames.load(Ordering::Acquire) == 2 * FRAMES
        }));
        assert!(device.running.load(Ordering::Acquire));

        // Host vanishes silently: no further packets and no PAX1 Stop yet.
        // The worker must flush stale samples and stop the output device well
        // within 1.2 s without waiting for the 60 s idle timeout.
        assert!(wait_until(Duration::from_millis(400), || {
            playback.telemetry().is_some_and(|t| t.stale_flushes >= 1)
                && !device.running.load(Ordering::Acquire)
        }));
        assert_eq!(device.buffered_frames.load(Ordering::Acquire), 0);
        assert_eq!(device.pull_device(128, now_monotonic_us()), 0);
        assert_eq!(playback.telemetry().unwrap().device.underruns, 0);

        // Once Stop arrives, playback is permanently closed with zero post-Stop
        // audio and no automatic regrant.
        let played_before_stop = device.played_ticks.load(Ordering::Acquire);
        playback.stop();
        playback.mute(false);
        playback.receive(&packet(2), now + Duration::from_secs(1));
        thread::sleep(Duration::from_millis(20));
        assert_eq!(playback.status.get(), SoundState::Stopped);
        assert_eq!(
            device.played_ticks.load(Ordering::Acquire),
            played_before_stop
        );
        assert_eq!(device.pull_device(128, now_monotonic_us()), 0);
        assert_eq!(playback.telemetry().unwrap().device.underruns, 0);
    }

    #[test]
    fn unprimed_ring_with_reordering_hole_flushes_at_stale_bound() {
        let stale_timeout = Duration::from_millis(60);
        let (mut playback, device) = spawn_fake(stale_timeout);
        playback.mark_request_issued_for_test();
        let now = Instant::now();

        // 3 packets leave 720 frames (>= 2 * FRAMES, unprimed), followed by a
        // reordered future packet (index 4, missing 3) so pull_for_device holds
        // Tick::Wait with queue.has_pending() == true.
        for (i, id) in [0u64, 1, 2, 4].into_iter().enumerate() {
            playback.receive(&packet(id), now + Duration::from_millis(i as u64 * 5));
        }
        assert!(wait_until(Duration::from_millis(200), || {
            device.buffered_frames.load(Ordering::Acquire) == 3 * FRAMES
        }));

        // Abrupt packet cessation must still flush stale state instead of
        // spinning forever on the 5 ms pending timer.
        assert!(wait_until(Duration::from_millis(400), || {
            playback.telemetry().is_some_and(|t| t.stale_flushes == 1)
                && !device.running.load(Ordering::Acquire)
                && device.buffered_frames.load(Ordering::Acquire) == 0
        }));
        playback.stop();
    }

    #[test]
    fn stale_flush_retains_the_outage_in_telemetry_and_accepts_live_audio() {
        let (mut playback, device) = spawn_fake(Duration::from_millis(60));
        playback.mark_request_issued_for_test();
        let now = Instant::now();
        playback.receive(&packet(0), now);
        assert!(wait_until(Duration::from_millis(400), || {
            device.clear_calls.load(Ordering::Acquire) == 1
        }));
        playback.receive(&packet(70), now + Duration::from_millis(350));
        assert!(wait_until(Duration::from_millis(200), || {
            playback
                .telemetry()
                .is_some_and(|t| t.playout.delivered == 2)
        }));
        let summary = playback.telemetry().unwrap();
        assert_eq!(summary.arrival_gaps, 1);
        assert!(summary.max_arrival_gap_us >= 60_000);
        playback.stop();
    }

    #[test]
    fn intentional_mute_and_shutdown_exclude_underruns_and_arrival_gaps() {
        let (mut playback, device) = spawn_fake(Duration::from_millis(250));
        playback.mark_request_issued_for_test();
        let now = Instant::now();

        for i in 0..5u64 {
            playback.receive(&packet(i), now + Duration::from_millis(i * 5));
        }
        assert!(wait_until(Duration::from_millis(200), || {
            device.buffered_frames.load(Ordering::Acquire) >= 4 * FRAMES
        }));
        // Pull cleanly while active and primed.
        assert_eq!(device.pull_device(240, now_monotonic_us()), 240);
        assert_eq!(playback.telemetry().unwrap().device.underruns, 0);

        // Intentional mute immediately silences the device without counting an
        // underrun, and waiting > ARRIVAL_GAP_THRESHOLD_US while muted must not
        // pollute arrival_gaps on resume.
        playback.mute(true);
        assert_eq!(device.pull_device(240, now_monotonic_us()), 0);
        thread::sleep(Duration::from_millis(40));
        playback.mute(false);
        playback.receive(&packet(15), now + Duration::from_millis(65));
        assert!(wait_until(Duration::from_millis(200), || {
            playback
                .telemetry()
                .is_some_and(|t| t.playout.delivered >= 6)
        }));
        let after_resume = playback.telemetry().unwrap();
        assert_eq!(after_resume.device.underruns, 0);
        assert_eq!(after_resume.arrival_gaps, 0);
        assert!(after_resume.device.silenced_pulls >= 1);

        // Intentional shutdown immediately silences the device without counting
        // an underrun.
        playback.stop();
        assert_eq!(device.pull_device(240, now_monotonic_us()), 0);
        let after_stop = playback.telemetry().unwrap();
        assert_eq!(after_stop.device.underruns, 0);
        assert!(after_stop.device.silenced_pulls >= 2);
    }

    #[test]
    fn single_clock_telemetry_separates_arrival_gaps_channel_discards_and_starvation() {
        let (mut playback, device) = spawn_fake(Duration::from_millis(250));
        playback.mark_request_issued_for_test();
        let now = Instant::now();

        for i in 0..4u64 {
            playback.receive(&packet(i), now + Duration::from_millis(i * 5));
        }
        assert!(wait_until(Duration::from_millis(200), || {
            device.buffered_frames.load(Ordering::Acquire) >= 4 * FRAMES
        }));

        // Introduce an active inter-packet arrival gap (> 25 ms).
        thread::sleep(Duration::from_millis(35));
        playback.receive(&packet(10), now + Duration::from_millis(50));
        assert!(wait_until(Duration::from_millis(200), || {
            playback.telemetry().is_some_and(|t| t.arrival_gaps >= 1)
        }));
        let after_gap = playback.telemetry().unwrap();
        assert_eq!(after_gap.arrival_gaps, 1);
        assert!(after_gap.max_arrival_gap_us >= ARRIVAL_GAP_THRESHOLD_US);
        assert!(after_gap.last_packet_us > 0);
        assert_eq!(after_gap.device.underruns, 0);

        // Drain the fake ring completely, then trigger one genuine device
        // starvation pull on the same receiver monotonic clock.
        while device.buffered_frames.load(Ordering::Acquire) >= FRAMES {
            assert_eq!(device.pull_device(FRAMES, now_monotonic_us()), FRAMES);
        }
        let starvation_ts = now_monotonic_us();
        let consumed = device.pull_device(FRAMES, starvation_ts);
        assert!(consumed < FRAMES);
        let after_starve = playback.telemetry().unwrap();
        assert_eq!(after_starve.device.underruns, 1);
        assert!(after_starve.device.underrun_frames > 0);
        assert_eq!(after_starve.device.last_underrun_us, starvation_ts);
        assert!(after_starve.device.last_underrun_us >= after_starve.last_packet_us);
        assert_eq!(after_starve.channel_dropped_full, 0);
        assert_eq!(after_starve.channel_dropped_stale, 0);

        // Direct channel discard accounting: drop-oldest overflow vs muted drop.
        let ingress = Arc::new(IngressQueue::new(1));
        let paused = Arc::new(AtomicBool::new(false));
        let shutdown = Arc::new(AtomicBool::new(false));
        let metrics = Arc::new(DeviceClockMetrics::new());
        let telemetry = Arc::new(ReceiverTelemetry::new(Arc::clone(&metrics)));
        let sink = Sink {
            track: TRACK,
            ingress: Arc::clone(&ingress),
            paused: Arc::clone(&paused),
            shutdown: Arc::clone(&shutdown),
            telemetry: Arc::clone(&telemetry),
            worker: Mutex::new(None),
        };
        sink.packet(&packet(0));
        // Second packet evicts the oldest packet (0) and keeps the newest (1).
        sink.packet(&packet(1));
        paused.store(true, Ordering::Release);
        // Packet while paused -> channel_dropped_muted.
        sink.packet(&packet(2));
        let snap = sink.telemetry().unwrap();
        assert_eq!(snap.packets_received, 2);
        assert_eq!(snap.channel_dropped_full, 1);
        assert_eq!(snap.channel_dropped_muted, 1);
        assert_eq!(snap.device.underruns, 0);
        match ingress.drain_ready(4) {
            IngressBatch::Packets(packets) => {
                assert_eq!(packets.len(), 1);
                assert_eq!(TRACK.parse(&packets[0].1).unwrap().0, 1);
            }
            _ => panic!("expected newest packet to remain in drop-oldest queue"),
        }
        drop(ingress);

        // Worker stale-channel discard accounting (> STALE_CHANNEL_AGE_US).
        let ingress = Arc::new(IngressQueue::new(4));
        let paused = Arc::new(AtomicBool::new(false));
        let shutdown = Arc::new(AtomicBool::new(false));
        let metrics = Arc::new(DeviceClockMetrics::new());
        let telemetry = Arc::new(ReceiverTelemetry::new(Arc::clone(&metrics)));
        let stale_ts = now_monotonic_us().saturating_sub(STALE_CHANNEL_AGE_US + 5_000);
        assert!(matches!(
            ingress.push_packet(stale_ts, packet(0)),
            PushOutcome::Queued
        ));
        let fake_state = Arc::new(FakeDeviceState {
            buffered_frames: AtomicUsize::new(0),
            primed: AtomicBool::new(false),
            running: AtomicBool::new(false),
            silence_calls: AtomicUsize::new(0),
            clear_calls: AtomicUsize::new(0),
            played_ticks: AtomicUsize::new(0),
            warm_calls: AtomicUsize::new(0),
            warm_delay: Mutex::new(None),
            first_play_delay: Mutex::new(None),
            silenced: Arc::clone(&paused),
            metrics: Arc::clone(&metrics),
        });
        let worker_ingress = Arc::clone(&ingress);
        let worker_paused = Arc::clone(&paused);
        let worker_shutdown = Arc::clone(&shutdown);
        let worker_telemetry = Arc::clone(&telemetry);
        let worker = thread::spawn(move || {
            run(
                TRACK,
                &worker_ingress,
                &worker_paused,
                &worker_shutdown,
                &worker_telemetry,
                FakeOutput {
                    state: fake_state,
                    conceal_budget: 0,
                },
                Duration::from_millis(250),
            )
            .unwrap();
        });
        assert!(wait_until(Duration::from_millis(200), || {
            telemetry.snapshot().channel_dropped_stale >= 1
        }));
        ingress.stop();
        worker.join().unwrap();
        let snap = telemetry.snapshot();
        assert_eq!(snap.channel_dropped_stale, 1);
        assert_eq!(snap.playout.delivered, 0);
        assert_eq!(snap.device.underruns, 0);

        playback.stop();
    }

    #[test]
    fn delayed_packets_between_stale_flush_and_lease_cannot_reprime_ring() {
        // Use a short stale flush bound (< 500 ms AudioPlayback lease) and verify that
        // delayed/reordered packets arriving between the stale flush and lease expiry
        // cannot reprime the cleared ring because the sequence high-water mark persists.
        let (mut playback, device) = spawn_fake(Duration::from_millis(60));
        playback.mark_request_issued_for_test();
        let now = Instant::now();

        // Deliver packets 1, 2, 3, 5 (leaving seq 4 missing) so the high-water mark is 6.
        for (step, seq) in [1u64, 2, 3, 5].into_iter().enumerate() {
            playback.receive(&packet(seq), now + Duration::from_millis(step as u64 * 5));
        }
        assert!(wait_until(Duration::from_millis(200), || {
            device.buffered_frames.load(Ordering::Acquire) >= 3 * FRAMES
        }));

        // Wait past the 60 ms stale flush bound (still well under the 500 ms lease).
        assert!(wait_until(Duration::from_millis(250), || {
            device.clear_calls.load(Ordering::Acquire) >= 1
        }));
        assert_eq!(device.buffered_frames.load(Ordering::Acquire), 0);
        let played_before_delayed = device.played_ticks.load(Ordering::Acquire);

        // Four delayed packets from before the flush arrive before the 500 ms lease expires
        // (simulating the 250–500 ms window). None may reprime the ring.
        for (step, seq) in [0u64, 1, 2, 4].into_iter().enumerate() {
            assert!(playback.receive(
                &packet(seq),
                now + Duration::from_millis(280 + step as u64 * 5),
            ));
        }
        assert!(wait_until(Duration::from_millis(200), || {
            playback.telemetry().is_some_and(|t| t.playout.late >= 4)
        }));
        assert_eq!(device.buffered_frames.load(Ordering::Acquire), 0);
        assert_eq!(
            device.played_ticks.load(Ordering::Acquire),
            played_before_delayed
        );

        playback.stop();
    }

    #[test]
    fn channel_discarded_packet_still_advances_flush_fence_against_delayed_replay() {
        // Reproduces the exact edge case: deliver packets 1..=2, discard packet 7 via the
        // 35 ms channel-age limit, flush at stale_timeout, then deliver delayed packets 3..=6
        // before the 500 ms lease expires. Packets 3..=6 must all be rejected as late and
        // never reprime the cleared ring.
        let ingress = Arc::new(IngressQueue::new(INGRESS_CAPACITY));
        let paused = Arc::new(AtomicBool::new(false));
        let shutdown = Arc::new(AtomicBool::new(false));
        let metrics = Arc::new(DeviceClockMetrics::new());
        let telemetry = Arc::new(ReceiverTelemetry::new(Arc::clone(&metrics)));
        let fake_state = Arc::new(FakeDeviceState {
            buffered_frames: AtomicUsize::new(0),
            primed: AtomicBool::new(false),
            running: AtomicBool::new(false),
            silence_calls: AtomicUsize::new(0),
            clear_calls: AtomicUsize::new(0),
            played_ticks: AtomicUsize::new(0),
            warm_calls: AtomicUsize::new(0),
            warm_delay: Mutex::new(None),
            first_play_delay: Mutex::new(None),
            silenced: Arc::clone(&paused),
            metrics: Arc::clone(&metrics),
        });
        let device = Arc::clone(&fake_state);
        let worker_ingress = Arc::clone(&ingress);
        let worker_paused = Arc::clone(&paused);
        let worker_shutdown = Arc::clone(&shutdown);
        let worker_telemetry = Arc::clone(&telemetry);
        let worker = thread::spawn(move || {
            run(
                TRACK,
                &worker_ingress,
                &worker_paused,
                &worker_shutdown,
                &worker_telemetry,
                FakeOutput {
                    state: fake_state,
                    conceal_budget: 0,
                },
                Duration::from_millis(60),
            )
            .unwrap();
        });

        // Ensure the process monotonic clock is past STALE_CHANNEL_AGE_US so subtracting
        // produces a strictly older timestamp even right after test binary startup.
        if now_monotonic_us() < STALE_CHANNEL_AGE_US + 10_000 {
            thread::sleep(Duration::from_millis(45));
        }
        let now = now_monotonic_us();
        assert!(matches!(
            ingress.push_packet(now, packet(1)),
            PushOutcome::Queued
        ));
        assert!(matches!(
            ingress.push_packet(now, packet(2)),
            PushOutcome::Queued
        ));
        // Packet 7 exceeds the 35 ms channel-age limit and is discarded before Playout::push.
        let stale_ts = now.saturating_sub(STALE_CHANNEL_AGE_US + 5_000);
        assert!(matches!(
            ingress.push_packet(stale_ts, packet(7)),
            PushOutcome::Queued
        ));
        assert!(wait_until(Duration::from_millis(200), || {
            telemetry.snapshot().channel_dropped_stale >= 1
        }));

        // Wait past the 60 ms stale flush bound (well under the 500 ms AudioPlayback lease).
        assert!(wait_until(Duration::from_millis(250), || {
            device.clear_calls.load(Ordering::Acquire) >= 1
        }));
        assert_eq!(device.buffered_frames.load(Ordering::Acquire), 0);
        let played_before_delayed = device.played_ticks.load(Ordering::Acquire);

        // Delayed packets 3..=6 arrive after the flush. Because packet 7 advanced the fence
        // to 8 even though it was discarded for channel age, all four must be rejected as late.
        let after = now_monotonic_us();
        for seq in 3..=6u64 {
            assert!(matches!(
                ingress.push_packet(after, packet(seq)),
                PushOutcome::Queued
            ));
        }
        assert!(wait_until(Duration::from_millis(200), || {
            telemetry.snapshot().playout.late >= 4
        }));
        assert_eq!(device.buffered_frames.load(Ordering::Acquire), 0);
        assert_eq!(
            device.played_ticks.load(Ordering::Acquire),
            played_before_delayed
        );

        shutdown.store(true, Ordering::Release);
        ingress.stop();
        worker.join().unwrap();
    }

    #[test]
    fn brief_pause_silences_ring_without_stopping_device_and_blocking_open_does_not_self_kill() {
        let stale_timeout = Duration::from_millis(60);
        let (mut playback, device) =
            spawn_fake_with_delay(stale_timeout, Some(Duration::from_millis(80)));
        playback.mark_request_issued_for_test();
        let now = Instant::now();

        // First play() blocks for 80 ms (simulating Bluetooth A2DP startup).
        // A fresh packet sent near the end of that blocking open must survive
        // the pre-block fence flush and play cleanly instead of being dropped
        // as late.
        playback.receive(&packet(0), now);
        thread::sleep(Duration::from_millis(65));
        playback.receive(&packet(15), now + Duration::from_millis(65));
        assert!(wait_until(Duration::from_millis(250), || {
            device.played_ticks.load(Ordering::Acquire) == 2
                && device.silence_calls.load(Ordering::Acquire) == 1
        }));
        assert_eq!(playback.telemetry().unwrap().playout.late, 0);
        assert_eq!(device.clear_calls.load(Ordering::Acquire), 0);
        assert!(device.running.load(Ordering::Acquire));

        // After stale_timeout (60 ms) elapses, ring is silenced again without
        // stopping the device (idle stop is 3x = 180 ms).
        assert!(wait_until(Duration::from_millis(140), || {
            device.silence_calls.load(Ordering::Acquire) == 2
        }));
        assert!(device.running.load(Ordering::Acquire));
        assert_eq!(device.clear_calls.load(Ordering::Acquire), 0);
        assert_eq!(device.buffered_frames.load(Ordering::Acquire), 0);

        // A fresh packet arriving before idle_stop_timeout resumes without clear().
        playback.receive(&packet(20), now + Duration::from_millis(200));
        assert!(wait_until(Duration::from_millis(100), || {
            device.played_ticks.load(Ordering::Acquire) == 3
        }));
        assert_eq!(device.clear_calls.load(Ordering::Acquire), 0);
        assert!(device.running.load(Ordering::Acquire));

        // Sustained silence past idle_stop_timeout stops and clears the device.
        assert!(wait_until(Duration::from_millis(350), || {
            !device.running.load(Ordering::Acquire)
                && device.clear_calls.load(Ordering::Acquire) >= 1
        }));
        playback.stop();
    }

    #[test]
    fn ingress_overflow_drops_oldest_keeps_live_edge_and_honours_mute_stop() {
        let ingress = Arc::new(IngressQueue::new(INGRESS_CAPACITY));
        let paused = Arc::new(AtomicBool::new(false));
        let shutdown = Arc::new(AtomicBool::new(false));
        let metrics = Arc::new(DeviceClockMetrics::new());
        let telemetry = Arc::new(ReceiverTelemetry::new(Arc::clone(&metrics)));
        let sink = Sink {
            track: TRACK,
            ingress: Arc::clone(&ingress),
            paused: Arc::clone(&paused),
            shutdown: Arc::clone(&shutdown),
            telemetry: Arc::clone(&telemetry),
            worker: Mutex::new(None),
        };

        // Flood past INGRESS_CAPACITY (simulating a Wi-Fi scan burst of 100 packets).
        let total = INGRESS_CAPACITY + 36;
        for seq in 0..total as u64 {
            sink.packet(&packet(seq));
        }
        let snap = sink.telemetry().unwrap();
        assert_eq!(snap.packets_received, total as u64);
        assert_eq!(snap.channel_dropped_full, 36);
        assert_eq!(telemetry.highest_seen_next(), total as u64);

        // Oldest 36 packets were evicted; the newest INGRESS_CAPACITY live-edge
        // packets (36..100) remain in order.
        match ingress.drain_ready(INGRESS_CAPACITY) {
            IngressBatch::Packets(packets) => {
                assert_eq!(packets.len(), INGRESS_CAPACITY);
                let seqs: Vec<u64> = packets
                    .iter()
                    .map(|(_, bytes)| TRACK.parse(bytes).unwrap().0)
                    .collect();
                let expected: Vec<u64> = (36..total as u64).collect();
                assert_eq!(seqs, expected);
            }
            _ => panic!("expected live-edge packets"),
        }

        // mute() clears queued packets immediately even after a full burst and
        // wakes a real worker cleanly, and stop() exits with zero post-stop audio.
        let (mut playback, device) = spawn_fake(Duration::from_millis(250));
        playback.mark_request_issued_for_test();
        let now = Instant::now();
        for seq in 0..4u64 {
            playback.receive(&packet(seq), now + Duration::from_millis(seq * 5));
        }
        assert!(wait_until(Duration::from_millis(200), || {
            device.buffered_frames.load(Ordering::Acquire) >= 3 * FRAMES
        }));
        playback.mute(true);
        assert_eq!(device.buffered_frames.load(Ordering::Acquire), 0);
        let played_at_mute = device.played_ticks.load(Ordering::Acquire);
        playback.receive(&packet(20), now + Duration::from_millis(100));
        thread::sleep(Duration::from_millis(20));
        assert_eq!(device.played_ticks.load(Ordering::Acquire), played_at_mute);
        playback.stop();
        playback.mute(false);
        playback.receive(&packet(30), now + Duration::from_millis(200));
        thread::sleep(Duration::from_millis(20));
        assert_eq!(device.played_ticks.load(Ordering::Acquire), played_at_mute);
        assert_eq!(device.buffered_frames.load(Ordering::Acquire), 0);
    }

    #[test]
    fn startup_timeout_sets_shutdown_and_prevents_entering_run() {
        let (done_tx, done_rx) = mpsc::channel();
        let state_slot = Arc::new(Mutex::new(None));
        let slot_for_worker = Arc::clone(&state_slot);
        let err = playback_with_output_and_timeout(
            TRACK,
            Duration::from_millis(50),
            Duration::from_millis(20),
            move |silenced, metrics| {
                // Delay beyond startup_timeout so the caller times out first.
                thread::sleep(Duration::from_millis(60));
                let state = Arc::new(FakeDeviceState {
                    buffered_frames: AtomicUsize::new(0),
                    primed: AtomicBool::new(false),
                    running: AtomicBool::new(false),
                    silence_calls: AtomicUsize::new(0),
                    clear_calls: AtomicUsize::new(0),
                    played_ticks: AtomicUsize::new(0),
                    warm_calls: AtomicUsize::new(0),
                    warm_delay: Mutex::new(None),
                    first_play_delay: Mutex::new(None),
                    silenced,
                    metrics,
                });
                *slot_for_worker.lock().unwrap() = Some(Arc::clone(&state));
                let _ = done_tx.send(());
                Ok(FakeOutput {
                    state,
                    conceal_budget: 0,
                })
            },
        )
        .err()
        .expect("startup should time out");
        assert!(err.contains("timed out"), "unexpected error: {err}");
        done_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("worker should finish open");
        thread::sleep(Duration::from_millis(30));
        let state = state_slot.lock().unwrap().clone().expect("state recorded");
        assert!(!state.running.load(Ordering::Acquire));
        assert_eq!(state.played_ticks.load(Ordering::Acquire), 0);
        assert_eq!(state.silence_calls.load(Ordering::Acquire), 0);
    }

    #[test]
    fn slow_warm_keeps_ready_false_until_open_then_delivers_with_zero_drops() {
        let (mut playback, device) = spawn_fake_with_delays(
            Duration::from_millis(250),
            Some(Duration::from_millis(200)),
            None,
        );
        playback = playback.wait_for_user();
        assert!(!playback.sink.ready_for_stream());
        assert_eq!(device.warm_calls.load(Ordering::Acquire), 0);

        // Local unmute initiates warm-up; ready stays false until warm completes.
        playback.mute(false);
        assert!(!playback.sink.ready_for_stream());
        thread::sleep(Duration::from_millis(60));
        assert!(!playback.sink.ready_for_stream());
        assert!(!device.running.load(Ordering::Acquire));

        assert!(wait_until(Duration::from_millis(400), || {
            playback.sink.ready_for_stream()
        }));
        assert!(device.running.load(Ordering::Acquire));
        assert_eq!(device.warm_calls.load(Ordering::Acquire), 1);

        // Once warmed, streaming packets paced at 5 ms arrive directly into
        // the open running unit with zero full, stale, or skipped drops.
        playback.mark_request_issued_for_test();
        let now = Instant::now();
        for seq in 0..10u64 {
            playback.receive(&packet(seq), now + Duration::from_millis(seq * 5));
            thread::sleep(Duration::from_millis(5));
            let _ = device.pull_device(FRAMES, now_monotonic_us());
        }
        assert!(wait_until(Duration::from_millis(200), || {
            playback
                .telemetry()
                .is_some_and(|t| t.playout.delivered == 10)
        }));
        let snap = playback.telemetry().unwrap();
        assert_eq!(snap.channel_dropped_full, 0);
        assert_eq!(snap.channel_dropped_stale, 0);
        assert_eq!(snap.playout.skipped, 0);
        assert_eq!(device.played_ticks.load(Ordering::Acquire), 10);
        playback.stop();
    }

    #[test]
    fn mute_during_slow_warm_does_not_kill_worker_and_subsequent_unmute_plays() {
        let (mut playback, device) = spawn_fake_with_delays(
            Duration::from_millis(250),
            Some(Duration::from_millis(220)),
            None,
        );
        playback = playback.wait_for_user();

        // Start a slow warm-up (220 ms > 100 ms flush timeout).
        playback.mute(false);
        assert!(wait_until(Duration::from_millis(100), || {
            !device.running.load(Ordering::Acquire) && !playback.sink.ready_for_stream()
        }));
        thread::sleep(Duration::from_millis(40));

        // Cancelling mid-warm must return promptly without killing the worker.
        let mute_start = Instant::now();
        playback.mute(true);
        assert!(mute_start.elapsed() < Duration::from_millis(80));
        assert!(!playback.sink.failed());
        assert!(!playback.sink.ready_for_stream());

        // Wait for the in-flight warm to finish; worker must clear it and stay alive.
        assert!(wait_until(Duration::from_millis(400), || {
            device.warm_calls.load(Ordering::Acquire) == 1
                && device.clear_calls.load(Ordering::Acquire) >= 1
        }));
        assert!(!playback.sink.failed());
        assert!(!device.running.load(Ordering::Acquire));
        assert!(!playback.sink.ready_for_stream());

        // A subsequent local unmute must still open and play cleanly.
        playback.mute(false);
        assert!(wait_until(Duration::from_millis(200), || {
            playback.sink.ready_for_stream()
        }));
        assert!(device.running.load(Ordering::Acquire));
        playback.mark_request_issued_for_test();
        let now = Instant::now();
        for seq in 0..4u64 {
            playback.receive(&packet(seq), now + Duration::from_millis(seq * 5));
        }
        assert!(wait_until(Duration::from_millis(200), || {
            playback
                .telemetry()
                .is_some_and(|t| t.playout.delivered == 4)
        }));
        let snap = playback.telemetry().unwrap();
        assert_eq!(snap.channel_dropped_full, 0);
        assert_eq!(snap.channel_dropped_stale, 0);
        playback.stop();
    }

    #[test]
    fn failed_warm_never_publishes_ready_and_sets_shutdown() {
        let ingress = IngressQueue::new(4);
        let paused = AtomicBool::new(false);
        let shutdown = AtomicBool::new(false);

        assert!(ingress.request_warm(&paused));
        let warm_gen = match ingress.drain_ready(4) {
            IngressBatch::Warm(g) => g,
            _ => panic!("expected Warm batch"),
        };
        assert!(!ingress.finish_warm(warm_gen, false, &paused, &shutdown));
        assert!(!ingress.warm_ready.load(Ordering::Acquire));
        assert!(shutdown.load(Ordering::Acquire));

        let ingress_ok = IngressQueue::new(4);
        let paused_ok = AtomicBool::new(false);
        let shutdown_ok = AtomicBool::new(false);
        assert!(ingress_ok.request_warm(&paused_ok));
        let warm_gen_ok = match ingress_ok.drain_ready(4) {
            IngressBatch::Warm(g) => g,
            _ => panic!("expected Warm batch"),
        };
        assert!(ingress_ok.finish_warm(warm_gen_ok, true, &paused_ok, &shutdown_ok));
        assert!(ingress_ok.warm_ready.load(Ordering::Acquire));
        assert!(!shutdown_ok.load(Ordering::Acquire));
    }

    #[test]
    fn rapid_mute_unmute_during_blocking_open_flushes_stale_pcm_and_keeps_gate_closed() {
        struct BlockingPlayOutput {
            running: bool,
            buffered_frames: usize,
            events: Arc<Mutex<Vec<&'static str>>>,
            play_entered: Option<mpsc::Sender<()>>,
            play_release: Option<mpsc::Receiver<()>>,
            clear_entered: Option<mpsc::Sender<()>>,
            clear_release: Option<mpsc::Receiver<()>>,
            warm_entered: Option<mpsc::Sender<()>>,
            warm_release: Option<mpsc::Receiver<()>>,
        }
        impl PlaybackOutput for BlockingPlayOutput {
            fn is_open(&self) -> bool {
                self.running
            }
            fn warm(&mut self) -> bool {
                if let Some(tx) = self.warm_entered.take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.warm_release.take() {
                    let _ = rx.recv();
                }
                self.events.lock().unwrap().push("warm");
                self.running = true;
                true
            }
            fn silence_buffer(&mut self) -> Result<(), String> {
                self.buffered_frames = 0;
                self.events.lock().unwrap().push("silence");
                Ok(())
            }
            fn clear(&mut self) -> Result<(), String> {
                if let Some(tx) = self.clear_entered.take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.clear_release.take() {
                    let _ = rx.recv();
                }
                self.running = false;
                self.buffered_frames = 0;
                self.events.lock().unwrap().push("clear");
                Ok(())
            }
            fn concealment_wait(&self) -> Option<Duration> {
                None
            }
            fn conceal_if_due(&mut self) -> Result<(), String> {
                Ok(())
            }
            fn writable_reserve(&mut self) -> Result<Option<usize>, String> {
                if self.buffered_frames >= RING_CAPACITY - FRAMES {
                    Ok(None)
                } else {
                    Ok(Some(self.buffered_frames))
                }
            }
            fn play(&mut self, tick: Tick) -> Result<(), String> {
                if matches!(tick, Tick::Wait) {
                    return Ok(());
                }
                self.events.lock().unwrap().push("play");
                if let Some(tx) = self.play_entered.take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.play_release.take() {
                    let _ = rx.recv();
                }
                self.running = true;
                self.buffered_frames += FRAMES;
                Ok(())
            }
        }

        let (play_entered_tx, play_entered_rx) = mpsc::channel();
        let (play_release_tx, play_release_rx) = mpsc::channel();
        let (clear_entered_tx, clear_entered_rx) = mpsc::channel();
        let (clear_release_tx, clear_release_rx) = mpsc::channel();
        let (warm_entered_tx, warm_entered_rx) = mpsc::channel();
        let (warm_release_tx, warm_release_rx) = mpsc::channel();
        let events = Arc::new(Mutex::new(Vec::new()));
        let worker_events = Arc::clone(&events);
        let captured_silenced: Arc<Mutex<Option<Arc<AtomicBool>>>> = Arc::new(Mutex::new(None));
        let capture_slot = Arc::clone(&captured_silenced);

        let mut playback = playback_with_output(
            TRACK,
            Duration::from_millis(250),
            move |silenced, _metrics| {
                *capture_slot.lock().unwrap() = Some(silenced);
                Ok(BlockingPlayOutput {
                    running: false,
                    buffered_frames: 0,
                    events: worker_events,
                    play_entered: Some(play_entered_tx),
                    play_release: Some(play_release_rx),
                    clear_entered: Some(clear_entered_tx),
                    clear_release: Some(clear_release_rx),
                    warm_entered: Some(warm_entered_tx),
                    warm_release: Some(warm_release_rx),
                })
            },
        )
        .expect("blocking fake playback opens");

        let silenced = captured_silenced
            .lock()
            .unwrap()
            .clone()
            .expect("silenced flag captured");
        playback.mark_request_issued_for_test();
        let now = Instant::now();
        // Send a pre-mute packet that enters opening play().
        playback.receive(&packet(0), now);
        play_entered_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("worker must enter opening play()");

        // Mute while play() is blocked, then release play() so it enters clear().
        playback.mute(true);
        assert!(!playback.sink.ready_for_stream());
        assert!(silenced.load(Ordering::Acquire));
        play_release_tx.send(()).unwrap();
        clear_entered_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("worker must enter clear() after cancelled opening play()");

        // Unmute while blocked inside clear() (after finish_opening_play has run).
        // Both warm_ready (false) AND CoreAudio silence gate (true) must remain
        // closed until clear() finishes!
        playback.mute(false);
        assert!(!playback.sink.ready_for_stream());
        assert!(
            silenced.load(Ordering::Acquire),
            "unmute during clear() after cancelled opening play() must keep CoreAudio silence gate closed until clear() completes"
        );

        // Release clear(). Stale pre-mute PCM is now cleared, silence gate opens,
        // and fresh warm starts.
        clear_release_tx.send(()).unwrap();
        warm_entered_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("worker must finish clear() and start fresh warm");
        assert!(!playback.sink.ready_for_stream());
        assert!(!silenced.load(Ordering::Acquire));
        assert_eq!(*events.lock().unwrap(), ["play", "clear"]);

        warm_release_tx.send(()).unwrap();
        assert!(wait_until(Duration::from_millis(500), || {
            playback.sink.ready_for_stream()
        }));
        assert_eq!(*events.lock().unwrap(), ["play", "clear", "warm"]);

        // Fresh post-unmute packet plays cleanly.
        playback.receive(&packet(10), now + Duration::from_millis(50));
        assert!(wait_until(Duration::from_millis(500), || {
            events.lock().unwrap().len() == 4
        }));
        assert_eq!(*events.lock().unwrap(), ["play", "clear", "warm", "play"]);
        playback.stop();
    }

    #[test]
    fn default_opted_in_playback_warms_on_first_tick_and_sends_paq1() {
        use plugged_in_transport::TransportSession;
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let (tx, rx) = plugged_in_transport::SimSession::pair(
                plugged_in_transport::NetProfile::LAN_CLEAN,
                404,
            );
            let (mut playback, device) = spawn_fake_with_delays(
                Duration::from_millis(250),
                Some(Duration::from_millis(120)),
                None,
            );
            let now = Instant::now();
            assert!(!playback.sink.ready_for_stream());
            assert_eq!(device.warm_calls.load(Ordering::Acquire), 0);

            // First tick initiates warming and defers PAQ1.
            playback.tick(&tx, now);
            assert!(
                tokio::time::timeout(Duration::from_millis(20), rx.recv_raw_datagram())
                    .await
                    .is_err()
            );

            // Repeated ticks while warming must NOT bump warm_gen and cancel the warm.
            for step in 1..=3u64 {
                playback.tick(&tx, now + Duration::from_millis(step * 20));
                thread::sleep(Duration::from_millis(20));
            }
            assert!(wait_until(Duration::from_millis(400), || {
                playback.sink.ready_for_stream()
            }));
            assert_eq!(device.warm_calls.load(Ordering::Acquire), 1);
            assert!(device.running.load(Ordering::Acquire));

            // Once ready, tick sends PAQ1 cleanly.
            playback.tick(&tx, now + Duration::from_millis(150));
            let paq = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(paq.len(), 13);
            assert_eq!(&paq[..4], b"PAQ1");
            playback.stop();
        });
    }

    #[test]
    fn persistent_decode_error_fails_playback_runner_to_output_failed() {
        use plugged_in_media::audio_output::mobile::{
            DecodeFailureTracker, MAX_CONSECUTIVE_DECODE_FAILURES,
        };

        struct FailingDecodeOutput {
            tracker: DecodeFailureTracker,
            attempts: Arc<AtomicUsize>,
        }

        impl PlaybackOutput for FailingDecodeOutput {
            fn silence_buffer(&mut self) -> Result<(), String> {
                Ok(())
            }
            fn clear(&mut self) -> Result<(), String> {
                Ok(())
            }
            fn concealment_wait(&self) -> Option<Duration> {
                None
            }
            fn conceal_if_due(&mut self) -> Result<(), String> {
                Ok(())
            }
            fn writable_reserve(&mut self) -> Result<Option<usize>, String> {
                Ok(Some(0))
            }
            fn play(&mut self, tick: Tick) -> Result<(), String> {
                if matches!(tick, Tick::Data(_, _)) {
                    self.attempts.fetch_add(1, Ordering::AcqRel);
                    return self
                        .tracker
                        .record_failure("AudioConverterFillComplexBuffer failed");
                }
                Ok(())
            }
        }

        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_cb = Arc::clone(&attempts);
        let mut playback = playback_with_output(TRACK, Duration::from_millis(250), move |_, _| {
            Ok(FailingDecodeOutput {
                tracker: DecodeFailureTracker::new(MAX_CONSECUTIVE_DECODE_FAILURES),
                attempts: attempts_cb,
            })
        })
        .expect("lazy open succeeds");
        playback.mark_request_issued_for_test();

        let (tx, _rx) = plugged_in_transport::SimSession::pair(
            plugged_in_transport::NetProfile::LAN_CLEAN,
            505,
        );
        let now = Instant::now();
        for id in 0..=(MAX_CONSECUTIVE_DECODE_FAILURES as u64 + 1) {
            playback.receive(&packet(id), now + Duration::from_millis(id * 5));
        }

        assert!(wait_until(Duration::from_millis(500), || {
            playback.sink.failed()
        }));
        assert_eq!(
            attempts.load(Ordering::Acquire),
            MAX_CONSECUTIVE_DECODE_FAILURES + 1
        );
        playback.tick(&tx, now + Duration::from_millis(50));
        assert_eq!(playback.status.get(), SoundState::OutputFailed);
    }

    #[test]
    fn mute_and_resume_clears_stale_pcm_and_reinitialises_lazily() {
        struct LazyMobileOutput {
            decoder_initialised: Arc<AtomicBool>,
            device_open: Arc<AtomicBool>,
            init_count: Arc<AtomicUsize>,
            clear_count: Arc<AtomicUsize>,
            played_ids: Arc<Mutex<Vec<u64>>>,
        }

        impl PlaybackOutput for LazyMobileOutput {
            fn is_open(&self) -> bool {
                self.device_open.load(Ordering::Acquire)
            }
            fn warm(&mut self) -> bool {
                if !self.decoder_initialised.load(Ordering::Acquire) {
                    self.decoder_initialised.store(true, Ordering::Release);
                    self.init_count.fetch_add(1, Ordering::AcqRel);
                }
                self.device_open.store(true, Ordering::Release);
                true
            }
            fn silence_buffer(&mut self) -> Result<(), String> {
                Ok(())
            }
            fn clear(&mut self) -> Result<(), String> {
                self.device_open.store(false, Ordering::Release);
                self.decoder_initialised.store(false, Ordering::Release);
                self.clear_count.fetch_add(1, Ordering::AcqRel);
                Ok(())
            }
            fn concealment_wait(&self) -> Option<Duration> {
                None
            }
            fn conceal_if_due(&mut self) -> Result<(), String> {
                Ok(())
            }
            fn writable_reserve(&mut self) -> Result<Option<usize>, String> {
                Ok(Some(0))
            }
            fn play(&mut self, tick: Tick) -> Result<(), String> {
                if let Tick::Data(id, _) = tick {
                    if !self.decoder_initialised.load(Ordering::Acquire) {
                        self.decoder_initialised.store(true, Ordering::Release);
                        self.init_count.fetch_add(1, Ordering::AcqRel);
                    }
                    self.device_open.store(true, Ordering::Release);
                    self.played_ids.lock().unwrap().push(id);
                }
                Ok(())
            }
        }

        let decoder_initialised = Arc::new(AtomicBool::new(false));
        let device_open = Arc::new(AtomicBool::new(false));
        let init_count = Arc::new(AtomicUsize::new(0));
        let clear_count = Arc::new(AtomicUsize::new(0));
        let played_ids = Arc::new(Mutex::new(Vec::new()));

        let d_init = Arc::clone(&decoder_initialised);
        let d_open = Arc::clone(&device_open);
        let ic = Arc::clone(&init_count);
        let cc = Arc::clone(&clear_count);
        let pids = Arc::clone(&played_ids);

        let mut playback = playback_with_output(TRACK, Duration::from_millis(250), move |_, _| {
            Ok(LazyMobileOutput {
                decoder_initialised: d_init,
                device_open: d_open,
                init_count: ic,
                clear_count: cc,
                played_ids: pids,
            })
        })
        .expect("lazy open succeeds immediately")
        .wait_for_user();
        playback.mark_request_issued_for_test();

        // While waiting for user (muted/not opted in), zero codec or device init happens.
        assert!(!decoder_initialised.load(Ordering::Acquire));
        assert!(!device_open.load(Ordering::Acquire));
        assert_eq!(init_count.load(Ordering::Acquire), 0);

        // Unmute: warms lazily and plays fresh audio.
        playback.mute(false);
        assert!(wait_until(Duration::from_millis(300), || {
            playback.sink.ready_for_stream()
        }));
        assert_eq!(init_count.load(Ordering::Acquire), 1);
        let now = Instant::now();
        playback.receive(&packet(0), now);
        playback.receive(&packet(1), now + Duration::from_millis(5));
        assert!(wait_until(Duration::from_millis(300), || {
            played_ids.lock().unwrap().len() >= 2
        }));

        // Mute: clears output and resets decoder; stale packet arriving while muted is dropped.
        playback.mute(true);
        assert!(wait_until(Duration::from_millis(300), || {
            clear_count.load(Ordering::Acquire) >= 1
        }));
        assert!(!device_open.load(Ordering::Acquire));
        assert!(!decoder_initialised.load(Ordering::Acquire));
        playback.receive(&packet(2), now + Duration::from_millis(10));
        thread::sleep(Duration::from_millis(20));
        assert!(!played_ids.lock().unwrap().contains(&2));

        // Resume: re-opens device and re-initialises decoder lazily; only fresh packets play.
        playback.mute(false);
        assert!(wait_until(Duration::from_millis(300), || {
            playback.sink.ready_for_stream()
        }));
        assert_eq!(init_count.load(Ordering::Acquire), 2);
        playback.receive(&packet(3), now + Duration::from_millis(40));
        assert!(wait_until(Duration::from_millis(300), || {
            played_ids.lock().unwrap().contains(&3)
        }));
        assert!(!played_ids.lock().unwrap().contains(&2));
        playback.stop();
    }

    #[test]
    fn device_disconnection_error_callback_transitions_playback_to_output_failed() {
        struct DisconnectableOutput {
            device_failed: Arc<AtomicBool>,
            last_error: Arc<AtomicI32>,
        }

        impl PlaybackOutput for DisconnectableOutput {
            fn silence_buffer(&mut self) -> Result<(), String> {
                Ok(())
            }
            fn clear(&mut self) -> Result<(), String> {
                Ok(())
            }
            fn concealment_wait(&self) -> Option<Duration> {
                None
            }
            fn conceal_if_due(&mut self) -> Result<(), String> {
                Ok(())
            }
            fn writable_reserve(&mut self) -> Result<Option<usize>, String> {
                if self.device_failed.load(Ordering::Acquire) {
                    let code = self.last_error.load(Ordering::Acquire);
                    return Err(format!("AAudio stream disconnected ({code})"));
                }
                Ok(Some(0))
            }
            fn play(&mut self, _tick: Tick) -> Result<(), String> {
                Ok(())
            }
        }

        use std::sync::atomic::AtomicI32;
        let device_failed = Arc::new(AtomicBool::new(false));
        let last_error = Arc::new(AtomicI32::new(0));
        let df = Arc::clone(&device_failed);
        let le = Arc::clone(&last_error);

        let mut playback = playback_with_output(TRACK, Duration::from_millis(250), move |_, _| {
            Ok(DisconnectableOutput {
                device_failed: df,
                last_error: le,
            })
        })
        .expect("open succeeds");
        playback.mark_request_issued_for_test();

        let (tx, _rx) = plugged_in_transport::SimSession::pair(
            plugged_in_transport::NetProfile::LAN_CLEAN,
            606,
        );
        let now = Instant::now();
        playback.receive(&packet(0), now);
        thread::sleep(Duration::from_millis(20));
        assert!(!playback.sink.failed());

        // Simulate OS error callback firing (`AAUDIO_ERROR_DISCONNECTED = -899`).
        last_error.store(-899, Ordering::Release);
        device_failed.store(true, Ordering::Release);
        playback.receive(&packet(1), now + Duration::from_millis(25));

        assert!(wait_until(Duration::from_millis(500), || {
            playback.sink.failed()
        }));
        playback.tick(&tx, now + Duration::from_millis(30));
        assert_eq!(playback.status.get(), SoundState::OutputFailed);
    }
}
