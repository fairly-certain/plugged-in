//! OS-agnostic viewer microphone uplink capture runner and block assembler.
//!
//! Enforces strict hardware privacy invariants across Linux, macOS, iOS, and Android:
//! - Capture starts locally disabled (`local_enabled = false`) and never touches OS
//!   microphone hardware until explicitly enabled AND actively requested by the host
//!   (`local_enabled && source.requested() && !source.revoked()`).
//! - The instant local mute engages, the host pauses (`UMP1`) or lets the lease expire,
//!   or the grant is revoked, the active [`MicCaptureDevice`] is dropped immediately so
//!   OS privacy indicators (macOS/iOS orange dot, Android mic dot, PipeWire capture node)
//!   turn off at once, and the assembler, encoder, and `MIC2` redundancy history reset so
//!   zero pre-mute audio can ever leak into a future resume.
//! - Dropping [`ViewerMicController`] synchronously stops and revokes without blocking
//!   Tokio or UI threads.
#![forbid(unsafe_code)]

use crate::audio::capture::{
    DRIFT_REALIGN_BLOCKS, MAX_PARTIAL_AGE, SILENCE_PERIOD, SILENCE_START, advance_index_to_elapsed,
    silence_blocks_due,
};
use crate::audio::uplink::{MAX_AGE, MicSource};
use plugged_in_media::audio::{Codec, MAGIC_MIC2, MIC_PCM_BYTES, MIC_SAMPLES, MicTrack, PERIOD_US};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Re-exported mono 48 kHz 5 ms silence threshold (50 ms).
pub const MIC_SILENCE_THRESHOLD: Duration = SILENCE_START;

/// Maximum inter-block age for piggybacking a previous encoded block into `MIC2`.
const MAX_MIC_RED_AGE: Duration = Duration::from_millis(15);

/// Poll interval used while waiting for host request / local opt-in state transitions.
const IDLE_POLL_INTERVAL: Duration = Duration::from_millis(5);

/// One captured chunk of 48 kHz mono signed 16-bit PCM samples.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedMicChunk {
    pub pcm: Vec<i16>,
    pub captured_at: Instant,
}

/// Pure-Rust mono 48 kHz 5 ms (`MIC_SAMPLES = 240`) PCM block assembler and
/// silence-cadence tracker mirroring [`crate::audio::capture::BlockAssembler`].
///
/// Preserves continuous 512-frame (10.67 ms) and 1024-frame (21.33 ms) callback
/// cadences sample-for-sample without false discards or false silence emissions.
pub struct MicBlockAssembler {
    buf: [i16; MIC_SAMPLES],
    filled: usize,
    partial_started_at: Option<Instant>,
    last_emitted_at: Option<Instant>,
    index: u64,
    stream_origin: Option<Instant>,
    opened_at: Instant,
    last_real_audio: Instant,
    next_silence: Option<Instant>,
    pub read_gaps: u64,
    pub drift_realigns: u64,
}

impl MicBlockAssembler {
    #[must_use]
    pub fn new(now: Instant) -> Self {
        Self::new_from(0, now)
    }

    /// Create a block assembler continuing monotonically from `next_index`.
    #[must_use]
    pub fn new_from(next_index: u64, now: Instant) -> Self {
        Self {
            buf: [0; MIC_SAMPLES],
            filled: 0,
            partial_started_at: None,
            last_emitted_at: None,
            index: next_index,
            stream_origin: None,
            opened_at: now,
            last_real_audio: now,
            next_silence: None,
            read_gaps: 0,
            drift_realigns: 0,
        }
    }

    /// Next monotonic packet index that will be emitted.
    #[must_use]
    pub const fn next_index(&self) -> u64 {
        self.index
    }

    /// Reset all buffered partial samples and silence state while starting from `next_index`.
    pub fn reset_from(&mut self, next_index: u64, now: Instant) {
        *self = Self::new_from(next_index, now);
    }

    /// Reset all buffered partial samples, index alignment, and silence state.
    pub fn reset(&mut self, now: Instant) {
        self.reset_from(0, now);
    }

    /// Emit due 5 ms silence block indices once at least `50 ms` have elapsed
    /// without real microphone samples.
    pub fn poll_silence(&mut self, now: Instant) -> Vec<u64> {
        if now.saturating_duration_since(self.last_real_audio) < MIC_SILENCE_THRESHOLD {
            return Vec::new();
        }
        let entering_silence = self.next_silence.is_none();
        self.filled = 0;
        self.partial_started_at = None;
        let blocks = silence_blocks_due(now, &mut self.next_silence, SILENCE_PERIOD);
        if blocks == 0 {
            return Vec::new();
        }
        if entering_silence {
            self.read_gaps = self.read_gaps.saturating_add(1);
        }
        let origin = *self.stream_origin.get_or_insert(now);
        let prev_index = self.index;
        self.index = advance_index_to_elapsed(self.index, origin, now, blocks);
        if self.index > prev_index {
            self.drift_realigns = self.drift_realigns.saturating_add(1);
        }
        self.last_emitted_at = Some(self.last_emitted_at.map_or(now, |last| last.max(now)));
        let mut out = Vec::with_capacity(blocks);
        for _ in 0..blocks {
            out.push(self.index);
            self.index += 1;
        }
        out
    }

    /// Discard buffered partial samples if the earliest sample is already at least
    /// `max_age` old at processing time `now`.
    pub fn drop_stale_partial(&mut self, now: Instant, max_age: Duration) -> bool {
        if self.filled > 0
            && self
                .partial_started_at
                .is_some_and(|started| now.saturating_duration_since(started) >= max_age)
        {
            self.filled = 0;
            self.partial_started_at = None;
            return true;
        }
        false
    }

    /// Push mono 48 kHz `i16` samples captured at `now`, returning all completed
    /// 240-sample (5 ms) blocks with monotonic timestamps and sequence indices.
    pub fn push(
        &mut self,
        mut samples: &[i16],
        now: Instant,
    ) -> Vec<(u64, Instant, [i16; MIC_SAMPLES])> {
        if samples.is_empty() {
            return Vec::new();
        }
        if now <= self.opened_at {
            // Discard entire pre-authorisation chunk without buffering partial samples.
            return Vec::new();
        }
        if let Some(chunk_start) = now.checked_sub(samples_duration(samples.len()))
            && chunk_start < self.opened_at
        {
            let post_open_nanos = now.duration_since(self.opened_at).as_nanos();
            let keep = ((post_open_nanos * 48_000u128) / 1_000_000_000u128)
                .min(samples.len() as u128) as usize;
            if keep == 0 {
                return Vec::new();
            }
            samples = &samples[samples.len() - keep..];
        }

        if now.saturating_duration_since(self.last_real_audio) >= MIC_SILENCE_THRESHOLD {
            if self.next_silence.is_none() {
                self.read_gaps = self.read_gaps.saturating_add(1);
            }
            if self.filled > 0 {
                self.filled = 0;
                self.partial_started_at = None;
            }
        } else if self.filled > 0
            && self
                .partial_started_at
                .is_some_and(|started| now.saturating_duration_since(started) >= MAX_PARTIAL_AGE)
        {
            self.filled = 0;
            self.partial_started_at = None;
        }
        self.last_real_audio = now;
        self.next_silence = None;

        let mut ready = Vec::new();
        while !samples.is_empty() {
            if self.filled == 0 {
                self.partial_started_at = Some(now);
            }
            let take = samples.len().min(MIC_SAMPLES - self.filled);
            self.buf[self.filled..self.filled + take].copy_from_slice(&samples[..take]);
            self.filled += take;
            samples = &samples[take..];
            if self.filled == MIC_SAMPLES {
                let remaining_after = samples.len();
                let Some(block_end) = now.checked_sub(samples_duration(remaining_after)) else {
                    self.filled = 0;
                    self.partial_started_at = None;
                    continue;
                };
                if block_end < self.opened_at {
                    // Discard pre-authorisation samples rather than clamping forward to opened_at.
                    self.filled = 0;
                    self.partial_started_at = None;
                    continue;
                }
                let captured = match self.last_emitted_at {
                    Some(last) => block_end.max(last),
                    None => block_end,
                };
                self.last_emitted_at = Some(captured);
                let origin = *self.stream_origin.get_or_insert(captured);
                let elapsed = elapsed_blocks(origin, captured);
                if elapsed.saturating_sub(self.index) >= DRIFT_REALIGN_BLOCKS {
                    self.index = elapsed;
                    self.drift_realigns = self.drift_realigns.saturating_add(1);
                }
                let index = self.index;
                self.index += 1;
                self.filled = 0;
                self.partial_started_at = None;
                ready.push((index, captured, self.buf));
            }
        }
        ready
    }
}

fn samples_duration(samples: usize) -> Duration {
    let nanos = (samples as u128 * u128::from(PERIOD_US) * 1_000) / MIC_SAMPLES as u128;
    Duration::from_nanos(nanos.min(u128::from(u64::MAX)) as u64)
}

fn elapsed_blocks(origin: Instant, now: Instant) -> u64 {
    (now.saturating_duration_since(origin).as_micros() / u128::from(PERIOD_US))
        .min(u128::from(u64::MAX)) as u64
}

/// Platform microphone capture device yielding 48 kHz mono S16LE chunks.
/// Dropping the device MUST immediately close OS microphone hardware.
pub trait MicCaptureDevice: Send {
    fn poll_chunk(&mut self, timeout: Duration) -> Result<Option<CapturedMicChunk>, String>;
    fn check_healthy(&self) -> Result<(), String>;
}

/// Factory opening a live OS microphone capture stream on demand.
pub trait MicCaptureFactory: Send + Sync + 'static {
    fn open(&self) -> Result<Box<dyn MicCaptureDevice>, String>;
}

/// Platform mono 5 ms block encoder (`MonoOpusEncoder` on Linux/macOS, `AudioConverter`
/// on iOS, `AMediaCodec` on Android, or [`PcmMicEncoder`] for `Codec::PcmS16Le`).
/// Constructed and used exclusively on the capture worker thread.
pub trait MicEncodeBackend: 'static {
    fn encode(
        &mut self,
        pcm: &[i16; MIC_SAMPLES],
        out: &mut [u8; MIC_PCM_BYTES],
    ) -> Result<usize, String>;

    /// Encode one 5 ms mono PCM block captured at `captured_at`.
    /// Returns `Ok(Some((len, emitted_captured_at)))` when a packet is ready,
    /// or `Ok(None)` during encoder warmup or transient input starvation.
    fn encode_timed(
        &mut self,
        pcm: &[i16; MIC_SAMPLES],
        captured_at: Instant,
        out: &mut [u8; MIC_PCM_BYTES],
    ) -> Result<Option<(usize, Instant)>, String> {
        let n = self.encode(pcm, out)?;
        Ok(Some((n, captured_at)))
    }

    /// Drain any additional encoded packets buffered inside a queued platform encoder.
    fn drain_timed(
        &mut self,
        _out: &mut [u8; MIC_PCM_BYTES],
    ) -> Result<Option<(usize, Instant)>, String> {
        Ok(None)
    }

    fn reset(&mut self) {}
}

/// Pure-Rust passthrough encoder for `Codec::PcmS16Le` and deterministic unit tests.
#[derive(Default)]
pub struct PcmMicEncoder;

impl MicEncodeBackend for PcmMicEncoder {
    fn encode(
        &mut self,
        pcm: &[i16; MIC_SAMPLES],
        out: &mut [u8; MIC_PCM_BYTES],
    ) -> Result<usize, String> {
        for (dst, &sample) in out.as_chunks_mut::<2>().0.iter_mut().zip(pcm.iter()) {
            *dst = sample.to_le_bytes();
        }
        Ok(MIC_PCM_BYTES)
    }
}

struct WakeState {
    mu: Mutex<u64>,
    cv: Condvar,
}

impl WakeState {
    fn new() -> Self {
        Self {
            mu: Mutex::new(0),
            cv: Condvar::new(),
        }
    }

    fn notify(&self) {
        let mut seq = self.mu.lock().unwrap_or_else(PoisonError::into_inner);
        *seq = seq.wrapping_add(1);
        self.cv.notify_all();
    }

    fn wait_timeout(&self, timeout: Duration) {
        let guard = self.mu.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = self
            .cv
            .wait_timeout(guard, timeout)
            .unwrap_or_else(PoisonError::into_inner);
    }
}

/// Controller for a viewer-side uplink microphone capture worker.
///
/// Starts locally disabled (`is_enabled() == false`) so OS microphone hardware stays
/// closed until the user explicitly opts in AND the host requests the mic.
/// Dropping this controller synchronously stops and revokes without blocking.
pub struct ViewerMicController {
    source: Arc<MicSource>,
    local_enabled: Arc<AtomicBool>,
    stopped: Arc<AtomicBool>,
    device_open: Arc<AtomicBool>,
    failed: Arc<AtomicBool>,
    wake: Arc<WakeState>,
    worker: Option<JoinHandle<()>>,
}

impl ViewerMicController {
    /// Enable or disable local viewer microphone capture.
    /// Turning this `false` synchronously bumps `local_gen`, clears queued packets,
    /// queues a `UMM1` local-mute liveness heartbeat so the host stays resumable past `LEASE`,
    /// rejects any in-flight encoder holding the old generation, and drops OS mic hardware.
    pub fn set_enabled(&self, enabled: bool) {
        self.local_enabled.store(enabled, Ordering::Release);
        let _ = self.source.set_locally_muted(!enabled);
        self.wake.notify();
    }

    /// Perform the one-way consent transition on the underlying [`MicSource`].
    pub fn authorise(&self) -> bool {
        self.source.authorise()
    }

    #[must_use]
    pub fn requested(&self) -> bool {
        self.source.requested()
    }

    #[must_use]
    pub fn revoked(&self) -> bool {
        self.source.revoked()
    }

    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.local_enabled.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn is_device_open(&self) -> bool {
        self.device_open.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.worker.as_ref().is_none_or(JoinHandle::is_finished)
    }

    /// Synchronously disable capture, clear queued/in-flight packets, revoke the uplink
    /// source, and wake the worker.
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        self.local_enabled.store(false, Ordering::Release);
        let _ = self.source.bump_local_gen_and_clear();
        self.wake.notify();
        self.source.revoke();
    }
}

impl Drop for ViewerMicController {
    fn drop(&mut self) {
        // Non-blocking teardown: stop, disable, wake, revoke, and detach worker thread
        // so Tokio/UI callers never stall waiting on OS audio driver teardown.
        self.stop();
        drop(self.worker.take());
    }
}

/// Spawn the OS-agnostic viewer microphone uplink capture worker.
pub fn spawn_viewer_mic_capture<F>(
    source: MicSource,
    track: MicTrack,
    factory: Arc<dyn MicCaptureFactory>,
    encoder_factory: F,
) -> Result<ViewerMicController, String>
where
    F: Fn() -> Result<Box<dyn MicEncodeBackend>, String> + Send + 'static,
{
    let source = Arc::new(source);
    let local_enabled = Arc::new(AtomicBool::new(false));
    let stopped = Arc::new(AtomicBool::new(false));
    let device_open = Arc::new(AtomicBool::new(false));
    let failed = Arc::new(AtomicBool::new(false));
    let wake = Arc::new(WakeState::new());

    let w_source = Arc::clone(&source);
    let w_enabled = Arc::clone(&local_enabled);
    let w_stopped = Arc::clone(&stopped);
    let w_open = Arc::clone(&device_open);
    let w_failed = Arc::clone(&failed);
    let w_wake = Arc::clone(&wake);

    let worker = thread::Builder::new()
        .name("plugged-in-viewer-mic".into())
        .spawn(move || {
            let current_epoch = || -> Option<(u64, u64)> {
                if w_stopped.load(Ordering::Acquire) || !w_enabled.load(Ordering::Acquire) {
                    return None;
                }
                w_source.active_session_epoch()
            };

            let silence_block = [0i16; MIC_SAMPLES];
            let mut encode_buf = [0u8; MIC_PCM_BYTES];
            // Persistent across mute/pause/reopen cycles so reopened packets stay strictly
            // above the receiver's `MicPlayout` fence.
            let mut next_index: u64 = 0;

            while !w_stopped.load(Ordering::Acquire) && !w_source.revoked() {
                let Some(target_epoch) = current_epoch() else {
                    w_open.store(false, Ordering::Release);
                    w_wake.wait_timeout(IDLE_POLL_INTERVAL);
                    continue;
                };

                let mut encoder = match encoder_factory() {
                    Ok(enc) => enc,
                    Err(err) => {
                        if !w_stopped.load(Ordering::Acquire)
                            && w_source.capture_failed_for_epoch(target_epoch.0, target_epoch.1)
                        {
                            w_failed.store(true, Ordering::Release);
                            eprintln!("[plugged-in] viewer mic encoder unavailable: {err}");
                            return;
                        }
                        continue;
                    }
                };

                if current_epoch() != Some(target_epoch) {
                    encoder.reset();
                    continue;
                }

                let mut device = match factory.open() {
                    Ok(dev) => dev,
                    Err(err) => {
                        encoder.reset();
                        if !w_stopped.load(Ordering::Acquire)
                            && w_source.capture_failed_for_epoch(target_epoch.0, target_epoch.1)
                        {
                            w_failed.store(true, Ordering::Release);
                            eprintln!("[plugged-in] viewer mic capture unavailable: {err}");
                            return;
                        }
                        continue;
                    }
                };

                // Re-check exact `(local_gen, host_control_seq)` immediately after
                // `factory.open()` so even a rapid mute/resume or pause/resume racing
                // with hardware open forces a clean close and reopen.
                if current_epoch() != Some(target_epoch) {
                    drop(device);
                    encoder.reset();
                    continue;
                }

                let active_epochs = Some(target_epoch);
                w_open.store(true, Ordering::Release);
                let mut assembler = MicBlockAssembler::new_from(next_index, Instant::now());
                let mut next_emitted_index = next_index;
                let mut prev_encoded: Option<(u64, Instant, Vec<u8>)> = None;

                let fatal_err: Option<String> = loop {
                    if current_epoch() != active_epochs {
                        break None;
                    }
                    if let Err(err) = device.check_healthy() {
                        break Some(err);
                    }
                    match device.poll_chunk(IDLE_POLL_INTERVAL) {
                        Ok(Some(chunk)) => {
                            if current_epoch() != active_epochs {
                                break None;
                            }
                            if chunk.pcm.is_empty() {
                                continue;
                            }
                            let now = Instant::now();
                            if now.saturating_duration_since(chunk.captured_at) >= MAX_AGE {
                                assembler.drop_stale_partial(now, MAX_AGE);
                                continue;
                            }
                            assembler.drop_stale_partial(now, MAX_AGE);
                            let mut encode_err = None;
                            for (idx, captured_at, block) in
                                assembler.push(&chunk.pcm, chunk.captured_at)
                            {
                                if current_epoch() != active_epochs {
                                    break;
                                }
                                if Instant::now().saturating_duration_since(captured_at) >= MAX_AGE
                                {
                                    continue;
                                }
                                if let Err(err) = encode_and_submit(
                                    &w_source,
                                    track,
                                    encoder.as_mut(),
                                    &block,
                                    &mut encode_buf,
                                    idx,
                                    captured_at,
                                    target_epoch,
                                    &mut next_emitted_index,
                                    &mut prev_encoded,
                                ) {
                                    encode_err = Some(err);
                                    break;
                                }
                            }
                            if let Some(err) = encode_err {
                                break Some(err);
                            }
                        }
                        Ok(None) => {
                            if current_epoch() != active_epochs {
                                break None;
                            }
                            let now = Instant::now();
                            let mut encode_err = None;
                            for idx in assembler.poll_silence(now) {
                                if current_epoch() != active_epochs {
                                    break;
                                }
                                let captured_at = Instant::now();
                                if let Err(err) = encode_and_submit(
                                    &w_source,
                                    track,
                                    encoder.as_mut(),
                                    &silence_block,
                                    &mut encode_buf,
                                    idx,
                                    captured_at,
                                    target_epoch,
                                    &mut next_emitted_index,
                                    &mut prev_encoded,
                                ) {
                                    encode_err = Some(err);
                                    break;
                                }
                            }
                            if let Some(err) = encode_err {
                                break Some(err);
                            }
                        }
                        Err(err) => {
                            if current_epoch() == active_epochs {
                                break Some(err);
                            }
                            break None;
                        }
                    }
                };

                // Immediate hardware teardown + full privacy state wipe on every exit path,
                // preserving only the monotonic packet index counter across reopens.
                next_index = assembler.next_index().max(next_emitted_index);
                drop(device);
                w_open.store(false, Ordering::Release);
                assembler.reset_from(next_index, Instant::now());
                encoder.reset();
                drop(encoder);
                drop(prev_encoded);

                if let Some(err) = fatal_err
                    && !w_stopped.load(Ordering::Acquire)
                    && w_source.capture_failed_for_epoch(target_epoch.0, target_epoch.1)
                {
                    w_failed.store(true, Ordering::Release);
                    eprintln!("[plugged-in] viewer mic capture failed: {err}");
                    return;
                }
            }
            w_open.store(false, Ordering::Release);
        })
        .map_err(|e| e.to_string())?;

    Ok(ViewerMicController {
        source,
        local_enabled,
        stopped,
        device_open,
        failed,
        wake,
        worker: Some(worker),
    })
}

#[allow(clippy::too_many_arguments)]
fn encode_and_submit(
    source: &MicSource,
    track: MicTrack,
    encoder: &mut dyn MicEncodeBackend,
    block: &[i16; MIC_SAMPLES],
    encode_buf: &mut [u8; MIC_PCM_BYTES],
    idx: u64,
    captured_at: Instant,
    expected_epoch: (u64, u64),
    next_emitted_index: &mut u64,
    prev_encoded: &mut Option<(u64, Instant, Vec<u8>)>,
) -> Result<(), String> {
    let mut emitted = encoder.encode_timed(block, captured_at, encode_buf)?;
    while let Some((n, emitted_at)) = emitted {
        if Instant::now().saturating_duration_since(emitted_at) < MAX_AGE {
            let out_idx = (*next_emitted_index).max(idx);
            *next_emitted_index = out_idx.saturating_add(1);
            submit_encoded_block(
                source,
                track,
                &encode_buf[..n],
                out_idx,
                emitted_at,
                expected_epoch,
                prev_encoded,
            )?;
        }
        emitted = encoder.drain_timed(encode_buf)?;
    }
    Ok(())
}

fn submit_encoded_block(
    source: &MicSource,
    track: MicTrack,
    payload: &[u8],
    idx: u64,
    captured_at: Instant,
    expected_epoch: (u64, u64),
    prev_encoded: &mut Option<(u64, Instant, Vec<u8>)>,
) -> Result<(), String> {
    let use_red = source.redundancy_enabled()
        && track.codec == Codec::Opus
        && prev_encoded.as_ref().is_some_and(|(prev_idx, prev_at, _)| {
            prev_idx.checked_add(1) == Some(idx)
                && captured_at.saturating_duration_since(*prev_at) <= MAX_MIC_RED_AGE
        });

    let accepted = if use_red && let Some((prev_idx, prev_at, prev_bytes)) = prev_encoded.as_ref() {
        let mic2 = track
            .packet_with_redundancy(idx, payload, &[(*prev_idx, prev_bytes.as_slice())])
            .ok_or_else(|| "invalid uplink MIC2 packet".to_owned())?;
        if mic2.starts_with(&MAGIC_MIC2) {
            let fallback = track
                .packet(idx, payload)
                .ok_or_else(|| "invalid uplink MIC1 fallback packet".to_owned())?;
            source.submit_with_redundancy_for_epoch(
                mic2,
                captured_at,
                fallback,
                *prev_at,
                expected_epoch.0,
                expected_epoch.1,
            )
        } else {
            source.submit_for_epoch(mic2, captured_at, expected_epoch.0, expected_epoch.1)
        }
    } else {
        let mic1 = track
            .packet(idx, payload)
            .ok_or_else(|| "invalid uplink MIC1 packet".to_owned())?;
        source.submit_for_epoch(mic1, captured_at, expected_epoch.0, expected_epoch.1)
    };

    if accepted {
        *prev_encoded = Some((idx, captured_at, payload.to_vec()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audio::uplink::{TAG_UME1, TAG_UMP1, TAG_UMQ1, mic_hint, mic_sequenced};
    use plugged_in_transport::TransportSession;
    use plugged_in_transport::sim::{NetProfile, SimSession};
    use std::collections::VecDeque;
    use std::num::NonZeroU64;
    use std::sync::atomic::AtomicUsize;

    const OPUS_TRACK: MicTrack = MicTrack {
        generation: NonZeroU64::MIN,
        codec: Codec::Opus,
    };

    struct StubOpusEncoder {
        next_byte: u8,
        resets: Arc<AtomicUsize>,
    }

    impl MicEncodeBackend for StubOpusEncoder {
        fn encode(
            &mut self,
            pcm: &[i16; MIC_SAMPLES],
            out: &mut [u8; MIC_PCM_BYTES],
        ) -> Result<usize, String> {
            out[0] = self.next_byte;
            out[1] = (pcm[0] & 0xff) as u8;
            self.next_byte = self.next_byte.wrapping_add(1);
            Ok(2)
        }

        fn reset(&mut self) {
            self.resets.fetch_add(1, Ordering::AcqRel);
        }
    }

    struct FakeMicDevice {
        chunks: Arc<Mutex<VecDeque<Result<CapturedMicChunk, String>>>>,
        drop_count: Arc<AtomicUsize>,
        health_err: Arc<Mutex<Option<String>>>,
    }

    impl MicCaptureDevice for FakeMicDevice {
        fn poll_chunk(&mut self, timeout: Duration) -> Result<Option<CapturedMicChunk>, String> {
            let item = self.chunks.lock().unwrap().pop_front();
            match item {
                Some(Ok(chunk)) => Ok(Some(chunk)),
                Some(Err(err)) => Err(err),
                None => {
                    thread::sleep(timeout.min(Duration::from_millis(2)));
                    Ok(None)
                }
            }
        }

        fn check_healthy(&self) -> Result<(), String> {
            match self.health_err.lock().unwrap().clone() {
                Some(err) => Err(err),
                None => Ok(()),
            }
        }
    }

    impl Drop for FakeMicDevice {
        fn drop(&mut self) {
            self.drop_count.fetch_add(1, Ordering::AcqRel);
        }
    }

    struct FakeMicFactory {
        chunks: Arc<Mutex<VecDeque<Result<CapturedMicChunk, String>>>>,
        open_count: Arc<AtomicUsize>,
        drop_count: Arc<AtomicUsize>,
        health_err: Arc<Mutex<Option<String>>>,
    }

    impl FakeMicFactory {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                chunks: Arc::new(Mutex::new(VecDeque::new())),
                open_count: Arc::new(AtomicUsize::new(0)),
                drop_count: Arc::new(AtomicUsize::new(0)),
                health_err: Arc::new(Mutex::new(None)),
            })
        }

        fn push_chunk(&self, pcm: Vec<i16>, captured_at: Instant) {
            self.chunks
                .lock()
                .unwrap()
                .push_back(Ok(CapturedMicChunk { pcm, captured_at }));
        }
    }

    impl MicCaptureFactory for FakeMicFactory {
        fn open(&self) -> Result<Box<dyn MicCaptureDevice>, String> {
            self.open_count.fetch_add(1, Ordering::AcqRel);
            Ok(Box::new(FakeMicDevice {
                chunks: Arc::clone(&self.chunks),
                drop_count: Arc::clone(&self.drop_count),
                health_err: Arc::clone(&self.health_err),
            }))
        }
    }

    fn wait_until(timeout: Duration, cond: impl Fn() -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if cond() {
                return true;
            }
            thread::sleep(Duration::from_millis(2));
        }
        cond()
    }

    #[test]
    fn hardware_stays_closed_while_idle_or_unrequested_and_opens_only_when_both_opted_in_and_requested()
     {
        let (source, grant) = MicSource::grant(OPUS_TRACK);
        let reader = grant.reader_paired(Arc::new(|| true));
        let factory = FakeMicFactory::new();
        let resets = Arc::new(AtomicUsize::new(0));
        let r = Arc::clone(&resets);
        let ctrl = spawn_viewer_mic_capture(source, OPUS_TRACK, factory.clone(), move || {
            Ok(Box::new(StubOpusEncoder {
                next_byte: 1,
                resets: Arc::clone(&r),
            }))
        })
        .expect("spawn viewer mic controller");

        // Starts disabled and closed.
        assert!(!ctrl.is_enabled());
        assert!(!ctrl.is_device_open());
        thread::sleep(Duration::from_millis(20));
        assert_eq!(factory.open_count.load(Ordering::Acquire), 0);

        // Host request alone must NOT open mic hardware.
        assert!(reader(&mic_sequenced(OPUS_TRACK, TAG_UMQ1, 0)));
        thread::sleep(Duration::from_millis(20));
        assert_eq!(factory.open_count.load(Ordering::Acquire), 0);

        // Host pause + local opt-in alone must NOT open mic hardware.
        assert!(reader(&mic_sequenced(OPUS_TRACK, TAG_UMP1, 1)));
        ctrl.set_enabled(true);
        thread::sleep(Duration::from_millis(20));
        assert_eq!(factory.open_count.load(Ordering::Acquire), 0);

        // Once both local opt-in AND live host request hold, hardware opens immediately.
        assert!(reader(&mic_sequenced(OPUS_TRACK, TAG_UMQ1, 2)));
        assert!(wait_until(Duration::from_millis(200), || {
            factory.open_count.load(Ordering::Acquire) == 1 && ctrl.is_device_open()
        }));

        let t0 = Instant::now();
        drop(ctrl);
        assert!(t0.elapsed() < Duration::from_millis(50));
        assert!(wait_until(Duration::from_millis(200), || {
            factory.drop_count.load(Ordering::Acquire) == 1
        }));
    }

    #[test]
    fn hardware_closes_immediately_on_local_mute_host_pause_or_revoke() {
        let (source, grant) = MicSource::grant(OPUS_TRACK);
        let reader = grant.reader_paired(Arc::new(|| true));
        let factory = FakeMicFactory::new();
        let resets = Arc::new(AtomicUsize::new(0));
        let r = Arc::clone(&resets);
        let ctrl = spawn_viewer_mic_capture(source, OPUS_TRACK, factory.clone(), move || {
            Ok(Box::new(StubOpusEncoder {
                next_byte: 1,
                resets: Arc::clone(&r),
            }))
        })
        .expect("spawn viewer mic controller");

        // 1. Local mute closes hardware immediately.
        assert!(reader(&mic_sequenced(OPUS_TRACK, TAG_UMQ1, 0)));
        ctrl.set_enabled(true);
        assert!(wait_until(Duration::from_millis(200), || {
            ctrl.is_device_open()
        }));
        ctrl.set_enabled(false);
        assert!(wait_until(Duration::from_millis(200), || {
            factory.drop_count.load(Ordering::Acquire) == 1 && !ctrl.is_device_open()
        }));

        // 2. Host pause (UMP1) closes hardware immediately.
        ctrl.set_enabled(true);
        assert!(wait_until(Duration::from_millis(200), || {
            factory.open_count.load(Ordering::Acquire) == 2 && ctrl.is_device_open()
        }));
        assert!(reader(&mic_sequenced(OPUS_TRACK, TAG_UMP1, 1)));
        assert!(wait_until(Duration::from_millis(200), || {
            factory.drop_count.load(Ordering::Acquire) == 2 && !ctrl.is_device_open()
        }));

        // 3. Revoke closes hardware immediately and ends worker cleanly.
        assert!(reader(&mic_sequenced(OPUS_TRACK, TAG_UMQ1, 2)));
        assert!(wait_until(Duration::from_millis(200), || {
            factory.open_count.load(Ordering::Acquire) == 3 && ctrl.is_device_open()
        }));
        grant.revoke();
        assert!(wait_until(Duration::from_millis(200), || {
            factory.drop_count.load(Ordering::Acquire) == 3 && ctrl.is_finished()
        }));
        assert!(resets.load(Ordering::Acquire) >= 3);
    }

    #[test]
    fn mic_block_assembler_preserves_512_and_1024_frame_cadence_and_drops_stale_partials() {
        let origin = Instant::now();

        // Continuous 512-frame callbacks (10.67 ms at 48 kHz mono): 30 * 512 = 64 * 240 blocks.
        // Start callbacks after `opened_at` so the first block ends after authorisation.
        let mut a512 = MicBlockAssembler::new(origin);
        let start = origin + Duration::from_millis(50);
        let mut expected_idx = 0u64;
        let mut sample = 0i16;
        let mut produced = Vec::new();
        let mut expected = Vec::new();
        for cb in 0..30u64 {
            let now = start + Duration::from_micros(cb * 10_667);
            let mut chunk = Vec::with_capacity(512);
            for _ in 0..512 {
                chunk.push(sample);
                expected.push(sample);
                sample = sample.wrapping_add(1);
            }
            for (idx, _at, block) in a512.push(&chunk, now) {
                assert_eq!(idx, expected_idx);
                expected_idx += 1;
                produced.extend_from_slice(&block);
            }
        }
        assert_eq!(expected_idx, 64);
        assert_eq!(produced, expected);

        // Continuous 1024-frame callbacks (21.33 ms) with 5 ms poll_silence() ticks emit zero
        // false silence blocks and preserve all 128 blocks sample-for-sample.
        let mut a1024 = MicBlockAssembler::new(origin);
        let start1024 = origin + Duration::from_millis(50);
        let mut expected_idx = 0u64;
        let mut sample = 1i16;
        let mut produced = Vec::new();
        let mut expected = Vec::new();
        for cb in 0..30u64 {
            let cb_now = start1024 + Duration::from_micros(cb * 21_333);
            if cb > 0 {
                let prev = start1024 + Duration::from_micros((cb - 1) * 21_333);
                for ms in [5u64, 10, 15, 20] {
                    let poll_at = prev + Duration::from_millis(ms);
                    if poll_at < cb_now {
                        assert!(a1024.poll_silence(poll_at).is_empty());
                    }
                }
            }
            let mut chunk = Vec::with_capacity(1024);
            for _ in 0..1024 {
                chunk.push(sample);
                expected.push(sample);
                sample = sample.wrapping_add(1);
            }
            for (idx, _at, block) in a1024.push(&chunk, cb_now) {
                assert_eq!(idx, expected_idx);
                expected_idx += 1;
                produced.extend_from_slice(&block);
            }
        }
        assert_eq!(expected_idx, 128);
        assert_eq!(produced, expected);

        // Stale partial held >= 25 ms is dropped cleanly before completing with new samples.
        let mut stale = MicBlockAssembler::new(origin);
        assert!(stale.push(&[0x1111i16; 120], origin).is_empty());
        let later = origin + Duration::from_millis(40);
        assert!(stale.push(&[0x2222i16; 120], later).is_empty());
        let ready = stale.push(&[0x2222i16; 120], later + Duration::from_millis(2));
        assert_eq!(ready.len(), 1);
        assert!(ready[0].2.iter().all(|&s| s == 0x2222));

        // Explicit drop_stale_partial drops buffered partial at MAX_AGE.
        let mut exp = MicBlockAssembler::new(origin);
        let post_open = origin + Duration::from_millis(5);
        assert!(exp.push(&[0x3333i16; 64], post_open).is_empty());
        assert!(exp.drop_stale_partial(post_open + MAX_AGE, MAX_AGE));
        assert_eq!(exp.filled, 0);
    }

    #[tokio::test]
    async fn uplink_runner_emits_mic2_with_matching_mic1_fallback_and_clears_prev_across_mute() {
        let (tx, rx) = SimSession::pair(NetProfile::LAN_CLEAN, 301);
        let (other, _other_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 302);
        let (source, grant) = MicSource::grant(OPUS_TRACK);
        let drainer = grant.drainer();
        drainer.mark_vo_active();
        drainer.mark_vo_redundancy();
        let reader = grant.reader_paired(Arc::new(|| true));
        assert!(reader(&mic_sequenced(OPUS_TRACK, TAG_UMQ1, 0)));

        let factory = FakeMicFactory::new();
        let resets = Arc::new(AtomicUsize::new(0));
        let r = Arc::clone(&resets);
        let ctrl = spawn_viewer_mic_capture(source, OPUS_TRACK, factory.clone(), move || {
            Ok(Box::new(StubOpusEncoder {
                next_byte: 10,
                resets: Arc::clone(&r),
            }))
        })
        .expect("spawn viewer mic controller");

        ctrl.set_enabled(true);
        assert!(wait_until(Duration::from_millis(200), || {
            ctrl.is_device_open()
        }));

        // Wait past two block durations so block 0's true sample-offset end timestamp
        // is strictly after `opened_at`.
        thread::sleep(Duration::from_millis(12));
        // Push two contiguous 240-sample blocks within 15 ms -> first is MIC1, second is MIC2.
        factory.push_chunk(vec![1i16; MIC_SAMPLES * 2], Instant::now());
        let mut received = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(1);
        while received.len() < 2 && Instant::now() < deadline {
            drainer.drain_paired(&tx, &other);
            if let Ok(Ok(pkt)) =
                tokio::time::timeout(Duration::from_millis(10), rx.recv_raw_datagram()).await
            {
                received.push(pkt);
            }
        }
        assert!(received.len() >= 2, "expected MIC1 and MIC2 packets");
        let p1 = &received[0];
        let p2 = &received[1];
        assert!(p1.starts_with(b"MIC1"), "first block must be MIC1");
        assert!(
            p2.starts_with(&MAGIC_MIC2),
            "second contiguous block must be MIC2"
        );
        // Verify MIC2 parses back the primary payload matching the encoder's output.
        let (idx2, payload2) = OPUS_TRACK.parse(p2).expect("valid MIC2 packet");
        assert_eq!(idx2, 1);
        assert_eq!(payload2, &[11, 1]);

        // Mute -> resume must clear `prev_encoded` so the first post-resume packet is MIC1
        // (never MIC2 referencing pre-mute block 1), while continuing monotonic indices (>= 2).
        ctrl.set_enabled(false);
        assert!(wait_until(Duration::from_millis(200), || {
            factory.drop_count.load(Ordering::Acquire) == 1 && !ctrl.is_device_open()
        }));
        assert!(reader(&mic_sequenced(OPUS_TRACK, TAG_UMP1, 1)));
        assert!(reader(&mic_sequenced(OPUS_TRACK, TAG_UMQ1, 2)));
        ctrl.set_enabled(true);
        assert!(wait_until(Duration::from_millis(200), || {
            factory.open_count.load(Ordering::Acquire) == 2 && ctrl.is_device_open()
        }));
        // Drain any stale notifications before pushing post-resume block.
        drainer.drain_paired(&tx, &other);
        while tokio::time::timeout(Duration::from_millis(10), rx.recv_raw_datagram())
            .await
            .is_ok()
        {}

        factory.push_chunk(vec![7i16; MIC_SAMPLES], Instant::now());
        let post = loop {
            drainer.drain_paired(&tx, &other);
            if let Ok(Ok(pkt)) =
                tokio::time::timeout(Duration::from_millis(20), rx.recv_raw_datagram()).await
                && (pkt.starts_with(b"MIC1") || pkt.starts_with(&MAGIC_MIC2))
            {
                break pkt;
            }
        };
        assert!(
            post.starts_with(b"MIC1"),
            "first block after mute/resume must be MIC1, not MIC2"
        );
        // Header index bytes 13..21 must remain monotonically above pre-mute block 1.
        assert!(u64::from_le_bytes(post[13..21].try_into().unwrap()) >= 2);
        assert!(!tx.is_closed());
        drop(ctrl);

        // Verify that when `prev_encoded` is fresh enough for encode_and_submit (<= 15 ms)
        // yet has already crossed MAX_AGE by drain time, `submit_with_redundancy` strips
        // MIC2 back to the matching MIC1 fallback without dropping the fresh primary.
        let (fb_src, fb_grant) = MicSource::grant(OPUS_TRACK);
        let fb_drainer = fb_grant.drainer();
        fb_drainer.mark_vo_active();
        fb_drainer.mark_vo_redundancy();
        let fb_reader = fb_grant.reader_paired(Arc::new(|| true));
        assert!(fb_reader(&mic_sequenced(OPUS_TRACK, TAG_UMQ1, 0)));
        let fb_epoch = fb_src.active_session_epoch().expect("active epoch");
        thread::sleep(Duration::from_millis(12));
        let now = Instant::now();
        let mut prev = Some((4u64, now - Duration::from_millis(10), vec![0xAA, 0xBB]));
        let mut next_emitted = 5u64;
        let mut enc = StubOpusEncoder {
            next_byte: 0xCC,
            resets: Arc::new(AtomicUsize::new(0)),
        };
        let mut buf = [0u8; MIC_PCM_BYTES];
        encode_and_submit(
            &fb_src,
            OPUS_TRACK,
            &mut enc,
            &[9i16; MIC_SAMPLES],
            &mut buf,
            5,
            now,
            fb_epoch,
            &mut next_emitted,
            &mut prev,
        )
        .expect("encode_and_submit MIC2 with MIC1 fallback");
        // Also verify `submit_with_redundancy` strips MIC2 back to the matching MIC1 fallback
        // when the redundant block is already >= MAX_AGE while the primary stays fresh.
        let mic2 = OPUS_TRACK
            .packet_with_redundancy(6, &[0xDD, 0xEE], &[(5, &[0xCC, 9])])
            .unwrap();
        let mic1_fb = OPUS_TRACK.packet(6, &[0xDD, 0xEE]).unwrap();
        assert!(fb_src.submit_with_redundancy(
            mic2,
            Instant::now(),
            mic1_fb.clone(),
            Instant::now() - MAX_AGE,
        ));
        fb_drainer.drain_paired(&tx, &other);
        let d1 = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .expect("MIC2 packet timeout")
            .unwrap();
        let d2 = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .expect("MIC1 fallback timeout")
            .unwrap();
        assert!(d1.starts_with(&MAGIC_MIC2));
        assert_eq!(d2.as_ref(), mic1_fb.as_slice());
    }

    #[tokio::test]
    async fn capture_device_failure_calls_capture_failed_and_emits_ume1() {
        let (tx, rx) = SimSession::pair(NetProfile::LAN_CLEAN, 401);
        let (other, _other_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 402);
        let (source, grant) = MicSource::grant(OPUS_TRACK);
        let drainer = grant.drainer();
        let reader = grant.reader_paired(Arc::new(|| true));
        assert!(reader(&mic_sequenced(OPUS_TRACK, TAG_UMQ1, 0)));

        let factory = FakeMicFactory::new();
        let resets = Arc::new(AtomicUsize::new(0));
        let r = Arc::clone(&resets);
        let ctrl = spawn_viewer_mic_capture(source, OPUS_TRACK, factory.clone(), move || {
            Ok(Box::new(StubOpusEncoder {
                next_byte: 1,
                resets: Arc::clone(&r),
            }))
        })
        .expect("spawn viewer mic controller");

        ctrl.set_enabled(true);
        assert!(wait_until(Duration::from_millis(200), || {
            ctrl.is_device_open()
        }));

        *factory.health_err.lock().unwrap() = Some("mic unplugged".into());
        assert!(wait_until(Duration::from_millis(200), || {
            ctrl.failed() && ctrl.is_finished()
        }));
        assert_eq!(factory.drop_count.load(Ordering::Acquire), 1);

        drainer.drain_paired(&tx, &other);
        let got = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .expect("UME1 timeout")
            .unwrap();
        assert_eq!(got.as_ref(), mic_hint(OPUS_TRACK, TAG_UME1));
    }

    #[tokio::test]
    async fn mute_during_encode_rejects_inflight_and_clears_queued_packets() {
        use std::sync::Barrier;

        struct BarrierEncoder {
            entered: Arc<Barrier>,
            proceed: Arc<Barrier>,
            first: bool,
        }

        impl MicEncodeBackend for BarrierEncoder {
            fn encode(
                &mut self,
                _pcm: &[i16; MIC_SAMPLES],
                out: &mut [u8; MIC_PCM_BYTES],
            ) -> Result<usize, String> {
                if self.first {
                    self.first = false;
                    self.entered.wait();
                    self.proceed.wait();
                }
                out[0] = 0xEE;
                Ok(1)
            }
        }

        let (tx, rx) = SimSession::pair(NetProfile::LAN_CLEAN, 411);
        let (other, _other_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 412);
        let (source, grant) = MicSource::grant(OPUS_TRACK);
        let drainer = grant.drainer();
        let reader = grant.reader_paired(Arc::new(|| true));
        assert!(reader(&mic_sequenced(OPUS_TRACK, TAG_UMQ1, 0)));

        // Pre-queue a packet before local mute fires to prove mute clears already-queued audio.
        let prequeued = OPUS_TRACK.packet(0, &[0x11]).unwrap();
        assert!(source.submit(prequeued, Instant::now()));

        let factory = FakeMicFactory::new();
        let entered = Arc::new(Barrier::new(2));
        let proceed = Arc::new(Barrier::new(2));
        let e = Arc::clone(&entered);
        let p = Arc::clone(&proceed);
        let ctrl = spawn_viewer_mic_capture(source, OPUS_TRACK, factory.clone(), move || {
            Ok(Box::new(BarrierEncoder {
                entered: Arc::clone(&e),
                proceed: Arc::clone(&p),
                first: true,
            }))
        })
        .expect("spawn viewer mic controller");

        ctrl.set_enabled(true);
        assert!(wait_until(Duration::from_millis(200), || {
            ctrl.is_device_open()
        }));

        // Push a complete 240-sample block so the worker blocks inside `BarrierEncoder::encode`.
        factory.push_chunk(vec![5i16; MIC_SAMPLES], Instant::now());
        entered.wait();

        // Fire local mute mid-encode: must synchronously clear queued packets and bump local_gen.
        ctrl.set_enabled(false);
        // Release the encoder so it tries to submit its stale in-flight packet.
        proceed.wait();

        assert!(wait_until(Duration::from_millis(200), || {
            factory.drop_count.load(Ordering::Acquire) == 1 && !ctrl.is_device_open()
        }));

        // Neither the pre-queued packet nor the in-flight packet may ever leave the source.
        // Only the 21-byte sequenced UMM1 local-mute liveness heartbeat may be sent.
        drainer.drain_paired(&tx, &other);
        let mut saw_umm1 = false;
        while let Ok(Ok(dgram)) =
            tokio::time::timeout(Duration::from_millis(50), rx.recv_raw_datagram()).await
        {
            assert!(
                dgram.len() == crate::audio::uplink::MIC_CONTROL_SEQ_LEN
                    && dgram[0..4] == crate::audio::uplink::TAG_UMM1,
                "local mute must clear queued packets and reject in-flight encode"
            );
            saw_umm1 = true;
        }
        assert!(saw_umm1, "local mute must emit UMM1 liveness heartbeat");
    }

    #[tokio::test]
    async fn rapid_mute_resume_and_host_pause_resume_force_device_reopen_and_reset() {
        type PollHook = Box<dyn FnOnce() -> Option<CapturedMicChunk> + Send>;

        struct HookDevice {
            chunks: Arc<Mutex<VecDeque<Result<CapturedMicChunk, String>>>>,
            drop_count: Arc<AtomicUsize>,
            on_first_poll: Arc<Mutex<Option<PollHook>>>,
        }

        impl MicCaptureDevice for HookDevice {
            fn poll_chunk(
                &mut self,
                timeout: Duration,
            ) -> Result<Option<CapturedMicChunk>, String> {
                if let Some(hook) = self.on_first_poll.lock().unwrap().take()
                    && let Some(chunk) = hook()
                {
                    return Ok(Some(chunk));
                }
                let item = self.chunks.lock().unwrap().pop_front();
                match item {
                    Some(Ok(chunk)) => Ok(Some(chunk)),
                    Some(Err(err)) => Err(err),
                    None => {
                        thread::sleep(timeout.min(Duration::from_millis(2)));
                        Ok(None)
                    }
                }
            }

            fn check_healthy(&self) -> Result<(), String> {
                Ok(())
            }
        }

        impl Drop for HookDevice {
            fn drop(&mut self) {
                self.drop_count.fetch_add(1, Ordering::AcqRel);
            }
        }

        struct HookFactory {
            chunks: Arc<Mutex<VecDeque<Result<CapturedMicChunk, String>>>>,
            open_count: Arc<AtomicUsize>,
            drop_count: Arc<AtomicUsize>,
            hooks: Arc<Mutex<VecDeque<PollHook>>>,
        }

        impl MicCaptureFactory for HookFactory {
            fn open(&self) -> Result<Box<dyn MicCaptureDevice>, String> {
                self.open_count.fetch_add(1, Ordering::AcqRel);
                let hook = self.hooks.lock().unwrap().pop_front();
                Ok(Box::new(HookDevice {
                    chunks: Arc::clone(&self.chunks),
                    drop_count: Arc::clone(&self.drop_count),
                    on_first_poll: Arc::new(Mutex::new(hook)),
                }))
            }
        }

        let (tx, rx) = SimSession::pair(NetProfile::LAN_CLEAN, 421);
        let (other, _other_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 422);
        let (source, grant) = MicSource::grant(OPUS_TRACK);
        let drainer = grant.drainer();
        let reader = Arc::new(grant.reader_paired(Arc::new(|| true)));
        assert!(reader(&mic_sequenced(OPUS_TRACK, TAG_UMQ1, 0)));

        let factory = Arc::new(HookFactory {
            chunks: Arc::new(Mutex::new(VecDeque::new())),
            open_count: Arc::new(AtomicUsize::new(0)),
            drop_count: Arc::new(AtomicUsize::new(0)),
            hooks: Arc::new(Mutex::new(VecDeque::new())),
        });
        let resets = Arc::new(AtomicUsize::new(0));
        let r = Arc::clone(&resets);
        let ctrl = Arc::new(
            spawn_viewer_mic_capture(source, OPUS_TRACK, factory.clone(), move || {
                Ok(Box::new(StubOpusEncoder {
                    next_byte: 1,
                    resets: Arc::clone(&r),
                }))
            })
            .expect("spawn viewer mic controller"),
        );

        // Hook 1: during device #1's `poll_chunk`, perform a rapid local disable -> re-enable
        // and return a pre-mute partial chunk (120 samples of sentinel 0x11).
        let c1 = Arc::clone(&ctrl);
        factory.hooks.lock().unwrap().push_back(Box::new(move || {
            c1.set_enabled(false);
            c1.set_enabled(true);
            Some(CapturedMicChunk {
                pcm: vec![0x11i16; 120],
                captured_at: Instant::now(),
            })
        }));

        // Hook 2: during device #2's `poll_chunk`, perform a host UMP1(1) -> UMQ1(2)
        // transition and return a pre-pause partial chunk (120 samples of 0x22).
        let rd = Arc::clone(&reader);
        factory.hooks.lock().unwrap().push_back(Box::new(move || {
            assert!(rd(&mic_sequenced(OPUS_TRACK, TAG_UMP1, 1)));
            assert!(rd(&mic_sequenced(OPUS_TRACK, TAG_UMQ1, 2)));
            Some(CapturedMicChunk {
                pcm: vec![0x22i16; 120],
                captured_at: Instant::now(),
            })
        }));

        ctrl.set_enabled(true);
        assert!(wait_until(Duration::from_millis(500), || {
            factory.open_count.load(Ordering::Acquire) >= 3
                && factory.drop_count.load(Ordering::Acquire) >= 2
                && ctrl.is_device_open()
        }));
        assert!(resets.load(Ordering::Acquire) >= 2);

        // Wait past one 5 ms block duration so the post-resume chunk falls fully after `opened_at`.
        thread::sleep(Duration::from_millis(12));
        // Push a full post-resume block with sentinel 0x77. If any pre-mute/pre-pause partial
        // leaked, the emitted block would start with 0x11 or 0x22 instead of 0x77.
        factory
            .chunks
            .lock()
            .unwrap()
            .push_back(Ok(CapturedMicChunk {
                pcm: vec![0x77i16; MIC_SAMPLES],
                captured_at: Instant::now(),
            }));
        let pkt = loop {
            drainer.drain_paired(&tx, &other);
            if let Ok(Ok(d)) =
                tokio::time::timeout(Duration::from_millis(20), rx.recv_raw_datagram()).await
                && d.starts_with(b"MIC1")
            {
                break d;
            }
        };
        let payload = &pkt[21..];
        assert_eq!(
            payload[1], 0x77,
            "pre-pause partial PCM leaked across reopen"
        );
    }

    #[tokio::test]
    async fn reopened_capture_continues_monotonic_indices_through_real_mic_playout() {
        use plugged_in_media::audio::{MicPlayout, Tick};

        let (tx, rx) = SimSession::pair(NetProfile::LAN_CLEAN, 431);
        let (other, _other_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 432);
        let (source, grant) = MicSource::grant(OPUS_TRACK);
        let drainer = grant.drainer();
        let reader = grant.reader_paired(Arc::new(|| true));
        assert!(reader(&mic_sequenced(OPUS_TRACK, TAG_UMQ1, 0)));

        let factory = FakeMicFactory::new();
        let resets = Arc::new(AtomicUsize::new(0));
        let r = Arc::clone(&resets);
        let ctrl = spawn_viewer_mic_capture(source, OPUS_TRACK, factory.clone(), move || {
            Ok(Box::new(StubOpusEncoder {
                next_byte: 1,
                resets: Arc::clone(&r),
            }))
        })
        .expect("spawn viewer mic controller");

        ctrl.set_enabled(true);
        assert!(wait_until(Duration::from_millis(200), || {
            ctrl.is_device_open()
        }));

        let mut playout = MicPlayout::new(OPUS_TRACK, 3).unwrap();
        let mut received_indices = Vec::new();

        // Phase 1: push 2 blocks (0, 1) and feed them into real MicPlayout.
        thread::sleep(Duration::from_millis(12));
        factory.push_chunk(vec![1i16; MIC_SAMPLES * 2], Instant::now());
        let deadline = Instant::now() + Duration::from_secs(1);
        while received_indices.len() < 2 && Instant::now() < deadline {
            drainer.drain_paired(&tx, &other);
            if let Ok(Ok(pkt)) =
                tokio::time::timeout(Duration::from_millis(10), rx.recv_raw_datagram()).await
            {
                assert!(playout.push(&pkt), "pre-mute packet rejected by MicPlayout");
                let (idx, _) = OPUS_TRACK.parse(&pkt).unwrap();
                received_indices.push(idx);
            }
        }
        assert_eq!(received_indices, vec![0, 1]);
        // Drain one block so MicPlayout advances its playout fence.
        assert!(matches!(
            playout.pull_for_device(MIC_SAMPLES),
            Tick::Data(0, _)
        ));

        // Close/mute -> resume/reopen.
        ctrl.set_enabled(false);
        assert!(wait_until(Duration::from_millis(200), || {
            factory.drop_count.load(Ordering::Acquire) == 1 && !ctrl.is_device_open()
        }));
        playout.flush_preserving_fence();
        ctrl.set_enabled(true);
        assert!(wait_until(Duration::from_millis(200), || {
            factory.open_count.load(Ordering::Acquire) == 2 && ctrl.is_device_open()
        }));

        // Phase 2: push 2 more blocks; indices MUST continue monotonically above the fence.
        thread::sleep(Duration::from_millis(12));
        factory.push_chunk(vec![2i16; MIC_SAMPLES * 2], Instant::now());
        let deadline = Instant::now() + Duration::from_secs(1);
        while received_indices.len() < 4 && Instant::now() < deadline {
            drainer.drain_paired(&tx, &other);
            if let Ok(Ok(pkt)) =
                tokio::time::timeout(Duration::from_millis(10), rx.recv_raw_datagram()).await
            {
                assert!(
                    playout.push(&pkt),
                    "post-reopen packet discarded below MicPlayout fence"
                );
                let (idx, _) = OPUS_TRACK.parse(&pkt).unwrap();
                received_indices.push(idx);
            }
        }
        assert_eq!(received_indices.len(), 4);
        assert!(received_indices[2] > received_indices[1]);
        assert!(received_indices[3] > received_indices[2]);
        assert_eq!(playout.counts().late, 0);
    }

    #[test]
    fn mic_block_assembler_uses_true_sample_offset_and_discards_pre_open_blocks() {
        let opened_at = Instant::now();
        let mut assembler = MicBlockAssembler::new(opened_at);

        // 1,024-sample chunk ending 30 ms after `opened_at`:
        // Block 0 finishes with 784 samples remaining = 16,333 us before chunk end (NOT capped at 5 ms).
        let captured_at = opened_at + Duration::from_millis(30);
        let chunk = vec![42i16; 1_024];
        let blocks = assembler.push(&chunk, captured_at);
        assert_eq!(blocks.len(), 4);
        let offset0 = captured_at.duration_since(blocks[0].1);
        let expected_us = (784u64 * 1_000_000) / 48_000; // 16,333 us
        assert!(
            offset0.as_micros().abs_diff(u128::from(expected_us)) <= 2,
            "expected ~16.33 ms offset for block 0, got {offset0:?}"
        );

        // Chunk ending only 3 ms after `opened_at` with 480 samples (10 ms):
        // Trimmed to the 144 post-open samples before buffering; 0 complete blocks yet.
        let mut asm2 = MicBlockAssembler::new(opened_at);
        let early_end = opened_at + Duration::from_millis(3);
        let early_blocks = asm2.push(&[9i16; 480], early_end);
        assert!(early_blocks.is_empty());
        // Pushing 96 more post-open samples completes Block 0 with 240 post-open samples.
        let tail_end = opened_at + Duration::from_millis(5);
        let completed = asm2.push(&[10i16; 96], tail_end);
        assert_eq!(completed.len(), 1);
        assert_eq!(completed[0].0, 0);
        assert_eq!(completed[0].1, tail_end);
        assert!(completed[0].2[..144].iter().all(|&s| s == 9));
        assert!(completed[0].2[144..].iter().all(|&s| s == 10));
    }

    #[test]
    fn mic_block_assembler_trims_pre_open_partial_and_straddling_chunks() {
        let opened_at = Instant::now();

        // 1. A 120-sample chunk ending before `opened_at` is completely discarded (0 buffered),
        //    so a subsequent 120-sample post-open chunk does NOT emit a combined 240-sample block.
        let mut a1 = MicBlockAssembler::new(opened_at);
        assert!(
            a1.push(&[0x1111i16; 120], opened_at - Duration::from_millis(1))
                .is_empty()
        );
        assert_eq!(a1.filled, 0);
        assert!(
            a1.push(&[0x2222i16; 120], opened_at + Duration::from_millis(3))
                .is_empty()
        );
        assert_eq!(a1.filled, 120);

        // 2. A 240-sample chunk straddling `opened_at` (120 before, 120 after) trims to the
        //    120 post-open samples and combines cleanly with the next 120 post-open samples.
        let mut a2 = MicBlockAssembler::new(opened_at);
        let mut straddle = vec![-1i16; 120];
        straddle.extend(std::iter::repeat_n(42i16, 120));
        assert!(
            a2.push(&straddle, opened_at + Duration::from_micros(2_500))
                .is_empty()
        );
        assert_eq!(a2.filled, 120);
        let blocks = a2.push(&[77i16; 120], opened_at + Duration::from_millis(5));
        assert_eq!(blocks.len(), 1);
        assert!(blocks[0].2[..120].iter().all(|&s| s == 42));
        assert!(blocks[0].2[120..].iter().all(|&s| s == 77));
    }

    #[tokio::test]
    async fn local_viewer_mute_over_two_seconds_stays_resumable_and_plays_through_mic_playout() {
        use crate::audio::uplink::{LEASE, MicReceiver, MicSink, MicState, RENEW, TAG_UMM1};
        use plugged_in_media::audio::{MicPlayout, Tick};

        struct PlayoutReceiver {
            playout: Mutex<MicPlayout>,
            mutes: Mutex<Vec<bool>>,
            packets_received: AtomicUsize,
        }
        impl MicReceiver for PlayoutReceiver {
            fn packet(&self, bytes: &[u8]) {
                if self.playout.lock().unwrap().push(bytes) {
                    self.packets_received.fetch_add(1, Ordering::AcqRel);
                }
            }
            fn mute(&self, muted: bool) {
                self.mutes.lock().unwrap().push(muted);
                if muted {
                    self.playout.lock().unwrap().flush_preserving_fence();
                }
            }
            fn stop(&self) {}
        }

        let (host_vo, viewer_vo) = SimSession::pair(NetProfile::LAN_CLEAN, 441);
        let (host_vi, viewer_vi) = SimSession::pair(NetProfile::LAN_CLEAN, 442);
        let rec = Arc::new(PlayoutReceiver {
            playout: Mutex::new(MicPlayout::new(OPUS_TRACK, 3).unwrap()),
            mutes: Mutex::new(Vec::new()),
            packets_received: AtomicUsize::new(0),
        });
        let mut host_sink = MicSink::new(OPUS_TRACK, rec.clone());
        host_sink.set_peer_umic(true);

        let (source, grant) = MicSource::grant(OPUS_TRACK);
        let drainer = grant.drainer();
        drainer.mark_vo_active();
        let viewer_renew = grant.reader_paired(Arc::new(|| true));

        let factory = FakeMicFactory::new();
        let resets = Arc::new(AtomicUsize::new(0));
        let r = Arc::clone(&resets);
        let ctrl = spawn_viewer_mic_capture(source, OPUS_TRACK, factory.clone(), move || {
            Ok(Box::new(StubOpusEncoder {
                next_byte: 1,
                resets: Arc::clone(&r),
            }))
        })
        .expect("spawn viewer mic controller");

        // 1. Start session, send UMQ1(0), enable viewer mic, and stream MIC1 into MicPlayout.
        let mut host_now = Instant::now();
        assert!(host_sink.tick_paired(&host_vo, &host_vi, host_now));
        let umq1 = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert!(viewer_renew(&umq1));
        ctrl.set_enabled(true);
        assert!(wait_until(Duration::from_millis(200), || {
            ctrl.is_device_open()
        }));

        thread::sleep(Duration::from_millis(12));
        factory.push_chunk(vec![5i16; MIC_SAMPLES], Instant::now());
        let first_pkt = loop {
            drainer.drain_paired(&viewer_vo, &viewer_vi);
            if let Ok(Ok(pkt)) =
                tokio::time::timeout(Duration::from_millis(20), host_vo.recv_raw_datagram()).await
            {
                break pkt;
            }
        };
        assert!(host_sink.receive_on_lane(&first_pkt, host_now, true));
        assert_eq!(host_sink.state(), MicState::Receiving);
        assert_eq!(rec.packets_received.load(Ordering::Acquire), 1);
        assert!(matches!(
            rec.playout.lock().unwrap().pull_for_device(MIC_SAMPLES),
            Tick::Data(0, _)
        ));

        // 2. Viewer locally mutes. Advance simulated host clock 2 full seconds (> LEASE = 1 s).
        ctrl.set_enabled(false);
        assert!(wait_until(Duration::from_millis(200), || {
            factory.drop_count.load(Ordering::Acquire) == 1 && !ctrl.is_device_open()
        }));
        let pkts_before_mute = rec.packets_received.load(Ordering::Acquire);
        let steps = (Duration::from_secs(2).as_millis() / RENEW.as_millis()) as usize;
        assert!(Duration::from_secs(2) > LEASE);
        for _ in 0..steps {
            drainer.drain_paired(&viewer_vo, &viewer_vi);
            while let Ok(Ok(dgram)) =
                tokio::time::timeout(Duration::from_millis(5), host_vo.recv_raw_datagram()).await
            {
                assert!(
                    !dgram.starts_with(b"MIC1") && !dgram.starts_with(&MAGIC_MIC2),
                    "zero MIC packets allowed while locally muted"
                );
                assert!(host_sink.receive_on_lane(&dgram, host_now, true));
            }
            host_now += RENEW;
            assert!(host_sink.tick_paired(&host_vo, &host_vi, host_now));
            if let Ok(Ok(req)) =
                tokio::time::timeout(Duration::from_millis(5), viewer_vo.recv_raw_datagram()).await
            {
                assert!(viewer_renew(&req));
            }
            assert_eq!(host_sink.state(), MicState::AwaitingViewer);
            assert_ne!(host_sink.state(), MicState::Interrupted);
        }
        assert_eq!(
            rec.packets_received.load(Ordering::Acquire),
            pkts_before_mute
        );
        assert!(rec.mutes.lock().unwrap().contains(&true));

        // Verify sequenced UMM1 heartbeat really crossed the wire.
        drainer.drain_paired(&viewer_vo, &viewer_vi);
        if let Ok(Ok(req)) =
            tokio::time::timeout(Duration::from_millis(10), viewer_vo.recv_raw_datagram()).await
        {
            assert!(viewer_renew(&req));
            drainer.drain_paired(&viewer_vo, &viewer_vi);
            let hb = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(hb.len(), crate::audio::uplink::MIC_CONTROL_SEQ_LEN);
            assert_eq!(&hb[0..4], &TAG_UMM1);
        }

        // 3. Viewer unmutes -> fresh MIC1 resumes cleanly and plays through MicPlayout.
        ctrl.set_enabled(true);
        assert!(wait_until(Duration::from_millis(200), || {
            factory.open_count.load(Ordering::Acquire) == 2 && ctrl.is_device_open()
        }));
        thread::sleep(Duration::from_millis(12));
        factory.push_chunk(vec![9i16; MIC_SAMPLES], Instant::now());
        let resumed_pkt = loop {
            drainer.drain_paired(&viewer_vo, &viewer_vi);
            if let Ok(Ok(pkt)) =
                tokio::time::timeout(Duration::from_millis(20), host_vo.recv_raw_datagram()).await
                && pkt.starts_with(b"MIC1")
            {
                break pkt;
            }
        };
        assert!(host_sink.receive_on_lane(&resumed_pkt, host_now, true));
        assert_eq!(host_sink.state(), MicState::Receiving);
        assert_eq!(
            rec.packets_received.load(Ordering::Acquire),
            pkts_before_mute + 1
        );
        assert!(matches!(
            rec.playout.lock().unwrap().pull_for_device(MIC_SAMPLES),
            Tick::Data(idx, _) if idx >= 1
        ));
    }

    #[tokio::test]
    async fn obsolete_encoder_failure_during_mute_resume_does_not_revoke_resumed_session() {
        use std::sync::Barrier;

        struct FailOnceAfterBarrierEncoder {
            entered: Arc<Barrier>,
            proceed: Arc<Barrier>,
            should_fail: bool,
        }

        impl MicEncodeBackend for FailOnceAfterBarrierEncoder {
            fn encode(
                &mut self,
                pcm: &[i16; MIC_SAMPLES],
                out: &mut [u8; MIC_PCM_BYTES],
            ) -> Result<usize, String> {
                if self.should_fail {
                    self.should_fail = false;
                    self.entered.wait();
                    self.proceed.wait();
                    return Err("obsolete epoch encoder failure".into());
                }
                out[0] = 0xAA;
                out[1] = (pcm[0] & 0xff) as u8;
                Ok(2)
            }
        }

        let (tx, rx) = SimSession::pair(NetProfile::LAN_CLEAN, 451);
        let (other, _other_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 452);
        let (source, grant) = MicSource::grant(OPUS_TRACK);
        let drainer = grant.drainer();
        let reader = grant.reader_paired(Arc::new(|| true));
        assert!(reader(&mic_sequenced(OPUS_TRACK, TAG_UMQ1, 0)));

        let factory = FakeMicFactory::new();
        let entered = Arc::new(Barrier::new(2));
        let proceed = Arc::new(Barrier::new(2));
        let enc_calls = Arc::new(AtomicUsize::new(0));
        let e = Arc::clone(&entered);
        let p = Arc::clone(&proceed);
        let ec = Arc::clone(&enc_calls);
        let ctrl = spawn_viewer_mic_capture(source, OPUS_TRACK, factory.clone(), move || {
            let call = ec.fetch_add(1, Ordering::AcqRel);
            Ok(Box::new(FailOnceAfterBarrierEncoder {
                entered: Arc::clone(&e),
                proceed: Arc::clone(&p),
                should_fail: call == 0,
            }))
        })
        .expect("spawn viewer mic controller");

        ctrl.set_enabled(true);
        assert!(wait_until(Duration::from_millis(200), || {
            ctrl.is_device_open()
        }));

        // Block encoder #0 inside encode().
        thread::sleep(Duration::from_millis(12));
        factory.push_chunk(vec![1i16; MIC_SAMPLES], Instant::now());
        entered.wait();

        // Rapid mute -> resume bumps local_gen BEFORE encoder #0 returns Err.
        ctrl.set_enabled(false);
        ctrl.set_enabled(true);
        proceed.wait();

        // Worker must NOT fail or revoke the resumed session; it must reopen cleanly.
        assert!(wait_until(Duration::from_millis(300), || {
            factory.open_count.load(Ordering::Acquire) >= 2 && ctrl.is_device_open()
        }));
        assert!(!ctrl.failed());
        assert!(!ctrl.source.revoked());

        // Fresh post-resume audio streams cleanly.
        thread::sleep(Duration::from_millis(12));
        factory.push_chunk(vec![0x55i16; MIC_SAMPLES], Instant::now());
        let pkt = loop {
            drainer.drain_paired(&tx, &other);
            if let Ok(Ok(d)) =
                tokio::time::timeout(Duration::from_millis(20), rx.recv_raw_datagram()).await
                && d.starts_with(b"MIC1")
            {
                break d;
            }
        };
        assert_eq!(&pkt[21..], &[0xAA, 0x55]);
    }
}
