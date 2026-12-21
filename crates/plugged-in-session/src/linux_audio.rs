//! An explicitly granted Linux output monitor. Never use a default capture
//! source. The seat owns this guard and drops it on Stop or disconnect.

use crate::audio::AudioSource;
use plugged_in_media::audio::{Codec, PERIOD_US, SAMPLES, Track};
use plugged_in_media::linux::opus::Encoder;
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Holding a grant alone never opens a recorder. Both the local grant and
/// a current matching remote request are required.
pub struct LinuxAudio {
    source: Arc<AudioSource>,
    stopped: Arc<AtomicBool>,
    started: Arc<AtomicBool>,
    failed: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl LinuxAudio {
    pub fn started(&self) -> bool {
        self.started.load(Ordering::Acquire)
    }
    pub fn failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    pub fn is_finished(&self) -> bool {
        self.worker.as_ref().is_none_or(JoinHandle::is_finished)
    }
}

impl Drop for LinuxAudio {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        self.source.revoke();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn valid_name(sink: &str) -> bool {
    !sink.is_empty()
        && sink.len() <= 255
        && !sink.starts_with('-')
        && sink
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.:".contains(&c))
}

/// Use the exact PipeWire output node name selected locally for this session.
/// Failure leaves the existing video session untouched.
pub fn start(source: AudioSource, track: Track, sink: String) -> Result<LinuxAudio, String> {
    if track.codec != Codec::Opus || !valid_name(&sink) {
        return Err("invalid system sound track or output".into());
    }
    let source = Arc::new(source);
    let stopped = Arc::new(AtomicBool::new(false));
    let sender = Arc::clone(&source);
    let cancel = Arc::clone(&stopped);
    let started = Arc::new(AtomicBool::new(false));
    let failed = Arc::new(AtomicBool::new(false));
    let ready = started.clone();
    let error_flag = failed.clone();
    let worker = thread::Builder::new()
        .name("plugged-in-output-monitor".into())
        .spawn(move || {
            while !cancel.load(Ordering::Acquire) && !sender.revoked() && !sender.requested() {
                thread::sleep(Duration::from_millis(10));
            }
            if !cancel.load(Ordering::Acquire)
                && sender.requested()
                && let Err(error) = record(&sender, track, &sink, &ready)
            {
                error_flag.store(true, Ordering::Release);
                sender.capture_failed();
                eprintln!("[plugged-in] system sound unavailable: {error}");
            }
            sender.revoke();
        })
        .map_err(|e| e.to_string())?;
    Ok(LinuxAudio {
        source,
        stopped,
        started,
        failed,
        worker: Some(worker),
    })
}

// A timed socket rather than blocking on a pipe allows prompt cancellation
// even while the output device is suspended or PipeWire has stopped responding.
struct Process {
    child: Child,
    reader: UnixStream,
}

impl Process {
    fn open(cmd: &mut Command) -> io::Result<Self> {
        let (reader, writer) = UnixStream::pair()?;
        reader.set_read_timeout(Some(Duration::from_millis(5)))?;
        plugged_in_platform::linux::kill_on_parent_exit(cmd);
        let child = cmd
            .stdin(Stdio::null())
            .stdout(OwnedFd::from(writer))
            .stderr(Stdio::null())
            .spawn()?;
        Ok(Self { child, reader })
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<Option<usize>, String> {
        match self.reader.read(buf) {
            Ok(n) => Ok(Some(n)),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(e.to_string()),
        }
    }

    fn try_exited(&mut self) -> Result<Option<std::process::ExitStatus>, String> {
        self.child.try_wait().map_err(|e| e.to_string())
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn output_serial(bytes: &[u8], sink: &str) -> Option<u64> {
    let objects: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let [node] = objects.as_array()?.as_slice() else {
        return None;
    };
    let props = &node["info"]["props"];
    if node["type"] != "PipeWire:Interface:Node"
        || props["media.class"] != "Audio/Sink"
        || props["node.name"] != sink
    {
        return None;
    }
    props["object.serial"].as_u64().filter(|s| *s != 0)
}

fn resolve(source: &AudioSource, sink: &str) -> Result<Option<u64>, String> {
    let mut dump = Process::open(Command::new("/usr/bin/pw-dump").args(["-N", sink]))
        .map_err(|e| format!("pw-dump: {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    while source.requested() {
        if Instant::now() >= deadline || bytes.len() > 1_048_576 {
            return Err("output lookup exceeded limit".into());
        }
        match dump.read(&mut buf)? {
            Some(0) => {
                return output_serial(&bytes, sink)
                    .map(Some)
                    .ok_or_else(|| "selected output not found".into());
            }
            Some(n) => bytes.extend_from_slice(&buf[..n]),
            None => (),
        }
    }
    Ok(None)
}

struct PackedAudio {
    packet: Vec<u8>,
    fallback: Option<(Instant, Vec<u8>)>,
}

fn pack_audio_packet(
    track: Track,
    index: u64,
    captured: Instant,
    payload: &[u8],
    prev_opus: &mut Option<(u64, Instant, Vec<u8>)>,
    redundancy_enabled: bool,
) -> Option<PackedAudio> {
    let (framed, fallback) = if redundancy_enabled
        && let Some((prev_idx, prev_at, prev_data)) = prev_opus.as_ref()
        && prev_idx.checked_add(1) == Some(index)
        && captured.saturating_duration_since(*prev_at) <= Duration::from_millis(15)
    {
        let packet =
            track.packet_with_redundancy(index, payload, &[(*prev_idx, prev_data.as_slice())])?;
        let fb = if packet.starts_with(b"PIA2") {
            let pia1 = track.packet(index, payload)?;
            Some((*prev_at, pia1))
        } else {
            None
        };
        (Some(packet), fb)
    } else {
        (track.packet(index, payload), None)
    };
    let packet = framed?;
    debug_assert!(packet.len() <= plugged_in_media::audio::MAX_DATAGRAM);
    *prev_opus = Some((index, captured, payload.to_vec()));
    Some(PackedAudio { packet, fallback })
}

fn submit_packed(source: &AudioSource, packed: PackedAudio, captured: Instant) -> bool {
    match packed.fallback {
        Some((red_at, fb)) => source.submit_with_redundancy(packed.packet, captured, fb, red_at),
        None => source.submit(packed.packet, captured),
    }
}

fn record(
    source: &AudioSource,
    track: Track,
    sink: &str,
    started: &AtomicBool,
) -> Result<(), String> {
    let Some(serial) = resolve(source, sink)? else {
        return Ok(());
    };
    let mut encoder = Encoder::stereo()?;
    if !source.requested() {
        return Ok(());
    }
    // pw-record normally buffers 4096 bytes on stdout (21.33 ms). stdbuf
    // execs pw-record in place and makes each graph callback visible at once.
    // Pin the verified output by serial and forbid policy fallback or moves.
    let mut monitor = Process::open(Command::new("/usr/bin/stdbuf").args([
        "-o0",
        "/usr/bin/pw-record",
        "--target",
        &serial.to_string(),
        "--raw",
        "--format=s16",
        "--rate=48000",
        "--channels=2",
        "--channel-map=FL,FR",
        // Give the monitor one 256-frame graph cycle (5.33 ms at 48 kHz).
        // A 128-frame cycle missed deadlines under concurrent video capture.
        "--latency=256",
        "--properties",
        "{ node.name = PluggedInSound media.name = \"Plugged In system sound\" \
         stream.capture.sink = true node.dont-fallback = true node.dont-reconnect = true \
         node.dont-move = true adapter.auto-port-config = { mode = dsp position = preserve } }",
        "-",
    ]))
    .map_err(|e| format!("pw-record: {e}"))?;
    let mut assembler = BlockAssembler::new(Instant::now());
    let mut pcm = [0; SAMPLES];
    let silence_pcm = [0i16; SAMPLES];
    let mut packet = [0; SAMPLES * 2];
    let mut read_buf = [0u8; SAMPLES * 2];
    let mut prev_opus: Option<(u64, Instant, Vec<u8>)> = None;
    let mut last_exit_check = Instant::now();
    while source.requested() {
        let Some(n) = monitor.read(&mut read_buf)? else {
            // Game silence / PipeWire sink suspend stops stdout writes while
            // pw-record remains healthy. Only fail if the child actually exited;
            // while alive and silent, emit timed 5 ms Opus silence blocks and
            // preserve monotonic sequence progress so the viewer's source-progress
            // clock and 1 s lease never expire across repeated silence transitions.
            let now = Instant::now();
            if now.saturating_duration_since(last_exit_check) >= Duration::from_millis(100) {
                last_exit_check = now;
                if let Some(status) = monitor.try_exited()? {
                    return Err(format!("output monitor exited: {status}"));
                }
            }
            let prev_gaps = assembler.read_gaps;
            let prev_realigns = assembler.drift_realigns;
            for index in assembler.poll_silence(now) {
                if !source.requested() {
                    break;
                }
                let captured = Instant::now();
                let count = encoder.encode(&silence_pcm, &mut packet)?;
                let framed = pack_audio_packet(
                    track,
                    index,
                    captured,
                    &packet[..count],
                    &mut prev_opus,
                    source.redundancy_enabled(),
                )
                .ok_or("invalid Opus block")?;
                if submit_packed(source, framed, captured) {
                    started.store(true, Ordering::Release);
                    source.record_silence_block();
                }
            }
            for _ in prev_gaps..assembler.read_gaps {
                source.record_read_gap();
            }
            for _ in prev_realigns..assembler.drift_realigns {
                source.record_drift_realign();
            }
            continue;
        };
        if n == 0 {
            return Err("output monitor closed".into());
        }
        let now = Instant::now();
        let prev_gaps = assembler.read_gaps;
        let prev_realigns = assembler.drift_realigns;
        for (index, first, block) in assembler.push(&read_buf[..n], now) {
            for (sample, bytes) in pcm.iter_mut().zip(block.as_chunks::<2>().0) {
                *sample = i16::from_ne_bytes(*bytes);
            }
            let count = encoder.encode(&pcm, &mut packet)?;
            let framed = pack_audio_packet(
                track,
                index,
                first,
                &packet[..count],
                &mut prev_opus,
                source.redundancy_enabled(),
            )
            .ok_or("invalid Opus block")?;
            if submit_packed(source, framed, first) {
                started.store(true, Ordering::Release);
            }
        }
        for _ in prev_gaps..assembler.read_gaps {
            source.record_read_gap();
        }
        for _ in prev_realigns..assembler.drift_realigns {
            source.record_drift_realign();
        }
    }
    Ok(())
}

/// Wait 50 ms without PipeWire output before treating capture as silent
/// (strictly above 1024-frame 21.33 ms and 2048-frame 42.67 ms PipeWire
/// quantums, while staying 20x below the 1000 ms playback lease).
const SILENCE_START: Duration = Duration::from_millis(50);
const SILENCE_PERIOD: Duration = Duration::from_micros(PERIOD_US);
/// Allow up to 6 blocks (30 ms) of normal PipeWire quantum jitter (e.g. 512-frame
/// 10.67 ms or 1024-frame 21.33 ms callbacks) without skipping indices; only
/// realign `index` once sustained sub-20 ms gaps accumulate >= 30 ms of deficit.
const DRIFT_REALIGN_BLOCKS: u64 = 6;
/// Reject partial blocks held longer than 25 ms (above 1024-frame 21.33 ms PipeWire
/// cadence, below `MAX_AGE = 35 ms` and `SILENCE_START = 50 ms`) so stale bytes
/// cannot be stamped fresh on completion.
const MAX_PARTIAL_AGE: Duration = Duration::from_millis(25);

/// Stateful PCM block assembler and silence-cadence tracker shared between the
/// live PipeWire reader loop and deterministic unit tests.
struct BlockAssembler {
    buf: [u8; SAMPLES * 2],
    filled: usize,
    partial_started_at: Option<Instant>,
    last_emitted_at: Option<Instant>,
    index: u64,
    stream_origin: Option<Instant>,
    last_real_audio: Instant,
    next_silence: Option<Instant>,
    read_gaps: u64,
    drift_realigns: u64,
}

impl BlockAssembler {
    fn new(now: Instant) -> Self {
        Self {
            buf: [0; SAMPLES * 2],
            filled: 0,
            partial_started_at: None,
            last_emitted_at: None,
            index: 0,
            stream_origin: None,
            last_real_audio: now,
            next_silence: None,
            read_gaps: 0,
            drift_realigns: 0,
        }
    }

    fn poll_silence(&mut self, now: Instant) -> Vec<u64> {
        if now.saturating_duration_since(self.last_real_audio) < SILENCE_START {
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

    fn push(&mut self, mut bytes: &[u8], now: Instant) -> Vec<(u64, Instant, [u8; SAMPLES * 2])> {
        // Only discard partial pre-gap bytes after a genuine >= 50 ms pause
        // (strictly above 1024-frame 21.33 ms and 2048-frame 42.67 ms PipeWire callbacks).
        if now.saturating_duration_since(self.last_real_audio) >= SILENCE_START {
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
            // Drop stale partial samples before completion so 35-49 ms old bytes
            // are never stamped fresh at completion time.
            self.filled = 0;
            self.partial_started_at = None;
        }
        self.last_real_audio = now;
        self.next_silence = None;

        let mut ready = Vec::new();
        while !bytes.is_empty() {
            if self.filled == 0 {
                self.partial_started_at = Some(now);
            }
            let take = bytes.len().min(self.buf.len() - self.filled);
            self.buf[self.filled..self.filled + take].copy_from_slice(&bytes[..take]);
            self.filled += take;
            bytes = &bytes[take..];
            if self.filled == self.buf.len() {
                // Stamp relative to callback completion (`now` minus remaining buffered audio
                // capped at one block period) and clamp monotonically against `last_emitted_at`
                // so consecutive short socket reads can never regress timestamps.
                let raw_captured = now
                    .checked_sub(bytes_duration(bytes.len()).min(SILENCE_PERIOD))
                    .unwrap_or(now);
                let captured = match self.last_emitted_at {
                    Some(last) => raw_captured.max(last),
                    None => raw_captured,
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

fn bytes_duration(bytes: usize) -> Duration {
    let nanos = (bytes as u128 * u128::from(PERIOD_US) * 1_000) / (SAMPLES * 2) as u128;
    Duration::from_nanos(nanos.min(u128::from(u64::MAX)) as u64)
}

fn elapsed_blocks(origin: Instant, now: Instant) -> u64 {
    (now.saturating_duration_since(origin).as_micros() / u128::from(PERIOD_US))
        .min(u128::from(u64::MAX)) as u64
}

/// Align `index` to elapsed stream time (`(now - origin) / PERIOD_US`) so
/// entering or resuming from silence never accumulates sequence-progress deficit
/// on the viewer's clock, while still emitting at most `blocks` packets.
fn advance_index_to_elapsed(index: u64, origin: Instant, now: Instant, blocks: usize) -> u64 {
    let lead = (blocks as u64).saturating_sub(1);
    index.max(elapsed_blocks(origin, now).saturating_sub(lead))
}

/// Number of timed silence blocks due at `now` (bounded to at most 2 per wake
/// so the 2-slot `AudioSource` queue never overflows on a scheduling hiccup).
fn silence_blocks_due(now: Instant, next_due: &mut Option<Instant>, period: Duration) -> usize {
    let due = next_due.get_or_insert(now);
    let mut blocks = 0;
    while now >= *due && blocks < 2 {
        blocks += 1;
        *due += period;
    }
    if now >= *due {
        *due = now + period;
    }
    blocks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_single_matching_output_can_be_opened() {
        let mut node = serde_json::json!({
            "type": "PipeWire:Interface:Node",
            "info": { "props": {"media.class": "Audio/Sink", "node.name": "speaker", "object.serial": 18} }
        });
        let check = |node: &serde_json::Value| {
            output_serial(serde_json::json!([node]).to_string().as_bytes(), "speaker")
        };
        assert_eq!(check(&node), Some(18));
        assert_eq!(
            output_serial(
                serde_json::json!([node, node]).to_string().as_bytes(),
                "speaker"
            ),
            None
        );
        node["info"]["props"]["object.serial"] = 0.into();
        assert_eq!(check(&node), None);
        node["info"]["props"]["object.serial"] = 18.into();
        node["info"]["props"]["node.name"] = "other".into();
        assert_eq!(check(&node), None);
        node["info"]["props"]["node.name"] = "speaker".into();
        node["info"]["props"]["media.class"] = "Audio/Source".into();
        assert_eq!(check(&node), None);
        for invalid in ["", "--help", "@DEFAULT_SOURCE@", ".*", "a\nb"] {
            assert!(!valid_name(invalid));
        }
    }

    #[test]
    fn process_distinguishes_live_silent_child_from_exited_child() {
        let mut silent = Process::open(Command::new("/bin/sh").args(["-c", "sleep 2"]))
            .expect("spawn silent process");
        let mut buf = [0u8; 16];
        assert_eq!(silent.read(&mut buf).unwrap(), None);
        assert!(silent.try_exited().unwrap().is_none());
        drop(silent);

        let mut exited = Process::open(Command::new("/bin/sh").args(["-c", "exit 3"]))
            .expect("spawn exiting process");
        let deadline = Instant::now() + Duration::from_secs(1);
        let status = loop {
            if let Some(status) = exited.try_exited().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "child did not exit in time");
            thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(status.code(), Some(3));
    }

    #[test]
    fn silence_cadence_emits_steady_5ms_blocks_without_bursting() {
        let period = Duration::from_micros(PERIOD_US);
        let t0 = Instant::now();
        let mut next = None;
        assert_eq!(silence_blocks_due(t0, &mut next, period), 1);
        assert_eq!(
            silence_blocks_due(t0 + Duration::from_millis(4), &mut next, period),
            0
        );
        assert_eq!(
            silence_blocks_due(t0 + Duration::from_millis(5), &mut next, period),
            1
        );
        // A long scheduling stall caps catch-up to 2 blocks and rebases cleanly.
        assert_eq!(
            silence_blocks_due(t0 + Duration::from_millis(100), &mut next, period),
            2
        );
        assert_eq!(
            silence_blocks_due(t0 + Duration::from_millis(101), &mut next, period),
            0
        );
    }

    #[test]
    fn repeated_audio_silence_cycles_preserve_viewer_source_progress_clock() {
        use crate::audio::{AudioPlayback, AudioSink, SoundState};
        use std::num::NonZeroU64;

        struct NoopSink;
        impl AudioSink for NoopSink {
            fn packet(&self, _: &[u8]) {}
            fn mute(&self, _: bool) {}
            fn stop(&self) {}
        }

        let track = Track {
            codec: Codec::Opus,
            generation: NonZeroU64::MIN,
        };
        let mut viewer = AudioPlayback::new(track, Arc::new(NoopSink));
        viewer.mark_request_issued_for_test();
        let period = Duration::from_micros(PERIOD_US);
        let origin = Instant::now();
        let mut index = 0u64;

        // Simulate 100 cycles (10 seconds total) of 50 ms real audio followed by
        // 50 ms silence where silence blocks start after the 20 ms SILENCE_START
        // threshold. Without sequence alignment this would exhaust the 1 s lease
        // after ~6.7 s.
        for cycle in 0..100u64 {
            let cycle_start = origin + Duration::from_millis(cycle * 100);
            let mut next_silence = None;
            // 50 ms real audio (10 blocks at 5 ms).
            for step in 0..10u64 {
                let now = cycle_start + Duration::from_millis(step * 5);
                if step == 0 && cycle > 0 {
                    index = advance_index_to_elapsed(index, origin, now, 1);
                }
                let pkt = track.packet(index, &[1]).unwrap();
                viewer.receive(&pkt, now);
                index += 1;
            }
            // 50 ms silence: silent at 20 ms, then 5 ms cadence through 45 ms.
            for ms in (70..100u64).step_by(5) {
                let now = cycle_start + Duration::from_millis(ms);
                let blocks = silence_blocks_due(now, &mut next_silence, period);
                if blocks > 0 {
                    index = advance_index_to_elapsed(index, origin, now, blocks);
                    for _ in 0..blocks {
                        let pkt = track.packet(index, &[0]).unwrap();
                        viewer.receive(&pkt, now);
                        index += 1;
                    }
                }
            }
            assert_eq!(
                viewer.status.get(),
                SoundState::Receiving,
                "cycle {cycle} unexpectedly interrupted viewer playback"
            );
        }
    }

    #[test]
    fn partial_reads_and_512_frame_pipewire_callbacks_preserve_audio_and_alignment() {
        use crate::audio::{AudioPlayback, AudioSink, SoundState};
        use std::num::NonZeroU64;

        struct NoopSink;
        impl AudioSink for NoopSink {
            fn packet(&self, _: &[u8]) {}
            fn mute(&self, _: bool) {}
            fn stop(&self) {}
        }

        let track = Track {
            codec: Codec::Opus,
            generation: NonZeroU64::MIN,
        };

        // Case 1: Continuous 512-frame PipeWire callbacks (2048 bytes every 10.67 ms
        // at 48 kHz) must NOT discard any stereo frames or skip any sequence index.
        let origin = Instant::now();
        let mut continuous = BlockAssembler::new(origin);
        let mut expected_idx = 0u64;
        let mut total_blocks = 0usize;
        let mut next_sample = 0u16;
        for cb in 0..30u64 {
            let now = origin + Duration::from_micros(cb * 10_667);
            let mut chunk = vec![0u8; 512 * 4];
            for slot in chunk.as_chunks_mut::<2>().0 {
                *slot = next_sample.to_ne_bytes();
                next_sample = next_sample.wrapping_add(1);
            }
            for (idx, _first, block) in continuous.push(&chunk, now) {
                assert_eq!(
                    idx, expected_idx,
                    "continuous 512-frame capture skipped an index"
                );
                expected_idx += 1;
                total_blocks += 1;
                assert_eq!(block.len(), SAMPLES * 2);
            }
        }
        // 30 * 512 frames = 15_360 frames = exactly 64 full 240-frame blocks.
        assert_eq!(total_blocks, 64);

        // Case 2: Production BlockAssembler fed 512-byte (128-frame) partial reads
        // with mid-block 10 ms silence gaps across 200 cycles (10 seconds) stays
        // Receiving on AudioPlayback without exhausting the 1 s lease.
        let mut viewer = AudioPlayback::new(track, Arc::new(NoopSink));
        viewer.mark_request_issued_for_test();
        let mut gappy = BlockAssembler::new(origin);
        let partial = [0x11u8; 512]; // 128 stereo frames (does not divide 960 bytes evenly)
        for cycle in 0..200u64 {
            let cycle_start = origin + Duration::from_millis(cycle * 50);
            // 13 partial reads (~34.7 ms, ends mid-block!) followed by ~15 ms gap.
            for step in 0..13u64 {
                let now = cycle_start + Duration::from_micros(step * 2_667);
                for (idx, first, _block) in gappy.push(&partial, now) {
                    let pkt = track.packet(idx, &[1]).unwrap();
                    viewer.receive(&pkt, first);
                }
            }
            assert_eq!(
                viewer.status.get(),
                SoundState::Receiving,
                "cycle {cycle} unexpectedly interrupted viewer playback across mid-block gaps"
            );
        }

        // Case 3: Continuous 1024-frame PipeWire callbacks (4096 bytes every 21.33 ms
        // at 48 kHz) WITH intervening 5 ms poll_silence() ticks must emit zero false
        // silence blocks and preserve all 128 blocks byte-for-byte with consecutive indices.
        let mut q1024 = BlockAssembler::new(origin);
        let mut expected_1024_idx = 0u64;
        let mut produced_pcm = Vec::with_capacity(30 * 1024 * 4);
        let mut expected_pcm = Vec::with_capacity(30 * 1024 * 4);
        let mut sample_1024 = 1u16;
        for cb in 0..30u64 {
            let cb_now = origin + Duration::from_micros(cb * 21_333);
            if cb > 0 {
                let prev = origin + Duration::from_micros((cb - 1) * 21_333);
                for ms in [5u64, 10, 15, 20] {
                    let poll_at = prev + Duration::from_millis(ms);
                    if poll_at < cb_now {
                        assert!(
                            q1024.poll_silence(poll_at).is_empty(),
                            "continuous 1024-frame callback {cb} triggered false silence at +{ms} ms"
                        );
                    }
                }
            }
            let mut chunk = vec![0u8; 1024 * 4];
            for slot in chunk.as_chunks_mut::<2>().0 {
                *slot = sample_1024.to_ne_bytes();
                sample_1024 = sample_1024.wrapping_add(1);
            }
            expected_pcm.extend_from_slice(&chunk);
            for (idx, _first, block) in q1024.push(&chunk, cb_now) {
                assert_eq!(
                    idx, expected_1024_idx,
                    "continuous 1024-frame capture skipped an index"
                );
                expected_1024_idx += 1;
                produced_pcm.extend_from_slice(&block);
            }
        }
        assert_eq!(expected_1024_idx, 128);
        assert_eq!(produced_pcm, expected_pcm);

        // Case 4: Genuine >= 50 ms silence mid-block discards stale pre-gap bytes and
        // stamps the post-gap block with the post-gap timestamp.
        let mut mid = BlockAssembler::new(origin);
        let pre = [0xAAu8; 512];
        assert!(mid.push(&pre, origin).is_empty());
        let after_gap = origin + Duration::from_millis(55);
        let post = [0x55u8; SAMPLES * 2];
        let ready = mid.push(&post, after_gap);
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].1, after_gap);
        assert!(ready[0].2.iter().all(|&b| b == 0x55));
    }

    #[test]
    fn carryover_from_512_and_1024_frame_callbacks_stays_fresh_under_10ms() {
        use crate::audio::AudioSource;
        use std::num::NonZeroU64;

        let track = Track {
            codec: Codec::Opus,
            generation: NonZeroU64::MIN,
        };
        let (source, grant) = AudioSource::grant(track);
        let mut paq1 = [0u8; 13];
        paq1[..4].copy_from_slice(b"PAQ1");
        paq1[4] = 1;
        paq1[5..].copy_from_slice(&track.generation.get().to_le_bytes());
        grant.reader()(&paq1);

        for (frames, period_us) in [(512usize, 10_667u64), (1024usize, 21_333u64)] {
            let mut assembler = BlockAssembler::new(Instant::now());
            let mut total_blocks = 0usize;
            for cb in 0..20u64 {
                let cb_now = Instant::now();
                let chunk = vec![cb as u8; frames * 4];
                let blocks = assembler.push(&chunk, cb_now);
                for (idx, captured, _block) in blocks {
                    let age = cb_now.saturating_duration_since(captured);
                    assert!(
                        age < Duration::from_millis(10),
                        "{frames}-frame cb {cb} block {idx} had stale capture age {age:?} (period {period_us} us)"
                    );
                    let pkt = track.packet(idx, &[1]).unwrap();
                    assert!(
                        source.submit(pkt, captured),
                        "{frames}-frame cb {cb} block {idx} rejected/expired"
                    );
                    total_blocks += 1;
                }
            }
            assert!(total_blocks > 0);
        }
        assert_eq!(source.stats().expired, 0);
        assert_eq!(source.stats().rejected, 0);
    }

    #[test]
    fn consecutive_short_reads_keep_timestamps_monotonic() {
        let t0 = Instant::now();
        let mut assembler = BlockAssembler::new(t0);
        let one_block = [0x11u8; SAMPLES * 2]; // 960 bytes
        let two_blocks = [0x22u8; SAMPLES * 4]; // 1920 bytes

        let first = assembler.push(&one_block, t0);
        assert_eq!(first.len(), 1);
        let mut prev_ts = first[0].1;

        // 1 ms later, a 1920-byte read completes two blocks. Without clamping,
        // subtracting one 5 ms period for the remaining 960 bytes regresses
        // the first block's timestamp to t0 - 4 ms (< prev_ts).
        let second = assembler.push(&two_blocks, t0 + Duration::from_millis(1));
        assert_eq!(second.len(), 2);
        for (idx, ts, _) in second {
            assert!(
                ts >= prev_ts,
                "block {idx} timestamp regressed: {ts:?} < {prev_ts:?}"
            );
            prev_ts = ts;
        }
    }

    #[test]
    fn partial_block_held_35_to_49ms_is_dropped_instead_of_stamped_fresh() {
        let t0 = Instant::now();
        let mut assembler = BlockAssembler::new(t0);

        // First half (480 bytes) arrives at t0; remaining 480 bytes arrive 40 ms later
        // (past MAX_PARTIAL_AGE = 25 ms and MAX_AGE = 35 ms, but below SILENCE_START = 50 ms).
        let stale_half = [0xAAu8; SAMPLES];
        let fresh_half = [0x55u8; SAMPLES];
        assert!(assembler.push(&stale_half, t0).is_empty());

        let later = t0 + Duration::from_millis(40);
        assert!(
            assembler.push(&fresh_half, later).is_empty(),
            "stale partial block held 40 ms must be dropped rather than completed and stamped fresh"
        );
        // Completing with another 480 bytes immediately yields a fresh block made solely
        // from the two post-drop halves (0x55), never containing stale 0xAA bytes.
        let tail = [0x55u8; SAMPLES];
        let ready = assembler.push(&tail, later + Duration::from_millis(2));
        assert_eq!(ready.len(), 1);
        assert!(ready[0].2.iter().all(|&b| b == 0x55));
    }
}
