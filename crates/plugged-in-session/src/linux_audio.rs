//! An explicitly granted Linux output monitor. Never passes `@DEFAULT_SINK@` to
//! `pw-record` or allows policy fallback/moves; either targets one locally pinned
//! PipeWire sink or explicitly follows PipeWire's `default.audio.sink` metadata
//! after validating every resolved target as a real `Audio/Sink` node.
//! The seat owns this guard and drops it on Stop or disconnect.

use crate::audio::AudioSource;
use crate::audio::capture::{BlockAssembler, pack_audio_packet, submit_packed};
use plugged_in_media::audio::{Codec, SAMPLES, Track};
use plugged_in_media::linux::opus::Encoder;
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[cfg(target_arch = "aarch64")]
const O_NOFOLLOW: i32 = 0o100_000;
#[cfg(not(target_arch = "aarch64"))]
const O_NOFOLLOW: i32 = 0o400_000;

/// Explicit local consent token in `trusted-sound` authorising the host to follow
/// PipeWire's active default `Audio/Sink` across output switches.
pub const FOLLOW_DEFAULT_TOKEN: &str = "follow-default";

/// Locally authorised PipeWire output target for system-sound monitoring.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SinkTarget {
    /// Monitor one specific PipeWire `Audio/Sink` node name.
    Pinned(String),
    /// Follow PipeWire's `default.audio.sink` metadata, validating every resolved
    /// sink via `pw-dump -N` (`Audio/Sink`, non-zero serial, non-internal feed sink)
    /// and hot-reattaching `pw-record` on default output switches without resetting
    /// the stream timeline.
    FollowDefault,
}

/// Outcome of inspecting PipeWire's `default` metadata for the active output sink.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DefaultSinkLookup {
    /// A valid, non-internal `Audio/Sink` node name is configured as default.
    Sink(String),
    /// A default sink entry was present but rejected (invalid syntax or internal feed sink).
    Rejected,
    /// PipeWire's `default` metadata exists and explicitly has no default audio sink set.
    Unset,
    /// `pw-dump` failed, timed out, returned invalid JSON, or lacked the `default` metadata object.
    Unknown,
}

const DEFAULT_SINK_POLL_INTERVAL: Duration = Duration::from_millis(500);
const FOLLOW_DEFAULT_REATTACH_GRACE: Duration = Duration::from_secs(3);
const MONITOR_STABILITY_WINDOW: Duration = Duration::from_millis(250);
const SUBPROCESS_TIMEOUT: Duration = Duration::from_millis(1_500);
const VIRTUAL_SINK_PREFIX: &str = "PluggedInHeadphones-";
const VIRTUAL_SINK_DESCRIPTION: &str = "Plugged-In Virtual Headphones";
static VIRTUAL_SINK_NONCE: AtomicU64 = AtomicU64::new(1);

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

/// Refuse internal `PluggedInMic` virtual-microphone feed sinks so system-sound
/// capture can never loop back uplink microphone audio.
pub fn is_internal_feed_sink(sink: &str) -> bool {
    sink == "PluggedInMic" || sink.starts_with("PluggedInMic-")
}

/// Validate a PipeWire `Audio/Sink` node name for monitoring.
pub fn valid_sink_name(sink: &str) -> bool {
    valid_name(sink) && !is_internal_feed_sink(sink)
}

/// Use the exact PipeWire output node name selected locally for this session.
/// Failure leaves the existing video session untouched.
pub fn start(source: AudioSource, track: Track, sink: String) -> Result<LinuxAudio, String> {
    start_target(source, track, SinkTarget::Pinned(sink))
}

/// Start monitoring either a pinned PipeWire `Audio/Sink` or the active default
/// output (`SinkTarget::FollowDefault`). Failure leaves video untouched.
pub fn start_target(
    source: AudioSource,
    track: Track,
    target: SinkTarget,
) -> Result<LinuxAudio, String> {
    if let SinkTarget::Pinned(ref sink) = target
        && !valid_sink_name(sink)
    {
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
                && let Err(error) = record_target(&sender, track, &target, &ready)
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
    if !valid_sink_name(sink) {
        return None;
    }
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

fn extract_metadata_sink_name(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::Object(map) => Some(map.get("name")?.as_str()?.to_owned()),
        serde_json::Value::String(raw) => {
            let parsed: serde_json::Value = serde_json::from_str(raw).ok()?;
            Some(parsed.get("name")?.as_str()?.to_owned())
        }
        _ => None,
    }
}

/// Inspect PipeWire's `default` metadata object (`pw-dump default`) for `subject == 0`
/// `default.audio.sink` (falling back to `default.configured.audio.sink` only when
/// `default.audio.sink` is absent). Distinguishes `Unset` vs `Rejected` vs `Unknown`.
pub fn parse_default_sink_lookup(bytes: &[u8]) -> DefaultSinkLookup {
    let Ok(objects) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return DefaultSinkLookup::Unknown;
    };
    let Some(arr) = objects.as_array() else {
        return DefaultSinkLookup::Unknown;
    };
    let mut saw_default_metadata = false;
    let mut configured: Option<DefaultSinkLookup> = None;
    for obj in arr {
        if obj["type"] != "PipeWire:Interface:Metadata"
            || obj["props"]["metadata.name"] != "default"
        {
            continue;
        }
        saw_default_metadata = true;
        let Some(entries) = obj["metadata"].as_array() else {
            continue;
        };
        for entry in entries {
            if entry["subject"].as_u64() != Some(0) {
                continue;
            }
            let key = entry["key"].as_str().unwrap_or("");
            if key == "default.audio.sink" {
                return match extract_metadata_sink_name(&entry["value"]) {
                    Some(name) if valid_sink_name(&name) => DefaultSinkLookup::Sink(name),
                    _ => DefaultSinkLookup::Rejected,
                };
            }
            if key == "default.configured.audio.sink" && configured.is_none() {
                configured = Some(match extract_metadata_sink_name(&entry["value"]) {
                    Some(name) if valid_sink_name(&name) => DefaultSinkLookup::Sink(name),
                    _ => DefaultSinkLookup::Rejected,
                });
            }
        }
    }
    if let Some(result) = configured {
        return result;
    }
    if saw_default_metadata {
        DefaultSinkLookup::Unset
    } else {
        DefaultSinkLookup::Unknown
    }
}

/// Parse PipeWire's `default` metadata object (`pw-dump default`) for the active
/// `default.audio.sink`, returning `Some(name)` only for a validated non-internal sink.
pub fn parse_default_sink_from_metadata(bytes: &[u8]) -> Option<String> {
    match parse_default_sink_lookup(bytes) {
        DefaultSinkLookup::Sink(name) => Some(name),
        DefaultSinkLookup::Rejected | DefaultSinkLookup::Unset | DefaultSinkLookup::Unknown => None,
    }
}

fn run_pw_dump_bounded(
    args: &[&str],
    should_continue: impl Fn() -> bool,
) -> Result<Option<Vec<u8>>, String> {
    let mut dump = Process::open(Command::new("/usr/bin/pw-dump").args(args))
        .map_err(|e| format!("pw-dump: {e}"))?;
    let deadline = Instant::now() + SUBPROCESS_TIMEOUT;
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    while should_continue() {
        if Instant::now() >= deadline || bytes.len() > 1_048_576 {
            return Err("output lookup exceeded limit".into());
        }
        match dump.read(&mut buf)? {
            Some(0) => return Ok(Some(bytes)),
            Some(n) => bytes.extend_from_slice(&buf[..n]),
            None => (),
        }
    }
    Ok(None)
}

fn resolve_with(sink: &str, should_continue: impl Fn() -> bool) -> Result<Option<u64>, String> {
    let Some(bytes) = run_pw_dump_bounded(&["-N", sink], should_continue)? else {
        return Ok(None);
    };
    output_serial(&bytes, sink)
        .map(Some)
        .ok_or_else(|| "selected output not found".into())
}

fn resolve(source: &AudioSource, sink: &str) -> Result<Option<u64>, String> {
    resolve_with(sink, || source.requested())
}

fn resolve_default_sink_with(
    should_continue: impl Fn() -> bool + Copy,
) -> Result<Option<(String, u64)>, String> {
    let Some(meta_bytes) = run_pw_dump_bounded(&["default"], should_continue)? else {
        return Ok(None);
    };
    let Some(sink_name) = parse_default_sink_from_metadata(&meta_bytes) else {
        return Err("default output not found in PipeWire metadata".into());
    };
    let Some(serial) = resolve_with(&sink_name, should_continue)? else {
        return Ok(None);
    };
    Ok(Some((sink_name, serial)))
}

fn resolve_default_sink(source: &AudioSource) -> Result<Option<(String, u64)>, String> {
    resolve_default_sink_with(|| source.requested())
}

/// Off-loop watcher that polls PipeWire's `default.audio.sink` metadata on a
/// background thread so the hot capture/silence loop never blocks on `pw-dump`.
struct DefaultSinkWatcher {
    stop: Arc<AtomicBool>,
    nudge: Arc<(Mutex<u64>, Condvar)>,
    latest_gen: Arc<AtomicU64>,
    latest: Arc<Mutex<Option<(String, u64)>>>,
    worker: Option<JoinHandle<()>>,
}

impl DefaultSinkWatcher {
    fn spawn(initial: (String, u64), source: Arc<AudioSource>) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let nudge = Arc::new((Mutex::new(0u64), Condvar::new()));
        let latest_gen = Arc::new(AtomicU64::new(1));
        let latest = Arc::new(Mutex::new(Some(initial)));

        let stop_bg = Arc::clone(&stop);
        let nudge_bg = Arc::clone(&nudge);
        let gen_bg = Arc::clone(&latest_gen);
        let latest_bg = Arc::clone(&latest);

        let worker = thread::Builder::new()
            .name("plugged-in-default-sink-watch".into())
            .spawn(move || {
                let mut seen_nudge = 0u64;
                while !stop_bg.load(Ordering::Acquire) && source.requested() {
                    let (lock, cv) = &*nudge_bg;
                    let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                    let (guard, _) = cv
                        .wait_timeout_while(guard, DEFAULT_SINK_POLL_INTERVAL, |n| {
                            *n == seen_nudge && !stop_bg.load(Ordering::Acquire)
                        })
                        .unwrap_or_else(|e| e.into_inner());
                    seen_nudge = *guard;
                    drop(guard);

                    if stop_bg.load(Ordering::Acquire) || !source.requested() {
                        break;
                    }
                    let should_run = || !stop_bg.load(Ordering::Acquire) && source.requested();
                    if let Ok(Some(resolved)) = resolve_default_sink_with(should_run) {
                        let mut cur = latest_bg.lock().unwrap_or_else(|e| e.into_inner());
                        if cur.as_ref() != Some(&resolved) {
                            *cur = Some(resolved);
                            gen_bg.fetch_add(1, Ordering::Release);
                        }
                    }
                }
            })
            .ok();

        Self {
            stop,
            nudge,
            latest_gen,
            latest,
            worker,
        }
    }

    fn nudge(&self) {
        let (lock, cv) = &*self.nudge;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        *guard = guard.wrapping_add(1);
        cv.notify_one();
    }

    fn generation(&self) -> u64 {
        self.latest_gen.load(Ordering::Acquire)
    }

    fn latest(&self) -> Option<(String, u64)> {
        self.latest
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl Drop for DefaultSinkWatcher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.nudge();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn spawn_monitor(serial: u64) -> Result<Process, String> {
    // pw-record normally buffers 4096 bytes on stdout (21.33 ms). stdbuf
    // execs pw-record in place and makes each graph callback visible at once.
    // Pin the verified output by serial and forbid policy fallback or moves.
    Process::open(Command::new("/usr/bin/stdbuf").args([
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
    .map_err(|e| format!("pw-record: {e}"))
}

#[allow(clippy::too_many_arguments)]
fn emit_silence_until(
    source: &AudioSource,
    track: Track,
    started: &AtomicBool,
    encoder: &mut Option<Encoder>,
    assembler: &mut BlockAssembler,
    silence_pcm: &[i16; SAMPLES],
    packet: &mut [u8; SAMPLES * 2],
    prev_opus: &mut Option<(u64, Instant, Vec<u8>)>,
    now: Instant,
) -> Result<(), String> {
    let silence_le_bytes = [0u8; SAMPLES * 2];
    let pcm_track = Track {
        generation: track.generation,
        codec: Codec::PcmS16Le,
    };
    let prev_gaps = assembler.read_gaps;
    let prev_realigns = assembler.drift_realigns;
    for index in assembler.poll_silence(now) {
        if !source.requested() {
            break;
        }
        let captured = Instant::now();
        let use_pcm = track.codec == Codec::PcmS16Le || source.prefer_pcm_s16le();
        if use_pcm {
            *prev_opus = None;
            let framed = pcm_track
                .packet(index, &silence_le_bytes)
                .ok_or("invalid PCM block")?;
            if source.submit(framed, captured) {
                started.store(true, Ordering::Release);
                source.record_silence_block();
            }
        } else if let Some(enc) = encoder.as_mut() {
            let count = enc.encode(silence_pcm, packet)?;
            let framed = pack_audio_packet(
                track,
                index,
                captured,
                &packet[..count],
                prev_opus,
                source.redundancy_enabled(),
            )
            .ok_or("invalid Opus block")?;
            if submit_packed(source, framed, captured) {
                started.store(true, Ordering::Release);
                source.record_silence_block();
            }
        }
    }
    for _ in prev_gaps..assembler.read_gaps {
        source.record_read_gap();
    }
    for _ in prev_realigns..assembler.drift_realigns {
        source.record_drift_realign();
    }
    Ok(())
}

fn record_target(
    source: &Arc<AudioSource>,
    track: Track,
    target: &SinkTarget,
    started: &AtomicBool,
) -> Result<(), String> {
    let (mut active_sink, mut active_serial) = match target {
        SinkTarget::Pinned(sink) => {
            let Some(serial) = resolve(source, sink)? else {
                return Ok(());
            };
            (sink.clone(), serial)
        }
        SinkTarget::FollowDefault => {
            let Some((sink, serial)) = resolve_default_sink(source)? else {
                return Ok(());
            };
            (sink, serial)
        }
    };
    let mut encoder = if track.codec == Codec::Opus {
        Some(Encoder::stereo()?)
    } else {
        None
    };
    let pcm_track = Track {
        generation: track.generation,
        codec: Codec::PcmS16Le,
    };
    let mut pcm_le_bytes = [0u8; SAMPLES * 2];
    if !source.requested() {
        return Ok(());
    }
    let watcher = if matches!(target, SinkTarget::FollowDefault) {
        Some(DefaultSinkWatcher::spawn(
            (active_sink.clone(), active_serial),
            Arc::clone(source),
        ))
    } else {
        None
    };
    let mut last_watcher_gen = watcher.as_ref().map_or(0, DefaultSinkWatcher::generation);
    let mut monitor = Some(spawn_monitor(active_serial)?);
    let mut monitor_opened_at = Instant::now();
    let mut assembler = BlockAssembler::new(Instant::now());
    let mut pcm = [0; SAMPLES];
    let silence_pcm = [0i16; SAMPLES];
    let mut packet = [0; SAMPLES * 2];
    let mut read_buf = [0u8; SAMPLES * 2];
    let mut prev_opus: Option<(u64, Instant, Vec<u8>)> = None;
    let mut last_exit_check = Instant::now();
    let mut reattach_deadline: Option<Instant> = None;

    while source.requested() {
        if let Some(ref w) = watcher {
            let now = Instant::now();
            if monitor.is_none() {
                emit_silence_until(
                    source,
                    track,
                    started,
                    &mut encoder,
                    &mut assembler,
                    &silence_pcm,
                    &mut packet,
                    &mut prev_opus,
                    now,
                )?;
                if !source.requested() {
                    break;
                }
                let next_gen = w.generation();
                let candidate = w.latest();
                if let Some((next_sink, next_serial)) = candidate
                    && (next_gen != last_watcher_gen || next_serial != active_serial)
                    && let Ok(next_monitor) = spawn_monitor(next_serial)
                {
                    last_watcher_gen = next_gen;
                    active_sink = next_sink;
                    active_serial = next_serial;
                    assembler.discard_partial();
                    monitor = Some(next_monitor);
                    monitor_opened_at = Instant::now();
                    last_exit_check = monitor_opened_at;
                    continue;
                }
                if reattach_deadline.is_some_and(|d| Instant::now() >= d) {
                    return Err("default output monitor unavailable after sink switch".into());
                }
                w.nudge();
                if source.requested() {
                    thread::sleep(Duration::from_millis(25));
                }
                continue;
            }
            let cur_gen = w.generation();
            if cur_gen != last_watcher_gen {
                last_watcher_gen = cur_gen;
                if let Some((next_sink, next_serial)) = w.latest()
                    && (next_sink != active_sink || next_serial != active_serial)
                {
                    // Hot-reattach pw-record to the newly validated default sink while
                    // preserving one monotonic BlockAssembler and Opus timeline, discarding
                    // any trailing partial PCM from the old sink.
                    monitor = None;
                    assembler.discard_partial();
                    match spawn_monitor(next_serial) {
                        Ok(next_monitor) => {
                            active_sink = next_sink;
                            active_serial = next_serial;
                            monitor = Some(next_monitor);
                            monitor_opened_at = Instant::now();
                            last_exit_check = monitor_opened_at;
                        }
                        Err(_) => {
                            reattach_deadline.get_or_insert_with(|| {
                                Instant::now() + FOLLOW_DEFAULT_REATTACH_GRACE
                            });
                        }
                    }
                    continue;
                }
            }
        }

        let Some(active_monitor) = monitor.as_mut() else {
            continue;
        };

        let Some(n) = active_monitor.read(&mut read_buf)? else {
            // Game silence / PipeWire sink suspend stops stdout writes while
            // pw-record remains healthy. Only fail if the child actually exited;
            // while alive and silent, emit timed 5 ms Opus silence blocks and
            // preserve monotonic sequence progress so the viewer's source-progress
            // clock and 1 s lease never expire across repeated silence transitions.
            let now = Instant::now();
            if now.saturating_duration_since(last_exit_check) >= Duration::from_millis(100) {
                last_exit_check = now;
                if let Some(status) = active_monitor.try_exited()? {
                    if let Some(ref w) = watcher {
                        monitor = None;
                        assembler.discard_partial();
                        reattach_deadline.get_or_insert(now + FOLLOW_DEFAULT_REATTACH_GRACE);
                        w.nudge();
                        continue;
                    }
                    return Err(format!("output monitor exited: {status}"));
                }
                if reattach_deadline.is_some()
                    && now.saturating_duration_since(monitor_opened_at) >= MONITOR_STABILITY_WINDOW
                {
                    reattach_deadline = None;
                }
            }
            emit_silence_until(
                source,
                track,
                started,
                &mut encoder,
                &mut assembler,
                &silence_pcm,
                &mut packet,
                &mut prev_opus,
                now,
            )?;
            continue;
        };
        if n == 0 {
            if let Some(ref w) = watcher {
                monitor = None;
                assembler.discard_partial();
                reattach_deadline
                    .get_or_insert_with(|| Instant::now() + FOLLOW_DEFAULT_REATTACH_GRACE);
                w.nudge();
                continue;
            }
            return Err("output monitor closed".into());
        }
        reattach_deadline = None;
        let now = Instant::now();
        let prev_gaps = assembler.read_gaps;
        let prev_realigns = assembler.drift_realigns;
        for (index, first, block) in assembler.push(&read_buf[..n], now) {
            let use_pcm = track.codec == Codec::PcmS16Le || source.prefer_pcm_s16le();
            if use_pcm {
                prev_opus = None;
                for (dst, src) in pcm_le_bytes
                    .as_chunks_mut::<2>()
                    .0
                    .iter_mut()
                    .zip(block.as_chunks::<2>().0)
                {
                    *dst = i16::from_ne_bytes(*src).to_le_bytes();
                }
                let framed = pcm_track
                    .packet(index, &pcm_le_bytes)
                    .ok_or("invalid PCM block")?;
                if source.submit(framed, first) {
                    started.store(true, Ordering::Release);
                }
            } else if let Some(enc) = encoder.as_mut() {
                for (sample, bytes) in pcm.iter_mut().zip(block.as_chunks::<2>().0) {
                    *sample = i16::from_ne_bytes(*bytes);
                }
                let count = enc.encode(&pcm, &mut packet)?;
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

/// Conditional restore decision for an ephemeral virtual headphone sink.
///
/// Only restores `previous_default` if PipeWire's current default sink is still
/// `our_sink` or explicitly `Unset` (because `our_sink` vanished on crash).
/// Never restores on `Unknown` (transient `pw-dump` error), `Rejected`, or when
/// the user manually switched to another sink mid-session.
pub fn select_restore_target<'a>(
    current_default: &DefaultSinkLookup,
    our_sink: &str,
    previous_default: Option<&'a str>,
) -> Option<&'a str> {
    let prev = previous_default.filter(|s| valid_sink_name(s) && *s != our_sink)?;
    match current_default {
        DefaultSinkLookup::Sink(cur) if cur == our_sink => Some(prev),
        DefaultSinkLookup::Unset => Some(prev),
        DefaultSinkLookup::Sink(_) | DefaultSinkLookup::Rejected | DefaultSinkLookup::Unknown => {
            None
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct VirtualSinkStateRecord {
    pid: u32,
    our_sink: String,
    previous_default: Option<String>,
}

impl VirtualSinkStateRecord {
    fn encode(&self) -> String {
        let prev = self.previous_default.as_deref().unwrap_or("-");
        format!("V1 {} {} {}\n", self.pid, self.our_sink, prev)
    }

    fn decode(raw: &str) -> Option<Self> {
        let line = raw.strip_suffix('\n')?;
        let mut parts = line.split(' ');
        if parts.next()? != "V1" {
            return None;
        }
        let pid: u32 = parts.next()?.parse().ok()?;
        if pid == 0 {
            return None;
        }
        let our_sink = parts.next()?;
        if !our_sink.starts_with(VIRTUAL_SINK_PREFIX) || !valid_sink_name(our_sink) {
            return None;
        }
        let prev_raw = parts.next()?;
        if parts.next().is_some() {
            return None;
        }
        let previous_default = if prev_raw == "-" {
            None
        } else if valid_sink_name(prev_raw) {
            Some(prev_raw.to_owned())
        } else {
            return None;
        };
        Some(Self {
            pid,
            our_sink: our_sink.to_owned(),
            previous_default,
        })
    }
}

fn current_uid() -> Option<u32> {
    fs::metadata("/proc/self").ok().map(|m| m.uid())
}

fn verify_private_dir(dir: &Path, uid: u32) -> bool {
    dir.is_absolute()
        && dir.symlink_metadata().is_ok_and(|meta| {
            !meta.file_type().is_symlink()
                && meta.is_dir()
                && meta.uid() == uid
                && meta.mode() & 0o077 == 0
        })
}

fn process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    let Some((_, rest)) = stat.rsplit_once(") ") else {
        return false;
    };
    let state = rest.as_bytes().first().copied().unwrap_or(b'X');
    !matches!(state, b'Z' | b'X' | b'x')
}

fn read_default_sink_bounded() -> DefaultSinkLookup {
    match run_pw_dump_bounded(&["default"], || true) {
        Ok(Some(bytes)) => parse_default_sink_lookup(&bytes),
        _ => DefaultSinkLookup::Unknown,
    }
}

fn set_default_sink_bounded(sink: &str) -> bool {
    if !valid_sink_name(sink) {
        return false;
    }
    let Ok(mut proc_handle) =
        Process::open(Command::new("/usr/bin/pactl").args(["set-default-sink", sink]))
    else {
        return false;
    };
    let deadline = Instant::now() + SUBPROCESS_TIMEOUT;
    let mut buf = [0u8; 256];
    while Instant::now() < deadline {
        match proc_handle.try_exited() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => {
                let _ = proc_handle.read(&mut buf);
            }
            Err(_) => return false,
        }
    }
    false
}

fn ensure_private_state_dir(runtime_dir: &Path) -> io::Result<PathBuf> {
    let uid = current_uid()
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "cannot read uid"))?;
    if !verify_private_dir(runtime_dir, uid) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "runtime directory is not private and owned by current uid",
        ));
    }
    let dir = runtime_dir.join("plugged-in");
    match dir.symlink_metadata() {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new().mode(0o700).create(&dir)?;
        }
        Err(e) => return Err(e),
    }
    if !verify_private_dir(&dir, uid) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "runtime state directory failed ownership/permission verification",
        ));
    }
    Ok(dir)
}

/// Clean up stale virtual-sink state files left by dead processes (`SIGKILL`)
/// and return the previous default sink to restore if any dead sink is still
/// set as PipeWire's default (or explicitly `Unset`).
pub fn reconcile_stale_virtual_sink_states_with<F>(
    runtime_dir: &Path,
    current_default: &DefaultSinkLookup,
    is_alive: F,
) -> Option<String>
where
    F: Fn(u32) -> bool,
{
    let uid = current_uid()?;
    if !verify_private_dir(runtime_dir, uid) {
        return None;
    }
    let state_dir = runtime_dir.join("plugged-in");
    if !verify_private_dir(&state_dir, uid) {
        return None;
    }
    let entries = fs::read_dir(&state_dir).ok()?;
    let mut restore_candidate: Option<String> = None;
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !fname.starts_with("virtual-sink-") || !fname.ends_with(".state") {
            continue;
        }
        let Ok(file_meta) = path.symlink_metadata() else {
            continue;
        };
        if !file_meta.is_file()
            || file_meta.file_type().is_symlink()
            || file_meta.uid() != uid
            || file_meta.mode() & 0o7777 != 0o600
            || file_meta.nlink() != 1
            || file_meta.len() > 1024
        {
            continue;
        }
        let Ok(file) = fs::OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW)
            .open(&path)
        else {
            continue;
        };
        let Ok(opened) = file.metadata() else {
            continue;
        };
        if opened.dev() != file_meta.dev()
            || opened.ino() != file_meta.ino()
            || opened.uid() != uid
            || opened.mode() & 0o7777 != 0o600
            || opened.nlink() != 1
        {
            continue;
        }
        let mut contents = String::new();
        if Read::read_to_string(&mut Read::take(&file, 1025), &mut contents).is_err()
            || contents.len() > 1024
        {
            continue;
        }
        let Some(record) = VirtualSinkStateRecord::decode(&contents) else {
            let _ = fs::remove_file(&path);
            continue;
        };
        if is_alive(record.pid) {
            continue;
        }
        if restore_candidate.is_none()
            && let Some(target) = select_restore_target(
                current_default,
                &record.our_sink,
                record.previous_default.as_deref(),
            )
        {
            restore_candidate = Some(target.to_owned());
        }
        let _ = fs::remove_file(&path);
    }
    restore_candidate
}

/// Reconcile dead virtual-sink state files under `runtime_dir` and restore the
/// previous PipeWire default sink if needed.
pub fn reconcile_stale_virtual_sink_states(runtime_dir: &Path) {
    let current = read_default_sink_bounded();
    if let Some(target) =
        reconcile_stale_virtual_sink_states_with(runtime_dir, &current, process_alive)
    {
        let _ = set_default_sink_bounded(&target);
    }
}

/// Session-scoped zero-root PipeWire virtual headphone sink for silent-host sharing.
///
/// Spawns `pw-loopback` on a dedicated owner OS thread so `PR_SET_PDEATHSIG = SIGKILL`
/// stays bound to a long-lived thread (never a transient Tokio worker or `spawn_blocking`
/// pool thread), writes a `0600` recovery record under `$XDG_RUNTIME_DIR`, and
/// conditionally restores the previous default sink on drop ONLY when the user has
/// not manually switched to another output in the meantime.
pub struct EphemeralVirtualSink {
    node_name: String,
    activated: Arc<AtomicBool>,
    stop: Arc<(Mutex<bool>, Condvar)>,
    worker: Option<JoinHandle<()>>,
}

impl EphemeralVirtualSink {
    /// Spawn a new session-scoped virtual headphone sink on a dedicated OS owner thread.
    pub fn spawn(runtime_dir: &Path) -> Result<Self, String> {
        let state_dir = ensure_private_state_dir(runtime_dir).map_err(|e| e.to_string())?;
        let pid = std::process::id();
        let nonce = VIRTUAL_SINK_NONCE.fetch_add(1, Ordering::Relaxed);
        let node_name = format!("{VIRTUAL_SINK_PREFIX}{pid}-{nonce}");
        let state_path = state_dir.join(format!("virtual-sink-{pid}-{nonce}.state"));

        let previous_default = match read_default_sink_bounded() {
            DefaultSinkLookup::Sink(s) => Some(s),
            _ => None,
        };
        let record = VirtualSinkStateRecord {
            pid,
            our_sink: node_name.clone(),
            previous_default: previous_default.clone(),
        };
        {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(O_NOFOLLOW)
                .mode(0o600)
                .open(&state_path)
                .map_err(|e| format!("virtual sink state file: {e}"))?;
            if let Err(e) = file.write_all(record.encode().as_bytes()) {
                let _ = fs::remove_file(&state_path);
                return Err(format!("virtual sink state write: {e}"));
            }
        }

        let activated = Arc::new(AtomicBool::new(false));
        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        let (init_tx, init_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);

        let node_bg = node_name.clone();
        let prev_bg = previous_default;
        let state_bg = state_path.clone();
        let activated_bg = Arc::clone(&activated);
        let stop_bg = Arc::clone(&stop);

        let worker = thread::Builder::new()
            .name("plugged-in-virtual-sink".into())
            .spawn(move || {
                let mut cmd = Command::new("/usr/bin/pw-loopback");
                plugged_in_platform::linux::kill_on_parent_exit(&mut cmd);
                let capture_props = format!(
                    "media.class=Audio/Sink node.name={node_bg} node.description=\"{VIRTUAL_SINK_DESCRIPTION}\" audio.position=[FL FR]"
                );
                let playback_props =
                    format!("node.name={node_bg}-null node.passive=true stream.dont-remix=true");
                let mut child = match cmd
                    .args([
                        "--name",
                        &node_bg,
                        "--channels",
                        "2",
                        "--capture-props",
                        &capture_props,
                        "--playback-props",
                        &playback_props,
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                {
                    Ok(child) => child,
                    Err(e) => {
                        let _ = fs::remove_file(&state_bg);
                        let _ = init_tx.send(Err(format!("pw-loopback: {e}")));
                        return;
                    }
                };
                let _ = init_tx.send(Ok(()));

                let (lock, cv) = &*stop_bg;
                let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                let _guard = cv
                    .wait_while(guard, |stopped| !*stopped)
                    .unwrap_or_else(|e| e.into_inner());

                if activated_bg.load(Ordering::Acquire) {
                    let current = read_default_sink_bounded();
                    if let Some(target) =
                        select_restore_target(&current, &node_bg, prev_bg.as_deref())
                    {
                        let _ = set_default_sink_bounded(target);
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_file(&state_bg);
            })
            .map_err(|e| {
                let _ = fs::remove_file(&state_path);
                e.to_string()
            })?;

        match init_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                node_name,
                activated,
                stop,
                worker: Some(worker),
            }),
            Ok(Err(e)) => {
                let _ = worker.join();
                Err(e)
            }
            Err(_) => {
                let _ = worker.join();
                let _ = fs::remove_file(&state_path);
                Err("virtual sink worker terminated unexpectedly".into())
            }
        }
    }

    /// PipeWire `node.name` of this session-scoped virtual sink.
    pub fn node_name(&self) -> &str {
        &self.node_name
    }

    /// Wait briefly for PipeWire to register the virtual sink and set it as default.
    pub fn activate_as_default(&mut self) -> Result<(), String> {
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if let Ok(Some(bytes)) = run_pw_dump_bounded(&["-N", &self.node_name], || true)
                && output_serial(&bytes, &self.node_name).is_some()
            {
                if set_default_sink_bounded(&self.node_name) {
                    self.activated.store(true, Ordering::Release);
                    return Ok(());
                }
                return Err("failed to select virtual headphone sink as default".into());
            }
            thread::sleep(Duration::from_millis(25));
        }
        Err("virtual headphone sink did not appear in PipeWire".into())
    }
}

impl Drop for EphemeralVirtualSink {
    fn drop(&mut self) {
        let (lock, cv) = &*self.stop;
        *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
        cv.notify_all();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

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
    fn internal_mic_feed_sinks_are_rejected() {
        for bad in ["PluggedInMic", "PluggedInMic-1234-1"] {
            assert!(is_internal_feed_sink(bad));
            assert!(!valid_sink_name(bad));
            let node = serde_json::json!([{
                "type": "PipeWire:Interface:Node",
                "info": { "props": {"media.class": "Audio/Sink", "node.name": bad, "object.serial": 42} }
            }]);
            assert_eq!(output_serial(node.to_string().as_bytes(), bad), None);
        }
        assert!(valid_sink_name(
            "alsa_output.pci-0000_c4_00.6.analog-stereo"
        ));
        assert!(valid_sink_name("io-fabric-headphones"));
    }

    #[test]
    fn parse_default_sink_lookup_handles_object_string_subject_and_rejections() {
        let live = serde_json::json!([
            {
                "type": "PipeWire:Interface:Metadata",
                "props": { "metadata.name": "default" },
                "metadata": [
                    { "subject": 99, "key": "default.audio.sink", "value": { "name": "wrong-subject" } },
                    { "subject": 0, "key": "default.configured.audio.sink", "value": { "name": "alsa_output.configured" } },
                    { "subject": 0, "key": "default.audio.sink", "value": { "name": "io-fabric-headphones" } }
                ]
            }
        ]);
        assert_eq!(
            parse_default_sink_lookup(live.to_string().as_bytes()),
            DefaultSinkLookup::Sink("io-fabric-headphones".to_owned())
        );

        // Falls back to default.configured.audio.sink only when default.audio.sink is absent.
        let fallback = serde_json::json!([
            {
                "type": "PipeWire:Interface:Metadata",
                "props": { "metadata.name": "default" },
                "metadata": [
                    { "subject": 0, "key": "default.configured.audio.sink", "value": "{\"name\":\"alsa_output.fallback\"}" }
                ]
            }
        ]);
        assert_eq!(
            parse_default_sink_lookup(fallback.to_string().as_bytes()),
            DefaultSinkLookup::Sink("alsa_output.fallback".to_owned())
        );

        // When default.audio.sink is present and rejected, do NOT fall back to configured.
        let rejected_overrides_configured = serde_json::json!([
            {
                "type": "PipeWire:Interface:Metadata",
                "props": { "metadata.name": "default" },
                "metadata": [
                    { "subject": 0, "key": "default.configured.audio.sink", "value": { "name": "alsa_output.configured" } },
                    { "subject": 0, "key": "default.audio.sink", "value": { "name": "PluggedInMic-99-1" } }
                ]
            }
        ]);
        assert_eq!(
            parse_default_sink_lookup(rejected_overrides_configured.to_string().as_bytes()),
            DefaultSinkLookup::Rejected
        );

        // Empty default metadata -> Unset; missing default metadata -> Unknown.
        let unset = serde_json::json!([
            { "type": "PipeWire:Interface:Metadata", "props": { "metadata.name": "default" }, "metadata": [] }
        ]);
        assert_eq!(
            parse_default_sink_lookup(unset.to_string().as_bytes()),
            DefaultSinkLookup::Unset
        );
        assert_eq!(parse_default_sink_lookup(b"[]"), DefaultSinkLookup::Unknown);

        // Rejects @DEFAULT_SINK@, option-like names, and PluggedInMic feed sinks.
        for bad in [
            "@DEFAULT_SINK@",
            "-evil",
            "PluggedInMic",
            "PluggedInMic-99-1",
        ] {
            let meta = serde_json::json!([
                {
                    "type": "PipeWire:Interface:Metadata",
                    "props": { "metadata.name": "default" },
                    "metadata": [
                        { "subject": 0, "key": "default.audio.sink", "value": { "name": bad } }
                    ]
                }
            ]);
            assert_eq!(
                parse_default_sink_lookup(meta.to_string().as_bytes()),
                DefaultSinkLookup::Rejected,
                "must reject {bad}"
            );
        }
    }

    #[test]
    fn virtual_sink_conditional_restore_never_clobbers_manual_user_switch_or_lookup_failure() {
        let ours = "PluggedInHeadphones-42-1";
        let prev = "alsa_output.pci-0000_c4_00.6.analog-stereo";
        assert_eq!(
            select_restore_target(&DefaultSinkLookup::Sink(ours.to_owned()), ours, Some(prev)),
            Some(prev)
        );
        assert_eq!(
            select_restore_target(&DefaultSinkLookup::Unset, ours, Some(prev)),
            Some(prev)
        );
        assert_eq!(
            select_restore_target(&DefaultSinkLookup::Unknown, ours, Some(prev)),
            None
        );
        assert_eq!(
            select_restore_target(&DefaultSinkLookup::Rejected, ours, Some(prev)),
            None
        );
        assert_eq!(
            select_restore_target(
                &DefaultSinkLookup::Sink("bluez_output.WH1000XM4".to_owned()),
                ours,
                Some(prev)
            ),
            None
        );
        assert_eq!(
            select_restore_target(&DefaultSinkLookup::Sink(ours.to_owned()), ours, Some(ours)),
            None
        );
        assert_eq!(
            select_restore_target(
                &DefaultSinkLookup::Sink(ours.to_owned()),
                ours,
                Some("@DEFAULT_SINK@")
            ),
            None
        );
        assert_eq!(
            select_restore_target(
                &DefaultSinkLookup::Sink(ours.to_owned()),
                ours,
                Some("PluggedInMic-1-1")
            ),
            None
        );
    }

    #[test]
    fn virtual_sink_state_record_decode_rejects_malformed_or_truncated_lines() {
        let ok = VirtualSinkStateRecord {
            pid: 42,
            our_sink: "PluggedInHeadphones-42-1".to_owned(),
            previous_default: None,
        };
        assert_eq!(VirtualSinkStateRecord::decode(&ok.encode()), Some(ok));
        for bad in [
            "V1 0 PluggedInHeadphones-0-1 -\n",
            "V1 42 PluggedInHeadphones-42-1\n",
            "V1 42 PluggedInHeadphones-42-1 alsa_output.a extra\n",
            "V1 42 PluggedInHeadphones-42-1 @DEFAULT_SINK@\n",
            "V1 42 not-ours -\n",
            "V2 42 PluggedInHeadphones-42-1 -\n",
        ] {
            assert_eq!(
                VirtualSinkStateRecord::decode(bad),
                None,
                "must reject {bad:?}"
            );
        }
    }

    #[test]
    fn stale_virtual_sink_state_reconciliation_cleans_dead_and_preserves_live() {
        let dir = std::env::temp_dir().join(format!("pi-vsink-reconcile-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let state_dir = ensure_private_state_dir(&dir).unwrap();

        let dead_rec = VirtualSinkStateRecord {
            pid: 999_999,
            our_sink: "PluggedInHeadphones-999999-1".to_owned(),
            previous_default: Some("alsa_output.speakers".to_owned()),
        };
        let dead_path = state_dir.join("virtual-sink-999999-1.state");
        fs::write(&dead_path, dead_rec.encode()).unwrap();
        fs::set_permissions(&dead_path, fs::Permissions::from_mode(0o600)).unwrap();

        let live_rec = VirtualSinkStateRecord {
            pid: 12345,
            our_sink: "PluggedInHeadphones-12345-1".to_owned(),
            previous_default: Some("alsa_output.hdmi".to_owned()),
        };
        let live_path = state_dir.join("virtual-sink-12345-1.state");
        fs::write(&live_path, live_rec.encode()).unwrap();
        fs::set_permissions(&live_path, fs::Permissions::from_mode(0o600)).unwrap();

        let restored = reconcile_stale_virtual_sink_states_with(
            &dir,
            &DefaultSinkLookup::Sink("PluggedInHeadphones-999999-1".to_owned()),
            |pid| pid == 12345,
        );
        assert_eq!(restored.as_deref(), Some("alsa_output.speakers"));
        assert!(!dead_path.exists(), "dead state file must be removed");
        assert!(live_path.exists(), "live state file must remain untouched");

        let _ = fs::remove_dir_all(&dir);
    }
}
