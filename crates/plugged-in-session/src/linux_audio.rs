//! An explicitly granted Linux output monitor. Never use a default capture
//! source. The seat owns this guard and drops it on Stop or disconnect.

use crate::audio::AudioSource;
use crate::audio::capture::{BlockAssembler, pack_audio_packet, submit_packed};
use plugged_in_media::audio::{Codec, SAMPLES, Track};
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
}
