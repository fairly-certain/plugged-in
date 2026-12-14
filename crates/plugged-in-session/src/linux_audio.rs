//! An explicitly granted Linux output monitor. Never use a default capture
//! source. The seat owns this guard and drops it on Stop or disconnect.

use crate::audio::AudioSource;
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
        reader.set_read_timeout(Some(Duration::from_millis(10)))?;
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
    let mut buf = [0; SAMPLES * 2];
    let mut pcm = [0; SAMPLES];
    let mut packet = [0; SAMPLES * 2];
    let mut filled = 0;
    let mut index = 0;
    let mut first = Instant::now();
    let mut progress = first;
    while source.requested() {
        if progress.elapsed() >= Duration::from_secs(3) {
            return Err("output monitor stalled".into());
        }
        let Some(n) = monitor.read(&mut buf[filled..])? else {
            continue;
        };
        if n == 0 {
            return Err("output monitor closed".into());
        }
        if filled == 0 {
            first = Instant::now();
        }
        filled += n;
        if filled != buf.len() {
            continue;
        }
        for (sample, bytes) in pcm.iter_mut().zip(buf.as_chunks::<2>().0) {
            *sample = i16::from_ne_bytes(*bytes);
        }
        let count = encoder.encode(&pcm, &mut packet)?;
        let framed = track
            .packet(index, &packet[..count])
            .ok_or("invalid Opus block")?;
        progress = Instant::now();
        if source.submit(framed, first) {
            started.store(true, Ordering::Release);
        }
        index += 1;
        filled = 0;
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
}
