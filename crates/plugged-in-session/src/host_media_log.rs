//! Persistent, strictly redacted rolling JSONL telemetry logger for live host
//! screen-share and sound-share sessions (`schema_version: 1`).
//!
//! Writes a 1 Hz steady-state heartbeat plus immediate records on any audio drop,
//! silence/gap anomaly, lease change, ABR cliff, or session lifecycle event.
//! Auto-rotates at 5 MiB (`.jsonl.1`, bounded at 10 MiB total on disk).
//! Never logs hostnames, IP addresses, usernames, tokens, or session IDs.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
#[cfg(test)]
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);
const LOG_CHANNEL_CAPACITY: usize = 256;

/// Redacted point-in-time host audio counters (`linux_audio` + `AudioGrant`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HostAudioSnapshot {
    pub sent: u64,
    pub bytes: u64,
    pub expired: u64,
    pub overflow: u64,
    pub rejected: u64,
    pub silence_blocks: u64,
    pub read_gaps: u64,
    pub drift_realigns: u64,
    pub lease_active: bool,
    pub revoked: bool,
    pub failed: bool,
}

/// Redacted point-in-time host video / ABR counters.
#[derive(Debug, Clone, Copy, Default)]
pub struct HostVideoSnapshot {
    pub abr_mbps: f64,
    pub min_rtt_ms: f64,
    pub ema_rtt_ms: f64,
    pub ema_jitter_ms: f64,
    pub ema_queue_ms: f64,
    pub ema_loss_rate: f64,
    pub fec_pct: u8,
    pub is_stressed: bool,
    pub is_jittery: bool,
    pub keyframe_pending: bool,
    pub manual_kf_pending: bool,
    pub video_paused: bool,
    pub path_relayed: bool,
    pub frames_sent: u64,
    pub oversized_drops: u64,
    pub rebinds: u64,
    pub path_switches: u64,
    pub control_rx: u64,
    /// Frames given up on part-sent, or held back because they depended on one.
    pub frames_shed: u64,
    pub frames_held: u64,
    pub link: HostLinkSnapshot,
    /// Optional 1 Hz redacted viewer runtime telemetry received over `VO` (`MAGIC_RTEL`).
    pub viewer_rtel: Option<plugged_in_protocol::ViewerRuntimeTelemetry>,
}

/// The media connection as QUIC sees it. Losses here happened on the way to the viewer; a frame
/// shed or held never left.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HostLinkSnapshot {
    pub sent_packets: u64,
    pub lost_packets: u64,
    pub congestion_events: u64,
    pub cwnd: u64,
    pub send_space: usize,
}

impl HostLinkSnapshot {
    pub fn read(session: &impl plugged_in_transport::TransportSession) -> Self {
        let path = session.stats().path;
        Self {
            sent_packets: path.sent_packets,
            lost_packets: path.lost_packets,
            congestion_events: path.congestion_events,
            cwnd: path.cwnd,
            send_space: session.datagram_send_buffer_space(),
        }
    }

    fn json(&self) -> String {
        format!(
            "{{\"sent\":{},\"lost\":{},\"congestion\":{},\"cwnd\":{},\"send_space\":{}}}",
            self.sent_packets,
            self.lost_packets,
            self.congestion_events,
            self.cwnd,
            self.send_space
        )
    }
}

/// One frame that was shed, or took long enough to send that the next ones waited for it.
#[derive(Clone, Copy, Debug)]
pub struct SlowFrame {
    pub outcome: &'static str,
    pub frame_id: u32,
    pub is_keyframe: bool,
    pub bytes: usize,
    pub waited_ms: f64,
    pub took_ms: f64,
    pub before: HostLinkSnapshot,
    pub after: HostLinkSnapshot,
}

#[derive(Debug)]
struct LogWriterHandle {
    tx: Option<SyncSender<String>>,
    #[cfg(test)]
    worker: Option<JoinHandle<()>>,
}

impl Drop for LogWriterHandle {
    fn drop(&mut self) {
        // Never block Tokio workers joining a stalled filesystem thread.
        // Dropping `tx` lets the detached worker drain queued lines and exit.
        drop(self.tx.take());
    }
}

/// Rolling JSONL writer for host-side screen + sound telemetry.
/// Writes happen on a dedicated bounded worker thread so disk stalls never
/// freeze the Tokio media/audio loops.
#[derive(Debug)]
pub struct HostMediaLogger {
    writer: Option<LogWriterHandle>,
    /// Tells several devices viewing at once apart. Counts up from 1 and identifies nobody.
    viewer: u32,
    last_write: Option<Instant>,
    prev_video: Option<HostVideoSnapshot>,
    prev_audio: Option<HostAudioSnapshot>,
}

impl HostMediaLogger {
    /// Resolve the default state file path (`$XDG_STATE_HOME/plugged-in/host-media-telemetry.jsonl`
    /// or `$HOME/.local/state/plugged-in/host-media-telemetry.jsonl`). Disabled during `cfg(test)`
    /// so unit tests never touch user state.
    #[must_use]
    pub fn default_for_session() -> Self {
        #[cfg(test)]
        {
            Self::disabled()
        }
        #[cfg(not(test))]
        {
            Self::with_optional_path(default_log_path())
        }
    }

    #[must_use]
    pub fn disabled() -> Self {
        Self::with_optional_path(None)
    }

    #[must_use]
    pub fn with_path(path: PathBuf) -> Self {
        Self::with_optional_path(Some(path))
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_path_and_max_bytes(path: PathBuf, max_bytes: u64) -> Self {
        Self::with_optional_path_and_max_bytes(Some(path), max_bytes)
    }

    #[cfg(test)]
    pub(crate) fn flush_and_join(mut self) {
        if let Some(mut handle) = self.writer.take() {
            drop(handle.tx.take());
            if let Some(worker) = handle.worker.take() {
                let _ = worker.join();
            }
        }
    }

    fn with_optional_path(path: Option<PathBuf>) -> Self {
        Self::with_optional_path_and_max_bytes(path, MAX_LOG_BYTES)
    }

    fn with_optional_path_and_max_bytes(path: Option<PathBuf>, max_bytes: u64) -> Self {
        let writer = path.and_then(|p| {
            let (tx, rx) = mpsc::sync_channel::<String>(LOG_CHANNEL_CAPACITY);
            match thread::Builder::new()
                .name("plugged-in-host-media-log".into())
                .spawn(move || run_log_writer(p, rx, max_bytes))
            {
                Ok(worker) => {
                    #[cfg(not(test))]
                    drop(worker);
                    Some(LogWriterHandle {
                        tx: Some(tx),
                        #[cfg(test)]
                        worker: Some(worker),
                    })
                }
                Err(err) => {
                    eprintln!("[plugged-in] host media telemetry logger thread failed: {err}");
                    None
                }
            }
        });
        static NEXT_VIEWER: AtomicU32 = AtomicU32::new(1);
        let viewer = if writer.is_some() {
            NEXT_VIEWER.fetch_add(1, Ordering::Relaxed)
        } else {
            0
        };
        Self {
            writer,
            viewer,
            last_write: None,
            prev_video: None,
            prev_audio: None,
        }
    }

    pub fn log_lifecycle(&mut self, event: &'static str, reason: &str, has_audio: bool) {
        if self.writer.is_none() {
            return;
        }
        let line = format!(
            "{{\"schema\":1,\"role\":\"host\",\"viewer\":{},\"ts_ms\":{},\"event\":{},\"reason\":{},\"has_audio\":{}}}\n",
            self.viewer,
            wall_clock_ms(),
            json_str(event),
            json_str(reason),
            has_audio,
        );
        self.write_line(line);
    }

    pub fn log_slow_frame(&mut self, f: &SlowFrame) {
        if self.writer.is_none() {
            return;
        }
        let line = format!(
            "{{\"schema\":1,\"role\":\"host\",\"viewer\":{},\"ts_ms\":{},\"event\":\"slow_frame\",\"outcome\":{},\"frame\":{},\"keyframe\":{},\"bytes\":{},\"waited_ms\":{:.1},\"took_ms\":{:.1},\"before\":{},\"after\":{}}}\n",
            self.viewer,
            wall_clock_ms(),
            json_str(f.outcome),
            f.frame_id,
            f.is_keyframe,
            f.bytes,
            sanitize_f64(f.waited_ms),
            sanitize_f64(f.took_ms),
            f.before.json(),
            f.after.json(),
        );
        self.write_line(line);
    }

    /// Emit a tick at 1 Hz steady-state, or immediately when any anomaly / transition occurs.
    pub fn maybe_log(
        &mut self,
        now: Instant,
        video: HostVideoSnapshot,
        audio: Option<HostAudioSnapshot>,
    ) -> bool {
        if self.writer.is_none() {
            return false;
        }
        let anomaly = self.is_anomaly(&video, audio);
        let heartbeat_due = self
            .last_write
            .is_none_or(|t| now.saturating_duration_since(t) >= HEARTBEAT_INTERVAL);
        if !anomaly && !heartbeat_due {
            return false;
        }
        let line = self.format_tick_line(now, anomaly, &video, audio);
        self.write_line(line);
        self.last_write = Some(now);
        self.prev_video = Some(video);
        self.prev_audio = audio;
        true
    }

    fn is_anomaly(&self, video: &HostVideoSnapshot, audio: Option<HostAudioSnapshot>) -> bool {
        if let Some(prev) = self.prev_video {
            if video.is_stressed != prev.is_stressed
                || video.path_relayed != prev.path_relayed
                || video.video_paused != prev.video_paused
                || (video.keyframe_pending && !prev.keyframe_pending)
                || video.oversized_drops > prev.oversized_drops
                || video.rebinds > prev.rebinds
                || video.path_switches > prev.path_switches
            {
                return true;
            }
            if prev.abr_mbps >= 2.0 && video.abr_mbps <= prev.abr_mbps * 0.75 {
                return true;
            }
        }
        if let (Some(cur), Some(prev)) = (audio, self.prev_audio)
            && (cur.expired > prev.expired
                || cur.overflow > prev.overflow
                || cur.rejected > prev.rejected
                || cur.read_gaps > prev.read_gaps
                || cur.drift_realigns > prev.drift_realigns
                || cur.lease_active != prev.lease_active
                || cur.revoked != prev.revoked
                || cur.failed != prev.failed)
        {
            return true;
        }
        false
    }

    fn format_tick_line(
        &self,
        now: Instant,
        anomaly: bool,
        v: &HostVideoSnapshot,
        audio: Option<HostAudioSnapshot>,
    ) -> String {
        let dt_ms = self.last_write.map_or(0, |t| {
            now.saturating_duration_since(t)
                .as_millis()
                .min(u128::from(u64::MAX)) as u64
        });
        let d_frames = self
            .prev_video
            .map_or(0, |p| v.frames_sent.saturating_sub(p.frames_sent));
        let min_rtt = if v.min_rtt_ms.is_finite() {
            format!("{:.2}", v.min_rtt_ms)
        } else {
            "null".to_owned()
        };
        let audio_json = match audio {
            Some(a) => {
                let p = self.prev_audio.unwrap_or_default();
                format!(
                    "{{\"sent\":{},\"d_sent\":{},\"bytes\":{},\"expired\":{},\"d_expired\":{},\"overflow\":{},\"d_overflow\":{},\"rejected\":{},\"d_rejected\":{},\"silence\":{},\"d_silence\":{},\"read_gaps\":{},\"d_read_gaps\":{},\"drift_realigns\":{},\"d_drift_realigns\":{},\"lease\":{},\"revoked\":{},\"failed\":{}}}",
                    a.sent,
                    a.sent.saturating_sub(p.sent),
                    a.bytes,
                    a.expired,
                    a.expired.saturating_sub(p.expired),
                    a.overflow,
                    a.overflow.saturating_sub(p.overflow),
                    a.rejected,
                    a.rejected.saturating_sub(p.rejected),
                    a.silence_blocks,
                    a.silence_blocks.saturating_sub(p.silence_blocks),
                    a.read_gaps,
                    a.read_gaps.saturating_sub(p.read_gaps),
                    a.drift_realigns,
                    a.drift_realigns.saturating_sub(p.drift_realigns),
                    a.lease_active,
                    a.revoked,
                    a.failed,
                )
            }
            None => "null".to_owned(),
        };
        let viewer_rtel_json = match v.viewer_rtel {
            Some(r) => format!(
                "{{\"gen\":{},\"dec_p50_ms\":{:.2},\"dec_p95_ms\":{:.2},\"present_p50_ms\":{:.2},\"present_p95_ms\":{:.2},\"gpu_p50_ms\":{:.2},\"overwritten\":{},\"w\":{},\"h\":{},\"fps\":{:.1},\"zero_copy\":{},\"nv12\":{}}}",
                r.stream_gen,
                f64::from(r.decode_p50_us) / 1000.0,
                f64::from(r.decode_p95_us) / 1000.0,
                f64::from(r.present_to_vsync_p50_us) / 1000.0,
                f64::from(r.present_to_vsync_p95_us) / 1000.0,
                f64::from(r.gpu_p50_us) / 1000.0,
                r.overwritten_frames,
                r.width,
                r.height,
                f64::from(r.fps_x10) / 10.0,
                r.zero_copy,
                r.nv12_renderer,
            ),
            None => "null".to_owned(),
        };
        format!(
            "{{\"schema\":1,\"role\":\"host\",\"viewer\":{},\"ts_ms\":{},\"dt_ms\":{},\"event\":\"host_tick\",\"anomaly\":{},\"video\":{{\"abr_mbps\":{:.2},\"min_rtt_ms\":{},\"ema_rtt_ms\":{:.2},\"jitter_ms\":{:.2},\"queue_ms\":{:.2},\"loss_rate\":{:.4},\"fec_pct\":{},\"stressed\":{},\"jittery\":{},\"kf_pending\":{},\"manual_kf_pending\":{},\"paused\":{},\"relayed\":{},\"frames\":{},\"d_frames\":{},\"oversized_drops\":{},\"rebinds\":{},\"path_switches\":{},\"ctrl_rx\":{},\"shed\":{},\"held\":{},\"link\":{}}},\"audio\":{},\"viewer_rtel\":{}}}\n",
            self.viewer,
            wall_clock_ms(),
            dt_ms,
            anomaly,
            sanitize_f64(v.abr_mbps),
            min_rtt,
            sanitize_f64(v.ema_rtt_ms),
            sanitize_f64(v.ema_jitter_ms),
            sanitize_f64(v.ema_queue_ms),
            sanitize_f64(v.ema_loss_rate),
            v.fec_pct,
            v.is_stressed,
            v.is_jittery,
            v.keyframe_pending,
            v.manual_kf_pending,
            v.video_paused,
            v.path_relayed,
            v.frames_sent,
            d_frames,
            v.oversized_drops,
            v.rebinds,
            v.path_switches,
            v.control_rx,
            v.frames_shed,
            v.frames_held,
            v.link.json(),
            audio_json,
            viewer_rtel_json,
        )
    }

    fn write_line(&mut self, line: String) {
        if let Some(tx) = self.writer.as_ref().and_then(|w| w.tx.as_ref()) {
            // Never block the Tokio worker if disk I/O falls behind.
            let _ = tx.try_send(line);
        }
    }
}

fn path_lock(path: &Path) -> Arc<Mutex<()>> {
    static LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();
    let map = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let key = match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => fs::canonicalize(parent)
            .map(|p| p.join(name))
            .unwrap_or_else(|_| path.to_path_buf()),
        _ => path.to_path_buf(),
    };
    let mut guard = map
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    Arc::clone(guard.entry(key).or_insert_with(|| Arc::new(Mutex::new(()))))
}

fn run_log_writer(path: PathBuf, rx: mpsc::Receiver<String>, max_bytes: u64) {
    let mut warned = false;
    while let Ok(line) = rx.recv() {
        if let Err(err) = append_locked(&path, line.as_bytes(), max_bytes)
            && !warned
        {
            warned = true;
            eprintln!("[plugged-in] host media telemetry log write failed: {err}");
        }
    }
}

fn append_locked(path: &Path, bytes: &[u8], max_bytes: u64) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }
    }
    let lock = path_lock(path);
    let _guard = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut truncate_existing = false;
    if let Ok(meta) = fs::metadata(path)
        && meta.len().saturating_add(bytes.len() as u64) > max_bytes
    {
        let mut rotated = path.as_os_str().to_os_string();
        rotated.push(".1");
        if let Err(err) = fs::rename(path, PathBuf::from(rotated)) {
            eprintln!("[plugged-in] host media telemetry log rotate rename failed: {err}");
            // Truncate rather than allowing unbounded growth when rename fails.
            truncate_existing = true;
        }
    }
    let mut opts = OpenOptions::new();
    opts.create(true).write(true);
    if truncate_existing {
        opts.truncate(true);
    } else {
        opts.append(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file: File = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(bytes)
}

fn sanitize_f64(v: f64) -> f64 {
    if v.is_finite() { v } else { 0.0 }
}

fn wall_clock_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis().min(u128::from(u64::MAX)) as u64)
}

fn json_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned())
}

#[cfg(not(test))]
fn default_log_path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_STATE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".local").join("state"))
        })?;
    Some(base.join("plugged-in").join("host-media-telemetry.jsonl"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn unique_test_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "plugged-in-host-media-log-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create test dir");
        dir
    }

    #[test]
    fn throttles_steady_state_to_1hz_and_flushes_immediately_on_audio_or_abr_anomaly() {
        let dir = unique_test_dir("throttle");
        let path = dir.join("host-media-telemetry.jsonl");
        let mut log = HostMediaLogger::with_path(path.clone());
        let t0 = Instant::now();
        let v = HostVideoSnapshot {
            abr_mbps: 20.0,
            min_rtt_ms: 2.5,
            ema_rtt_ms: 3.0,
            frames_sent: 60,
            ..HostVideoSnapshot::default()
        };
        let a = HostAudioSnapshot {
            sent: 200,
            lease_active: true,
            ..HostAudioSnapshot::default()
        };

        assert!(log.maybe_log(t0, v, Some(a)));
        // Steady state at +200 ms is throttled.
        assert!(!log.maybe_log(t0 + Duration::from_millis(200), v, Some(a)));
        // Audio expired anomaly at +250 ms flushes immediately.
        let mut a_drop = a;
        a_drop.expired = 3;
        assert!(log.maybe_log(t0 + Duration::from_millis(250), v, Some(a_drop)));
        // ABR >=25% cliff at +350 ms flushes immediately.
        let mut v_cliff = v;
        v_cliff.abr_mbps = 10.0;
        assert!(log.maybe_log(t0 + Duration::from_millis(350), v_cliff, Some(a_drop)));
        // Next steady-state heartbeat at +1400 ms logs cleanly.
        assert!(log.maybe_log(t0 + Duration::from_millis(1400), v_cliff, Some(a_drop)));
        log.flush_and_join();

        let text = fs::read_to_string(&path).expect("read log");
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid jsonl"))
            .collect();
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0]["dt_ms"], 0);
        assert_eq!(lines[1]["dt_ms"], 250);
        assert_eq!(lines[1]["anomaly"], true);
        assert_eq!(lines[1]["audio"]["d_expired"], 3);
        assert_eq!(lines[2]["anomaly"], true);
        assert_eq!(lines[3]["anomaly"], false);
        assert_eq!(lines[3]["video"]["manual_kf_pending"], false);
        assert!(lines[3]["viewer_rtel"].is_null());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn logs_viewer_rtel_snapshot_when_present() {
        let dir = unique_test_dir("viewer-rtel");
        let path = dir.join("host-media-telemetry.jsonl");
        let mut log = HostMediaLogger::with_path(path.clone());
        let v = HostVideoSnapshot {
            abr_mbps: 24.0,
            min_rtt_ms: 1.4,
            ema_rtt_ms: 1.8,
            frames_sent: 120,
            viewer_rtel: Some(plugged_in_protocol::ViewerRuntimeTelemetry {
                stream_gen: 2,
                decode_p50_us: 2_310,
                decode_p95_us: 3_840,
                present_to_vsync_p50_us: 8_420,
                present_to_vsync_p95_us: 14_900,
                gpu_p50_us: 450,
                overwritten_frames: 1,
                width: 2160,
                height: 1620,
                fps_x10: 600,
                zero_copy: true,
                nv12_renderer: true,
            }),
            ..HostVideoSnapshot::default()
        };
        assert!(log.maybe_log(Instant::now(), v, None));
        log.flush_and_join();

        let text = fs::read_to_string(&path).expect("read log");
        let line: serde_json::Value =
            serde_json::from_str(text.lines().next().expect("line")).expect("valid json");
        assert_eq!(line["viewer_rtel"]["gen"], 2);
        assert_eq!(line["viewer_rtel"]["dec_p50_ms"], 2.31);
        assert_eq!(line["viewer_rtel"]["present_p50_ms"], 8.42);
        assert_eq!(line["viewer_rtel"]["overwritten"], 1);
        assert_eq!(line["viewer_rtel"]["w"], 2160);
        assert_eq!(line["viewer_rtel"]["h"], 1620);
        assert_eq!(line["viewer_rtel"]["fps"], 60.0);
        assert_eq!(line["viewer_rtel"]["zero_copy"], true);
        assert_eq!(line["viewer_rtel"]["nv12"], true);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotates_when_exceeding_size_cap_and_tightens_permissions() {
        let dir = unique_test_dir("rotate");
        let path = dir.join("rotate.jsonl");
        let rotated = dir.join("rotate.jsonl.1");
        // Seed a pre-existing file with overly permissive mode to verify tightening.
        fs::write(&path, "").expect("seed");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).expect("chmod dir");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod file");
        }

        let probe_line = "{\"schema\":1,\"role\":\"host\",\"viewer\":0,\"ts_ms\":0,\"event\":\"one\",\"reason\":\"r\",\"has_audio\":false}\n";
        let max_bytes = probe_line.len() as u64 + 16;

        let mut log = HostMediaLogger::with_path_and_max_bytes(path.clone(), max_bytes);
        log.log_lifecycle("one", "r", false);
        log.log_lifecycle("two", "r", false);
        log.flush_and_join();

        let rot_text = fs::read_to_string(&rotated).expect("rotated");
        let cur_text = fs::read_to_string(&path).expect("current");
        assert!(rot_text.contains("\"event\":\"one\""));
        assert!(cur_text.contains("\"event\":\"two\""));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(&rotated).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rename_failure_truncates_instead_of_growing_unboundedly() {
        let dir = unique_test_dir("rename-fail");
        let path = dir.join("rotate.jsonl");
        let rotated_dir = dir.join("rotate.jsonl.1");
        fs::create_dir_all(rotated_dir.join("blocker")).expect("create blocker dir");

        let probe_line = "{\"schema\":1,\"role\":\"host\",\"viewer\":0,\"ts_ms\":0,\"event\":\"one\",\"reason\":\"r\",\"has_audio\":false}\n";
        let max_bytes = probe_line.len() as u64 + 16;

        let mut log = HostMediaLogger::with_path_and_max_bytes(path.clone(), max_bytes);
        log.log_lifecycle("one", "r", false);
        log.log_lifecycle("two", "r", false);
        log.flush_and_join();

        let cur_text = fs::read_to_string(&path).expect("current");
        assert!(!cur_text.contains("\"event\":\"one\""));
        assert!(cur_text.contains("\"event\":\"two\""));
        assert!(cur_text.len() as u64 <= max_bytes);

        let _ = fs::remove_dir_all(&dir);
    }
}
