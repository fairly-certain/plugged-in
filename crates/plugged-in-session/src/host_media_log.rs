//! Persistent, strictly redacted rolling JSONL telemetry logger for live host
//! screen-share and sound-share sessions (`schema_version: 1`).
//!
//! Writes a 1 Hz steady-state heartbeat plus immediate records on any audio drop,
//! silence/gap anomaly, lease change, ABR cliff, or session lifecycle event.
//! Auto-rotates at 5 MiB (`.jsonl.1`, bounded at 10 MiB total on disk).
//! Never logs hostnames, IP addresses, usernames, tokens, or session IDs.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);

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
    pub video_paused: bool,
    pub path_relayed: bool,
    pub frames_sent: u64,
    pub oversized_drops: u64,
    pub rebinds: u64,
    pub path_switches: u64,
    pub control_rx: u64,
}

/// Rolling JSONL writer for host-side screen + sound telemetry.
#[derive(Debug)]
pub struct HostMediaLogger {
    path: Option<PathBuf>,
    last_write: Option<Instant>,
    prev_video: Option<HostVideoSnapshot>,
    prev_audio: Option<HostAudioSnapshot>,
    warned_io_error: bool,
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

    fn with_optional_path(path: Option<PathBuf>) -> Self {
        Self {
            path,
            last_write: None,
            prev_video: None,
            prev_audio: None,
            warned_io_error: false,
        }
    }

    pub fn log_lifecycle(&mut self, event: &'static str, reason: &str, has_audio: bool) {
        if self.path.is_none() {
            return;
        }
        let line = format!(
            "{{\"schema\":1,\"role\":\"host\",\"ts_ms\":{},\"event\":{},\"reason\":{},\"has_audio\":{}}}\n",
            wall_clock_ms(),
            json_str(event),
            json_str(reason),
            has_audio,
        );
        self.write_line(&line);
    }

    /// Emit a tick at 1 Hz steady-state, or immediately when any anomaly / transition occurs.
    pub fn maybe_log(
        &mut self,
        now: Instant,
        video: HostVideoSnapshot,
        audio: Option<HostAudioSnapshot>,
    ) -> bool {
        if self.path.is_none() {
            return false;
        }
        let anomaly = self.is_anomaly(&video, audio);
        let heartbeat_due = self
            .last_write
            .is_none_or(|t| now.saturating_duration_since(t) >= HEARTBEAT_INTERVAL);
        if !anomaly && !heartbeat_due {
            return false;
        }
        let line = self.format_tick_line(anomaly, &video, audio);
        self.write_line(&line);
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
        anomaly: bool,
        v: &HostVideoSnapshot,
        audio: Option<HostAudioSnapshot>,
    ) -> String {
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
        format!(
            "{{\"schema\":1,\"role\":\"host\",\"ts_ms\":{},\"event\":\"host_tick\",\"anomaly\":{},\"video\":{{\"abr_mbps\":{:.2},\"min_rtt_ms\":{},\"ema_rtt_ms\":{:.2},\"jitter_ms\":{:.2},\"queue_ms\":{:.2},\"loss_rate\":{:.4},\"fec_pct\":{},\"stressed\":{},\"jittery\":{},\"kf_pending\":{},\"paused\":{},\"relayed\":{},\"frames\":{},\"d_frames\":{},\"oversized_drops\":{},\"rebinds\":{},\"path_switches\":{},\"ctrl_rx\":{}}},\"audio\":{}}}\n",
            wall_clock_ms(),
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
            v.video_paused,
            v.path_relayed,
            v.frames_sent,
            d_frames,
            v.oversized_drops,
            v.rebinds,
            v.path_switches,
            v.control_rx,
            audio_json,
        )
    }

    fn write_line(&mut self, line: &str) {
        let Some(path) = self.path.as_deref() else {
            return;
        };
        if let Err(err) = append_rotating(path, line.as_bytes(), MAX_LOG_BYTES)
            && !self.warned_io_error
        {
            self.warned_io_error = true;
            eprintln!("[plugged-in] host media telemetry log write failed: {err}");
        }
    }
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

fn append_rotating(path: &Path, bytes: &[u8], max_bytes: u64) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    if let Ok(meta) = fs::metadata(path)
        && meta.len().saturating_add(bytes.len() as u64) > max_bytes
    {
        let mut rotated = path.as_os_str().to_os_string();
        rotated.push(".1");
        let _ = fs::rename(path, PathBuf::from(rotated));
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file: File = opts.open(path)?;
    file.write_all(bytes)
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

        let text = fs::read_to_string(&path).expect("read log");
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid jsonl"))
            .collect();
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[1]["anomaly"], true);
        assert_eq!(lines[1]["audio"]["d_expired"], 3);
        assert_eq!(lines[2]["anomaly"], true);
        assert_eq!(lines[3]["anomaly"], false);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotates_when_exceeding_size_cap() {
        let dir = unique_test_dir("rotate");
        let path = dir.join("rotate.jsonl");
        append_rotating(&path, b"first-entry\n", 16).expect("write 1");
        append_rotating(&path, b"second-entry\n", 16).expect("write 2");
        let rotated = dir.join("rotate.jsonl.1");
        assert_eq!(
            fs::read_to_string(&rotated).expect("rotated"),
            "first-entry\n"
        );
        assert_eq!(
            fs::read_to_string(&path).expect("current"),
            "second-entry\n"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
