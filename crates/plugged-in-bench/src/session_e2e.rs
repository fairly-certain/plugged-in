//! Thin headless `plugged-in-session` E2E driver (`plugged-in-bench session-e2e`).
//!
//! Drives production [`ScreenShareHandle`] across `--role host|viewer|loopback`, feeds
//! deterministic §5 workloads from [`crate::oracles::generate_workload_steps`], reports
//! asynchronous `frame_presented` timestamps, dumps flight-recorder JSONL, and runs
//! [`crate::analyze::analyze_traces`] to emit human-readable + JSON scorecards.
//!
//! Strictly zero `wgpu` / `png` dependencies so `plugged-in-bench --no-default-features`
//! cross-compiles cleanly to `aarch64-linux-android` (Stage M0/M1 headless CLI).

use std::fs;
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use plugged_in_media::{NullDecoderFactory, VideoFrame, now_monotonic_us};
use plugged_in_protocol::{InputEvent, InputKind};
use plugged_in_session::{
    CursorUpdate, FramePresentation, HostSourceMode, ScreenShareHandle, ScreenShareHost,
    SessionCommand, SessionConfig, SessionStats, StaticPeerDirectory,
};

use crate::analyze::{self, Scorecard};
use crate::oracles::{self, WorkloadStep};

const USAGE: &str = "\
Usage: plugged-in-bench session-e2e --role <host|viewer|loopback>
  [--listen <ip:port>] [--dial <ip:port>] [--viewer-dials-host]
  [--source <display|virtual|synthetic>] [--workload <id>] [--duration-s <N>]
  [--trace-out <path>] [--flight-out <path>] [--scorecard-out <path>] [--null-decoder]";

const DEFAULT_LISTEN_ADDR: &str = "0.0.0.0:24940";
const DEFAULT_WORKLOAD: &str = "motion_60";
const DEFAULT_DURATION_S: u64 = 5;

/// Execution role for `plugged-in-bench session-e2e`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRoleMode {
    Host,
    Viewer,
    Loopback,
}

impl SessionRoleMode {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "host" => Ok(Self::Host),
            "viewer" => Ok(Self::Viewer),
            "loopback" => Ok(Self::Loopback),
            other => Err(format!(
                "invalid --role '{other}' (expected host, viewer, or loopback)"
            )),
        }
    }
}

/// Parsed CLI configuration for `plugged-in-bench session-e2e`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionE2eConfig {
    pub role: SessionRoleMode,
    pub listen: Option<SocketAddr>,
    pub dial: Option<SocketAddr>,
    pub viewer_dials_host: bool,
    pub source: HostSourceMode,
    pub workload: String,
    pub duration_s: u64,
    pub trace_out: Option<PathBuf>,
    pub flight_out: Option<PathBuf>,
    pub scorecard_out: Option<PathBuf>,
    pub null_decoder: bool,
}

impl SessionE2eConfig {
    /// Parse `plugged-in-bench session-e2e` flags (slice starting after `"session-e2e"`).
    pub fn parse(args: &[String]) -> Result<Self, String> {
        let mut role: Option<SessionRoleMode> = None;
        let mut listen: Option<SocketAddr> = None;
        let mut dial: Option<SocketAddr> = None;
        let mut viewer_dials_host = false;
        let mut source = HostSourceMode::Synthetic;
        let mut workload = String::from(DEFAULT_WORKLOAD);
        let mut duration_s = DEFAULT_DURATION_S;
        let mut trace_out: Option<PathBuf> = None;
        let mut flight_out: Option<PathBuf> = None;
        let mut scorecard_out: Option<PathBuf> = None;
        let mut null_decoder = false;

        let mut i = 0usize;
        while i < args.len() {
            match args[i].as_str() {
                "--role" => {
                    i += 1;
                    let val = args
                        .get(i)
                        .ok_or_else(|| "--role requires host|viewer|loopback".to_owned())?;
                    role = Some(SessionRoleMode::parse(val)?);
                }
                "--listen" => {
                    i += 1;
                    let val = args
                        .get(i)
                        .ok_or_else(|| "--listen requires <ip:port>".to_owned())?;
                    let addr: SocketAddr = val
                        .parse()
                        .map_err(|_| format!("invalid --listen address '{val}'"))?;
                    listen = Some(addr);
                }
                "--dial" => {
                    i += 1;
                    let val = args
                        .get(i)
                        .ok_or_else(|| "--dial requires <ip:port>".to_owned())?;
                    let addr: SocketAddr = val
                        .parse()
                        .map_err(|_| format!("invalid --dial address '{val}'"))?;
                    dial = Some(addr);
                }
                "--viewer-dials-host" => {
                    viewer_dials_host = true;
                }
                "--source" => {
                    i += 1;
                    let val = args
                        .get(i)
                        .ok_or_else(|| "--source requires display|virtual|synthetic".to_owned())?;
                    source = match val.as_str() {
                        "display" => HostSourceMode::Display,
                        "virtual" => HostSourceMode::Virtual,
                        "synthetic" => HostSourceMode::Synthetic,
                        other => {
                            return Err(format!(
                                "invalid --source '{other}' (expected display, virtual, or synthetic)"
                            ));
                        }
                    };
                }
                "--workload" => {
                    i += 1;
                    let val = args
                        .get(i)
                        .ok_or_else(|| "--workload requires a workload ID".to_owned())?;
                    if oracles::lookup_workload(val).is_none() {
                        let available: Vec<&str> =
                            oracles::list_workloads().iter().map(|w| w.id).collect();
                        return Err(format!(
                            "unknown --workload '{val}' (available: {})",
                            available.join(", ")
                        ));
                    }
                    workload = val.clone();
                }
                "--duration-s" => {
                    i += 1;
                    let val = args
                        .get(i)
                        .ok_or_else(|| "--duration-s requires an integer >= 1".to_owned())?;
                    let parsed: u64 = val
                        .parse()
                        .map_err(|_| format!("invalid --duration-s '{val}'"))?;
                    if parsed == 0 {
                        return Err("--duration-s must be >= 1".to_owned());
                    }
                    duration_s = parsed;
                }
                "--trace-out" => {
                    i += 1;
                    let val = args
                        .get(i)
                        .ok_or_else(|| "--trace-out requires a file path".to_owned())?;
                    trace_out = Some(PathBuf::from(val));
                }
                "--flight-out" => {
                    i += 1;
                    let val = args
                        .get(i)
                        .ok_or_else(|| "--flight-out requires a file path".to_owned())?;
                    flight_out = Some(PathBuf::from(val));
                }
                "--scorecard-out" => {
                    i += 1;
                    let val = args
                        .get(i)
                        .ok_or_else(|| "--scorecard-out requires a file path".to_owned())?;
                    scorecard_out = Some(PathBuf::from(val));
                }
                "--null-decoder" => {
                    null_decoder = true;
                }
                other => {
                    return Err(format!("unknown flag '{other}'\n{USAGE}"));
                }
            }
            i += 1;
        }

        let role = role.ok_or_else(|| format!("missing required --role\n{USAGE}"))?;

        match role {
            SessionRoleMode::Host => {
                if viewer_dials_host {
                    if listen.is_none() {
                        return Err(format!(
                            "--role host --viewer-dials-host requires --listen <ip:port>\n{USAGE}"
                        ));
                    }
                } else if dial.is_none() {
                    return Err(format!(
                        "--role host requires --dial <ip:port> (or --viewer-dials-host --listen <ip:port>)\n{USAGE}"
                    ));
                }
            }
            SessionRoleMode::Viewer => {
                if viewer_dials_host && dial.is_none() {
                    return Err(format!(
                        "--role viewer --viewer-dials-host requires --dial <ip:port>\n{USAGE}"
                    ));
                }
            }
            SessionRoleMode::Loopback => {}
        }

        Ok(Self {
            role,
            listen,
            dial,
            viewer_dials_host,
            source,
            workload,
            duration_s,
            trace_out,
            flight_out,
            scorecard_out,
            null_decoder,
        })
    }

    #[must_use]
    fn use_null_decoder(&self) -> bool {
        self.null_decoder || cfg!(target_os = "android")
    }
}

struct HeadlessSessionSink {
    handle: OnceLock<ScreenShareHandle>,
    connected: AtomicBool,
    host_streaming: AtomicBool,
    frames_received: AtomicU64,
    frames_presented: AtomicU64,
    drops: AtomicU64,
    injected_inputs: AtomicU64,
    last_echoed_input_seq: AtomicU64,
    cursor_updates: AtomicU64,
    last_fps_bits: AtomicU64,
    last_mbps_bits: AtomicU64,
    last_rtt_bits: AtomicU64,
    last_abr_kbps: AtomicU64,
    last_notice: Mutex<Option<String>>,
    last_host_status: Mutex<Option<String>>,
}

impl HeadlessSessionSink {
    fn new() -> Self {
        Self {
            handle: OnceLock::new(),
            connected: AtomicBool::new(false),
            host_streaming: AtomicBool::new(false),
            frames_received: AtomicU64::new(0),
            frames_presented: AtomicU64::new(0),
            drops: AtomicU64::new(0),
            injected_inputs: AtomicU64::new(0),
            last_echoed_input_seq: AtomicU64::new(0),
            cursor_updates: AtomicU64::new(0),
            last_fps_bits: AtomicU64::new(0.0f64.to_bits()),
            last_mbps_bits: AtomicU64::new(0.0f64.to_bits()),
            last_rtt_bits: AtomicU64::new(0.0f64.to_bits()),
            last_abr_kbps: AtomicU64::new(0),
            last_notice: Mutex::new(None),
            last_host_status: Mutex::new(None),
        }
    }

    fn bind_handle(&self, handle: ScreenShareHandle) {
        let _ = self.handle.set(handle);
    }
}

impl ScreenShareHost for HeadlessSessionSink {
    fn on_video_frame(&self, frame: &VideoFrame, is_warmup: bool) -> FramePresentation {
        if !is_warmup {
            self.frames_received.fetch_add(1, Ordering::Relaxed);
            if let Some(h) = self.handle.get() {
                h.frame_presented(frame.frame_id, now_monotonic_us());
            }
        }
        FramePresentation {
            presented: true,
            zero_copy: frame.is_gpu_backed(),
            used_nv12_renderer: false,
            gpu_ms: 0.0,
        }
    }

    fn on_surface_rendered(
        &self,
        frame_id: u32,
        _width: u32,
        _height: u32,
        _decode_done_us: u64,
    ) {
        self.frames_received.fetch_add(1, Ordering::Relaxed);
        if let Some(h) = self.handle.get() {
            h.frame_presented(frame_id, now_monotonic_us());
        }
    }

    fn presented_frame_count(&self) -> Option<u64> {
        Some(self.frames_presented.load(Ordering::Relaxed))
    }

    fn on_frame_presented(&self, _frame_id: u32, _present_ts_us: u64) {
        self.frames_presented.fetch_add(1, Ordering::Relaxed);
    }

    fn on_peer_connected(&self, _peer_addr: SocketAddr) {
        self.connected.store(true, Ordering::SeqCst);
    }

    fn on_stats(&self, stats: SessionStats) {
        self.last_fps_bits
            .store(stats.fps.to_bits(), Ordering::Relaxed);
        self.last_mbps_bits
            .store(stats.bitrate_mbps.to_bits(), Ordering::Relaxed);
    }

    fn on_cursor(&self, _cursor: CursorUpdate) {
        self.cursor_updates.fetch_add(1, Ordering::Relaxed);
    }

    fn on_rtt_ms(&self, rtt_ms: f64) {
        self.last_rtt_bits.store(rtt_ms.to_bits(), Ordering::Relaxed);
    }

    fn on_host_state(
        &self,
        streaming: bool,
        _target: Option<SocketAddr>,
        _source: HostSourceMode,
        status: String,
    ) {
        self.host_streaming.store(streaming, Ordering::SeqCst);
        if let Ok(mut g) = self.last_host_status.lock() {
            *g = Some(status);
        }
    }

    fn on_host_abr(&self, abr_target_kbps: u32, _fec_group_size: usize) {
        self.last_abr_kbps
            .store(u64::from(abr_target_kbps), Ordering::Relaxed);
    }

    fn on_host_injected_count(&self, count: u64) {
        self.injected_inputs.store(count, Ordering::Relaxed);
    }

    fn on_frame_meta(
        &self,
        _frame_id: u32,
        _capture_seq: u64,
        _source_pts_us: u64,
        last_injected_input_seq: u64,
    ) {
        if last_injected_input_seq > 0 {
            self.last_echoed_input_seq
                .fetch_max(last_injected_input_seq, Ordering::Relaxed);
        }
    }

    fn on_drop_event(
        &self,
        _stage: &'static str,
        _capture_seq: u64,
        _frame_id: Option<u32>,
        _detail: &str,
    ) {
        self.drops.fetch_add(1, Ordering::Relaxed);
    }

    fn on_notice(&self, message: String) {
        if let Ok(mut g) = self.last_notice.lock() {
            *g = Some(message);
        }
    }
}

fn alloc_loopback_port_pair() -> Result<SocketAddr, String> {
    for _ in 0..32 {
        let probe = UdpSocket::bind("127.0.0.1:0")
            .map_err(|e| format!("failed to allocate loopback UDP port: {e}"))?;
        let base_port = probe
            .local_addr()
            .map_err(|e| format!("failed to query loopback port: {e}"))?
            .port();
        if base_port >= u16::MAX - 2 {
            continue;
        }
        let next_addr: SocketAddr = format!("127.0.0.1:{}", base_port + 1)
            .parse()
            .map_err(|e| format!("invalid next addr: {e}"))?;
        if let Ok(next_probe) = UdpSocket::bind(next_addr) {
            drop(next_probe);
            drop(probe);
            return format!("127.0.0.1:{base_port}")
                .parse()
                .map_err(|e| format!("invalid loopback addr: {e}"));
        }
    }
    Err("could not allocate adjacent free loopback UDP port pair".to_owned())
}

fn unique_temp_trace_path(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let pid = std::process::id();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "plugged-in-session-e2e-{label}-{pid}-{nanos}-{seq}.jsonl"
    ))
}

fn ensure_parent_dir(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory '{}': {e}", parent.display()))?;
    }
    Ok(())
}

fn merge_jsonl_files(paths: &[&Path], out_path: &Path) -> Result<(), String> {
    ensure_parent_dir(out_path)?;
    let mut combined = String::new();
    for p in paths {
        if p.exists() {
            let content = fs::read_to_string(p)
                .map_err(|e| format!("failed to read '{}': {e}", p.display()))?;
            combined.push_str(&content);
            if !combined.is_empty() && !combined.ends_with('\n') {
                combined.push('\n');
            }
        }
    }
    fs::write(out_path, combined)
        .map_err(|e| format!("failed to write '{}': {e}", out_path.display()))
}

struct TimedInputStep {
    ts_ms: u32,
    step: WorkloadStep,
}

fn drive_workload_inputs(
    handle: &ScreenShareHandle,
    workload: &str,
    duration_s: u64,
) -> Result<u64, String> {
    let dur_u32 = duration_s.min(u64::from(u32::MAX)) as u32;
    let steps = oracles::generate_workload_steps(workload, dur_u32)?;
    let mut timed: Vec<TimedInputStep> = steps
        .into_iter()
        .filter_map(|step| {
            let ts_ms = match step {
                WorkloadStep::MouseAbs { ts_ms, .. }
                | WorkloadStep::MouseButton { ts_ms, .. }
                | WorkloadStep::Key { ts_ms, .. }
                | WorkloadStep::ScrollContinuous { ts_ms, .. }
                | WorkloadStep::ReleaseAll { ts_ms } => Some(ts_ms),
                WorkloadStep::Idle { .. }
                | WorkloadStep::MotionBurst { .. }
                | WorkloadStep::NetworkAction { .. } => None,
            }?;
            Some(TimedInputStep { ts_ms, step })
        })
        .collect();
    timed.sort_by_key(|t| t.ts_ms);

    let total_dur = Duration::from_secs(duration_s);
    let start = Instant::now();
    let mut seq: u64 = 0;
    let mut sent_any_key_or_btn = false;

    for item in timed {
        let target = Duration::from_millis(u64::from(item.ts_ms)).min(total_dur);
        if let Some(wait) = target.checked_sub(start.elapsed()) {
            std::thread::sleep(wait);
        }
        let ts_us = now_monotonic_us();
        match item.step {
            WorkloadStep::MouseAbs { x_norm, y_norm, .. } => {
                seq = seq.wrapping_add(1);
                let qx = (x_norm.clamp(0.0, 1.0) * 65_535.0).round() as i32;
                let qy = (y_norm.clamp(0.0, 1.0) * 65_535.0).round() as i32;
                handle.send(SessionCommand::ForwardInput(InputEvent::new(
                    seq,
                    ts_us,
                    InputKind::MouseAbs,
                    0,
                    qx,
                    qy,
                )));
            }
            WorkloadStep::MouseButton {
                button, pressed, ..
            } => {
                seq = seq.wrapping_add(1);
                sent_any_key_or_btn = true;
                handle.send(SessionCommand::ForwardInput(InputEvent::new(
                    seq,
                    ts_us,
                    InputKind::MouseButton,
                    u16::from(button),
                    i32::from(pressed),
                    0,
                )));
            }
            WorkloadStep::Key {
                hid_usage, pressed, ..
            } => {
                seq = seq.wrapping_add(1);
                sent_any_key_or_btn = true;
                let kind = if pressed {
                    InputKind::KeyDown
                } else {
                    InputKind::KeyUp
                };
                handle.send(SessionCommand::ForwardInput(InputEvent::new(
                    seq, ts_us, kind, hid_usage, 0, 0,
                )));
            }
            WorkloadStep::ScrollContinuous { dx, dy, .. } => {
                seq = seq.wrapping_add(1);
                handle.send(SessionCommand::ForwardInput(InputEvent::new(
                    seq,
                    ts_us,
                    InputKind::ScrollContinuous,
                    0,
                    i32::from(dx),
                    i32::from(dy),
                )));
            }
            WorkloadStep::ReleaseAll { .. } => {
                handle.release_all_now();
            }
            WorkloadStep::Idle { .. }
            | WorkloadStep::MotionBurst { .. }
            | WorkloadStep::NetworkAction { .. } => {}
        }
    }

    if let Some(rem) = total_dur.checked_sub(start.elapsed()) {
        std::thread::sleep(rem);
    }
    if sent_any_key_or_btn {
        handle.release_all_now();
    }
    Ok(seq)
}

/// Summary returned by [`run_loopback`] (useful for CLI printing and integration tests).
#[derive(Debug, Clone)]
pub struct LoopbackRunOutcome {
    pub scorecard: Scorecard,
    pub inputs_sent: u64,
    pub frames_received: u64,
    pub frames_presented: u64,
    pub host_injected_inputs: u64,
}

/// Execute a full local host + viewer loopback session over real `ScreenShareHandle`.
pub fn run_loopback(cfg: &SessionE2eConfig) -> Result<LoopbackRunOutcome, String> {
    let session_addr = match cfg.listen {
        Some(addr) => addr,
        None => alloc_loopback_port_pair()?,
    };
    let host_dummy_listen = alloc_loopback_port_pair()?;
    let viewer_dummy_listen = if cfg.viewer_dials_host {
        alloc_loopback_port_pair()?
    } else {
        session_addr
    };

    let host_trace_tmp = unique_temp_trace_path("host");
    let viewer_trace_tmp = unique_temp_trace_path("viewer");
    let host_flight_tmp = cfg
        .flight_out
        .as_ref()
        .map(|_| unique_temp_trace_path("flight-host"));
    let viewer_flight_tmp = cfg
        .flight_out
        .as_ref()
        .map(|_| unique_temp_trace_path("flight-viewer"));

    let peer_dir = Arc::new(StaticPeerDirectory::default());

    let mut viewer_cfg = SessionConfig::new(viewer_dummy_listen)
        .with_peer_directory(peer_dir.clone())
        .with_trace_out(&viewer_trace_tmp);
    viewer_cfg.use_noop_injector = true;
    if cfg.viewer_dials_host {
        viewer_cfg = viewer_cfg.with_viewer_dial_target(session_addr);
    }
    if cfg.use_null_decoder() {
        viewer_cfg = viewer_cfg.with_decoder_factory(Arc::new(NullDecoderFactory));
    }

    let mut host_cfg = SessionConfig::new(host_dummy_listen)
        .with_peer_directory(peer_dir)
        .with_trace_out(&host_trace_tmp);
    host_cfg.initial_host_source = cfg.source;
    host_cfg.use_noop_injector = true;
    if cfg.viewer_dials_host {
        host_cfg = host_cfg.with_host_listen_addr(session_addr);
    } else {
        host_cfg.initial_host_target = Some(session_addr);
    }

    let viewer_sink = Arc::new(HeadlessSessionSink::new());
    let host_sink = Arc::new(HeadlessSessionSink::new());

    let (host_handle, viewer_handle) = if cfg.viewer_dials_host {
        let hh = ScreenShareHandle::spawn(
            host_cfg,
            Arc::clone(&host_sink) as Arc<dyn ScreenShareHost>,
        );
        host_sink.bind_handle(hh.clone());
        std::thread::sleep(Duration::from_millis(120));
        let vh = ScreenShareHandle::spawn(
            viewer_cfg,
            Arc::clone(&viewer_sink) as Arc<dyn ScreenShareHost>,
        );
        viewer_sink.bind_handle(vh.clone());
        (hh, vh)
    } else {
        let vh = ScreenShareHandle::spawn(
            viewer_cfg,
            Arc::clone(&viewer_sink) as Arc<dyn ScreenShareHost>,
        );
        viewer_sink.bind_handle(vh.clone());
        std::thread::sleep(Duration::from_millis(120));
        let hh = ScreenShareHandle::spawn(
            host_cfg,
            Arc::clone(&host_sink) as Arc<dyn ScreenShareHost>,
        );
        host_sink.bind_handle(hh.clone());
        (hh, vh)
    };

    // Wait for QUIC pairing and first active frame so warm-up never steals workload duration.
    let connect_deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < connect_deadline {
        if viewer_sink.connected.load(Ordering::SeqCst)
            && viewer_sink.frames_received.load(Ordering::Relaxed) >= 1
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }

    let inputs_sent = drive_workload_inputs(&viewer_handle, &cfg.workload, cfg.duration_s)?;

    // Allow final input/ReleaseAll to land on host, then stop host FIRST so all in-flight
    // video frames finish arriving, decoding, and calling `frame_presented` on viewer.
    std::thread::sleep(Duration::from_millis(80));
    host_handle.stop_host();
    std::thread::sleep(Duration::from_millis(220));

    if let (Some(hf), Some(vf)) = (&host_flight_tmp, &viewer_flight_tmp) {
        host_handle.dump_flight_recorder(hf, "session_e2e_loopback_host");
        viewer_handle.dump_flight_recorder(vf, "session_e2e_loopback_viewer");
        std::thread::sleep(Duration::from_millis(120));
    }

    viewer_handle.shutdown();
    host_handle.shutdown();
    std::thread::sleep(Duration::from_millis(180));

    let host_events = analyze::load_trace_jsonl(&host_trace_tmp)?;
    let viewer_events = analyze::load_trace_jsonl(&viewer_trace_tmp)?;
    let scorecard = analyze::analyze_traces(&host_events, &viewer_events);

    if let Some(ref trace_out) = cfg.trace_out {
        merge_jsonl_files(&[&host_trace_tmp, &viewer_trace_tmp], trace_out)?;
    }
    if let Some(ref flight_out) = cfg.flight_out
        && let (Some(hf), Some(vf)) = (&host_flight_tmp, &viewer_flight_tmp)
    {
        merge_jsonl_files(&[hf.as_path(), vf.as_path()], flight_out)?;
    }
    if let Some(ref sc_out) = cfg.scorecard_out {
        ensure_parent_dir(sc_out)?;
        let json = serde_json::to_string_pretty(&scorecard)
            .map_err(|e| format!("failed to serialize scorecard: {e}"))?;
        fs::write(sc_out, json)
            .map_err(|e| format!("failed to write '{}': {e}", sc_out.display()))?;
    }

    let _ = fs::remove_file(&host_trace_tmp);
    let _ = fs::remove_file(&viewer_trace_tmp);
    if let Some(hf) = host_flight_tmp {
        let _ = fs::remove_file(hf);
    }
    if let Some(vf) = viewer_flight_tmp {
        let _ = fs::remove_file(vf);
    }

    Ok(LoopbackRunOutcome {
        scorecard,
        inputs_sent,
        frames_received: viewer_sink.frames_received.load(Ordering::Relaxed),
        frames_presented: viewer_sink.frames_presented.load(Ordering::Relaxed),
        host_injected_inputs: host_sink.injected_inputs.load(Ordering::Relaxed),
    })
}

fn run_host_role(cfg: &SessionE2eConfig) -> Result<i32, String> {
    let dummy_listen = alloc_loopback_port_pair()?;
    let mut session_cfg = SessionConfig::new(dummy_listen);
    session_cfg.initial_host_source = cfg.source;
    session_cfg.use_noop_injector = cfg.source == HostSourceMode::Synthetic;
    if cfg!(target_os = "android") {
        session_cfg = session_cfg.with_peer_directory(Arc::new(StaticPeerDirectory::default()));
    }
    if let Some(ref trace_out) = cfg.trace_out {
        ensure_parent_dir(trace_out)?;
        session_cfg = session_cfg.with_trace_out(trace_out);
    }

    let endpoint_desc = if cfg.viewer_dials_host {
        let bind = cfg
            .listen
            .ok_or_else(|| "--role host --viewer-dials-host requires --listen".to_owned())?;
        session_cfg = session_cfg.with_host_listen_addr(bind);
        format!("listen {bind} (viewer-dials-host)")
    } else {
        let target = cfg
            .dial
            .ok_or_else(|| "--role host requires --dial".to_owned())?;
        session_cfg.initial_host_target = Some(target);
        format!("dial {target}")
    };

    let sink = Arc::new(HeadlessSessionSink::new());
    let handle = ScreenShareHandle::spawn(
        session_cfg,
        Arc::clone(&sink) as Arc<dyn ScreenShareHost>,
    );
    sink.bind_handle(handle.clone());

    println!(
        "session-e2e [host]: {endpoint_desc}, source={}, duration={}s",
        cfg.source.label(),
        cfg.duration_s
    );

    let wait_deadline = Instant::now() + Duration::from_secs(30);
    while !sink.host_streaming.load(Ordering::SeqCst) && Instant::now() < wait_deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    if !sink.host_streaming.load(Ordering::SeqCst) {
        let status = sink
            .last_host_status
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_else(|| "timed out waiting for peer".to_owned());
        handle.shutdown();
        std::thread::sleep(Duration::from_millis(120));
        return Err(format!("host failed to start streaming: {status}"));
    }

    std::thread::sleep(Duration::from_secs(cfg.duration_s));
    handle.stop_host();
    std::thread::sleep(Duration::from_millis(120));

    if let Some(ref flight_out) = cfg.flight_out {
        ensure_parent_dir(flight_out)?;
        handle.dump_flight_recorder(flight_out, "session_e2e_host");
        std::thread::sleep(Duration::from_millis(120));
    }

    handle.shutdown();
    std::thread::sleep(Duration::from_millis(150));

    println!(
        "session-e2e [host] summary: injected_inputs={}, drops={}, last_abr_kbps={}",
        sink.injected_inputs.load(Ordering::Relaxed),
        sink.drops.load(Ordering::Relaxed),
        sink.last_abr_kbps.load(Ordering::Relaxed),
    );
    if let Some(ref p) = cfg.trace_out {
        println!("  trace_out:  {}", p.display());
    }
    if let Some(ref p) = cfg.flight_out {
        println!("  flight_out: {}", p.display());
    }
    Ok(0)
}

fn run_viewer_role(cfg: &SessionE2eConfig) -> Result<i32, String> {
    let (listen_addr, endpoint_desc) = if cfg.viewer_dials_host {
        let dial = cfg
            .dial
            .ok_or_else(|| "--role viewer --viewer-dials-host requires --dial".to_owned())?;
        (
            alloc_loopback_port_pair()?,
            format!("dial {dial} (viewer-dials-host)"),
        )
    } else {
        let listen = cfg
            .listen
            .unwrap_or_else(|| DEFAULT_LISTEN_ADDR.parse().expect("valid default addr"));
        (listen, format!("listen {listen}"))
    };

    let mut session_cfg = SessionConfig::new(listen_addr);
    session_cfg.use_noop_injector = true;
    if cfg.viewer_dials_host
        && let Some(dial) = cfg.dial
    {
        session_cfg = session_cfg.with_viewer_dial_target(dial);
    }
    if cfg.use_null_decoder() {
        session_cfg = session_cfg.with_decoder_factory(Arc::new(NullDecoderFactory));
    }
    if cfg!(target_os = "android") {
        session_cfg = session_cfg.with_peer_directory(Arc::new(StaticPeerDirectory::default()));
    }
    if let Some(ref trace_out) = cfg.trace_out {
        ensure_parent_dir(trace_out)?;
        session_cfg = session_cfg.with_trace_out(trace_out);
    }

    let sink = Arc::new(HeadlessSessionSink::new());
    let handle = ScreenShareHandle::spawn(
        session_cfg,
        Arc::clone(&sink) as Arc<dyn ScreenShareHost>,
    );
    sink.bind_handle(handle.clone());

    println!(
        "session-e2e [viewer]: {endpoint_desc}, workload={}, duration={}s, null_decoder={}",
        cfg.workload,
        cfg.duration_s,
        cfg.use_null_decoder()
    );

    let wait_deadline = Instant::now() + Duration::from_secs(30);
    while !sink.connected.load(Ordering::SeqCst) && Instant::now() < wait_deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    if !sink.connected.load(Ordering::SeqCst) {
        handle.shutdown();
        std::thread::sleep(Duration::from_millis(120));
        return Err("viewer timed out waiting for peer connection".to_owned());
    }

    let inputs_sent = drive_workload_inputs(&handle, &cfg.workload, cfg.duration_s)?;
    std::thread::sleep(Duration::from_millis(150));

    if let Some(ref flight_out) = cfg.flight_out {
        ensure_parent_dir(flight_out)?;
        handle.dump_flight_recorder(flight_out, "session_e2e_viewer");
        std::thread::sleep(Duration::from_millis(120));
    }

    handle.shutdown();
    std::thread::sleep(Duration::from_millis(150));

    let fps = f64::from_bits(sink.last_fps_bits.load(Ordering::Relaxed));
    let mbps = f64::from_bits(sink.last_mbps_bits.load(Ordering::Relaxed));
    let rtt_ms = f64::from_bits(sink.last_rtt_bits.load(Ordering::Relaxed));
    println!(
        "session-e2e [viewer] summary: frames_rx={}, frames_presented={}, drops={}, inputs_sent={}, echoed_seq={}, cursor_updates={}, fps={:.1}, mbps={:.2}, rtt={:.2}ms",
        sink.frames_received.load(Ordering::Relaxed),
        sink.frames_presented.load(Ordering::Relaxed),
        sink.drops.load(Ordering::Relaxed),
        inputs_sent,
        sink.last_echoed_input_seq.load(Ordering::Relaxed),
        sink.cursor_updates.load(Ordering::Relaxed),
        fps,
        mbps,
        rtt_ms,
    );
    if let Some(ref p) = cfg.trace_out {
        println!("  trace_out:  {}", p.display());
    }
    if let Some(ref p) = cfg.flight_out {
        println!("  flight_out: {}", p.display());
    }
    Ok(0)
}

/// CLI entrypoint for `plugged-in-bench session-e2e`.
///
/// Returns `Ok(0)` on PASS, `Ok(1)` on `TELEMETRY_GAP` or `stuck_keys > 0`, or `Err(msg)` on usage/IO errors.
pub fn run_session_e2e_cli(args: &[String]) -> Result<i32, String> {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        return Ok(0);
    }
    let cfg = SessionE2eConfig::parse(args)?;
    match cfg.role {
        SessionRoleMode::Loopback => {
            let outcome = run_loopback(&cfg)?;
            println!(
                "session-e2e [loopback]: source={}, workload={}, duration={}s, null_decoder={}",
                cfg.source.label(),
                cfg.workload,
                cfg.duration_s,
                cfg.use_null_decoder()
            );
            println!(
                "  frames_rx={}, frames_presented={}, inputs_sent={}, host_injected={}",
                outcome.frames_received,
                outcome.frames_presented,
                outcome.inputs_sent,
                outcome.host_injected_inputs,
            );
            print!("{}", analyze::format_scorecard_report(&outcome.scorecard));
            let failed = outcome.scorecard.telemetry_gap || outcome.scorecard.stuck_keys > 0;
            println!("Verdict: {}", if failed { "FAIL" } else { "PASS" });
            Ok(i32::from(failed))
        }
        SessionRoleMode::Host => run_host_role(&cfg),
        SessionRoleMode::Viewer => run_viewer_role(&cfg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_args(slice: &[&str]) -> Vec<String> {
        slice.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn session_e2e_cli_parsing_valid_and_invalid_cases() {
        let cfg = SessionE2eConfig::parse(&to_args(&[
            "--role",
            "loopback",
            "--source",
            "synthetic",
            "--workload",
            "rapid_mouse_sweep",
            "--duration-s",
            "3",
            "--null-decoder",
            "--trace-out",
            "/tmp/test.trace.jsonl",
            "--flight-out",
            "/tmp/test.flight.jsonl",
            "--scorecard-out",
            "/tmp/test.scorecard.json",
        ]))
        .expect("parse loopback args");
        assert_eq!(cfg.role, SessionRoleMode::Loopback);
        assert_eq!(cfg.source, HostSourceMode::Synthetic);
        assert_eq!(cfg.workload, "rapid_mouse_sweep");
        assert_eq!(cfg.duration_s, 3);
        assert!(cfg.null_decoder);
        assert_eq!(cfg.trace_out, Some(PathBuf::from("/tmp/test.trace.jsonl")));
        assert_eq!(cfg.flight_out, Some(PathBuf::from("/tmp/test.flight.jsonl")));
        assert_eq!(
            cfg.scorecard_out,
            Some(PathBuf::from("/tmp/test.scorecard.json"))
        );

        let host_vdh = SessionE2eConfig::parse(&to_args(&[
            "--role",
            "host",
            "--viewer-dials-host",
            "--listen",
            "127.0.0.1:24940",
            "--source",
            "display",
        ]))
        .expect("parse host viewer-dials-host");
        assert_eq!(host_vdh.role, SessionRoleMode::Host);
        assert!(host_vdh.viewer_dials_host);
        assert_eq!(host_vdh.source, HostSourceMode::Display);

        let viewer_vdh = SessionE2eConfig::parse(&to_args(&[
            "--role",
            "viewer",
            "--viewer-dials-host",
            "--dial",
            "127.0.0.1:24940",
            "--workload",
            "burst_scroll_and_type",
        ]))
        .expect("parse viewer viewer-dials-host");
        assert_eq!(viewer_vdh.role, SessionRoleMode::Viewer);
        assert!(viewer_vdh.viewer_dials_host);
        assert_eq!(viewer_vdh.workload, "burst_scroll_and_type");

        // Error cases.
        assert!(SessionE2eConfig::parse(&to_args(&[])).is_err());
        assert!(SessionE2eConfig::parse(&to_args(&["--role", "bogus"])).is_err());
        assert!(SessionE2eConfig::parse(&to_args(&["--role", "host"])).is_err());
        assert!(
            SessionE2eConfig::parse(&to_args(&["--role", "host", "--viewer-dials-host"])).is_err()
        );
        assert!(
            SessionE2eConfig::parse(&to_args(&["--role", "viewer", "--viewer-dials-host"]))
                .is_err()
        );
        assert!(
            SessionE2eConfig::parse(&to_args(&[
                "--role",
                "loopback",
                "--workload",
                "nonexistent_workload"
            ]))
            .is_err()
        );
        assert!(
            SessionE2eConfig::parse(&to_args(&["--role", "loopback", "--duration-s", "0"])).is_err()
        );
    }

    #[test]
    fn session_e2e_short_synthetic_loopback_passes_scorecard() {
        let flight_path = unique_temp_trace_path("unit-flight");
        let sc_path = unique_temp_trace_path("unit-scorecard");
        let cfg = SessionE2eConfig {
            role: SessionRoleMode::Loopback,
            listen: None,
            dial: None,
            viewer_dials_host: false,
            source: HostSourceMode::Synthetic,
            workload: "burst_scroll_and_type".to_owned(),
            duration_s: 1,
            trace_out: None,
            flight_out: Some(flight_path.clone()),
            scorecard_out: Some(sc_path.clone()),
            null_decoder: true,
        };

        let outcome = run_loopback(&cfg).expect("short synthetic loopback");
        assert!(
            outcome.frames_received >= 5,
            "expected >= 5 loopback frames, got {}",
            outcome.frames_received
        );
        assert!(
            outcome.frames_presented >= 5,
            "expected >= 5 presented frames, got {}",
            outcome.frames_presented
        );
        assert_eq!(
            outcome.scorecard.stuck_keys, 0,
            "expected 0 stuck keys in burst_scroll_and_type"
        );
        assert!(
            !outcome.scorecard.telemetry_gap,
            "unexpected TELEMETRY_GAP: {:?}",
            outcome.scorecard.gap_reasons
        );
        assert!(flight_path.exists(), "flight recorder dump must be written");
        assert!(sc_path.exists(), "scorecard JSON must be written");

        let _ = fs::remove_file(flight_path);
        let _ = fs::remove_file(sc_path);
    }
}
