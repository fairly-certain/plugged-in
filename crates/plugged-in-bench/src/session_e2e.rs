//! Thin headless `plugged-in-session` E2E driver (`plugged-in-bench session-e2e`).
//!
//! Two session stacks are supported:
//! - **Seat v2 dual-channel pinned custody (`--pinned`, ADR-004):** separate mutually-pinned
//!   `VO` (control/input) + `VI` (media) QUIC legs in BOTH dial directions
//!   (`viewer-dials-host` and `host-dials-viewer`), each proven with a single-use
//!   `session_binding_token`. Remote two-node runs rendezvous over a one-line JSON
//!   stdin/stdout handshake (`PINNED_READY {...}` + `ViewerSessionGrant`) orchestrated by
//!   `scripts/hillclimb-session.py`. Zero `port + 1`, zero unpinned sockets.
//! - **Legacy unpinned [`ScreenShareHandle`]** (default without `--pinned`, kept for backward
//!   compatibility).
//!
//! Feeds deterministic §5 workloads from [`crate::oracles::generate_workload_steps`] (or
//! discrete unique-ID hover stimuli for `--workload hover_to_highlight`), reports asynchronous
//! `frame_presented` timestamps, runs an isolated final-frame visual quality oracle, dumps
//! flight-recorder JSONL, and runs [`crate::analyze::analyze_traces`] to emit human-readable +
//! JSON scorecards.
//!
//! `wgpu` readback is only used under `#[cfg(feature = "gpu-bench")]`, so
//! `plugged-in-bench --no-default-features` cross-compiles cleanly to `aarch64-linux-android`
//! (Stage M0/M1 headless CLI) with a CPU NV12 readback fallback.

mod mp4_recorder;
mod pixel_hover;

use std::fs;
use std::io::{BufRead, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use plugged_in_media::{
    FrameBacking, NullDecoderFactory, PixelFormat, VideoFrame, decode_barcode_rgba,
    generate_high_entropy_test_card_with_format, generate_test_card_with_format, now_monotonic_us,
    render_code_scroll_rgba,
};
use plugged_in_platform::{BufferProfile, TrafficClass};
use plugged_in_protocol::{
    CandidateAddr, CandidateKind, InputEvent, InputKind, NetworkPath, PinScheme,
    ScreenDialDirection, ScreenPermission, ViewerSessionGrant,
};
use plugged_in_session::telemetry::{
    TraceEvent, TraceEventKind, TraceRole, host_stages, viewer_stages,
};
use plugged_in_session::{
    BindLegRole, BulkYieldMode, CursorUpdate, FramePresentation, HostSourceMode,
    PINNED_VIEWER_DIAL_DEADLINE, PinnedBulkWorkloadConfig, PinnedHostConfig, PinnedHostStats,
    PinnedViewerBulkStats, PinnedViewerConfig, PinnedViewerHandle, PinnedViewerTransport,
    PrestartedMonitorCapture, ScreenShareHandle, ScreenShareHost, SessionCommand, SessionConfig,
    SessionStats, SingleUseBindSlot, StaticPeerDirectory, TelemetryHub, VtDataRateLimitsMode,
    accept_pinned_leg, dial_pinned_leg, generate_session_binding_token, run_pinned_host_streamer,
    run_pinned_host_streamer_prestarted, spawn_pinned_viewer,
};
use plugged_in_transport::{NodeId, PathKind, PeerSession, QuicPeer, SessionRole};
use serde::{Deserialize, Serialize};

use crate::analyze::{self, Scorecard};
use crate::oracles::{self, ReadbackMode, StaticVisualScore, WorkloadStep};

const USAGE: &str = "\
Usage: plugged-in-bench session-e2e --role <host|viewer|loopback>
  [--listen <ip:port>] [--dial <ip:port>] [--viewer-dials-host]
  [--source <display|virtual|synthetic>] [--workload <id|hover_to_highlight|code_scroll_hold>] [--duration-s <N>]
  [--trace-out <path>] [--flight-out <path>] [--scorecard-out <path>] [--null-decoder]
  Seat v2 dual-channel pinned custody (ADR-004):
  [--pinned] [--direction <viewer-dials-host|host-dials-viewer>] [--transport <lan|tailscale>]
  [--bind-ip <ip>] [--peer-control-node-id <64-hex>] [--peer-media-node-id <64-hex>]
  [--peer-control-addr <ip:port>] [--peer-media-addr <ip:port>]
  [--session-id <str>] [--binding-token <32-hex>]
  [--readback-mode <final_frame_only|periodic_golden|off>] [--record-mp4 <path>]
  [--target-fps <30..=120>] (default 60, motion_120 defaults to 120)
  [--pixel-hover] [--hover-interval-ms <N>] [--hover-timeout-ms <ms>]
  Concurrent bulk clipboard workload over the VO leg (W3-05, pinned only):
  [--bulk-paste-mib <0..=32>] [--bulk-yielding <on|off>]
  VideoToolbox DataRateLimits headroom sweep (WX-02b):
  [--bitrate-kbps <750..=120000>] [--high-entropy-synthetic]
  [--vt-data-rate-limit-mult <off|1.25|1.5|1.75|2.0>]
  Pinned remote rendezvous: each role prints one `PINNED_READY {json}` line on stdout; the
  pinned viewer then reads one `ViewerSessionGrant` JSON line from stdin.";

const DEFAULT_LISTEN_ADDR: &str = "0.0.0.0:24940";
const DEFAULT_WORKLOAD: &str = "motion_60";
const DEFAULT_DURATION_S: u64 = 5;

/// Discrete unique-ID hover-to-highlight workload (not part of `WORKLOAD_REGISTRY`).
pub const HOVER_WORKLOAD: &str = "hover_to_highlight";
/// High-contrast developer code scroll-and-hold workload (1 s vertical scroll @ 3 px/frame,
/// 2 s static hold for settle -> static refinement -> `0.000 Mbps` idle verification).
pub const CODE_SCROLL_HOLD_WORKLOAD: &str = "code_scroll_hold";
const DEFAULT_HOVER_INTERVAL_MS: u32 = 150;
/// Prefix of the single stdout rendezvous line printed by pinned `host` / `viewer` roles.
pub const PINNED_READY_PREFIX: &str = "PINNED_READY ";
/// `periodic_golden` captures one golden pair every N presented frames.
const GOLDEN_PERIOD_FRAMES: u64 = 120;
/// Cap on periodic golden frames held until the decode loop exits. When full, every other
/// stashed frame is dropped and the sampling stride doubles, so the kept set stays evenly
/// spread across the whole session while memory stays bounded.
const MAX_PERIODIC_GOLDEN_STASH: usize = 8;
/// Accept/dial window for remote pinned legs (covers the signaling round trip via the script).
const PINNED_REMOTE_LEG_DEADLINE: Duration = Duration::from_secs(30);
/// Accept/dial window for in-process loopback pinned legs.
const PINNED_LOOPBACK_LEG_DEADLINE: Duration = Duration::from_secs(10);
/// Minimum quiet time after the last hover stimulus before the trailing key probe.
const HOVER_FINAL_SETTLE: Duration = Duration::from_millis(300);
const FINAL_ECHO_WAIT: Duration = Duration::from_millis(250);
const GOLDEN_WAIT: Duration = Duration::from_millis(600);
const HOST_DISCONNECT_WAIT: Duration = Duration::from_secs(4);
/// Largest `--bulk-paste-mib` (32 MiB = `MAX_CLIPBOARD_PAYLOAD_BYTES`).
const MAX_BULK_PASTE_MIB: u32 = 32;
/// Bounded grace for the bulk workload to finish after the timed workload ends
/// (host role and in-process loopback).
const BULK_COMPLETION_GRACE: Duration = Duration::from_secs(15);
/// Viewer-side bounded wait for the bulk receiver to finish hashing before shutdown.
const BULK_VIEWER_COMPLETION_WAIT: Duration = Duration::from_secs(20);
/// Extra host-side linger after bulk completion so the viewer hashes the final bytes.
const BULK_VIEWER_HASH_LINGER: Duration = Duration::from_millis(250);
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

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

/// Network transport class for pinned sessions (`--transport`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinnedTransportKind {
    Lan,
    Tailscale,
}

impl PinnedTransportKind {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "lan" => Ok(Self::Lan),
            "tailscale" => Ok(Self::Tailscale),
            other => Err(format!(
                "invalid --transport '{other}' (expected lan or tailscale)"
            )),
        }
    }

    /// QUIC path classification for pinned endpoints and dial candidates.
    #[must_use]
    pub const fn path_kind(self) -> PathKind {
        match self {
            Self::Lan => PathKind::DirectLan,
            Self::Tailscale => PathKind::Tailscale,
        }
    }

    /// `ViewerSessionGrant` candidate kind.
    #[must_use]
    pub const fn candidate_kind(self) -> CandidateKind {
        match self {
            Self::Lan => CandidateKind::DirectLan,
            Self::Tailscale => CandidateKind::Tailscale,
        }
    }

    /// Canonical 6-state `NetworkPath` for `SessionMeta` / `results.jsonl`.
    #[must_use]
    pub const fn network_path(self) -> NetworkPath {
        match self {
            Self::Lan => NetworkPath::DirectLan,
            Self::Tailscale => NetworkPath::TailscaleDirect,
        }
    }

    const fn path_kind_slug(self) -> &'static str {
        match self {
            Self::Lan => "direct_lan",
            Self::Tailscale => "tailscale_direct",
        }
    }
}

/// Parsed CLI configuration for `plugged-in-bench session-e2e`.
#[derive(Debug, Clone, PartialEq)]
pub struct SessionE2eConfig {
    pub role: SessionRoleMode,
    pub listen: Option<SocketAddr>,
    pub dial: Option<SocketAddr>,
    /// `true` = `ViewerDialsHost`, `false` = `HostDialsViewer` (see [`Self::direction`]).
    pub viewer_dials_host: bool,
    pub source: HostSourceMode,
    pub workload: String,
    pub duration_s: u64,
    pub trace_out: Option<PathBuf>,
    pub flight_out: Option<PathBuf>,
    pub scorecard_out: Option<PathBuf>,
    pub null_decoder: bool,
    /// Seat v2 dual-channel (`VO` + `VI`) mutually-pinned custody (ADR-004).
    pub pinned: bool,
    pub transport: PinnedTransportKind,
    /// Local IP for pinned endpoints (defaults: `127.0.0.1` loopback, `0.0.0.0` remote).
    pub bind_ip: Option<IpAddr>,
    pub peer_control_node_id: Option<NodeId>,
    pub peer_media_node_id: Option<NodeId>,
    pub peer_control_addr: Option<SocketAddr>,
    pub peer_media_addr: Option<SocketAddr>,
    pub session_id: Option<String>,
    pub binding_token: Option<String>,
    pub readback_mode: ReadbackMode,
    pub hover_interval_ms: u32,
    /// Require visible hover evidence on Linux synthetic pinned loopback.
    pub pixel_hover: bool,
    pub hover_timeout_ms: f64,
    /// Concurrent synthetic bulk clipboard workload size in MiB (`0` = off, max 32).
    pub bulk_paste_mib: u32,
    /// Per-path bulk yielding controller toggle (`--bulk-yielding on|off`).
    pub bulk_yielding: bool,
    /// Optional explicit initial/max encoder target bitrate in kbps (`--bitrate-kbps`).
    pub bitrate_kbps: Option<u32>,
    /// Requested pinned encoder ceiling, before receiver limits.
    pub target_fps: Option<u32>,
    /// Use deterministic high-entropy synthetic frames (`--high-entropy-synthetic`) to stress
    /// encoder rate control over live Wi-Fi.
    pub high_entropy_synthetic: bool,
    /// Optional runtime override for macOS VideoToolbox `DataRateLimits` headroom multiplier
    /// (`--vt-data-rate-limit-mult <off|1.25|1.5|1.75|2.0>`).
    pub vt_data_rate_limits_mode: VtDataRateLimitsMode,
    /// Optional mobile/receiver capability ceiling (`--receiver-cap <1080p60|4k120>`).
    pub receiver_video_capability: Option<plugged_in_media::ReceiverVideoCapability>,
    /// Optional 60 Hz wall-clock MP4 recording of decoded viewer frames (`--record-mp4 <path>`).
    pub record_mp4: Option<PathBuf>,
}

fn take_value<'a>(
    args: &'a [String],
    i: &mut usize,
    flag: &str,
    hint: &str,
) -> Result<&'a str, String> {
    *i += 1;
    args.get(*i)
        .map(String::as_str)
        .ok_or_else(|| format!("{flag} requires {hint}"))
}

fn parse_node_id_flag(flag: &str, raw: &str) -> Result<NodeId, String> {
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{flag} must be 64 hex chars"));
    }
    NodeId::from_hex(&raw.to_ascii_lowercase()).map_err(|e| format!("invalid {flag}: {e}"))
}

fn is_valid_binding_token(raw: &str) -> bool {
    raw.len() == 32
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl SessionE2eConfig {
    /// Defaults for `role` (legacy unpinned, `HostDialsViewer`, synthetic source).
    #[must_use]
    pub fn new(role: SessionRoleMode) -> Self {
        Self {
            role,
            listen: None,
            dial: None,
            viewer_dials_host: false,
            source: HostSourceMode::Synthetic,
            workload: String::from(DEFAULT_WORKLOAD),
            duration_s: DEFAULT_DURATION_S,
            trace_out: None,
            flight_out: None,
            scorecard_out: None,
            null_decoder: false,
            pinned: false,
            transport: PinnedTransportKind::Lan,
            bind_ip: None,
            peer_control_node_id: None,
            peer_media_node_id: None,
            peer_control_addr: None,
            peer_media_addr: None,
            session_id: None,
            binding_token: None,
            readback_mode: ReadbackMode::FinalFrameOnly,
            hover_interval_ms: DEFAULT_HOVER_INTERVAL_MS,
            pixel_hover: false,
            hover_timeout_ms: oracles::DEFAULT_HOVER_TIMEOUT_MS,
            bulk_paste_mib: 0,
            bulk_yielding: true,
            bitrate_kbps: None,
            target_fps: None,
            high_entropy_synthetic: false,
            vt_data_rate_limits_mode: VtDataRateLimitsMode::Default,
            receiver_video_capability: None,
            record_mp4: None,
        }
    }

    /// Parse `plugged-in-bench session-e2e` flags (slice starting after `"session-e2e"`).
    #[allow(clippy::too_many_lines)]
    pub fn parse(args: &[String]) -> Result<Self, String> {
        let mut role: Option<SessionRoleMode> = None;
        let mut cfg = Self::new(SessionRoleMode::Loopback);

        let mut i = 0usize;
        while i < args.len() {
            match args[i].as_str() {
                "--role" => {
                    let val = take_value(args, &mut i, "--role", "host|viewer|loopback")?;
                    role = Some(SessionRoleMode::parse(val)?);
                }
                "--listen" => {
                    let val = take_value(args, &mut i, "--listen", "<ip:port>")?;
                    let addr: SocketAddr = val
                        .parse()
                        .map_err(|_| format!("invalid --listen address '{val}'"))?;
                    cfg.listen = Some(addr);
                }
                "--dial" => {
                    let val = take_value(args, &mut i, "--dial", "<ip:port>")?;
                    let addr: SocketAddr = val
                        .parse()
                        .map_err(|_| format!("invalid --dial address '{val}'"))?;
                    cfg.dial = Some(addr);
                }
                "--viewer-dials-host" => {
                    cfg.viewer_dials_host = true;
                }
                "--direction" => {
                    let val = take_value(
                        args,
                        &mut i,
                        "--direction",
                        "viewer-dials-host|host-dials-viewer",
                    )?;
                    cfg.viewer_dials_host = match val {
                        "viewer-dials-host" | "viewer_dials_host" => true,
                        "host-dials-viewer" | "host_dials_viewer" => false,
                        other => {
                            return Err(format!(
                                "invalid --direction '{other}' (expected viewer-dials-host or host-dials-viewer)"
                            ));
                        }
                    };
                }
                "--source" => {
                    let val = take_value(args, &mut i, "--source", "display|virtual|synthetic")?;
                    cfg.source = match val {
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
                    let val = take_value(args, &mut i, "--workload", "a workload ID")?;
                    if val != HOVER_WORKLOAD
                        && val != CODE_SCROLL_HOLD_WORKLOAD
                        && oracles::lookup_workload(val).is_none()
                    {
                        let mut available: Vec<&str> =
                            oracles::list_workloads().iter().map(|w| w.id).collect();
                        available.push(HOVER_WORKLOAD);
                        available.push(CODE_SCROLL_HOLD_WORKLOAD);
                        return Err(format!(
                            "unknown --workload '{val}' (available: {})",
                            available.join(", ")
                        ));
                    }
                    cfg.workload = val.to_owned();
                }
                "--duration-s" => {
                    let val = take_value(args, &mut i, "--duration-s", "an integer >= 1")?;
                    let parsed: u64 = val
                        .parse()
                        .map_err(|_| format!("invalid --duration-s '{val}'"))?;
                    if parsed == 0 {
                        return Err("--duration-s must be >= 1".to_owned());
                    }
                    cfg.duration_s = parsed;
                }
                "--trace-out" => {
                    let val = take_value(args, &mut i, "--trace-out", "a file path")?;
                    cfg.trace_out = Some(PathBuf::from(val));
                }
                "--flight-out" => {
                    let val = take_value(args, &mut i, "--flight-out", "a file path")?;
                    cfg.flight_out = Some(PathBuf::from(val));
                }
                "--scorecard-out" => {
                    let val = take_value(args, &mut i, "--scorecard-out", "a file path")?;
                    cfg.scorecard_out = Some(PathBuf::from(val));
                }
                "--null-decoder" => {
                    cfg.null_decoder = true;
                }
                "--pixel-hover" => cfg.pixel_hover = true,
                "--pinned" => {
                    cfg.pinned = true;
                }
                "--transport" => {
                    let val = take_value(args, &mut i, "--transport", "lan|tailscale")?;
                    cfg.transport = PinnedTransportKind::parse(val)?;
                }
                "--bind-ip" => {
                    let val = take_value(args, &mut i, "--bind-ip", "<ip>")?;
                    cfg.bind_ip = Some(
                        val.parse()
                            .map_err(|_| format!("invalid --bind-ip '{val}'"))?,
                    );
                }
                "--peer-control-node-id" => {
                    let val = take_value(args, &mut i, "--peer-control-node-id", "<64-hex>")?;
                    cfg.peer_control_node_id =
                        Some(parse_node_id_flag("--peer-control-node-id", val)?);
                }
                "--peer-media-node-id" => {
                    let val = take_value(args, &mut i, "--peer-media-node-id", "<64-hex>")?;
                    cfg.peer_media_node_id = Some(parse_node_id_flag("--peer-media-node-id", val)?);
                }
                "--peer-control-addr" => {
                    let val = take_value(args, &mut i, "--peer-control-addr", "<ip:port>")?;
                    cfg.peer_control_addr = Some(
                        val.parse()
                            .map_err(|_| format!("invalid --peer-control-addr '{val}'"))?,
                    );
                }
                "--peer-media-addr" => {
                    let val = take_value(args, &mut i, "--peer-media-addr", "<ip:port>")?;
                    cfg.peer_media_addr = Some(
                        val.parse()
                            .map_err(|_| format!("invalid --peer-media-addr '{val}'"))?,
                    );
                }
                "--session-id" => {
                    let val = take_value(args, &mut i, "--session-id", "<str>")?;
                    if val.is_empty() || val.len() > 256 {
                        return Err("--session-id must be 1..=256 chars".to_owned());
                    }
                    cfg.session_id = Some(val.to_owned());
                }
                "--binding-token" => {
                    let val = take_value(args, &mut i, "--binding-token", "<32-hex>")?;
                    if !is_valid_binding_token(val) {
                        return Err("--binding-token must be 32 lowercase hex chars".to_owned());
                    }
                    cfg.binding_token = Some(val.to_owned());
                }
                "--readback-mode" => {
                    let val = take_value(
                        args,
                        &mut i,
                        "--readback-mode",
                        "final_frame_only|periodic_golden|off",
                    )?;
                    cfg.readback_mode = ReadbackMode::parse(val).ok_or_else(|| {
                        format!(
                            "invalid --readback-mode '{val}' (expected final_frame_only, periodic_golden, or off)"
                        )
                    })?;
                }
                "--hover-interval-ms" => {
                    let val = take_value(args, &mut i, "--hover-interval-ms", "an integer >= 1")?;
                    let parsed: u32 = val
                        .parse()
                        .map_err(|_| format!("invalid --hover-interval-ms '{val}'"))?;
                    if parsed == 0 {
                        return Err("--hover-interval-ms must be >= 1".to_owned());
                    }
                    cfg.hover_interval_ms = parsed;
                }
                "--hover-timeout-ms" => {
                    let val = take_value(args, &mut i, "--hover-timeout-ms", "a positive number")?;
                    let parsed: f64 = val
                        .parse()
                        .map_err(|_| format!("invalid --hover-timeout-ms '{val}'"))?;
                    if !parsed.is_finite() || parsed <= 0.0 {
                        return Err("--hover-timeout-ms must be a positive number".to_owned());
                    }
                    cfg.hover_timeout_ms = parsed;
                }
                "--bulk-paste-mib" => {
                    let val = take_value(args, &mut i, "--bulk-paste-mib", "an integer 0..=32")?;
                    let parsed: u32 = val.parse().map_err(|_| {
                        format!("invalid --bulk-paste-mib '{val}' (expected 0..=32)")
                    })?;
                    if parsed > MAX_BULK_PASTE_MIB {
                        return Err(format!(
                            "--bulk-paste-mib {parsed} exceeds the {MAX_BULK_PASTE_MIB} MiB clipboard cap"
                        ));
                    }
                    cfg.bulk_paste_mib = parsed;
                }
                "--bulk-yielding" => {
                    let val = take_value(args, &mut i, "--bulk-yielding", "on|off")?;
                    cfg.bulk_yielding = match val {
                        "on" => true,
                        "off" => false,
                        other => {
                            return Err(format!(
                                "invalid --bulk-yielding '{other}' (expected on or off)"
                            ));
                        }
                    };
                }
                "--target-fps" => {
                    let val = take_value(args, &mut i, "--target-fps", "an integer 30..=120")?;
                    let fps = val
                        .parse::<u32>()
                        .map_err(|_| format!("invalid --target-fps '{val}'"))?;
                    if !(30..=120).contains(&fps) {
                        return Err("--target-fps must be in 30..=120".to_owned());
                    }
                    cfg.target_fps = Some(fps);
                }
                "--bitrate-kbps" => {
                    let val =
                        take_value(args, &mut i, "--bitrate-kbps", "an integer 750..=120000")?;
                    let parsed: u32 = val
                        .parse()
                        .map_err(|_| format!("invalid --bitrate-kbps '{val}'"))?;
                    if !(750..=120_000).contains(&parsed) {
                        return Err("--bitrate-kbps must be in 750..=120000".to_owned());
                    }
                    cfg.bitrate_kbps = Some(parsed);
                }
                "--high-entropy-synthetic" => {
                    cfg.high_entropy_synthetic = true;
                }
                "--record-mp4" => {
                    let val = take_value(args, &mut i, "--record-mp4", "a file path")?;
                    cfg.record_mp4 = Some(PathBuf::from(val));
                }
                "--vt-data-rate-limit-mult" => {
                    let val = take_value(
                        args,
                        &mut i,
                        "--vt-data-rate-limit-mult",
                        "off or a multiplier in 1.0..=4.0 (e.g. 1.5, 1.75, 2.0)",
                    )?;
                    cfg.vt_data_rate_limits_mode = if val.eq_ignore_ascii_case("off") {
                        VtDataRateLimitsMode::Off
                    } else {
                        let parsed: f64 = val.parse().map_err(|_| {
                            format!("invalid --vt-data-rate-limit-mult '{val}' (expected off or 1.0..=4.0)")
                        })?;
                        if !parsed.is_finite() || !(1.0..=4.0).contains(&parsed) {
                            return Err("--vt-data-rate-limit-mult must be 'off' or in 1.0..=4.0"
                                .to_owned());
                        }
                        VtDataRateLimitsMode::Multiplier(parsed)
                    };
                }
                "--receiver-cap" => {
                    let val = take_value(args, &mut i, "--receiver-cap", "1080p60|4k60|4k120")?;
                    cfg.receiver_video_capability = Some(match val.to_ascii_lowercase().as_str() {
                        "1080p60" | "mobile" => {
                            plugged_in_media::ReceiverVideoCapability::hevc_1080p60()
                        }
                        "4k60" => plugged_in_media::ReceiverVideoCapability::hevc_4k60(),
                        "4k120" => plugged_in_media::ReceiverVideoCapability::hevc_4k120(),
                        other => {
                            return Err(format!(
                                "invalid --receiver-cap '{other}' (expected 1080p60, 4k60, or 4k120)"
                            ));
                        }
                    });
                }
                other => {
                    return Err(format!("unknown flag '{other}'\n{USAGE}"));
                }
            }
            i += 1;
        }

        cfg.role = role.ok_or_else(|| format!("missing required --role\n{USAGE}"))?;
        // Only a synthetic source has a matching reference image.
        if cfg.source != HostSourceMode::Synthetic {
            cfg.readback_mode = ReadbackMode::Off;
        }
        if cfg.workload == "motion_120" && cfg.target_fps.is_none() {
            cfg.target_fps = Some(120);
        }
        cfg.validate()?;
        Ok(cfg)
    }

    // Carry the intersection into the pinned host without raising a decoder limit.
    fn pinned_video_capability(&self) -> plugged_in_media::ReceiverVideoCapability {
        let mut cap = self.receiver_video_capability.unwrap_or_default();
        cap.max_fps = cap.max_fps.min(self.target_fps.unwrap_or(60));
        cap
    }

    fn validate(&self) -> Result<(), String> {
        if self.workload == CODE_SCROLL_HOLD_WORKLOAD {
            if self.high_entropy_synthetic {
                return Err(
                    "--workload code_scroll_hold cannot be combined with --high-entropy-synthetic"
                        .into(),
                );
            }
            if !self.pinned {
                return Err("--workload code_scroll_hold requires --pinned".into());
            }
            if self.role != SessionRoleMode::Viewer && self.source != HostSourceMode::Synthetic {
                return Err(
                    "--workload code_scroll_hold requires --source synthetic on host/loopback"
                        .into(),
                );
            }
        }
        if self.pixel_hover
            && (!cfg!(target_os = "linux")
                || self.role != SessionRoleMode::Loopback
                || !self.pinned
                || self.source != HostSourceMode::Synthetic
                || self.workload != HOVER_WORKLOAD
                || self.use_null_decoder()
                || self.high_entropy_synthetic
                || self.readback_mode == ReadbackMode::Off)
        {
            return Err("--pixel-hover requires Linux --role loopback --pinned --source synthetic --workload hover_to_highlight with a real decoder, readback and no high-entropy override".into());
        }
        if self.pinned {
            if self.role == SessionRoleMode::Host {
                for (present, flag) in [
                    (self.session_id.is_some(), "--session-id"),
                    (self.binding_token.is_some(), "--binding-token"),
                    (
                        self.peer_control_node_id.is_some(),
                        "--peer-control-node-id",
                    ),
                    (self.peer_media_node_id.is_some(), "--peer-media-node-id"),
                ] {
                    if !present {
                        return Err(format!("--role host --pinned requires {flag}\n{USAGE}"));
                    }
                }
                if !self.viewer_dials_host
                    && (self.peer_control_addr.is_none() || self.peer_media_addr.is_none())
                {
                    return Err(format!(
                        "--role host --pinned --direction host-dials-viewer requires --peer-control-addr and --peer-media-addr\n{USAGE}"
                    ));
                }
            }
            return Ok(());
        }
        match self.role {
            SessionRoleMode::Host => {
                if self.viewer_dials_host {
                    if self.listen.is_none() {
                        return Err(format!(
                            "--role host --viewer-dials-host requires --listen <ip:port>\n{USAGE}"
                        ));
                    }
                } else if self.dial.is_none() {
                    return Err(format!(
                        "--role host requires --dial <ip:port> (or --viewer-dials-host --listen <ip:port>)\n{USAGE}"
                    ));
                }
            }
            SessionRoleMode::Viewer => {
                if self.viewer_dials_host && self.dial.is_none() {
                    return Err(format!(
                        "--role viewer --viewer-dials-host requires --dial <ip:port>\n{USAGE}"
                    ));
                }
            }
            SessionRoleMode::Loopback => {}
        }
        Ok(())
    }

    /// Seat v2 dial direction.
    #[must_use]
    pub const fn direction(&self) -> ScreenDialDirection {
        if self.viewer_dials_host {
            ScreenDialDirection::ViewerDialsHost
        } else {
            ScreenDialDirection::HostDialsViewer
        }
    }

    #[must_use]
    fn pinned_bind_ip(&self) -> IpAddr {
        self.bind_ip.unwrap_or(match self.role {
            SessionRoleMode::Loopback => LOOPBACK,
            SessionRoleMode::Host | SessionRoleMode::Viewer => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        })
    }

    #[must_use]
    fn use_null_decoder(&self) -> bool {
        self.null_decoder || cfg!(target_os = "android")
    }

    #[cfg(feature = "gpu-bench")]
    #[must_use]
    fn wants_gpu_readback(&self) -> bool {
        self.readback_mode != ReadbackMode::Off && !self.use_null_decoder()
    }

    /// Bulk workload size in bytes (`0` = disabled).
    #[must_use]
    pub fn bulk_target_bytes(&self) -> usize {
        self.bulk_paste_mib as usize * 1024 * 1024
    }

    /// Bulk yielding controller mode for the host's per-session yielder.
    #[must_use]
    pub const fn bulk_yield_mode(&self) -> BulkYieldMode {
        if self.bulk_yielding {
            BulkYieldMode::Enabled
        } else {
            BulkYieldMode::Disabled
        }
    }

    /// Host bulk workload config, or `None` when `--bulk-paste-mib 0`.
    #[must_use]
    fn bulk_workload_config(&self) -> Option<PinnedBulkWorkloadConfig> {
        let bytes = self.bulk_target_bytes();
        (bytes > 0).then(|| PinnedBulkWorkloadConfig::new(bytes, self.bulk_yield_mode()))
    }

    const fn bulk_yielding_slug(&self) -> &'static str {
        if self.bulk_yielding { "on" } else { "off" }
    }
}

// ---------------------------------------------------------------------------
// Headless viewer/host sink (+ isolated final-frame visual quality oracle)
// ---------------------------------------------------------------------------

struct HeadlessSessionSink {
    handle: OnceLock<ScreenShareHandle>,
    pinned_handle: OnceLock<PinnedViewerHandle>,
    connected: AtomicBool,
    disconnected: AtomicBool,
    host_streaming: AtomicBool,
    frames_received: AtomicU64,
    frames_presented: AtomicU64,
    first_connected_ts_us: AtomicU64,
    first_frame_ts_us: AtomicU64,
    first_decode_done_ts_us: AtomicU64,
    frame_width: AtomicU32,
    frame_height: AtomicU32,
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
    readback_mode: ReadbackMode,
    high_entropy_synthetic: bool,
    code_scroll_hold: bool,
    pixel_hover: Option<pixel_hover::Evidence>,
    capture_golden_now: AtomicBool,
    golden_captured: AtomicBool,
    readback_overhead_us: AtomicU64,
    visual_score: Mutex<Option<StaticVisualScore>>,
    readback_error: Mutex<Option<String>>,
    golden_stash: Mutex<GoldenStash>,
    recorder: Option<mp4_recorder::Mp4Recorder>,
    #[cfg(feature = "gpu-bench")]
    gpu: Option<Mutex<plugged_in_wgpu::HeadlessVideoRenderer>>,
}

/// Golden frames held (by reference-counted handle or owned CPU planes) on the decode thread
/// and scored only after the viewer decode loop exits, so readback + SSIM/PSNR never sits
/// inside `on_video_frame`.
#[derive(Default)]
struct GoldenStash {
    periodic: Vec<VideoFrame>,
    /// Periodic sampling stride in units of `GOLDEN_PERIOD_FRAMES` (0 means 1).
    periodic_stride: u64,
    final_frame: Option<VideoFrame>,
    /// Most recently decoded frame (used only for `code_scroll_hold` so a static hold at
    /// `0.000 Mbps` idle still has the settled/refined frame available for final scoring).
    latest_frame: Option<VideoFrame>,
}

impl GoldenStash {
    fn push_periodic(&mut self, frames_received: u64, frame: &VideoFrame) {
        let period_idx = frames_received / GOLDEN_PERIOD_FRAMES;
        let stride = self.periodic_stride.max(1);
        if !period_idx.is_multiple_of(stride) {
            return;
        }
        if self.periodic.len() >= MAX_PERIODIC_GOLDEN_STASH {
            // Stashed indices are stride, 2*stride, ...: keep the odd positions (the multiples
            // of 2*stride) so the survivors line up with the doubled stride.
            let mut pos = 0usize;
            self.periodic.retain(|_| {
                pos += 1;
                pos.is_multiple_of(2)
            });
            self.periodic_stride = stride * 2;
            if !period_idx.is_multiple_of(self.periodic_stride) {
                return;
            }
        }
        self.periodic.push(clone_golden_frame(frame));
    }

    /// Drain every stashed frame (periodic first, final last).
    fn take_all(&mut self) -> Vec<VideoFrame> {
        let mut frames = std::mem::take(&mut self.periodic);
        if let Some(final_frame) = self.final_frame.take() {
            frames.push(final_frame);
        } else if let Some(latest) = self.latest_frame.take() {
            frames.push(latest);
        }
        self.latest_frame = None;
        frames
    }
}

/// Snapshot a decoded frame so it outlives the decode callback. GPU backings are retained, not
/// copied: a `CVPixelBuffer` is `CFRetain`ed (VideoToolbox's pool cannot recycle it while held,
/// and the `IOSurface` stays valid after the decompression session is torn down) and a Linux
/// `DMA-BUF` frame clones its `Arc` to the owning GStreamer sample. CPU NV12 planes are copied
/// (one memcpy of ~1.5 bytes/pixel), still far cheaper than readback + scoring.
fn clone_golden_frame(frame: &VideoFrame) -> VideoFrame {
    let backing = match &frame.backing {
        FrameBacking::CpuNv12(buf) => FrameBacking::CpuNv12(buf.clone()),
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        FrameBacking::MacPixelBuffer(pb) => FrameBacking::MacPixelBuffer(pb.clone()),
        #[cfg(target_os = "linux")]
        FrameBacking::LinuxDmabuf(dma) => FrameBacking::LinuxDmabuf(dma.clone()),
    };
    VideoFrame {
        frame_id: frame.frame_id,
        width: frame.width,
        height: frame.height,
        pixel_format: frame.pixel_format,
        matrix: frame.matrix,
        is_keyframe: frame.is_keyframe,
        capture_ts_us: frame.capture_ts_us,
        decode_done_us: frame.decode_done_us,
        backing,
    }
}

impl HeadlessSessionSink {
    fn new() -> Self {
        Self {
            handle: OnceLock::new(),
            pinned_handle: OnceLock::new(),
            connected: AtomicBool::new(false),
            disconnected: AtomicBool::new(false),
            host_streaming: AtomicBool::new(false),
            frames_received: AtomicU64::new(0),
            frames_presented: AtomicU64::new(0),
            first_connected_ts_us: AtomicU64::new(0),
            first_frame_ts_us: AtomicU64::new(0),
            first_decode_done_ts_us: AtomicU64::new(0),
            frame_width: AtomicU32::new(0),
            frame_height: AtomicU32::new(0),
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
            readback_mode: ReadbackMode::Off,
            high_entropy_synthetic: false,
            code_scroll_hold: false,
            pixel_hover: None,
            capture_golden_now: AtomicBool::new(false),
            golden_captured: AtomicBool::new(false),
            readback_overhead_us: AtomicU64::new(0),
            visual_score: Mutex::new(None),
            readback_error: Mutex::new(None),
            golden_stash: Mutex::new(GoldenStash::default()),
            recorder: None,
            #[cfg(feature = "gpu-bench")]
            gpu: None,
        }
    }

    /// Viewer sink running the visual oracle in `readback_mode`.
    fn new_viewer(readback_mode: ReadbackMode) -> Self {
        let mut sink = Self::new();
        sink.readback_mode = readback_mode;
        sink
    }

    fn with_high_entropy_synthetic(mut self, enabled: bool) -> Self {
        self.high_entropy_synthetic = enabled;
        self
    }

    fn with_code_scroll_hold(mut self, enabled: bool) -> Self {
        self.code_scroll_hold = enabled;
        self
    }

    fn with_mp4_recorder(mut self, path: Option<PathBuf>, target_fps: u32) -> Self {
        if let Some(path) = path {
            self.recorder = Some(mp4_recorder::Mp4Recorder::start(path, target_fps));
        }
        self
    }

    /// Initialize the headless GPU renderer ONCE before the session starts so device creation
    /// never counts toward `readback_overhead_us`.
    #[cfg(feature = "gpu-bench")]
    fn with_gpu(mut self, rt: &tokio::runtime::Runtime) -> Self {
        match rt.block_on(plugged_in_wgpu::HeadlessVideoRenderer::new()) {
            Ok(renderer) => self.gpu = Some(Mutex::new(renderer)),
            Err(e) => eprintln!(
                "session-e2e: headless GPU renderer unavailable ({e:?}); using CPU NV12 readback"
            ),
        }
        self
    }

    fn bind_handle(&self, handle: ScreenShareHandle) {
        let _ = self.handle.set(handle);
    }

    fn bind_pinned_handle(&self, handle: PinnedViewerHandle) {
        let _ = self.pinned_handle.set(handle);
    }

    fn report_presented(&self, frame_id: u32, present_ts_us: u64) {
        if let Some(h) = self.pinned_handle.get() {
            h.frame_presented(frame_id, present_ts_us);
        } else if let Some(h) = self.handle.get() {
            h.frame_presented(frame_id, present_ts_us);
        }
    }

    /// Count a non-warm-up frame; returns the new received count.
    fn note_frame(&self, width: u32, height: u32) -> u64 {
        let n = self.frames_received.fetch_add(1, Ordering::Relaxed) + 1;
        if n == 1 {
            let _ = self.first_frame_ts_us.compare_exchange(
                0,
                now_monotonic_us(),
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
        }
        if width > 0 && height > 0 {
            self.frame_width.store(width, Ordering::Relaxed);
            self.frame_height.store(height, Ordering::Relaxed);
        }
        n
    }

    fn record_first_decode_done(&self, decode_done_us: u64) {
        let ts = if decode_done_us > 0 {
            decode_done_us
        } else {
            now_monotonic_us()
        };
        let _ = self.first_decode_done_ts_us.compare_exchange(
            0,
            ts,
            Ordering::AcqRel,
            Ordering::Relaxed,
        );
    }

    fn golden_due(&self, frames_received: u64) -> bool {
        let final_requested = self.capture_golden_now.load(Ordering::Acquire)
            && !self.golden_captured.load(Ordering::Acquire);
        match self.readback_mode {
            ReadbackMode::Off => false,
            ReadbackMode::FinalFrameOnly => final_requested,
            ReadbackMode::PeriodicGolden => {
                final_requested || frames_received.is_multiple_of(GOLDEN_PERIOD_FRAMES)
            }
        }
    }

    fn set_readback_error(&self, msg: String) {
        if let Ok(mut g) = self.readback_error.lock() {
            *g = Some(msg);
        }
    }

    fn readback_rgba(&self, frame: &VideoFrame) -> Result<Vec<u8>, String> {
        #[cfg(feature = "gpu-bench")]
        if let Some(gpu) = &self.gpu
            && let Ok(mut renderer) = gpu.lock()
            && renderer.render_frame(frame).is_ok()
            && let Ok(rgba) = renderer.readback_rgba()
        {
            return Ok(rgba);
        }
        frame
            .with_nv12_planes(plugged_in_media::nv12_to_rgba_bt709)
            .map_err(|e| format!("NV12 readback failed: {e}"))
    }

    /// Stash a golden frame on the decode thread (no readback, no scoring). A requested
    /// final frame marks `golden_captured` immediately so the final-frame wait returns as soon
    /// as the frame is held; scoring happens in [`Self::finalize_goldens`].
    fn stash_golden(&self, frames_received: u64, frame: &VideoFrame) {
        let final_requested = self.capture_golden_now.load(Ordering::Acquire)
            && !self.golden_captured.load(Ordering::Acquire);
        let Ok(mut stash) = self.golden_stash.lock() else {
            return;
        };
        if final_requested {
            stash.final_frame = Some(clone_golden_frame(frame));
            drop(stash);
            self.golden_captured.store(true, Ordering::Release);
        } else if self.readback_mode == ReadbackMode::PeriodicGolden {
            stash.push_periodic(frames_received, frame);
        }
    }

    /// Score every stashed golden frame. Call only after the viewer decode loop has exited and
    /// before viewer `SessionMeta` is emitted. Idempotent: the stash is drained.
    fn finalize_goldens(&self) {
        if let Some(rec) = &self.recorder {
            match rec.finish() {
                Ok(summary) => eprintln!(
                    "session-e2e: recorded {} ({}x{}, {} frames / {} unique)",
                    summary.path.display(),
                    summary.width,
                    summary.height,
                    summary.frames_written,
                    summary.unique_frames
                ),
                Err(err) => eprintln!("session-e2e: --record-mp4 error: {err}"),
            }
        }
        let frames = match self.golden_stash.lock() {
            Ok(mut stash) => stash.take_all(),
            Err(_) => return,
        };
        let total = frames.len();
        for (idx, frame) in frames.iter().enumerate() {
            self.score_golden(frame, idx + 1 == total);
        }
    }

    /// Golden-pair readback + static visual score for one stashed frame.
    fn score_golden(&self, frame: &VideoFrame, is_final: bool) {
        let (w, h) = (frame.width, frame.height);
        if w < 320 || h < 240 || !w.is_multiple_of(2) || !h.is_multiple_of(2) {
            self.set_readback_error(format!("frame {w}x{h} too small for golden-pair scoring"));
            return;
        }
        let t0 = Instant::now();
        let rgba = self.readback_rgba(frame);
        let overhead_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.readback_overhead_us
            .fetch_max(overhead_us, Ordering::Relaxed);
        match rgba {
            Ok(test_rgba) => {
                let result = if self.pixel_hover.is_some() {
                    pixel_hover::score(&test_rgba, w, h, frame.frame_id)
                } else if self.code_scroll_hold {
                    let require_scrolled =
                        is_final && self.frames_received.load(Ordering::Relaxed) > 1;
                    score_code_scroll_golden(&test_rgba, w, h, require_scrolled)
                } else {
                    let (_, ref_rgba) = if self.high_entropy_synthetic {
                        generate_high_entropy_test_card_with_format(
                            w,
                            h,
                            frame.frame_id,
                            PixelFormat::Nv12,
                        )
                    } else {
                        generate_test_card_with_format(w, h, frame.frame_id, PixelFormat::Nv12)
                    };
                    oracles::score_static_visual_quality(
                        &ref_rgba,
                        &test_rgba,
                        w,
                        h,
                        frame.frame_id,
                    )
                };
                match result {
                    Ok(score) => {
                        if let Ok(mut g) = self.visual_score.lock() {
                            *g = Some(match g.take() {
                                Some(previous) => previous.worst_with(&score),
                                None => score,
                            });
                        }
                    }
                    Err(e) => self.set_readback_error(format!("visual scoring failed: {e}")),
                }
            }
            Err(e) => self.set_readback_error(e),
        }
    }

    fn visual_score(&self) -> Option<StaticVisualScore> {
        self.visual_score.lock().ok().and_then(|g| g.clone())
    }
}

impl ScreenShareHost for HeadlessSessionSink {
    fn on_video_frame(&self, frame: &VideoFrame, is_warmup: bool) -> FramePresentation {
        if !is_warmup {
            let n = self.note_frame(frame.width, frame.height);
            if n == 1 {
                self.record_first_decode_done(frame.decode_done_us);
            }
            if let Some(evidence) = &self.pixel_hover {
                let start = Instant::now();
                let result = self
                    .readback_rgba(frame)
                    .and_then(|rgba| pixel_hover::observe(&rgba, frame.width, frame.height));
                self.readback_overhead_us.fetch_max(
                    u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX),
                    Ordering::Relaxed,
                );
                match result {
                    Ok(stamp) => evidence.record(frame.frame_id, stamp),
                    Err(err) => self.set_readback_error(format!("frame {}: {err}", frame.frame_id)),
                }
            }
            self.report_presented(frame.frame_id, now_monotonic_us());
            if let Some(rec) = &self.recorder {
                rec.submit(clone_golden_frame(frame));
            }
            if self.code_scroll_hold
                && self.readback_mode != ReadbackMode::Off
                && let Ok(mut stash) = self.golden_stash.lock()
            {
                stash.latest_frame = Some(clone_golden_frame(frame));
            }
            if self.golden_due(n) {
                // Stash only; readback + SSIM/PSNR run after the decode loop exits.
                self.stash_golden(n, frame);
            }
        }
        FramePresentation {
            presented: true,
            zero_copy: frame.is_gpu_backed(),
            used_nv12_renderer: false,
            gpu_ms: 0.0,
        }
    }

    fn on_surface_rendered(&self, frame_id: u32, width: u32, height: u32, decode_done_us: u64) {
        let n = self.note_frame(width, height);
        if n == 1 {
            self.record_first_decode_done(decode_done_us);
        }
        self.report_presented(frame_id, now_monotonic_us());
    }

    fn presented_frame_count(&self) -> Option<u64> {
        Some(self.frames_presented.load(Ordering::Relaxed))
    }

    fn on_frame_presented(&self, _frame_id: u32, _present_ts_us: u64) {
        self.frames_presented.fetch_add(1, Ordering::Relaxed);
    }

    fn on_peer_connected(&self, _peer_addr: SocketAddr) {
        if self.first_connected_ts_us.load(Ordering::Relaxed) == 0 {
            let _ = self.first_connected_ts_us.compare_exchange(
                0,
                now_monotonic_us().max(1),
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
        }
        self.connected.store(true, Ordering::SeqCst);
    }

    fn on_peer_disconnected(&self, _listen_addr: SocketAddr) {
        self.disconnected.store(true, Ordering::SeqCst);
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
        self.last_rtt_bits
            .store(rtt_ms.to_bits(), Ordering::Relaxed);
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

/// Score a decoded `code_scroll_hold` frame by extracting `content_id` from its barcode
/// (independent of wire `frame_id`, so static-hold refinement P-frames match their exact source).
/// When `require_scrolled` is true (final settled frame of a multi-frame run), a frozen frame
/// stuck at `content_id <= 1` fails `barcode_ok`.
fn score_code_scroll_golden(
    test_rgba: &[u8],
    w: u32,
    h: u32,
    require_scrolled: bool,
) -> Result<StaticVisualScore, String> {
    let Some(content_id) = decode_barcode_rgba(test_rgba, w, h) else {
        return Err("code_scroll_hold barcode decode failed".to_owned());
    };
    let expected_id = if content_id == 0 || (require_scrolled && content_id <= 1) {
        2
    } else {
        content_id
    };
    let ref_rgba = render_code_scroll_rgba(w, h, content_id);
    let mut score = oracles::score_static_visual_quality(&ref_rgba, test_rgba, w, h, expected_id)?;
    // `CodeScrollHoldCard` places its 32 px BT.709 color bar reference along the bottom
    // (outside `text_region_rows`), matching `HoverHighlightCard`.
    let bar_h = 32u32.min(h / 6);
    let bar_cy = h.saturating_sub(bar_h / 2).min(h.saturating_sub(1));
    let bar_w = w / plugged_in_media::COLOR_BARS.len() as u32;
    score.color_bar_max_err = plugged_in_media::COLOR_BARS
        .iter()
        .enumerate()
        .map(|(i, &(_, r, g, b))| {
            let cx = i as u32 * bar_w + bar_w / 2;
            let off = ((bar_cy * w + cx) * 4) as usize;
            test_rgba[off]
                .abs_diff(r)
                .max(test_rgba[off + 1].abs_diff(g))
                .max(test_rgba[off + 2].abs_diff(b))
        })
        .max()
        .unwrap_or_default();
    Ok(score)
}

#[cfg(target_os = "linux")]
async fn run_code_scroll_host(config: PinnedHostConfig) -> Result<(), String> {
    let mut card: Option<plugged_in_media::CodeScrollHoldCard> = None;
    let mut tick: u32 = 0;
    config
        .run_synthetic_benchmark(move |w, h, _frame_id| {
            let generator = match &mut card {
                Some(existing) if existing.width() == w && existing.height() == h => existing,
                slot => slot.insert(plugged_in_media::CodeScrollHoldCard::new(w, h)),
            };
            let (_, buf) = generator.render_tick_nv12_owned(tick);
            tick = tick.wrapping_add(1);
            buf
        })
        .await
}

#[cfg(not(target_os = "linux"))]
async fn run_code_scroll_host(config: PinnedHostConfig) -> Result<(), String> {
    let _ = config;
    Err("--workload code_scroll_hold host synthesis currently requires Linux (`PinnedHostConfig::run_synthetic_benchmark` is Linux-only until wired on macOS)".to_owned())
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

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

fn write_scorecard_with_startup(
    path: &Path,
    scorecard: &Scorecard,
    startup: Option<&StartupStageBreakdown>,
) -> Result<(), String> {
    ensure_parent_dir(path)?;
    let json = if let Some(stages) = startup.filter(|s| !s.is_empty()) {
        let mut val = serde_json::to_value(scorecard)
            .map_err(|e| format!("failed to serialize scorecard: {e}"))?;
        if let Some(obj) = val.as_object_mut() {
            let stages_val = serde_json::to_value(stages)
                .map_err(|e| format!("failed to serialize startup stages: {e}"))?;
            obj.insert("ttff_stages".to_owned(), stages_val);
        }
        serde_json::to_string_pretty(&val)
            .map_err(|e| format!("failed to serialize scorecard: {e}"))?
    } else {
        serde_json::to_string_pretty(scorecard)
            .map_err(|e| format!("failed to serialize scorecard: {e}"))?
    };
    fs::write(path, json).map_err(|e| format!("failed to write '{}': {e}", path.display()))
}

fn build_runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .thread_name("session-e2e-pinned")
        .build()
        .map_err(|e| format!("failed to start tokio runtime: {e}"))
}

fn wait_until(deadline: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + deadline;
    while Instant::now() < end {
        if cond() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    cond()
}

fn future_unix_s(ttl_s: u64) -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
        + ttl_s
}

fn elapsed_ms_since_us(start_us: u64, end_us: u64) -> f64 {
    if end_us <= start_us {
        return 0.0;
    }
    (end_us - start_us) as f64 / 1_000.0
}

/// Wait until every other owner of `hub` (viewer thread, host streamer tasks) has released it,
/// then drop it so the JSONL trace writer flushes and joins.
fn close_telemetry_hub(hub: Arc<TelemetryHub>, label: &str) {
    let closed = wait_until(Duration::from_secs(5), || Arc::strong_count(&hub) <= 1);
    if !closed {
        eprintln!(
            "session-e2e: {label} telemetry still shared ({} owners); trace may be truncated",
            Arc::strong_count(&hub)
        );
    }
    hub.flush_and_drain();
    drop(hub);
}

fn open_trace_hub(path: Option<&Path>) -> Result<Arc<TelemetryHub>, String> {
    match path {
        Some(p) => {
            ensure_parent_dir(p)?;
            TelemetryHub::with_trace_out(p).map(Arc::new)
        }
        None => Ok(Arc::new(TelemetryHub::in_memory())),
    }
}

fn print_pinned_ready(
    role: &str,
    control_node_id: NodeId,
    media_node_id: NodeId,
    control_addr: SocketAddr,
    media_addr: SocketAddr,
) -> Result<(), String> {
    let payload = serde_json::json!({
        "role": role,
        "control_node_id": control_node_id.to_hex(),
        "media_node_id": media_node_id.to_hex(),
        "control_addr": control_addr.to_string(),
        "media_addr": media_addr.to_string(),
    });
    let mut out = std::io::stdout().lock();
    writeln!(out, "{PINNED_READY_PREFIX}{payload}")
        .and_then(|()| out.flush())
        .map_err(|e| format!("failed to print PINNED_READY: {e}"))
}

fn read_grant_from_stdin() -> Result<ViewerSessionGrant, String> {
    let mut line = String::new();
    let n = std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| format!("failed to read ViewerSessionGrant from stdin: {e}"))?;
    if n == 0 {
        return Err("stdin closed before a ViewerSessionGrant line arrived".to_owned());
    }
    serde_json::from_str(line.trim()).map_err(|e| format!("invalid ViewerSessionGrant JSON: {e}"))
}

// ---------------------------------------------------------------------------
// Workload drivers (legacy `ScreenShareHandle` and pinned `PinnedViewerHandle`)
// ---------------------------------------------------------------------------

/// Viewer-side input sink shared by both session stacks.
trait InputForwarder {
    fn forward(&self, ev: InputEvent);
    fn release_all(&self);
}

impl InputForwarder for ScreenShareHandle {
    fn forward(&self, ev: InputEvent) {
        self.send(SessionCommand::ForwardInput(ev));
    }

    fn release_all(&self) {
        self.release_all_now();
    }
}

impl InputForwarder for PinnedViewerHandle {
    fn forward(&self, ev: InputEvent) {
        self.forward_input(ev);
    }

    fn release_all(&self) {
        self.release_all_now();
    }
}

/// Inputs driven by one workload run.
#[derive(Debug, Clone, Copy, Default)]
struct DriveOutcome {
    inputs_sent: u64,
    last_seq: u64,
    hover_stimuli: u64,
}

struct TimedInputStep {
    ts_ms: u32,
    step: WorkloadStep,
}

fn quantize_norm(v: f32) -> i32 {
    (f64::from(v.clamp(0.0, 1.0)) * 65_535.0).round() as i32
}

fn drive_workload_inputs(
    handle: &dyn InputForwarder,
    workload: &str,
    duration_s: u64,
) -> Result<DriveOutcome, String> {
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
                handle.forward(InputEvent::new(
                    seq,
                    ts_us,
                    InputKind::MouseAbs,
                    0,
                    quantize_norm(x_norm),
                    quantize_norm(y_norm),
                ));
            }
            WorkloadStep::MouseButton {
                button, pressed, ..
            } => {
                seq = seq.wrapping_add(1);
                sent_any_key_or_btn = true;
                handle.forward(InputEvent::new(
                    seq,
                    ts_us,
                    InputKind::MouseButton,
                    u16::from(button),
                    i32::from(pressed),
                    0,
                ));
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
                handle.forward(InputEvent::new(seq, ts_us, kind, hid_usage, 0, 0));
            }
            WorkloadStep::ScrollContinuous { dx, dy, .. } => {
                seq = seq.wrapping_add(1);
                handle.forward(InputEvent::new(
                    seq,
                    ts_us,
                    InputKind::ScrollContinuous,
                    0,
                    i32::from(dx),
                    i32::from(dy),
                ));
            }
            WorkloadStep::ReleaseAll { .. } => {
                handle.release_all();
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
        handle.release_all();
    }
    Ok(DriveOutcome {
        inputs_sent: seq,
        last_seq: seq,
        hover_stimuli: 0,
    })
}

/// Register one sent hover stimulus as a tagged viewer `InputTrace` side record. `seq: 0` keeps
/// it out of `viewer_inputs` (the pinned viewer already traces the real `seq = stimulus_id`).
fn emit_hover_stimulus_trace(
    tele: &TelemetryHub,
    stimulus_id: u64,
    ts_us: u64,
    zone: u16,
    x_norm: f32,
    y_norm: f32,
) {
    tele.emit_trace_event(
        TraceEvent::new(
            ts_us,
            TraceRole::Viewer,
            TraceEventKind::InputTrace {
                seq: 0,
                kind: "MouseAbs".to_owned(),
                key_code: 0,
                os_event_ts_us: ts_us,
                ui_rx_us: ts_us,
                tx_us: ts_us,
                host_rx_us: 0,
                host_inject_us: 0,
            },
        )
        .with_tag("stimulus_id", stimulus_id.to_string())
        .with_tag("hover_zone", zone.to_string())
        .with_tag("x_norm", format!("{x_norm:.6}"))
        .with_tag("y_norm", format!("{y_norm:.6}")),
    );
}

/// Drive discrete unique-ID hover stimuli (`stimulus_id == input seq`), then one balanced
/// `KeyDown(0x04)` + `KeyUp(0x04)` + `ReleaseAll` probe once the last stimulus has had
/// [`HOVER_FINAL_SETTLE`] to be echoed (so it never overwrites the last hover echo early).
fn drive_hover_stimuli(
    handle: &dyn InputForwarder,
    tele: Option<&TelemetryHub>,
    duration_s: u64,
    interval_ms: u32,
) -> DriveOutcome {
    let dur_u32 = duration_s.min(u64::from(u32::MAX)) as u32;
    let schedule = oracles::generate_hover_stimuli_schedule(dur_u32, interval_ms);
    let total_dur = Duration::from_secs(duration_s);
    let start = Instant::now();
    let mut out = DriveOutcome::default();
    let mut last_stimulus_at = start;

    for (ts_ms, stimulus_id, zone, x_norm, y_norm) in schedule {
        let target = Duration::from_millis(u64::from(ts_ms));
        if let Some(wait) = target.checked_sub(start.elapsed()) {
            std::thread::sleep(wait);
        }
        let ts_us = now_monotonic_us();
        handle.forward(InputEvent::new(
            stimulus_id,
            ts_us,
            InputKind::MouseAbs,
            0,
            quantize_norm(x_norm),
            quantize_norm(y_norm),
        ));
        if let Some(t) = tele {
            emit_hover_stimulus_trace(t, stimulus_id, ts_us, zone, x_norm, y_norm);
        }
        last_stimulus_at = Instant::now();
        out.inputs_sent += 1;
        out.hover_stimuli += 1;
        out.last_seq = stimulus_id;
    }

    let settle_until = (last_stimulus_at + HOVER_FINAL_SETTLE).max(start + total_dur);
    if let Some(wait) = settle_until.checked_duration_since(Instant::now()) {
        std::thread::sleep(wait);
    }

    let key_down_seq = out.last_seq + 1;
    let key_up_seq = out.last_seq + 2;
    handle.forward(InputEvent::new(
        key_down_seq,
        now_monotonic_us(),
        InputKind::KeyDown,
        0x04,
        1,
        0,
    ));
    std::thread::sleep(Duration::from_millis(20));
    handle.forward(InputEvent::new(
        key_up_seq,
        now_monotonic_us(),
        InputKind::KeyUp,
        0x04,
        0,
        0,
    ));
    handle.release_all();
    out.inputs_sent += 2;
    out.last_seq = key_up_seq;
    out
}

fn drive_viewer_inputs(
    handle: &dyn InputForwarder,
    tele: Option<&TelemetryHub>,
    cfg: &SessionE2eConfig,
    duration_s: u64,
) -> Result<DriveOutcome, String> {
    if cfg.workload == HOVER_WORKLOAD {
        Ok(drive_hover_stimuli(
            handle,
            tele,
            duration_s,
            cfg.hover_interval_ms,
        ))
    } else if cfg.workload == CODE_SCROLL_HOLD_WORKLOAD {
        std::thread::sleep(Duration::from_secs(duration_s));
        Ok(DriveOutcome::default())
    } else {
        drive_workload_inputs(handle, &cfg.workload, duration_s)
    }
}

// ---------------------------------------------------------------------------
// SessionMeta (network path, handshake, env_state, visual oracle tags)
// ---------------------------------------------------------------------------

/// Host-clock startup stage breakdown for TTFF attribution (all `*_ms` anchored strictly on
/// the host monotonic clock at `handshake_start_us`; never conflated with viewer timestamps).
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct HostStartupStages {
    /// Host time spent invoking `PrestartedMonitorCapture::try_start` before leg establishment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_prestart_capture_ms: Option<f64>,
    /// Host monotonic ms from `PINNED_READY` until both `VO` and `VI` legs finished binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_legs_bound_ms: Option<f64>,
    /// Host monotonic ms from `PINNED_READY` until raw capture ingress of active frame #1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_first_capture_ms: Option<f64>,
    /// Host monotonic ms from `PINNED_READY` until hardware encode of active frame #1 completed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_first_frame_encoded_ms: Option<f64>,
    /// Host monotonic ms from `PINNED_READY` until all QUIC slices of frame #1 finished TX.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_first_frame_tx_done_ms: Option<f64>,
    /// Hardware encode duration (`stages_us["encode"]`) of active frame #1 on the host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_first_frame_encode_stage_ms: Option<f64>,
    /// Raw encoded HVCC bitstream size (bytes) of the first active frame / IDR.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_first_idr_wire_bytes: Option<u32>,
    /// Post-packetizer wire size including FEC parity slices (bytes) of the first active IDR.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_first_idr_wire_with_fec_bytes: Option<u32>,
}

impl HostStartupStages {
    fn is_empty(&self) -> bool {
        self.host_prestart_capture_ms.is_none()
            && self.host_legs_bound_ms.is_none()
            && self.host_first_capture_ms.is_none()
            && self.host_first_frame_encoded_ms.is_none()
            && self.host_first_frame_tx_done_ms.is_none()
            && self.host_first_frame_encode_stage_ms.is_none()
            && self.host_first_idr_wire_bytes.is_none()
            && self.host_first_idr_wire_with_fec_bytes.is_none()
    }

    fn needs_first_frame_data(&self) -> bool {
        self.host_first_frame_encoded_ms.is_none() || self.host_first_idr_wire_bytes.is_none()
    }

    /// Populate first-frame host stages once from host-domain `FrameHost` flight records.
    fn fill_from_events(&mut self, events: &[TraceEvent], host_origin_us: u64) {
        if host_origin_us == 0 {
            return;
        }
        let first = events.iter().find(|ev| {
            ev.role == TraceRole::Host
                && matches!(
                    ev.event,
                    TraceEventKind::FrameHost {
                        frame_id,
                        is_idle_keepalive: false,
                        ..
                    } if frame_id >= 1
                )
        });
        let Some(ev) = first else {
            return;
        };
        let TraceEventKind::FrameHost {
            wire_bytes,
            wire_with_fec_bytes,
            source_pts_us,
            ..
        } = &ev.event
        else {
            return;
        };
        if self.host_first_capture_ms.is_none() && *source_pts_us >= host_origin_us {
            self.host_first_capture_ms = Some(elapsed_ms_since_us(host_origin_us, *source_pts_us));
        }
        let ch_queue_us = ev
            .stages_us
            .get(host_stages::CHANNEL_QUEUE)
            .copied()
            .unwrap_or(0);
        let quic_tx_us = ev
            .stages_us
            .get(host_stages::QUIC_SLICE_TX)
            .copied()
            .unwrap_or(0);
        let enc_done_us = ev
            .ts_us
            .saturating_sub(quic_tx_us)
            .saturating_sub(ch_queue_us);
        if self.host_first_frame_encoded_ms.is_none() && enc_done_us >= host_origin_us {
            self.host_first_frame_encoded_ms =
                Some(elapsed_ms_since_us(host_origin_us, enc_done_us));
        }
        if self.host_first_frame_tx_done_ms.is_none() && ev.ts_us >= host_origin_us {
            self.host_first_frame_tx_done_ms = Some(elapsed_ms_since_us(host_origin_us, ev.ts_us));
        }
        if self.host_first_frame_encode_stage_ms.is_none()
            && let Some(enc_us) = ev.stages_us.get(host_stages::ENCODE).copied()
        {
            self.host_first_frame_encode_stage_ms = Some(enc_us as f64 / 1_000.0);
        }
        if self.host_first_idr_wire_bytes.is_none() && *wire_bytes > 0 {
            self.host_first_idr_wire_bytes = Some(*wire_bytes);
        }
        if self.host_first_idr_wire_with_fec_bytes.is_none() && *wire_with_fec_bytes > 0 {
            self.host_first_idr_wire_with_fec_bytes = Some(*wire_with_fec_bytes);
        }
    }
}

/// Viewer-clock startup stage breakdown for TTFF attribution (all `*_ms` measured strictly on
/// the viewer monotonic clock; never conflated with host timestamps).
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct ViewerStartupStages {
    /// Viewer monotonic ms waiting from `PINNED_READY` until `ViewerSessionGrant` arrived.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewer_grant_ready_ms: Option<f64>,
    /// Viewer monotonic ms from grant launch until both `VO` and `VI` legs bound (`on_peer_connected`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewer_legs_bound_ms: Option<f64>,
    /// Viewer monotonic ms from grant launch until the first `VI` media slice of frame #1 arrived.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewer_first_slice_received_ms: Option<f64>,
    /// Viewer wire arrival span (`wire_first_to_last_slice`) for active frame #1 in ms.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewer_first_wire_span_ms: Option<f64>,
    /// Viewer monotonic ms from grant launch until hardware decode of frame #1 completed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewer_first_frame_decoded_ms: Option<f64>,
    /// Viewer hardware decode duration (`stages_us["decode"]`) for active frame #1 in ms.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewer_first_decode_stage_ms: Option<f64>,
}

impl ViewerStartupStages {
    fn is_empty(&self) -> bool {
        self.viewer_grant_ready_ms.is_none()
            && self.viewer_legs_bound_ms.is_none()
            && self.viewer_first_slice_received_ms.is_none()
            && self.viewer_first_wire_span_ms.is_none()
            && self.viewer_first_frame_decoded_ms.is_none()
            && self.viewer_first_decode_stage_ms.is_none()
    }

    fn needs_first_frame_data(&self) -> bool {
        self.viewer_first_slice_received_ms.is_none()
            || self.viewer_first_frame_decoded_ms.is_none()
    }

    /// Populate first-frame viewer stages once from viewer-domain `FrameViewer` flight records.
    fn fill_from_events(&mut self, events: &[TraceEvent], viewer_origin_us: u64) {
        if viewer_origin_us == 0 {
            return;
        }
        let first = events.iter().find(|ev| {
            ev.role == TraceRole::Viewer
                && matches!(
                    ev.event,
                    TraceEventKind::FrameViewer { frame_id, .. } if frame_id >= 1
                )
        });
        let Some(ev) = first else {
            return;
        };
        let TraceEventKind::FrameViewer {
            viewer_first_slice_us,
            viewer_present_call_us,
            ..
        } = &ev.event
        else {
            return;
        };
        if self.viewer_first_slice_received_ms.is_none()
            && *viewer_first_slice_us >= viewer_origin_us
        {
            self.viewer_first_slice_received_ms = Some(elapsed_ms_since_us(
                viewer_origin_us,
                *viewer_first_slice_us,
            ));
        }
        if self.viewer_first_wire_span_ms.is_none()
            && let Some(wire_us) = ev
                .stages_us
                .get(viewer_stages::WIRE_FIRST_TO_LAST_SLICE)
                .copied()
        {
            self.viewer_first_wire_span_ms = Some(wire_us as f64 / 1_000.0);
        }
        if self.viewer_first_decode_stage_ms.is_none()
            && let Some(dec_us) = ev.stages_us.get(viewer_stages::DECODE).copied()
        {
            self.viewer_first_decode_stage_ms = Some(dec_us as f64 / 1_000.0);
        }
        if self.viewer_first_frame_decoded_ms.is_none() {
            let gpu_us = ev
                .stages_us
                .get(viewer_stages::GPU_UPLOAD)
                .copied()
                .unwrap_or(0);
            let present_us = ev
                .stages_us
                .get(viewer_stages::TO_PRESENT_CALL)
                .copied()
                .unwrap_or(0);
            let dec_done_us = viewer_present_call_us
                .saturating_sub(present_us)
                .saturating_sub(gpu_us);
            if dec_done_us >= viewer_origin_us {
                self.viewer_first_frame_decoded_ms =
                    Some(elapsed_ms_since_us(viewer_origin_us, dec_done_us));
            }
        }
    }
}

/// Optional additive TTFF stage breakdown split strictly by clock domain (`host` vs `viewer`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct StartupStageBreakdown {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<HostStartupStages>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewer: Option<ViewerStartupStages>,
}

impl StartupStageBreakdown {
    fn is_empty(&self) -> bool {
        self.host.as_ref().is_none_or(HostStartupStages::is_empty)
            && self
                .viewer
                .as_ref()
                .is_none_or(ViewerStartupStages::is_empty)
    }
}

struct MetaTiming {
    handshake_ms: f64,
    time_to_first_frame_ms: f64,
    width: u32,
    height: u32,
}

fn session_meta_event(cfg: &SessionE2eConfig, role: TraceRole, timing: &MetaTiming) -> TraceEvent {
    let network_path_json = serde_json::to_string(&cfg.transport.network_path())
        .unwrap_or_else(|_| r#"{"kind":"direct_lan"}"#.to_owned());
    let (width, height) = if timing.width > 0 && timing.height > 0 {
        (timing.width, timing.height)
    } else {
        (1920, 1080)
    };
    TraceEvent::new(
        now_monotonic_us(),
        role,
        TraceEventKind::SessionMeta {
            git_sha: String::new(),
            os: std::env::consts::OS.to_owned(),
            codec: "hevc".to_owned(),
            source: cfg.source.label().to_owned(),
            width,
            height,
            target_fps: if cfg.pinned {
                cfg.pinned_video_capability().max_fps
            } else {
                60
            },
            path_kind: cfg.transport.path_kind_slug().to_owned(),
            hybrid_pq: false,
            protocol: "seat-v2".to_owned(),
            sndbuf_bytes: 0,
            rcvbuf_bytes: 0,
            handshake_ms: timing.handshake_ms,
            time_to_first_frame_ms: timing.time_to_first_frame_ms,
        },
    )
    .with_tag("network_path_json", network_path_json)
    .with_tag("dial_direction", direction_slug(cfg.direction()))
}

const fn direction_slug(direction: ScreenDialDirection) -> &'static str {
    match direction {
        ScreenDialDirection::ViewerDialsHost => "viewer_dials_host",
        ScreenDialDirection::HostDialsViewer => "host_dials_viewer",
    }
}

fn emit_viewer_session_meta(
    tele: &TelemetryHub,
    cfg: &SessionE2eConfig,
    sink: &HeadlessSessionSink,
    bulk: &PinnedViewerBulkStats,
    timing: &MetaTiming,
    startup: &ViewerStartupStages,
) {
    let mut ev = session_meta_event(cfg, TraceRole::Viewer, timing)
        .with_tag("hover_timeout_ms", format!("{}", cfg.hover_timeout_ms))
        .with_tag("awdl_state", oracles::probe_local_awdl_state())
        .with_tag("viewer_thermal", oracles::probe_local_thermal_state())
        .with_tag("foreground", "true")
        .with_tag("readback_mode", cfg.readback_mode.as_str())
        .with_tag(
            "readback_overhead_us",
            sink.readback_overhead_us
                .load(Ordering::Relaxed)
                .to_string(),
        );
    if let Some(ms) = startup.viewer_grant_ready_ms {
        ev = ev.with_tag("viewer_grant_ready_ms", format!("{ms:.3}"));
    }
    if let Some(ms) = startup.viewer_legs_bound_ms {
        ev = ev.with_tag("viewer_legs_bound_ms", format!("{ms:.3}"));
    }
    if let Some(ms) = startup.viewer_first_slice_received_ms {
        ev = ev.with_tag("viewer_first_slice_received_ms", format!("{ms:.3}"));
    }
    if let Some(ms) = startup.viewer_first_wire_span_ms {
        ev = ev.with_tag("viewer_first_wire_span_ms", format!("{ms:.3}"));
    }
    if let Some(ms) = startup.viewer_first_frame_decoded_ms {
        ev = ev.with_tag("viewer_first_frame_decoded_ms", format!("{ms:.3}"));
    }
    if let Some(ms) = startup.viewer_first_decode_stage_ms {
        ev = ev.with_tag("viewer_first_decode_stage_ms", format!("{ms:.3}"));
    }
    if !startup.is_empty()
        && let Ok(json) = serde_json::to_string(startup)
    {
        ev = ev.with_tag("viewer_ttff_stages_json", json);
    }
    if cfg.pixel_hover {
        ev = ev.with_tag("pixel_hover_required", "true");
    }
    if cfg.source == HostSourceMode::Synthetic
        && cfg.readback_mode != ReadbackMode::Off
        && !cfg.use_null_decoder()
    {
        ev = ev.with_tag("visual_required", "true");
    }
    if let Some(v) = sink.visual_score() {
        ev = ev
            .with_tag("visual_psnr_db", v.psnr_db.to_string())
            .with_tag("visual_luma_psnr_db", format!("{:.4}", v.luma_psnr_db))
            .with_tag("visual_ssim", v.ssim.to_string())
            .with_tag(
                "visual_max_chroma_delta",
                format!("{:.4}", v.max_chroma_delta),
            )
            .with_tag(
                "visual_mean_chroma_delta",
                format!("{:.4}", v.mean_chroma_delta),
            )
            .with_tag(
                "visual_text_psnr_db",
                format!("{:.4}", v.text_region_psnr_db),
            )
            .with_tag("visual_text_ssim", format!("{:.6}", v.text_region_ssim))
            .with_tag("visual_color_bar_max_err", v.color_bar_max_err.to_string())
            .with_tag("visual_barcode_ok", v.barcode_ok.to_string());
    }
    if let Some(err) = sink.readback_error.lock().ok().and_then(|g| g.clone()) {
        ev = ev.with_tag("readback_error", err);
    }
    if cfg.bulk_target_bytes() > 0 {
        ev = with_bulk_common_tags(ev, cfg, bulk.completed())
            .with_tag("bulk_digest_ok", bulk.digest_ok().to_string())
            .with_counter("bulk_bytes_completed", bulk.bytes_completed())
            .with_counter("bulk_duration_ms", bulk.duration_us() / 1_000);
        if let Some(sha) = bulk.received_sha256() {
            ev = ev.with_tag("bulk_sha256", sha);
        }
    }
    tele.emit_trace_event(ev);
}

/// Tags + target counter shared by host and viewer bulk `SessionMeta`.
fn with_bulk_common_tags(ev: TraceEvent, cfg: &SessionE2eConfig, completed: bool) -> TraceEvent {
    ev.with_tag("bulk_paste_mib", cfg.bulk_paste_mib.to_string())
        .with_tag("bulk_yielding", cfg.bulk_yielding_slug())
        .with_tag("bulk_completed", completed.to_string())
        .with_counter("bulk_target_bytes", cfg.bulk_target_bytes() as u64)
}

fn emit_host_session_meta(
    tele: &TelemetryHub,
    cfg: &SessionE2eConfig,
    stats: &PinnedHostStats,
    timing: &MetaTiming,
    startup: &HostStartupStages,
) {
    let mut ev = session_meta_event(cfg, TraceRole::Host, timing)
        .with_tag("host_thermal", oracles::probe_local_thermal_state());
    if let Some(ms) = startup.host_prestart_capture_ms {
        ev = ev.with_tag("host_prestart_capture_ms", format!("{ms:.3}"));
    }
    if let Some(ms) = startup.host_legs_bound_ms {
        ev = ev.with_tag("host_legs_bound_ms", format!("{ms:.3}"));
    }
    if let Some(ms) = startup.host_first_capture_ms {
        ev = ev.with_tag("host_first_capture_ms", format!("{ms:.3}"));
    }
    if let Some(ms) = startup.host_first_frame_encoded_ms {
        ev = ev.with_tag("host_first_frame_encoded_ms", format!("{ms:.3}"));
    }
    if let Some(ms) = startup.host_first_frame_tx_done_ms {
        ev = ev.with_tag("host_first_frame_tx_done_ms", format!("{ms:.3}"));
    }
    if let Some(ms) = startup.host_first_frame_encode_stage_ms {
        ev = ev.with_tag("host_first_frame_encode_stage_ms", format!("{ms:.3}"));
    }
    if let Some(bytes) = startup.host_first_idr_wire_bytes {
        ev = ev.with_counter("host_first_idr_wire_bytes", u64::from(bytes));
    }
    if let Some(bytes) = startup.host_first_idr_wire_with_fec_bytes {
        ev = ev.with_counter("host_first_idr_wire_with_fec_bytes", u64::from(bytes));
    }
    if !startup.is_empty()
        && let Ok(json) = serde_json::to_string(startup)
    {
        ev = ev.with_tag("host_ttff_stages_json", json);
    }
    #[cfg(target_os = "macos")]
    {
        ev = ev
            .with_tag(
                "vt_hw_accel",
                if stats.vt_hw_accel.load(Ordering::Acquire) {
                    "true"
                } else {
                    "false"
                },
            )
            .with_tag(
                "vt_data_rate_limits_enabled",
                if stats.vt_data_rate_limits_enabled.load(Ordering::Acquire) {
                    "true"
                } else {
                    "false"
                },
            );
        let mult_milli = stats.vt_data_rate_limit_mult_milli.load(Ordering::Acquire);
        if mult_milli > 0 {
            ev = ev.with_tag(
                "vt_data_rate_limits_mult",
                format!("{:.3}", f64::from(mult_milli) / 1_000.0),
            );
        }
        if stats.vt_data_rate_limits_has_status.load(Ordering::Acquire) {
            ev = ev.with_tag(
                "vt_data_rate_limits_os_status",
                stats
                    .vt_data_rate_limits_os_status
                    .load(Ordering::Acquire)
                    .to_string(),
            );
        }
        let rb_bytes = stats
            .vt_data_rate_limits_readback_bytes
            .load(Ordering::Acquire);
        if rb_bytes > 0 {
            ev = ev
                .with_tag("vt_data_rate_limits_readback_bytes", rb_bytes.to_string())
                .with_tag(
                    "vt_data_rate_limits_readback_window_ms",
                    stats
                        .vt_data_rate_limits_readback_window_ms
                        .load(Ordering::Acquire)
                        .to_string(),
                );
        }
    }
    if cfg.bulk_target_bytes() > 0 {
        ev = with_bulk_common_tags(ev, cfg, stats.bulk_completed())
            .with_counter("bulk_bytes_sent", stats.bulk_bytes_sent())
            .with_counter("bulk_duration_ms", stats.bulk_duration_us() / 1_000)
            .with_counter("bulk_yield_events", stats.bulk_yield_events())
            .with_counter("bulk_total_yield_ms", stats.bulk_total_yield_us() / 1_000)
            .with_counter("bulk_chunks_sent", stats.bulk_chunks_sent());
    }
    tele.emit_trace_event(ev);
}

/// Host bulk summary fragment for the role summary line (empty when bulk is off).
fn host_bulk_summary(cfg: &SessionE2eConfig, stats: &PinnedHostStats) -> String {
    if cfg.bulk_target_bytes() == 0 {
        return String::new();
    }
    format!(
        ", bulk_paste_mib={}, bulk_yielding={}, bulk_completed={}, bulk_bytes_sent={}, bulk_duration_ms={}, bulk_yield_events={}, bulk_total_yield_ms={}, bulk_chunks_sent={}",
        cfg.bulk_paste_mib,
        cfg.bulk_yielding_slug(),
        stats.bulk_completed(),
        stats.bulk_bytes_sent(),
        stats.bulk_duration_us() / 1_000,
        stats.bulk_yield_events(),
        stats.bulk_total_yield_us() / 1_000,
        stats.bulk_chunks_sent(),
    )
}

/// Viewer bulk summary fragment for the role summary line (empty when bulk is off).
fn viewer_bulk_summary(cfg: &SessionE2eConfig, bulk: &PinnedViewerBulkStats) -> String {
    if cfg.bulk_target_bytes() == 0 {
        return String::new();
    }
    format!(
        ", bulk_paste_mib={}, bulk_yielding={}, bulk_completed={}, bulk_digest_ok={}, bulk_bytes_completed={}, bulk_duration_ms={}",
        cfg.bulk_paste_mib,
        cfg.bulk_yielding_slug(),
        bulk.completed(),
        bulk.digest_ok(),
        bulk.bytes_completed(),
        bulk.duration_us() / 1_000,
    )
}

/// Host TTFF startup stage summary fragment for the role summary line.
fn host_startup_summary(startup: &HostStartupStages) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    if let Some(ms) = startup.host_prestart_capture_ms {
        let _ = write!(out, ", host_prestart_capture_ms={ms:.1}");
    }
    if let Some(ms) = startup.host_legs_bound_ms {
        let _ = write!(out, ", host_legs_bound_ms={ms:.1}");
    }
    if let Some(ms) = startup.host_first_capture_ms {
        let _ = write!(out, ", host_first_capture_ms={ms:.1}");
    }
    if let Some(ms) = startup.host_first_frame_encoded_ms {
        let _ = write!(out, ", host_first_frame_encoded_ms={ms:.1}");
    }
    if let Some(bytes) = startup.host_first_idr_wire_bytes {
        let _ = write!(out, ", host_first_idr_wire_bytes={bytes}");
    }
    out
}

/// Viewer TTFF startup stage summary fragment for the role summary line.
fn viewer_startup_summary(startup: &ViewerStartupStages) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    if let Some(ms) = startup.viewer_grant_ready_ms {
        let _ = write!(out, ", viewer_grant_ready_ms={ms:.1}");
    }
    if let Some(ms) = startup.viewer_legs_bound_ms {
        let _ = write!(out, ", viewer_legs_bound_ms={ms:.1}");
    }
    if let Some(ms) = startup.viewer_first_slice_received_ms {
        let _ = write!(out, ", viewer_first_slice_received_ms={ms:.1}");
    }
    if let Some(ms) = startup.viewer_first_frame_decoded_ms {
        let _ = write!(out, ", viewer_first_frame_decoded_ms={ms:.1}");
    }
    out
}

// ---------------------------------------------------------------------------
// Pinned viewer / host building blocks
// ---------------------------------------------------------------------------

/// Viewer-side measurements of one pinned session.
#[derive(Debug, Clone, Copy, Default)]
struct PinnedViewerPhase {
    drive: DriveOutcome,
    handshake_start_us: u64,
    handshake_ms: f64,
    time_to_first_frame_ms: f64,
    startup: ViewerStartupStages,
}

fn launch_pinned_viewer(
    cfg: &SessionE2eConfig,
    grant: &ViewerSessionGrant,
    transport: PinnedViewerTransport,
    tele: &Arc<TelemetryHub>,
    sink: &Arc<HeadlessSessionSink>,
    bulk: &Arc<PinnedViewerBulkStats>,
) -> Result<PinnedViewerHandle, String> {
    let mut vcfg =
        PinnedViewerConfig::from_grant(grant, transport)?.with_telemetry(Arc::clone(tele));
    if cfg.use_null_decoder() {
        vcfg = vcfg.with_decoder_factory(Arc::new(NullDecoderFactory));
    }
    if cfg.bulk_target_bytes() > 0 {
        vcfg = vcfg.with_bulk_receiver(cfg.bulk_target_bytes(), Arc::clone(bulk));
    }
    let handle = spawn_pinned_viewer(vcfg, Arc::clone(sink) as Arc<dyn ScreenShareHost>);
    sink.bind_pinned_handle(handle.clone());
    Ok(handle)
}

/// Wait for both legs + first frame, drive the workload, settle the final hover echo, then
/// capture the final golden frame while the host is still streaming.
fn drive_pinned_viewer_phase(
    cfg: &SessionE2eConfig,
    sink: &HeadlessSessionSink,
    handle: &PinnedViewerHandle,
    tele: &TelemetryHub,
    handshake_start_us: u64,
    viewer_grant_ready_ms: Option<f64>,
    workload_dur_s: u64,
) -> Result<PinnedViewerPhase, String> {
    let mut phase = PinnedViewerPhase {
        handshake_start_us,
        startup: ViewerStartupStages {
            viewer_grant_ready_ms,
            ..ViewerStartupStages::default()
        },
        ..PinnedViewerPhase::default()
    };
    let connect_deadline = PINNED_VIEWER_DIAL_DEADLINE + Duration::from_secs(5);
    if !wait_until(connect_deadline, || {
        sink.connected.load(Ordering::SeqCst) || sink.disconnected.load(Ordering::SeqCst)
    }) || !sink.connected.load(Ordering::SeqCst)
    {
        let notice = sink.last_notice.lock().ok().and_then(|g| g.clone());
        return Err(format!(
            "pinned viewer failed to bind both legs: {}",
            notice.unwrap_or_else(|| "timed out".to_owned())
        ));
    }
    phase.handshake_ms = elapsed_ms_since_us(handshake_start_us, now_monotonic_us());
    let connected_ts_us = sink.first_connected_ts_us.load(Ordering::Acquire);
    phase.startup.viewer_legs_bound_ms = Some(if connected_ts_us >= handshake_start_us {
        elapsed_ms_since_us(handshake_start_us, connected_ts_us)
    } else {
        phase.handshake_ms
    });

    if !wait_until(Duration::from_secs(10), || {
        sink.frames_received.load(Ordering::Relaxed) >= 1
    }) {
        return Err("pinned viewer received no video frame within 10 s".to_owned());
    }
    let first_frame_ts_us = sink.first_frame_ts_us.load(Ordering::Acquire);
    phase.time_to_first_frame_ms = elapsed_ms_since_us(handshake_start_us, first_frame_ts_us);
    let first_decode_ts_us = sink.first_decode_done_ts_us.load(Ordering::Acquire);
    phase.startup.viewer_first_frame_decoded_ms =
        Some(if first_decode_ts_us >= handshake_start_us {
            elapsed_ms_since_us(handshake_start_us, first_decode_ts_us)
        } else {
            phase.time_to_first_frame_ms
        });
    // Capture first-frame slice/decode stages ONCE right after frame #1 (zero overhead after).
    phase.startup.fill_from_events(
        &tele.flight_recorder().to_trace_events(""),
        handshake_start_us,
    );

    phase.drive = drive_viewer_inputs(handle, Some(tele), cfg, workload_dur_s)?;

    // Final hover/input echo settle (bounded).
    let last_seq = phase.drive.last_seq;
    wait_until(FINAL_ECHO_WAIT, || {
        last_seq == 0 || sink.last_echoed_input_seq.load(Ordering::Relaxed) >= last_seq
    });

    // Final-frame golden readback, isolated from steady-state latency.
    // `code_scroll_hold` already retains `latest_frame` during the static hold window; waiting
    // 600 ms after an idle hold would cross into the next scroll window and score a moving frame.
    if cfg.readback_mode != ReadbackMode::Off
        && !cfg.use_null_decoder()
        && cfg.workload != CODE_SCROLL_HOLD_WORKLOAD
    {
        sink.capture_golden_now.store(true, Ordering::Release);
        wait_until(GOLDEN_WAIT, || sink.golden_captured.load(Ordering::Acquire));
    }
    Ok(phase)
}

/// Shut the pinned viewer down after the host finished, emit viewer `SessionMeta`, dump the
/// flight recorder, and close the trace hub.
#[allow(clippy::too_many_arguments)]
fn finish_pinned_viewer(
    cfg: &SessionE2eConfig,
    sink: &HeadlessSessionSink,
    handle: &PinnedViewerHandle,
    bulk: &PinnedViewerBulkStats,
    tele: Arc<TelemetryHub>,
    phase: &PinnedViewerPhase,
    flight_path: Option<&Path>,
) -> Result<ViewerStartupStages, String> {
    if cfg.bulk_target_bytes() > 0 && !bulk.completed() {
        // Let the bulk receiver finish hashing before tearing the session down.
        wait_until(BULK_VIEWER_COMPLETION_WAIT, || {
            bulk.completed() || sink.disconnected.load(Ordering::SeqCst)
        });
    }
    wait_until(HOST_DISCONNECT_WAIT, || {
        sink.disconnected.load(Ordering::SeqCst)
    });
    handle.shutdown();
    wait_until(Duration::from_secs(2), || {
        sink.disconnected.load(Ordering::SeqCst)
    });
    // Decode loop has exited: score the stashed golden frames off the present path.
    sink.finalize_goldens();
    let mut viewer_startup = phase.startup;
    if viewer_startup.needs_first_frame_data() {
        viewer_startup.fill_from_events(
            &tele.flight_recorder().to_trace_events(""),
            phase.handshake_start_us,
        );
    }
    emit_viewer_session_meta(
        &tele,
        cfg,
        sink,
        bulk,
        &MetaTiming {
            handshake_ms: phase.handshake_ms,
            time_to_first_frame_ms: phase.time_to_first_frame_ms,
            width: sink.frame_width.load(Ordering::Relaxed),
            height: sink.frame_height.load(Ordering::Relaxed),
        },
        &viewer_startup,
    );
    let flight_res = flight_path.map(|p| {
        ensure_parent_dir(p)?;
        tele.dump_flight_recorder(p, "session_e2e_pinned_viewer")
            .map(|_| ())
    });
    close_telemetry_hub(tele, "viewer");
    flight_res.unwrap_or(Ok(()))?;
    Ok(viewer_startup)
}

#[allow(clippy::too_many_arguments)]
fn pinned_host_config(
    control_session: PeerSession,
    media_session: PeerSession,
    source: HostSourceMode,
    use_noop_injector: bool,
    telemetry: Arc<TelemetryHub>,
    shutdown: tokio::sync::watch::Receiver<bool>,
    stats: Arc<PinnedHostStats>,
    bulk_workload: Option<PinnedBulkWorkloadConfig>,
    target_bitrate_kbps: Option<u32>,
    video_capability: plugged_in_media::ReceiverVideoCapability,
    high_entropy_synthetic: bool,
    vt_data_rate_limits_mode: VtDataRateLimitsMode,
) -> PinnedHostConfig {
    PinnedHostConfig {
        recovery: None,
        control_session: control_session.into(),
        media_session: media_session.into(),
        source,
        permissions: ScreenPermission::Interactive,
        seat_lease: None,
        use_noop_injector,
        custom_injector: None,
        telemetry: Some(telemetry),
        shutdown,
        stats,
        power: None,
        physical_wake_policy: plugged_in_platform::PhysicalWakePolicy::default(),
        network: None,
        control_peer: None,
        media_peer: None,
        cursor_owner: None,
        cursor_sampler: None,
        // `None`: the streamer creates a strictly per-session feed fed by its own ABR + stats.
        bulk_pressure_feed: None,
        bulk_workload,
        target_bitrate_kbps,
        high_entropy_synthetic,
        vt_data_rate_limits_mode,
        receiver_video_capability: Some(video_capability),
        requested_width: None,
        requested_height: None,
        pixel_format: None,
        diagnostics_stress: false,
        relay_clamp: None,
        iroh_rig: None,
        portal: None,
        static_tile_rx: None,
        gdr_loss_recovery: false,
    }
}

/// Host-side `VO` + `VI` endpoints for one dial direction.
struct PinnedHostPeers {
    control: QuicPeer,
    media: QuicPeer,
}

impl PinnedHostPeers {
    fn bind(
        bind_ip: IpAddr,
        direction: ScreenDialDirection,
        path: PathKind,
        peer_control: NodeId,
        peer_media: NodeId,
    ) -> Result<Self, String> {
        let bind = SocketAddr::new(bind_ip, 0);
        let (control, media) = match direction {
            ScreenDialDirection::ViewerDialsHost => (
                QuicPeer::bind_mutual_pinned(
                    bind,
                    path,
                    TrafficClass::InteractiveVoice,
                    BufferProfile::Input,
                    peer_control,
                ),
                QuicPeer::bind_mutual_pinned(
                    bind,
                    path,
                    TrafficClass::InteractiveVideo,
                    BufferProfile::Media,
                    peer_media,
                ),
            ),
            ScreenDialDirection::HostDialsViewer => (
                QuicPeer::bind_client_only(
                    bind,
                    TrafficClass::InteractiveVoice,
                    BufferProfile::Input,
                ),
                QuicPeer::bind_client_only(
                    bind,
                    TrafficClass::InteractiveVideo,
                    BufferProfile::Media,
                ),
            ),
        };
        Ok(Self {
            control: control.map_err(|e| format!("bind host control leg: {e}"))?,
            media: media.map_err(|e| format!("bind host media leg: {e}"))?,
        })
    }

    fn local_addrs(&self) -> Result<(SocketAddr, SocketAddr), String> {
        Ok((
            self.control
                .local_addr()
                .map_err(|e| format!("host control addr: {e}"))?,
            self.media
                .local_addr()
                .map_err(|e| format!("host media addr: {e}"))?,
        ))
    }

    /// Accept (`ViewerDialsHost`) or dial (`HostDialsViewer`) both legs and complete the
    /// single-use `MAGIC_BIND` proof on each.
    #[allow(clippy::too_many_arguments)]
    async fn establish(
        &self,
        direction: ScreenDialDirection,
        session_id: &str,
        token: &str,
        peer_control: (NodeId, Option<SocketAddr>),
        peer_media: (NodeId, Option<SocketAddr>),
        path: PathKind,
        deadline: Duration,
    ) -> Result<(PeerSession, PeerSession), String> {
        match direction {
            ScreenDialDirection::ViewerDialsHost => {
                let slot = Arc::new(
                    SingleUseBindSlot::new(session_id.to_owned(), token)
                        .map_err(|e| format!("invalid bind slot: {e}"))?,
                );
                tokio::try_join!(
                    accept_pinned_leg(
                        &self.control,
                        BindLegRole::Control,
                        Arc::clone(&slot),
                        deadline
                    ),
                    accept_pinned_leg(&self.media, BindLegRole::Media, Arc::clone(&slot), deadline),
                )
            }
            ScreenDialDirection::HostDialsViewer => {
                let ctrl_addr = peer_control
                    .1
                    .ok_or_else(|| "host-dials-viewer needs the viewer control addr".to_owned())?;
                let media_addr = peer_media
                    .1
                    .ok_or_else(|| "host-dials-viewer needs the viewer media addr".to_owned())?;
                let ctrl_cands = [(ctrl_addr, path)];
                let media_cands = [(media_addr, path)];
                let ((cs, _, _), (ms, _, _)) = tokio::try_join!(
                    dial_pinned_leg(
                        &self.control,
                        &ctrl_cands,
                        SessionRole::Input,
                        peer_control.0,
                        session_id,
                        BindLegRole::Control,
                        token,
                        deadline,
                    ),
                    dial_pinned_leg(
                        &self.media,
                        &media_cands,
                        SessionRole::Media,
                        peer_media.0,
                        session_id,
                        BindLegRole::Media,
                        token,
                        deadline,
                    ),
                )?;
                Ok((cs, ms))
            }
        }
    }

    fn close(&self) {
        self.control.close();
        self.media.close();
    }
}

// ---------------------------------------------------------------------------
// Loopback (legacy + pinned)
// ---------------------------------------------------------------------------

/// Summary returned by [`run_loopback`] (useful for CLI printing and integration tests).
#[derive(Debug, Clone)]
pub struct LoopbackRunOutcome {
    pub scorecard: Scorecard,
    pub inputs_sent: u64,
    pub frames_received: u64,
    pub frames_presented: u64,
    pub host_injected_inputs: u64,
    #[allow(dead_code)]
    pub startup_stages: Option<StartupStageBreakdown>,
}

/// Execute a full local host + viewer loopback session (pinned when `cfg.pinned`).
pub fn run_loopback(cfg: &SessionE2eConfig) -> Result<LoopbackRunOutcome, String> {
    if cfg.pixel_hover {
        cfg.validate()?;
    }
    if cfg.pinned {
        run_loopback_pinned(cfg)
    } else {
        run_loopback_legacy(cfg)
    }
}

/// In-process Seat v2 dual-channel pinned loopback in either dial direction.
#[allow(clippy::too_many_lines)]
fn run_loopback_pinned(cfg: &SessionE2eConfig) -> Result<LoopbackRunOutcome, String> {
    let rt = build_runtime()?;
    let direction = cfg.direction();
    let bind_ip = cfg.pinned_bind_ip();

    let mut sink = HeadlessSessionSink::new_viewer(cfg.readback_mode)
        .with_high_entropy_synthetic(cfg.high_entropy_synthetic)
        .with_code_scroll_hold(cfg.workload == CODE_SCROLL_HOLD_WORKLOAD)
        .with_mp4_recorder(cfg.record_mp4.clone(), cfg.target_fps.unwrap_or(60));
    sink.pixel_hover = cfg.pixel_hover.then(pixel_hover::Evidence::default);
    #[cfg(feature = "gpu-bench")]
    let sink = if cfg.wants_gpu_readback() {
        sink.with_gpu(&rt)
    } else {
        sink
    };
    let sink = Arc::new(sink);

    let _rt_guard = rt.enter();
    let host_trace_tmp = unique_temp_trace_path("pinned-host");
    let viewer_trace_tmp = unique_temp_trace_path("pinned-viewer");
    let host_flight_tmp = cfg
        .flight_out
        .as_ref()
        .map(|_| unique_temp_trace_path("pinned-flight-host"));
    let viewer_flight_tmp = cfg
        .flight_out
        .as_ref()
        .map(|_| unique_temp_trace_path("pinned-flight-viewer"));
    let host_tele = open_trace_hub(Some(&host_trace_tmp))?;
    let viewer_tele = open_trace_hub(Some(&viewer_trace_tmp))?;

    let (transport, advert) = PinnedViewerTransport::bind_for_direction(bind_ip, direction)
        .map_err(|e| format!("bind pinned viewer legs: {e}"))?;
    let viewer_ready_us = now_monotonic_us();
    let token = generate_session_binding_token()?;
    let session_id = format!(
        "scr-bench-loopback-{}-{}",
        std::process::id(),
        now_monotonic_us()
    );
    let path = cfg.transport.path_kind();
    let cand_kind = cfg.transport.candidate_kind();
    let host = Arc::new(PinnedHostPeers::bind(
        bind_ip,
        direction,
        path,
        advert.control_node_id,
        advert.media_node_id,
    )?);
    let (host_ctrl_addr, host_media_addr) = host.local_addrs()?;
    let (control_candidates, media_candidates) = match direction {
        ScreenDialDirection::ViewerDialsHost => (
            vec![CandidateAddr {
                addr: host_ctrl_addr,
                kind: cand_kind,
            }],
            vec![CandidateAddr {
                addr: host_media_addr,
                kind: cand_kind,
            }],
        ),
        ScreenDialDirection::HostDialsViewer => (Vec::new(), Vec::new()),
    };

    let stats = Arc::new(PinnedHostStats::new());
    let host_timing = Arc::new((AtomicU64::new(0), AtomicU64::new(0)));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let host_task = {
        let host = Arc::clone(&host);
        let tele = Arc::clone(&host_tele);
        let stats = Arc::clone(&stats);
        let host_timing = Arc::clone(&host_timing);
        let (sid, tok, source) = (session_id.clone(), token.clone(), cfg.source);
        let bulk_workload = cfg.bulk_workload_config();
        let bitrate_kbps = cfg.bitrate_kbps;
        let video_capability = cfg.pinned_video_capability();
        let pixel_hover = cfg.pixel_hover;
        let use_code_scroll_host =
            cfg.workload == CODE_SCROLL_HOLD_WORKLOAD && cfg.source == HostSourceMode::Synthetic;
        let high_entropy_synthetic = cfg.high_entropy_synthetic;
        let vt_data_rate_limits_mode = cfg.vt_data_rate_limits_mode;
        let peer_ctrl = (advert.control_node_id, Some(advert.control_addr));
        let peer_media = (advert.media_node_id, Some(advert.media_addr));
        rt.spawn(async move {
            let res = async {
                host_timing.0.store(now_monotonic_us(), Ordering::Release);
                let (cs, ms) = host
                    .establish(
                        direction,
                        &sid,
                        &tok,
                        peer_ctrl,
                        peer_media,
                        path,
                        PINNED_LOOPBACK_LEG_DEADLINE,
                    )
                    .await?;
                host_timing.1.store(now_monotonic_us(), Ordering::Release);
                let config = pinned_host_config(
                    cs,
                    ms,
                    source,
                    true,
                    tele,
                    shutdown_rx,
                    stats,
                    bulk_workload,
                    bitrate_kbps,
                    video_capability,
                    high_entropy_synthetic,
                    vt_data_rate_limits_mode,
                );
                if pixel_hover {
                    pixel_hover::run_host(config).await
                } else if use_code_scroll_host {
                    run_code_scroll_host(config).await
                } else {
                    run_pinned_host_streamer(config).await
                }
            }
            .await;
            host.close();
            res
        })
    };
    // Let the host dialer race a not-yet-armed late listener (exercises bounded retry).
    if direction == ScreenDialDirection::HostDialsViewer {
        std::thread::sleep(Duration::from_millis(100));
    }

    let grant = ViewerSessionGrant {
        session_id,
        host_label: "loopback-host".to_owned(),
        host_node_id: host.control.node_id().to_hex(),
        host_media_node_id: Some(host.media.node_id().to_hex()),
        pin_scheme: PinScheme::SpkiDerSha256V2,
        direction,
        permissions: ScreenPermission::Interactive,
        control_candidates,
        media_candidates,
        session_binding_token: token,
        expires_at_unix_s: future_unix_s(120),
        carrier_tier: None,
        iroh: None,
        relay: None,
        negotiated_chroma: None,
    };
    let handshake_start_us = now_monotonic_us();
    let viewer_grant_ready_ms = Some(elapsed_ms_since_us(viewer_ready_us, handshake_start_us));
    let viewer_bulk_stats = Arc::new(PinnedViewerBulkStats::default());
    let handle = launch_pinned_viewer(
        cfg,
        &grant,
        transport,
        &viewer_tele,
        &sink,
        &viewer_bulk_stats,
    )?;
    let phase = drive_pinned_viewer_phase(
        cfg,
        &sink,
        &handle,
        &viewer_tele,
        handshake_start_us,
        viewer_grant_ready_ms,
        cfg.duration_s,
    );
    // Hover stimuli, settle and golden frame are done: give the bulk workload a bounded
    // window to finish on both ends before the host stops.
    if phase.is_ok()
        && cfg.bulk_target_bytes() > 0
        && !(viewer_bulk_stats.completed() && stats.bulk_completed())
    {
        wait_until(BULK_COMPLETION_GRACE, || {
            viewer_bulk_stats.completed() && stats.bulk_completed()
        });
    }

    // Host stops FIRST: it flushes and closes both legs so the viewer sees a clean EOF.
    let _ = shutdown_tx.send(true);
    let host_res =
        rt.block_on(async { tokio::time::timeout(Duration::from_secs(6), host_task).await });
    let host_res = match host_res {
        Ok(Ok(res)) => res,
        Ok(Err(join)) => Err(format!("host task panicked: {join}")),
        Err(_) => Err("host streamer did not exit within 6 s".to_owned()),
    };
    host.close();
    let phase_value = phase.as_ref().copied().unwrap_or_default();
    let viewer_finish = finish_pinned_viewer(
        cfg,
        &sink,
        &handle,
        &viewer_bulk_stats,
        viewer_tele,
        &phase_value,
        viewer_flight_tmp.as_deref(),
    );
    let host_origin_us = host_timing.0.load(Ordering::Acquire);
    let host_bound_us = host_timing.1.load(Ordering::Acquire);
    let mut host_startup = HostStartupStages {
        host_legs_bound_ms: (host_origin_us > 0 && host_bound_us >= host_origin_us)
            .then(|| elapsed_ms_since_us(host_origin_us, host_bound_us)),
        ..HostStartupStages::default()
    };
    host_startup.fill_from_events(
        &host_tele.flight_recorder().to_trace_events(""),
        host_origin_us,
    );
    emit_host_session_meta(
        &host_tele,
        cfg,
        &stats,
        &MetaTiming {
            handshake_ms: phase_value.handshake_ms,
            time_to_first_frame_ms: phase_value.time_to_first_frame_ms,
            width: stats.width(),
            height: stats.height(),
        },
        &host_startup,
    );
    let host_flight_res = host_flight_tmp.as_deref().map(|p| {
        host_tele
            .dump_flight_recorder(p, "session_e2e_pinned_loopback_host")
            .map(|_| ())
    });
    close_telemetry_hub(host_tele, "host");
    drop(handle);

    let cleanup = || {
        for p in [
            Some(&host_trace_tmp),
            Some(&viewer_trace_tmp),
            host_flight_tmp.as_ref(),
            viewer_flight_tmp.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            let _ = fs::remove_file(p);
        }
    };
    let viewer_startup = match combine_loopback_outcomes(host_res, phase, viewer_finish) {
        Ok(vs) => vs,
        Err(e) => {
            cleanup();
            return Err(e);
        }
    };
    if let Some(Err(e)) = host_flight_res {
        cleanup();
        return Err(e);
    }

    let host_events = analyze::load_trace_jsonl(&host_trace_tmp)?;
    let mut viewer_events = analyze::load_trace_jsonl(&viewer_trace_tmp)?;
    if let Some(evidence) = &sink.pixel_hover {
        evidence.attach(&mut viewer_events, phase_value.drive.hover_stimuli)?;
        if cfg.trace_out.is_some() {
            pixel_hover::write_trace(&viewer_trace_tmp, &viewer_events)?;
        }
    }
    let scorecard = analyze::analyze_traces(&host_events, &viewer_events);
    let startup_stages = StartupStageBreakdown {
        host: (!host_startup.is_empty()).then_some(host_startup),
        viewer: (!viewer_startup.is_empty()).then_some(viewer_startup),
    };
    let startup_opt = (!startup_stages.is_empty()).then_some(startup_stages);

    if let Some(ref trace_out) = cfg.trace_out {
        merge_jsonl_files(&[&host_trace_tmp, &viewer_trace_tmp], trace_out)?;
    }
    if let Some(ref flight_out) = cfg.flight_out
        && let (Some(hf), Some(vf)) = (&host_flight_tmp, &viewer_flight_tmp)
    {
        merge_jsonl_files(&[hf.as_path(), vf.as_path()], flight_out)?;
    }
    if let Some(ref sc_out) = cfg.scorecard_out {
        write_scorecard_with_startup(sc_out, &scorecard, startup_opt.as_ref())?;
    }
    cleanup();

    Ok(LoopbackRunOutcome {
        scorecard,
        inputs_sent: phase_value.drive.inputs_sent,
        frames_received: sink.frames_received.load(Ordering::Relaxed),
        frames_presented: sink.frames_presented.load(Ordering::Relaxed),
        host_injected_inputs: stats.injected_events(),
        startup_stages: startup_opt,
    })
}

/// Legacy unpinned local host + viewer loopback over real `ScreenShareHandle`.
fn run_loopback_legacy(cfg: &SessionE2eConfig) -> Result<LoopbackRunOutcome, String> {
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
        .with_trace_out(&host_trace_tmp)
        .with_receiver_video_capability(cfg.pinned_video_capability());
    host_cfg.initial_host_source = cfg.source;
    host_cfg.use_noop_injector = true;
    if cfg.source == HostSourceMode::Synthetic
        && let Some(fps) = cfg.target_fps
    {
        host_cfg = host_cfg.with_requested_video_mode(plugged_in_media::VideoModeRequest {
            width: 1920,
            height: 1080,
            fps,
        });
    }
    if cfg.viewer_dials_host {
        host_cfg = host_cfg.with_host_listen_addr(session_addr);
    } else {
        host_cfg.initial_host_target = Some(session_addr);
    }

    let viewer_sink = Arc::new(HeadlessSessionSink::new());
    let host_sink = Arc::new(HeadlessSessionSink::new());

    let (host_handle, viewer_handle) = if cfg.viewer_dials_host {
        let hh =
            ScreenShareHandle::spawn(host_cfg, Arc::clone(&host_sink) as Arc<dyn ScreenShareHost>);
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
        let hh =
            ScreenShareHandle::spawn(host_cfg, Arc::clone(&host_sink) as Arc<dyn ScreenShareHost>);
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

    let drive = drive_viewer_inputs(&viewer_handle, None, cfg, cfg.duration_s)?;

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
    // Legacy sinks run with readback off today, so this is a no-op unless that changes.
    viewer_sink.finalize_goldens();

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
        write_scorecard_with_startup(sc_out, &scorecard, None)?;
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
        inputs_sent: drive.inputs_sent,
        frames_received: viewer_sink.frames_received.load(Ordering::Relaxed),
        frames_presented: viewer_sink.frames_presented.load(Ordering::Relaxed),
        host_injected_inputs: host_sink.injected_inputs.load(Ordering::Relaxed),
        startup_stages: None,
    })
}

// ---------------------------------------------------------------------------
// Remote two-node pinned roles (stdin/stdout rendezvous)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
fn run_host_role_pinned(cfg: &SessionE2eConfig) -> Result<i32, String> {
    plugged_in_media::prewarm_platform_encoder_async();
    let rt = build_runtime()?;
    let _rt_guard = rt.enter();
    let direction = cfg.direction();
    let path = cfg.transport.path_kind();
    let bind_ip = cfg.pinned_bind_ip();
    let peer_ctrl_id = cfg
        .peer_control_node_id
        .ok_or_else(|| "--peer-control-node-id is required".to_owned())?;
    let peer_media_id = cfg
        .peer_media_node_id
        .ok_or_else(|| "--peer-media-node-id is required".to_owned())?;
    let session_id = cfg
        .session_id
        .clone()
        .ok_or_else(|| "--session-id is required".to_owned())?;
    let token = cfg
        .binding_token
        .clone()
        .ok_or_else(|| "--binding-token is required".to_owned())?;

    let host = PinnedHostPeers::bind(bind_ip, direction, path, peer_ctrl_id, peer_media_id)?;
    let (ctrl_addr, media_addr) = host.local_addrs()?;
    print_pinned_ready(
        "host",
        host.control.node_id(),
        host.media.node_id(),
        ctrl_addr,
        media_addr,
    )?;
    eprintln!(
        "session-e2e [host --pinned]: direction={}, transport={:?}, VO={ctrl_addr}, VI={media_addr}, source={}, workload={}, high_entropy_synthetic={}, duration={}s",
        direction_slug(direction),
        cfg.transport,
        cfg.source.label(),
        cfg.workload,
        cfg.high_entropy_synthetic,
        cfg.duration_s
    );

    let use_code_scroll_host =
        cfg.workload == CODE_SCROLL_HOLD_WORKLOAD && cfg.source == HostSourceMode::Synthetic;
    let handshake_start_us = now_monotonic_us();
    let prestarted_capture = if use_code_scroll_host {
        None
    } else {
        PrestartedMonitorCapture::try_start(cfg.source, None)
    };
    let host_prestart_capture_ms =
        Some(elapsed_ms_since_us(handshake_start_us, now_monotonic_us()));
    let legs = rt.block_on(host.establish(
        direction,
        &session_id,
        &token,
        (peer_ctrl_id, cfg.peer_control_addr),
        (peer_media_id, cfg.peer_media_addr),
        path,
        PINNED_REMOTE_LEG_DEADLINE,
    ));
    let (cs, ms) = match legs {
        Ok(v) => v,
        Err(e) => {
            drop(prestarted_capture);
            host.close();
            return Err(format!("host failed to bind both pinned legs: {e}"));
        }
    };
    let handshake_ms = elapsed_ms_since_us(handshake_start_us, now_monotonic_us());
    let mut host_startup = HostStartupStages {
        host_prestart_capture_ms,
        host_legs_bound_ms: Some(handshake_ms),
        ..HostStartupStages::default()
    };

    let tele = open_trace_hub(cfg.trace_out.as_deref())?;
    let stats = Arc::new(PinnedHostStats::new());
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let host_cfg = pinned_host_config(
        cs,
        ms,
        cfg.source,
        cfg.source == HostSourceMode::Synthetic,
        Arc::clone(&tele),
        shutdown_rx,
        Arc::clone(&stats),
        cfg.bulk_workload_config(),
        cfg.bitrate_kbps,
        cfg.pinned_video_capability(),
        cfg.high_entropy_synthetic,
        cfg.vt_data_rate_limits_mode,
    );
    let task = if use_code_scroll_host {
        rt.spawn(run_code_scroll_host(host_cfg))
    } else {
        rt.spawn(run_pinned_host_streamer_prestarted(
            host_cfg,
            prestarted_capture,
        ))
    };

    let wait_hit = wait_until(Duration::from_secs(30), || {
        stats.frames_sent() >= 1 || task.is_finished()
    });
    let started = stats.frames_sent() >= 1;
    let exited_before_first_frame = !started && (wait_hit || task.is_finished());
    let ttff_ms = elapsed_ms_since_us(handshake_start_us, now_monotonic_us());
    if started {
        // Capture frame #1 host stages ONCE right after frame #1 (zero overhead after).
        host_startup.fill_from_events(
            &tele.flight_recorder().to_trace_events(""),
            handshake_start_us,
        );
        let stream_until = Instant::now() + Duration::from_secs(cfg.duration_s);
        while Instant::now() < stream_until && !task.is_finished() {
            std::thread::sleep(Duration::from_millis(25));
        }
        if cfg.bulk_target_bytes() > 0 && !stats.bulk_completed() && !task.is_finished() {
            wait_until(BULK_COMPLETION_GRACE, || {
                stats.bulk_completed() || task.is_finished()
            });
            if stats.bulk_completed() {
                // Let the viewer finish hashing the final bytes before the host stops.
                std::thread::sleep(BULK_VIEWER_HASH_LINGER);
            }
        }
    }
    let _ = shutdown_tx.send(true);
    let res = rt.block_on(async { tokio::time::timeout(Duration::from_secs(6), task).await });
    let res = match res {
        Ok(Ok(r)) => r,
        Ok(Err(join)) => Err(format!("host streamer panicked: {join}")),
        Err(_) => Err("host streamer did not exit within 6 s".to_owned()),
    };
    host.close();

    if host_startup.needs_first_frame_data() {
        host_startup.fill_from_events(
            &tele.flight_recorder().to_trace_events(""),
            handshake_start_us,
        );
    }
    emit_host_session_meta(
        &tele,
        cfg,
        &stats,
        &MetaTiming {
            handshake_ms,
            time_to_first_frame_ms: ttff_ms,
            width: stats.width(),
            height: stats.height(),
        },
        &host_startup,
    );
    if let Some(ref flight_out) = cfg.flight_out {
        ensure_parent_dir(flight_out)?;
        tele.dump_flight_recorder(flight_out, "session_e2e_pinned_host")?;
    }
    close_telemetry_hub(tele, "host");

    println!(
        "session-e2e [host --pinned] summary: frames_sent={}, injected_inputs={}, oversized_drops={}, bitrate_kbps={}, handshake_ms={handshake_ms:.1}{}{}",
        stats.frames_sent(),
        stats.injected_events(),
        stats.oversized_datagram_drops(),
        stats.bitrate_kbps(),
        host_bulk_summary(cfg, &stats),
        host_startup_summary(&host_startup),
    );
    if let Some(ref p) = cfg.trace_out {
        println!("  trace_out:  {}", p.display());
    }
    resolve_pinned_host_outcome(started, exited_before_first_frame, res)
}

fn combine_loopback_outcomes<P, V>(
    host_res: Result<(), String>,
    phase: Result<P, String>,
    viewer_finish: Result<V, String>,
) -> Result<V, String> {
    match (host_res, phase) {
        (Ok(()), Ok(_)) => viewer_finish,
        (Err(host_err), Err(phase_err)) => Err(format!(
            "host error: {host_err}; viewer phase error: {phase_err}"
        )),
        (Err(host_err), Ok(_)) => Err(host_err),
        (Ok(()), Err(phase_err)) => Err(phase_err),
    }
}

fn resolve_pinned_host_outcome(
    started: bool,
    exited_before_first_frame: bool,
    res: Result<(), String>,
) -> Result<i32, String> {
    if started {
        return res.map(|()| 0);
    }
    match (exited_before_first_frame, res) {
        (true, Err(err)) => Err(err),
        (true, Ok(())) => Err("host streamer exited before sending a video frame".to_owned()),
        (false, Ok(())) => Err("host never sent a video frame within 30 s".to_owned()),
        (false, Err(err)) => Err(format!("host never sent a video frame within 30 s ({err})")),
    }
}

fn run_viewer_role_pinned(cfg: &SessionE2eConfig) -> Result<i32, String> {
    let rt = build_runtime()?;
    let direction = cfg.direction();

    let sink = HeadlessSessionSink::new_viewer(cfg.readback_mode)
        .with_high_entropy_synthetic(cfg.high_entropy_synthetic)
        .with_code_scroll_hold(cfg.workload == CODE_SCROLL_HOLD_WORKLOAD)
        .with_mp4_recorder(cfg.record_mp4.clone(), cfg.target_fps.unwrap_or(60));
    #[cfg(feature = "gpu-bench")]
    let sink = if cfg.wants_gpu_readback() {
        sink.with_gpu(&rt)
    } else {
        sink
    };
    let sink = Arc::new(sink);

    let _rt_guard = rt.enter();
    let (transport, advert) =
        PinnedViewerTransport::bind_for_direction(cfg.pinned_bind_ip(), direction)
            .map_err(|e| format!("bind pinned viewer legs: {e}"))?;
    print_pinned_ready(
        "viewer",
        advert.control_node_id,
        advert.media_node_id,
        advert.control_addr,
        advert.media_addr,
    )?;
    let ready_printed_us = now_monotonic_us();
    let grant = read_grant_from_stdin()?;
    let viewer_grant_ready_ms = Some(elapsed_ms_since_us(ready_printed_us, now_monotonic_us()));
    if grant.direction != direction {
        return Err(format!(
            "grant direction {:?} does not match --direction {}",
            grant.direction,
            direction_slug(direction)
        ));
    }

    let tele = open_trace_hub(cfg.trace_out.as_deref())?;
    eprintln!(
        "session-e2e [viewer --pinned]: direction={}, session={}, workload={}, duration={}s, readback={}, null_decoder={}",
        direction_slug(direction),
        grant.session_id,
        cfg.workload,
        cfg.duration_s,
        cfg.readback_mode.as_str(),
        cfg.use_null_decoder()
    );
    let handshake_start_us = now_monotonic_us();
    let viewer_bulk_stats = Arc::new(PinnedViewerBulkStats::default());
    let handle = launch_pinned_viewer(cfg, &grant, transport, &tele, &sink, &viewer_bulk_stats)?;
    // Leave a clean tail while the host is still streaming for hover settle + golden frame.
    let workload_dur = cfg.duration_s.saturating_sub(1).max(1);
    let phase = drive_pinned_viewer_phase(
        cfg,
        &sink,
        &handle,
        &tele,
        handshake_start_us,
        viewer_grant_ready_ms,
        workload_dur,
    );
    let phase_value = phase.as_ref().copied().unwrap_or_default();
    let finish = finish_pinned_viewer(
        cfg,
        &sink,
        &handle,
        &viewer_bulk_stats,
        tele,
        &phase_value,
        cfg.flight_out.as_deref(),
    );
    drop(handle);

    let viewer_startup = finish.as_ref().copied().unwrap_or(phase_value.startup);
    let fps = f64::from_bits(sink.last_fps_bits.load(Ordering::Relaxed));
    let mbps = f64::from_bits(sink.last_mbps_bits.load(Ordering::Relaxed));
    let rtt_ms = f64::from_bits(sink.last_rtt_bits.load(Ordering::Relaxed));
    println!(
        "session-e2e [viewer --pinned] summary: frames_rx={}, frames_presented={}, drops={}, inputs_sent={}, hover_stimuli={}, echoed_seq={}, handshake_ms={:.1}, ttff_ms={:.1}, readback_overhead_us={}, visual_psnr_db={}, fps={fps:.1}, mbps={mbps:.2}, rtt={rtt_ms:.2}ms{}{}",
        sink.frames_received.load(Ordering::Relaxed),
        sink.frames_presented.load(Ordering::Relaxed),
        sink.drops.load(Ordering::Relaxed),
        phase_value.drive.inputs_sent,
        phase_value.drive.hover_stimuli,
        sink.last_echoed_input_seq.load(Ordering::Relaxed),
        phase_value.handshake_ms,
        phase_value.time_to_first_frame_ms,
        sink.readback_overhead_us.load(Ordering::Relaxed),
        sink.visual_score()
            .map_or_else(|| "n/a".to_owned(), |v| format!("{:.2}", v.psnr_db)),
        viewer_bulk_summary(cfg, &viewer_bulk_stats),
        viewer_startup_summary(&viewer_startup),
    );
    if let Some(ref p) = cfg.trace_out {
        println!("  trace_out:  {}", p.display());
    }
    phase?;
    finish?;
    Ok(0)
}

// ---------------------------------------------------------------------------
// Legacy unpinned remote roles
// ---------------------------------------------------------------------------

fn run_host_role(cfg: &SessionE2eConfig) -> Result<i32, String> {
    if cfg.pinned {
        return run_host_role_pinned(cfg);
    }
    let dummy_listen = alloc_loopback_port_pair()?;
    let mut session_cfg = SessionConfig::new(dummy_listen)
        .with_receiver_video_capability(cfg.pinned_video_capability());
    session_cfg.initial_host_source = cfg.source;
    session_cfg.use_noop_injector = cfg.source == HostSourceMode::Synthetic;
    if cfg.source == HostSourceMode::Synthetic
        && let Some(fps) = cfg.target_fps
    {
        session_cfg = session_cfg.with_requested_video_mode(plugged_in_media::VideoModeRequest {
            width: 1920,
            height: 1080,
            fps,
        });
    }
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
    let handle =
        ScreenShareHandle::spawn(session_cfg, Arc::clone(&sink) as Arc<dyn ScreenShareHost>);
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
    if cfg.pinned {
        return run_viewer_role_pinned(cfg);
    }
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
    let handle =
        ScreenShareHandle::spawn(session_cfg, Arc::clone(&sink) as Arc<dyn ScreenShareHost>);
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

    let drive = drive_viewer_inputs(&handle, None, cfg, cfg.duration_s)?;
    std::thread::sleep(Duration::from_millis(150));

    if let Some(ref flight_out) = cfg.flight_out {
        ensure_parent_dir(flight_out)?;
        handle.dump_flight_recorder(flight_out, "session_e2e_viewer");
        std::thread::sleep(Duration::from_millis(120));
    }

    handle.shutdown();
    std::thread::sleep(Duration::from_millis(150));
    // Legacy sinks run with readback off today, so this is a no-op unless that changes.
    sink.finalize_goldens();

    let fps = f64::from_bits(sink.last_fps_bits.load(Ordering::Relaxed));
    let mbps = f64::from_bits(sink.last_mbps_bits.load(Ordering::Relaxed));
    let rtt_ms = f64::from_bits(sink.last_rtt_bits.load(Ordering::Relaxed));
    println!(
        "session-e2e [viewer] summary: frames_rx={}, frames_presented={}, drops={}, inputs_sent={}, echoed_seq={}, cursor_updates={}, fps={:.1}, mbps={:.2}, rtt={:.2}ms",
        sink.frames_received.load(Ordering::Relaxed),
        sink.frames_presented.load(Ordering::Relaxed),
        sink.drops.load(Ordering::Relaxed),
        drive.inputs_sent,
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

/// Reject a telemetry gap, stuck keys, failed hover check or failed synthetic image.
fn loopback_scorecard_failed(scorecard: &Scorecard) -> bool {
    let hover_failed = scorecard
        .hover_oracle
        .as_ref()
        .is_some_and(|h| !h.passes_gate || h.wrong_matches > 0);
    scorecard.telemetry_gap
        || scorecard.stuck_keys > 0
        || hover_failed
        || scorecard
            .static_visual
            .as_ref()
            .is_some_and(|v| !v.lan_gate())
}

/// CLI entrypoint for `plugged-in-bench session-e2e`.
///
/// Returns `Ok(0)` on PASS, `Ok(1)` on `TELEMETRY_GAP`, `stuck_keys > 0`, or a failed image or hover
/// gate, or `Err(msg)` on usage/IO errors.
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
                "session-e2e [loopback{}]: direction={}, source={}, workload={}, duration={}s, null_decoder={}",
                if cfg.pinned { " --pinned" } else { "" },
                direction_slug(cfg.direction()),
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
            let failed = loopback_scorecard_failed(&outcome.scorecard);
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
    fn target_fps_defaults_overrides_and_receiver_limit() {
        let parse = |extra: &[&str]| {
            let mut args = to_args(&["--role", "loopback", "--pinned"]);
            args.extend(to_args(extra));
            SessionE2eConfig::parse(&args)
        };
        let default = parse(&[]).unwrap();
        assert_eq!(default.target_fps, None);
        assert_eq!(default.pinned_video_capability().max_fps, 60);
        let motion = parse(&["--workload", "motion_120"]).unwrap();
        assert_eq!(motion.pinned_video_capability().max_fps, 120);
        let matched = parse(&["--target-fps", "60", "--workload", "motion_120"]).unwrap();
        assert_eq!(matched.target_fps, Some(60));
        let mobile = parse(&["--target-fps", "120", "--receiver-cap", "1080p60"]).unwrap();
        assert_eq!(mobile.pinned_video_capability().max_fps, 60);
        assert_eq!(parse(&["--target-fps", "30"]).unwrap().target_fps, Some(30));
        for bad in ["29", "121", "60.0", ""] {
            assert!(parse(&["--target-fps", bad]).is_err());
        }
    }

    #[test]
    fn pixel_hover_is_limited_to_real_decode_on_pinned_synthetic_loopback() {
        let args = [
            "--role",
            "loopback",
            "--pinned",
            "--pixel-hover",
            "--workload",
            HOVER_WORKLOAD,
        ];
        assert_eq!(
            SessionE2eConfig::parse(&to_args(&args)).is_ok(),
            cfg!(target_os = "linux")
        );
        for extra in [
            &["--null-decoder"][..],
            &["--readback-mode", "off"],
            &["--high-entropy-synthetic"],
            &["--source", "display"],
            &["--workload", "motion_60"],
        ] {
            let mut invalid = to_args(&args);
            invalid.extend(to_args(extra));
            assert!(SessionE2eConfig::parse(&invalid).is_err());
        }
        assert!(
            SessionE2eConfig::parse(&to_args(&[
                "--role",
                "loopback",
                "--pixel-hover",
                "--workload",
                HOVER_WORKLOAD,
            ]))
            .is_err()
        );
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
        assert!(
            !cfg.pinned,
            "pinned custody is opt-in for backward compatibility"
        );
        assert_eq!(cfg.trace_out, Some(PathBuf::from("/tmp/test.trace.jsonl")));
        assert_eq!(
            cfg.flight_out,
            Some(PathBuf::from("/tmp/test.flight.jsonl"))
        );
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
        assert_eq!(host_vdh.direction(), ScreenDialDirection::ViewerDialsHost);
        assert_eq!(host_vdh.source, HostSourceMode::Display);
        assert_eq!(host_vdh.readback_mode, ReadbackMode::Off);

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
            SessionE2eConfig::parse(&to_args(&["--role", "loopback", "--duration-s", "0"]))
                .is_err()
        );
    }

    #[test]
    fn session_e2e_cli_parsing_pinned_flags() {
        let ctrl = "a".repeat(64);
        let media = "b".repeat(64);
        let tok = "0123456789abcdef0123456789abcdef";
        let host = SessionE2eConfig::parse(&to_args(&[
            "--role",
            "host",
            "--pinned",
            "--direction",
            "host-dials-viewer",
            "--transport",
            "tailscale",
            "--bind-ip",
            "0.0.0.0",
            "--session-id",
            "scr-bench-1",
            "--binding-token",
            tok,
            "--peer-control-node-id",
            &ctrl,
            "--peer-media-node-id",
            &media,
            "--peer-control-addr",
            "100.64.0.2:41000",
            "--peer-media-addr",
            "100.64.0.2:41001",
        ]))
        .expect("parse pinned host");
        assert!(host.pinned);
        assert_eq!(host.direction(), ScreenDialDirection::HostDialsViewer);
        assert_eq!(host.transport, PinnedTransportKind::Tailscale);
        assert_eq!(host.transport.path_kind(), PathKind::Tailscale);
        assert_eq!(host.transport.network_path(), NetworkPath::TailscaleDirect);
        assert_eq!(host.binding_token.as_deref(), Some(tok));
        assert_eq!(
            host.peer_media_addr,
            Some("100.64.0.2:41001".parse().expect("addr"))
        );

        let viewer = SessionE2eConfig::parse(&to_args(&[
            "--role",
            "viewer",
            "--pinned",
            "--direction",
            "viewer-dials-host",
            "--workload",
            "hover_to_highlight",
            "--readback-mode",
            "periodic_golden",
            "--hover-interval-ms",
            "120",
            "--hover-timeout-ms",
            "300",
        ]))
        .expect("parse pinned viewer");
        assert_eq!(viewer.workload, HOVER_WORKLOAD);
        assert_eq!(viewer.readback_mode, ReadbackMode::PeriodicGolden);
        assert_eq!(viewer.hover_interval_ms, 120);
        assert!((viewer.hover_timeout_ms - 300.0).abs() < f64::EPSILON);
        assert_eq!(viewer.pinned_bind_ip(), IpAddr::V4(Ipv4Addr::UNSPECIFIED));

        // Pinned host without session material fails closed.
        assert!(
            SessionE2eConfig::parse(&to_args(&[
                "--role",
                "host",
                "--pinned",
                "--direction",
                "viewer-dials-host"
            ]))
            .is_err()
        );
        // HostDialsViewer host needs both viewer addrs.
        assert!(
            SessionE2eConfig::parse(&to_args(&[
                "--role",
                "host",
                "--pinned",
                "--direction",
                "host-dials-viewer",
                "--session-id",
                "s",
                "--binding-token",
                tok,
                "--peer-control-node-id",
                &ctrl,
                "--peer-media-node-id",
                &media,
            ]))
            .is_err()
        );
        assert!(
            SessionE2eConfig::parse(&to_args(&["--role", "loopback", "--binding-token", "ABC"]))
                .is_err()
        );
        assert!(
            SessionE2eConfig::parse(&to_args(&[
                "--role",
                "loopback",
                "--peer-control-node-id",
                "zz"
            ]))
            .is_err()
        );
        assert!(
            SessionE2eConfig::parse(&to_args(&[
                "--role",
                "loopback",
                "--readback-mode",
                "always"
            ]))
            .is_err()
        );
        assert!(
            SessionE2eConfig::parse(&to_args(&["--role", "loopback", "--direction", "sideways"]))
                .is_err()
        );
    }

    #[test]
    fn session_e2e_short_synthetic_loopback_passes_scorecard() {
        let flight_path = unique_temp_trace_path("unit-flight");
        let sc_path = unique_temp_trace_path("unit-scorecard");
        let cfg = SessionE2eConfig {
            workload: "burst_scroll_and_type".to_owned(),
            duration_s: 1,
            flight_out: Some(flight_path.clone()),
            scorecard_out: Some(sc_path.clone()),
            null_decoder: true,
            ..SessionE2eConfig::new(SessionRoleMode::Loopback)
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

    fn assert_pinned_hover_loopback(direction: ScreenDialDirection) {
        let cfg = SessionE2eConfig {
            pinned: true,
            viewer_dials_host: direction == ScreenDialDirection::ViewerDialsHost,
            workload: HOVER_WORKLOAD.to_owned(),
            duration_s: 2,
            null_decoder: true,
            ..SessionE2eConfig::new(SessionRoleMode::Loopback)
        };
        let outcome = run_loopback(&cfg).expect("pinned hover loopback");
        let sc = &outcome.scorecard;
        assert!(
            outcome.frames_received >= 5,
            "expected >= 5 pinned frames, got {}",
            outcome.frames_received
        );
        assert_eq!(sc.stuck_keys, 0, "0 stuck keys after balanced key probe");
        assert!(
            !sc.telemetry_gap,
            "unexpected TELEMETRY_GAP: {:?}",
            sc.gap_reasons
        );
        let hover = sc.hover_oracle.as_ref().expect("hover oracle report");
        assert_eq!(hover.wrong_matches, 0, "{hover:?}");
        assert!(hover.stimuli_sent >= 5, "{hover:?}");
        assert!(hover.matched >= 1, "{hover:?}");
        assert_eq!(sc.network_path, NetworkPath::DirectLan);
        assert!(sc.handshake_ms.is_some(), "viewer SessionMeta handshake_ms");
        let env = sc
            .env_state
            .as_ref()
            .expect("env_state from SessionMeta tags");
        assert!(env.foreground);
        assert_eq!(env.readback_mode, ReadbackMode::FinalFrameOnly);
        assert!(
            outcome.host_injected_inputs >= 1,
            "host injected pinned PIIN input"
        );
    }

    #[test]
    fn session_e2e_pinned_viewer_dials_host_loopback_passes_hover_and_zero_gaps() {
        assert_pinned_hover_loopback(ScreenDialDirection::ViewerDialsHost);
    }

    #[test]
    fn session_e2e_pinned_host_dials_viewer_loopback_passes_hover_and_zero_gaps() {
        assert_pinned_hover_loopback(ScreenDialDirection::HostDialsViewer);
    }

    #[test]
    fn session_e2e_cli_parsing_bulk_flags() {
        let base = SessionE2eConfig::parse(&to_args(&["--role", "loopback"])).expect("defaults");
        assert_eq!(base.bulk_paste_mib, 0);
        assert_eq!(base.bulk_target_bytes(), 0);
        assert!(base.bulk_yielding);
        assert_eq!(base.bulk_yield_mode(), BulkYieldMode::Enabled);
        assert!(base.bulk_workload_config().is_none());

        let zero =
            SessionE2eConfig::parse(&to_args(&["--role", "loopback", "--bulk-paste-mib", "0"]))
                .expect("0 MiB");
        assert_eq!(zero.bulk_target_bytes(), 0);

        let max = SessionE2eConfig::parse(&to_args(&[
            "--role",
            "loopback",
            "--bulk-paste-mib",
            "32",
            "--bulk-yielding",
            "off",
        ]))
        .expect("32 MiB, yielding off");
        assert_eq!(max.bulk_paste_mib, 32);
        assert_eq!(max.bulk_target_bytes(), 33_554_432);
        assert!(!max.bulk_yielding);
        assert_eq!(max.bulk_yield_mode(), BulkYieldMode::Disabled);
        assert_eq!(
            max.bulk_workload_config(),
            Some(PinnedBulkWorkloadConfig::new(
                33_554_432,
                BulkYieldMode::Disabled
            ))
        );

        let on =
            SessionE2eConfig::parse(&to_args(&["--role", "loopback", "--bulk-yielding", "on"]))
                .expect("yielding on");
        assert_eq!(on.bulk_yield_mode(), BulkYieldMode::Enabled);

        let too_big =
            SessionE2eConfig::parse(&to_args(&["--role", "loopback", "--bulk-paste-mib", "33"]))
                .expect_err("33 MiB exceeds the cap");
        assert!(too_big.contains("32 MiB"), "{too_big}");
        for bad in [
            ["--bulk-paste-mib", "-1"],
            ["--bulk-paste-mib", "lots"],
            ["--bulk-yielding", "maybe"],
        ] {
            assert!(
                SessionE2eConfig::parse(&to_args(&["--role", "loopback", bad[0], bad[1]])).is_err(),
                "{bad:?} must be rejected"
            );
        }
        assert!(
            SessionE2eConfig::parse(&to_args(&["--role", "loopback", "--bulk-yielding"])).is_err()
        );
    }

    #[test]
    fn session_e2e_cli_parsing_vt_data_rate_limit_mult() {
        let def = SessionE2eConfig::parse(&to_args(&["--role", "loopback"])).expect("default");
        assert_eq!(def.vt_data_rate_limits_mode, VtDataRateLimitsMode::Default);

        let off = SessionE2eConfig::parse(&to_args(&[
            "--role",
            "loopback",
            "--vt-data-rate-limit-mult",
            "off",
        ]))
        .expect("off");
        assert_eq!(off.vt_data_rate_limits_mode, VtDataRateLimitsMode::Off);

        for (arg, expected) in [("1.5", 1.5), ("1.75", 1.75), ("2.0", 2.0)] {
            let parsed = SessionE2eConfig::parse(&to_args(&[
                "--role",
                "loopback",
                "--vt-data-rate-limit-mult",
                arg,
            ]))
            .expect(arg);
            assert_eq!(
                parsed.vt_data_rate_limits_mode,
                VtDataRateLimitsMode::Multiplier(expected)
            );
        }

        for bad in ["0.5", "4.5", "nan", "abc"] {
            assert!(
                SessionE2eConfig::parse(&to_args(&[
                    "--role",
                    "loopback",
                    "--vt-data-rate-limit-mult",
                    bad,
                ]))
                .is_err(),
                "must reject {bad}"
            );
        }
    }

    #[test]
    fn pinned_loopback_32mib_bulk_with_hover_to_highlight() {
        const TARGET: u64 = 32 * 1024 * 1024;
        let cfg = SessionE2eConfig {
            pinned: true,
            workload: HOVER_WORKLOAD.to_owned(),
            duration_s: 3,
            null_decoder: true,
            readback_mode: ReadbackMode::Off,
            bulk_paste_mib: 32,
            bulk_yielding: true,
            ..SessionE2eConfig::new(SessionRoleMode::Loopback)
        };
        assert_eq!(cfg.bulk_yield_mode(), BulkYieldMode::Enabled);
        let outcome = run_loopback(&cfg).expect("pinned 32 MiB bulk loopback");
        let sc = &outcome.scorecard;
        let hover = sc.hover_oracle.as_ref().expect("hover oracle report");
        assert!(hover.stimuli_sent >= 5, "{hover:?}");
        assert_eq!(hover.wrong_matches, 0, "{hover:?}");
        assert_eq!(sc.stuck_keys, 0);
        assert!(
            !sc.telemetry_gap,
            "unexpected TELEMETRY_GAP: {:?}",
            sc.gap_reasons
        );
        let bt = sc.bulk_transfer.clone().expect("bulk_transfer present");
        assert_eq!(bt.bulk_target_bytes, TARGET, "{bt:?}");
        assert_eq!(bt.bulk_bytes_completed, TARGET, "{bt:?}");
        assert!(bt.bulk_completed, "{bt:?}");
        assert!(bt.bulk_digest_ok, "{bt:?}");
        assert!(bt.bulk_yielding, "{bt:?}");
    }

    fn cpu_test_card_frame(width: u32, height: u32, frame_id: u32) -> VideoFrame {
        let (buf, _) = generate_test_card_with_format(width, height, frame_id, PixelFormat::Nv12);
        VideoFrame {
            frame_id,
            width,
            height,
            pixel_format: buf.pixel_format,
            matrix: buf.matrix,
            is_keyframe: true,
            capture_ts_us: 0,
            decode_done_us: 0,
            backing: FrameBacking::CpuNv12(buf),
        }
    }

    #[test]
    fn on_video_frame_stashes_golden_and_scores_only_after_finalize() {
        let sink = HeadlessSessionSink::new_viewer(ReadbackMode::FinalFrameOnly);
        let frame = cpu_test_card_frame(640, 360, 7);

        // Not requested yet: nothing stashed.
        sink.on_video_frame(&frame, false);
        assert!(
            sink.golden_stash
                .lock()
                .expect("stash")
                .final_frame
                .is_none()
        );

        sink.capture_golden_now.store(true, Ordering::Release);
        sink.on_video_frame(&frame, false);
        // Held immediately (final-frame wait returns), but nothing scored on the decode path.
        assert!(sink.golden_captured.load(Ordering::Acquire));
        assert!(
            sink.golden_stash
                .lock()
                .expect("stash")
                .final_frame
                .is_some()
        );
        assert!(sink.visual_score().is_none());
        assert_eq!(sink.readback_overhead_us.load(Ordering::Relaxed), 0);

        // Later frames do not replace the stashed final frame.
        sink.on_video_frame(&cpu_test_card_frame(640, 360, 8), false);
        assert_eq!(
            sink.golden_stash
                .lock()
                .expect("stash")
                .final_frame
                .as_ref()
                .map(|f| f.frame_id),
            Some(7)
        );

        sink.finalize_goldens();
        let score = sink.visual_score().expect("visual score after finalize");
        assert!(score.psnr_db > 40.0, "{score:?}");
        assert!(score.ssim > 0.99, "{score:?}");
        assert!(score.barcode_ok, "{score:?}");
        assert!(sink.readback_overhead_us.load(Ordering::Relaxed) > 0);
        assert!(sink.readback_error.lock().expect("err").is_none());
        assert!(
            sink.golden_stash
                .lock()
                .expect("stash")
                .final_frame
                .is_none()
        );

        // Finalize is idempotent once drained.
        sink.finalize_goldens();
        assert!(sink.visual_score().is_some());
    }

    #[test]
    fn periodic_golden_stash_is_bounded_and_evenly_spread() {
        let sink = HeadlessSessionSink::new_viewer(ReadbackMode::PeriodicGolden);
        let frame = cpu_test_card_frame(320, 240, 1);
        let periods = 40u64;
        for _ in 0..periods * GOLDEN_PERIOD_FRAMES {
            sink.on_video_frame(&frame, false);
        }
        assert!(
            sink.visual_score().is_none(),
            "no scoring on the decode path"
        );
        assert_eq!(sink.readback_overhead_us.load(Ordering::Relaxed), 0);
        assert!(!sink.golden_captured.load(Ordering::Acquire));
        {
            let stash = sink.golden_stash.lock().expect("stash");
            assert!(!stash.periodic.is_empty());
            assert!(
                stash.periodic.len() <= MAX_PERIODIC_GOLDEN_STASH,
                "{}",
                stash.periodic.len()
            );
            // 40 periods at cap 8 -> stride 8: periods 8, 16, 24, 32, 40.
            assert_eq!(stash.periodic_stride, 8);
            assert_eq!(stash.periodic.len(), 5);
        }

        // The final frame is still stashed in periodic mode and scored with the rest.
        sink.capture_golden_now.store(true, Ordering::Release);
        sink.on_video_frame(&frame, false);
        assert!(sink.golden_captured.load(Ordering::Acquire));
        sink.finalize_goldens();
        assert!(sink.visual_score().is_some());
        assert!(sink.readback_overhead_us.load(Ordering::Relaxed) > 0);
        let stash = sink.golden_stash.lock().expect("stash");
        assert!(stash.periodic.is_empty() && stash.final_frame.is_none());
    }

    #[test]
    fn periodic_score_preserves_failures_even_when_psnr_improves() {
        let good = StaticVisualScore {
            psnr_db: 38.0,
            ssim: 0.97,
            barcode_ok: true,
            passes_lan_gate: true,
            ..Default::default()
        };
        for bad in [
            StaticVisualScore {
                psnr_db: 42.,
                ssim: 0.96,
                ..good.clone()
            },
            StaticVisualScore {
                psnr_db: 41.,
                barcode_ok: false,
                ..good.clone()
            },
            StaticVisualScore {
                psnr_db: 37.99999,
                ..good
            },
        ] {
            let merged = good.worst_with(&bad);
            assert_eq!(merged, bad.worst_with(&good));
            assert!(!merged.passes_lan_gate);
            assert!(loopback_scorecard_failed(&Scorecard {
                static_visual: Some(merged),
                ..Default::default()
            }));
        }
        assert!(good.worst_with(&good).passes_lan_gate);
    }

    #[test]
    fn loopback_verdict_fails_when_hover_gate_fails_without_wrong_matches() {
        let mut sc = Scorecard::default();
        assert!(!loopback_scorecard_failed(&sc));

        sc.hover_oracle = Some(oracles::HoverOracleReport {
            stimuli_sent: 10,
            matched: 10,
            passes_gate: true,
            ..Default::default()
        });
        assert!(!loopback_scorecard_failed(&sc));

        // P95 censored by misses: gate fails with zero wrong matches.
        sc.hover_oracle = Some(oracles::HoverOracleReport {
            stimuli_sent: 10,
            matched: 6,
            misses: 4,
            wrong_matches: 0,
            p95_censored_by_misses: true,
            passes_gate: false,
            ..Default::default()
        });
        assert!(loopback_scorecard_failed(&sc));

        sc.hover_oracle = Some(oracles::HoverOracleReport {
            wrong_matches: 1,
            passes_gate: true,
            ..Default::default()
        });
        assert!(loopback_scorecard_failed(&sc));

        sc.hover_oracle = None;
        sc.stuck_keys = 1;
        assert!(loopback_scorecard_failed(&sc));
        sc.stuck_keys = 0;
        sc.telemetry_gap = true;
        assert!(loopback_scorecard_failed(&sc));
    }

    #[test]
    fn startup_stage_extraction_keeps_host_and_viewer_clock_domains_separate() {
        // Deliberately use completely disjoint monotonic epochs (host @ 10_000_000 us,
        // viewer @ 900_000_000 us) to prove cross-machine clocks are never conflated.
        let host_origin_us = 10_000_000u64;
        let viewer_origin_us = 900_000_000u64;

        let host_events = vec![
            // Idle keepalive must be ignored for first active IDR attribution.
            TraceEvent::new(
                host_origin_us + 20_000,
                TraceRole::Host,
                TraceEventKind::FrameHost {
                    capture_seq: 1,
                    frame_id: 1,
                    is_keyframe: false,
                    is_idle_keepalive: true,
                    wire_bytes: 64,
                    wire_with_fec_bytes: 64,
                    slice_count: 1,
                    fec_group: 8,
                    abr_kbps: 20_000,
                    last_injected_input_seq: 0,
                    source_pts_us: host_origin_us + 19_000,
                    host_total_us: 1_000,
                },
            ),
            // Active frame #1: capture at +510 ms, encode 12 ms -> encoded at +522 ms,
            // channel_queue 1 ms, quic_slice_tx 2 ms -> tx_done at +525 ms.
            TraceEvent::new(
                host_origin_us + 525_000,
                TraceRole::Host,
                TraceEventKind::FrameHost {
                    capture_seq: 2,
                    frame_id: 1,
                    is_keyframe: true,
                    is_idle_keepalive: false,
                    wire_bytes: 184_320,
                    wire_with_fec_bytes: 215_040,
                    slice_count: 180,
                    fec_group: 8,
                    abr_kbps: 20_000,
                    last_injected_input_seq: 0,
                    source_pts_us: host_origin_us + 510_000,
                    host_total_us: 15_000,
                },
            )
            .with_stage(host_stages::ENCODE, 12_000)
            .with_stage(host_stages::CHANNEL_QUEUE, 1_000)
            .with_stage(host_stages::QUIC_SLICE_TX, 2_000),
        ];

        let mut host = HostStartupStages {
            host_prestart_capture_ms: Some(1.5),
            host_legs_bound_ms: Some(140.0),
            ..HostStartupStages::default()
        };
        host.fill_from_events(&host_events, host_origin_us);
        assert_eq!(host.host_first_capture_ms, Some(510.0));
        assert_eq!(host.host_first_frame_encoded_ms, Some(522.0));
        assert_eq!(host.host_first_frame_tx_done_ms, Some(525.0));
        assert_eq!(host.host_first_frame_encode_stage_ms, Some(12.0));
        assert_eq!(host.host_first_idr_wire_bytes, Some(184_320));
        assert_eq!(host.host_first_idr_wire_with_fec_bytes, Some(215_040));
        assert!(!host.needs_first_frame_data());

        let viewer_events = vec![
            TraceEvent::new(
                viewer_origin_us + 950_000,
                TraceRole::Viewer,
                TraceEventKind::FrameViewer {
                    frame_id: 1,
                    last_injected_input_seq: 0,
                    zero_copy: true,
                    fec_recovered: false,
                    fec_wasted_bytes: 0,
                    inter_frame_gap_us: 0,
                    pacing_error_us: 0,
                    viewer_total_us: 18_000,
                    host_capture_ts_us: host_origin_us + 510_000,
                    viewer_first_slice_us: viewer_origin_us + 932_000,
                    viewer_present_call_us: viewer_origin_us + 950_000,
                },
            )
            .with_stage(viewer_stages::WIRE_FIRST_TO_LAST_SLICE, 8_000)
            .with_stage(viewer_stages::DECODE, 6_500)
            .with_stage(viewer_stages::GPU_UPLOAD, 1_000)
            .with_stage(viewer_stages::TO_PRESENT_CALL, 500),
        ];

        let mut viewer = ViewerStartupStages {
            viewer_grant_ready_ms: Some(42.0),
            viewer_legs_bound_ms: Some(135.0),
            ..ViewerStartupStages::default()
        };
        viewer.fill_from_events(&viewer_events, viewer_origin_us);
        assert_eq!(viewer.viewer_grant_ready_ms, Some(42.0));
        assert_eq!(viewer.viewer_legs_bound_ms, Some(135.0));
        assert_eq!(viewer.viewer_first_slice_received_ms, Some(932.0));
        assert_eq!(viewer.viewer_first_wire_span_ms, Some(8.0));
        assert_eq!(viewer.viewer_first_decode_stage_ms, Some(6.5));
        assert_eq!(viewer.viewer_first_frame_decoded_ms, Some(948.5));
        assert!(!viewer.needs_first_frame_data());
    }

    #[test]
    fn write_scorecard_with_startup_preserves_backward_compatible_scorecard_json() {
        let sc_path = unique_temp_trace_path("startup-scorecard");
        let sc = Scorecard {
            schema_version: 1,
            handshake_ms: Some(123.4),
            time_to_first_frame_ms: Some(410.5),
            ..Scorecard::default()
        };
        let startup = StartupStageBreakdown {
            host: Some(HostStartupStages {
                host_legs_bound_ms: Some(120.0),
                host_first_frame_encoded_ms: Some(360.0),
                host_first_idr_wire_bytes: Some(92_000),
                ..HostStartupStages::default()
            }),
            viewer: Some(ViewerStartupStages {
                viewer_grant_ready_ms: Some(18.0),
                viewer_legs_bound_ms: Some(123.0),
                viewer_first_slice_received_ms: Some(380.0),
                viewer_first_frame_decoded_ms: Some(408.0),
                ..ViewerStartupStages::default()
            }),
        };
        write_scorecard_with_startup(&sc_path, &sc, Some(&startup))
            .expect("write backward-compatible scorecard");
        let raw = fs::read_to_string(&sc_path).expect("read scorecard");
        let _ = fs::remove_file(&sc_path);

        // Existing Scorecard deserialization must continue working identically.
        let decoded: Scorecard =
            serde_json::from_str(&raw).expect("Scorecard must remain backward-compatible");
        assert_eq!(decoded.handshake_ms, Some(123.4));
        assert_eq!(decoded.time_to_first_frame_ms, Some(410.5));

        // Additive `ttff_stages` block carries explicit host_* and viewer_* clock domains.
        let val: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON");
        let stages = &val["ttff_stages"];
        assert_eq!(stages["host"]["host_legs_bound_ms"], 120.0);
        assert_eq!(stages["host"]["host_first_frame_encoded_ms"], 360.0);
        assert_eq!(stages["host"]["host_first_idr_wire_bytes"], 92_000);
        assert_eq!(stages["viewer"]["viewer_grant_ready_ms"], 18.0);
        assert_eq!(stages["viewer"]["viewer_legs_bound_ms"], 123.0);
        assert_eq!(stages["viewer"]["viewer_first_slice_received_ms"], 380.0);
        assert_eq!(stages["viewer"]["viewer_first_frame_decoded_ms"], 408.0);
    }

    #[test]
    fn headless_sink_records_first_frame_timestamps_once_without_overwrite() {
        let sink = HeadlessSessionSink::new_viewer(ReadbackMode::Off);
        let addr: SocketAddr = "127.0.0.1:24940".parse().expect("addr");
        sink.on_peer_connected(addr);
        let first_conn = sink.first_connected_ts_us.load(Ordering::Acquire);
        assert!(first_conn > 0);
        sink.on_peer_connected(addr);
        assert_eq!(
            sink.first_connected_ts_us.load(Ordering::Acquire),
            first_conn
        );

        let mut f1 = cpu_test_card_frame(320, 240, 1);
        f1.decode_done_us = 123_456;
        sink.on_video_frame(&f1, false);
        let first_frame = sink.first_frame_ts_us.load(Ordering::Acquire);
        assert!(first_frame > 0);
        assert_eq!(
            sink.first_decode_done_ts_us.load(Ordering::Acquire),
            123_456
        );

        let mut f2 = cpu_test_card_frame(320, 240, 2);
        f2.decode_done_us = 999_999;
        sink.on_video_frame(&f2, false);
        assert_eq!(sink.first_frame_ts_us.load(Ordering::Acquire), first_frame);
        assert_eq!(
            sink.first_decode_done_ts_us.load(Ordering::Acquire),
            123_456
        );
    }

    #[test]
    fn code_scroll_hold_cli_parsing_and_high_entropy_passthrough() {
        let ctrl = "a".repeat(64);
        let media = "b".repeat(64);
        let tok = "0123456789abcdef0123456789abcdef";

        // `--workload code_scroll_hold` parses cleanly across loopback, host, and viewer.
        let lb = SessionE2eConfig::parse(&to_args(&[
            "--role",
            "loopback",
            "--pinned",
            "--workload",
            CODE_SCROLL_HOLD_WORKLOAD,
        ]))
        .expect("parse loopback code_scroll_hold");
        assert_eq!(lb.workload, CODE_SCROLL_HOLD_WORKLOAD);
        assert!(!lb.high_entropy_synthetic);

        let host_cs = SessionE2eConfig::parse(&to_args(&[
            "--role",
            "host",
            "--pinned",
            "--direction",
            "viewer-dials-host",
            "--workload",
            CODE_SCROLL_HOLD_WORKLOAD,
            "--session-id",
            "scr-cs-1",
            "--binding-token",
            tok,
            "--peer-control-node-id",
            &ctrl,
            "--peer-media-node-id",
            &media,
        ]))
        .expect("parse host code_scroll_hold");
        assert_eq!(host_cs.workload, CODE_SCROLL_HOLD_WORKLOAD);

        let viewer_cs = SessionE2eConfig::parse(&to_args(&[
            "--role",
            "viewer",
            "--pinned",
            "--workload",
            CODE_SCROLL_HOLD_WORKLOAD,
        ]))
        .expect("parse viewer code_scroll_hold");
        assert_eq!(viewer_cs.workload, CODE_SCROLL_HOLD_WORKLOAD);

        // Mutually exclusive with `--high-entropy-synthetic`.
        assert!(
            SessionE2eConfig::parse(&to_args(&[
                "--role",
                "loopback",
                "--pinned",
                "--workload",
                CODE_SCROLL_HOLD_WORKLOAD,
                "--high-entropy-synthetic",
            ]))
            .is_err()
        );

        // `--high-entropy-synthetic` parses cleanly in both `--role host` and `--role loopback`.
        let lb_he = SessionE2eConfig::parse(&to_args(&[
            "--role",
            "loopback",
            "--pinned",
            "--high-entropy-synthetic",
        ]))
        .expect("parse loopback high-entropy");
        assert!(lb_he.high_entropy_synthetic);

        let host_he = SessionE2eConfig::parse(&to_args(&[
            "--role",
            "host",
            "--pinned",
            "--direction",
            "viewer-dials-host",
            "--high-entropy-synthetic",
            "--session-id",
            "scr-he-1",
            "--binding-token",
            tok,
            "--peer-control-node-id",
            &ctrl,
            "--peer-media-node-id",
            &media,
        ]))
        .expect("parse host high-entropy");
        assert!(host_he.high_entropy_synthetic);
    }

    #[test]
    fn code_scroll_hold_sink_scores_by_barcode_content_id_and_falls_back_to_latest_on_idle() {
        let sink = HeadlessSessionSink::new_viewer(ReadbackMode::FinalFrameOnly)
            .with_code_scroll_hold(true);
        let mut card = plugged_in_media::CodeScrollHoldCard::new(640, 360);
        let (content_id, buf) = card.render_tick_nv12_owned(65);
        assert_eq!(content_id, 60);

        // Wire `frame_id` (999) deliberately differs from `content_id` (60), simulating
        // post-refinement P-frames whose wire sequence advanced while content held static.
        let frame = VideoFrame {
            frame_id: 999,
            width: 640,
            height: 360,
            pixel_format: buf.pixel_format,
            matrix: buf.matrix,
            is_keyframe: false,
            capture_ts_us: 0,
            decode_done_us: 0,
            backing: FrameBacking::CpuNv12(buf),
        };
        sink.on_video_frame(&frame, false);

        // Simulate static 0.000 Mbps idle when final golden capture is requested (no further
        // frames arrive before `finalize_goldens`).
        sink.capture_golden_now.store(true, Ordering::Release);
        assert!(!sink.golden_captured.load(Ordering::Acquire));

        sink.finalize_goldens();
        let score = sink
            .visual_score()
            .expect("visual score from latest settled frame");
        assert!(score.barcode_ok, "{score:?}");
        assert!(score.luma_psnr_db > 50.0, "{score:?}");
        assert!(score.ssim > 0.99, "{score:?}");
        assert!(score.text_region_ssim > 0.99, "{score:?}");
        // Dense 1-px coloured syntax text has a ~30.8 dB RGB PSNR ceiling under 4:2:0 NV12 chroma
        // subsampling even with zero compression loss (while luma PSNR exceeds 56 dB).
        assert!(score.psnr_db > 29.0, "{score:?}");
        assert!(score.color_bar_max_err <= 4, "{score:?}");
        assert!(sink.readback_error.lock().expect("err").is_none());
    }

    #[test]
    fn pinned_host_outcome_preserves_early_task_errors_and_reports_true_timeouts() {
        let unsupported = "--workload code_scroll_hold host synthesis currently requires Linux";
        assert_eq!(
            resolve_pinned_host_outcome(false, true, Err(unsupported.to_owned())),
            Err(unsupported.to_owned()),
        );
        assert_eq!(
            resolve_pinned_host_outcome(false, true, Ok(())),
            Err("host streamer exited before sending a video frame".to_owned()),
        );
        assert_eq!(
            resolve_pinned_host_outcome(false, false, Ok(())),
            Err("host never sent a video frame within 30 s".to_owned()),
        );
        assert_eq!(
            resolve_pinned_host_outcome(
                false,
                false,
                Err("host streamer did not exit within 6 s".to_owned()),
            ),
            Err(
                "host never sent a video frame within 30 s (host streamer did not exit within 6 s)"
                    .to_owned()
            ),
        );
        assert_eq!(resolve_pinned_host_outcome(true, false, Ok(())), Ok(0));
        assert_eq!(
            resolve_pinned_host_outcome(true, false, Err("late stream failure".to_owned())),
            Err("late stream failure".to_owned()),
        );
    }

    #[test]
    fn loopback_outcome_combiner_preserves_both_host_and_viewer_errors() {
        assert_eq!(
            combine_loopback_outcomes(Ok(()), Ok(1u8), Ok(42u32)),
            Ok(42)
        );
        assert_eq!(
            combine_loopback_outcomes(Err("host unsupported".into()), Ok(1u8), Ok(42u32)),
            Err("host unsupported".to_owned()),
        );
        assert_eq!(
            combine_loopback_outcomes::<u8, u32>(
                Ok(()),
                Err("viewer decode failed".into()),
                Ok(42u32),
            ),
            Err("viewer decode failed".to_owned()),
        );
        assert_eq!(
            combine_loopback_outcomes::<u8, u32>(
                Err("host shutdown failed".into()),
                Err("viewer decode failed".into()),
                Ok(42u32),
            ),
            Err(
                "host error: host shutdown failed; viewer phase error: viewer decode failed"
                    .to_owned()
            ),
        );
    }
}
