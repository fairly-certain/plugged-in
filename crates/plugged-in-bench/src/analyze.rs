//! Per-clock-domain trace analyzer, linear clock-skew fitter, bottleneck classifier,
//! telemetry-gap detector, and A/B scorecard differ (`plugged-in-bench analyze-trace`).
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::Path;

use plugged_in_protocol::NetworkPath;
use plugged_in_session::telemetry::{SCHEMA_VERSION, TraceEvent, TraceEventKind, TraceRole};
use serde::{Deserialize, Serialize};

use crate::oracles::{
    DEFAULT_HOVER_TIMEOUT_MS, EnvState, HoverObservation, HoverOracle, HoverOracleReport,
    HoverStimulus, MotionCadenceScore, NumberedMovieOracle, ReadbackMode, StaticVisualScore,
};

/// Threshold (ms) above which unexplained per-clock-domain latency triggers `TELEMETRY_GAP`.
pub const UNEXPLAINED_GAP_THRESHOLD_MS: f64 = 1.0;

/// Relative percentage change threshold (`> 5%`) for A/B win vs regression classification.
pub const DIFF_THRESHOLD_PCT: f64 = 5.0;

/// Distribution summary statistics in milliseconds.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LatencyStats {
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub mean_ms: f64,
    pub max_ms: f64,
    pub samples: usize,
}

impl LatencyStats {
    /// Compute percentile/mean/max statistics from a slice of millisecond samples.
    #[must_use]
    pub fn from_samples(samples: &[f64]) -> Self {
        if samples.is_empty() {
            return Self::default();
        }
        let mut sorted: Vec<f64> = samples.iter().copied().filter(|v| v.is_finite()).collect();
        if sorted.is_empty() {
            return Self::default();
        }
        sorted.sort_by(f64::total_cmp);
        let n = sorted.len();
        let sum: f64 = sorted.iter().sum();
        Self {
            p50_ms: percentile_sorted(&sorted, 0.50),
            p95_ms: percentile_sorted(&sorted, 0.95),
            p99_ms: percentile_sorted(&sorted, 0.99),
            mean_ms: sum / n as f64,
            max_ms: sorted[n - 1],
            samples: n,
        }
    }
}

fn percentile_sorted(sorted: &[f64], q: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * q.clamp(0.0, 1.0)).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// Linear clock-skew model mapping host monotonic microseconds onto the viewer clock domain:
///
/// `viewer_us ≈ host_us + offset_us + skew_ppm * ((host_us - t0_host_us) / 1e6)`
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ClockFit {
    /// Whether at least one valid `ClockSync` sample was fitted.
    pub valid: bool,
    /// Reference host timestamp (us) where `offset_us` is evaluated.
    pub t0_host_us: u64,
    /// Clock offset `viewer_us - host_us` at `t0_host_us` (microseconds).
    pub offset_us: f64,
    /// Relative crystal frequency drift in parts-per-million (us per second of host time).
    pub skew_ppm: f64,
    /// Minimum observed round-trip time among fitted samples (microseconds).
    pub rtt_min_us: f64,
    /// Worst-case symmetric one-way path asymmetry bound (`rtt_min_us / 2.0`, microseconds).
    pub asymmetry_bound_us: f64,
    /// True when calibrated via a sub-millisecond USB `adb reverse` side channel.
    pub usb_calibrated: bool,
    /// Directly measured network path asymmetry (`network_offset - usb_offset`, us) when both
    /// USB side-channel and network `ClockSync` samples are present.
    pub measured_asymmetry_us: Option<f64>,
    /// Total valid `ClockSync` samples seen.
    pub samples_total: usize,
    /// Samples retained after min-RTT queueing-spike rejection.
    pub samples_used: usize,
    /// RMS fit residual across retained samples (microseconds).
    pub residual_rms_us: f64,
}

impl ClockFit {
    /// Convert a host monotonic timestamp (us) into the viewer clock domain (us).
    #[inline]
    #[must_use]
    pub fn host_to_viewer_us(&self, host_ts_us: u64) -> f64 {
        let dt_s = (host_ts_us as f64 - self.t0_host_us as f64) / 1_000_000.0;
        host_ts_us as f64 + self.offset_us + self.skew_ppm * dt_s
    }

    /// Asymmetry bound expressed in milliseconds (`± wire_asymmetry_bound_ms`).
    #[inline]
    #[must_use]
    pub fn asymmetry_bound_ms(&self) -> f64 {
        self.asymmetry_bound_us / 1_000.0
    }
}

#[derive(Debug, Clone, Copy)]
struct ClockSample {
    t_host_mid_us: f64,
    offset_us: f64,
    rtt_us: f64,
    usb_side_channel: bool,
}

fn extract_clock_sample(
    t1_tx_us: u64,
    t2_rx_us: u64,
    t3_tx_us: u64,
    t4_rx_us: u64,
    usb_side_channel: bool,
) -> Option<ClockSample> {
    if t4_rx_us < t1_tx_us || t3_tx_us < t2_rx_us {
        return None;
    }
    let total_span = (t4_rx_us - t1_tx_us) as f64;
    let host_turnaround = (t3_tx_us - t2_rx_us) as f64;
    let rtt_us = total_span - host_turnaround;
    if rtt_us < 0.0 || !rtt_us.is_finite() {
        return None;
    }
    // NTP-style offset mapping host -> viewer:
    //   t2 = t1 - offset + d_fwd  =>  t1 - t2 = offset - d_fwd
    //   t4 = t3 + offset + d_rev  =>  t4 - t3 = offset + d_rev
    //   offset ≈ ((t1 - t2) + (t4 - t3)) / 2
    let offset_us =
        ((t1_tx_us as f64 - t2_rx_us as f64) + (t4_rx_us as f64 - t3_tx_us as f64)) * 0.5;
    let t_host_mid_us = (t2_rx_us as f64 + t3_tx_us as f64) * 0.5;
    Some(ClockSample {
        t_host_mid_us,
        offset_us,
        rtt_us,
        usb_side_channel,
    })
}

/// Fit linear `offset_us + skew_ppm * t_s` using min-RTT filtering and ordinary least squares.
///
/// When `usb_side_channel: true` samples are present, they are used as the authoritative
/// clock reference (and network samples, if also present, quantify exact link asymmetry).
#[must_use]
pub fn fit_clock_skew(events: &[TraceEvent]) -> ClockFit {
    let mut seen: BTreeSet<(u64, bool)> = BTreeSet::new();
    let mut usb_samples = Vec::new();
    let mut net_samples = Vec::new();

    for ev in events {
        if let TraceEventKind::ClockSync {
            seq,
            t1_tx_us,
            t2_rx_us,
            t3_tx_us,
            t4_rx_us,
            usb_side_channel,
        } = ev.event
        {
            if !seen.insert((seq, usb_side_channel)) {
                continue;
            }
            if let Some(s) =
                extract_clock_sample(t1_tx_us, t2_rx_us, t3_tx_us, t4_rx_us, usb_side_channel)
            {
                if usb_side_channel {
                    usb_samples.push(s);
                } else {
                    net_samples.push(s);
                }
            }
        }
    }

    let (primary, usb_calibrated) = if !usb_samples.is_empty() {
        (&usb_samples, true)
    } else if !net_samples.is_empty() {
        (&net_samples, false)
    } else {
        return ClockFit::default();
    };

    let mut fit = fit_samples_ols(primary, usb_calibrated);

    // If calibrated via USB side channel AND network samples exist, measure real asymmetry.
    if usb_calibrated && !net_samples.is_empty() {
        let net_fit = fit_samples_ols(&net_samples, false);
        if net_fit.valid {
            // Compare predicted offset at the midpoint of the network samples.
            let net_at_t0 = net_fit.offset_us;
            let usb_at_net_t0 = fit.offset_us
                + fit.skew_ppm
                    * ((net_fit.t0_host_us as f64 - fit.t0_host_us as f64) / 1_000_000.0);
            fit.measured_asymmetry_us = Some(net_at_t0 - usb_at_net_t0);
        }
    }

    fit
}

fn fit_samples_ols(samples: &[ClockSample], usb_calibrated: bool) -> ClockFit {
    if samples.is_empty() {
        return ClockFit::default();
    }
    let samples_total = samples.len();
    let rtt_min_us = samples
        .iter()
        .map(|s| s.rtt_us)
        .fold(f64::INFINITY, f64::min);

    // Min-RTT spike rejection: retain samples near the floor (<= 1.25 * rtt_min + 250 us).
    // If fewer than 2 survive (when >= 2 exist), fall back to the lowest-RTT 40% (min 2).
    let threshold = rtt_min_us * 1.25 + 250.0;
    let mut filtered: Vec<ClockSample> = samples
        .iter()
        .copied()
        .filter(|s| s.rtt_us <= threshold)
        .collect();

    if filtered.len() < 2 && samples.len() >= 2 {
        let mut by_rtt = samples.to_vec();
        by_rtt.sort_by(|a, b| a.rtt_us.total_cmp(&b.rtt_us));
        let keep = ((by_rtt.len() * 2) / 5).max(2).min(by_rtt.len());
        filtered = by_rtt[..keep].to_vec();
    }

    filtered.sort_by(|a, b| a.t_host_mid_us.total_cmp(&b.t_host_mid_us));
    let t0_host_us = filtered[0].t_host_mid_us.max(0.0).round() as u64;

    if filtered.len() == 1 {
        return ClockFit {
            valid: true,
            t0_host_us,
            offset_us: filtered[0].offset_us,
            skew_ppm: 0.0,
            rtt_min_us,
            asymmetry_bound_us: rtt_min_us * 0.5,
            usb_calibrated,
            measured_asymmetry_us: None,
            samples_total,
            samples_used: 1,
            residual_rms_us: 0.0,
        };
    }

    // Ordinary least squares: y_i = a + b * x_i where x_i = (t_i - t0) / 1e6 [s], y_i = offset_us.
    let n = filtered.len() as f64;
    let mut sum_x = 0.0;
    let mut sum_y = 0.0;
    for s in &filtered {
        let x = (s.t_host_mid_us - t0_host_us as f64) / 1_000_000.0;
        sum_x += x;
        sum_y += s.offset_us;
    }
    let mean_x = sum_x / n;
    let mean_y = sum_y / n;

    let mut sxx = 0.0;
    let mut sxy = 0.0;
    for s in &filtered {
        let x = (s.t_host_mid_us - t0_host_us as f64) / 1_000_000.0;
        let dx = x - mean_x;
        sxx += dx * dx;
        sxy += dx * (s.offset_us - mean_y);
    }

    let (offset_us, skew_ppm) = if sxx > 1e-12 {
        let slope = sxy / sxx;
        let intercept = mean_y - slope * mean_x;
        (intercept, slope)
    } else {
        (mean_y, 0.0)
    };

    let mut sq_err = 0.0;
    for s in &filtered {
        let x = (s.t_host_mid_us - t0_host_us as f64) / 1_000_000.0;
        let pred = offset_us + skew_ppm * x;
        let err = s.offset_us - pred;
        sq_err += err * err;
    }
    let residual_rms_us = (sq_err / n).sqrt();

    ClockFit {
        valid: true,
        t0_host_us,
        offset_us,
        skew_ppm,
        rtt_min_us,
        asymmetry_bound_us: rtt_min_us * 0.5,
        usb_calibrated,
        measured_asymmetry_us: None,
        samples_total,
        samples_used: filtered.len(),
        residual_rms_us,
    }
}

/// Per-clock-domain stage waterfall & telemetry-gap summary.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DomainAudit {
    pub host_stages: BTreeMap<String, LatencyStats>,
    pub viewer_stages: BTreeMap<String, LatencyStats>,
    pub host_total_ms: LatencyStats,
    pub viewer_total_ms: LatencyStats,
    pub host_unexplained_p50_ms: f64,
    pub host_unexplained_p95_ms: f64,
    pub viewer_unexplained_p50_ms: f64,
    pub viewer_unexplained_p95_ms: f64,
    pub host_active_frames: u64,
    pub host_idle_keepalives: u64,
    pub viewer_received_frames: u64,
    pub viewer_presented_frames: u64,
    pub attributed_drops: u64,
    pub unattributed_drops: u64,
    pub drops_by_stage: BTreeMap<String, u64>,
    pub telemetry_gap: bool,
    pub gap_reasons: Vec<String>,
}

/// Top bottleneck classification from harness §4 Component E.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BottleneckReport {
    pub top_latency_contributor: String,
    pub top_latency_p95_ms: f64,
    pub top_pacing_jitter_contributor: String,
    pub top_pacing_jitter_spread_ms: f64,
    pub top_freeze_or_drop_cause: String,
}

/// Concurrent bulk clipboard workload result (`W3-05`), merged from host + viewer `SessionMeta`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BulkTransferScore {
    pub bulk_target_bytes: u64,
    pub bulk_bytes_completed: u64,
    pub bulk_duration_ms: u64,
    pub bulk_yield_events: u64,
    pub bulk_total_yield_ms: u64,
    pub bulk_yielding: bool,
    pub bulk_completed: bool,
    pub bulk_digest_ok: bool,
}

/// Separate raw-encoded (`hvcc_payload`) vs post-packetizer wire-with-FEC throughput & burst peaks
/// (per Apple QA1958 / `SEAT-AND-MEDIA-HARDENING.md` §3.2).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BitratePeaks {
    pub frames: usize,
    pub encoded_frame_bytes_mean: f64,
    pub encoded_frame_bytes_p95: f64,
    pub encoded_frame_bytes_max: u32,
    pub encoded_avg_mbps: f64,
    pub encoded_peak_1s_mbps: f64,
    pub encoded_peak_100ms_mbps: f64,
    pub wire_with_fec_frame_bytes_mean: f64,
    pub wire_with_fec_frame_bytes_p95: f64,
    pub wire_with_fec_frame_bytes_max: u32,
    pub wire_with_fec_avg_mbps: f64,
    pub wire_with_fec_peak_1s_mbps: f64,
    pub wire_with_fec_peak_100ms_mbps: f64,
}

/// Optional macOS VideoToolbox encoder diagnostics (`WX-02b`), extracted from host `SessionMeta`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct VtEncoderMeta {
    pub hw_accel: Option<bool>,
    pub data_rate_limits_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_rate_limits_mult: Option<f64>,
    pub data_rate_limits_os_status: Option<i32>,
    pub data_rate_limits_readback_bytes: Option<i64>,
    pub data_rate_limits_readback_window_ms: Option<u32>,
}

/// Complete session analysis scorecard serialized as `scorecard.json`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Scorecard {
    pub schema_version: u32,
    pub clock_fit: ClockFit,
    pub wire_asymmetry_bound_ms: f64,
    pub to_present_call_ms: LatencyStats,
    pub to_vsync_ms: Option<LatencyStats>,
    pub present_call_to_vsync_ms: Option<LatencyStats>,
    pub wire_span_ms: Option<LatencyStats>,
    pub pacing_jitter_ms: LatencyStats,
    pub passive_input_to_display_ms: Option<LatencyStats>,
    pub cursor_plane_ms: Option<LatencyStats>,
    pub true_drop_rate_pct: f64,
    pub max_freeze_ms: f64,
    pub zero_copy_pct: f64,
    pub idle_mbps: f64,
    pub stuck_keys: u64,
    pub domain_audit: DomainAudit,
    pub bottlenecks: BottleneckReport,
    pub telemetry_gap: bool,
    pub gap_reasons: Vec<String>,
    /// Canonical 6-state route the session ran over (`SessionMeta` / `NetWindow`).
    #[serde(default)]
    pub network_path: NetworkPath,
    /// Session handshake duration (`SessionMeta.handshake_ms`), when recorded.
    #[serde(default)]
    pub handshake_ms: Option<f64>,
    /// Time to first frame (`SessionMeta.time_to_first_frame_ms`), when recorded.
    #[serde(default)]
    pub time_to_first_frame_ms: Option<f64>,
    /// Unique-ID hover-to-highlight oracle verdict (present when hover stimuli were sent).
    #[serde(default)]
    pub hover_oracle: Option<HoverOracleReport>,
    /// This run requires a decoded ID and visible highlight for every sent stimulus.
    #[serde(default)]
    pub pixel_hover_required: bool,
    /// Static colour/text fidelity (present when golden-pair `visual_*` tags were traced).
    #[serde(default)]
    pub static_visual: Option<StaticVisualScore>,
    /// Motion & cadence score (always computed, independent of static fidelity).
    #[serde(default)]
    pub motion_cadence: MotionCadenceScore,
    /// AWDL / thermal / foreground / readback environment (present when traced).
    #[serde(default)]
    pub env_state: Option<EnvState>,
    /// Concurrent bulk clipboard workload result (present only when a bulk workload ran).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bulk_transfer: Option<BulkTransferScore>,
    /// Separate raw encoded (`hvcc_payload`) vs post-packetizer wire-with-FEC burst peaks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitrate_peaks: Option<BitratePeaks>,
    /// Optional VideoToolbox rate-control diagnostics from host `SessionMeta`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vt_encoder: Option<VtEncoderMeta>,
    /// Active (non-keepalive) delivered viewer frame rate over the observed presentation span.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_delivered_fps: Option<f64>,
}

/// Tag keys that carry `env_state` fields on `SessionMeta` / `DeviceWindow` events.
const ENV_TAG_KEYS: [&str; 6] = [
    "awdl_state",
    "host_thermal",
    "viewer_thermal",
    "foreground",
    "readback_mode",
    "readback_overhead_us",
];

/// Map a free-form `path_kind` string (slug, alias, or `derp:<region>`) onto [`NetworkPath`].
#[must_use]
pub fn parse_network_path_kind(raw: &str) -> Option<NetworkPath> {
    let norm = raw.trim().to_ascii_lowercase().replace('-', "_");
    let (kind, region) = match norm.split_once(':') {
        Some((k, r)) => (k.to_owned(), r.trim().to_owned()),
        None => (norm, String::new()),
    };
    match kind.as_str() {
        "direct_lan" | "lan" | "direct" => Some(NetworkPath::DirectLan),
        "tailscale_direct" | "tailscale" => Some(NetworkPath::TailscaleDirect),
        "tailscale_peer_relay" | "peer_relay" => Some(NetworkPath::TailscalePeerRelay),
        "tailscale_derp" | "derp" => Some(NetworkPath::TailscaleDerp { region }),
        "idle" => Some(NetworkPath::Idle),
        "unavailable" => Some(NetworkPath::Unavailable),
        _ => None,
    }
}

fn network_path_from_tags_or_kind(ev: &TraceEvent, path_kind: &str) -> Option<NetworkPath> {
    ev.tags
        .get("network_path_json")
        .and_then(|j| serde_json::from_str::<NetworkPath>(j).ok())
        .or_else(|| parse_network_path_kind(path_kind))
}

fn positive_ms(v: f64) -> Option<f64> {
    (v.is_finite() && v > 0.0).then_some(v)
}

fn parse_tag<T: std::str::FromStr>(ev: &TraceEvent, key: &str) -> Option<T> {
    ev.tags.get(key).and_then(|s| s.trim().parse::<T>().ok())
}

/// Session-level metadata extracted from `SessionMeta` / `NetWindow` / `DeviceWindow` events.
#[derive(Debug, Default)]
struct SessionMetaSummary {
    network_path: Option<NetworkPath>,
    handshake_ms: Option<f64>,
    time_to_first_frame_ms: Option<f64>,
    hover_timeout_ms: Option<f64>,
    env_state: Option<EnvState>,
}

/// Prefer viewer `SessionMeta`, then host `SessionMeta`, then any `NetWindow` path.
fn summarize_session_meta(
    host_events: &[TraceEvent],
    viewer_events: &[TraceEvent],
) -> SessionMetaSummary {
    let mut out = SessionMetaSummary::default();
    let ordered = viewer_events
        .iter()
        .filter(|e| e.role == TraceRole::Viewer)
        .chain(host_events.iter().filter(|e| e.role == TraceRole::Host));

    let mut env = EnvAccumulator::default();
    let mut env_fields_seen = false;
    let mut net_window_path: Option<NetworkPath> = None;

    for ev in ordered {
        match &ev.event {
            TraceEventKind::SessionMeta {
                path_kind,
                handshake_ms,
                time_to_first_frame_ms,
                ..
            } => {
                if out.network_path.is_none() {
                    out.network_path = network_path_from_tags_or_kind(ev, path_kind);
                }
                if out.handshake_ms.is_none() {
                    out.handshake_ms = positive_ms(*handshake_ms);
                }
                if out.time_to_first_frame_ms.is_none() {
                    out.time_to_first_frame_ms = positive_ms(*time_to_first_frame_ms);
                }
                if out.hover_timeout_ms.is_none() {
                    out.hover_timeout_ms = parse_tag::<f64>(ev, "hover_timeout_ms")
                        .filter(|t| t.is_finite() && *t > 0.0);
                }
                env_fields_seen |= merge_env_tags(&mut env, ev, None);
            }
            TraceEventKind::NetWindow { path_kind, .. } => {
                if net_window_path.is_none() {
                    net_window_path = network_path_from_tags_or_kind(ev, path_kind);
                }
            }
            TraceEventKind::DeviceWindow { thermal_state, .. } => {
                let fallback = (!thermal_state.trim().is_empty())
                    .then(|| (ev.role, thermal_state.trim().to_ascii_lowercase()));
                env_fields_seen |= merge_env_tags(&mut env, ev, fallback);
            }
            _ => {}
        }
    }
    if out.network_path.is_none() {
        out.network_path = net_window_path;
    }
    if env_fields_seen {
        out.env_state = env.state;
    }
    out
}

/// `EnvState` under construction plus which non-string fields have already been set, so
/// `foreground` and `readback_mode` are first-value-wins like the string fields.
#[derive(Debug, Default)]
struct EnvAccumulator {
    state: Option<EnvState>,
    foreground_set: bool,
    readback_mode_set: bool,
}

/// Merge `env_state` tags from one event into `env` (first value wins per field, except
/// `readback_overhead_us`, which keeps the max). A `DeviceWindow.thermal_state` fills the
/// emitting role's thermal field when no tag does. Returns `true` when this event carried any
/// env field.
fn merge_env_tags(
    env: &mut EnvAccumulator,
    ev: &TraceEvent,
    device_thermal: Option<(TraceRole, String)>,
) -> bool {
    let has_tag = ENV_TAG_KEYS.iter().any(|k| ev.tags.contains_key(*k))
        || ev.counters.contains_key("readback_overhead_us");
    if !has_tag && device_thermal.is_none() {
        return false;
    }
    let state = env.state.get_or_insert_with(|| EnvState {
        awdl_state: "unknown".to_owned(),
        host_thermal: "unknown".to_owned(),
        viewer_thermal: "unknown".to_owned(),
        foreground: false,
        readback_mode: ReadbackMode::default(),
        readback_overhead_us: 0,
    });
    let fill = |slot: &mut String, val: Option<String>| {
        if slot == "unknown"
            && let Some(v) = val.filter(|v| !v.trim().is_empty())
        {
            *slot = v.trim().to_ascii_lowercase();
        }
    };
    fill(&mut state.awdl_state, ev.tags.get("awdl_state").cloned());
    fill(
        &mut state.host_thermal,
        ev.tags.get("host_thermal").cloned(),
    );
    fill(
        &mut state.viewer_thermal,
        ev.tags.get("viewer_thermal").cloned(),
    );
    if let Some((role, thermal)) = device_thermal {
        match role {
            TraceRole::Host => fill(&mut state.host_thermal, Some(thermal)),
            TraceRole::Viewer => fill(&mut state.viewer_thermal, Some(thermal)),
        }
    }
    if !env.foreground_set
        && let Some(fg) = ev.tags.get("foreground")
    {
        state.foreground = matches!(fg.trim(), "true" | "1" | "yes");
        env.foreground_set = true;
    }
    if !env.readback_mode_set
        && let Some(mode) = ev
            .tags
            .get("readback_mode")
            .and_then(|m| ReadbackMode::parse(m))
    {
        state.readback_mode = mode;
        env.readback_mode_set = true;
    }
    if let Some(us) = parse_tag::<u64>(ev, "readback_overhead_us")
        .or_else(|| ev.counters.get("readback_overhead_us").copied())
    {
        state.readback_overhead_us = state.readback_overhead_us.max(us);
    }
    true
}

fn tag_is_true(ev: &TraceEvent, key: &str) -> Option<bool> {
    ev.tags
        .get(key)
        .map(|v| matches!(v.trim(), "true" | "1" | "yes" | "on"))
}

/// First `SessionMeta` of `role` that carries bulk workload tags/counters.
fn bulk_session_meta(events: &[TraceEvent], role: TraceRole) -> Option<&TraceEvent> {
    events.iter().find(|ev| {
        ev.role == role
            && matches!(ev.event, TraceEventKind::SessionMeta { .. })
            && (ev.tags.contains_key("bulk_paste_mib")
                || ev.counters.get("bulk_target_bytes").is_some_and(|&b| b > 0))
    })
}

/// Merge host + viewer bulk `SessionMeta` into a [`BulkTransferScore`]. Viewer owns completion,
/// digest and receive duration (host duration is the fallback); host owns yield accounting.
/// `None` when no bulk workload ran.
fn extract_bulk_transfer(
    host_events: &[TraceEvent],
    viewer_events: &[TraceEvent],
) -> Option<BulkTransferScore> {
    let viewer = bulk_session_meta(viewer_events, TraceRole::Viewer);
    let host = bulk_session_meta(host_events, TraceRole::Host);
    if viewer.is_none() && host.is_none() {
        return None;
    }
    let counter =
        |ev: Option<&TraceEvent>, key: &str| ev.and_then(|e| e.counters.get(key).copied());
    let target = counter(viewer, "bulk_target_bytes")
        .filter(|&b| b > 0)
        .or_else(|| counter(host, "bulk_target_bytes"))
        .unwrap_or(0);
    let viewer_duration = counter(viewer, "bulk_duration_ms").unwrap_or(0);
    let bulk_duration_ms = if viewer_duration > 0 {
        viewer_duration
    } else {
        counter(host, "bulk_duration_ms").unwrap_or(0)
    };
    // Without a viewer `SessionMeta`, completion/digest cannot be proven: they stay `false`.
    let bulk_yielding = host
        .and_then(|h| tag_is_true(h, "bulk_yielding"))
        .or_else(|| viewer.and_then(|v| tag_is_true(v, "bulk_yielding")))
        .unwrap_or(false);
    Some(BulkTransferScore {
        bulk_target_bytes: target,
        bulk_bytes_completed: counter(viewer, "bulk_bytes_completed").unwrap_or(0),
        bulk_duration_ms,
        bulk_yield_events: counter(host, "bulk_yield_events").unwrap_or(0),
        bulk_total_yield_ms: counter(host, "bulk_total_yield_ms").unwrap_or(0),
        bulk_yielding,
        bulk_completed: viewer
            .and_then(|v| tag_is_true(v, "bulk_completed"))
            .unwrap_or(false),
        bulk_digest_ok: viewer
            .and_then(|v| tag_is_true(v, "bulk_digest_ok"))
            .unwrap_or(false),
    })
}

/// Worst-case static visual score across every event tagged with `visual_psnr_db` + `visual_ssim`.
fn extract_static_visual(
    host_events: &[TraceEvent],
    viewer_events: &[TraceEvent],
) -> Option<StaticVisualScore> {
    let mut worst: Option<StaticVisualScore> = None;
    for ev in host_events.iter().chain(viewer_events.iter()) {
        let (Some(psnr_db), Some(ssim)) = (
            parse_tag::<f64>(ev, "visual_psnr_db"),
            parse_tag::<f64>(ev, "visual_ssim"),
        ) else {
            continue;
        };
        let cur = StaticVisualScore {
            psnr_db,
            luma_psnr_db: parse_tag(ev, "visual_luma_psnr_db").unwrap_or(psnr_db),
            ssim,
            max_chroma_delta: parse_tag(ev, "visual_max_chroma_delta").unwrap_or(0.0),
            mean_chroma_delta: parse_tag(ev, "visual_mean_chroma_delta").unwrap_or(0.0),
            text_region_psnr_db: parse_tag(ev, "visual_text_psnr_db").unwrap_or(psnr_db),
            text_region_ssim: parse_tag(ev, "visual_text_ssim").unwrap_or(ssim),
            color_bar_max_err: parse_tag(ev, "visual_color_bar_max_err").unwrap_or(0),
            barcode_ok: ev
                .tags
                .get("visual_barcode_ok")
                .is_some_and(|v| matches!(v.trim(), "true" | "1" | "yes")),
            passes_lan_gate: false,
        };
        worst = Some(match worst {
            Some(prev) => prev.worst_with(&cur),
            None => cur,
        });
    }
    worst.map(|mut w| {
        w.passes_lan_gate = w.lan_gate();
        w
    })
}

/// Load a `schema_version: 1` JSONL trace file from disk.
pub fn load_trace_jsonl(path: &Path) -> Result<Vec<TraceEvent>, String> {
    let file =
        File::open(path).map_err(|e| format!("failed to open trace '{}': {e}", path.display()))?;
    let reader = BufReader::new(file);
    let mut events = Vec::new();
    for (idx, line_res) in reader.lines().enumerate() {
        let line = line_res.map_err(|e| {
            format!(
                "I/O error reading '{}' line {}: {e}",
                path.display(),
                idx + 1
            )
        })?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let ev: TraceEvent = serde_json::from_str(trimmed).map_err(|e| {
            format!(
                "JSON parse error in '{}' line {}: {e}",
                path.display(),
                idx + 1
            )
        })?;
        if ev.schema_version != SCHEMA_VERSION {
            return Err(format!(
                "unsupported schema_version {} in '{}' line {} (expected {})",
                ev.schema_version,
                path.display(),
                idx + 1,
                SCHEMA_VERSION
            ));
        }
        events.push(ev);
    }
    Ok(events)
}

/// Analyze paired host and viewer JSONL trace files on disk.
pub fn analyze_trace_files(host_path: &Path, viewer_path: &Path) -> Result<Scorecard, String> {
    let host_events = load_trace_jsonl(host_path)?;
    let viewer_events = load_trace_jsonl(viewer_path)?;
    Ok(analyze_traces(&host_events, &viewer_events))
}

/// Analyze paired in-memory host and viewer [`TraceEvent`] slices into a [`Scorecard`].
#[must_use]
pub fn analyze_traces(host_events: &[TraceEvent], viewer_events: &[TraceEvent]) -> Scorecard {
    // 1. Fit linear clock skew across all ClockSync samples (preferring USB side channel).
    let mut all_clock_events = Vec::new();
    for ev in host_events.iter().chain(viewer_events.iter()) {
        if matches!(ev.event, TraceEventKind::ClockSync { .. }) {
            all_clock_events.push(ev.clone());
        }
    }
    let clock_fit = fit_clock_skew(&all_clock_events);

    // 2. Host-domain stage waterfall & conservation bookkeeping (filtered strictly by Host role
    // so single-file loopback / bidirectional flight-recorder dumps never double-count streams).
    let mut host_stage_samples: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    let mut host_totals_ms: Vec<f64> = Vec::new();
    let mut host_unexplained_ms: Vec<f64> = Vec::new();
    let mut host_sent_active: BTreeSet<u32> = BTreeSet::new();
    let mut host_keepalives: BTreeSet<u32> = BTreeSet::new();
    let mut host_capture_seqs_sent: BTreeSet<u64> = BTreeSet::new();
    let mut host_capture_seqs_dropped: BTreeSet<u64> = BTreeSet::new();
    let mut host_frame_meta: BTreeMap<u32, (u64, u64)> = BTreeMap::new(); // frame_id -> (source_pts_us, host_total_us)
    let mut host_frame_sizes: Vec<(u64, u32, u32)> = Vec::new(); // (ts_us, encoded_bytes, wire_with_fec_bytes)
    let mut host_idle_wire_bytes: u64 = 0;
    let mut host_first_ts: Option<u64> = None;
    let mut host_last_ts: Option<u64> = None;

    // Drop attribution bookkeeping (from both host and viewer traces).
    let mut drops_by_stage: BTreeMap<String, u64> = BTreeMap::new();
    let mut dropped_frame_ids: BTreeSet<u32> = BTreeSet::new();
    let mut pre_frame_id_drops: u64 = 0;
    let mut attributed_drops: u64 = 0;

    // Network & freeze bookkeeping.
    let mut max_freeze_ms: f64 = 0.0;
    let mut idle_net_mbps_samples: Vec<f64> = Vec::new();
    let mut all_net_mbps_samples: Vec<f64> = Vec::new();

    // Stuck-key tracking keyed by physical HID `key_code` (preferring host ground-truth input
    // traces when present, falling back to viewer traces otherwise).
    let mut host_held_keys: BTreeSet<String> = BTreeSet::new();
    let mut host_saw_key_events = false;
    let mut viewer_held_keys: BTreeSet<String> = BTreeSet::new();
    let mut reported_stuck_keys: u64 = 0;

    for ev in host_events.iter().filter(|e| e.role == TraceRole::Host) {
        host_first_ts = Some(host_first_ts.map_or(ev.ts_us, |t| t.min(ev.ts_us)));
        host_last_ts = Some(host_last_ts.map_or(ev.ts_us, |t| t.max(ev.ts_us)));
        if let Some(&sk) = ev.counters.get("stuck_keys") {
            reported_stuck_keys = reported_stuck_keys.max(sk);
        }
        match &ev.event {
            TraceEventKind::FrameHost {
                capture_seq,
                frame_id,
                is_idle_keepalive,
                wire_bytes,
                wire_with_fec_bytes,
                source_pts_us,
                host_total_us,
                ..
            } => {
                if *capture_seq > 0 {
                    host_capture_seqs_sent.insert(*capture_seq);
                }
                if *is_idle_keepalive {
                    host_keepalives.insert(*frame_id);
                    host_idle_wire_bytes = host_idle_wire_bytes.saturating_add(*wire_bytes as u64);
                } else {
                    host_sent_active.insert(*frame_id);
                    host_frame_meta.insert(*frame_id, (*source_pts_us, *host_total_us));
                    let wire_fec = if *wire_with_fec_bytes > 0 {
                        *wire_with_fec_bytes
                    } else {
                        *wire_bytes
                    };
                    host_frame_sizes.push((ev.ts_us, *wire_bytes, wire_fec));
                    host_totals_ms.push(*host_total_us as f64 / 1_000.0);

                    let mut stage_sum_us: u64 = 0;
                    for (k, &v_us) in &ev.stages_us {
                        host_stage_samples
                            .entry(k.clone())
                            .or_default()
                            .push(v_us as f64 / 1_000.0);
                        stage_sum_us = stage_sum_us.saturating_add(v_us);
                    }
                    let unexp_us = host_total_us.saturating_sub(stage_sum_us);
                    host_unexplained_ms.push(unexp_us as f64 / 1_000.0);
                }
            }
            TraceEventKind::DropEvent {
                capture_seq,
                frame_id,
                stage,
                ..
            } => {
                attributed_drops += 1;
                *drops_by_stage.entry(stage.as_str().to_owned()).or_insert(0) += 1;
                if *capture_seq > 0 {
                    host_capture_seqs_dropped.insert(*capture_seq);
                }
                if let Some(fid) = frame_id {
                    dropped_frame_ids.insert(*fid);
                } else {
                    pre_frame_id_drops += 1;
                }
            }
            TraceEventKind::NetWindow {
                freeze_ms,
                active_mbps,
                ..
            } => {
                max_freeze_ms = max_freeze_ms.max(*freeze_ms as f64);
                all_net_mbps_samples.push(*active_mbps);
                if ev.tags.get("state").map(String::as_str) == Some("idle") {
                    idle_net_mbps_samples.push(*active_mbps);
                }
            }
            TraceEventKind::InputTrace { kind, key_code, .. } => {
                let key_id = ev.tags.get("key").cloned().or_else(|| {
                    if *key_code > 0 {
                        Some(format!("hid:{key_code}"))
                    } else {
                        None
                    }
                });
                match kind.as_str() {
                    "KeyDown" => {
                        host_saw_key_events = true;
                        if let Some(id) = key_id {
                            host_held_keys.insert(id);
                        }
                    }
                    "KeyUp" => {
                        host_saw_key_events = true;
                        if let Some(id) = key_id {
                            host_held_keys.remove(&id);
                        }
                    }
                    "ReleaseAll" => {
                        host_saw_key_events = true;
                        host_held_keys.clear();
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    // 3. Viewer-domain stage waterfall, presentation, input & cursor metrics.
    let mut viewer_stage_samples: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    let mut viewer_totals_ms: Vec<f64> = Vec::new();
    let mut viewer_unexplained_ms: Vec<f64> = Vec::new();
    let mut viewer_recv_active: BTreeSet<u32> = BTreeSet::new();
    let mut viewer_present_ids: BTreeSet<u32> = BTreeSet::new();

    let mut to_present_call_samples: Vec<f64> = Vec::new();
    let mut wire_span_samples: Vec<f64> = Vec::new();
    let mut pacing_jitter_samples: Vec<f64> = Vec::new();
    let mut present_call_to_vsync_samples: Vec<f64> = Vec::new();
    let mut to_vsync_samples: Vec<f64> = Vec::new();
    let mut cursor_plane_samples: Vec<f64> = Vec::new();

    let mut zero_copy_yes: u64 = 0;
    let mut zero_copy_total: u64 = 0;

    // Lookup tables for FramePresent matching & passive input-to-display matching.
    struct ViewerFrameTiming {
        frame_id: u32,
        last_injected_input_seq: u64,
        host_capture_ts_us: u64,
        viewer_present_call_us: u64,
        /// Explicit pixel/oracle hover observation `(observed_stimulus_id, observed_zone)`.
        explicit_hover: Option<(u64, Option<u16>)>,
    }
    let mut viewer_frames: Vec<ViewerFrameTiming> = Vec::new();
    let mut frame_present_ts: BTreeMap<u32, u64> = BTreeMap::new();
    let mut viewer_inputs: Vec<(u64, u64)> = Vec::new(); // (seq, viewer_tx_us)
    let mut hover_stimuli: Vec<HoverStimulus> = Vec::new();
    let mut movie = NumberedMovieOracle::new();

    for ev in viewer_events.iter().filter(|e| e.role == TraceRole::Viewer) {
        if let Some(&sk) = ev.counters.get("stuck_keys") {
            reported_stuck_keys = reported_stuck_keys.max(sk);
        }
        match &ev.event {
            TraceEventKind::FrameViewer {
                frame_id,
                last_injected_input_seq,
                zero_copy,
                pacing_error_us,
                viewer_total_us,
                host_capture_ts_us,
                viewer_first_slice_us,
                viewer_present_call_us,
                ..
            } => {
                if !host_keepalives.contains(frame_id) {
                    viewer_recv_active.insert(*frame_id);
                    movie.observe(*frame_id);
                }
                zero_copy_total += 1;
                if *zero_copy {
                    zero_copy_yes += 1;
                }

                viewer_totals_ms.push(*viewer_total_us as f64 / 1_000.0);
                let mut stage_sum_us: u64 = 0;
                for (k, &v_us) in &ev.stages_us {
                    viewer_stage_samples
                        .entry(k.clone())
                        .or_default()
                        .push(v_us as f64 / 1_000.0);
                    stage_sum_us = stage_sum_us.saturating_add(v_us);
                }
                let unexp_us = viewer_total_us.saturating_sub(stage_sum_us);
                viewer_unexplained_ms.push(unexp_us as f64 / 1_000.0);

                // Offset-free frame pacing jitter: |Δpresent - Δcapture|.
                let abs_pacing_ms = pacing_error_us.unsigned_abs() as f64 / 1_000.0;
                pacing_jitter_samples.push(abs_pacing_ms);
                if *pacing_error_us > 0 {
                    // Only positive stalls above cadence contribute to hitch/freeze duration.
                    let stall_ms = *pacing_error_us as f64 / 1_000.0;
                    if stall_ms > max_freeze_ms {
                        max_freeze_ms = stall_ms;
                    }
                }

                // Cross-domain `to_present_call` latency (using linear ClockFit).
                // Prefer `host_frame_meta`'s `source_pts_us` so both E2E and wire span share one
                // consistent origin, and preserve signed residuals instead of clamping negative
                // clock-fit errors to zero.
                let capture_ts = host_frame_meta
                    .get(frame_id)
                    .map(|m| m.0)
                    .filter(|&ts| ts > 0)
                    .unwrap_or(*host_capture_ts_us);
                if clock_fit.valid && capture_ts > 0 && *viewer_present_call_us > 0 {
                    let cap_on_viewer = clock_fit.host_to_viewer_us(capture_ts);
                    let e2e_ms = (*viewer_present_call_us as f64 - cap_on_viewer) / 1_000.0;
                    if e2e_ms.is_finite() {
                        to_present_call_samples.push(e2e_ms);
                    }
                    // Estimate wire-only span: viewer_first_slice - (host_origin + host_total).
                    if *viewer_first_slice_us > 0
                        && let Some(&(origin_us, host_tot_us)) = host_frame_meta.get(frame_id)
                        && origin_us > 0
                    {
                        let host_tx_on_viewer =
                            clock_fit.host_to_viewer_us(origin_us.saturating_add(host_tot_us));
                        let wire_ms = (*viewer_first_slice_us as f64 - host_tx_on_viewer) / 1_000.0;
                        if wire_ms.is_finite() {
                            wire_span_samples.push(wire_ms);
                        }
                    }
                }

                viewer_frames.push(ViewerFrameTiming {
                    frame_id: *frame_id,
                    last_injected_input_seq: *last_injected_input_seq,
                    host_capture_ts_us: capture_ts,
                    viewer_present_call_us: *viewer_present_call_us,
                    explicit_hover: parse_tag::<u64>(ev, "observed_stimulus_id")
                        .map(|id| (id, parse_tag::<u16>(ev, "observed_zone"))),
                });
            }
            TraceEventKind::FramePresent {
                frame_id,
                present_ts_us,
                present_call_to_vsync_us,
                ..
            } => {
                if !host_keepalives.contains(frame_id) {
                    viewer_present_ids.insert(*frame_id);
                }
                frame_present_ts.insert(*frame_id, *present_ts_us);
                present_call_to_vsync_samples.push(*present_call_to_vsync_us as f64 / 1_000.0);
            }
            TraceEventKind::InputTrace {
                seq,
                kind,
                key_code,
                os_event_ts_us,
                ui_rx_us,
                tx_us,
                ..
            } => {
                let send_ts = if *tx_us > 0 {
                    *tx_us
                } else if *ui_rx_us > 0 {
                    *ui_rx_us
                } else {
                    *os_event_ts_us
                };
                if *seq > 0 && send_ts > 0 {
                    viewer_inputs.push((*seq, send_ts));
                }
                if let Some(stimulus_id) = parse_tag::<u64>(ev, "stimulus_id").filter(|&id| id > 0)
                {
                    hover_stimuli.push(HoverStimulus {
                        stimulus_id,
                        sent_ts_us: send_ts,
                        target_zone: parse_tag(ev, "hover_zone").unwrap_or(0),
                        x_norm: parse_tag(ev, "x_norm").unwrap_or(0.0),
                        y_norm: parse_tag(ev, "y_norm").unwrap_or(0.0),
                    });
                }
                let key_id = ev.tags.get("key").cloned().or_else(|| {
                    if *key_code > 0 {
                        Some(format!("hid:{key_code}"))
                    } else {
                        None
                    }
                });
                match kind.as_str() {
                    "KeyDown" => {
                        if let Some(id) = key_id {
                            viewer_held_keys.insert(id);
                        }
                    }
                    "KeyUp" => {
                        if let Some(id) = key_id {
                            viewer_held_keys.remove(&id);
                        }
                    }
                    "ReleaseAll" => {
                        viewer_held_keys.clear();
                    }
                    _ => {}
                }
            }
            TraceEventKind::CursorTrace {
                host_poll_us,
                viewer_rx_us,
                viewer_ui_apply_us,
                viewer_vsync_us,
                ..
            } => {
                // Only score cursor plane E2E when `host_poll_us` is genuinely populated; never
                // substitute viewer-only `apply - rx` (~0.001 ms) as a vacuous pass of the cursor gate.
                let target_ts = if *viewer_vsync_us > 0 {
                    *viewer_vsync_us
                } else if *viewer_ui_apply_us > 0 {
                    *viewer_ui_apply_us
                } else {
                    *viewer_rx_us
                };
                if clock_fit.valid && *host_poll_us > 0 && target_ts > 0 {
                    let poll_on_viewer = clock_fit.host_to_viewer_us(*host_poll_us);
                    let lat_ms = (target_ts as f64 - poll_on_viewer) / 1_000.0;
                    if lat_ms.is_finite() {
                        cursor_plane_samples.push(lat_ms);
                    }
                }
            }
            TraceEventKind::DropEvent {
                frame_id, stage, ..
            } => {
                attributed_drops += 1;
                *drops_by_stage.entry(stage.as_str().to_owned()).or_insert(0) += 1;
                if let Some(fid) = frame_id {
                    dropped_frame_ids.insert(*fid);
                } else {
                    pre_frame_id_drops += 1;
                }
            }
            TraceEventKind::NetWindow {
                freeze_ms,
                active_mbps,
                ..
            } => {
                max_freeze_ms = max_freeze_ms.max(*freeze_ms as f64);
                all_net_mbps_samples.push(*active_mbps);
                if ev.tags.get("state").map(String::as_str) == Some("idle") {
                    idle_net_mbps_samples.push(*active_mbps);
                }
            }
            _ => {}
        }
    }

    // Compute `to_vsync_ms` by joining `FrameViewer` with `FramePresent`.
    if !frame_present_ts.is_empty() && clock_fit.valid {
        for vf in &viewer_frames {
            if vf.host_capture_ts_us > 0
                && let Some(&pts_us) = frame_present_ts.get(&vf.frame_id)
            {
                let cap_on_viewer = clock_fit.host_to_viewer_us(vf.host_capture_ts_us);
                let vsync_ms = (pts_us as f64 - cap_on_viewer) / 1_000.0;
                if vsync_ms.is_finite() {
                    to_vsync_samples.push(vsync_ms.max(0.0));
                }
            }
        }
    }

    // 4. Offset-free Passive Input-to-Display (strictly on viewer monotonic clock!).
    // Match each viewer `InputTrace.seq` to the earliest displayed frame with
    // `last_injected_input_seq >= seq` and `display_ts_us >= input_tx_us`.
    let mut display_points: Vec<(u64, u64)> = viewer_frames
        .iter()
        .filter_map(|vf| {
            let disp_ts = frame_present_ts
                .get(&vf.frame_id)
                .copied()
                .unwrap_or(vf.viewer_present_call_us);
            if disp_ts > 0 && vf.last_injected_input_seq > 0 {
                Some((disp_ts, vf.last_injected_input_seq))
            } else {
                None
            }
        })
        .collect();
    display_points.sort_by_key(|&(ts, _)| ts);

    let mut passive_input_samples: Vec<f64> = Vec::new();
    for (seq, tx_us) in &viewer_inputs {
        // Binary search for first frame presented at or after `tx_us`, then scan forward
        // for the earliest frame acknowledging `last_injected_input_seq >= seq`.
        let start_idx = display_points.partition_point(|&(ts, _)| ts < *tx_us);
        if let Some(&(disp_ts, _)) = display_points[start_idx..]
            .iter()
            .find(|&&(_, ack_seq)| ack_seq >= *seq)
        {
            passive_input_samples.push((disp_ts - *tx_us) as f64 / 1_000.0);
        }
    }

    // 4b. Unique-ID Hover-to-Highlight Oracle (strictly on viewer monotonic clock).
    let meta = summarize_session_meta(host_events, viewer_events);
    let mut hover_gap_reasons: Vec<String> = Vec::new();
    let pixel_meta = viewer_events.iter().find(|ev| {
        ev.role == TraceRole::Viewer && tag_is_true(ev, "pixel_hover_required") == Some(true)
    });
    let pixel_hover_required = pixel_meta.is_some();
    if let Some(ev) = pixel_meta
        && (hover_stimuli.is_empty()
            || ev.counters.get("pixel_hover_sent").copied() != Some(hover_stimuli.len() as u64)
            || viewer_frames.iter().any(|frame| {
                !matches!(frame.explicit_hover, Some((0, None)) | Some((1.., Some(_))))
            }))
    {
        hover_gap_reasons.push("incomplete pixel hover evidence".to_owned());
    }
    let hover_oracle = if hover_stimuli.is_empty() {
        None
    } else {
        let mut oracle =
            HoverOracle::new(meta.hover_timeout_ms.unwrap_or(DEFAULT_HOVER_TIMEOUT_MS));
        for stim in &hover_stimuli {
            if let Err(e) = oracle.record_stimulus(*stim) {
                hover_gap_reasons.push(format!("hover stimulus log corrupt: {e}"));
            }
        }
        // Non-hover inputs (keys, sweeps) the viewer sent are legitimately echoed by
        // `last_injected_input_seq`; only never-sent IDs count as wrong matches.
        let stimulus_ids: BTreeSet<u64> = hover_stimuli.iter().map(|s| s.stimulus_id).collect();
        let non_hover_seqs: BTreeSet<u64> = viewer_inputs
            .iter()
            .map(|&(seq, _)| seq)
            .filter(|seq| !stimulus_ids.contains(seq))
            .collect();
        // Consecutive frames repeating the same echo are a still screen, not new observations.
        let mut last_obs: Option<(u64, Option<u16>)> = None;
        for vf in &viewer_frames {
            let disp_ts = frame_present_ts
                .get(&vf.frame_id)
                .copied()
                .unwrap_or(vf.viewer_present_call_us);
            if disp_ts == 0 {
                continue;
            }
            let obs = match vf.explicit_hover {
                Some((_, None)) | None if pixel_hover_required => continue,
                Some(explicit) => explicit,
                None if vf.last_injected_input_seq > 0
                    && !non_hover_seqs.contains(&vf.last_injected_input_seq) =>
                {
                    (vf.last_injected_input_seq, None)
                }
                None => continue,
            };
            if last_obs == Some(obs) {
                continue;
            }
            last_obs = Some(obs);
            oracle.record_observation(HoverObservation {
                observed_ts_us: disp_ts,
                observed_stimulus_id: obs.0,
                observed_zone: obs.1,
                frame_id: vf.frame_id,
            });
        }
        let mut report = oracle.evaluate();
        if pixel_hover_required {
            report.passes_gate &=
                report.matched_with_zone == report.stimuli_sent && hover_gap_reasons.is_empty();
        }
        Some(report)
    };

    // 5. Frame Conservation & Per-Domain Telemetry-Gap Audit.
    let mut unattributed_drops: u64 = 0;

    // 5a. Pre-frame_id host `capture_seq` conservation: every capture between first and last
    // observed `capture_seq` must appear either as a sent `FrameHost` or an attributed host
    // `DropEvent(capture_seq)`.
    let min_cap = host_capture_seqs_sent
        .iter()
        .chain(host_capture_seqs_dropped.iter())
        .copied()
        .min();
    let max_cap = host_capture_seqs_sent
        .iter()
        .chain(host_capture_seqs_dropped.iter())
        .copied()
        .max();
    if let (Some(lo), Some(hi)) = (min_cap, max_cap)
        && hi >= lo
        && (hi - lo) <= 100_000
    {
        for seq in lo..=hi {
            if !host_capture_seqs_sent.contains(&seq) && !host_capture_seqs_dropped.contains(&seq) {
                unattributed_drops += 1;
            }
        }
    }

    // 5b. Host-sent `frame_id` -> viewer-received conservation.
    for fid in &host_sent_active {
        if !viewer_recv_active.contains(fid) && !dropped_frame_ids.contains(fid) {
            unattributed_drops += 1;
        }
    }
    if !viewer_present_ids.is_empty() {
        for fid in &viewer_recv_active {
            if !viewer_present_ids.contains(fid) && !dropped_frame_ids.contains(fid) {
                unattributed_drops += 1;
            }
        }
    }

    let host_unexp_stats = LatencyStats::from_samples(&host_unexplained_ms);
    let viewer_unexp_stats = LatencyStats::from_samples(&viewer_unexplained_ms);

    let mut gap_reasons = Vec::new();
    if viewer_events.iter().any(|e| {
        tag_is_true(e, "visual_required") == Some(true)
            && (e.tags.contains_key("readback_error")
                || extract_static_visual(&[], std::slice::from_ref(e)).is_none())
    }) {
        gap_reasons.push("requested synthetic frame readback incomplete".to_owned());
    }
    if host_sent_active.is_empty() && host_keepalives.is_empty() {
        gap_reasons.push("missing host frames (empty host trace)".to_owned());
    }
    if viewer_recv_active.is_empty() && host_keepalives.is_empty() {
        gap_reasons.push("missing viewer frames (empty viewer trace)".to_owned());
    }
    if host_unexp_stats.p95_ms > UNEXPLAINED_GAP_THRESHOLD_MS {
        gap_reasons.push(format!(
            "host_unexplained_p95_ms ({:.2} ms) > {:.1} ms",
            host_unexp_stats.p95_ms, UNEXPLAINED_GAP_THRESHOLD_MS
        ));
    }
    if viewer_unexp_stats.p95_ms > UNEXPLAINED_GAP_THRESHOLD_MS {
        gap_reasons.push(format!(
            "viewer_unexplained_p95_ms ({:.2} ms) > {:.1} ms",
            viewer_unexp_stats.p95_ms, UNEXPLAINED_GAP_THRESHOLD_MS
        ));
    }
    if unattributed_drops > 0 {
        gap_reasons.push(format!(
            "unattributed_drops ({unattributed_drops}) > 0 (missing DropEvent attribution)"
        ));
    }
    gap_reasons.extend(hover_gap_reasons);
    let telemetry_gap = !gap_reasons.is_empty();

    let host_stages: BTreeMap<String, LatencyStats> = host_stage_samples
        .iter()
        .map(|(k, v)| (k.clone(), LatencyStats::from_samples(v)))
        .collect();
    let viewer_stages: BTreeMap<String, LatencyStats> = viewer_stage_samples
        .iter()
        .map(|(k, v)| (k.clone(), LatencyStats::from_samples(v)))
        .collect();
    let host_total_ms = LatencyStats::from_samples(&host_totals_ms);
    let viewer_total_ms = LatencyStats::from_samples(&viewer_totals_ms);

    let total_expected_active = host_sent_active.len() as u64 + pre_frame_id_drops;
    let total_drops = attributed_drops + unattributed_drops;
    let true_drop_rate_pct = if total_expected_active > 0 {
        (total_drops as f64 / total_expected_active as f64) * 100.0
    } else {
        0.0
    };

    let zero_copy_pct = if zero_copy_total > 0 {
        (zero_copy_yes as f64 / zero_copy_total as f64) * 100.0
    } else {
        0.0
    };

    let idle_mbps = if !idle_net_mbps_samples.is_empty() {
        idle_net_mbps_samples.iter().sum::<f64>() / idle_net_mbps_samples.len() as f64
    } else if host_sent_active.is_empty() && !all_net_mbps_samples.is_empty() {
        all_net_mbps_samples.iter().sum::<f64>() / all_net_mbps_samples.len() as f64
    } else if host_idle_wire_bytes > 0 {
        let span_us = host_last_ts
            .zip(host_first_ts)
            .map_or(1_000_000, |(end, start)| end.saturating_sub(start).max(1));
        (host_idle_wire_bytes as f64 * 8.0) / (span_us as f64)
    } else {
        0.0
    };

    let active_held_keys = if host_saw_key_events {
        host_held_keys.len() as u64
    } else {
        viewer_held_keys.len() as u64
    };
    let stuck_keys = active_held_keys.max(reported_stuck_keys);

    let present_call_to_vsync_ms = if present_call_to_vsync_samples.is_empty() {
        None
    } else {
        Some(LatencyStats::from_samples(&present_call_to_vsync_samples))
    };
    let to_vsync_ms = if to_vsync_samples.is_empty() {
        None
    } else {
        Some(LatencyStats::from_samples(&to_vsync_samples))
    };
    let wire_span_ms = if wire_span_samples.is_empty() {
        None
    } else {
        Some(LatencyStats::from_samples(&wire_span_samples))
    };
    let passive_input_to_display_ms = if passive_input_samples.is_empty() {
        None
    } else {
        Some(LatencyStats::from_samples(&passive_input_samples))
    };
    let cursor_plane_ms = if cursor_plane_samples.is_empty() {
        None
    } else {
        Some(LatencyStats::from_samples(&cursor_plane_samples))
    };

    // 6. Bottleneck Classifier (#1 latency, #1 pacing jitter, #1 freeze/drop cause).
    let bottlenecks = classify_bottlenecks(
        &host_stages,
        &viewer_stages,
        wire_span_ms.as_ref(),
        present_call_to_vsync_ms.as_ref(),
        &drops_by_stage,
        unattributed_drops,
        max_freeze_ms,
    );

    let domain_audit = DomainAudit {
        host_stages,
        viewer_stages,
        host_total_ms,
        viewer_total_ms,
        host_unexplained_p50_ms: host_unexp_stats.p50_ms,
        host_unexplained_p95_ms: host_unexp_stats.p95_ms,
        viewer_unexplained_p50_ms: viewer_unexp_stats.p50_ms,
        viewer_unexplained_p95_ms: viewer_unexp_stats.p95_ms,
        host_active_frames: host_sent_active.len() as u64,
        host_idle_keepalives: host_keepalives.len() as u64,
        viewer_received_frames: viewer_recv_active.len() as u64,
        viewer_presented_frames: viewer_present_ids.len() as u64,
        attributed_drops,
        unattributed_drops,
        drops_by_stage,
        telemetry_gap,
        gap_reasons: gap_reasons.clone(),
    };

    let pacing_jitter_ms = LatencyStats::from_samples(&pacing_jitter_samples);
    let movie_report = movie.evaluate();
    let movie_continuity = (movie_report.observed_frames > 0).then_some(movie_report);
    let motion_cadence = MotionCadenceScore::new(
        pacing_jitter_ms.p50_ms,
        pacing_jitter_ms.p95_ms,
        pacing_jitter_ms.p99_ms,
        true_drop_rate_pct,
        max_freeze_ms,
        movie_continuity,
    );

    let mut active_present_by_frame: BTreeMap<u32, u64> = BTreeMap::new();
    for vf in &viewer_frames {
        if host_keepalives.contains(&vf.frame_id) {
            continue;
        }
        let disp_ts = frame_present_ts
            .get(&vf.frame_id)
            .copied()
            .unwrap_or(vf.viewer_present_call_us);
        if disp_ts > 0 {
            active_present_by_frame
                .entry(vf.frame_id)
                .or_insert(disp_ts);
        }
    }
    let active_delivered_fps = if active_present_by_frame.len() >= 2 {
        let min_ts = active_present_by_frame.values().copied().min().unwrap_or(0);
        let max_ts = active_present_by_frame.values().copied().max().unwrap_or(0);
        let span_us = max_ts.saturating_sub(min_ts);
        (span_us > 0)
            .then(|| ((active_present_by_frame.len() - 1) as f64) * 1_000_000.0 / (span_us as f64))
    } else {
        None
    };

    Scorecard {
        schema_version: SCHEMA_VERSION,
        wire_asymmetry_bound_ms: clock_fit.asymmetry_bound_ms(),
        clock_fit,
        to_present_call_ms: LatencyStats::from_samples(&to_present_call_samples),
        to_vsync_ms,
        present_call_to_vsync_ms,
        wire_span_ms,
        pacing_jitter_ms,
        passive_input_to_display_ms,
        cursor_plane_ms,
        true_drop_rate_pct,
        max_freeze_ms,
        zero_copy_pct,
        idle_mbps,
        stuck_keys,
        domain_audit,
        bottlenecks,
        telemetry_gap,
        gap_reasons,
        network_path: meta.network_path.unwrap_or_default(),
        handshake_ms: meta.handshake_ms,
        time_to_first_frame_ms: meta.time_to_first_frame_ms,
        hover_oracle,
        pixel_hover_required,
        static_visual: extract_static_visual(host_events, viewer_events),
        motion_cadence,
        env_state: meta.env_state,
        bulk_transfer: extract_bulk_transfer(host_events, viewer_events),
        bitrate_peaks: compute_bitrate_peaks(&mut host_frame_sizes),
        vt_encoder: extract_vt_encoder_meta(host_events),
        active_delivered_fps,
    }
}

fn compute_bitrate_peaks(samples: &mut [(u64, u32, u32)]) -> Option<BitratePeaks> {
    if samples.is_empty() {
        return None;
    }
    samples.sort_by_key(|&(ts_us, _, _)| ts_us);
    let frames = samples.len();
    let mut enc_bytes: Vec<f64> = Vec::with_capacity(frames);
    let mut wire_bytes: Vec<f64> = Vec::with_capacity(frames);
    let mut enc_sum: u64 = 0;
    let mut wire_sum: u64 = 0;
    let mut enc_max: u32 = 0;
    let mut wire_max: u32 = 0;
    for &(_, enc, wire) in samples.iter() {
        enc_bytes.push(f64::from(enc));
        wire_bytes.push(f64::from(wire));
        enc_sum = enc_sum.saturating_add(u64::from(enc));
        wire_sum = wire_sum.saturating_add(u64::from(wire));
        enc_max = enc_max.max(enc);
        wire_max = wire_max.max(wire);
    }
    enc_bytes.sort_by(f64::total_cmp);
    wire_bytes.sort_by(f64::total_cmp);

    let first_ts = samples[0].0;
    let last_ts = samples[frames - 1].0;
    let span_s = if frames >= 2 && last_ts > first_ts {
        // Add one average frame interval so `N` frames cover `N` frame periods.
        let avg_dt_us = (last_ts - first_ts) as f64 / (frames - 1) as f64;
        ((last_ts - first_ts) as f64 + avg_dt_us) / 1_000_000.0
    } else {
        1.0 / 60.0
    };

    let peak_window_mbps = |window_us: u64, pick: fn((u64, u32, u32)) -> u64| -> f64 {
        let mut left = 0usize;
        let mut running: u64 = 0;
        let mut best: u64 = 0;
        for right in 0..samples.len() {
            running = running.saturating_add(pick(samples[right]));
            while left < right && samples[right].0.saturating_sub(samples[left].0) >= window_us {
                running = running.saturating_sub(pick(samples[left]));
                left += 1;
            }
            best = best.max(running);
        }
        let win_s = window_us as f64 / 1_000_000.0;
        (best as f64 * 8.0) / (win_s * 1_000_000.0)
    };

    Some(BitratePeaks {
        frames,
        encoded_frame_bytes_mean: enc_sum as f64 / frames as f64,
        encoded_frame_bytes_p95: percentile_sorted(&enc_bytes, 0.95),
        encoded_frame_bytes_max: enc_max,
        encoded_avg_mbps: (enc_sum as f64 * 8.0) / (span_s * 1_000_000.0),
        encoded_peak_1s_mbps: peak_window_mbps(1_000_000, |s| u64::from(s.1)),
        encoded_peak_100ms_mbps: peak_window_mbps(100_000, |s| u64::from(s.1)),
        wire_with_fec_frame_bytes_mean: wire_sum as f64 / frames as f64,
        wire_with_fec_frame_bytes_p95: percentile_sorted(&wire_bytes, 0.95),
        wire_with_fec_frame_bytes_max: wire_max,
        wire_with_fec_avg_mbps: (wire_sum as f64 * 8.0) / (span_s * 1_000_000.0),
        wire_with_fec_peak_1s_mbps: peak_window_mbps(1_000_000, |s| u64::from(s.2)),
        wire_with_fec_peak_100ms_mbps: peak_window_mbps(100_000, |s| u64::from(s.2)),
    })
}

fn extract_vt_encoder_meta(host_events: &[TraceEvent]) -> Option<VtEncoderMeta> {
    let mut meta = VtEncoderMeta::default();
    let mut found = false;
    for ev in host_events.iter().filter(|e| e.role == TraceRole::Host) {
        if let Some(v) = parse_tag::<bool>(ev, "vt_hw_accel") {
            meta.hw_accel = Some(v);
            found = true;
        }
        if let Some(v) = parse_tag::<bool>(ev, "vt_data_rate_limits_enabled") {
            meta.data_rate_limits_enabled = Some(v);
            found = true;
        }
        if let Some(v) = parse_tag::<f64>(ev, "vt_data_rate_limits_mult") {
            meta.data_rate_limits_mult = Some(v);
            found = true;
        }
        if let Some(v) = parse_tag::<i32>(ev, "vt_data_rate_limits_os_status") {
            meta.data_rate_limits_os_status = Some(v);
            found = true;
        }
        if let Some(v) = parse_tag::<i64>(ev, "vt_data_rate_limits_readback_bytes") {
            meta.data_rate_limits_readback_bytes = Some(v);
            found = true;
        }
        if let Some(v) = parse_tag::<u32>(ev, "vt_data_rate_limits_readback_window_ms") {
            meta.data_rate_limits_readback_window_ms = Some(v);
            found = true;
        }
    }
    found.then_some(meta)
}

fn classify_bottlenecks(
    host_stages: &BTreeMap<String, LatencyStats>,
    viewer_stages: &BTreeMap<String, LatencyStats>,
    wire_span_ms: Option<&LatencyStats>,
    vsync_ms: Option<&LatencyStats>,
    drops_by_stage: &BTreeMap<String, u64>,
    unattributed_drops: u64,
    max_freeze_ms: f64,
) -> BottleneckReport {
    let mut latency_candidates: Vec<(String, f64)> = Vec::new();
    let mut jitter_candidates: Vec<(String, f64)> = Vec::new();

    for (name, st) in host_stages {
        latency_candidates.push((format!("host.{name}"), st.p95_ms));
        jitter_candidates.push((format!("host.{name}"), (st.p99_ms - st.p50_ms).max(0.0)));
    }
    for (name, st) in viewer_stages {
        latency_candidates.push((format!("viewer.{name}"), st.p95_ms));
        jitter_candidates.push((format!("viewer.{name}"), (st.p99_ms - st.p50_ms).max(0.0)));
    }
    if let Some(w) = wire_span_ms {
        latency_candidates.push(("network.wire_span".to_owned(), w.p95_ms));
        jitter_candidates.push((
            "network.wire_span".to_owned(),
            (w.p99_ms - w.p50_ms).max(0.0),
        ));
    }
    if let Some(v) = vsync_ms {
        latency_candidates.push(("compositor.present_call_to_vsync".to_owned(), v.p95_ms));
        jitter_candidates.push((
            "compositor.present_call_to_vsync".to_owned(),
            (v.p99_ms - v.p50_ms).max(0.0),
        ));
    }

    let (top_latency_contributor, top_latency_p95_ms) = latency_candidates
        .into_iter()
        .max_by(|a, b| a.1.total_cmp(&b.1))
        .unwrap_or_else(|| ("none".to_owned(), 0.0));

    let (top_pacing_jitter_contributor, top_pacing_jitter_spread_ms) = jitter_candidates
        .into_iter()
        .max_by(|a, b| a.1.total_cmp(&b.1))
        .unwrap_or_else(|| ("none".to_owned(), 0.0));

    let mut top_drop: Option<(String, u64)> = drops_by_stage
        .iter()
        .max_by_key(|&(_, count)| *count)
        .map(|(k, &v)| (k.clone(), v));
    if unattributed_drops > top_drop.as_ref().map_or(0, |d| d.1) {
        top_drop = Some(("unattributed_drops".to_owned(), unattributed_drops));
    }

    let top_freeze_or_drop_cause = if let Some((stage, count)) = top_drop
        && count > 0
    {
        format!("{stage} ({count})")
    } else if max_freeze_ms > 25.0 {
        format!("freeze_hitch ({max_freeze_ms:.1} ms)")
    } else {
        "none".to_owned()
    };

    BottleneckReport {
        top_latency_contributor,
        top_latency_p95_ms,
        top_pacing_jitter_contributor,
        top_pacing_jitter_spread_ms,
        top_freeze_or_drop_cause,
    }
}

// ---------------------------------------------------------------------------
// A/B Scorecard Differ
// ---------------------------------------------------------------------------

/// Color/verdict classification for an A/B metric comparison (`> 5%` threshold).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffStatus {
    /// Green win (`> 5%` improvement).
    Win,
    /// Red regression (`> 5%` degradation).
    Regression,
    /// Yellow noise (within `± 5%`).
    Noise,
}

impl DiffStatus {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Win => "WIN (green)",
            Self::Regression => "REGRESSION (red)",
            Self::Noise => "NOISE (yellow)",
        }
    }
}

/// Comparison of one scalar metric between baseline and candidate scorecards.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricDiff {
    pub metric: String,
    pub baseline: f64,
    pub candidate: f64,
    pub delta_pct: f64,
    pub lower_is_better: bool,
    pub status: DiffStatus,
}

/// Full A/B comparison result between two [`Scorecard`]s.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScorecardDiff {
    pub metrics: Vec<MetricDiff>,
    pub has_regression: bool,
    pub candidate_telemetry_gap: bool,
}

fn diff_metric(name: &str, baseline: f64, candidate: f64, lower_is_better: bool) -> MetricDiff {
    let delta_pct = if baseline.abs() < 1e-9 {
        if candidate.abs() < 1e-9 {
            0.0
        } else if candidate > baseline {
            100.0
        } else {
            -100.0
        }
    } else {
        ((candidate - baseline) / baseline.abs()) * 100.0
    };

    let status = if lower_is_better {
        if delta_pct > DIFF_THRESHOLD_PCT {
            DiffStatus::Regression
        } else if delta_pct < -DIFF_THRESHOLD_PCT {
            DiffStatus::Win
        } else {
            DiffStatus::Noise
        }
    } else if delta_pct < -DIFF_THRESHOLD_PCT {
        DiffStatus::Regression
    } else if delta_pct > DIFF_THRESHOLD_PCT {
        DiffStatus::Win
    } else {
        DiffStatus::Noise
    };

    MetricDiff {
        metric: name.to_owned(),
        baseline,
        candidate,
        delta_pct,
        lower_is_better,
        status,
    }
}

/// Compare a candidate [`Scorecard`] against a baseline [`Scorecard`].
#[must_use]
pub fn compare_scorecards(baseline: &Scorecard, candidate: &Scorecard) -> ScorecardDiff {
    let mut metrics = Vec::new();
    if baseline.to_present_call_ms.samples > 0 && candidate.to_present_call_ms.samples > 0 {
        metrics.push(diff_metric(
            "to_present_call_p50_ms",
            baseline.to_present_call_ms.p50_ms,
            candidate.to_present_call_ms.p50_ms,
            true,
        ));
        metrics.push(diff_metric(
            "to_present_call_p95_ms",
            baseline.to_present_call_ms.p95_ms,
            candidate.to_present_call_ms.p95_ms,
            true,
        ));
    }
    if let (Some(b), Some(c)) = (&baseline.to_vsync_ms, &candidate.to_vsync_ms) {
        metrics.push(diff_metric("to_vsync_p95_ms", b.p95_ms, c.p95_ms, true));
    }
    if baseline.pacing_jitter_ms.samples > 0 && candidate.pacing_jitter_ms.samples > 0 {
        metrics.push(diff_metric(
            "pacing_jitter_p99_ms",
            baseline.pacing_jitter_ms.p99_ms,
            candidate.pacing_jitter_ms.p99_ms,
            true,
        ));
    }
    if let (Some(b), Some(c)) = (
        &baseline.passive_input_to_display_ms,
        &candidate.passive_input_to_display_ms,
    ) {
        metrics.push(diff_metric(
            "passive_input_to_display_p95_ms",
            b.p95_ms,
            c.p95_ms,
            true,
        ));
    }
    if let (Some(b), Some(c)) = (&baseline.cursor_plane_ms, &candidate.cursor_plane_ms) {
        metrics.push(diff_metric("cursor_plane_p99_ms", b.p99_ms, c.p99_ms, true));
    }
    metrics.push(diff_metric(
        "true_drop_rate_pct",
        baseline.true_drop_rate_pct,
        candidate.true_drop_rate_pct,
        true,
    ));
    metrics.push(diff_metric(
        "max_freeze_ms",
        baseline.max_freeze_ms,
        candidate.max_freeze_ms,
        true,
    ));
    if baseline.domain_audit.viewer_received_frames > 0
        && candidate.domain_audit.viewer_received_frames > 0
    {
        metrics.push(diff_metric(
            "zero_copy_pct",
            baseline.zero_copy_pct,
            candidate.zero_copy_pct,
            false,
        ));
    }
    metrics.push(diff_metric(
        "stuck_keys",
        baseline.stuck_keys as f64,
        candidate.stuck_keys as f64,
        true,
    ));

    if let (Some(b), Some(c)) = (&baseline.hover_oracle, &candidate.hover_oracle) {
        metrics.push(diff_metric(
            "hover_reaction_p95_ms",
            b.reaction_p95_ms,
            c.reaction_p95_ms,
            true,
        ));
    }
    if let (Some(b), Some(c)) = (&baseline.static_visual, &candidate.static_visual) {
        metrics.push(diff_metric("psnr_db", b.psnr_db, c.psnr_db, false));
        metrics.push(diff_metric("ssim", b.ssim, c.ssim, false));
    }

    let hover_hard_fail = candidate
        .hover_oracle
        .as_ref()
        .is_some_and(|h| h.wrong_matches > 0 || h.p95_censored_by_misses);
    let has_regression = metrics.iter().any(|m| m.status == DiffStatus::Regression)
        || candidate.stuck_keys > 0
        || hover_hard_fail;

    ScorecardDiff {
        metrics,
        has_regression,
        candidate_telemetry_gap: candidate.telemetry_gap,
    }
}

/// Format a human-readable scorecard summary report for CLI stdout.
#[must_use]
pub fn format_scorecard_report(sc: &Scorecard) -> String {
    let mut out = String::new();
    out.push_str("=== Plugged-In Trace Analysis Scorecard ===\n");
    if sc.clock_fit.valid {
        out.push_str(&format!(
            "Clock Fit: offset={:.1} us, skew={:+.2} ppm, rtt_min={:.2} ms, bound=±{:.2} ms (usb={})\n",
            sc.clock_fit.offset_us,
            sc.clock_fit.skew_ppm,
            sc.clock_fit.rtt_min_us / 1_000.0,
            sc.wire_asymmetry_bound_ms,
            sc.clock_fit.usb_calibrated,
        ));
    } else {
        out.push_str("Clock Fit: unavailable (no ClockSync samples)\n");
    }
    out.push_str(&format!(
        "Video to_present_call: P50={:.2} ms, P95={:.2} ms, P99={:.2} ms (±{:.2} ms wire bound)\n",
        sc.to_present_call_ms.p50_ms,
        sc.to_present_call_ms.p95_ms,
        sc.to_present_call_ms.p99_ms,
        sc.wire_asymmetry_bound_ms,
    ));
    if let Some(vsync) = &sc.to_vsync_ms {
        out.push_str(&format!(
            "Video to_vsync:        P50={:.2} ms, P95={:.2} ms, P99={:.2} ms\n",
            vsync.p50_ms, vsync.p95_ms, vsync.p99_ms
        ));
    }
    out.push_str(&format!(
        "Pacing Jitter:         P50={:.2} ms, P95={:.2} ms, P99={:.2} ms (offset-free)\n",
        sc.pacing_jitter_ms.p50_ms, sc.pacing_jitter_ms.p95_ms, sc.pacing_jitter_ms.p99_ms
    ));
    if let Some(inp) = &sc.passive_input_to_display_ms {
        out.push_str(&format!(
            "Passive Input->Disp:   P50={:.2} ms, P95={:.2} ms, P99={:.2} ms (offset-free)\n",
            inp.p50_ms, inp.p95_ms, inp.p99_ms
        ));
    }
    if let Some(cur) = &sc.cursor_plane_ms {
        out.push_str(&format!(
            "Cursor Plane (PICR):   P50={:.2} ms, P95={:.2} ms, P99={:.2} ms\n",
            cur.p50_ms, cur.p95_ms, cur.p99_ms
        ));
    }
    out.push_str(&format!(
        "Drops & Quality:       drop_rate={:.2}%, max_freeze={:.1} ms, zero_copy={:.1}%, idle={:.3} Mbps, stuck_keys={}\n",
        sc.true_drop_rate_pct, sc.max_freeze_ms, sc.zero_copy_pct, sc.idle_mbps, sc.stuck_keys
    ));
    out.push_str(&format!(
        "Per-Domain Unexplained: host_p95={:.2} ms, viewer_p95={:.2} ms, unattributed_drops={}\n",
        sc.domain_audit.host_unexplained_p95_ms,
        sc.domain_audit.viewer_unexplained_p95_ms,
        sc.domain_audit.unattributed_drops
    ));
    out.push_str(&format!(
        "Bottlenecks:           #1 latency={} ({:.2} ms P95), #1 jitter={} ({:.2} ms spread), #1 drop/freeze={}\n",
        sc.bottlenecks.top_latency_contributor,
        sc.bottlenecks.top_latency_p95_ms,
        sc.bottlenecks.top_pacing_jitter_contributor,
        sc.bottlenecks.top_pacing_jitter_spread_ms,
        sc.bottlenecks.top_freeze_or_drop_cause
    ));
    let net_path_json = serde_json::to_string(&sc.network_path)
        .unwrap_or_else(|_| sc.network_path.slug().to_owned());
    out.push_str(&format!(
        "Network Path:          {} (handshake={}, first_frame={})\n",
        net_path_json,
        sc.handshake_ms
            .map_or_else(|| "n/a".to_owned(), |v| format!("{v:.1} ms")),
        sc.time_to_first_frame_ms
            .map_or_else(|| "n/a".to_owned(), |v| format!("{v:.1} ms")),
    ));
    if let Some(h) = &sc.hover_oracle {
        out.push_str(&format!(
            "Hover Oracle:          {} sent={}, matched={}, with_zone={}, misses={}, wrong_matches={}, stale_rejected={}\n",
            if h.passes_gate { "PASS" } else { "FAIL" },
            h.stimuli_sent,
            h.matched,
            h.matched_with_zone,
            h.misses,
            h.wrong_matches,
            h.stale_rejections,
        ));
        out.push_str(&format!(
            "  Hover Reaction:      P50={:.2} ms, P95={:.2} ms{}, P99={:.2} ms, max={:.2} ms (timeout={:.0} ms, misses censored at timeout)\n",
            h.reaction_p50_ms,
            h.reaction_p95_ms,
            if h.p95_censored_by_misses { " [CENSORED by misses]" } else { "" },
            h.reaction_p99_ms,
            h.reaction_max_ms,
            h.timeout_ms,
        ));
    } else {
        out.push_str("Hover Oracle:          n/a (no hover stimuli traced)\n");
    }
    if let Some(v) = &sc.static_visual {
        out.push_str(&format!(
            "Static Visual Quality: {} PSNR={:.2} dB (luma {:.2}), SSIM={:.4}, text PSNR={:.2} dB / SSIM={:.4}, chroma max={:.1} mean={:.2}, color_bar_err={}, barcode_ok={}\n",
            if v.passes_lan_gate { "PASS" } else { "FAIL" },
            v.psnr_db,
            v.luma_psnr_db,
            v.ssim,
            v.text_region_psnr_db,
            v.text_region_ssim,
            v.max_chroma_delta,
            v.mean_chroma_delta,
            v.color_bar_max_err,
            v.barcode_ok,
        ));
    } else {
        out.push_str("Static Visual Quality: n/a (no golden-pair visual_* tags traced)\n");
    }
    let mc = &sc.motion_cadence;
    let fps_suffix = sc
        .active_delivered_fps
        .map_or_else(String::new, |fps| format!(", delivered_fps={fps:.1}"));
    out.push_str(&format!(
        "Motion & Cadence:      {} jitter P50/P95/P99={:.2}/{:.2}/{:.2} ms, drops={:.2}%, max_freeze={:.1} ms{}",
        if mc.passes_lan_gate { "PASS" } else { "FAIL" },
        mc.pacing_jitter_p50_ms,
        mc.pacing_jitter_p95_ms,
        mc.pacing_jitter_p99_ms,
        mc.frame_drop_pct,
        mc.max_freeze_ms,
        fps_suffix,
    ));
    if let Some(m) = &mc.movie_continuity {
        out.push_str(&format!(
            ", movie monotonic={} continuity={:.1}% (ooo={}, dup={}, gaps={})",
            m.monotonic, m.continuity_pct, m.out_of_order_count, m.duplicate_count, m.gap_count
        ));
    }
    out.push('\n');
    if let Some(env) = &sc.env_state {
        out.push_str(&format!(
            "Env State:             awdl={}, host_thermal={}, viewer_thermal={}, foreground={}, readback={} ({} us)\n",
            env.awdl_state,
            env.host_thermal,
            env.viewer_thermal,
            env.foreground,
            env.readback_mode.as_str(),
            env.readback_overhead_us,
        ));
    } else {
        out.push_str("Env State:             n/a (no env_state tags traced)\n");
    }
    if let Some(bt) = &sc.bulk_transfer {
        out.push_str(&format!(
            "Bulk Transfer:         {} {}/{} bytes in {} ms, digest_ok={}, yielding={}, yield_events={} ({} ms)\n",
            if bt.bulk_completed && bt.bulk_digest_ok { "PASS" } else { "FAIL" },
            bt.bulk_bytes_completed,
            bt.bulk_target_bytes,
            bt.bulk_duration_ms,
            bt.bulk_digest_ok,
            if bt.bulk_yielding { "on" } else { "off" },
            bt.bulk_yield_events,
            bt.bulk_total_yield_ms,
        ));
    }
    if let Some(bp) = &sc.bitrate_peaks {
        out.push_str(&format!(
            "Encoded Bitrate:       avg={:.3} Mbps, peak1s={:.3} Mbps, peak100ms={:.3} Mbps (frame p95={:.0} B, max={} B)\n",
            bp.encoded_avg_mbps,
            bp.encoded_peak_1s_mbps,
            bp.encoded_peak_100ms_mbps,
            bp.encoded_frame_bytes_p95,
            bp.encoded_frame_bytes_max,
        ));
        out.push_str(&format!(
            "Wire+FEC Bitrate:      avg={:.3} Mbps, peak1s={:.3} Mbps, peak100ms={:.3} Mbps (frame p95={:.0} B, max={} B)\n",
            bp.wire_with_fec_avg_mbps,
            bp.wire_with_fec_peak_1s_mbps,
            bp.wire_with_fec_peak_100ms_mbps,
            bp.wire_with_fec_frame_bytes_p95,
            bp.wire_with_fec_frame_bytes_max,
        ));
    }
    if let Some(vt) = &sc.vt_encoder {
        out.push_str(&format!(
            "VT Encoder:            hw_accel={:?}, data_rate_limits={:?}, mult={:?}, os_status={:?}, readback={:?} B / {:?} ms\n",
            vt.hw_accel,
            vt.data_rate_limits_enabled,
            vt.data_rate_limits_mult,
            vt.data_rate_limits_os_status,
            vt.data_rate_limits_readback_bytes,
            vt.data_rate_limits_readback_window_ms,
        ));
    }
    if sc.telemetry_gap {
        out.push_str(&format!("TELEMETRY_GAP: {}\n", sc.gap_reasons.join("; ")));
    } else {
        out.push_str("Telemetry Coverage:    PASS (no gaps)\n");
    }
    out
}

/// Format an A/B [`ScorecardDiff`] table for CLI stdout.
#[must_use]
pub fn format_diff_report(diff: &ScorecardDiff) -> String {
    let mut out = String::from("=== A/B Scorecard Diff ===\n");
    for m in &diff.metrics {
        out.push_str(&format!(
            "  {:<32} {:>8.2} -> {:>8.2} ({:>+7.2}%)  [{}]\n",
            m.metric,
            m.baseline,
            m.candidate,
            m.delta_pct,
            m.status.label()
        ));
    }
    out.push_str(&format!(
        "Verdict: {}\n",
        if diff.has_regression {
            "FAIL (regression detected)"
        } else if diff.candidate_telemetry_gap {
            "FAIL (TELEMETRY_GAP)"
        } else {
            "PASS"
        }
    ));
    out
}

/// Named hardware regression gate profiles for `plugged-in-bench analyze-trace --gate <profile>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateProfile {
    /// 120 Hz local/LAN hardware loopback (`<= 0.1%` drops, `<= 25 ms` freeze, `P95 <= 12 ms`).
    Loopback120,
    /// Real 55 ms WAN 120 Hz session (`<= 5.0%` drops, `0` freezes `> 200 ms`, `P50 <= 42 ms`).
    Wan120,
    /// Real 55 ms WAN 60 Hz session (`<= 2.0%` drops, `0` freezes `> 200 ms`, `P50 <= 48 ms`).
    Wan60,
}

impl GateProfile {
    /// Parse a CLI `--gate` profile name.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "loopback-120" => Ok(Self::Loopback120),
            "wan-120" => Ok(Self::Wan120),
            "wan-60" => Ok(Self::Wan60),
            other => Err(format!(
                "unknown --gate profile '{other}' (expected loopback-120, wan-120, or wan-60)"
            )),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Loopback120 => "loopback-120",
            Self::Wan120 => "wan-120",
            Self::Wan60 => "wan-60",
        }
    }

    /// Evaluate `scorecard` against this profile and return every failing threshold message.
    #[must_use]
    pub fn evaluate(self, scorecard: &Scorecard) -> Vec<String> {
        let mut failures = Vec::new();
        if scorecard.domain_audit.host_active_frames == 0 {
            failures.push("no active host frames recorded (idle-only trace)".to_owned());
        }
        if scorecard.domain_audit.viewer_received_frames == 0 {
            failures.push("no active viewer frames received (idle-only trace)".to_owned());
        }
        if scorecard.to_present_call_ms.samples == 0 {
            failures.push("no presented video frames recorded".to_owned());
        }
        if !failures.is_empty() {
            return failures;
        }
        if scorecard.stuck_keys > 0 {
            failures.push(format!("stuck_keys={} > 0", scorecard.stuck_keys));
        }
        if scorecard.domain_audit.unattributed_drops > 0 {
            failures.push(format!(
                "unattributed_drops={} > 0",
                scorecard.domain_audit.unattributed_drops
            ));
        }
        if scorecard.zero_copy_pct < 99.0 {
            failures.push(format!(
                "zero_copy_pct={:.1}% < 99.0%",
                scorecard.zero_copy_pct
            ));
        }
        let min_fps = match self {
            Self::Loopback120 => 100.0,
            Self::Wan120 => 85.0,
            Self::Wan60 => 45.0,
        };
        match scorecard.active_delivered_fps {
            Some(fps) if fps >= min_fps => {}
            Some(fps) => failures.push(format!(
                "active_delivered_fps={fps:.1} < {min_fps:.1} ({})",
                self.as_str()
            )),
            None => failures.push(format!(
                "active_delivered_fps missing (need >= {min_fps:.1} for {})",
                self.as_str()
            )),
        }
        match self {
            Self::Loopback120 => {
                if scorecard.true_drop_rate_pct > 0.1 {
                    failures.push(format!(
                        "drop_rate={:.2}% > 0.10%",
                        scorecard.true_drop_rate_pct
                    ));
                }
                if scorecard.max_freeze_ms > 25.0 {
                    failures.push(format!(
                        "max_freeze={:.1} ms > 25.0 ms",
                        scorecard.max_freeze_ms
                    ));
                }
                if scorecard.to_present_call_ms.p95_ms > 12.0 {
                    failures.push(format!(
                        "to_present_call_p95={:.2} ms > 12.00 ms",
                        scorecard.to_present_call_ms.p95_ms
                    ));
                }
                if scorecard.pacing_jitter_ms.p95_ms > 4.5 {
                    failures.push(format!(
                        "pacing_jitter_p95={:.2} ms > 4.50 ms",
                        scorecard.pacing_jitter_ms.p95_ms
                    ));
                }
            }
            Self::Wan120 => {
                if scorecard.true_drop_rate_pct > 5.0 {
                    failures.push(format!(
                        "drop_rate={:.2}% > 5.00%",
                        scorecard.true_drop_rate_pct
                    ));
                }
                if scorecard.max_freeze_ms > 200.0 {
                    failures.push(format!(
                        "max_freeze={:.1} ms > 200.0 ms",
                        scorecard.max_freeze_ms
                    ));
                }
                if scorecard.to_present_call_ms.p50_ms > 42.0 {
                    failures.push(format!(
                        "to_present_call_p50={:.2} ms > 42.00 ms",
                        scorecard.to_present_call_ms.p50_ms
                    ));
                }
                if scorecard.pacing_jitter_ms.p95_ms > 10.0 {
                    failures.push(format!(
                        "pacing_jitter_p95={:.2} ms > 10.00 ms",
                        scorecard.pacing_jitter_ms.p95_ms
                    ));
                }
            }
            Self::Wan60 => {
                if scorecard.true_drop_rate_pct > 2.0 {
                    failures.push(format!(
                        "drop_rate={:.2}% > 2.00%",
                        scorecard.true_drop_rate_pct
                    ));
                }
                if scorecard.max_freeze_ms > 200.0 {
                    failures.push(format!(
                        "max_freeze={:.1} ms > 200.0 ms",
                        scorecard.max_freeze_ms
                    ));
                }
                if scorecard.to_present_call_ms.p50_ms > 48.0 {
                    failures.push(format!(
                        "to_present_call_p50={:.2} ms > 48.00 ms",
                        scorecard.to_present_call_ms.p50_ms
                    ));
                }
                if scorecard.pacing_jitter_ms.p95_ms > 12.0 {
                    failures.push(format!(
                        "pacing_jitter_p95={:.2} ms > 12.00 ms",
                        scorecard.pacing_jitter_ms.p95_ms
                    ));
                }
            }
        }
        failures
    }
}

/// CLI entrypoint for `plugged-in-bench analyze-trace`.
///
/// Usage:
/// `analyze-trace <host.trace.jsonl> <viewer.trace.jsonl> [--baseline <prev.json>] [--json-out <scorecard.json>] [--perfetto-out <path.json>] [--rune-trace <path.json>] [--rune-offset-us <i64>] [--gate <loopback-120|wan-120|wan-60>] [--allow-gap]`
///
/// Returns `Ok(0)` on pass, `Ok(1)` on regression / telemetry gap / stuck keys / hover-oracle or
/// profile gate failure, or `Err(msg)` on usage/IO errors.
pub fn run_analyze_cli(args: &[String]) -> Result<i32, String> {
    let mut positional: Vec<&str> = Vec::new();
    let mut baseline_path: Option<&str> = None;
    let mut json_out_path: Option<&str> = None;
    let mut perfetto_out_path: Option<&str> = None;
    let mut rune_trace_path: Option<&str> = None;
    let mut rune_offset_us: Option<i64> = None;
    let mut gate_profile: Option<GateProfile> = None;
    let mut allow_gap = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--baseline" => {
                i += 1;
                baseline_path = Some(
                    args.get(i)
                        .ok_or_else(|| "--baseline requires a scorecard JSON path".to_owned())?
                        .as_str(),
                );
            }
            "--json-out" => {
                i += 1;
                json_out_path = Some(
                    args.get(i)
                        .ok_or_else(|| "--json-out requires an output JSON path".to_owned())?
                        .as_str(),
                );
            }
            "--perfetto-out" => {
                i += 1;
                perfetto_out_path = Some(
                    args.get(i)
                        .ok_or_else(|| "--perfetto-out requires an output JSON path".to_owned())?
                        .as_str(),
                );
            }
            "--rune-trace" => {
                i += 1;
                rune_trace_path = Some(
                    args.get(i)
                        .ok_or_else(|| "--rune-trace requires a Chrome Trace JSON path".to_owned())?
                        .as_str(),
                );
            }
            "--rune-offset-us" => {
                i += 1;
                let raw = args.get(i).ok_or_else(|| {
                    "--rune-offset-us requires a signed integer offset".to_owned()
                })?;
                rune_offset_us = Some(
                    raw.parse::<i64>()
                        .map_err(|e| format!("invalid --rune-offset-us '{raw}': {e}"))?,
                );
            }
            "--gate" => {
                i += 1;
                let raw = args.get(i).ok_or_else(|| {
                    "--gate requires a profile (loopback-120, wan-120, wan-60)".to_owned()
                })?;
                gate_profile = Some(GateProfile::parse(raw)?);
            }
            "--allow-gap" => {
                allow_gap = true;
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown flag '{other}'"));
            }
            pos => positional.push(pos),
        }
        i += 1;
    }

    if positional.len() != 2 {
        return Err(
            "usage: analyze-trace <host.trace.jsonl> <viewer.trace.jsonl> [--baseline <prev.json>] [--json-out <scorecard.json>] [--perfetto-out <path.json>] [--rune-trace <path.json>] [--rune-offset-us <i64>] [--gate <loopback-120|wan-120|wan-60>] [--allow-gap]".to_owned(),
        );
    }

    if rune_trace_path.is_some() && perfetto_out_path.is_none() {
        return Err("--rune-trace requires --perfetto-out".to_owned());
    }
    if rune_offset_us.is_some() && rune_trace_path.is_none() {
        return Err("--rune-offset-us requires --rune-trace".to_owned());
    }

    let host_events = load_trace_jsonl(Path::new(positional[0]))?;
    let viewer_events = load_trace_jsonl(Path::new(positional[1]))?;
    let scorecard = analyze_traces(&host_events, &viewer_events);
    print!("{}", format_scorecard_report(&scorecard));

    if let Some(out) = perfetto_out_path {
        let opts = crate::perfetto_export::PerfettoExportOptions {
            rune_trace_path: rune_trace_path.map(std::path::PathBuf::from),
            rune_offset_us,
        };
        let summary = crate::perfetto_export::write_perfetto_trace(
            Path::new(out),
            &host_events,
            &viewer_events,
            &scorecard.clock_fit,
            &opts,
        )?;
        if summary.rune_merged_events > 0 {
            println!(
                "PERFETTO_TRACE: {} (events={} flows={} counters={} rune_events={})",
                out,
                summary.total_events,
                summary.wire_flow_arrows,
                summary.counter_samples,
                summary.rune_merged_events
            );
        } else {
            println!(
                "PERFETTO_TRACE: {} (events={} flows={} counters={})",
                out, summary.total_events, summary.wire_flow_arrows, summary.counter_samples
            );
        }
    }

    if let Some(out) = json_out_path {
        let out_path = Path::new(out);
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create output dir '{}': {e}", parent.display()))?;
        }
        let json = serde_json::to_string_pretty(&scorecard)
            .map_err(|e| format!("failed to serialize scorecard: {e}"))?;
        fs::write(out_path, json)
            .map_err(|e| format!("failed to write '{}': {e}", out_path.display()))?;
    }

    let hover_failed = scorecard
        .hover_oracle
        .as_ref()
        .is_some_and(|h| !h.passes_gate || h.wrong_matches > 0);
    if hover_failed {
        println!("HOVER_GATE: FAIL (wrong matches or P95 censored by misses)");
    }
    let mut failed = scorecard.stuck_keys > 0
        || (scorecard.telemetry_gap && !allow_gap)
        || hover_failed
        || scorecard
            .static_visual
            .as_ref()
            .is_some_and(|v| !v.lan_gate());

    if let Some(profile) = gate_profile {
        let gate_failures = profile.evaluate(&scorecard);
        if gate_failures.is_empty() {
            println!("PROFILE_GATE ({}): PASS", profile.as_str());
        } else {
            println!(
                "PROFILE_GATE ({}): FAIL ({})",
                profile.as_str(),
                gate_failures.join(", ")
            );
            failed = true;
        }
    }

    if let Some(base_str) = baseline_path {
        let raw = fs::read_to_string(base_str)
            .map_err(|e| format!("failed to read baseline '{base_str}': {e}"))?;
        let baseline: Scorecard = serde_json::from_str(&raw)
            .map_err(|e| format!("failed to parse baseline '{base_str}': {e}"))?;
        let diff = compare_scorecards(&baseline, &scorecard);
        print!("{}", format_diff_report(&diff));
        if diff.has_regression {
            failed = true;
        }
    }

    if let Some(hint) = format_perfetto_failure_hint(failed, perfetto_out_path) {
        println!("{hint}");
    }

    Ok(i32::from(failed))
}

fn format_perfetto_failure_hint(failed: bool, perfetto_out: Option<&str>) -> Option<&'static str> {
    if failed && perfetto_out.is_none() {
        Some(
            "TIP: re-run with --perfetto-out <trace.perfetto.json> (and optional --rune-trace <rune.json>) to inspect in ui.perfetto.dev or query with PerfettoSQL",
        )
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugged_in_session::telemetry::{DropStage, TraceRole, host_stages, viewer_stages};
    use std::path::PathBuf;

    fn make_clean_pair(
        frame_count: u32,
        skew_ppm: f64,
        base_offset_us: f64,
        drop_missing_stage: bool,
        silent_drop_frame: Option<u32>,
    ) -> (Vec<TraceEvent>, Vec<TraceEvent>) {
        let mut host = Vec::new();
        let mut viewer = Vec::new();

        let host_to_viewer = |h_us: u64| -> u64 {
            let drift = skew_ppm * (h_us as f64 / 1_000_000.0);
            (h_us as f64 + base_offset_us + drift).round() as u64
        };

        // Emit periodic ClockSync samples every 1 s (including 2 queueing spikes to verify min-RTT rejection).
        for s in 0..10u64 {
            let host_mid = s * 1_000_000 + 500_000;
            let one_way_fwd = if s == 3 || s == 7 { 8_000 } else { 500 };
            let one_way_rev = if s == 3 || s == 7 { 2_000 } else { 500 };
            let t2 = host_mid;
            let t3 = host_mid + 20;
            let t1 = host_to_viewer(t2).saturating_sub(one_way_fwd);
            let t4 = host_to_viewer(t3).saturating_add(one_way_rev);
            viewer.push(TraceEvent::new(
                t4,
                TraceRole::Viewer,
                TraceEventKind::ClockSync {
                    seq: s + 1,
                    t1_tx_us: t1,
                    t2_rx_us: t2,
                    t3_tx_us: t3,
                    t4_rx_us: t4,
                    usb_side_channel: false,
                },
            ));
        }

        for f in 1..=frame_count {
            let cap_host_us = f as u64 * 16_667;
            let host_total_us = 3_500u64;
            let mut h_ev = TraceEvent::new(
                cap_host_us + host_total_us,
                TraceRole::Host,
                TraceEventKind::FrameHost {
                    capture_seq: f as u64,
                    frame_id: f,
                    is_keyframe: f == 1,
                    is_idle_keepalive: false,
                    wire_bytes: 16_000,
                    wire_with_fec_bytes: 18_400,
                    slice_count: 14,
                    fec_group: f,
                    abr_kbps: 15_000,
                    last_injected_input_seq: f as u64,
                    source_pts_us: cap_host_us,
                    host_total_us,
                },
            )
            .with_stage(host_stages::SOURCE_PTS_TO_DEQUEUE, 400)
            .with_stage(host_stages::DEQUEUE_TO_ENC_IN, 200)
            .with_stage(host_stages::COLOR_CONVERT, 200)
            .with_stage(host_stages::ENCODE, 2_200)
            .with_stage(host_stages::ENC_OUT_QUEUE, 100)
            .with_stage(host_stages::CHANNEL_QUEUE, 150)
            .with_stage(host_stages::QUIC_SLICE_TX, 250);

            if drop_missing_stage {
                // Intentionally remove `encode` (2.2 ms > 1.0 ms gap threshold!).
                h_ev.stages_us.remove(host_stages::ENCODE);
            }
            host.push(h_ev);

            if silent_drop_frame == Some(f) {
                continue;
            }

            let viewer_first_slice = host_to_viewer(cap_host_us + host_total_us) + 1_200;
            let viewer_total_us = 2_400u64;
            let viewer_present_call = viewer_first_slice + viewer_total_us;
            let viewer_vsync = viewer_present_call + 3_000;

            // Emit viewer input event 12 ms before presentation for passive input-to-display.
            let input_tx = viewer_vsync.saturating_sub(12_000);
            viewer.push(TraceEvent::new(
                input_tx,
                TraceRole::Viewer,
                TraceEventKind::InputTrace {
                    seq: f as u64,
                    kind: "MouseAbs".to_owned(),
                    key_code: 0,
                    os_event_ts_us: input_tx.saturating_sub(200),
                    ui_rx_us: input_tx.saturating_sub(100),
                    tx_us: input_tx,
                    host_rx_us: 0,
                    host_inject_us: 0,
                },
            ));

            viewer.push(
                TraceEvent::new(
                    viewer_present_call,
                    TraceRole::Viewer,
                    TraceEventKind::FrameViewer {
                        frame_id: f,
                        last_injected_input_seq: f as u64,
                        zero_copy: true,
                        fec_recovered: false,
                        fec_wasted_bytes: 0,
                        inter_frame_gap_us: 16_667,
                        pacing_error_us: 250,
                        viewer_total_us,
                        host_capture_ts_us: cap_host_us,
                        viewer_first_slice_us: viewer_first_slice,
                        viewer_present_call_us: viewer_present_call,
                    },
                )
                .with_stage(viewer_stages::WIRE_FIRST_TO_LAST_SLICE, 400)
                .with_stage(viewer_stages::REASM_TO_DEC_IN, 100)
                .with_stage(viewer_stages::DECODE, 1_500)
                .with_stage(viewer_stages::GPU_UPLOAD, 200)
                .with_stage(viewer_stages::TO_PRESENT_CALL, 200),
            );

            viewer.push(TraceEvent::new(
                viewer_vsync,
                TraceRole::Viewer,
                TraceEventKind::FramePresent {
                    frame_id: f,
                    present_call_us: viewer_present_call,
                    present_ts_us: viewer_vsync,
                    present_call_to_vsync_us: 3_000,
                    vsync_missed: false,
                },
            ));
        }

        (host, viewer)
    }

    #[test]
    fn clock_skew_fit_recovers_30ppm_and_rejects_spikes() {
        let (host, viewer) = make_clean_pair(60, 30.0, 50_000.0, false, None);
        let sc = analyze_traces(&host, &viewer);

        assert!(sc.clock_fit.valid);
        assert!(
            (sc.clock_fit.skew_ppm - 30.0).abs() < 0.25,
            "expected ~30 ppm skew, got {}",
            sc.clock_fit.skew_ppm
        );
        assert_eq!(sc.clock_fit.samples_total, 10);
        assert_eq!(sc.clock_fit.samples_used, 8); // 2 queueing spikes rejected
        assert!((sc.clock_fit.rtt_min_us - 1_000.0).abs() < 2.0);
        assert!((sc.wire_asymmetry_bound_ms - 0.5).abs() < 0.01);

        // Total to_present_call should be host(3.5) + wire(1.2) + viewer(2.4) = 7.1 ms.
        assert!(
            (sc.to_present_call_ms.p50_ms - 7.1).abs() < 0.1,
            "got {:.3} ms",
            sc.to_present_call_ms.p50_ms
        );
        // Total to_vsync should be 7.1 + 3.0 = 10.1 ms.
        let vsync = sc.to_vsync_ms.as_ref().expect("to_vsync_ms");
        assert!((vsync.p50_ms - 10.1).abs() < 0.1);

        // Clean trace has zero telemetry gap and zero drops.
        assert!(!sc.telemetry_gap, "unexpected gaps: {:?}", sc.gap_reasons);
        assert_eq!(sc.domain_audit.unattributed_drops, 0);
        assert_eq!(sc.true_drop_rate_pct, 0.0);
        assert_eq!(sc.zero_copy_pct, 100.0);

        // Passive input-to-display is strictly on viewer clock (exact 12.0 ms!).
        let inp = sc
            .passive_input_to_display_ms
            .as_ref()
            .expect("passive_input_to_display_ms");
        assert!((inp.p50_ms - 12.0).abs() < 0.01);
        assert_eq!(inp.samples, 60);

        // Bottleneck classifier should identify compositor vsync (3.0 ms) or host.encode (2.2 ms).
        assert_eq!(
            sc.bottlenecks.top_latency_contributor,
            "compositor.present_call_to_vsync"
        );
    }

    #[test]
    fn missing_stage_triggers_telemetry_gap() {
        let (host, viewer) = make_clean_pair(30, 0.0, 10_000.0, true, None);
        let sc = analyze_traces(&host, &viewer);

        assert!(sc.telemetry_gap);
        assert!(sc.domain_audit.host_unexplained_p95_ms > 2.0);
        assert!(sc.domain_audit.viewer_unexplained_p95_ms < 0.01);
        assert!(
            sc.gap_reasons
                .iter()
                .any(|r| r.contains("host_unexplained_p95_ms"))
        );
    }

    #[test]
    fn silent_frame_drop_triggers_unattributed_drop_gap() {
        let (host, viewer) = make_clean_pair(30, 0.0, 10_000.0, false, Some(15));
        let sc = analyze_traces(&host, &viewer);

        assert!(sc.telemetry_gap);
        assert_eq!(sc.domain_audit.unattributed_drops, 1);
        assert!(sc.true_drop_rate_pct > 3.0);
        assert!(
            sc.gap_reasons
                .iter()
                .any(|r| r.contains("unattributed_drops"))
        );
        assert!(
            sc.bottlenecks
                .top_freeze_or_drop_cause
                .contains("unattributed_drops")
        );

        // Adding a DropEvent for frame 15 resolves the telemetry gap while preserving true drop rate!
        let mut viewer_with_drop = viewer;
        viewer_with_drop.push(TraceEvent::new(
            15 * 16_667,
            TraceRole::Viewer,
            TraceEventKind::DropEvent {
                capture_seq: 15,
                frame_id: Some(15),
                stage: DropStage::WireReasmIncomplete,
                detail: "missing_slice_4".to_owned(),
            },
        ));
        let sc_attr = analyze_traces(&host, &viewer_with_drop);
        assert!(!sc_attr.telemetry_gap);
        assert_eq!(sc_attr.domain_audit.unattributed_drops, 0);
        assert_eq!(sc_attr.domain_audit.attributed_drops, 1);
        assert!(
            sc_attr
                .bottlenecks
                .top_freeze_or_drop_cause
                .contains("wire_reasm_incomplete")
        );
    }

    #[test]
    fn ab_diff_and_cli_regression_exit_code() {
        let (host_base, viewer_base) = make_clean_pair(40, 10.0, 20_000.0, false, None);
        let base_sc = analyze_traces(&host_base, &viewer_base);

        // Create a candidate trace with 2x worse decode latency (regression > 5%).
        let (host_cand, mut viewer_cand) = make_clean_pair(40, 10.0, 20_000.0, false, None);
        for ev in &mut viewer_cand {
            if let TraceEventKind::FrameViewer {
                viewer_total_us,
                viewer_present_call_us,
                ..
            } = &mut ev.event
            {
                *viewer_total_us += 3_000;
                *viewer_present_call_us += 3_000;
                if let Some(dec) = ev.stages_us.get_mut(viewer_stages::DECODE) {
                    *dec += 3_000;
                }
            }
        }
        let cand_sc = analyze_traces(&host_cand, &viewer_cand);
        let diff = compare_scorecards(&base_sc, &cand_sc);
        assert!(diff.has_regression);
        assert!(diff.metrics.iter().any(|m| {
            m.metric == "to_present_call_p95_ms" && m.status == DiffStatus::Regression
        }));

        // Exercise CLI end-to-end on temp files and verify exit code 1 on regression.
        let pid = std::process::id();
        let tmp = std::env::temp_dir();
        let host_p: PathBuf = tmp.join(format!("pi_analyze_{pid}_host.jsonl"));
        let viewer_p: PathBuf = tmp.join(format!("pi_analyze_{pid}_viewer.jsonl"));
        let base_p: PathBuf = tmp.join(format!("pi_analyze_{pid}_base.json"));
        let out_p: PathBuf = tmp.join(format!("pi_analyze_{pid}_out.json"));

        let write_jsonl = |path: &Path, evs: &[TraceEvent]| {
            let body: String = evs
                .iter()
                .map(|e| serde_json::to_string(e).expect("json"))
                .collect::<Vec<_>>()
                .join("\n");
            fs::write(path, body).expect("write jsonl");
        };
        write_jsonl(&host_p, &host_cand);
        write_jsonl(&viewer_p, &viewer_cand);
        fs::write(
            &base_p,
            serde_json::to_string_pretty(&base_sc).expect("json"),
        )
        .expect("write baseline");

        let cli_args = vec![
            host_p.to_string_lossy().into_owned(),
            viewer_p.to_string_lossy().into_owned(),
            "--baseline".to_owned(),
            base_p.to_string_lossy().into_owned(),
            "--json-out".to_owned(),
            out_p.to_string_lossy().into_owned(),
        ];
        let code = run_analyze_cli(&cli_args).expect("run_analyze_cli");
        assert_eq!(code, 1, "regression must return exit code 1");
        assert!(out_p.exists());

        let _ = fs::remove_file(&host_p);
        let _ = fs::remove_file(&viewer_p);
        let _ = fs::remove_file(&base_p);
        let _ = fs::remove_file(&out_p);
    }

    #[test]
    fn usb_side_channel_measures_network_asymmetry() {
        let mut events = Vec::new();
        // True offset = 100_000 us, USB RTT = 400 us symmetric (200/200).
        // Network path asymmetric: 2_000 us fwd, 10_000 us rev => midpoint offset shifted by +4_000 us!
        for s in 1..=5u64 {
            let h = s * 1_000_000;
            events.push(TraceEvent::new(
                h,
                TraceRole::Viewer,
                TraceEventKind::ClockSync {
                    seq: s,
                    t1_tx_us: h + 100_000 - 200,
                    t2_rx_us: h,
                    t3_tx_us: h + 10,
                    t4_rx_us: h + 10 + 100_000 + 200,
                    usb_side_channel: true,
                },
            ));
            events.push(TraceEvent::new(
                h,
                TraceRole::Viewer,
                TraceEventKind::ClockSync {
                    seq: s,
                    t1_tx_us: h + 100_000 - 2_000,
                    t2_rx_us: h,
                    t3_tx_us: h + 10,
                    t4_rx_us: h + 10 + 100_000 + 10_000,
                    usb_side_channel: false,
                },
            ));
        }

        let fit = fit_clock_skew(&events);
        assert!(fit.valid);
        assert!(fit.usb_calibrated);
        assert!((fit.offset_us - 100_000.0).abs() < 1.0);
        assert!((fit.asymmetry_bound_us - 200.0).abs() < 1.0);
        let asym = fit
            .measured_asymmetry_us
            .expect("measured_asymmetry_us should be populated");
        assert!((asym - 4_000.0).abs() < 2.0, "got {asym}");
    }

    #[test]
    fn empty_traces_and_capture_seq_gaps_fail_conservation_gate() {
        // Empty traces MUST fail with TELEMETRY_GAP (never vacuously PASS).
        let empty = analyze_traces(&[], &[]);
        assert!(empty.telemetry_gap);
        assert!(
            empty
                .gap_reasons
                .iter()
                .any(|r| r.contains("missing host frames"))
        );

        // Missing capture_seq=2 between capture_seq=1 and capture_seq=3 MUST trigger unattributed drop.
        let (mut host, viewer) = make_clean_pair(5, 0.0, 0.0, false, None);
        for ev in &mut host {
            if let TraceEventKind::FrameHost { capture_seq, .. } = &mut ev.event
                && *capture_seq >= 2
            {
                *capture_seq += 1;
            }
        }
        let sc = analyze_traces(&host, &viewer);
        assert!(sc.telemetry_gap);
        assert_eq!(sc.domain_audit.unattributed_drops, 1);
    }

    #[test]
    fn physical_key_code_matching_passes_normal_press_and_catches_stuck_key() {
        let (mut host, mut viewer) = make_clean_pair(5, 0.0, 0.0, false, None);
        // Normal KeyDown(HID 0x04 'A') + KeyUp(HID 0x04 'A') must yield stuck_keys == 0.
        viewer.push(TraceEvent::new(
            200_000,
            TraceRole::Viewer,
            TraceEventKind::InputTrace {
                seq: 100,
                kind: "KeyDown".to_owned(),
                key_code: 0x04,
                os_event_ts_us: 199_900,
                ui_rx_us: 199_950,
                tx_us: 200_000,
                host_rx_us: 0,
                host_inject_us: 0,
            },
        ));
        viewer.push(TraceEvent::new(
            210_000,
            TraceRole::Viewer,
            TraceEventKind::InputTrace {
                seq: 101,
                kind: "KeyUp".to_owned(),
                key_code: 0x04,
                os_event_ts_us: 209_900,
                ui_rx_us: 209_950,
                tx_us: 210_000,
                host_rx_us: 0,
                host_inject_us: 0,
            },
        ));
        let ok_sc = analyze_traces(&host, &viewer);
        assert_eq!(ok_sc.stuck_keys, 0);

        // Unreleased KeyDown(HID 0x05 'B') on host must yield stuck_keys == 1.
        host.push(TraceEvent::new(
            220_000,
            TraceRole::Host,
            TraceEventKind::InputTrace {
                seq: 102,
                kind: "KeyDown".to_owned(),
                key_code: 0x05,
                os_event_ts_us: 219_000,
                ui_rx_us: 0,
                tx_us: 0,
                host_rx_us: 219_800,
                host_inject_us: 220_000,
            },
        ));
        let bad_sc = analyze_traces(&host, &viewer);
        assert_eq!(bad_sc.stuck_keys, 1);
    }

    // -----------------------------------------------------------------------
    // W2-01: unique-ID hover oracle, static/motion scoring, network path, env state
    // -----------------------------------------------------------------------

    /// Tag every viewer `InputTrace` as a unique hover stimulus (`stimulus_id = seq`).
    fn tag_hover_stimuli(viewer: &mut [TraceEvent]) {
        for ev in viewer.iter_mut() {
            if let TraceEventKind::InputTrace { seq, .. } = ev.event {
                ev.tags.insert("stimulus_id".to_owned(), seq.to_string());
                ev.tags
                    .insert("hover_zone".to_owned(), (seq % 16).to_string());
            }
        }
    }

    fn frame_viewer_mut(viewer: &mut [TraceEvent], fid: u32) -> &mut TraceEvent {
        viewer
            .iter_mut()
            .find(|e| matches!(e.event, TraceEventKind::FrameViewer { frame_id, .. } if frame_id == fid))
            .expect("frame viewer event")
    }

    fn set_echo(viewer: &mut [TraceEvent], fid: u32, echo: u64) {
        if let TraceEventKind::FrameViewer {
            last_injected_input_seq,
            ..
        } = &mut frame_viewer_mut(viewer, fid).event
        {
            *last_injected_input_seq = echo;
        }
    }

    fn write_pair_and_run_cli(tag: &str, host: &[TraceEvent], viewer: &[TraceEvent]) -> i32 {
        let pid = std::process::id();
        let tmp = std::env::temp_dir();
        let host_p = tmp.join(format!("pi_w201_{tag}_{pid}_host.jsonl"));
        let viewer_p = tmp.join(format!("pi_w201_{tag}_{pid}_viewer.jsonl"));
        for (path, evs) in [(&host_p, host), (&viewer_p, viewer)] {
            let body: Vec<String> = evs
                .iter()
                .map(|e| serde_json::to_string(e).expect("json"))
                .collect();
            fs::write(path, body.join("\n")).expect("write jsonl");
        }
        let code = run_analyze_cli(&[
            host_p.to_string_lossy().into_owned(),
            viewer_p.to_string_lossy().into_owned(),
        ])
        .expect("run_analyze_cli");
        let _ = fs::remove_file(&host_p);
        let _ = fs::remove_file(&viewer_p);
        code
    }

    #[test]
    fn hover_oracle_clean_trace_matches_every_stimulus_and_passes_cli() {
        let (host, mut viewer) = make_clean_pair(60, 0.0, 10_000.0, false, None);
        tag_hover_stimuli(&mut viewer);
        let sc = analyze_traces(&host, &viewer);
        let h = sc.hover_oracle.as_ref().expect("hover oracle");
        assert_eq!((h.stimuli_sent, h.matched, h.misses), (60, 60, 0));
        assert_eq!(h.matched_with_zone, 0);
        assert_eq!((h.wrong_matches, h.stale_rejections), (0, 0));
        assert!((h.reaction_p95_ms - 12.0).abs() < 0.01, "{h:?}");
        assert!(h.passes_gate);
        assert!(!sc.telemetry_gap, "{:?}", sc.gap_reasons);
        assert_eq!(write_pair_and_run_cli("clean", &host, &viewer), 0);

        // Untagged traces never fabricate a hover verdict.
        let (host2, viewer2) = make_clean_pair(10, 0.0, 0.0, false, None);
        assert!(analyze_traces(&host2, &viewer2).hover_oracle.is_none());
    }

    #[test]
    fn pixel_hover_requires_every_visible_zone_even_with_perfect_echoes() {
        let (host, mut viewer) = make_clean_pair(60, 0.0, 10_000.0, false, None);
        tag_hover_stimuli(&mut viewer);
        viewer[0]
            .tags
            .insert("pixel_hover_required".into(), "true".into());
        viewer[0].counters.insert("pixel_hover_sent".into(), 60);
        let report = |events: &[TraceEvent]| analyze_traces(&host, events).hover_oracle.unwrap();
        assert_eq!(report(&viewer).matched, 0);
        for id in 1..=60 {
            let frame = frame_viewer_mut(&mut viewer, id);
            frame
                .tags
                .insert("observed_stimulus_id".into(), id.to_string());
            frame
                .tags
                .insert("observed_zone".into(), (id % 16).to_string());
        }
        assert!(report(&viewer).passes_gate);
        frame_viewer_mut(&mut viewer, 10)
            .tags
            .remove("observed_zone");
        let missing = report(&viewer);
        assert_eq!(missing.misses, 1);
        assert!(!missing.p95_censored_by_misses);
        assert!(!missing.passes_gate);
        frame_viewer_mut(&mut viewer, 10)
            .tags
            .insert("observed_zone".into(), "2".into());
        assert_eq!(report(&viewer).wrong_matches, 1);
        assert!(!report(&viewer).passes_gate);
    }

    #[test]
    fn hover_misses_worsen_p95_in_scorecard_and_regress_against_baseline() {
        // (a) Frames 5,15,..,55 still echo the previous stimulus; the next frame jumps ahead, so
        // each skipped stimulus is a miss (10% > 5%) censored at the 250 ms timeout.
        let (host, mut viewer) = make_clean_pair(60, 0.0, 10_000.0, false, None);
        tag_hover_stimuli(&mut viewer);
        let base = analyze_traces(&host, &viewer);
        for f in [5u32, 15, 25, 35, 45, 55] {
            set_echo(&mut viewer, f, u64::from(f) - 1);
        }
        let sc = analyze_traces(&host, &viewer);
        let h = sc.hover_oracle.as_ref().expect("hover oracle");
        assert_eq!((h.stimuli_sent, h.matched, h.misses), (60, 54, 6));
        assert_eq!((h.wrong_matches, h.stale_rejections), (0, 0));
        assert!(h.reaction_p95_ms >= h.timeout_ms, "{h:?}");
        assert!(h.p95_censored_by_misses);
        assert!(!h.passes_gate);
        assert_eq!(write_pair_and_run_cli("miss", &host, &viewer), 1);

        let diff = compare_scorecards(&base, &sc);
        assert!(diff.has_regression);
        assert!(diff.metrics.iter().any(|m| {
            m.metric == "hover_reaction_p95_ms" && m.status == DiffStatus::Regression
        }));
        let report = format_scorecard_report(&sc);
        assert!(report.contains("Hover Oracle:          FAIL"), "{report}");
        assert!(report.contains("CENSORED"), "{report}");
    }

    #[test]
    fn hover_wrong_stimulus_or_zone_fails_hard_gate_and_cli() {
        // (b) Frame 10's pixels show stimulus 10 with the wrong highlighted zone.
        let (host, mut viewer) = make_clean_pair(40, 0.0, 10_000.0, false, None);
        tag_hover_stimuli(&mut viewer);
        let wrong_zone = 11; // stimulus 10 targets zone 10
        let fv = frame_viewer_mut(&mut viewer, 10);
        fv.tags
            .insert("observed_stimulus_id".to_owned(), "10".to_owned());
        fv.tags
            .insert("observed_zone".to_owned(), wrong_zone.to_string());
        let sc = analyze_traces(&host, &viewer);
        let h = sc.hover_oracle.as_ref().expect("hover oracle");
        assert_eq!(h.wrong_matches, 1);
        assert_eq!(h.misses, 1, "a wrong highlight never counts as a match");
        assert!(!h.p95_censored_by_misses, "1/40 misses alone would pass");
        assert!(!h.passes_gate);
        assert!(!sc.telemetry_gap, "{:?}", sc.gap_reasons);
        assert_eq!(sc.stuck_keys, 0);
        assert_eq!(write_pair_and_run_cli("zone", &host, &viewer), 1);

        // (b) A frame echoing an input seq the viewer never sent is a wrong match.
        let (host2, mut viewer2) = make_clean_pair(40, 0.0, 10_000.0, false, None);
        tag_hover_stimuli(&mut viewer2);
        set_echo(&mut viewer2, 40, 9_999);
        let sc2 = analyze_traces(&host2, &viewer2);
        let h2 = sc2.hover_oracle.as_ref().expect("hover oracle");
        assert_eq!(h2.wrong_matches, 1);
        assert!(!h2.passes_gate);
        assert_eq!(write_pair_and_run_cli("ghost", &host2, &viewer2), 1);

        // Baseline comparison flags any candidate wrong match as a regression.
        let (hb, mut vb) = make_clean_pair(40, 0.0, 10_000.0, false, None);
        tag_hover_stimuli(&mut vb);
        let diff = compare_scorecards(&analyze_traces(&hb, &vb), &sc);
        assert!(diff.has_regression);
    }

    #[test]
    fn hover_stale_out_of_order_frame_never_matches_newer_stimulus() {
        // (c) Frame 30 re-shows stimulus 28 after 29 matched: stale, and stimulus 30 (never
        // shown) is a miss instead of being credited to a stale frame.
        let (host, mut viewer) = make_clean_pair(60, 0.0, 10_000.0, false, None);
        tag_hover_stimuli(&mut viewer);
        set_echo(&mut viewer, 30, 28);
        let sc = analyze_traces(&host, &viewer);
        let h = sc.hover_oracle.as_ref().expect("hover oracle");
        assert_eq!(h.stale_rejections, 1);
        assert_eq!((h.matched, h.misses, h.wrong_matches), (59, 1, 0));
        assert!(!h.p95_censored_by_misses);
        assert!(h.passes_gate);

        // Non-hover inputs echoed by the host are ignored, not wrong matches.
        let (host2, mut viewer2) = make_clean_pair(20, 0.0, 10_000.0, false, None);
        for ev in &mut viewer2 {
            if let TraceEventKind::InputTrace { seq, .. } = ev.event
                && seq % 2 == 0
            {
                ev.tags.insert("stimulus_id".to_owned(), seq.to_string());
                ev.tags.insert("hover_zone".to_owned(), "3".to_owned());
            }
        }
        let h2 = analyze_traces(&host2, &viewer2)
            .hover_oracle
            .expect("hover oracle");
        assert_eq!((h2.stimuli_sent, h2.matched, h2.wrong_matches), (10, 10, 0));
        assert!(h2.passes_gate);
    }

    #[test]
    fn synthetic_readback_requires_complete_evidence_even_with_clean_hover() {
        let (host, mut viewer) = make_clean_pair(30, 0.0, 10_000.0, false, None);
        tag_hover_stimuli(&mut viewer);
        viewer[0]
            .tags
            .insert("visual_required".into(), "true".into());
        assert!(analyze_traces(&host, &viewer).telemetry_gap);
        viewer[0].tags.insert("visual_psnr_db".into(), "39".into());
        viewer[0].tags.insert("visual_ssim".into(), "0.98".into());
        assert_eq!(write_pair_and_run_cli("missing-barcode", &host, &viewer), 1);
        viewer[0]
            .tags
            .insert("visual_barcode_ok".into(), "true".into());
        assert_eq!(write_pair_and_run_cli("complete-image", &host, &viewer), 0);
        viewer[0]
            .tags
            .insert("readback_error".into(), "partial".into());
        assert!(analyze_traces(&host, &viewer).telemetry_gap);
    }

    #[test]
    fn static_visual_and_motion_cadence_are_reported_independently() {
        // (d) Golden-pair tags with blurred text fail static quality; motion still passes.
        let (mut host, viewer) = make_clean_pair(30, 0.0, 10_000.0, false, None);
        host.push(
            TraceEvent::new(
                400_000,
                TraceRole::Host,
                TraceEventKind::FrameHost {
                    capture_seq: 0,
                    frame_id: 0,
                    is_keyframe: false,
                    is_idle_keepalive: true,
                    wire_bytes: 0,
                    wire_with_fec_bytes: 0,
                    slice_count: 0,
                    fec_group: 0,
                    abr_kbps: 0,
                    last_injected_input_seq: 0,
                    source_pts_us: 0,
                    host_total_us: 0,
                },
            )
            .with_tag("visual_psnr_db", "31.5")
            .with_tag("visual_ssim", "0.91")
            .with_tag("visual_text_psnr_db", "24.0")
            .with_tag("visual_text_ssim", "0.62")
            .with_tag("visual_barcode_ok", "true"),
        );
        let sc = analyze_traces(&host, &viewer);
        let sv = sc.static_visual.as_ref().expect("static visual");
        assert!(!sv.passes_lan_gate);
        assert!((sv.text_region_ssim - 0.62).abs() < 1e-9);
        assert!(sc.motion_cadence.passes_lan_gate, "{:?}", sc.motion_cadence);
        let movie = sc.motion_cadence.movie_continuity.as_ref().expect("movie");
        assert!(movie.monotonic);
        assert_eq!(movie.observed_frames, 30);

        // (d) Out-of-order presentation fails motion while perfect static quality passes.
        let (mut host2, mut viewer2) = make_clean_pair(30, 0.0, 10_000.0, false, None);
        let i10 = viewer2
            .iter()
            .position(|e| matches!(e.event, TraceEventKind::FrameViewer { frame_id: 10, .. }))
            .expect("frame 10");
        let i11 = viewer2
            .iter()
            .position(|e| matches!(e.event, TraceEventKind::FrameViewer { frame_id: 11, .. }))
            .expect("frame 11");
        viewer2.swap(i10, i11);
        host2.push(
            TraceEvent::new(
                400_000,
                TraceRole::Host,
                TraceEventKind::FrameHost {
                    capture_seq: 0,
                    frame_id: 0,
                    is_keyframe: false,
                    is_idle_keepalive: true,
                    wire_bytes: 0,
                    wire_with_fec_bytes: 0,
                    slice_count: 0,
                    fec_group: 0,
                    abr_kbps: 0,
                    last_injected_input_seq: 0,
                    source_pts_us: 0,
                    host_total_us: 0,
                },
            )
            .with_tag("visual_psnr_db", "99.99")
            .with_tag("visual_ssim", "1.0")
            .with_tag("visual_barcode_ok", "true"),
        );
        let sc2 = analyze_traces(&host2, &viewer2);
        assert!(sc2.static_visual.as_ref().expect("static").passes_lan_gate);
        let movie2 = sc2.motion_cadence.movie_continuity.as_ref().expect("movie");
        assert_eq!(movie2.out_of_order_count, 1);
        assert!(!sc2.motion_cadence.passes_lan_gate);

        // A/B diff carries PSNR/SSIM when both sides have static scores.
        let diff = compare_scorecards(&sc2, &sc);
        assert!(
            diff.metrics
                .iter()
                .any(|m| m.metric == "psnr_db" && m.status == DiffStatus::Regression)
        );
        assert!(diff.metrics.iter().any(|m| m.metric == "ssim"));

        let report = format_scorecard_report(&sc2);
        assert!(report.contains("Static Visual Quality: PASS"), "{report}");
        assert!(report.contains("Motion & Cadence:      FAIL"), "{report}");
    }

    #[test]
    fn env_state_foreground_and_readback_mode_are_first_value_wins() {
        let meta = |ts| {
            TraceEvent::new(
                ts,
                TraceRole::Viewer,
                TraceEventKind::SessionMeta {
                    git_sha: "abc".to_owned(),
                    os: "macos".to_owned(),
                    codec: "hevc".to_owned(),
                    source: "reactive".to_owned(),
                    width: 1920,
                    height: 1080,
                    target_fps: 60,
                    path_kind: "direct_lan".to_owned(),
                    hybrid_pq: true,
                    protocol: "seat-v2".to_owned(),
                    sndbuf_bytes: 0,
                    rcvbuf_bytes: 0,
                    handshake_ms: 1.0,
                    time_to_first_frame_ms: 1.0,
                },
            )
        };

        // Earlier values win over later contradicting ones.
        let mut env = EnvAccumulator::default();
        assert!(merge_env_tags(
            &mut env,
            &meta(1)
                .with_tag("foreground", "true")
                .with_tag("readback_mode", "final_frame_only")
                .with_tag("awdl_state", "down"),
            None,
        ));
        assert!(merge_env_tags(
            &mut env,
            &meta(2)
                .with_tag("foreground", "false")
                .with_tag("readback_mode", "off")
                .with_tag("awdl_state", "up"),
            None,
        ));
        let st = env.state.as_ref().expect("env");
        assert!(st.foreground);
        assert_eq!(st.readback_mode, ReadbackMode::FinalFrameOnly);
        assert_eq!(st.awdl_state, "down");

        // A first event that omits them leaves them open for a later event to fill.
        let mut env = EnvAccumulator::default();
        assert!(merge_env_tags(
            &mut env,
            &meta(1).with_tag("awdl_state", "down"),
            None
        ));
        assert!(!env.foreground_set && !env.readback_mode_set);
        assert!(merge_env_tags(
            &mut env,
            &meta(2)
                .with_tag("foreground", "true")
                .with_tag("readback_mode", "periodic_golden"),
            None,
        ));
        assert!(merge_env_tags(
            &mut env,
            &meta(3)
                .with_tag("foreground", "false")
                .with_tag("readback_mode", "off"),
            None,
        ));
        let st = env.state.as_ref().expect("env");
        assert!(st.foreground);
        assert_eq!(st.readback_mode, ReadbackMode::PeriodicGolden);
    }

    #[test]
    fn session_meta_network_path_and_env_state_follow_schema_v1() {
        // (e)
        let (mut host, mut viewer) = make_clean_pair(10, 0.0, 10_000.0, false, None);
        let meta = |role, path_kind: &str, hs: f64, ttff: f64| {
            TraceEvent::new(
                1,
                role,
                TraceEventKind::SessionMeta {
                    git_sha: "abc".to_owned(),
                    os: "macos".to_owned(),
                    codec: "hevc".to_owned(),
                    source: "reactive".to_owned(),
                    width: 1920,
                    height: 1080,
                    target_fps: 60,
                    path_kind: path_kind.to_owned(),
                    hybrid_pq: true,
                    protocol: "seat-v2".to_owned(),
                    sndbuf_bytes: 0,
                    rcvbuf_bytes: 0,
                    handshake_ms: hs,
                    time_to_first_frame_ms: ttff,
                },
            )
        };
        host.push(
            meta(TraceRole::Host, "direct_lan", 99.0, 99.0).with_tag("host_thermal", "serious"),
        );
        viewer.push(
            meta(TraceRole::Viewer, "tailscale_derp", 42.5, 61.0)
                .with_tag(
                    "network_path_json",
                    r#"{"kind":"tailscale_derp","region":"fra"}"#,
                )
                .with_tag("hover_timeout_ms", "300")
                .with_tag("awdl_state", "down")
                .with_tag("foreground", "true")
                .with_tag("readback_mode", "final_frame_only")
                .with_tag("readback_overhead_us", "850"),
        );
        viewer.push(TraceEvent::new(
            2,
            TraceRole::Viewer,
            TraceEventKind::DeviceWindow {
                thermal_state: "Fair".to_owned(),
                temp_c: 50.0,
                cpu_pct: 10.0,
                wifi_rssi_dbm: -50,
                cellular_rat: String::new(),
                battery_pct: 90,
                rss_mb: 100.0,
                open_fds: 10,
                threads: 8,
            },
        ));
        tag_hover_stimuli(&mut viewer);

        let sc = analyze_traces(&host, &viewer);
        assert_eq!(
            sc.network_path,
            plugged_in_protocol::NetworkPath::TailscaleDerp {
                region: "fra".to_owned()
            }
        );
        assert_eq!(sc.handshake_ms, Some(42.5));
        assert_eq!(sc.time_to_first_frame_ms, Some(61.0));
        assert!((sc.hover_oracle.as_ref().expect("hover").timeout_ms - 300.0).abs() < 1e-9);

        let env = sc.env_state.as_ref().expect("env_state");
        assert_eq!(
            serde_json::to_value(env).expect("json"),
            serde_json::json!({
                "awdl_state": "down",
                "host_thermal": "serious",
                "viewer_thermal": "fair",
                "foreground": true,
                "readback_mode": "final_frame_only",
                "readback_overhead_us": 850
            })
        );

        let json = serde_json::to_value(&sc).expect("scorecard json");
        assert_eq!(
            json["network_path"],
            serde_json::json!({"kind": "tailscale_derp", "region": "fra"})
        );
        assert_eq!(
            serde_json::to_value(plugged_in_protocol::NetworkPath::DirectLan).expect("json"),
            serde_json::json!({"kind": "direct_lan"})
        );
        for (raw, slug) in [
            ("direct_lan", "direct_lan"),
            ("LAN", "direct_lan"),
            ("tailscale_direct", "tailscale_direct"),
            ("tailscale-peer-relay", "tailscale_peer_relay"),
            ("derp:lhr", "tailscale_derp"),
            ("idle", "idle"),
            ("unavailable", "unavailable"),
        ] {
            assert_eq!(parse_network_path_kind(raw).expect(raw).slug(), slug);
        }
        assert!(parse_network_path_kind("bogus").is_none());

        // NetWindow path is the fallback when no SessionMeta path parses.
        let (host_nw, mut viewer_nw) = make_clean_pair(5, 0.0, 0.0, false, None);
        viewer_nw.push(TraceEvent::new(
            3,
            TraceRole::Viewer,
            TraceEventKind::NetWindow {
                path_kind: "tailscale_direct".to_owned(),
                hybrid_pq: true,
                mtu: 1280,
                rtt_p50_ms: 2.0,
                rtt_p99_ms: 4.0,
                congestion_events: 0,
                packet_loss_pct: 0.0,
                abr_target_kbps: 15_000,
                abr_switches: 0,
                idr_count: 0,
                freeze_ms: 0,
                active_mbps: 10.0,
            },
        ));
        let sc_nw = analyze_traces(&host_nw, &viewer_nw);
        assert_eq!(
            sc_nw.network_path,
            plugged_in_protocol::NetworkPath::TailscaleDirect
        );
        assert!(sc_nw.env_state.is_none());
        assert!(sc_nw.handshake_ms.is_none());

        // Pre-W2-01 scorecards (without the new keys) still deserialize.
        let mut old = json.as_object().expect("object").clone();
        for k in [
            "network_path",
            "handshake_ms",
            "time_to_first_frame_ms",
            "hover_oracle",
            "static_visual",
            "motion_cadence",
            "env_state",
        ] {
            assert!(old.remove(k).is_some(), "missing key {k}");
        }
        let legacy: Scorecard =
            serde_json::from_value(serde_json::Value::Object(old)).expect("legacy scorecard");
        assert_eq!(
            legacy.network_path,
            plugged_in_protocol::NetworkPath::Unavailable
        );
        assert!(legacy.hover_oracle.is_none() && legacy.env_state.is_none());

        let report = format_scorecard_report(&sc);
        assert!(
            report.contains(r#"Network Path:          {"kind":"tailscale_derp","region":"fra"}"#),
            "{report}"
        );
        assert!(
            report.contains("Env State:             awdl=down"),
            "{report}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn live_loopback_session_produces_valid_trace_passing_analyze_trace() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
        use std::time::{Duration, Instant};

        use plugged_in_media::{VideoFrame, now_monotonic_us};
        use plugged_in_protocol::{InputEvent, InputKind};
        use plugged_in_session::{
            FramePresentation, HostSourceMode, ScreenShareHandle, ScreenShareHost, SessionCommand,
            SessionConfig, StaticPeerDirectory,
        };

        struct LoopbackHost {
            frames: AtomicU64,
            last_fid: AtomicU32,
            clock_syncs: AtomicU64,
        }
        impl ScreenShareHost for LoopbackHost {
            fn on_video_frame(&self, frame: &VideoFrame, is_warmup: bool) -> FramePresentation {
                if !is_warmup {
                    self.frames.fetch_add(1, Ordering::SeqCst);
                    self.last_fid.store(frame.frame_id, Ordering::SeqCst);
                }
                FramePresentation {
                    presented: true,
                    zero_copy: frame.is_gpu_backed(),
                    used_nv12_renderer: false,
                    gpu_ms: 0.2,
                }
            }
            fn on_clock_sync(&self, _t1: u64, _t2: u64, _t3: u64, _t4: u64) {
                self.clock_syncs.fetch_add(1, Ordering::SeqCst);
            }
        }

        // Reserve an adjacent (ctrl, media) UDP port pair on localhost.
        let base_port = (26_100u16..27_000)
            .find(|&p| {
                let a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p);
                let b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p + 1);
                UdpSocket::bind(a).is_ok() && UdpSocket::bind(b).is_ok()
            })
            .expect("free loopback port pair");
        let listen_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_port);

        let tmp = std::env::temp_dir();
        let pid = std::process::id();
        let trace_path = tmp.join(format!("pi_live_loopback_{pid}.trace.jsonl"));
        let flight_path = tmp.join(format!("pi_live_loopback_{pid}.flight.jsonl"));
        let _ = fs::remove_file(&trace_path);
        let _ = fs::remove_file(&flight_path);

        let sink = Arc::new(LoopbackHost {
            frames: AtomicU64::new(0),
            last_fid: AtomicU32::new(0),
            clock_syncs: AtomicU64::new(0),
        });
        let mut cfg = SessionConfig::new(listen_addr)
            .with_peer_directory(Arc::new(StaticPeerDirectory::default()))
            .with_trace_out(&trace_path);
        cfg.initial_host_target = Some(listen_addr);
        cfg.initial_host_source = HostSourceMode::Synthetic;
        cfg.use_noop_injector = true;

        let handle = ScreenShareHandle::spawn(cfg, Arc::clone(&sink) as Arc<dyn ScreenShareHost>);

        let deadline = Instant::now() + Duration::from_secs(6);
        let mut sent_inputs = false;
        let mut last_presented = 0u32;
        while Instant::now() < deadline {
            let f = sink.frames.load(Ordering::SeqCst);
            let fid = sink.last_fid.load(Ordering::SeqCst);
            if fid > last_presented {
                last_presented = fid;
                handle.frame_presented(fid, now_monotonic_us());
            }
            if f >= 3 && !sent_inputs {
                sent_inputs = true;
                let now = now_monotonic_us();
                handle.send(SessionCommand::ForwardInput(InputEvent::new(
                    10,
                    now,
                    InputKind::KeyDown,
                    0x04,
                    1,
                    0,
                )));
                handle.send(SessionCommand::ForwardInput(InputEvent::new(
                    11,
                    now + 500,
                    InputKind::KeyUp,
                    0x04,
                    0,
                    0,
                )));
                handle.send(SessionCommand::ForwardInput(InputEvent::new(
                    12,
                    now + 1000,
                    InputKind::MouseAbs,
                    0,
                    32_768,
                    32_768,
                )));
            }
            if f >= 12 && sink.clock_syncs.load(Ordering::SeqCst) >= 2 && sent_inputs {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        handle.dump_flight_recorder(&flight_path, "loopback_e2e_test");
        std::thread::sleep(Duration::from_millis(120));
        handle.shutdown();
        drop(handle);
        std::thread::sleep(Duration::from_millis(150));

        let events = load_trace_jsonl(&trace_path).expect("load live trace jsonl");
        let flight_events = load_trace_jsonl(&flight_path).expect("load flight dump jsonl");
        assert!(
            !flight_events.is_empty(),
            "always-on flight recorder dump must contain live events"
        );

        let sc = analyze_traces(&events, &events);
        assert!(
            sc.domain_audit.host_active_frames >= 5,
            "expected host frames, got {}",
            sc.domain_audit.host_active_frames
        );
        assert!(
            sc.domain_audit.viewer_received_frames >= 5,
            "expected viewer frames, got {}",
            sc.domain_audit.viewer_received_frames
        );
        assert_eq!(
            sc.stuck_keys, 0,
            "matched KeyDown/KeyUp must yield 0 stuck keys"
        );
        assert!(
            sc.domain_audit.host_unexplained_p95_ms <= 1.0,
            "host unexplained P95 {:.2} ms > 1.0 ms",
            sc.domain_audit.host_unexplained_p95_ms
        );
        assert!(
            sc.domain_audit.viewer_unexplained_p95_ms <= 1.0,
            "viewer unexplained P95 {:.2} ms > 1.0 ms",
            sc.domain_audit.viewer_unexplained_p95_ms
        );
        assert!(
            sc.passive_input_to_display_ms.is_some(),
            "expected passive_input_to_display_ms from host-echoed last_injected_input_seq"
        );
        assert!(
            sc.zero_copy_pct >= 99.0,
            "macOS VT decode should be zero-copy"
        );

        let _ = fs::remove_file(&trace_path);
        let _ = fs::remove_file(&flight_path);
    }

    fn bulk_meta_event(role: TraceRole) -> TraceEvent {
        TraceEvent::new(
            5,
            role,
            TraceEventKind::SessionMeta {
                git_sha: String::new(),
                os: "macos".to_owned(),
                codec: "hevc".to_owned(),
                source: "synthetic".to_owned(),
                width: 1920,
                height: 1080,
                target_fps: 60,
                path_kind: "direct_lan".to_owned(),
                hybrid_pq: false,
                protocol: "seat-v2".to_owned(),
                sndbuf_bytes: 0,
                rcvbuf_bytes: 0,
                handshake_ms: 10.0,
                time_to_first_frame_ms: 20.0,
            },
        )
    }

    #[test]
    fn bulk_transfer_merges_host_and_viewer_session_meta() {
        const TARGET: u64 = 32 * 1024 * 1024;
        let (mut host, mut viewer) = make_clean_pair(10, 0.0, 10_000.0, false, None);

        // No bulk tags: no bulk score, and the JSON key is omitted entirely.
        host.push(bulk_meta_event(TraceRole::Host));
        viewer.push(bulk_meta_event(TraceRole::Viewer));
        let plain = analyze_traces(&host, &viewer);
        assert_eq!(plain.bulk_transfer, None);
        let json = serde_json::to_value(&plain).expect("json");
        assert!(
            json.get("bulk_transfer").is_none(),
            "non-bulk scorecards stay unchanged"
        );

        host.push(
            bulk_meta_event(TraceRole::Host)
                .with_tag("bulk_paste_mib", "32")
                .with_tag("bulk_yielding", "on")
                .with_tag("bulk_completed", "true")
                .with_counter("bulk_target_bytes", TARGET)
                .with_counter("bulk_bytes_sent", TARGET)
                .with_counter("bulk_duration_ms", 900)
                .with_counter("bulk_yield_events", 7)
                .with_counter("bulk_total_yield_ms", 42)
                .with_counter("bulk_chunks_sent", 512),
        );
        viewer.push(
            bulk_meta_event(TraceRole::Viewer)
                .with_tag("bulk_paste_mib", "32")
                .with_tag("bulk_yielding", "on")
                .with_tag("bulk_completed", "true")
                .with_tag("bulk_digest_ok", "true")
                .with_counter("bulk_target_bytes", TARGET)
                .with_counter("bulk_bytes_completed", TARGET)
                .with_counter("bulk_duration_ms", 0),
        );
        let sc = analyze_traces(&host, &viewer);
        assert_eq!(
            sc.bulk_transfer,
            Some(BulkTransferScore {
                bulk_target_bytes: TARGET,
                bulk_bytes_completed: TARGET,
                // Viewer reported 0 ms: falls back to host duration.
                bulk_duration_ms: 900,
                bulk_yield_events: 7,
                bulk_total_yield_ms: 42,
                bulk_yielding: true,
                bulk_completed: true,
                bulk_digest_ok: true,
            })
        );
        assert!(format_scorecard_report(&sc).contains("Bulk Transfer:         PASS"));
        let round_trip: Scorecard =
            serde_json::from_str(&serde_json::to_string(&sc).expect("ser")).expect("de");
        assert_eq!(round_trip.bulk_transfer, sc.bulk_transfer);

        // Host-only bulk meta (viewer never reported): present but unproven.
        let host_only = extract_bulk_transfer(&host, &[]).expect("host bulk meta");
        assert!(!host_only.bulk_completed);
        assert!(!host_only.bulk_digest_ok);
        assert_eq!(host_only.bulk_bytes_completed, 0);
        assert_eq!(host_only.bulk_target_bytes, TARGET);
    }

    #[test]
    fn scorecard_gate_profiles_accept_passing_metrics_and_flag_regressions() {
        assert_eq!(
            GateProfile::parse("loopback-120"),
            Ok(GateProfile::Loopback120)
        );
        assert_eq!(GateProfile::parse("wan-120"), Ok(GateProfile::Wan120));
        assert_eq!(GateProfile::parse("wan-60"), Ok(GateProfile::Wan60));
        assert!(GateProfile::parse("unknown").is_err());

        let base = Scorecard {
            schema_version: SCHEMA_VERSION,
            clock_fit: ClockFit::default(),
            wire_asymmetry_bound_ms: 0.0,
            to_present_call_ms: LatencyStats {
                p50_ms: 6.8,
                p95_ms: 7.8,
                p99_ms: 8.1,
                mean_ms: 6.9,
                max_ms: 9.0,
                samples: 1200,
            },
            to_vsync_ms: None,
            present_call_to_vsync_ms: None,
            wire_span_ms: None,
            pacing_jitter_ms: LatencyStats {
                p50_ms: 0.15,
                p95_ms: 1.1,
                p99_ms: 1.3,
                mean_ms: 0.2,
                max_ms: 2.0,
                samples: 1199,
            },
            passive_input_to_display_ms: None,
            cursor_plane_ms: None,
            true_drop_rate_pct: 0.0,
            max_freeze_ms: 2.0,
            zero_copy_pct: 100.0,
            idle_mbps: 0.0,
            stuck_keys: 0,
            domain_audit: DomainAudit {
                host_active_frames: 1200,
                viewer_received_frames: 1200,
                viewer_presented_frames: 1200,
                ..DomainAudit::default()
            },
            bottlenecks: BottleneckReport::default(),
            telemetry_gap: false,
            gap_reasons: Vec::new(),
            network_path: NetworkPath::Unavailable,
            handshake_ms: None,
            time_to_first_frame_ms: None,
            hover_oracle: None,
            pixel_hover_required: false,
            static_visual: None,
            motion_cadence: MotionCadenceScore::default(),
            env_state: None,
            bulk_transfer: None,
            bitrate_peaks: None,
            vt_encoder: None,
            active_delivered_fps: Some(119.5),
        };
        assert!(GateProfile::Loopback120.evaluate(&base).is_empty());

        // Idle-only trace (keepalives populate latency & zero_copy, but zero active frames)
        // must fail every hardware gate profile.
        let mut idle_only = base.clone();
        idle_only.domain_audit.host_active_frames = 0;
        idle_only.domain_audit.viewer_received_frames = 0;
        idle_only.domain_audit.viewer_presented_frames = 0;
        idle_only.domain_audit.host_idle_keepalives = 60;
        idle_only.active_delivered_fps = None;
        for profile in [
            GateProfile::Loopback120,
            GateProfile::Wan120,
            GateProfile::Wan60,
        ] {
            let idle_reasons = profile.evaluate(&idle_only);
            assert!(
                idle_reasons.iter().any(|r| r.contains("idle-only")),
                "{profile:?} must reject idle-only trace: {idle_reasons:?}"
            );
        }

        // End-to-end keepalive-only trace through `analyze_traces` must also fail gates.
        let keepalive_host = vec![
            TraceEvent::new(
                1_000_000,
                TraceRole::Host,
                TraceEventKind::FrameHost {
                    capture_seq: 1,
                    frame_id: 1,
                    is_keyframe: false,
                    is_idle_keepalive: true,
                    wire_bytes: 64,
                    wire_with_fec_bytes: 96,
                    slice_count: 1,
                    fec_group: 1,
                    abr_kbps: 750,
                    last_injected_input_seq: 0,
                    source_pts_us: 1_000_000,
                    host_total_us: 1_000,
                },
            ),
            TraceEvent::new(
                2_000_000,
                TraceRole::Host,
                TraceEventKind::FrameHost {
                    capture_seq: 2,
                    frame_id: 2,
                    is_keyframe: false,
                    is_idle_keepalive: true,
                    wire_bytes: 64,
                    wire_with_fec_bytes: 96,
                    slice_count: 1,
                    fec_group: 2,
                    abr_kbps: 750,
                    last_injected_input_seq: 0,
                    source_pts_us: 2_000_000,
                    host_total_us: 1_000,
                },
            ),
        ];
        let keepalive_viewer = vec![
            TraceEvent::new(
                1_005_000,
                TraceRole::Viewer,
                TraceEventKind::ClockSync {
                    seq: 1,
                    t1_tx_us: 1_000_000,
                    t2_rx_us: 1_000_500,
                    t3_tx_us: 1_000_500,
                    t4_rx_us: 1_001_000,
                    usb_side_channel: false,
                },
            ),
            TraceEvent::new(
                1_006_000,
                TraceRole::Viewer,
                TraceEventKind::FrameViewer {
                    frame_id: 1,
                    last_injected_input_seq: 0,
                    zero_copy: true,
                    fec_recovered: false,
                    fec_wasted_bytes: 0,
                    inter_frame_gap_us: 1_000_000,
                    pacing_error_us: 0,
                    viewer_total_us: 2_000,
                    host_capture_ts_us: 1_000_000,
                    viewer_first_slice_us: 1_002_000,
                    viewer_present_call_us: 1_006_000,
                },
            ),
            TraceEvent::new(
                2_006_000,
                TraceRole::Viewer,
                TraceEventKind::FrameViewer {
                    frame_id: 2,
                    last_injected_input_seq: 0,
                    zero_copy: true,
                    fec_recovered: false,
                    fec_wasted_bytes: 0,
                    inter_frame_gap_us: 1_000_000,
                    pacing_error_us: 0,
                    viewer_total_us: 2_000,
                    host_capture_ts_us: 2_000_000,
                    viewer_first_slice_us: 2_002_000,
                    viewer_present_call_us: 2_006_000,
                },
            ),
        ];
        let keepalive_sc = analyze_traces(&keepalive_host, &keepalive_viewer);
        assert_eq!(keepalive_sc.to_present_call_ms.samples, 2);
        assert_eq!(keepalive_sc.active_delivered_fps, None);
        assert!(!GateProfile::Loopback120.evaluate(&keepalive_sc).is_empty());
        assert!(!GateProfile::Wan120.evaluate(&keepalive_sc).is_empty());
        assert!(!GateProfile::Wan60.evaluate(&keepalive_sc).is_empty());

        // Active 120 Hz frames through `analyze_traces` compute `active_delivered_fps ~ 120.0`.
        let mut active_host = Vec::new();
        let mut active_viewer = vec![TraceEvent::new(
            1_005_000,
            TraceRole::Viewer,
            TraceEventKind::ClockSync {
                seq: 1,
                t1_tx_us: 1_000_000,
                t2_rx_us: 1_000_500,
                t3_tx_us: 1_000_500,
                t4_rx_us: 1_001_000,
                usb_side_channel: false,
            },
        )];
        for idx in 1u32..=121 {
            let cap_us = 1_000_000u64 + u64::from(idx - 1) * 8_333;
            active_host.push(TraceEvent::new(
                cap_us + 2_000,
                TraceRole::Host,
                TraceEventKind::FrameHost {
                    capture_seq: u64::from(idx),
                    frame_id: idx,
                    is_keyframe: idx == 1,
                    is_idle_keepalive: false,
                    wire_bytes: 12_000,
                    wire_with_fec_bytes: 14_000,
                    slice_count: 10,
                    fec_group: idx,
                    abr_kbps: 25_000,
                    last_injected_input_seq: 0,
                    source_pts_us: cap_us,
                    host_total_us: 2_000,
                },
            ));
            active_viewer.push(TraceEvent::new(
                cap_us + 5_000,
                TraceRole::Viewer,
                TraceEventKind::FrameViewer {
                    frame_id: idx,
                    last_injected_input_seq: 0,
                    zero_copy: true,
                    fec_recovered: false,
                    fec_wasted_bytes: 0,
                    inter_frame_gap_us: 8_333,
                    pacing_error_us: 200,
                    viewer_total_us: 2_000,
                    host_capture_ts_us: cap_us,
                    viewer_first_slice_us: cap_us + 3_000,
                    viewer_present_call_us: cap_us + 5_000,
                },
            ));
        }
        let active_sc = analyze_traces(&active_host, &active_viewer);
        let fps = active_sc.active_delivered_fps.expect("active fps");
        assert!((fps - 120.0).abs() < 0.2, "expected ~120 fps, got {fps}");
        assert!(
            GateProfile::Loopback120.evaluate(&active_sc).is_empty(),
            "active 120 Hz trace should pass Loopback120: {:?}",
            GateProfile::Loopback120.evaluate(&active_sc)
        );

        // Duplicate FrameViewer records for the same frame_id must not inflate a 60 Hz trace
        // into passing a 120 Hz gate.
        let mut dup60_host = Vec::new();
        let mut dup60_viewer = vec![TraceEvent::new(
            1_005_000,
            TraceRole::Viewer,
            TraceEventKind::ClockSync {
                seq: 1,
                t1_tx_us: 1_000_000,
                t2_rx_us: 1_000_500,
                t3_tx_us: 1_000_500,
                t4_rx_us: 1_001_000,
                usb_side_channel: false,
            },
        )];
        for idx in 1u32..=61 {
            let cap_us = 1_000_000u64 + u64::from(idx - 1) * 16_667;
            dup60_host.push(TraceEvent::new(
                cap_us + 2_000,
                TraceRole::Host,
                TraceEventKind::FrameHost {
                    capture_seq: u64::from(idx),
                    frame_id: idx,
                    is_keyframe: idx == 1,
                    is_idle_keepalive: false,
                    wire_bytes: 12_000,
                    wire_with_fec_bytes: 14_000,
                    slice_count: 10,
                    fec_group: idx,
                    abr_kbps: 25_000,
                    last_injected_input_seq: 0,
                    source_pts_us: cap_us,
                    host_total_us: 2_000,
                },
            ));
            for dup_offset in [0u64, 500] {
                dup60_viewer.push(TraceEvent::new(
                    cap_us + 5_000 + dup_offset,
                    TraceRole::Viewer,
                    TraceEventKind::FrameViewer {
                        frame_id: idx,
                        last_injected_input_seq: 0,
                        zero_copy: true,
                        fec_recovered: false,
                        fec_wasted_bytes: 0,
                        inter_frame_gap_us: 16_667,
                        pacing_error_us: 200,
                        viewer_total_us: 2_000,
                        host_capture_ts_us: cap_us,
                        viewer_first_slice_us: cap_us + 3_000,
                        viewer_present_call_us: cap_us + 5_000 + dup_offset,
                    },
                ));
            }
        }
        let dup60_sc = analyze_traces(&dup60_host, &dup60_viewer);
        let dup_fps = dup60_sc.active_delivered_fps.expect("dup60 fps");
        assert!(
            (dup_fps - 60.0).abs() < 0.2,
            "duplicate FrameViewer records must not inflate 60 Hz fps: got {dup_fps}"
        );
        assert!(
            GateProfile::Loopback120
                .evaluate(&dup60_sc)
                .iter()
                .any(|r| r.contains("active_delivered_fps"))
        );
        assert!(
            GateProfile::Wan120
                .evaluate(&dup60_sc)
                .iter()
                .any(|r| r.contains("active_delivered_fps"))
        );

        let mut wan120 = base.clone();
        wan120.to_present_call_ms.p50_ms = 34.5;
        wan120.to_present_call_ms.p95_ms = 42.3;
        wan120.pacing_jitter_ms.p95_ms = 6.9;
        wan120.true_drop_rate_pct = 3.1;
        wan120.max_freeze_ms = 111.4;
        wan120.active_delivered_fps = Some(105.0);
        assert!(GateProfile::Wan120.evaluate(&wan120).is_empty());
        assert!(!GateProfile::Loopback120.evaluate(&wan120).is_empty());
        assert!(!GateProfile::Wan60.evaluate(&wan120).is_empty());

        // A 60 Hz trace must pass `wan-60` and fail both 120 Hz profiles.
        let mut wan60 = wan120.clone();
        wan60.true_drop_rate_pct = 0.5;
        wan60.active_delivered_fps = Some(59.4);
        assert!(GateProfile::Wan60.evaluate(&wan60).is_empty());
        assert!(
            GateProfile::Wan120
                .evaluate(&wan60)
                .iter()
                .any(|r| r.contains("active_delivered_fps"))
        );
        let mut loopback60 = base;
        loopback60.active_delivered_fps = Some(60.0);
        assert!(
            GateProfile::Loopback120
                .evaluate(&loopback60)
                .iter()
                .any(|r| r.contains("active_delivered_fps"))
        );

        let mut regressed = wan120;
        regressed.max_freeze_ms = 240.0;
        regressed.zero_copy_pct = 90.0;
        let reasons = GateProfile::Wan120.evaluate(&regressed);
        assert!(reasons.iter().any(|r| r.contains("max_freeze")));
        assert!(reasons.iter().any(|r| r.contains("zero_copy_pct")));
    }

    #[test]
    fn cli_rejects_rune_trace_without_perfetto_out() {
        let args: Vec<String> = vec![
            "host.jsonl".to_owned(),
            "viewer.jsonl".to_owned(),
            "--rune-trace".to_owned(),
            "rune.json".to_owned(),
        ];
        let err = run_analyze_cli(&args).unwrap_err();
        assert!(
            err.contains("--perfetto-out"),
            "unexpected error message: {err}"
        );

        let offset_args: Vec<String> = vec![
            "host.jsonl".to_owned(),
            "viewer.jsonl".to_owned(),
            "--perfetto-out".to_owned(),
            "out.json".to_owned(),
            "--rune-offset-us".to_owned(),
            "1000".to_owned(),
        ];
        let err = run_analyze_cli(&offset_args).unwrap_err();
        assert!(
            err.contains("--rune-trace"),
            "unexpected error message: {err}"
        );
    }

    #[test]
    fn cli_writes_perfetto_trace_and_merges_rune() {
        let (host, viewer) = make_clean_pair(3, 0.0, 50_000.0, false, None);
        let dir = std::env::temp_dir().join(format!(
            "plugged_in_perfetto_cli_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let host_path = dir.join("host.trace.jsonl");
        let viewer_path = dir.join("viewer.trace.jsonl");
        let rune_path = dir.join("rune.json");
        let perfetto_path = dir.join("trace.perfetto.json");

        let write_jsonl = |p: &Path, evs: &[TraceEvent]| {
            let mut body = String::new();
            for ev in evs {
                body.push_str(&serde_json::to_string(ev).unwrap());
                body.push('\n');
            }
            fs::write(p, body).unwrap();
        };
        write_jsonl(&host_path, &host);
        write_jsonl(&viewer_path, &viewer);
        fs::write(
            &rune_path,
            serde_json::json!({
                "traceEvents": [
                    {"name":"process_name","ph":"M","pid":1,"tid":1,"args":{"name":"viewer"}},
                    {"name":"thread_name","ph":"M","pid":1,"tid":1,"args":{"name":"UI"}},
                    {"name":"update","cat":"stage","ph":"X","pid":1,"tid":1,"ts":100.0,"dur":250.0}
                ]
            })
            .to_string(),
        )
        .unwrap();

        let args = vec![
            host_path.to_str().unwrap().to_owned(),
            viewer_path.to_str().unwrap().to_owned(),
            "--perfetto-out".to_owned(),
            perfetto_path.to_str().unwrap().to_owned(),
            "--rune-trace".to_owned(),
            rune_path.to_str().unwrap().to_owned(),
            "--rune-offset-us".to_owned(),
            "2500".to_owned(),
            "--allow-gap".to_owned(),
        ];
        let code = run_analyze_cli(&args).expect("analyze-trace CLI succeeded");
        assert_eq!(code, 0);

        let parsed: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&perfetto_path).unwrap())
                .expect("valid perfetto JSON");
        assert_eq!(parsed["otherData"]["rune_merged_events"], 1);
        assert_eq!(parsed["otherData"]["rune_alignment_shift_us"], 2500.0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn perfetto_failure_hint_shown_only_on_failure_without_perfetto_out() {
        let hint = format_perfetto_failure_hint(true, None)
            .expect("hint must be shown when failed and --perfetto-out is unset");
        assert!(hint.contains("--perfetto-out"));
        assert!(hint.contains("--rune-trace"));
        assert!(hint.contains("ui.perfetto.dev"));
        assert!(hint.contains("PerfettoSQL"));

        assert!(format_perfetto_failure_hint(false, None).is_none());
        assert!(format_perfetto_failure_hint(true, Some("trace.perfetto.json")).is_none());
        assert!(format_perfetto_failure_hint(false, Some("trace.perfetto.json")).is_none());
    }
}
