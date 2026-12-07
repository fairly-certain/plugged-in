//! Per-clock-domain trace analyzer, linear clock-skew fitter, bottleneck classifier,
//! telemetry-gap detector, and A/B scorecard differ (`plugged-in-bench analyze-trace`).
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::Path;

use plugged_in_session::telemetry::{SCHEMA_VERSION, TraceEvent, TraceEventKind, TraceRole};
use serde::{Deserialize, Serialize};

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
                + fit.skew_ppm * ((net_fit.t0_host_us as f64 - fit.t0_host_us as f64) / 1_000_000.0);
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
}

/// Load a `schema_version: 1` JSONL trace file from disk.
pub fn load_trace_jsonl(path: &Path) -> Result<Vec<TraceEvent>, String> {
    let file = File::open(path)
        .map_err(|e| format!("failed to open trace '{}': {e}", path.display()))?;
    let reader = BufReader::new(file);
    let mut events = Vec::new();
    for (idx, line_res) in reader.lines().enumerate() {
        let line = line_res
            .map_err(|e| format!("I/O error reading '{}' line {}: {e}", path.display(), idx + 1))?;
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
                *drops_by_stage
                    .entry(stage.as_str().to_owned())
                    .or_insert(0) += 1;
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
            TraceEventKind::InputTrace {
                kind, key_code, ..
            } => {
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
    }
    let mut viewer_frames: Vec<ViewerFrameTiming> = Vec::new();
    let mut frame_present_ts: BTreeMap<u32, u64> = BTreeMap::new();
    let mut viewer_inputs: Vec<(u64, u64)> = Vec::new(); // (seq, viewer_tx_us)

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
                *drops_by_stage
                    .entry(stage.as_str().to_owned())
                    .or_insert(0) += 1;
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

    Scorecard {
        schema_version: SCHEMA_VERSION,
        wire_asymmetry_bound_ms: clock_fit.asymmetry_bound_ms(),
        clock_fit,
        to_present_call_ms: LatencyStats::from_samples(&to_present_call_samples),
        to_vsync_ms,
        present_call_to_vsync_ms,
        wire_span_ms,
        pacing_jitter_ms: LatencyStats::from_samples(&pacing_jitter_samples),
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
    }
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
        jitter_candidates.push(("network.wire_span".to_owned(), (w.p99_ms - w.p50_ms).max(0.0)));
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
        metrics.push(diff_metric(
            "cursor_plane_p99_ms",
            b.p99_ms,
            c.p99_ms,
            true,
        ));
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

    let has_regression = metrics.iter().any(|m| m.status == DiffStatus::Regression)
        || candidate.stuck_keys > 0;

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

/// CLI entrypoint for `plugged-in-bench analyze-trace`.
///
/// Usage:
/// `analyze-trace <host.trace.jsonl> <viewer.trace.jsonl> [--baseline <prev.json>] [--json-out <scorecard.json>] [--allow-gap]`
///
/// Returns `Ok(0)` on pass, `Ok(1)` on regression / telemetry gap / stuck keys, or `Err(msg)` on usage/IO errors.
pub fn run_analyze_cli(args: &[String]) -> Result<i32, String> {
    let mut positional: Vec<&str> = Vec::new();
    let mut baseline_path: Option<&str> = None;
    let mut json_out_path: Option<&str> = None;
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
            "usage: analyze-trace <host.trace.jsonl> <viewer.trace.jsonl> [--baseline <prev.json>] [--json-out <scorecard.json>] [--allow-gap]".to_owned(),
        );
    }

    let scorecard = analyze_trace_files(Path::new(positional[0]), Path::new(positional[1]))?;
    print!("{}", format_scorecard_report(&scorecard));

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

    let mut failed = scorecard.stuck_keys > 0 || (scorecard.telemetry_gap && !allow_gap);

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

    Ok(i32::from(failed))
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
        fs::write(&base_p, serde_json::to_string_pretty(&base_sc).expect("json"))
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
        assert_eq!(sc.stuck_keys, 0, "matched KeyDown/KeyUp must yield 0 stuck keys");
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
        assert!(sc.zero_copy_pct >= 99.0, "macOS VT decode should be zero-copy");

        let _ = fs::remove_file(&trace_path);
        let _ = fs::remove_file(&flight_path);
    }
}
