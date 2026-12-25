//! Chrome Trace Event JSON exporter for Perfetto (`ui.perfetto.dev` and `trace_processor`).
//!
//! Converts paired `plugged-in` host + viewer `schema_version: 1` JSONL telemetry streams into
//! a single normalised timeline (origin at `t0 = 0 us`) with:
//! - Host process (`pid: 1`): non-overlapping lane-packed frame stage spans (`tid: 1`, overflow
//!   `tid: 10+`), drops/events/keyframes (`tid: 2`), lane-packed input & cursor spans (`tid: 3`,
//!   overflow `tid: 100+`).
//! - Viewer process (`pid: 2`): non-overlapping lane-packed frame stage + vsync present spans
//!   (`tid: 1`, overflow `tid: 10+`), drops/freezes/hitches (`tid: 2`), lane-packed input & cursor
//!   spans (`tid: 3`, overflow `tid: 100+`).
//! - Wire flow arrows (`ph: "s"` / `"f"`) linking each `frame_id` from host first-slice TX start
//!   (`quic_slice_tx`) to viewer first-slice RX (`wire_first_to_last_slice`) on each frame's
//!   assigned lane `tid`.
//! - Counter tracks (`ph: "C"`) with clean names (no doubled units in Perfetto's importer).
//! - Optional merge of a `rune-perf-monitor` Chrome Trace JSON (`pid >= 3`) aligned onto the
//!   normalised viewer timeline.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use plugged_in_session::telemetry::{
    TraceEvent, TraceEventKind, TraceRole, host_stages, input_stages, viewer_stages,
};
use serde_json::{Map, Value, json};

use crate::analyze::ClockFit;

const PID_HOST: u64 = 1;
const PID_VIEWER: u64 = 2;
const PID_RUNE_BASE: u64 = 3;

const TID_FRAMES_BASE: u64 = 1;
const TID_EVENTS: u64 = 2;
const TID_INPUT_BASE: u64 = 3;

const TID_FRAMES_OVERFLOW_BASE: u64 = 10;
const TID_INPUT_OVERFLOW_BASE: u64 = 100;

/// Hitch thresholds on viewer frame events (microseconds).
const HITCH_INTER_FRAME_GAP_US: u64 = 50_000;
const HITCH_PACING_ERROR_US: u64 = 35_000;

/// Canonical ordering of host frame pipeline stages.
const HOST_STAGE_ORDER: &[&str] = &[
    host_stages::SOURCE_PTS_TO_DEQUEUE,
    host_stages::DEQUEUE_TO_ENC_IN,
    host_stages::COLOR_CONVERT,
    host_stages::ENCODE,
    host_stages::ENC_OUT_QUEUE,
    host_stages::CHANNEL_QUEUE,
    host_stages::QUIC_SLICE_TX,
];

/// Canonical ordering of viewer frame pipeline stages.
const VIEWER_STAGE_ORDER: &[&str] = &[
    viewer_stages::WIRE_FIRST_TO_LAST_SLICE,
    viewer_stages::REASM_TO_DEC_IN,
    viewer_stages::DECODE,
    viewer_stages::GPU_UPLOAD,
    viewer_stages::TO_PRESENT_CALL,
];

/// Options controlling optional Rune Chrome Trace merging when exporting to Perfetto JSON.
#[derive(Debug, Clone, Default)]
pub struct PerfettoExportOptions {
    /// Optional path to a `rune-perf-monitor` Chrome Trace Event JSON file to merge as `pid >= 3`.
    pub rune_trace_path: Option<PathBuf>,
    /// Optional explicit microsecond offset added to every non-metadata Rune event `ts`.
    pub rune_offset_us: Option<i64>,
}

/// Summary statistics returned when writing or building a Perfetto Chrome Trace JSON export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerfettoExportSummary {
    pub total_events: usize,
    pub host_frame_spans: usize,
    pub viewer_frame_spans: usize,
    pub wire_flow_arrows: usize,
    pub drop_markers: usize,
    pub counter_samples: usize,
    pub rune_merged_events: usize,
    pub clock_calibrated: bool,
}

/// Map host monotonic timestamps (us) into the viewer monotonic clock domain (rounded to integer
/// microseconds so all `plugged-in` spans are exact with zero float-rounding overlaps).
#[derive(Debug, Clone, Copy)]
struct HostClockMapper<'a> {
    clock_fit: &'a ClockFit,
    uncalibrated_shift_us: f64,
}

impl<'a> HostClockMapper<'a> {
    fn new(
        clock_fit: &'a ClockFit,
        host_events: &[TraceEvent],
        viewer_events: &[TraceEvent],
    ) -> Self {
        let uncalibrated_shift_us = if clock_fit.valid {
            0.0
        } else {
            let host_min = host_events
                .iter()
                .filter(|e| e.role == TraceRole::Host)
                .map(|e| e.ts_us)
                .min();
            let viewer_min = viewer_events
                .iter()
                .filter(|e| e.role == TraceRole::Viewer)
                .map(|e| e.ts_us)
                .min();
            match (host_min, viewer_min) {
                (Some(h), Some(v)) => v as f64 - h as f64,
                _ => 0.0,
            }
        };
        Self {
            clock_fit,
            uncalibrated_shift_us,
        }
    }

    #[inline]
    fn host_to_viewer_us(&self, host_ts_us: u64) -> i64 {
        let mapped = if self.clock_fit.valid {
            self.clock_fit.host_to_viewer_us(host_ts_us)
        } else {
            host_ts_us as f64 + self.uncalibrated_shift_us
        };
        if mapped.is_finite() {
            mapped.round() as i64
        } else {
            0
        }
    }

    #[inline]
    fn clock_mode(&self) -> &'static str {
        if !self.clock_fit.valid {
            "uncalibrated_anchored"
        } else if self.clock_fit.usb_calibrated {
            "usb_calibrated"
        } else {
            "network_calibrated"
        }
    }
}

/// Complete span (`ph: "X"`) in absolute integer viewer-domain microseconds prior to `t0` shift.
#[derive(Debug, Clone)]
struct PlannedSlice {
    cat: &'static str,
    name: String,
    start_us: i64,
    dur_us: i64,
    args: Option<Value>,
}

/// All spans belonging to a single frame envelope (including `present_call_to_vsync` on viewer)
/// so they are assigned together to a single non-overlapping lane `tid`.
#[derive(Debug, Clone)]
struct PlannedFrame {
    frame_id: u32,
    envelope_start_us: i64,
    envelope_end_us: i64,
    slices: Vec<PlannedSlice>,
    /// Timestamp for the wire flow endpoint (`s` on host = first slice TX start,
    /// `f` on viewer = first slice RX start).
    flow_ts_us: i64,
}

/// Instant or counter event in absolute integer viewer-domain microseconds prior to `t0` shift.
struct PendingEvent {
    ts_abs_us: i64,
    event: Value,
}

/// Greedy non-overlapping lane allocator returning `(tid, total_lanes_used)` per item.
/// Lane `0` maps to `base_tid`; lane `k >= 1` maps to `overflow_tid_base + (k - 1)`.
fn assign_lanes(
    intervals: &[(i64, i64)],
    base_tid: u64,
    overflow_tid_base: u64,
) -> (Vec<u64>, usize) {
    let mut order: Vec<usize> = (0..intervals.len()).collect();
    order.sort_by_key(|&i| {
        (
            intervals[i].0,
            std::cmp::Reverse(intervals[i].1 - intervals[i].0),
            i,
        )
    });

    let mut lane_ends: Vec<i64> = Vec::new();
    let mut assigned: Vec<u64> = vec![base_tid; intervals.len()];

    for idx in order {
        let (start, end) = intervals[idx];
        let effective_end = end.max(start);
        let chosen_lane = lane_ends
            .iter()
            .position(|&lane_end| lane_end <= start)
            .unwrap_or_else(|| {
                let lane = lane_ends.len();
                lane_ends.push(i64::MIN);
                lane
            });
        lane_ends[chosen_lane] = effective_end;
        assigned[idx] = lane_to_tid(chosen_lane, base_tid, overflow_tid_base);
    }

    (assigned, lane_ends.len())
}

#[inline]
const fn lane_to_tid(lane: usize, base_tid: u64, overflow_tid_base: u64) -> u64 {
    if lane == 0 {
        base_tid
    } else {
        overflow_tid_base + (lane - 1) as u64
    }
}

fn round_us(us: f64) -> f64 {
    if !us.is_finite() {
        return 0.0;
    }
    (us * 1_000.0).round() / 1_000.0
}

fn meta_process_name(pid: u64, name: &str) -> Value {
    json!({
        "name": "process_name",
        "ph": "M",
        "pid": pid,
        "tid": 0,
        "args": { "name": name }
    })
}

fn meta_process_sort_index(pid: u64, sort_index: i64) -> Value {
    json!({
        "name": "process_sort_index",
        "ph": "M",
        "pid": pid,
        "tid": 0,
        "args": { "sort_index": sort_index }
    })
}

fn meta_thread_name(pid: u64, tid: u64, name: &str) -> Value {
    json!({
        "name": "thread_name",
        "ph": "M",
        "pid": pid,
        "tid": tid,
        "args": { "name": name }
    })
}

fn meta_thread_sort_index(pid: u64, tid: u64, sort_index: i64) -> Value {
    json!({
        "name": "thread_sort_index",
        "ph": "M",
        "pid": pid,
        "tid": tid,
        "args": { "sort_index": sort_index }
    })
}

fn push_span_event(out: &mut Vec<PendingEvent>, pid: u64, tid: u64, s: PlannedSlice) {
    if s.dur_us <= 0 {
        return;
    }
    let mut obj = Map::new();
    obj.insert("name".to_owned(), Value::String(s.name));
    obj.insert("cat".to_owned(), Value::String(s.cat.to_owned()));
    obj.insert("ph".to_owned(), Value::String("X".to_owned()));
    obj.insert("pid".to_owned(), json!(pid));
    obj.insert("tid".to_owned(), json!(tid));
    obj.insert("ts".to_owned(), json!(s.start_us));
    obj.insert("dur".to_owned(), json!(s.dur_us));
    if let Some(a) = s.args {
        obj.insert("args".to_owned(), a);
    }
    out.push(PendingEvent {
        ts_abs_us: s.start_us,
        event: Value::Object(obj),
    });
}

fn push_instant(
    out: &mut Vec<PendingEvent>,
    pid: u64,
    tid: u64,
    cat: &str,
    name: &str,
    ts_abs_us: i64,
    args: Option<Value>,
) {
    let mut obj = Map::new();
    obj.insert("name".to_owned(), Value::String(name.to_owned()));
    obj.insert("cat".to_owned(), Value::String(cat.to_owned()));
    obj.insert("ph".to_owned(), Value::String("i".to_owned()));
    obj.insert("s".to_owned(), Value::String("t".to_owned()));
    obj.insert("pid".to_owned(), json!(pid));
    obj.insert("tid".to_owned(), json!(tid));
    obj.insert("ts".to_owned(), json!(ts_abs_us));
    if let Some(a) = args {
        obj.insert("args".to_owned(), a);
    }
    out.push(PendingEvent {
        ts_abs_us,
        event: Value::Object(obj),
    });
}

fn push_counter(
    out: &mut Vec<PendingEvent>,
    pid: u64,
    name: &str,
    ts_abs_us: i64,
    args: Value,
    counter_samples: &mut usize,
) {
    *counter_samples += 1;
    out.push(PendingEvent {
        ts_abs_us,
        event: json!({
            "name": name,
            "ph": "C",
            "pid": pid,
            "tid": 0,
            "ts": ts_abs_us,
            "args": args,
        }),
    });
}

fn ordered_stage_entries<'a>(
    stages_us: &'a BTreeMap<String, u64>,
    preferred_order: &[&str],
) -> Vec<(&'a str, u64)> {
    let mut ordered = Vec::with_capacity(stages_us.len());
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for &key in preferred_order {
        if let Some((k, &v)) = stages_us.get_key_value(key) {
            ordered.push((k.as_str(), v));
            seen.insert(k.as_str());
        }
    }
    for (k, &v) in stages_us {
        if !seen.contains(k.as_str()) {
            ordered.push((k.as_str(), v));
        }
    }
    ordered
}

fn tags_to_args(tags: &BTreeMap<String, String>) -> Value {
    let mut map = Map::new();
    for (k, v) in tags {
        map.insert(k.clone(), Value::String(v.clone()));
    }
    Value::Object(map)
}

#[allow(clippy::too_many_arguments)]
fn emit_net_window_counters(
    out: &mut Vec<PendingEvent>,
    pid: u64,
    ts_abs_us: i64,
    rtt_p50_ms: f64,
    rtt_p99_ms: f64,
    packet_loss_pct: f64,
    abr_target_kbps: u32,
    idr_count: u32,
    freeze_ms: u64,
    active_mbps: f64,
    counter_samples: &mut usize,
) {
    push_counter(
        out,
        pid,
        "ABR Target",
        ts_abs_us,
        json!({ "kbps": abr_target_kbps }),
        counter_samples,
    );
    push_counter(
        out,
        pid,
        "Active Bitrate",
        ts_abs_us,
        json!({ "mbps": active_mbps }),
        counter_samples,
    );
    push_counter(
        out,
        pid,
        "RTT",
        ts_abs_us,
        json!({ "p50_ms": rtt_p50_ms, "p99_ms": rtt_p99_ms }),
        counter_samples,
    );
    push_counter(
        out,
        pid,
        "Freeze",
        ts_abs_us,
        json!({ "ms": freeze_ms }),
        counter_samples,
    );
    push_counter(
        out,
        pid,
        "IDR Count",
        ts_abs_us,
        json!({ "frames": idr_count }),
        counter_samples,
    );
    push_counter(
        out,
        pid,
        "QUIC Packet Loss",
        ts_abs_us,
        json!({ "pct": packet_loss_pct }),
        counter_samples,
    );
}

#[allow(clippy::too_many_arguments)]
fn emit_device_window_counters(
    out: &mut Vec<PendingEvent>,
    pid: u64,
    ts_abs_us: i64,
    cpu_pct: f32,
    wifi_rssi_dbm: i32,
    rss_mb: f32,
    open_fds: u32,
    counter_samples: &mut usize,
) {
    push_counter(
        out,
        pid,
        "CPU",
        ts_abs_us,
        json!({ "pct": cpu_pct }),
        counter_samples,
    );
    push_counter(
        out,
        pid,
        "RSS",
        ts_abs_us,
        json!({ "mb": rss_mb }),
        counter_samples,
    );
    push_counter(
        out,
        pid,
        "Open FDs",
        ts_abs_us,
        json!({ "count": open_fds }),
        counter_samples,
    );
    push_counter(
        out,
        pid,
        "Wi-Fi RSSI",
        ts_abs_us,
        json!({ "dbm": wifi_rssi_dbm }),
        counter_samples,
    );
}

fn emit_session_meta_event(
    out: &mut Vec<PendingEvent>,
    pid: u64,
    tid: u64,
    ts_abs_us: i64,
    ev: &TraceEvent,
) {
    if let TraceEventKind::SessionMeta {
        git_sha,
        os,
        codec,
        source,
        width,
        height,
        target_fps,
        path_kind,
        hybrid_pq,
        protocol,
        handshake_ms,
        time_to_first_frame_ms,
        ..
    } = &ev.event
    {
        let mut args = json!({
            "git_sha": git_sha,
            "os": os,
            "codec": codec,
            "source": source,
            "width": width,
            "height": height,
            "target_fps": target_fps,
            "path_kind": path_kind,
            "hybrid_pq": hybrid_pq,
            "protocol": protocol,
            "handshake_ms": handshake_ms,
            "time_to_first_frame_ms": time_to_first_frame_ms,
        });
        if let (Some(obj), false) = (args.as_object_mut(), ev.tags.is_empty()) {
            for (k, v) in &ev.tags {
                obj.insert(k.clone(), Value::String(v.clone()));
            }
        }
        push_instant(out, pid, tid, "meta", "session_meta", ts_abs_us, Some(args));
    }
}

fn event_ph_priority(ph: &str) -> u8 {
    match ph {
        "M" => 0,
        "X" | "B" => 1,
        "s" => 2,
        "i" | "I" => 3,
        "C" => 4,
        "f" => 5,
        "E" => 6,
        _ => 7,
    }
}

fn meta_name_priority(name: &str) -> u8 {
    match name {
        "process_name" => 0,
        "process_sort_index" => 1,
        "thread_name" => 2,
        "thread_sort_index" => 3,
        _ => 4,
    }
}

fn sort_trace_events(events: &mut [Value]) {
    events.sort_by(|a, b| {
        let a_ph = a.get("ph").and_then(Value::as_str).unwrap_or("");
        let b_ph = b.get("ph").and_then(Value::as_str).unwrap_or("");
        let a_is_meta = a_ph == "M";
        let b_is_meta = b_ph == "M";
        match (a_is_meta, b_is_meta) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            (true, true) => {
                let a_pid = a.get("pid").and_then(Value::as_u64).unwrap_or(0);
                let b_pid = b.get("pid").and_then(Value::as_u64).unwrap_or(0);
                let a_tid = a.get("tid").and_then(Value::as_u64).unwrap_or(0);
                let b_tid = b.get("tid").and_then(Value::as_u64).unwrap_or(0);
                let a_name = a.get("name").and_then(Value::as_str).unwrap_or("");
                let b_name = b.get("name").and_then(Value::as_str).unwrap_or("");
                (a_pid, a_tid, meta_name_priority(a_name), a_name).cmp(&(
                    b_pid,
                    b_tid,
                    meta_name_priority(b_name),
                    b_name,
                ))
            }
            (false, false) => {
                let a_ts = a.get("ts").and_then(Value::as_f64).unwrap_or(0.0);
                let b_ts = b.get("ts").and_then(Value::as_f64).unwrap_or(0.0);
                a_ts.total_cmp(&b_ts).then_with(|| {
                    let a_pid = a.get("pid").and_then(Value::as_u64).unwrap_or(0);
                    let b_pid = b.get("pid").and_then(Value::as_u64).unwrap_or(0);
                    let a_tid = a.get("tid").and_then(Value::as_u64).unwrap_or(0);
                    let b_tid = b.get("tid").and_then(Value::as_u64).unwrap_or(0);
                    let a_dur = a.get("dur").and_then(Value::as_f64).unwrap_or(0.0);
                    let b_dur = b.get("dur").and_then(Value::as_f64).unwrap_or(0.0);
                    let a_name = a.get("name").and_then(Value::as_str).unwrap_or("");
                    let b_name = b.get("name").and_then(Value::as_str).unwrap_or("");
                    // Tie-break same-timestamp X events by descending duration so enclosing
                    // parent spans (`frame_host`/`frame_viewer`) always precede sub-stages.
                    (a_pid, a_tid, event_ph_priority(a_ph))
                        .cmp(&(b_pid, b_tid, event_ph_priority(b_ph)))
                        .then_with(|| b_dur.total_cmp(&a_dur))
                        .then_with(|| a_name.cmp(b_name))
                })
            }
        }
    });
}

fn merge_rune_trace(
    rune_trace: &Value,
    rune_offset_us: Option<i64>,
    viewer_first_frame_norm_us: Option<f64>,
    meta_out: &mut Vec<Value>,
    events_out: &mut Vec<Value>,
) -> Result<(usize, f64, Option<Value>), String> {
    let rune_events = rune_trace
        .get("traceEvents")
        .and_then(Value::as_array)
        .ok_or_else(|| "rune trace JSON must contain a 'traceEvents' array".to_owned())?;

    let mut rune_pids: BTreeSet<u64> = BTreeSet::new();
    let mut rune_has_process_name: BTreeSet<u64> = BTreeSet::new();
    let mut rune_min_ts_us: Option<f64> = None;

    for ev in rune_events {
        let Some(obj) = ev.as_object() else {
            continue;
        };
        let pid = obj.get("pid").and_then(Value::as_u64).unwrap_or(1);
        rune_pids.insert(pid);
        let ph = obj.get("ph").and_then(Value::as_str).unwrap_or("");
        if ph == "M" {
            if obj.get("name").and_then(Value::as_str) == Some("process_name") {
                rune_has_process_name.insert(pid);
            }
        } else if let Some(ts) = obj.get("ts").and_then(Value::as_f64)
            && ts.is_finite()
        {
            rune_min_ts_us = Some(rune_min_ts_us.map_or(ts, |m| m.min(ts)));
        }
    }

    if rune_pids.is_empty() {
        return Ok((0, 0.0, rune_trace.get("metadata").cloned()));
    }

    let mut pid_map: BTreeMap<u64, u64> = BTreeMap::new();
    for (idx, &orig_pid) in rune_pids.iter().enumerate() {
        let new_pid = PID_RUNE_BASE + idx as u64;
        pid_map.insert(orig_pid, new_pid);
        meta_out.push(meta_process_sort_index(new_pid, 2 + idx as i64));
        if !rune_has_process_name.contains(&orig_pid) {
            let label = if idx == 0 {
                "Viewer UI (Rune)".to_owned()
            } else {
                format!("Viewer UI (Rune #{idx})")
            };
            meta_out.push(meta_process_name(new_pid, &label));
        }
    }

    let shift_us = match rune_offset_us {
        Some(offset) => offset as f64,
        None => {
            let anchor = viewer_first_frame_norm_us.unwrap_or(0.0);
            anchor - rune_min_ts_us.unwrap_or(0.0)
        }
    };

    let mut merged_count = 0usize;
    for ev in rune_events {
        let Some(orig_obj) = ev.as_object() else {
            continue;
        };
        let ph = orig_obj.get("ph").and_then(Value::as_str).unwrap_or("");
        if ph.is_empty() {
            continue;
        }
        let mut obj = orig_obj.clone();
        let orig_pid = orig_obj.get("pid").and_then(Value::as_u64).unwrap_or(1);
        let mapped_pid = pid_map.get(&orig_pid).copied().unwrap_or(PID_RUNE_BASE);
        obj.insert("pid".to_owned(), json!(mapped_pid));

        if ph == "M" {
            if obj.get("name").and_then(Value::as_str) == Some("process_name") {
                let raw_name = obj
                    .get("args")
                    .and_then(|a| a.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("Viewer UI");
                let prefixed = if raw_name.starts_with("Rune:") {
                    raw_name.to_owned()
                } else {
                    format!("Rune: {raw_name}")
                };
                obj.insert("args".to_owned(), json!({ "name": prefixed }));
            }
            meta_out.push(Value::Object(obj));
        } else {
            if let Some(ts) = orig_obj.get("ts").and_then(Value::as_f64)
                && ts.is_finite()
            {
                obj.insert("ts".to_owned(), json!(round_us(ts + shift_us)));
            }
            events_out.push(Value::Object(obj));
            merged_count += 1;
        }
    }

    Ok((merged_count, shift_us, rune_trace.get("metadata").cloned()))
}

fn emit_lane_metadata(
    meta_events: &mut Vec<Value>,
    pid: u64,
    base_tid: u64,
    overflow_tid_base: u64,
    base_name: &str,
    lane_count: usize,
    sort_index_base: i64,
) {
    let total = lane_count.max(1);
    for lane in 0..total {
        let tid = lane_to_tid(lane, base_tid, overflow_tid_base);
        let label = if lane == 0 {
            base_name.to_owned()
        } else {
            format!("{base_name} (lane {})", lane + 1)
        };
        meta_events.push(meta_thread_name(pid, tid, &label));
        meta_events.push(meta_thread_sort_index(
            pid,
            tid,
            sort_index_base + lane as i64,
        ));
    }
}

/// Build a Chrome Trace Event JSON document and return both the JSON and summary counts.
pub fn build_perfetto_trace_with_summary(
    host_events: &[TraceEvent],
    viewer_events: &[TraceEvent],
    clock_fit: &ClockFit,
    rune_trace: Option<&Value>,
    rune_offset_us: Option<i64>,
) -> Result<(Value, PerfettoExportSummary), String> {
    let mapper = HostClockMapper::new(clock_fit, host_events, viewer_events);

    let mut pending_events: Vec<PendingEvent> = Vec::new();
    let mut host_frames: Vec<PlannedFrame> = Vec::new();
    let mut viewer_frames: Vec<PlannedFrame> = Vec::new();
    let mut viewer_frame_idx_by_id: BTreeMap<u32, usize> = BTreeMap::new();
    let mut host_input_spans: Vec<PlannedSlice> = Vec::new();
    let mut viewer_input_spans: Vec<PlannedSlice> = Vec::new();
    let mut viewer_first_frame_abs_us: Option<i64> = None;

    let mut host_frame_spans = 0usize;
    let mut viewer_frame_spans = 0usize;
    let mut drop_markers = 0usize;
    let mut counter_samples = 0usize;

    // 1. Host events (`pid: 1`), strictly filtered by `TraceRole::Host`.
    for ev in host_events.iter().filter(|e| e.role == TraceRole::Host) {
        let ev_ts_abs = mapper.host_to_viewer_us(ev.ts_us);

        if ev.tags.contains_key("flight_trigger") {
            push_instant(
                &mut pending_events,
                PID_HOST,
                TID_EVENTS,
                "flight",
                "flight_trigger",
                ev_ts_abs,
                Some(tags_to_args(&ev.tags)),
            );
        }

        match &ev.event {
            TraceEventKind::FrameHost {
                capture_seq,
                frame_id,
                is_keyframe,
                is_idle_keepalive,
                wire_bytes,
                wire_with_fec_bytes,
                slice_count,
                fec_group,
                abr_kbps,
                last_injected_input_seq,
                host_total_us,
                ..
            } => {
                let ordered_stages = ordered_stage_entries(&ev.stages_us, HOST_STAGE_ORDER);
                let stage_sum_us: u64 = ordered_stages
                    .iter()
                    .fold(0u64, |acc, &(_, v)| acc.saturating_add(v));
                let total_us = (*host_total_us).max(stage_sum_us) as i64;
                let start_abs_us = ev_ts_abs - total_us;

                let frame_args = json!({
                    "frame_id": frame_id,
                    "capture_seq": capture_seq,
                    "is_keyframe": is_keyframe,
                    "is_idle_keepalive": is_idle_keepalive,
                    "wire_bytes": wire_bytes,
                    "wire_with_fec_bytes": wire_with_fec_bytes,
                    "slice_count": slice_count,
                    "fec_group": fec_group,
                    "abr_kbps": abr_kbps,
                    "last_injected_input_seq": last_injected_input_seq,
                });

                let mut slices = Vec::with_capacity(ordered_stages.len() + 1);
                if total_us > 0 {
                    slices.push(PlannedSlice {
                        cat: "host.frame",
                        name: "frame_host".to_owned(),
                        start_us: start_abs_us,
                        dur_us: total_us,
                        args: Some(frame_args.clone()),
                    });
                    host_frame_spans += 1;
                }

                // Anchor wire flow start (`ph: "s"`) at first-slice TX start (`quic_slice_tx.start`)
                // so paced multi-slice frames stay causally ordered even on sub-ms loopback.
                let mut flow_ts_us = if total_us > 0 {
                    ev_ts_abs - 1
                } else {
                    ev_ts_abs
                };
                let mut cursor = start_abs_us;
                for (stage_name, dur_u64) in ordered_stages {
                    let dur = dur_u64 as i64;
                    if dur > 0 {
                        if stage_name == host_stages::QUIC_SLICE_TX {
                            flow_ts_us = cursor;
                        }
                        slices.push(PlannedSlice {
                            cat: "host.stage",
                            name: stage_name.to_owned(),
                            start_us: cursor,
                            dur_us: dur,
                            args: Some(frame_args.clone()),
                        });
                        cursor += dur;
                    }
                }
                let envelope_end_us = ev_ts_abs.max(cursor);

                host_frames.push(PlannedFrame {
                    frame_id: *frame_id,
                    envelope_start_us: start_abs_us,
                    envelope_end_us,
                    slices,
                    flow_ts_us,
                });

                if *is_keyframe {
                    push_instant(
                        &mut pending_events,
                        PID_HOST,
                        TID_EVENTS,
                        "keyframe",
                        "keyframe_idr",
                        ev_ts_abs,
                        Some(json!({
                            "frame_id": frame_id,
                            "capture_seq": capture_seq,
                            "wire_bytes": wire_bytes,
                            "slice_count": slice_count,
                            "abr_kbps": abr_kbps,
                        })),
                    );
                }

                let mut wb_args = json!({ "payload": wire_bytes });
                if *wire_with_fec_bytes > 0
                    && let Some(obj) = wb_args.as_object_mut()
                {
                    obj.insert("with_fec".to_owned(), json!(wire_with_fec_bytes));
                }
                push_counter(
                    &mut pending_events,
                    PID_HOST,
                    "Wire Bytes",
                    ev_ts_abs,
                    wb_args,
                    &mut counter_samples,
                );
            }
            TraceEventKind::DropEvent {
                capture_seq,
                frame_id,
                stage,
                detail,
            } => {
                drop_markers += 1;
                push_instant(
                    &mut pending_events,
                    PID_HOST,
                    TID_EVENTS,
                    "drop",
                    stage.as_str(),
                    ev_ts_abs,
                    Some(json!({
                        "stage": stage.as_str(),
                        "capture_seq": capture_seq,
                        "frame_id": frame_id,
                        "detail": detail,
                    })),
                );
            }
            TraceEventKind::SessionMeta { .. } => {
                emit_session_meta_event(&mut pending_events, PID_HOST, TID_EVENTS, ev_ts_abs, ev);
            }
            TraceEventKind::InputTrace {
                seq,
                kind,
                key_code,
                host_rx_us,
                host_inject_us,
                ..
            } => {
                let args = json!({
                    "seq": seq,
                    "kind": kind,
                    "key_code": key_code,
                });
                if *host_rx_us > 0 && *host_inject_us > *host_rx_us {
                    let start = mapper.host_to_viewer_us(*host_rx_us);
                    let end = mapper.host_to_viewer_us(*host_inject_us);
                    let dur = (end - start).max(1);
                    host_input_spans.push(PlannedSlice {
                        cat: "input",
                        name: input_stages::HOST_RX_TO_INJECT.to_owned(),
                        start_us: start,
                        dur_us: dur,
                        args: Some(args),
                    });
                } else if let Some(&dur_u64) = ev.stages_us.get(input_stages::HOST_RX_TO_INJECT)
                    && dur_u64 > 0
                {
                    let dur = dur_u64 as i64;
                    host_input_spans.push(PlannedSlice {
                        cat: "input",
                        name: input_stages::HOST_RX_TO_INJECT.to_owned(),
                        start_us: ev_ts_abs - dur,
                        dur_us: dur,
                        args: Some(args),
                    });
                } else {
                    push_instant(
                        &mut pending_events,
                        PID_HOST,
                        TID_INPUT_BASE,
                        "input",
                        "input_host",
                        ev_ts_abs,
                        Some(args),
                    );
                }
            }
            TraceEventKind::CursorTrace {
                seq, host_poll_us, ..
            } => {
                let ts = if *host_poll_us > 0 {
                    mapper.host_to_viewer_us(*host_poll_us)
                } else {
                    ev_ts_abs
                };
                push_instant(
                    &mut pending_events,
                    PID_HOST,
                    TID_INPUT_BASE,
                    "cursor",
                    "cursor_host_poll",
                    ts,
                    Some(json!({ "seq": seq })),
                );
            }
            TraceEventKind::NetWindow {
                rtt_p50_ms,
                rtt_p99_ms,
                packet_loss_pct,
                abr_target_kbps,
                idr_count,
                freeze_ms,
                active_mbps,
                ..
            } => {
                emit_net_window_counters(
                    &mut pending_events,
                    PID_HOST,
                    ev_ts_abs,
                    *rtt_p50_ms,
                    *rtt_p99_ms,
                    *packet_loss_pct,
                    *abr_target_kbps,
                    *idr_count,
                    *freeze_ms,
                    *active_mbps,
                    &mut counter_samples,
                );
            }
            TraceEventKind::DeviceWindow {
                cpu_pct,
                wifi_rssi_dbm,
                rss_mb,
                open_fds,
                ..
            } => {
                emit_device_window_counters(
                    &mut pending_events,
                    PID_HOST,
                    ev_ts_abs,
                    *cpu_pct,
                    *wifi_rssi_dbm,
                    *rss_mb,
                    *open_fds,
                    &mut counter_samples,
                );
            }
            TraceEventKind::ClockSync { .. }
            | TraceEventKind::FrameViewer { .. }
            | TraceEventKind::FramePresent { .. } => {}
        }
    }

    // 2. Viewer events (`pid: 2`), strictly filtered by `TraceRole::Viewer`.
    // Defer `FramePresent` until after all `FrameViewer` envelopes are collected so each
    // `present_call_to_vsync` span attaches to its frame's lane `tid`.
    let mut deferred_presents: Vec<&TraceEvent> = Vec::new();
    for ev in viewer_events.iter().filter(|e| e.role == TraceRole::Viewer) {
        let ev_ts_abs = ev.ts_us as i64;

        if ev.tags.contains_key("flight_trigger") {
            push_instant(
                &mut pending_events,
                PID_VIEWER,
                TID_EVENTS,
                "flight",
                "flight_trigger",
                ev_ts_abs,
                Some(tags_to_args(&ev.tags)),
            );
        }

        match &ev.event {
            TraceEventKind::FrameViewer {
                frame_id,
                last_injected_input_seq,
                zero_copy,
                fec_recovered,
                fec_wasted_bytes,
                inter_frame_gap_us,
                pacing_error_us,
                viewer_total_us,
                viewer_first_slice_us,
                viewer_present_call_us,
                ..
            } => {
                let ordered_stages = ordered_stage_entries(&ev.stages_us, VIEWER_STAGE_ORDER);
                let stage_sum_us: u64 = ordered_stages
                    .iter()
                    .fold(0u64, |acc, &(_, v)| acc.saturating_add(v));

                let end_abs_us = if *viewer_present_call_us > 0 {
                    *viewer_present_call_us as i64
                } else {
                    ev_ts_abs
                };
                let explicit_span =
                    if *viewer_first_slice_us > 0 && end_abs_us > *viewer_first_slice_us as i64 {
                        (end_abs_us - *viewer_first_slice_us as i64) as u64
                    } else {
                        0
                    };
                let total_us = (*viewer_total_us).max(explicit_span).max(stage_sum_us) as i64;
                let start_abs_us = if *viewer_first_slice_us > 0
                    && end_abs_us > *viewer_first_slice_us as i64
                    && explicit_span >= stage_sum_us
                {
                    *viewer_first_slice_us as i64
                } else {
                    end_abs_us - total_us
                };

                viewer_first_frame_abs_us =
                    Some(viewer_first_frame_abs_us.map_or(start_abs_us, |m| m.min(start_abs_us)));
                let rx_flow_ts_us = if *viewer_first_slice_us > 0 {
                    *viewer_first_slice_us as i64
                } else {
                    start_abs_us
                };

                let frame_args = json!({
                    "frame_id": frame_id,
                    "zero_copy": zero_copy,
                    "fec_recovered": fec_recovered,
                    "fec_wasted_bytes": fec_wasted_bytes,
                    "pacing_error_us": pacing_error_us,
                    "inter_frame_gap_us": inter_frame_gap_us,
                    "last_injected_input_seq": last_injected_input_seq,
                });

                let mut slices = Vec::with_capacity(ordered_stages.len() + 2);
                if total_us > 0 {
                    slices.push(PlannedSlice {
                        cat: "viewer.frame",
                        name: "frame_viewer".to_owned(),
                        start_us: start_abs_us,
                        dur_us: total_us,
                        args: Some(frame_args.clone()),
                    });
                    viewer_frame_spans += 1;
                }

                let mut cursor = start_abs_us;
                for (stage_name, dur_u64) in ordered_stages {
                    let dur = dur_u64 as i64;
                    if dur > 0 {
                        slices.push(PlannedSlice {
                            cat: "viewer.stage",
                            name: stage_name.to_owned(),
                            start_us: cursor,
                            dur_us: dur,
                            args: Some(frame_args.clone()),
                        });
                        cursor += dur;
                    }
                }
                let envelope_end_us = (start_abs_us + total_us).max(cursor);

                let idx = viewer_frames.len();
                viewer_frame_idx_by_id.entry(*frame_id).or_insert(idx);
                viewer_frames.push(PlannedFrame {
                    frame_id: *frame_id,
                    envelope_start_us: start_abs_us,
                    envelope_end_us,
                    slices,
                    flow_ts_us: rx_flow_ts_us,
                });

                if *inter_frame_gap_us > HITCH_INTER_FRAME_GAP_US {
                    push_instant(
                        &mut pending_events,
                        PID_VIEWER,
                        TID_EVENTS,
                        "hitch",
                        "frame_hitch_gap",
                        end_abs_us,
                        Some(json!({
                            "frame_id": frame_id,
                            "inter_frame_gap_us": inter_frame_gap_us,
                            "pacing_error_us": pacing_error_us,
                        })),
                    );
                }
                if pacing_error_us.unsigned_abs() > HITCH_PACING_ERROR_US {
                    push_instant(
                        &mut pending_events,
                        PID_VIEWER,
                        TID_EVENTS,
                        "hitch",
                        "frame_pacing_error",
                        end_abs_us,
                        Some(json!({
                            "frame_id": frame_id,
                            "pacing_error_us": pacing_error_us,
                            "inter_frame_gap_us": inter_frame_gap_us,
                        })),
                    );
                }

                push_counter(
                    &mut pending_events,
                    PID_VIEWER,
                    "Pacing Error",
                    end_abs_us,
                    json!({ "us": pacing_error_us }),
                    &mut counter_samples,
                );
            }
            TraceEventKind::FramePresent { .. } => {
                deferred_presents.push(ev);
            }
            TraceEventKind::DropEvent {
                capture_seq,
                frame_id,
                stage,
                detail,
            } => {
                drop_markers += 1;
                push_instant(
                    &mut pending_events,
                    PID_VIEWER,
                    TID_EVENTS,
                    "drop",
                    stage.as_str(),
                    ev_ts_abs,
                    Some(json!({
                        "stage": stage.as_str(),
                        "capture_seq": capture_seq,
                        "frame_id": frame_id,
                        "detail": detail,
                    })),
                );
            }
            TraceEventKind::SessionMeta { .. } => {
                emit_session_meta_event(&mut pending_events, PID_VIEWER, TID_EVENTS, ev_ts_abs, ev);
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
                let args = json!({
                    "seq": seq,
                    "kind": kind,
                    "key_code": key_code,
                });
                let mut emitted_any = false;
                if *os_event_ts_us > 0 && *ui_rx_us > *os_event_ts_us {
                    viewer_input_spans.push(PlannedSlice {
                        cat: "input",
                        name: input_stages::OS_EVENT_TO_UI.to_owned(),
                        start_us: *os_event_ts_us as i64,
                        dur_us: (*ui_rx_us - *os_event_ts_us) as i64,
                        args: Some(args.clone()),
                    });
                    emitted_any = true;
                } else if let Some(&dur_u64) = ev.stages_us.get(input_stages::OS_EVENT_TO_UI)
                    && dur_u64 > 0
                {
                    let end = if *ui_rx_us > 0 {
                        *ui_rx_us as i64
                    } else {
                        ev_ts_abs
                    };
                    viewer_input_spans.push(PlannedSlice {
                        cat: "input",
                        name: input_stages::OS_EVENT_TO_UI.to_owned(),
                        start_us: end - dur_u64 as i64,
                        dur_us: dur_u64 as i64,
                        args: Some(args.clone()),
                    });
                    emitted_any = true;
                }

                if *ui_rx_us > 0 && *tx_us > *ui_rx_us {
                    viewer_input_spans.push(PlannedSlice {
                        cat: "input",
                        name: input_stages::UI_TO_SESSION_TX.to_owned(),
                        start_us: *ui_rx_us as i64,
                        dur_us: (*tx_us - *ui_rx_us) as i64,
                        args: Some(args.clone()),
                    });
                    emitted_any = true;
                } else if let Some(&dur_u64) = ev.stages_us.get(input_stages::UI_TO_SESSION_TX)
                    && dur_u64 > 0
                {
                    let end = if *tx_us > 0 { *tx_us as i64 } else { ev_ts_abs };
                    viewer_input_spans.push(PlannedSlice {
                        cat: "input",
                        name: input_stages::UI_TO_SESSION_TX.to_owned(),
                        start_us: end - dur_u64 as i64,
                        dur_us: dur_u64 as i64,
                        args: Some(args.clone()),
                    });
                    emitted_any = true;
                }

                if !emitted_any {
                    push_instant(
                        &mut pending_events,
                        PID_VIEWER,
                        TID_INPUT_BASE,
                        "input",
                        "input_viewer",
                        ev_ts_abs,
                        Some(args),
                    );
                }
            }
            TraceEventKind::CursorTrace {
                seq,
                viewer_rx_us,
                viewer_ui_apply_us,
                viewer_vsync_us,
                ..
            } => {
                let args = json!({ "seq": seq });
                let mut emitted_any = false;
                if *viewer_rx_us > 0 && *viewer_ui_apply_us > *viewer_rx_us {
                    viewer_input_spans.push(PlannedSlice {
                        cat: "cursor",
                        name: "cursor_rx_to_apply".to_owned(),
                        start_us: *viewer_rx_us as i64,
                        dur_us: (*viewer_ui_apply_us - *viewer_rx_us) as i64,
                        args: Some(args.clone()),
                    });
                    emitted_any = true;
                }
                if *viewer_ui_apply_us > 0 && *viewer_vsync_us > *viewer_ui_apply_us {
                    viewer_input_spans.push(PlannedSlice {
                        cat: "cursor",
                        name: "cursor_apply_to_vsync".to_owned(),
                        start_us: *viewer_ui_apply_us as i64,
                        dur_us: (*viewer_vsync_us - *viewer_ui_apply_us) as i64,
                        args: Some(args.clone()),
                    });
                    emitted_any = true;
                }
                if !emitted_any {
                    push_instant(
                        &mut pending_events,
                        PID_VIEWER,
                        TID_INPUT_BASE,
                        "cursor",
                        "cursor_viewer",
                        ev_ts_abs,
                        Some(args),
                    );
                }
            }
            TraceEventKind::NetWindow {
                rtt_p50_ms,
                rtt_p99_ms,
                packet_loss_pct,
                abr_target_kbps,
                idr_count,
                freeze_ms,
                active_mbps,
                ..
            } => {
                emit_net_window_counters(
                    &mut pending_events,
                    PID_VIEWER,
                    ev_ts_abs,
                    *rtt_p50_ms,
                    *rtt_p99_ms,
                    *packet_loss_pct,
                    *abr_target_kbps,
                    *idr_count,
                    *freeze_ms,
                    *active_mbps,
                    &mut counter_samples,
                );
            }
            TraceEventKind::DeviceWindow {
                cpu_pct,
                wifi_rssi_dbm,
                rss_mb,
                open_fds,
                ..
            } => {
                emit_device_window_counters(
                    &mut pending_events,
                    PID_VIEWER,
                    ev_ts_abs,
                    *cpu_pct,
                    *wifi_rssi_dbm,
                    *rss_mb,
                    *open_fds,
                    &mut counter_samples,
                );
            }
            TraceEventKind::ClockSync { .. } | TraceEventKind::FrameHost { .. } => {}
        }
    }

    // 2b. Attach `FramePresent` spans onto their matching `FrameViewer` envelopes (same lane!).
    for ev in deferred_presents {
        let TraceEventKind::FramePresent {
            frame_id,
            present_call_us,
            present_ts_us,
            present_call_to_vsync_us,
            vsync_missed,
        } = &ev.event
        else {
            continue;
        };
        let end_abs_us = if *present_ts_us > 0 {
            *present_ts_us as i64
        } else {
            ev.ts_us as i64
        };
        let dur_us = if *present_call_to_vsync_us > 0 {
            *present_call_to_vsync_us as i64
        } else if *present_call_us > 0 && *present_ts_us > *present_call_us {
            (*present_ts_us - *present_call_us) as i64
        } else {
            0
        };
        let start_abs_us = end_abs_us - dur_us;
        let anchor_abs = if dur_us > 0 { start_abs_us } else { end_abs_us };
        viewer_first_frame_abs_us =
            Some(viewer_first_frame_abs_us.map_or(anchor_abs, |m| m.min(anchor_abs)));

        let args = json!({
            "frame_id": frame_id,
            "vsync_missed": vsync_missed,
            "present_call_to_vsync_us": present_call_to_vsync_us,
        });

        if let Some(&frame_idx) = viewer_frame_idx_by_id.get(frame_id)
            && dur_us > 0
        {
            let vf = &mut viewer_frames[frame_idx];
            // Keep `present_call_to_vsync` strictly non-overlapping after `frame_viewer`.
            let clamped_start = start_abs_us.max(vf.envelope_end_us);
            let clamped_end = end_abs_us.max(clamped_start);
            let clamped_dur = clamped_end - clamped_start;
            if clamped_dur > 0 {
                vf.slices.push(PlannedSlice {
                    cat: "viewer.present",
                    name: "present_call_to_vsync".to_owned(),
                    start_us: clamped_start,
                    dur_us: clamped_dur,
                    args: Some(args.clone()),
                });
                vf.envelope_end_us = vf.envelope_end_us.max(clamped_end);
            } else {
                push_instant(
                    &mut pending_events,
                    PID_VIEWER,
                    TID_EVENTS,
                    "viewer.present",
                    "frame_present",
                    end_abs_us,
                    Some(args.clone()),
                );
            }
        } else {
            push_instant(
                &mut pending_events,
                PID_VIEWER,
                TID_FRAMES_BASE,
                "viewer.present",
                "frame_present",
                end_abs_us,
                Some(args.clone()),
            );
        }

        if *vsync_missed {
            push_instant(
                &mut pending_events,
                PID_VIEWER,
                TID_EVENTS,
                "hitch",
                "vsync_missed",
                end_abs_us,
                Some(args),
            );
        }
    }

    // 3. Assign non-overlapping lanes for host/viewer frame pipelines and input/cursor tracks.
    let host_intervals: Vec<(i64, i64)> = host_frames
        .iter()
        .map(|f| (f.envelope_start_us, f.envelope_end_us))
        .collect();
    let (host_tids, host_frame_lanes) =
        assign_lanes(&host_intervals, TID_FRAMES_BASE, TID_FRAMES_OVERFLOW_BASE);

    let viewer_intervals: Vec<(i64, i64)> = viewer_frames
        .iter()
        .map(|f| (f.envelope_start_us, f.envelope_end_us))
        .collect();
    let (viewer_tids, viewer_frame_lanes) =
        assign_lanes(&viewer_intervals, TID_FRAMES_BASE, TID_FRAMES_OVERFLOW_BASE);

    let host_input_intervals: Vec<(i64, i64)> = host_input_spans
        .iter()
        .map(|s| (s.start_us, s.start_us + s.dur_us))
        .collect();
    let (host_input_tids, host_input_lanes) = assign_lanes(
        &host_input_intervals,
        TID_INPUT_BASE,
        TID_INPUT_OVERFLOW_BASE,
    );

    let viewer_input_intervals: Vec<(i64, i64)> = viewer_input_spans
        .iter()
        .map(|s| (s.start_us, s.start_us + s.dur_us))
        .collect();
    let (viewer_input_tids, viewer_input_lanes) = assign_lanes(
        &viewer_input_intervals,
        TID_INPUT_BASE,
        TID_INPUT_OVERFLOW_BASE,
    );

    // Emit frame & input spans onto their assigned non-overlapping tids.
    let mut host_flow_by_frame: BTreeMap<u32, (i64, u64)> = BTreeMap::new();
    for (frame, &tid) in host_frames.into_iter().zip(&host_tids) {
        host_flow_by_frame
            .entry(frame.frame_id)
            .or_insert((frame.flow_ts_us, tid));
        for slice in frame.slices {
            push_span_event(&mut pending_events, PID_HOST, tid, slice);
        }
    }

    let mut viewer_flow_by_frame: BTreeMap<u32, (i64, u64)> = BTreeMap::new();
    for (frame, &tid) in viewer_frames.into_iter().zip(&viewer_tids) {
        viewer_flow_by_frame
            .entry(frame.frame_id)
            .or_insert((frame.flow_ts_us, tid));
        for slice in frame.slices {
            push_span_event(&mut pending_events, PID_VIEWER, tid, slice);
        }
    }

    for (slice, &tid) in host_input_spans.into_iter().zip(&host_input_tids) {
        push_span_event(&mut pending_events, PID_HOST, tid, slice);
    }
    for (slice, &tid) in viewer_input_spans.into_iter().zip(&viewer_input_tids) {
        push_span_event(&mut pending_events, PID_VIEWER, tid, slice);
    }

    // 4. Wire flow arrows (`s` at host first-slice TX start -> `f` at viewer first-slice RX start)
    // bound directly to each frame's assigned lane `tid`.
    let mut wire_flow_arrows = 0usize;
    let mut skipped_inverted_flows = 0usize;
    for (frame_id, &(tx_abs_us, host_tid)) in &host_flow_by_frame {
        let Some(&(rx_abs_us, viewer_tid)) = viewer_flow_by_frame.get(frame_id) else {
            continue;
        };
        if rx_abs_us >= tx_abs_us {
            pending_events.push(PendingEvent {
                ts_abs_us: tx_abs_us,
                event: json!({
                    "name": "frame_wire",
                    "cat": "wire",
                    "ph": "s",
                    "id": frame_id,
                    "pid": PID_HOST,
                    "tid": host_tid,
                    "ts": tx_abs_us,
                }),
            });
            pending_events.push(PendingEvent {
                ts_abs_us: rx_abs_us,
                event: json!({
                    "name": "frame_wire",
                    "cat": "wire",
                    "ph": "f",
                    "bp": "e",
                    "id": frame_id,
                    "pid": PID_VIEWER,
                    "tid": viewer_tid,
                    "ts": rx_abs_us,
                }),
            });
            wire_flow_arrows += 1;
        } else {
            skipped_inverted_flows += 1;
        }
    }

    // 5. Normalise timeline so the earliest event sits cleanly at `t0 = 0 us`.
    let origin_us = pending_events
        .iter()
        .map(|e| e.ts_abs_us)
        .min()
        .unwrap_or(0);

    let mut meta_events = Vec::new();
    meta_events.push(meta_process_name(PID_HOST, "Host (plugged-in)"));
    meta_events.push(meta_process_sort_index(PID_HOST, 0));
    emit_lane_metadata(
        &mut meta_events,
        PID_HOST,
        TID_FRAMES_BASE,
        TID_FRAMES_OVERFLOW_BASE,
        "Host Frame Pipeline",
        host_frame_lanes,
        0,
    );
    meta_events.push(meta_thread_name(
        PID_HOST,
        TID_EVENTS,
        "Host Drops & Events",
    ));
    meta_events.push(meta_thread_sort_index(PID_HOST, TID_EVENTS, 100));
    emit_lane_metadata(
        &mut meta_events,
        PID_HOST,
        TID_INPUT_BASE,
        TID_INPUT_OVERFLOW_BASE,
        "Host Input & Cursor",
        host_input_lanes,
        200,
    );

    meta_events.push(meta_process_name(PID_VIEWER, "Viewer (plugged-in)"));
    meta_events.push(meta_process_sort_index(PID_VIEWER, 1));
    emit_lane_metadata(
        &mut meta_events,
        PID_VIEWER,
        TID_FRAMES_BASE,
        TID_FRAMES_OVERFLOW_BASE,
        "Viewer Frame Pipeline",
        viewer_frame_lanes,
        0,
    );
    meta_events.push(meta_thread_name(
        PID_VIEWER,
        TID_EVENTS,
        "Viewer Drops & Freezes",
    ));
    meta_events.push(meta_thread_sort_index(PID_VIEWER, TID_EVENTS, 100));
    emit_lane_metadata(
        &mut meta_events,
        PID_VIEWER,
        TID_INPUT_BASE,
        TID_INPUT_OVERFLOW_BASE,
        "Viewer Input & Cursor",
        viewer_input_lanes,
        200,
    );

    let mut trace_events: Vec<Value> = Vec::with_capacity(pending_events.len() + meta_events.len());
    for mut pending in pending_events {
        if let Some(obj) = pending.event.as_object_mut() {
            obj.insert("ts".to_owned(), json!(pending.ts_abs_us - origin_us));
        }
        trace_events.push(pending.event);
    }

    // 6. Optional Rune Chrome Trace merge (`pid >= 3`).
    let viewer_first_frame_norm_us = viewer_first_frame_abs_us.map(|t| (t - origin_us) as f64);
    let mut rune_merged_events = 0usize;
    let mut rune_alignment_shift_us: Option<f64> = None;
    let mut rune_metadata: Option<Value> = None;
    if let Some(rune_val) = rune_trace {
        let (merged, shift_us, rmeta) = merge_rune_trace(
            rune_val,
            rune_offset_us,
            viewer_first_frame_norm_us,
            &mut meta_events,
            &mut trace_events,
        )?;
        rune_merged_events = merged;
        rune_alignment_shift_us = Some(round_us(shift_us));
        rune_metadata = rmeta;
    }

    let mut all_events = Vec::with_capacity(meta_events.len() + trace_events.len());
    all_events.extend(meta_events);
    all_events.extend(trace_events);
    sort_trace_events(&mut all_events);

    let total_events = all_events.len();

    let mut other_data = json!({
        "generator": "plugged-in-bench perfetto_export",
        "clock_calibrated": clock_fit.valid,
        "clock_mode": mapper.clock_mode(),
        "clock_offset_us": clock_fit.offset_us,
        "clock_skew_ppm": clock_fit.skew_ppm,
        "clock_asymmetry_bound_us": clock_fit.asymmetry_bound_us,
        "origin_viewer_us": origin_us,
        "host_frame_lanes": host_frame_lanes,
        "viewer_frame_lanes": viewer_frame_lanes,
        "skipped_inverted_flows": skipped_inverted_flows,
        "rune_merged_events": rune_merged_events,
    });
    if let Some(obj) = other_data.as_object_mut() {
        if let Some(shift) = rune_alignment_shift_us {
            obj.insert("rune_alignment_shift_us".to_owned(), json!(shift));
        }
        if let Some(rmeta) = rune_metadata {
            obj.insert("rune_metadata".to_owned(), rmeta);
        }
    }

    let doc = json!({
        "traceEvents": all_events,
        "displayTimeUnit": "ms",
        "otherData": other_data,
    });

    let summary = PerfettoExportSummary {
        total_events,
        host_frame_spans,
        viewer_frame_spans,
        wire_flow_arrows,
        drop_markers,
        counter_samples,
        rune_merged_events,
        clock_calibrated: clock_fit.valid,
    };

    Ok((doc, summary))
}

/// Build a Chrome Trace Event JSON document compatible with `ui.perfetto.dev` and Perfetto
/// `trace_processor`.
#[allow(dead_code)]
pub fn build_perfetto_trace(
    host_events: &[TraceEvent],
    viewer_events: &[TraceEvent],
    clock_fit: &ClockFit,
    rune_trace: Option<&Value>,
    rune_offset_us: Option<i64>,
) -> Result<Value, String> {
    build_perfetto_trace_with_summary(
        host_events,
        viewer_events,
        clock_fit,
        rune_trace,
        rune_offset_us,
    )
    .map(|(doc, _)| doc)
}

/// Build and write a Perfetto Chrome Trace Event JSON file to disk.
pub fn write_perfetto_trace(
    out_path: &Path,
    host_events: &[TraceEvent],
    viewer_events: &[TraceEvent],
    clock_fit: &ClockFit,
    options: &PerfettoExportOptions,
) -> Result<PerfettoExportSummary, String> {
    let rune_trace: Option<Value> = match &options.rune_trace_path {
        Some(path) => {
            let raw = fs::read_to_string(path)
                .map_err(|e| format!("failed to read rune trace '{}': {e}", path.display()))?;
            let parsed: Value = serde_json::from_str(&raw)
                .map_err(|e| format!("failed to parse rune trace '{}': {e}", path.display()))?;
            Some(parsed)
        }
        None => None,
    };

    let (doc, summary) = build_perfetto_trace_with_summary(
        host_events,
        viewer_events,
        clock_fit,
        rune_trace.as_ref(),
        options.rune_offset_us,
    )?;

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "failed to create perfetto output dir '{}': {e}",
                parent.display()
            )
        })?;
    }

    let json = serde_json::to_string(&doc)
        .map_err(|e| format!("failed to serialize perfetto trace: {e}"))?;
    fs::write(out_path, json).map_err(|e| {
        format!(
            "failed to write perfetto trace '{}': {e}",
            out_path.display()
        )
    })?;

    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze::fit_clock_skew;
    use plugged_in_session::telemetry::DropStage;

    fn assert_strict_nesting_per_track(events: &[Value]) {
        let mut by_track: BTreeMap<(u64, u64), Vec<&Value>> = BTreeMap::new();
        for ev in events {
            if ev["ph"] == "X" {
                let pid = ev["pid"].as_u64().unwrap();
                let tid = ev["tid"].as_u64().unwrap();
                by_track.entry((pid, tid)).or_default().push(ev);
            }
        }
        for ((pid, tid), track_evs) in by_track {
            let mut stack: Vec<(f64, &str)> = Vec::new();
            for ev in track_evs {
                let ts = ev["ts"].as_f64().unwrap();
                let dur = ev["dur"].as_f64().unwrap();
                let end = ts + dur;
                let name = ev["name"].as_str().unwrap();
                while let Some(&(top_end, _)) = stack.last() {
                    if top_end <= ts + 1e-6 {
                        stack.pop();
                    } else {
                        break;
                    }
                }
                if let Some(&(top_end, top_name)) = stack.last() {
                    assert!(
                        end <= top_end + 1e-6,
                        "overlapping spill on pid={pid} tid={tid}: '{name}' [{ts}..{end}] spills past '{top_name}' ending at {top_end}"
                    );
                }
                stack.push((end, name));
            }
        }
    }

    fn sample_paired_events() -> (Vec<TraceEvent>, Vec<TraceEvent>, ClockFit) {
        let base_offset_us = 1_000_000.0;
        let host_to_viewer = |h: u64| (h as f64 + base_offset_us) as u64;

        let mut host = Vec::new();
        let mut viewer = Vec::new();

        for s in 0..4u64 {
            let t2 = 100_000 + s * 50_000;
            let t3 = t2 + 20;
            let t1 = host_to_viewer(t2) - 500;
            let t4 = host_to_viewer(t3) + 500;
            viewer.push(TraceEvent::new(
                t4,
                TraceRole::Viewer,
                TraceEventKind::ClockSync {
                    seq: s + 1,
                    t1_tx_us: t1,
                    t2_rx_us: t2,
                    t3_tx_us: t3,
                    t4_rx_us: t4,
                    usb_side_channel: true,
                },
            ));
        }

        host.push(TraceEvent::new(
            100_000,
            TraceRole::Host,
            TraceEventKind::SessionMeta {
                git_sha: "abc123".to_owned(),
                os: "macos".to_owned(),
                codec: "hevc".to_owned(),
                source: "sck".to_owned(),
                width: 1920,
                height: 1080,
                target_fps: 60,
                path_kind: "DirectLan".to_owned(),
                hybrid_pq: true,
                protocol: "quic".to_owned(),
                sndbuf_bytes: 1_048_576,
                rcvbuf_bytes: 1_048_576,
                handshake_ms: 4.5,
                time_to_first_frame_ms: 18.0,
            },
        ));

        let f1_cap_host = 120_000u64;
        let f1_total_host = 4_000u64;
        host.push(
            TraceEvent::new(
                f1_cap_host + f1_total_host,
                TraceRole::Host,
                TraceEventKind::FrameHost {
                    capture_seq: 1,
                    frame_id: 1,
                    is_keyframe: true,
                    is_idle_keepalive: false,
                    wire_bytes: 24_000,
                    wire_with_fec_bytes: 26_400,
                    slice_count: 20,
                    fec_group: 1,
                    abr_kbps: 15_000,
                    last_injected_input_seq: 1,
                    source_pts_us: f1_cap_host,
                    host_total_us: f1_total_host,
                },
            )
            .with_stage(host_stages::SOURCE_PTS_TO_DEQUEUE, 500)
            .with_stage(host_stages::DEQUEUE_TO_ENC_IN, 300)
            .with_stage(host_stages::COLOR_CONVERT, 200)
            .with_stage(host_stages::ENCODE, 2_000)
            .with_stage(host_stages::ENC_OUT_QUEUE, 200)
            .with_stage(host_stages::CHANNEL_QUEUE, 300)
            .with_stage(host_stages::QUIC_SLICE_TX, 500)
            .with_stage("custom_host_stage", 0),
        );

        host.push(
            TraceEvent::new(
                130_000,
                TraceRole::Host,
                TraceEventKind::DropEvent {
                    capture_seq: 2,
                    frame_id: Some(2),
                    stage: DropStage::HostEncQueueShed,
                    detail: "queue full".to_owned(),
                },
            )
            .with_tag("flight_trigger", "manual"),
        );
        host.push(TraceEvent::new(
            121_000,
            TraceRole::Host,
            TraceEventKind::InputTrace {
                seq: 1,
                kind: "KeyDown".to_owned(),
                key_code: 4,
                os_event_ts_us: 0,
                ui_rx_us: 0,
                tx_us: 0,
                host_rx_us: 120_500,
                host_inject_us: 120_900,
            },
        ));
        host.push(TraceEvent::new(
            122_000,
            TraceRole::Host,
            TraceEventKind::CursorTrace {
                seq: 7,
                host_poll_us: 122_000,
                viewer_rx_us: 0,
                viewer_ui_apply_us: 0,
                viewer_vsync_us: 0,
            },
        ));
        host.push(TraceEvent::new(
            125_000,
            TraceRole::Host,
            TraceEventKind::NetWindow {
                path_kind: "DirectLan".to_owned(),
                hybrid_pq: true,
                mtu: 1200,
                rtt_p50_ms: 1.2,
                rtt_p99_ms: 3.4,
                congestion_events: 0,
                packet_loss_pct: 0.25,
                abr_target_kbps: 15_000,
                abr_switches: 0,
                idr_count: 1,
                freeze_ms: 0,
                active_mbps: 12.5,
            },
        ));
        host.push(TraceEvent::new(
            125_000,
            TraceRole::Host,
            TraceEventKind::DeviceWindow {
                thermal_state: "nominal".to_owned(),
                temp_c: 42.0,
                cpu_pct: 18.5,
                wifi_rssi_dbm: -52,
                cellular_rat: "none".to_owned(),
                battery_pct: 90,
                rss_mb: 140.0,
                open_fds: 64,
                threads: 12,
            },
        ));

        let f1_rx_viewer = host_to_viewer(f1_cap_host + f1_total_host) + 800;
        let f1_present_call_viewer = f1_rx_viewer + 3_200;
        viewer.push(
            TraceEvent::new(
                f1_present_call_viewer,
                TraceRole::Viewer,
                TraceEventKind::FrameViewer {
                    frame_id: 1,
                    last_injected_input_seq: 1,
                    zero_copy: true,
                    fec_recovered: false,
                    fec_wasted_bytes: 2_400,
                    inter_frame_gap_us: 60_000,
                    pacing_error_us: -40_000,
                    viewer_total_us: 3_200,
                    host_capture_ts_us: f1_cap_host,
                    viewer_first_slice_us: f1_rx_viewer,
                    viewer_present_call_us: f1_present_call_viewer,
                },
            )
            .with_stage(viewer_stages::WIRE_FIRST_TO_LAST_SLICE, 400)
            .with_stage(viewer_stages::REASM_TO_DEC_IN, 200)
            .with_stage(viewer_stages::DECODE, 1_800)
            .with_stage(viewer_stages::GPU_UPLOAD, 300)
            .with_stage(viewer_stages::TO_PRESENT_CALL, 500),
        );
        viewer.push(TraceEvent::new(
            f1_present_call_viewer + 2_000,
            TraceRole::Viewer,
            TraceEventKind::FramePresent {
                frame_id: 1,
                present_call_us: f1_present_call_viewer,
                present_ts_us: f1_present_call_viewer + 2_000,
                present_call_to_vsync_us: 2_000,
                vsync_missed: true,
            },
        ));
        viewer.push(TraceEvent::new(
            f1_rx_viewer + 5_000,
            TraceRole::Viewer,
            TraceEventKind::DropEvent {
                capture_seq: 3,
                frame_id: Some(3),
                stage: DropStage::WireReasmIncomplete,
                detail: "missing slice".to_owned(),
            },
        ));
        viewer.push(TraceEvent::new(
            f1_rx_viewer - 1_500,
            TraceRole::Viewer,
            TraceEventKind::InputTrace {
                seq: 1,
                kind: "KeyDown".to_owned(),
                key_code: 4,
                os_event_ts_us: f1_rx_viewer - 2_000,
                ui_rx_us: f1_rx_viewer - 1_800,
                tx_us: f1_rx_viewer - 1_500,
                host_rx_us: 0,
                host_inject_us: 0,
            },
        ));
        viewer.push(TraceEvent::new(
            f1_rx_viewer + 100,
            TraceRole::Viewer,
            TraceEventKind::CursorTrace {
                seq: 7,
                host_poll_us: 0,
                viewer_rx_us: f1_rx_viewer,
                viewer_ui_apply_us: f1_rx_viewer + 200,
                viewer_vsync_us: f1_rx_viewer + 1_000,
            },
        ));

        let fit = fit_clock_skew(&viewer);
        assert!(fit.valid);
        (host, viewer, fit)
    }

    #[test]
    fn builds_paired_trace_with_spans_flows_drops_and_counters() {
        let (host, viewer, fit) = sample_paired_events();
        let (doc, summary) = build_perfetto_trace_with_summary(&host, &viewer, &fit, None, None)
            .expect("build trace");

        assert!(summary.clock_calibrated);
        assert_eq!(summary.host_frame_spans, 1);
        assert_eq!(summary.viewer_frame_spans, 1);
        assert_eq!(summary.wire_flow_arrows, 1);
        assert_eq!(summary.drop_markers, 2);
        assert!(summary.counter_samples >= 12);

        let events = doc["traceEvents"].as_array().expect("traceEvents array");
        assert_eq!(events.len(), summary.total_events);
        assert_strict_nesting_per_track(events);

        let first_non_meta = events.iter().position(|e| e["ph"] != "M").unwrap();
        assert!(first_non_meta >= 16);
        assert!(events[first_non_meta..].iter().all(|e| e["ph"] != "M"));

        let min_ts = events[first_non_meta..]
            .iter()
            .filter_map(|e| e["ts"].as_f64())
            .fold(f64::INFINITY, f64::min);
        assert_eq!(min_ts, 0.0);

        for pair in events[first_non_meta..].windows(2) {
            let a = pair[0]["ts"].as_f64().unwrap();
            let b = pair[1]["ts"].as_f64().unwrap();
            assert!(a <= b, "timestamps not sorted: {a} > {b}");
        }

        let has_meta = |pid: u64, tid: u64, meta_name: &str, val: &str| {
            events.iter().any(|e| {
                e["ph"] == "M"
                    && e["pid"] == pid
                    && e["tid"] == tid
                    && e["name"] == meta_name
                    && e["args"]["name"] == val
            })
        };
        assert!(has_meta(1, 0, "process_name", "Host (plugged-in)"));
        assert!(has_meta(1, 1, "thread_name", "Host Frame Pipeline"));
        assert!(has_meta(1, 2, "thread_name", "Host Drops & Events"));
        assert!(has_meta(1, 3, "thread_name", "Host Input & Cursor"));
        assert!(has_meta(2, 0, "process_name", "Viewer (plugged-in)"));
        assert!(has_meta(2, 1, "thread_name", "Viewer Frame Pipeline"));
        assert!(has_meta(2, 2, "thread_name", "Viewer Drops & Freezes"));
        assert!(has_meta(2, 3, "thread_name", "Viewer Input & Cursor"));

        assert!(events.iter().any(|e| {
            e["pid"] == 1
                && e["tid"] == 1
                && e["ph"] == "X"
                && e["name"] == "encode"
                && e["dur"] == 2000
        }));
        assert!(events.iter().any(|e| {
            e["pid"] == 2
                && e["tid"] == 1
                && e["ph"] == "X"
                && e["name"] == "decode"
                && e["dur"] == 1800
        }));
        assert!(events.iter().any(|e| {
            e["pid"] == 2
                && e["tid"] == 1
                && e["ph"] == "X"
                && e["name"] == "present_call_to_vsync"
                && e["dur"] == 2000
        }));

        let flow_s = events
            .iter()
            .find(|e| e["ph"] == "s" && e["cat"] == "wire" && e["id"] == 1)
            .expect("wire flow s");
        let flow_f = events
            .iter()
            .find(|e| e["ph"] == "f" && e["cat"] == "wire" && e["id"] == 1)
            .expect("wire flow f");
        assert_eq!(flow_s["pid"], 1);
        assert_eq!(flow_s["tid"], 1);
        assert_eq!(flow_f["pid"], 2);
        assert_eq!(flow_f["tid"], 1);
        assert_eq!(flow_f["bp"], "e");
        assert!(flow_f["ts"].as_f64().unwrap() >= flow_s["ts"].as_f64().unwrap());

        // Host flow `s` starts at `quic_slice_tx.start`.
        let host_tx_slice = events
            .iter()
            .find(|e| e["pid"] == 1 && e["name"] == "quic_slice_tx")
            .unwrap();
        assert_eq!(flow_s["ts"], host_tx_slice["ts"]);

        // Clean counter track names (no redundant parenthetical units).
        for (name, key) in [
            ("ABR Target", "kbps"),
            ("Active Bitrate", "mbps"),
            ("RTT", "p50_ms"),
            ("RTT", "p99_ms"),
            ("Freeze", "ms"),
            ("IDR Count", "frames"),
            ("QUIC Packet Loss", "pct"),
            ("CPU", "pct"),
            ("RSS", "mb"),
            ("Open FDs", "count"),
            ("Wi-Fi RSSI", "dbm"),
            ("Wire Bytes", "payload"),
            ("Wire Bytes", "with_fec"),
            ("Pacing Error", "us"),
        ] {
            assert!(
                events
                    .iter()
                    .any(|e| e["ph"] == "C" && e["name"] == name && e["args"].get(key).is_some()),
                "missing counter track '{name}' arg '{key}'"
            );
        }
    }

    #[test]
    fn pipelined_overlapping_frames_use_non_overlapping_lanes_and_bind_flows() {
        let mut host = Vec::new();
        let mut viewer = Vec::new();

        // Host frames 1 & 2 overlap in time (frame 1 ends at 20_000, frame 2 starts at 12_000).
        // Also frame 1 has source_pts_to_dequeue == 0 so `encode` starts at the exact same ts as
        // `frame_host` (verifies descending-duration tie-breaking).
        host.push(
            TraceEvent::new(
                20_000,
                TraceRole::Host,
                TraceEventKind::FrameHost {
                    capture_seq: 1,
                    frame_id: 1,
                    is_keyframe: true,
                    is_idle_keepalive: false,
                    wire_bytes: 20_000,
                    wire_with_fec_bytes: 22_000,
                    slice_count: 25,
                    fec_group: 1,
                    abr_kbps: 15_000,
                    last_injected_input_seq: 1,
                    source_pts_us: 10_000,
                    host_total_us: 10_000,
                },
            )
            .with_stage(host_stages::ENCODE, 8_500)
            .with_stage(host_stages::QUIC_SLICE_TX, 1_500),
        );
        host.push(
            TraceEvent::new(
                22_000,
                TraceRole::Host,
                TraceEventKind::FrameHost {
                    capture_seq: 2,
                    frame_id: 2,
                    is_keyframe: false,
                    is_idle_keepalive: false,
                    wire_bytes: 4_000,
                    wire_with_fec_bytes: 4_400,
                    slice_count: 4,
                    fec_group: 2,
                    abr_kbps: 15_000,
                    last_injected_input_seq: 1,
                    source_pts_us: 12_000,
                    host_total_us: 10_000,
                },
            )
            .with_stage(host_stages::ENCODE, 9_500)
            .with_stage(host_stages::QUIC_SLICE_TX, 500),
        );

        // Viewer frame 1 arrives at 18_800 (BEFORE host frame 1's TX end at 20_000, but AFTER
        // host first-slice TX start at 18_500 — mimicking low-RTT loopback pacing!).
        // Viewer frame 1 cold-decodes slowly (ending at 60_000), overlapping viewer frame 2
        // (22_200..26_000) and viewer frame 3 (27_000..30_000 which reuses lane 2!).
        viewer.push(
            TraceEvent::new(
                55_000,
                TraceRole::Viewer,
                TraceEventKind::FrameViewer {
                    frame_id: 1,
                    last_injected_input_seq: 1,
                    zero_copy: true,
                    fec_recovered: false,
                    fec_wasted_bytes: 0,
                    inter_frame_gap_us: 0,
                    pacing_error_us: 0,
                    viewer_total_us: 36_200,
                    host_capture_ts_us: 10_000,
                    viewer_first_slice_us: 18_800,
                    viewer_present_call_us: 55_000,
                },
            )
            .with_stage(viewer_stages::WIRE_FIRST_TO_LAST_SLICE, 1_200)
            .with_stage(viewer_stages::DECODE, 35_000),
        );
        viewer.push(TraceEvent::new(
            60_000,
            TraceRole::Viewer,
            TraceEventKind::FramePresent {
                frame_id: 1,
                present_call_us: 55_000,
                present_ts_us: 60_000,
                present_call_to_vsync_us: 5_000,
                vsync_missed: false,
            },
        ));
        viewer.push(
            TraceEvent::new(
                26_000,
                TraceRole::Viewer,
                TraceEventKind::FrameViewer {
                    frame_id: 2,
                    last_injected_input_seq: 1,
                    zero_copy: true,
                    fec_recovered: false,
                    fec_wasted_bytes: 0,
                    inter_frame_gap_us: 0,
                    pacing_error_us: 0,
                    viewer_total_us: 3_800,
                    host_capture_ts_us: 12_000,
                    viewer_first_slice_us: 22_200,
                    viewer_present_call_us: 26_000,
                },
            )
            .with_stage(viewer_stages::WIRE_FIRST_TO_LAST_SLICE, 300)
            .with_stage(viewer_stages::DECODE, 3_500),
        );

        let fit = ClockFit {
            valid: true,
            t0_host_us: 0,
            offset_us: 0.0,
            skew_ppm: 0.0,
            ..ClockFit::default()
        };

        let (doc, summary) = build_perfetto_trace_with_summary(&host, &viewer, &fit, None, None)
            .expect("build pipelined trace");
        assert_eq!(summary.wire_flow_arrows, 2, "both paced flows must be kept");
        assert_eq!(doc["otherData"]["skipped_inverted_flows"], 0);
        assert_eq!(doc["otherData"]["host_frame_lanes"], 2);
        assert_eq!(doc["otherData"]["viewer_frame_lanes"], 2);

        let events = doc["traceEvents"].as_array().unwrap();
        assert_strict_nesting_per_track(events);

        // Overflow lane thread names emitted.
        assert!(events.iter().any(|e| {
            e["ph"] == "M"
                && e["pid"] == 1
                && e["tid"] == 10
                && e["args"]["name"] == "Host Frame Pipeline (lane 2)"
        }));
        assert!(events.iter().any(|e| {
            e["ph"] == "M"
                && e["pid"] == 2
                && e["tid"] == 10
                && e["args"]["name"] == "Viewer Frame Pipeline (lane 2)"
        }));

        // Frame 2 flow binds directly to its overflow lane tid=10 on both host and viewer.
        let f2_s = events
            .iter()
            .find(|e| e["ph"] == "s" && e["id"] == 2)
            .unwrap();
        let f2_f = events
            .iter()
            .find(|e| e["ph"] == "f" && e["id"] == 2)
            .unwrap();
        assert_eq!(f2_s["tid"], 10);
        assert_eq!(f2_f["tid"], 10);
    }

    fn sample_rune_trace() -> Value {
        json!({
            "traceEvents": [
                {"name":"process_name","ph":"M","pid":1,"tid":1,"args":{"name":"plugged-in-viewer"}},
                {"name":"thread_name","ph":"M","pid":1,"tid":1,"args":{"name":"UI"}},
                {"name":"thread_sort_index","ph":"M","pid":1,"tid":1,"args":{"sort_index":0}},
                {"name":"thread_name","ph":"M","pid":1,"tid":2,"args":{"name":"GPU"}},
                {"name":"thread_sort_index","ph":"M","pid":1,"tid":2,"args":{"sort_index":1}},
                {"name":"thread_name","ph":"M","pid":1,"tid":3,"args":{"name":"EffectWarm"}},
                {"name":"thread_sort_index","ph":"M","pid":1,"tid":3,"args":{"sort_index":2}},
                {"name":"thread_name","ph":"M","pid":1,"tid":4,"args":{"name":"PresentWorker"}},
                {"name":"thread_sort_index","ph":"M","pid":1,"tid":4,"args":{"sort_index":3}},
                {"name":"update","cat":"stage","ph":"X","pid":1,"tid":1,"ts":1000.5,"dur":450.2,"args":{"seq":7}},
                {"name":"gpu_frame","cat":"gpu","ph":"X","pid":1,"tid":2,"ts":1500.0,"dur":900.0,"args":{"seq":7,"gpu_us":900}},
                {"name":"present_worker_submit","cat":"gpu.present","ph":"X","pid":1,"tid":4,"ts":2500.0,"dur":300.0,"args":{"seq":7}},
                {"name":"frame_encoded","cat":"frame","ph":"i","s":"t","pid":1,"tid":1,"ts":1450.7,"args":{"seq":7,"outcome":"drawn"}}
            ],
            "displayTimeUnit": "ms",
            "metadata": {
                "droppedEvents": 0,
                "unmatchedGpuTimes": 0,
                "capacity": 4096,
                "gpu": {
                    "adapterName": "Apple M3",
                    "vendorId": 4203,
                    "deviceId": 0,
                    "backend": "Metal",
                    "driver": "",
                    "driverInfo": "",
                    "surfaceFormat": "Bgra8UnormSrgb",
                    "presentMode": "Fifo",
                    "frameLatency": 2,
                    "forcesWholeFrames": false
                }
            }
        })
    }

    #[test]
    fn merges_rune_trace_with_pid_remap_and_default_alignment() {
        let (host, viewer, fit) = sample_paired_events();
        let rune = sample_rune_trace();

        let (doc, summary) =
            build_perfetto_trace_with_summary(&host, &viewer, &fit, Some(&rune), None)
                .expect("merge rune trace");
        assert_eq!(summary.rune_merged_events, 4);

        let events = doc["traceEvents"].as_array().unwrap();
        assert_strict_nesting_per_track(events);

        assert!(events.iter().any(|e| {
            e["ph"] == "M"
                && e["pid"] == 3
                && e["name"] == "process_name"
                && e["args"]["name"] == "Rune: plugged-in-viewer"
        }));
        for (tid, tname) in [
            (1, "UI"),
            (2, "GPU"),
            (3, "EffectWarm"),
            (4, "PresentWorker"),
        ] {
            assert!(
                events.iter().any(|e| {
                    e["ph"] == "M"
                        && e["pid"] == 3
                        && e["tid"] == tid
                        && e["name"] == "thread_name"
                        && e["args"]["name"] == tname
                }),
                "missing Rune thread {tname} on pid 3"
            );
        }

        let viewer_frame_ts = events
            .iter()
            .find(|e| e["pid"] == 2 && e["name"] == "frame_viewer")
            .unwrap()["ts"]
            .as_f64()
            .unwrap();
        let rune_update_ts = events
            .iter()
            .find(|e| e["pid"] == 3 && e["name"] == "update")
            .unwrap()["ts"]
            .as_f64()
            .unwrap();
        assert!((rune_update_ts - viewer_frame_ts).abs() < 0.01);

        assert_eq!(
            doc["otherData"]["rune_metadata"]["gpu"]["adapterName"],
            "Apple M3"
        );
    }

    #[test]
    fn merges_rune_trace_with_explicit_offset_us() {
        let (host, viewer, fit) = sample_paired_events();
        let rune = sample_rune_trace();

        let (doc, summary) =
            build_perfetto_trace_with_summary(&host, &viewer, &fit, Some(&rune), Some(5_000))
                .expect("merge rune trace with explicit offset");
        assert_eq!(summary.rune_merged_events, 4);

        let events = doc["traceEvents"].as_array().unwrap();
        let rune_update = events
            .iter()
            .find(|e| e["pid"] == 3 && e["name"] == "update")
            .unwrap();
        assert_eq!(rune_update["ts"].as_f64().unwrap(), 6_000.5);
        assert_eq!(doc["otherData"]["rune_alignment_shift_us"], 5_000.0);
    }

    #[test]
    fn uncalibrated_clock_anchors_host_to_viewer_without_error() {
        let (host, viewer, _) = sample_paired_events();
        let uncalibrated = ClockFit::default();
        let (doc, summary) =
            build_perfetto_trace_with_summary(&host, &viewer, &uncalibrated, None, None)
                .expect("build uncalibrated trace");
        assert!(!summary.clock_calibrated);
        assert_eq!(doc["otherData"]["clock_mode"], "uncalibrated_anchored");
    }

    #[test]
    fn rejects_invalid_rune_trace_shape() {
        let (host, viewer, fit) = sample_paired_events();
        let bad = json!({ "not_trace_events": [] });
        let err = build_perfetto_trace(&host, &viewer, &fit, Some(&bad), None).unwrap_err();
        assert!(err.contains("traceEvents"));
    }
}
