//! Privacy-safe real network trace recorder, trace-to-scenario replayer, and
//! offline ML hindsight-oracle dataset exporter for `plugged-in-bench`.
//!
//! Privacy guarantee: traces record ONLY packet timing and transport counters
//! (RTT quantiles, one-way jitter, TX/RX/loss/burst/reorder counts, inferred
//! capacity prior, and optional encoder latency) plus header metadata (`target`
//! `SocketAddr`, Unix timestamp, and free-form `tag`). Zero pixels, zero
//! keystrokes, and zero clipboard payloads are ever captured or persisted.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, ErrorKind, Write};
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use plugged_in_platform::{TrafficClass, apply_udp_qos};
use serde::{Deserialize, Serialize};

use crate::sim_gen::{
    self, AbrPolicy, BottleneckTick, DeviceTick, RadioTick, RegimeArchetype, ScenarioMetrics,
    ScenarioSpec, WorkloadTick,
};

/// Current on-disk JSONL trace schema version.
pub const TRACE_SCHEMA_VERSION: u32 = 1;
/// Default trace aggregation bucket width in milliseconds.
pub const DEFAULT_SAMPLE_INTERVAL_MS: u64 = 50;
/// Maximum supported trace sample bucket interval (5 s) to bound expansion allocations.
const MAX_SAMPLE_INTERVAL_MS: u64 = 5_000;
/// Maximum total 10 ms ticks permitted during trace-to-scenario expansion (~2.7 hours).
const MAX_SCENARIO_TICKS: usize = 1_000_000;
/// Default live UDP probe rate in Hz (4 ms probe spacing).
pub const DEFAULT_PROBE_HZ: u32 = 250;
/// Simulator tick granularity in milliseconds (`ScenarioSpec::tick_ms`).
const SIM_TICK_MS: u64 = 10;
/// Live UDP probe payload size in bytes.
const PROBE_BYTES: usize = 32;
/// 4-byte wire magic embedded in live UDP echo probes to ignore stray packets.
const PROBE_MAGIC: &[u8; 4] = b"PITR";
/// Number of input features emitted per `OracleStep` in exported datasets.
pub const DATASET_FEATURE_DIM: usize = 18;

static ATOMIC_GEN_SEQ: AtomicU64 = AtomicU64::new(1);

/// Privacy-safe trace file header (metadata & timing configuration only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceHeader {
    pub version: u32,
    pub tag: String,
    pub target: String,
    pub sample_interval_ms: u64,
    pub probe_hz: u32,
    pub created_unix_s: u64,
}

/// One aggregated timing/counter bucket (typically 50 ms) of a recorded link trace.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TraceSample {
    pub ts_ms: u64,
    pub rtt_min_us: u32,
    pub rtt_p50_us: u32,
    pub rtt_p99_us: u32,
    pub one_way_jitter_us: u32,
    pub tx_packets: u32,
    pub rx_packets: u32,
    pub lost_packets: u32,
    pub max_burst_loss: u32,
    pub reordered_packets: u32,
    pub est_capacity_mbps: f64,
    pub encode_us: u32,
}

/// Complete privacy-safe network trace consisting of a versioned header and time-series buckets.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NetworkTrace {
    pub header: TraceHeader,
    pub samples: Vec<TraceSample>,
}

/// Tagged JSONL record format for streaming persistence of [`NetworkTrace`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TraceLine {
    Header(TraceHeader),
    Sample(TraceSample),
}

/// Summary returned by [`export_dataset`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatasetExportSummary {
    pub seeds: usize,
    pub train_rows: usize,
    pub val_rows: usize,
    pub out_dir: PathBuf,
}

/// One hindsight-oracle training/validation example serialized into `train.jsonl` / `val.jsonl`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DatasetRow {
    pub seed: u64,
    pub regime: Cow<'static, str>,
    pub t_ms: u64,
    pub state_vec: [f32; DATASET_FEATURE_DIM],
    pub oracle_mbps: f64,
    pub oracle_fps: u32,
    pub oracle_fec_pct: u8,
    pub oracle_pause_ms: u32,
    pub reward: f64,
}

/// Dataset manifest written alongside `train.jsonl` and `val.jsonl`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatasetManifest {
    pub version: u32,
    pub seeds: usize,
    pub train_seeds: usize,
    pub val_seeds: usize,
    pub train_rows: usize,
    pub val_rows: usize,
    pub feature_dim: usize,
    pub duration_s: u64,
    pub base_seed: u64,
    pub train_file: String,
    pub val_file: String,
}

/// Validate header & sample invariants before persistence, load completion, or replay.
pub fn validate_trace(trace: &NetworkTrace) -> Result<(), String> {
    let h = &trace.header;
    if h.version == 0 || h.version > TRACE_SCHEMA_VERSION {
        return Err(format!(
            "unsupported trace schema version {} (supported: 1..={})",
            h.version, TRACE_SCHEMA_VERSION
        ));
    }
    if h.sample_interval_ms == 0
        || !h.sample_interval_ms.is_multiple_of(SIM_TICK_MS)
        || h.sample_interval_ms > MAX_SAMPLE_INTERVAL_MS
    {
        return Err(format!(
            "invalid sample_interval_ms={} (must be a positive multiple of {} ms and <= {} ms)",
            h.sample_interval_ms, SIM_TICK_MS, MAX_SAMPLE_INTERVAL_MS
        ));
    }
    if trace.samples.is_empty() {
        return Err("trace contains zero samples".to_owned());
    }
    let sub_ticks = (h.sample_interval_ms / SIM_TICK_MS) as usize;
    let total_ticks = trace
        .samples
        .len()
        .checked_mul(sub_ticks)
        .ok_or_else(|| "trace tick count overflow".to_owned())?;
    if total_ticks > MAX_SCENARIO_TICKS {
        return Err(format!(
            "trace expands to {total_ticks} ticks, exceeding safety cap {MAX_SCENARIO_TICKS}"
        ));
    }

    let mut prev_ts: Option<u64> = None;
    for (idx, s) in trace.samples.iter().enumerate() {
        if let Some(prev) = prev_ts
            && s.ts_ms < prev
        {
            return Err(format!(
                "non-monotonic ts_ms at sample {idx}: {} < {prev}",
                s.ts_ms
            ));
        }
        prev_ts = Some(s.ts_ms);

        if s.rx_packets > s.tx_packets {
            return Err(format!(
                "sample {idx} has rx_packets ({}) > tx_packets ({})",
                s.rx_packets, s.tx_packets
            ));
        }
        let expected_lost = s.tx_packets - s.rx_packets;
        if s.lost_packets != expected_lost {
            return Err(format!(
                "sample {idx} lost_packets ({}) != tx - rx ({expected_lost})",
                s.lost_packets
            ));
        }
        if s.max_burst_loss > s.lost_packets {
            return Err(format!(
                "sample {idx} max_burst_loss ({}) > lost_packets ({})",
                s.max_burst_loss, s.lost_packets
            ));
        }
        if s.reordered_packets > s.rx_packets {
            return Err(format!(
                "sample {idx} reordered_packets ({}) > rx_packets ({})",
                s.reordered_packets, s.rx_packets
            ));
        }
        if s.rx_packets > 0 && (s.rtt_min_us > s.rtt_p50_us || s.rtt_p50_us > s.rtt_p99_us) {
            return Err(format!(
                "sample {idx} has inverted RTT quantiles: min={} p50={} p99={}",
                s.rtt_min_us, s.rtt_p50_us, s.rtt_p99_us
            ));
        }
        if !s.est_capacity_mbps.is_finite() || s.est_capacity_mbps < 0.0 {
            return Err(format!(
                "sample {idx} has invalid est_capacity_mbps={}",
                s.est_capacity_mbps
            ));
        }
    }
    Ok(())
}

/// Persist a [`NetworkTrace`] to disk as versioned JSONL atomically (exclusive unique staging + rename).
pub fn save_trace(trace: &NetworkTrace, path: &Path) -> Result<(), String> {
    validate_trace(trace)?;
    ensure_parent_dir(path)?;
    let (tmp_path, file) = create_unique_staging_file(path)?;

    let write_res = (|| -> Result<(), String> {
        let mut writer = BufWriter::new(file);

        let header_line = TraceLine::Header(trace.header.clone());
        serde_json::to_writer(&mut writer, &header_line)
            .map_err(|e| format!("serialize trace header: {e}"))?;
        writer
            .write_all(b"\n")
            .map_err(|e| format!("write trace newline: {e}"))?;

        for sample in &trace.samples {
            let line = TraceLine::Sample(sample.clone());
            serde_json::to_writer(&mut writer, &line)
                .map_err(|e| format!("serialize trace sample: {e}"))?;
            writer
                .write_all(b"\n")
                .map_err(|e| format!("write trace newline: {e}"))?;
        }

        writer
            .flush()
            .map_err(|e| format!("flush temp trace '{}': {e}", tmp_path.display()))?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "atomically rename '{}' -> '{}': {e}",
            tmp_path.display(),
            path.display()
        )
    })
}

/// Load and validate a [`NetworkTrace`] from a versioned JSONL trace file.
pub fn load_trace(path: &Path) -> Result<NetworkTrace, String> {
    let file = File::open(path).map_err(|e| format!("open trace '{}': {e}", path.display()))?;
    let reader = BufReader::new(file);

    let mut header: Option<TraceHeader> = None;
    let mut samples = Vec::new();

    for (line_idx, line_res) in reader.lines().enumerate() {
        let line_no = line_idx + 1;
        let line =
            line_res.map_err(|e| format!("read trace '{}' line {line_no}: {e}", path.display()))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed: TraceLine = serde_json::from_str(trimmed)
            .map_err(|e| format!("parse trace '{}' line {line_no}: {e}", path.display()))?;
        match parsed {
            TraceLine::Header(h) => {
                if header.is_some() {
                    return Err(format!(
                        "duplicate trace header in '{}' at line {line_no}",
                        path.display()
                    ));
                }
                header = Some(h);
            }
            TraceLine::Sample(s) => {
                if header.is_none() {
                    return Err(format!(
                        "trace sample appeared before header in '{}' at line {line_no}",
                        path.display()
                    ));
                }
                samples.push(s);
            }
        }
    }

    let header = header.ok_or_else(|| format!("missing trace header in '{}'", path.display()))?;
    let trace = NetworkTrace { header, samples };
    validate_trace(&trace).map_err(|e| format!("invalid trace '{}': {e}", path.display()))?;
    Ok(trace)
}

struct BucketAcc {
    tx_received: Vec<bool>,
    arrival_rtts_us: Vec<u32>,
    reordered_packets: u32,
}

impl BucketAcc {
    fn new() -> Self {
        Self {
            tx_received: Vec::with_capacity(16),
            arrival_rtts_us: Vec::with_capacity(16),
            reordered_packets: 0,
        }
    }
}

/// Record a privacy-safe live UDP probe trace against a `plugged-in-bench udp-echo` peer.
///
/// Sends paced 32-byte UDP probes at 250 Hz with `TrafficClass::InteractiveVoice`,
/// records only actually-sent probes at their real send timestamps, computes RTT from
/// locally retained send timestamps, fails explicitly on persistent local socket errors,
/// and atomically persists the resulting `.trace.jsonl` file to `out_path`.
pub fn record_live_trace(
    target: SocketAddr,
    duration_s: u64,
    tag: &str,
    out_path: &Path,
) -> Result<NetworkTrace, String> {
    if duration_s == 0 {
        return Err("duration_s must be >= 1".to_owned());
    }
    let bind_addr: SocketAddr = if target.is_ipv6() {
        SocketAddr::from(([0u16; 8], 0))
    } else {
        SocketAddr::from(([0, 0, 0, 0], 0))
    };

    let sock = UdpSocket::bind(bind_addr).map_err(|e| format!("bind UDP probe socket: {e}"))?;
    let _ = apply_udp_qos(&sock, TrafficClass::InteractiveVoice);
    sock.connect(target)
        .map_err(|e| format!("connect UDP probe socket to {target}: {e}"))?;
    sock.set_nonblocking(true)
        .map_err(|e| format!("set UDP probe socket nonblocking: {e}"))?;

    let sample_interval_ms = DEFAULT_SAMPLE_INTERVAL_MS;
    let probe_hz = DEFAULT_PROBE_HZ;
    let interval_us = 1_000_000u64 / u64::from(probe_hz);
    let total_buckets = ((duration_s * 1_000) / sample_interval_ms).max(1) as usize;
    let total_probes = (duration_s * u64::from(probe_hz)) as usize;

    let mut buckets: Vec<BucketAcc> = (0..total_buckets).map(|_| BucketAcc::new()).collect();
    // Locally retained `(bucket_idx, slot_idx, send_us)` so RTT never trusts echoed timestamps.
    let mut inflight: HashMap<u64, (usize, usize, u64)> =
        HashMap::with_capacity(total_probes.min(4096));
    let mut max_rx_seq: Option<u64> = None;
    let mut send_errors = 0u64;
    let mut last_send_err: Option<String> = None;

    let mut payload = [0u8; PROBE_BYTES];
    payload[16..20].copy_from_slice(PROBE_MAGIC);
    let mut recv_buf = [0u8; 256];

    let origin = Instant::now();
    let deadline_us = duration_s * 1_000_000;

    for seq in 0..total_probes as u64 {
        let sched_us = seq * interval_us;
        loop {
            drain_echo_responses(
                &sock,
                &mut recv_buf,
                origin,
                &mut inflight,
                &mut buckets,
                &mut max_rx_seq,
            )?;
            let now_us = origin.elapsed().as_micros() as u64;
            if now_us >= sched_us {
                break;
            }
            let remaining = sched_us - now_us;
            if remaining > 400 {
                std::thread::sleep(Duration::from_micros(250));
            } else {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "home(sched): short benchmark trace flush spin before 250us backoff"
                )]
                std::thread::yield_now();
            }
        }

        let send_us = origin.elapsed().as_micros() as u64;
        if send_us >= deadline_us {
            break;
        }
        // Attribute each probe to the bucket of its ACTUAL send timestamp (immune to scheduler stalls).
        let bucket_idx = ((send_us / 1_000) / sample_interval_ms) as usize;
        let bucket_idx = bucket_idx.min(total_buckets - 1);

        payload[0..8].copy_from_slice(&seq.to_le_bytes());
        payload[8..16].copy_from_slice(&send_us.to_le_bytes());
        payload[20..24].copy_from_slice(&(bucket_idx as u32).to_le_bytes());
        payload[24..32].fill(0);

        match sock.send(&payload) {
            Ok(n) if n == payload.len() => {
                let slot_idx = buckets[bucket_idx].tx_received.len();
                buckets[bucket_idx].tx_received.push(false);
                inflight.insert(seq, (bucket_idx, slot_idx, send_us));
            }
            Ok(_) => {
                send_errors += 1;
                last_send_err = Some("short UDP probe write".to_owned());
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {
                send_errors += 1;
                last_send_err = Some(e.to_string());
            }
            Err(e) => {
                return Err(format!("local UDP probe send failed to {target}: {e}"));
            }
        }
    }

    let total_sent: usize = buckets.iter().map(|b| b.tx_received.len()).sum();
    if total_sent == 0 {
        return Err(format!(
            "failed to send any UDP probes to {target} (send_errors={send_errors}, last_err={})",
            last_send_err.unwrap_or_else(|| "none".to_owned())
        ));
    }

    // Drain late-arriving echoes from the final buckets (up to 250 ms).
    let drain_deadline = Instant::now() + Duration::from_millis(250);
    while !inflight.is_empty() && Instant::now() < drain_deadline {
        drain_echo_responses(
            &sock,
            &mut recv_buf,
            origin,
            &mut inflight,
            &mut buckets,
            &mut max_rx_seq,
        )?;
        if !inflight.is_empty() {
            std::thread::sleep(Duration::from_micros(500));
        }
    }

    // First pass: compute per-bucket RTT quantiles and global RTT floor.
    let mut rtt_floor_us = u32::MAX;
    let mut sorted_rtts_per_bucket: Vec<Vec<u32>> = Vec::with_capacity(total_buckets);
    for bucket in &buckets {
        let mut sorted = bucket.arrival_rtts_us.clone();
        sorted.sort_unstable();
        if let Some(&min_rtt) = sorted.first()
            && min_rtt > 0
            && min_rtt < rtt_floor_us
        {
            rtt_floor_us = min_rtt;
        }
        sorted_rtts_per_bucket.push(sorted);
    }
    if rtt_floor_us == u32::MAX {
        rtt_floor_us = 20_000;
    }

    // Second pass: emit privacy-safe TraceSamples.
    let mut samples = Vec::with_capacity(total_buckets);
    for (idx, (bucket, sorted)) in buckets
        .iter()
        .zip(sorted_rtts_per_bucket.iter())
        .enumerate()
    {
        let tx_packets = bucket.tx_received.len() as u32;
        let rx_packets = sorted.len() as u32;
        let lost_packets = tx_packets.saturating_sub(rx_packets);
        let max_burst_loss = max_consecutive_false(&bucket.tx_received);
        let rtt_min_us = sorted.first().copied().unwrap_or(0);
        let rtt_p50_us = percentile_u32(sorted, 50);
        let rtt_p99_us = percentile_u32(sorted, 99);
        let one_way_jitter_us =
            compute_one_way_jitter_us(&bucket.arrival_rtts_us, rtt_min_us, rtt_p99_us);
        let loss_ratio = if tx_packets > 0 {
            f64::from(lost_packets) / f64::from(tx_packets)
        } else {
            0.0
        };
        let est_capacity_mbps =
            estimate_capacity_mbps(tag, rtt_floor_us, rtt_p99_us, one_way_jitter_us, loss_ratio);

        samples.push(TraceSample {
            ts_ms: (idx as u64) * sample_interval_ms,
            rtt_min_us,
            rtt_p50_us,
            rtt_p99_us,
            one_way_jitter_us,
            tx_packets,
            rx_packets,
            lost_packets,
            max_burst_loss,
            reordered_packets: bucket.reordered_packets,
            est_capacity_mbps,
            encode_us: 0,
        });
    }

    let created_unix_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let trace = NetworkTrace {
        header: TraceHeader {
            version: TRACE_SCHEMA_VERSION,
            tag: tag.to_owned(),
            target: target.to_string(),
            sample_interval_ms,
            probe_hz,
            created_unix_s,
        },
        samples,
    };

    save_trace(&trace, out_path)?;
    Ok(trace)
}

fn drain_echo_responses(
    sock: &UdpSocket,
    recv_buf: &mut [u8; 256],
    origin: Instant,
    inflight: &mut HashMap<u64, (usize, usize, u64)>,
    buckets: &mut [BucketAcc],
    max_rx_seq: &mut Option<u64>,
) -> Result<(), String> {
    loop {
        match sock.recv(recv_buf) {
            Ok(n) => {
                if n < 20 || &recv_buf[16..20] != PROBE_MAGIC {
                    continue;
                }
                let rseq = u64::from_le_bytes([
                    recv_buf[0],
                    recv_buf[1],
                    recv_buf[2],
                    recv_buf[3],
                    recv_buf[4],
                    recv_buf[5],
                    recv_buf[6],
                    recv_buf[7],
                ]);
                if let Some((bucket_idx, slot_idx, send_us)) = inflight.remove(&rseq) {
                    let now_us = origin.elapsed().as_micros() as u64;
                    let rtt_us = now_us.saturating_sub(send_us).min(u64::from(u32::MAX)) as u32;
                    let bucket = &mut buckets[bucket_idx];
                    if max_rx_seq.is_some_and(|m| rseq < m) {
                        bucket.reordered_packets = bucket.reordered_packets.saturating_add(1);
                    }
                    *max_rx_seq = Some(max_rx_seq.map_or(rseq, |m| m.max(rseq)));
                    if let Some(slot) = bucket.tx_received.get_mut(slot_idx) {
                        *slot = true;
                    }
                    bucket.arrival_rtts_us.push(rtt_us);
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                return Err(format!("UDP echo target refused packets: {e}"));
            }
            Err(e) => return Err(format!("local UDP probe recv error: {e}")),
        }
    }
}

/// Convert a validated [`NetworkTrace`] into a deterministic 10 ms-tick [`ScenarioSpec`].
///
/// Note on replay priors: echo loss is converted from round-trip to one-way marginal loss
/// (`1 - sqrt(1 - L_rtt)`), full-loss buckets map deterministically to `loss_prob = 1.0`,
/// and `est_capacity_mbps` / regime class are inferred priors when not measured directly.
pub fn trace_to_scenario(trace: &NetworkTrace) -> Result<ScenarioSpec, String> {
    validate_trace(trace)?;
    let sample_interval_ms = trace.header.sample_interval_ms;
    let sub_ticks = (sample_interval_ms / SIM_TICK_MS) as usize;

    let rtt_floor_us = trace
        .samples
        .iter()
        .filter(|s| s.rx_packets > 0 && s.rtt_min_us > 0)
        .map(|s| s.rtt_min_us)
        .min()
        .unwrap_or(20_000);

    let has_blackout = trace.samples.iter().any(is_full_loss_bucket);
    let mut min_cap = f64::INFINITY;
    let mut max_cap = 0.0f64;
    for s in &trace.samples {
        if s.est_capacity_mbps.is_finite() && s.est_capacity_mbps > 0.0 {
            min_cap = min_cap.min(s.est_capacity_mbps);
            max_cap = max_cap.max(s.est_capacity_mbps);
        }
    }
    let has_cliff = min_cap.is_finite() && min_cap < 6.0 && max_cap > min_cap * 4.0;
    let regime = infer_regime(&trace.header.tag, rtt_floor_us, has_blackout || has_cliff);

    let total_ticks = trace.samples.len() * sub_ticks;
    let mut bottleneck = Vec::with_capacity(total_ticks);
    let mut radio = Vec::with_capacity(total_ticks);
    let mut device = Vec::with_capacity(total_ticks);
    let mut workload = Vec::with_capacity(total_ticks);

    let mouse_hz = trace.header.probe_hz.clamp(125, 1_000);
    let mut last_valid_one_way_ms = (f64::from(rtt_floor_us) / 2.0) / 1_000.0;
    let mut consecutive_blackout_ms: u64 = 0;

    for (sample_idx, sample) in trace.samples.iter().enumerate() {
        let is_blackout = is_full_loss_bucket(sample);
        if is_blackout {
            consecutive_blackout_ms = consecutive_blackout_ms.saturating_add(sample_interval_ms);
        } else {
            consecutive_blackout_ms = 0;
        }

        let base_one_way_ms = if sample.rtt_min_us > 0 {
            let ow = (f64::from(sample.rtt_min_us) / 2.0) / 1_000.0;
            last_valid_one_way_ms = ow;
            ow
        } else {
            last_valid_one_way_ms
        };

        let jitter_ms = if sample.one_way_jitter_us > 0 {
            f64::from(sample.one_way_jitter_us) / 1_000.0
        } else if sample.rtt_p99_us > sample.rtt_min_us {
            f64::from(sample.rtt_p99_us - sample.rtt_min_us) / 2_000.0
        } else {
            0.0
        };

        // Echo probes measure round-trip loss; convert to one-way marginal loss (`1 - sqrt(1 - L_rtt)`),
        // keeping full-loss outage buckets deterministically at 1.0.
        let rtt_loss = if is_blackout {
            1.0
        } else if sample.tx_packets > 0 {
            (f64::from(sample.lost_packets) / f64::from(sample.tx_packets)).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let loss_prob = if is_blackout {
            1.0
        } else {
            (1.0 - (1.0 - rtt_loss).max(0.0).sqrt()).clamp(0.0, 1.0)
        };

        let burst_stay = if is_blackout {
            0.95
        } else if sample.max_burst_loss > 1 {
            (1.0 - 1.0 / f64::from(sample.max_burst_loss)).clamp(0.0, 0.95)
        } else if sample.lost_packets > 0 {
            0.15
        } else {
            0.0
        };

        let blackout_ms = if is_blackout { SIM_TICK_MS as f64 } else { 0.0 };

        let reorder_window = sample.reordered_packets.min(8) as u8;

        let tail_bloat_ms =
            f64::from(sample.rtt_p99_us.saturating_sub(sample.rtt_p50_us)) / 2_000.0;
        let (qos_vo_penalty_ms, qos_be_bloat_ms) = match &regime {
            RegimeArchetype::GigabitLan => (0.0, 0.0),
            RegimeArchetype::HomeWifi6Awdl | RegimeArchetype::CafeWifiContended => {
                (0.5, tail_bloat_ms.clamp(0.0, 40.0))
            }
            RegimeArchetype::Lte4g
            | RegimeArchetype::ElevatorCliff
            | RegimeArchetype::DerpRelay
            | RegimeArchetype::MixedHybrid => (0.0, tail_bloat_ms.clamp(0.0, 80.0)),
        };

        let available_mbps = if is_blackout {
            0.5
        } else if sample.est_capacity_mbps.is_finite() && sample.est_capacity_mbps > 0.0 {
            sample.est_capacity_mbps.clamp(0.5, 1_000.0)
        } else {
            estimate_capacity_mbps(
                &trace.header.tag,
                rtt_floor_us,
                sample.rtt_p99_us,
                sample.one_way_jitter_us,
                rtt_loss,
            )
        };

        let excess_p50_ms = f64::from(sample.rtt_p50_us.saturating_sub(rtt_floor_us)) / 1_000.0;
        let competing_mbps = if excess_p50_ms > 4.0 && !is_blackout {
            ((excess_p50_ms / 40.0) * available_mbps * 0.35).clamp(0.0, available_mbps * 0.6)
        } else {
            0.0
        };

        let spread_ms = f64::from(sample.rtt_p99_us.saturating_sub(rtt_floor_us)) / 1_000.0;
        let queue_budget_ms = spread_ms.max(40.0).clamp(25.0, 250.0);

        let encode_ms = if sample.encode_us > 0 {
            (f64::from(sample.encode_us) / 1_000.0).clamp(0.5, 50.0)
        } else {
            4.5
        };
        // Keep `sleep_blackhole = false` during replay so full-loss buckets test radio loss
        // rather than silently skipping host TX.
        let sleep_blackhole = false;

        for sub in 0..sub_ticks {
            let tick_idx = sample_idx * sub_ticks + sub;
            bottleneck.push(BottleneckTick {
                available_mbps,
                competing_mbps,
                queue_budget_ms,
            });
            radio.push(RadioTick {
                base_one_way_ms,
                jitter_ms,
                loss_prob,
                burst_stay,
                blackout_ms,
                reorder_window,
                qos_vo_penalty_ms,
                qos_be_bloat_ms,
            });
            device.push(DeviceTick {
                sched_spike_ms: 0.0,
                encode_ms,
                sleep_blackhole,
                on_battery: false,
            });
            workload.push(WorkloadTick {
                video_active: true,
                target_fps: 120,
                mouse_hz,
                key_chord_burst: tick_idx.is_multiple_of(250),
                border_transition: tick_idx > 0 && tick_idx.is_multiple_of(300),
                clipboard_burst_kb: 0,
            });
        }
    }

    let duration_ms = (bottleneck.len() as u64) * SIM_TICK_MS;
    let seed = fnv1a_trace_seed(trace);
    let label = format!("trace:{} ({})", trace.header.tag, trace.header.target);

    Ok(ScenarioSpec {
        seed,
        label,
        regime,
        tick_ms: SIM_TICK_MS,
        duration_ms,
        bottleneck,
        radio,
        device,
        workload,
    })
}

/// Replay a recorded `.trace.jsonl` file through the accelerated simulator, optionally
/// running an A/B comparison against [`AbrPolicy::Fixed30Mbps`].
pub fn replay_trace_file(
    path: &Path,
    ab_compare: bool,
) -> Result<(ScenarioMetrics, Option<ScenarioMetrics>), String> {
    let trace = load_trace(path)?;
    let spec = trace_to_scenario(&trace)?;
    let primary = sim_gen::run_scenario(&spec, AbrPolicy::VirtualAbrV4);
    let baseline = if ab_compare {
        Some(sim_gen::run_scenario(&spec, AbrPolicy::Fixed30Mbps))
    } else {
        None
    };

    println!(
        "=== Trace Replay: {} (tag={}, target={}, inferred_regime={}, samples={}, duration={:.2}s) ===",
        path.display(),
        trace.header.tag,
        trace.header.target,
        regime_name(&spec),
        trace.samples.len(),
        spec.duration_ms as f64 / 1_000.0
    );
    print_metrics_row(&primary);
    if let Some(ref base) = baseline {
        print_metrics_row(base);
        println!(
            "  Delta (VirtualAbrV4 - Fixed30Mbps): RTT P99={:+.2}ms | goodput={:+.2}Mbps | util={:+.1}% | input_loss={:+.3}% | reward={:+.3}",
            primary.input_rtt_p99_ms - base.input_rtt_p99_ms,
            primary.video_goodput_mbps - base.video_goodput_mbps,
            primary.utilization_pct - base.utilization_pct,
            primary.unrecovered_input_loss_pct - base.unrecovered_input_loss_pct,
            primary.scalar_reward - base.scalar_reward,
        );
    }

    Ok((primary, baseline))
}

fn print_metrics_row(m: &ScenarioMetrics) {
    println!(
        "  [{:<14}] RTT P50={:5.2}ms P99={:6.2}ms | video={:5.2}/{:5.2}Mbps ({:5.1}% util, loss={:4.2}%, fps_sw={}) | input_loss={:5.3}% drift={:?} snaps={} stuck={} wire={:.1}B | reward={:.3}",
        m.policy_name,
        m.input_rtt_p50_ms,
        m.input_rtt_p99_ms,
        m.video_goodput_mbps,
        m.oracle_capacity_mbps,
        m.utilization_pct,
        m.video_loss_pct,
        m.fps_switches,
        m.unrecovered_input_loss_pct,
        m.mouse_drift,
        m.abs_backward_snaps,
        m.stuck_keys,
        m.avg_mouse_wire_bytes,
        m.scalar_reward,
    );
}

/// Generate `seeds` domain-randomized scenarios, compute hindsight-oracle steps, and
/// atomically publish a generation-stamped dataset (`train.<gen>.jsonl`, `val.<gen>.jsonl`)
/// plus a single atomic `manifest.json` pointing to that completed generation.
///
/// Split contract (requires `seeds >= 1`, `duration_s >= 1`):
/// - `seeds == 1`: train-only (`1` train seed, `0` val seeds).
/// - `2..=4`: last seed held out for validation (`seeds - 1` train, `1` val).
/// - `seeds >= 5`: deterministic 80/20 split (`idx % 5 == 4` -> val).
pub fn export_dataset(
    seeds: usize,
    duration_s: u64,
    base_seed: u64,
    out_dir: &Path,
) -> Result<DatasetExportSummary, String> {
    if seeds == 0 {
        return Err("export-dataset requires seeds >= 1".to_owned());
    }
    if duration_s == 0 {
        return Err("export-dataset requires duration_s >= 1".to_owned());
    }
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("create dataset dir '{}': {e}", out_dir.display()))?;

    let gen_id = unique_generation_id();
    let train_filename = format!("train.{gen_id}.jsonl");
    let val_filename = format!("val.{gen_id}.jsonl");
    let train_path = out_dir.join(&train_filename);
    let val_path = out_dir.join(&val_filename);
    let manifest_path = out_dir.join("manifest.json");

    let (manifest_tmp, manifest_file) = create_unique_staging_file(&manifest_path)?;

    let export_res = (|| -> Result<(usize, usize, usize, usize), String> {
        let train_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&train_path)
            .map_err(|e| format!("create '{}': {e}", train_path.display()))?;
        let val_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&val_path)
            .map_err(|e| format!("create '{}': {e}", val_path.display()))?;
        let mut train_writer = BufWriter::new(train_file);
        let mut val_writer = BufWriter::new(val_file);

        let mut train_seeds = 0usize;
        let mut val_seeds = 0usize;
        let mut train_rows = 0usize;
        let mut val_rows = 0usize;

        for idx in 0..seeds {
            let seed = base_seed.wrapping_add(idx as u64);
            let spec = sim_gen::generate_scenario(seed, duration_s);
            let regime = Cow::Borrowed(regime_name(&spec));
            let steps = sim_gen::compute_hindsight_oracle_steps(&spec);

            let is_val = is_validation_index(idx, seeds);
            let (writer, row_counter) = if is_val {
                val_seeds += 1;
                (&mut val_writer, &mut val_rows)
            } else {
                train_seeds += 1;
                (&mut train_writer, &mut train_rows)
            };

            for step in steps {
                let row = DatasetRow {
                    seed,
                    regime: regime.clone(),
                    t_ms: step.t_ms,
                    state_vec: step.state_vec,
                    oracle_mbps: step.oracle_mbps,
                    oracle_fps: step.oracle_fps,
                    oracle_fec_pct: step.oracle_fec_pct,
                    oracle_pause_ms: step.oracle_pause_ms,
                    reward: step.reward,
                };
                serde_json::to_writer(&mut *writer, &row)
                    .map_err(|e| format!("serialize dataset row (seed={seed}): {e}"))?;
                writer
                    .write_all(b"\n")
                    .map_err(|e| format!("write dataset newline: {e}"))?;
                *row_counter += 1;
            }
        }

        train_writer
            .flush()
            .map_err(|e| format!("flush '{}': {e}", train_path.display()))?;
        val_writer
            .flush()
            .map_err(|e| format!("flush '{}': {e}", val_path.display()))?;

        let manifest = DatasetManifest {
            version: TRACE_SCHEMA_VERSION,
            seeds,
            train_seeds,
            val_seeds,
            train_rows,
            val_rows,
            feature_dim: DATASET_FEATURE_DIM,
            duration_s,
            base_seed,
            train_file: train_filename.clone(),
            val_file: val_filename.clone(),
        };
        let mut manifest_writer = BufWriter::new(manifest_file);
        serde_json::to_writer_pretty(&mut manifest_writer, &manifest)
            .map_err(|e| format!("serialize manifest: {e}"))?;
        manifest_writer
            .write_all(b"\n")
            .map_err(|e| format!("write manifest newline: {e}"))?;
        manifest_writer
            .flush()
            .map_err(|e| format!("flush '{}': {e}", manifest_tmp.display()))?;

        Ok((train_seeds, val_seeds, train_rows, val_rows))
    })();

    let (_train_seeds, _val_seeds, train_rows, val_rows) = match export_res {
        Ok(counts) => counts,
        Err(err) => {
            let _ = fs::remove_file(&train_path);
            let _ = fs::remove_file(&val_path);
            let _ = fs::remove_file(&manifest_tmp);
            return Err(err);
        }
    };

    // Single atomic rename of `manifest.json` publishes the completed generation cleanly.
    fs::rename(&manifest_tmp, &manifest_path).map_err(|e| {
        let _ = fs::remove_file(&train_path);
        let _ = fs::remove_file(&val_path);
        let _ = fs::remove_file(&manifest_tmp);
        format!("rename '{}': {e}", manifest_path.display())
    })?;

    Ok(DatasetExportSummary {
        seeds,
        train_rows,
        val_rows,
        out_dir: out_dir.to_path_buf(),
    })
}

fn is_validation_index(idx: usize, total: usize) -> bool {
    if total >= 5 {
        idx % 5 == 4
    } else {
        total >= 2 && idx + 1 == total
    }
}

fn is_full_loss_bucket(sample: &TraceSample) -> bool {
    sample.tx_packets > 0 && (sample.rx_packets == 0 || sample.lost_packets >= sample.tx_packets)
}

fn regime_name(spec: &ScenarioSpec) -> &'static str {
    match &spec.regime {
        RegimeArchetype::GigabitLan => "gigabit_lan",
        RegimeArchetype::HomeWifi6Awdl => "home_wifi6_awdl",
        RegimeArchetype::CafeWifiContended => "cafe_wifi_contended",
        RegimeArchetype::Lte4g => "lte_4g",
        RegimeArchetype::ElevatorCliff => "elevator_cliff",
        RegimeArchetype::DerpRelay => "derp_relay",
        RegimeArchetype::MixedHybrid => "mixed_hybrid",
    }
}

fn infer_regime(tag: &str, rtt_floor_us: u32, has_blackout_or_cliff: bool) -> RegimeArchetype {
    let lower = tag.to_ascii_lowercase();
    if lower.contains("elevator") || lower.contains("cliff") {
        return RegimeArchetype::ElevatorCliff;
    }
    if lower.contains("derp") || lower.contains("relay") {
        return RegimeArchetype::DerpRelay;
    }
    if lower.contains("lte")
        || lower.contains("4g")
        || lower.contains("tether")
        || lower.contains("cell")
        || lower.contains("boat")
    {
        return RegimeArchetype::Lte4g;
    }
    if lower.contains("cafe") || lower.contains("contend") {
        return RegimeArchetype::CafeWifiContended;
    }
    if lower.contains("awdl")
        || lower.contains("wifi6")
        || lower.contains("wifi")
        || lower.contains("home")
    {
        return RegimeArchetype::HomeWifi6Awdl;
    }
    if lower.contains("eth")
        || lower.contains("lan")
        || lower.contains("gigabit")
        || lower.contains("loopback")
    {
        return RegimeArchetype::GigabitLan;
    }
    if lower.contains("hybrid") || lower.contains("mixed") {
        return RegimeArchetype::MixedHybrid;
    }

    if has_blackout_or_cliff {
        RegimeArchetype::ElevatorCliff
    } else if rtt_floor_us < 2_500 {
        RegimeArchetype::GigabitLan
    } else if rtt_floor_us < 10_000 {
        RegimeArchetype::HomeWifi6Awdl
    } else if rtt_floor_us < 25_000 {
        RegimeArchetype::CafeWifiContended
    } else if rtt_floor_us < 45_000 {
        RegimeArchetype::Lte4g
    } else {
        RegimeArchetype::DerpRelay
    }
}

fn estimate_capacity_mbps(
    tag: &str,
    rtt_floor_us: u32,
    rtt_p99_us: u32,
    one_way_jitter_us: u32,
    loss_ratio: f64,
) -> f64 {
    if loss_ratio >= 0.99 {
        return 0.5;
    }
    let lower = tag.to_ascii_lowercase();
    let base_mbps =
        if lower.contains("eth") || lower.contains("gigabit") || lower.contains("loopback") {
            300.0
        } else if lower.contains("cafe") || lower.contains("contend") {
            25.0
        } else if lower.contains("wifi6")
            || lower.contains("awdl")
            || lower.contains("home")
            || lower.contains("wifi")
        {
            120.0
        } else if lower.contains("elevator") || lower.contains("cliff") {
            15.0
        } else if lower.contains("derp") || lower.contains("relay") {
            40.0
        } else if lower.contains("lte")
            || lower.contains("4g")
            || lower.contains("tether")
            || lower.contains("boat")
        {
            15.0
        } else if rtt_floor_us < 2_000 {
            250.0
        } else if rtt_floor_us < 8_000 {
            100.0
        } else if rtt_floor_us < 25_000 {
            45.0
        } else if rtt_floor_us < 60_000 {
            20.0
        } else {
            10.0
        };

    let excess_ms = f64::from(rtt_p99_us.saturating_sub(rtt_floor_us)) / 1_000.0;
    let jitter_ms = f64::from(one_way_jitter_us) / 1_000.0;
    let attenuation = 1.0 / (1.0 + loss_ratio * 8.0 + (excess_ms / 40.0) + (jitter_ms / 25.0));
    (base_mbps * attenuation).clamp(1.0, base_mbps)
}

fn percentile_u32(sorted: &[u32], pct: usize) -> u32 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() * pct) / 100).min(sorted.len() - 1);
    sorted[idx]
}

fn max_consecutive_false(flags: &[bool]) -> u32 {
    let mut best = 0u32;
    let mut cur = 0u32;
    for &ok in flags {
        if ok {
            cur = 0;
        } else {
            cur = cur.saturating_add(1);
            if cur > best {
                best = cur;
            }
        }
    }
    best
}

fn compute_one_way_jitter_us(arrival_rtts: &[u32], rtt_min_us: u32, rtt_p99_us: u32) -> u32 {
    if arrival_rtts.len() >= 2 {
        let mut sum_diff: u64 = 0;
        for pair in arrival_rtts.windows(2) {
            sum_diff += u64::from(pair[1].abs_diff(pair[0]));
        }
        (sum_diff / (2 * (arrival_rtts.len() as u64 - 1))) as u32
    } else {
        rtt_p99_us.saturating_sub(rtt_min_us) / 2
    }
}

fn fnv1a_trace_seed(trace: &NetworkTrace) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mix = |h: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *h ^= u64::from(b);
            *h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    mix(&mut hash, trace.header.tag.as_bytes());
    mix(&mut hash, trace.header.target.as_bytes());
    mix(&mut hash, &trace.header.created_unix_s.to_le_bytes());
    mix(&mut hash, &(trace.samples.len() as u64).to_le_bytes());
    hash
}

fn ensure_parent_dir(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create parent dir '{}': {e}", parent.display()))?;
    }
    Ok(())
}

fn unique_generation_id() -> String {
    let ts_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = ATOMIC_GEN_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("gen-{}-{}-{seq}", std::process::id(), ts_ns)
}

fn create_unique_staging_file(path: &Path) -> Result<(PathBuf, File), String> {
    for _ in 0..16 {
        let mut tmp = path.as_os_str().to_os_string();
        tmp.push(".");
        tmp.push(unique_generation_id());
        tmp.push(".tmp");
        let tmp_path = PathBuf::from(tmp);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(f) => return Ok((tmp_path, f)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "create unique staging file '{}': {e}",
                    tmp_path.display()
                ));
            }
        }
    }
    Err(format!(
        "exhausted retries creating unique staging file for '{}'",
        path.display()
    ))
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    use super::*;

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempCleanup {
        path: PathBuf,
        is_dir: bool,
    }

    impl TempCleanup {
        fn file(prefix: &str, ext: &str) -> Self {
            let n = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "plugged_in_trace_{prefix}_{}_{n}.{ext}",
                std::process::id()
            ));
            Self {
                path,
                is_dir: false,
            }
        }

        fn dir(prefix: &str) -> Self {
            let n = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "plugged_in_trace_dir_{prefix}_{}_{n}",
                std::process::id()
            ));
            Self { path, is_dir: true }
        }
    }

    impl Drop for TempCleanup {
        fn drop(&mut self) {
            if self.is_dir {
                let _ = fs::remove_dir_all(&self.path);
            } else {
                let _ = fs::remove_file(&self.path);
            }
        }
    }

    fn sample_trace() -> NetworkTrace {
        NetworkTrace {
            header: TraceHeader {
                version: TRACE_SCHEMA_VERSION,
                tag: "wifi6-home-awdl".to_owned(),
                target: "192.168.1.50:24999".to_owned(),
                sample_interval_ms: 50,
                probe_hz: 250,
                created_unix_s: 1_770_000_000,
            },
            samples: vec![
                TraceSample {
                    ts_ms: 0,
                    rtt_min_us: 4_000,
                    rtt_p50_us: 4_600,
                    rtt_p99_us: 7_200,
                    one_way_jitter_us: 650,
                    tx_packets: 12,
                    rx_packets: 12,
                    lost_packets: 0,
                    max_burst_loss: 0,
                    reordered_packets: 0,
                    est_capacity_mbps: 95.0,
                    encode_us: 4_200,
                },
                TraceSample {
                    ts_ms: 50,
                    rtt_min_us: 5_000,
                    rtt_p50_us: 8_400,
                    rtt_p99_us: 16_000,
                    one_way_jitter_us: 2_100,
                    tx_packets: 13,
                    rx_packets: 10,
                    lost_packets: 3,
                    max_burst_loss: 2,
                    reordered_packets: 2,
                    est_capacity_mbps: 42.0,
                    encode_us: 5_500,
                },
                // Full 100% loss 50 ms blackout bucket.
                TraceSample {
                    ts_ms: 100,
                    rtt_min_us: 0,
                    rtt_p50_us: 0,
                    rtt_p99_us: 0,
                    one_way_jitter_us: 0,
                    tx_packets: 12,
                    rx_packets: 0,
                    lost_packets: 12,
                    max_burst_loss: 12,
                    reordered_packets: 0,
                    est_capacity_mbps: 0.5,
                    encode_us: 4_800,
                },
                TraceSample {
                    ts_ms: 150,
                    rtt_min_us: 4_200,
                    rtt_p50_us: 5_000,
                    rtt_p99_us: 6_800,
                    one_way_jitter_us: 500,
                    tx_packets: 13,
                    rx_packets: 13,
                    lost_packets: 0,
                    max_burst_loss: 0,
                    reordered_packets: 0,
                    est_capacity_mbps: 90.0,
                    encode_us: 4_100,
                },
            ],
        }
    }

    #[test]
    fn trace_roundtrip_and_deterministic_replay() {
        let guard = TempCleanup::file("roundtrip", "trace.jsonl");
        let original = sample_trace();

        save_trace(&original, &guard.path).expect("save trace");
        let loaded = load_trace(&guard.path).expect("load trace");
        assert_eq!(loaded, original);

        let spec = trace_to_scenario(&loaded).expect("trace_to_scenario");
        assert_eq!(spec.tick_ms, 10);
        assert_eq!(spec.duration_ms, 200);
        assert_eq!(spec.radio.len(), original.samples.len() * 5);
        assert_eq!(spec.bottleneck.len(), original.samples.len() * 5);
        assert_eq!(spec.device.len(), original.samples.len() * 5);
        assert_eq!(spec.workload.len(), original.samples.len() * 5);
        assert!(matches!(spec.regime, RegimeArchetype::HomeWifi6Awdl));

        // Bucket 0: rtt_min_us = 4000 => base_one_way_ms = 2.0 ms.
        assert!((spec.radio[0].base_one_way_ms - 2.0).abs() < 1e-6);
        assert!((spec.radio[0].jitter_ms - 0.65).abs() < 1e-6);
        assert!(spec.radio[0].blackout_ms.abs() < 1e-9);

        // Bucket 1 (ticks 5..10): reordered_packets=2, max_burst_loss=2.
        assert_eq!(spec.radio[5].reorder_window, 2);
        assert!((spec.radio[5].burst_stay - 0.5).abs() < 1e-6);

        // Bucket 2 (ticks 10..15): 100% loss blackout bucket.
        for tick in &spec.radio[10..15] {
            assert!((tick.loss_prob - 1.0).abs() < 1e-9);
            assert!(tick.blackout_ms >= 10.0);
        }

        // Deterministic replay via sim_gen::run_scenario.
        let m1 = sim_gen::run_scenario(&spec, AbrPolicy::VirtualAbrV4);
        let m2 = sim_gen::run_scenario(&spec, AbrPolicy::VirtualAbrV4);
        assert!((m1.input_rtt_p50_ms - m2.input_rtt_p50_ms).abs() < 1e-9);
        assert!((m1.input_rtt_p99_ms - m2.input_rtt_p99_ms).abs() < 1e-9);
        assert!((m1.video_goodput_mbps - m2.video_goodput_mbps).abs() < 1e-9);
        assert!((m1.scalar_reward - m2.scalar_reward).abs() < 1e-9);
        assert_eq!(m1.stuck_keys, m2.stuck_keys);
        assert_eq!(m1.abs_backward_snaps, m2.abs_backward_snaps);

        // Full replay_trace_file with A/B comparison.
        let (ab_primary, ab_base) = replay_trace_file(&guard.path, true).expect("replay trace");
        assert!((ab_primary.scalar_reward - m1.scalar_reward).abs() < 1e-9);
        let base = ab_base.expect("baseline metrics present");
        assert!(base.scalar_reward.is_finite());
    }

    #[test]
    fn regime_inference_handles_tags_and_rtt_floors() {
        assert!(matches!(
            infer_regime("mac-maybe-eth", 1_000, false),
            RegimeArchetype::GigabitLan
        ));
        assert!(matches!(
            infer_regime("home-wifi6-awdl", 4_000, false),
            RegimeArchetype::HomeWifi6Awdl
        ));
        assert!(matches!(
            infer_regime("cafe-wifi", 15_000, false),
            RegimeArchetype::CafeWifiContended
        ));
        assert!(matches!(
            infer_regime("lte-tether", 38_000, false),
            RegimeArchetype::Lte4g
        ));
        assert!(matches!(
            infer_regime("elevator-run", 20_000, true),
            RegimeArchetype::ElevatorCliff
        ));
        assert!(matches!(
            infer_regime("tailscale-derp", 45_000, false),
            RegimeArchetype::DerpRelay
        ));
        assert!(matches!(
            infer_regime("untagged", 1_200, false),
            RegimeArchetype::GigabitLan
        ));
        assert!(matches!(
            infer_regime("untagged", 55_000, false),
            RegimeArchetype::DerpRelay
        ));
    }

    #[test]
    fn export_dataset_writes_valid_80_20_split_and_manifest() {
        let guard = TempCleanup::dir("dataset");
        let summary = export_dataset(5, 2, 4_200, &guard.path).expect("export dataset");

        assert_eq!(summary.seeds, 5);
        assert!(summary.train_rows > 0);
        assert!(summary.val_rows > 0);
        assert_eq!(summary.out_dir, guard.path);

        let manifest_text =
            fs::read_to_string(guard.path.join("manifest.json")).expect("read manifest.json");
        let manifest: DatasetManifest =
            serde_json::from_str(&manifest_text).expect("parse manifest.json");
        assert_eq!(manifest.seeds, 5);
        assert_eq!(manifest.train_seeds, 4);
        assert_eq!(manifest.val_seeds, 1);
        assert_eq!(manifest.feature_dim, 18);
        assert_eq!(manifest.duration_s, 2);
        assert_eq!(manifest.base_seed, 4_200);
        assert_eq!(manifest.train_rows, summary.train_rows);
        assert_eq!(manifest.val_rows, summary.val_rows);

        let read_rows = |name: &str| -> (usize, HashSet<u64>) {
            let file = File::open(guard.path.join(name)).expect("open jsonl");
            let mut count = 0usize;
            let mut seed_set = HashSet::new();
            for line in BufReader::new(file).lines() {
                let line = line.expect("read line");
                let row: DatasetRow = serde_json::from_str(&line).expect("parse DatasetRow");
                assert_eq!(row.state_vec.len(), 18);
                for &feat in &row.state_vec {
                    assert!(feat.is_finite(), "non-finite feature in {name}");
                }
                assert!(row.oracle_mbps.is_finite() && row.oracle_mbps > 0.0);
                assert!(row.reward.is_finite());
                seed_set.insert(row.seed);
                count += 1;
            }
            (count, seed_set)
        };

        let (train_count, train_seeds) = read_rows(&manifest.train_file);
        let (val_count, val_seeds) = read_rows(&manifest.val_file);
        assert_eq!(train_count, summary.train_rows);
        assert_eq!(val_count, summary.val_rows);
        assert_eq!(train_seeds.len(), 4);
        assert_eq!(val_seeds.len(), 1);
        assert!(train_seeds.is_disjoint(&val_seeds));

        // Explicit split contract tests: 0 -> Err, 1 -> (1, 0), 2 -> (1, 1).
        assert!(export_dataset(0, 2, 1, &guard.path).is_err());
        assert!(export_dataset(1, 0, 1, &guard.path).is_err());

        let guard1 = TempCleanup::dir("dataset_1");
        let s1 = export_dataset(1, 1, 10, &guard1.path).expect("1-seed train-only export");
        assert!(s1.train_rows > 0 && s1.val_rows == 0);

        let guard2 = TempCleanup::dir("dataset_2");
        let s2 = export_dataset(2, 1, 20, &guard2.path).expect("2-seed 1/1 export");
        assert!(s2.train_rows > 0 && s2.val_rows > 0);
    }

    #[test]
    fn malformed_traces_are_rejected_and_full_outage_drops_100_percent() {
        // 1. Header-only (empty samples) must be rejected.
        let mut empty = sample_trace();
        empty.samples.clear();
        assert!(validate_trace(&empty).is_err());
        assert!(trace_to_scenario(&empty).is_err());

        // 2. rx_packets > tx_packets must be rejected.
        let mut bad_rx = sample_trace();
        bad_rx.samples[0].rx_packets = 40;
        assert!(validate_trace(&bad_rx).is_err());

        // 3. Inverted RTT quantiles must be rejected.
        let mut bad_rtt = sample_trace();
        bad_rtt.samples[0].rtt_min_us = 9_000;
        bad_rtt.samples[0].rtt_p50_us = 4_000;
        assert!(validate_trace(&bad_rtt).is_err());

        // 4. Non-multiple-of-10ms interval and oversized interval must be rejected.
        let mut bad_iv = sample_trace();
        bad_iv.header.sample_interval_ms = 25;
        assert!(validate_trace(&bad_iv).is_err());
        bad_iv.header.sample_interval_ms = 10_000;
        assert!(validate_trace(&bad_iv).is_err());

        // 5. 20 consecutive 100%-loss buckets must produce deterministic 100% outage.
        let mut outage = sample_trace();
        outage.samples = (0..20)
            .map(|i| TraceSample {
                ts_ms: i * 50,
                rtt_min_us: 0,
                rtt_p50_us: 0,
                rtt_p99_us: 0,
                one_way_jitter_us: 0,
                tx_packets: 12,
                rx_packets: 0,
                lost_packets: 12,
                max_burst_loss: 12,
                reordered_packets: 0,
                est_capacity_mbps: 0.5,
                encode_us: 4_500,
            })
            .collect();
        let spec = trace_to_scenario(&outage).expect("valid outage trace");
        let m = sim_gen::run_scenario(&spec, AbrPolicy::VirtualAbrV4);
        assert!(
            m.unrecovered_input_loss_pct >= 99.9,
            "20 consecutive 100%-loss buckets must drop deterministically, got {:.1}% loss",
            m.unrecovered_input_loss_pct
        );
    }

    #[test]
    fn record_live_trace_against_loopback_udp_echo() {
        let srv = UdpSocket::bind("127.0.0.1:0").expect("bind loopback echo");
        srv.set_read_timeout(Some(Duration::from_millis(20)))
            .expect("set read timeout");
        let addr = srv.local_addr().expect("echo local addr");

        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 256];
            while !stop_srv.load(Ordering::Relaxed) {
                if let Ok((n, peer)) = srv.recv_from(&mut buf) {
                    let _ = srv.send_to(&buf[..n], peer);
                }
            }
        });

        let guard = TempCleanup::file("live_loopback", "trace.jsonl");
        let trace = record_live_trace(addr, 1, "lan-loopback", &guard.path)
            .expect("record live loopback trace");

        stop.store(true, Ordering::Relaxed);
        let _ = handle.join();

        assert_eq!(trace.header.version, TRACE_SCHEMA_VERSION);
        assert_eq!(trace.header.sample_interval_ms, 50);
        assert_eq!(trace.header.probe_hz, 250);
        assert_eq!(trace.samples.len(), 20);
        let total_rx: u32 = trace.samples.iter().map(|s| s.rx_packets).sum();
        assert!(total_rx > 100, "expected loopback echoes, got {total_rx}");

        let reloaded = load_trace(&guard.path).expect("reload saved trace");
        assert_eq!(reloaded, trace);
    }
}
