//! Automated `PIFS`-under-load benchmark suite (`plugged-in-bench pifs-load`).
//!
//! Measures concurrent `VO` (`MAGIC_CLKP`/`MAGIC_CLKR`) control-plane datagram RTT while
//! streaming an eager `PIFS` bulk drop over a real loopback Quinn session, and separately
//! measures Rung 2 lazy metadata wire overhead (`readdir` + `stat`) plus 64 sparse 4 KiB
//! `read_range` RPC latencies via [`PifsRemoteLazyFs`].

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use plugged_in_platform::{LAZY_FS_ROOT_HANDLE, LazyRemoteFs};
use plugged_in_protocol::{DropOrigin, RelayFallbackPolicy, TransferMode};
use plugged_in_session::{
    ClientPifsConfig, ClientPifsResult, HostPifsConfig, HostPifsManager, HostPifsManagerConfig,
    IncomingPifsEvent, IncomingPifsOutcome, PIFS_DEFAULT_BURST_BYTES,
    PIFS_DEFAULT_MAX_BYTES_PER_SEC, PIFS_DEFAULT_PACED_CHUNK_BYTES, PIFS_DEFAULT_RPC_TIMEOUT,
    PifsDirection, PifsOfferCatalog, PifsPacingConfig, PifsPolicy, PifsRemoteLazyFs,
    PinnedHostStats, RelayClampGovernor, next_pifs_transfer_id, run_host_pifs_acceptor,
    send_file_offer_with_config,
};
use plugged_in_transport::{PathKind, PeerSession, QuicPeer, TrafficClass};
use serde::Serialize;
use tokio::sync::{Notify, oneshot, watch};

const MAGIC_CLKP: [u8; 4] = *b"CLKP";
const MAGIC_CLKR: [u8; 4] = *b"CLKR";

const MIB: u64 = 1024 * 1024;
const IDLE_PROBE_COUNT: usize = 200;
const MIN_LOADED_VO_SAMPLES: usize = 30;
const MAX_EAGER_REPEATS: usize = 8;
const LAZY_SPARSE_READ_COUNT: usize = 64;
const LAZY_SPARSE_READ_LEN: usize = 4096;
const LAZY_METADATA_WIRE_CEILING_BYTES: u64 = 64 * 1024;
const MIN_BYTES_MIB: u64 = 1;
const MAX_BYTES_MIB: u64 = 512;

const DEFAULT_BYTES_MIB: u64 = 32;
const DEFAULT_PACE_MBPS: u64 = PIFS_DEFAULT_MAX_BYTES_PER_SEC / MIB;
const DEFAULT_PROBE_INTERVAL_MS: u64 = 1;
const DEFAULT_P95_DELTA_BUDGET_US: u64 = 1500;
const DEFAULT_MIN_THROUGHPUT_MIB_S: f64 = 10.0;

const USAGE: &str = "Usage: plugged-in-bench pifs-load \
    [--bytes-mib 1..=512] [--mode eager|lazy|both] [--pace-mbps N] \
    [--probe-interval-ms MS] [--p95-delta-budget-us US] \
    [--min-throughput-mib-s F] [--enforce-ratchet] [--json-out PATH]";

static NEXT_TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Selected workload phases for `pifs-load`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PifsBenchMode {
    Eager,
    Lazy,
    Both,
}

impl PifsBenchMode {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "eager" => Ok(Self::Eager),
            "lazy" => Ok(Self::Lazy),
            "both" => Ok(Self::Both),
            other => Err(format!(
                "invalid --mode '{other}' (expected eager, lazy, or both)"
            )),
        }
    }

    const fn run_eager(self) -> bool {
        matches!(self, Self::Eager | Self::Both)
    }

    const fn run_lazy(self) -> bool {
        matches!(self, Self::Lazy | Self::Both)
    }
}

/// Parsed CLI configuration for `plugged-in-bench pifs-load`.
#[derive(Clone, Debug, PartialEq)]
pub struct PifsBenchConfig {
    pub bytes_mib: u64,
    pub mode: PifsBenchMode,
    pub pace_mbps: u64,
    pub probe_interval_ms: u64,
    pub p95_delta_budget_us: u64,
    pub min_throughput_mib_s: f64,
    pub enforce_ratchet: bool,
    pub json_out: Option<PathBuf>,
}

impl Default for PifsBenchConfig {
    fn default() -> Self {
        Self {
            bytes_mib: DEFAULT_BYTES_MIB,
            mode: PifsBenchMode::Both,
            pace_mbps: DEFAULT_PACE_MBPS,
            probe_interval_ms: DEFAULT_PROBE_INTERVAL_MS,
            p95_delta_budget_us: DEFAULT_P95_DELTA_BUDGET_US,
            min_throughput_mib_s: DEFAULT_MIN_THROUGHPUT_MIB_S,
            enforce_ratchet: false,
            json_out: None,
        }
    }
}

impl PifsBenchConfig {
    /// Parse CLI arguments following the `pifs-load` subcommand token.
    pub fn parse_args(args: &[String]) -> Result<Self, String> {
        let mut cfg = Self::default();
        let mut i = 0usize;
        while i < args.len() {
            match args[i].as_str() {
                "--bytes-mib" => {
                    i += 1;
                    let raw = args
                        .get(i)
                        .ok_or_else(|| "--bytes-mib requires a value".to_string())?;
                    let val: u64 = raw
                        .parse()
                        .map_err(|_| format!("invalid --bytes-mib '{raw}'"))?;
                    if !(MIN_BYTES_MIB..=MAX_BYTES_MIB).contains(&val) {
                        return Err(format!(
                            "--bytes-mib must be in {MIN_BYTES_MIB}..={MAX_BYTES_MIB}, got {val}"
                        ));
                    }
                    cfg.bytes_mib = val;
                }
                "--mode" => {
                    i += 1;
                    let raw = args
                        .get(i)
                        .ok_or_else(|| "--mode requires a value".to_string())?;
                    cfg.mode = PifsBenchMode::parse(raw)?;
                }
                "--pace-mbps" => {
                    i += 1;
                    let raw = args
                        .get(i)
                        .ok_or_else(|| "--pace-mbps requires a value".to_string())?;
                    cfg.pace_mbps = raw
                        .parse()
                        .map_err(|_| format!("invalid --pace-mbps '{raw}'"))?;
                }
                "--probe-interval-ms" => {
                    i += 1;
                    let raw = args
                        .get(i)
                        .ok_or_else(|| "--probe-interval-ms requires a value".to_string())?;
                    let val: u64 = raw
                        .parse()
                        .map_err(|_| format!("invalid --probe-interval-ms '{raw}'"))?;
                    if val == 0 {
                        return Err("--probe-interval-ms must be >= 1".to_string());
                    }
                    cfg.probe_interval_ms = val;
                }
                "--p95-delta-budget-us" => {
                    i += 1;
                    let raw = args
                        .get(i)
                        .ok_or_else(|| "--p95-delta-budget-us requires a value".to_string())?;
                    cfg.p95_delta_budget_us = raw
                        .parse()
                        .map_err(|_| format!("invalid --p95-delta-budget-us '{raw}'"))?;
                }
                "--min-throughput-mib-s" => {
                    i += 1;
                    let raw = args
                        .get(i)
                        .ok_or_else(|| "--min-throughput-mib-s requires a value".to_string())?;
                    let val: f64 = raw
                        .parse()
                        .map_err(|_| format!("invalid --min-throughput-mib-s '{raw}'"))?;
                    if !val.is_finite() || val < 0.0 {
                        return Err(format!(
                            "--min-throughput-mib-s must be a finite value >= 0.0, got {val}"
                        ));
                    }
                    cfg.min_throughput_mib_s = val;
                }
                "--enforce-ratchet" => {
                    cfg.enforce_ratchet = true;
                }
                "--json-out" => {
                    i += 1;
                    let raw = args
                        .get(i)
                        .ok_or_else(|| "--json-out requires a file path".to_string())?;
                    cfg.json_out = Some(PathBuf::from(raw));
                }
                "--help" | "-h" => {
                    return Err(USAGE.to_string());
                }
                other => {
                    return Err(format!("unknown flag '{other}'\n{USAGE}"));
                }
            }
            i += 1;
        }
        Ok(cfg)
    }
}

/// Summary statistics (microseconds) for a latency sample series.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct LatencySummary {
    pub p50: u64,
    pub p95: u64,
    pub p99: u64,
    pub max: u64,
    pub count: usize,
}

impl LatencySummary {
    #[must_use]
    pub fn from_samples(mut samples: Vec<u64>) -> Self {
        if samples.is_empty() {
            return Self {
                p50: 0,
                p95: 0,
                p99: 0,
                max: 0,
                count: 0,
            };
        }
        samples.sort_unstable();
        Self {
            p50: percentile_sorted(&samples, 50),
            p95: percentile_sorted(&samples, 95),
            p99: percentile_sorted(&samples, 99),
            max: *samples.last().unwrap_or(&0),
            count: samples.len(),
        }
    }
}

fn percentile_sorted(sorted: &[u64], pct: usize) -> u64 {
    let len = sorted.len();
    if len == 0 {
        return 0;
    }
    let idx = (len * pct).div_ceil(100).saturating_sub(1).min(len - 1);
    sorted[idx]
}

/// Structured JSONL benchmark record matching `benchmarks/results.jsonl` conventions.
#[derive(Clone, Debug, Serialize)]
pub struct PifsLoadReport {
    pub timestamp_unix_s: u64,
    pub scenario: &'static str,
    pub bytes_mib: u64,
    pub pace_mbps: u64,
    pub idle_vo_us: LatencySummary,
    pub eager_load_vo_us: Option<LatencySummary>,
    pub eager_p95_delta_us: Option<i64>,
    pub eager_transfer_ms: Option<f64>,
    pub eager_throughput_mib_s: Option<f64>,
    pub lazy_metadata_bytes: Option<u64>,
    pub lazy_first_4k_us: Option<u64>,
    pub lazy_p50_4k_us: Option<u64>,
    pub lazy_p95_4k_us: Option<u64>,
    pub ratchet_pass: bool,
}

/// RAII temporary directory guard removed unconditionally on drop.
struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Result<Self, String> {
        let seq = NEXT_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("plugged-in-pifs-bench-{pid}-{seq}-{tag}"));
        fs::create_dir_all(&path)
            .map_err(|e| format!("failed to create temp dir '{}': {e}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o700));
        }
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[inline]
const fn deterministic_byte(offset: u64) -> u8 {
    let mut z = offset.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    ((z ^ (z >> 31)) & 0xFF) as u8
}

fn verify_deterministic_chunk(offset: u64, chunk: &[u8]) -> Result<(), String> {
    for (j, byte) in chunk.iter().enumerate() {
        let pos = offset.wrapping_add(j as u64);
        let expected = deterministic_byte(pos);
        if *byte != expected {
            return Err(format!(
                "lazy read_range data mismatch at offset={pos}: got {byte:#x}, expected {expected:#x}"
            ));
        }
    }
    Ok(())
}

fn write_deterministic_file(path: &Path, total_bytes: u64) -> Result<(), String> {
    let mut file =
        File::create(path).map_err(|e| format!("failed to create '{}': {e}", path.display()))?;
    let chunk_cap = (MIB as usize).min(total_bytes as usize).max(1);
    let mut buf = vec![0u8; chunk_cap];
    let mut written: u64 = 0;
    while written < total_bytes {
        let to_write = ((total_bytes - written) as usize).min(chunk_cap);
        for (i, slot) in buf[..to_write].iter_mut().enumerate() {
            *slot = deterministic_byte(written + i as u64);
        }
        file.write_all(&buf[..to_write])
            .map_err(|e| format!("failed to write '{}': {e}", path.display()))?;
        written += to_write as u64;
    }
    file.flush()
        .map_err(|e| format!("failed to flush '{}': {e}", path.display()))?;
    Ok(())
}

fn build_pacing_config(pace_mbps: u64) -> PifsPacingConfig {
    if pace_mbps == 0 {
        PifsPacingConfig::unpaced()
    } else {
        PifsPacingConfig {
            max_chunk_bytes: PIFS_DEFAULT_PACED_CHUNK_BYTES,
            max_bytes_per_sec: pace_mbps.saturating_mul(MIB),
            burst_bytes: PIFS_DEFAULT_BURST_BYTES,
            yield_every_chunks: 1,
        }
    }
}

async fn loopback_pair() -> Result<(PeerSession, PeerSession), String> {
    let server = QuicPeer::bind_with_traffic_class(
        "127.0.0.1:0".parse().expect("valid addr"),
        PathKind::DirectLan,
        TrafficClass::InteractiveVoice,
    )
    .map_err(|e| format!("bind loopback server: {e}"))?;
    let addr = server
        .local_addr()
        .map_err(|e| format!("server local_addr: {e}"))?;
    let client = QuicPeer::bind_with_traffic_class(
        "127.0.0.1:0".parse().expect("valid addr"),
        PathKind::DirectLan,
        TrafficClass::InteractiveVoice,
    )
    .map_err(|e| format!("bind loopback client: {e}"))?;
    let srv_task = tokio::spawn(async move {
        server
            .accept()
            .await
            .map_err(|e| format!("server accept: {e}"))?
            .ok_or_else(|| "server endpoint closed before accept".to_string())
    });
    let cli = client
        .connect(addr, PathKind::DirectLan)
        .await
        .map_err(|e| format!("client connect: {e}"))?;
    let srv = srv_task
        .await
        .map_err(|e| format!("server accept task panicked: {e}"))??;
    Ok((cli, srv))
}

fn spawn_clkp_echo_task(
    srv: PeerSession,
    mut stop_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                changed = stop_rx.changed() => {
                    if changed.is_err() || *stop_rx.borrow() {
                        break;
                    }
                }
                res = srv.recv_raw_datagram() => {
                    match res {
                        Ok(dgram) if dgram.len() >= 12 && dgram[0..4] == MAGIC_CLKP => {
                            let mut reply = [0u8; 20];
                            reply[0..4].copy_from_slice(&MAGIC_CLKR);
                            reply[4..12].copy_from_slice(&dgram[4..12]);
                            let _ = srv.send_raw_datagram(Bytes::copy_from_slice(&reply));
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
            }
        }
    })
}

async fn send_and_wait_clkp(cli: &PeerSession, seq: u64) -> Result<u64, String> {
    let sent = Instant::now();
    let seq_bytes = seq.to_le_bytes();
    let mut probe = [0u8; 12];
    probe[0..4].copy_from_slice(&MAGIC_CLKP);
    probe[4..12].copy_from_slice(&seq_bytes);
    cli.send_raw_datagram(Bytes::copy_from_slice(&probe))
        .map_err(|e| format!("send CLKP probe seq={seq}: {e}"))?;
    loop {
        let reply = tokio::time::timeout(Duration::from_secs(2), cli.recv_raw_datagram())
            .await
            .map_err(|_| format!("CLKP echo timed out seq={seq}"))?
            .map_err(|e| format!("recv CLKR reply seq={seq}: {e}"))?;
        if reply.len() >= 12 && reply[0..4] == MAGIC_CLKR && reply[4..12] == seq_bytes {
            return Ok(sent.elapsed().as_micros() as u64);
        }
    }
}

async fn run_idle_vo_probes(
    cli: &PeerSession,
    probe_count: usize,
    interval: Duration,
) -> Result<LatencySummary, String> {
    let mut samples = Vec::with_capacity(probe_count);
    let mut next_tick = tokio::time::Instant::now();
    for seq in 0..probe_count {
        samples.push(send_and_wait_clkp(cli, seq as u64).await?);
        next_tick += interval;
        let now = tokio::time::Instant::now();
        if next_tick > now {
            tokio::time::sleep_until(next_tick).await;
        }
    }
    Ok(LatencySummary::from_samples(samples))
}

async fn run_vo_probes_until(
    cli: &PeerSession,
    interval: Duration,
    stop: &AtomicBool,
    seq_start: u64,
) -> Result<Vec<u64>, String> {
    let mut samples = Vec::with_capacity(128);
    let mut next_tick = tokio::time::Instant::now();
    let mut seq = seq_start;
    while !stop.load(Ordering::Acquire) || samples.is_empty() {
        samples.push(send_and_wait_clkp(cli, seq).await?);
        seq = seq.wrapping_add(1);
        next_tick += interval;
        let now = tokio::time::Instant::now();
        if next_tick > now {
            tokio::time::sleep_until(next_tick).await;
        }
    }
    Ok(samples)
}

struct EagerOutcome {
    load_vo_us: LatencySummary,
    p95_delta_us: i64,
    transfer_ms: f64,
    throughput_mib_s: f64,
}

async fn run_eager_phase(
    cli: &PeerSession,
    srv: &PeerSession,
    file_path: &Path,
    total_bytes: u64,
    pace_mbps: u64,
    probe_interval: Duration,
    idle_vo_us: LatencySummary,
) -> Result<EagerOutcome, String> {
    let stage_dir = TempDirGuard::new("eager-stage")?;
    let mount_dir = TempDirGuard::new("eager-mount")?;
    let max_quota = total_bytes.saturating_mul(2);

    let policy = PifsPolicy {
        allow_input: true,
        is_capped_relay: false,
        max_quota_bytes: max_quota,
    };

    let stats = Arc::new(PinnedHostStats::new());
    let clamp = Arc::new(RelayClampGovernor::new(RelayFallbackPolicy::CappedRecovery));
    let mgr = Arc::new(HostPifsManager::new(
        HostPifsManagerConfig {
            staging_root: stage_dir.path().to_path_buf(),
            mount_root: mount_dir.path().to_path_buf(),
            max_quota_bytes: max_quota,
            mode_pref: TransferMode::EagerStream,
            publish_to_clipboard: false,
            rpc_timeout: PIFS_DEFAULT_RPC_TIMEOUT,
            allowed_capabilities: None,
        },
        Arc::clone(&stats),
    ));

    let received_bytes = Arc::new(AtomicU64::new(0));
    let received_notify = Arc::new(Notify::new());
    let received_bytes_cb = Arc::clone(&received_bytes);
    let received_notify_cb = Arc::clone(&received_notify);
    mgr.set_event_callback(Arc::new(move |ev| {
        if let IncomingPifsEvent::EagerReceived { total_bytes, .. } = ev {
            received_bytes_cb.store(total_bytes, Ordering::Release);
            received_notify_cb.notify_one();
        }
    }));

    let (stop_pifs_tx, stop_pifs_rx) = watch::channel(false);
    let host_cfg = mgr.host_pifs_config(true, false);
    let acceptor = tokio::spawn(run_host_pifs_acceptor(
        srv.clone(),
        true,
        clamp,
        host_cfg,
        stats,
        stop_pifs_rx,
    ));

    let mut all_samples = Vec::with_capacity(MIN_LOADED_VO_SAMPLES);
    let mut seq_start = IDLE_PROBE_COUNT as u64;
    let mut total_elapsed = Duration::ZERO;
    let mut total_transferred_bytes: u64 = 0;

    for _repeat in 0..MAX_EAGER_REPEATS {
        let catalog = PifsOfferCatalog::from_paths_with_options(
            std::slice::from_ref(&file_path.to_path_buf()),
            next_pifs_transfer_id(),
            DropOrigin::CanvasDrop,
            None,
            max_quota,
            false,
        )
        .map_err(|e| format!("build eager catalog: {e:?}"))?;

        let client_cfg = ClientPifsConfig {
            pacing: build_pacing_config(pace_mbps),
            ..ClientPifsConfig::default()
        };

        received_bytes.store(0, Ordering::Release);
        let transfer_done = Arc::new(AtomicBool::new(false));
        let transfer_done_flag = Arc::clone(&transfer_done);
        let pifs_fut = async move {
            let start = Instant::now();
            let res = send_file_offer_with_config(
                cli,
                &catalog,
                policy,
                client_cfg,
                PifsDirection::ViewerToHost,
                None,
                None,
            )
            .await;
            let elapsed = start.elapsed();
            transfer_done_flag.store(true, Ordering::Release);
            (res, elapsed)
        };
        let probe_fut = run_vo_probes_until(cli, probe_interval, &transfer_done, seq_start);

        let ((pifs_res, elapsed), round_samples) = tokio::join!(pifs_fut, probe_fut);
        let round_samples = round_samples?;
        match pifs_res.map_err(|e| format!("eager send_file_offer_with_config failed: {e:?}"))? {
            ClientPifsResult::EagerCompleted {
                total_bytes: sent_bytes,
                ..
            } => {
                if sent_bytes != total_bytes {
                    return Err(format!(
                        "eager transfer sent_bytes mismatch: got {sent_bytes}, expected {total_bytes}"
                    ));
                }
            }
            other => {
                return Err(format!("expected EagerCompleted, got {other:?}"));
            }
        }

        let rx_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while received_bytes.load(Ordering::Acquire) == 0 {
            let now = tokio::time::Instant::now();
            if now >= rx_deadline {
                break;
            }
            let _ = tokio::time::timeout_at(rx_deadline, received_notify.notified()).await;
        }
        let host_rx_bytes = received_bytes.load(Ordering::Acquire);
        if host_rx_bytes != total_bytes {
            return Err(format!(
                "host received byte count mismatch: got {host_rx_bytes}, expected {total_bytes}"
            ));
        }

        seq_start = seq_start.wrapping_add(round_samples.len() as u64);
        all_samples.extend(round_samples);
        total_elapsed = total_elapsed.saturating_add(elapsed);
        total_transferred_bytes = total_transferred_bytes.saturating_add(total_bytes);

        if all_samples.len() >= MIN_LOADED_VO_SAMPLES {
            break;
        }
    }

    let _ = stop_pifs_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), acceptor).await;
    mgr.clear_event_callback();
    mgr.teardown();

    let load_vo_us = LatencySummary::from_samples(all_samples);
    let transfer_ms = total_elapsed.as_secs_f64() * 1000.0;
    let throughput_mib_s = if transfer_ms > 0.0 {
        (total_transferred_bytes as f64 / MIB as f64) / (transfer_ms / 1000.0)
    } else {
        0.0
    };
    let p95_delta_us = load_vo_us.p95 as i64 - idle_vo_us.p95 as i64;

    Ok(EagerOutcome {
        load_vo_us,
        p95_delta_us,
        transfer_ms,
        throughput_mib_s,
    })
}

struct LazyOutcome {
    metadata_bytes: u64,
    first_4k_us: u64,
    p50_4k_us: u64,
    p95_4k_us: u64,
}

async fn run_lazy_phase(file_path: &Path, total_bytes: u64) -> Result<LazyOutcome, String> {
    let stage_dir = TempDirGuard::new("lazy-stage")?;
    let max_quota = total_bytes.saturating_mul(2);

    let (cli, srv) = loopback_pair().await?;

    let catalog = PifsOfferCatalog::from_paths_with_options(
        std::slice::from_ref(&file_path.to_path_buf()),
        next_pifs_transfer_id(),
        DropOrigin::CanvasDrop,
        None,
        max_quota,
        true,
    )
    .map_err(|e| format!("build lazy catalog: {e:?}"))?;

    let policy = PifsPolicy {
        allow_input: true,
        is_capped_relay: false,
        max_quota_bytes: max_quota,
    };

    let (fs_tx, fs_rx) = oneshot::channel::<Arc<PifsRemoteLazyFs>>();
    let fs_tx_cell = Arc::new(Mutex::new(Some(fs_tx)));
    let fs_tx_cb = Arc::clone(&fs_tx_cell);
    let host_cfg = HostPifsConfig {
        staging_root: stage_dir.path().to_path_buf(),
        max_quota_bytes: max_quota,
        mode_pref: TransferMode::LazyMount,
        allow_input: true,
        relay_in_use: false,
        rpc_timeout: PIFS_DEFAULT_RPC_TIMEOUT,
        allowed_capabilities: None,
        on_drop: Some(Arc::new(move |outcome| {
            if let IncomingPifsOutcome::Lazy { fs, .. } = outcome
                && let Some(tx) = fs_tx_cb
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
            {
                let _ = tx.send(fs);
            }
        })),
    };

    let stats = Arc::new(PinnedHostStats::new());
    let clamp = Arc::new(RelayClampGovernor::new(RelayFallbackPolicy::CappedRecovery));
    let (stop_lazy_tx, stop_lazy_rx) = watch::channel(false);
    let acceptor = tokio::spawn(run_host_pifs_acceptor(
        srv.clone(),
        true,
        clamp,
        host_cfg,
        stats,
        stop_lazy_rx,
    ));

    let tx_before_offer = cli.stats().udp_tx.bytes;
    let lazy_handle = match send_file_offer_with_config(
        &cli,
        &catalog,
        policy,
        ClientPifsConfig::default(),
        PifsDirection::ViewerToHost,
        None,
        None,
    )
    .await
    .map_err(|e| format!("lazy send_file_offer_with_config failed: {e:?}"))?
    {
        ClientPifsResult::LazyMountActive { handle, .. } => handle,
        other => return Err(format!("expected LazyMountActive, got {other:?}")),
    };

    let remote_fs = tokio::time::timeout(Duration::from_secs(5), fs_rx)
        .await
        .map_err(|_| "timed out waiting for PifsRemoteLazyFs".to_string())?
        .map_err(|_| "PifsRemoteLazyFs oneshot closed".to_string())?;

    // Measure sender + receiver wire bytes strictly across `readdir` + `stat`.
    let stats_before_meta = cli.stats();
    let meta_before_bytes = stats_before_meta
        .udp_tx
        .bytes
        .saturating_add(stats_before_meta.udp_rx.bytes);

    let fs_meta = Arc::clone(&remote_fs);
    let file_handle = tokio::task::spawn_blocking(move || -> Result<u64, String> {
        let entries = fs_meta
            .readdir(LAZY_FS_ROOT_HANDLE)
            .map_err(|e| format!("lazy readdir failed: {e:?}"))?;
        if entries.len() != 1 {
            return Err(format!("expected 1 lazy entry, got {}", entries.len()));
        }
        let st = fs_meta
            .stat(entries[0].handle)
            .map_err(|e| format!("lazy stat failed: {e:?}"))?;
        if st.size_bytes != total_bytes {
            return Err(format!(
                "lazy stat size mismatch: got {}, expected {total_bytes}",
                st.size_bytes
            ));
        }
        Ok(entries[0].handle)
    })
    .await
    .map_err(|e| format!("lazy metadata task panicked: {e}"))??;

    let stats_after_meta = cli.stats();
    let meta_after_bytes = stats_after_meta
        .udp_tx
        .bytes
        .saturating_add(stats_after_meta.udp_rx.bytes);
    let metadata_bytes = meta_after_bytes.saturating_sub(meta_before_bytes);
    let offer_to_meta_tx_bytes = stats_after_meta
        .udp_tx
        .bytes
        .saturating_sub(tx_before_offer);
    if offer_to_meta_tx_bytes >= LAZY_METADATA_WIRE_CEILING_BYTES {
        return Err(format!(
            "lazy metadata fetched unexpected file bytes: offer->meta tx={offer_to_meta_tx_bytes}B"
        ));
    }

    // Run 64 sparse 4 KiB `read_range` calls across the entire file.
    let fs_reads = Arc::clone(&remote_fs);
    let read_latencies_us = tokio::task::spawn_blocking(move || -> Result<Vec<u64>, String> {
        let max_offset = total_bytes.saturating_sub(LAZY_SPARSE_READ_LEN as u64);
        let mut latencies = Vec::with_capacity(LAZY_SPARSE_READ_COUNT);
        for i in 0..LAZY_SPARSE_READ_COUNT {
            let offset = if LAZY_SPARSE_READ_COUNT > 1 {
                (max_offset * i as u64) / (LAZY_SPARSE_READ_COUNT as u64 - 1)
            } else {
                0
            };
            let t0 = Instant::now();
            let chunk = fs_reads
                .read_range(file_handle, offset, LAZY_SPARSE_READ_LEN as u32)
                .map_err(|e| format!("lazy read_range offset={offset} failed: {e:?}"))?;
            let us = t0.elapsed().as_micros() as u64;
            if chunk.len() != LAZY_SPARSE_READ_LEN {
                return Err(format!(
                    "lazy read_range len mismatch at offset={offset}: got {}",
                    chunk.len()
                ));
            }
            verify_deterministic_chunk(offset, &chunk)?;
            latencies.push(us);
        }
        Ok(latencies)
    })
    .await
    .map_err(|e| format!("lazy read task panicked: {e}"))??;

    // Confirm lazy mode never populated eager staging.
    let staged_count = fs::read_dir(stage_dir.path())
        .map_err(|e| format!("read lazy staging dir: {e}"))?
        .count();
    if staged_count != 0 {
        return Err(format!(
            "lazy mode unexpectedly populated staging dir with {staged_count} entries"
        ));
    }

    let first_4k_us = *read_latencies_us.first().unwrap_or(&0);
    let read_summary = LatencySummary::from_samples(read_latencies_us);

    remote_fs.revoke();
    lazy_handle.revoke();
    let _ = tokio::time::timeout(Duration::from_secs(2), lazy_handle.wait_closed()).await;
    let _ = stop_lazy_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), acceptor).await;
    drop(remote_fs);
    cli.close();
    srv.close();

    Ok(LazyOutcome {
        metadata_bytes,
        first_4k_us,
        p50_4k_us: read_summary.p50,
        p95_4k_us: read_summary.p95,
    })
}

/// Execute the full `PIFS`-under-load benchmark and return a structured report.
pub async fn run_pifs_load_bench(cfg: &PifsBenchConfig) -> Result<PifsLoadReport, String> {
    let total_bytes = cfg.bytes_mib.saturating_mul(MIB);
    let probe_interval = Duration::from_millis(cfg.probe_interval_ms);

    let src_dir = TempDirGuard::new("src")?;
    let file_path = src_dir
        .path()
        .join(format!("pifs-bench-{}mib.bin", cfg.bytes_mib));
    let file_path_gen = file_path.clone();
    tokio::task::spawn_blocking(move || write_deterministic_file(&file_path_gen, total_bytes))
        .await
        .map_err(|e| format!("synthetic file generation panicked: {e}"))??;

    let (cli, srv) = loopback_pair().await?;
    let (stop_echo_tx, stop_echo_rx) = watch::channel(false);
    let echo_task = spawn_clkp_echo_task(srv.clone(), stop_echo_rx);

    let idle_vo_us = run_idle_vo_probes(&cli, IDLE_PROBE_COUNT, probe_interval).await?;

    let eager = if cfg.mode.run_eager() {
        Some(
            run_eager_phase(
                &cli,
                &srv,
                &file_path,
                total_bytes,
                cfg.pace_mbps,
                probe_interval,
                idle_vo_us,
            )
            .await?,
        )
    } else {
        None
    };

    let _ = stop_echo_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), echo_task).await;
    cli.close();
    srv.close();

    let lazy = if cfg.mode.run_lazy() {
        Some(run_lazy_phase(&file_path, total_bytes).await?)
    } else {
        None
    };

    let mut ratchet_pass = true;
    if let Some(ref e) = eager {
        let delta_ok = e.p95_delta_us <= cfg.p95_delta_budget_us as i64;
        let tp_ok = e.throughput_mib_s >= cfg.min_throughput_mib_s;
        let samples_ok = e.load_vo_us.count >= MIN_LOADED_VO_SAMPLES;
        ratchet_pass = ratchet_pass && delta_ok && tp_ok && samples_ok;
    }
    if let Some(ref l) = lazy {
        ratchet_pass = ratchet_pass && l.metadata_bytes < LAZY_METADATA_WIRE_CEILING_BYTES;
    }

    let timestamp_unix_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());

    Ok(PifsLoadReport {
        timestamp_unix_s,
        scenario: "pifs_under_load",
        bytes_mib: cfg.bytes_mib,
        pace_mbps: cfg.pace_mbps,
        idle_vo_us,
        eager_load_vo_us: eager.as_ref().map(|e| e.load_vo_us),
        eager_p95_delta_us: eager.as_ref().map(|e| e.p95_delta_us),
        eager_transfer_ms: eager.as_ref().map(|e| e.transfer_ms),
        eager_throughput_mib_s: eager.as_ref().map(|e| e.throughput_mib_s),
        lazy_metadata_bytes: lazy.as_ref().map(|l| l.metadata_bytes),
        lazy_first_4k_us: lazy.as_ref().map(|l| l.first_4k_us),
        lazy_p50_4k_us: lazy.as_ref().map(|l| l.p50_4k_us),
        lazy_p95_4k_us: lazy.as_ref().map(|l| l.p95_4k_us),
        ratchet_pass,
    })
}

fn print_report_table(report: &PifsLoadReport, cfg: &PifsBenchConfig) {
    let pacing_label = if report.pace_mbps == 0 {
        "unpaced (0 MiB/s)".to_string()
    } else {
        format!("{} MiB/s", report.pace_mbps)
    };
    println!("=== plugged-in PIFS-Under-Load Benchmark ===");
    println!(
        "Size: {} MiB | Mode: {:?} | Pacing: {} | Probe interval: {} ms",
        report.bytes_mib, cfg.mode, pacing_label, cfg.probe_interval_ms
    );
    println!("------------------------------------------------------------------------");
    println!(
        "Idle VO RTT (us)        : p50={:<6} p95={:<6} p99={:<6} max={:<6} n={}",
        report.idle_vo_us.p50,
        report.idle_vo_us.p95,
        report.idle_vo_us.p99,
        report.idle_vo_us.max,
        report.idle_vo_us.count
    );
    if let (Some(load), Some(delta), Some(ms), Some(mib_s)) = (
        report.eager_load_vo_us,
        report.eager_p95_delta_us,
        report.eager_transfer_ms,
        report.eager_throughput_mib_s,
    ) {
        println!(
            "Eager load VO RTT (us)  : p50={:<6} p95={:<6} p99={:<6} max={:<6} n={}",
            load.p50, load.p95, load.p99, load.max, load.count
        );
        println!(
            "Eager delta / rate      : p95_delta={:+} us (budget <= {} us) | time={:.2} ms | rate={:.2} MiB/s (min >= {:.2})",
            delta, cfg.p95_delta_budget_us, ms, mib_s, cfg.min_throughput_mib_s
        );
    }
    if let (Some(meta_b), Some(first_us), Some(p50_us), Some(p95_us)) = (
        report.lazy_metadata_bytes,
        report.lazy_first_4k_us,
        report.lazy_p50_4k_us,
        report.lazy_p95_4k_us,
    ) {
        println!(
            "Lazy metadata + 64x4KiB : meta_wire={} B (0 content B) | first={} us | p50={} us | p95={} us",
            meta_b, first_us, p50_us, p95_us
        );
    }
    println!(
        "Ratchet                 : {} (enforce={})",
        if report.ratchet_pass { "PASS" } else { "FAIL" },
        cfg.enforce_ratchet
    );
}

fn append_jsonl_report(path: &Path, report: &PifsLoadReport) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create json-out parent '{}': {e}", parent.display()))?;
    }
    let mut line =
        serde_json::to_string(report).map_err(|e| format!("serialize JSONL report: {e}"))?;
    line.push('\n');
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("open json-out '{}': {e}", path.display()))?;
    file.write_all(line.as_bytes())
        .map_err(|e| format!("write json-out '{}': {e}", path.display()))?;
    Ok(())
}

/// CLI entrypoint for `plugged-in-bench pifs-load`.
pub fn run_pifs_load_cli(args: &[String]) -> Result<i32, String> {
    let cfg = PifsBenchConfig::parse_args(args)?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .map_err(|e| format!("build tokio runtime: {e}"))?;
    let report = rt.block_on(run_pifs_load_bench(&cfg))?;
    print_report_table(&report, &cfg);
    if let Some(ref out_path) = cfg.json_out {
        append_jsonl_report(out_path, &report)?;
    }
    if cfg.enforce_ratchet && !report.ratchet_pass {
        Ok(1)
    } else {
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latency_summary_percentiles_and_empty() {
        let empty = LatencySummary::from_samples(Vec::new());
        assert_eq!(
            empty,
            LatencySummary {
                p50: 0,
                p95: 0,
                p99: 0,
                max: 0,
                count: 0,
            }
        );

        let single = LatencySummary::from_samples(vec![42]);
        assert_eq!(single.p50, 42);
        assert_eq!(single.p95, 42);
        assert_eq!(single.p99, 42);
        assert_eq!(single.max, 42);
        assert_eq!(single.count, 1);

        let mut samples: Vec<u64> = (1..=101).collect();
        samples.reverse();
        let summary = LatencySummary::from_samples(samples);
        assert_eq!(summary.p50, 51);
        assert_eq!(summary.p95, 96);
        assert_eq!(summary.p99, 100);
        assert_eq!(summary.max, 101);
        assert_eq!(summary.count, 101);

        // Verify nearest-rank ceil rounding on 1..=10 (where floor differs for p95/p99).
        let ten = LatencySummary::from_samples((1..=10).rev().collect());
        assert_eq!(ten.p50, 5);
        assert_eq!(ten.p95, 10);
        assert_eq!(ten.p99, 10);
        assert_eq!(ten.max, 10);
        assert_eq!(ten.count, 10);
    }

    #[test]
    fn deterministic_chunk_rejects_displaced_offsets() {
        let base_offset: u64 = 12_345;
        let chunk: Vec<u8> = (0..LAZY_SPARSE_READ_LEN as u64)
            .map(|i| deterministic_byte(base_offset + i))
            .collect();
        assert!(verify_deterministic_chunk(base_offset, &chunk).is_ok());
        assert!(
            verify_deterministic_chunk(base_offset + 4096, &chunk).is_err(),
            "chunk shifted by +4096 must fail verification"
        );
        assert!(
            verify_deterministic_chunk(base_offset + 65_536, &chunk).is_err(),
            "chunk shifted by +65536 must fail verification"
        );
    }

    #[test]
    fn parse_args_defaults_and_overrides() {
        let defaults = PifsBenchConfig::parse_args(&[]).unwrap();
        assert_eq!(defaults.bytes_mib, 32);
        assert_eq!(defaults.mode, PifsBenchMode::Both);
        assert_eq!(defaults.pace_mbps, 48);
        assert_eq!(defaults.probe_interval_ms, 1);
        assert_eq!(defaults.p95_delta_budget_us, 1500);
        assert_eq!(defaults.min_throughput_mib_s, 10.0);
        assert!(!defaults.enforce_ratchet);
        assert!(defaults.json_out.is_none());

        let args: Vec<String> = [
            "--bytes-mib",
            "16",
            "--mode",
            "eager",
            "--pace-mbps",
            "0",
            "--probe-interval-ms",
            "2",
            "--p95-delta-budget-us",
            "2500",
            "--min-throughput-mib-s",
            "25.5",
            "--enforce-ratchet",
            "--json-out",
            "/tmp/pifs-test.jsonl",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let parsed = PifsBenchConfig::parse_args(&args).unwrap();
        assert_eq!(parsed.bytes_mib, 16);
        assert_eq!(parsed.mode, PifsBenchMode::Eager);
        assert_eq!(parsed.pace_mbps, 0);
        assert_eq!(parsed.probe_interval_ms, 2);
        assert_eq!(parsed.p95_delta_budget_us, 2500);
        assert!((parsed.min_throughput_mib_s - 25.5).abs() < f64::EPSILON);
        assert!(parsed.enforce_ratchet);
        assert_eq!(
            parsed.json_out.as_deref(),
            Some(Path::new("/tmp/pifs-test.jsonl"))
        );
    }

    #[test]
    fn parse_args_rejects_invalid_inputs() {
        for bad in [
            vec!["--bytes-mib", "0"],
            vec!["--bytes-mib", "513"],
            vec!["--mode", "turbo"],
            vec!["--probe-interval-ms", "0"],
            vec!["--min-throughput-mib-s", "-1.0"],
            vec!["--min-throughput-mib-s", "NaN"],
            vec!["--unknown-flag"],
            vec!["--json-out"],
        ] {
            let owned: Vec<String> = bad.into_iter().map(String::from).collect();
            assert!(
                PifsBenchConfig::parse_args(&owned).is_err(),
                "expected error for {owned:?}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn end_to_end_4mib_loopback_both_modes() {
        let cfg = PifsBenchConfig {
            bytes_mib: 4,
            mode: PifsBenchMode::Both,
            pace_mbps: 48,
            probe_interval_ms: 1,
            p95_delta_budget_us: 200_000,
            min_throughput_mib_s: 0.5,
            enforce_ratchet: false,
            json_out: None,
        };
        let report = run_pifs_load_bench(&cfg).await.expect("4 MiB bench");
        assert_eq!(report.scenario, "pifs_under_load");
        assert_eq!(report.bytes_mib, 4);
        assert_eq!(report.pace_mbps, 48);
        assert_eq!(report.idle_vo_us.count, IDLE_PROBE_COUNT);
        assert!(
            report
                .eager_load_vo_us
                .is_some_and(|s| s.count >= MIN_LOADED_VO_SAMPLES)
        );
        assert!(report.eager_transfer_ms.is_some_and(|ms| ms > 0.0));
        assert!(report.eager_throughput_mib_s.is_some_and(|r| r > 0.0));
        assert!(
            report
                .lazy_metadata_bytes
                .is_some_and(|b| b < LAZY_METADATA_WIRE_CEILING_BYTES)
        );
        assert!(report.lazy_first_4k_us.is_some());
        assert!(report.lazy_p50_4k_us.is_some());
        assert!(report.lazy_p95_4k_us.is_some());
        let json = serde_json::to_string(&report).expect("serialize report");
        assert!(json.contains("\"scenario\":\"pifs_under_load\""));
        assert!(json.contains("\"idle_vo_us\""));
        assert!(json.contains("\"eager_load_vo_us\""));
        assert!(json.contains("\"lazy_metadata_bytes\""));
    }
}
