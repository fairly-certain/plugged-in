//! Deterministic, runtime-safe live stress-test engine and flight-recorder bundle export.
//!
//! - [`StressController`]: in-process netem fault injection (drop rate in basis points
//!   `0..=1000` = `0.0..=10.0 %`, burst jitter `0..=100 ms`, and simulated path-tier masking),
//!   plus an encoder sweep driver (bitrate ceiling `1.5 -> 50 Mbps`, `30 <-> 60 <-> 120 Hz`,
//!   periodic keyframe storm). Disarmed by default: the per-packet hot path pays a single
//!   relaxed atomic bool load ([`StressController::is_armed`]) and nothing else.
//! - [`WaterfallRecorder`]: bounded 10 Hz [`WaterfallSnapshot`] ring.
//! - [`export_flight_recorder_bundle_json`]: ratchet-compatible JSON bundle matching
//!   `plugged-in-bench` / `benchmarks/SCHEMA.md` (`schema_version: 1`).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use plugged_in_protocol::{CarrierTier, NetworkPath, StressDirective, StressPreset};
use serde::{Deserialize, Serialize};

use crate::telemetry::TraceEvent;
use crate::telemetry_hub::TelemetryHub;

/// Maximum netem drop rate in basis points (`1000` = `10.0 %`).
pub const MAX_DROP_RATE_BPS: u32 = 1000;
/// Maximum netem burst jitter.
pub const MAX_BURST_JITTER_MS: u32 = 100;
/// Waterfall sampling cadence (10 Hz).
pub const WATERFALL_INTERVAL_US: u64 = 100_000;
/// Waterfall ring capacity (60 s at 10 Hz).
pub const WATERFALL_CAPACITY: usize = 600;
/// Dwell time per `path_roam` mask step.
pub const PATH_ROAM_STEP_US: u64 = 2_000_000;
/// Dwell time per `abr_keyframe_sweep` step.
pub const ABR_SWEEP_STEP_US: u64 = 1_000_000;

/// `path_roam` mask sequence: `DirectLan -> Tailscale -> IrohDirect -> IrohRelay`.
pub const PATH_ROAM_SEQUENCE: [CarrierTier; 4] = [
    CarrierTier::DirectLan,
    CarrierTier::TailscaleDirect,
    CarrierTier::IrohDirect,
    CarrierTier::IrohRelay {
        capped_recovery: true,
    },
];

/// `abr_keyframe_sweep` encoder ceilings (kbps) and frame rates.
pub const ABR_SWEEP_STEPS: [(u32, u16); 6] = [
    (1_500, 30),
    (5_000, 60),
    (15_000, 120),
    (30_000, 60),
    (50_000, 120),
    (1_500, 30),
];

const NO_MASK: u8 = 0xFF;

/// Netem fault configuration (clamped to safe bounds on arm).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NetemFaultConfig {
    /// Datagram drop probability in basis points (`0..=1000` = `0.0..=10.0 %`).
    pub drop_rate_bps: u32,
    /// Maximum uniformly-distributed burst jitter added to sends (`0..=100 ms`).
    pub burst_jitter_ms: u32,
    /// Force-mask the reported carrier tier (drives relay clamping / path-switch handling).
    pub mask_tier: Option<CarrierTier>,
}

impl NetemFaultConfig {
    /// Clamp to `drop <= 10 %` and `jitter <= 100 ms`.
    #[must_use]
    pub fn clamped(self) -> Self {
        Self {
            drop_rate_bps: self.drop_rate_bps.min(MAX_DROP_RATE_BPS),
            burst_jitter_ms: self.burst_jitter_ms.min(MAX_BURST_JITTER_MS),
            mask_tier: self.mask_tier,
        }
    }
}

/// Active stress stage (exported in every [`WaterfallSnapshot`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StressStage {
    #[default]
    Idle,
    Netem,
    PathRoam,
    #[serde(rename = "netem_loss_2pct")]
    NetemLoss2Pct,
    AbrKeyframeSweep,
    EncoderSweep,
}

impl StressStage {
    const fn to_u8(self) -> u8 {
        match self {
            Self::Idle => 0,
            Self::Netem => 1,
            Self::PathRoam => 2,
            Self::NetemLoss2Pct => 3,
            Self::AbrKeyframeSweep => 4,
            Self::EncoderSweep => 5,
        }
    }

    const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Netem,
            2 => Self::PathRoam,
            3 => Self::NetemLoss2Pct,
            4 => Self::AbrKeyframeSweep,
            5 => Self::EncoderSweep,
            _ => Self::Idle,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Netem => "netem",
            Self::PathRoam => "path_roam",
            Self::NetemLoss2Pct => "netem_loss_2pct",
            Self::AbrKeyframeSweep => "abr_keyframe_sweep",
            Self::EncoderSweep => "encoder_sweep",
        }
    }
}

/// Encoder sweep override published by an active sweep stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncoderSweepStep {
    pub max_bitrate_kbps: u32,
    pub fps: u16,
}

/// Rejection reason for a [`StressDirective`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StressError {
    /// The session lacks the `diagnostics_stress` / owner permission.
    Unauthorized,
}

impl std::fmt::Display for StressError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unauthorized => f.write_str(
                "stress directive refused: requires diagnostics_stress / owner permission",
            ),
        }
    }
}

impl std::error::Error for StressError {}

/// Serializable stress counters snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StressSnapshot {
    pub armed: bool,
    pub stage: StressStage,
    pub drop_rate_bps: u32,
    pub burst_jitter_ms: u32,
    pub mask_tier: Option<CarrierTier>,
    pub encoder_override: Option<EncoderSweepStep>,
    pub dropped: u64,
    pub delayed: u64,
    pub passed: u64,
    pub tier_switches: u64,
    pub keyframe_requests: u64,
    pub refused_directives: u64,
}

/// Process- or session-scoped stress controller (lock-free, allocation-free per packet).
#[derive(Debug)]
pub struct StressController {
    armed: AtomicBool,
    drop_rate_bps: AtomicU32,
    jitter_ms: AtomicU32,
    mask_tier: AtomicU8,
    stage: AtomicU8,
    stage_started_us: AtomicU64,
    rng: AtomicU64,
    override_kbps: AtomicU32,
    override_fps: AtomicU32,
    pending_keyframes: AtomicU64,
    dropped: AtomicU64,
    delayed: AtomicU64,
    passed: AtomicU64,
    tier_switches: AtomicU64,
    keyframe_requests: AtomicU64,
    refused_directives: AtomicU64,
}

impl Default for StressController {
    fn default() -> Self {
        Self::with_seed(0x5EED_57E5_5C0D_E001)
    }
}

impl StressController {
    /// Deterministic controller seeded for reproducible fault sequences.
    #[must_use]
    pub fn with_seed(seed: u64) -> Self {
        Self {
            armed: AtomicBool::new(false),
            drop_rate_bps: AtomicU32::new(0),
            jitter_ms: AtomicU32::new(0),
            mask_tier: AtomicU8::new(NO_MASK),
            stage: AtomicU8::new(StressStage::Idle.to_u8()),
            stage_started_us: AtomicU64::new(0),
            rng: AtomicU64::new(seed | 1),
            override_kbps: AtomicU32::new(0),
            override_fps: AtomicU32::new(0),
            pending_keyframes: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            delayed: AtomicU64::new(0),
            passed: AtomicU64::new(0),
            tier_switches: AtomicU64::new(0),
            keyframe_requests: AtomicU64::new(0),
            refused_directives: AtomicU64::new(0),
        }
    }

    /// Fresh shareable controller.
    #[must_use]
    pub fn new_shared() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Process-global controller used by FFI start/stop/preset entry points and by every
    /// [`crate::LegSession`] that was not given a session-scoped controller.
    #[must_use]
    pub fn global() -> &'static Arc<Self> {
        static GLOBAL: OnceLock<Arc<StressController>> = OnceLock::new();
        GLOBAL.get_or_init(StressController::new_shared)
    }

    /// Hot-path guard: one relaxed atomic load.
    #[inline]
    #[must_use]
    pub fn is_armed(&self) -> bool {
        self.armed.load(Ordering::Relaxed)
    }

    /// Arm netem fault injection with `cfg` (clamped).
    pub fn arm(&self, cfg: NetemFaultConfig) {
        self.arm_stage(cfg, StressStage::Netem, 0);
    }

    fn arm_stage(&self, cfg: NetemFaultConfig, stage: StressStage, now_us: u64) {
        let cfg = cfg.clamped();
        self.drop_rate_bps
            .store(cfg.drop_rate_bps, Ordering::Relaxed);
        self.jitter_ms.store(cfg.burst_jitter_ms, Ordering::Relaxed);
        self.set_mask(cfg.mask_tier);
        self.stage.store(stage.to_u8(), Ordering::Relaxed);
        self.stage_started_us.store(now_us, Ordering::Relaxed);
        self.armed.store(true, Ordering::Release);
    }

    fn set_mask(&self, tier: Option<CarrierTier>) {
        let code = tier.map_or(NO_MASK, CarrierTier::to_code);
        let prev = self.mask_tier.swap(code, Ordering::AcqRel);
        if prev != code && code != NO_MASK {
            self.tier_switches.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Start a built-in preset at `now_us` (monotonic microseconds).
    pub fn start_preset(&self, preset: StressPreset, now_us: u64) {
        match preset {
            StressPreset::PathRoam => self.arm_stage(
                NetemFaultConfig {
                    drop_rate_bps: 0,
                    burst_jitter_ms: 0,
                    mask_tier: Some(PATH_ROAM_SEQUENCE[0]),
                },
                StressStage::PathRoam,
                now_us,
            ),
            StressPreset::NetemLoss2Pct => self.arm_stage(
                NetemFaultConfig {
                    drop_rate_bps: 200,
                    burst_jitter_ms: 20,
                    mask_tier: None,
                },
                StressStage::NetemLoss2Pct,
                now_us,
            ),
            StressPreset::AbrKeyframeSweep => {
                self.arm_stage(
                    NetemFaultConfig::default(),
                    StressStage::AbrKeyframeSweep,
                    now_us,
                );
                self.apply_sweep_step(ABR_SWEEP_STEPS[0].0, ABR_SWEEP_STEPS[0].1, true);
            }
        }
    }

    fn apply_sweep_step(&self, kbps: u32, fps: u16, force_keyframe: bool) {
        self.override_kbps
            .store(kbps.clamp(1_500, 50_000), Ordering::Relaxed);
        self.override_fps
            .store(u32::from(fps.clamp(30, 120)), Ordering::Relaxed);
        if force_keyframe {
            self.pending_keyframes.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Disarm and clear every override (instant return to the zero-overhead path).
    pub fn stop(&self) {
        self.armed.store(false, Ordering::Release);
        self.drop_rate_bps.store(0, Ordering::Relaxed);
        self.jitter_ms.store(0, Ordering::Relaxed);
        self.mask_tier.store(NO_MASK, Ordering::Relaxed);
        self.override_kbps.store(0, Ordering::Relaxed);
        self.override_fps.store(0, Ordering::Relaxed);
        self.pending_keyframes.store(0, Ordering::Relaxed);
        self.stage
            .store(StressStage::Idle.to_u8(), Ordering::Relaxed);
    }

    /// Apply an authorized [`StressDirective`] (host-side `diagnostics_stress` / owner gate).
    pub fn apply_directive(
        &self,
        directive: StressDirective,
        authorized: bool,
        now_us: u64,
    ) -> Result<(), StressError> {
        if !authorized {
            self.refused_directives.fetch_add(1, Ordering::Relaxed);
            return Err(StressError::Unauthorized);
        }
        match directive {
            StressDirective::Start { preset } => self.start_preset(preset, now_us),
            StressDirective::EncoderSweep {
                max_bitrate_kbps,
                fps,
                force_keyframe,
            } => {
                if !self.is_armed() {
                    self.arm_stage(
                        NetemFaultConfig::default(),
                        StressStage::EncoderSweep,
                        now_us,
                    );
                }
                self.apply_sweep_step(max_bitrate_kbps, fps, force_keyframe);
            }
            StressDirective::Stop => self.stop(),
        }
        Ok(())
    }

    /// Advance time-driven presets (call at ~10 Hz from a session loop).
    pub fn tick(&self, now_us: u64) {
        if !self.is_armed() {
            return;
        }
        let started = self.stage_started_us.load(Ordering::Relaxed);
        let elapsed = now_us.saturating_sub(started);
        match self.stage() {
            StressStage::PathRoam => {
                let idx = (elapsed / PATH_ROAM_STEP_US) as usize % PATH_ROAM_SEQUENCE.len();
                self.set_mask(Some(PATH_ROAM_SEQUENCE[idx]));
            }
            StressStage::AbrKeyframeSweep => {
                let idx = (elapsed / ABR_SWEEP_STEP_US) as usize % ABR_SWEEP_STEPS.len();
                let (kbps, fps) = ABR_SWEEP_STEPS[idx];
                let prev_kbps = self.override_kbps.load(Ordering::Relaxed);
                let prev_fps = self.override_fps.load(Ordering::Relaxed);
                if prev_kbps != kbps || prev_fps != u32::from(fps) {
                    self.apply_sweep_step(kbps, fps, true);
                }
            }
            _ => {}
        }
    }

    /// Current stage.
    #[must_use]
    pub fn stage(&self) -> StressStage {
        StressStage::from_u8(self.stage.load(Ordering::Relaxed))
    }

    /// Masked carrier tier, if a path-tier mask is active.
    #[inline]
    #[must_use]
    pub fn masked_tier(&self) -> Option<CarrierTier> {
        if !self.is_armed() {
            return None;
        }
        let code = self.mask_tier.load(Ordering::Relaxed);
        (code != NO_MASK).then(|| CarrierTier::from_code(code))
    }

    /// Active encoder sweep override, if any.
    #[must_use]
    pub fn encoder_override(&self) -> Option<EncoderSweepStep> {
        if !self.is_armed() {
            return None;
        }
        let kbps = self.override_kbps.load(Ordering::Relaxed);
        let fps = self.override_fps.load(Ordering::Relaxed);
        (kbps > 0).then(|| EncoderSweepStep {
            max_bitrate_kbps: kbps,
            fps: u16::try_from(fps).unwrap_or(u16::MAX),
        })
    }

    /// Consume one pending keyframe-storm request.
    pub fn take_keyframe_request(&self) -> bool {
        let took = self
            .pending_keyframes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
            .is_ok();
        if took {
            self.keyframe_requests.fetch_add(1, Ordering::Relaxed);
        }
        took
    }

    fn next_random(&self) -> u64 {
        // xorshift64*: lock-free, deterministic per seed.
        let mut x = self.rng.load(Ordering::Relaxed);
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng.store(x, Ordering::Relaxed);
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Netem drop decision for one outgoing datagram (only call when [`Self::is_armed`]).
    pub fn should_drop(&self) -> bool {
        let rate = self.drop_rate_bps.load(Ordering::Relaxed);
        if rate == 0 {
            self.passed.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let drop = (self.next_random() % 10_000) < u64::from(rate);
        if drop {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        } else {
            self.passed.fetch_add(1, Ordering::Relaxed);
        }
        drop
    }

    /// Burst jitter for one outgoing datagram (only call when [`Self::is_armed`]).
    pub fn jitter_delay(&self) -> Option<Duration> {
        let max_ms = self.jitter_ms.load(Ordering::Relaxed);
        if max_ms == 0 {
            return None;
        }
        let us = self.next_random() % (u64::from(max_ms) * 1000 + 1);
        if us == 0 {
            return None;
        }
        self.delayed.fetch_add(1, Ordering::Relaxed);
        Some(Duration::from_micros(us))
    }

    /// Serializable counters snapshot.
    #[must_use]
    pub fn snapshot(&self) -> StressSnapshot {
        StressSnapshot {
            armed: self.is_armed(),
            stage: self.stage(),
            drop_rate_bps: self.drop_rate_bps.load(Ordering::Relaxed),
            burst_jitter_ms: self.jitter_ms.load(Ordering::Relaxed),
            mask_tier: self.masked_tier(),
            encoder_override: self.encoder_override(),
            dropped: self.dropped.load(Ordering::Relaxed),
            delayed: self.delayed.load(Ordering::Relaxed),
            passed: self.passed.load(Ordering::Relaxed),
            tier_switches: self.tier_switches.load(Ordering::Relaxed),
            keyframe_requests: self.keyframe_requests.load(Ordering::Relaxed),
            refused_directives: self.refused_directives.load(Ordering::Relaxed),
        }
    }
}

/// Project a masked [`CarrierTier`] onto the canonical 6-state [`NetworkPath`].
#[must_use]
pub fn masked_network_path(tier: CarrierTier, underlying: NetworkPath) -> NetworkPath {
    match tier {
        CarrierTier::DirectLan => NetworkPath::DirectLan,
        CarrierTier::TailscaleDirect => NetworkPath::TailscaleDirect,
        CarrierTier::TailscaleRelay => NetworkPath::TailscaleDerp {
            region: "stress".into(),
        },
        CarrierTier::Idle => NetworkPath::Idle,
        CarrierTier::Unavailable => NetworkPath::Unavailable,
        CarrierTier::IrohDirect | CarrierTier::IrohRelay { .. } => underlying,
    }
}

/// One 10 Hz end-to-end latency waterfall sample.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct WaterfallSnapshot {
    pub ts_us: u64,
    pub encode_us: u32,
    pub wire_rtt_us: u32,
    pub decode_us: u32,
    pub present_to_vsync_us: u32,
    pub total_to_vsync_us: u32,
    pub bitrate_kbps: u32,
    pub fps: f32,
    pub dropped_frames: u64,
    pub picr_cursor_hz: f32,
    pub carrier_tier: CarrierTier,
    pub relayed_low_bandwidth: bool,
    pub active_stress_stage: StressStage,
}

/// Bounded 10 Hz waterfall ring (drops the oldest sample when full).
#[derive(Debug, Clone)]
pub struct WaterfallRecorder {
    samples: VecDeque<WaterfallSnapshot>,
    capacity: usize,
    last_ts_us: Option<u64>,
}

impl Default for WaterfallRecorder {
    fn default() -> Self {
        Self::with_capacity(WATERFALL_CAPACITY)
    }
}

impl WaterfallRecorder {
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            samples: VecDeque::with_capacity(capacity),
            capacity,
            last_ts_us: None,
        }
    }

    /// Record `sample` if at least 100 ms elapsed since the previous one (10 Hz gate).
    /// Returns `true` when recorded.
    pub fn record(&mut self, sample: WaterfallSnapshot) -> bool {
        if self
            .last_ts_us
            .is_some_and(|last| sample.ts_us.saturating_sub(last) < WATERFALL_INTERVAL_US)
        {
            return false;
        }
        if self.samples.len() == self.capacity {
            self.samples.pop_front();
        }
        self.last_ts_us = Some(sample.ts_us);
        self.samples.push_back(sample);
        true
    }

    #[must_use]
    pub fn latest(&self) -> Option<WaterfallSnapshot> {
        self.samples.back().copied()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.samples.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    #[must_use]
    pub fn to_vec(&self) -> Vec<WaterfallSnapshot> {
        self.samples.iter().copied().collect()
    }
}

/// Inputs for [`export_flight_recorder_bundle_json`].
#[derive(Debug, Clone, Default)]
pub struct FlightBundleInput<'a> {
    pub experiment_id: &'a str,
    pub session_id: Option<&'a str>,
    /// `"host"` or `"viewer"`.
    pub role: &'a str,
    pub dial_direction: &'a str,
    pub network_path: NetworkPath,
    pub carrier_tier: CarrierTier,
    pub waterfall: &'a [WaterfallSnapshot],
    pub stress: StressSnapshot,
    pub trace_events: &'a [TraceEvent],
    /// Number of stuck HID keys observed after teardown (`0` required).
    pub stuck_keys: u32,
    pub ts_unix_s: u64,
}

fn percentile(sorted: &[u32], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * pct).round() as usize;
    f64::from(sorted[idx.min(sorted.len() - 1)])
}

/// Serialize a `schema_version: 1` flight-recorder bundle (`SCHEMA.md` top-level fields plus
/// `waterfall`, `stress`, and `flight_recorder` arrays).
#[must_use]
pub fn export_flight_recorder_bundle_json(input: &FlightBundleInput<'_>) -> String {
    let mut totals: Vec<u32> = input
        .waterfall
        .iter()
        .map(|s| s.total_to_vsync_us)
        .collect();
    totals.sort_unstable();
    let dropped = input.waterfall.last().map_or(0, |s| s.dropped_frames);
    let frames: f64 = input
        .waterfall
        .iter()
        .map(|s| f64::from(s.fps) * (WATERFALL_INTERVAL_US as f64 / 1e6))
        .sum();
    let frame_drop_pct = if frames + dropped as f64 > 0.0 {
        dropped as f64 * 100.0 / (frames + dropped as f64)
    } else {
        0.0
    };
    let idle_kbps = input
        .waterfall
        .iter()
        .filter(|s| s.fps == 0.0)
        .map(|s| f64::from(s.bitrate_kbps))
        .fold(None::<f64>, |acc, v| Some(acc.map_or(v, |a| a.min(v))))
        .unwrap_or(0.0);
    let relayed_samples = input
        .waterfall
        .iter()
        .filter(|s| s.relayed_low_bandwidth)
        .count();
    let bundle = serde_json::json!({
        "schema_version": 1,
        "ts_unix_s": input.ts_unix_s,
        "experiment_id": input.experiment_id,
        "variable": "flight_recorder",
        "baseline_ref": serde_json::Value::Null,
        "class": "X",
        "role": input.role,
        "session_id": input.session_id,
        "dial_direction": input.dial_direction,
        "commits": { "plugged_in": env!("CARGO_PKG_VERSION") },
        "features": [],
        "network_path": input.network_path,
        "carrier_tier": input.carrier_tier,
        "carrier_tier_slug": input.carrier_tier.slug(),
        "runs": 1,
        "metrics": {
            "video_to_vsync_p50_ms": percentile(&totals, 0.50) / 1000.0,
            "video_to_vsync_p95_ms": percentile(&totals, 0.95) / 1000.0,
            "frame_drop_pct": frame_drop_pct,
            "idle_mbps": idle_kbps / 1000.0,
            "stuck_keys": input.stuck_keys,
            "hot_allocs": 0,
            "relayed_low_bandwidth_samples": relayed_samples,
        },
        "stress": input.stress,
        "waterfall": input.waterfall,
        "flight_recorder": input.trace_events,
        "verdict": "BASELINE",
    });
    serde_json::to_string(&bundle).unwrap_or_else(|_| "{}".to_owned())
}

/// Session-scoped flight recorder: [`TelemetryHub`] ring + 10 Hz waterfall + stress state.
#[derive(Debug)]
pub struct SessionFlightRecorder {
    hub: Arc<TelemetryHub>,
    waterfall: Mutex<WaterfallRecorder>,
    stress: Arc<StressController>,
    role: &'static str,
}

impl SessionFlightRecorder {
    /// Bounded in-memory recorder for `role` (`"host"` or `"viewer"`).
    #[must_use]
    pub fn new(role: &'static str, stress: Arc<StressController>) -> Self {
        Self {
            hub: Arc::new(TelemetryHub::in_memory()),
            waterfall: Mutex::new(WaterfallRecorder::default()),
            stress,
            role,
        }
    }

    /// Telemetry hub to pass to `PinnedHostConfig::telemetry` / viewer config.
    #[must_use]
    pub fn hub(&self) -> Arc<TelemetryHub> {
        Arc::clone(&self.hub)
    }

    #[must_use]
    pub fn stress(&self) -> &Arc<StressController> {
        &self.stress
    }

    /// Record a waterfall sample (10 Hz gated). Also advances time-driven stress presets.
    pub fn record_waterfall(&self, mut sample: WaterfallSnapshot) -> bool {
        self.stress.tick(sample.ts_us);
        sample.active_stress_stage = self.stress.stage();
        self.waterfall
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record(sample)
    }

    #[must_use]
    pub fn latest_waterfall(&self) -> Option<WaterfallSnapshot> {
        self.waterfall
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .latest()
    }

    /// Export the bundle JSON.
    #[must_use]
    pub fn export_bundle_json(
        &self,
        session_id: Option<&str>,
        network_path: NetworkPath,
        carrier_tier: CarrierTier,
        stuck_keys: u32,
    ) -> String {
        self.hub.flush_and_drain();
        let events = self.hub.flight_recorder().to_trace_events("export");
        let waterfall = self
            .waterfall
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .to_vec();
        let ts_unix_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        export_flight_recorder_bundle_json(&FlightBundleInput {
            experiment_id: "flight-recorder",
            session_id,
            role: self.role,
            dial_direction: "viewer_dials_host",
            network_path,
            carrier_tier,
            waterfall: &waterfall,
            stress: self.stress.snapshot(),
            trace_events: &events,
            stuck_keys,
            ts_unix_s,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netem_drop_rate_converges_and_is_clamped() {
        let s = StressController::with_seed(7);
        assert!(!s.is_armed());
        s.arm(NetemFaultConfig {
            drop_rate_bps: 5_000, // clamped to 1000 (10 %)
            burst_jitter_ms: 500, // clamped to 100 ms
            mask_tier: None,
        });
        let snap = s.snapshot();
        assert_eq!(snap.drop_rate_bps, 1000);
        assert_eq!(snap.burst_jitter_ms, 100);
        let drops = (0..100_000).filter(|_| s.should_drop()).count();
        assert!((9_000..=11_000).contains(&drops), "drops={drops}");
        for _ in 0..1000 {
            if let Some(d) = s.jitter_delay() {
                assert!(d <= Duration::from_millis(100));
            }
        }
        s.stop();
        assert!(!s.is_armed());
        assert_eq!(s.masked_tier(), None);
    }

    #[test]
    fn path_roam_cycles_all_four_tiers() {
        let s = StressController::with_seed(1);
        s.start_preset(StressPreset::PathRoam, 0);
        let mut seen = Vec::new();
        for step in 0..4u64 {
            s.tick(step * PATH_ROAM_STEP_US + 10);
            seen.push(s.masked_tier().expect("mask"));
        }
        assert_eq!(seen, PATH_ROAM_SEQUENCE.to_vec());
        assert!(s.snapshot().tier_switches >= 4);
        assert_eq!(s.stage(), StressStage::PathRoam);
    }

    #[test]
    fn abr_sweep_steps_bitrate_fps_and_keyframes_and_requires_authorization() {
        let s = StressController::with_seed(1);
        assert_eq!(
            s.apply_directive(
                StressDirective::Start {
                    preset: StressPreset::AbrKeyframeSweep
                },
                false,
                0
            ),
            Err(StressError::Unauthorized)
        );
        assert!(!s.is_armed());
        assert_eq!(s.snapshot().refused_directives, 1);
        s.apply_directive(
            StressDirective::Start {
                preset: StressPreset::AbrKeyframeSweep,
            },
            true,
            0,
        )
        .expect("authorized");
        let mut ceilings = Vec::new();
        let mut keyframes = 0;
        for step in 0..ABR_SWEEP_STEPS.len() as u64 {
            s.tick(step * ABR_SWEEP_STEP_US + 1);
            let o = s.encoder_override().expect("override");
            ceilings.push((o.max_bitrate_kbps, o.fps));
            while s.take_keyframe_request() {
                keyframes += 1;
            }
        }
        assert!(ceilings.contains(&(1_500, 30)));
        assert!(ceilings.contains(&(50_000, 120)));
        assert!(ceilings.iter().any(|(_, fps)| *fps == 60));
        assert!(keyframes >= 5, "keyframe storm: {keyframes}");
        s.apply_directive(StressDirective::Stop, true, 0)
            .expect("stop");
        assert_eq!(s.encoder_override(), None);
    }

    #[test]
    fn waterfall_is_10hz_bounded_and_bundle_matches_schema() {
        let mut w = WaterfallRecorder::with_capacity(5);
        for i in 0..20u64 {
            w.record(WaterfallSnapshot {
                ts_us: i * 50_000,
                total_to_vsync_us: 20_000 + (i as u32) * 100,
                fps: 60.0,
                bitrate_kbps: 1_200,
                carrier_tier: CarrierTier::IrohRelay {
                    capped_recovery: true,
                },
                relayed_low_bandwidth: true,
                ..WaterfallSnapshot::default()
            });
        }
        // 20 samples at 20 Hz -> 10 admitted at 10 Hz, ring keeps the last 5.
        assert_eq!(w.len(), 5);
        let samples = w.to_vec();
        assert!(
            samples
                .windows(2)
                .all(|p| p[1].ts_us - p[0].ts_us >= WATERFALL_INTERVAL_US)
        );

        let json = export_flight_recorder_bundle_json(&FlightBundleInput {
            experiment_id: "W6-stress",
            role: "viewer",
            dial_direction: "viewer_dials_host",
            network_path: NetworkPath::TailscaleDerp {
                region: "fra".into(),
            },
            carrier_tier: CarrierTier::IrohRelay {
                capped_recovery: true,
            },
            waterfall: &samples,
            ..FlightBundleInput::default()
        });
        let v: serde_json::Value = serde_json::from_str(&json).expect("valid json");
        for key in [
            "schema_version",
            "experiment_id",
            "variable",
            "baseline_ref",
            "class",
            "dial_direction",
            "commits",
            "features",
            "network_path",
            "runs",
            "metrics",
            "verdict",
        ] {
            assert!(v.get(key).is_some(), "missing SCHEMA.md key {key}");
        }
        assert_eq!(v["schema_version"], 1);
        assert_eq!(v["network_path"]["kind"], "tailscale_derp");
        assert_eq!(v["carrier_tier_slug"], "iroh_relay");
        assert_eq!(v["metrics"]["stuck_keys"], 0);
        assert_eq!(v["waterfall"].as_array().map(Vec::len), Some(5));
        assert_eq!(v["waterfall"][0]["relayed_low_bandwidth"], true);
    }

    #[test]
    fn session_flight_recorder_exports_bundle() {
        let rec = SessionFlightRecorder::new("host", StressController::new_shared());
        rec.stress().start_preset(StressPreset::NetemLoss2Pct, 0);
        assert!(rec.record_waterfall(WaterfallSnapshot {
            ts_us: 1,
            fps: 30.0,
            ..WaterfallSnapshot::default()
        }));
        assert_eq!(
            rec.latest_waterfall().map(|s| s.active_stress_stage),
            Some(StressStage::NetemLoss2Pct)
        );
        let json = rec.export_bundle_json(
            Some("scr-1"),
            NetworkPath::DirectLan,
            CarrierTier::DirectLan,
            0,
        );
        let v: serde_json::Value = serde_json::from_str(&json).expect("json");
        assert_eq!(v["role"], "host");
        assert_eq!(v["stress"]["stage"], "netem_loss_2pct");
        assert!(v["flight_recorder"].is_array());
    }
}
