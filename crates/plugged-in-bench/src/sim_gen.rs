//! Standalone 4-axis Domain-Randomized Network, Radio & Workload Simulator.
//!
//! Pure deterministic virtual-clock (`u64` microseconds, zero `Instant::now()`, zero sleep,
//! zero `unsafe`) simulator that:
//! 1. Procedurally generates reproducible 10 ms time-series scenarios across 4 orthogonal axes
//!    (Bottleneck & Queue, Radio & Packet Impairments, Host & Device State, User & Media Workload)
//!    spanning 7 real-world network archetypes grounded in macOS `en0`/`awdl0`, `mt7925e`,
//!    LTE/4G, elevator cliffs, and Tailscale DERP physics.
//! 2. Executes real production input-lane state machines (`TwoLanePacker`, `FocusStateMachine`,
//!    `ReceiverKeyState`, `SeqWindow`, `MouseAccumulator`) alongside a faithful virtual-clock
//!    `VirtualAbrV4` over a shared physical bottleneck queue with Gilbert-Elliott burst loss,
//!    periodic blackouts, and out-of-order packet reordering.
//! 3. Computes 50 ms hindsight-optimal lookahead oracle labels (`OracleStep`) for offline
//!    distillation / learned adaptation training.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashSet, VecDeque};

use plugged_in_core::{FocusStateMachine, TwoLanePacker};
use plugged_in_protocol::hid::{
    HidKey, KEY_A, KEY_C, KEY_LEFT_CTRL, KEY_LEFT_SHIFT, KEY_S, KEY_V, KEY_Z,
};
use plugged_in_protocol::{
    Edge, EdgeBarrierConfig, INPUT_EVENT_WIRE_LEN, InputEvent, InputKind, MouseAccumulator,
    PressedKeys, ReceiverKeyState, SeqWindow,
};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};

/// Resolution of every generated `ScenarioSpec` track (10 ms = 100 Hz).
const TICK_MS: u64 = 10;

/// Maximum interactive video stream demand (Mbps), matching `Fixed30Mbps` and `diagnose.rs`.
const MAX_VIDEO_MBPS: f64 = 30.0;
/// Minimum ABR video bitrate floor (Mbps), matching `diagnose.rs::VideoAbrV4`.
const MIN_VIDEO_MBPS: f64 = 0.75;
/// Typical QUIC video datagram payload slice size in bytes.
const VIDEO_SLICE_BYTES: usize = 1_104;
/// Virtual media send-buffer capacity for `VirtualAbrV4` (48 KB, matching `SessionRole::Media`).
const V4_MEDIA_BUF_BYTES: usize = 48 * 1024;
/// Backpressure threshold for `VirtualAbrV4` (24 KB free required, matching `diagnose.rs`).
const V4_MEDIA_BACKPRESSURE_FREE_BYTES: usize = 24 * 1024;
/// Receiver deadman watchdog timeout (500 ms).
const DEADMAN_TIMEOUT_US: u64 = 500_000;

/// Seven real-world link/radio regimes sampled by the domain-randomized generator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RegimeArchetype {
    GigabitLan,
    HomeWifi6Awdl,
    CafeWifiContended,
    Lte4g,
    ElevatorCliff,
    DerpRelay,
    MixedHybrid,
}

impl RegimeArchetype {
    /// Ordered list of all 7 supported archetypes.
    pub const ALL: [Self; 7] = [
        Self::GigabitLan,
        Self::HomeWifi6Awdl,
        Self::CafeWifiContended,
        Self::Lte4g,
        Self::ElevatorCliff,
        Self::DerpRelay,
        Self::MixedHybrid,
    ];

    /// Stable human- and CLI-readable name for this archetype.
    pub const fn name(self) -> &'static str {
        match self {
            Self::GigabitLan => "gigabit_lan",
            Self::HomeWifi6Awdl => "home_wifi6_awdl",
            Self::CafeWifiContended => "cafe_wifi_contended",
            Self::Lte4g => "lte_4g",
            Self::ElevatorCliff => "elevator_cliff",
            Self::DerpRelay => "derp_relay",
            Self::MixedHybrid => "mixed_hybrid",
        }
    }
}

/// Axis 1: Physical bottleneck capacity, competing cross-traffic, and router/cell queue budget.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct BottleneckTick {
    pub available_mbps: f64,
    pub competing_mbps: f64,
    pub queue_budget_ms: f64,
}

/// Axis 2: Radio propagation, jitter, Gilbert-Elliott burst loss, periodic blackouts,
/// reordering window, and WMM QoS distortion.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct RadioTick {
    pub base_one_way_ms: f64,
    pub jitter_ms: f64,
    pub loss_prob: f64,
    pub burst_stay: f64,
    pub blackout_ms: f64,
    pub reorder_window: u8,
    pub qos_vo_penalty_ms: f64,
    pub qos_be_bloat_ms: f64,
}

/// Axis 3: Host scheduler spikes, thermal encoder latency, sleep/roam blackholes, and power state.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct DeviceTick {
    pub sched_spike_ms: f64,
    pub encode_ms: f64,
    pub sleep_blackhole: bool,
    pub on_battery: bool,
}

/// Axis 4: User interactive & media workload (video activity, mouse rate, key chords, borders, clipboard).
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct WorkloadTick {
    pub video_active: bool,
    pub target_fps: u32,
    pub mouse_hz: u32,
    pub key_chord_burst: bool,
    pub border_transition: bool,
    pub clipboard_burst_kb: u32,
}

/// Complete deterministic 4-axis scenario specification sampled at `tick_ms = 10`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScenarioSpec {
    pub seed: u64,
    pub label: String,
    pub regime: RegimeArchetype,
    pub tick_ms: u64,
    pub duration_ms: u64,
    pub bottleneck: Vec<BottleneckTick>,
    pub radio: Vec<RadioTick>,
    pub device: Vec<DeviceTick>,
    pub workload: Vec<WorkloadTick>,
}

/// ABR controller policy evaluated inside [`run_scenario`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AbrPolicy {
    VirtualAbrV4,
    Fixed30Mbps,
}

impl AbrPolicy {
    /// Canonical static policy name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::VirtualAbrV4 => "VirtualAbrV4",
            Self::Fixed30Mbps => "Fixed30Mbps",
        }
    }
}

/// One 50 ms hindsight-oracle training step pairing an 18-float normalized observation vector
/// with lookahead-optimal control targets and step reward.
///
/// Layout of `state_vec: [f32; 18]` (matching `LEARNED-ADAPTATION.md` Section 3):
/// - `0`: `min_rtt_ms / 200.0` (`[0, 1]`)
/// - `1`: `ema_queue_ms / 200.0` (`[0, 1]`)
/// - `2`: `ema_jitter_ms / 100.0` (`[0, 1]`)
/// - `3`: `rtt_slope` (`(ema_queue - prev_ema_queue) / 50.0`, `[-1, 1]`)
/// - `4`: `silence_ms / 500.0` (`[0, 1]`)
/// - `5`: `input_recov_rate` (`[0, 1]`)
/// - `6`: `input_loss_rate` (`[0, 1]`)
/// - `7`: `vack_goodput_mbps / 30.0` (`[0, 1]`)
/// - `8`: `video_loss_pct / 100.0` (`[0, 1]`)
/// - `9`: `congestion_event_rate` (`[0, 1]`)
/// - `10`: `datagram_buf_free_ratio` (`[0, 1]`)
/// - `11`: `link_class_onehot[lan_wired]` (`0` or `1`)
/// - `12`: `link_class_onehot[lan_wifi]` (`0` or `1`)
/// - `13`: `link_class_onehot[derp]` (`0` or `1`)
/// - `14`: `link_class_onehot[cellular]` (`0` or `1`)
/// - `15`: `encode_p95_ms / 25.0` (`[0, 1]`)
/// - `16`: `fps_current / 120.0` (`[0, 1]`)
/// - `17`: `on_battery` (`0` or `1`)
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OracleStep {
    pub t_ms: u64,
    pub state_vec: [f32; 18],
    pub oracle_mbps: f64,
    pub oracle_fps: u32,
    pub oracle_fec_pct: u8,
    pub oracle_pause_ms: u32,
    pub reward: f64,
}

/// Complete safety, latency, goodput, and scalar-reward metrics produced by [`run_scenario`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScenarioMetrics {
    pub seed: u64,
    pub regime: RegimeArchetype,
    pub policy_name: Cow<'static, str>,
    pub input_sent: u64,
    pub input_delivered: u64,
    pub input_recovered_fec: u64,
    pub unrecovered_input_loss_pct: f64,
    pub mouse_drift: (i32, i32),
    pub abs_backward_snaps: u64,
    pub stuck_keys: u32,
    pub stale_epoch_injected: u64,
    pub avg_mouse_wire_bytes: f64,
    pub discrete_fec_evictions: u64,
    pub input_rtt_p50_ms: f64,
    pub input_rtt_p99_ms: f64,
    pub video_goodput_mbps: f64,
    pub oracle_capacity_mbps: f64,
    pub utilization_pct: f64,
    pub video_loss_pct: f64,
    pub fps_switches: u32,
    pub scalar_reward: f64,
}

/// Aggregate summary returned by [`run_fuzz_netem`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FuzzNetemSummary {
    pub seeds_run: usize,
    pub passed: bool,
    pub worst_input_loss_pct: f64,
    pub p50_input_rtt_ms: f64,
    pub p95_input_rtt_ms: f64,
    pub median_utilization_pct: f64,
    pub total_stuck_keys: u64,
    pub total_backward_snaps: u64,
    pub total_discrete_evictions: u64,
    pub worst_avg_mouse_bytes: f64,
    pub failed_seeds: Vec<(u64, String)>,
}

/// Pure deterministic `ChaCha8Rng` scenario generator covering all 7 [`RegimeArchetype`]s
/// at `tick_ms = 10`.
pub fn generate_scenario(seed: u64, duration_s: u64) -> ScenarioSpec {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let duration_s = duration_s.max(1);
    let duration_ms = duration_s * 1_000;
    let num_ticks = (duration_ms / TICK_MS) as usize;

    let regime = RegimeArchetype::ALL[(seed as usize) % RegimeArchetype::ALL.len()];
    let label = format!("{}-s{}", regime.name(), seed);

    let mut bottleneck = Vec::with_capacity(num_ticks);
    let mut radio = Vec::with_capacity(num_ticks);
    let mut device = Vec::with_capacity(num_ticks);
    let mut workload = Vec::with_capacity(num_ticks);

    // Sub-regime schedule for MixedHybrid (switches every 1.5..=3.2 s).
    let hybrid_pool = [
        RegimeArchetype::HomeWifi6Awdl,
        RegimeArchetype::CafeWifiContended,
        RegimeArchetype::Lte4g,
        RegimeArchetype::DerpRelay,
        RegimeArchetype::ElevatorCliff,
    ];
    let mut hybrid_sub = hybrid_pool[rng.random_range(0..hybrid_pool.len())];
    let mut hybrid_next_switch = rng.random_range(150..=320usize);

    // Elevator cliff phase boundaries (fraction of episode).
    let cliff_start_tick = ((num_ticks as f64) * rng.random_range(0.16..=0.28)) as usize;
    let cliff_end_tick = ((num_ticks as f64) * rng.random_range(0.55..=0.72)) as usize;
    let elevator_high_mbps = rng.random_range(36.0..=58.0);
    let elevator_low_mbps = rng.random_range(2.6..=4.8);
    let elevator_recov_mbps = rng.random_range(28.0..=52.0);
    let elevator_high_rtt = rng.random_range(14.0..=22.0);
    let elevator_low_rtt = rng.random_range(58.0..=82.0);

    // Initial bottleneck baseline per archetype.
    let (mut avail_mbps, avail_lo, avail_hi, mut queue_budget_ms): (f64, f64, f64, f64) =
        match regime {
        RegimeArchetype::GigabitLan => (
            rng.random_range(350.0..=850.0),
            200.0,
            950.0,
            rng.random_range(22.0..=48.0),
        ),
        RegimeArchetype::HomeWifi6Awdl => (
            rng.random_range(38.0..=78.0),
            28.0,
            90.0,
            rng.random_range(45.0..=95.0),
        ),
        RegimeArchetype::CafeWifiContended => (
            rng.random_range(18.0..=32.0),
            12.0,
            36.0,
            rng.random_range(65.0..=135.0),
        ),
        RegimeArchetype::Lte4g => (
            rng.random_range(10.0..=18.0),
            6.5,
            22.0,
            rng.random_range(85.0..=185.0),
        ),
        RegimeArchetype::ElevatorCliff => (
            elevator_high_mbps,
            2.4,
            65.0,
            rng.random_range(105.0..=195.0),
        ),
        RegimeArchetype::DerpRelay => (
            rng.random_range(30.0..=54.0),
            22.0,
            60.0,
            rng.random_range(70.0..=145.0),
        ),
        RegimeArchetype::MixedHybrid => (
            rng.random_range(22.0..=55.0),
            4.5,
            80.0,
            rng.random_range(55.0..=160.0),
        ),
    };

    // Competing flow burst state (cubic/BBR download bursts).
    let mut competing_mbps = 0.0f64;
    let mut competing_ticks_left = 0usize;

    // Periodic AWDL / radio scan schedule (100..200 ms = 10..20 ticks) + Mac en0 micro-sleep.
    let awdl_period_ticks = rng.random_range(10..=20usize);
    let awdl_phase = rng.random_range(0..awdl_period_ticks);
    let awdl_scan_ms = rng.random_range(8.0..=14.0);
    let en0_microsleep_ms = rng.random_range(1.5..=2.5);

    // Base radio baselines sampled once per episode.
    let base_rtt_lan = rng.random_range(0.3..=1.1);
    let base_rtt_wifi6 = rng.random_range(2.2..=4.2) + en0_microsleep_ms;
    let base_rtt_cafe = rng.random_range(10.0..=18.0);
    let base_rtt_lte = rng.random_range(26.0..=39.0);
    let base_rtt_derp = rng.random_range(34.0..=52.0);

    let loss_wifi6 = rng.random_range(0.005..=0.018);
    let loss_cafe = rng.random_range(0.010..=0.025);
    let loss_lte = rng.random_range(0.008..=0.022);
    let loss_derp = rng.random_range(0.001..=0.006);

    // Axis 3: Device state (battery, thermal encode ramp, optional sleep/roam blackhole).
    let on_battery = match regime {
        RegimeArchetype::GigabitLan => rng.random_bool(0.15),
        RegimeArchetype::Lte4g
        | RegimeArchetype::ElevatorCliff
        | RegimeArchetype::CafeWifiContended => rng.random_bool(0.65),
        _ => rng.random_bool(0.40),
    };
    let mut encode_ms: f64 = rng.random_range(3.2..=5.4);
    let thermal_ramp_rate: f64 = if on_battery {
        rng.random_range(0.004..=0.012)
    } else {
        rng.random_range(0.001..=0.006)
    };
    let mut spike_ticks_left = 0usize;
    let mut current_spike_ms = 0.0f64;

    // Rare brief lid-sleep / Wi-Fi roam blackhole (never in the last 1.8 s so recovery finishes cleanly).
    let sleep_window = if num_ticks >= 300
        && !matches!(regime, RegimeArchetype::GigabitLan)
        && rng.random_bool(0.12)
    {
        let start = rng.random_range(60..(num_ticks - 180));
        let len = rng.random_range(20..=45usize);
        Some((start, start + len))
    } else {
        None
    };

    // Axis 4: Workload generators (video bursts, mouse rate shifts, key chords, borders, clipboard).
    let mut video_active = true;
    let mut video_state_ticks = rng.random_range(120..=320usize);
    let base_target_fps: u32 = if on_battery && rng.random_bool(0.45) {
        60
    } else {
        120
    };
    let mouse_rates = [125u32, 250, 500, 1000];
    let mut mouse_hz = mouse_rates[rng.random_range(0..mouse_rates.len())];
    let mut mouse_rate_ticks = rng.random_range(40..=140usize);
    let mut next_key_chord_tick = rng.random_range(35..=95usize);
    let mut next_border_tick = rng.random_range(140..=280usize);
    let mut next_clipboard_tick = rng.random_range(180..=420usize);

    for t in 0..num_ticks {
        let eff_regime = if regime == RegimeArchetype::MixedHybrid {
            if t >= hybrid_next_switch {
                hybrid_sub = hybrid_pool[rng.random_range(0..hybrid_pool.len())];
                hybrid_next_switch = t + rng.random_range(150..=320usize);
                avail_mbps = match hybrid_sub {
                    RegimeArchetype::HomeWifi6Awdl => rng.random_range(34.0..=68.0),
                    RegimeArchetype::CafeWifiContended => rng.random_range(16.0..=28.0),
                    RegimeArchetype::Lte4g => rng.random_range(9.0..=16.0),
                    RegimeArchetype::DerpRelay => rng.random_range(28.0..=48.0),
                    RegimeArchetype::ElevatorCliff => rng.random_range(4.2..=8.5),
                    _ => 40.0,
                };
                queue_budget_ms = rng.random_range(55.0..=160.0);
            }
            hybrid_sub
        } else {
            regime
        };

        // --- Axis 1: Bottleneck & Queue ---
        let in_elevator_cliff = regime == RegimeArchetype::ElevatorCliff
            && t >= cliff_start_tick
            && t < cliff_end_tick;

        if regime == RegimeArchetype::ElevatorCliff {
            let target = if t < cliff_start_tick {
                elevator_high_mbps
            } else if t < cliff_end_tick {
                elevator_low_mbps
            } else {
                elevator_recov_mbps
            };
            let walk = rng.random_range(-0.18..=0.18);
            avail_mbps = (avail_mbps + 0.65 * (target - avail_mbps) + walk).clamp(avail_lo, avail_hi);
        } else {
            let sigma: f64 = match eff_regime {
                RegimeArchetype::GigabitLan => 0.008,
                RegimeArchetype::DerpRelay => 0.010,
                RegimeArchetype::HomeWifi6Awdl => 0.018,
                RegimeArchetype::CafeWifiContended => 0.025,
                RegimeArchetype::Lte4g => 0.030,
                _ => 0.025,
            };
            let step = (rng.random_range(-1.0f64..=1.0f64) * sigma).exp();
            avail_mbps = (avail_mbps * step).clamp(avail_lo, avail_hi);
        }

        if competing_ticks_left == 0 {
            let burst_prob = match eff_regime {
                RegimeArchetype::GigabitLan => 0.02,
                RegimeArchetype::HomeWifi6Awdl => 0.03,
                RegimeArchetype::CafeWifiContended => 0.05,
                RegimeArchetype::Lte4g => 0.02,
                RegimeArchetype::ElevatorCliff => 0.015,
                RegimeArchetype::DerpRelay => 0.02,
                RegimeArchetype::MixedHybrid => 0.035,
            };
            if rng.random_bool(burst_prob) {
                competing_ticks_left = rng.random_range(35..=140usize);
                competing_mbps = match eff_regime {
                    RegimeArchetype::GigabitLan => rng.random_range(5.0..=35.0),
                    RegimeArchetype::HomeWifi6Awdl => rng.random_range(4.0..=16.0),
                    RegimeArchetype::CafeWifiContended => rng.random_range(3.5..=10.5),
                    RegimeArchetype::Lte4g => rng.random_range(1.0..=3.8),
                    RegimeArchetype::ElevatorCliff => {
                        if in_elevator_cliff {
                            rng.random_range(0.0..=0.8)
                        } else {
                            rng.random_range(1.5..=5.0)
                        }
                    }
                    RegimeArchetype::DerpRelay => rng.random_range(1.0..=6.0),
                    RegimeArchetype::MixedHybrid => rng.random_range(2.0..=9.0),
                };
            } else {
                competing_mbps = 0.0;
            }
        } else {
            competing_ticks_left -= 1;
        }
        let max_competing = (avail_mbps - 1.5).max(0.0);
        let eff_competing = competing_mbps.min(max_competing);

        bottleneck.push(BottleneckTick {
            available_mbps: avail_mbps,
            competing_mbps: eff_competing,
            queue_budget_ms,
        });

        // --- Axis 2: Radio & Packet Impairments ---
        let radio_tick = match eff_regime {
            RegimeArchetype::GigabitLan => RadioTick {
                base_one_way_ms: base_rtt_lan,
                jitter_ms: rng.random_range(0.1..=0.5),
                loss_prob: rng.random_range(0.0..=0.0004),
                burst_stay: 0.05,
                blackout_ms: 0.0,
                reorder_window: u8::from(rng.random_bool(0.15)),
                qos_vo_penalty_ms: 0.0,
                qos_be_bloat_ms: 0.0,
            },
            RegimeArchetype::HomeWifi6Awdl => {
                let blackout_ms = if (t + awdl_phase) % awdl_period_ticks == 0 {
                    awdl_scan_ms
                } else {
                    0.0
                };
                RadioTick {
                    base_one_way_ms: base_rtt_wifi6,
                    jitter_ms: rng.random_range(1.5..=4.5),
                    loss_prob: loss_wifi6,
                    burst_stay: rng.random_range(0.18..=0.30),
                    blackout_ms,
                    reorder_window: rng.random_range(1..=4u8),
                    qos_vo_penalty_ms: rng.random_range(0.5..=2.2),
                    qos_be_bloat_ms: rng.random_range(2.0..=7.0),
                }
            }
            RegimeArchetype::CafeWifiContended => {
                let blackout_ms = if rng.random_bool(0.04) {
                    rng.random_range(6.0..=11.0)
                } else {
                    0.0
                };
                RadioTick {
                    base_one_way_ms: base_rtt_cafe,
                    jitter_ms: rng.random_range(5.5..=12.0),
                    loss_prob: loss_cafe,
                    burst_stay: rng.random_range(0.20..=0.32),
                    blackout_ms,
                    reorder_window: rng.random_range(2..=6u8),
                    qos_vo_penalty_ms: rng.random_range(1.0..=3.5),
                    qos_be_bloat_ms: rng.random_range(6.0..=16.0),
                }
            }
            RegimeArchetype::Lte4g => {
                let blackout_ms = if rng.random_bool(0.025) {
                    rng.random_range(8.0..=18.0)
                } else {
                    0.0
                };
                RadioTick {
                    base_one_way_ms: base_rtt_lte,
                    jitter_ms: rng.random_range(8.0..=18.0),
                    loss_prob: loss_lte,
                    burst_stay: rng.random_range(0.18..=0.28),
                    blackout_ms,
                    reorder_window: rng.random_range(2..=6u8),
                    qos_vo_penalty_ms: rng.random_range(0.0..=1.8),
                    qos_be_bloat_ms: rng.random_range(8.0..=22.0),
                }
            }
            RegimeArchetype::ElevatorCliff => {
                let cliff = if regime == RegimeArchetype::ElevatorCliff {
                    in_elevator_cliff
                } else {
                    true
                };
                if cliff {
                    let blackout_ms = if rng.random_bool(0.03) {
                        rng.random_range(10.0..=16.0)
                    } else {
                        0.0
                    };
                    RadioTick {
                        base_one_way_ms: elevator_low_rtt,
                        jitter_ms: rng.random_range(12.0..=24.0),
                        loss_prob: rng.random_range(0.018..=0.032),
                        burst_stay: rng.random_range(0.22..=0.32),
                        blackout_ms,
                        reorder_window: rng.random_range(3..=8u8),
                        qos_vo_penalty_ms: rng.random_range(0.5..=2.5),
                        qos_be_bloat_ms: rng.random_range(12.0..=28.0),
                    }
                } else {
                    RadioTick {
                        base_one_way_ms: elevator_high_rtt,
                        jitter_ms: rng.random_range(4.0..=9.0),
                        loss_prob: rng.random_range(0.004..=0.010),
                        burst_stay: rng.random_range(0.14..=0.22),
                        blackout_ms: 0.0,
                        reorder_window: rng.random_range(1..=4u8),
                        qos_vo_penalty_ms: rng.random_range(0.2..=1.2),
                        qos_be_bloat_ms: rng.random_range(3.0..=9.0),
                    }
                }
            }
            RegimeArchetype::DerpRelay => RadioTick {
                base_one_way_ms: base_rtt_derp,
                jitter_ms: rng.random_range(2.5..=7.0),
                loss_prob: loss_derp,
                burst_stay: rng.random_range(0.08..=0.16),
                blackout_ms: 0.0,
                reorder_window: rng.random_range(1..=3u8),
                qos_vo_penalty_ms: 0.0,
                qos_be_bloat_ms: rng.random_range(3.0..=10.0),
            },
            RegimeArchetype::MixedHybrid => unreachable!("resolved above"),
        };
        radio.push(radio_tick);

        // --- Axis 3: Host & Device State ---
        let sleep_blackhole = sleep_window.is_some_and(|(s, e)| t >= s && t < e);
        if spike_ticks_left == 0 {
            if !sleep_blackhole && rng.random_bool(0.012) {
                spike_ticks_left = rng.random_range(1..=3usize);
                current_spike_ms = rng.random_range(2.5..=11.0);
            } else {
                current_spike_ms = rng.random_range(0.0..=0.35);
            }
        } else {
            spike_ticks_left -= 1;
        }

        if video_active && !sleep_blackhole {
            encode_ms = (encode_ms + thermal_ramp_rate).min(17.5);
        } else {
            encode_ms = (encode_ms - 0.015).max(3.2);
        }

        device.push(DeviceTick {
            sched_spike_ms: current_spike_ms,
            encode_ms,
            sleep_blackhole,
            on_battery,
        });

        // --- Axis 4: User & Media Workload ---
        if video_state_ticks == 0 {
            video_active = !video_active;
            video_state_ticks = if video_active {
                rng.random_range(140..=360usize)
            } else {
                rng.random_range(25..=65usize)
            };
        } else {
            video_state_ticks -= 1;
        }

        if mouse_rate_ticks == 0 {
            mouse_hz = mouse_rates[rng.random_range(0..mouse_rates.len())];
            mouse_rate_ticks = rng.random_range(40..=140usize);
        } else {
            mouse_rate_ticks -= 1;
        }

        // Keep final 40 ticks (400 ms) free of new chords/border crossings so end-of-episode
        // invariants settle cleanly without artificial truncation.
        let near_end = t + 40 >= num_ticks;
        let key_chord_burst = if !near_end && !sleep_blackhole && t >= next_key_chord_tick {
            next_key_chord_tick = t + rng.random_range(220..=380usize);
            true
        } else {
            false
        };

        let border_transition = if !near_end && !sleep_blackhole && t >= next_border_tick {
            next_border_tick = t + rng.random_range(160..=320usize);
            true
        } else {
            false
        };

        let clipboard_burst_kb = if !near_end && !sleep_blackhole && t >= next_clipboard_tick {
            next_clipboard_tick = t + rng.random_range(240..=520usize);
            rng.random_range(120..=1_400u32)
        } else {
            0
        };

        let target_fps = if encode_ms > 13.0 {
            60
        } else {
            base_target_fps
        };

        workload.push(WorkloadTick {
            video_active,
            target_fps,
            mouse_hz,
            key_chord_burst,
            border_transition,
            clipboard_burst_kb,
        });
    }

    ScenarioSpec {
        seed,
        label,
        regime,
        tick_ms: TICK_MS,
        duration_ms,
        bottleneck,
        radio,
        device,
        workload,
    }
}

/// Clock-parameterised Adaptive Bitrate controller (`VirtualAbrV4`) shared directly with
/// `diagnose.rs::VideoAbrV4` (zero `Instant::now()`, deterministic `u64` microseconds).
#[derive(Clone, Debug)]
pub struct VirtualAbrV4 {
    pub current_mbps: f64,
    pub min_mbps: f64,
    pub max_mbps: f64,
    in_startup: bool,
    min_rtt_window: VecDeque<(u64, f64)>,
    ema_queue_ms: f64,
    ema_jitter_ms: f64,
    hold_until_us: u64,
    clean_ticks: u32,
    prev_ce: u64,
    elevated_since_us: Option<u64>,
    last_cliff_cut_us: u64,
    stress_until_us: u64,
}

impl VirtualAbrV4 {
    pub fn new(min_mbps: f64, max_mbps: f64) -> Self {
        Self {
            current_mbps: 6.0f64.clamp(min_mbps, max_mbps),
            min_mbps,
            max_mbps,
            in_startup: true,
            min_rtt_window: VecDeque::with_capacity(64),
            ema_queue_ms: 0.0,
            ema_jitter_ms: 0.0,
            hold_until_us: 0,
            clean_ticks: 0,
            prev_ce: 0,
            elevated_since_us: None,
            last_cliff_cut_us: 0,
            stress_until_us: 0,
        }
    }

    pub fn is_stressed(&self, now_us: u64) -> bool {
        now_us < self.stress_until_us
    }

    pub fn min_rtt(&self) -> f64 {
        self.min_rtt_window
            .iter()
            .map(|&(_, v)| v)
            .fold(f64::INFINITY, f64::min)
    }

    pub fn ema_queue_ms(&self) -> f64 {
        self.ema_queue_ms
    }

    pub fn ema_jitter_ms(&self) -> f64 {
        self.ema_jitter_ms
    }

    /// 10 ms fast cliff detector shared by `diagnose.rs::VideoAbrV4` and `sim_gen`.
    pub fn check_fast_cliff(
        &mut self,
        now_us: u64,
        latest_rtt_ms: Option<f64>,
        silence_ms: f64,
    ) -> Option<u64> {
        let min_rtt = self.min_rtt();
        if !min_rtt.is_finite()
            || (self.last_cliff_cut_us != 0
                && now_us.saturating_sub(self.last_cliff_cut_us) < 60_000)
        {
            return None;
        }
        // Subtract measured radio jitter spread from instantaneous spike so single-packet
        // Wi-Fi/LTE jitter does not false-trigger a 65% emergency cliff cut.
        let q_inst = latest_rtt_ms
            .map(|r| (r - min_rtt - self.ema_jitter_ms).max(0.0))
            .unwrap_or(0.0);
        let cliff_q = (0.8 * min_rtt).max(35.0);
        let cliff_silence = min_rtt + (0.6 * min_rtt).max(45.0);

        if q_inst > cliff_q || silence_ms > cliff_silence {
            self.in_startup = false;
            self.clean_ticks = 0;
            self.last_cliff_cut_us = now_us;
            self.stress_until_us = now_us.saturating_add(1_500_000);
            let eff_q = q_inst.max(silence_ms - min_rtt).max(35.0);
            let severe = q_inst > cliff_q * 1.4 || silence_ms > cliff_silence;
            let ratio = if severe {
                (min_rtt / (min_rtt + eff_q * 1.6)).clamp(0.12, 0.35)
            } else {
                (min_rtt / (min_rtt + eff_q)).clamp(0.18, 0.48)
            };
            self.current_mbps = (self.current_mbps * ratio).max(self.min_mbps);
            let hold_ms = (2.0 * min_rtt).clamp(200.0, 450.0) as u64;
            self.hold_until_us = now_us.saturating_add(hold_ms * 1_000);
            let drain_ms = if severe {
                (eff_q * 0.90).clamp(40.0, 100.0) as u64
            } else {
                (eff_q * 0.75).clamp(25.0, 75.0) as u64
            };
            return Some(drain_ms);
        }
        None
    }

    /// 50 ms normal ABR tick shared by `diagnose.rs::VideoAbrV4` and `sim_gen`.
    pub fn on_tick(
        &mut self,
        now_us: u64,
        batch: &[f64],
        silence_ms: f64,
        congestion_events: u64,
    ) -> f64 {
        let delta_ce = congestion_events.saturating_sub(self.prev_ce);
        self.prev_ce = congestion_events;

        if !batch.is_empty() {
            let batch_min = batch.iter().copied().fold(f64::INFINITY, f64::min);
            let batch_max = batch.iter().copied().fold(0.0f64, f64::max);
            let spread = (batch_max - batch_min).max(0.0);
            self.ema_jitter_ms = if self.ema_jitter_ms == 0.0 {
                spread
            } else {
                0.85 * self.ema_jitter_ms + 0.15 * spread
            };

            self.min_rtt_window.push_back((now_us, batch_min));
            while let Some(&(ts_us, _)) = self.min_rtt_window.front() {
                if now_us.saturating_sub(ts_us) > 10_000_000 {
                    self.min_rtt_window.pop_front();
                } else {
                    break;
                }
            }

            let mut min_rtt = self.min_rtt();

            // Path-handoff `min_rtt` re-anchoring (e.g., 5G -> elevator base RTT jump).
            if batch_min > min_rtt + 40.0 && self.current_mbps <= self.min_mbps * 1.5 {
                let since = *self.elevated_since_us.get_or_insert(now_us);
                if now_us.saturating_sub(since) > 600_000 {
                    self.min_rtt_window.clear();
                    self.min_rtt_window.push_back((now_us, batch_min));
                    min_rtt = batch_min;
                    self.ema_queue_ms = 0.0;
                    self.elevated_since_us = None;
                }
            } else {
                self.elevated_since_us = None;
            }

            let q = (batch_min - min_rtt).max(0.0);
            self.ema_queue_ms = 0.70 * self.ema_queue_ms + 0.30 * q;
            let excess_q = (self.ema_queue_ms - 0.5 * self.ema_jitter_ms).max(0.0);
            if self.ema_jitter_ms > 8.0 {
                self.stress_until_us = self.stress_until_us.max(now_us.saturating_add(400_000));
            }

            if excess_q > 22.0 || (delta_ce > 0 && excess_q > 12.0) {
                self.in_startup = false;
                self.clean_ticks = 0;
                self.stress_until_us = now_us.saturating_add(1_200_000);
                let beta = if excess_q > 40.0 { 0.50 } else { 0.78 };
                self.current_mbps = (self.current_mbps * beta).max(self.min_mbps);
                let hold_ms = (2.0 * min_rtt).clamp(180.0, 400.0) as u64;
                self.hold_until_us = now_us.saturating_add(hold_ms * 1_000);
            } else if now_us >= self.hold_until_us && excess_q < 10.0 {
                self.clean_ticks += 1;
                if self.in_startup && self.clean_ticks >= 2 {
                    self.clean_ticks = 0;
                    self.current_mbps = (self.current_mbps * 1.25).min(self.max_mbps);
                } else if !self.in_startup && excess_q < 6.0 && self.clean_ticks >= 3 {
                    self.clean_ticks = 0;
                    let step = (0.12 * self.current_mbps).clamp(0.6, 1.5);
                    self.current_mbps = (self.current_mbps + step).min(self.max_mbps);
                }
            }
        } else {
            let min_rtt = self.min_rtt();
            let grace_ms = if min_rtt.is_finite() {
                (min_rtt * 1.6).max(120.0)
            } else {
                160.0
            };
            if silence_ms > grace_ms {
                self.in_startup = false;
                self.clean_ticks = 0;
                self.stress_until_us = now_us.saturating_add(1_500_000);
                self.current_mbps = (self.current_mbps * 0.50).max(self.min_mbps);
                self.hold_until_us = now_us.saturating_add(250_000);
            }
        }

        self.current_mbps
    }

    pub fn select_fps(&self, target_fps: u32, encode_ms: f64) -> u32 {
        let abr_fps = if self.current_mbps >= 10.0 {
            120
        } else if self.current_mbps >= 4.0 {
            60
        } else {
            30
        };
        let thermal_cap = if encode_ms > 12.5 { 60 } else { 120 };
        abr_fps.min(target_fps).min(thermal_cap)
    }

    /// Adaptive video FEC parity percentage in `{0, 5, 10, 20}` driven by causal jitter/stress.
    pub fn select_fec_pct(&self, now_us: u64) -> u8 {
        if self.is_stressed(now_us) && self.ema_jitter_ms > 12.0 {
            10
        } else if self.is_stressed(now_us) || self.ema_jitter_ms > 6.0 {
            5
        } else {
            0
        }
    }
}

/// Calibrated two-state Gilbert-Elliott burst loss channel.
///
/// Given a target stationary marginal drop probability `marginal_loss` in `[0, 1]` and
/// bad-state stay probability `burst_stay` in `[0, 0.98]`, solves
/// `p_g2b / (p_g2b + (1 - burst_stay)) == marginal_loss` so empirical loss matches
/// `marginal_loss` accurately, and drops deterministically when `marginal_loss >= 1.0`.
#[derive(Clone, Copy, Debug, Default)]
struct GilbertElliott {
    in_burst: bool,
}

impl GilbertElliott {
    fn next_dropped(&mut self, rng: &mut ChaCha8Rng, marginal_loss: f64, burst_stay: f64) -> bool {
        if marginal_loss >= 1.0 {
            self.in_burst = true;
            return true;
        }
        if marginal_loss <= 0.0 {
            self.in_burst = false;
            return false;
        }
        let q = burst_stay.clamp(0.0, 0.98);
        let p_g2b = ((marginal_loss * (1.0 - q)) / (1.0 - marginal_loss)).clamp(0.0, 1.0);
        if self.in_burst {
            if rng.random::<f64>() >= q {
                self.in_burst = false;
            }
        } else if rng.random::<f64>() < p_g2b {
            self.in_burst = true;
        }
        self.in_burst
    }
}

/// Outcome of submitting one video slice to the shared physical bottleneck.
struct VideoTxOutcome {
    /// Arrival timestamp at receiver, or `None` if dropped (tail-drop or radio loss).
    deliver_at_us: Option<u64>,
    /// True when the bottleneck queue exceeded the ECN marking threshold.
    ecn_marked: bool,
    /// Timestamp when the media sender learns of delivery/ECN/loss via QUIC feedback.
    feedback_at_us: u64,
    /// Bottleneck queueing delay observed at submission (for local media buffer backpressure).
    queued_us: u64,
}

/// Shared physical bottleneck queue + radio impairment model in pure virtual microseconds.
struct SharedBottleneckLink {
    next_free_tx_us: u64,
    input_ge_c2s: GilbertElliott,
    input_ge_s2c: GilbertElliott,
    video_ge_c2s: GilbertElliott,
}

impl SharedBottleneckLink {
    fn new() -> Self {
        Self {
            next_free_tx_us: 0,
            input_ge_c2s: GilbertElliott::default(),
            input_ge_s2c: GilbertElliott::default(),
            video_ge_c2s: GilbertElliott::default(),
        }
    }

    fn apply_blackout(&mut self, now_us: u64, blackout_ms: f64) {
        if blackout_ms > 0.0 {
            let pause_us = (blackout_ms * 1_000.0) as u64;
            self.next_free_tx_us = self.next_free_tx_us.max(now_us).saturating_add(pause_us);
        }
    }

    fn enqueue_background(&mut self, send_us: u64, bytes: usize, b: BottleneckTick) {
        let cap = b.available_mbps.max(0.5);
        let budget_us = (b.queue_budget_ms * 1_000.0) as u64;
        let start = self.next_free_tx_us.max(send_us);
        if start.saturating_sub(send_us) > budget_us {
            return;
        }
        let tx_us = ((bytes as f64 * 8.0) / cap).max(1.0) as u64;
        self.next_free_tx_us = start.saturating_add(tx_us);
    }

    fn send_video_slice(
        &mut self,
        send_us: u64,
        bytes: usize,
        b: BottleneckTick,
        r: &RadioTick,
        rng: &mut ChaCha8Rng,
    ) -> VideoTxOutcome {
        let cap = b.available_mbps.max(0.5);
        let budget_us = (b.queue_budget_ms * 1_000.0) as u64;
        let prop_us = (r.base_one_way_ms * 1_000.0) as u64;
        let start = self.next_free_tx_us.max(send_us);
        let queued_us = start.saturating_sub(send_us);
        if queued_us > budget_us {
            // Tail-dropped at bottleneck: sender learns of loss after ~1 RTT.
            return VideoTxOutcome {
                deliver_at_us: None,
                ecn_marked: false,
                feedback_at_us: send_us.saturating_add(prop_us.saturating_mul(2).max(10_000)),
                queued_us,
            };
        }
        let tx_us = ((bytes as f64 * 8.0) / cap).max(1.0) as u64;
        let finish_tx_us = start.saturating_add(tx_us);
        self.next_free_tx_us = finish_tx_us;

        let ecn_marked = queued_us * 100 >= budget_us * 70;
        let radio_dropped = self.video_ge_c2s.next_dropped(rng, r.loss_prob, r.burst_stay);
        if radio_dropped {
            return VideoTxOutcome {
                deliver_at_us: None,
                ecn_marked,
                feedback_at_us: finish_tx_us
                    .saturating_add(prop_us.saturating_mul(2).max(10_000)),
                queued_us,
            };
        }

        let jitter_us = if r.jitter_ms > 0.0 {
            let u: f64 = rng.random();
            (u * u * r.jitter_ms * 1_000.0) as u64
        } else {
            0
        };
        let deliver_at_us = finish_tx_us
            .saturating_add(prop_us)
            .saturating_add(jitter_us);
        let feedback_at_us = deliver_at_us.saturating_add(prop_us);
        VideoTxOutcome {
            deliver_at_us: Some(deliver_at_us),
            ecn_marked,
            feedback_at_us,
            queued_us,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn send_input_datagram(
        &mut self,
        send_us: u64,
        bytes: usize,
        b: BottleneckTick,
        r: &RadioTick,
        d: DeviceTick,
        is_tracked_probe: bool,
        rng: &mut ChaCha8Rng,
    ) -> Option<(u64, Option<u64>)> {
        if self.input_ge_c2s.next_dropped(rng, r.loss_prob, r.burst_stay) {
            return None;
        }

        let cap = b.available_mbps.max(0.5);
        let budget_us = (b.queue_budget_ms * 1_000.0) as u64;
        // Input uses WMM AC_VO / DSCP EF priority queue headroom so brief BE/VI video bursts
        // don't tail-drop 32B input packets, while still incurring full serialization & blackout delay.
        let vo_budget_us = budget_us.saturating_add(budget_us / 4).saturating_add(15_000);
        let start = self.next_free_tx_us.max(send_us);
        let queued_us = start.saturating_sub(send_us);
        if queued_us > vo_budget_us {
            return None;
        }
        let tx_us = ((bytes as f64 * 8.0) / cap).max(1.0) as u64;
        let finish_tx_us = start.saturating_add(tx_us);
        self.next_free_tx_us = finish_tx_us;

        // Right-skewed wireless jitter (squared uniform: low median, realistic heavy P99 tail).
        let jitter_us = if r.jitter_ms > 0.0 {
            let u: f64 = rng.random();
            (u * u * r.jitter_ms * 1_000.0) as u64
        } else {
            0
        };
        // Reordering shift spanning up to `reorder_window` short packet intervals (capped at 12 ms)
        // so high-Hz MouseAbs packets genuinely arrive out-of-order without injecting fake cliff spikes.
        let reorder_us = if r.reorder_window > 0 && rng.random_bool(0.35) {
            let max_shift_ms = ((r.reorder_window as f64) * 1.8).min(12.0);
            (rng.random_range(0.0..=max_shift_ms) * 1_000.0) as u64
        } else {
            0
        };
        let queue_load_ratio = if budget_us > 0 {
            (queued_us as f64 / budget_us as f64).min(1.0)
        } else {
            0.0
        };
        let qos_us = ((r.qos_vo_penalty_ms + r.qos_be_bloat_ms * queue_load_ratio * 0.35)
            * 1_000.0) as u64;
        let sched_us = (d.sched_spike_ms * 1_000.0) as u64;
        let prop_us = (r.base_one_way_ms * 1_000.0) as u64;

        // Arrival includes full transmission completion (`finish_tx_us = start + tx_us`).
        let deliver_at_us = finish_tx_us
            .saturating_add(prop_us)
            .saturating_add(jitter_us)
            .saturating_add(reorder_us)
            .saturating_add(qos_us)
            .saturating_add(sched_us);

        let pong_at_us = if is_tracked_probe {
            if self
                .input_ge_s2c
                .next_dropped(rng, r.loss_prob * 0.5, r.burst_stay * 0.8)
            {
                None
            } else {
                let rev_jitter_us = if r.jitter_ms > 0.0 {
                    let u: f64 = rng.random();
                    (u * u * r.jitter_ms * 1_000.0) as u64
                } else {
                    0
                };
                Some(
                    deliver_at_us
                        .saturating_add(prop_us)
                        .saturating_add(rev_jitter_us),
                )
            }
        } else {
            None
        };

        Some((deliver_at_us, pong_at_us))
    }
}

/// Payload carried by an in-flight virtual datagram or reliable control frame.
#[derive(Clone, Debug)]
enum InFlightPayload {
    InputDatagram {
        wire: [u8; INPUT_EVENT_WIRE_LEN * 4],
        count: usize,
        is_tracked_primary: bool,
    },
    Pong {
        send_ts_us: u64,
    },
    VideoSlice {
        bytes: usize,
        is_parity: bool,
        fec_group: u64,
        group_data_slices: u16,
    },
    MediaFeedback {
        send_us: u64,
        delivered: bool,
        ecn_marked: bool,
    },
    ControlEpochSwitch {
        old_epoch: u32,
        new_epoch: u32,
        edge_norm: f32,
        closing_sentinel: (u64, i32, i32),
    },
    KeyStateSync {
        keys: PressedKeys,
    },
    ControlTeardownFlush {
        epoch: u32,
        sentinel: (u64, i32, i32),
        keys: PressedKeys,
    },
}

/// Virtual-time min-heap entry ordered by earliest `(deliver_at_us, order_id)`.
#[derive(Clone, Debug)]
struct InFlightItem {
    deliver_at_us: u64,
    order_id: u64,
    payload: InFlightPayload,
}

impl PartialEq for InFlightItem {
    fn eq(&self, other: &Self) -> bool {
        self.deliver_at_us == other.deliver_at_us && self.order_id == other.order_id
    }
}

impl Eq for InFlightItem {}

impl PartialOrd for InFlightItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for InFlightItem {
    fn cmp(&self, other: &Self) -> Ordering {
        (other.deliver_at_us, other.order_id).cmp(&(self.deliver_at_us, self.order_id))
    }
}

/// Receiver-side state owning the real production state machines, media FEC receiver,
/// RFC 9002 media recovery state, and strictly causal telemetry counters.
struct ReceiverSimState {
    fsm: FocusStateMachine,
    keys: ReceiverKeyState,
    seq_window: SeqWindow,
    active_epoch: u32,
    max_applied_abs_x: f64,
    injected_mouse_total: (i32, i32),
    delivered_tracked_seqs: HashSet<u64>,
    recovered_tracked_seqs: HashSet<u64>,
    step_input_recov: u64,
    abs_backward_snaps: u64,
    stale_epoch_injected: u64,
    rtts_ms: Vec<f64>,
    recent_rtt_batch: Vec<f64>,
    latest_rtt_ms: Option<f64>,
    last_pong_us: u64,
    // Causal receiver-side video goodput & FEC group recovery counters.
    video_data_delivered: u64,
    video_bytes_delivered: u64,
    step_video_delivered: u64,
    step_video_bytes: u64,
    cur_fec_group: u64,
    cur_fec_data_rx: u16,
    cur_fec_parity_rx: u16,
    cur_fec_group_data_total: u16,
    // Causal sender-side RFC 9002 media congestion recovery state (fed by MediaFeedback).
    media_congestion_events: u64,
    media_recovery_start_us: u64,
    step_media_feedback_total: u64,
    step_media_feedback_lost: u64,
}

impl ReceiverSimState {
    fn new(capacity_hint: usize) -> Self {
        let mut fsm =
            FocusStateMachine::new(1920.0, 1080.0, Edge::Left, EdgeBarrierConfig::default());
        assert!(fsm.commit_enter(1, 0.5));
        Self {
            fsm,
            keys: ReceiverKeyState::new(),
            seq_window: SeqWindow::new(),
            active_epoch: 1,
            max_applied_abs_x: -1.0,
            injected_mouse_total: (0, 0),
            delivered_tracked_seqs: HashSet::with_capacity(capacity_hint),
            recovered_tracked_seqs: HashSet::with_capacity(capacity_hint / 4 + 1),
            step_input_recov: 0,
            abs_backward_snaps: 0,
            stale_epoch_injected: 0,
            rtts_ms: Vec::with_capacity(capacity_hint),
            recent_rtt_batch: Vec::with_capacity(16),
            latest_rtt_ms: None,
            last_pong_us: 0,
            video_data_delivered: 0,
            video_bytes_delivered: 0,
            step_video_delivered: 0,
            step_video_bytes: 0,
            cur_fec_group: 0,
            cur_fec_data_rx: 0,
            cur_fec_parity_rx: 0,
            cur_fec_group_data_total: 0,
            media_congestion_events: 0,
            media_recovery_start_us: 0,
            step_media_feedback_total: 0,
            step_media_feedback_lost: 0,
        }
    }

    fn flush_fec_group(&mut self) {
        if self.cur_fec_group_data_total > 0 && self.cur_fec_parity_rx > 0 {
            let missing = self
                .cur_fec_group_data_total
                .saturating_sub(self.cur_fec_data_rx);
            let recovered = missing.min(self.cur_fec_parity_rx) as u64;
            if recovered > 0 {
                let rec_bytes = recovered * (VIDEO_SLICE_BYTES as u64);
                self.video_data_delivered += recovered;
                self.video_bytes_delivered += rec_bytes;
                self.step_video_delivered += recovered;
                self.step_video_bytes += rec_bytes;
            }
        }
        self.cur_fec_data_rx = 0;
        self.cur_fec_parity_rx = 0;
        self.cur_fec_group_data_total = 0;
    }

    fn drain_arrivals(
        &mut self,
        up_to_us: u64,
        heap: &mut BinaryHeap<InFlightItem>,
        tracked_seqs: &HashSet<u64>,
    ) {
        while let Some(top) = heap.peek() {
            if top.deliver_at_us > up_to_us {
                break;
            }
            let item = heap.pop().expect("peeked item");
            let now_us = item.deliver_at_us;
            match item.payload {
                InFlightPayload::Pong { send_ts_us } => {
                    let rtt_ms = now_us.saturating_sub(send_ts_us) as f64 / 1_000.0;
                    self.rtts_ms.push(rtt_ms);
                    self.recent_rtt_batch.push(rtt_ms);
                    self.latest_rtt_ms = Some(rtt_ms);
                    self.last_pong_us = now_us;
                }
                InFlightPayload::VideoSlice {
                    bytes,
                    is_parity,
                    fec_group,
                    group_data_slices,
                } => {
                    if fec_group != self.cur_fec_group {
                        self.flush_fec_group();
                        self.cur_fec_group = fec_group;
                        self.cur_fec_group_data_total = group_data_slices;
                    }
                    if is_parity {
                        self.cur_fec_parity_rx = self.cur_fec_parity_rx.saturating_add(1);
                    } else {
                        self.cur_fec_data_rx = self.cur_fec_data_rx.saturating_add(1);
                        self.video_data_delivered += 1;
                        self.video_bytes_delivered += bytes as u64;
                        self.step_video_delivered += 1;
                        self.step_video_bytes += bytes as u64;
                    }
                }
                InFlightPayload::MediaFeedback {
                    send_us,
                    delivered,
                    ecn_marked,
                } => {
                    self.step_media_feedback_total += 1;
                    if !delivered {
                        self.step_media_feedback_lost += 1;
                    }
                    // RFC 9002 §7.3.2: at most one congestion event per recovery epoch.
                    // A packet sent at or before `media_recovery_start_us` belongs to the
                    // current recovery epoch; an ACK of a packet sent after `media_recovery_start_us`
                    // exits recovery cleanly.
                    if !delivered || ecn_marked {
                        if send_us > self.media_recovery_start_us {
                            self.media_congestion_events += 1;
                            self.media_recovery_start_us = now_us;
                        }
                    } else if self.media_recovery_start_us != 0
                        && send_us > self.media_recovery_start_us
                    {
                        self.media_recovery_start_us = 0;
                    }
                }
                InFlightPayload::ControlEpochSwitch {
                    old_epoch,
                    new_epoch,
                    edge_norm,
                    closing_sentinel: (s_seq, s_ax, s_ay),
                } => {
                    // Ordered reliable control stream delivers final quiescent accumulator
                    // flush for `old_epoch` before closing it and entering `new_epoch`.
                    if let Some((dx, dy, _)) =
                        self.fsm
                            .apply_mouse_accum(old_epoch, s_seq, s_ax, s_ay, now_us)
                    {
                        self.injected_mouse_total.0 = self.injected_mouse_total.0.wrapping_add(dx);
                        self.injected_mouse_total.1 = self.injected_mouse_total.1.wrapping_add(dy);
                    }
                    if self.fsm.commit_leave(old_epoch) {
                        self.keys.release_all(|_| {});
                    }
                    if self.fsm.commit_enter(new_epoch, edge_norm) {
                        self.keys.release_all(|_| {});
                        self.active_epoch = new_epoch;
                        self.max_applied_abs_x = -1.0;
                    }
                }
                InFlightPayload::KeyStateSync { keys } => {
                    self.keys.reconcile(keys, 0, now_us, |_| {});
                }
                InFlightPayload::ControlTeardownFlush {
                    epoch,
                    sentinel: (s_seq, s_ax, s_ay),
                    keys,
                } => {
                    if let Some((dx, dy, _)) =
                        self.fsm.apply_mouse_accum(epoch, s_seq, s_ax, s_ay, now_us)
                    {
                        self.injected_mouse_total.0 = self.injected_mouse_total.0.wrapping_add(dx);
                        self.injected_mouse_total.1 = self.injected_mouse_total.1.wrapping_add(dy);
                    }
                    self.keys.reconcile(keys, 0, now_us, |_| {});
                }
                InFlightPayload::InputDatagram {
                    wire,
                    count,
                    is_tracked_primary,
                } => {
                    // Process FEC redundancy slots oldest -> newest, then primary [0].
                    for slot in (0..count).rev() {
                        let start = slot * INPUT_EVENT_WIRE_LEN;
                        let Some(ev) =
                            InputEvent::decode(&wire[start..start + INPUT_EVENT_WIRE_LEN])
                        else {
                            continue;
                        };
                        let is_primary = slot == 0;
                        let is_continuous = TwoLanePacker::is_continuous_pointer(ev.kind);

                        if !is_continuous
                            && ev.kind != InputKind::FocusEnter
                            && ev.kind != InputKind::FocusLeave
                            && ev.epoch != self.active_epoch
                        {
                            // Do not poison `seq_window` if a packet races ahead of ControlEpochSwitch
                            // or arrives from a stale epoch; still run FSM accounting for stale drops.
                            let _ = self.fsm.accepts_event(ev.epoch);
                            continue;
                        }
                        if !is_continuous && !self.seq_window.mark_seen(ev.seq) {
                            continue;
                        }

                        // Count delivery ONLY after epoch acceptance succeeds!
                        let mut epoch_accepted = false;

                        match ev.kind {
                            InputKind::MouseAccum => {
                                if let Some((dx, dy, _)) = self.fsm.apply_mouse_accum(
                                    ev.epoch, ev.seq, ev.val_a, ev.val_b, now_us,
                                ) {
                                    if ev.epoch != self.active_epoch {
                                        self.stale_epoch_injected += 1;
                                    } else {
                                        self.injected_mouse_total.0 =
                                            self.injected_mouse_total.0.wrapping_add(dx);
                                        self.injected_mouse_total.1 =
                                            self.injected_mouse_total.1.wrapping_add(dy);
                                    }
                                }
                            }
                            InputKind::MouseAbs => {
                                if let Some((px, _)) = self.fsm.apply_mouse_abs(
                                    ev.epoch, ev.seq, ev.val_a, ev.val_b,
                                ) {
                                    if ev.epoch != self.active_epoch {
                                        self.stale_epoch_injected += 1;
                                    } else {
                                        if px + 1e-6 < self.max_applied_abs_x {
                                            self.abs_backward_snaps += 1;
                                        }
                                        self.max_applied_abs_x = self.max_applied_abs_x.max(px);
                                    }
                                }
                            }
                            InputKind::KeyDown => {
                                if self.fsm.accepts_event(ev.epoch) {
                                    if ev.epoch != self.active_epoch {
                                        self.stale_epoch_injected += 1;
                                    } else {
                                        epoch_accepted = true;
                                        let _ = self.keys.on_key_down(ev.code as HidKey, now_us);
                                    }
                                }
                            }
                            InputKind::KeyUp => {
                                if self.fsm.accepts_event(ev.epoch) {
                                    if ev.epoch != self.active_epoch {
                                        self.stale_epoch_injected += 1;
                                    } else {
                                        epoch_accepted = true;
                                        let _ = self.keys.on_key_up(ev.code as HidKey, now_us);
                                    }
                                }
                            }
                            InputKind::ReleaseAll => {
                                if self.fsm.accepts_event(ev.epoch) {
                                    epoch_accepted = true;
                                    self.keys.release_all(|_| {});
                                }
                            }
                            InputKind::FocusEnter => {
                                let edge_norm = (ev.val_a as f32) / 1_000_000.0;
                                if self.fsm.commit_enter(ev.epoch, edge_norm) {
                                    if ev.epoch < self.active_epoch {
                                        self.stale_epoch_injected += 1;
                                    } else {
                                        self.keys.release_all(|_| {});
                                        self.active_epoch = ev.epoch;
                                        self.max_applied_abs_x = -1.0;
                                    }
                                }
                            }
                            InputKind::FocusLeave => {
                                if self.fsm.commit_leave(ev.epoch) {
                                    self.keys.release_all(|_| {});
                                }
                            }
                            InputKind::Ping => {
                                if ev.epoch == self.active_epoch {
                                    epoch_accepted = true;
                                }
                                self.keys.on_keepalive(now_us);
                            }
                            _ => {}
                        }

                        if !is_continuous
                            && epoch_accepted
                            && tracked_seqs.contains(&ev.seq)
                            && self.delivered_tracked_seqs.insert(ev.seq)
                            && !(is_primary && is_tracked_primary)
                        {
                            self.recovered_tracked_seqs.insert(ev.seq);
                            self.step_input_recov += 1;
                        }
                    }
                }
            }
        }
    }
}

/// Scalar objective matching `LEARNED-ADAPTATION.md` Section 3.
fn compute_scalar_reward(
    video_goodput_mbps: f64,
    input_rtt_p99_ms: f64,
    base_rtt_ms: f64,
    unrecovered_input_loss_pct: f64,
    video_loss_pct: f64,
    fps_switches_per_sec: f64,
) -> f64 {
    let p99_excess = (input_rtt_p99_ms - base_rtt_ms).max(0.0);
    1.0 * video_goodput_mbps
        - 0.25 * p99_excess
        - 25.0 * unrecovered_input_loss_pct
        - 0.40 * video_loss_pct
        - 1.5 * fps_switches_per_sec
}

/// Snapshot captured every 50 ms during simulation for [`compute_hindsight_oracle_steps`].
struct StepSnapshot {
    t_ms: u64,
    tick_idx: usize,
    state_vec: [f32; 18],
    current_mbps: f64,
}

/// Strictly causal link-class one-hot vector `[wired, wifi, derp, cellular]`.
///
/// For known OS interface classes (`GigabitLan`, Wi-Fi, DERP, Cellular), the local host
/// knows its active NIC/path class directly. For `MixedHybrid`, classification uses ONLY
/// the causally observed `min_rtt_ms` from past pongs (never hidden future truth).
fn link_class_onehot_causal(regime: RegimeArchetype, observed_min_rtt_ms: f64) -> [f32; 4] {
    match regime {
        RegimeArchetype::GigabitLan => [1.0, 0.0, 0.0, 0.0],
        RegimeArchetype::HomeWifi6Awdl | RegimeArchetype::CafeWifiContended => [0.0, 1.0, 0.0, 0.0],
        RegimeArchetype::DerpRelay => [0.0, 0.0, 1.0, 0.0],
        RegimeArchetype::Lte4g | RegimeArchetype::ElevatorCliff => [0.0, 0.0, 0.0, 1.0],
        RegimeArchetype::MixedHybrid => {
            if observed_min_rtt_ms <= 0.0 || observed_min_rtt_ms < 40.0 {
                [0.0, 1.0, 0.0, 0.0]
            } else {
                [0.0, 0.0, 0.0, 1.0]
            }
        }
    }
}

/// Unified true median of a sorted ascending slice (average of two middle values when even).
pub fn median_sorted(sorted: &[f64]) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let mid = sorted.len() / 2;
    if sorted.len().is_multiple_of(2) {
        0.5 * (sorted[mid - 1] + sorted[mid])
    } else {
        sorted[mid]
    }
}

fn percentile_sorted(sorted: &[f64], pct: usize) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    if pct == 50 {
        return median_sorted(sorted);
    }
    let idx = ((sorted.len() - 1) * pct) / 100;
    sorted[idx]
}

fn rolling_p95(window: &VecDeque<f64>) -> f64 {
    if window.is_empty() {
        return 0.0;
    }
    let mut vals: Vec<f64> = window.iter().copied().collect();
    vals.sort_by(|a, b| a.total_cmp(b));
    percentile_sorted(&vals, 95)
}

/// Chronologically scheduled transmission inside a single 10 ms simulation tick.
struct ScheduledTx {
    send_us: u64,
    priority: u8,
    kind: ScheduledTxKind,
}

enum ScheduledTxKind {
    Background {
        bytes: usize,
    },
    Input {
        wire: [u8; INPUT_EVENT_WIRE_LEN * 4],
        count: usize,
        is_tracked_probe: bool,
        is_tracked_primary: bool,
    },
    Video {
        bytes: usize,
        is_parity: bool,
        fec_group: u64,
        group_data_slices: u16,
    },
}

fn encode_bundle(events: &[InputEvent], count: usize) -> [u8; INPUT_EVENT_WIRE_LEN * 4] {
    let mut wire = [0u8; INPUT_EVENT_WIRE_LEN * 4];
    for (slot, ev_slot) in events.iter().take(count).enumerate() {
        let mut tmp = [0u8; INPUT_EVENT_WIRE_LEN];
        ev_slot.encode(&mut tmp);
        let start = slot * INPUT_EVENT_WIRE_LEN;
        wire[start..start + INPUT_EVENT_WIRE_LEN].copy_from_slice(&tmp);
    }
    wire
}

/// Core pure virtual-clock execution engine shared by [`run_scenario`] and
/// [`compute_hindsight_oracle_steps`].
fn simulate_core(
    spec: &ScenarioSpec,
    policy: AbrPolicy,
    capture_oracle_snapshots: bool,
) -> (ScenarioMetrics, Vec<StepSnapshot>) {
    let num_ticks = spec
        .bottleneck
        .len()
        .min(spec.radio.len())
        .min(spec.device.len())
        .min(spec.workload.len());
    let tick_ms = spec.tick_ms.max(1);
    let tick_us = tick_ms * 1_000;
    let duration_s = ((num_ticks as u64) * tick_ms) as f64 / 1_000.0;

    // Independent, policy-neutral RNG streams for counterfactual A/B fairness:
    // changing ABR policy never perturbs workload generation or input-lane radio draws.
    let mut workload_rng = ChaCha8Rng::seed_from_u64(spec.seed ^ 0x51A7_E9C1_0000_0001);
    let mut input_radio_rng = ChaCha8Rng::seed_from_u64(spec.seed ^ 0x51A7_E9C1_0000_0002);
    let mut video_radio_rng = ChaCha8Rng::seed_from_u64(spec.seed ^ 0x51A7_E9C1_0000_0003);

    // Real production input-lane state machines (sender + receiver).
    let mut packer = TwoLanePacker::default();
    let mut sender_acc = MouseAccumulator::new();
    let mut sender_keys = PressedKeys::EMPTY;
    let mut rx = ReceiverSimState::new(num_ticks);

    // Shared VirtualAbrV4 controller & shared bottleneck link.
    let mut abr = VirtualAbrV4::new(MIN_VIDEO_MBPS, MAX_VIDEO_MBPS);
    let mut current_mbps = match policy {
        AbrPolicy::VirtualAbrV4 => abr.current_mbps,
        AbrPolicy::Fixed30Mbps => MAX_VIDEO_MBPS,
    };
    let mut current_fps: u32 = 120;
    let mut current_fec_pct: u8 = 0;
    let mut fps_switches: u32 = 0;
    let mut drain_until_us: u64 = 0;
    let mut media_buf_used_bytes: usize = 0;
    let mut next_video_frame_us: u64 = 0;
    let mut fec_group_id: u64 = 0;

    let mut link = SharedBottleneckLink::new();
    let mut in_flight: BinaryHeap<InFlightItem> = BinaryHeap::with_capacity(512);
    let mut order_counter = 0u64;

    // 16-slot probe ring supporting adaptive stress stride [0, 2, 6, 14].
    let mut probe_ring: [Option<InputEvent>; 16] = [None; 16];
    let mut tracked_seqs: HashSet<u64> = HashSet::with_capacity(num_ticks);
    // Recorded `(seq, tick_idx)` strictly for post-episode summary filtering (never read causally).
    let mut tracked_seq_ticks: Vec<(u64, usize)> = Vec::with_capacity(num_ticks);
    // Causal matured-event queue allocated ONLY when exporting training snapshots.
    let mut pending_tracked: VecDeque<(u64, u64)> = if capture_oracle_snapshots {
        VecDeque::with_capacity(64)
    } else {
        VecDeque::new()
    };

    let mut focus_epoch: u32 = 1;
    let mut expected_mouse_total = (0i32, 0i32);
    let mut sim_cursor_x = 12i32;
    let mut abs_sweep_x = 4_000i32;

    let mut next_seq: u64 = 1;
    let mut discrete_fec_evictions: u64 = 0;
    let mut mouse_pkts_sent: u64 = 0;
    let mut mouse_wire_bytes_total: u64 = 0;

    // Scheduled key chord transitions: (key, is_down, fire_at_tick).
    let mut scheduled_keys: Vec<(HidKey, bool, usize)> = Vec::new();
    let chord_keys: [(HidKey, HidKey); 5] = [
        (KEY_LEFT_CTRL, KEY_C),
        (KEY_LEFT_CTRL, KEY_V),
        (KEY_LEFT_CTRL, KEY_S),
        (KEY_LEFT_CTRL, KEY_Z),
        (KEY_LEFT_SHIFT, KEY_A),
    ];

    let mut video_data_slices_sent: u64 = 0;
    let mut oracle_cap_sum: f64 = 0.0;
    let mut base_rtt_sum: f64 = 0.0;

    let mut snapshots: Vec<StepSnapshot> = if capture_oracle_snapshots {
        Vec::with_capacity(num_ticks / 5 + 1)
    } else {
        Vec::new()
    };
    let mut encode_window: VecDeque<f64> = VecDeque::with_capacity(24);
    let mut last_on_battery = false;
    let mut prev_ema_queue_ms = 0.0f64;
    let mut prev_snap_us: u64 = 0;
    let mut step_input_sent = 0u64;
    let mut step_ce_start = 0u64;
    let mut scheduled_tx: Vec<ScheduledTx> = Vec::with_capacity(64);

    for tick in 0..num_ticks {
        let t_us = (tick as u64) * tick_us;

        // 1. Drain all arrivals strictly at `<= t_us` and run receiver deadman watchdog
        // BEFORE reading `spec[tick]` so snapshots at `t_us` are 100% strictly causal!
        rx.drain_arrivals(t_us, &mut in_flight, &tracked_seqs);
        let _ = rx.keys.check_deadman(t_us, DEADMAN_TIMEOUT_US, |_| {});

        // 2. Regular 50 ms ABR control tick + causal training snapshot (never skipped on sleep!).
        if tick > 0 && tick.is_multiple_of(5) {
            let dt_us = t_us.saturating_sub(prev_snap_us).max(1);
            let dt_s = dt_us as f64 / 1_000_000.0;
            prev_snap_us = t_us;

            let silence_ms = if rx.last_pong_us > 0 {
                t_us.saturating_sub(rx.last_pong_us) as f64 / 1_000.0
            } else {
                0.0
            };

            let prev_w = spec.workload[tick - 1];
            let prev_d = spec.device[tick - 1];
            let next_fps = match policy {
                AbrPolicy::VirtualAbrV4 => {
                    current_mbps = abr.on_tick(
                        t_us,
                        &rx.recent_rtt_batch,
                        silence_ms,
                        rx.media_congestion_events,
                    );
                    current_fec_pct = abr.select_fec_pct(t_us);
                    abr.select_fps(prev_w.target_fps, prev_d.encode_ms)
                }
                AbrPolicy::Fixed30Mbps => 120,
            };
            if next_fps != current_fps {
                fps_switches += 1;
                current_fps = next_fps;
            }

            if capture_oracle_snapshots {
                // Strictly causal `min_rtt`: 0.0 before first pong (zero physical-truth leakage).
                let observed_min_rtt = if abr.min_rtt().is_finite() {
                    abr.min_rtt()
                } else {
                    0.0
                };
                let rtt_slope =
                    ((abr.ema_queue_ms() - prev_ema_queue_ms) / 50.0).clamp(-1.0, 1.0);
                prev_ema_queue_ms = abr.ema_queue_ms();

                // Causal matured-event unrecovered input loss: uses only observed RTT floor
                // (or 200 ms default before first pong), never future link properties.
                let maturity_us = if observed_min_rtt > 0.0 {
                    160_000u64.saturating_add((observed_min_rtt * 1_500.0) as u64)
                } else {
                    200_000u64
                };
                let mut matured_total = 0u64;
                let mut matured_missing = 0u64;
                while let Some(&(seq, send_us)) = pending_tracked.front() {
                    if t_us.saturating_sub(send_us) < maturity_us {
                        break;
                    }
                    pending_tracked.pop_front();
                    matured_total += 1;
                    if !rx.delivered_tracked_seqs.contains(&seq) {
                        matured_missing += 1;
                    }
                }
                let step_unrecov_rate = if matured_total > 0 {
                    (matured_missing as f64 / matured_total as f64).clamp(0.0, 1.0)
                } else {
                    0.0
                };
                let step_denom = step_input_sent.max(1) as f64;
                let step_recov_rate = (rx.step_input_recov as f64 / step_denom).clamp(0.0, 1.0);

                // Strictly causal receiver-delivered video goodput & feedback-observed loss.
                let step_goodput_mbps = (rx.step_video_bytes as f64 * 8.0) / (dt_s * 1_000_000.0);
                let step_video_loss_ratio = if rx.step_media_feedback_total > 0 {
                    (rx.step_media_feedback_lost as f64 / rx.step_media_feedback_total as f64)
                        .clamp(0.0, 1.0)
                } else {
                    0.0
                };
                let delta_ce = rx.media_congestion_events.saturating_sub(step_ce_start);
                let buf_free_ratio = (V4_MEDIA_BUF_BYTES.saturating_sub(media_buf_used_bytes)
                    as f32
                    / V4_MEDIA_BUF_BYTES as f32)
                    .clamp(0.0, 1.0);
                let onehot = link_class_onehot_causal(spec.regime, observed_min_rtt);
                let encode_p95_ms = rolling_p95(&encode_window);

                let state_vec: [f32; 18] = [
                    (observed_min_rtt / 200.0).clamp(0.0, 1.0) as f32,
                    (abr.ema_queue_ms() / 200.0).clamp(0.0, 1.0) as f32,
                    (abr.ema_jitter_ms() / 100.0).clamp(0.0, 1.0) as f32,
                    rtt_slope as f32,
                    (silence_ms / 500.0).clamp(0.0, 1.0) as f32,
                    step_recov_rate as f32,
                    step_unrecov_rate as f32,
                    (step_goodput_mbps / MAX_VIDEO_MBPS).clamp(0.0, 1.0) as f32,
                    step_video_loss_ratio as f32,
                    (delta_ce as f64 / 5.0).clamp(0.0, 1.0) as f32,
                    buf_free_ratio,
                    onehot[0],
                    onehot[1],
                    onehot[2],
                    onehot[3],
                    (encode_p95_ms / 25.0).clamp(0.0, 1.0) as f32,
                    (current_fps as f64 / 120.0).clamp(0.0, 1.0) as f32,
                    if last_on_battery { 1.0 } else { 0.0 },
                ];

                snapshots.push(StepSnapshot {
                    t_ms: t_us / 1_000,
                    tick_idx: tick,
                    state_vec,
                    current_mbps,
                });

                step_input_sent = 0;
                rx.step_input_recov = 0;
                rx.step_video_delivered = 0;
                rx.step_video_bytes = 0;
                rx.step_media_feedback_total = 0;
                rx.step_media_feedback_lost = 0;
                step_ce_start = rx.media_congestion_events;
            }

            rx.recent_rtt_batch.clear();
        }

        // Now read tick `tick`'s environment and schedule transmissions for `[t_us, t_us + tick_us)`.
        let b = spec.bottleneck[tick];
        let r = &spec.radio[tick];
        let d = spec.device[tick];
        let w = spec.workload[tick];

        if encode_window.len() >= 20 {
            encode_window.pop_front();
        }
        encode_window.push_back(d.encode_ms);
        last_on_battery = d.on_battery;

        // Accumulate episode oracle capacity & base RTT (calibrated marginal loss = `r.loss_prob`).
        let tick_net_cap = if w.video_active && !d.sleep_blackhole {
            let airtime_factor = (1.0 - (r.blackout_ms / 100.0).min(0.35)).max(0.5);
            let net = (b.available_mbps - b.competing_mbps).max(MIN_VIDEO_MBPS) * airtime_factor;
            (net * (1.0 - r.loss_prob.clamp(0.0, 1.0))).clamp(MIN_VIDEO_MBPS, MAX_VIDEO_MBPS)
        } else {
            0.0
        };
        oracle_cap_sum += tick_net_cap;
        base_rtt_sum += r.base_one_way_ms * 2.0;

        // 3. Apply periodic radio blackout / AWDL off-channel scan pause.
        link.apply_blackout(t_us, r.blackout_ms);

        // 4. 10 ms fast cliff watchdog (`VirtualAbrV4` only), consuming each fresh RTT once.
        if policy == AbrPolicy::VirtualAbrV4 {
            let silence_ms = if rx.last_pong_us > 0 {
                t_us.saturating_sub(rx.last_pong_us) as f64 / 1_000.0
            } else {
                0.0
            };
            let fresh_rtt = rx.latest_rtt_ms.take();
            if let Some(drain_ms) = abr.check_fast_cliff(t_us, fresh_rtt, silence_ms) {
                current_mbps = abr.current_mbps;
                drain_until_us = t_us.saturating_add(drain_ms * 1_000);
            }
        }

        // Drain local virtual media buffer according to link capacity.
        let drained_bytes =
            ((b.available_mbps * 1_000_000.0 / 8.0) * (tick_ms as f64 / 1_000.0)) as usize;
        media_buf_used_bytes = media_buf_used_bytes.saturating_sub(drained_bytes);

        // Prepare chronological TX list for this 10 ms tick.
        scheduled_tx.clear();

        // 4a. Background cross-traffic & clipboard bulk bursts.
        let competing_bytes =
            ((b.competing_mbps * 1_000_000.0 / 8.0) * (tick_ms as f64 / 1_000.0)) as usize;
        let clipboard_bytes = (w.clipboard_burst_kb as usize).min(64) * 1_024;
        let bg_total_bytes = competing_bytes + clipboard_bytes;
        if bg_total_bytes > 0 {
            let bg_slices = (bg_total_bytes / 1_100).max(1);
            let slice_sz = (bg_total_bytes / bg_slices).max(64);
            for s in 0..bg_slices {
                let ts = t_us + ((s as u64) * tick_us) / (bg_slices as u64);
                scheduled_tx.push(ScheduledTx {
                    send_us: ts,
                    priority: 3,
                    kind: ScheduledTxKind::Background { bytes: slice_sz },
                });
            }
        }

        // During sleep/roam blackhole, host stops generating input/video while background/link continues.
        if d.sleep_blackhole {
            media_buf_used_bytes /= 2;
            scheduled_tx.sort_by_key(|tx| (tx.send_us, tx.priority));
            for tx in &scheduled_tx {
                if let ScheduledTxKind::Background { bytes } = tx.kind {
                    link.enqueue_background(tx.send_us, bytes, b);
                }
            }
            continue;
        }

        // 5. Handle border transition over reliable control plane (NO direct receiver repair!).
        if w.border_transition {
            let held = sender_keys;
            sender_keys.clear();
            scheduled_keys.clear();
            held.for_each_set(|k| {
                let ev = InputEvent::new_in_epoch(
                    next_seq,
                    t_us,
                    focus_epoch,
                    InputKind::KeyUp,
                    k as u16,
                    0,
                    0,
                );
                next_seq += 1;
                let mut out = [ev; 4];
                let count = packer.pack(ev, t_us, &mut out);
                scheduled_tx.push(ScheduledTx {
                    send_us: t_us,
                    priority: 0,
                    kind: ScheduledTxKind::Input {
                        wire: encode_bundle(&out, count),
                        count,
                        is_tracked_probe: false,
                        is_tracked_primary: false,
                    },
                });
            });

            // Package closing epoch's final quiescent MouseAccum sentinel inside the ordered
            // reliable control-plane switch frame so it arrives through `in_flight` before Leave.
            let (final_ax, final_ay) = sender_acc.push_delta(0, 0);
            let sentinel_seq = next_seq;
            next_seq += 1;

            let old_epoch = focus_epoch;
            focus_epoch += 1;
            sender_acc.reset();
            packer.reset();
            sim_cursor_x = 12;
            abs_sweep_x = 4_000;

            let ctrl_delay_us = (r.base_one_way_ms * 1_000.0) as u64;
            order_counter += 1;
            in_flight.push(InFlightItem {
                deliver_at_us: t_us.saturating_add(ctrl_delay_us),
                order_id: order_counter,
                payload: InFlightPayload::ControlEpochSwitch {
                    old_epoch,
                    new_epoch: focus_epoch,
                    edge_norm: 0.5,
                    closing_sentinel: (sentinel_seq, final_ax, final_ay),
                },
            });

            // Adversarial delayed stale-epoch packets (must ALL be rejected by `FocusStateMachine`).
            let stale_events = [
                InputEvent::new_in_epoch(
                    next_seq,
                    t_us,
                    old_epoch,
                    InputKind::MouseAccum,
                    0,
                    final_ax + 400,
                    final_ay - 200,
                ),
                InputEvent::new_in_epoch(
                    next_seq + 1,
                    t_us,
                    old_epoch,
                    InputKind::MouseAbs,
                    0,
                    12_000,
                    32_768,
                ),
                InputEvent::new_in_epoch(
                    next_seq + 2,
                    t_us,
                    old_epoch,
                    InputKind::KeyDown,
                    KEY_A as u16,
                    1,
                    0,
                ),
                InputEvent::new_in_epoch(
                    next_seq + 3,
                    t_us,
                    old_epoch,
                    InputKind::FocusEnter,
                    0,
                    500_000,
                    0,
                ),
                InputEvent::new_in_epoch(
                    next_seq + 4,
                    t_us,
                    0,
                    InputKind::FocusEnter,
                    0,
                    500_000,
                    0,
                ),
            ];
            next_seq += 5;
            for (idx, stale_ev) in stale_events.into_iter().enumerate() {
                order_counter += 1;
                in_flight.push(InFlightItem {
                    deliver_at_us: t_us
                        .saturating_add(ctrl_delay_us)
                        .saturating_add(15_000 + (idx as u64) * 8_000),
                    order_id: order_counter,
                    payload: InFlightPayload::InputDatagram {
                        wire: encode_bundle(&[stale_ev], 1),
                        count: 1,
                        is_tracked_primary: false,
                    },
                });
            }
        }

        // 6. Discrete key chord event packed through REAL `TwoLanePacker` (actual bytes sent!).
        if let Some(pos) = scheduled_keys.iter().position(|&(_, _, fire_t)| tick >= fire_t) {
            let (k, is_down, _) = scheduled_keys.swap_remove(pos);
            let kind = if is_down {
                sender_keys.insert(k);
                InputKind::KeyDown
            } else {
                sender_keys.remove(k);
                InputKind::KeyUp
            };
            let key_ev = InputEvent::new_in_epoch(
                next_seq,
                t_us,
                focus_epoch,
                kind,
                k as u16,
                i32::from(is_down),
                0,
            );
            next_seq += 1;
            let mut out = [key_ev; 4];
            let count = packer.pack(key_ev, t_us, &mut out);
            scheduled_tx.push(ScheduledTx {
                send_us: t_us,
                priority: 0,
                kind: ScheduledTxKind::Input {
                    wire: encode_bundle(&out, count),
                    count,
                    is_tracked_probe: false,
                    is_tracked_primary: false,
                },
            });
        } else if w.key_chord_burst {
            let (k1, k2) = chord_keys[workload_rng.random_range(0..chord_keys.len())];
            sender_keys.insert(k1);
            scheduled_keys.push((k2, true, tick + 1));
            scheduled_keys.push((k2, false, tick + 5));
            scheduled_keys.push((k1, false, tick + 7));
            let key_ev = InputEvent::new_in_epoch(
                next_seq,
                t_us,
                focus_epoch,
                InputKind::KeyDown,
                k1 as u16,
                1,
                0,
            );
            next_seq += 1;
            let mut out = [key_ev; 4];
            let count = packer.pack(key_ev, t_us, &mut out);
            scheduled_tx.push(ScheduledTx {
                send_us: t_us,
                priority: 0,
                kind: ScheduledTxKind::Input {
                    wire: encode_bundle(&out, count),
                    count,
                    is_tracked_probe: false,
                    is_tracked_primary: false,
                },
            });
        }

        // 7. Continuous pointer stream (MouseAccum + MouseAbs) via REAL `TwoLanePacker`.
        let mouse_events_this_tick = ((w.mouse_hz as u64 * tick_ms) / 1_000).clamp(1, 10) as usize;
        for m in 0..mouse_events_this_tick {
            let m_us = t_us + ((m as u64) * tick_us) / (mouse_events_this_tick as u64);
            let ev = if (tick + m).is_multiple_of(3) {
                abs_sweep_x = (abs_sweep_x + 25).min(65_000);
                let ev = InputEvent::new_in_epoch(
                    next_seq,
                    m_us,
                    focus_epoch,
                    InputKind::MouseAbs,
                    0,
                    abs_sweep_x,
                    32_768,
                );
                next_seq += 1;
                ev
            } else {
                let dx = if sim_cursor_x < 300 {
                    40
                } else if sim_cursor_x > 1_550 {
                    -40
                } else {
                    workload_rng.random_range(-12..=12i32)
                };
                let dy = workload_rng.random_range(-8..=8i32);
                sim_cursor_x += dx;
                expected_mouse_total.0 = expected_mouse_total.0.wrapping_add(dx);
                expected_mouse_total.1 = expected_mouse_total.1.wrapping_add(dy);
                let (ax, ay) = sender_acc.push_delta(dx, dy);
                let ev = InputEvent::new_in_epoch(
                    next_seq,
                    m_us,
                    focus_epoch,
                    InputKind::MouseAccum,
                    0,
                    ax,
                    ay,
                );
                next_seq += 1;
                ev
            };

            let discrete_before = *packer.discrete_history();
            let mut out = [ev; 4];
            let count = packer.pack(ev, m_us, &mut out);
            if *packer.discrete_history() != discrete_before {
                discrete_fec_evictions += 1;
            }

            let wire_len = count * INPUT_EVENT_WIRE_LEN;
            mouse_pkts_sent += 1;
            mouse_wire_bytes_total += wire_len as u64;

            scheduled_tx.push(ScheduledTx {
                send_us: m_us,
                priority: 1,
                kind: ScheduledTxKind::Input {
                    wire: encode_bundle(&out, count),
                    count,
                    is_tracked_probe: false,
                    is_tracked_primary: false,
                },
            });
        }

        // 8. 100 Hz stride-interleaved input probe / keepalive (strictly causal tracking).
        let probe_ev =
            InputEvent::new_in_epoch(next_seq, t_us, focus_epoch, InputKind::Ping, 0, 0, 0);
        next_seq += 1;
        tracked_seqs.insert(probe_ev.seq);
        tracked_seq_ticks.push((probe_ev.seq, tick));
        step_input_sent += 1;
        if capture_oracle_snapshots {
            pending_tracked.push_back((probe_ev.seq, t_us));
        }

        probe_ring.rotate_right(1);
        probe_ring[0] = Some(probe_ev);

        let offsets = if policy == AbrPolicy::VirtualAbrV4 && abr.is_stressed(t_us) {
            [0usize, 2, 6, 14]
        } else {
            [0usize, 1, 3, 6]
        };
        let mut bundle = [probe_ev; 4];
        let mut bundle_len = 0usize;
        for off in offsets {
            if let Some(ev_slot) = probe_ring[off]
                && ev_slot.epoch == focus_epoch
            {
                bundle[bundle_len] = ev_slot;
                bundle_len += 1;
            }
        }
        scheduled_tx.push(ScheduledTx {
            send_us: t_us,
            priority: 0,
            kind: ScheduledTxKind::Input {
                wire: encode_bundle(&bundle, bundle_len),
                count: bundle_len,
                is_tracked_probe: true,
                is_tracked_primary: true,
            },
        });

        // Periodic authoritative `KeyStateSync` over reliable control plane every 250 ms.
        if tick % 25 == 24 {
            let ctrl_delay_us = ((r.base_one_way_ms + 4.0) * 1_000.0) as u64;
            order_counter += 1;
            in_flight.push(InFlightItem {
                deliver_at_us: t_us.saturating_add(ctrl_delay_us),
                order_id: order_counter,
                payload: InFlightPayload::KeyStateSync { keys: sender_keys },
            });
        }

        // 9. Frame-paced video slices with real `current_fps` cadence & `current_fec_pct` parity!
        if w.video_active {
            let paused = policy == AbrPolicy::VirtualAbrV4 && t_us < drain_until_us;
            let frame_interval_us = 1_000_000u64 / u64::from(current_fps.max(1));
            if next_video_frame_us < t_us {
                next_video_frame_us = t_us;
            }
            let tick_end_us = t_us.saturating_add(tick_us);
            while next_video_frame_us < tick_end_us {
                let frame_ts = next_video_frame_us;
                next_video_frame_us = next_video_frame_us.saturating_add(frame_interval_us);
                if paused {
                    continue;
                }
                let bytes_per_frame =
                    ((current_mbps * 1_000_000.0 / 8.0) / f64::from(current_fps.max(1))).round()
                        as usize;
                let data_slices = (bytes_per_frame / VIDEO_SLICE_BYTES).max(1);
                let parity_slices = if policy == AbrPolicy::VirtualAbrV4 && current_fec_pct > 0 {
                    ((data_slices * usize::from(current_fec_pct)).div_ceil(100)).max(1)
                } else {
                    0
                };
                let total_frame_slices = data_slices + parity_slices;
                fec_group_id += 1;
                let pace_span_us = frame_interval_us
                    .min(tick_end_us.saturating_sub(frame_ts))
                    .max(1);
                for s in 0..total_frame_slices {
                    let s_us = frame_ts + ((s as u64) * pace_span_us) / (total_frame_slices as u64);
                    scheduled_tx.push(ScheduledTx {
                        send_us: s_us,
                        priority: 2,
                        kind: ScheduledTxKind::Video {
                            bytes: VIDEO_SLICE_BYTES,
                            is_parity: s >= data_slices,
                            fec_group: fec_group_id,
                            group_data_slices: data_slices.min(u16::MAX as usize) as u16,
                        },
                    });
                }
            }
        }

        // 10. Execute ALL scheduled transmissions for this tick in strict chronological `send_us` order!
        scheduled_tx.sort_by_key(|tx| (tx.send_us, tx.priority));
        for tx in scheduled_tx.drain(..) {
            match tx.kind {
                ScheduledTxKind::Background { bytes } => {
                    link.enqueue_background(tx.send_us, bytes, b);
                }
                ScheduledTxKind::Input {
                    wire,
                    count,
                    is_tracked_probe,
                    is_tracked_primary,
                } => {
                    let wire_len = count * INPUT_EVENT_WIRE_LEN;
                    if let Some((deliver_at_us, pong_at_us)) = link.send_input_datagram(
                        tx.send_us,
                        wire_len,
                        b,
                        r,
                        d,
                        is_tracked_probe,
                        &mut input_radio_rng,
                    ) {
                        order_counter += 1;
                        in_flight.push(InFlightItem {
                            deliver_at_us,
                            order_id: order_counter,
                            payload: InFlightPayload::InputDatagram {
                                wire,
                                count,
                                is_tracked_primary,
                            },
                        });
                        if let Some(p_us) = pong_at_us {
                            order_counter += 1;
                            in_flight.push(InFlightItem {
                                deliver_at_us: p_us,
                                order_id: order_counter,
                                payload: InFlightPayload::Pong {
                                    send_ts_us: tx.send_us,
                                },
                            });
                        }
                    }
                }
                ScheduledTxKind::Video {
                    bytes,
                    is_parity,
                    fec_group,
                    group_data_slices,
                } => {
                    let free_buf = V4_MEDIA_BUF_BYTES.saturating_sub(media_buf_used_bytes);
                    if policy == AbrPolicy::VirtualAbrV4
                        && free_buf < V4_MEDIA_BACKPRESSURE_FREE_BYTES
                    {
                        continue;
                    }
                    if !is_parity {
                        video_data_slices_sent += 1;
                    }
                    let outcome =
                        link.send_video_slice(tx.send_us, bytes, b, r, &mut video_radio_rng);
                    if let Some(deliver_at_us) = outcome.deliver_at_us {
                        order_counter += 1;
                        in_flight.push(InFlightItem {
                            deliver_at_us,
                            order_id: order_counter,
                            payload: InFlightPayload::VideoSlice {
                                bytes,
                                is_parity,
                                fec_group,
                                group_data_slices,
                            },
                        });
                    }
                    order_counter += 1;
                    in_flight.push(InFlightItem {
                        deliver_at_us: outcome.feedback_at_us,
                        order_id: order_counter,
                        payload: InFlightPayload::MediaFeedback {
                            send_us: tx.send_us,
                            delivered: outcome.deliver_at_us.is_some(),
                            ecn_marked: outcome.ecn_marked,
                        },
                    });
                    if outcome.queued_us > 12_000 {
                        media_buf_used_bytes =
                            (media_buf_used_bytes + bytes).min(V4_MEDIA_BUF_BYTES);
                    }
                }
            }
        }
    }

    // Teardown: send final reliable control-plane quiescent MouseAccum sentinel + current
    // `sender_keys` (WITHOUT clearing `sender_keys` or calling receiver methods directly!)
    // through `in_flight` and drain all remaining arrivals.
    let end_tx_us = (num_ticks as u64) * tick_us;
    let last_prop_us = spec
        .radio
        .last()
        .map_or(2_000, |r| ((r.base_one_way_ms + 4.0) * 1_000.0) as u64);
    let (final_ax, final_ay) = sender_acc.push_delta(0, 0);
    let sentinel_seq = next_seq;
    order_counter += 1;
    in_flight.push(InFlightItem {
        deliver_at_us: end_tx_us.saturating_add(last_prop_us),
        order_id: order_counter,
        payload: InFlightPayload::ControlTeardownFlush {
            epoch: focus_epoch,
            sentinel: (sentinel_seq, final_ax, final_ay),
            keys: sender_keys,
        },
    });

    let drain_end_us = end_tx_us.saturating_add(2_000_000);
    rx.drain_arrivals(drain_end_us, &mut in_flight, &tracked_seqs);
    rx.flush_fec_group();

    // Honest stuck-key check: count any discrepancy between receiver and sender key/button state
    // (plus any unexpectedly held keys after the natural quiet tail).
    let mut stuck_keys: u32 = 0;
    for k in 0u8..=255 {
        if rx.keys.pressed_keys().contains(k) != sender_keys.contains(k) {
            stuck_keys += 1;
        }
    }
    stuck_keys += rx.keys.pressed_buttons().count_ones();

    let mouse_drift = (
        expected_mouse_total.0.wrapping_sub(rx.injected_mouse_total.0),
        expected_mouse_total.1.wrapping_sub(rx.injected_mouse_total.1),
    );

    // Post-episode aggregation: evaluate input delivery across all tracked probes that had an
    // unobstructed 160 ms FEC horizon (this post-hoc filter never influences in-episode state!).
    let mut input_sent: u64 = 0;
    let mut input_delivered: u64 = 0;
    let mut input_recovered_fec: u64 = 0;
    for &(seq, sent_tick) in &tracked_seq_ticks {
        let horizon_end = (sent_tick + 16).min(num_ticks);
        let obstructed = sent_tick + 16 >= num_ticks
            || ((sent_tick + 1)..horizon_end).any(|k| {
                spec.workload[k].border_transition || spec.device[k].sleep_blackhole
            });
        if obstructed {
            continue;
        }
        input_sent += 1;
        if rx.delivered_tracked_seqs.contains(&seq) {
            input_delivered += 1;
            if rx.recovered_tracked_seqs.contains(&seq) {
                input_recovered_fec += 1;
            }
        }
    }
    let unrecovered_input = input_sent.saturating_sub(input_delivered);
    let unrecovered_input_loss_pct = if input_sent > 0 {
        (unrecovered_input as f64 / input_sent as f64) * 100.0
    } else {
        0.0
    };

    rx.rtts_ms.sort_by(|a, b| a.total_cmp(b));
    let input_rtt_p50_ms = percentile_sorted(&rx.rtts_ms, 50);
    let input_rtt_p99_ms = percentile_sorted(&rx.rtts_ms, 99);

    let video_goodput_mbps = if duration_s > 0.0 {
        (rx.video_bytes_delivered as f64 * 8.0) / (duration_s * 1_000_000.0)
    } else {
        0.0
    };
    let oracle_capacity_mbps = if num_ticks > 0 {
        oracle_cap_sum / (num_ticks as f64)
    } else {
        0.0
    };
    let utilization_pct = if oracle_capacity_mbps > 1e-6 {
        ((video_goodput_mbps / oracle_capacity_mbps) * 100.0).clamp(0.0, 100.0)
    } else {
        100.0
    };
    let video_loss_pct = if video_data_slices_sent > 0 {
        (video_data_slices_sent.saturating_sub(rx.video_data_delivered) as f64
            / video_data_slices_sent as f64)
            * 100.0
    } else {
        0.0
    };
    let avg_mouse_wire_bytes = if mouse_pkts_sent > 0 {
        mouse_wire_bytes_total as f64 / mouse_pkts_sent as f64
    } else {
        INPUT_EVENT_WIRE_LEN as f64
    };

    let mean_base_rtt_ms = if num_ticks > 0 {
        base_rtt_sum / (num_ticks as f64)
    } else {
        0.0
    };
    let fps_switches_per_sec = if duration_s > 0.0 {
        fps_switches as f64 / duration_s
    } else {
        0.0
    };
    let scalar_reward = compute_scalar_reward(
        video_goodput_mbps,
        input_rtt_p99_ms,
        mean_base_rtt_ms,
        unrecovered_input_loss_pct,
        video_loss_pct,
        fps_switches_per_sec,
    );

    let metrics = ScenarioMetrics {
        seed: spec.seed,
        regime: spec.regime,
        policy_name: Cow::Borrowed(policy.name()),
        input_sent,
        input_delivered,
        input_recovered_fec,
        unrecovered_input_loss_pct,
        mouse_drift,
        abs_backward_snaps: rx.abs_backward_snaps,
        stuck_keys,
        stale_epoch_injected: rx.stale_epoch_injected,
        avg_mouse_wire_bytes,
        discrete_fec_evictions,
        input_rtt_p50_ms,
        input_rtt_p99_ms,
        video_goodput_mbps,
        oracle_capacity_mbps,
        utilization_pct,
        video_loss_pct,
        fps_switches,
        scalar_reward,
    };

    (metrics, snapshots)
}

/// Execute `spec` in accelerated pure virtual time against `policy`.
pub fn run_scenario(spec: &ScenarioSpec, policy: AbrPolicy) -> ScenarioMetrics {
    let (metrics, _) = simulate_core(spec, policy, false);
    metrics
}

/// Emit 50 ms hindsight-oracle training steps (`OracleStep`) over `spec`.
///
/// Each step contains:
/// - `state_vec`: 18-float strictly causal observation sampled at `t_ms` from a `VirtualAbrV4`
///   trajectory (depends ONLY on feedback/events at `<= t_ms`).
/// - `(oracle_mbps, oracle_fps, oracle_fec_pct, oracle_pause_ms)`: 200 ms lookahead-optimal
///   action evaluated over `[t_ms, t_ms + 200 ms)`.
/// - `reward`: forward 200 ms scalar reward evaluated for that exact oracle action (including
///   FEC parity overhead, pause fraction, residual loss after FEC, queue excess, and FPS switch).
pub fn compute_hindsight_oracle_steps(spec: &ScenarioSpec) -> Vec<OracleStep> {
    let (_, snapshots) = simulate_core(spec, AbrPolicy::VirtualAbrV4, true);
    let num_ticks = spec
        .bottleneck
        .len()
        .min(spec.radio.len())
        .min(spec.device.len())
        .min(spec.workload.len());

    let mut steps = Vec::with_capacity(snapshots.len());
    let mut prev_oracle_fps: u32 = 120;

    for snap in snapshots {
        let start = snap.tick_idx.min(num_ticks.saturating_sub(1));
        let end = (start + 20).min(num_ticks); // 200 ms lookahead horizon.
        if start >= end {
            continue;
        }

        // Track un-clamped net capacity so 10% headroom on a 500 Mbps LAN still yields 30.0 Mbps!
        let mut min_future_raw_net = f64::INFINITY;
        let mut max_marginal_loss = 0.0f64;
        let mut mean_marginal_loss = 0.0f64;
        let mut upcoming_blackhole = false;
        let mut active_ticks = 0usize;
        let mut max_encode_ms = spec.device[start].encode_ms;
        let mut base_rtt_acc = 0.0f64;
        let horizon_ticks = end - start;

        for k in start..end {
            let b = spec.bottleneck[k];
            let r = &spec.radio[k];
            let d = spec.device[k];
            let w = spec.workload[k];
            if d.sleep_blackhole {
                upcoming_blackhole = true;
                min_future_raw_net = MIN_VIDEO_MBPS;
            } else {
                let airtime_factor = (1.0 - (r.blackout_ms / 100.0).min(0.35)).max(0.5);
                let raw_net =
                    (b.available_mbps - b.competing_mbps).max(MIN_VIDEO_MBPS) * airtime_factor;
                min_future_raw_net = min_future_raw_net.min(raw_net);
                if w.video_active {
                    active_ticks += 1;
                }
            }
            let loss = r.loss_prob.clamp(0.0, 1.0);
            max_marginal_loss = max_marginal_loss.max(loss);
            mean_marginal_loss += loss;
            max_encode_ms = max_encode_ms.max(d.encode_ms);
            base_rtt_acc += r.base_one_way_ms * 2.0;
        }
        mean_marginal_loss /= horizon_ticks as f64;
        let mean_base_rtt = base_rtt_acc / horizon_ticks as f64;
        let active_frac = active_ticks as f64 / horizon_ticks as f64;

        // Hindsight-optimal bitrate applies 10% headroom BEFORE clamping to `MAX_VIDEO_MBPS`
        // so clean high-capacity links reach full 30.0 Mbps instead of capping at 27.0 Mbps.
        let oracle_mbps = (min_future_raw_net * 0.90).clamp(MIN_VIDEO_MBPS, MAX_VIDEO_MBPS);

        // Hindsight-optimal FPS respects bitrate, workload target, and thermal budget.
        let target_fps = spec.workload[start].target_fps;
        let oracle_fps = if oracle_mbps >= 10.0 && max_encode_ms <= 12.0 && target_fps >= 120 {
            120
        } else if oracle_mbps >= 4.0 && max_encode_ms <= 16.0 {
            60
        } else {
            30
        };

        // Hindsight-optimal FEC parity in {0%, 5%, 10%, 20%}.
        let oracle_fec_pct: u8 = if max_marginal_loss >= 0.04 {
            20
        } else if max_marginal_loss >= 0.02 {
            10
        } else if max_marginal_loss >= 0.005 {
            5
        } else {
            0
        };

        // Hindsight-optimal drain pause in [0, 75] ms when a cliff or queue spike approaches.
        let ema_queue_ms = (snap.state_vec[1] as f64) * 200.0;
        let cliff_ahead = upcoming_blackhole || min_future_raw_net < snap.current_mbps * 0.65;
        let oracle_pause_ms: u32 = if cliff_ahead || ema_queue_ms > 28.0 {
            (ema_queue_ms + if cliff_ahead { 30.0 } else { 10.0 }).clamp(15.0, 75.0) as u32
        } else {
            0
        };

        // Forward 200 ms scalar reward aligned with THIS exact oracle action.
        let pause_frac = (f64::from(oracle_pause_ms) / 200.0).clamp(0.0, 1.0);
        let parity_ratio = f64::from(oracle_fec_pct) / 100.0;
        let data_rate_mbps = oracle_mbps / (1.0 + parity_ratio);
        let residual_loss = (mean_marginal_loss - parity_ratio * 0.85).clamp(0.0, 1.0);
        let expected_goodput =
            data_rate_mbps * active_frac * (1.0 - pause_frac) * (1.0 - residual_loss);
        let overshoot_ratio =
            ((oracle_mbps - min_future_raw_net).max(0.0) / min_future_raw_net.max(0.5)).min(2.0);
        let drained_q = (ema_queue_ms - f64::from(oracle_pause_ms) * 0.8).max(0.0);
        let expected_p99_ms = mean_base_rtt + drained_q + overshoot_ratio * 40.0;
        let fps_sw_per_s = if oracle_fps != prev_oracle_fps {
            1.0 / 0.200
        } else {
            0.0
        };
        prev_oracle_fps = oracle_fps;

        let reward = compute_scalar_reward(
            expected_goodput,
            expected_p99_ms,
            mean_base_rtt,
            0.0,
            residual_loss * 100.0,
            fps_sw_per_s,
        );

        steps.push(OracleStep {
            t_ms: snap.t_ms,
            state_vec: snap.state_vec,
            oracle_mbps,
            oracle_fps,
            oracle_fec_pct,
            oracle_pause_ms,
            reward,
        });
    }

    steps
}

/// Run `seeds` domain-randomized scenarios (evaluating `VirtualAbrV4` and A/B baseline
/// `Fixed30Mbps`), print a per-regime summary table + aggregate percentiles + repro commands
/// for any failing seed, and return a structured [`FuzzNetemSummary`].
pub fn run_fuzz_netem(
    seeds: usize,
    duration_s: u64,
    base_seed: u64,
    gate_mode: bool,
) -> FuzzNetemSummary {
    if seeds == 0 || duration_s == 0 {
        eprintln!(
            "Invalid fuzz-netem parameters: seeds={seeds}, duration_s={duration_s} (both must be >= 1)"
        );
        return FuzzNetemSummary {
            seeds_run: 0,
            passed: false,
            worst_input_loss_pct: 0.0,
            p50_input_rtt_ms: 0.0,
            p95_input_rtt_ms: 0.0,
            median_utilization_pct: 0.0,
            total_stuck_keys: 0,
            total_backward_snaps: 0,
            total_discrete_evictions: 0,
            worst_avg_mouse_bytes: 0.0,
            failed_seeds: Vec::new(),
        };
    }

    let mut v4_results: Vec<ScenarioMetrics> = Vec::with_capacity(seeds);
    let mut fixed_results: Vec<ScenarioMetrics> = Vec::with_capacity(seeds);
    let mut failed_seeds: Vec<(u64, String)> = Vec::new();

    for i in 0..seeds {
        let seed = base_seed.wrapping_add(i as u64);
        let spec = generate_scenario(seed, duration_s);
        let v4 = run_scenario(&spec, AbrPolicy::VirtualAbrV4);
        let fixed = run_scenario(&spec, AbrPolicy::Fixed30Mbps);

        let mut reasons: Vec<String> = Vec::new();
        if v4.stuck_keys != 0 {
            reasons.push(format!("stuck_keys={}", v4.stuck_keys));
        }
        if v4.abs_backward_snaps != 0 {
            reasons.push(format!("abs_backward_snaps={}", v4.abs_backward_snaps));
        }
        if v4.discrete_fec_evictions != 0 {
            reasons.push(format!(
                "discrete_fec_evictions={}",
                v4.discrete_fec_evictions
            ));
        }
        if v4.mouse_drift != (0, 0) {
            reasons.push(format!("mouse_drift={:?}", v4.mouse_drift));
        }
        if v4.stale_epoch_injected != 0 {
            reasons.push(format!("stale_epoch_injected={}", v4.stale_epoch_injected));
        }
        if v4.unrecovered_input_loss_pct > 0.10 {
            reasons.push(format!(
                "unrecovered_input_loss_pct={:.3}% > 0.10%",
                v4.unrecovered_input_loss_pct
            ));
        }
        if v4.avg_mouse_wire_bytes > 38.0 {
            reasons.push(format!(
                "avg_mouse_wire_bytes={:.1}B > 38.0B",
                v4.avg_mouse_wire_bytes
            ));
        }
        if !reasons.is_empty() {
            failed_seeds.push((seed, reasons.join(", ")));
        }

        v4_results.push(v4);
        fixed_results.push(fixed);
    }

    let mut rtts_p50: Vec<f64> = v4_results.iter().map(|m| m.input_rtt_p50_ms).collect();
    let mut rtts_p99: Vec<f64> = v4_results.iter().map(|m| m.input_rtt_p99_ms).collect();
    let mut utils: Vec<f64> = v4_results.iter().map(|m| m.utilization_pct).collect();
    rtts_p50.sort_by(|a, b| a.total_cmp(b));
    rtts_p99.sort_by(|a, b| a.total_cmp(b));
    utils.sort_by(|a, b| a.total_cmp(b));

    let worst_input_loss_pct = v4_results
        .iter()
        .map(|m| m.unrecovered_input_loss_pct)
        .fold(0.0f64, f64::max);
    let p50_input_rtt_ms = median_sorted(&rtts_p50);
    let p95_input_rtt_ms = percentile_sorted(&rtts_p99, 95);
    let median_utilization_pct = median_sorted(&utils);
    let total_stuck_keys: u64 = v4_results.iter().map(|m| m.stuck_keys as u64).sum();
    let total_backward_snaps: u64 = v4_results.iter().map(|m| m.abs_backward_snaps).sum();
    let total_discrete_evictions: u64 = v4_results.iter().map(|m| m.discrete_fec_evictions).sum();
    let worst_avg_mouse_bytes = v4_results
        .iter()
        .map(|m| m.avg_mouse_wire_bytes)
        .fold(0.0f64, f64::max);

    let util_ok = median_utilization_pct >= 65.0;
    let passed = failed_seeds.is_empty() && util_ok;

    println!(
        "=== Domain-Randomized 4-Axis Simulator (fuzz-netem) | seeds={} duration={}s base_seed={} gate={} ===",
        seeds, duration_s, base_seed, gate_mode
    );
    println!(
        "  {:20} | {:>3} | {:>14} | {:>14} | {:>14} | {:>15}",
        "Regime", "N", "V4 Goodput/Utl", "V4 P99 / Loss", "Fix P99 / Loss", "Reward V4 vs Fix"
    );
    println!("  {}", "-".repeat(94));

    for regime in RegimeArchetype::ALL {
        let mut count = 0usize;
        let mut v4_gp = 0.0f64;
        let mut v4_ut = 0.0f64;
        let mut v4_p99 = 0.0f64;
        let mut v4_in_loss = 0.0f64;
        let mut v4_rew = 0.0f64;
        let mut fx_p99 = 0.0f64;
        let mut fx_in_loss = 0.0f64;
        let mut fx_rew = 0.0f64;

        for (v4, fx) in v4_results.iter().zip(fixed_results.iter()) {
            if v4.regime == regime {
                count += 1;
                v4_gp += v4.video_goodput_mbps;
                v4_ut += v4.utilization_pct;
                v4_p99 += v4.input_rtt_p99_ms;
                v4_in_loss = v4_in_loss.max(v4.unrecovered_input_loss_pct);
                v4_rew += v4.scalar_reward;
                fx_p99 += fx.input_rtt_p99_ms;
                fx_in_loss = fx_in_loss.max(fx.unrecovered_input_loss_pct);
                fx_rew += fx.scalar_reward;
            }
        }
        if count > 0 {
            let c = count as f64;
            println!(
                "  {:20} | {:>3} | {:>5.1}M ({:>4.1}%) | {:>5.1}ms {:>4.2}% | {:>5.1}ms {:>4.2}% | {:>6.1} vs {:>6.1}",
                regime.name(),
                count,
                v4_gp / c,
                v4_ut / c,
                v4_p99 / c,
                v4_in_loss,
                fx_p99 / c,
                fx_in_loss,
                v4_rew / c,
                fx_rew / c,
            );
        }
    }

    println!("  {}", "-".repeat(94));
    println!(
        "  Aggregate (VirtualAbrV4): P50_RTT={:.1}ms P95_P99_RTT={:.1}ms | median_util={:.1}% | worst_input_loss={:.3}% | worst_mouse={:.1}B",
        p50_input_rtt_ms,
        p95_input_rtt_ms,
        median_utilization_pct,
        worst_input_loss_pct,
        worst_avg_mouse_bytes,
    );
    println!(
        "  Safety Invariants       : stuck_keys={} backward_snaps={} discrete_evictions={} failed_seeds={}",
        total_stuck_keys,
        total_backward_snaps,
        total_discrete_evictions,
        failed_seeds.len(),
    );

    if !failed_seeds.is_empty() {
        for (seed, reason) in &failed_seeds {
            println!(
                "  FAIL seed={} ({}) -> repro: plugged-in-bench fuzz-netem --seed {} --seeds 1 --duration-s {} --gate",
                seed, reason, seed, duration_s
            );
        }
    }
    if !util_ok {
        println!(
            "  FAIL aggregate utilization gate: median_utilization_pct={:.1}% < 65.0%",
            median_utilization_pct
        );
    }
    if gate_mode {
        println!("  [GATE] {}", if passed { "PASS" } else { "FAIL" });
    }

    FuzzNetemSummary {
        seeds_run: seeds,
        passed,
        worst_input_loss_pct,
        p50_input_rtt_ms,
        p95_input_rtt_ms,
        median_utilization_pct,
        total_stuck_keys,
        total_backward_snaps,
        total_discrete_evictions,
        worst_avg_mouse_bytes,
        failed_seeds,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::time::{Duration, Instant};

    use super::*;

    #[test]
    fn determinism_identical_seed_produces_bit_identical_spec_and_metrics() {
        for seed in [42u64, 1_337, 9_001] {
            let spec_a = generate_scenario(seed, 5);
            let spec_b = generate_scenario(seed, 5);
            assert_eq!(
                serde_json::to_string(&spec_a).expect("serialize spec_a"),
                serde_json::to_string(&spec_b).expect("serialize spec_b"),
                "ScenarioSpec must be bit-identical for seed {seed}"
            );

            let m_a = run_scenario(&spec_a, AbrPolicy::VirtualAbrV4);
            let m_b = run_scenario(&spec_b, AbrPolicy::VirtualAbrV4);
            assert_eq!(
                serde_json::to_string(&m_a).expect("serialize m_a"),
                serde_json::to_string(&m_b).expect("serialize m_b"),
                "ScenarioMetrics must be bit-identical for seed {seed}"
            );

            let roundtrip: ScenarioMetrics =
                serde_json::from_str(&serde_json::to_string(&m_a).expect("json"))
                    .expect("deserialize ScenarioMetrics");
            assert_eq!(roundtrip.policy_name, "VirtualAbrV4");
            assert_eq!(roundtrip.seed, seed);
        }
    }

    #[test]
    fn safety_invariants_hold_across_30_randomized_seeds_and_all_regimes() {
        let mut seen_regimes = HashSet::new();
        let mut utils = Vec::with_capacity(30);

        for seed in 100..130u64 {
            let spec = generate_scenario(seed, 6);
            seen_regimes.insert(spec.regime);
            let m = run_scenario(&spec, AbrPolicy::VirtualAbrV4);

            assert_eq!(m.stuck_keys, 0, "seed {seed} ({:?}) had stuck keys", spec.regime);
            assert_eq!(
                m.abs_backward_snaps, 0,
                "seed {seed} ({:?}) had backward MouseAbs snaps",
                spec.regime
            );
            assert_eq!(
                m.discrete_fec_evictions, 0,
                "seed {seed} ({:?}) had discrete FEC evictions",
                spec.regime
            );
            assert_eq!(
                m.mouse_drift,
                (0, 0),
                "seed {seed} ({:?}) had non-zero mouse drift",
                spec.regime
            );
            assert_eq!(
                m.stale_epoch_injected, 0,
                "seed {seed} ({:?}) injected stale epoch events",
                spec.regime
            );
            assert!(
                m.unrecovered_input_loss_pct <= 0.10,
                "seed {seed} ({:?}) unrecovered input loss {:.3}% > 0.10%",
                spec.regime,
                m.unrecovered_input_loss_pct
            );
            assert!(
                m.avg_mouse_wire_bytes <= 38.0,
                "seed {seed} avg_mouse_wire_bytes {:.1}B exceeded 38B two-lane budget",
                m.avg_mouse_wire_bytes
            );
            utils.push(m.utilization_pct);
        }

        assert_eq!(
            seen_regimes.len(),
            RegimeArchetype::ALL.len(),
            "30 seeds must cover every RegimeArchetype"
        );
        utils.sort_by(|a, b| a.total_cmp(b));
        let median_util = median_sorted(&utils);
        assert!(
            median_util >= 65.0,
            "median utilization {:.1}% fell below 65% gate",
            median_util
        );
    }

    #[test]
    fn virtual_abr_v4_beats_fixed_30mbps_on_degraded_cliffs_and_lte() {
        let elevator_seed = 7 * 10 + 4; // 74 -> ElevatorCliff
        let lte_seed = 7 * 10 + 3; // 73 -> Lte4g

        for (seed, expected_regime) in [
            (elevator_seed, RegimeArchetype::ElevatorCliff),
            (lte_seed, RegimeArchetype::Lte4g),
        ] {
            let spec = generate_scenario(seed, 8);
            assert_eq!(spec.regime, expected_regime);

            let v4 = run_scenario(&spec, AbrPolicy::VirtualAbrV4);
            let fixed = run_scenario(&spec, AbrPolicy::Fixed30Mbps);

            assert!(
                v4.input_rtt_p99_ms < fixed.input_rtt_p99_ms,
                "{:?}: V4 P99 ({:.1}ms) should beat Fixed30Mbps ({:.1}ms)",
                expected_regime,
                v4.input_rtt_p99_ms,
                fixed.input_rtt_p99_ms
            );
            assert!(
                v4.video_loss_pct < fixed.video_loss_pct,
                "{:?}: V4 video loss ({:.1}%) should beat Fixed30Mbps ({:.1}%)",
                expected_regime,
                v4.video_loss_pct,
                fixed.video_loss_pct
            );
            assert!(
                v4.unrecovered_input_loss_pct <= fixed.unrecovered_input_loss_pct,
                "{:?}: V4 input loss ({:.2}%) should not exceed Fixed30Mbps ({:.2}%)",
                expected_regime,
                v4.unrecovered_input_loss_pct,
                fixed.unrecovered_input_loss_pct
            );
            assert!(
                v4.scalar_reward > fixed.scalar_reward,
                "{:?}: V4 reward ({:.1}) should beat Fixed30Mbps ({:.1})",
                expected_regime,
                v4.scalar_reward,
                fixed.scalar_reward
            );
        }
    }

    #[test]
    fn hindsight_oracle_steps_are_finite_normalized_and_in_bounds() {
        let mut saw_full_30_mbps = false;
        for seed in [70u64, 71, 72, 73, 74, 75, 76] {
            let spec = generate_scenario(seed, 4);
            let steps = compute_hindsight_oracle_steps(&spec);
            assert!(
                steps.len() >= 75,
                "expected ~79 regular 50ms oracle steps for 4s scenario, got {}",
                steps.len()
            );

            for (idx, step) in steps.iter().enumerate() {
                if idx > 0 {
                    assert_eq!(
                        step.t_ms - steps[idx - 1].t_ms,
                        50,
                        "oracle steps must be emitted on regular 50 ms cadence"
                    );
                }
                if spec.regime == RegimeArchetype::GigabitLan && step.oracle_mbps >= 29.99 {
                    saw_full_30_mbps = true;
                }
                for (f_idx, &v) in step.state_vec.iter().enumerate() {
                    assert!(
                        v.is_finite(),
                        "seed {seed} step {idx} state_vec[{f_idx}] not finite: {v}"
                    );
                    if f_idx == 3 {
                        assert!(
                            (-1.0..=1.0).contains(&v),
                            "seed {seed} slope state_vec[3] out of [-1, 1]: {v}"
                        );
                    } else {
                        assert!(
                            (0.0..=1.0).contains(&v),
                            "seed {seed} state_vec[{f_idx}] out of [0, 1]: {v}"
                        );
                    }
                }
                let onehot_sum = step.state_vec[11]
                    + step.state_vec[12]
                    + step.state_vec[13]
                    + step.state_vec[14];
                assert!(
                    (onehot_sum - 1.0).abs() < 1e-6,
                    "seed {seed} link_class one-hot sum != 1.0: {onehot_sum}"
                );
                assert!(
                    step.oracle_mbps.is_finite()
                        && (MIN_VIDEO_MBPS..=MAX_VIDEO_MBPS).contains(&step.oracle_mbps),
                    "seed {seed} oracle_mbps out of bounds: {}",
                    step.oracle_mbps
                );
                assert!(
                    matches!(step.oracle_fps, 30 | 60 | 120),
                    "seed {seed} unexpected oracle_fps: {}",
                    step.oracle_fps
                );
                assert!(
                    matches!(step.oracle_fec_pct, 0 | 5 | 10 | 20),
                    "seed {seed} unexpected oracle_fec_pct: {}",
                    step.oracle_fec_pct
                );
                assert!(
                    step.oracle_pause_ms <= 75,
                    "seed {seed} oracle_pause_ms > 75: {}",
                    step.oracle_pause_ms
                );
                assert!(
                    step.reward.is_finite(),
                    "seed {seed} reward not finite: {}",
                    step.reward
                );
            }
        }
        assert!(
            saw_full_30_mbps,
            "clean GigabitLan must label full 30.0 Mbps (not artificially capped at 27.0 Mbps)"
        );
    }

    #[test]
    fn training_observations_are_strictly_causal_under_future_mutations() {
        let base = generate_scenario(76, 4); // MixedHybrid
        let mut mutated = base.clone();
        let split_tick = 150usize; // t = 1500 ms
        let split_ms = (split_tick as u64) * base.tick_ms;

        // Radically alter ONLY the future (`>= split_tick`): severe cliff, blackout, sleep, borders.
        for k in split_tick..mutated.bottleneck.len() {
            mutated.bottleneck[k].available_mbps = 1.2;
            mutated.bottleneck[k].competing_mbps = 0.5;
            mutated.radio[k].base_one_way_ms = 120.0;
            mutated.radio[k].loss_prob = 0.5;
            mutated.device[k].sleep_blackhole = k % 3 == 0;
            mutated.device[k].encode_ms = 24.0;
            mutated.workload[k].border_transition = k % 10 == 0;
        }

        let steps_base = compute_hindsight_oracle_steps(&base);
        let steps_mut = compute_hindsight_oracle_steps(&mutated);
        let prefix_base: Vec<_> = steps_base.iter().filter(|s| s.t_ms <= split_ms).collect();
        let prefix_mut: Vec<_> = steps_mut.iter().filter(|s| s.t_ms <= split_ms).collect();
        assert!(!prefix_base.is_empty());
        assert_eq!(prefix_base.len(), prefix_mut.len());
        for (a, b) in prefix_base.iter().zip(prefix_mut.iter()) {
            assert_eq!(a.t_ms, b.t_ms);
            assert_eq!(
                a.state_vec, b.state_vec,
                "causal leak at t_ms={} (split_ms={}): future mutation altered past state_vec!",
                a.t_ms, split_ms
            );
        }
    }

    #[test]
    fn chronological_queue_and_serialization_time_on_idle_lossless_link() {
        let mut link = SharedBottleneckLink::new();
        let mut rng = ChaCha8Rng::seed_from_u64(7);
        let b = BottleneckTick {
            available_mbps: 10.0, // 10 bits/us -> 125 bytes = 1000 bits = 100 us serialization
            competing_mbps: 0.0,
            queue_budget_ms: 50.0,
        };
        let r = RadioTick {
            base_one_way_ms: 5.0, // 5000 us propagation
            jitter_ms: 0.0,
            loss_prob: 0.0,
            burst_stay: 0.0,
            blackout_ms: 0.0,
            reorder_window: 0,
            qos_vo_penalty_ms: 0.0,
            qos_be_bloat_ms: 0.0,
        };
        let d = DeviceTick {
            sched_spike_ms: 0.0,
            encode_ms: 4.0,
            sleep_blackhole: false,
            on_battery: false,
        };

        // Packet 1 at t=1000 us (125B -> 100 us tx_us): delivers at 1000 + 100 + 5000 = 6100 us.
        let (del1, _) = link
            .send_input_datagram(1_000, 125, b, &r, d, false, &mut rng)
            .expect("idle lossless delivery 1");
        assert_eq!(del1, 6_100);

        // Packet 2 at t=1050 us (queues 50 us behind pkt 1 -> starts 1100, tx 100, prop 5000 = 6200 us).
        let (del2, _) = link
            .send_input_datagram(1_050, 125, b, &r, d, false, &mut rng)
            .expect("idle lossless delivery 2");
        assert_eq!(del2, 6_200);
    }

    #[test]
    fn gilbert_elliott_matches_marginal_loss_and_deterministic_blackout() {
        let mut ge = GilbertElliott::default();
        let mut rng = ChaCha8Rng::seed_from_u64(0xCAFE);
        let n = 100_000usize;
        let mut drops = 0usize;
        for _ in 0..n {
            if ge.next_dropped(&mut rng, 0.10, 0.80) {
                drops += 1;
            }
        }
        let empirical = drops as f64 / n as f64;
        assert!(
            (empirical - 0.10).abs() < 0.015,
            "calibrated GE marginal loss {empirical:.4} drifted from target 0.10"
        );

        // 100% outage must drop EVERY single packet deterministically.
        for _ in 0..1_000 {
            assert!(ge.next_dropped(&mut rng, 1.0, 0.95));
        }
        // 0% loss must deliver EVERY single packet deterministically.
        for _ in 0..1_000 {
            assert!(!ge.next_dropped(&mut rng, 0.0, 0.95));
        }
    }

    #[test]
    fn virtual_abr_v4_and_diagnose_video_abr_v4_are_in_exact_parity() {
        let mut virt = VirtualAbrV4::new(0.75, 30.0);
        let mut live = crate::diagnose::VideoAbrV4::new(0.75, 30.0);
        let origin = live.origin();

        // Compare across jitter-only, sustained queue growth, fast cliff, and silence sequences.
        type AbrStep<'a> = (u64, &'a [f64], f64, u64, Option<f64>);
        let sequences: [AbrStep<'_>; 6] = [
            (50_000, &[10.0, 12.0, 18.0, 11.0], 0.0, 0, Some(18.0)),
            (100_000, &[10.5, 19.0, 11.0, 14.0], 0.0, 0, Some(19.0)),
            (150_000, &[42.0, 48.0, 55.0], 0.0, 1, Some(55.0)),
            (200_000, &[70.0, 82.0], 0.0, 2, Some(82.0)),
            (250_000, &[], 220.0, 2, None),
            (300_000, &[11.0, 11.5, 12.0], 0.0, 2, Some(12.0)),
        ];

        for (t_us, batch, silence, ce, latest) in sequences {
            let now = origin + Duration::from_micros(t_us);
            let d_virt = virt.check_fast_cliff(t_us, latest, silence);
            let d_live = live.check_fast_cliff(now, latest, silence);
            assert_eq!(d_virt, d_live, "cliff parity mismatch at t_us={t_us}");

            let r_virt = virt.on_tick(t_us, batch, silence, ce);
            let r_live = live.on_tick(now, batch, silence, ce);
            assert!(
                (r_virt - r_live).abs() < 1e-9,
                "on_tick parity mismatch at t_us={t_us}: {r_virt} vs {r_live}"
            );
            assert_eq!(
                virt.is_stressed(t_us),
                live.is_stressed(now),
                "stress parity mismatch at t_us={t_us}"
            );
        }
        let _ = Instant::now();
    }
}
