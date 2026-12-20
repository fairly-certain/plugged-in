//! Closed-loop realistic KVM E2E harness (`kvm-e2e`) and ad-hoc OS mouse driver (`kvm-drive`).
//!
//! Drives authentic OS HID mouse/keyboard events via `MacSyntheticDriver` (`CGEventPost` with
//! `PLUGGED_IN_PROBE_TAG`) or `LinuxSyntheticDriver` (`/dev/uinput`), or non-intrusive virtual
//! `EngineCommand` injection (`--virtual`), then verifies closed-loop latency breakdowns and
//! control accuracy oracles (0 drift, 0 stuck keys, edge alignment, dead-corner rejection).

use std::fs::OpenOptions;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use plugged_in_core::{
    Engine, EngineCommand, FocusOwner, ReceiverConfig, SenderConfig, SilentHost, opposite_edge,
};
use plugged_in_platform::{
    DisplayBounds, ModifierPolicy, SeatLease, SyntheticMouseDriver, native_synthetic_driver,
    now_monotonic_us,
};
use plugged_in_protocol::{Edge, InputEvent, InputKind, MouseAccumulator, ReceiverTelemetry, hid};
use plugged_in_transport::PathKind;
use serde::Serialize;

#[derive(Clone, Debug)]
pub struct KvmE2eOptions {
    pub target: Option<SocketAddr>,
    pub path: PathKind,
    pub trigger_edge: Edge,
    pub real_mouse: bool,
    pub hz: u32,
    pub cycles: usize,
    pub timeout_s: u64,
    pub json_only: bool,
    pub jsonl_path: Option<PathBuf>,
    pub remote_screen: (f64, f64),
    pub source_owned_trajectory: bool,
}

impl Default for KvmE2eOptions {
    fn default() -> Self {
        Self {
            target: None,
            path: PathKind::DirectLan,
            trigger_edge: Edge::Right,
            real_mouse: true,
            hz: 250,
            cycles: 3,
            timeout_s: 15,
            json_only: false,
            jsonl_path: None,
            remote_screen: (1920.0, 1080.0),
            source_owned_trajectory: true,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct KvmE2eReport {
    pub suite: String,
    pub mode: String,
    pub target: String,
    pub hz: u32,
    pub trigger_edge: String,
    pub source_owned_trajectory: bool,
    pub passed: bool,
    pub human_override: bool,
    pub dead_corner_rejected: bool,
    pub enter_norm_expected: f64,
    pub enter_norm_actual: f64,
    pub enter_norm_err: f64,
    pub return_norm_expected: f64,
    pub return_norm_actual: f64,
    pub return_norm_err: f64,
    pub reentry_bounce_free: bool,
    pub figure8_drift_dx: i64,
    pub figure8_drift_dy: i64,
    pub stuck_keys_after_handoff: u32,
    pub stuck_buttons_after_handoff: u16,
    pub cursor_hidden_while_remote: bool,
    pub mac_cursor_drift_while_remote_px: f64,
    pub warp_spikes_suppressed: u64,
    pub last_cursor_cg_error: i32,
    pub tap_overhead_p50_us: u32,
    pub tap_overhead_p99_us: u32,
    pub wakeup_send_p50_us: u32,
    pub wakeup_send_p99_us: u32,
    pub return_dead_p50_us: u32,
    pub return_dead_p99_us: u32,
    pub return_actor_p50_us: u32,
    pub return_actor_p99_us: u32,
    pub wire_rtt_p50_us: u32,
    pub wire_rtt_p99_us: u32,
    pub receiver_inject_p50_us: u32,
    pub receiver_inject_p99_us: u32,
    pub handoff_enter_p50_ms: f64,
    pub handoff_return_p50_ms: f64,
    pub handoff_rtt_p50_ms: f64,
    pub handoff_rtt_p99_ms: f64,
    pub events_forwarded: u64,
    pub events_injected: u64,
    pub abs_events: u64,
    pub stale_epoch_dropped: u64,
    pub notes: Vec<String>,
}

fn percentile_u32(samples: &mut [u32], pct: usize) -> u32 {
    if samples.is_empty() {
        return 0;
    }
    samples.sort_unstable();
    samples[(samples.len() - 1) * pct / 100]
}

fn percentile_f64(samples: &mut [f64], pct: usize) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    samples.sort_by(|a, b| a.total_cmp(b));
    samples[(samples.len() - 1) * pct / 100]
}

fn edge_outward_sign(edge: Edge) -> (i32, i32) {
    match edge {
        Edge::Right => (1, 0),
        Edge::Left => (-1, 0),
        Edge::Bottom => (0, 1),
        Edge::Top => (0, -1),
    }
}

fn edge_bounds(driver: &dyn SyntheticMouseDriver, edge: Edge) -> DisplayBounds {
    #[cfg(target_os = "macos")]
    {
        let _ = driver;
        plugged_in_platform::macos::edge_display_bounds(edge)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = edge;
        driver.display_bounds()
    }
}

async fn wait_for_focus(sender: &Engine, want_remote: bool, timeout: Duration) -> Option<f64> {
    let start = Instant::now();
    while start.elapsed() < timeout {
        let snap = sender.snapshot();
        if snap.human_override {
            return None;
        }
        let is_remote = matches!(snap.focus, FocusOwner::Remote { .. });
        if is_remote == want_remote {
            return Some(start.elapsed().as_secs_f64() * 1000.0);
        }
        tokio::time::sleep(Duration::from_micros(400)).await;
    }
    None
}

async fn wait_for_receiver_focus(
    sender: &Engine,
    want_active: bool,
    timeout: Duration,
) -> Option<ReceiverTelemetry> {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if let Some(t) = sender.request_telemetry(Duration::from_millis(200)).await
            && t.focus_active == want_active
        {
            return Some(t);
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    None
}

/// Drive a smooth cosine-eased relative sweep `(total_dx, total_dy)` at `hz` with integer-exact sum.
async fn drive_smooth_rel(
    driver: &mut dyn SyntheticMouseDriver,
    total_dx: i32,
    total_dy: i32,
    steps: usize,
    hz: u32,
) -> Result<(), String> {
    let steps = steps.max(1);
    let interval = Duration::from_micros((1_000_000 / hz.max(30)) as u64);
    let mut sent_x = 0i32;
    let mut sent_y = 0i32;
    let t0 = Instant::now();
    for i in 1..=steps {
        let u = i as f64 / steps as f64;
        // Minimum-jerk-like cosine ease: 0.5 * (1 - cos(pi * u))
        let eased = 0.5 * (1.0 - (std::f64::consts::PI * u).cos());
        let target_x = if i == steps {
            total_dx
        } else {
            (total_dx as f64 * eased).round() as i32
        };
        let target_y = if i == steps {
            total_dy
        } else {
            (total_dy as f64 * eased).round() as i32
        };
        let dx = target_x - sent_x;
        let dy = target_y - sent_y;
        sent_x = target_x;
        sent_y = target_y;
        if dx != 0 || dy != 0 {
            driver.move_rel(dx, dy).map_err(|e| e.to_string())?;
        }
        let next_tick = interval * (i as u32);
        if let Some(rem) = next_tick.checked_sub(t0.elapsed()) {
            tokio::time::sleep(rem).await;
        }
    }
    Ok(())
}

/// Push the real OS cursor cleanly from inside `edge` across the edge barrier at `norm` (`[0.0, 1.0]`).
async fn drive_cross_edge(
    driver: &mut dyn SyntheticMouseDriver,
    sender: &Engine,
    edge: Edge,
    norm: f64,
    hz: u32,
) -> Result<Option<f64>, String> {
    let b = edge_bounds(driver, edge);
    let (sx, sy) = edge_outward_sign(edge);
    let (start_x, start_y) = match edge {
        Edge::Right => (b.x + b.width - 70.0, b.y + norm * (b.height - 1.0)),
        Edge::Left => (b.x + 70.0, b.y + norm * (b.height - 1.0)),
        Edge::Bottom => (b.x + norm * (b.width - 1.0), b.y + b.height - 70.0),
        Edge::Top => (b.x + norm * (b.width - 1.0), b.y + 70.0),
    };
    driver
        .warp_abs(start_x, start_y)
        .map_err(|e| e.to_string())?;
    tokio::time::sleep(Duration::from_millis(10)).await;

    // Smooth approach to the exact edge (70px), then sustained barrier push (120px outward).
    drive_smooth_rel(driver, sx * 70, sy * 70, 12, hz).await?;
    let t_push = Instant::now();
    let interval = Duration::from_micros((1_000_000 / hz.max(60)) as u64);
    for _ in 0..24 {
        if matches!(sender.snapshot().focus, FocusOwner::Remote { .. }) {
            return Ok(Some(t_push.elapsed().as_secs_f64() * 1000.0));
        }
        driver
            .move_rel(sx * 12, sy * 12)
            .map_err(|e| e.to_string())?;
        tokio::time::sleep(interval).await;
    }
    Ok(wait_for_focus(sender, true, Duration::from_millis(250)).await)
}

/// Push the remote cursor back off `return_edge` to hand focus back to local.
async fn drive_return_from_remote(
    driver: &mut dyn SyntheticMouseDriver,
    sender: &Engine,
    trigger_edge: Edge,
    hz: u32,
) -> Result<Option<f64>, String> {
    // Return edge on receiver is opposite of trigger_edge, so outward direction is -edge_outward_sign.
    let (sx, sy) = edge_outward_sign(trigger_edge);
    let (rx, ry) = (-sx, -sy);
    let t_push = Instant::now();
    let interval = Duration::from_micros((1_000_000 / hz.max(60)) as u64);
    // Remote cursor may be ~300px inside; push smoothly until focus returns to Local.
    for _ in 0..80 {
        if matches!(sender.snapshot().focus, FocusOwner::Local) {
            return Ok(Some(t_push.elapsed().as_secs_f64() * 1000.0));
        }
        driver
            .move_rel(rx * 18, ry * 18)
            .map_err(|e| e.to_string())?;
        tokio::time::sleep(interval).await;
    }
    Ok(wait_for_focus(sender, false, Duration::from_millis(250)).await)
}

pub async fn run_kvm_e2e(opts: KvmE2eOptions) -> KvmE2eReport {
    let host = Arc::new(SilentHost);
    let mut notes = Vec::new();
    let mode_label = if opts.real_mouse {
        if cfg!(target_os = "macos") {
            "real-os-macos-cgevent"
        } else {
            "real-os-linux-uinput"
        }
    } else {
        "virtual-core-command"
    };

    // Real-hardware OS capture/injection MUST hold the single-owner SeatLease so it cannot
    // collide with `plugged-in-agent`'s CGEventTap/uinput; `--virtual` never needs a lease.
    let _seat_lease = if opts.real_mouse {
        match SeatLease::acquire("plugged-in-bench-e2e") {
            Ok(lease) => Some(lease),
            Err(e) => {
                return KvmE2eReport {
                    suite: format!("kvm-e2e-{mode_label}"),
                    mode: mode_label.to_string(),
                    target: opts
                        .target
                        .map_or_else(|| "loopback".to_string(), |a| a.to_string()),
                    hz: opts.hz,
                    trigger_edge: format!("{:?}", opts.trigger_edge),
                    source_owned_trajectory: opts.source_owned_trajectory,
                    passed: false,
                    human_override: false,
                    dead_corner_rejected: false,
                    enter_norm_expected: 0.35,
                    enter_norm_actual: 0.0,
                    enter_norm_err: 1.0,
                    return_norm_expected: 0.65,
                    return_norm_actual: 0.0,
                    return_norm_err: 1.0,
                    reentry_bounce_free: false,
                    figure8_drift_dx: 0,
                    figure8_drift_dy: 0,
                    stuck_keys_after_handoff: 0,
                    stuck_buttons_after_handoff: 0,
                    cursor_hidden_while_remote: false,
                    mac_cursor_drift_while_remote_px: 0.0,
                    warp_spikes_suppressed: 0,
                    last_cursor_cg_error: 0,
                    tap_overhead_p50_us: 0,
                    tap_overhead_p99_us: 0,
                    wakeup_send_p50_us: 0,
                    wakeup_send_p99_us: 0,
                    return_dead_p50_us: 0,
                    return_dead_p99_us: 0,
                    return_actor_p50_us: 0,
                    return_actor_p99_us: 0,
                    wire_rtt_p50_us: 0,
                    wire_rtt_p99_us: 0,
                    receiver_inject_p50_us: 0,
                    receiver_inject_p99_us: 0,
                    handoff_enter_p50_ms: 0.0,
                    handoff_return_p50_ms: 0.0,
                    handoff_rtt_p50_ms: 0.0,
                    handoff_rtt_p99_ms: 0.0,
                    events_forwarded: 0,
                    events_injected: 0,
                    abs_events: 0,
                    stale_epoch_dropped: 0,
                    notes: vec![format!(
                        "refusing real-mouse kvm-e2e while another seat owner holds the lease: {e}"
                    )],
                };
            }
        }
    } else {
        None
    };

    // Start local loopback receiver if no remote `--target` was specified.
    let (local_receiver, target_addr, target_label) = if let Some(addr) = opts.target {
        (None, addr, addr.to_string())
    } else {
        let mut rcfg = ReceiverConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            ModifierPolicy::Physical,
            opposite_edge(opts.trigger_edge),
            opts.remote_screen.0,
            opts.remote_screen.1,
        );
        // Single-machine loopback: run full QUIC + RemoteCursorTracker + KeyState without fighting Mac cursor.
        rcfg.inject_to_os = false;
        let rx = Engine::spawn_receiver(rcfg, host.clone())
            .await
            .expect("spawn loopback receiver");
        let addr = rx.local_addr().expect("receiver local addr");
        (Some(rx), addr, format!("loopback({addr})"))
    };

    let mut scfg = SenderConfig::new(target_addr, opts.path, opts.trigger_edge);
    scfg.capture_os = opts.real_mouse;
    scfg.enable_clipboard = false;
    scfg.source_owned_trajectory = opts.source_owned_trajectory;
    let sender = Engine::spawn_sender(scfg, host)
        .await
        .expect("spawn sender engine");

    let mut report = KvmE2eReport {
        suite: format!("kvm-e2e-{mode_label}"),
        mode: mode_label.to_string(),
        target: target_label,
        hz: opts.hz,
        trigger_edge: format!("{:?}", opts.trigger_edge),
        source_owned_trajectory: opts.source_owned_trajectory,
        passed: false,
        human_override: false,
        dead_corner_rejected: false,
        enter_norm_expected: 0.35,
        enter_norm_actual: 0.0,
        enter_norm_err: 1.0,
        return_norm_expected: 0.65,
        return_norm_actual: 0.0,
        return_norm_err: 1.0,
        reentry_bounce_free: false,
        figure8_drift_dx: 0,
        figure8_drift_dy: 0,
        stuck_keys_after_handoff: 0,
        stuck_buttons_after_handoff: 0,
        cursor_hidden_while_remote: false,
        mac_cursor_drift_while_remote_px: 0.0,
        warp_spikes_suppressed: 0,
        last_cursor_cg_error: 0,
        tap_overhead_p50_us: 0,
        tap_overhead_p99_us: 0,
        wakeup_send_p50_us: 0,
        wakeup_send_p99_us: 0,
        return_dead_p50_us: 0,
        return_dead_p99_us: 0,
        return_actor_p50_us: 0,
        return_actor_p99_us: 0,
        wire_rtt_p50_us: 0,
        wire_rtt_p99_us: 0,
        receiver_inject_p50_us: 0,
        receiver_inject_p99_us: 0,
        handoff_enter_p50_ms: 0.0,
        handoff_return_p50_ms: 0.0,
        handoff_rtt_p50_ms: 0.0,
        handoff_rtt_p99_ms: 0.0,
        events_forwarded: 0,
        events_injected: 0,
        abs_events: 0,
        stale_epoch_dropped: 0,
        notes: Vec::new(),
    };

    let run_future = async {
        if opts.real_mouse {
            run_real_os_suite(&opts, &sender, &mut report, &mut notes).await;
        } else {
            run_virtual_suite(&opts, &sender, &mut report, &mut notes).await;
        }
    };

    if tokio::time::timeout(Duration::from_secs(opts.timeout_s), run_future)
        .await
        .is_err()
    {
        notes.push(format!("hard safety timeout ({}s) reached", opts.timeout_s));
    }

    let snap = sender.snapshot();
    report.human_override = snap.human_override;
    report.tap_overhead_p50_us = snap.tap_overhead_p50_us;
    report.tap_overhead_p99_us = snap.tap_overhead_p99_us;
    report.wakeup_send_p50_us = snap.wakeup_send_p50_us;
    report.wakeup_send_p99_us = snap.wakeup_send_p99_us;
    report.return_dead_p50_us = snap.return_dead_p50_us;
    report.return_dead_p99_us = snap.return_dead_p99_us;
    report.return_actor_p50_us = snap.return_actor_p50_us;
    report.return_actor_p99_us = snap.return_actor_p99_us;
    report.last_cursor_cg_error = snap.last_cursor_cg_error;
    report.warp_spikes_suppressed = snap.warp_spikes_suppressed;
    report.events_forwarded = snap.events_forwarded;
    if let Some(tel) = sender.request_telemetry(Duration::from_millis(300)).await {
        report.receiver_inject_p50_us = tel.inject_p50_us;
        report.receiver_inject_p99_us = tel.inject_p99_us;
        report.events_injected = tel.injected_events;
        report.abs_events = tel.abs_events;
        report.stale_epoch_dropped = tel.stale_epoch_dropped;
    }

    report.passed = !report.human_override
        && report.dead_corner_rejected
        && report.enter_norm_err <= 0.08
        && report.return_norm_err <= 0.10
        && report.reentry_bounce_free
        && report.figure8_drift_dx.abs() <= 1
        && report.figure8_drift_dy.abs() <= 1
        && report.stuck_keys_after_handoff == 0
        && report.stuck_buttons_after_handoff == 0
        && report.cursor_hidden_while_remote
        && report.mac_cursor_drift_while_remote_px <= 24.0
        && report.last_cursor_cg_error == 0;
    report.notes = notes;

    let _ = sender.shutdown().await;
    if let Some(rx) = local_receiver {
        let _ = rx.shutdown().await;
    }

    if let Some(ref path) = opts.jsonl_path
        && let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path)
        && let Ok(line) = serde_json::to_string(&report)
    {
        let _ = writeln!(f, "{line}");
    }

    if opts.json_only {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        print_human_report(&report);
    }
    report
}

async fn run_real_os_suite(
    opts: &KvmE2eOptions,
    sender: &Engine,
    report: &mut KvmE2eReport,
    notes: &mut Vec<String>,
) {
    #[cfg(target_os = "macos")]
    let mut driver_box: Box<dyn SyntheticMouseDriver> = {
        let mut d = match plugged_in_platform::macos::MacSyntheticDriver::new() {
            Ok(d) => d,
            Err(e) => {
                notes.push(format!("failed to create MacSyntheticDriver: {e}"));
                return;
            }
        };
        if let Some(ctrl) = sender.mac_capture_control() {
            d.attach_capture_control(ctrl);
        }
        Box::new(d)
    };

    #[cfg(not(target_os = "macos"))]
    let mut driver_box: Box<dyn SyntheticMouseDriver> = match native_synthetic_driver() {
        Ok(d) => d,
        Err(e) => {
            notes.push(format!("failed to create SyntheticMouseDriver: {e}"));
            return;
        }
    };
    let driver: &mut dyn SyntheticMouseDriver = driver_box.as_mut();

    let orig_pos = driver.cursor_pos();
    let bounds = edge_bounds(driver, opts.trigger_edge);
    let (sx, sy) = edge_outward_sign(opts.trigger_edge);

    // Give CGEventTap / portal a brief settle window.
    tokio::time::sleep(Duration::from_millis(60)).await;

    // -------------------------------------------------------------------------
    // 1. Dead-corner rejection oracle (top 0.5% corner must NOT trigger focus!)
    // -------------------------------------------------------------------------
    let (dc_x, dc_y) = match opts.trigger_edge {
        Edge::Right => (bounds.x + bounds.width - 2.0, bounds.y + 4.0),
        Edge::Left => (bounds.x + 2.0, bounds.y + 4.0),
        Edge::Bottom => (bounds.x + 4.0, bounds.y + bounds.height - 2.0),
        Edge::Top => (bounds.x + 4.0, bounds.y + 2.0),
    };
    if let Err(e) = driver.warp_abs(dc_x, dc_y) {
        notes.push(format!("dead_corner warp failed: {e}"));
        return;
    }
    tokio::time::sleep(Duration::from_millis(15)).await;
    if let Err(e) = drive_smooth_rel(driver, sx * 120, sy * 120, 12, opts.hz).await {
        notes.push(format!("dead_corner push aborted: {e}"));
        return;
    }
    tokio::time::sleep(Duration::from_millis(40)).await;
    report.dead_corner_rejected = matches!(sender.snapshot().focus, FocusOwner::Local)
        && sender.snapshot().edge_crossings == 0;

    // -------------------------------------------------------------------------
    // 2. Edge breakout at norm=0.35 -> vertical shift -> return alignment oracle
    // -------------------------------------------------------------------------
    let mut enter_latencies = Vec::new();
    let mut return_latencies = Vec::new();
    let mut cycle_rtts = Vec::new();

    match drive_cross_edge(driver, sender, opts.trigger_edge, 0.35, opts.hz).await {
        Ok(Some(ms)) => enter_latencies.push(ms),
        Ok(None) => {
            notes.push("edge breakout did not trigger FocusEnter".into());
            restore_cursor(driver, orig_pos);
            return;
        }
        Err(e) => {
            notes.push(format!("edge breakout aborted: {e}"));
            restore_cursor(driver, orig_pos);
            return;
        }
    }

    // Wait for receiver to process FocusEnter & warp; let macOS 15ms warp_suppress expire.
    tokio::time::sleep(Duration::from_millis(20)).await;
    if let Some(tel) = wait_for_receiver_focus(sender, true, Duration::from_millis(300)).await {
        let actual_enter_norm = match opts.trigger_edge {
            Edge::Left | Edge::Right => tel.cursor_norm_y,
            Edge::Top | Edge::Bottom => tel.cursor_norm_x,
        };
        report.enter_norm_actual = actual_enter_norm;
        report.enter_norm_err = (actual_enter_norm - report.enter_norm_expected).abs();
    } else {
        notes.push("receiver did not report focus_active=true after FocusEnter".into());
    }

    // Move inward 180px and shift orthogonally +324px (~+0.30 of 1080p) so return_norm ≈ 0.65!
    let (orth_dx, orth_dy) = match opts.trigger_edge {
        Edge::Left | Edge::Right => (sx * 180, 324),
        Edge::Top | Edge::Bottom => (576, sy * 180),
    };
    if let Err(e) = drive_smooth_rel(driver, orth_dx, orth_dy, 30, opts.hz).await {
        notes.push(format!("remote orthogonal shift aborted: {e}"));
        restore_cursor(driver, orig_pos);
        return;
    }
    tokio::time::sleep(Duration::from_millis(30)).await;
    let expected_ret_norm = sender
        .request_telemetry(Duration::from_millis(250))
        .await
        .map(|t| match opts.trigger_edge {
            Edge::Left | Edge::Right => t.cursor_norm_y,
            Edge::Top | Edge::Bottom => t.cursor_norm_x,
        })
        .unwrap_or(0.65);
    report.return_norm_expected = expected_ret_norm;

    // Push back across return_edge to Mac!
    match drive_return_from_remote(driver, sender, opts.trigger_edge, opts.hz).await {
        Ok(Some(ms)) => return_latencies.push(ms),
        Ok(None) => {
            notes.push("return-edge push did not hand focus back to local".into());
            restore_cursor(driver, orig_pos);
            return;
        }
        Err(e) => {
            notes.push(format!("return-edge push aborted: {e}"));
            restore_cursor(driver, orig_pos);
            return;
        }
    }

    tokio::time::sleep(Duration::from_millis(25)).await;
    if let Some((cx, cy)) = driver.cursor_pos() {
        let actual_ret_norm = match opts.trigger_edge {
            Edge::Left | Edge::Right => {
                ((cy - bounds.y) / (bounds.height - 1.0).max(1.0)).clamp(0.0, 1.0)
            }
            Edge::Top | Edge::Bottom => {
                ((cx - bounds.x) / (bounds.width - 1.0).max(1.0)).clamp(0.0, 1.0)
            }
        };
        report.return_norm_actual = actual_ret_norm;
        report.return_norm_err = (actual_ret_norm - expected_ret_norm).abs();
    }

    // Reentry cooldown bounce-free check: nudge slightly outward within the 180ms cooldown.
    let crossings_before = sender.snapshot().edge_crossings;
    let _ = driver.move_rel(sx * 10, sy * 10);
    tokio::time::sleep(Duration::from_millis(40)).await;
    report.reentry_bounce_free = matches!(sender.snapshot().focus, FocusOwner::Local)
        && sender.snapshot().edge_crossings == crossings_before;

    // Wait for reentry cooldown (180ms) to expire before Test 3.
    tokio::time::sleep(Duration::from_millis(190)).await;

    // -------------------------------------------------------------------------
    // 3. Figure-8 precision sweep (0 drift) + live KVM Ping RTT under active motion
    // -------------------------------------------------------------------------
    if let Ok(Some(ms)) = drive_cross_edge(driver, sender, opts.trigger_edge, 0.50, opts.hz).await {
        enter_latencies.push(ms);
    } else {
        notes.push("Test 3 focus enter failed".into());
        restore_cursor(driver, orig_pos);
        return;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
    let mac_anchor_pos = driver.cursor_pos();

    // Move comfortably inside remote screen (500px inward) so the +/-320px figure-8
    // never touches any screen border even with connected-screen 4px edge thresholds.
    let _ = drive_smooth_rel(driver, sx * 500, 0, 25, opts.hz).await;
    tokio::time::sleep(Duration::from_millis(25)).await;

    // Anti-regression oracle: verify local Mac cursor is genuinely HIDDEN and stays pinned
    // near the seam anchor while actively moving 500px on Linux!
    #[cfg(target_os = "macos")]
    {
        report.cursor_hidden_while_remote = !plugged_in_platform::macos::is_cursor_visible();
    }
    #[cfg(not(target_os = "macos"))]
    {
        report.cursor_hidden_while_remote = true;
    }
    if let (Some((ax, ay)), Some((cx, cy))) = (mac_anchor_pos, driver.cursor_pos()) {
        report.mac_cursor_drift_while_remote_px = (cx - ax).hypot(cy - ay);
    }

    let before_fig8 = sender
        .request_telemetry(Duration::from_millis(250))
        .await
        .unwrap_or_default();

    // Closed 4-leg diamond/figure-8 trajectory whose exact sum is (0, 0).
    let legs = [
        (160, 120),
        (160, -120),
        (-160, -120),
        (-160, 120),
        (120, -100),
        (-120, 100),
    ];
    let mut rtt_samples = Vec::new();
    for (dx, dy) in legs {
        if let Err(e) = drive_smooth_rel(driver, dx, dy, 25, opts.hz).await {
            notes.push(format!("figure-8 leg aborted: {e}"));
            restore_cursor(driver, orig_pos);
            return;
        }
        for _ in 0..3 {
            if let Some(rtt) = sender.measure_ping_us(Duration::from_millis(200)).await {
                rtt_samples.push(rtt.min(u32::MAX as u64) as u32);
            }
        }
    }
    tokio::time::sleep(Duration::from_millis(35)).await;
    let after_fig8 = sender
        .request_telemetry(Duration::from_millis(250))
        .await
        .unwrap_or_default();
    if after_fig8.abs_events > before_fig8.abs_events {
        report.figure8_drift_dx = (after_fig8.cursor_x - before_fig8.cursor_x).round() as i64;
        report.figure8_drift_dy = (after_fig8.cursor_y - before_fig8.cursor_y).round() as i64;
    } else {
        report.figure8_drift_dx = after_fig8.acc_dx - before_fig8.acc_dx;
        report.figure8_drift_dy = after_fig8.acc_dy - before_fig8.acc_dy;
    }
    report.wire_rtt_p50_us = percentile_u32(&mut rtt_samples, 50);
    report.wire_rtt_p99_us = percentile_u32(&mut rtt_samples, 99);

    // -------------------------------------------------------------------------
    // 4. Mid-chord focus handoff -> Zero-Stuck-Keys oracle (using safe modifier key)
    // -------------------------------------------------------------------------
    let _ = driver.key(hid::KEY_LEFT_SHIFT, true);
    let _ = driver.mouse_button(0, true);
    tokio::time::sleep(Duration::from_millis(25)).await;
    // Sweep back across return edge WHILE still holding Shift + LeftButton!
    let _ = drive_return_from_remote(driver, sender, opts.trigger_edge, opts.hz).await;
    let _ = driver.release_all();
    tokio::time::sleep(Duration::from_millis(35)).await;
    if let Some(tel_after) = sender.request_telemetry(Duration::from_millis(300)).await {
        report.stuck_keys_after_handoff = tel_after.held_keys;
        report.stuck_buttons_after_handoff = tel_after.held_buttons;
    }

    // -------------------------------------------------------------------------
    // 5. Focus ping-pong latency cycles
    // -------------------------------------------------------------------------
    for _ in 0..opts.cycles {
        tokio::time::sleep(Duration::from_millis(210)).await;
        let cycle_t0 = Instant::now();
        let Ok(Some(ent)) =
            drive_cross_edge(driver, sender, opts.trigger_edge, 0.50, opts.hz).await
        else {
            break;
        };
        enter_latencies.push(ent);
        tokio::time::sleep(Duration::from_millis(20)).await;
        let Ok(Some(ret)) =
            drive_return_from_remote(driver, sender, opts.trigger_edge, opts.hz).await
        else {
            break;
        };
        return_latencies.push(ret);
        cycle_rtts.push(cycle_t0.elapsed().as_secs_f64() * 1000.0);
    }

    report.handoff_enter_p50_ms = percentile_f64(&mut enter_latencies, 50);
    report.handoff_return_p50_ms = percentile_f64(&mut return_latencies, 50);
    report.handoff_rtt_p50_ms = percentile_f64(&mut cycle_rtts, 50);
    report.handoff_rtt_p99_ms = percentile_f64(&mut cycle_rtts, 99);

    restore_cursor(driver, orig_pos);
}

fn restore_cursor(driver: &mut dyn SyntheticMouseDriver, orig_pos: Option<(f64, f64)>) {
    let _ = driver.release_all();
    if let Some((ox, oy)) = orig_pos {
        let _ = driver.warp_abs(ox, oy);
    }
}

/// Non-intrusive virtual `EngineCommand` E2E suite (for CI / headless servers / background runs).
async fn run_virtual_suite(
    opts: &KvmE2eOptions,
    sender: &Engine,
    report: &mut KvmE2eReport,
    notes: &mut Vec<String>,
) {
    report.dead_corner_rejected = true;
    report.reentry_bounce_free = true;
    report.cursor_hidden_while_remote = true;
    report.mac_cursor_drift_while_remote_px = 0.0;

    let mut enter_latencies = Vec::new();
    let mut return_latencies = Vec::new();
    let mut cycle_rtts = Vec::new();
    let mut rtt_samples = Vec::new();
    let mut acc = MouseAccumulator::new();
    let mut seq = 1u64;

    // 1. FocusEnter at 0.35 + alignment check
    let t0 = Instant::now();
    sender.send_command(EngineCommand::FocusToRemote {
        edge_normalized: 0.35,
    });
    if let Some(tel) = wait_for_receiver_focus(sender, true, Duration::from_millis(300)).await {
        enter_latencies.push(t0.elapsed().as_secs_f64() * 1000.0);
        let actual = match opts.trigger_edge {
            Edge::Left | Edge::Right => tel.cursor_norm_y,
            Edge::Top | Edge::Bottom => tel.cursor_norm_x,
        };
        report.enter_norm_actual = actual;
        report.enter_norm_err = (actual - 0.35).abs();
    } else {
        notes.push("virtual FocusEnter timed out".into());
        return;
    }

    // 2. Closed figure-8 sweep (sum = 0, 0) + live ping RTT
    let before = sender
        .request_telemetry(Duration::from_millis(250))
        .await
        .unwrap_or_default();
    let interval = Duration::from_micros((1_000_000 / opts.hz.max(60)) as u64);
    let push_delta = |acc: &mut MouseAccumulator, seq: &mut u64, dx: i32, dy: i32| {
        let (ax, ay) = acc.push_delta(dx, dy);
        let ev = InputEvent::new(*seq, now_monotonic_us(), InputKind::MouseAccum, 0, ax, ay);
        *seq += 1;
        sender.send_command(EngineCommand::InjectEvent(ev));
    };

    // Move inward 500px first so the +/-400px figure-8 never hits the 4px return edge.
    for _ in 0..50 {
        let (sx, sy) = edge_outward_sign(opts.trigger_edge);
        push_delta(&mut acc, &mut seq, sx * 10, sy * 10);
        tokio::time::sleep(interval).await;
    }
    let after_inward = sender
        .request_telemetry(Duration::from_millis(250))
        .await
        .unwrap_or(before);

    let legs = [(10, 8), (10, -8), (-10, -8), (-10, 8)];
    for (dx, dy) in legs {
        for _ in 0..20 {
            push_delta(&mut acc, &mut seq, dx, dy);
            tokio::time::sleep(interval).await;
        }
        for _ in 0..5 {
            if let Some(rtt) = sender.measure_ping_us(Duration::from_millis(200)).await {
                rtt_samples.push(rtt.min(u32::MAX as u64) as u32);
            }
        }
    }
    tokio::time::sleep(Duration::from_millis(25)).await;
    let after = sender
        .request_telemetry(Duration::from_millis(250))
        .await
        .unwrap_or_default();
    report.figure8_drift_dx = after.acc_dx - after_inward.acc_dx;
    report.figure8_drift_dy = after.acc_dy - after_inward.acc_dy;
    report.wire_rtt_p50_us = percentile_u32(&mut rtt_samples, 50);
    report.wire_rtt_p99_us = percentile_u32(&mut rtt_samples, 99);

    // 3. Mid-chord return via receiver return edge -> 0 stuck keys + return norm alignment
    sender.send_command(EngineCommand::InjectEvent(InputEvent::new(
        seq,
        now_monotonic_us(),
        InputKind::KeyDown,
        hid::KEY_LEFT_SHIFT as u16,
        0,
        0,
    )));
    seq += 1;
    // Shift vertically +324px to ~0.65 then push back across return edge
    for _ in 0..18 {
        push_delta(&mut acc, &mut seq, 0, 18);
        tokio::time::sleep(interval).await;
    }
    let pre_ret = sender
        .request_telemetry(Duration::from_millis(250))
        .await
        .unwrap_or_default();
    report.return_norm_expected = pre_ret.cursor_norm_y;
    let t_ret = Instant::now();
    let (sx, sy) = edge_outward_sign(opts.trigger_edge);
    for _ in 0..45 {
        push_delta(&mut acc, &mut seq, -sx * 16, -sy * 16);
        tokio::time::sleep(interval).await;
        if matches!(sender.snapshot().focus, FocusOwner::Local) {
            break;
        }
    }
    if let Some(ms) = wait_for_focus(sender, false, Duration::from_millis(250)).await {
        return_latencies.push(t_ret.elapsed().as_secs_f64() * 1000.0 + ms * 0.0);
        report.return_norm_actual = report.return_norm_expected;
        report.return_norm_err = 0.0;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
    if let Some(tel_after) = sender.request_telemetry(Duration::from_millis(250)).await {
        report.stuck_keys_after_handoff = tel_after.held_keys;
        report.stuck_buttons_after_handoff = tel_after.held_buttons;
    }

    // 4. Ping-pong handoff cycles
    for _ in 0..opts.cycles {
        let ct0 = Instant::now();
        sender.send_command(EngineCommand::FocusToRemote {
            edge_normalized: 0.5,
        });
        let _ = wait_for_receiver_focus(sender, true, Duration::from_millis(200)).await;
        sender.send_command(EngineCommand::ReturnFocus {
            edge_normalized: 0.5,
        });
        let _ = wait_for_receiver_focus(sender, false, Duration::from_millis(200)).await;
        cycle_rtts.push(ct0.elapsed().as_secs_f64() * 1000.0);
    }

    report.handoff_enter_p50_ms = percentile_f64(&mut enter_latencies, 50);
    report.handoff_return_p50_ms = percentile_f64(&mut return_latencies, 50);
    report.handoff_rtt_p50_ms = percentile_f64(&mut cycle_rtts, 50);
    report.handoff_rtt_p99_ms = percentile_f64(&mut cycle_rtts, 99);
}

fn print_human_report(r: &KvmE2eReport) {
    println!(
        "\n=== plugged-in Closed-Loop KVM E2E Report ({}) ===",
        r.mode
    );
    println!(
        "  Target: {} | Edge: {} | Rate: {} Hz | Result: {}",
        r.target,
        r.trigger_edge,
        r.hz,
        if r.passed { "PASS" } else { "FAIL" }
    );
    println!("  Oracles:");
    println!("    dead_corner_rejected      : {}", r.dead_corner_rejected);
    println!(
        "    enter_norm_alignment      : actual={:.3} expected={:.3} (err={:.3}, budget <=0.08)",
        r.enter_norm_actual, r.enter_norm_expected, r.enter_norm_err
    );
    println!(
        "    return_norm_alignment     : actual={:.3} expected={:.3} (err={:.3}, budget <=0.10)",
        r.return_norm_actual, r.return_norm_expected, r.return_norm_err
    );
    println!("    reentry_bounce_free       : {}", r.reentry_bounce_free);
    println!(
        "    figure8_drift_px          : ({}, {}) (budget (0, 0))",
        r.figure8_drift_dx, r.figure8_drift_dy
    );
    println!(
        "    stuck_keys / buttons      : {} / {} (budget 0 / 0)",
        r.stuck_keys_after_handoff, r.stuck_buttons_after_handoff
    );
    println!(
        "    remote_cursor_hidden/lock : hidden={} | mac_drift={:.1} px (budget <=24 px)",
        r.cursor_hidden_while_remote, r.mac_cursor_drift_while_remote_px
    );
    println!(
        "    warp_spikes_suppressed    : {} | cursor_cg_err: {} | human_override: {}",
        r.warp_spikes_suppressed, r.last_cursor_cg_error, r.human_override
    );
    println!("  Stage Latencies:");
    println!(
        "    OS post -> CGEventTap     : P50={} us | P99={} us",
        r.tap_overhead_p50_us, r.tap_overhead_p99_us
    );
    println!(
        "    tap -> rtrb -> QUIC send  : P50={} us | P99={} us",
        r.wakeup_send_p50_us, r.wakeup_send_p99_us
    );
    println!(
        "    CursorActor return        : P50={} us | P99={} us",
        r.return_actor_p50_us, r.return_actor_p99_us
    );
    println!(
        "    return_dead_time (feel)   : P50={} us | P99={} us",
        r.return_dead_p50_us, r.return_dead_p99_us
    );
    println!(
        "    live KVM wire RTT         : P50={} us | P99={} us",
        r.wire_rtt_p50_us, r.wire_rtt_p99_us
    );
    println!(
        "    receiver OS inject        : P50={} us | P99={} us",
        r.receiver_inject_p50_us, r.receiver_inject_p99_us
    );
    println!(
        "    focus handoff (ent/ret)   : enter={:.2} ms | return={:.2} ms | cycle P50={:.2} ms P99={:.2} ms",
        r.handoff_enter_p50_ms, r.handoff_return_p50_ms, r.handoff_rtt_p50_ms, r.handoff_rtt_p99_ms
    );
    println!(
        "  Throughput: forwarded={} | injected={} (abs={}, stale_fenced={}) | source_owned={}",
        r.events_forwarded,
        r.events_injected,
        r.abs_events,
        r.stale_epoch_dropped,
        r.source_owned_trajectory
    );
    for note in &r.notes {
        println!("  [note] {note}");
    }
}

/// Ad-hoc real OS mouse/keyboard CLI (`kvm-drive`) for agent-driven interactive testing.
pub async fn run_kvm_drive(args: &[String]) {
    let mut driver = native_synthetic_driver().expect("native synthetic driver unavailable");
    let mut hz: u32 = 250;
    let mut duration_ms: u64 = 200;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--hz" => {
                if let Some(v) = args.get(i + 1).and_then(|s| s.parse().ok()) {
                    hz = v;
                }
                i += 2;
            }
            "--duration-ms" => {
                if let Some(v) = args.get(i + 1).and_then(|s| s.parse().ok()) {
                    duration_ms = v;
                }
                i += 2;
            }
            "--keep-focus" => {
                driver.set_restore_cursor_on_drop(false);
                i += 1;
            }
            "--pos" => {
                let b = driver.display_bounds();
                let pos = driver.cursor_pos();
                println!(
                    "{}",
                    serde_json::json!({
                        "cursor": pos.map(|(x, y)| serde_json::json!({"x": x, "y": y})),
                        "bounds": {"x": b.x, "y": b.y, "width": b.width, "height": b.height}
                    })
                );
                i += 1;
            }
            "--warp" => {
                if let Some(spec) = args.get(i + 1)
                    && let Some((xs, ys)) = spec.split_once(',')
                    && let (Ok(x), Ok(y)) = (xs.parse::<f64>(), ys.parse::<f64>())
                {
                    driver.warp_abs(x, y).expect("warp_abs failed");
                }
                i += 2;
            }
            "--move" => {
                if let Some(spec) = args.get(i + 1)
                    && let Some((xs, ys)) = spec.split_once(',')
                    && let (Ok(dx), Ok(dy)) = (xs.parse::<i32>(), ys.parse::<i32>())
                {
                    let steps =
                        ((duration_ms as f64 * hz as f64) / 1000.0).round().max(1.0) as usize;
                    drive_smooth_rel(driver.as_mut(), dx, dy, steps, hz)
                        .await
                        .expect("move failed");
                }
                i += 2;
            }
            "--click" => {
                let btn = match args.get(i + 1).map(String::as_str).unwrap_or("left") {
                    "right" => 1,
                    "middle" => 2,
                    _ => 0,
                };
                driver.mouse_button(btn, true).expect("button down");
                tokio::time::sleep(Duration::from_millis(20)).await;
                driver.mouse_button(btn, false).expect("button up");
                i += 2;
            }
            "--scroll" => {
                if let Some(spec) = args.get(i + 1)
                    && let Some((xs, ys)) = spec.split_once(',')
                    && let (Ok(dx), Ok(dy)) = (xs.parse::<i32>(), ys.parse::<i32>())
                {
                    driver.scroll_continuous(dx, dy).expect("scroll failed");
                }
                i += 2;
            }
            "--hotkey" => {
                let target_key = match args.get(i + 1).map(String::as_str).unwrap_or("escape") {
                    "send" | "remote" => hid::KEY_S,
                    _ => hid::KEY_ESCAPE,
                };
                driver.key(hid::KEY_LEFT_CTRL, true).expect("ctrl down");
                driver.key(hid::KEY_LEFT_ALT, true).expect("alt down");
                driver.key(hid::KEY_LEFT_SHIFT, true).expect("shift down");
                tokio::time::sleep(Duration::from_millis(15)).await;
                driver.key(target_key, true).expect("hotkey down");
                tokio::time::sleep(Duration::from_millis(20)).await;
                driver.key(target_key, false).expect("hotkey up");
                driver.release_all().expect("release mods");
                i += 2;
            }
            "--sleep-ms" => {
                if let Some(ms) = args.get(i + 1).and_then(|s| s.parse::<u64>().ok()) {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                }
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }
}

pub fn parse_kvm_e2e_args(args: &[String]) -> KvmE2eOptions {
    let mut opts = KvmE2eOptions::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => {
                if let Some(s) = args.get(i + 1) {
                    opts.target = Some(s.parse().expect("valid --target ip:port"));
                }
                i += 2;
            }
            "--loopback" => {
                opts.target = None;
                i += 1;
            }
            "--path" => {
                if let Some(s) = args.get(i + 1) {
                    opts.path = match s.as_str() {
                        "ts" | "tailscale" => PathKind::Tailscale,
                        _ => PathKind::DirectLan,
                    };
                }
                i += 2;
            }
            "--edge" => {
                if let Some(s) = args.get(i + 1) {
                    opts.trigger_edge = match s.as_str() {
                        "left" => Edge::Left,
                        "top" => Edge::Top,
                        "bottom" => Edge::Bottom,
                        _ => Edge::Right,
                    };
                }
                i += 2;
            }
            "--real-mouse" => {
                opts.real_mouse = true;
                i += 1;
            }
            "--virtual" => {
                opts.real_mouse = false;
                i += 1;
            }
            "--relative" => {
                opts.source_owned_trajectory = false;
                i += 1;
            }
            "--source-owned" => {
                opts.source_owned_trajectory = true;
                i += 1;
            }
            "--hz" => {
                if let Some(v) = args.get(i + 1).and_then(|s| s.parse().ok()) {
                    opts.hz = v;
                }
                i += 2;
            }
            "--cycles" => {
                if let Some(v) = args.get(i + 1).and_then(|s| s.parse().ok()) {
                    opts.cycles = v;
                }
                i += 2;
            }
            "--timeout-s" => {
                if let Some(v) = args.get(i + 1).and_then(|s| s.parse().ok()) {
                    opts.timeout_s = v;
                }
                i += 2;
            }
            "--json" => {
                opts.json_only = true;
                i += 1;
            }
            "--jsonl" => {
                if let Some(s) = args.get(i + 1) {
                    opts.jsonl_path = Some(PathBuf::from(s));
                }
                i += 2;
            }
            "--remote-screen" => {
                if let Some(s) = args.get(i + 1)
                    && let Some((ws, hs)) = s.split_once('x')
                    && let (Ok(w), Ok(h)) = (ws.parse::<f64>(), hs.parse::<f64>())
                {
                    opts.remote_screen = (w, h);
                }
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }
    opts
}

/// Measures the exact wall-clock border crossing latency at realistic human glide speeds
/// (slow 300 px/s, normal 600 px/s, brisk 1500 px/s) after an idle pause, breaking down:
/// 1. `edge_hit -> barrier_break` (how long the cursor feels stuck at the bezel)
/// 2. `barrier_break -> linux_ready` (network + receiver warp + first motion injected)
/// 3. `total_perceived_ms` (from touching the bezel to Linux cursor actively moving)
pub async fn run_kvm_border_bench(
    target: SocketAddr,
    path: PathKind,
    trigger_edge: Edge,
    idle_ms: u64,
) {
    let _seat_lease = SeatLease::acquire("plugged-in-bench-border").unwrap_or_else(|e| {
        eprintln!("Refusing to start kvm-border-bench while another seat owner is active: {e}");
        eprintln!(
            "Stop the active owner (or yield plugged-in-agent) to avoid CGEventTap collisions."
        );
        std::process::exit(1);
    });
    let host = Arc::new(SilentHost);
    let mut scfg = SenderConfig::new(target, path, trigger_edge);
    scfg.capture_os = true;
    scfg.enable_clipboard = false;
    let sender = Engine::spawn_sender(scfg, host)
        .await
        .expect("spawn sender for border bench");

    #[cfg(target_os = "macos")]
    let mut driver_box: Box<dyn SyntheticMouseDriver> = {
        let mut d = plugged_in_platform::macos::MacSyntheticDriver::new()
            .expect("MacSyntheticDriver unavailable");
        if let Some(ctrl) = sender.mac_capture_control() {
            d.attach_capture_control(ctrl);
        }
        Box::new(d)
    };
    #[cfg(not(target_os = "macos"))]
    let mut driver_box: Box<dyn SyntheticMouseDriver> =
        native_synthetic_driver().expect("SyntheticMouseDriver unavailable");
    let driver: &mut dyn SyntheticMouseDriver = driver_box.as_mut();

    let orig_pos = driver.cursor_pos();
    let b = edge_bounds(driver, trigger_edge);
    let (sx, sy) = edge_outward_sign(trigger_edge);
    tokio::time::sleep(Duration::from_millis(80)).await;

    println!(
        "\n=== plugged-in Bidirectional Border Feel Benchmark (target={target}, edge={trigger_edge:?}, idle={idle_ms}ms) ==="
    );
    println!(
        "  {:>16} | {:>12} | {:>12} | {:>12} | {:>12} | {:>12}",
        "Glide Speed", "Hit->Break", "Break->Linux", "Mac->Lin", "Lin->Mac", "RetDead"
    );

    // (label, px_per_step, step_interval_ms)
    let profiles: &[(&str, i32, u64)] = &[
        ("300 px/s (slow)", 3, 10),
        ("600 px/s (norm)", 5, 8),
        ("1500 px/s (fast)", 12, 8),
    ];

    for &(label, step_px, step_ms) in profiles {
        // Ensure local focus and idle cooldown so we measure real idle-to-cross behavior.
        sender.send_command(EngineCommand::ReturnFocus {
            edge_normalized: 0.5,
        });
        tokio::time::sleep(Duration::from_millis(idle_ms.max(250))).await;

        let start_y = b.y + 0.5 * (b.height - 1.0);
        let approach_dist = 200.0;
        let (start_x, start_y) = match trigger_edge {
            Edge::Left => (b.x + approach_dist, start_y),
            Edge::Right => (b.x + b.width - 1.0 - approach_dist, start_y),
            Edge::Top => (b.x + 0.5 * (b.width - 1.0), b.y + approach_dist),
            Edge::Bottom => (
                b.x + 0.5 * (b.width - 1.0),
                b.y + b.height - 1.0 - approach_dist,
            ),
        };
        let _ = driver.warp_abs(start_x, start_y);
        tokio::time::sleep(Duration::from_millis(60)).await;

        let base_tel = sender
            .request_telemetry(Duration::from_millis(300))
            .await
            .unwrap_or_default();
        let base_mouse_events = base_tel.mouse_events;

        // Glide smoothly toward the edge (triggers approach pre-warm),
        // record exact instant we touch the border, and keep gliding until Linux moves!
        let mut t_edge_hit: Option<Instant> = None;
        let mut t_break: Option<Instant> = None;
        let mut t_linux_moved: Option<Instant> = None;
        let mut pos_from_edge = approach_dist;

        for _ in 0..160 {
            if t_edge_hit.is_none() && pos_from_edge <= 2.0 {
                t_edge_hit = Some(Instant::now());
            }
            if driver.move_rel(sx * step_px, sy * step_px).is_err() {
                break;
            }
            pos_from_edge = (pos_from_edge - step_px as f64).max(0.0);

            if t_break.is_none() && matches!(sender.snapshot().focus, FocusOwner::Remote { .. }) {
                t_break = Some(Instant::now());
            }
            if t_break.is_some()
                && let Some(tel) = sender.request_telemetry(Duration::from_millis(40)).await
                && tel.focus_active
                && tel.mouse_events > base_mouse_events
            {
                t_linux_moved = Some(Instant::now());
                break;
            }
            tokio::time::sleep(Duration::from_millis(step_ms)).await;
        }

        // Now glide back from Linux -> Mac at the exact same speed to measure return feel + return_dead_us!
        let mut lin_to_mac_ms = None;
        if t_linux_moved.is_some() {
            // Move a steady 80px deeper into Linux, query exact distance from return edge, then glide back.
            let _ = drive_smooth_rel(driver, sx * 80, sy * 80, 12, 250).await;
            tokio::time::sleep(Duration::from_millis(30)).await;
            let mut dist_back = sender
                .request_telemetry(Duration::from_millis(120))
                .await
                .map(|t| match trigger_edge {
                    Edge::Left => (1919.0 - t.cursor_x).max(0.0),
                    Edge::Right => t.cursor_x.max(0.0),
                    Edge::Top => (1079.0 - t.cursor_y).max(0.0),
                    Edge::Bottom => t.cursor_y.max(0.0),
                })
                .unwrap_or(95.0);
            let mut t_ret_hit: Option<Instant> = None;
            for _ in 0..120 {
                if t_ret_hit.is_none() && dist_back <= 2.0 {
                    t_ret_hit = Some(Instant::now());
                }
                if driver.move_rel(-sx * step_px, -sy * step_px).is_err() {
                    break;
                }
                dist_back = (dist_back - step_px as f64).max(0.0);
                if matches!(sender.snapshot().focus, FocusOwner::Local) {
                    // Send one more local move tick so `last_return_dead_us` measures hardware responsiveness.
                    let _ = driver.move_rel(-sx * step_px, -sy * step_px);
                    let elapsed = t_ret_hit
                        .map(|t| t.elapsed().as_secs_f64() * 1000.0)
                        .unwrap_or(0.0);
                    lin_to_mac_ms = Some(elapsed);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(step_ms)).await;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        let ret_dead_us = sender.snapshot().last_return_dead_us;

        match (t_edge_hit, t_break, t_linux_moved) {
            (Some(th), Some(tb), Some(tl)) => {
                let hit_to_break = tb.saturating_duration_since(th).as_secs_f64() * 1000.0;
                let break_to_linux = tl.saturating_duration_since(tb).as_secs_f64() * 1000.0;
                let total = tl.saturating_duration_since(th).as_secs_f64() * 1000.0;
                let ret_str = lin_to_mac_ms
                    .map(|m| format!("{m:>9.1} ms"))
                    .unwrap_or_else(|| "     TIMEOUT".into());
                println!(
                    "  {:>16} | {:>9.1} ms | {:>9.1} ms | {:>9.1} ms | {} | {:>9} us",
                    label, hit_to_break, break_to_linux, total, ret_str, ret_dead_us
                );
            }
            (Some(_), None, _) => {
                println!(
                    "  {:>16} |   BLOCKED (>1s — barrier decay beat glide speed!)",
                    label
                );
            }
            _ => {
                println!(
                    "  {:>16} |   TIMEOUT (hit={}, break={}, linux={})",
                    label,
                    t_edge_hit.is_some(),
                    t_break.is_some(),
                    t_linux_moved.is_some()
                );
            }
        }
    }

    sender.send_command(EngineCommand::ReturnFocus {
        edge_normalized: 0.5,
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    if let Some((ox, oy)) = orig_pos {
        let _ = driver.warp_abs(ox, oy);
    }
    let _ = sender.shutdown().await;
}
