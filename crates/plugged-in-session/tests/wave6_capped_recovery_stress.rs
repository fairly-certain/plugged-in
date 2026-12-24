//! Wave 6 `Tier 3B` `CappedRecovery` clamping over a live pinned host (`<= 1.5 Mbps`,
//! `<= 30 fps`, `HardNoRelay` clipboard suppression, ADR-006 `5 s` direct hold before the
//! un-clamp) and the `StressController` torture path (netem drop + forced tier switches with
//! `0` stuck HID keys, plus flight-recorder bundle export).
#![cfg(any(target_os = "macos", target_os = "linux"))]

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use plugged_in_media::{FastTestCardNv12Generator, IdleDetector, now_monotonic_us};
use plugged_in_platform::{
    BufferProfile, InputInjector, PhysicalWakePolicy, PlatformError, TrafficClass,
};
use plugged_in_protocol::{
    CarrierTier, InputEvent, InputKind, NetworkPath, ReceiverKeyState, ScreenPermission,
};
use plugged_in_session::telemetry::{TraceEventKind, host_stages};
use plugged_in_session::{
    BindLegRole, HostSourceMode, LegSession, NetemFaultConfig, PinnedBulkWorkloadConfig,
    PinnedHostConfig, PinnedHostStats, RELAYED_MAX_KBPS, RelayClampGovernor, SessionFlightRecorder,
    SingleUseBindSlot, StressController, TelemetryHub, VtDataRateLimitsMode, WaterfallSnapshot,
    accept_pinned_leg, dial_pinned_leg, generate_session_binding_token, run_pinned_host_streamer,
};
use plugged_in_transport::{BulkYieldPolicy, PathKind, PeerSession, QuicPeer, SessionRole};

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const RELAY: CarrierTier = CarrierTier::IrohRelay {
    capped_recovery: true,
};
/// ADR-006 §5 continuous direct hold before the relay clamp lifts.
const LIFT_HOLD: Duration = Duration::from_secs(plugged_in_protocol::RELAY_LIFT_STABILITY_SECS);

#[derive(Default)]
struct InjectorState {
    held: BTreeSet<u16>,
    release_all_calls: u64,
}

struct RecordingInjector(Arc<Mutex<InjectorState>>);

impl InputInjector for RecordingInjector {
    fn inject(&mut self, event: &InputEvent) -> Result<(), PlatformError> {
        let mut g = self.0.lock().expect("state");
        match event.kind {
            InputKind::KeyDown => {
                g.held.insert(event.code);
            }
            InputKind::KeyUp => {
                g.held.remove(&event.code);
            }
            _ => {}
        }
        Ok(())
    }

    fn warp_normalized(&mut self, _x: f64, _y: f64) -> Result<(), PlatformError> {
        Ok(())
    }

    fn release_all(&mut self, key_state: &mut ReceiverKeyState) -> Result<(), PlatformError> {
        key_state.release_all(|_| {});
        let mut g = self.0.lock().expect("state");
        g.release_all_calls += 1;
        g.held.clear();
        Ok(())
    }
}

struct Rig {
    viewer_ctrl: PeerSession,
    viewer_media: PeerSession,
    host_ctrl: PeerSession,
    host_media: PeerSession,
    peers: Vec<QuicPeer>,
}

async fn bound_legs(sid: &str) -> Rig {
    let viewer_ctrl_peer = QuicPeer::bind_client_only(
        SocketAddr::new(LOOPBACK, 0),
        TrafficClass::InteractiveVoice,
        BufferProfile::Input,
    )
    .expect("viewer ctrl");
    let viewer_media_peer = QuicPeer::bind_client_only(
        SocketAddr::new(LOOPBACK, 0),
        TrafficClass::InteractiveVideo,
        BufferProfile::Media,
    )
    .expect("viewer media");
    let host_ctrl_peer = QuicPeer::bind_mutual_pinned(
        SocketAddr::new(LOOPBACK, 0),
        PathKind::DirectLan,
        TrafficClass::InteractiveVoice,
        BufferProfile::Input,
        viewer_ctrl_peer.node_id(),
    )
    .expect("host ctrl");
    let host_media_peer = QuicPeer::bind_mutual_pinned(
        SocketAddr::new(LOOPBACK, 0),
        PathKind::DirectLan,
        TrafficClass::InteractiveVideo,
        BufferProfile::Media,
        viewer_media_peer.node_id(),
    )
    .expect("host media");
    let token = generate_session_binding_token().expect("token");
    let slot = Arc::new(SingleUseBindSlot::new(sid, &token).expect("slot"));
    let cc = [(host_ctrl_peer.local_addr().expect("a"), PathKind::DirectLan)];
    let mc = [(
        host_media_peer.local_addr().expect("a"),
        PathKind::DirectLan,
    )];
    let (hc, hm, vc, vm) = tokio::join!(
        accept_pinned_leg(
            &host_ctrl_peer,
            BindLegRole::Control,
            Arc::clone(&slot),
            Duration::from_secs(8),
        ),
        accept_pinned_leg(
            &host_media_peer,
            BindLegRole::Media,
            Arc::clone(&slot),
            Duration::from_secs(8),
        ),
        dial_pinned_leg(
            &viewer_ctrl_peer,
            &cc,
            SessionRole::Input,
            host_ctrl_peer.node_id(),
            sid,
            BindLegRole::Control,
            &token,
            Duration::from_secs(8),
        ),
        dial_pinned_leg(
            &viewer_media_peer,
            &mc,
            SessionRole::Media,
            host_media_peer.node_id(),
            sid,
            BindLegRole::Media,
            &token,
            Duration::from_secs(8),
        ),
    );
    Rig {
        host_ctrl: hc.expect("host ctrl leg"),
        host_media: hm.expect("host media leg"),
        viewer_ctrl: vc.expect("viewer ctrl leg").0,
        viewer_media: vm.expect("viewer media leg").0,
        peers: vec![
            host_ctrl_peer,
            host_media_peer,
            viewer_ctrl_peer,
            viewer_media_peer,
        ],
    }
}

#[allow(clippy::too_many_arguments)]
fn host_cfg(
    control: LegSession,
    media: LegSession,
    permissions: ScreenPermission,
    injector: Option<Arc<Mutex<InjectorState>>>,
    shutdown: tokio::sync::watch::Receiver<bool>,
    stats: Arc<PinnedHostStats>,
    telemetry: Option<Arc<plugged_in_session::TelemetryHub>>,
    bulk: Option<PinnedBulkWorkloadConfig>,
) -> PinnedHostConfig {
    PinnedHostConfig {
        recovery: None,
        control_session: control,
        media_session: media,
        source: HostSourceMode::Synthetic,
        permissions,
        seat_lease: None,
        use_noop_injector: injector.is_none(),
        custom_injector: injector.map(|i| Box::new(RecordingInjector(i)) as Box<dyn InputInjector>),
        telemetry,
        shutdown,
        stats,
        power: None,
        physical_wake_policy: PhysicalWakePolicy::default(),
        network: None,
        control_peer: None,
        media_peer: None,
        cursor_owner: None,
        cursor_sampler: None,
        bulk_pressure_feed: None,
        bulk_workload: bulk,
        target_bitrate_kbps: Some(8_000),
        high_entropy_synthetic: false,
        vt_data_rate_limits_mode: VtDataRateLimitsMode::Off,
        receiver_video_capability: None,
        requested_width: None,
        requested_height: None,
        pixel_format: None,
        relay_clamp: None,
        iroh_rig: None,
        diagnostics_stress: true,
        portal: None,
        static_tile_rx: None,
        gdr_loss_recovery: false,
    }
}

/// Keep the viewer `VO` alive (CLKP keepalives) and drain `VI` so the host keeps streaming.
fn spawn_viewer_pump(rig: &Rig, stop: Arc<AtomicBool>) -> tokio::task::JoinHandle<()> {
    let ctrl = rig.viewer_ctrl.clone();
    let media = rig.viewer_media.clone();
    tokio::spawn(async move {
        let drain = {
            let media = media.clone();
            let stop = Arc::clone(&stop);
            tokio::spawn(async move {
                while !stop.load(Ordering::Relaxed) {
                    if media.recv_raw_datagram().await.is_err() {
                        break;
                    }
                }
            })
        };
        while !stop.load(Ordering::Relaxed) {
            let mut ping = [0u8; 12];
            ping[0..4].copy_from_slice(b"CLKP");
            ping[4..12].copy_from_slice(&plugged_in_media_now().to_le_bytes());
            let _ = ctrl.send_raw_datagram(Bytes::copy_from_slice(&ping));
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        drain.abort();
    })
}

fn plugged_in_media_now() -> u64 {
    // Any monotonic value works for CLKP keepalives.
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_micros(),
    )
    .unwrap_or(0)
}

async fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if cond() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    cond()
}

// Linux truncates the encoder thread name to 15 bytes. Parallel sessions can
// have the same name, so never attribute an ambiguous sample to this host.
#[cfg(target_os = "linux")]
fn encoder_schedstat() -> Option<(u32, u64, u64)> {
    let mut tasks = std::fs::read_dir("/proc/self/task")
        .ok()?
        .flatten()
        .filter(|task| {
            std::fs::read_to_string(task.path().join("comm"))
                .is_ok_and(|name| name.trim() == "plugged-in-scre")
        });
    let task = tasks.next()?;
    if tasks.next().is_some() {
        return None;
    }
    let tid = task.file_name().to_str()?.parse().ok()?;
    let stat = std::fs::read_to_string(task.path().join("schedstat")).ok()?;
    let mut fields = stat.split_whitespace();
    Some((
        tid,
        fields.next()?.parse().ok()?,
        fields.next()?.parse().ok()?,
    ))
}

#[cfg(target_os = "macos")]
fn encoder_schedstat() -> Option<(u32, u64, u64)> {
    None
}

// Include stalls at both edges, including a completely silent window.
fn max_gap(start: u64, end: u64, timestamps: impl Iterator<Item = u64>) -> u64 {
    let mut previous = start;
    let mut longest = 0;
    for ts in timestamps.chain([end]) {
        longest = longest.max(ts.saturating_sub(previous));
        previous = ts;
    }
    longest
}

#[test]
fn pacing_gaps_include_window_edges() {
    assert_eq!(max_gap(100, 200, [].into_iter()), 100);
    assert_eq!(max_gap(100, 200, [180, 190].into_iter()), 80);
    assert_eq!(max_gap(100, 200, [110, 120].into_iter()), 80);
    assert_eq!(max_gap(100, 200, [110, 190].into_iter()), 80);
}

async fn fps_over(
    phase: &str,
    stats: &PinnedHostStats,
    governor: &RelayClampGovernor,
    hub: &TelemetryHub,
    window: Duration,
) -> f64 {
    let paced = governor.frames_paced_out();
    let transitions = governor.transitions();
    let start = now_monotonic_us();
    let f0 = stats.frames_sent();
    // Start the timer before reading procfs so diagnostics don't postpone recovery.
    let timer = tokio::time::sleep(window);
    let sched = encoder_schedstat();
    timer.await;
    let frames = stats.frames_sent() - f0;
    let end = now_monotonic_us();
    let cpu_and_runqueue_us =
        sched
            .zip(encoder_schedstat())
            .and_then(|((tid, cpu, wait), (tid2, cpu2, wait2))| {
                (tid == tid2).then_some(())?;
                Some((
                    cpu2.checked_sub(cpu)? / 1000,
                    wait2.checked_sub(wait)? / 1000,
                ))
            });
    // Keep the original frame-count gates. Report timer overrun separately.
    let fps = frames as f64 / window.as_secs_f64();
    let elapsed = Duration::from_micros(end - start);
    let elapsed_fps = frames as f64 / elapsed.as_secs_f64();
    let events = hub.flight_recorder().to_trace_events("");
    let mut sends = Vec::new();
    let mut sources = Vec::new();
    let mut first_fresh_send_us = None;
    let mut drops = 0;
    let mut stages = [Vec::new(), Vec::new(), Vec::new()];
    for event in events {
        if !(start..end).contains(&event.ts_us) {
            continue;
        }
        match event.event {
            TraceEventKind::FrameHost { source_pts_us, .. } => {
                sends.push(event.ts_us);
                // Synthetic PTS is sampled AFTER card generation and idle hashing.
                // This covers only frames sent in this window. It cannot isolate render time.
                if (start..end).contains(&source_pts_us) {
                    sources.push(source_pts_us);
                    first_fresh_send_us.get_or_insert(event.ts_us - start);
                }
                for (samples, name) in stages.iter_mut().zip([
                    host_stages::ENCODE,
                    host_stages::CHANNEL_QUEUE,
                    host_stages::QUIC_SLICE_TX,
                ]) {
                    if let Some(&us) = event.stages_us.get(name) {
                        samples.push(us);
                    }
                }
            }
            TraceEventKind::DropEvent { .. } => drops += 1,
            _ => {}
        }
    }
    let stage_times = stages.map(|mut samples| {
        samples.sort_unstable();
        let max = *samples.last()?;
        Some((samples.len(), samples[samples.len() / 2], max))
    });
    eprintln!(
        "wave6 {phase} frames={frames} gate_fps={fps} elapsed={elapsed:?} elapsed_fps={elapsed_fps:.2} \
         tier={:?} period={:?} paced_out={} transitions={} encoder_kbps={} \
         traced={} drops={drops} first_fresh_send_us={first_fresh_send_us:?} max_send_gap_us={} in_window_sources={} max_source_gap_us={} \
         encode_queue_tx_count_median_max_us={stage_times:?} encoder_cpu_runqueue_us={cpu_and_runqueue_us:?}",
        governor.carrier_tier(),
        governor.frame_period(Duration::from_micros(16_666)),
        governor.frames_paced_out() - paced,
        governor.transitions() - transitions,
        stats.bitrate_kbps(),
        sends.len(),
        max_gap(start, end, sends.into_iter()),
        sources.len(),
        max_gap(start, end, sources.into_iter()),
    );
    fps
}

// The host timestamps the synthetic source only after both operations. Replay
// them separately with the same dimensions and build profile, off the live path.
fn report_source_cost(width: u32, height: u32) {
    let mut card = FastTestCardNv12Generator::new(width, height);
    let mut idle = IdleDetector::new();
    let mut render = Duration::ZERO;
    let mut hash = Duration::ZERO;
    const SAMPLES: u32 = 12;
    for id in 1..=SAMPLES {
        let start = Instant::now();
        let planes = card.render(id);
        render += start.elapsed();
        let start = Instant::now();
        std::hint::black_box(idle.inspect_nv12(planes, id == 1));
        hash += start.elapsed();
    }
    eprintln!(
        "wave6 isolated_source={width}x{height} samples={SAMPLES} mean_render={:?} mean_idle_check={:?} skipped={}",
        render / SAMPLES,
        hash / SAMPLES,
        idle.skipped_frames(),
    );
}

fn piin(ev: &InputEvent) -> Bytes {
    let mut body = [0u8; plugged_in_protocol::INPUT_EVENT_WIRE_LEN];
    ev.encode(&mut body);
    let mut wire = Vec::with_capacity(4 + body.len());
    wire.extend_from_slice(b"PIIN");
    wire.extend_from_slice(&body);
    Bytes::from(wire)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn capped_recovery_clamps_relayed_media_and_lifts_after_5s_direct_hold() {
    // Independent control with the same encoder, loopback and bulk workload. A slow
    // control is diagnostic only and never excuses a slow recovery.
    eprintln!(
        "wave6 available_parallelism={:?}",
        std::thread::available_parallelism()
    );
    run_masked_host("scr-w6-control", Trial::Control).await;
    run_masked_host("scr-w6-capped", Trial::Recovery).await;
}

enum Trial {
    Control,
    Recovery,
    PhaseSweep,
    #[cfg(target_os = "linux")]
    Frozen,
}

/// Exercise different positions in the 33 ms relay interval without changing
/// the actual network. Run alone on an encoder host with --ignored --nocapture.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "hardware encoder timing comparison, uses masked tiers on loopback"]
async fn relay_lift_phase_sweep() {
    run_masked_host("scr-w6-phases", Trial::PhaseSweep).await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_lift_refreshes_an_unchanged_source() {
    run_masked_host("scr-w6-static", Trial::Frozen).await;
}

async fn run_masked_host(sid: &str, trial: Trial) {
    let (initial, frozen) = match trial {
        Trial::Control => (CarrierTier::IrohDirect, false),
        Trial::Recovery | Trial::PhaseSweep => (RELAY, false),
        #[cfg(target_os = "linux")]
        Trial::Frozen => (RELAY, true),
    };
    let rig = bound_legs(sid).await;
    let stress = StressController::new_shared();
    stress.arm(NetemFaultConfig {
        mask_tier: Some(initial),
        ..NetemFaultConfig::default()
    });
    let control = LegSession::from(rig.host_ctrl.clone()).with_stress(Arc::clone(&stress));
    let media = LegSession::from(rig.host_media.clone()).with_stress(Arc::clone(&stress));
    let stats = Arc::new(PinnedHostStats::new());
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let bulk = PinnedBulkWorkloadConfig {
        payload_bytes: 64 * 1024,
        yield_policy: BulkYieldPolicy::default(),
    };
    let governor = Arc::new(RelayClampGovernor::default());
    let hub = Arc::new(TelemetryHub::in_memory());
    let mut cfg = host_cfg(
        control,
        media,
        ScreenPermission::ViewOnly,
        None,
        shutdown_rx,
        Arc::clone(&stats),
        Some(Arc::clone(&hub)),
        Some(bulk),
    );
    cfg.relay_clamp = Some(Arc::clone(&governor));
    let host = tokio::spawn(async move {
        #[cfg(target_os = "linux")]
        if frozen {
            return cfg
                .run_synthetic_benchmark(|w, h, id| {
                    // Stop changing at frame five. Every subsequent encode
                    // must be a refresh, never a new content hash.
                    let mut card = plugged_in_media::Nv12Buffer::new(
                        w,
                        h,
                        plugged_in_media::ColorMatrix::Bt709Full,
                    );
                    card.y_plane.fill(32 + id.min(5) as u8);
                    card.uv_plane.fill(128);
                    card
                })
                .await;
        }
        run_pinned_host_streamer(cfg).await
    });
    let stop = Arc::new(AtomicBool::new(false));
    let pump = spawn_viewer_pump(&rig, Arc::clone(&stop));

    assert!(
        wait_until(Duration::from_secs(8), || stats.frames_sent() >= 5).await,
        "host must stream with initial tier {initial:?}"
    );
    assert_eq!(stats.carrier_tier(), initial);
    if matches!(trial, Trial::PhaseSweep) {
        sweep_lift_offsets(&stats, &governor, &hub, &stress).await;
    } else if frozen {
        let requested = now_monotonic_us();
        stress.arm(NetemFaultConfig {
            mask_tier: Some(CarrierTier::IrohDirect),
            ..NetemFaultConfig::default()
        });
        // Snapshot the actual lift (last instant still clamped) so recovery needs a NEW
        // IDR emitted after it, not one emitted during the 5 s direct hold.
        let mut held_until = requested;
        assert!(
            wait_until(LIFT_HOLD + Duration::from_millis(1_500), || {
                let relayed = stats.is_relayed_low_bandwidth();
                if relayed {
                    held_until = now_monotonic_us();
                }
                !relayed
            })
            .await,
            "clamp must lift after the 5 s direct hold"
        );
        assert!(
            wait_until(Duration::from_millis(1_500), || {
                hub.flight_recorder().to_trace_events("").iter().any(|e| {
                    matches!(e.event, TraceEventKind::FrameHost {
                        is_keyframe: true, source_pts_us, ..
                    } if source_pts_us > requested && e.ts_us > held_until)
                })
            })
            .await,
            "idle detection suppressed the post-lift recovery keyframe"
        );
    } else if initial == RELAY {
        check_recovery(&stats, &governor, &hub, &stress).await;
    } else {
        fps_over(
            "never_clamped",
            &stats,
            &governor,
            &hub,
            Duration::from_secs(1),
        )
        .await;
        assert_eq!(governor.transitions(), 0);
    }

    stop.store(true, Ordering::Relaxed);
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), host).await;
    pump.abort();
    for p in &rig.peers {
        p.close();
    }
    if initial == CarrierTier::IrohDirect {
        report_source_cost(stats.width(), stats.height());
    }
}

async fn sweep_lift_offsets(
    stats: &PinnedHostStats,
    governor: &RelayClampGovernor,
    hub: &TelemetryHub,
    stress: &StressController,
) {
    let mask = |tier| {
        stress.arm(NetemFaultConfig {
            mask_tier: Some(tier),
            ..NetemFaultConfig::default()
        });
    };
    for (index, delay_ms) in [0, 16, 8, 24, 4, 20, 12, 28].into_iter().enumerate() {
        if index != 0 {
            mask(RELAY);
        }
        let settle = stats.frames_sent() + 6;
        tokio::time::timeout(Duration::from_secs(2), async {
            while !stats.is_relayed_low_bandwidth() || stats.frames_sent() < settle {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("relay must resume before each lift");
        if delay_ms != 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
        let requested = now_monotonic_us();
        mask(CarrierTier::IrohDirect);
        // Start at the request, never at the end of a polling interval. The
        // observed lift is an upper bound and is reported separately. ADR-006
        // holds the clamp for 5 s of continuous direct path before lifting.
        // `held_until` is the last instant the clamp was still seen engaged: the lower
        // bound of the actual lift. Recovery must come from an IDR emitted after it, not
        // one emitted (still relayed, paced) during the 5 s direct hold.
        let mut held_until = requested;
        tokio::time::timeout(LIFT_HOLD + Duration::from_millis(1_000), async {
            while stats.is_relayed_low_bandwidth() {
                held_until = now_monotonic_us();
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("clamp must lift");
        let observed = now_monotonic_us();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut previous = None;
        let mut fresh = None;
        let mut keyframe = None;
        let mut hold_keyframes = 0u32;
        let mut buffered = 0;
        for event in hub.flight_recorder().to_trace_events("") {
            let TraceEventKind::FrameHost {
                source_pts_us,
                is_keyframe,
                ..
            } = event.event
            else {
                continue;
            };
            if event.ts_us < requested {
                previous = Some(event.ts_us);
            } else if source_pts_us <= requested {
                buffered += 1;
            } else {
                assert!(source_pts_us <= event.ts_us);
                fresh.get_or_insert(event.ts_us);
                if is_keyframe && event.ts_us > held_until {
                    keyframe.get_or_insert(event.ts_us);
                } else if is_keyframe {
                    hold_keyframes += 1;
                }
            }
        }
        let prev = previous.expect("missing relay send");
        let first = fresh.expect("no new source frame after lift");
        let idr = keyframe.expect("no NEW recovery keyframe emitted after the actual lift");
        assert!(idr > held_until, "post-lift IDR must follow the lift");
        eprintln!(
            "wave6 lift offset_ms={delay_ms} since_prev_us={} held_until_us={} observed_us={} fresh_us={} keyframe_us={} gap_us={} buffered={buffered} hold_keyframes={hold_keyframes}",
            requested - prev,
            held_until - requested,
            observed - requested,
            first - requested,
            idr - requested,
            first - prev
        );
        assert_eq!(governor.transitions(), 2 * (index as u64 + 1));
        assert_eq!(governor.carrier_tier(), CarrierTier::IrohDirect);
    }
}

async fn check_recovery(
    stats: &PinnedHostStats,
    governor: &RelayClampGovernor,
    hub: &TelemetryHub,
    stress: &StressController,
) {
    assert!(
        stats.is_relayed_low_bandwidth(),
        "Relayed · Low-Bandwidth pill"
    );
    assert_eq!(governor.clamp_fps(60), 30);
    assert_eq!(governor.clamp_kbps(8_000), RELAYED_MAX_KBPS);
    assert!(
        stats.bitrate_kbps() <= RELAYED_MAX_KBPS,
        "bitrate {} kbps must be clamped to <= 1.5 Mbps",
        stats.bitrate_kbps()
    );
    let relayed_fps = fps_over("relay", stats, governor, hub, Duration::from_secs(2)).await;
    assert!(
        relayed_fps <= 30.5,
        "relayed fps {relayed_fps} must be <= 30"
    );
    assert!(
        relayed_fps >= 10.0,
        "relayed video must keep flowing ({relayed_fps} fps)"
    );
    // `HardNoRelay`: zero bulk clipboard bytes while on `IrohRelay`.
    assert!(!stats.bulk_completed.load(Ordering::Acquire));
    assert_eq!(stats.bulk_bytes_sent.load(Ordering::Acquire), 0);

    // Only the tier changes. The transport remains direct loopback throughout.
    let lifted_at = Instant::now();
    stress.arm(NetemFaultConfig {
        mask_tier: Some(CarrierTier::IrohDirect),
        ..NetemFaultConfig::default()
    });
    // ADR-006 §5: the clamp and `HardNoRelay` hold through 4.5 s of continuous direct path.
    tokio::time::sleep(LIFT_HOLD - Duration::from_millis(500)).await;
    assert!(
        stats.is_relayed_low_bandwidth(),
        "clamp must hold until 5 s of continuous direct path"
    );
    assert_eq!(governor.clamp_fps(60), 30);
    assert_eq!(governor.clamp_kbps(8_000), RELAYED_MAX_KBPS);
    assert_eq!(
        stats.bulk_bytes_sent.load(Ordering::Acquire),
        0,
        "zero clipboard bytes during the direct hold"
    );
    assert!(
        wait_until(Duration::from_millis(1_500), || !stats
            .is_relayed_low_bandwidth())
        .await,
        "clamp must lift within 1 s after the 5 s hold"
    );
    let lift_delay = lifted_at.elapsed();
    assert!(
        lift_delay >= LIFT_HOLD,
        "lifted after {lift_delay:?}, before the 5 s hold"
    );
    assert!(lift_delay < LIFT_HOLD + Duration::from_millis(1_000));
    assert_eq!(stats.carrier_tier(), CarrierTier::IrohDirect);
    // The encoder target is no longer capped: it follows the (feedback-free, decaying) ABR
    // target again instead of the 1.5 Mbps relay ceiling.
    assert_eq!(governor.carrier_tier(), CarrierTier::IrohDirect);
    assert_eq!(governor.clamp_fps(60), 60);
    assert_eq!(governor.clamp_kbps(8_000), 8_000);
    let paced = governor.frames_paced_out();
    let direct_fps = fps_over("recovery", stats, governor, hub, Duration::from_secs(1)).await;
    eprintln!("wave6 observed_lift_delay={lift_delay:?}");
    assert_eq!(governor.transitions(), 2, "one clamp and one lift");
    assert_eq!(governor.frames_paced_out(), paced, "residual direct pacing");
    assert!(
        direct_fps > 40.0,
        "native rate must resume on direct ({direct_fps} fps)"
    );
    // Clipboard resumes automatically on the direct path.
    assert!(
        wait_until(Duration::from_secs(5), || stats
            .bulk_completed
            .load(Ordering::Acquire))
        .await,
        "bulk clipboard must resume on direct path"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stress_netem_tier_switches_leave_zero_stuck_keys_and_export_bundle() {
    let rig = bound_legs("scr-w6-stress").await;
    let stress = StressController::new_shared();
    let flight = Arc::new(SessionFlightRecorder::new("host", Arc::clone(&stress)));
    let control = LegSession::from(rig.host_ctrl.clone()).with_stress(Arc::clone(&stress));
    let media = LegSession::from(rig.host_media.clone()).with_stress(Arc::clone(&stress));
    let stats = Arc::new(PinnedHostStats::new());
    let injector = Arc::new(Mutex::new(InjectorState::default()));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let host = tokio::spawn(run_pinned_host_streamer(host_cfg(
        control,
        media,
        ScreenPermission::Interactive,
        Some(Arc::clone(&injector)),
        shutdown_rx,
        Arc::clone(&stats),
        Some(flight.hub()),
        None,
    )));
    let stop = Arc::new(AtomicBool::new(false));
    let pump = spawn_viewer_pump(&rig, Arc::clone(&stop));
    assert!(wait_until(Duration::from_secs(8), || stats.frames_sent() >= 3).await);

    // Authorized `STRS` directive arms 2 % netem loss on the host session.
    let directive = plugged_in_protocol::StressDirective::Start {
        preset: plugged_in_protocol::StressPreset::NetemLoss2Pct,
    };
    rig.viewer_ctrl
        .send_raw_datagram(plugged_in_session::encode_stress_directive(&directive).expect("enc"))
        .expect("send STRS");
    assert!(
        wait_until(Duration::from_secs(2), || stress.is_armed()).await,
        "authorized STRS must arm the host stress controller"
    );

    // Torture: hold keys across forced tier switches DirectLan -> Tailscale -> IrohDirect ->
    // IrohRelay while netem drops 2-10 % of host datagrams.
    let mut seq = 1u64;
    let tiers = [
        CarrierTier::DirectLan,
        CarrierTier::TailscaleDirect,
        CarrierTier::IrohDirect,
        RELAY,
    ];
    for (i, tier) in tiers.iter().enumerate() {
        stress.arm(NetemFaultConfig {
            drop_rate_bps: 1_000,
            burst_jitter_ms: 20,
            mask_tier: Some(*tier),
        });
        let code = 0x04 + u16::try_from(i).expect("small");
        let down = InputEvent::new(seq, 0, InputKind::KeyDown, code, 1, 0);
        seq += 1;
        rig.viewer_ctrl
            .send_raw_datagram(piin(&down))
            .expect("down");
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            stats.carrier_tier(),
            tier.with_capped_recovery(*tier == RELAY)
        );
        flight.record_waterfall(WaterfallSnapshot {
            ts_us: (i as u64 + 1) * 200_000,
            bitrate_kbps: stats.bitrate_kbps(),
            fps: 30.0,
            carrier_tier: stats.carrier_tier(),
            relayed_low_bandwidth: stats.is_relayed_low_bandwidth(),
            ..WaterfallSnapshot::default()
        });
        // Release on the next tier for half the keys; the rest stay held until disconnect.
        if i % 2 == 0 {
            let up = InputEvent::new(seq, 0, InputKind::KeyUp, code, 0, 0);
            seq += 1;
            rig.viewer_ctrl.send_raw_datagram(piin(&up)).expect("up");
        }
    }
    assert!(
        stats.injected_events() >= 1,
        "input must flow across tier switches"
    );

    // Viewer disconnect mid-hold: host must release every held key (0 stuck HID keys).
    stop.store(true, Ordering::Relaxed);
    rig.viewer_ctrl.close();
    rig.viewer_media.close();
    let _ = tokio::time::timeout(Duration::from_secs(5), host).await;
    let _ = shutdown_tx.send(true);
    pump.abort();
    {
        let st = injector.lock().expect("state");
        assert!(
            st.held.is_empty(),
            "0 stuck HID keys, still held: {:?}",
            st.held
        );
        assert!(st.release_all_calls >= 1);
    }

    let snap = stress.snapshot();
    assert!(
        snap.tier_switches >= 4,
        "tier switches: {}",
        snap.tier_switches
    );
    assert!(snap.dropped > 0, "netem must have dropped datagrams");

    let json = flight.export_bundle_json(Some("scr-w6-stress"), NetworkPath::DirectLan, RELAY, 0);
    let v: serde_json::Value = serde_json::from_str(&json).expect("bundle json");
    assert_eq!(v["schema_version"], 1);
    assert_eq!(v["metrics"]["stuck_keys"], 0);
    assert_eq!(v["waterfall"].as_array().map(Vec::len), Some(4));
    assert!(v["stress"]["dropped"].as_u64().unwrap_or(0) > 0);
    assert!(
        v["flight_recorder"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
    );
    stress.stop();
    for p in &rig.peers {
        p.close();
    }
}
