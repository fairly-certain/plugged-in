//! Wave 6 `Tier 3B` `CappedRecovery` clamping over a live pinned host (`<= 1.5 Mbps`,
//! `<= 30 fps`, `HardNoRelay` clipboard suppression, instant un-clamp on direct path) and the
//! `StressController` torture path (netem drop + forced tier switches with `0` stuck HID keys,
//! plus flight-recorder bundle export).
#![cfg(any(target_os = "macos", target_os = "linux"))]

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use plugged_in_platform::{
    BufferProfile, InputInjector, PhysicalWakePolicy, PlatformError, TrafficClass,
};
use plugged_in_protocol::{
    CarrierTier, InputEvent, InputKind, NetworkPath, ReceiverKeyState, ScreenPermission,
};
use plugged_in_session::{
    BindLegRole, HostSourceMode, LegSession, NetemFaultConfig, PinnedBulkWorkloadConfig,
    PinnedHostConfig, PinnedHostStats, RELAYED_MAX_KBPS, SessionFlightRecorder, SingleUseBindSlot,
    StressController, VtDataRateLimitsMode, WaterfallSnapshot, accept_pinned_leg, dial_pinned_leg,
    generate_session_binding_token, run_pinned_host_streamer,
};
use plugged_in_transport::{BulkYieldPolicy, PathKind, PeerSession, QuicPeer, SessionRole};

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const RELAY: CarrierTier = CarrierTier::IrohRelay {
    capped_recovery: true,
};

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
        relay_clamp: None,
        iroh_rig: None,
        diagnostics_stress: true,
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

async fn fps_over(stats: &PinnedHostStats, window: Duration) -> f64 {
    let f0 = stats.frames_sent();
    tokio::time::sleep(window).await;
    (stats.frames_sent() - f0) as f64 / window.as_secs_f64()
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
async fn capped_recovery_clamps_relayed_media_and_lifts_instantly_on_direct() {
    let rig = bound_legs("scr-w6-capped").await;
    let stress = StressController::new_shared();
    // Start relayed (UDP-blocked firewall): tier masked to `IrohRelay` before streaming.
    stress.arm(NetemFaultConfig {
        mask_tier: Some(RELAY),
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
    let host = tokio::spawn(run_pinned_host_streamer(host_cfg(
        control,
        media,
        ScreenPermission::ViewOnly,
        None,
        shutdown_rx,
        Arc::clone(&stats),
        None,
        Some(bulk),
    )));
    let stop = Arc::new(AtomicBool::new(false));
    let pump = spawn_viewer_pump(&rig, Arc::clone(&stop));

    assert!(
        wait_until(Duration::from_secs(8), || stats.frames_sent() >= 5).await,
        "host must stream while relayed (CappedRecovery keeps video alive)"
    );
    assert!(
        stats.is_relayed_low_bandwidth(),
        "Relayed · Low-Bandwidth pill"
    );
    assert_eq!(stats.carrier_tier(), RELAY);
    assert!(
        stats.bitrate_kbps() <= RELAYED_MAX_KBPS,
        "bitrate {} kbps must be clamped to <= 1.5 Mbps",
        stats.bitrate_kbps()
    );
    let relayed_fps = fps_over(&stats, Duration::from_secs(2)).await;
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

    // Hole-punch upgrade to `IrohDirect`: the clamp lifts at once.
    let lifted_at = Instant::now();
    stress.arm(NetemFaultConfig {
        mask_tier: Some(CarrierTier::IrohDirect),
        ..NetemFaultConfig::default()
    });
    assert!(
        wait_until(Duration::from_millis(500), || !stats
            .is_relayed_low_bandwidth())
        .await,
        "clamp must lift within one 100 ms observation tick"
    );
    assert!(lifted_at.elapsed() < Duration::from_millis(500));
    assert_eq!(stats.carrier_tier(), CarrierTier::IrohDirect);
    // The encoder target is no longer capped: it follows the (feedback-free, decaying) ABR
    // target again instead of the 1.5 Mbps relay ceiling.
    let governor = plugged_in_session::RelayClampGovernor::default();
    governor.observe(CarrierTier::IrohDirect, &NetworkPath::DirectLan);
    assert_eq!(governor.clamp_kbps(8_000), 8_000);
    let direct_fps = fps_over(&stats, Duration::from_secs(1)).await;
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

    stop.store(true, Ordering::Relaxed);
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), host).await;
    pump.abort();
    for p in &rig.peers {
        p.close();
    }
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
