//! Integration tests for Phase 2A uplink microphone protocol:
//! - Deadman & ABR isolation (`UMIC`, `UMQ1`, `UMX1`, `UMW1`, `UME1`, `MIC1`, `MIC2`).
//! - Pair replacement / leg loss immediately revokes the old mic sink.
//! - Dropped initial `UMIC` capability retries recover cleanly.
//! - End-to-end `UMIC` negotiation + `MIC1` uplink streaming over loopback Quinn.

use plugged_in_media::audio::{Codec, MicTrack};
use plugged_in_media::{NullDecoderFactory, VideoFrame};
use plugged_in_platform::{
    BufferProfile, InputInjector, PhysicalWakePolicy, PlatformError, TrafficClass,
};
use plugged_in_protocol::{
    INPUT_EVENT_WIRE_LEN, InputEvent, InputKind, PinScheme, ReceiverKeyState, ScreenDialDirection,
    ScreenPermission,
};
use plugged_in_session::audio::uplink::{
    TAG_UME1, TAG_UMM1, TAG_UMP1, TAG_UMQ1, TAG_UMW1, TAG_UMX1,
};
use plugged_in_session::audio::{MicReceiver, MicSink, MicSource, MicState, desktop_mic_track};
use plugged_in_session::{
    BindLegRole, FramePresentation, HostSourceMode, LegSession, LegTransport, MAGIC_UMIC,
    MAGIC_UMPC, PinnedControlDatagramOutcome, PinnedHostConfig, PinnedHostInputProcessor,
    PinnedHostStats, PinnedViewerConfig, PinnedViewerTransport, PrestartedMonitorCapture,
    RecoveryError, ReplacementFuture, ReplacementPairProvider, ReplacementPairRequest,
    ScreenShareHost, SessionRecoveryConfig, SingleUseBindSlot, VtDataRateLimitsMode,
    accept_pinned_leg, dial_pinned_leg_with_scope_ids, generate_session_binding_token,
    run_pinned_host_with_media, spawn_pinned_viewer_with_media,
};
use plugged_in_transport::{
    NetProfile, PathKind, QuicPeer, SessionRole, SimSession, TransportSession,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;

struct RecordingInjector {
    events: Arc<Mutex<Vec<InputEvent>>>,
}

impl InputInjector for RecordingInjector {
    fn inject(&mut self, event: &InputEvent) -> Result<(), PlatformError> {
        self.events.lock().unwrap().push(*event);
        Ok(())
    }
    fn warp_normalized(&mut self, _norm_x: f64, _norm_y: f64) -> Result<(), PlatformError> {
        Ok(())
    }
    fn release_all(&mut self, key_state: &mut ReceiverKeyState) -> Result<(), PlatformError> {
        key_state.release_all(|_| {});
        Ok(())
    }
}

struct RecordingMicReceiver {
    packets: Arc<AtomicUsize>,
    stopped: Arc<AtomicBool>,
}

impl MicReceiver for RecordingMicReceiver {
    fn packet(&self, _bytes: &[u8]) {
        self.packets.fetch_add(1, Ordering::Release);
    }
    fn mute(&self, _muted: bool) {}
    fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
    }
}

struct NoopHost;
impl ScreenShareHost for NoopHost {
    fn on_video_frame(&self, _frame: &VideoFrame, _is_keyframe: bool) -> FramePresentation {
        FramePresentation::default()
    }
}

#[derive(Clone)]
struct NoopReplacementProvider;
impl ReplacementPairProvider for NoopReplacementProvider {
    fn establish_replacement(&self, _req: ReplacementPairRequest) -> ReplacementFuture<'_> {
        Box::pin(async { Err(RecoveryError::Terminal("unused".into())) })
    }
}

fn encode_piin(ev: &InputEvent) -> Vec<u8> {
    let mut wire = [0u8; 4 + INPUT_EVENT_WIRE_LEN];
    wire[0..4].copy_from_slice(b"PIIN");
    let mut body = [0u8; INPUT_EVENT_WIRE_LEN];
    ev.encode(&mut body);
    wire[4..].copy_from_slice(&body);
    wire.to_vec()
}

fn make_tag13(tag: [u8; 4], track: MicTrack) -> [u8; 13] {
    let mut out = [0u8; 13];
    out[..4].copy_from_slice(&tag);
    out[4] = 1;
    out[5..].copy_from_slice(&track.generation.get().to_le_bytes());
    out
}

fn make_seq21(tag: [u8; 4], track: MicTrack, seq: u64) -> [u8; 21] {
    let mut out = [0u8; 21];
    out[..4].copy_from_slice(&tag);
    out[4] = 1;
    out[5..13].copy_from_slice(&track.generation.get().to_le_bytes());
    out[13..21].copy_from_slice(&seq.to_le_bytes());
    out
}

#[test]
fn deadman_isolation_mic_datagrams_never_refresh_input_deadman_or_abr() {
    let (ctrl, _rx) = SimSession::pair(NetProfile::LAN_CLEAN, 501);
    let stats = Arc::new(PinnedHostStats::default());
    let events = Arc::new(Mutex::new(Vec::new()));
    let mut proc = PinnedHostInputProcessor::new(
        true,
        Some(Box::new(RecordingInjector {
            events: Arc::clone(&events),
        })),
        Arc::clone(&stats),
    );
    let track = desktop_mic_track(&[0x5Au8; 32]);

    // Hold Key A (HID 4) at t = 1_000_000 us.
    let key_down = InputEvent::new(1, 1_000_000, InputKind::KeyDown, 4, 1, 0);
    assert_eq!(
        proc.handle_control_datagram(&ctrl, &encode_piin(&key_down), 1_000_000),
        PinnedControlDatagramOutcome::InputEvent {
            accepted: true,
            injected: true
        }
    );
    let rx_before = stats.control_packets_rx.load(Ordering::Acquire);
    assert!(proc.key_state().unwrap().has_held_inputs());

    // Flood every uplink mic control/media frame past the 750 ms deadman window.
    let mic1 = track.packet(0, &[1, 2, 3]).unwrap();
    let mic2 = track
        .packet_with_redundancy(1, &[4, 5, 6], &[(0, &[1, 2, 3])])
        .unwrap();
    let umq1 = make_seq21(TAG_UMQ1, track, 0);
    let ump1 = make_seq21(TAG_UMP1, track, 1);
    let umx1 = make_tag13(TAG_UMX1, track);
    let umw1 = make_tag13(TAG_UMW1, track);
    let ume1 = make_tag13(TAG_UME1, track);
    let umm1 = make_seq21(TAG_UMM1, track, 1);

    for t in [1_200_000u64, 1_400_000, 1_600_000, 1_800_000] {
        for frame in [
            &MAGIC_UMIC[..],
            &MAGIC_UMPC[..],
            &umq1[..],
            &ump1[..],
            &umx1[..],
            &umw1[..],
            &ume1[..],
            &umm1[..],
            &mic1[..],
            &mic2[..],
        ] {
            assert_eq!(
                proc.handle_control_datagram(&ctrl, frame, t),
                PinnedControlDatagramOutcome::Ignored
            );
        }
        let _ = proc.tick(t);
    }

    // Zero control_packets_rx bump from mic traffic, and the deadman STILL fired.
    assert_eq!(stats.control_packets_rx.load(Ordering::Acquire), rx_before);
    assert!(!proc.key_state().unwrap().has_held_inputs());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn umic_negotiates_and_streams_uplink_over_loopback_quinn() {
    let lo = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let viewer_ctrl =
        QuicPeer::bind_client_only(lo, TrafficClass::InteractiveVoice, BufferProfile::Input)
            .unwrap();
    let viewer_media =
        QuicPeer::bind_client_only(lo, TrafficClass::InteractiveVideo, BufferProfile::Media)
            .unwrap();
    let host_ctrl = QuicPeer::bind_mutual_pinned(
        lo,
        PathKind::DirectLan,
        TrafficClass::InteractiveVoice,
        BufferProfile::Input,
        viewer_ctrl.node_id(),
    )
    .unwrap();
    let host_media = QuicPeer::bind_mutual_pinned(
        lo,
        PathKind::DirectLan,
        TrafficClass::InteractiveVideo,
        BufferProfile::Media,
        viewer_media.node_id(),
    )
    .unwrap();

    let sid = "scr-umic-e2e";
    let token = generate_session_binding_token().unwrap();
    let slot = Arc::new(SingleUseBindSlot::new(sid, &token).unwrap());
    let ctrl_addr = host_ctrl.local_addr().unwrap();
    let media_addr = host_media.local_addr().unwrap();
    let host_ctrl_id = host_ctrl.node_id();
    let host_media_id = host_media.node_id();

    let accept_task = tokio::spawn(async move {
        let (c, m) = tokio::try_join!(
            accept_pinned_leg(
                &host_ctrl,
                BindLegRole::Control,
                Arc::clone(&slot),
                Duration::from_secs(5),
            ),
            accept_pinned_leg(
                &host_media,
                BindLegRole::Media,
                Arc::clone(&slot),
                Duration::from_secs(5),
            ),
        )
        .unwrap();
        (c, m)
    });

    let track = MicTrack {
        generation: NonZeroU64::new(0x1234_5678).unwrap(),
        codec: Codec::Opus,
    };
    let (mic_source, mic_grant) = MicSource::grant(track);
    let mic_packets = Arc::new(AtomicUsize::new(0));
    let mic_stopped = Arc::new(AtomicBool::new(false));
    let mic_sink = MicSink::new(
        track,
        Arc::new(RecordingMicReceiver {
            packets: Arc::clone(&mic_packets),
            stopped: Arc::clone(&mic_stopped),
        }),
    );
    let mic_ctrl = mic_sink.control_handle();

    let viewer = spawn_pinned_viewer_with_media(
        PinnedViewerConfig {
            recovery: None,
            session_id: sid.into(),
            session_binding_token: token,
            pin_scheme: PinScheme::SpkiDerSha256V2,
            direction: ScreenDialDirection::ViewerDialsHost,
            transport: PinnedViewerTransport::Dial {
                control_peer: viewer_ctrl,
                media_peer: viewer_media,
            },
            expected_host_control: host_ctrl_id,
            expected_host_media: host_media_id,
            control_candidates: vec![(ctrl_addr, PathKind::DirectLan)],
            media_candidates: vec![(media_addr, PathKind::DirectLan)],
            permissions: ScreenPermission::Interactive,
            decoder_factory: Some(Arc::new(NullDecoderFactory)),
            telemetry: None,
            power: None,
            network: None,
            portal_tap: None,
            bulk_expected_bytes: 0,
            bulk_stats: None,
            relay_clamp: None,
            iroh: None,
            expires_at_unix_s: u64::MAX,
            pixel_format: None,
            portal_receiver: None,
            static_tile_receiver: None,
            gdr_loss_recovery: false,
        },
        Arc::new(NoopHost),
        None,
        Some(mic_grant),
    );

    let (host_c, host_m) = accept_task.await.unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let host_stats = Arc::new(PinnedHostStats::default());
    // Headless GPU-free host video worker (same pattern as `phase3_bounded_teardown.rs`):
    // avoids touching `/dev/dri/renderD128` on CI runners without a render node.
    let (unblock_tx, unblock_rx) = std::sync::mpsc::channel::<()>();
    let prestarted =
        PrestartedMonitorCapture::from_test_worker(HostSourceMode::Synthetic, move || {
            let _ = unblock_rx.recv_timeout(Duration::from_secs(10));
        })
        .expect("spawn headless synthetic prestarted worker");
    let host_task = tokio::spawn(run_pinned_host_with_media(
        PinnedHostConfig {
            recovery: None,
            control_session: LegSession::new(LegTransport::Quinn(host_c)),
            media_session: LegSession::new(LegTransport::Quinn(host_m)),
            source: HostSourceMode::Synthetic,
            permissions: ScreenPermission::Interactive,
            seat_lease: None,
            use_noop_injector: true,
            custom_injector: None,
            telemetry: None,
            shutdown: shutdown_rx,
            stats: Arc::clone(&host_stats),
            power: None,
            physical_wake_policy: PhysicalWakePolicy::default(),
            network: None,
            control_peer: None,
            media_peer: None,
            cursor_owner: None,
            cursor_sampler: None,
            bulk_pressure_feed: None,
            bulk_workload: None,
            target_bitrate_kbps: None,
            high_entropy_synthetic: false,
            vt_data_rate_limits_mode: VtDataRateLimitsMode::Default,
            receiver_video_capability: None,
            requested_width: None,
            requested_height: None,
            pixel_format: None,
            relay_clamp: None,
            diagnostics_stress: false,
            iroh_rig: None,
            portal: None,
            static_tile_rx: None,
            gdr_loss_recovery: false,
        },
        Some(prestarted),
        None,
        Some(mic_sink),
    ));

    // Wait for host UMQ1 to reach viewer and activate MicSource lease.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !mic_source.requested() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for viewer MicSource lease renewal via UMIC/UMQ1"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Submit MIC1 packets and confirm host MicReceiver receives them.
    for idx in 0..5u64 {
        let pkt = track.packet(idx, &[0xAB, idx as u8]).unwrap();
        assert!(mic_source.submit(pkt, std::time::Instant::now()));
    }
    let rx_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while mic_packets.load(Ordering::Acquire) == 0 {
        assert!(
            tokio::time::Instant::now() < rx_deadline,
            "timed out waiting for host MicReceiver packets"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(mic_ctrl.state(), MicState::Receiving);

    // Shutdown immediately revokes MicSink (as Unavailable) and MicSource.
    let _ = shutdown_tx.send(true);
    let _ = host_task.await;
    let _ = unblock_tx.send(());
    viewer.shutdown();
    assert!(mic_stopped.load(Ordering::Acquire));
    assert_eq!(mic_ctrl.state(), MicState::Unavailable);
    assert!(mic_source.revoked());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pair_replacement_immediately_revokes_mic_sink() {
    let lo = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let viewer_ctrl =
        QuicPeer::bind_client_only(lo, TrafficClass::InteractiveVoice, BufferProfile::Input)
            .unwrap();
    let viewer_media =
        QuicPeer::bind_client_only(lo, TrafficClass::InteractiveVideo, BufferProfile::Media)
            .unwrap();
    let host_ctrl = QuicPeer::bind_mutual_pinned(
        lo,
        PathKind::DirectLan,
        TrafficClass::InteractiveVoice,
        BufferProfile::Input,
        viewer_ctrl.node_id(),
    )
    .unwrap();
    let host_media = QuicPeer::bind_mutual_pinned(
        lo,
        PathKind::DirectLan,
        TrafficClass::InteractiveVideo,
        BufferProfile::Media,
        viewer_media.node_id(),
    )
    .unwrap();
    let sid = "scr-umic-replace";
    let token = generate_session_binding_token().unwrap();
    let slot = Arc::new(SingleUseBindSlot::new(sid, &token).unwrap());
    let ctrl_addr = host_ctrl.local_addr().unwrap();
    let media_addr = host_media.local_addr().unwrap();
    let host_ctrl_id = host_ctrl.node_id();
    let host_media_id = host_media.node_id();

    let accept_task = tokio::spawn(async move {
        let (c, m) = tokio::try_join!(
            accept_pinned_leg(
                &host_ctrl,
                BindLegRole::Control,
                Arc::clone(&slot),
                Duration::from_secs(5),
            ),
            accept_pinned_leg(
                &host_media,
                BindLegRole::Media,
                Arc::clone(&slot),
                Duration::from_secs(5),
            ),
        )
        .unwrap();
        (c, m)
    });
    let ctrl_cands = [(ctrl_addr, PathKind::DirectLan)];
    let media_cands = [(media_addr, PathKind::DirectLan)];
    let (vc, _vm) = tokio::try_join!(
        dial_pinned_leg_with_scope_ids(
            &viewer_ctrl,
            &ctrl_cands,
            SessionRole::Input,
            host_ctrl_id,
            sid,
            BindLegRole::Control,
            &token,
            Duration::from_secs(5),
            &[],
        ),
        dial_pinned_leg_with_scope_ids(
            &viewer_media,
            &media_cands,
            SessionRole::Media,
            host_media_id,
            sid,
            BindLegRole::Media,
            &token,
            Duration::from_secs(5),
            &[],
        ),
    )
    .unwrap();
    let (host_c, host_m) = accept_task.await.unwrap();

    let track = desktop_mic_track(&[0x77u8; 32]);
    let mic_stopped = Arc::new(AtomicBool::new(false));
    let mic_sink = MicSink::new(
        track,
        Arc::new(RecordingMicReceiver {
            packets: Arc::new(AtomicUsize::new(0)),
            stopped: Arc::clone(&mic_stopped),
        }),
    );
    let mic_ctrl = mic_sink.control_handle();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let stats = Arc::new(PinnedHostStats::default());
    let mut recovery =
        SessionRecoveryConfig::new(sid.to_string(), 1, Arc::new(NoopReplacementProvider));
    recovery.enabled = true;
    // Headless GPU-free host video worker (same pattern as `phase3_bounded_teardown.rs`).
    let (unblock_tx, unblock_rx) = std::sync::mpsc::channel::<()>();
    let prestarted =
        PrestartedMonitorCapture::from_test_worker(HostSourceMode::Synthetic, move || {
            let _ = unblock_rx.recv_timeout(Duration::from_secs(10));
        })
        .expect("spawn headless synthetic prestarted worker");
    let host_task = tokio::spawn(run_pinned_host_with_media(
        PinnedHostConfig {
            recovery: Some(recovery),
            control_session: LegSession::new(LegTransport::Quinn(host_c)),
            media_session: LegSession::new(LegTransport::Quinn(host_m)),
            source: HostSourceMode::Synthetic,
            permissions: ScreenPermission::Interactive,
            seat_lease: None,
            use_noop_injector: true,
            custom_injector: None,
            telemetry: None,
            shutdown: shutdown_rx,
            stats: Arc::clone(&stats),
            power: None,
            physical_wake_policy: PhysicalWakePolicy::default(),
            network: None,
            control_peer: None,
            media_peer: None,
            cursor_owner: None,
            cursor_sampler: None,
            bulk_pressure_feed: None,
            bulk_workload: None,
            target_bitrate_kbps: None,
            high_entropy_synthetic: false,
            vt_data_rate_limits_mode: VtDataRateLimitsMode::Default,
            receiver_video_capability: None,
            requested_width: None,
            requested_height: None,
            pixel_format: None,
            relay_clamp: None,
            diagnostics_stress: false,
            iroh_rig: None,
            portal: None,
            static_tile_rx: None,
            gdr_loss_recovery: false,
        },
        Some(prestarted),
        None,
        Some(mic_sink),
    ));

    // Close the pair to trigger replacement teardown — old MicSink must immediately revoke.
    vc.0.close();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !mic_stopped.load(Ordering::Acquire) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "old MicSink was not revoked on pair close/replacement"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(mic_ctrl.state(), MicState::Unavailable);
    let _ = shutdown_tx.send(true);
    let _ = host_task.await;
    let _ = unblock_tx.send(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropped_initial_umic_capability_recovers_via_retry() {
    use bytes::Bytes;

    // Two bidirectional legs representing host<->viewer VO and VI.
    let (host_vo, viewer_vo) = SimSession::pair(NetProfile::LAN_CLEAN, 601);
    let (host_vi, _viewer_vi) = SimSession::pair(NetProfile::LAN_CLEAN, 602);
    let track = desktop_mic_track(&[0x33u8; 32]);
    let mic_packets = Arc::new(AtomicUsize::new(0));
    let mut host_mic = MicSink::new(
        track,
        Arc::new(RecordingMicReceiver {
            packets: Arc::clone(&mic_packets),
            stopped: Arc::new(AtomicBool::new(false)),
        }),
    );

    // Viewer sends initial MAGIC_UMIC; drop it on the wire before the host sees it.
    viewer_vo
        .send_raw_datagram(Bytes::from_static(&MAGIC_UMIC))
        .unwrap();
    let dropped = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dropped.as_ref(), &MAGIC_UMIC);
    // Deliberately discard `dropped` without calling handle_umic_on_vo or set_peer_umic.

    // Host must NOT advertise unsolicited MAGIC_UMIC or send UMQ1 before receiving UMIC.
    let now = std::time::Instant::now();
    host_mic.tick_paired(&host_vo, &host_vi, now);
    assert!(
        tokio::time::timeout(Duration::from_millis(20), viewer_vo.recv_raw_datagram())
            .await
            .is_err(),
        "host must not send unsolicited MAGIC_UMIC or UMQ1 before receiving viewer UMIC"
    );

    // Viewer retry timer (50 ms later) re-sends MAGIC_UMIC over the wire.
    viewer_vo
        .send_raw_datagram(Bytes::from_static(&MAGIC_UMIC))
        .unwrap();
    let retry_umic = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retry_umic.as_ref(), &MAGIC_UMIC);

    // Host handles MAGIC_UMIC from the wire and echoes MAGIC_UMIC back (no direct test bypass).
    assert!(host_mic.handle_umic_on_vo(&host_vo, &host_vi));
    let echo = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echo.as_ref(), &MAGIC_UMIC);

    // Host now emits UMQ1 over the wire and receives MIC1 cleanly.
    host_mic.tick_paired(&host_vo, &host_vi, now + Duration::from_millis(50));
    let umq1 = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(umq1.as_ref(), make_seq21(TAG_UMQ1, track, 0));

    let pkt = track.packet(0, &[0x99]).unwrap();
    viewer_vo.send_raw_datagram(Bytes::from(pkt)).unwrap();
    let rx_mic = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
        .await
        .unwrap()
        .unwrap();
    assert!(host_mic.receive_on_lane(&rx_mic, std::time::Instant::now(), true));
    assert_eq!(mic_packets.load(Ordering::Acquire), 1);
}
