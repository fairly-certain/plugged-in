//! Integration tests for Phase 3A uplink camera protocol:
//! - Deadman & ABR isolation (`UCAM`, `UCQ1`, `UCP1`, `UCF1`, `UCM1`, `UCX1`, `UCW1`, `UCE1`).
//! - Headless GPU-free loopback QUIC E2E using `PinnedHostConfig::run_synthetic_frames_with_camera`:
//!   `UCAM` negotiation, `UCQ1` grant, `CVCF`+`CVSL` delivery over `VI`, `UCF1` flip,
//!   `UCM1` privacy mute/unmute, and explicit `UCX1` revoke while QUIC is open.

use plugged_in_media::camera::{
    CameraCodec, CameraConfigFrame, CameraFacing, CameraRotation, is_camera_config_datagram,
    is_camera_slice_datagram, slice_camera_frame,
};
use plugged_in_media::{NullDecoderFactory, VideoFrame};
use plugged_in_platform::{
    BufferProfile, InputInjector, PhysicalWakePolicy, PlatformError, TrafficClass,
};
use plugged_in_protocol::{
    InputEvent, PinScheme, ReceiverKeyState, ScreenDialDirection, ScreenPermission,
};
use plugged_in_session::camera::{
    CAMERA_GRANT_LEN, CameraReceiver, CameraSink, CameraSource, CameraState, CameraTrack, TAG_UCE1,
    TAG_UCF1, TAG_UCM1, TAG_UCP1, TAG_UCQ1, TAG_UCW1, TAG_UCX1, desktop_camera_track,
};
use plugged_in_session::{
    BindLegRole, FramePresentation, HostSourceMode, LegSession, LegTransport, MAGIC_UCAM,
    PinnedControlDatagramOutcome, PinnedHostConfig, PinnedHostInputProcessor, PinnedHostStats,
    PinnedViewerConfig, PinnedViewerTransport, ScreenShareHost, SingleUseBindSlot,
    VtDataRateLimitsMode, accept_pinned_leg, generate_session_binding_token,
    spawn_pinned_viewer_with_camera,
};
use plugged_in_transport::{NetProfile, PathKind, QuicPeer, SimSession};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;

struct NoopInjector;
impl InputInjector for NoopInjector {
    fn inject(&mut self, _event: &InputEvent) -> Result<(), PlatformError> {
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

struct RecordingCameraReceiver {
    configs: Arc<AtomicUsize>,
    slices: Arc<AtomicUsize>,
    muted: Arc<AtomicBool>,
    stopped: Arc<AtomicBool>,
    last_media_epoch: Arc<Mutex<Option<u64>>>,
}

impl CameraReceiver for RecordingCameraReceiver {
    fn media(&self, bytes: &[u8]) {
        if let Some(ep) = plugged_in_media::camera::read_camera_media_epoch(bytes) {
            *self.last_media_epoch.lock().unwrap() = Some(ep);
        }
        if is_camera_config_datagram(bytes) {
            self.configs.fetch_add(1, Ordering::Release);
        } else if is_camera_slice_datagram(bytes) {
            self.slices.fetch_add(1, Ordering::Release);
        }
    }
    fn mute(&self, muted: bool) {
        self.muted.store(muted, Ordering::Release);
    }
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

fn make_tag13(tag: [u8; 4], track: CameraTrack) -> [u8; 13] {
    let mut out = [0u8; 13];
    out[..4].copy_from_slice(&tag);
    out[4] = track.codec as u8;
    out[5..13].copy_from_slice(&track.generation.get().to_le_bytes());
    out
}

fn make_seq21(tag: [u8; 4], first_byte: u8, track: CameraTrack, seq: u64) -> [u8; 21] {
    let mut out = [0u8; 21];
    out[..4].copy_from_slice(&tag);
    out[4] = first_byte;
    out[5..13].copy_from_slice(&track.generation.get().to_le_bytes());
    out[13..21].copy_from_slice(&seq.to_le_bytes());
    out
}

fn make_grant30(
    track: CameraTrack,
    seq: u64,
    facing: CameraFacing,
    acked_mute_gen: u64,
) -> [u8; CAMERA_GRANT_LEN] {
    let mut out = [0u8; CAMERA_GRANT_LEN];
    out[..4].copy_from_slice(&TAG_UCQ1);
    out[4] = track.codec as u8;
    out[5..13].copy_from_slice(&track.generation.get().to_le_bytes());
    out[13..21].copy_from_slice(&seq.to_le_bytes());
    out[21] = facing as u8;
    out[22..30].copy_from_slice(&acked_mute_gen.to_le_bytes());
    out
}

#[test]
fn deadman_isolation_camera_datagrams_never_refresh_input_deadman_or_abr() {
    let (ctrl, _rx) = SimSession::pair(NetProfile::LAN_CLEAN, 701);
    let stats = Arc::new(PinnedHostStats::default());
    let mut proc = PinnedHostInputProcessor::new(true, Some(Box::new(NoopInjector)), stats.clone());
    let track = CameraTrack {
        codec: CameraCodec::H264,
        generation: NonZeroU64::new(9).unwrap(),
    };
    let datagrams: Vec<Vec<u8>> = vec![
        MAGIC_UCAM.to_vec(),
        make_grant30(track, 1, CameraFacing::Front, 0).to_vec(),
        make_seq21(TAG_UCQ1, 1, track, 1).to_vec(),
        make_seq21(TAG_UCP1, 1, track, 2).to_vec(),
        make_seq21(TAG_UCF1, CameraFacing::Rear as u8, track, 3).to_vec(),
        make_seq21(TAG_UCM1, 1, track, 4).to_vec(),
        make_tag13(TAG_UCX1, track).to_vec(),
        make_tag13(TAG_UCW1, track).to_vec(),
        make_tag13(TAG_UCE1, track).to_vec(),
    ];
    for d in &datagrams {
        assert_eq!(
            proc.handle_control_datagram(&ctrl, d, 10_000),
            PinnedControlDatagramOutcome::Ignored
        );
    }
    assert_eq!(stats.control_packets_rx.load(Ordering::Acquire), 0);
    assert_eq!(stats.injected_events.load(Ordering::Acquire), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loopback_quic_e2e_ucam_grant_media_flip_mute_and_revoke() {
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

    let sid = "scr-ucam-e2e";
    let token = generate_session_binding_token().unwrap();
    let slot = Arc::new(SingleUseBindSlot::new(sid, &token).unwrap());
    let ctrl_addr = host_ctrl.local_addr().unwrap();
    let media_addr = host_media.local_addr().unwrap();
    let host_ctrl_id = host_ctrl.node_id();
    let host_media_id = host_media.node_id();

    let track = desktop_camera_track(&[0x5A; 32]);
    let (cam_source, cam_grant) = CameraSource::pending(track);
    assert!(cam_source.authorise());

    let configs = Arc::new(AtomicUsize::new(0));
    let slices = Arc::new(AtomicUsize::new(0));
    let muted = Arc::new(AtomicBool::new(false));
    let stopped = Arc::new(AtomicBool::new(false));
    let last_media_epoch = Arc::new(Mutex::new(None));
    let cam_sink = CameraSink::new(
        track,
        Arc::new(RecordingCameraReceiver {
            configs: Arc::clone(&configs),
            slices: Arc::clone(&slices),
            muted: Arc::clone(&muted),
            stopped: Arc::clone(&stopped),
            last_media_epoch: Arc::clone(&last_media_epoch),
        }),
    );
    let cam_ctrl = cam_sink.control_handle();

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

    let _viewer_handle = spawn_pinned_viewer_with_camera(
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
        None,
        Some(cam_grant),
    );

    let (host_c, host_m) = accept_task.await.unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let host_stats = Arc::new(PinnedHostStats::default());
    // Genuinely synthetic frame channel: never spawns VA-API or blocks teardown.
    let (_frames_tx, frames_rx) = std::sync::mpsc::channel();
    let host_cfg = PinnedHostConfig {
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
    };
    let host_task =
        tokio::spawn(host_cfg.run_synthetic_frames_with_camera(frames_rx, Some(cam_sink)));

    // 1. Wait for UCAM negotiation + UCQ1 grant.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !cam_source.requested() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for viewer CameraSource lease via UCAM/UCQ1"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // 2. Submit CVCF + CVSL frames over VI and confirm host receives both.
    let initial_epoch = cam_source.active_wire_epoch().expect("active epoch");
    let cfg = CameraConfigFrame {
        epoch_gen: initial_epoch,
        codec: CameraCodec::H264,
        facing: CameraFacing::Front,
        rotation: CameraRotation::Deg0,
        width: 640,
        height: 480,
        fps: 30,
        sps_pps: vec![0, 0, 0, 1, 0x67, 0x42, 0, 0, 0, 1, 0x68],
    };
    assert!(cam_source.submit_config(&cfg, Instant::now()));
    for fid in 1..=3u32 {
        let slice = slice_camera_frame(
            initial_epoch,
            fid,
            1000 + u64::from(fid),
            fid == 1,
            CameraFacing::Front,
            CameraRotation::Deg0,
            &[0xAA, fid as u8, 0x55],
            1200,
        )
        .unwrap()
        .remove(0);
        assert!(cam_source.submit_slice(slice, Instant::now()));
    }
    let rx_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while configs.load(Ordering::Acquire) == 0 || slices.load(Ordering::Acquire) == 0 {
        assert!(
            tokio::time::Instant::now() < rx_deadline,
            "timed out waiting for CVCF/CVSL on host"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(cam_ctrl.state(), CameraState::Receiving);
    assert_eq!(*last_media_epoch.lock().unwrap(), Some(initial_epoch));

    // 3. UCF1 flip: preserves viewer consent, switches facing to Rear, rotates epoch.
    cam_ctrl.flip_camera();
    let flip_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while cam_source.facing() != CameraFacing::Rear {
        assert!(
            tokio::time::Instant::now() < flip_deadline,
            "timed out waiting for UCF1 flip on viewer"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(!cam_source.awaiting_consent());
    assert!(cam_source.requested());
    let flipped_epoch = cam_source.active_wire_epoch().expect("flipped epoch");
    assert_ne!(flipped_epoch, initial_epoch);
    let rear_slice = slice_camera_frame(
        flipped_epoch,
        1,
        2000,
        true,
        CameraFacing::Rear,
        CameraRotation::Deg0,
        &[0xBB, 0x01],
        1200,
    )
    .unwrap()
    .remove(0);
    assert!(cam_source.submit_slice(rear_slice, Instant::now()));
    let rear_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while *last_media_epoch.lock().unwrap() != Some(flipped_epoch) {
        assert!(
            tokio::time::Instant::now() < rear_deadline,
            "timed out waiting for flipped-epoch frame on host"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // 4. UCM1 local privacy mute transitions host to AwaitingViewer and mutes receiver.
    let _ = cam_source.set_locally_muted(true);
    let mute_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while cam_ctrl.state() != CameraState::AwaitingViewer {
        assert!(
            tokio::time::Instant::now() < mute_deadline,
            "timed out waiting for UCM1 privacy mute on host"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(muted.load(Ordering::Acquire));

    // 4b. Unmute resumes cleanly once host acknowledges UCM1 via fresh UCQ1.
    let _ = cam_source.set_locally_muted(false);
    let unmute_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let resume_epoch = loop {
        if let Some(ep) = cam_source.active_wire_epoch() {
            break ep;
        }
        assert!(
            tokio::time::Instant::now() < unmute_deadline,
            "timed out waiting for host ack after local unmute"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    };
    let resumed_slice = slice_camera_frame(
        resume_epoch,
        1,
        3000,
        true,
        CameraFacing::Rear,
        CameraRotation::Deg0,
        &[0xCC, 0x01],
        1200,
    )
    .unwrap()
    .remove(0);
    assert!(cam_source.submit_slice(resumed_slice, Instant::now()));
    let resume_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while cam_ctrl.state() != CameraState::Receiving {
        assert!(
            tokio::time::Instant::now() < resume_deadline,
            "timed out waiting for resumed frame on host"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(!muted.load(Ordering::Acquire));

    // 5. Explicit UCX1 revokes the viewer WHILE the QUIC connection is still open.
    // Must complete well below the 1000 ms lease so lease expiry cannot satisfy this check.
    cam_ctrl.cancel_camera_request();
    let revoke_deadline = tokio::time::Instant::now() + Duration::from_millis(450);
    while !cam_source.revoked() || cam_ctrl.state() != CameraState::Stopped {
        assert!(
            tokio::time::Instant::now() < revoke_deadline,
            "timed out waiting for explicit UCX1 viewer revocation (<450 ms, well below 1000 ms lease)"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        tokio::time::Instant::now() < revoke_deadline,
        "explicit UCX1 viewer revocation exceeded 450 ms budget (must beat 1000 ms lease)"
    );
    assert!(stopped.load(Ordering::Acquire));

    // 6. Shut down host cleanly and assert its result (zero wedged workers, zero VA-API).
    let _ = shutdown_tx.send(true);
    let host_res = host_task.await.expect("host task panicked");
    host_res.expect("host task exited with error");
    _viewer_handle.shutdown();
}
