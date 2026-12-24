//! F-21. The A06 clock tests advance simulated time. B06 drops UDP traffic
//! outside both endpoints so the production QUIC idle timers really fire.
#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use plugged_in_media::{
    ColorMatrix, DecodedOutput, DecoderFactory, EncodedFrame, FrameBacking, MediaError, Nv12Buffer,
    PixelFormat, VideoCodec, VideoDecoder, now_monotonic_us,
};
use plugged_in_platform::{
    BufferProfile, InputInjector, MockPowerBackend, PlatformError, PowerCoordinator, TrafficClass,
};
use plugged_in_protocol::{
    CandidateAddr, CandidateKind, InputEvent, InputKind, PinScheme, ReceiverKeyState,
    ScreenDialDirection, ScreenPermission, ViewerSessionGrant, hid::KEY_A,
};
use plugged_in_session::{
    BindLegRole, FramePresentation, GrantCheckOutcome, HostSourceMode, LegFailureKind,
    PinnedHostConfig, PinnedHostStats, PinnedViewerConfig, PinnedViewerHandle,
    PinnedViewerTransport, RECOVERY_MAX_ATTEMPTS, RECOVERY_OVERALL_BUDGET, RecoveryError,
    RecoveryPhase, RecoveryStatus, ReplacementFuture, ReplacementLegPair, ReplacementPairProvider,
    ReplacementPairRequest, SameGrantReplacementCoordinator, ScreenShareHost, SessionLinkStatus,
    SessionRecoveryConfig, SessionRecoverySupervisor, SessionStats, SingleUseBindSlot, VideoFrame,
    VtDataRateLimitsMode, accept_pinned_leg, generate_session_binding_token, spawn_pinned_viewer,
};
use plugged_in_transport::{
    APP_CLOSE_NORMAL, APP_CLOSE_REVOKED, APP_CLOSE_SUPERSEDED, APP_CLOSE_SYSTEM_SLEEP,
    APP_CLOSE_USER_STOP, NodeId, PathKind, PeerSession, QuicPeer, SessionCloseDisposition as Close,
};
use sha2::{Digest, Sha256};
use tokio::sync::{Notify, watch};
use tokio::time::{sleep, timeout};

const SID: &str = "phase5-current-grant";
const CUSTODY: u64 = 47;
const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const WAIT: Duration = Duration::from_secs(8);

fn supervisor() -> SessionRecoverySupervisor {
    SessionRecoverySupervisor::new(0, RECOVERY_OVERALL_BUDGET, RECOVERY_MAX_ATTEMPTS)
}

#[test]
fn a06_supervisor_budget_attempts_and_backoff_covers_5_10_15_30s_blackouts() {
    let transient = RecoveryError::Transient("offline".into());
    for elapsed in [0, 5_000_000] {
        let expected = if elapsed == 0 {
            [0, 2_000_000, 6_000_000, 12_000_000, 20_000_000, 30_000_000]
        } else {
            [0, 5_500_000, 11_500_000, 18_000_000, 26_000_000, 36_000_000]
        };
        for outage in [5, 10, 15, 30, 60] {
            let returned = outage * 1_000_000;
            let mut s = supervisor();
            let mut now = 0;
            let mut recovered = false;
            while let Some(delay) = s.retry_after(now) {
                now += delay.as_micros() as u64;
                assert_eq!(now, expected[s.attempt() as usize]);
                let deadline = s.begin_attempt(now).unwrap();
                assert!(s.begin_attempt(now).is_none());
                assert_eq!(
                    deadline,
                    if s.attempt() == 6 {
                        s.remaining(now)
                    } else {
                        Duration::from_secs(5)
                    }
                );
                if now >= returned {
                    assert!(now - returned <= 10_000_000);
                    recovered = true;
                    break;
                }
                now += if elapsed == 0 {
                    0
                } else {
                    deadline.as_micros() as u64
                };
                s.failed(now, &transient);
            }
            assert_eq!(recovered, outage <= 30);
            assert!(now <= 45_000_000);
            if !recovered {
                assert_eq!(s.attempt(), 6);
            }
        }
    }
    let mut s = SessionRecoverySupervisor::new(0, Duration::MAX, u32::MAX);
    for k in 0..6 {
        let now = k * 250_000;
        assert!(s.begin_attempt(now).is_some());
        s.failed(now, &transient);
        s.network_changed();
        assert!(s.begin_attempt(now + 249_999).is_none());
    }
    assert!(s.begin_attempt(1_500_000).is_none());
    let mut limited = SessionRecoverySupervisor::new(0, RECOVERY_OVERALL_BUDGET, 2);
    assert_eq!(limited.begin_attempt(0), Some(Duration::from_secs(5)));
    limited.failed(1, &transient);
    assert_eq!(
        limited.begin_attempt(2_000_000),
        Some(Duration::from_secs(43))
    );
    limited.failed(2_000_001, &transient);
    assert!(limited.retry_after(2_000_001).is_none());
    let mut s = supervisor();
    assert!(s.begin_attempt(45_000_000).is_none());
    let mut s = supervisor();
    assert!(s.begin_attempt(0).is_some());
    s.failed(1, &RecoveryError::Terminal("bind rejected".into()));
    s.network_changed();
    assert!(s.retry_after(2).is_none());
}

#[test]
fn a06_graceful_close_and_legacy_code0_never_trigger_recovery() {
    for code in [
        APP_CLOSE_NORMAL,
        APP_CLOSE_USER_STOP,
        APP_CLOSE_REVOKED,
        APP_CLOSE_SYSTEM_SLEEP,
        99,
    ] {
        let close = Close::from_application_code(u64::from(code));
        assert_eq!(close, Close::PeerGraceful { code });
        assert!(!close.is_recoverable_blackout());
        assert_eq!(
            LegFailureKind::classify(Close::IdleTimeout, close.clone()),
            None
        );
        assert_eq!(LegFailureKind::classify(close, Close::Superseded), None);
    }
    assert!(
        !Close::from_application_code((1 << 32) + u64::from(APP_CLOSE_SUPERSEDED))
            .is_recoverable_blackout()
    );
    assert!(!Close::Open.is_recoverable_blackout());
    assert_eq!(
        LegFailureKind::classify(Close::LocalClose, Close::Reset),
        None
    );
    for close in [
        Close::IdleTimeout,
        Close::Reset,
        Close::TransportLost("io".into()),
        Close::Superseded,
    ] {
        assert!(close.is_recoverable_blackout());
    }
}

fn request(generation: u64) -> ReplacementPairRequest {
    ReplacementPairRequest {
        session_id: SID.into(),
        custody_generation: CUSTODY,
        next_pair_generation: generation,
        attempt: 1,
        max_attempts: 6,
        deadline: WAIT,
        failure_kind: LegFailureKind::Both,
    }
}

async fn establish(
    c: &Arc<SameGrantReplacementCoordinator>,
    generation: u64,
) -> (ReplacementLegPair, ReplacementLegPair) {
    let host = c.host_provider();
    let viewer = c.viewer_provider();
    timeout(WAIT, async {
        tokio::try_join!(
            host.establish_replacement(request(generation)),
            viewer.establish_replacement(request(generation)),
        )
    })
    .await
    .unwrap()
    .unwrap()
}

#[tokio::test]
async fn a06_replacement_pair_rotates_pins_and_single_use_token_and_rejects_replay_and_stale_gen() {
    let live = Arc::new(AtomicBool::new(true));
    let grant = live.clone();
    let c =
        SameGrantReplacementCoordinator::new_sync(SID.into(), CUSTODY, move |id, generation| {
            if id == SID && generation == CUSTODY && grant.load(Ordering::Acquire) {
                Ok(())
            } else {
                Err("revoked".into())
            }
        });
    let provider = c.host_provider();
    assert!(!SessionRecoveryConfig::new(SID.into(), CUSTODY, provider.clone()).enabled);
    let mut wrong = request(2);
    wrong.custody_generation += 1;
    assert!(matches!(
        provider.establish_replacement(wrong).await,
        Err(RecoveryError::Terminal(_))
    ));
    let (a, b) = establish(&c, 2).await;
    let first = c.last_binding_digest().unwrap();
    assert!(matches!(
        provider.establish_replacement(request(2)).await,
        Err(RecoveryError::Terminal(_))
    ));
    a.control
        .close_with_reason(APP_CLOSE_SUPERSEDED, b"superseded");
    a.media.close_with_reason(APP_CLOSE_NORMAL, b"bye");
    timeout(WAIT, async {
        use plugged_in_transport::TransportSession;
        tokio::join!(b.control.closed(), b.media.closed());
    })
    .await
    .unwrap();
    assert_eq!(b.control.close_disposition(), Close::Superseded);
    assert_eq!(b.media.close_disposition(), Close::PeerGraceful { code: 0 });
    let (x, y) = establish(&c, 3).await;
    assert_ne!(first, c.last_binding_digest().unwrap());
    for (old, new) in [(&a, &x), (&b, &y)] {
        assert_ne!(
            old.control_peer.as_ref().unwrap().node_id(),
            new.control_peer.as_ref().unwrap().node_id()
        );
        assert_ne!(
            old.media_peer.as_ref().unwrap().node_id(),
            new.media_peer.as_ref().unwrap().node_id()
        );
    }
    let token = generate_session_binding_token().unwrap();
    assert_eq!(token.len(), 32);
    let slot = SingleUseBindSlot::new(SID, &token).unwrap();
    slot.verify_and_consume_pair(SID, token.as_bytes()).unwrap();
    assert!(slot.verify_and_consume_pair(SID, token.as_bytes()).is_err());
    live.store(false, Ordering::Release);
    assert!(matches!(
        provider.establish_replacement(request(4)).await,
        Err(RecoveryError::Terminal(_))
    ));
}

#[tokio::test]
async fn a06_waiter_timeout_during_commit_keeps_grant_and_generation() {
    let checking = Arc::new(Notify::new());
    let resume = Arc::new(Notify::new());
    let calls = AtomicU32::new(0);
    let coordinator = SameGrantReplacementCoordinator::new(SID.into(), CUSTODY, {
        let checking = checking.clone();
        let resume = resume.clone();
        move |_, _| {
            let check = calls.fetch_add(1, Ordering::AcqRel);
            let checking = checking.clone();
            let resume = resume.clone();
            async move {
                if check == 2 {
                    // Both initial checks passed and both legs have bound.
                    checking.notify_one();
                    resume.notified().await;
                }
                GrantCheckOutcome::Valid
            }
        }
    });
    let host = coordinator.host_provider();
    let viewer = coordinator.viewer_provider();
    let mut waiter = host.establish_replacement(request(2));
    tokio::select! {
        biased;
        _ = &mut waiter => panic!("host must wait for the viewer"),
        () = std::future::ready(()) => {}
    }
    let (result, ()) = timeout(WAIT, async {
        tokio::join!(viewer.establish_replacement(request(2)), async move {
            checking.notified().await;
            drop(waiter);
            resume.notify_one();
        })
    })
    .await
    .unwrap();
    assert!(matches!(result, Err(RecoveryError::Transient(_))));
    assert_eq!(coordinator.last_binding_digest(), None);
    let (server, client) = establish(&coordinator, 2).await;
    assert_eq!((server.pair_generation, client.pair_generation), (2, 2));
}

#[tokio::test]
async fn a06_retry_at_handoff_is_transient_for_both_peers() {
    let calls = AtomicU32::new(0);
    let coordinator = SameGrantReplacementCoordinator::new(SID.into(), CUSTODY, move |_, _| {
        std::future::ready(if calls.fetch_add(1, Ordering::AcqRel) == 2 {
            GrantCheckOutcome::Retry("seat busy".into())
        } else {
            GrantCheckOutcome::Valid
        })
    });
    let host = coordinator.host_provider();
    let viewer = coordinator.viewer_provider();
    let (a, b) = timeout(WAIT, async {
        tokio::join!(
            host.establish_replacement(request(2)),
            viewer.establish_replacement(request(2))
        )
    })
    .await
    .unwrap();
    for result in [a, b] {
        assert!(matches!(result, Err(RecoveryError::Transient(reason)) if reason == "seat busy"));
    }
    assert_eq!(coordinator.last_binding_digest(), None);
    establish(&coordinator, 2).await;
}

async fn until(budget: Duration, mut condition: impl FnMut() -> bool) {
    timeout(budget, async {
        while !condition() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("state transition timed out");
}

// Leave sockets bound while dropping packets. In the single-leg cases the
// viewer loses the downlink but its probes still reach the host. This staggers
// the two idle deadlines so the host can witness the peer's SUPR code.
#[derive(Default)]
struct Wires {
    vo: Wire,
    vi: Wire,
}

#[derive(Default)]
struct Wire {
    down_cut: Arc<AtomicBool>,
    up_cut: Arc<AtomicBool>,
    initial_drops: Arc<AtomicU32>,
    replacement_drops: Arc<AtomicU32>,
    drivers: Mutex<tokio::task::JoinSet<()>>,
}

impl Wire {
    // Give each listener a distinct socket so old retransmits can never
    // change the return route of a new pair. All sockets share the cut.
    fn route(&self, server: SocketAddr, replacement: bool) -> SocketAddr {
        let socket = std::net::UdpSocket::bind(SocketAddr::new(LOCAL, 0)).unwrap();
        socket.set_nonblocking(true).unwrap();
        let udp = tokio::net::UdpSocket::from_std(socket).unwrap();
        let addr = udp.local_addr().unwrap();
        let down = self.down_cut.clone();
        let up = self.up_cut.clone();
        let drops = if replacement {
            self.replacement_drops.clone()
        } else {
            self.initial_drops.clone()
        };
        self.drivers.lock().unwrap().spawn(async move {
            let mut viewer = None;
            let mut buf = vec![0; 65536];
            while let Ok((n, src)) = udp.recv_from(&mut buf).await {
                let cut = if src == server { &down } else { &up };
                if cut.load(Ordering::Acquire) {
                    drops.fetch_add(1, Ordering::AcqRel);
                    continue;
                }
                let dst = if src == server {
                    let Some(addr) = viewer else { continue };
                    addr
                } else {
                    viewer = Some(src);
                    server
                };
                let _ = udp.send_to(&buf[..n], dst).await;
            }
        });
        addr
    }

    fn cut(&self, both_directions: bool) {
        self.down_cut.store(true, Ordering::Release);
        self.up_cut.store(both_directions, Ordering::Release);
    }

    fn restore(&self) {
        self.down_cut.store(false, Ordering::Release);
        self.up_cut.store(false, Ordering::Release);
    }
}

#[derive(Default)]
struct Sink {
    states: Mutex<Vec<RecoveryStatus>>,
    links: Mutex<Vec<SessionStats>>,
    visible: AtomicU32,
    luma: AtomicU8,
    disconnected: AtomicBool,
}

impl Sink {
    fn saw(&self, phase: RecoveryPhase) -> bool {
        self.states.lock().unwrap().iter().any(|s| s.phase == phase)
    }
}

impl ScreenShareHost for Sink {
    fn on_video_frame(&self, frame: &VideoFrame, warmup: bool) -> FramePresentation {
        if !warmup {
            let marker = frame.with_nv12_planes(|planes| planes.y_plane[0]).unwrap();
            self.luma.store(marker, Ordering::Release);
            self.visible.store(frame.frame_id, Ordering::Release);
        }
        FramePresentation {
            presented: !warmup,
            ..FramePresentation::default()
        }
    }

    fn on_stats(&self, stats: SessionStats) {
        self.links.lock().unwrap().push(stats);
    }
    fn on_recovery_state(&self, status: RecoveryStatus) {
        self.states.lock().unwrap().push(status);
    }
    fn on_peer_disconnected(&self, _: SocketAddr) {
        self.disconnected.store(true, Ordering::Release);
    }
}

struct Pictures;
#[derive(Default)]
struct Decoder(Option<DecodedOutput>);

impl DecoderFactory for Pictures {
    fn create(
        &self,
        _: u32,
        _: u32,
        _: PixelFormat,
        _: ColorMatrix,
        _: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Result<Box<dyn VideoDecoder>, MediaError> {
        Ok(Box::new(Decoder::default()))
    }
}

impl VideoDecoder for Decoder {
    fn backend_name(&self) -> &'static str {
        "b06-cpu"
    }

    fn submit(&mut self, frame: &EncodedFrame, reasm_done_us: u64) -> Result<(), MediaError> {
        // Carry the marker from the wire payload into the presented pixels,
        // independently of the reassembler's frame id.
        let mut pixels = Nv12Buffer::new(16, 16, ColorMatrix::Bt709Full);
        pixels.y_plane.fill(*frame.hvcc_payload.last().unwrap());
        self.0 = Some(DecodedOutput::Frame {
            frame: VideoFrame {
                frame_id: frame.frame_id,
                width: 16,
                height: 16,
                pixel_format: PixelFormat::Nv12,
                matrix: ColorMatrix::Bt709Full,
                is_keyframe: frame.is_keyframe,
                capture_ts_us: frame.capture_ts_us,
                decode_done_us: now_monotonic_us(),
                backing: FrameBacking::CpuNv12(pixels),
            },
            reasm_done_us,
        });
        Ok(())
    }

    fn poll(&mut self) -> Option<Result<DecodedOutput, MediaError>> {
        self.0.take().map(Ok)
    }
}

fn frame(frame_id: u32) -> EncodedFrame {
    let now = now_monotonic_us();
    EncodedFrame {
        frame_id,
        capture_seq: u64::from(frame_id),
        capture_ts_us: now,
        source_pts_us: now,
        encode_done_us: now,
        last_injected_input_seq: 0,
        send_ts_us: now,
        first_slice_rx_us: 0,
        fec_recovered: false,
        width: 16,
        height: 16,
        codec: VideoCodec::Hevc,
        is_keyframe: true,
        param_sets: None,
        hvcc_payload: vec![
            0,
            0,
            0,
            4,
            0x26,
            0x01,
            0,
            if frame_id == 1 { 32 } else { 224 },
        ],
    }
}

fn enabled(provider: Arc<dyn ReplacementPairProvider>) -> SessionRecoveryConfig {
    let mut config = SessionRecoveryConfig::new(SID.into(), CUSTODY, provider);
    config.enabled = true;
    config
}

struct Rig {
    viewer: PinnedViewerHandle,
    sink: Arc<Sink>,
    viewer_pins: [NodeId; 2],
    initial_digest: [u8; 32],
    control: PeerSession,
    media: PeerSession,
    control_peer: Arc<QuicPeer>,
    media_peer: Arc<QuicPeer>,
    power: Arc<MockPowerBackend>,
}

async fn connect(provider: Arc<dyn ReplacementPairProvider>, wires: &Wires) -> Rig {
    let direction = ScreenDialDirection::ViewerDialsHost;
    let (transport, ad) = PinnedViewerTransport::bind_for_direction(LOCAL, direction).unwrap();
    let bind = SocketAddr::new(LOCAL, 0);
    let control_peer = Arc::new(
        QuicPeer::bind_mutual_pinned(
            bind,
            PathKind::DirectLan,
            TrafficClass::InteractiveVoice,
            BufferProfile::Input,
            ad.control_node_id,
        )
        .unwrap(),
    );
    let media_peer = Arc::new(
        QuicPeer::bind_mutual_pinned(
            bind,
            PathKind::DirectLan,
            TrafficClass::InteractiveVideo,
            BufferProfile::Media,
            ad.media_node_id,
        )
        .unwrap(),
    );
    let vo = wires.vo.route(control_peer.local_addr().unwrap(), false);
    let vi = wires.vi.route(media_peer.local_addr().unwrap(), false);
    let token = generate_session_binding_token().unwrap();
    let initial_digest = Sha256::digest(token.as_bytes()).into();
    let slot = Arc::new(SingleUseBindSlot::new(SID, &token).unwrap());
    let grant = ViewerSessionGrant {
        session_id: SID.into(),
        host_label: "b06".into(),
        direction,
        host_node_id: control_peer.node_id().to_hex(),
        host_media_node_id: Some(media_peer.node_id().to_hex()),
        pin_scheme: PinScheme::SpkiDerSha256V2,
        permissions: ScreenPermission::Interactive,
        control_candidates: vec![CandidateAddr {
            addr: vo,
            kind: CandidateKind::DirectLan,
        }],
        media_candidates: vec![CandidateAddr {
            addr: vi,
            kind: CandidateKind::DirectLan,
        }],
        session_binding_token: token,
        expires_at_unix_s: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 120,
        relay: None,
        iroh: None,
        carrier_tier: None,
        negotiated_chroma: None,
    };
    let power = MockPowerBackend::new();
    let mut config = PinnedViewerConfig::from_grant(&grant, transport)
        .unwrap()
        .with_decoder_factory(Arc::new(Pictures))
        .with_power(PowerCoordinator::with_backend(power.clone()));
    assert!(config.recovery.is_none());
    config.recovery = Some(enabled(provider));
    let sink = Arc::new(Sink::default());
    let viewer = spawn_pinned_viewer(config, sink.clone());
    let (control, media) = tokio::try_join!(
        accept_pinned_leg(&control_peer, BindLegRole::Control, slot.clone(), WAIT),
        accept_pinned_leg(&media_peer, BindLegRole::Media, slot, WAIT),
    )
    .unwrap();
    Rig {
        viewer,
        sink,
        viewer_pins: [ad.control_node_id, ad.media_node_id],
        initial_digest,
        control,
        media,
        control_peer,
        media_peer,
        power,
    }
}

struct Blocked {
    attempts: AtomicU32,
    fast: bool,
    cancelled: watch::Sender<bool>,
}

impl Blocked {
    fn new(fast: bool) -> Arc<Self> {
        Arc::new(Self {
            attempts: AtomicU32::new(0),
            fast,
            cancelled: watch::channel(false).0,
        })
    }
}

impl ReplacementPairProvider for Blocked {
    fn establish_replacement(&self, _: ReplacementPairRequest) -> ReplacementFuture<'_> {
        Box::pin(async move {
            self.attempts.fetch_add(1, Ordering::AcqRel);
            if self.fast {
                Err(RecoveryError::Transient("offline".into()))
            } else {
                std::future::pending().await
            }
        })
    }

    fn cancelled(&self) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            let mut rx = self.cancelled.subscribe();
            let _ = rx.wait_for(|b| *b).await;
        })
    }

    fn cancel(&self) {
        self.cancelled.send_replace(true);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a06_stop_sleep_revoke_lockdown_cancel_recovery_immediately() {
    for fast in [true, false] {
        for cause in ["stop", "sleep", "revoke", "lockdown"] {
            let blocked = Blocked::new(fast);
            let wires = Wires::default();
            let rig = connect(blocked.clone(), &wires).await;
            // Do not race the final bind ACK with the test's peer close.
            timeout(WAIT, async {
                loop {
                    let bytes = rig.control.recv_raw_datagram().await.unwrap();
                    if bytes.starts_with(b"CLKP") {
                        break;
                    }
                }
            })
            .await
            .unwrap();
            rig.media
                .close_with_reason(APP_CLOSE_SUPERSEDED, b"superseded");
            until(WAIT, || {
                blocked.attempts.load(Ordering::Acquire) > 0
                    && (!fast
                        || rig
                            .sink
                            .states
                            .lock()
                            .unwrap()
                            .iter()
                            .any(|s| s.next_retry_ms.is_some()))
            })
            .await;
            match cause {
                "stop" => rig.viewer.shutdown(),
                "sleep" => {
                    let _ = rig.power.trigger_will_sleep();
                }
                "revoke" => blocked.cancel(),
                "lockdown" => {
                    blocked.cancelled.send_replace(true);
                }
                _ => unreachable!(),
            }
            until(Duration::from_millis(750), || {
                rig.sink.saw(RecoveryPhase::Cancelled)
            })
            .await;
            until(WAIT, || rig.sink.disconnected.load(Ordering::Acquire)).await;
            assert_eq!(blocked.attempts.load(Ordering::Acquire), 1);
            assert!(!rig.sink.saw(RecoveryPhase::Recovered));
        }
    }
}

#[derive(Default)]
struct Witness {
    held: AtomicBool,
    downs: AtomicU32,
    releases: AtomicU32,
}

struct WitnessInjector(Arc<Witness>);

impl InputInjector for WitnessInjector {
    fn inject(&mut self, ev: &InputEvent) -> Result<(), PlatformError> {
        match ev.kind {
            InputKind::KeyDown => {
                self.0.held.store(true, Ordering::Release);
                self.0.downs.fetch_add(1, Ordering::AcqRel);
            }
            InputKind::KeyUp | InputKind::ReleaseAll => self.0.held.store(false, Ordering::Release),
            _ => {}
        }
        Ok(())
    }

    fn warp_normalized(&mut self, _: f64, _: f64) -> Result<(), PlatformError> {
        Ok(())
    }

    fn release_all(&mut self, state: &mut ReceiverKeyState) -> Result<(), PlatformError> {
        state.release_all(|_| {});
        self.0.held.store(false, Ordering::Release);
        self.0.releases.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
}

fn press(viewer: &PinnedViewerHandle, seq: u64) {
    viewer.forward_input(InputEvent::new(
        seq,
        now_monotonic_us(),
        InputKind::KeyDown,
        u16::from(KEY_A),
        1,
        0,
    ));
}

struct ObservedProvider {
    inner: Arc<dyn ReplacementPairProvider>,
    attempts: AtomicU32,
    pins: Mutex<Option<[NodeId; 2]>>,
}

impl ObservedProvider {
    fn new(inner: Arc<dyn ReplacementPairProvider>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            attempts: AtomicU32::new(0),
            pins: Mutex::new(None),
        })
    }

    fn assert_replaced(&self, original: [NodeId; 2]) {
        assert!((2..=6).contains(&self.attempts.load(Ordering::Acquire)));
        let pins = self.pins.lock().unwrap().expect("replacement handed off");
        assert_ne!(pins[0], pins[1]);
        for pin in pins {
            assert!(!original.contains(&pin));
        }
    }
}

impl ReplacementPairProvider for ObservedProvider {
    fn establish_replacement(&self, request: ReplacementPairRequest) -> ReplacementFuture<'_> {
        Box::pin(async move {
            self.attempts.fetch_add(1, Ordering::AcqRel);
            let pair = self.inner.establish_replacement(request).await?;
            *self.pins.lock().unwrap() = Some([
                pair.control_peer.as_ref().unwrap().node_id(),
                pair.media_peer.as_ref().unwrap().node_id(),
            ]);
            Ok(pair)
        })
    }

    fn cancelled(&self) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        self.inner.cancelled()
    }

    fn cancel(&self) {
        self.inner.cancel();
    }
}

async fn blackout(failure: LegFailureKind, stop_during_cut: bool) {
    let wires = Arc::new(Wires::default());
    let routes = wires.clone();
    let coordinator = SameGrantReplacementCoordinator::with_leg_dial_proxy(
        SID.into(),
        CUSTODY,
        |_, _| std::future::ready(GrantCheckOutcome::Valid),
        move |role, server| match role {
            BindLegRole::Control => routes.vo.route(server, true),
            BindLegRole::Media => routes.vi.route(server, true),
        },
    );
    let host_provider = ObservedProvider::new(coordinator.host_provider());
    let viewer_provider = ObservedProvider::new(coordinator.viewer_provider());
    let total = failure == LegFailureKind::Both;
    let rig = connect(viewer_provider.clone(), &wires).await;
    let stats = Arc::new(PinnedHostStats::new());
    let witness = Arc::new(Witness::default());
    let (stop, shutdown) = watch::channel(false);
    let cfg = PinnedHostConfig {
        recovery: Some(enabled(host_provider.clone())),
        control_session: rig.control.clone().into(),
        media_session: rig.media.clone().into(),
        source: HostSourceMode::Synthetic,
        permissions: ScreenPermission::Interactive,
        seat_lease: None,
        use_noop_injector: true,
        custom_injector: Some(Box::new(WitnessInjector(witness.clone()))),
        telemetry: None,
        shutdown,
        stats: stats.clone(),
        power: None,
        physical_wake_policy: Default::default(),
        network: None,
        control_peer: Some(rig.control_peer.clone()),
        media_peer: Some(rig.media_peer.clone()),
        cursor_owner: None,
        cursor_sampler: None,
        bulk_pressure_feed: None,
        bulk_workload: None,
        target_bitrate_kbps: Some(4_000),
        high_entropy_synthetic: false,
        vt_data_rate_limits_mode: VtDataRateLimitsMode::Off,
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
    let (tx, frames) = std::sync::mpsc::channel();
    let host = tokio::spawn(cfg.run_synthetic_frames(frames));
    tx.send(frame(1)).unwrap();
    until(WAIT, || rig.sink.visible.load(Ordering::Acquire) == 1).await;
    assert_eq!(rig.sink.luma.load(Ordering::Acquire), 32);
    press(&rig.viewer, 100);
    until(WAIT, || witness.held.load(Ordering::Acquire)).await;
    let legs = [
        (
            &wires.vo,
            &rig.control,
            failure != LegFailureKind::MediaOnly,
        ),
        (
            &wires.vi,
            &rig.media,
            failure != LegFailureKind::ControlOnly,
        ),
    ];
    let cut_at = Instant::now();
    for (wire, leg, cut) in legs {
        if cut {
            wire.cut(total);
            // Even the idle media leg must have a witnessed original drop.
            leg.send_raw_datagram(bytes::Bytes::from_static(b"cut probe"))
                .unwrap();
        }
    }
    until(Duration::from_secs(22), || {
        rig.sink.saw(RecoveryPhase::Reconnecting)
    })
    .await;
    until(WAIT, || {
        witness.releases.load(Ordering::Acquire) > 0
            && legs
                .iter()
                .all(|(wire, _, cut)| !*cut || wire.replacement_drops.load(Ordering::Acquire) > 0)
    })
    .await;
    for (wire, _, cut) in legs {
        assert_eq!(wire.initial_drops.load(Ordering::Acquire) > 0, cut);
        assert_eq!(wire.replacement_drops.load(Ordering::Acquire) > 0, cut);
    }
    assert!(!witness.held.load(Ordering::Acquire));
    {
        let links = rig.sink.links.lock().unwrap();
        let reconnecting = links
            .iter()
            .find(|s| s.status == SessionLinkStatus::Reconnecting)
            .unwrap();
        assert_eq!((reconnecting.width, reconnecting.height), (16, 16));
    }
    if stop_during_cut {
        stop.send_replace(true);
        until(Duration::from_secs(1), || {
            rig.sink.saw(RecoveryPhase::Cancelled)
        })
        .await;
        for provider in [&host_provider, &viewer_provider] {
            assert_eq!(provider.attempts.load(Ordering::Acquire), 1);
        }
        assert_eq!(coordinator.last_binding_digest(), None);
        assert!(!rig.sink.saw(RecoveryPhase::Recovered));
    } else {
        // Keep the link down through a real failed QUIC attempt. Only the
        // supervisor may retry. The test restores packet forwarding alone.
        until(WAIT, || {
            cut_at.elapsed() >= Duration::from_secs(5)
                && rig
                    .sink
                    .states
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|s| s.next_retry_ms.is_some())
        })
        .await;
        assert!(!rig.sink.saw(RecoveryPhase::AwaitingFirstFrame));
        assert_eq!(coordinator.last_binding_digest(), None);
        let restored_at = Instant::now();
        wires.vo.restore();
        wires.vi.restore();
        until(WAIT, || rig.sink.saw(RecoveryPhase::AwaitingFirstFrame)).await;
        assert!(rig.control.is_closed() && rig.media.is_closed());
        if !total {
            let surviving = if failure == LegFailureKind::ControlOnly {
                &rig.media
            } else {
                &rig.control
            };
            // Whichever side noticed the timeout first retires the other leg.
            assert!(
                surviving.close_disposition() == Close::Superseded
                    || rig
                        .sink
                        .states
                        .lock()
                        .unwrap()
                        .iter()
                        .any(|s| s.reason.as_deref() == Some("PeerSuperseded"))
            );
        }
        assert_ne!(
            coordinator.last_binding_digest().unwrap(),
            rig.initial_digest
        );
        press(&rig.viewer, 150);
        assert!(!rig.sink.saw(RecoveryPhase::Recovered));
        assert_eq!(rig.sink.visible.load(Ordering::Acquire), 1);
        // Keep the new picture withheld until both legs are published by the host.
        let control_before = stats.control_packets_rx();
        until(WAIT, || stats.control_packets_rx() > control_before).await;
        host_provider.assert_replaced([rig.control_peer.node_id(), rig.media_peer.node_id()]);
        viewer_provider.assert_replaced(rig.viewer_pins);
        assert_eq!(witness.downs.load(Ordering::Acquire), 1);
        assert_ne!(stats.confirmed_pair_generation.load(Ordering::Acquire), 2);
        tx.send(frame(2)).unwrap();
        until(WAIT, || {
            rig.sink.saw(RecoveryPhase::Recovered)
                && rig
                    .sink
                    .links
                    .lock()
                    .unwrap()
                    .last()
                    .is_some_and(|s| s.status == SessionLinkStatus::Live)
        })
        .await;
        assert_eq!(rig.sink.visible.load(Ordering::Acquire), 2);
        assert_eq!(rig.sink.luma.load(Ordering::Acquire), 224);
        until(WAIT, || {
            stats.confirmed_pair_generation.load(Ordering::Acquire) == 2
        })
        .await;
        assert!(restored_at.elapsed() <= Duration::from_secs(10));
        assert!(cut_at.elapsed() <= Duration::from_secs(45));

        // A new sequence epoch must accept a lower sequence than the previous pair.
        press(&rig.viewer, 1);
        until(WAIT, || witness.downs.load(Ordering::Acquire) == 2).await;
        assert!(witness.held.load(Ordering::Acquire));
        rig.viewer.shutdown();
    }
    timeout(Duration::from_secs(3), host)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    until(WAIT, || rig.sink.disconnected.load(Ordering::Acquire)).await;
    assert!(!witness.held.load(Ordering::Acquire), "stuck_keys != 0");
    assert_eq!(stats.abandoned_workers(), 0);
    assert!(
        tx.send(frame(3)).is_err(),
        "encoder still owns the frame source"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn b06_vo_only_blackout_recovers_with_fresh_visible_frame_and_zero_stuck_keys() {
    blackout(LegFailureKind::ControlOnly, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn b06_vi_only_blackout_recovers_atomically_without_split_legs() {
    blackout(LegFailureKind::MediaOnly, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn b06_total_blackout_cut_and_restore_recovers_within_10s() {
    blackout(LegFailureKind::Both, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn b06_total_blackout_and_stop_cancellation_leave_zero_leaks() {
    blackout(LegFailureKind::Both, true).await;
}
