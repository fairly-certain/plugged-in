//! Deterministic Tier A `A05` regressions for Phase 3 (`F-13`: Bounded Teardown).
//!
//! 100% GPU-free and headless (no `/dev/dri/renderD128`, display server, or portal required):
//! - **Viewer wedged decoder**: proves input `ReleaseAll` runs BEFORE the bounded decoder join
//!   (`<= 1_000 ms`) across BOTH handle-drop (`PinnedViewerShutdownGuard::drop`) and peer
//!   media-leg disconnect exit paths, viewer teardown finishes `< 2.5 s`, and the abandoned
//!   `plugged-in-pinned-decoder` worker is surfaced as a `fault:` notice with its age.
//! - **Host wedged capture/encode worker**: proves OS `InputInjector::release_all()` runs
//!   unconditionally BEFORE the bounded encoder join (`<= 1_500 ms`), zero stuck keys remain,
//!   host exits within bound, and `PinnedHostStats` records the abandoned
//!   `plugged-in-screen-host` worker with its age.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use plugged_in_media::{
    ColorMatrix, DecodedOutput, DecoderFactory, EncodedFrame, FrameBacking, MediaError, Nv12Buffer,
    PixelFormat, SliceConfig, VideoCodec, VideoDecoder, now_monotonic_us, slice_encoded_frame,
};
use plugged_in_platform::{
    BufferProfile, InputInjector, PhysicalWakePolicy, PlatformError, TrafficClass,
    UnsupportedCursorSampler,
};
use plugged_in_protocol::hid::KEY_A;
use plugged_in_protocol::{
    CandidateAddr, CandidateKind, INPUT_EVENT_WIRE_LEN, InputEvent, InputKind, KeyTransition,
    PinScheme, ReceiverKeyState, ScreenDialDirection, ScreenPermission, ViewerSessionGrant,
};
use plugged_in_session::{
    BindLegRole, FramePresentation, HostSourceMode, LegSession, PinnedHostConfig, PinnedHostStats,
    PinnedViewerConfig, PinnedViewerTransport, PrestartedMonitorCapture, ScreenShareHost,
    SingleUseBindSlot, VideoFrame, VtDataRateLimitsMode, accept_pinned_leg, dial_pinned_leg,
    generate_session_binding_token, run_pinned_host_streamer_prestarted, spawn_pinned_viewer,
};
use plugged_in_transport::{PathKind, QuicPeer, SessionRole};

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const MAGIC_PIIN: [u8; 4] = *b"PIIN";
const MAGIC_CLKP: [u8; 4] = *b"CLKP";
const PINNED_INPUT_WIRE_LEN: usize = 4 + INPUT_EVENT_WIRE_LEN;

fn future_unix_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
        + 120
}

async fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if cond() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    cond()
}

fn encode_piin(ev: &InputEvent) -> Bytes {
    let mut wire = [0u8; PINNED_INPUT_WIRE_LEN];
    wire[0..4].copy_from_slice(&MAGIC_PIIN);
    let mut body = [0u8; INPUT_EVENT_WIRE_LEN];
    ev.encode(&mut body);
    wire[4..].copy_from_slice(&body);
    Bytes::copy_from_slice(&wire)
}

fn encode_clkp() -> Bytes {
    let mut wire = [0u8; 12];
    wire[0..4].copy_from_slice(&MAGIC_CLKP);
    wire[4..12].copy_from_slice(&now_monotonic_us().to_le_bytes());
    Bytes::copy_from_slice(&wire)
}

// ---------------------------------------------------------------------------
// Wedged fake decoder + recording ScreenShareHost (Viewer A05)
// ---------------------------------------------------------------------------

struct WedgedDecoderGate {
    wedged: AtomicBool,
    unblocked_done: AtomicBool,
    release: (Mutex<bool>, Condvar),
}

impl WedgedDecoderGate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            wedged: AtomicBool::new(false),
            unblocked_done: AtomicBool::new(false),
            release: (Mutex::new(false), Condvar::new()),
        })
    }

    fn is_wedged(&self) -> bool {
        self.wedged.load(Ordering::Acquire)
    }

    fn is_unblocked_done(&self) -> bool {
        self.unblocked_done.load(Ordering::Acquire)
    }

    fn unblock(&self) {
        let mut released = self
            .release
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *released = true;
        self.release.1.notify_all();
    }
}

struct WedgedDecoder {
    gate: Arc<WedgedDecoderGate>,
    emit_after_unblock: bool,
    pending_outputs: std::collections::VecDeque<DecodedOutput>,
}

impl VideoDecoder for WedgedDecoder {
    fn backend_name(&self) -> &'static str {
        "a05-wedged-fake"
    }

    fn submit(&mut self, frame: &EncodedFrame, reasm_done_us: u64) -> Result<(), MediaError> {
        self.gate.wedged.store(true, Ordering::Release);
        let guard = self
            .gate
            .release
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ =
            self.gate
                .release
                .1
                .wait_timeout_while(guard, Duration::from_secs(10), |released| !*released);
        if self.emit_after_unblock {
            let now = now_monotonic_us();
            let vf = VideoFrame {
                frame_id: frame.frame_id,
                width: 16,
                height: 16,
                pixel_format: PixelFormat::Nv12,
                matrix: ColorMatrix::Bt709Full,
                is_keyframe: frame.is_keyframe,
                capture_ts_us: frame.capture_ts_us,
                decode_done_us: now,
                backing: FrameBacking::CpuNv12(Nv12Buffer::new(16, 16, ColorMatrix::Bt709Full)),
            };
            self.pending_outputs.push_back(DecodedOutput::Frame {
                frame: vf,
                reasm_done_us,
            });
            self.pending_outputs
                .push_back(DecodedOutput::RenderedToSurface {
                    frame_id: frame.frame_id.saturating_add(1),
                    width: 16,
                    height: 16,
                    decode_done_us: now,
                    reasm_done_us,
                });
        }
        self.gate.unblocked_done.store(true, Ordering::Release);
        Ok(())
    }

    fn poll(&mut self) -> Option<Result<DecodedOutput, MediaError>> {
        self.pending_outputs.pop_front().map(Ok)
    }
}

struct WedgedDecoderFactory {
    gate: Arc<WedgedDecoderGate>,
    emit_after_unblock: bool,
}

impl DecoderFactory for WedgedDecoderFactory {
    fn create(
        &self,
        _width: u32,
        _height: u32,
        _pixel_format: PixelFormat,
        _matrix: ColorMatrix,
        _notify: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Result<Box<dyn VideoDecoder>, MediaError> {
        Ok(Box::new(WedgedDecoder {
            gate: Arc::clone(&self.gate),
            emit_after_unblock: self.emit_after_unblock,
            pending_outputs: std::collections::VecDeque::new(),
        }))
    }
}

#[derive(Default)]
struct RecordingViewerHost {
    connected: AtomicBool,
    disconnected_at: Mutex<Option<Instant>>,
    notices: Mutex<Vec<String>>,
    video_frame_callbacks: AtomicU64,
    surface_rendered_callbacks: AtomicU64,
    frame_presented_callbacks: AtomicU64,
}

impl ScreenShareHost for RecordingViewerHost {
    fn on_video_frame(&self, _frame: &VideoFrame, _is_warmup: bool) -> FramePresentation {
        self.video_frame_callbacks.fetch_add(1, Ordering::AcqRel);
        FramePresentation {
            presented: true,
            ..FramePresentation::default()
        }
    }

    fn on_surface_rendered(&self, _frame_id: u32, _w: u32, _h: u32, _decode_done_us: u64) {
        self.surface_rendered_callbacks
            .fetch_add(1, Ordering::AcqRel);
    }

    fn on_frame_presented(&self, _frame_id: u32, _present_ts_us: u64) {
        self.frame_presented_callbacks
            .fetch_add(1, Ordering::AcqRel);
    }

    fn on_peer_connected(&self, _peer_addr: SocketAddr) {
        self.connected.store(true, Ordering::Release);
    }

    fn on_peer_disconnected(&self, _listen_addr: SocketAddr) {
        let mut slot = self
            .disconnected_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if slot.is_none() {
            *slot = Some(Instant::now());
        }
    }

    fn on_notice(&self, message: String) {
        self.notices
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(message);
    }
}

fn synthetic_keyframe_slices() -> Vec<Bytes> {
    let now = now_monotonic_us();
    let frame = EncodedFrame {
        frame_id: 1,
        capture_seq: 1,
        capture_ts_us: now,
        source_pts_us: now,
        encode_done_us: now,
        last_injected_input_seq: 0,
        send_ts_us: now,
        first_slice_rx_us: 0,
        fec_recovered: false,
        width: 1920,
        height: 1080,
        codec: VideoCodec::Hevc,
        is_keyframe: true,
        param_sets: None,
        // Minimal HVCC length-prefixed NALU so the reassembler emits a complete keyframe.
        hvcc_payload: vec![0, 0, 0, 4, 0x26, 0x01, 0x00, 0x00],
    };
    slice_encoded_frame(
        &frame,
        1180,
        SliceConfig {
            fec_group_size: 0,
            min_parity_groups: 1,
            interleave: false,
            strided_fec: false,
        },
    )
}

#[derive(Clone, Copy, Debug)]
enum ViewerExitTrigger {
    DropHandle,
    MediaLegClosed,
}

async fn run_wedged_viewer_case(tag: &str, trigger: ViewerExitTrigger) {
    let (transport, advert) =
        PinnedViewerTransport::bind_for_direction(LOOPBACK, ScreenDialDirection::ViewerDialsHost)
            .expect("bind viewer transport");
    let host_ctrl_peer = QuicPeer::bind_mutual_pinned(
        SocketAddr::new(LOOPBACK, 0),
        PathKind::DirectLan,
        TrafficClass::InteractiveVoice,
        BufferProfile::Input,
        advert.control_node_id,
    )
    .expect("bind host ctrl");
    let host_media_peer = QuicPeer::bind_mutual_pinned(
        SocketAddr::new(LOOPBACK, 0),
        PathKind::DirectLan,
        TrafficClass::InteractiveVideo,
        BufferProfile::Media,
        advert.media_node_id,
    )
    .expect("bind host media");

    let token = generate_session_binding_token().expect("binding token");
    let sid = format!("a05-viewer-{tag}");
    let slot = Arc::new(SingleUseBindSlot::new(&sid, &token).expect("bind slot"));
    let grant = ViewerSessionGrant {
        session_id: sid.clone(),
        host_label: "a05-fake-host".into(),
        host_node_id: host_ctrl_peer.node_id().to_hex(),
        host_media_node_id: Some(host_media_peer.node_id().to_hex()),
        pin_scheme: PinScheme::SpkiDerSha256V2,
        direction: ScreenDialDirection::ViewerDialsHost,
        permissions: ScreenPermission::Interactive,
        control_candidates: vec![CandidateAddr {
            addr: host_ctrl_peer.local_addr().expect("ctrl addr"),
            kind: CandidateKind::DirectLan,
        }],
        media_candidates: vec![CandidateAddr {
            addr: host_media_peer.local_addr().expect("media addr"),
            kind: CandidateKind::DirectLan,
        }],
        session_binding_token: token,
        expires_at_unix_s: future_unix_s(),
        carrier_tier: None,
        iroh: None,
        relay: None,
        negotiated_chroma: None,
    };

    let gate = WedgedDecoderGate::new();
    let host_sink = Arc::new(RecordingViewerHost::default());
    let cfg = PinnedViewerConfig::from_grant(&grant, transport)
        .expect("viewer cfg")
        .with_decoder_factory(Arc::new(WedgedDecoderFactory {
            gate: Arc::clone(&gate),
            emit_after_unblock: false,
        }));

    let accept_task = {
        let slot = Arc::clone(&slot);
        tokio::spawn(async move {
            let (hc, hm) = tokio::join!(
                accept_pinned_leg(
                    &host_ctrl_peer,
                    BindLegRole::Control,
                    Arc::clone(&slot),
                    Duration::from_secs(8),
                ),
                accept_pinned_leg(
                    &host_media_peer,
                    BindLegRole::Media,
                    slot,
                    Duration::from_secs(8),
                ),
            );
            (
                hc.expect("accept ctrl"),
                hm.expect("accept media"),
                host_ctrl_peer,
                host_media_peer,
            )
        })
    };

    let viewer = spawn_pinned_viewer(cfg, Arc::clone(&host_sink) as Arc<dyn ScreenShareHost>);

    let (host_ctrl, host_media, _host_ctrl_peer, _host_media_peer) =
        tokio::time::timeout(Duration::from_secs(8), accept_task)
            .await
            .expect("host accept timeout")
            .expect("host accept join");

    let key_down_seen = Arc::new(AtomicBool::new(false));
    let first_release_all_at: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
    let ctrl_rx_stop = Arc::new(AtomicBool::new(false));
    let ctrl_rx_task = {
        let host_ctrl = host_ctrl.clone();
        let key_down_seen = Arc::clone(&key_down_seen);
        let first_release_all_at = Arc::clone(&first_release_all_at);
        let ctrl_rx_stop = Arc::clone(&ctrl_rx_stop);
        tokio::spawn(async move {
            while !ctrl_rx_stop.load(Ordering::Acquire) {
                let Ok(dgram) = host_ctrl.recv_raw_datagram().await else {
                    break;
                };
                if dgram.len() >= PINNED_INPUT_WIRE_LEN
                    && dgram[0..4] == MAGIC_PIIN
                    && let Some(ev) = InputEvent::decode(&dgram[4..PINNED_INPUT_WIRE_LEN])
                {
                    match ev.kind {
                        InputKind::KeyDown if ev.code == u16::from(KEY_A) => {
                            key_down_seen.store(true, Ordering::Release);
                        }
                        InputKind::ReleaseAll => {
                            let mut slot = first_release_all_at
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if slot.is_none() {
                                *slot = Some(Instant::now());
                            }
                        }
                        _ => {}
                    }
                }
            }
        })
    };

    assert!(
        wait_until(Duration::from_secs(5), || {
            host_sink.connected.load(Ordering::Acquire)
        })
        .await,
        "{trigger:?}: viewer must connect"
    );

    // Hold a key over the interactive VO leg so release ordering is observable on the wire.
    viewer.forward_input(InputEvent::new(
        1,
        now_monotonic_us(),
        InputKind::KeyDown,
        u16::from(KEY_A),
        1,
        0,
    ));
    assert!(
        wait_until(Duration::from_secs(3), || {
            key_down_seen.load(Ordering::Acquire)
        })
        .await,
        "{trigger:?}: fake host must observe KeyDown on VO"
    );

    // Send a complete synthetic keyframe on VI to wedge the decoder thread inside `submit()`.
    for pkt in synthetic_keyframe_slices() {
        host_media
            .send_raw_datagram(pkt)
            .expect("send synthetic keyframe slice");
    }
    assert!(
        wait_until(Duration::from_secs(3), || gate.is_wedged()).await,
        "{trigger:?}: decoder thread must wedge in submit()"
    );
    // Let the worker accumulate measurable age before triggering teardown.
    tokio::time::sleep(Duration::from_millis(40)).await;

    let t_trigger = Instant::now();
    let t_exit = match trigger {
        ViewerExitTrigger::DropHandle => {
            // Blocking drop runs PinnedViewerShutdownGuard::drop (bounded <= 2_000 ms) off the
            // Tokio worker thread so `ctrl_rx_task` timestamps `ReleaseAll` without delay.
            tokio::task::spawn_blocking(move || {
                drop(viewer);
                Instant::now()
            })
            .await
            .expect("drop viewer handle")
        }
        ViewerExitTrigger::MediaLegClosed => {
            // Closing VI forces `run_pinned_viewer` to exit via its own loop teardown while VO
            // stays open, proving `release_all_traced` runs before `join_decoder_bounded`.
            host_media.close();
            assert!(
                wait_until(Duration::from_millis(2_500), || {
                    host_sink
                        .disconnected_at
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .is_some()
                })
                .await,
                "{trigger:?}: viewer must finish teardown within 2.5 s"
            );
            let done = host_sink
                .disconnected_at
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .expect("disconnected timestamp");
            tokio::task::spawn_blocking(move || drop(viewer))
                .await
                .expect("drop finished viewer handle");
            done
        }
    };

    let exit_elapsed = t_exit.saturating_duration_since(t_trigger);
    assert!(
        exit_elapsed < Duration::from_millis(2_500),
        "{trigger:?}: viewer teardown exceeded 2.5 s bound ({exit_elapsed:?})"
    );
    assert!(
        exit_elapsed >= Duration::from_millis(900),
        "{trigger:?}: wedged decoder must wait its ~1 s bounded join ({exit_elapsed:?})"
    );

    let release_at = first_release_all_at
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .expect("fake host must receive ReleaseAll on VO");
    let release_latency = release_at.saturating_duration_since(t_trigger);
    assert!(
        release_latency < Duration::from_millis(450),
        "{trigger:?}: ReleaseAll must fire immediately before decoder drain/join (latency {release_latency:?})"
    );
    assert!(
        t_exit.saturating_duration_since(release_at) >= Duration::from_millis(800),
        "{trigger:?}: ReleaseAll must precede the ~1 s decoder join wait (gap {:?})",
        t_exit.saturating_duration_since(release_at)
    );

    let notices = host_sink
        .notices
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert!(
        notices.iter().any(|n| {
            n.starts_with("fault: abandoned wedged worker plugged-in-pinned-decoder")
                && n.contains("(age ")
        }),
        "{trigger:?}: expected abandoned decoder fault notice with age, got: {notices:?}"
    );

    ctrl_rx_stop.store(true, Ordering::Release);
    host_ctrl.close();
    host_media.close();
    ctrl_rx_task.abort();
    gate.unblock();
}

/// Tier A `A05` (viewer): a wedged fake decoder releases input first on every exit path,
/// exits `< 2.5 s`, and surfaces the abandoned `plugged-in-pinned-decoder` worker with age.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a05_wedged_viewer_decoder_releases_input_first_exits_within_bound_and_surfaces_age() {
    run_wedged_viewer_case("drop", ViewerExitTrigger::DropHandle).await;
    run_wedged_viewer_case("media-close", ViewerExitTrigger::MediaLegClosed).await;
}

// ---------------------------------------------------------------------------
// Host wedged encoder + OS input witness (Host A05)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct HostWitnessOsState {
    held_keys: BTreeSet<u16>,
    release_all_calls: u64,
    first_release_all_at: Option<Instant>,
}

struct HostWitnessInjector(Arc<Mutex<HostWitnessOsState>>);

impl InputInjector for HostWitnessInjector {
    fn inject(&mut self, event: &InputEvent) -> Result<(), PlatformError> {
        let mut st = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match event.kind {
            InputKind::KeyDown => {
                st.held_keys.insert(event.code);
            }
            InputKind::KeyUp => {
                st.held_keys.remove(&event.code);
            }
            InputKind::ReleaseAll => {
                st.held_keys.clear();
                st.release_all_calls += 1;
                if st.first_release_all_at.is_none() {
                    st.first_release_all_at = Some(Instant::now());
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn warp_normalized(&mut self, _norm_x: f64, _norm_y: f64) -> Result<(), PlatformError> {
        Ok(())
    }

    fn release_all(&mut self, key_state: &mut ReceiverKeyState) -> Result<(), PlatformError> {
        let mut st = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        key_state.release_all(|tr| {
            if let KeyTransition::KeyUp(hid) = tr {
                st.held_keys.remove(&u16::from(hid));
            }
        });
        st.held_keys.clear();
        st.release_all_calls += 1;
        if st.first_release_all_at.is_none() {
            st.first_release_all_at = Some(Instant::now());
        }
        Ok(())
    }
}

/// Tier A `A05` (host/encoder): a wedged `plugged-in-screen-host` encoder worker must NOT
/// delay OS `input_injector.release_all()`; input releases unconditionally before the bounded
/// `<= 1_500 ms` encoder join, host teardown exits within bound, and `PinnedHostStats` records
/// the abandoned worker name and age.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a05_wedged_host_encoder_releases_os_input_before_encoder_teardown_wait() {
    let viewer_ctrl_peer = QuicPeer::bind_client_only(
        SocketAddr::new(LOOPBACK, 0),
        TrafficClass::InteractiveVoice,
        BufferProfile::Input,
    )
    .expect("bind viewer ctrl");
    let viewer_media_peer = QuicPeer::bind_client_only(
        SocketAddr::new(LOOPBACK, 0),
        TrafficClass::InteractiveVideo,
        BufferProfile::Media,
    )
    .expect("bind viewer media");
    let host_ctrl_peer = QuicPeer::bind_mutual_pinned(
        SocketAddr::new(LOOPBACK, 0),
        PathKind::DirectLan,
        TrafficClass::InteractiveVoice,
        BufferProfile::Input,
        viewer_ctrl_peer.node_id(),
    )
    .expect("bind host ctrl");
    let host_media_peer = QuicPeer::bind_mutual_pinned(
        SocketAddr::new(LOOPBACK, 0),
        PathKind::DirectLan,
        TrafficClass::InteractiveVideo,
        BufferProfile::Media,
        viewer_media_peer.node_id(),
    )
    .expect("bind host media");

    let sid = "a05-wedged-host";
    let token = generate_session_binding_token().expect("binding token");
    let slot = Arc::new(SingleUseBindSlot::new(sid, &token).expect("bind slot"));
    let ctrl_cands = [(
        host_ctrl_peer.local_addr().expect("host ctrl addr"),
        PathKind::DirectLan,
    )];
    let media_cands = [(
        host_media_peer.local_addr().expect("host media addr"),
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
            slot,
            Duration::from_secs(8),
        ),
        dial_pinned_leg(
            &viewer_ctrl_peer,
            &ctrl_cands,
            SessionRole::Input,
            host_ctrl_peer.node_id(),
            sid,
            BindLegRole::Control,
            &token,
            Duration::from_secs(8),
        ),
        dial_pinned_leg(
            &viewer_media_peer,
            &media_cands,
            SessionRole::Media,
            host_media_peer.node_id(),
            sid,
            BindLegRole::Media,
            &token,
            Duration::from_secs(8),
        ),
    );
    let host_ctrl = hc.expect("host ctrl leg");
    let host_media = hm.expect("host media leg");
    let viewer_ctrl = vc.expect("viewer ctrl leg").0;
    let viewer_media = vm.expect("viewer media leg").0;

    // Wedge the `plugged-in-screen-host` OS thread until the test releases it at cleanup.
    let (worker_started_tx, worker_started_rx) = std::sync::mpsc::channel::<()>();
    let (unblock_tx, unblock_rx) = std::sync::mpsc::channel::<()>();
    let prestarted =
        PrestartedMonitorCapture::from_test_worker(HostSourceMode::Synthetic, move || {
            let _ = worker_started_tx.send(());
            let _ = unblock_rx.recv_timeout(Duration::from_secs(10));
        })
        .expect("spawn wedged prestarted worker");
    worker_started_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("wedged encoder worker must start");

    let witness = Arc::new(Mutex::new(HostWitnessOsState::default()));
    let stats = Arc::new(PinnedHostStats::new());
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let cfg = PinnedHostConfig {
        recovery: None,
        control_session: LegSession::from(host_ctrl),
        media_session: LegSession::from(host_media),
        source: HostSourceMode::Synthetic,
        permissions: ScreenPermission::Interactive,
        seat_lease: None,
        use_noop_injector: false,
        custom_injector: Some(Box::new(HostWitnessInjector(Arc::clone(&witness)))),
        telemetry: None,
        shutdown: shutdown_rx,
        stats: Arc::clone(&stats),
        power: None,
        physical_wake_policy: PhysicalWakePolicy::default(),
        network: None,
        control_peer: None,
        media_peer: None,
        cursor_owner: None,
        cursor_sampler: Some(Arc::new(UnsupportedCursorSampler)),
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

    let host_task = tokio::spawn(run_pinned_host_streamer_prestarted(cfg, Some(prestarted)));

    // Wake `viewer_activity` so the streamer hands off to the wedged worker and enters its loop,
    // then hold `KEY_A` in OS state via the `VO` control leg.
    viewer_ctrl
        .send_raw_datagram(encode_clkp())
        .expect("send CLKP");
    let key_down = InputEvent::new(
        1,
        now_monotonic_us(),
        InputKind::KeyDown,
        u16::from(KEY_A),
        1,
        0,
    );
    viewer_ctrl
        .send_raw_datagram(encode_piin(&key_down))
        .expect("send PIIN KeyDown");
    assert!(
        wait_until(Duration::from_secs(3), || {
            witness
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .held_keys
                .contains(&u16::from(KEY_A))
        })
        .await,
        "host witness must observe KEY_A held in OS state"
    );
    // Give the streamer loop a moment to release the prestarted worker onto the wedged thread.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let t_shutdown = Instant::now();
    let _ = shutdown_tx.send(true);
    let host_res = tokio::time::timeout(Duration::from_secs(4), host_task)
        .await
        .expect("host teardown must not hang")
        .expect("host task join");
    let t_exit = Instant::now();
    // F-13 Bug 13: assert the host result surfaces the abandoned worker fault rather than `Ok(())`.
    let Err(host_err) = host_res else {
        panic!("wedged host must return Err surfacing abandoned worker, not clean Ok(())");
    };
    assert!(
        host_err.contains("plugged-in-screen-host") && host_err.contains("fault:"),
        "host result must report abandoned encoder worker identity: {host_err}"
    );

    let exit_elapsed = t_exit.saturating_duration_since(t_shutdown);
    assert!(
        exit_elapsed >= Duration::from_millis(1_400),
        "host must wait the ~1.5 s bounded encoder join ({exit_elapsed:?})"
    );
    assert!(
        exit_elapsed < Duration::from_millis(2_500),
        "host teardown exceeded bounded budget ({exit_elapsed:?})"
    );

    let (held_after, release_calls, release_at) = {
        let st = witness
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (
            st.held_keys.clone(),
            st.release_all_calls,
            st.first_release_all_at,
        )
    };
    assert!(
        held_after.is_empty(),
        "zero stuck keys may remain after host teardown: {held_after:?}"
    );
    assert!(release_calls >= 1, "OS release_all() must execute");
    let release_at = release_at.expect("release_all timestamp");
    let release_latency = release_at.saturating_duration_since(t_shutdown);
    assert!(
        release_latency < Duration::from_millis(450),
        "OS input release must happen immediately before encoder teardown wait (took {release_latency:?})"
    );
    assert!(
        t_exit.saturating_duration_since(release_at) >= Duration::from_millis(1_300),
        "OS input release must precede the ~1.5 s encoder join wait (gap {:?})",
        t_exit.saturating_duration_since(release_at)
    );

    assert_eq!(
        stats.abandoned_workers(),
        1,
        "stats must record the abandoned encoder worker"
    );
    assert!(
        stats.last_abandoned_worker_age_ms.load(Ordering::Acquire) >= 1_400,
        "abandoned worker age must reflect worker lifetime"
    );
    let notice = stats
        .last_abandoned_worker()
        .expect("abandoned worker notice");
    assert!(
        notice.starts_with("fault: abandoned wedged worker plugged-in-screen-host")
            && notice.contains("(age "),
        "unexpected abandoned worker notice: {notice}"
    );
    let records = stats.abandoned_worker_records();
    assert_eq!(records.len(), 1, "expected 1 fault record: {records:?}");
    assert_eq!(records[0].0, "plugged-in-screen-host");
    assert_eq!(records[0].3, "timed_out");
    assert!(records[0].1 >= Duration::from_millis(1_400));

    viewer_ctrl.close();
    viewer_media.close();
    drop(unblock_tx);
    drop((
        host_ctrl_peer,
        host_media_peer,
        viewer_ctrl_peer,
        viewer_media_peer,
    ));
}

/// F-13 Bug 12: when a detached wedged decoder thread unblocks AFTER viewer disconnect,
/// `active_presentation == false` fences it so ZERO stale `on_video_frame`,
/// `on_surface_rendered`, or `on_frame_presented` callbacks are emitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a05_wedged_viewer_decoder_unblocking_after_disconnect_emits_zero_callbacks() {
    let (transport, advert) =
        PinnedViewerTransport::bind_for_direction(LOOPBACK, ScreenDialDirection::ViewerDialsHost)
            .expect("bind viewer transport");
    let host_ctrl_peer = QuicPeer::bind_mutual_pinned(
        SocketAddr::new(LOOPBACK, 0),
        PathKind::DirectLan,
        TrafficClass::InteractiveVoice,
        BufferProfile::Input,
        advert.control_node_id,
    )
    .expect("bind host ctrl");
    let host_media_peer = QuicPeer::bind_mutual_pinned(
        SocketAddr::new(LOOPBACK, 0),
        PathKind::DirectLan,
        TrafficClass::InteractiveVideo,
        BufferProfile::Media,
        advert.media_node_id,
    )
    .expect("bind host media");

    let token = generate_session_binding_token().expect("binding token");
    let sid = "a05-viewer-post-disconnect-fence";
    let slot = Arc::new(SingleUseBindSlot::new(sid, &token).expect("bind slot"));
    let grant = ViewerSessionGrant {
        session_id: sid.into(),
        host_label: "a05-fake-host".into(),
        host_node_id: host_ctrl_peer.node_id().to_hex(),
        host_media_node_id: Some(host_media_peer.node_id().to_hex()),
        pin_scheme: PinScheme::SpkiDerSha256V2,
        direction: ScreenDialDirection::ViewerDialsHost,
        permissions: ScreenPermission::ViewOnly,
        control_candidates: vec![CandidateAddr {
            addr: host_ctrl_peer.local_addr().expect("ctrl addr"),
            kind: CandidateKind::DirectLan,
        }],
        media_candidates: vec![CandidateAddr {
            addr: host_media_peer.local_addr().expect("media addr"),
            kind: CandidateKind::DirectLan,
        }],
        session_binding_token: token,
        expires_at_unix_s: future_unix_s(),
        carrier_tier: None,
        iroh: None,
        relay: None,
        negotiated_chroma: None,
    };

    let gate = WedgedDecoderGate::new();
    let host_sink = Arc::new(RecordingViewerHost::default());
    let cfg = PinnedViewerConfig::from_grant(&grant, transport)
        .expect("viewer cfg")
        .with_decoder_factory(Arc::new(WedgedDecoderFactory {
            gate: Arc::clone(&gate),
            emit_after_unblock: true,
        }));

    let accept_task = {
        let slot = Arc::clone(&slot);
        tokio::spawn(async move {
            let (hc, hm) = tokio::join!(
                accept_pinned_leg(
                    &host_ctrl_peer,
                    BindLegRole::Control,
                    Arc::clone(&slot),
                    Duration::from_secs(8),
                ),
                accept_pinned_leg(
                    &host_media_peer,
                    BindLegRole::Media,
                    slot,
                    Duration::from_secs(8),
                ),
            );
            (
                hc.expect("accept ctrl"),
                hm.expect("accept media"),
                host_ctrl_peer,
                host_media_peer,
            )
        })
    };

    let viewer = spawn_pinned_viewer(cfg, Arc::clone(&host_sink) as Arc<dyn ScreenShareHost>);
    let (host_ctrl, host_media, _host_ctrl_peer, _host_media_peer) =
        tokio::time::timeout(Duration::from_secs(8), accept_task)
            .await
            .expect("host accept timeout")
            .expect("host accept join");

    assert!(
        wait_until(Duration::from_secs(5), || {
            host_sink.connected.load(Ordering::Acquire)
        })
        .await,
        "viewer must connect"
    );

    for pkt in synthetic_keyframe_slices() {
        host_media
            .send_raw_datagram(pkt)
            .expect("send synthetic keyframe slice");
    }
    assert!(
        wait_until(Duration::from_secs(3), || gate.is_wedged()).await,
        "decoder thread must wedge in submit()"
    );
    // Queue a FramePresented command while wedged so we also prove it is fenced after abandonment.
    viewer.frame_presented(1, now_monotonic_us());

    // Drop the viewer handle so the wedged decoder is abandoned and disconnected.
    tokio::task::spawn_blocking(move || drop(viewer))
        .await
        .expect("drop viewer");

    assert!(
        host_sink
            .disconnected_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some(),
        "viewer must finish disconnect within bound"
    );

    // Now unblock the detached decoder; it returns Ok(()) from submit() and stages both a Frame
    // and RenderedToSurface in poll(). ZERO presentation callbacks may reach `host_sink`.
    gate.unblock();
    assert!(
        wait_until(Duration::from_secs(2), || gate.is_unblocked_done()).await,
        "detached decoder must finish submit()"
    );
    tokio::time::sleep(Duration::from_millis(120)).await;

    assert_eq!(
        host_sink.video_frame_callbacks.load(Ordering::Acquire),
        0,
        "detached decoder must emit ZERO on_video_frame callbacks after disconnect"
    );
    assert_eq!(
        host_sink.surface_rendered_callbacks.load(Ordering::Acquire),
        0,
        "detached decoder must emit ZERO on_surface_rendered callbacks after disconnect"
    );
    assert_eq!(
        host_sink.frame_presented_callbacks.load(Ordering::Acquire),
        0,
        "detached decoder must emit ZERO on_frame_presented callbacks after disconnect"
    );

    host_ctrl.close();
    host_media.close();
}

/// Injector that accepts KeyDown normally, then wedges inside `release_all()` until unblocked.
struct WedgedReleaseInjector {
    key_down_seen: Arc<AtomicBool>,
    release_unblock: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

impl InputInjector for WedgedReleaseInjector {
    fn inject(&mut self, event: &InputEvent) -> Result<(), PlatformError> {
        if event.kind == InputKind::KeyDown && event.code == u16::from(KEY_A) {
            self.key_down_seen.store(true, Ordering::Release);
        }
        Ok(())
    }

    fn warp_normalized(&mut self, _norm_x: f64, _norm_y: f64) -> Result<(), PlatformError> {
        Ok(())
    }

    fn release_all(&mut self, _key_state: &mut ReceiverKeyState) -> Result<(), PlatformError> {
        if let Some(rx) = self
            .release_unblock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            let _ = rx.recv_timeout(Duration::from_secs(10));
        }
        Ok(())
    }
}

/// F-13 Bugs 6, 7, 8: when BOTH the `VO` control/input task (`plugged-in-pinned-host-input`)
/// and the capture/encode worker (`plugged-in-screen-host`) abandon during the same teardown,
/// `PinnedHostStats::abandoned_worker_records()` preserves BOTH distinct worker names and their
/// distinct spawn-based ages without overwriting a single slot.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a05_host_control_and_encoder_abandon_together_with_distinct_names_and_ages() {
    let viewer_ctrl_peer = QuicPeer::bind_client_only(
        SocketAddr::new(LOOPBACK, 0),
        TrafficClass::InteractiveVoice,
        BufferProfile::Input,
    )
    .expect("bind viewer ctrl");
    let viewer_media_peer = QuicPeer::bind_client_only(
        SocketAddr::new(LOOPBACK, 0),
        TrafficClass::InteractiveVideo,
        BufferProfile::Media,
    )
    .expect("bind viewer media");
    let host_ctrl_peer = QuicPeer::bind_mutual_pinned(
        SocketAddr::new(LOOPBACK, 0),
        PathKind::DirectLan,
        TrafficClass::InteractiveVoice,
        BufferProfile::Input,
        viewer_ctrl_peer.node_id(),
    )
    .expect("bind host ctrl");
    let host_media_peer = QuicPeer::bind_mutual_pinned(
        SocketAddr::new(LOOPBACK, 0),
        PathKind::DirectLan,
        TrafficClass::InteractiveVideo,
        BufferProfile::Media,
        viewer_media_peer.node_id(),
    )
    .expect("bind host media");

    let sid = "a05-host-dual-abandon";
    let token = generate_session_binding_token().expect("binding token");
    let slot = Arc::new(SingleUseBindSlot::new(sid, &token).expect("bind slot"));
    let ctrl_cands = [(
        host_ctrl_peer.local_addr().expect("host ctrl addr"),
        PathKind::DirectLan,
    )];
    let media_cands = [(
        host_media_peer.local_addr().expect("host media addr"),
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
            slot,
            Duration::from_secs(8),
        ),
        dial_pinned_leg(
            &viewer_ctrl_peer,
            &ctrl_cands,
            SessionRole::Input,
            host_ctrl_peer.node_id(),
            sid,
            BindLegRole::Control,
            &token,
            Duration::from_secs(8),
        ),
        dial_pinned_leg(
            &viewer_media_peer,
            &media_cands,
            SessionRole::Media,
            host_media_peer.node_id(),
            sid,
            BindLegRole::Media,
            &token,
            Duration::from_secs(8),
        ),
    );
    let host_ctrl = hc.expect("host ctrl leg");
    let host_media = hm.expect("host media leg");
    let viewer_ctrl = vc.expect("viewer ctrl leg").0;
    let viewer_media = vm.expect("viewer media leg").0;

    // Spawn the wedged encoder worker BEFORE starting the host streamer so its actual age is
    // measurably greater than the control task's age.
    let (enc_started_tx, enc_started_rx) = std::sync::mpsc::channel::<()>();
    let (enc_unblock_tx, enc_unblock_rx) = std::sync::mpsc::channel::<()>();
    let prestarted =
        PrestartedMonitorCapture::from_test_worker(HostSourceMode::Synthetic, move || {
            let _ = enc_started_tx.send(());
            let _ = enc_unblock_rx.recv_timeout(Duration::from_secs(10));
        })
        .expect("spawn wedged prestarted worker");
    enc_started_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("wedged encoder started");
    tokio::time::sleep(Duration::from_millis(160)).await;

    let key_down_seen = Arc::new(AtomicBool::new(false));
    let (inj_unblock_tx, inj_unblock_rx) = std::sync::mpsc::channel::<()>();
    let stats = Arc::new(PinnedHostStats::new());
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let cfg = PinnedHostConfig {
        recovery: None,
        control_session: LegSession::from(host_ctrl),
        media_session: LegSession::from(host_media),
        source: HostSourceMode::Synthetic,
        permissions: ScreenPermission::Interactive,
        seat_lease: None,
        use_noop_injector: false,
        custom_injector: Some(Box::new(WedgedReleaseInjector {
            key_down_seen: Arc::clone(&key_down_seen),
            release_unblock: Mutex::new(Some(inj_unblock_rx)),
        })),
        telemetry: None,
        shutdown: shutdown_rx,
        stats: Arc::clone(&stats),
        power: None,
        physical_wake_policy: PhysicalWakePolicy::default(),
        network: None,
        control_peer: None,
        media_peer: None,
        cursor_owner: None,
        cursor_sampler: Some(Arc::new(UnsupportedCursorSampler)),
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

    let host_task = tokio::spawn(run_pinned_host_streamer_prestarted(cfg, Some(prestarted)));

    viewer_ctrl
        .send_raw_datagram(encode_clkp())
        .expect("send CLKP");
    let key_down = InputEvent::new(
        1,
        now_monotonic_us(),
        InputKind::KeyDown,
        u16::from(KEY_A),
        1,
        0,
    );
    viewer_ctrl
        .send_raw_datagram(encode_piin(&key_down))
        .expect("send PIIN KeyDown");
    assert!(
        wait_until(Duration::from_secs(3), || {
            key_down_seen.load(Ordering::Acquire)
        })
        .await,
        "injector must observe KeyDown"
    );
    tokio::time::sleep(Duration::from_millis(40)).await;

    let t_shutdown = Instant::now();
    let _ = shutdown_tx.send(true);
    let host_res = tokio::time::timeout(Duration::from_secs(5), host_task)
        .await
        .expect("dual-abandoned host teardown must remain bounded")
        .expect("host task join");
    let elapsed = t_shutdown.elapsed();
    assert!(
        elapsed < Duration::from_millis(3_500),
        "dual-abandoned host teardown overran bound ({elapsed:?})"
    );

    let Err(host_err) = host_res else {
        panic!("dual-abandoned host must return Err, not Ok(())");
    };
    assert!(
        host_err.contains("plugged-in-pinned-host-input")
            && host_err.contains("plugged-in-screen-host"),
        "host error must contain BOTH abandoned worker names: {host_err}"
    );
    assert_eq!(
        stats.abandoned_workers(),
        2,
        "stats must count BOTH abandoned workers"
    );
    let records = stats.abandoned_worker_records();
    assert_eq!(records.len(), 2, "expected 2 fault records: {records:?}");

    let ctrl_rec = records
        .iter()
        .find(|r| r.0 == "plugged-in-pinned-host-input")
        .expect("control worker record");
    let enc_rec = records
        .iter()
        .find(|r| r.0 == "plugged-in-screen-host")
        .expect("encoder worker record");
    assert_eq!(ctrl_rec.3, "timed_out");
    assert_eq!(enc_rec.3, "timed_out");
    assert!(
        enc_rec.1 > ctrl_rec.1 + Duration::from_millis(1_000),
        "encoder age ({:?}) must distinctly exceed control age ({:?}) reflecting both earlier spawn and later join",
        enc_rec.1,
        ctrl_rec.1
    );

    viewer_ctrl.close();
    viewer_media.close();
    drop(inj_unblock_tx);
    drop(enc_unblock_tx);
    drop((
        host_ctrl_peer,
        host_media_peer,
        viewer_ctrl_peer,
        viewer_media_peer,
    ));
}
