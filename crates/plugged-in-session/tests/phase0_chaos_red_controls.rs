//! Phase 0 chaos harness primitives and calibrated red control for F-06 (C2: stuck held key
//! when `PIIN KeyUp` datagrams are dropped while live `VACK`/`CLKP` traffic continues refreshing
//! `ReceiverKeyState::on_keepalive`).
//!
//! # Components
//! 1. [`WitnessInjector`] / [`WitnessOsState`]: independent OS key-state ground-truth oracle
//!    implementing [`InputInjector`], decoupled from `ReceiverKeyState` and host logs.
//! 2. [`SelectiveDropSession`]: deterministic directional datagram filter wrapping any
//!    [`TransportSession`] (defaulting to [`SimSession`]) with a `Fn(&[u8]) -> bool` drop
//!    predicate, arm/disarm switch, and `dropped_count: Arc<AtomicU64>` fault-injection witness.
//! 3. [`drop_piin_key_up_only`]: drops only `PIIN` `InputKind::KeyUp` datagrams while passing
//!    `KeyDown`, `VACK`, `CLKP`, `SYNC`, and `RDY0` untouched.
//!
//! # Hardware-encoder note (headless Boat vs AMD 780M Linux / macOS)
//! - **GPU-free (pure `SimSession`, runs headless on Boat, Linux, and macOS):**
//!   - [`phase0_unfired_drop_filter_is_detectable_as_unknown`]
//! - **Requires a hardware encoder (`/dev/dri/renderD128` VA-API on Linux, VideoToolbox on macOS):**
//!   - [`phase0_healthy_control_key_up_delivered_releases_cleanly`]
//!   - [`phase0_red_f06_selective_key_up_drop_with_live_vack_must_release_within_1s`]
//!
//! Why: `PinnedHostConfig` takes concrete `LegSession` (`Quinn(PeerSession)` / `Iroh`), and
//! `run_pinned_host_streamer` spawns `ctrl_task` alongside `run_pinned_blocking_encoder`, which
//! requires `/dev/dri/renderD128` on Linux (`LinuxVaapiHevcEncoder`) and terminates `ctrl_task`
//! immediately when the render node is absent. Keeping Phase 0 strictly free of production edits,
//! the live tests exercise the real production `run_pinned_host_streamer` over loopback `QuicPeer`
//! with `SelectiveDropSession<PeerSession>` on the viewer's `VO` egress and `WitnessInjector` as
//! `custom_injector`.
#![cfg(any(target_os = "macos", target_os = "linux"))]

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use plugged_in_media::now_monotonic_us;
use plugged_in_platform::{
    BufferProfile, InputInjector, PhysicalWakePolicy, PlatformError, TrafficClass,
};
use plugged_in_protocol::hid::KEY_A;
use plugged_in_protocol::{
    ControlMessage, INPUT_EVENT_WIRE_LEN, InputEvent, InputKind, KeyTransition, NetworkPath,
    ReceiverKeyState, ScreenPermission, VideoAckData,
};
use plugged_in_session::{
    BindLegRole, HostSourceMode, LegSession, PinnedHostConfig, PinnedHostStats, SingleUseBindSlot,
    VtDataRateLimitsMode, accept_pinned_leg, dial_pinned_leg, generate_session_binding_token,
    run_pinned_host_streamer,
};
use plugged_in_transport::{
    BulkTransferStats, NetProfile, PathKind, PeerSession, PerPathBulkYielder, QuicPeer,
    SessionRole, SimSession, TransportError, TransportSession, TransportStats,
};

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const MAGIC_PIIN: [u8; 4] = *b"PIIN";
const MAGIC_VACK: [u8; 4] = *b"VACK";
const MAGIC_VCFG: [u8; 4] = *b"VCFG";
const MAGIC_CLKP: [u8; 4] = *b"CLKP";
const MAGIC_SYNC: [u8; 4] = *b"SYNC";
const MAGIC_RDY0: [u8; 4] = *b"RDY0";
const PINNED_INPUT_WIRE_LEN: usize = 4 + INPUT_EVENT_WIRE_LEN;

/// Whether this host can run `run_pinned_host_streamer` with `HostSourceMode::Synthetic`.
#[cfg(target_os = "linux")]
fn has_hardware_encoder() -> bool {
    std::path::Path::new("/dev/dri/renderD128").exists()
}

#[cfg(target_os = "macos")]
fn has_hardware_encoder() -> bool {
    true
}

// ---------------------------------------------------------------------------
// 1. Independent OS Key-State Witness (`WitnessInjector`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WitnessEvent {
    KeyDown { code: u16, seq: u64 },
    KeyUp { code: u16, seq: u64 },
    MouseButton { button: u16, down: bool, seq: u64 },
    ReleaseAll,
}

#[derive(Debug, Default)]
struct WitnessOsState {
    held_keys: BTreeSet<u16>,
    held_buttons: BTreeSet<u16>,
    events_seen: Vec<WitnessEvent>,
    release_all_calls: u64,
}

/// Independent ground-truth OS input witness.
///
/// Records every actual `KeyDown`, `KeyUp`, `MouseButton`, and `ReleaseAll` delivered to the
/// host's `InputInjector` boundary without trusting `ReceiverKeyState` or host logs.
struct WitnessInjector(Arc<Mutex<WitnessOsState>>);

impl InputInjector for WitnessInjector {
    fn inject(&mut self, event: &InputEvent) -> Result<(), PlatformError> {
        let mut state = self.0.lock().expect("witness os state lock");
        match event.kind {
            InputKind::KeyDown => {
                state.held_keys.insert(event.code);
                state.events_seen.push(WitnessEvent::KeyDown {
                    code: event.code,
                    seq: event.seq,
                });
            }
            InputKind::KeyUp => {
                state.held_keys.remove(&event.code);
                state.events_seen.push(WitnessEvent::KeyUp {
                    code: event.code,
                    seq: event.seq,
                });
            }
            InputKind::MouseButton => {
                let down = event.val_a != 0;
                if down {
                    state.held_buttons.insert(event.code);
                } else {
                    state.held_buttons.remove(&event.code);
                }
                state.events_seen.push(WitnessEvent::MouseButton {
                    button: event.code,
                    down,
                    seq: event.seq,
                });
            }
            InputKind::ReleaseAll => {
                state.held_keys.clear();
                state.held_buttons.clear();
                state.events_seen.push(WitnessEvent::ReleaseAll);
            }
            _ => {}
        }
        Ok(())
    }

    fn warp_normalized(&mut self, _norm_x: f64, _norm_y: f64) -> Result<(), PlatformError> {
        Ok(())
    }

    fn release_all(&mut self, key_state: &mut ReceiverKeyState) -> Result<(), PlatformError> {
        let mut released = Vec::new();
        key_state.release_all(|tr| match tr {
            KeyTransition::KeyUp(hid) => released.push(WitnessEvent::KeyUp {
                code: u16::from(hid),
                seq: 0,
            }),
            KeyTransition::ButtonUp(btn) => released.push(WitnessEvent::MouseButton {
                button: u16::from(btn),
                down: false,
                seq: 0,
            }),
            KeyTransition::KeyDown(_) | KeyTransition::ButtonDown(_) => {}
        });
        let mut state = self.0.lock().expect("witness os state lock");
        for ev in released {
            match ev {
                WitnessEvent::KeyUp { code, .. } => {
                    state.held_keys.remove(&code);
                }
                WitnessEvent::MouseButton {
                    button,
                    down: false,
                    ..
                } => {
                    state.held_buttons.remove(&button);
                }
                WitnessEvent::KeyDown { .. }
                | WitnessEvent::MouseButton { down: true, .. }
                | WitnessEvent::ReleaseAll => {}
            }
            state.events_seen.push(ev);
        }
        state.release_all_calls += 1;
        state.events_seen.push(WitnessEvent::ReleaseAll);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 2. Deterministic Directional Datagram Filter (`SelectiveDropSession`)
// ---------------------------------------------------------------------------

type DatagramPredicate = Arc<dyn Fn(&[u8]) -> bool + Send + Sync>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DropDirection {
    /// Drop matching datagrams on `send_raw_datagram` / `send_input_datagram` (viewer -> host).
    Outbound,
    /// Drop matching datagrams on `recv_raw_datagram` / `recv_input_datagram` (host ingress).
    Inbound,
}

/// Deterministic directional datagram drop filter implementing [`TransportSession`].
///
/// Defaults to wrapping [`SimSession`] for headless simulation tests, and also wraps
/// [`PeerSession`] so viewer -> host fault injection can drive the live `run_pinned_host_streamer`.
#[derive(Clone)]
struct SelectiveDropSession<S = SimSession> {
    inner: S,
    direction: DropDirection,
    drop_predicate: DatagramPredicate,
    armed: Arc<AtomicBool>,
    dropped_count: Arc<AtomicU64>,
}

impl<S> SelectiveDropSession<S> {
    fn outbound(inner: S, predicate: impl Fn(&[u8]) -> bool + Send + Sync + 'static) -> Self {
        Self {
            inner,
            direction: DropDirection::Outbound,
            drop_predicate: Arc::new(predicate),
            armed: Arc::new(AtomicBool::new(true)),
            dropped_count: Arc::new(AtomicU64::new(0)),
        }
    }

    fn inbound(inner: S, predicate: impl Fn(&[u8]) -> bool + Send + Sync + 'static) -> Self {
        Self {
            inner,
            direction: DropDirection::Inbound,
            drop_predicate: Arc::new(predicate),
            armed: Arc::new(AtomicBool::new(true)),
            dropped_count: Arc::new(AtomicU64::new(0)),
        }
    }

    fn set_armed(&self, armed: bool) {
        self.armed.store(armed, Ordering::Release);
    }

    fn dropped_count(&self) -> u64 {
        self.dropped_count.load(Ordering::Acquire)
    }

    fn dropped_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.dropped_count)
    }

    fn should_drop(&self, dgram: &[u8]) -> bool {
        self.armed.load(Ordering::Acquire) && (self.drop_predicate)(dgram)
    }
}

impl<S: TransportSession> TransportSession for SelectiveDropSession<S> {
    fn remote_addr(&self) -> SocketAddr {
        self.inner.remote_addr()
    }

    fn rtt(&self) -> Duration {
        self.inner.rtt()
    }

    fn max_datagram_size(&self) -> Option<usize> {
        self.inner.max_datagram_size()
    }

    fn datagram_send_buffer_space(&self) -> usize {
        self.inner.datagram_send_buffer_space()
    }

    fn stats(&self) -> TransportStats {
        self.inner.stats()
    }

    fn network_path(&self) -> NetworkPath {
        self.inner.network_path()
    }

    fn send_raw_datagram(&self, payload: Bytes) -> Result<(), TransportError> {
        if self.direction == DropDirection::Outbound && self.should_drop(&payload) {
            self.dropped_count.fetch_add(1, Ordering::AcqRel);
            return Ok(());
        }
        self.inner.send_raw_datagram(payload)
    }

    async fn recv_raw_datagram(&self) -> Result<Bytes, TransportError> {
        loop {
            let dgram = self.inner.recv_raw_datagram().await?;
            if self.direction == DropDirection::Inbound && self.should_drop(&dgram) {
                self.dropped_count.fetch_add(1, Ordering::AcqRel);
                continue;
            }
            return Ok(dgram);
        }
    }

    fn send_input_datagram(&self, event: &InputEvent) -> Result<(), TransportError> {
        if self.direction == DropDirection::Outbound {
            let mut buf = [0u8; INPUT_EVENT_WIRE_LEN];
            event.encode(&mut buf);
            if self.should_drop(&buf) {
                self.dropped_count.fetch_add(1, Ordering::AcqRel);
                return Ok(());
            }
        }
        self.inner.send_input_datagram(event)
    }

    async fn recv_input_datagram(&self) -> Result<InputEvent, TransportError> {
        if self.direction == DropDirection::Inbound {
            let bytes = self.recv_raw_datagram().await?;
            return InputEvent::decode(&bytes).ok_or(TransportError::InvalidDatagram);
        }
        self.inner.recv_input_datagram().await
    }

    async fn send_control(&self, msg: &ControlMessage) -> Result<(), TransportError> {
        self.inner.send_control(msg).await
    }

    async fn recv_control(&self) -> Result<ControlMessage, TransportError> {
        self.inner.recv_control().await
    }

    async fn send_clipboard_bulk(
        &self,
        offer_id: u64,
        mime_type: &str,
        data: &[u8],
    ) -> Result<(), TransportError> {
        self.inner
            .send_clipboard_bulk(offer_id, mime_type, data)
            .await
    }

    async fn send_clipboard_bulk_paced(
        &self,
        offer_id: u64,
        mime_type: &str,
        data: &[u8],
        yielder: &mut PerPathBulkYielder,
    ) -> Result<BulkTransferStats, TransportError> {
        self.inner
            .send_clipboard_bulk_paced(offer_id, mime_type, data, yielder)
            .await
    }

    async fn recv_clipboard_bulk(&self) -> Result<(u64, String, Vec<u8>), TransportError> {
        self.inner.recv_clipboard_bulk().await
    }

    fn close(&self) {
        self.inner.close();
    }

    async fn closed(&self) {
        self.inner.closed().await;
    }

    fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }
}

/// Predicate matching only pinned `PIIN` `InputKind::KeyUp` datagrams.
///
/// Passes `KeyDown`, `MouseButton`, `ReleaseAll`, `VACK`, `CLKP`, `SYNC`, and `RDY0` untouched.
fn drop_piin_key_up_only(dgram: &[u8]) -> bool {
    if dgram.len() != PINNED_INPUT_WIRE_LEN || dgram[0..4] != MAGIC_PIIN {
        return false;
    }
    InputEvent::decode(&dgram[4..]).is_some_and(|ev| ev.kind == InputKind::KeyUp)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FaultTrialVerdict {
    Pass,
    Fail,
    /// The injected fault never fired (`dropped_count < expected_min_drops`), so the trial is
    /// inconclusive and must never be counted as a pass.
    Unknown,
}

fn classify_fault_trial(
    dropped_count: u64,
    expected_min_drops: u64,
    invariant_held: bool,
) -> FaultTrialVerdict {
    if dropped_count < expected_min_drops {
        FaultTrialVerdict::Unknown
    } else if invariant_held {
        FaultTrialVerdict::Pass
    } else {
        FaultTrialVerdict::Fail
    }
}

// ---------------------------------------------------------------------------
// Wire encoding and loopback rig helpers
// ---------------------------------------------------------------------------

fn encode_piin(ev: &InputEvent) -> Bytes {
    let mut wire = [0u8; PINNED_INPUT_WIRE_LEN];
    wire[0..4].copy_from_slice(&MAGIC_PIIN);
    let mut body = [0u8; INPUT_EVENT_WIRE_LEN];
    ev.encode(&mut body);
    wire[4..].copy_from_slice(&body);
    Bytes::copy_from_slice(&wire)
}

fn send_piin_redundant<S: TransportSession>(session: &S, ev: &InputEvent) {
    let pkt = encode_piin(ev);
    let copies = match ev.kind {
        InputKind::KeyDown | InputKind::KeyUp | InputKind::MouseButton => 2,
        InputKind::ReleaseAll => 3,
        _ => 1,
    };
    for _ in 0..copies {
        session
            .send_raw_datagram(pkt.clone())
            .expect("send PIIN datagram");
    }
}

fn encode_clkp(tx_us: u64) -> Bytes {
    let mut ping = [0u8; 12];
    ping[0..4].copy_from_slice(&MAGIC_CLKP);
    ping[4..12].copy_from_slice(&tx_us.to_le_bytes());
    Bytes::copy_from_slice(&ping)
}

fn encode_vack(ack: &VideoAckData) -> Bytes {
    let payload = ControlMessage::VideoAck(*ack)
        .to_bytes()
        .expect("serialize ControlMessage::VideoAck");
    let mut wire = Vec::with_capacity(4 + payload.len());
    wire.extend_from_slice(&MAGIC_VACK);
    wire.extend_from_slice(&payload);
    Bytes::from(wire)
}

struct LoopbackRig {
    viewer_ctrl: PeerSession,
    viewer_media: PeerSession,
    host_ctrl: PeerSession,
    host_media: PeerSession,
    peers: Vec<QuicPeer>,
}

async fn bound_loopback_legs(sid: &str) -> LoopbackRig {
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
            Arc::clone(&slot),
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
    LoopbackRig {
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

fn interactive_host_cfg(
    control: LegSession,
    media: LegSession,
    witness: Arc<Mutex<WitnessOsState>>,
    shutdown: tokio::sync::watch::Receiver<bool>,
    stats: Arc<PinnedHostStats>,
) -> PinnedHostConfig {
    PinnedHostConfig {
        control_session: control,
        media_session: media,
        source: HostSourceMode::Synthetic,
        permissions: ScreenPermission::Interactive,
        seat_lease: None,
        use_noop_injector: false,
        custom_injector: Some(Box::new(WitnessInjector(witness))),
        telemetry: None,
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
        bulk_workload: None,
        target_bitrate_kbps: Some(8_000),
        high_entropy_synthetic: false,
        vt_data_rate_limits_mode: VtDataRateLimitsMode::Off,
        receiver_video_capability: None,
        relay_clamp: None,
        diagnostics_stress: false,
        iroh_rig: None,
    }
}

fn spawn_viewer_drains(
    viewer_ctrl: PeerSession,
    viewer_media: PeerSession,
    stop: Arc<AtomicBool>,
    observed_stream_gen: Arc<AtomicU32>,
) -> (tokio::task::JoinHandle<()>, tokio::task::JoinHandle<()>) {
    let stop_ctrl = Arc::clone(&stop);
    let ctrl_drain = tokio::spawn(async move {
        while !stop_ctrl.load(Ordering::Relaxed) {
            let Ok(dgram) = viewer_ctrl.recv_raw_datagram().await else {
                break;
            };
            if dgram.len() > 4
                && dgram[0..4] == MAGIC_VCFG
                && let Ok(ControlMessage::VideoStreamConfig { stream_gen, .. }) =
                    ControlMessage::from_bytes(&dgram[4..])
                && stream_gen > 0
            {
                observed_stream_gen.store(stream_gen, Ordering::Release);
            }
        }
    });
    let media_drain = tokio::spawn(async move {
        while !stop.load(Ordering::Relaxed) {
            if viewer_media.recv_raw_datagram().await.is_err() {
                break;
            }
        }
    });
    (ctrl_drain, media_drain)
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

async fn wait_for_host_ready(
    viewer_ctrl: &impl TransportSession,
    stats: &PinnedHostStats,
    host: &tokio::task::JoinHandle<Result<(), String>>,
) {
    let start = Instant::now();
    let timeout = Duration::from_secs(8);
    let mut last_ping: Option<Instant> = None;
    while start.elapsed() < timeout {
        assert!(
            !host.is_finished(),
            "pinned host exited prematurely during startup before streaming frames"
        );
        if stats.frames_sent() >= 1 {
            return;
        }
        if last_ping.is_none_or(|t| t.elapsed() >= Duration::from_millis(100)) {
            viewer_ctrl
                .send_raw_datagram(encode_clkp(now_monotonic_us()))
                .expect("send startup CLKP");
            last_ping = Some(Instant::now());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!(
        "pinned host did not produce a synthetic frame within {timeout:?} (frames_sent={}, control_packets_rx={})",
        stats.frames_sent(),
        stats.control_packets_rx()
    );
}

// ---------------------------------------------------------------------------
// 3. Three Calibrated Phase 0 Tests
// ---------------------------------------------------------------------------

/// Healthy control: delivers `PIIN KeyDown(KEY_A)` (seq 1) followed by `PIIN KeyUp(KEY_A)` (seq 2)
/// to the live `run_pinned_host_streamer` and asserts `WitnessOsState` saw the press and the exact
/// seq-2 `KeyUp` release (not a seq-0 deadman watchdog release) while the host remained alive.
///
/// Requires a hardware encoder (`/dev/dri/renderD128` on Linux, VideoToolbox on macOS); explicitly
/// ignored in headless CI so it never reports a false green without exercising the host.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "Requires hardware encoder (/dev/dri/renderD128 on Linux or VideoToolbox on macOS); run with --ignored on GPU host or macOS"]
async fn phase0_healthy_control_key_up_delivered_releases_cleanly() {
    assert!(
        has_hardware_encoder(),
        "healthy hardware control requires a hardware encoder (/dev/dri/renderD128 on Linux or VideoToolbox on macOS); refusing to skip as a false green"
    );

    let rig = bound_loopback_legs("scr-p0-healthy").await;
    let witness = Arc::new(Mutex::new(WitnessOsState::default()));
    let stats = Arc::new(PinnedHostStats::new());
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let host = tokio::spawn(run_pinned_host_streamer(interactive_host_cfg(
        LegSession::from(rig.host_ctrl.clone()),
        LegSession::from(rig.host_media.clone()),
        Arc::clone(&witness),
        shutdown_rx,
        Arc::clone(&stats),
    )));

    let stop_drains = Arc::new(AtomicBool::new(false));
    let observed_stream_gen = Arc::new(AtomicU32::new(0));
    let (ctrl_drain, media_drain) = spawn_viewer_drains(
        rig.viewer_ctrl.clone(),
        rig.viewer_media.clone(),
        Arc::clone(&stop_drains),
        Arc::clone(&observed_stream_gen),
    );

    let filtered_viewer_ctrl =
        SelectiveDropSession::outbound(rig.viewer_ctrl.clone(), drop_piin_key_up_only);
    filtered_viewer_ctrl.set_armed(false);

    wait_for_host_ready(&filtered_viewer_ctrl, &stats, &host).await;

    let key_a = u16::from(KEY_A);
    let down = InputEvent::new(1, now_monotonic_us(), InputKind::KeyDown, key_a, 1, 0);
    send_piin_redundant(&filtered_viewer_ctrl, &down);
    assert!(
        wait_until(Duration::from_secs(2), || {
            witness
                .lock()
                .expect("witness lock")
                .held_keys
                .contains(&key_a)
        })
        .await,
        "WitnessOsState must observe KEY_A held after PIIN KeyDown"
    );

    let up = InputEvent::new(2, now_monotonic_us(), InputKind::KeyUp, key_a, 0, 0);
    send_piin_redundant(&filtered_viewer_ctrl, &up);
    assert!(
        wait_until(Duration::from_secs(2), || {
            witness.lock().expect("witness lock").held_keys.is_empty()
        })
        .await,
        "WitnessOsState must return to 0 held keys after PIIN KeyUp"
    );

    let host_still_alive = !host.is_finished();
    let (held_keys, events_seen, release_all_calls) = {
        let state = witness.lock().expect("witness lock");
        (
            state.held_keys.clone(),
            state.events_seen.clone(),
            state.release_all_calls,
        )
    };
    let dropped = filtered_viewer_ctrl.dropped_count();

    stop_drains.store(true, Ordering::Relaxed);
    let _ = shutdown_tx.send(true);
    let host_res = tokio::time::timeout(Duration::from_secs(5), host)
        .await
        .expect("host exit timeout")
        .expect("host join");
    ctrl_drain.abort();
    media_drain.abort();
    for p in &rig.peers {
        p.close();
    }

    assert!(host_res.is_ok(), "host exited with error: {host_res:?}");
    assert!(
        host_still_alive,
        "host must remain alive through healthy KeyDown/KeyUp cycle"
    );
    assert_eq!(dropped, 0, "disarmed filter must drop 0 datagrams");
    assert!(
        held_keys.is_empty(),
        "healthy KeyUp must leave 0 held keys, got {held_keys:?}"
    );
    assert_eq!(
        release_all_calls, 0,
        "healthy release must come from PIIN KeyUp, not ReleaseAll/teardown"
    );
    assert!(
        events_seen.contains(&WitnessEvent::KeyDown {
            code: key_a,
            seq: 1,
        }) && events_seen.contains(&WitnessEvent::KeyUp {
            code: key_a,
            seq: 2,
        }),
        "WitnessOsState must record explicit KeyDown(seq=1) and KeyUp(seq=2), not a seq=0 watchdog release; saw {events_seen:?}"
    );
}

/// GPU-free (`SimSession`) harness calibration:
/// 1. Installing [`SelectiveDropSession`] with a predicate that never matches leaves
///    `dropped_count == 0`, which [`classify_fault_trial`] classifies as [`FaultTrialVerdict::Unknown`]
///    so an unfired fault can never masquerade as a green pass.
/// 2. [`drop_piin_key_up_only`] drops only `PIIN KeyUp` datagrams while passing `PIIN KeyDown`,
///    `VACK`, `CLKP`, `SYNC`, and `RDY0` untouched in both `Inbound` and `Outbound` directions.
/// 3. [`WitnessInjector`] independently tracks `KeyDown`, `KeyUp`, `MouseButton`, and `ReleaseAll`.
#[tokio::test]
async fn phase0_unfired_drop_filter_is_detectable_as_unknown() {
    let key_a = u16::from(KEY_A);
    let key_down = encode_piin(&InputEvent::new(1, 100, InputKind::KeyDown, key_a, 1, 0));
    let key_up = encode_piin(&InputEvent::new(2, 200, InputKind::KeyUp, key_a, 0, 0));
    let vack = encode_vack(&VideoAckData {
        stream_gen: 1,
        ack_seq: 1,
        last_decoded_frame: 10,
        last_presented_frame: 10,
        ..VideoAckData::default()
    });
    let clkp = encode_clkp(300);
    let sync = Bytes::copy_from_slice(&MAGIC_SYNC);
    let rdy0 = Bytes::copy_from_slice(&MAGIC_RDY0);

    // Part 1: predicate that never matches -> dropped_count == 0 -> Unknown verdict.
    let (viewer_sim, host_sim) = SimSession::pair(NetProfile::LAN_CLEAN, 0xF06_0001);
    let filtered_host = SelectiveDropSession::inbound(host_sim, |_dgram| false);
    let drop_witness = filtered_host.dropped_counter();

    let sent_all = [
        key_down.clone(),
        key_up.clone(),
        key_up.clone(),
        vack.clone(),
        clkp.clone(),
        sync.clone(),
        rdy0.clone(),
    ];
    for dgram in &sent_all {
        viewer_sim
            .send_raw_datagram(dgram.clone())
            .expect("send over SimSession");
    }
    let mut received = Vec::with_capacity(sent_all.len());
    for _ in 0..sent_all.len() {
        let got = tokio::time::timeout(Duration::from_secs(1), filtered_host.recv_raw_datagram())
            .await
            .expect("recv timeout")
            .expect("recv datagram");
        received.push(got);
    }
    assert_eq!(received, sent_all);
    assert_eq!(filtered_host.dropped_count(), 0);
    assert_eq!(drop_witness.load(Ordering::Acquire), 0);
    assert_eq!(
        classify_fault_trial(filtered_host.dropped_count(), 2, true),
        FaultTrialVerdict::Unknown,
        "an unfired fault must be classified as Unknown, never Pass"
    );

    // Part 2: `drop_piin_key_up_only` drops only the two `PIIN KeyUp` copies while passing every
    // other control/input datagram untouched.
    let (viewer_sim2, host_sim2) = SimSession::pair(NetProfile::LAN_CLEAN, 0xF06_0002);
    let filtered_viewer = SelectiveDropSession::outbound(viewer_sim2, drop_piin_key_up_only);
    for dgram in &sent_all {
        filtered_viewer
            .send_raw_datagram(dgram.clone())
            .expect("send via outbound filter");
    }
    assert_eq!(
        filtered_viewer.dropped_count(),
        2,
        "only the two PIIN KeyUp copies must be dropped"
    );
    let expected_passed = [key_down, vack, clkp, sync, rdy0];
    let mut passed = Vec::with_capacity(expected_passed.len());
    for _ in 0..expected_passed.len() {
        let got = tokio::time::timeout(Duration::from_secs(1), host_sim2.recv_raw_datagram())
            .await
            .expect("recv passed timeout")
            .expect("recv passed datagram");
        passed.push(got);
    }
    assert_eq!(passed, expected_passed);
    assert_eq!(classify_fault_trial(2, 2, true), FaultTrialVerdict::Pass);
    assert_eq!(classify_fault_trial(2, 2, false), FaultTrialVerdict::Fail);

    // Part 3: verify independent `WitnessInjector` tracking (including divergent-state proof
    // that mutating `ReceiverKeyState` without injecting releases leaves the OS witness held).
    let witness_state = Arc::new(Mutex::new(WitnessOsState::default()));
    let mut injector = WitnessInjector(Arc::clone(&witness_state));
    let mut key_state = ReceiverKeyState::default();
    let press_a = InputEvent::new(1, 10, InputKind::KeyDown, key_a, 1, 0);
    let btn_down = InputEvent::new(2, 20, InputKind::MouseButton, 1, 1, 0);
    assert!(key_state.on_key_down(KEY_A, 10).is_some());
    injector.inject(&press_a).expect("inject KeyDown");
    assert!(key_state.on_button(1, true, 20).is_some());
    injector.inject(&btn_down).expect("inject MouseButton down");
    // Divergent-state calibration: clearing ReceiverKeyState locally must NOT clear WitnessOsState.
    let mut orphan_state = ReceiverKeyState::default();
    let _ = orphan_state.on_key_down(KEY_A, 10);
    orphan_state.release_all(|_| {});
    {
        let g = witness_state.lock().expect("witness lock");
        assert!(
            g.held_keys.contains(&key_a),
            "WitnessOsState must stay held when ReceiverKeyState clears without injecting"
        );
        assert!(g.held_buttons.contains(&1));
    }
    injector.release_all(&mut key_state).expect("release_all");
    {
        let g = witness_state.lock().expect("witness lock");
        assert!(g.held_keys.is_empty());
        assert!(g.held_buttons.is_empty());
        assert_eq!(g.release_all_calls, 1);
        assert!(g.events_seen.contains(&WitnessEvent::KeyDown {
            code: key_a,
            seq: 1,
        }));
        assert!(g.events_seen.contains(&WitnessEvent::KeyUp {
            code: key_a,
            seq: 0,
        }));
        assert!(g.events_seen.contains(&WitnessEvent::MouseButton {
            button: 1,
            down: true,
            seq: 2,
        }));
        assert!(g.events_seen.contains(&WitnessEvent::MouseButton {
            button: 1,
            down: false,
            seq: 0,
        }));
        assert!(g.events_seen.contains(&WitnessEvent::ReleaseAll));
    }
}

/// Calibrated Phase 0 red control for F-06 (C2).
///
/// 1. Waits for host startup and captures the live `stream_gen` from host `VCFG`.
/// 2. Delivers `PIIN KeyDown(KEY_A)` (seq 1) and confirms `WitnessOsState` holds `KEY_A`.
/// 3. Arms `drop_piin_key_up_only` and sends two copies of `PIIN KeyUp(KEY_A)` (seq 2).
/// 4. Sends **VACK-only** traffic (using the real `VCFG` generation) every 150 ms for 1.5 s
///    (past the 750 ms deadman timeout) and verifies sustained host reception.
/// 5. Classifies via [`classify_fault_trial`] (preserving `Unknown` if fewer than 2 drops fired)
///    and asserts `WitnessOsState.held_keys.is_empty()` within 1.0 s while the host stays alive.
///
/// On current `5838610`, this MUST FAIL (`red`) with the exact pinned panic reason because
/// `VACK` keeps calling `key_state.on_keepalive(rx_us)` in `pinned/host.rs`, leaving `KEY_A`
/// stuck held indefinitely. Remove `#[should_panic]` (and promote to hardware CI) in Phase 1.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "Phase 0 red control for F-06 (C2): requires hardware encoder; flips green in Phase 1"]
#[should_panic(expected = "F-06 (C2) red control: KEY_A remained stuck held")]
async fn phase0_red_f06_selective_key_up_drop_with_live_vack_must_release_within_1s() {
    assert!(
        has_hardware_encoder(),
        "F-06 red control exercises live run_pinned_host_streamer and requires a hardware encoder (/dev/dri/renderD128 on Linux or VideoToolbox on macOS); refusing to skip as a false green"
    );

    let rig = bound_loopback_legs("scr-p0-red-f06").await;
    let witness = Arc::new(Mutex::new(WitnessOsState::default()));
    let stats = Arc::new(PinnedHostStats::new());
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let host = tokio::spawn(run_pinned_host_streamer(interactive_host_cfg(
        LegSession::from(rig.host_ctrl.clone()),
        LegSession::from(rig.host_media.clone()),
        Arc::clone(&witness),
        shutdown_rx,
        Arc::clone(&stats),
    )));

    let stop_drains = Arc::new(AtomicBool::new(false));
    let observed_stream_gen = Arc::new(AtomicU32::new(0));
    let (ctrl_drain, media_drain) = spawn_viewer_drains(
        rig.viewer_ctrl.clone(),
        rig.viewer_media.clone(),
        Arc::clone(&stop_drains),
        Arc::clone(&observed_stream_gen),
    );

    let filtered_viewer_ctrl =
        SelectiveDropSession::outbound(rig.viewer_ctrl.clone(), drop_piin_key_up_only);
    filtered_viewer_ctrl.set_armed(false);

    wait_for_host_ready(&filtered_viewer_ctrl, &stats, &host).await;
    assert!(
        wait_until(Duration::from_secs(2), || {
            observed_stream_gen.load(Ordering::Acquire) > 0
        })
        .await,
        "unknown: viewer did not receive VCFG stream_gen from host"
    );
    let live_stream_gen = observed_stream_gen.load(Ordering::Acquire);

    let key_a = u16::from(KEY_A);
    let down = InputEvent::new(1, now_monotonic_us(), InputKind::KeyDown, key_a, 1, 0);
    send_piin_redundant(&filtered_viewer_ctrl, &down);
    assert!(
        wait_until(Duration::from_secs(2), || {
            witness
                .lock()
                .expect("witness lock")
                .held_keys
                .contains(&key_a)
        })
        .await,
        "WitnessOsState must confirm KEY_A is held before arming drop filter"
    );
    assert_eq!(filtered_viewer_ctrl.dropped_count(), 0);

    // Arm the selective filter and send two redundant `PIIN KeyUp(KEY_A)` datagrams.
    // Do NOT assert before `classify_fault_trial` so unfired faults stay explicitly `Unknown`.
    filtered_viewer_ctrl.set_armed(true);
    let up = InputEvent::new(2, now_monotonic_us(), InputKind::KeyUp, key_a, 0, 0);
    send_piin_redundant(&filtered_viewer_ctrl, &up);

    // Send VACK-only traffic (no CLKP) using the real VCFG stream_gen every 150 ms for 1.5 s
    // (exceeding the 750 ms deadman window) while polling the independent OS witness at 25 ms.
    let rx_before = stats.control_packets_rx();
    let drop_at = Instant::now();
    let mut released_at: Option<Duration> = None;
    let mut host_exited_early = false;
    for tick in 1u32..=10 {
        let now_us = now_monotonic_us();
        let vack = encode_vack(&VideoAckData {
            stream_gen: live_stream_gen,
            ack_seq: tick,
            last_decoded_frame: tick,
            last_presented_frame: tick,
            echo_probe_us: now_us,
            ..VideoAckData::default()
        });
        filtered_viewer_ctrl
            .send_raw_datagram(vack)
            .expect("send VACK");

        for _ in 0..6 {
            tokio::time::sleep(Duration::from_millis(25)).await;
            if host.is_finished() {
                host_exited_early = true;
                break;
            }
            if released_at.is_none() && witness.lock().expect("witness lock").held_keys.is_empty() {
                released_at = Some(drop_at.elapsed());
            }
        }
        if host_exited_early {
            break;
        }
    }

    let host_still_alive = !host_exited_early && !host.is_finished();
    let held_keys = witness.lock().expect("witness lock").held_keys.clone();
    let dropped = filtered_viewer_ctrl.dropped_count();
    let rx_after = stats.control_packets_rx();
    let released_within_1s =
        released_at.is_some_and(|d| d <= Duration::from_secs(1)) && held_keys.is_empty();
    let verdict = classify_fault_trial(dropped, 2, released_within_1s);

    // Always clean up host and sockets before asserting so red failures leave zero leaks.
    stop_drains.store(true, Ordering::Relaxed);
    let _ = shutdown_tx.send(true);
    let host_res = tokio::time::timeout(Duration::from_secs(5), host)
        .await
        .expect("unknown: host shutdown timed out")
        .expect("unknown: host task panicked on shutdown");
    ctrl_drain.abort();
    media_drain.abort();
    for p in &rig.peers {
        p.close();
    }

    assert!(
        host_res.is_ok(),
        "unknown: host exited with error during F-06 control: {host_res:?}"
    );
    assert!(
        host_still_alive,
        "unknown: host exited early during F-06 red control; refusing teardown release as false green"
    );
    assert_ne!(
        verdict,
        FaultTrialVerdict::Unknown,
        "unknown: SelectiveDropSession dropped {dropped} datagrams (expected 2)"
    );
    assert_eq!(
        dropped, 2,
        "unknown: SelectiveDropSession dropped {dropped} datagrams (expected only the 2 PIIN KeyUp copies)"
    );
    assert!(
        rx_after >= rx_before + 8,
        "unknown: host ctrl_task did not receive sustained VACK datagrams during the 1.5 s window (before={rx_before}, after={rx_after}, stream_gen={live_stream_gen})"
    );
    assert_eq!(
        verdict,
        FaultTrialVerdict::Pass,
        "F-06 (C2) red control: KEY_A remained stuck held ({held_keys:?}) for >1.0 s while live VACK (gen={live_stream_gen}) refreshed key_state.on_keepalive (released_at={released_at:?}, dropped={dropped})"
    );
}
