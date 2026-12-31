//! Safe (`#![forbid(unsafe_code)]`) embeddable KVM `Engine` with:
//! - Lifecycle-managed [`Engine`] handle + wait-free [`ArcSwap<EngineSnapshot>`]
//! - Split full-duplex `ControlSender` / `ControlReceiver` (zero 25ms mutex stalls, 0 idle wakeups)
//! - Event-driven `Notify` wakeups (~15us on both macOS and Linux)
//! - Lock-free receiver hot path + zero-alloc `LatencyRing<256>` stage profiling
//! - Closed-loop `TelemetryRequest`/`TelemetryReport` and live `Ping`/`Pong` probing
//! - Symmetric `FocusEnter`/`FocusLeave { edge_normalized }` handoff + Zero-Stuck-Keys

use std::future::Future;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

use arc_swap::ArcSwap;
use plugged_in_platform::power::{
    DisplaySleepAssertionGuard, GenerationFencedTeardown, PowerCoordinator, PowerEvent,
    PowerListenerGuard, SleepAck, TeardownReason, TeardownReport,
};
use plugged_in_platform::{
    BufferProfile, InputInjector, ModifierPolicy, NetworkCoordinator, NoopInjector, PlatformError,
    TrafficClass, native_clipboard, native_display_topology, native_injector, now_monotonic_us,
    try_native_display_topology,
};
use plugged_in_protocol::{
    ControlMessage, DisplayRect, DisplayTopology, Edge, EdgeBarrierConfig, INPUT_EVENT_WIRE_LEN,
    InputEvent, InputKind, KeyTransition, ReceiverKeyState, ReceiverTelemetry, SeqWindow,
};
use plugged_in_transport::{
    NodeId, PathKind, PeerSession, QuicPeer, RebindCoordinator, RebindEvent, SessionRole,
    TransportError, expand_dial_candidates, is_link_local_socket_addr, preferred_wildcard_bind_ip,
};
use thiserror::Error;
use tokio::sync::{Mutex, Notify, Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::clipboard::{
    ClipboardCancelReason, ClipboardReceiverSession, ClipboardSenderSession, host_observer,
    lock_provider, native_clipboard_with_staging, session_staging_dir, shared_clipboard,
};
use crate::focus::{FocusOwner, FocusStateMachine, opposite_edge};
use crate::host::{EngineHost, EngineSnapshot};
use crate::packer::TwoLanePacker;
use crate::telemetry::LatencyRing;

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("platform error: {0}")]
    Platform(#[from] PlatformError),
    #[error("transport error: {0}")]
    Transport(#[from] TransportError),
}

#[derive(Clone, Debug)]
pub struct ReceiverConfig {
    pub bind_addr: SocketAddr,
    pub policy: ModifierPolicy,
    /// Edge on THIS receiver that returns focus back to the sender (e.g., `Edge::Right`).
    pub return_edge: Edge,
    pub screen_width: f64,
    pub screen_height: f64,
    /// When `true` (default), injects into the local OS (`CGEventPost` / `/dev/uinput`).
    /// Set to `false` for single-machine loopback tests so the receiver does not fight the
    /// local cursor while still running the full QUIC + `RemoteCursorTracker` + key-state loop.
    pub inject_to_os: bool,
    pub barrier_config: EdgeBarrierConfig,
    /// When `Some`, requires mutual TLS client certificate pinning strictly matching this [`NodeId`].
    pub expected_client_node_id: Option<NodeId>,
    /// Whether this receiver accepts clipboard offers and bulk clipboard transfers.
    pub enable_clipboard: bool,
    /// Optional deadline for the first pinned client connection; if no client connects before
    /// this duration elapses, the receiver shuts itself down cleanly (prevents orphaned listeners).
    pub accept_timeout: Option<Duration>,
    /// Optional explicit multi-monitor [`DisplayTopology`] override (avoids flattening to 1 rect).
    pub topology: Option<DisplayTopology>,
    /// Optional [`PowerCoordinator`]: when `Some`, the receiver holds a display-sleep assertion
    /// while a peer is connected and runs the generation-fenced ordered teardown on
    /// `SystemWillSleep` (release input -> cancel clipboard -> release display -> ack sleep).
    pub power: Option<Arc<PowerCoordinator>>,
    /// Optional [`NetworkCoordinator`]: when `Some`, interface/address/route changes (together
    /// with `SystemDidWake` from [`Self::power`]) trigger one ~75 ms debounced, port-preserving
    /// `rebind_and_flush()` of the listening socket, while idle or mid-session.
    pub network: Option<Arc<NetworkCoordinator>>,
}

impl ReceiverConfig {
    pub fn new(
        bind_addr: SocketAddr,
        policy: ModifierPolicy,
        return_edge: Edge,
        screen_width: f64,
        screen_height: f64,
    ) -> Self {
        Self {
            bind_addr,
            policy,
            return_edge,
            screen_width,
            screen_height,
            inject_to_os: true,
            barrier_config: EdgeBarrierConfig::default(),
            expected_client_node_id: None,
            enable_clipboard: true,
            accept_timeout: None,
            topology: None,
            power: None,
            network: None,
        }
    }

    /// Attach a [`PowerCoordinator`] for sleep-aware ordered teardown and display-sleep
    /// prevention while a peer is connected.
    #[must_use]
    pub fn with_power(mut self, power: Arc<PowerCoordinator>) -> Self {
        self.power = Some(power);
        self
    }

    /// Attach a [`NetworkCoordinator`] so network changes trigger a debounced, port-preserving
    /// `rebind_and_flush()` of the listening socket without dropping the active session.
    #[must_use]
    pub fn with_network(mut self, network: Arc<NetworkCoordinator>) -> Self {
        self.network = Some(network);
        self
    }
}

#[derive(Clone, Debug)]
pub struct SenderConfig {
    pub target_addr: SocketAddr,
    pub path: PathKind,
    /// Outer edge on THIS sender that hands focus to the remote receiver (e.g., `Edge::Left`).
    pub trigger_edge: Edge,
    /// When `true` (default), starts native OS capture (`CGEventTap` / Wayland `InputCapture`).
    /// Set to `false` for programmatic / virtual-only `EngineCommand::InjectEvent` driving.
    pub capture_os: bool,
    /// When `true` (default), runs the off-thread lazy clipboard poller.
    pub enable_clipboard: bool,
    /// When `true`, keeps local capture alive and automatically reconnects whenever the
    /// remote peer disconnects or restarts (restoring local focus immediately on disconnect).
    pub auto_reconnect: bool,
    /// When `true` (default), the physical seat integrates remote coordinates locally and
    /// streams `InputKind::MouseAbs`, delivering 0 ms network RTT on Linux -> Mac return and
    /// bypassing receiver-side `EV_REL` pointer acceleration.
    pub source_owned_trajectory: bool,
    pub barrier_config: EdgeBarrierConfig,
    /// When `Some`, pins the remote receiver's TLS 1.3 certificate to this [`NodeId`] on both
    /// initial connect AND every auto-reconnect.
    pub expected_server_node_id: Option<NodeId>,
    /// Optional ordered fallback endpoints (e.g. Tailscale after Direct LAN).
    pub fallback_addrs: Vec<(SocketAddr, PathKind)>,
    /// Optional [`PowerCoordinator`]: when `Some`, the sender holds a display-sleep assertion
    /// while connected and runs the generation-fenced ordered teardown on `SystemWillSleep`.
    pub power: Option<Arc<PowerCoordinator>>,
    /// Optional [`NetworkCoordinator`]: when `Some`, interface/address/route changes (together
    /// with `SystemDidWake` from [`Self::power`]) trigger one ~75 ms debounced, port-preserving
    /// `rebind_and_flush()`. Mid-session the session keeps flowing; during auto-reconnect
    /// backoff the wait is cut short and the sender redials immediately.
    pub network: Option<Arc<NetworkCoordinator>>,
}

impl SenderConfig {
    pub fn new(target_addr: SocketAddr, path: PathKind, trigger_edge: Edge) -> Self {
        Self {
            target_addr,
            path,
            trigger_edge,
            capture_os: true,
            enable_clipboard: true,
            auto_reconnect: false,
            source_owned_trajectory: true,
            barrier_config: EdgeBarrierConfig::default(),
            expected_server_node_id: None,
            fallback_addrs: Vec::new(),
            power: None,
            network: None,
        }
    }

    /// Attach a [`PowerCoordinator`] for sleep-aware ordered teardown and display-sleep
    /// prevention while connected.
    #[must_use]
    pub fn with_power(mut self, power: Arc<PowerCoordinator>) -> Self {
        self.power = Some(power);
        self
    }

    /// Attach a [`NetworkCoordinator`] so network changes trigger a debounced, port-preserving
    /// `rebind_and_flush()` (and cut any auto-reconnect backoff short).
    #[must_use]
    pub fn with_network(mut self, network: Arc<NetworkCoordinator>) -> Self {
        self.network = Some(network);
        self
    }
}

/// Control commands sent from host UIs, CLI tools, or test harnesses into a running [`Engine`].
pub enum EngineCommand {
    /// Programmatically hand focus to the remote peer at normalized edge coordinate `[0.0, 1.0]`.
    FocusToRemote { edge_normalized: f32 },
    /// Programmatically pull focus back to local at normalized edge coordinate `[0.0, 1.0]`.
    ReturnFocus { edge_normalized: f32 },
    /// Inject a canonical [`InputEvent`] directly into the sender pipeline (virtual driving).
    InjectEvent(InputEvent),
    /// Query receiver ground-truth cursor/drift/inject-latency state over `+10` ControlChannel.
    RequestTelemetry(oneshot::Sender<Option<ReceiverTelemetry>>),
    /// Send a live `Ping` datagram through the active KVM session and return RTT in microseconds.
    MeasurePing(oneshot::Sender<Option<u64>>),
    /// Push a refreshed receiver [`DisplayTopology`] (bumps `generation`, updates `FocusStateMachine`
    /// dimensions, and sends `ControlMessage::TopologyUpdate` to any connected sender).
    UpdateTopology(DisplayTopology),
    /// Immediately cancel every queued/in-flight clipboard transfer on the active session,
    /// unlink partial/staged clipboard temp files, and refuse further clipboard transfers until
    /// the next session (grant revocation / credential rotation).
    RevokeClipboard { reason: ClipboardCancelReason },
    /// Gracefully stop the engine, release held keys, and restore local cursor state.
    Shutdown,
}

/// Lifecycle-managed, safe embeddable KVM engine handle.
pub struct Engine {
    snapshot: Arc<ArcSwap<EngineSnapshot>>,
    cmd_tx: mpsc::UnboundedSender<EngineCommand>,
    local_addr: Option<SocketAddr>,
    node_id: NodeId,
    task: Option<JoinHandle<Result<(), EngineError>>>,
    #[cfg(target_os = "macos")]
    mac_capture_control: Option<Arc<plugged_in_platform::macos::CaptureControl>>,
}

const HAPPY_EYEBALLS_HEADSTART: Duration = Duration::from_millis(120);
const DIAL_OVERALL_TIMEOUT: Duration = Duration::from_secs(2);
const SLEEP_WAKE_REBIND_THRESHOLD: Duration = Duration::from_secs(5);
const RECEIVER_TOPOLOGY_POLL_INTERVAL: Duration = Duration::from_secs(2);

type DialFuture<'a> =
    Pin<Box<dyn Future<Output = (SocketAddr, Result<PeerSession, TransportError>)> + Send + 'a>>;

async fn dial_single_candidate(
    peer: &QuicPeer,
    addr: SocketAddr,
    path: PathKind,
    expected_server: Option<NodeId>,
) -> Result<PeerSession, TransportError> {
    if let Some(expected) = expected_server {
        peer.connect_pinned_with_role(addr, path, SessionRole::Input, expected)
            .await
    } else {
        peer.connect_with_role(addr, path, SessionRole::Input).await
    }
}

fn make_dial_future<'a>(
    peer: &'a QuicPeer,
    addr: SocketAddr,
    path: PathKind,
    expected_server: Option<NodeId>,
) -> DialFuture<'a> {
    Box::pin(async move {
        let res = dial_single_candidate(peer, addr, path, expected_server).await;
        (addr, res)
    })
}

async fn poll_next_dial(
    active: &mut Vec<DialFuture<'_>>,
) -> Result<(PeerSession, SocketAddr), TransportError> {
    std::future::poll_fn(|cx| {
        for idx in 0..active.len() {
            if let std::task::Poll::Ready((addr, res)) = active[idx].as_mut().poll(cx) {
                let _completed = active.swap_remove(idx);
                return std::task::Poll::Ready(res.map(|s| (s, addr)));
            }
        }
        std::task::Poll::Pending
    })
    .await
}

fn is_network_rebind_error(err: &TransportError) -> bool {
    err.is_network_rebind_candidate()
}

/// Wildcard client bind address that can reach `target`: dual-stack `[::]:0` where the host
/// supports it (dials IPv4 and IPv6 alike), else `[::]:0` for IPv6 targets and `0.0.0.0:0`
/// for IPv4 targets.
fn sender_wildcard_bind_addr(target: SocketAddr) -> SocketAddr {
    let preferred = preferred_wildcard_bind_ip();
    let ip = if preferred.is_ipv4() && target.is_ipv6() {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        preferred
    };
    SocketAddr::new(ip, 0)
}

/// Run one debounced, port-preserving `rebind_and_flush()` on `peer` and log the outcome.
async fn debounced_rebind_and_flush(
    peer: &QuicPeer,
    host: &Arc<dyn EngineHost>,
    role: &str,
    ev: RebindEvent,
) -> Result<(), TransportError> {
    let res = peer.rebind_and_flush().await;
    let local = peer
        .local_addr()
        .map_or_else(|_| "?".to_owned(), |addr| addr.to_string());
    match &res {
        Ok(()) => host.on_log(&format!(
            "  [net] {role} debounced rebind_and_flush (#{} {:?}, coalesced={}) -> local {local}",
            ev.seq, ev.reason, ev.coalesced_events
        )),
        Err(e) => host.on_log(&format!(
            "  [net] {role} debounced rebind_and_flush (#{} {:?}, coalesced={}) failed: {e}",
            ev.seq, ev.reason, ev.coalesced_events
        )),
    }
    res
}

/// Dial primary + fallback candidates using staggered Happy-Eyeballs parallel racing with strict
/// mutual TLS `NodeId` pinning (`expected_server_node_id` enforced on every racing task).
///
/// Direct LAN candidate(s) start immediately; if LAN has not connected after 120 ms (or fails
/// immediately), Tailscale / secondary fallback candidate(s) start concurrently while keeping
/// the LAN handshake alive. The first mutually-pinned TLS 1.3 handshake to complete wins and
/// all losing handshakes are cleanly dropped/closed.
async fn dial_sender_session(
    peer: &QuicPeer,
    cfg: &SenderConfig,
) -> Result<(PeerSession, SocketAddr), TransportError> {
    let mut raw_candidates = Vec::with_capacity(1 + cfg.fallback_addrs.len());
    raw_candidates.push((cfg.target_addr, cfg.path));
    for &(addr, path) in &cfg.fallback_addrs {
        if !raw_candidates.iter().any(|(a, _)| *a == addr) {
            raw_candidates.push((addr, path));
        }
    }
    let scope_ids = if raw_candidates
        .iter()
        .any(|(addr, _)| is_link_local_socket_addr(*addr))
    {
        cfg.network.as_deref().map_or_else(
            || NetworkCoordinator::system().active_lan_ipv6_scope_ids(),
            NetworkCoordinator::active_lan_ipv6_scope_ids,
        )
    } else {
        Vec::new()
    };
    let candidates =
        expand_dial_candidates(&raw_candidates, Some(peer.socket_family()), &scope_ids);
    if candidates.is_empty() {
        return Err(TransportError::Config("no dial candidates provided".into()));
    }
    if candidates.len() == 1 {
        let (addr, path) = candidates[0];
        return match tokio::time::timeout(
            DIAL_OVERALL_TIMEOUT,
            dial_single_candidate(peer, addr, path, cfg.expected_server_node_id),
        )
        .await
        {
            Ok(Ok(session)) => Ok((session, addr)),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(TransportError::DialTimeout(format!(
                "dial candidate {addr} timed out"
            ))),
        };
    }

    let has_lan = candidates.iter().any(|(_, p)| *p == PathKind::DirectLan);
    let has_ts = candidates.iter().any(|(_, p)| *p == PathKind::Tailscale);
    let (wave_primary, mut wave_fallback): (Vec<_>, Vec<_>) = if has_lan && has_ts {
        candidates
            .into_iter()
            .partition(|(_, p)| *p == PathKind::DirectLan)
    } else {
        let mut iter = candidates.into_iter();
        let first = iter.next().into_iter().collect();
        (first, iter.collect())
    };

    let expected = cfg.expected_server_node_id;
    let mut active: Vec<DialFuture<'_>> = wave_primary
        .into_iter()
        .map(|(addr, path)| make_dial_future(peer, addr, path, expected))
        .collect();

    let race = async {
        let mut last_err: Option<TransportError> = None;
        let stagger = tokio::time::sleep(HAPPY_EYEBALLS_HEADSTART);
        tokio::pin!(stagger);

        loop {
            if active.is_empty() {
                if !wave_fallback.is_empty() {
                    for (addr, path) in wave_fallback.drain(..) {
                        active.push(make_dial_future(peer, addr, path, expected));
                    }
                } else {
                    return Err(last_err.unwrap_or_else(|| {
                        TransportError::Config("all dial candidates failed".into())
                    }));
                }
            }

            tokio::select! {
                biased;
                res = poll_next_dial(&mut active) => match res {
                    Ok(winner) => {
                        // Dropping `active` cancels/closes all losing in-flight QUIC handshakes.
                        drop(active);
                        return Ok(winner);
                    }
                    Err(e) => {
                        last_err = Some(e);
                    }
                },
                _ = &mut stagger, if !wave_fallback.is_empty() => {
                    for (addr, path) in wave_fallback.drain(..) {
                        active.push(make_dial_future(peer, addr, path, expected));
                    }
                }
            }
        }
    };

    match tokio::time::timeout(DIAL_OVERALL_TIMEOUT, race).await {
        Ok(res) => res,
        Err(_) => Err(TransportError::DialTimeout(format!(
            "parallel dial to {} timed out",
            cfg.target_addr
        ))),
    }
}

impl Engine {
    /// Spawn a receiver engine, binding its QUIC socket immediately so [`Engine::local_addr`]
    /// and [`Engine::node_id`] are available as soon as this future resolves.
    pub async fn spawn_receiver(
        cfg: ReceiverConfig,
        host: Arc<dyn EngineHost>,
    ) -> Result<Self, EngineError> {
        let injector: Box<dyn InputInjector> = if cfg.inject_to_os {
            native_injector(cfg.policy)?
        } else {
            Box::new(NoopInjector)
        };
        Self::spawn_receiver_with_injector(cfg, host, injector).await
    }

    /// [`Engine::spawn_receiver`] with an explicit [`InputInjector`] (hermetic tests inject a
    /// recording injector to observe the Zero-Stuck-Keys teardown order).
    pub(crate) async fn spawn_receiver_with_injector(
        cfg: ReceiverConfig,
        host: Arc<dyn EngineHost>,
        injector: Box<dyn InputInjector>,
    ) -> Result<Self, EngineError> {
        let server = if let Some(expected_client) = cfg.expected_client_node_id {
            QuicPeer::bind_mutual_pinned(
                cfg.bind_addr,
                PathKind::DirectLan,
                TrafficClass::InteractiveVoice,
                BufferProfile::Input,
                expected_client,
            )?
        } else {
            QuicPeer::bind_with_traffic_class(
                cfg.bind_addr,
                PathKind::DirectLan,
                TrafficClass::InteractiveVoice,
            )?
        };
        let local_addr = server.local_addr()?;
        let node_id = server.node_id();

        let initial = EngineSnapshot {
            running: true,
            local_addr: Some(local_addr),
            ..EngineSnapshot::default()
        };
        let snapshot = Arc::new(ArcSwap::from_pointee(initial.clone()));
        host.on_snapshot(initial);

        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let snap_task = snapshot.clone();
        let task = tokio::spawn(async move {
            run_receiver_loop(cfg, server, injector, host, snap_task, cmd_rx).await
        });

        Ok(Self {
            snapshot,
            cmd_tx,
            local_addr: Some(local_addr),
            node_id,
            task: Some(task),
            #[cfg(target_os = "macos")]
            mac_capture_control: None,
        })
    }

    /// Spawn a sender engine, connecting its QUIC session and starting native OS capture
    /// (if `cfg.capture_os == true`) before returning.
    pub async fn spawn_sender(
        cfg: SenderConfig,
        host: Arc<dyn EngineHost>,
    ) -> Result<Self, EngineError> {
        Self::spawn_sender_with_peer(cfg, host, None).await
    }

    /// Spawn a sender engine reusing a pre-bound [`QuicPeer`] identity (so an offer's
    /// `sender_node_id` matches the exact client certificate presented during mutual TLS).
    pub async fn spawn_sender_with_peer(
        cfg: SenderConfig,
        host: Arc<dyn EngineHost>,
        prebound_peer: Option<QuicPeer>,
    ) -> Result<Self, EngineError> {
        let peer = match prebound_peer {
            Some(p) => p,
            None => QuicPeer::bind_client_only(
                sender_wildcard_bind_addr(cfg.target_addr),
                TrafficClass::InteractiveVoice,
                BufferProfile::Input,
            )?,
        };
        let local_addr = peer.local_addr()?;
        let node_id = peer.node_id();

        let (initial_session, connected_addr) = if cfg.auto_reconnect {
            match dial_sender_session(&peer, &cfg).await {
                Ok((session, addr)) => {
                    host.on_log(&format!(
                        "plugged-in-core sender connected to {addr} (trigger_edge={:?}, remote_return_edge={:?}, capture_os={}, auto_reconnect=true, pinned={})",
                        cfg.trigger_edge,
                        opposite_edge(cfg.trigger_edge),
                        cfg.capture_os,
                        cfg.expected_server_node_id.is_some()
                    ));
                    (Some(session), Some(addr))
                }
                Err(e) => {
                    host.on_log(&format!(
                        "receiver {} not ready yet ({e}); waiting to auto-reconnect (local focus stays unlocked)",
                        cfg.target_addr
                    ));
                    (None, None)
                }
            }
        } else {
            let (session, addr) = dial_sender_session(&peer, &cfg).await?;
            host.on_log(&format!(
                "plugged-in-core sender connected to {addr} (trigger_edge={:?}, remote_return_edge={:?}, capture_os={}, pinned={})",
                cfg.trigger_edge,
                opposite_edge(cfg.trigger_edge),
                cfg.capture_os,
                cfg.expected_server_node_id.is_some()
            ));
            (Some(session), Some(addr))
        };

        let connected_now = initial_session.is_some();
        let initial = EngineSnapshot {
            running: true,
            peer_connected: connected_now,
            local_addr: Some(local_addr),
            peer_addr: connected_addr,
            ..EngineSnapshot::default()
        };
        let snapshot = Arc::new(ArcSwap::from_pointee(initial.clone()));
        host.on_snapshot(initial);

        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
        let (prod, mut cons) = rtrb::RingBuffer::<InputEvent>::new(4096);
        let wake = Arc::new(Notify::new());

        #[cfg(target_os = "macos")]
        let (mac_capture, mac_capture_control) = if cfg.capture_os {
            use plugged_in_platform::macos::MacInputCapture;
            let wake_cb = wake.clone();
            let on_wake: Arc<dyn Fn() + Send + Sync> = Arc::new(move || wake_cb.notify_one());
            let cap =
                MacInputCapture::start(prod, cfg.trigger_edge, cfg.barrier_config, Some(on_wake))?;
            cap.control.set_peer_connected(connected_now);
            cap.control
                .set_source_owned_trajectory(cfg.source_owned_trajectory);
            let ctrl = cap.control.clone();
            (Some(cap), Some(ctrl))
        } else {
            (None, None)
        };

        #[cfg(target_os = "linux")]
        let capture_commands = cmd_tx.downgrade();
        let snap_task = snapshot.clone();
        let task = tokio::spawn(async move {
            #[cfg(target_os = "macos")]
            {
                if let Some(capture) = mac_capture {
                    let cap_ctrl = capture.control.clone();
                    let cap_conn = capture.control.clone();
                    let cap_dims = capture.control.clone();
                    let cap_epoch = capture.control.clone();
                    let cap_read = capture.control.clone();
                    let edge = cfg.trigger_edge;
                    let set_remote_dims: Arc<dyn Fn(u32, u32) + Send + Sync> =
                        Arc::new(move |w, h| cap_dims.set_remote_dimensions(w, h));
                    let cbs = CaptureCallbacks {
                        set_peer_connected: &move |connected| {
                            cap_conn.set_peer_connected(connected)
                        },
                        set_streaming: &move |active, norm, carry_dx, carry_dy| {
                            if active {
                                cap_ctrl
                                    .edge_crossed_norm_bits
                                    .store(norm.to_bits(), Ordering::SeqCst);
                                cap_ctrl.set_streaming_remote(true);
                            } else {
                                cap_ctrl.return_to_local_with_carry(edge, norm, carry_dx, carry_dy);
                            }
                        },
                        set_remote_dims,
                        next_epoch: &move || cap_epoch.next_epoch(),
                        read_state: &move || CaptureStateSample {
                            streaming: cap_read.streaming_remote.load(Ordering::Relaxed),
                            focus_epoch: cap_read.current_epoch(),
                            edge_bits: cap_read.edge_crossed_norm_bits.load(Ordering::Relaxed),
                            tap_timeout: cap_read
                                .tap_timeout_triggered
                                .swap(false, Ordering::SeqCst),
                            last_tap_overhead_us: cap_read
                                .last_tap_overhead_us
                                .load(Ordering::Relaxed),
                            last_return_dead_us: cap_read
                                .last_return_dead_us
                                .load(Ordering::Relaxed),
                            last_return_actor_us: cap_read
                                .last_return_actor_us
                                .load(Ordering::Relaxed),
                            last_cursor_cg_error: cap_read
                                .last_cursor_cg_error
                                .load(Ordering::Relaxed),
                            warp_spikes_suppressed: cap_read
                                .warp_spikes_suppressed
                                .load(Ordering::Relaxed),
                            human_override: cap_read.human_override.load(Ordering::Relaxed),
                        },
                    };
                    run_sender_supervisor(
                        &peer,
                        &cfg,
                        initial_session,
                        connected_addr,
                        &mut cons,
                        &host,
                        &snap_task,
                        &wake,
                        &mut cmd_rx,
                        &cbs,
                    )
                    .await;
                    drop(capture);
                } else {
                    run_sender_virtual_supervisor(
                        &peer,
                        &cfg,
                        initial_session,
                        connected_addr,
                        &mut cons,
                        &host,
                        &snap_task,
                        &wake,
                        &mut cmd_rx,
                    )
                    .await;
                }
                drop(peer);
                Ok(())
            }

            #[cfg(target_os = "linux")]
            {
                if cfg.capture_os {
                    use plugged_in_platform::linux::{LinuxCaptureControl, run_wayland_capture};
                    let wake_cb = wake.clone();
                    let on_wake: Arc<dyn Fn() + Send + Sync> =
                        Arc::new(move || wake_cb.notify_one());
                    let cap_ctrl = LinuxCaptureControl::new(Some(on_wake));
                    let ctrl_thread = cap_ctrl.clone();
                    let edge = cfg.trigger_edge;
                    let host_cap = host.clone();
                    // Aborting the supervisor (including Engine::drop) must disarm the
                    // portal barrier even if the normal shutdown path never runs.
                    struct ShutdownCapture(Arc<LinuxCaptureControl>);
                    impl Drop for ShutdownCapture {
                        fn drop(&mut self) {
                            self.0.request_shutdown();
                        }
                    }
                    let shutdown = ShutdownCapture(cap_ctrl.clone());
                    let stop_sender = move || {
                        if let Some(tx) = capture_commands.upgrade() {
                            let _ = tx.send(EngineCommand::Shutdown);
                        }
                    };
                    let on_exit = stop_sender.clone();
                    let cap_thread = std::thread::Builder::new()
                        .name("plugged-in-core-linux-eis".into())
                        .spawn(move || {
                            let result = tokio::runtime::Builder::new_current_thread()
                                .enable_all()
                                .build()
                                .map_err(|e| e.to_string())
                                .and_then(|rt| {
                                    rt.block_on(run_wayland_capture(
                                        prod,
                                        ctrl_thread.clone(),
                                        edge,
                                    ))
                                    .map_err(|e| e.to_string())
                                });
                            if !ctrl_thread.is_shutdown() {
                                let reason =
                                    result.err().unwrap_or_else(|| "input stream closed".into());
                                host_cap.on_log(&format!("  [linux-capture] ended: {reason}"));
                                on_exit();
                            }
                        });
                    if let Err(e) = &cap_thread {
                        host.on_log(&format!("  [linux-capture] failed to start: {e}"));
                        stop_sender();
                    }
                    let ctrl_set = cap_ctrl.clone();
                    let ctrl_conn = cap_ctrl.clone();
                    let ctrl_read = cap_ctrl.clone();
                    let cbs = CaptureCallbacks {
                        set_peer_connected: &move |connected| {
                            if !connected {
                                ctrl_conn.request_release();
                            }
                        },
                        set_streaming: &move |active, _norm, _carry_dx, _carry_dy| {
                            if active {
                                ctrl_set.streaming_remote.store(true, Ordering::SeqCst);
                            } else {
                                ctrl_set.request_release();
                            }
                        },
                        set_remote_dims: Arc::new(|_w, _h| {}),
                        next_epoch: &|| cap_ctrl.next_epoch(),
                        read_state: &move || CaptureStateSample {
                            streaming: ctrl_read.streaming_remote.load(Ordering::Acquire),
                            focus_epoch: ctrl_read.focus_epoch(),
                            edge_bits: ctrl_read.edge_crossed_norm_bits.load(Ordering::Relaxed),
                            ..CaptureStateSample::default()
                        },
                    };
                    run_sender_supervisor(
                        &peer,
                        &cfg,
                        initial_session,
                        connected_addr,
                        &mut cons,
                        &host,
                        &snap_task,
                        &wake,
                        &mut cmd_rx,
                        &cbs,
                    )
                    .await;
                    drop(shutdown);
                    if let Ok(join_h) = cap_thread {
                        let _ = tokio::task::spawn_blocking(move || {
                            let _ = join_h.join();
                        })
                        .await;
                    }
                } else {
                    drop(prod);
                    run_sender_virtual_supervisor(
                        &peer,
                        &cfg,
                        initial_session,
                        connected_addr,
                        &mut cons,
                        &host,
                        &snap_task,
                        &wake,
                        &mut cmd_rx,
                    )
                    .await;
                }
                drop(peer);
                Ok(())
            }

            #[cfg(not(any(target_os = "macos", target_os = "linux")))]
            {
                drop(prod);
                run_sender_virtual_supervisor(
                    &peer,
                    &cfg,
                    initial_session,
                    connected_addr,
                    &mut cons,
                    &host,
                    &snap_task,
                    &wake,
                    &mut cmd_rx,
                )
                .await;
                drop(peer);
                Ok(())
            }
        });

        Ok(Self {
            snapshot,
            cmd_tx,
            local_addr: Some(local_addr),
            node_id,
            task: Some(task),
            #[cfg(target_os = "macos")]
            mac_capture_control,
        })
    }

    /// Wait-free read of the latest [`EngineSnapshot`].
    pub fn snapshot(&self) -> Arc<EngineSnapshot> {
        self.snapshot.load_full()
    }

    /// Bound local UDP socket address of the underlying QUIC endpoint.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    /// Ephemeral TLS 1.3 [`NodeId`] (SHA-256 of certificate DER) for this engine's QUIC endpoint.
    pub const fn node_id(&self) -> NodeId {
        self.node_id
    }

    /// Access the macOS [`CaptureControl`] (when running a macOS sender with `capture_os = true`)
    /// so [`plugged_in_platform::macos::MacSyntheticDriver`] can attach for tap timing & human override.
    #[cfg(target_os = "macos")]
    pub fn mac_capture_control(&self) -> Option<Arc<plugged_in_platform::macos::CaptureControl>> {
        self.mac_capture_control.clone()
    }

    /// Send an asynchronous [`EngineCommand`] to the running engine.
    pub fn send_command(&self, cmd: EngineCommand) {
        let _ = self.cmd_tx.send(cmd);
    }

    /// Query closed-loop receiver telemetry over the split `+10` `ControlChannel`.
    pub async fn request_telemetry(&self, timeout: Duration) -> Option<ReceiverTelemetry> {
        let (tx, rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(EngineCommand::RequestTelemetry(tx))
            .is_err()
        {
            return None;
        }
        tokio::time::timeout(timeout, rx)
            .await
            .ok()
            .and_then(Result::ok)
            .flatten()
    }

    /// Measure a live KVM datagram ping/pong round-trip in microseconds through the receiver hot loop.
    pub async fn measure_ping_us(&self, timeout: Duration) -> Option<u64> {
        let (tx, rx) = oneshot::channel();
        if self.cmd_tx.send(EngineCommand::MeasurePing(tx)).is_err() {
            return None;
        }
        tokio::time::timeout(timeout, rx)
            .await
            .ok()
            .and_then(Result::ok)
            .flatten()
    }

    /// Wait for the engine task to run to completion.
    pub async fn wait(mut self) -> Result<(), EngineError> {
        if let Some(handle) = self.task.take() {
            match handle.await {
                Ok(res) => return res,
                Err(_) => return Ok(()),
            }
        }
        Ok(())
    }

    /// Gracefully shut down the engine, release held keys, and restore local cursor state.
    pub async fn shutdown(mut self) -> Result<(), EngineError> {
        let _ = self.cmd_tx.send(EngineCommand::Shutdown);
        if let Some(mut handle) = self.task.take() {
            match tokio::time::timeout(Duration::from_secs(2), &mut handle).await {
                Ok(Ok(res)) => return res,
                Ok(Err(_)) => return Ok(()),
                Err(_) => {
                    handle.abort();
                    let _ = handle.await;
                    return Ok(());
                }
            }
        }
        Ok(())
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        let _ = self.cmd_tx.send(EngineCommand::Shutdown);
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

/// Convenience foreground runner for CLI/daemon receiver processes.
pub async fn run_receiver(
    cfg: ReceiverConfig,
    host: Arc<dyn EngineHost>,
) -> Result<(), EngineError> {
    Engine::spawn_receiver(cfg, host).await?.wait().await
}

/// Convenience foreground runner for CLI/daemon sender processes.
pub async fn run_sender(cfg: SenderConfig, host: Arc<dyn EngineHost>) -> Result<(), EngineError> {
    Engine::spawn_sender(cfg, host).await?.wait().await
}

/// Engine-side bridge onto an optional [`PowerCoordinator`].
///
/// Forwards `SystemWillSleep` into a tokio channel so `select!` loops wake immediately, hands out
/// display-sleep assertions for connected sessions, and owns the generation fence that makes each
/// session's ordered teardown run exactly once.
struct EnginePower {
    coordinator: Option<Arc<PowerCoordinator>>,
    sleep_rx: Option<mpsc::UnboundedReceiver<SleepAck>>,
    teardown: GenerationFencedTeardown,
    _listener: Option<PowerListenerGuard>,
}

impl EnginePower {
    fn new(coordinator: Option<&Arc<PowerCoordinator>>) -> Self {
        let (listener, sleep_rx) = match coordinator {
            Some(power) => {
                let (tx, rx) = mpsc::unbounded_channel::<SleepAck>();
                let guard = power.register_listener(move |event| {
                    if let PowerEvent::SystemWillSleep { ack } = event {
                        // A closed channel drops `ack`, which releases this holder's share.
                        let _ = tx.send(ack);
                    }
                });
                (Some(guard), Some(rx))
            }
            None => (None, None),
        };
        Self {
            coordinator: coordinator.cloned(),
            sleep_rx,
            teardown: GenerationFencedTeardown::new(0),
            _listener: listener,
        }
    }

    /// Resolves with the next `SystemWillSleep` barrier; pends forever without a coordinator.
    async fn next_sleep(&mut self) -> SleepAck {
        if let Some(rx) = self.sleep_rx.as_mut() {
            if let Some(ack) = rx.recv().await {
                return ack;
            }
            self.sleep_rx = None;
        }
        std::future::pending().await
    }

    /// Prevent idle display sleep while a peer session is active (no-op without a coordinator).
    fn hold_display(&self, host: &Arc<dyn EngineHost>) -> Option<DisplaySleepAssertionGuard> {
        let power = self.coordinator.as_ref()?;
        match power.acquire_display_sleep_assertion("plugged-in KVM session active") {
            Ok(guard) => Some(guard),
            Err(e) => {
                host.on_log(&format!(
                    "  [power] display-sleep assertion unavailable: {e}"
                ));
                None
            }
        }
    }

    /// The active (not yet torn down) session generation.
    fn session_generation(&self) -> u64 {
        self.teardown.current_generation()
    }
}

fn log_teardown(host: &Arc<dyn EngineHost>, report: &TeardownReport) {
    if !report.executed {
        host.on_log(&format!(
            "  [power] stale teardown ignored (gen={}, reason={:?})",
            report.generation, report.reason
        ));
    }
    for (step, err) in &report.errors {
        host.on_log(&format!("  [power] teardown step {step:?} failed: {err}"));
    }
}

/// Why an active session ended.
enum SessionEnd {
    Disconnect,
    Shutdown,
    Sleep(SleepAck),
}

impl SessionEnd {
    const fn teardown_reason(&self) -> TeardownReason {
        match self {
            Self::Disconnect => TeardownReason::Disconnect,
            Self::Shutdown => TeardownReason::Shutdown,
            Self::Sleep(_) => TeardownReason::SystemWillSleep,
        }
    }

    const fn clipboard_reason(&self) -> ClipboardCancelReason {
        match self {
            Self::Disconnect => ClipboardCancelReason::Disconnect,
            Self::Shutdown | Self::Sleep(_) => ClipboardCancelReason::Shutdown,
        }
    }

    fn into_ack(self) -> Option<SleepAck> {
        match self {
            Self::Sleep(ack) => Some(ack),
            Self::Disconnect | Self::Shutdown => None,
        }
    }
}

enum ReceiverSignal {
    Enter { epoch: u32, edge_normalized: f32 },
    Leave { epoch: u32 },
    TelemetryQuery,
}

fn publish_snapshot(
    slot: &Arc<ArcSwap<EngineSnapshot>>,
    host: &Arc<dyn EngineHost>,
    snap: EngineSnapshot,
) {
    slot.store(Arc::new(snap.clone()));
    host.on_snapshot(snap);
}

fn resolve_receiver_topology(cfg: &ReceiverConfig) -> (DisplayTopology, f64, f64) {
    if let Some(ref topo) = cfg.topology {
        let (w, h) = topo.bounding_size();
        return (topo.clone(), w as f64, h as f64);
    }
    if cfg.inject_to_os && (cfg.screen_width <= 0.0 || cfg.screen_height <= 0.0) {
        let topo = native_display_topology();
        let (w, h) = topo.bounding_size();
        return (topo, w as f64, h as f64);
    }
    let w = if cfg.screen_width > 0.0 {
        cfg.screen_width
    } else {
        1920.0
    };
    let h = if cfg.screen_height > 0.0 {
        cfg.screen_height
    } else {
        1080.0
    };
    let topo = DisplayTopology {
        generation: 1,
        displays: vec![DisplayRect {
            x: 0,
            y: 0,
            width: w.round().max(1.0) as u32,
            height: h.round().max(1.0) as u32,
            scale_milli: 1000,
        }],
    };
    (topo, w, h)
}

async fn run_receiver_loop(
    cfg: ReceiverConfig,
    server: QuicPeer,
    mut injector: Box<dyn InputInjector>,
    host: Arc<dyn EngineHost>,
    snapshot: Arc<ArcSwap<EngineSnapshot>>,
    mut cmd_rx: mpsc::UnboundedReceiver<EngineCommand>,
) -> Result<(), EngineError> {
    let local_addr = server.local_addr()?;
    let (mut current_topo, mut screen_w, mut screen_h) = resolve_receiver_topology(&cfg);
    let mut topo_generation: u32 = current_topo.generation.max(1);
    current_topo.generation = topo_generation;
    host.on_log(&format!(
        "plugged-in-core receiver listening on {} (NodeId={}, return_edge={:?}, screen={}x{}, displays={}, policy={:?}, inject_to_os={}, clipboard={})",
        local_addr,
        server.node_id(),
        cfg.return_edge,
        screen_w as u32,
        screen_h as u32,
        current_topo.displays.len(),
        cfg.policy,
        cfg.inject_to_os,
        cfg.enable_clipboard
    ));

    let accept_deadline = cfg.accept_timeout.map(|d| tokio::time::Instant::now() + d);
    let mut ever_connected = false;
    let (hs_tx, mut hs_rx) = mpsc::channel::<PeerSession>(8);
    let hs_permits = Arc::new(Semaphore::new(8));
    // Auto-refresh OS display topology ONLY when the caller asked for auto-resolved native geometry
    // (never overwrite explicit screen_width/screen_height or caller-supplied topology).
    let auto_topology = cfg.inject_to_os
        && cfg.topology.is_none()
        && cfg.screen_width <= 0.0
        && cfg.screen_height <= 0.0;
    let mut power = EnginePower::new(cfg.power.as_ref());
    // One debounced (75 ms trailing edge, 150 ms cap) rebind per wake / network-change burst.
    // Lives across sessions so a burst straddling accept -> active is never lost.
    let mut rebind = RebindCoordinator::default_window(cfg.power.clone(), cfg.network.clone());

    loop {
        let session = loop {
            let timeout_fut = async {
                if !ever_connected && let Some(deadline) = accept_deadline {
                    tokio::time::sleep_until(deadline).await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! {
                biased;
                ack = power.next_sleep() => {
                    // No active session: nothing to tear down, let the OS sleep immediately.
                    host.on_log("  [power] system will sleep (no active peer) -> acknowledged");
                    ack.acknowledge();
                }
                ev = rebind.next_rebind() => {
                    // Keep listening on the preserved port; a failed rebind leaves the old socket.
                    let _ = debounced_rebind_and_flush(&server, &host, "receiver", ev).await;
                }
                cmd = cmd_rx.recv() => {
                    match cmd {
                        None | Some(EngineCommand::Shutdown) => break None,
                        Some(EngineCommand::UpdateTopology(mut next_topo))
                            if !next_topo.displays.is_empty() =>
                        {
                            topo_generation = topo_generation
                                .saturating_add(1)
                                .max(next_topo.generation);
                            next_topo.generation = topo_generation;
                            let (w, h) = next_topo.bounding_size();
                            screen_w = w as f64;
                            screen_h = h as f64;
                            current_topo = next_topo;
                        }
                        _ => {}
                    }
                }
                _ = timeout_fut => {
                    host.on_log("receiver accept window expired without pinned client; shutting down");
                    break None;
                }
                ready = hs_rx.recv() => {
                    if let Some(s) = ready {
                        break Some(s);
                    }
                }
                incoming = server.accept_incoming() => match incoming {
                    Some(inc) => {
                        let Ok(permit) = Arc::clone(&hs_permits).try_acquire_owned() else {
                            inc.refuse();
                            host.on_log("accept error: concurrent handshake limit reached; refused");
                            continue;
                        };
                        let hs_tx_c = hs_tx.clone();
                        let host_c = host.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            match tokio::time::timeout(Duration::from_secs(4), inc).await {
                                Ok(Ok(conn)) => {
                                    let _ = hs_tx_c.try_send(QuicPeer::wrap_connection(conn));
                                }
                                Ok(Err(e)) => host_c.on_log(&format!("accept error: {e}")),
                                Err(_) => host_c.on_log("accept error: peer handshake timed out"),
                            }
                        });
                    }
                    None => break None,
                }
            }
        };
        let Some(session) = session else {
            break;
        };
        ever_connected = true;

        // Refresh live OS display topology on connect/reconnect ONLY when auto-resolved, using the
        // fallible OS query so a transient gdbus failure on Linux never flips geometry to 1920x1080.
        if auto_topology
            && let Ok(Some(mut fresh)) =
                tokio::task::spawn_blocking(try_native_display_topology).await
            && !fresh.displays.is_empty()
        {
            if fresh.displays != current_topo.displays {
                topo_generation = topo_generation.saturating_add(1);
            }
            fresh.generation = topo_generation;
            let (w, h) = fresh.bounding_size();
            screen_w = w as f64;
            screen_h = h as f64;
            current_topo = fresh;
        }

        let peer_addr = session.remote_addr();
        host.on_log(&format!("peer connected from {peer_addr}"));
        let mut snap = EngineSnapshot {
            running: true,
            peer_connected: true,
            local_addr: Some(local_addr),
            peer_addr: Some(peer_addr),
            focus: FocusOwner::Local,
            ..EngineSnapshot::default()
        };
        publish_snapshot(&snapshot, &host, snap.clone());
        // Keep the display awake only while a peer is actively connected.
        let session_gen = power.session_generation();
        let display_guard = power.hold_display(&host);

        // Decoupled, bounded, cancellable `-10` bulk clipboard receiver: authorizes exactly the
        // requested `(offer_id, mime)`, spools file/image payloads into exclusive private staged
        // files, and applies to the OS clipboard off-thread (never blocks the input hot path).
        let allow_clipboard = cfg.enable_clipboard;
        let rx_staging = session_staging_dir("rx");
        let clip_rx = ClipboardReceiverSession::spawn(
            Arc::new(session.clone()),
            shared_clipboard(native_clipboard_with_staging(&rx_staging)),
            &rx_staging,
            allow_clipboard,
            host_observer(host.clone()),
        );

        let mut end_before_ctrl: Option<SessionEnd> = None;
        let ctrl_res = loop {
            tokio::select! {
                biased;
                ack = power.next_sleep() => {
                    host.on_log("  [power] system will sleep -> ordered session teardown");
                    end_before_ctrl = Some(SessionEnd::Sleep(ack));
                    break Err(TransportError::Config("system will sleep".into()));
                }
                ev = rebind.next_rebind() => {
                    let _ = debounced_rebind_and_flush(&server, &host, "receiver", ev).await;
                }
                cmd = cmd_rx.recv() => {
                    match cmd {
                        None | Some(EngineCommand::Shutdown) => {
                            end_before_ctrl = Some(SessionEnd::Shutdown);
                            break Err(TransportError::Config("shutdown requested".into()));
                        }
                        Some(EngineCommand::RevokeClipboard { reason }) => clip_rx.cancel(reason),
                        Some(EngineCommand::UpdateTopology(mut next_topo))
                            if !next_topo.displays.is_empty() =>
                        {
                            topo_generation = topo_generation
                                .saturating_add(1)
                                .max(next_topo.generation);
                            next_topo.generation = topo_generation;
                            let (w, h) = next_topo.bounding_size();
                            screen_w = w as f64;
                            screen_h = h as f64;
                            current_topo = next_topo;
                        }
                        _ => {}
                    }
                }
                res = session.accept_control_channel() => break res,
            }
        };
        let ctrl_res = match (end_before_ctrl, ctrl_res) {
            (None, Ok(ch)) => Ok(ch),
            (end, res) => {
                if let Err(e) = &res
                    && end.is_none()
                {
                    host.on_log(&format!("control channel failed: {e}"));
                }
                Err(end.unwrap_or(SessionEnd::Disconnect))
            }
        };
        let (ctrl_tx_raw, mut ctrl_rx) = match ctrl_res {
            Ok(ch) => ch.split(),
            Err(end) => {
                // No input was injected yet (no control channel), so step 1 is a no-op; the
                // clipboard workers, display assertion and sleep ack still follow the fixed order.
                let shutdown = matches!(end, SessionEnd::Shutdown);
                let clip_reason = end.clipboard_reason();
                let reason = end.teardown_reason();
                let report = power.teardown.execute_ordered(
                    session_gen,
                    reason,
                    || Ok(()),
                    || {
                        clip_rx.cancel(clip_reason);
                        session.close();
                        let _ = std::fs::remove_dir(&rx_staging);
                        Ok(())
                    },
                    || {
                        drop(display_guard);
                        Ok(())
                    },
                    end.into_ack(),
                );
                log_teardown(&host, &report);
                if shutdown {
                    break;
                }
                snap.peer_connected = false;
                snap.peer_addr = None;
                publish_snapshot(&snapshot, &host, snap);
                continue;
            }
        };
        let topology = current_topo.clone();
        let ctrl_tx = Arc::new(Mutex::new(ctrl_tx_raw));

        // Publish our live display topology immediately so the sender's unified desktop
        // trajectory matches our exact logical dimensions (Stage 3).
        let _ = ctrl_tx
            .lock()
            .await
            .send(&ControlMessage::TopologyUpdate(topology.clone()))
            .await;

        let (sig_tx, mut sig_rx) = mpsc::unbounded_channel::<ReceiverSignal>();
        let pending_offer: Arc<Mutex<Option<(u64, String)>>> = Arc::new(Mutex::new(None));
        let ctrl_tx_reader = ctrl_tx.clone();
        let host_ctrl = host.clone();
        let clip_rx_ctrl = clip_rx.clone();
        let ctrl_task = tokio::spawn(async move {
            while let Ok(msg) = ctrl_rx.recv().await {
                match msg {
                    ControlMessage::FocusEnter {
                        epoch,
                        edge_normalized,
                    } => {
                        let _ = sig_tx.send(ReceiverSignal::Enter {
                            epoch,
                            edge_normalized,
                        });
                        if allow_clipboard
                            && let Some((offer_id, mime_type)) = pending_offer.lock().await.take()
                            && clip_rx_ctrl.authorize(offer_id, &mime_type)
                        {
                            let _ = ctrl_tx_reader
                                .lock()
                                .await
                                .send(&ControlMessage::ClipboardRequest {
                                    offer_id,
                                    mime_type,
                                })
                                .await;
                        }
                    }
                    ControlMessage::FocusLeave { epoch, .. } => {
                        let _ = sig_tx.send(ReceiverSignal::Leave { epoch });
                    }
                    ControlMessage::ClipboardOffer {
                        offer_id,
                        mime_type,
                        size_bytes,
                    } => {
                        if !allow_clipboard || clip_rx_ctrl.is_cancelled() {
                            continue;
                        }
                        host_ctrl.on_log(&format!(
                            "  [clipboard] lazy offer #{offer_id}: {mime_type} ({size_bytes}B)"
                        ));
                        *pending_offer.lock().await = Some((offer_id, mime_type));
                    }
                    ControlMessage::TelemetryRequest => {
                        let _ = sig_tx.send(ReceiverSignal::TelemetryQuery);
                    }
                    _ => {}
                }
            }
        });

        // Owned exclusively by the hot receive loop — ZERO locks & ZERO allocs per mouse packet!
        let mut fsm =
            FocusStateMachine::new(screen_w, screen_h, cfg.return_edge, cfg.barrier_config);
        let mut seen = SeqWindow::default();
        let mut key_state = ReceiverKeyState::new();
        let mut inject_ring = LatencyRing::<256>::new();
        let origin = Instant::now();
        let mut injected = 0u64;
        let mut mouse_events = 0u64;
        let mut abs_events = 0u64;
        let mut acc_dx = 0i64;
        let mut acc_dy = 0i64;
        let mut edge_returns = 0u64;
        let mut rev_seq = 1u64;
        let mut session_end = SessionEnd::Disconnect;
        // Poll OS display topology strictly off the hot receive loop (only when auto-resolved)
        // so slow Linux `gdbus` queries can never hitch datagram injection.
        let (topo_tx, mut topo_rx) = mpsc::channel::<DisplayTopology>(2);
        let topo_poll_task = if auto_topology {
            let initial_displays = current_topo.displays.clone();
            Some(tokio::spawn(async move {
                let mut last_displays = initial_displays;
                let mut tick = tokio::time::interval(RECEIVER_TOPOLOGY_POLL_INTERVAL);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                tick.tick().await;
                loop {
                    tick.tick().await;
                    if let Ok(Some(fresh)) =
                        tokio::task::spawn_blocking(try_native_display_topology).await
                        && !fresh.displays.is_empty()
                        && fresh.displays != last_displays
                    {
                        last_displays = fresh.displays.clone();
                        if topo_tx.send(fresh).await.is_err() {
                            break;
                        }
                    }
                }
            }))
        } else {
            drop(topo_tx);
            None
        };

        loop {
            let deadman = async {
                if key_state.has_held_inputs() {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                } else {
                    std::future::pending::<()>().await;
                }
            };

            tokio::select! {
                biased;
                ack = power.next_sleep() => {
                    host.on_log("  [power] system will sleep -> ordered session teardown");
                    session_end = SessionEnd::Sleep(ack);
                    break;
                }
                ev = rebind.next_rebind() => {
                    // Wake / interface / route change mid-session: swap the socket in place and
                    // keep the session, focus epoch and held-key tracking untouched.
                    if debounced_rebind_and_flush(&server, &host, "receiver", ev).await.is_ok()
                        && let Ok(now_local) = server.local_addr()
                        && snap.local_addr != Some(now_local)
                    {
                        snap.local_addr = Some(now_local);
                        publish_snapshot(&snapshot, &host, snap.clone());
                    }
                }
                cmd = cmd_rx.recv() => {
                    match cmd {
                        None | Some(EngineCommand::Shutdown) => {
                            session_end = SessionEnd::Shutdown;
                            break;
                        }
                        Some(EngineCommand::RevokeClipboard { reason }) => clip_rx.cancel(reason),
                        Some(EngineCommand::UpdateTopology(mut next_topo))
                            if !next_topo.displays.is_empty() =>
                        {
                            topo_generation = topo_generation
                                .saturating_add(1)
                                .max(next_topo.generation);
                            next_topo.generation = topo_generation;
                            let (w, h) = next_topo.bounding_size();
                            screen_w = w as f64;
                            screen_h = h as f64;
                            current_topo = next_topo;
                            fsm.tracker_mut().set_dimensions(screen_w, screen_h);
                            if fsm.is_active() {
                                let (nx, ny) = fsm.tracker().normalized_pos();
                                let _ = injector.warp_normalized(nx, ny);
                            }
                            host.on_log(&format!(
                                "  [topology] refreshed receiver geometry to {}x{} ({} displays, gen={})",
                                w,
                                h,
                                current_topo.displays.len(),
                                current_topo.generation
                            ));
                            let _ = ctrl_tx
                                .lock()
                                .await
                                .send(&ControlMessage::TopologyUpdate(current_topo.clone()))
                                .await;
                        }
                        _ => {}
                    }
                }
                sig = sig_rx.recv() => {
                    match sig {
                        Some(ReceiverSignal::Enter { epoch, edge_normalized }) => {
                            // Pure epoch-fenced enter: deduplicates against fast-path datagram
                            // AND rejects delayed stream Enter for an already-closed epoch!
                            if fsm.commit_enter(epoch, edge_normalized) {
                                injector.reset_mouse_accumulator();
                                let (nx, ny) = fsm.tracker().normalized_pos();
                                let _ = injector.warp_normalized(nx, ny);
                                snap.focus = FocusOwner::Remote { edge_normalized };
                                snap.edge_crossings += 1;
                                publish_snapshot(&snapshot, &host, snap.clone());
                                host.on_log(&format!(
                                    "  [focus] ENTERED receiver (epoch={epoch}, norm={edge_normalized:.2}, warp=({nx:.3},{ny:.3}))"
                                ));
                                rev_seq = rev_seq.wrapping_add(1).max(1);
                                let ack = InputEvent::new_in_epoch(
                                    rev_seq,
                                    origin.elapsed().as_micros() as u64,
                                    epoch,
                                    InputKind::FocusAck,
                                    0,
                                    0,
                                    0,
                                );
                                let _ = session.send_input_datagram(&ack);
                                let _ = ctrl_tx
                                    .lock()
                                    .await
                                    .send(&ControlMessage::FocusAck { epoch })
                                    .await;
                            }
                        }
                        Some(ReceiverSignal::Leave { epoch }) => {
                            let was_active = fsm.commit_leave(epoch);
                            if was_active {
                                injector.reset_mouse_accumulator();
                                let _ = injector.release_all(&mut key_state);
                                snap.focus = FocusOwner::Local;
                                publish_snapshot(&snapshot, &host, snap.clone());
                                host.on_log(&format!("  [focus] LEFT receiver (epoch={epoch})"));
                            }
                            let _ = ctrl_tx
                                .lock()
                                .await
                                .send(&ControlMessage::FocusAck { epoch })
                                .await;
                        }
                        Some(ReceiverSignal::TelemetryQuery) => {
                            let (px, py) = fsm.tracker().pos();
                            let (nx, ny) = fsm.tracker().normalized_pos();
                            let (p50, p99) = inject_ring.percentiles();
                            let report = ReceiverTelemetry {
                                focus_active: fsm.is_active(),
                                active_epoch: fsm.active_epoch(),
                                cursor_x: px,
                                cursor_y: py,
                                cursor_norm_x: nx,
                                cursor_norm_y: ny,
                                injected_events: injected,
                                mouse_events,
                                abs_events,
                                stale_epoch_dropped: fsm.stale_dropped(),
                                acc_dx,
                                acc_dy,
                                held_keys: key_state.pressed_keys().count(),
                                held_buttons: key_state.pressed_buttons(),
                                inject_p50_us: p50,
                                inject_p99_us: p99,
                                edge_returns,
                            };
                            snap.events_injected = injected;
                            snap.return_crossings = edge_returns;
                            snap.remote_telemetry = Some(report);
                            publish_snapshot(&snapshot, &host, snap.clone());
                            let _ = ctrl_tx
                                .lock()
                                .await
                                .send(&ControlMessage::TelemetryReport(report))
                                .await;
                        }
                        None => break,
                    }
                }
                dgram = session.recv_raw_datagram() => {
                    let Ok(bytes) = dgram else {
                        break;
                    };
                    let len = bytes.len();
                    if !(INPUT_EVENT_WIRE_LEN..=INPUT_EVENT_WIRE_LEN * 4).contains(&len)
                        || !len.is_multiple_of(INPUT_EVENT_WIRE_LEN)
                    {
                        continue;
                    }
                    let now_us = origin.elapsed().as_micros() as u64;
                    // Defer snapshot cloning and stdout logging until AFTER every chunk in this
                    // datagram (e.g. `[FocusEnter | MouseAbs]`) has been injected into the OS!
                    let mut deferred_enter: Option<(u32, f32, f64, f64)> = None;
                    let mut deferred_leave: Option<u32> = None;
                    for chunk in bytes.as_chunks::<INPUT_EVENT_WIRE_LEN>().0.iter().rev() {
                        let Some(ev) = InputEvent::decode(chunk) else {
                            continue;
                        };
                        if ev.kind == InputKind::Ping {
                            let pong = InputEvent::new_in_epoch(
                                ev.seq,
                                ev.ts_us,
                                ev.epoch,
                                InputKind::Pong,
                                0,
                                0,
                                0,
                            );
                            let _ = session.send_input_datagram(&pong);
                            continue;
                        }
                        if ev.kind == InputKind::PreWarm || ev.kind == InputKind::FocusAck {
                            continue;
                        }
                        match ev.kind {
                            InputKind::ReleaseAll => {
                                // Idempotent safety primitive: never gate on SeqWindow so
                                // zero-stuck-keys is guaranteed even across seq namespaces.
                                let _ = injector.release_all(&mut key_state);
                                continue;
                            }
                            InputKind::FocusEnter => {
                                // Epoch-fenced & idempotent in FocusStateMachine (independent of
                                // data-plane SeqWindow so control-synthesized FocusEnter never
                                // shifts SeqWindow.max_seq).
                                let edge_norm = (ev.val_a as f32 / 1_000_000.0).clamp(0.0, 1.0);
                                if fsm.commit_enter(ev.epoch, edge_norm) {
                                    injector.reset_mouse_accumulator();
                                    let (nx, ny) = fsm.tracker().normalized_pos();
                                    let _ = injector.warp_normalized(nx, ny);
                                    snap.focus = FocusOwner::Remote {
                                        edge_normalized: edge_norm,
                                    };
                                    snap.edge_crossings += 1;
                                    deferred_enter = Some((ev.epoch, edge_norm, nx, ny));
                                    rev_seq = rev_seq.wrapping_add(1).max(1);
                                    let ack = InputEvent::new_in_epoch(
                                        rev_seq,
                                        now_us,
                                        ev.epoch,
                                        InputKind::FocusAck,
                                        0,
                                        0,
                                        0,
                                    );
                                    let _ = session.send_input_datagram(&ack);
                                }
                                continue;
                            }
                            InputKind::FocusLeave => {
                                // Epoch-fenced & idempotent in FocusStateMachine. Only mutate
                                // accumulator/keys when this leave actually closes the active epoch.
                                let was_active = fsm.commit_leave(ev.epoch);
                                if was_active {
                                    injector.reset_mouse_accumulator();
                                    let _ = injector.release_all(&mut key_state);
                                    snap.focus = FocusOwner::Local;
                                    deferred_leave = Some(ev.epoch);
                                }
                                rev_seq = rev_seq.wrapping_add(1).max(1);
                                let ack = InputEvent::new_in_epoch(
                                    rev_seq,
                                    now_us,
                                    ev.epoch,
                                    InputKind::FocusAck,
                                    0,
                                    0,
                                    0,
                                );
                                let _ = session.send_input_datagram(&ack);
                                continue;
                            }
                            _ => {}
                        }
                        if !seen.mark_seen(ev.seq) {
                            continue;
                        }
                        match ev.kind {
                            InputKind::MouseAbs => {
                                if fsm
                                    .apply_mouse_abs(ev.epoch, ev.seq, ev.val_a, ev.val_b)
                                    .is_some()
                                {
                                    mouse_events += 1;
                                    abs_events += 1;
                                    let t0 = now_monotonic_us();
                                    let _ = injector.inject(&ev);
                                    inject_ring.record(now_monotonic_us().saturating_sub(t0));
                                    injected += 1;
                                }
                            }
                            InputKind::MouseAccum => {
                                if let Some((dx, dy, ret_opt)) =
                                    fsm.apply_mouse_accum(ev.epoch, ev.seq, ev.val_a, ev.val_b, now_us)
                                {
                                    acc_dx += dx as i64;
                                    acc_dy += dy as i64;
                                    mouse_events += 1;
                                    if let Some(norm) = ret_opt {
                                        let epoch = fsm.active_epoch();
                                        let (applied_x, applied_y) = fsm.last_applied_acc();
                                        let (px, py) = fsm.tracker().pos();
                                        let _ = injector.release_all(&mut key_state);
                                        injector.reset_mouse_accumulator();
                                        edge_returns += 1;
                                        snap.focus = FocusOwner::Local;
                                        snap.return_crossings = edge_returns;
                                        snap.events_injected = injected;
                                        publish_snapshot(&snapshot, &host, snap.clone());
                                        host.on_log(&format!(
                                            "  [focus] RETURN-EDGE crossed at ({px:.0},{py:.0}) -> handing back [0-RTT dgram+stream] (epoch={epoch}, norm={norm:.2})"
                                        ));
                                        // Symmetric fast-path FocusLeave datagram FIRST (zero stream HOL delay!)
                                        rev_seq = rev_seq.wrapping_add(1).max(1);
                                        let norm_u16 =
                                            (norm.clamp(0.0, 1.0) * 65_535.0).round() as u16;
                                        let leave_ev = InputEvent::new_in_epoch(
                                            rev_seq,
                                            now_us,
                                            epoch,
                                            InputKind::FocusLeave,
                                            norm_u16,
                                            applied_x,
                                            applied_y,
                                        );
                                        // 2x UDP loss redundancy: same-seq datagram sent twice before the
                                        // reliable stream backup; receiver commit_leave is epoch-idempotent.
                                        let _ = session.send_input_datagram(&leave_ev);
                                        let _ = session.send_input_datagram(&leave_ev);
                                        let _ = ctrl_tx
                                            .lock()
                                            .await
                                            .send(&ControlMessage::FocusLeave {
                                                epoch,
                                                edge_normalized: norm,
                                                applied_acc_x: applied_x,
                                                applied_acc_y: applied_y,
                                            })
                                            .await;
                                        continue;
                                    }
                                    let t0 = now_monotonic_us();
                                    let _ = injector.inject(&ev);
                                    inject_ring.record(now_monotonic_us().saturating_sub(t0));
                                    injected += 1;
                                }
                            }
                            InputKind::KeyDown => {
                                if !fsm.accepts_event(ev.epoch) {
                                    continue;
                                }
                                if let Some(KeyTransition::KeyDown(hid)) =
                                    key_state.on_key_down(ev.code as u8, now_us)
                                {
                                    let out = InputEvent::new_in_epoch(
                                        ev.seq,
                                        ev.ts_us,
                                        ev.epoch,
                                        InputKind::KeyDown,
                                        hid as u16,
                                        0,
                                        0,
                                    );
                                    let t0 = now_monotonic_us();
                                    let _ = injector.inject(&out);
                                    inject_ring.record(now_monotonic_us().saturating_sub(t0));
                                    injected += 1;
                                }
                            }
                            InputKind::KeyUp => {
                                if !fsm.accepts_event(ev.epoch) {
                                    continue;
                                }
                                if let Some(KeyTransition::KeyUp(hid)) =
                                    key_state.on_key_up(ev.code as u8, now_us)
                                {
                                    let out = InputEvent::new_in_epoch(
                                        ev.seq,
                                        ev.ts_us,
                                        ev.epoch,
                                        InputKind::KeyUp,
                                        hid as u16,
                                        0,
                                        0,
                                    );
                                    let t0 = now_monotonic_us();
                                    let _ = injector.inject(&out);
                                    inject_ring.record(now_monotonic_us().saturating_sub(t0));
                                    injected += 1;
                                }
                            }
                            InputKind::MouseButton => {
                                if !fsm.accepts_event(ev.epoch) {
                                    continue;
                                }
                                let down = ev.val_a != 0;
                                let _ = key_state.on_button(ev.code as u8, down, now_us);
                                let t0 = now_monotonic_us();
                                let _ = injector.inject(&ev);
                                inject_ring.record(now_monotonic_us().saturating_sub(t0));
                                injected += 1;
                            }
                            _ => {
                                if !fsm.accepts_event(ev.epoch) {
                                    continue;
                                }
                                let t0 = now_monotonic_us();
                                let _ = injector.inject(&ev);
                                inject_ring.record(now_monotonic_us().saturating_sub(t0));
                                injected += 1;
                            }
                        }
                    }
                    if let Some((epoch, edge_norm, nx, ny)) = deferred_enter {
                        publish_snapshot(&snapshot, &host, snap.clone());
                        host.on_log(&format!(
                            "  [focus] ENTERED receiver [0-RTT dgram] (epoch={epoch}, norm={edge_norm:.2}, warp=({nx:.3},{ny:.3}))"
                        ));
                    }
                    if let Some(epoch) = deferred_leave {
                        publish_snapshot(&snapshot, &host, snap.clone());
                        host.on_log(&format!(
                            "  [focus] LEFT receiver [0-RTT dgram] (epoch={epoch})"
                        ));
                    }
                }
                _ = deadman => {
                    let _ = injector.release_all(&mut key_state);
                }
                Some(mut fresh) = topo_rx.recv() => {
                    if !fresh.displays.is_empty() && fresh.displays != current_topo.displays {
                        topo_generation = topo_generation.saturating_add(1);
                        fresh.generation = topo_generation;
                        let (w, h) = fresh.bounding_size();
                        screen_w = w as f64;
                        screen_h = h as f64;
                        current_topo = fresh;
                        fsm.tracker_mut().set_dimensions(screen_w, screen_h);
                        if fsm.is_active() {
                            let (nx, ny) = fsm.tracker().normalized_pos();
                            let _ = injector.warp_normalized(nx, ny);
                        }
                        host.on_log(&format!(
                            "  [topology] display change detected -> {}x{} ({} displays, gen={})",
                            w,
                            h,
                            current_topo.displays.len(),
                            current_topo.generation
                        ));
                        let _ = ctrl_tx
                            .lock()
                            .await
                            .send(&ControlMessage::TopologyUpdate(current_topo.clone()))
                            .await;
                    }
                }
            }
        }

        // Generation-fenced ordered teardown (sleep, shutdown or disconnect), exactly once:
        //   1. release every held key/button (Zero-Stuck-Keys) BEFORE anything else,
        //   2. cancel clipboard workers, stop control/topology tasks, close the session,
        //   3. release the display-sleep assertion,
        //   4. acknowledge sleep to the OS (only for `SystemWillSleep`) strictly last.
        let shutdown_requested = matches!(session_end, SessionEnd::Shutdown);
        let clip_reason = session_end.clipboard_reason();
        let teardown_reason = session_end.teardown_reason();
        let report = power.teardown.execute_ordered(
            session_gen,
            teardown_reason,
            || {
                injector
                    .release_all(&mut key_state)
                    .map_err(|e| e.to_string())
            },
            || {
                if let Some(t) = topo_poll_task {
                    t.abort();
                }
                // Cancel queued/in-flight clipboard transfers and unlink staged temp files
                // BEFORE tearing down the control task.
                clip_rx.cancel(clip_reason);
                ctrl_task.abort();
                session.close();
                let _ = std::fs::remove_dir(&rx_staging);
                Ok(())
            },
            || {
                drop(display_guard);
                Ok(())
            },
            session_end.into_ack(),
        );
        log_teardown(&host, &report);
        let held_after = key_state.pressed_keys().count();
        host.on_log(&format!(
            "peer {peer_addr} disconnected (injected {injected} events, abs={abs_events}, stale_dropped={}, held_keys={held_after})",
            fsm.stale_dropped()
        ));
        if shutdown_requested {
            break;
        }
        snap.peer_connected = false;
        snap.peer_addr = None;
        snap.focus = FocusOwner::Local;
        publish_snapshot(&snapshot, &host, snap);
    }

    let mut final_snap = (*snapshot.load_full()).clone();
    final_snap.running = false;
    final_snap.peer_connected = false;
    final_snap.focus = FocusOwner::Local;
    publish_snapshot(&snapshot, &host, final_snap);
    server.close();
    Ok(())
}

#[derive(Clone, Copy, Default)]
struct CaptureStateSample {
    streaming: bool,
    focus_epoch: u32,
    edge_bits: u64,
    tap_timeout: bool,
    last_tap_overhead_us: u64,
    last_return_dead_us: u64,
    last_return_actor_us: u64,
    last_cursor_cg_error: i32,
    warp_spikes_suppressed: u64,
    human_override: bool,
}

struct CaptureCallbacks<'a> {
    set_peer_connected: &'a (dyn Fn(bool) + Send + Sync),
    set_streaming: &'a (dyn Fn(bool, f64, f64, f64) + Send + Sync),
    set_remote_dims: Arc<dyn Fn(u32, u32) + Send + Sync>,
    next_epoch: &'a (dyn Fn() -> u32 + Send + Sync),
    read_state: &'a (dyn Fn() -> CaptureStateSample + Send + Sync),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PumpExit {
    Disconnected,
    Shutdown,
    /// `SystemWillSleep` tore the session down; reconnect (if enabled) after wake.
    Sleep,
}

struct RemoteReturnSignal {
    epoch: u32,
    edge_normalized: f64,
    applied_acc_x: i32,
    applied_acc_y: i32,
    from_datagram: bool,
}

#[allow(clippy::too_many_arguments)]
async fn run_sender_virtual_supervisor(
    peer: &QuicPeer,
    cfg: &SenderConfig,
    initial_session: Option<PeerSession>,
    initial_addr: Option<SocketAddr>,
    cons: &mut rtrb::Consumer<InputEvent>,
    host: &Arc<dyn EngineHost>,
    snapshot: &Arc<ArcSwap<EngineSnapshot>>,
    wake: &Arc<Notify>,
    cmd_rx: &mut mpsc::UnboundedReceiver<EngineCommand>,
) {
    let streaming = Arc::new(AtomicBool::new(false));
    let edge_bits = Arc::new(AtomicU64::new(0.5f64.to_bits()));
    let epoch = Arc::new(AtomicU32::new(0));
    let s_set = streaming.clone();
    let e_set = edge_bits.clone();
    let s_conn = streaming.clone();
    let s_read = streaming.clone();
    let e_read = edge_bits.clone();
    let ep_next = epoch.clone();
    let ep_read = epoch.clone();
    let cbs = CaptureCallbacks {
        set_peer_connected: &move |connected| {
            if !connected {
                s_conn.store(false, Ordering::SeqCst);
            }
        },
        set_streaming: &move |active, norm, _carry_dx, _carry_dy| {
            e_set.store(norm.to_bits(), Ordering::SeqCst);
            s_set.store(active, Ordering::SeqCst);
        },
        set_remote_dims: Arc::new(|_w, _h| {}),
        next_epoch: &move || {
            ep_next
                .fetch_add(1, Ordering::AcqRel)
                .wrapping_add(1)
                .max(1)
        },
        read_state: &move || CaptureStateSample {
            streaming: s_read.load(Ordering::Relaxed),
            focus_epoch: ep_read.load(Ordering::Acquire),
            edge_bits: e_read.load(Ordering::Relaxed),
            ..CaptureStateSample::default()
        },
    };
    run_sender_supervisor(
        peer,
        cfg,
        initial_session,
        initial_addr,
        cons,
        host,
        snapshot,
        wake,
        cmd_rx,
        &cbs,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn run_sender_supervisor(
    peer: &QuicPeer,
    cfg: &SenderConfig,
    mut current_session: Option<PeerSession>,
    mut current_addr: Option<SocketAddr>,
    cons: &mut rtrb::Consumer<InputEvent>,
    host: &Arc<dyn EngineHost>,
    snapshot: &Arc<ArcSwap<EngineSnapshot>>,
    wake: &Arc<Notify>,
    cmd_rx: &mut mpsc::UnboundedReceiver<EngineCommand>,
    cbs: &CaptureCallbacks<'_>,
) {
    let mut consecutive_failures: u32 = 0;
    let mut last_dial_failed_net = false;
    let mut rebound_this_outage = false;
    let mut disconnected_at: Option<(Instant, SystemTime)> = None;
    let mut power = EnginePower::new(cfg.power.as_ref());
    // One debounced (75 ms trailing edge, 150 ms cap) rebind per wake / network-change burst,
    // shared by the active pump and the reconnect backoff so no burst is lost between them.
    let mut rebind = RebindCoordinator::default_window(cfg.power.clone(), cfg.network.clone());
    loop {
        let (session, active_addr) = match current_session.take() {
            Some(s) => (s, current_addr.take().unwrap_or(cfg.target_addr)),
            None => {
                (cbs.set_peer_connected)(false);
                if !cfg.auto_reconnect {
                    break;
                }
                // Detect system sleep/wake by comparing wall-clock vs monotonic elapsed time
                // (monotonic Instant pauses during system sleep while SystemTime advances).
                let wake_detected = disconnected_at.is_some_and(|(mono, wall)| {
                    let mono_el = mono.elapsed();
                    let wall_el = wall.elapsed().unwrap_or(mono_el);
                    wall_el.saturating_sub(mono_el) >= Duration::from_secs(3)
                });
                if wake_detected {
                    // Reset failure counter on wake so a sleeping laptop gets a fresh retry window.
                    consecutive_failures = 0;
                    rebound_this_outage = false;
                    disconnected_at = Some((Instant::now(), SystemTime::now()));
                }
                // Ephemeral pinned sessions give up after bounded retries (~45s awake) so a
                // remote-stopped session does not redial forever.
                if cfg.expected_server_node_id.is_some() && consecutive_failures >= 12 {
                    host.on_log("  [net] pinned peer unreachable after retries; ending session");
                    break;
                }
                let backoff_ms = match consecutive_failures {
                    0 => 500,
                    1 => 1_000,
                    2 => 2_000,
                    3 => 3_500,
                    _ => 5_000,
                };
                let mut should_shutdown = false;
                let mut wake_rebind: Option<RebindEvent> = None;
                let retry_sleep = tokio::time::sleep(Duration::from_millis(backoff_ms));
                tokio::pin!(retry_sleep);
                loop {
                    tokio::select! {
                        biased;
                        ack = power.next_sleep() => {
                            // Not connected: nothing to tear down.
                            ack.acknowledge();
                        }
                        ev = rebind.next_rebind() => {
                            // Wake or network change: the path the backoff was waiting out is
                            // gone, so stop waiting and redial on a fresh socket right away.
                            wake_rebind = Some(ev);
                            break;
                        }
                        cmd = cmd_rx.recv() => {
                            match cmd {
                                Some(EngineCommand::Shutdown) | None => {
                                    should_shutdown = true;
                                    break;
                                }
                                Some(EngineCommand::RequestTelemetry(tx)) => {
                                    let _ = tx.send(None);
                                }
                                Some(EngineCommand::MeasurePing(tx)) => {
                                    let _ = tx.send(None);
                                }
                                _ => {}
                            }
                        }
                        _ = &mut retry_sleep => break,
                    }
                }
                if should_shutdown {
                    break;
                }
                if let Some(ev) = wake_rebind {
                    consecutive_failures = 0;
                    rebound_this_outage = true;
                    host.on_log(
                        "  [net] backoff cancelled by wake/network change -> redialing now",
                    );
                    // Port, QoS marking and kernel buffers survive; a failure keeps the old socket.
                    let _ = debounced_rebind_and_flush(peer, host, "sender", ev).await;
                }
                let prolonged_disconnect = disconnected_at
                    .is_some_and(|(t, _)| t.elapsed() >= SLEEP_WAKE_REBIND_THRESHOLD);
                if !rebound_this_outage
                    && (wake_detected || last_dial_failed_net || prolonged_disconnect)
                {
                    rebound_this_outage = true;
                    match peer.rebind_and_flush().await {
                        Ok(()) => {
                            host.on_log(
                                "  [net] rebind_and_flush UDP socket for sleep/wake recovery",
                            );
                        }
                        Err(e) => {
                            host.on_log(&format!("  [net] rebind_and_flush failed: {e}"));
                        }
                    }
                }
                let dial_res = {
                    let dial = dial_sender_session(peer, cfg);
                    tokio::pin!(dial);
                    loop {
                        tokio::select! {
                            biased;
                            ack = power.next_sleep() => {
                                // Abandon the in-flight dial and let the OS sleep; redial after wake.
                                ack.acknowledge();
                                break None;
                            }
                            cmd = cmd_rx.recv() => match cmd {
                                Some(EngineCommand::Shutdown) | None => {
                                    should_shutdown = true;
                                    break None;
                                }
                                // Answer probes without abandoning the dial, so a UI polling
                                // telemetry during reconnect never pushes it back into backoff.
                                Some(EngineCommand::RequestTelemetry(tx)) => {
                                    let _ = tx.send(None);
                                }
                                Some(EngineCommand::MeasurePing(tx)) => {
                                    let _ = tx.send(None);
                                }
                                _ => {}
                            },
                            res = &mut dial => break Some(res),
                        }
                    }
                };
                if should_shutdown {
                    break;
                }
                let Some(dial_res) = dial_res else {
                    disconnected_at.get_or_insert_with(|| (Instant::now(), SystemTime::now()));
                    continue;
                };
                match dial_res {
                    Ok((s, addr)) => {
                        consecutive_failures = 0;
                        last_dial_failed_net = false;
                        rebound_this_outage = false;
                        host.on_log(&format!("  [net] reconnected to {addr}"));
                        (s, addr)
                    }
                    Err(e) => {
                        consecutive_failures = consecutive_failures.saturating_add(1);
                        last_dial_failed_net = is_network_rebind_error(&e);
                        disconnected_at.get_or_insert_with(|| (Instant::now(), SystemTime::now()));
                        continue;
                    }
                }
            }
        };

        // Drain any stale events from before this connection came up.
        while cons.pop().is_ok() {}

        let exit = run_sender_pump_core(
            peer,
            session,
            active_addr,
            cons,
            host,
            snapshot,
            wake,
            cmd_rx,
            cfg.enable_clipboard,
            cbs,
            &mut power,
            &mut rebind,
        )
        .await;

        if exit == PumpExit::Shutdown || !cfg.auto_reconnect {
            break;
        }
        disconnected_at = Some((Instant::now(), SystemTime::now()));
    }

    (cbs.set_peer_connected)(false);
    let mut final_snap = (*snapshot.load_full()).clone();
    final_snap.running = false;
    final_snap.peer_connected = false;
    final_snap.focus = FocusOwner::Local;
    publish_snapshot(snapshot, host, final_snap);
}

/// Source of inbound `+10` control messages (production: QUIC [`ControlReceiver`]).
trait ControlMessageSource: Send + 'static {
    /// Next control message, or `None` once the stream is closed.
    fn next_message(&mut self) -> impl Future<Output = Option<ControlMessage>> + Send;
}

impl ControlMessageSource for plugged_in_transport::ControlReceiver {
    async fn next_message(&mut self) -> Option<ControlMessage> {
        self.recv().await.ok()
    }
}

/// Shared state the sender-side control reader dispatches into.
struct SenderControlCtx {
    stream_ret_tx: mpsc::UnboundedSender<RemoteReturnSignal>,
    disc_flag: Arc<AtomicBool>,
    wake: Arc<Notify>,
    host: Arc<dyn EngineHost>,
    telemetry_waiters: Arc<Mutex<Vec<oneshot::Sender<Option<ReceiverTelemetry>>>>>,
    snapshot: Arc<ArcSwap<EngineSnapshot>>,
    dims_cb: Arc<dyn Fn(u32, u32) + Send + Sync>,
    clipboard: Arc<ClipboardSenderSession>,
}

/// Sender-side control reader. `ClipboardRequest` is validated and enqueued with a
/// non-blocking `try_send` — this loop NEVER reads the OS clipboard or awaits bulk I/O, so a
/// stalled clipboard stream can never delay `FocusLeave` / `TopologyUpdate` / telemetry RPCs.
async fn run_sender_control_reader<S: ControlMessageSource>(mut src: S, ctx: SenderControlCtx) {
    while let Some(msg) = src.next_message().await {
        match msg {
            ControlMessage::TopologyUpdate(topo) => {
                let (w, h) = topo.bounding_size();
                (ctx.dims_cb)(w, h);
                let mut next = (*ctx.snapshot.load_full()).clone();
                next.remote_display_size = Some((w, h));
                next.remote_topology_generation = topo.generation;
                publish_snapshot(&ctx.snapshot, &ctx.host, next);
                ctx.host.on_log(&format!(
                    "  [topology] remote display bounding={}x{} ({} displays, gen={})",
                    w,
                    h,
                    topo.displays.len(),
                    topo.generation
                ));
            }
            ControlMessage::FocusLeave {
                epoch,
                edge_normalized,
                applied_acc_x,
                applied_acc_y,
            } => {
                let _ = ctx.stream_ret_tx.send(RemoteReturnSignal {
                    epoch,
                    edge_normalized: edge_normalized as f64,
                    applied_acc_x,
                    applied_acc_y,
                    from_datagram: false,
                });
                ctx.wake.notify_one();
            }
            ControlMessage::TelemetryReport(report) => {
                let mut next = (*ctx.snapshot.load_full()).clone();
                next.remote_telemetry = Some(report);
                ctx.snapshot.store(Arc::new(next));
                let waiters = std::mem::take(&mut *ctx.telemetry_waiters.lock().await);
                for tx in waiters {
                    let _ = tx.send(Some(report));
                }
            }
            ControlMessage::ClipboardRequest {
                offer_id,
                mime_type,
            } => {
                let _ = ctx.clipboard.handle_request(offer_id, &mime_type);
            }
            _ => {}
        }
    }
    // Control stream closed -> signal disconnect and wake pump immediately!
    ctx.disc_flag.store(true, Ordering::SeqCst);
    ctx.wake.notify_one();
}

struct PendingPing {
    seq: u64,
    sent_us: u64,
    reply: oneshot::Sender<Option<u64>>,
}

#[allow(clippy::too_many_arguments)]
async fn run_sender_pump_core(
    peer: &QuicPeer,
    session: PeerSession,
    target_addr: SocketAddr,
    cons: &mut rtrb::Consumer<InputEvent>,
    host: &Arc<dyn EngineHost>,
    snapshot: &Arc<ArcSwap<EngineSnapshot>>,
    wake: &Arc<Notify>,
    cmd_rx: &mut mpsc::UnboundedReceiver<EngineCommand>,
    enable_clipboard: bool,
    cbs: &CaptureCallbacks<'_>,
    power: &mut EnginePower,
    rebind: &mut RebindCoordinator,
) -> PumpExit {
    let local_addr = peer.local_addr().ok();
    let Ok(ctrl_raw) = session.open_control_channel().await else {
        host.on_log("  [net] failed to open control channel -> restoring local focus");
        (cbs.set_peer_connected)(false);
        return PumpExit::Disconnected;
    };
    (cbs.set_peer_connected)(true);
    let mut conn_snap = (*snapshot.load_full()).clone();
    conn_snap.running = true;
    conn_snap.peer_connected = true;
    if local_addr.is_some() {
        conn_snap.local_addr = local_addr;
    }
    conn_snap.peer_addr = Some(target_addr);
    conn_snap.focus = FocusOwner::Local;
    publish_snapshot(snapshot, host, conn_snap);
    // Keep the display awake only while connected to a peer.
    let session_gen = power.session_generation();
    let display_guard = power.hold_display(host);
    let (mut ctrl_tx_raw, ctrl_rx) = ctrl_raw.split();
    let (ctrl_send_tx, mut ctrl_send_rx) = mpsc::unbounded_channel::<ControlMessage>();

    let (ret_tx, mut ret_rx) = mpsc::unbounded_channel::<RemoteReturnSignal>();
    let peer_disconnected = Arc::new(AtomicBool::new(false));
    let telemetry_waiters: Arc<Mutex<Vec<oneshot::Sender<Option<ReceiverTelemetry>>>>> =
        Arc::new(Mutex::new(Vec::new()));
    let ping_waiter: Arc<Mutex<Option<PendingPing>>> = Arc::new(Mutex::new(None));

    // Dedicated non-blocking control-stream writer task so the real-time input pump NEVER
    // awaits a Mutex or QUIC stream write on FocusEnter / FocusLeave / TelemetryRequest!
    let writer_disc = peer_disconnected.clone();
    let writer_wake = wake.clone();
    let ctrl_writer_task = tokio::spawn(async move {
        while let Some(msg) = ctrl_send_rx.recv().await {
            if ctrl_tx_raw.send(&msg).await.is_err() {
                writer_disc.store(true, Ordering::SeqCst);
                writer_wake.notify_one();
                break;
            }
        }
    });

    // Materialize the `+10` bidirectional QUIC control stream immediately on connect so the
    // receiver leaves `accept_control_channel()` and pushes its live `TopologyUpdate` before
    // the first edge crossing (QUIC `open_bi` is lazy until the first byte is written).
    let _ = ctrl_send_tx.send(ControlMessage::Hello {
        protocol_version: 1,
        device_name: "plugged-in-sender".into(),
        capabilities: plugged_in_protocol::PeerCapabilities {
            input_capture: true,
            input_emulate: false,
            screen_capture: false,
            virtual_display: false,
            hevc_444: false,
            clipboard: enable_clipboard,
            biometric_auth: false,
        },
    });

    // Dedicated event-driven reverse datagram listener: handles `Pong`, symmetric 0-RTT
    // `FocusLeave` datagrams (zero stream HOL delay), and `FocusAck`.
    let rev_sess = session.clone();
    let pong_waiter = ping_waiter.clone();
    let rev_ret_tx = ret_tx.clone();
    let rev_wake = wake.clone();
    let reverse_dgram_task = tokio::spawn(async move {
        while let Ok(ev) = rev_sess.recv_input_datagram().await {
            match ev.kind {
                InputKind::Pong => {
                    let mut guard = pong_waiter.lock().await;
                    if let Some(pending) = guard.as_ref()
                        && ev.seq == pending.seq
                    {
                        let rtt_us = now_monotonic_us().saturating_sub(pending.sent_us);
                        if let Some(done) = guard.take() {
                            let _ = done.reply.send(Some(rtt_us));
                        }
                    }
                }
                InputKind::FocusLeave => {
                    let norm = (ev.code as f64 / 65_535.0).clamp(0.0, 1.0);
                    let _ = rev_ret_tx.send(RemoteReturnSignal {
                        epoch: ev.epoch,
                        edge_normalized: norm,
                        applied_acc_x: ev.val_a,
                        applied_acc_y: ev.val_b,
                        from_datagram: true,
                    });
                    rev_wake.notify_one();
                }
                _ => {}
            }
        }
    });

    // Decoupled clipboard transfer session: generation-bound offer table + bounded outbound
    // worker that re-reads the OS clipboard and streams `-10` bulk payloads OFF the control
    // reader, cancelled immediately on disconnect / shutdown / revocation / credential rotation.
    let clip_provider = shared_clipboard(native_clipboard());
    let clip_tx = ClipboardSenderSession::spawn(
        Arc::new(session.clone()),
        clip_provider.clone(),
        enable_clipboard,
        host_observer(host.clone()),
    );

    // Event-driven control receiver: handles TopologyUpdate, stream FocusLeave backup,
    // TelemetryReport, ClipboardRequest (non-blocking enqueue), and instant disconnect wakeup!
    let reader_task = tokio::spawn(run_sender_control_reader(
        ctrl_rx,
        SenderControlCtx {
            stream_ret_tx: ret_tx,
            disc_flag: peer_disconnected.clone(),
            wake: wake.clone(),
            host: host.clone(),
            telemetry_waiters: telemetry_waiters.clone(),
            snapshot: snapshot.clone(),
            dims_cb: cbs.set_remote_dims.clone(),
            clipboard: clip_tx.clone(),
        },
    ));

    // Dedicated off-thread clipboard poller: NEVER blocks the real-time mouse/keyboard loop!
    let cb_task = if enable_clipboard {
        let cb_ctrl = ctrl_send_tx.clone();
        let snap_cb = snapshot.clone();
        let clip_poll = clip_tx.clone();
        let provider = clip_provider.clone();
        Some(tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(750)).await;
                if clip_poll.is_cancelled() {
                    break;
                }
                let p = provider.clone();
                let Ok(meta) =
                    tokio::task::spawn_blocking(move || lock_provider(&p).poll_change()).await
                else {
                    break;
                };
                if let Some(m) = meta
                    && let Some(rec) = clip_poll.register_offer(&m)
                {
                    let mut next = (*snap_cb.load_full()).clone();
                    next.clipboard_offers += 1;
                    snap_cb.store(Arc::new(next));
                    let _ = cb_ctrl.send(ControlMessage::ClipboardOffer {
                        offer_id: rec.offer_id,
                        mime_type: rec.mime_type,
                        size_bytes: m.size_bytes,
                    });
                }
            }
        }))
    } else {
        None
    };

    let mut sender = session.input_sender();
    let mut packer = TwoLanePacker::default();
    let mut was_streaming = false;
    let mut current_epoch = 0u32;
    let mut last_returned_epoch = 0u32;
    let mut last_sent_acc = (0i32, 0i32);
    let mut forwarded = 0u64;
    let mut edge_crossings = 0u64;
    let mut return_crossings = 0u64;
    let mut wakeup_ring = LatencyRing::<256>::new();
    let mut tap_ring = LatencyRing::<256>::new();
    let mut return_dead_ring = LatencyRing::<256>::new();
    let mut return_actor_ring = LatencyRing::<256>::new();
    let mut last_recorded_tap_us = 0u64;
    let mut last_recorded_return_dead_us = 0u64;
    let mut last_recorded_return_actor_us = 0u64;
    let mut last_wakeup_us = 0u64;
    // Separate monotonic sequence spaces so control/release datagrams NEVER collide with
    // `TapContext` sequences and NEVER emit `seq == 0`!
    let mut control_seq = 0x4000_0000_0000_0000u64;
    let mut ping_seq = 0x8000_0000_0000_0000u64;
    let mut last_snap_publish = Instant::now();

    let flush_event = |ev: InputEvent,
                       packer: &mut TwoLanePacker,
                       snd: &mut plugged_in_transport::InputSender,
                       forwarded: &mut u64,
                       wakeup_ring: &mut LatencyRing<256>,
                       last_wakeup_us: &mut u64| {
        let now_us = now_monotonic_us();
        if ev.ts_us != 0 {
            let w = now_us.saturating_sub(ev.ts_us);
            *last_wakeup_us = w;
            wakeup_ring.record(w);
        }
        let mut bundle = [ev; 4];
        let n = packer.pack(ev, now_us, &mut bundle);
        let _ = snd.send_bundle(&bundle[..n]);
        *forwarded += 1;
    };

    let session_end;

    loop {
        let mut shutdown = false;
        let mut sleep_ack: Option<SleepAck> = None;
        let mut state_changed = false;
        let mut disconnected = peer_disconnected.load(Ordering::Relaxed) || session.is_closed();

        if !disconnected {
            tokio::select! {
                biased;
                ack = power.next_sleep() => {
                    sleep_ack = Some(ack);
                }
                ev = rebind.next_rebind() => {
                    // Wake / interface / route change mid-session: migrate onto a fresh socket
                    // (same port) and keep the session, focus epoch and pump state flowing.
                    if debounced_rebind_and_flush(peer, host, "sender", ev).await.is_ok()
                        && let Ok(now_local) = peer.local_addr()
                        && snapshot.load().local_addr != Some(now_local)
                    {
                        let mut next = (*snapshot.load_full()).clone();
                        next.local_addr = Some(now_local);
                        publish_snapshot(snapshot, host, next);
                    }
                }
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(EngineCommand::Shutdown) | None => {
                            shutdown = true;
                        }
                        Some(EngineCommand::FocusToRemote { edge_normalized }) => {
                            if !was_streaming {
                                let epoch = (cbs.next_epoch)();
                                current_epoch = epoch;
                                last_sent_acc = (0, 0);
                                (cbs.set_streaming)(true, edge_normalized as f64, 0.0, 0.0);
                                was_streaming = true;
                                edge_crossings += 1;
                                state_changed = true;
                                packer.reset();
                                control_seq = control_seq.wrapping_add(1);
                                let norm_micros =
                                    (edge_normalized.clamp(0.0, 1.0) * 1_000_000.0).round() as i32;
                                let enter_ev = InputEvent::new_in_epoch(
                                    control_seq,
                                    now_monotonic_us(),
                                    epoch,
                                    InputKind::FocusEnter,
                                    0,
                                    norm_micros,
                                    0,
                                );
                                flush_event(
                                    enter_ev,
                                    &mut packer,
                                    &mut sender,
                                    &mut forwarded,
                                    &mut wakeup_ring,
                                    &mut last_wakeup_us,
                                );
                                if ctrl_send_tx
                                    .send(ControlMessage::FocusEnter {
                                        epoch,
                                        edge_normalized,
                                    })
                                    .is_err()
                                {
                                    disconnected = true;
                                }
                            }
                        }
                        Some(EngineCommand::ReturnFocus { edge_normalized }) => {
                            (cbs.set_streaming)(false, edge_normalized as f64, 0.0, 0.0);
                            if was_streaming {
                                let epoch = current_epoch;
                                last_returned_epoch = last_returned_epoch.max(epoch);
                                was_streaming = false;
                                return_crossings += 1;
                                state_changed = true;
                                control_seq = control_seq.wrapping_add(1);
                                let rel = InputEvent::new_in_epoch(
                                    control_seq,
                                    now_monotonic_us(),
                                    epoch,
                                    InputKind::ReleaseAll,
                                    0,
                                    0,
                                    0,
                                );
                                control_seq = control_seq.wrapping_add(1);
                                let leave = InputEvent::new_in_epoch(
                                    control_seq,
                                    now_monotonic_us(),
                                    epoch,
                                    InputKind::FocusLeave,
                                    (edge_normalized.clamp(0.0, 1.0) * 65_535.0).round() as u16,
                                    0,
                                    0,
                                );
                                // Bundle [FocusLeave | ReleaseAll] in a single 64B datagram!
                                let _ = sender.send_bundle(&[leave, rel]);
                                let _ = ctrl_send_tx.send(ControlMessage::FocusLeave {
                                    epoch,
                                    edge_normalized,
                                    applied_acc_x: 0,
                                    applied_acc_y: 0,
                                });
                            }
                        }
                        Some(EngineCommand::InjectEvent(mut ev)) => {
                            if ev.epoch == 0 && current_epoch != 0 {
                                ev.epoch = current_epoch;
                            }
                            if ev.kind == InputKind::MouseAccum {
                                last_sent_acc = (ev.val_a, ev.val_b);
                            }
                            flush_event(
                                ev,
                                &mut packer,
                                &mut sender,
                                &mut forwarded,
                                &mut wakeup_ring,
                                &mut last_wakeup_us,
                            );
                        }
                        Some(EngineCommand::RequestTelemetry(reply)) => {
                            telemetry_waiters.lock().await.push(reply);
                            if ctrl_send_tx.send(ControlMessage::TelemetryRequest).is_err() {
                                disconnected = true;
                            }
                        }
                        Some(EngineCommand::MeasurePing(reply)) => {
                            ping_seq = ping_seq.wrapping_add(1);
                            let now = now_monotonic_us();
                            *ping_waiter.lock().await = Some(PendingPing {
                                seq: ping_seq,
                                sent_us: now,
                                reply,
                            });
                            let ping = InputEvent::new_in_epoch(
                                ping_seq,
                                now,
                                current_epoch,
                                InputKind::Ping,
                                0,
                                0,
                                0,
                            );
                            if session.send_input_datagram(&ping).is_err() {
                                disconnected = true;
                            }
                        }
                        Some(EngineCommand::UpdateTopology(_)) => {}
                        Some(EngineCommand::RevokeClipboard { reason }) => {
                            clip_tx.cancel(reason);
                        }
                    }
                }
                _ = session.closed() => {
                    disconnected = true;
                }
                _ = wake.notified() => {
                    if peer_disconnected.load(Ordering::Relaxed) || session.is_closed() {
                        disconnected = true;
                    }
                }
            }
        }

        if let Some(ack) = sleep_ack {
            host.on_log("  [power] system will sleep -> ordered session teardown");
            session_end = SessionEnd::Sleep(ack);
            break;
        }

        if shutdown {
            session_end = SessionEnd::Shutdown;
            break;
        }

        if disconnected {
            session_end = SessionEnd::Disconnect;
            break;
        }

        // Process remote-initiated FocusLeave signals (0-RTT datagram + stream backup),
        // deduplicated strictly by epoch so the first arrival wins and carry is lossless!
        while let Ok(sig) = ret_rx.try_recv() {
            if sig.epoch != 0 && sig.epoch <= last_returned_epoch {
                continue;
            }
            if sig.epoch != 0 && current_epoch != 0 && sig.epoch < current_epoch {
                continue;
            }
            if was_streaming {
                last_returned_epoch = last_returned_epoch.max(sig.epoch.max(current_epoch));
                let (carry_dx, carry_dy) = if last_sent_acc != (0, 0) {
                    (
                        last_sent_acc
                            .0
                            .saturating_sub(sig.applied_acc_x)
                            .clamp(-120, 120) as f64,
                        last_sent_acc
                            .1
                            .saturating_sub(sig.applied_acc_y)
                            .clamp(-120, 120) as f64,
                    )
                } else {
                    (0.0, 0.0)
                };
                host.on_log(&format!(
                    "  [focus] <- REMOTE RETURNED FOCUS [{}] (epoch={}, norm={:.2}, carry=({:.0},{:.0}))",
                    if sig.from_datagram { "0-RTT dgram" } else { "stream" },
                    sig.epoch,
                    sig.edge_normalized,
                    carry_dx,
                    carry_dy
                ));
                (cbs.set_streaming)(false, sig.edge_normalized, carry_dx, carry_dy);
                was_streaming = false;
                return_crossings += 1;
                state_changed = true;
            }
        }

        let sample = (cbs.read_state)();
        if sample.last_tap_overhead_us != 0 && sample.last_tap_overhead_us != last_recorded_tap_us {
            last_recorded_tap_us = sample.last_tap_overhead_us;
            tap_ring.record(sample.last_tap_overhead_us);
        }
        if sample.last_return_dead_us != 0
            && sample.last_return_dead_us != last_recorded_return_dead_us
        {
            last_recorded_return_dead_us = sample.last_return_dead_us;
            return_dead_ring.record(sample.last_return_dead_us);
        }
        if sample.last_return_actor_us != 0
            && sample.last_return_actor_us != last_recorded_return_actor_us
        {
            last_recorded_return_actor_us = sample.last_return_actor_us;
            return_actor_ring.record(sample.last_return_actor_us);
        }

        // Drain the wait-free ring FIRST so fast-path `FocusEnter`/`FocusLeave` + motion
        // hit the wire in <15us before any control logging!
        let mut pending_mouse: Option<InputEvent> = None;
        let mut local_return_event: Option<(u32, f32)> = None;
        while let Ok(ev) = cons.pop() {
            if ev.kind == InputKind::PreWarm {
                let _ = session.send_input_datagram(&ev);
                continue;
            }
            if ev.kind == InputKind::FocusEnter {
                if let Some(m) = pending_mouse.take() {
                    flush_event(
                        m,
                        &mut packer,
                        &mut sender,
                        &mut forwarded,
                        &mut wakeup_ring,
                        &mut last_wakeup_us,
                    );
                }
                current_epoch = ev.epoch.max(current_epoch);
                last_sent_acc = (0, 0);
                packer.reset();
                flush_event(
                    ev,
                    &mut packer,
                    &mut sender,
                    &mut forwarded,
                    &mut wakeup_ring,
                    &mut last_wakeup_us,
                );
                continue;
            }
            if ev.kind == InputKind::FocusLeave {
                if let Some(m) = pending_mouse.take() {
                    flush_event(
                        m,
                        &mut packer,
                        &mut sender,
                        &mut forwarded,
                        &mut wakeup_ring,
                        &mut last_wakeup_us,
                    );
                }
                control_seq = control_seq.wrapping_add(1);
                let rel = InputEvent::new_in_epoch(
                    control_seq,
                    now_monotonic_us(),
                    ev.epoch,
                    InputKind::ReleaseAll,
                    0,
                    0,
                    0,
                );
                // Pack FocusLeave + ReleaseAll together into the discrete FEC lane so a single
                // 64B datagram atomically closes the epoch and releases all held keys!
                let mut tmp = [ev; 4];
                let now_us = now_monotonic_us();
                let _ = packer.pack(ev, now_us, &mut tmp);
                let n = packer.pack(rel, now_us, &mut tmp);
                let _ = sender.send_bundle(&tmp[..n]);
                forwarded += 1;
                let norm = (ev.val_a as f32 / 1_000_000.0).clamp(0.0, 1.0);
                local_return_event = Some((ev.epoch, norm));
                continue;
            }
            if ev.kind == InputKind::MouseAccum || ev.kind == InputKind::MouseAbs {
                if ev.kind == InputKind::MouseAccum {
                    last_sent_acc = (ev.val_a, ev.val_b);
                }
                pending_mouse = Some(ev);
            } else {
                if let Some(m) = pending_mouse.take() {
                    flush_event(
                        m,
                        &mut packer,
                        &mut sender,
                        &mut forwarded,
                        &mut wakeup_ring,
                        &mut last_wakeup_us,
                    );
                }
                flush_event(
                    ev,
                    &mut packer,
                    &mut sender,
                    &mut forwarded,
                    &mut wakeup_ring,
                    &mut last_wakeup_us,
                );
            }
        }
        if let Some(m) = pending_mouse.take() {
            flush_event(
                m,
                &mut packer,
                &mut sender,
                &mut forwarded,
                &mut wakeup_ring,
                &mut last_wakeup_us,
            );
        }

        // Complete reliable ControlChannel backup for 0-RTT local returns detected in TapContext.
        if let Some((epoch, norm)) = local_return_event {
            last_returned_epoch = last_returned_epoch.max(epoch);
            if was_streaming {
                was_streaming = false;
                return_crossings += 1;
                state_changed = true;
            }
            let _ = ctrl_send_tx.send(ControlMessage::FocusLeave {
                epoch,
                edge_normalized: norm,
                applied_acc_x: 0,
                applied_acc_y: 0,
            });
            host.on_log(&format!(
                "  [focus] <- 0-RTT LOCAL RETURN (epoch={epoch}, norm={norm:.2})"
            ));
        }

        // Only treat `sample.streaming && !was_streaming` as a fresh entry when the capture's
        // focus epoch is strictly newer than `last_returned_epoch` (prevents false re-entry
        // during the <1ms window while CursorActor completes `warp -> associate(1) -> show`).
        let fresh_capture_entry = sample.streaming
            && !was_streaming
            && (sample.focus_epoch == 0 || sample.focus_epoch > last_returned_epoch);

        if fresh_capture_entry {
            let norm = f64::from_bits(sample.edge_bits) as f32;
            let epoch = sample.focus_epoch.max(current_epoch);
            current_epoch = epoch;
            edge_crossings += 1;
            let _ = ctrl_send_tx.send(ControlMessage::FocusEnter {
                epoch,
                edge_normalized: norm,
            });
            host.on_log(&format!(
                "  [focus] -> STREAMING TO REMOTE (epoch={epoch}, norm={norm:.2})"
            ));
            was_streaming = true;
            state_changed = true;
        } else if !sample.streaming && was_streaming {
            let epoch = current_epoch;
            last_returned_epoch = last_returned_epoch.max(epoch);
            control_seq = control_seq.wrapping_add(1);
            let rel = InputEvent::new_in_epoch(
                control_seq,
                now_monotonic_us(),
                epoch,
                InputKind::ReleaseAll,
                0,
                0,
                0,
            );
            let _ = sender.send_bundle(&[rel]);
            let _ = ctrl_send_tx.send(ControlMessage::FocusLeave {
                epoch,
                edge_normalized: 0.5,
                applied_acc_x: 0,
                applied_acc_y: 0,
            });
            host.on_log(&format!("  [focus] <- RETURNED LOCALLY (epoch={epoch})"));
            was_streaming = false;
            return_crossings += 1;
            state_changed = true;
        }

        if sample.tap_timeout {
            control_seq = control_seq.wrapping_add(1);
            let rel = InputEvent::new_in_epoch(
                control_seq,
                now_monotonic_us(),
                current_epoch,
                InputKind::ReleaseAll,
                0,
                0,
                0,
            );
            let _ = sender.send_bundle(&[rel]);
        }

        if state_changed || last_snap_publish.elapsed() >= Duration::from_millis(50) {
            let (wp50, wp99) = wakeup_ring.percentiles();
            let (tp50, tp99) = tap_ring.percentiles();
            let (rd50, rd99) = return_dead_ring.percentiles();
            let (ra50, ra99) = return_actor_ring.percentiles();
            let mut next = (*snapshot.load_full()).clone();
            next.focus = if was_streaming {
                FocusOwner::Remote {
                    edge_normalized: f64::from_bits(sample.edge_bits) as f32,
                }
            } else {
                FocusOwner::Local
            };
            next.events_forwarded = forwarded;
            next.edge_crossings = edge_crossings;
            next.return_crossings = return_crossings;
            next.last_tap_overhead_us = sample.last_tap_overhead_us;
            next.last_wakeup_send_us = last_wakeup_us;
            next.wakeup_send_p50_us = wp50;
            next.wakeup_send_p99_us = wp99;
            next.tap_overhead_p50_us = tp50;
            next.tap_overhead_p99_us = tp99;
            next.last_return_dead_us = sample.last_return_dead_us;
            next.return_dead_p50_us = rd50;
            next.return_dead_p99_us = rd99;
            next.return_actor_p50_us = ra50;
            next.return_actor_p99_us = ra99;
            next.last_cursor_cg_error = sample.last_cursor_cg_error;
            next.warp_spikes_suppressed = sample.warp_spikes_suppressed;
            next.human_override = sample.human_override;
            publish_snapshot(snapshot, host, next);
            last_snap_publish = Instant::now();
        }
    }

    let exit_reason = match session_end {
        SessionEnd::Disconnect => PumpExit::Disconnected,
        SessionEnd::Shutdown => PumpExit::Shutdown,
        SessionEnd::Sleep(_) => PumpExit::Sleep,
    };
    let clip_reason = session_end.clipboard_reason();
    let teardown_reason = session_end.teardown_reason();
    // Generation-fenced ordered teardown, exactly once per session:
    //   1. release held input (`ReleaseAll`) and restore local focus,
    //   2. cancel clipboard workers, stop control/reader/clipboard tasks, close the session,
    //   3. release the display-sleep assertion,
    //   4. acknowledge sleep to the OS (only for `SystemWillSleep`) strictly last.
    let report = power.teardown.execute_ordered(
        session_gen,
        teardown_reason,
        || {
            match exit_reason {
                PumpExit::Disconnected => {
                    host.on_log(
                        "  [net] peer disconnected -> restoring local mouse & keyboard control",
                    );
                    (cbs.set_peer_connected)(false);
                    if was_streaming {
                        (cbs.set_streaming)(false, 0.5, 0.0, 0.0);
                    }
                }
                PumpExit::Shutdown | PumpExit::Sleep => {
                    // On sleep always emit `ReleaseAll` (the peer may still hold keys even if
                    // focus already returned); on shutdown only while streaming remote.
                    if was_streaming || exit_reason == PumpExit::Sleep {
                        let epoch = current_epoch;
                        control_seq = control_seq.wrapping_add(1).max(1);
                        let rel = InputEvent::new_in_epoch(
                            control_seq,
                            now_monotonic_us(),
                            epoch,
                            InputKind::ReleaseAll,
                            0,
                            0,
                            0,
                        );
                        let _ = sender.send_bundle(&[rel]);
                        host.on_log(&format!(
                            "  [power] released held input (ReleaseAll seq={control_seq:#x}, epoch={epoch})"
                        ));
                    }
                    if was_streaming {
                        (cbs.set_streaming)(false, 0.5, 0.0, 0.0);
                        let _ = ctrl_send_tx.send(ControlMessage::FocusLeave {
                            epoch: current_epoch,
                            edge_normalized: 0.5,
                            applied_acc_x: 0,
                            applied_acc_y: 0,
                        });
                    }
                    if exit_reason == PumpExit::Sleep {
                        (cbs.set_peer_connected)(false);
                    }
                }
            }
            Ok(())
        },
        || {
            // Cancel every queued/in-flight clipboard transfer immediately.
            clip_tx.cancel(clip_reason);
            host.on_log(&format!(
                "  [power] cancelled clipboard transfer workers ({clip_reason})"
            ));
            reader_task.abort();
            reverse_dgram_task.abort();
            ctrl_writer_task.abort();
            if let Some(t) = cb_task {
                t.abort();
            }
            session.close();
            Ok(())
        },
        || {
            drop(display_guard);
            Ok(())
        },
        session_end.into_ack(),
    );
    log_teardown(host, &report);
    // Fail any in-flight telemetry/ping waiters immediately rather than hanging until timeout.
    for tx in std::mem::take(&mut *telemetry_waiters.lock().await) {
        let _ = tx.send(None);
    }
    if let Some(pending) = ping_waiter.lock().await.take() {
        let _ = pending.reply.send(None);
    }
    let mut disc_snap = (*snapshot.load_full()).clone();
    disc_snap.peer_connected = false;
    disc_snap.focus = FocusOwner::Local;
    publish_snapshot(snapshot, host, disc_snap);
    exit_reason
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::SilentHost;
    use plugged_in_protocol::{MouseAccumulator, hid};

    mod clipboard_reader {
        use super::*;
        use crate::clipboard::test_support::{
            FakeClipboard, TestTransport, copy, recording_observer, wait_until,
        };
        use crate::clipboard::{ClipboardTransferEvent, RequestDisposition};
        use plugged_in_platform::traits::CLIPBOARD_MIME_TEXT_UTF8;

        impl ControlMessageSource for mpsc::UnboundedReceiver<ControlMessage> {
            fn next_message(&mut self) -> impl Future<Output = Option<ControlMessage>> + Send {
                self.recv()
            }
        }

        struct Harness {
            msg_tx: mpsc::UnboundedSender<ControlMessage>,
            ret_rx: mpsc::UnboundedReceiver<RemoteReturnSignal>,
            dims: Arc<AtomicU64>,
            waiters: Arc<Mutex<Vec<oneshot::Sender<Option<ReceiverTelemetry>>>>>,
            snapshot: Arc<ArcSwap<EngineSnapshot>>,
            disc: Arc<AtomicBool>,
            reader: JoinHandle<()>,
        }

        fn spawn_reader(clipboard: Arc<ClipboardSenderSession>) -> Harness {
            let (msg_tx, msg_rx) = mpsc::unbounded_channel();
            let (ret_tx, ret_rx) = mpsc::unbounded_channel();
            let dims = Arc::new(AtomicU64::new(0));
            let dims_c = dims.clone();
            let waiters = Arc::new(Mutex::new(Vec::new()));
            let snapshot = Arc::new(ArcSwap::from_pointee(EngineSnapshot::default()));
            let disc = Arc::new(AtomicBool::new(false));
            let reader = tokio::spawn(run_sender_control_reader(
                msg_rx,
                SenderControlCtx {
                    stream_ret_tx: ret_tx,
                    disc_flag: disc.clone(),
                    wake: Arc::new(Notify::new()),
                    host: Arc::new(SilentHost),
                    telemetry_waiters: waiters.clone(),
                    snapshot: snapshot.clone(),
                    dims_cb: Arc::new(move |w, h| {
                        dims_c.store((u64::from(w) << 32) | u64::from(h), Ordering::SeqCst);
                    }),
                    clipboard,
                },
            ));
            Harness {
                msg_tx,
                ret_rx,
                dims,
                waiters,
                snapshot,
                disc,
                reader,
            }
        }

        #[tokio::test]
        async fn clipboard_stalled_bulk_stream_never_delays_control_rpcs() {
            let (transport, _in) = TestTransport::new(true);
            let provider = shared_clipboard(Box::new(FakeClipboard::new()));
            let (observer, events) = recording_observer();
            let clip =
                ClipboardSenderSession::spawn(transport.clone(), provider.clone(), true, observer);
            let mut g = 0;
            let meta = copy(&provider, &mut g, CLIPBOARD_MIME_TEXT_UTF8, b"big-payload");
            clip.register_offer(&meta).unwrap();
            let mut h = spawn_reader(clip.clone());

            // Request the offer: the worker starts the bulk send, which stalls forever.
            h.msg_tx
                .send(ControlMessage::ClipboardRequest {
                    offer_id: meta.change_id,
                    mime_type: meta.mime_type.clone(),
                })
                .unwrap();
            tokio::time::timeout(Duration::from_secs(2), transport.send_started.notified())
                .await
                .expect("bulk send must start");

            // Concurrent control RPCs must all be processed promptly while bulk is stalled.
            let (tel_tx, tel_rx) = oneshot::channel();
            h.waiters.lock().await.push(tel_tx);
            let report = ReceiverTelemetry {
                held_keys: 3,
                ..ReceiverTelemetry::default()
            };
            let t0 = Instant::now();
            h.msg_tx
                .send(ControlMessage::FocusEnter {
                    epoch: 7,
                    edge_normalized: 0.5,
                })
                .unwrap();
            h.msg_tx.send(ControlMessage::TelemetryRequest).unwrap();
            h.msg_tx
                .send(ControlMessage::FocusLeave {
                    epoch: 7,
                    edge_normalized: 0.25,
                    applied_acc_x: 1,
                    applied_acc_y: 2,
                })
                .unwrap();
            h.msg_tx
                .send(ControlMessage::TopologyUpdate(DisplayTopology {
                    generation: 4,
                    displays: vec![DisplayRect {
                        x: 0,
                        y: 0,
                        width: 2560,
                        height: 1440,
                        scale_milli: 1000,
                    }],
                }))
                .unwrap();
            h.msg_tx
                .send(ControlMessage::TelemetryReport(report))
                .unwrap();

            let leave = h.ret_rx.recv().await.expect("FocusLeave dispatched");
            assert_eq!(leave.epoch, 7);
            assert!(!leave.from_datagram);
            let got = tel_rx.await.unwrap().expect("TelemetryReport dispatched");
            assert_eq!(got.held_keys, 3);
            assert_eq!(h.dims.load(Ordering::SeqCst), (2560u64 << 32) | 1440);
            assert_eq!(h.snapshot.load().remote_topology_generation, 4);
            let elapsed = t0.elapsed();
            assert!(
                elapsed < Duration::from_millis(10),
                "control RPCs delayed by stalled bulk stream: {elapsed:?}"
            );
            // The bulk stream is still stalled and nothing was delivered.
            assert!(transport.sent().is_empty());
            assert!(!clip.worker_finished());

            // Revocation cancels the stalled transfer immediately; the reader keeps running.
            let t1 = Instant::now();
            clip.cancel(ClipboardCancelReason::Revocation);
            assert!(wait_until(Duration::from_secs(1), || clip.worker_finished()).await);
            assert!(t1.elapsed() < Duration::from_millis(100));
            assert!(lock_events(&events).iter().any(|e| matches!(
                e,
                ClipboardTransferEvent::Cancelled {
                    reason: Some(ClipboardCancelReason::Revocation),
                    offer_id: Some(_)
                }
            )));
            h.msg_tx
                .send(ControlMessage::FocusLeave {
                    epoch: 8,
                    edge_normalized: 0.5,
                    applied_acc_x: 0,
                    applied_acc_y: 0,
                })
                .unwrap();
            assert_eq!(h.ret_rx.recv().await.unwrap().epoch, 8);

            // Disconnect: control stream closes -> reader exits and flags disconnect.
            drop(h.msg_tx);
            h.reader.await.unwrap();
            assert!(h.disc.load(Ordering::SeqCst));
        }

        #[tokio::test]
        async fn clipboard_control_reader_copy_a_offer_a_copy_b_request_a_sends_nothing() {
            let (transport, _in) = TestTransport::new(false);
            let provider = shared_clipboard(Box::new(FakeClipboard::new()));
            let (observer, events) = recording_observer();
            let clip =
                ClipboardSenderSession::spawn(transport.clone(), provider.clone(), true, observer);
            let h = spawn_reader(clip.clone());

            let mut g = 0;
            let offer_a = copy(&provider, &mut g, CLIPBOARD_MIME_TEXT_UTF8, b"copy-A");
            clip.register_offer(&offer_a).unwrap();
            let _ = copy(&provider, &mut g, CLIPBOARD_MIME_TEXT_UTF8, b"copy-B");
            h.msg_tx
                .send(ControlMessage::ClipboardRequest {
                    offer_id: offer_a.change_id,
                    mime_type: offer_a.mime_type.clone(),
                })
                .unwrap();
            assert!(
                wait_until(Duration::from_secs(2), || lock_events(&events).iter().any(|e| {
                    matches!(e, ClipboardTransferEvent::StaleOffer { offer_id, .. } if *offer_id == offer_a.change_id)
                }))
                .await
            );
            assert!(
                transport.sent().is_empty(),
                "copy B must never be sent for offer A"
            );
            assert_eq!(
                clip.handle_request(offer_a.change_id, &offer_a.mime_type),
                RequestDisposition::Denied(crate::clipboard::ClipboardDenyReason::Unmatched)
            );

            // Credential rotation: in-flight work cancelled, later requests refused.
            clip.cancel(ClipboardCancelReason::CredentialRotation);
            let offer_c = copy(&provider, &mut g, CLIPBOARD_MIME_TEXT_UTF8, b"copy-C");
            assert!(clip.register_offer(&offer_c).is_none());
            assert!(wait_until(Duration::from_secs(1), || clip.worker_finished()).await);
            assert!(transport.sent().is_empty());
        }

        fn lock_events(
            events: &Arc<std::sync::Mutex<Vec<ClipboardTransferEvent>>>,
        ) -> std::sync::MutexGuard<'_, Vec<ClipboardTransferEvent>> {
            events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        }
    }

    mod power_teardown {
        use super::*;
        use plugged_in_platform::power::{
            MockPowerBackend, MockPowerOp, PowerBackend, PowerEventSink,
        };
        use std::collections::BTreeSet;
        use std::sync::Mutex as StdMutex;

        type Timeline = Arc<StdMutex<Vec<String>>>;

        fn push(timeline: &Timeline, entry: String) {
            timeline
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(entry);
        }

        fn entries(timeline: &Timeline) -> Vec<String> {
            timeline
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        }

        /// Records every log line into the shared timeline.
        struct RecordingHost(Timeline);

        impl EngineHost for RecordingHost {
            fn on_snapshot(&self, _snapshot: EngineSnapshot) {}
            fn on_log(&self, line: &str) {
                push(&self.0, format!("log:{line}"));
            }
        }

        /// Records key transitions into the timeline and tracks currently held keys.
        struct RecordingInjector {
            timeline: Timeline,
            held: Arc<StdMutex<BTreeSet<u16>>>,
        }

        impl InputInjector for RecordingInjector {
            fn inject(&mut self, event: &InputEvent) -> Result<(), PlatformError> {
                let mut held = self
                    .held
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match event.kind {
                    InputKind::KeyDown => {
                        held.insert(event.code);
                        push(&self.timeline, format!("inject:KeyDown:{}", event.code));
                    }
                    InputKind::KeyUp => {
                        held.remove(&event.code);
                        push(&self.timeline, format!("inject:KeyUp:{}", event.code));
                    }
                    _ => {}
                }
                Ok(())
            }

            fn warp_normalized(&mut self, _x: f64, _y: f64) -> Result<(), PlatformError> {
                Ok(())
            }
        }

        /// Delegates to [`MockPowerBackend`] while stamping display-assertion transitions into
        /// the shared timeline (with the OS sleep-ack count observed at that instant).
        struct TimelineBackend {
            mock: Arc<MockPowerBackend>,
            timeline: Timeline,
        }

        impl PowerBackend for TimelineBackend {
            fn begin_latency_critical(&self) -> Result<(), PlatformError> {
                self.mock.begin_latency_critical()
            }
            fn end_latency_critical(&self) {
                self.mock.end_latency_critical();
            }
            fn create_display_sleep_assertion(&self, reason: &str) -> Result<(), PlatformError> {
                push(&self.timeline, "power:create_display".into());
                self.mock.create_display_sleep_assertion(reason)
            }
            fn release_display_sleep_assertion(&self) {
                push(
                    &self.timeline,
                    format!("power:release_display(acks={})", self.mock.sleep_acks()),
                );
                self.mock.release_display_sleep_assertion();
            }
            fn declare_user_activity(&self, reason: &str) -> Result<(), PlatformError> {
                self.mock.declare_user_activity(reason)
            }
            fn start_monitor(&self, sink: PowerEventSink) -> Result<(), PlatformError> {
                self.mock.start_monitor(sink)
            }
            fn stop_monitor(&self) {
                self.mock.stop_monitor();
            }
        }

        struct PowerRig {
            mock: Arc<MockPowerBackend>,
            power: Arc<PowerCoordinator>,
            timeline: Timeline,
        }

        fn power_rig() -> PowerRig {
            let mock = MockPowerBackend::new();
            let timeline: Timeline = Arc::new(StdMutex::new(Vec::new()));
            let power = PowerCoordinator::with_backend(Arc::new(TimelineBackend {
                mock: mock.clone(),
                timeline: timeline.clone(),
            }));
            PowerRig {
                mock,
                power,
                timeline,
            }
        }

        async fn wait_for(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
            let deadline = Instant::now() + timeout;
            while Instant::now() < deadline {
                if cond() {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            cond()
        }

        fn index_of(events: &[String], what: &str, pred: impl Fn(&str) -> bool) -> usize {
            events
                .iter()
                .position(|e| pred(e))
                .unwrap_or_else(|| panic!("missing {what} in timeline: {events:#?}"))
        }

        fn op_index(ops: &[MockPowerOp], op: &MockPowerOp) -> usize {
            ops.iter()
                .position(|o| o == op)
                .unwrap_or_else(|| panic!("missing {op:?} in mock ops: {ops:?}"))
        }

        fn receiver_cfg() -> ReceiverConfig {
            let mut rcfg = ReceiverConfig::new(
                "127.0.0.1:0".parse().unwrap(),
                ModifierPolicy::Physical,
                Edge::Left,
                1920.0,
                1080.0,
            );
            rcfg.inject_to_os = false;
            rcfg
        }

        fn sender_cfg(addr: SocketAddr) -> SenderConfig {
            let mut scfg = SenderConfig::new(addr, PathKind::DirectLan, Edge::Right);
            scfg.capture_os = false;
            // Never touch the developer's real OS clipboard from tests.
            scfg.enable_clipboard = false;
            scfg
        }

        async fn hold_shift(sender: &Engine) {
            sender.send_command(EngineCommand::FocusToRemote {
                edge_normalized: 0.5,
            });
            tokio::time::sleep(Duration::from_millis(20)).await;
            sender.send_command(EngineCommand::InjectEvent(InputEvent::new(
                1,
                now_monotonic_us(),
                InputKind::KeyDown,
                hid::KEY_LEFT_SHIFT as u16,
                0,
                0,
            )));
            let tel = sender
                .request_telemetry(Duration::from_millis(500))
                .await
                .expect("telemetry while holding shift");
            assert!(tel.focus_active);
            assert_eq!(tel.held_keys, 1, "shift must be held before sleep");
        }

        #[test]
        fn config_builders_default_to_no_power_and_attach_coordinator() {
            let rig = power_rig();
            let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
            assert!(receiver_cfg().power.is_none());
            assert!(
                SenderConfig::new(addr, PathKind::DirectLan, Edge::Left)
                    .power
                    .is_none()
            );
            let rcfg = receiver_cfg().with_power(rig.power.clone());
            let scfg = SenderConfig::new(addr, PathKind::DirectLan, Edge::Left)
                .with_power(rig.power.clone());
            assert!(Arc::ptr_eq(rcfg.power.as_ref().unwrap(), &rig.power));
            assert!(Arc::ptr_eq(scfg.power.as_ref().unwrap(), &rig.power));
            let _ = format!("{rcfg:?} {scfg:?}");
        }

        #[tokio::test]
        async fn receiver_system_will_sleep_runs_strict_four_step_teardown() {
            let rig = power_rig();
            let held = Arc::new(StdMutex::new(BTreeSet::new()));
            let host = Arc::new(RecordingHost(rig.timeline.clone()));
            let receiver = Engine::spawn_receiver_with_injector(
                receiver_cfg().with_power(rig.power.clone()),
                host,
                Box::new(RecordingInjector {
                    timeline: rig.timeline.clone(),
                    held: held.clone(),
                }),
            )
            .await
            .unwrap();
            let addr = receiver.local_addr().unwrap();
            let sender = Engine::spawn_sender(sender_cfg(addr), Arc::new(SilentHost))
                .await
                .unwrap();

            assert!(
                wait_for(Duration::from_secs(2), || rig
                    .power
                    .is_display_sleep_prevented())
                .await,
                "receiver must hold the display-sleep assertion while a peer is connected"
            );
            assert_eq!(rig.power.display_sleep_assertion_count(), 1);
            hold_shift(&sender).await;
            assert_eq!(held.lock().unwrap().len(), 1);

            let mark = entries(&rig.timeline).len();
            let acked = rig.mock.trigger_will_sleep();
            assert!(
                wait_for(Duration::from_secs(2), || acked.load(Ordering::Acquire)).await,
                "receiver must acknowledge sleep after teardown"
            );

            let events = entries(&rig.timeline)[mark..].to_vec();
            let shift_up = format!("inject:KeyUp:{}", hid::KEY_LEFT_SHIFT);
            let release_input = index_of(&events, "ReleaseAll KeyUp", |e| e == shift_up);
            let clipboard = index_of(&events, "clipboard cancel", |e| {
                e.contains("[clipboard] transfers cancelled (shutdown)")
            });
            let display = index_of(&events, "display release", |e| {
                e.starts_with("power:release_display")
            });
            assert!(
                release_input < clipboard,
                "ReleaseAll must precede clipboard cancel: {events:#?}"
            );
            assert!(
                clipboard < display,
                "clipboard cancel must precede display release: {events:#?}"
            );
            assert_eq!(
                events[display], "power:release_display(acks=0)",
                "display assertion must be released BEFORE the sleep ack"
            );

            let ops = rig.mock.ops();
            let release_op = op_index(&ops, &MockPowerOp::ReleaseDisplayAssertion);
            let ack_op = op_index(&ops, &MockPowerOp::SleepAcknowledged);
            assert!(release_op < ack_op, "SleepAck must fire last: {ops:?}");
            assert_eq!(ops.last(), Some(&MockPowerOp::SleepAcknowledged));
            assert_eq!(rig.mock.sleep_acks(), 1);
            assert!(
                held.lock().unwrap().is_empty(),
                "zero stuck keys after sleep"
            );
            assert_eq!(rig.power.display_sleep_assertion_count(), 0);
            assert!(!rig.power.is_display_sleep_prevented());
            assert!(
                wait_for(Duration::from_secs(1), || !receiver
                    .snapshot()
                    .peer_connected)
                .await
            );

            sender.shutdown().await.unwrap();
            receiver.shutdown().await.unwrap();
            assert_eq!(rig.mock.display_assertion_releases(), 1);
        }

        #[tokio::test]
        async fn sender_system_will_sleep_releases_input_clipboard_display_then_acks() {
            let rig = power_rig();
            let remote_tl: Timeline = Arc::new(StdMutex::new(Vec::new()));
            let remote_held = Arc::new(StdMutex::new(BTreeSet::new()));
            let receiver = Engine::spawn_receiver_with_injector(
                receiver_cfg(),
                Arc::new(SilentHost),
                Box::new(RecordingInjector {
                    timeline: remote_tl,
                    held: remote_held.clone(),
                }),
            )
            .await
            .unwrap();
            let addr = receiver.local_addr().unwrap();
            let host = Arc::new(RecordingHost(rig.timeline.clone()));
            let sender = Engine::spawn_sender(sender_cfg(addr).with_power(rig.power.clone()), host)
                .await
                .unwrap();

            assert!(
                wait_for(Duration::from_secs(2), || rig
                    .power
                    .is_display_sleep_prevented())
                .await,
                "sender must hold the display-sleep assertion while connected"
            );
            hold_shift(&sender).await;

            let mark = entries(&rig.timeline).len();
            let acked = rig.mock.trigger_will_sleep();
            assert!(
                wait_for(Duration::from_secs(2), || acked.load(Ordering::Acquire)).await,
                "sender must acknowledge sleep after teardown"
            );

            let events = entries(&rig.timeline)[mark..].to_vec();
            let release_input = index_of(&events, "ReleaseAll", |e| {
                e.contains("[power] released held input (ReleaseAll seq=")
            });
            let clipboard = index_of(&events, "clipboard cancel", |e| {
                e.contains("[power] cancelled clipboard transfer workers (shutdown)")
            });
            let display = index_of(&events, "display release", |e| {
                e.starts_with("power:release_display")
            });
            assert!(
                release_input < clipboard,
                "ReleaseAll must precede clipboard cancel: {events:#?}"
            );
            assert!(
                clipboard < display,
                "clipboard cancel must precede display release: {events:#?}"
            );
            assert_eq!(events[display], "power:release_display(acks=0)");
            assert!(
                !events.iter().any(|e| e.contains("ReleaseAll seq=0x0,")),
                "ReleaseAll seq must be non-zero"
            );

            let ops = rig.mock.ops();
            let release_op = op_index(&ops, &MockPowerOp::ReleaseDisplayAssertion);
            let ack_op = op_index(&ops, &MockPowerOp::SleepAcknowledged);
            assert!(release_op < ack_op, "SleepAck must fire last: {ops:?}");
            assert_eq!(rig.mock.sleep_acks(), 1);
            assert_eq!(rig.power.display_sleep_assertion_count(), 0);

            // Local focus restored and the remote ends with zero stuck keys.
            assert!(
                wait_for(Duration::from_secs(1), || {
                    let s = sender.snapshot();
                    !s.peer_connected && matches!(s.focus, FocusOwner::Local)
                })
                .await
            );
            assert!(
                wait_for(Duration::from_secs(1), || remote_held
                    .lock()
                    .unwrap()
                    .is_empty())
                .await,
                "remote must end with zero stuck keys"
            );

            sender.shutdown().await.unwrap();
            receiver.shutdown().await.unwrap();
            assert_eq!(rig.mock.display_assertion_releases(), 1);
        }

        #[tokio::test]
        async fn final_disconnect_and_shutdown_release_display_assertion_without_sleep_ack() {
            let rx_rig = power_rig();
            let tx_rig = power_rig();
            let receiver = Engine::spawn_receiver(
                receiver_cfg().with_power(rx_rig.power.clone()),
                Arc::new(SilentHost),
            )
            .await
            .unwrap();
            let addr = receiver.local_addr().unwrap();

            // Session 1: both sides hold exactly one assertion while connected.
            let sender = Engine::spawn_sender(
                sender_cfg(addr).with_power(tx_rig.power.clone()),
                Arc::new(SilentHost),
            )
            .await
            .unwrap();
            assert!(
                wait_for(Duration::from_secs(2), || {
                    rx_rig.power.display_sleep_assertion_count() == 1
                        && tx_rig.power.display_sleep_assertion_count() == 1
                })
                .await
            );

            // Sender shutdown releases its assertion; the receiver's disconnect releases its own.
            sender.shutdown().await.unwrap();
            assert_eq!(tx_rig.power.display_sleep_assertion_count(), 0);
            assert!(
                wait_for(Duration::from_secs(2), || {
                    rx_rig.power.display_sleep_assertion_count() == 0
                })
                .await,
                "receiver disconnect must release the display-sleep assertion"
            );
            assert_eq!(rx_rig.mock.display_assertion_releases(), 1);

            // Session 2 (next generation) re-acquires, and receiver shutdown releases it again.
            let sender2 = Engine::spawn_sender(sender_cfg(addr), Arc::new(SilentHost))
                .await
                .unwrap();
            assert!(
                wait_for(Duration::from_secs(2), || {
                    rx_rig.power.display_sleep_assertion_count() == 1
                })
                .await
            );
            receiver.shutdown().await.unwrap();
            assert_eq!(rx_rig.power.display_sleep_assertion_count(), 0);
            assert_eq!(rx_rig.mock.display_assertion_creates(), 2);
            assert_eq!(rx_rig.mock.display_assertion_releases(), 2);
            sender2.shutdown().await.unwrap();

            for rig in [&rx_rig, &tx_rig] {
                assert_eq!(
                    rig.mock.sleep_acks(),
                    0,
                    "no sleep ack without SystemWillSleep"
                );
                assert!(!rig.power.is_display_sleep_prevented());
            }
        }

        /// `W3-03`: debounced (~75 ms) `rebind_and_flush()` recovery on real loopback engines.
        mod rebind_recovery {
            use super::*;
            use plugged_in_platform::{MockNetworkBackend, NetworkChangeKind};

            /// Recovery budget from the first trigger to a verified live session.
            const RECOVERY_BUDGET: Duration = Duration::from_millis(250);

            fn net_rig() -> (Arc<MockNetworkBackend>, Arc<NetworkCoordinator>) {
                let backend = MockNetworkBackend::new();
                let network = NetworkCoordinator::with_backend(backend.clone());
                (backend, network)
            }

            /// Like [`wait_for`] but polls every 1 ms so measured timings stay tight.
            async fn wait_fast(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
                let deadline = Instant::now() + timeout;
                while Instant::now() < deadline {
                    if cond() {
                        return true;
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                cond()
            }

            fn logs_with(timeline: &Timeline, needle: &str) -> Vec<String> {
                entries(timeline)
                    .into_iter()
                    .filter(|e| e.contains(needle))
                    .collect()
            }

            /// Retry short pings until one round-trips (a datagram lost mid-migration is fine).
            async fn ping_until_ok(sender: &Engine, timeout: Duration) -> u64 {
                let deadline = Instant::now() + timeout;
                while Instant::now() < deadline {
                    if let Some(rtt) = sender.measure_ping_us(Duration::from_millis(30)).await {
                        return rtt;
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                panic!("no live ping within {timeout:?}");
            }

            fn key(kind: InputKind, code: u8) -> EngineCommand {
                EngineCommand::InjectEvent(InputEvent::new(
                    0,
                    now_monotonic_us(),
                    kind,
                    u16::from(code),
                    0,
                    0,
                ))
            }

            /// Inject `KeyDown(A)` and wait until the receiver reports it held.
            async fn deliver_key_a(sender: &Engine, held: &Arc<StdMutex<BTreeSet<u16>>>) {
                sender.send_command(key(InputKind::KeyDown, hid::KEY_A));
                assert!(
                    wait_fast(Duration::from_secs(1), || {
                        held.lock().unwrap().contains(&u16::from(hid::KEY_A))
                    })
                    .await,
                    "KeyDown(A) must reach the receiver after the rebind"
                );
            }

            /// Release A, hand focus back and prove zero stuck keys on the receiver.
            async fn release_and_assert_zero_stuck(
                sender: &Engine,
                held: &Arc<StdMutex<BTreeSet<u16>>>,
            ) {
                sender.send_command(key(InputKind::KeyUp, hid::KEY_A));
                sender.send_command(EngineCommand::ReturnFocus {
                    edge_normalized: 0.5,
                });
                assert!(
                    wait_fast(Duration::from_secs(1), || held.lock().unwrap().is_empty()).await,
                    "receiver must end with zero stuck keys"
                );
                let tel = sender
                    .request_telemetry(Duration::from_millis(500))
                    .await
                    .expect("telemetry after return");
                assert!(!tel.focus_active);
                assert_eq!(tel.held_keys, 0, "zero stuck keys");
                assert_eq!(tel.held_buttons, 0);
            }

            struct LivePair {
                receiver: Engine,
                sender: Engine,
                rx_tl: Timeline,
                tx_tl: Timeline,
                held: Arc<StdMutex<BTreeSet<u16>>>,
                addr: SocketAddr,
            }

            async fn live_pair(
                rcfg: ReceiverConfig,
                scfg: impl FnOnce(SocketAddr) -> SenderConfig,
            ) -> LivePair {
                let rx_tl: Timeline = Arc::new(StdMutex::new(Vec::new()));
                let tx_tl: Timeline = Arc::new(StdMutex::new(Vec::new()));
                let held = Arc::new(StdMutex::new(BTreeSet::new()));
                let receiver = Engine::spawn_receiver_with_injector(
                    rcfg,
                    Arc::new(RecordingHost(rx_tl.clone())),
                    Box::new(RecordingInjector {
                        timeline: rx_tl.clone(),
                        held: held.clone(),
                    }),
                )
                .await
                .unwrap();
                let addr = receiver.local_addr().unwrap();
                let sender =
                    Engine::spawn_sender(scfg(addr), Arc::new(RecordingHost(tx_tl.clone())))
                        .await
                        .unwrap();
                ping_until_ok(&sender, Duration::from_secs(2)).await;
                sender.send_command(EngineCommand::FocusToRemote {
                    edge_normalized: 0.5,
                });
                let tel = sender
                    .request_telemetry(Duration::from_millis(500))
                    .await
                    .expect("telemetry before the burst");
                assert!(tel.focus_active, "focus must be remote before the burst");
                LivePair {
                    receiver,
                    sender,
                    rx_tl,
                    tx_tl,
                    held,
                    addr,
                }
            }

            /// The receiver's post-rebind local address, parsed from its single rebind log line.
            fn rebound_local(line: &str) -> SocketAddr {
                line.rsplit("-> local ")
                    .next()
                    .and_then(|s| s.trim().parse().ok())
                    .unwrap_or_else(|| panic!("no local addr in {line:?}"))
            }

            #[test]
            fn config_builders_default_to_no_network_and_attach_coordinator() {
                let (_backend, network) = net_rig();
                let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
                assert!(receiver_cfg().network.is_none());
                assert!(sender_cfg(addr).network.is_none());
                let rcfg = receiver_cfg().with_network(network.clone());
                let scfg = sender_cfg(addr).with_network(network.clone());
                assert!(Arc::ptr_eq(rcfg.network.as_ref().unwrap(), &network));
                assert!(Arc::ptr_eq(scfg.network.as_ref().unwrap(), &network));
            }

            #[test]
            fn sender_wildcard_bind_reaches_target_family() {
                let v4: SocketAddr = "127.0.0.1:9".parse().unwrap();
                let v6: SocketAddr = "[::1]:9".parse().unwrap();
                let preferred = preferred_wildcard_bind_ip();
                assert_eq!(sender_wildcard_bind_addr(v4), SocketAddr::new(preferred, 0));
                let v6_bind = sender_wildcard_bind_addr(v6);
                assert!(v6_bind.is_ipv6() && v6_bind.ip().is_unspecified());
                assert_eq!(v6_bind.port(), 0);
            }

            #[tokio::test]
            async fn active_session_interface_flap_burst_coalesces_into_one_rebind_under_250ms() {
                let (net_backend, network) = net_rig();
                let pair = live_pair(receiver_cfg().with_network(network.clone()), |addr| {
                    sender_cfg(addr).with_network(network.clone())
                })
                .await;

                // A Wi-Fi flap: 4 interface/route changes over ~15 ms, seen by both engines.
                let started = Instant::now();
                for (i, kind) in [
                    NetworkChangeKind::InterfaceOrAddressChanged,
                    NetworkChangeKind::RouteChanged,
                    NetworkChangeKind::InterfaceOrAddressChanged,
                    NetworkChangeKind::RouteChanged,
                ]
                .into_iter()
                .enumerate()
                {
                    assert_eq!(net_backend.emit_change(kind), 2, "both engines must listen");
                    if i < 3 {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }

                assert!(
                    wait_fast(Duration::from_secs(1), || {
                        !logs_with(&pair.rx_tl, "receiver debounced rebind_and_flush").is_empty()
                            && !logs_with(&pair.tx_tl, "sender debounced rebind_and_flush")
                                .is_empty()
                    })
                    .await,
                    "both engines must rebind after the debounce"
                );
                let rebound_after = started.elapsed();
                let rtt_us = ping_until_ok(&pair.sender, RECOVERY_BUDGET).await;
                deliver_key_a(&pair.sender, &pair.held).await;
                let recovered = started.elapsed();
                eprintln!(
                    "[W3-03] flap burst: rebind done {rebound_after:?}, ping {rtt_us}us + input delivered {recovered:?}"
                );
                assert!(
                    rebound_after >= Duration::from_millis(70),
                    "rebind must wait for the 75 ms debounce: {rebound_after:?}"
                );
                assert!(
                    recovered < RECOVERY_BUDGET,
                    "recovery took {recovered:?} (budget {RECOVERY_BUDGET:?})"
                );

                // Exactly one coalesced rebind per side, and nothing more after a quiet window.
                tokio::time::sleep(Duration::from_millis(200)).await;
                let rx_lines = logs_with(&pair.rx_tl, "receiver debounced rebind_and_flush");
                let tx_lines = logs_with(&pair.tx_tl, "sender debounced rebind_and_flush");
                assert_eq!(rx_lines.len(), 1, "{rx_lines:#?}");
                assert_eq!(tx_lines.len(), 1, "{tx_lines:#?}");
                for line in rx_lines.iter().chain(&tx_lines) {
                    assert!(
                        line.contains("(#1 NetworkChange, coalesced=4)"),
                        "burst must fold into one event: {line}"
                    );
                }
                assert_eq!(
                    rebound_local(&rx_lines[0]),
                    pair.addr,
                    "receiver must keep its listening port"
                );
                assert!(
                    logs_with(&pair.rx_tl, "disconnected").is_empty(),
                    "the session must survive the rebind"
                );
                assert!(pair.sender.snapshot().peer_connected);
                assert!(pair.receiver.snapshot().peer_connected);

                release_and_assert_zero_stuck(&pair.sender, &pair.held).await;
                pair.sender.shutdown().await.unwrap();
                pair.receiver.shutdown().await.unwrap();
            }

            #[tokio::test]
            async fn active_session_wake_plus_network_change_recovers_under_250ms_with_zero_stuck_keys()
             {
                let rig = power_rig();
                let (net_backend, network) = net_rig();
                let pair = live_pair(
                    receiver_cfg()
                        .with_power(rig.power.clone())
                        .with_network(network.clone()),
                    |addr| {
                        sender_cfg(addr)
                            .with_power(rig.power.clone())
                            .with_network(network.clone())
                    },
                )
                .await;
                assert!(
                    wait_for(Duration::from_secs(1), || {
                        rig.power.display_sleep_assertion_count() == 2
                    })
                    .await,
                    "both engines hold a display-sleep assertion while connected"
                );

                let started = Instant::now();
                assert!(rig.mock.trigger_did_wake() >= 2, "both engines must listen");
                assert_eq!(
                    net_backend.emit_change(NetworkChangeKind::InterfaceOrAddressChanged),
                    2
                );

                assert!(
                    wait_fast(Duration::from_secs(1), || {
                        !logs_with(&pair.rx_tl, "receiver debounced rebind_and_flush").is_empty()
                            && !logs_with(&pair.tx_tl, "sender debounced rebind_and_flush")
                                .is_empty()
                    })
                    .await,
                    "both engines must rebind after the debounce"
                );
                let rebound_after = started.elapsed();
                let rtt_us = ping_until_ok(&pair.sender, RECOVERY_BUDGET).await;
                deliver_key_a(&pair.sender, &pair.held).await;
                let tel = pair
                    .sender
                    .request_telemetry(Duration::from_millis(200))
                    .await
                    .expect("telemetry after the rebind");
                let recovered = started.elapsed();
                eprintln!(
                    "[W3-03] wake+net burst: rebind done {rebound_after:?}, ping {rtt_us}us + input delivered {recovered:?}"
                );
                assert!(tel.focus_active, "focus epoch must survive the rebind");
                assert!(
                    tel.held_keys >= 1,
                    "held-key tracking must survive the rebind"
                );
                assert!(
                    rebound_after >= Duration::from_millis(70),
                    "rebind must wait for the 75 ms debounce: {rebound_after:?}"
                );
                assert!(
                    recovered < RECOVERY_BUDGET,
                    "recovery took {recovered:?} (budget {RECOVERY_BUDGET:?})"
                );

                let rx_lines = logs_with(&pair.rx_tl, "receiver debounced rebind_and_flush");
                let tx_lines = logs_with(&pair.tx_tl, "sender debounced rebind_and_flush");
                assert_eq!((rx_lines.len(), tx_lines.len()), (1, 1));
                for line in rx_lines.iter().chain(&tx_lines) {
                    assert!(
                        line.contains("(#1 Combined { wakes: 1, net_changes: 1 }, coalesced=2)"),
                        "wake + net change must fold into one event: {line}"
                    );
                }
                assert_eq!(rebound_local(&rx_lines[0]), pair.addr);
                // A wake is not a teardown: no sleep ack, display assertions still held.
                assert_eq!(rig.mock.sleep_acks(), 0);
                assert_eq!(rig.power.display_sleep_assertion_count(), 2);
                assert!(logs_with(&pair.rx_tl, "disconnected").is_empty());

                release_and_assert_zero_stuck(&pair.sender, &pair.held).await;
                pair.sender.shutdown().await.unwrap();
                pair.receiver.shutdown().await.unwrap();
            }

            #[tokio::test]
            async fn sleep_teardown_then_wake_cancels_backoff_and_reconnects_under_250ms() {
                let rig = power_rig();
                let pair = live_pair(receiver_cfg(), |addr| {
                    let mut scfg = sender_cfg(addr).with_power(rig.power.clone());
                    scfg.auto_reconnect = true;
                    scfg
                })
                .await;

                // Sleep: ordered teardown, ack, then the supervisor drops into its 500 ms backoff.
                let acked = rig.mock.trigger_will_sleep();
                assert!(
                    wait_for(Duration::from_secs(2), || acked.load(Ordering::Acquire)).await,
                    "sender must acknowledge sleep after teardown"
                );
                assert!(
                    wait_for(Duration::from_secs(1), || !pair
                        .sender
                        .snapshot()
                        .peer_connected)
                    .await
                );
                assert!(
                    wait_for(Duration::from_secs(1), || pair
                        .held
                        .lock()
                        .unwrap()
                        .is_empty())
                    .await
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
                assert!(
                    !pair.sender.snapshot().peer_connected,
                    "still in backoff before wake"
                );

                let woke = Instant::now();
                assert!(rig.mock.trigger_did_wake() >= 1);
                assert!(
                    wait_fast(Duration::from_secs(1), || pair
                        .sender
                        .snapshot()
                        .peer_connected)
                    .await,
                    "sender must reconnect after wake"
                );
                let reconnected = woke.elapsed();
                let rtt_us = ping_until_ok(&pair.sender, RECOVERY_BUDGET).await;
                let recovered = woke.elapsed();
                eprintln!(
                    "[W3-03] sleep->wake: reconnected {reconnected:?}, ping {rtt_us}us at {recovered:?} (backoff was 500 ms)"
                );
                assert!(
                    reconnected >= Duration::from_millis(70),
                    "redial must follow the 75 ms debounce: {reconnected:?}"
                );
                assert!(
                    recovered < RECOVERY_BUDGET,
                    "wake recovery took {recovered:?}; the 500 ms backoff was not cut short"
                );

                let tx = entries(&pair.tx_tl);
                let cancelled = index_of(&tx, "backoff cancel", |e| {
                    e.contains("[net] backoff cancelled by wake/network change")
                });
                let rebound = index_of(&tx, "sender rebind", |e| {
                    e.contains("sender debounced rebind_and_flush (#1 SystemWake, coalesced=1)")
                });
                let redialed = index_of(&tx, "reconnect", |e| e.contains("[net] reconnected to"));
                assert!(cancelled < rebound && rebound < redialed, "{tx:#?}");
                assert_eq!(rig.mock.sleep_acks(), 1);

                // The new session carries input cleanly from a fresh focus epoch.
                pair.sender.send_command(EngineCommand::FocusToRemote {
                    edge_normalized: 0.5,
                });
                deliver_key_a(&pair.sender, &pair.held).await;
                release_and_assert_zero_stuck(&pair.sender, &pair.held).await;
                pair.sender.shutdown().await.unwrap();
                pair.receiver.shutdown().await.unwrap();
            }
        }
    }

    #[tokio::test]
    async fn engine_loopback_virtual_precision_and_zero_stuck_keys() {
        let host = Arc::new(SilentHost);
        let mut rcfg = ReceiverConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            ModifierPolicy::Physical,
            Edge::Left,
            1920.0,
            1080.0,
        );
        rcfg.inject_to_os = false;
        let receiver = Engine::spawn_receiver(rcfg, host.clone()).await.unwrap();
        let addr = receiver.local_addr().unwrap();

        let mut scfg = SenderConfig::new(addr, PathKind::DirectLan, Edge::Right);
        scfg.capture_os = false;
        scfg.enable_clipboard = false;
        let sender = Engine::spawn_sender(scfg, host).await.unwrap();

        // Enter remote at Y = 0.5, press Shift+A, trace a closed 100x100 box, then return!
        sender.send_command(EngineCommand::FocusToRemote {
            edge_normalized: 0.5,
        });
        tokio::time::sleep(Duration::from_millis(20)).await;

        let mut acc = MouseAccumulator::new();
        let mut seq = 1u64;

        // Hold Shift + A while moving in a closed loop
        sender.send_command(EngineCommand::InjectEvent(InputEvent::new(
            seq,
            now_monotonic_us(),
            InputKind::KeyDown,
            hid::KEY_LEFT_SHIFT as u16,
            0,
            0,
        )));
        seq += 1;
        sender.send_command(EngineCommand::InjectEvent(InputEvent::new(
            seq,
            now_monotonic_us(),
            InputKind::KeyDown,
            hid::KEY_A as u16,
            0,
            0,
        )));
        seq += 1;

        let mut send_delta = |dx: i32, dy: i32| {
            let (ax, ay) = acc.push_delta(dx, dy);
            let ev = InputEvent::new(seq, now_monotonic_us(), InputKind::MouseAccum, 0, ax, ay);
            seq += 1;
            sender.send_command(EngineCommand::InjectEvent(ev));
        };

        for _ in 0..10 {
            send_delta(10, 0);
        }
        for _ in 0..10 {
            send_delta(0, 10);
        }
        for _ in 0..10 {
            send_delta(-10, 0);
        }
        for _ in 0..10 {
            send_delta(0, -10);
        }
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Verify live ping and closed-loop telemetry before returning focus
        let ping_us = sender
            .measure_ping_us(Duration::from_millis(500))
            .await
            .expect("live ping should succeed");
        assert!(ping_us < 50_000, "loopback ping too high: {ping_us}us");

        let tel = sender
            .request_telemetry(Duration::from_millis(500))
            .await
            .expect("telemetry RPC should succeed");
        assert!(tel.focus_active);
        assert_eq!(
            (tel.acc_dx, tel.acc_dy),
            (0, 0),
            "closed box must have 0 drift"
        );
        assert_eq!(tel.held_keys, 2);

        // Return focus mid-chord -> must auto-release all held keys (0 stuck keys!)
        sender.send_command(EngineCommand::ReturnFocus {
            edge_normalized: 0.5,
        });
        tokio::time::sleep(Duration::from_millis(30)).await;

        let tel_after = sender
            .request_telemetry(Duration::from_millis(500))
            .await
            .expect("telemetry RPC after return should succeed");
        assert!(!tel_after.focus_active);
        assert_eq!(tel_after.held_keys, 0, "zero stuck keys invariant failed");
        assert_eq!(tel_after.held_buttons, 0);

        sender.shutdown().await.unwrap();
        receiver.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn engine_disconnect_restores_local_focus_and_auto_reconnects() {
        let host = Arc::new(SilentHost);
        let mut rcfg = ReceiverConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            ModifierPolicy::Physical,
            Edge::Right,
            1920.0,
            1080.0,
        );
        rcfg.inject_to_os = false;
        let receiver1 = Engine::spawn_receiver(rcfg.clone(), host.clone())
            .await
            .unwrap();
        let addr = receiver1.local_addr().unwrap();

        let mut scfg = SenderConfig::new(addr, PathKind::DirectLan, Edge::Left);
        scfg.capture_os = false;
        scfg.enable_clipboard = false;
        scfg.auto_reconnect = true;
        let sender = Engine::spawn_sender(scfg, host.clone()).await.unwrap();

        // Focus onto remote peer.
        sender.send_command(EngineCommand::FocusToRemote {
            edge_normalized: 0.5,
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(matches!(sender.snapshot().focus, FocusOwner::Remote { .. }));
        assert!(sender.snapshot().peer_connected);

        // Kill receiver mid-session -> sender MUST immediately restore Local focus!
        receiver1.shutdown().await.unwrap();
        let mut restored = false;
        for _ in 0..40 {
            let s = sender.snapshot();
            if !s.peer_connected && matches!(s.focus, FocusOwner::Local) {
                restored = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(
            restored,
            "sender must restore Local focus immediately on receiver disconnect"
        );

        // Restart receiver on the exact same port -> sender MUST auto-reconnect cleanly!
        // (Allow brief macOS UDP socket teardown before rebinding the exact same ephemeral port.)
        rcfg.bind_addr = addr;
        let mut receiver2_opt = None;
        for _ in 0..20 {
            match Engine::spawn_receiver(rcfg.clone(), host.clone()).await {
                Ok(r) => {
                    receiver2_opt = Some(r);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(15)).await,
            }
        }
        let receiver2 = receiver2_opt.expect("rebind receiver on same port after teardown");
        let mut reconnected = false;
        for _ in 0..60 {
            if sender.snapshot().peer_connected {
                reconnected = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            reconnected,
            "sender must auto-reconnect when receiver returns"
        );

        // Verify live focus + telemetry work again after reconnect!
        sender.send_command(EngineCommand::FocusToRemote {
            edge_normalized: 0.4,
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        let tel = sender
            .request_telemetry(Duration::from_millis(500))
            .await
            .expect("telemetry must succeed after auto-reconnect");
        assert!(tel.focus_active);
        assert_eq!(tel.held_keys, 0);

        sender.shutdown().await.unwrap();
        receiver2.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn engine_epoch_fencing_and_mouse_abs_loopback() {
        let host = Arc::new(SilentHost);
        let mut rcfg = ReceiverConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            ModifierPolicy::Physical,
            Edge::Right,
            1920.0,
            1080.0,
        );
        rcfg.inject_to_os = false;
        let receiver = Engine::spawn_receiver(rcfg, host.clone()).await.unwrap();
        let addr = receiver.local_addr().unwrap();

        let mut scfg = SenderConfig::new(addr, PathKind::DirectLan, Edge::Left);
        scfg.capture_os = false;
        scfg.enable_clipboard = false;
        let sender = Engine::spawn_sender(scfg, host).await.unwrap();

        // Epoch 1: enter remote, send MouseAbs to exact center (32768, 32768)
        sender.send_command(EngineCommand::FocusToRemote {
            edge_normalized: 0.5,
        });
        tokio::time::sleep(Duration::from_millis(25)).await;

        sender.send_command(EngineCommand::InjectEvent(InputEvent::new_in_epoch(
            10,
            now_monotonic_us(),
            1,
            InputKind::MouseAbs,
            0,
            32_768,
            32_768,
        )));
        tokio::time::sleep(Duration::from_millis(25)).await;

        let tel1 = sender
            .request_telemetry(Duration::from_millis(500))
            .await
            .expect("telemetry epoch 1");
        assert!(tel1.focus_active);
        assert_eq!(tel1.active_epoch, 1);
        assert!(tel1.abs_events >= 1);
        assert!((tel1.cursor_x - 959.5).abs() < 2.0);
        assert!((tel1.cursor_y - 539.5).abs() < 2.0);

        // Return focus -> closes epoch 1
        sender.send_command(EngineCommand::ReturnFocus {
            edge_normalized: 0.5,
        });
        tokio::time::sleep(Duration::from_millis(25)).await;

        // Inject late stale epoch-1 MouseAccum + KeyDown AFTER leave -> MUST be dropped!
        sender.send_command(EngineCommand::InjectEvent(InputEvent::new_in_epoch(
            11,
            now_monotonic_us(),
            1,
            InputKind::MouseAccum,
            0,
            -900,
            700,
        )));
        sender.send_command(EngineCommand::InjectEvent(InputEvent::new_in_epoch(
            12,
            now_monotonic_us(),
            1,
            InputKind::KeyDown,
            hid::KEY_A as u16,
            0,
            0,
        )));
        tokio::time::sleep(Duration::from_millis(25)).await;

        let tel_closed = sender
            .request_telemetry(Duration::from_millis(500))
            .await
            .expect("telemetry closed");
        assert!(!tel_closed.focus_active);
        assert_eq!(
            tel_closed.held_keys, 0,
            "stale epoch KeyDown must be dropped"
        );
        assert_eq!((tel_closed.acc_dx, tel_closed.acc_dy), (0, 0));
        assert!(tel_closed.stale_epoch_dropped >= 2);

        // Epoch 2: enter again, send stale epoch-1 event -> MUST still be dropped!
        sender.send_command(EngineCommand::FocusToRemote {
            edge_normalized: 0.25,
        });
        tokio::time::sleep(Duration::from_millis(25)).await;
        sender.send_command(EngineCommand::InjectEvent(InputEvent::new_in_epoch(
            13,
            now_monotonic_us(),
            1,
            InputKind::KeyDown,
            hid::KEY_LEFT_SHIFT as u16,
            0,
            0,
        )));
        tokio::time::sleep(Duration::from_millis(25)).await;

        let tel2 = sender
            .request_telemetry(Duration::from_millis(500))
            .await
            .expect("telemetry epoch 2");
        assert!(tel2.focus_active);
        assert_eq!(tel2.active_epoch, 2);
        assert_eq!(
            tel2.held_keys, 0,
            "epoch-1 key must be fenced out of epoch 2"
        );

        // Hold a real key in epoch 2, then deliver a delayed FocusLeave(epoch=1):
        // the stale Leave(1) must NOT wipe the held key or deactivate epoch 2!
        sender.send_command(EngineCommand::InjectEvent(InputEvent::new_in_epoch(
            14,
            now_monotonic_us(),
            2,
            InputKind::KeyDown,
            hid::KEY_LEFT_SHIFT as u16,
            0,
            0,
        )));
        sender.send_command(EngineCommand::InjectEvent(InputEvent::new_in_epoch(
            15,
            now_monotonic_us(),
            1,
            InputKind::FocusLeave,
            0,
            0,
            0,
        )));
        tokio::time::sleep(Duration::from_millis(25)).await;

        let tel2_after = sender
            .request_telemetry(Duration::from_millis(500))
            .await
            .expect("telemetry epoch 2 after stale leave");
        assert!(tel2_after.focus_active);
        assert_eq!(tel2_after.active_epoch, 2);
        assert_eq!(
            tel2_after.held_keys, 1,
            "delayed FocusLeave(1) must NOT release a key held in epoch 2"
        );

        sender.shutdown().await.unwrap();
        receiver.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn happy_eyeballs_races_fallback_under_600ms_when_primary_blackholed() {
        let host = Arc::new(SilentHost);
        // Bind a UDP socket that never replies to simulate a dead/blackholed Direct LAN candidate.
        let blackhole = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind blackhole");
        let blackhole_addr = blackhole.local_addr().expect("blackhole addr");

        let sender_peer = QuicPeer::bind_client_only(
            "127.0.0.1:0".parse().unwrap(),
            TrafficClass::InteractiveVoice,
            BufferProfile::Input,
        )
        .expect("bind client peer");

        let mut rcfg = ReceiverConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            ModifierPolicy::Physical,
            Edge::Right,
            1920.0,
            1080.0,
        );
        rcfg.inject_to_os = false;
        rcfg.expected_client_node_id = Some(sender_peer.node_id());
        let receiver = Engine::spawn_receiver(rcfg, host.clone()).await.unwrap();
        let recv_addr = receiver.local_addr().unwrap();

        let mut scfg = SenderConfig::new(blackhole_addr, PathKind::DirectLan, Edge::Left);
        scfg.capture_os = false;
        scfg.enable_clipboard = false;
        scfg.expected_server_node_id = Some(receiver.node_id());
        scfg.fallback_addrs = vec![(recv_addr, PathKind::Tailscale)];

        let t0 = Instant::now();
        let sender = Engine::spawn_sender_with_peer(scfg, host, Some(sender_peer))
            .await
            .expect("Happy Eyeballs must connect via fallback");
        let elapsed = t0.elapsed();

        assert!(
            elapsed < Duration::from_millis(600),
            "Happy Eyeballs failover took {:?} (expected < 600ms)",
            elapsed
        );
        let snap = sender.snapshot();
        assert!(snap.peer_connected);
        assert_eq!(snap.peer_addr, Some(recv_addr));

        sender.shutdown().await.unwrap();
        receiver.shutdown().await.unwrap();
        drop(blackhole);
    }

    #[tokio::test]
    async fn happy_eyeballs_certificate_pinning_rejects_impostor_during_parallel_race() {
        let host = Arc::new(SilentHost);

        // Impostor receiver (unpinned server cert, different NodeId than expected).
        let mut imp_cfg = ReceiverConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            ModifierPolicy::Physical,
            Edge::Right,
            1920.0,
            1080.0,
        );
        imp_cfg.inject_to_os = false;
        let impostor = Engine::spawn_receiver(imp_cfg, host.clone()).await.unwrap();
        let impostor_addr = impostor.local_addr().unwrap();

        // Case A: Impostor primary + second impostor fallback, pinned to an unrelated NodeId -> MUST reject.
        let fake_expected = NodeId([0xAB; 32]);
        let mut reject_cfg = SenderConfig::new(impostor_addr, PathKind::DirectLan, Edge::Left);
        reject_cfg.capture_os = false;
        reject_cfg.enable_clipboard = false;
        reject_cfg.expected_server_node_id = Some(fake_expected);
        reject_cfg.fallback_addrs = vec![(impostor_addr, PathKind::Tailscale)];
        let res = Engine::spawn_sender(reject_cfg, host.clone()).await;
        assert!(
            res.is_err(),
            "certificate pinning must reject impostor during parallel racing"
        );

        // Case B: Impostor on DirectLan + genuine mutually-pinned receiver on Tailscale ->
        // impostor is rejected and genuine pinned receiver wins!
        let sender_peer = QuicPeer::bind_client_only(
            "127.0.0.1:0".parse().unwrap(),
            TrafficClass::InteractiveVoice,
            BufferProfile::Input,
        )
        .expect("bind client peer");

        let mut real_cfg = ReceiverConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            ModifierPolicy::Physical,
            Edge::Right,
            1920.0,
            1080.0,
        );
        real_cfg.inject_to_os = false;
        real_cfg.expected_client_node_id = Some(sender_peer.node_id());
        let genuine = Engine::spawn_receiver(real_cfg, host.clone())
            .await
            .unwrap();
        let genuine_addr = genuine.local_addr().unwrap();

        let mut race_cfg = SenderConfig::new(impostor_addr, PathKind::DirectLan, Edge::Left);
        race_cfg.capture_os = false;
        race_cfg.enable_clipboard = false;
        race_cfg.expected_server_node_id = Some(genuine.node_id());
        race_cfg.fallback_addrs = vec![(genuine_addr, PathKind::Tailscale)];

        let sender = Engine::spawn_sender_with_peer(race_cfg, host, Some(sender_peer))
            .await
            .expect("genuine pinned fallback must win when primary is an impostor");
        assert_eq!(sender.snapshot().peer_addr, Some(genuine_addr));
        assert!(sender.snapshot().peer_connected);

        sender.shutdown().await.unwrap();
        genuine.shutdown().await.unwrap();
        impostor.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn receiver_topology_update_bumps_generation_and_refreshes_fsm_geometry() {
        let host = Arc::new(SilentHost);
        let mut rcfg = ReceiverConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            ModifierPolicy::Physical,
            Edge::Right,
            1920.0,
            1080.0,
        );
        rcfg.inject_to_os = false;
        let receiver = Engine::spawn_receiver(rcfg, host.clone()).await.unwrap();
        let addr = receiver.local_addr().unwrap();

        let mut scfg = SenderConfig::new(addr, PathKind::DirectLan, Edge::Left);
        scfg.capture_os = false;
        scfg.enable_clipboard = false;
        let sender = Engine::spawn_sender(scfg, host).await.unwrap();

        // Wait for initial TopologyUpdate (gen=1, 1920x1080).
        let mut saw_initial = false;
        for _ in 0..40 {
            let s = sender.snapshot();
            if s.remote_topology_generation == 1 && s.remote_display_size == Some((1920, 1080)) {
                saw_initial = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(saw_initial, "sender must receive initial TopologyUpdate");

        sender.send_command(EngineCommand::FocusToRemote {
            edge_normalized: 0.5,
        });
        tokio::time::sleep(Duration::from_millis(25)).await;

        sender.send_command(EngineCommand::InjectEvent(InputEvent::new_in_epoch(
            10,
            now_monotonic_us(),
            1,
            InputKind::MouseAbs,
            0,
            32_768,
            32_768,
        )));
        tokio::time::sleep(Duration::from_millis(25)).await;
        let tel_before = sender
            .request_telemetry(Duration::from_millis(500))
            .await
            .expect("telemetry before topology update");
        assert!((tel_before.cursor_x - 959.5).abs() < 2.0);
        assert!((tel_before.cursor_y - 539.5).abs() < 2.0);

        // Push a hot-plugged display topology (2560x1440) -> generation must bump to 2 and
        // FocusStateMachine geometry must refresh live!
        receiver.send_command(EngineCommand::UpdateTopology(DisplayTopology {
            generation: 1,
            displays: vec![DisplayRect {
                x: 0,
                y: 0,
                width: 2560,
                height: 1440,
                scale_milli: 2000,
            }],
        }));

        let mut saw_updated = false;
        for _ in 0..40 {
            let s = sender.snapshot();
            if s.remote_topology_generation >= 2 && s.remote_display_size == Some((2560, 1440)) {
                saw_updated = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            saw_updated,
            "sender must receive bumped TopologyUpdate (got gen={}, size={:?})",
            sender.snapshot().remote_topology_generation,
            sender.snapshot().remote_display_size
        );

        sender.send_command(EngineCommand::InjectEvent(InputEvent::new_in_epoch(
            11,
            now_monotonic_us(),
            1,
            InputKind::MouseAbs,
            0,
            32_768,
            32_768,
        )));
        tokio::time::sleep(Duration::from_millis(25)).await;
        let tel_after = sender
            .request_telemetry(Duration::from_millis(500))
            .await
            .expect("telemetry after topology update");
        assert!(
            (tel_after.cursor_x - 1279.5).abs() < 2.0 && (tel_after.cursor_y - 719.5).abs() < 2.0,
            "expected refreshed 2560x1440 center ~(1279.5, 719.5), got ({}, {})",
            tel_after.cursor_x,
            tel_after.cursor_y
        );

        sender.shutdown().await.unwrap();
        receiver.shutdown().await.unwrap();
    }
}
