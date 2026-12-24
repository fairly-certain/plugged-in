//! Top-level session runtime: command loop, host task lifecycle, and viewer spawn.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

#[cfg(target_os = "macos")]
use plugged_in_media::clamp_negotiated_video_mode;
use plugged_in_media::{
    DecoderFactory, NativeDecoderFactory, ReceiverVideoCapability, VideoModeRequest,
};
use plugged_in_platform::{HostCursorSampler, NetworkCoordinator, PowerCoordinator};
use plugged_in_protocol::{CursorOwner, InputEvent, NetworkPath};
use plugged_in_transport::{NodeId, QuicPeer, RebindCoordinator, RebindEvent, RebindReason};

use crate::config::{HostSourceMode, ScreenShareHost, SessionCommand, SessionConfig};
use crate::directory::{PeerDirectory, TailscalePeerDirectory, spawn_transport_probe};
use crate::host_streamer::run_host_streamer_with_cursor;
use crate::recovery::FirstPictureRecoveryConfig;
use crate::telemetry;
use crate::telemetry_hub::TelemetryHub;
use crate::viewer::run_receiver_loop;

/// Wake / network-change sources for the ~75 ms debounced socket rebind (`W3-03`).
#[derive(Clone, Default)]
pub(crate) struct RebindSources {
    pub(crate) power: Option<Arc<PowerCoordinator>>,
    pub(crate) network: Option<Arc<NetworkCoordinator>>,
}

impl RebindSources {
    /// A fresh 75 ms / 150 ms debounced coordinator over these sources (inert when both unset).
    pub(crate) fn coordinator(&self) -> RebindCoordinator {
        RebindCoordinator::default_window(self.power.clone(), self.network.clone())
    }
}

/// Port-preserving `rebind_and_flush()` of every distinct endpoint in `peers` (an endpoint
/// listed twice is rebound once). Returns one message per failed rebind.
pub(crate) async fn rebind_endpoints(peers: &[&QuicPeer]) -> Vec<String> {
    let mut failures = Vec::new();
    for (idx, peer) in peers.iter().enumerate() {
        if peers[..idx].iter().any(|seen| std::ptr::eq(*seen, *peer)) {
            continue;
        }
        if let Err(e) = peer.rebind_and_flush().await {
            failures.push(format!("endpoint {idx}: {e}"));
        }
    }
    failures
}

fn rebind_reason_label(reason: RebindReason) -> &'static str {
    match reason {
        RebindReason::SystemWake => "system_wake",
        RebindReason::NetworkChange => "network_change",
        RebindReason::Combined { .. } => "wake_and_network_change",
    }
}

/// Human-readable notice for one debounced rebind.
pub(crate) fn rebind_notice(ev: &RebindEvent, elapsed_us: u64, failures: &[String]) -> String {
    let mut msg = format!(
        "network rebind #{} ({}, {} coalesced) in {:.1} ms",
        ev.seq,
        rebind_reason_label(ev.reason),
        ev.coalesced_events,
        elapsed_us as f64 / 1000.0
    );
    if !failures.is_empty() {
        msg.push_str("; failed: ");
        msg.push_str(&failures.join(", "));
    }
    msg
}

/// Telemetry path code for a canonical [`NetworkPath`].
pub(crate) fn network_path_code(path: &NetworkPath) -> telemetry::PathKindCode {
    match path {
        NetworkPath::DirectLan => telemetry::PathKindCode::DirectLan,
        NetworkPath::TailscaleDirect => telemetry::PathKindCode::TailscaleDirect,
        NetworkPath::TailscalePeerRelay => telemetry::PathKindCode::TailscalePeerRelay,
        NetworkPath::TailscaleDerp { .. } => telemetry::PathKindCode::DerpRelay,
        NetworkPath::Idle => telemetry::PathKindCode::Idle,
        NetworkPath::Unavailable => telemetry::PathKindCode::Unavailable,
    }
}

/// Emit a structured `rebind` trace event (a `NetWindow` tagged `event=rebind`) when a JSONL
/// trace writer is attached.
pub(crate) fn emit_rebind_trace(
    telemetry: &TelemetryHub,
    role: telemetry::TraceRole,
    path_code: telemetry::PathKindCode,
    ev: &RebindEvent,
    elapsed_us: u64,
    failures: usize,
) {
    if !telemetry.has_writer() {
        return;
    }
    let ts_us = plugged_in_media::now_monotonic_us();
    let rec = telemetry::FlightRecord::net_window(
        ts_us, role, path_code, false, 0, 0.0, 0.0, 0, 0.0, 0, 0, 0, 0, 0.0,
    );
    if let Some(tev) = rec.to_trace_event() {
        telemetry.emit_trace(
            tev.with_tag("event", "rebind")
                .with_tag("reason", rebind_reason_label(ev.reason))
                .with_counter("rebind_seq", ev.seq)
                .with_counter("coalesced_events", u64::from(ev.coalesced_events))
                .with_counter("rebind_failures", failures as u64)
                .with_stage("rebind", elapsed_us),
        );
    }
}

/// Host streamer endpoint mode: `(control, optional explicit media)` addresses.
///
/// When the media address is `None`, the listener binds an OS-assigned ephemeral media port
/// and the dialer learns it from the `MAGIC_MEDI` announcement on the control leg.
#[derive(Debug, Clone, Copy)]
pub(crate) enum HostEndpointMode {
    Dial {
        ctrl: SocketAddr,
        media: Option<SocketAddr>,
    },
    Listen {
        ctrl: SocketAddr,
        media: Option<SocketAddr>,
    },
}

struct ActiveHostTask {
    stop_flag: Arc<AtomicBool>,
    kf_tx: tokio::sync::mpsc::UnboundedSender<()>,
    join: tokio::task::JoinHandle<()>,
}

impl ActiveHostTask {
    async fn stop_graceful(self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        let mut join = self.join;
        if tokio::time::timeout(Duration::from_millis(150), &mut join)
            .await
            .is_err()
        {
            join.abort();
        }
    }
}

pub(crate) async fn run_session(
    cfg: SessionConfig,
    host: Arc<dyn ScreenShareHost>,
    mut cmd_rx: tokio::sync::mpsc::UnboundedReceiver<SessionCommand>,
) {
    let stop = Arc::new(AtomicBool::new(false));
    let shutdown_notify = Arc::new(tokio::sync::Notify::new());
    let telemetry = Arc::new(TelemetryHub::new(
        cfg.trace_out_path.as_deref(),
        host.as_ref(),
    ));
    let decoder_factory: Arc<dyn DecoderFactory> = cfg
        .decoder_factory
        .unwrap_or_else(|| Arc::new(NativeDecoderFactory));
    let peer_directory: Arc<dyn PeerDirectory> = cfg
        .peer_directory
        .unwrap_or_else(|| Arc::new(TailscalePeerDirectory));

    // Initial transport probe uses the explicit target IP when known (never `peers.first()`).
    let initial_peer_ip = cfg
        .viewer_dial_target
        .or(cfg.initial_host_target)
        .map(|a| a.ip());
    spawn_transport_probe(
        Arc::clone(&peer_directory),
        Arc::clone(&host),
        initial_peer_ip,
    );

    let rebind_sources = RebindSources {
        power: cfg.power.clone(),
        network: cfg.network.clone(),
    };

    let (input_tx, input_rx) = tokio::sync::mpsc::unbounded_channel::<InputEvent>();
    let (release_all_tx, release_all_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
    let (force_kf_tx, force_kf_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
    let (presented_tx, presented_rx) = tokio::sync::mpsc::unbounded_channel::<(u32, u64)>();

    let spawn_host_task = |endpoint_mode: HostEndpointMode,
                           source: HostSourceMode,
                           host_cb: Arc<dyn ScreenShareHost>,
                           peer_dir: Arc<dyn PeerDirectory>,
                           tele: Arc<TelemetryHub>,
                           global_stop: Arc<AtomicBool>,
                           use_noop_injector: bool,
                           expected_client: Option<NodeId>,
                           requested_mode: Option<VideoModeRequest>,
                           receiver_cap: Option<ReceiverVideoCapability>,
                           recovery_cfg: FirstPictureRecoveryConfig,
                           sources: RebindSources,
                           cursor_owner: Option<CursorOwner>,
                           cursor_sampler: Option<Arc<dyn HostCursorSampler>>|
     -> ActiveHostTask {
        let local_stop = Arc::new(AtomicBool::new(false));
        let (kf_tx, kf_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let stop_for_task = Arc::clone(&local_stop);
        let join = tokio::spawn(async move {
            run_host_streamer_with_cursor(
                endpoint_mode,
                source,
                host_cb,
                peer_dir,
                tele,
                kf_rx,
                stop_for_task,
                global_stop,
                use_noop_injector,
                expected_client,
                requested_mode,
                receiver_cap,
                recovery_cfg,
                sources,
                cursor_owner,
                cursor_sampler,
            )
            .await;
        });
        ActiveHostTask {
            stop_flag: local_stop,
            kf_tx,
            join,
        }
    };

    let expected_client = cfg.host_listener_expected_client;
    let requested_video_mode = cfg.requested_video_mode;
    let receiver_video_capability = cfg.receiver_video_capability;
    let first_picture_recovery = cfg.first_picture_recovery;
    let cursor_owner = cfg.cursor_owner;
    let cursor_sampler = cfg.cursor_sampler.clone();
    let initial_host = if let Some(target) = cfg.initial_host_target {
        Some(spawn_host_task(
            HostEndpointMode::Dial {
                ctrl: target,
                media: cfg.initial_host_media_target,
            },
            cfg.initial_host_source,
            Arc::clone(&host),
            Arc::clone(&peer_directory),
            Arc::clone(&telemetry),
            Arc::clone(&stop),
            cfg.use_noop_injector,
            expected_client,
            requested_video_mode,
            receiver_video_capability,
            first_picture_recovery,
            rebind_sources.clone(),
            cursor_owner,
            cursor_sampler.clone(),
        ))
    } else {
        cfg.host_listen_addr.map(|bind| {
            spawn_host_task(
                HostEndpointMode::Listen {
                    ctrl: bind,
                    media: cfg.host_listen_media_addr,
                },
                cfg.initial_host_source,
                Arc::clone(&host),
                Arc::clone(&peer_directory),
                Arc::clone(&telemetry),
                Arc::clone(&stop),
                cfg.use_noop_injector,
                expected_client,
                requested_video_mode,
                receiver_video_capability,
                first_picture_recovery,
                rebind_sources.clone(),
                cursor_owner,
                cursor_sampler.clone(),
            )
        })
    };

    // Dispatch session commands off the UI thread.
    let cmd_host = Arc::clone(&host);
    let cmd_peer_dir = Arc::clone(&peer_directory);
    let cmd_tele = Arc::clone(&telemetry);
    let cmd_stop = Arc::clone(&stop);
    let cmd_shutdown = Arc::clone(&shutdown_notify);
    let use_noop_injector = cfg.use_noop_injector;
    let cmd_sources = rebind_sources.clone();
    let cmd_task = tokio::spawn(async move {
        let mut active_host: Option<ActiveHostTask> = initial_host;
        #[cfg(target_os = "macos")]
        let mut active_vd: Option<plugged_in_media::macos::MacVirtualDisplay> = None;

        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                SessionCommand::ForwardInput(ev) => {
                    let _ = input_tx.send(ev);
                }
                SessionCommand::ReleaseAllNow => {
                    let _ = release_all_tx.send(());
                }
                SessionCommand::ForceKeyframe => {
                    let _ = force_kf_tx.send(());
                    if let Some(ref h) = active_host {
                        let _ = h.kf_tx.send(());
                    }
                }
                SessionCommand::StartHost { target, source } => {
                    if let Some(prev) = active_host.take() {
                        prev.stop_graceful().await;
                    }
                    active_host = Some(spawn_host_task(
                        HostEndpointMode::Dial {
                            ctrl: target,
                            media: None,
                        },
                        source,
                        Arc::clone(&cmd_host),
                        Arc::clone(&cmd_peer_dir),
                        Arc::clone(&cmd_tele),
                        Arc::clone(&cmd_stop),
                        use_noop_injector,
                        expected_client,
                        requested_video_mode,
                        receiver_video_capability,
                        first_picture_recovery,
                        cmd_sources.clone(),
                        cursor_owner,
                        cursor_sampler.clone(),
                    ));
                }
                SessionCommand::StopHost => {
                    if let Some(prev) = active_host.take() {
                        prev.stop_graceful().await;
                    }
                    cmd_host.on_host_state(
                        false,
                        None,
                        HostSourceMode::Display,
                        "Host sharing stopped".into(),
                    );
                }
                SessionCommand::SetVirtualDisplay(active) => {
                    #[cfg(target_os = "macos")]
                    {
                        use plugged_in_platform::macos::inject as mac_inject;
                        if active {
                            let req = requested_video_mode.unwrap_or_else(|| VideoModeRequest {
                                width: 1920,
                                height: 1080,
                                fps: receiver_video_capability
                                    .map(|c| c.max_fps)
                                    .unwrap_or(60)
                                    .clamp(30, 120),
                            });
                            let clamped = clamp_negotiated_video_mode(
                                req,
                                receiver_video_capability.unwrap_or_default(),
                            );
                            let (hi_dpi, logical_w, logical_h, scale_milli) =
                                crate::capture_loop::resolve_virtual_display_geometry(
                                    clamped.width,
                                    clamped.height,
                                );
                            let vd_cfg = plugged_in_media::macos::VirtualDisplayConfig {
                                width: clamped.width,
                                height: clamped.height,
                                refresh_hz: f64::from(clamped.fps),
                                hi_dpi,
                                name: "Plugged-In Virtual Display".into(),
                                serial_num: 1,
                            };
                            // Standalone Sidecar virtual displays have no capture session of their
                            // own and MUST NOT publish to process-global `VIRTUAL_DISPLAY_BOUNDS`
                            // (which would redirect an unrelated active host's input injector, R39 H5).
                            match plugged_in_media::macos::MacVirtualDisplay::reconfigure_in_place_or_recreate(
                                &mut active_vd,
                                vd_cfg,
                            ) {
                                Ok(update) => {
                                    let verb = match update {
                                        plugged_in_media::macos::VirtualDisplayUpdate::ReusedInPlace { .. } => "resized in place",
                                        plugged_in_media::macos::VirtualDisplayUpdate::Recreated { .. } => "attached",
                                    };
                                    let queried_bounds = active_vd.as_ref().and_then(|vd| {
                                        let display_id = vd.display_id();
                                        let mut found = None;
                                        for attempt in 0..10 {
                                            if let Some(b) =
                                                plugged_in_platform::query_captured_display_bounds(
                                                    Some(display_id),
                                                )
                                                && mac_inject::validate_display_bounds(
                                                    b.x, b.y, b.width, b.height,
                                                )
                                                .is_some()
                                            {
                                                found = Some(b);
                                                break;
                                            }
                                            if attempt < 9 {
                                                std::thread::sleep(Duration::from_millis(10));
                                            }
                                        }
                                        found
                                    });
                                    let bounds_desc = if let Some(b) = queried_bounds {
                                        format!(
                                            ", origin ({:.0},{:.0}) {:.0}x{:.0} pt",
                                            b.x, b.y, b.width, b.height
                                        )
                                    } else {
                                        ", bounds pending".to_string()
                                    };
                                    cmd_host.on_virtual_display(
                                        true,
                                        format!(
                                            "macOS CGVirtualDisplay {verb} ({}x{}@{}, {}x{} @{}x{bounds_desc})",
                                            clamped.width,
                                            clamped.height,
                                            clamped.fps,
                                            logical_w,
                                            logical_h,
                                            scale_milli / 1000
                                        ),
                                    );
                                }
                                Err(e) => {
                                    cmd_host.on_virtual_display(
                                        false,
                                        format!("Virtual display error: {e}"),
                                    );
                                }
                            }
                        } else {
                            active_vd = None;
                            cmd_host.on_virtual_display(false, "Virtual display detached".into());
                        }
                    }
                    #[cfg(not(target_os = "macos"))]
                    {
                        cmd_host.on_virtual_display(
                            active,
                            if active {
                                "Select Virtual Display source and click Start Sharing to request a Wayland virtual monitor"
                                    .into()
                            } else {
                                "Virtual display detached".into()
                            },
                        );
                    }
                }
                SessionCommand::FramePresented {
                    frame_id,
                    present_ts_us,
                } => {
                    cmd_host.on_frame_presented(frame_id, present_ts_us);
                    let _ = presented_tx.send((frame_id, present_ts_us));
                }
                SessionCommand::DumpFlightRecorder { path, reason } => {
                    cmd_tele.drain_producers();
                    match cmd_tele.flight.dump_to_jsonl(&path, &reason) {
                        Ok(n) => {
                            cmd_host.on_notice(format!(
                                "flight recorder dumped {n} events to {} ({reason})",
                                path.display()
                            ));
                        }
                        Err(e) => {
                            cmd_host.on_notice(format!(
                                "flight recorder dump failed ({}): {e}",
                                path.display()
                            ));
                        }
                    }
                }
                SessionCommand::Shutdown => {
                    let _ = release_all_tx.send(());
                    if let Some(prev) = active_host.take() {
                        prev.stop_graceful().await;
                    }
                    cmd_stop.store(true, Ordering::SeqCst);
                    cmd_shutdown.notify_waiters();
                    break;
                }
            }
        }
        if let Some(prev) = active_host.take() {
            prev.stop_graceful().await;
        }
    });

    run_receiver_loop(
        cfg.listen_addr,
        cfg.media_listen_addr,
        cfg.viewer_dial_target,
        cfg.viewer_dial_media_target,
        host,
        decoder_factory,
        peer_directory,
        Arc::clone(&telemetry),
        input_rx,
        release_all_rx,
        force_kf_rx,
        presented_rx,
        stop,
        shutdown_notify,
        rebind_sources,
    )
    .await;

    cmd_task.abort();
    if let Some(ref w) = telemetry.writer {
        let _ = w.flush();
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicU64;
    use std::time::Instant;

    use plugged_in_media::{NullDecoderFactory, VideoFrame};
    use plugged_in_platform::{
        MockNetworkBackend, MockPowerBackend, NetworkChangeKind, PowerBackend,
    };

    use super::*;
    use crate::config::{FramePresentation, ScreenShareHandle};
    use crate::directory::StaticPeerDirectory;

    #[test]
    fn network_path_trace_preserves_route_and_legacy_codes() {
        use telemetry::{FlightRecord, PathKindCode, TraceEventKind, TraceRole};

        for (path, code, label) in [
            (NetworkPath::DirectLan, 0, "DirectLan"),
            (NetworkPath::TailscaleDirect, 1, "TailscaleDirect"),
            (
                NetworkPath::TailscaleDerp {
                    region: "fra".into(),
                },
                2,
                "DerpRelay",
            ),
            (NetworkPath::TailscalePeerRelay, 4, "tailscale_peer_relay"),
            (NetworkPath::Idle, 5, "idle"),
            (NetworkPath::Unavailable, 6, "unavailable"),
        ] {
            let kind = network_path_code(&path);
            assert_eq!(kind as u16, code);
            let record = FlightRecord::net_window(
                1,
                TraceRole::Viewer,
                kind,
                false,
                1200,
                0.0,
                0.0,
                0,
                0.0,
                0,
                0,
                0,
                0,
                0.0,
            );
            let event = record.to_trace_event().expect("network window");
            let TraceEventKind::NetWindow { path_kind, .. } = event.event else {
                panic!("expected a network window");
            };
            assert_eq!(path_kind, label);
        }
        assert_eq!(PathKindCode::from_u16(3), PathKindCode::Cellular);
        for code in [PathKindCode::IrohDirect, PathKindCode::IrohRelay] {
            assert_eq!(PathKindCode::from_u16(code as u16), code);
        }
        assert_eq!(PathKindCode::from_u16(u16::MAX), PathKindCode::Unavailable);
    }

    /// Recovery budget after a wake + interface-flap burst.
    const RECOVERY_BUDGET: Duration = Duration::from_millis(250);

    #[derive(Default)]
    struct RebindSink {
        frames: AtomicU64,
        notices: Mutex<Vec<String>>,
    }

    impl RebindSink {
        fn rebind_notices(&self) -> Vec<String> {
            self.notices
                .lock()
                .expect("notices")
                .iter()
                .filter(|n| n.contains("network rebind"))
                .cloned()
                .collect()
        }
    }

    impl ScreenShareHost for RebindSink {
        fn on_video_frame(&self, _frame: &VideoFrame, is_warmup: bool) -> FramePresentation {
            if !is_warmup {
                self.frames.fetch_add(1, Ordering::SeqCst);
            }
            FramePresentation::default()
        }

        fn on_surface_rendered(&self, _frame_id: u32, _w: u32, _h: u32, _decode_done_us: u64) {
            self.frames.fetch_add(1, Ordering::SeqCst);
        }

        fn on_notice(&self, message: String) {
            self.notices.lock().expect("notices").push(message);
        }
    }

    fn free_loopback_addr() -> SocketAddr {
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").expect("probe");
        probe.local_addr().expect("addr")
    }

    fn wait_fast(deadline: Duration, mut cond: impl FnMut() -> bool) -> bool {
        let end = Instant::now() + deadline;
        while Instant::now() < end {
            if cond() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        cond()
    }

    #[test]
    fn screen_share_handle_recovers_from_wake_and_network_burst_within_250ms() {
        let power_backend = MockPowerBackend::new();
        let power =
            PowerCoordinator::with_backend(Arc::clone(&power_backend) as Arc<dyn PowerBackend>);
        let net_backend = MockNetworkBackend::new();
        let network = NetworkCoordinator::with_backend(net_backend.clone());
        let host_listen = free_loopback_addr();
        let dummy_viewer_listen = free_loopback_addr();

        let host_sink = Arc::new(RebindSink::default());
        let mut host_cfg = SessionConfig::new(dummy_viewer_listen)
            .with_host_listen_addr(host_listen)
            .with_peer_directory(Arc::new(StaticPeerDirectory::default()))
            .with_power(Arc::clone(&power))
            .with_network(Arc::clone(&network));
        host_cfg.initial_host_source = HostSourceMode::Synthetic;
        host_cfg.use_noop_injector = true;
        assert!(host_cfg.power.is_some() && host_cfg.network.is_some());
        assert!(SessionConfig::new(host_listen).power.is_none());

        let viewer_sink = Arc::new(RebindSink::default());
        let mut viewer_cfg = SessionConfig::new(dummy_viewer_listen)
            .with_viewer_dial_target(host_listen)
            .with_decoder_factory(Arc::new(NullDecoderFactory))
            .with_peer_directory(Arc::new(StaticPeerDirectory::default()))
            .with_power(Arc::clone(&power))
            .with_network(Arc::clone(&network));
        viewer_cfg.use_noop_injector = true;

        let host_handle =
            ScreenShareHandle::spawn(host_cfg, Arc::clone(&host_sink) as Arc<dyn ScreenShareHost>);
        std::thread::sleep(Duration::from_millis(120));
        let viewer_handle = ScreenShareHandle::spawn(
            viewer_cfg,
            Arc::clone(&viewer_sink) as Arc<dyn ScreenShareHost>,
        );
        assert!(
            wait_fast(Duration::from_secs(8), || {
                viewer_sink.frames.load(Ordering::SeqCst) >= 3
            }),
            "initial frames must flow"
        );

        // Burst: SystemDidWake + 3 interface/route flaps inside one debounce window.
        let t0 = Instant::now();
        assert!(power_backend.trigger_did_wake() >= 2);
        for kind in [
            NetworkChangeKind::InterfaceOrAddressChanged,
            NetworkChangeKind::RouteChanged,
            NetworkChangeKind::InterfaceOrAddressChanged,
        ] {
            assert!(
                net_backend.emit_change(kind) >= 2,
                "host + viewer rebind listeners"
            );
        }
        assert!(
            wait_fast(Duration::from_secs(2), || {
                !host_sink.rebind_notices().is_empty() && !viewer_sink.rebind_notices().is_empty()
            }),
            "host streamer and viewer receiver must both rebind"
        );
        let rebind_at = t0.elapsed();
        let frames_at_rebind = viewer_sink.frames.load(Ordering::SeqCst);
        assert!(
            wait_fast(Duration::from_secs(2), || {
                viewer_sink.frames.load(Ordering::SeqCst) > frames_at_rebind
            }),
            "frames must resume after the rebind"
        );
        let recovered_at = t0.elapsed();
        eprintln!(
            "[W3-03] ScreenShareHandle burst: rebind at {rebind_at:?}, frames resumed at {recovered_at:?}"
        );

        std::thread::sleep(Duration::from_millis(250));
        let host_rebinds = host_sink.rebind_notices();
        let viewer_rebinds = viewer_sink.rebind_notices();
        viewer_handle.shutdown();
        host_handle.shutdown();

        assert!(
            rebind_at >= Duration::from_millis(70),
            "rebind must be debounced (~75 ms), fired at {rebind_at:?}"
        );
        assert!(
            recovered_at < RECOVERY_BUDGET,
            "frames must resume within {RECOVERY_BUDGET:?}, took {recovered_at:?}"
        );
        for rebinds in [&host_rebinds, &viewer_rebinds] {
            assert_eq!(
                rebinds.len(),
                1,
                "one coalesced rebind per end: {rebinds:?}"
            );
            assert!(rebinds[0].contains("4 coalesced"), "{rebinds:?}");
            assert!(!rebinds[0].contains("failed"), "{rebinds:?}");
        }
    }
}
