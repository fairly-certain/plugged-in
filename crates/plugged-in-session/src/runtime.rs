//! Top-level session runtime: command loop, host task lifecycle, and viewer spawn.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use plugged_in_media::{
    DecoderFactory, NativeDecoderFactory, ReceiverVideoCapability, VideoModeRequest,
};
#[cfg(target_os = "macos")]
use plugged_in_media::clamp_negotiated_video_mode;
use plugged_in_protocol::InputEvent;
use plugged_in_transport::NodeId;

use crate::config::{HostSourceMode, ScreenShareHost, SessionCommand, SessionConfig};
use crate::directory::{PeerDirectory, TailscalePeerDirectory, spawn_transport_probe};
use crate::host_streamer::run_host_streamer;
use crate::recovery::FirstPictureRecoveryConfig;
use crate::telemetry_hub::TelemetryHub;
use crate::viewer::run_receiver_loop;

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
                           recovery_cfg: FirstPictureRecoveryConfig|
     -> ActiveHostTask {
        let local_stop = Arc::new(AtomicBool::new(false));
        let (kf_tx, kf_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let stop_for_task = Arc::clone(&local_stop);
        let join = tokio::spawn(async move {
            run_host_streamer(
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
                        if active {
                            if active_vd.is_none() {
                                let req = requested_video_mode.unwrap_or(VideoModeRequest {
                                    width: 1920,
                                    height: 1080,
                                    fps: 60,
                                });
                                let clamped = clamp_negotiated_video_mode(
                                    req,
                                    receiver_video_capability.unwrap_or_default(),
                                );
                                match plugged_in_media::macos::MacVirtualDisplay::new(
                                    plugged_in_media::macos::VirtualDisplayConfig {
                                        width: clamped.width,
                                        height: clamped.height,
                                        refresh_hz: f64::from(clamped.fps),
                                        hi_dpi: false,
                                        name: "Plugged-In Virtual Display".into(),
                                        serial_num: 1,
                                    },
                                ) {
                                    Ok(vd) => {
                                        active_vd = Some(vd);
                                        cmd_host.on_virtual_display(
                                            true,
                                            format!(
                                                "macOS CGVirtualDisplay attached ({}x{}@{})",
                                                clamped.width, clamped.height, clamped.fps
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
    )
    .await;

    cmd_task.abort();
    if let Some(ref w) = telemetry.writer {
        let _ = w.flush();
    }
}
