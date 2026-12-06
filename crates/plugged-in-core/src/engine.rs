//! Safe (`#![forbid(unsafe_code)]`) embeddable KVM `Engine` with symmetric focus handoff,
//! 4x stride-interleaved input bundles, Zero-Stuck-Keys, and `-10` lazy clipboard pull.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use plugged_in_platform::{
    ModifierPolicy, PlatformError, TrafficClass, native_clipboard, native_injector,
};
use plugged_in_protocol::{
    ControlMessage, Edge, EdgeBarrierConfig, INPUT_EVENT_WIRE_LEN, InputEvent, InputKind,
    KeyTransition, MouseAccumulator, ReceiverKeyState, SeqWindow,
};
use plugged_in_transport::{PathKind, PeerSession, QuicPeer, SessionRole, TransportError};
use thiserror::Error;
use tokio::sync::Mutex;

use crate::focus::{FocusOwner, RemoteCursorTracker, opposite_edge};
use crate::host::{EngineHost, EngineSnapshot};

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
    /// Edge on THIS receiver that returns focus back to the sender (e.g., `Edge::Left`).
    pub return_edge: Edge,
    pub screen_width: f64,
    pub screen_height: f64,
}

#[derive(Clone, Debug)]
pub struct SenderConfig {
    pub target_addr: SocketAddr,
    pub path: PathKind,
    /// Outer edge on THIS sender that hands focus to the remote receiver (e.g., `Edge::Right`).
    pub trigger_edge: Edge,
}

/// Runs the symmetric KVM receiver engine (accepts peers, injects OS input, tracks virtual
/// return-edge to hand focus back to sender automatically, and pulls lazy clipboard offers).
pub async fn run_receiver(cfg: ReceiverConfig, host: Arc<dyn EngineHost>) -> Result<(), EngineError> {
    let mut injector = native_injector(cfg.policy)?;
    let server = QuicPeer::bind_with_traffic_class(
        cfg.bind_addr,
        PathKind::DirectLan,
        TrafficClass::InteractiveVoice,
    )?;
    host.on_log(&format!(
        "plugged-in-core receiver listening on {} (NodeId={}, return_edge={:?}, screen={}x{}, policy={:?})",
        server.local_addr()?,
        server.node_id(),
        cfg.return_edge,
        cfg.screen_width as u32,
        cfg.screen_height as u32,
        cfg.policy
    ));

    loop {
        let session = match server.accept().await {
            Ok(Some(s)) => s,
            Ok(None) => break,
            Err(e) => {
                host.on_log(&format!("accept error: {e}"));
                continue;
            }
        };
        let peer_addr = session.remote_addr();
        host.on_log(&format!("peer connected from {peer_addr}"));
        host.on_snapshot(EngineSnapshot {
            peer_connected: true,
            peer_addr: Some(peer_addr),
            focus: FocusOwner::Local,
            events_forwarded: 0,
            clipboard_offers: 0,
        });

        let tracker = Arc::new(Mutex::new(RemoteCursorTracker::new(
            cfg.screen_width,
            cfg.screen_height,
            cfg.return_edge,
            EdgeBarrierConfig::default(),
        )));

        // Background `-10` lazy bulk clipboard receiver.
        let bulk_sess = session.clone();
        let bulk_host = host.clone();
        let bulk_task = tokio::spawn(async move {
            let mut cb = native_clipboard();
            while let Ok((offer_id, mime, data)) = bulk_sess.recv_clipboard_bulk().await {
                let len = data.len();
                match cb.write_bytes(&mime, &data) {
                    Ok(()) => {
                        bulk_host.on_log(&format!("  [clipboard] applied #{offer_id} ({mime}, {len}B)"))
                    }
                    Err(e) => bulk_host.on_log(&format!("  [clipboard] write failed: {e}")),
                }
            }
        });

        // Persistent `+10` ControlChannel shared between FocusEnter reader and return-edge writer.
        let ctrl_ch = match session.accept_control_channel().await {
            Ok(ch) => Arc::new(Mutex::new(ch)),
            Err(e) => {
                host.on_log(&format!("control channel failed: {e}"));
                bulk_task.abort();
                continue;
            }
        };

        let pending_offer: Arc<Mutex<Option<(u64, String)>>> = Arc::new(Mutex::new(None));
        let pending_warp: Arc<Mutex<Option<(f64, f64)>>> = Arc::new(Mutex::new(None));
        let ctrl_reader = ctrl_ch.clone();
        let tracker_ctrl = tracker.clone();
        let warp_ctrl = pending_warp.clone();
        let host_ctrl = host.clone();
        let ctrl_task = tokio::spawn(async move {
            loop {
                let msg = {
                    let mut guard = ctrl_reader.lock().await;
                    match tokio::time::timeout(Duration::from_millis(25), guard.recv()).await {
                        Ok(Ok(m)) => Some(m),
                        Ok(Err(_)) => break,
                        Err(_) => None,
                    }
                };
                if let Some(m) = msg {
                    match m {
                        ControlMessage::FocusEnter { edge_normalized } => {
                            let (nx, ny) = {
                                let mut tr = tracker_ctrl.lock().await;
                                tr.enter(edge_normalized);
                                tr.normalized_pos()
                            };
                            *warp_ctrl.lock().await = Some((nx, ny));
                            host_ctrl.on_log(&format!(
                                "  [focus] ENTERED receiver (norm={edge_normalized:.2}, warp=({nx:.3},{ny:.3}))"
                            ));
                            if let Some((offer_id, mime_type)) = pending_offer.lock().await.take() {
                                let _ = ctrl_reader
                                    .lock()
                                    .await
                                    .send(&ControlMessage::ClipboardRequest {
                                        offer_id,
                                        mime_type,
                                    })
                                    .await;
                            }
                        }
                        ControlMessage::FocusLeave => {
                            tracker_ctrl.lock().await.leave();
                            host_ctrl.on_log("  [focus] LEFT receiver");
                        }
                        ControlMessage::ClipboardOffer {
                            offer_id,
                            mime_type,
                            size_bytes,
                        } => {
                            host_ctrl.on_log(&format!(
                                "  [clipboard] lazy offer #{offer_id}: {mime_type} ({size_bytes}B)"
                            ));
                            *pending_offer.lock().await = Some((offer_id, mime_type));
                        }
                        _ => {}
                    }
                }
            }
        });

        let mut seen = SeqWindow::default();
        let mut key_state = ReceiverKeyState::new();
        let mut mouse_acc = MouseAccumulator::new();
        let origin = Instant::now();
        let mut injected = 0u64;

        loop {
            if let Some((nx, ny)) = pending_warp.lock().await.take() {
                let _ = injector.warp_normalized(nx, ny);
            }
            match tokio::time::timeout(Duration::from_millis(300), session.recv_raw_datagram())
                .await
            {
                Ok(Ok(bytes)) => {
                    let len = bytes.len();
                    if !(INPUT_EVENT_WIRE_LEN..=INPUT_EVENT_WIRE_LEN * 4).contains(&len)
                        || !len.is_multiple_of(INPUT_EVENT_WIRE_LEN)
                    {
                        continue;
                    }
                    let now_us = origin.elapsed().as_micros() as u64;
                    for chunk in bytes.as_chunks::<INPUT_EVENT_WIRE_LEN>().0.iter().rev() {
                        let Some(ev) = InputEvent::decode(chunk) else {
                            continue;
                        };
                        if ev.kind == InputKind::Ping {
                            let pong = InputEvent::new(ev.seq, ev.ts_us, InputKind::Pong, 0, 0, 0);
                            let _ = session.send_input_datagram(&pong);
                            continue;
                        }
                        if !seen.mark_seen(ev.seq) {
                            continue;
                        }
                        match ev.kind {
                            InputKind::MouseAccum => {
                                // Track exact virtual cursor position and drive OS pointer via
                                // normalized `EV_ABS` warp so visible cursor & tracker never drift!
                                if let Some((dx, dy)) =
                                    mouse_acc.apply_remote(ev.seq, ev.val_a, ev.val_b)
                                {
                                    let (returned, nx, ny, px, py) = {
                                        let mut tr = tracker.lock().await;
                                        let r = tr.apply_delta(dx, dy, now_us);
                                        let (nx, ny) = tr.normalized_pos();
                                        let (px, py) = tr.pos();
                                        (r, nx, ny, px, py)
                                    };
                                    if let Some(norm) = returned {
                                        let _ = injector.release_all(&mut key_state);
                                        host.on_log(&format!(
                                            "  [focus] RETURN-EDGE crossed at ({px:.0},{py:.0}) -> handing back (norm={norm:.2})"
                                        ));
                                        let _ = ctrl_ch
                                            .lock()
                                            .await
                                            .send(&ControlMessage::FocusLeave)
                                            .await;
                                        continue;
                                    }
                                    let _ = injector.warp_normalized(nx, ny);
                                    injected += 1;
                                }
                            }
                            InputKind::KeyDown => {
                                if let Some(KeyTransition::KeyDown(hid)) =
                                    key_state.on_key_down(ev.code as u8, now_us)
                                {
                                    let out = InputEvent::new(
                                        ev.seq,
                                        ev.ts_us,
                                        InputKind::KeyDown,
                                        hid as u16,
                                        0,
                                        0,
                                    );
                                    let _ = injector.inject(&out);
                                    injected += 1;
                                }
                            }
                            InputKind::KeyUp => {
                                if let Some(KeyTransition::KeyUp(hid)) =
                                    key_state.on_key_up(ev.code as u8, now_us)
                                {
                                    let out = InputEvent::new(
                                        ev.seq,
                                        ev.ts_us,
                                        InputKind::KeyUp,
                                        hid as u16,
                                        0,
                                        0,
                                    );
                                    let _ = injector.inject(&out);
                                    injected += 1;
                                }
                            }
                            InputKind::MouseButton => {
                                let down = ev.val_a != 0;
                                let _ = key_state.on_button(ev.code as u8, down, now_us);
                                let _ = injector.inject(&ev);
                                injected += 1;
                            }
                            InputKind::ReleaseAll => {
                                let _ = injector.release_all(&mut key_state);
                            }
                            _ => {
                                let _ = injector.inject(&ev);
                                injected += 1;
                            }
                        }
                    }
                }
                Ok(Err(_)) => {
                    let _ = injector.release_all(&mut key_state);
                    break;
                }
                Err(_) => {
                    if key_state.has_held_inputs() {
                        let _ = injector.release_all(&mut key_state);
                    }
                }
            }
        }

        ctrl_task.abort();
        bulk_task.abort();
        host.on_log(&format!(
            "peer {peer_addr} disconnected (injected {injected} events, 0 stuck keys)"
        ));
    }
    Ok(())
}

/// Runs the symmetric KVM sender engine with auto-reconnect and automatic return-focus
/// handoff when the remote receiver sends `ControlMessage::FocusLeave`.
pub async fn run_sender(cfg: SenderConfig, host: Arc<dyn EngineHost>) -> Result<(), EngineError> {
    let peer = QuicPeer::bind_with_traffic_class(
        "0.0.0.0:0".parse().unwrap(),
        cfg.path,
        TrafficClass::InteractiveVoice,
    )?;
    let (session, used_0rtt) = peer
        .connect_0rtt_with_role(cfg.target_addr, cfg.path, SessionRole::Input)
        .await?;
    host.on_log(&format!(
        "plugged-in-core sender connected to {} (0rtt={used_0rtt}, trigger_edge={:?}, remote_return_edge={:?})",
        cfg.target_addr,
        cfg.trigger_edge,
        opposite_edge(cfg.trigger_edge)
    ));
    host.on_log(
        "Push cursor through edge (or press Ctrl+Opt+Shift+S) to control remote; push back off remote edge (or Ctrl+Opt+Shift+Esc) to return.",
    );

    let (prod, cons) = rtrb::RingBuffer::<InputEvent>::new(4096);

    #[cfg(target_os = "macos")]
    {
        use plugged_in_platform::macos::MacInputCapture;
        let capture = MacInputCapture::start(prod, cfg.trigger_edge, EdgeBarrierConfig::default())?;
        let cap_ctrl = capture.control.clone();
        let edge = cfg.trigger_edge;
        run_sender_session(
            session,
            cons,
            host,
            Box::new(move |active| {
                if active {
                    cap_ctrl.set_streaming_remote(true);
                } else {
                    let norm = f64::from_bits(cap_ctrl.edge_crossed_norm_bits.load(Ordering::Relaxed));
                    cap_ctrl.return_to_local(edge, norm);
                }
            }),
            capture.control.clone(),
        )
        .await;
        drop(capture);
    }

    #[cfg(target_os = "linux")]
    {
        use plugged_in_platform::linux::{LinuxCaptureControl, run_wayland_capture};
        let cap_ctrl = LinuxCaptureControl::new();
        let ctrl_thread = cap_ctrl.clone();
        let edge = cfg.trigger_edge;
        let _t = std::thread::Builder::new()
            .name("plugged-in-core-linux-eis".into())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("current_thread rt");
                let _ = rt.block_on(run_wayland_capture(prod, ctrl_thread, edge));
            });
        let ctrl_set = cap_ctrl.clone();
        run_sender_session_linux(
            session,
            cons,
            host,
            Box::new(move |active| ctrl_set.streaming_remote.store(active, Ordering::SeqCst)),
            cap_ctrl,
        )
        .await;
    }

    Ok(())
}

#[cfg(target_os = "macos")]
async fn run_sender_session(
    session: PeerSession,
    cons: rtrb::Consumer<InputEvent>,
    host: Arc<dyn EngineHost>,
    set_streaming: Box<dyn Fn(bool) + Send + Sync>,
    cap_ctrl: Arc<plugged_in_platform::macos::CaptureControl>,
) {
    let streaming_ro = Arc::new(AtomicBool::new(false));
    let edge_bits_ro = Arc::new(AtomicU64::new(0));
    let timeout_ro = Arc::new(AtomicBool::new(false));
    let (s_w, e_w, t_w) = (streaming_ro.clone(), edge_bits_ro.clone(), timeout_ro.clone());
    let mirror = tokio::spawn(async move {
        loop {
            s_w.store(
                cap_ctrl.streaming_remote.load(Ordering::Relaxed),
                Ordering::Relaxed,
            );
            e_w.store(
                cap_ctrl.edge_crossed_norm_bits.load(Ordering::Relaxed),
                Ordering::Relaxed,
            );
            if cap_ctrl.tap_timeout_triggered.swap(false, Ordering::SeqCst) {
                t_w.store(true, Ordering::SeqCst);
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    });
    run_sender_pump_core(
        session,
        cons,
        host,
        set_streaming,
        streaming_ro,
        edge_bits_ro,
        Some(timeout_ro),
    )
    .await;
    mirror.abort();
}

#[cfg(target_os = "linux")]
async fn run_sender_session_linux(
    session: PeerSession,
    cons: rtrb::Consumer<InputEvent>,
    host: Arc<dyn EngineHost>,
    set_streaming: Box<dyn Fn(bool) + Send + Sync>,
    cap_ctrl: Arc<plugged_in_platform::linux::LinuxCaptureControl>,
) {
    let streaming_ro = Arc::new(AtomicBool::new(false));
    let edge_bits_ro = Arc::new(AtomicU64::new(0));
    let (s_w, e_w) = (streaming_ro.clone(), edge_bits_ro.clone());
    let mirror = tokio::spawn(async move {
        loop {
            s_w.store(
                cap_ctrl.streaming_remote.load(Ordering::Relaxed),
                Ordering::Relaxed,
            );
            e_w.store(
                cap_ctrl.edge_crossed_norm_bits.load(Ordering::Relaxed),
                Ordering::Relaxed,
            );
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    });
    run_sender_pump_core(
        session,
        cons,
        host,
        set_streaming,
        streaming_ro,
        edge_bits_ro,
        None,
    )
    .await;
    mirror.abort();
}

async fn run_sender_pump_core(
    session: PeerSession,
    mut cons: rtrb::Consumer<InputEvent>,
    host: Arc<dyn EngineHost>,
    set_streaming: Box<dyn Fn(bool) + Send + Sync>,
    streaming_ro: Arc<AtomicBool>,
    edge_bits_ro: Arc<AtomicU64>,
    tap_timeout_ro: Option<Arc<AtomicBool>>,
) {
    let Ok(ctrl_raw) = session.open_control_channel().await else {
        host.on_log("failed to open control channel");
        return;
    };
    let ctrl = Arc::new(Mutex::new(ctrl_raw));
    let remote_returned = Arc::new(AtomicBool::new(false));

    // Reader task handles BOTH lazy `ClipboardRequest` AND symmetric `FocusLeave` from receiver!
    let req_sess = session.clone();
    let req_ctrl = ctrl.clone();
    let returned_w = remote_returned.clone();
    let host_r = host.clone();
    let _reader_task = tokio::spawn(async move {
        let mut cb = native_clipboard();
        loop {
            let msg = {
                let mut guard = req_ctrl.lock().await;
                match tokio::time::timeout(Duration::from_millis(20), guard.recv()).await {
                    Ok(Ok(m)) => Some(m),
                    Ok(Err(_)) => break,
                    Err(_) => None,
                }
            };
            match msg {
                Some(ControlMessage::FocusLeave) => {
                    host_r.on_log("  [focus] <- REMOTE RETURNED FOCUS TO LOCAL");
                    returned_w.store(true, Ordering::SeqCst);
                }
                Some(ControlMessage::ClipboardRequest {
                    offer_id,
                    mime_type,
                }) => {
                    if let Ok(bytes) = cb.read_bytes(&mime_type) {
                        let _ = req_sess
                            .send_clipboard_bulk(offer_id, &mime_type, &bytes)
                            .await;
                    }
                }
                _ => {}
            }
        }
    });

    let mut sender = session.input_sender();
    let mut history: [Option<InputEvent>; 7] = [None; 7];
    let mut was_streaming = false;
    let mut clipboard = native_clipboard();
    let mut last_cb_poll = Instant::now();

    loop {
        // Symmetric handoff back from remote receiver!
        if remote_returned.swap(false, Ordering::SeqCst) {
            set_streaming(false);
            streaming_ro.store(false, Ordering::SeqCst);
            was_streaming = false;
        }

        let streaming = streaming_ro.load(Ordering::Relaxed);
        if streaming && !was_streaming {
            let norm = f64::from_bits(edge_bits_ro.load(Ordering::Relaxed)) as f32;
            host.on_log(&format!("  [focus] -> STREAMING TO REMOTE (norm={norm:.2})"));
            let _ = ctrl
                .lock()
                .await
                .send(&ControlMessage::FocusEnter {
                    edge_normalized: norm,
                })
                .await;
            was_streaming = true;
        } else if !streaming && was_streaming {
            host.on_log("  [focus] <- RETURNED LOCALLY");
            let rel = InputEvent::new(0, 0, InputKind::ReleaseAll, 0, 0, 0);
            let _ = sender.send_bundle(&[rel]);
            let _ = ctrl.lock().await.send(&ControlMessage::FocusLeave).await;
            was_streaming = false;
        }

        if let Some(ref tf) = tap_timeout_ro
            && tf.swap(false, Ordering::SeqCst)
        {
            let rel = InputEvent::new(0, 0, InputKind::ReleaseAll, 0, 0, 0);
            let _ = sender.send_bundle(&[rel]);
        }

        while let Ok(ev) = cons.pop() {
            for i in (1..7).rev() {
                history[i] = history[i - 1];
            }
            history[0] = Some(ev);
            let mut bundle = Vec::with_capacity(4);
            for offset in [0, 1, 3, 6] {
                if let Some(item) = history[offset] {
                    bundle.push(item);
                }
            }
            let _ = sender.send_bundle(&bundle);
        }

        if last_cb_poll.elapsed() >= Duration::from_millis(500) {
            last_cb_poll = Instant::now();
            if let Some(meta) = clipboard.poll_change() {
                let _ = ctrl
                    .lock()
                    .await
                    .send(&ControlMessage::ClipboardOffer {
                        offer_id: meta.change_id,
                        mime_type: meta.mime_type,
                        size_bytes: meta.size_bytes,
                    })
                    .await;
            }
        }

        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}
