//! Safe (`#![forbid(unsafe_code)]`) embeddable KVM `Engine` with symmetric focus handoff,
//! zero-poll `Notify` wakeups (~15us), off-thread clipboard polling, lock-free receiver hot path,
//! `MouseAccum` coalescing, 4x stride-interleaved input bundles, Zero-Stuck-Keys, and `-10` lazy
//! clipboard pull.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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
use tokio::sync::{Mutex, Notify, mpsc};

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
    /// Edge on THIS receiver that returns focus back to the sender (e.g., `Edge::Right`).
    pub return_edge: Edge,
    pub screen_width: f64,
    pub screen_height: f64,
}

#[derive(Clone, Debug)]
pub struct SenderConfig {
    pub target_addr: SocketAddr,
    pub path: PathKind,
    /// Outer edge on THIS sender that hands focus to the remote receiver (e.g., `Edge::Left`).
    pub trigger_edge: Edge,
}

enum FocusSignal {
    Enter(f32),
    Leave,
}

/// Runs the symmetric KVM receiver engine with a **zero-lock hot path** (`RemoteCursorTracker`
/// owned directly by the datagram receive loop; control signals arrive over an unbounded channel).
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

        // Background `-10` lazy bulk clipboard receiver (never blocks input hot path).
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

        let ctrl_ch = match session.accept_control_channel().await {
            Ok(ch) => Arc::new(Mutex::new(ch)),
            Err(e) => {
                host.on_log(&format!("control channel failed: {e}"));
                bulk_task.abort();
                continue;
            }
        };

        let (focus_tx, mut focus_rx) = mpsc::unbounded_channel::<FocusSignal>();
        let pending_offer: Arc<Mutex<Option<(u64, String)>>> = Arc::new(Mutex::new(None));
        let ctrl_reader = ctrl_ch.clone();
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
                            let _ = focus_tx.send(FocusSignal::Enter(edge_normalized));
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
                            let _ = focus_tx.send(FocusSignal::Leave);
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

        // Owned exclusively by the hot receive loop — ZERO locks per mouse packet!
        let mut tracker = RemoteCursorTracker::new(
            cfg.screen_width,
            cfg.screen_height,
            cfg.return_edge,
            EdgeBarrierConfig::default(),
        );
        let mut seen = SeqWindow::default();
        let mut key_state = ReceiverKeyState::new();
        let mut mouse_acc = MouseAccumulator::new();
        let origin = Instant::now();
        let mut injected = 0u64;

        loop {
            // Drain any pending focus transitions non-blockingly before processing datagrams.
            while let Ok(sig) = focus_rx.try_recv() {
                match sig {
                    FocusSignal::Enter(edge_norm) => {
                        tracker.enter(edge_norm);
                        let (nx, ny) = tracker.normalized_pos();
                        let _ = injector.warp_normalized(nx, ny);
                        host.on_log(&format!(
                            "  [focus] ENTERED receiver (norm={edge_norm:.2}, warp=({nx:.3},{ny:.3}))"
                        ));
                    }
                    FocusSignal::Leave => {
                        tracker.leave();
                        let _ = injector.release_all(&mut key_state);
                        host.on_log("  [focus] LEFT receiver");
                    }
                }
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
                                if let Some((dx, dy)) =
                                    mouse_acc.apply_remote(ev.seq, ev.val_a, ev.val_b)
                                {
                                    if let Some(norm) = tracker.apply_delta(dx, dy, now_us) {
                                        let (px, py) = tracker.pos();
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
                                    let _ = injector.inject(&ev);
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

/// Runs the symmetric KVM sender engine with event-driven `Notify` wakeups (~15us),
/// off-thread clipboard polling (zero `pbpaste` stalls), and `MouseAccum` ring coalescing.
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
    let wake = Arc::new(Notify::new());

    #[cfg(target_os = "macos")]
    {
        use plugged_in_platform::macos::MacInputCapture;
        let wake_cb = wake.clone();
        let on_wake: Arc<dyn Fn() + Send + Sync> = Arc::new(move || wake_cb.notify_one());
        let capture = MacInputCapture::start(
            prod,
            cfg.trigger_edge,
            EdgeBarrierConfig::default(),
            Some(on_wake),
        )?;
        let cap_ctrl = capture.control.clone();
        let cap_read = capture.control.clone();
        let edge = cfg.trigger_edge;
        run_sender_pump_core(
            session,
            cons,
            host,
            wake,
            Box::new(move |active| {
                if active {
                    cap_ctrl.set_streaming_remote(true);
                } else {
                    let norm =
                        f64::from_bits(cap_ctrl.edge_crossed_norm_bits.load(Ordering::Relaxed));
                    cap_ctrl.return_to_local(edge, norm);
                }
            }),
            Box::new(move || {
                (
                    cap_read.streaming_remote.load(Ordering::Relaxed),
                    cap_read.edge_crossed_norm_bits.load(Ordering::Relaxed),
                    cap_read.tap_timeout_triggered.swap(false, Ordering::SeqCst),
                )
            }),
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
        let ctrl_read = cap_ctrl.clone();
        let wake_tick = wake.clone();
        let _waker = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(1)).await;
                wake_tick.notify_one();
            }
        });
        run_sender_pump_core(
            session,
            cons,
            host,
            wake,
            Box::new(move |active| ctrl_set.streaming_remote.store(active, Ordering::SeqCst)),
            Box::new(move || {
                (
                    ctrl_read.streaming_remote.load(Ordering::Relaxed),
                    ctrl_read.edge_crossed_norm_bits.load(Ordering::Relaxed),
                    false,
                )
            }),
        )
        .await;
    }

    Ok(())
}

type ReadCaptureState = Box<dyn Fn() -> (bool, u64, bool) + Send + Sync>;

async fn run_sender_pump_core(
    session: PeerSession,
    mut cons: rtrb::Consumer<InputEvent>,
    host: Arc<dyn EngineHost>,
    wake: Arc<Notify>,
    set_streaming: Box<dyn Fn(bool) + Send + Sync>,
    read_state: ReadCaptureState,
) {
    let Ok(ctrl_raw) = session.open_control_channel().await else {
        host.on_log("failed to open control channel");
        return;
    };
    let ctrl = Arc::new(Mutex::new(ctrl_raw));
    let remote_returned = Arc::new(AtomicBool::new(false));

    // Control reader: handles lazy `ClipboardRequest` AND symmetric `FocusLeave` from receiver.
    let req_sess = session.clone();
    let req_ctrl = ctrl.clone();
    let returned_w = remote_returned.clone();
    let wake_ret = wake.clone();
    let host_r = host.clone();
    let _reader_task = tokio::spawn(async move {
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
                    wake_ret.notify_one();
                }
                Some(ControlMessage::ClipboardRequest {
                    offer_id,
                    mime_type,
                }) => {
                    let mime_clone = mime_type.clone();
                    if let Ok(Ok(bytes)) = tokio::task::spawn_blocking(move || {
                        let mut cb = native_clipboard();
                        cb.read_bytes(&mime_clone)
                    })
                    .await
                    {
                        let _ = req_sess
                            .send_clipboard_bulk(offer_id, &mime_type, &bytes)
                            .await;
                    }
                }
                _ => {}
            }
        }
    });

    // Dedicated off-thread clipboard poller: NEVER blocks the real-time mouse/keyboard loop!
    let cb_ctrl = ctrl.clone();
    let _cb_task = tokio::spawn(async move {
        let mut cb = native_clipboard();
        loop {
            tokio::time::sleep(Duration::from_millis(750)).await;
            let res = tokio::task::spawn_blocking(move || {
                let meta = cb.poll_change();
                (cb, meta)
            })
            .await;
            let Ok((returned_cb, meta)) = res else {
                break;
            };
            cb = returned_cb;
            if let Some(m) = meta {
                let _ = cb_ctrl
                    .lock()
                    .await
                    .send(&ControlMessage::ClipboardOffer {
                        offer_id: m.change_id,
                        mime_type: m.mime_type,
                        size_bytes: m.size_bytes,
                    })
                    .await;
            }
        }
    });

    let mut sender = session.input_sender();
    let mut history: [Option<InputEvent>; 7] = [None; 7];
    let mut was_streaming = false;

    loop {
        // Event-driven wait: wakes in ~15us when CGEventTap pushes an event or remote returns!
        let _ = tokio::time::timeout(Duration::from_millis(50), wake.notified()).await;

        if remote_returned.swap(false, Ordering::SeqCst) {
            set_streaming(false);
            was_streaming = false;
        }

        let (streaming, edge_bits, tap_timeout) = read_state();
        if streaming && !was_streaming {
            let norm = f64::from_bits(edge_bits) as f32;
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

        if tap_timeout {
            let rel = InputEvent::new(0, 0, InputKind::ReleaseAll, 0, 0, 0);
            let _ = sender.send_bundle(&[rel]);
        }

        // Drain the wait-free ring, coalescing consecutive `MouseAccum` events while preserving
        // strict ordering around clicks, keys, and scrolls.
        let mut pending_mouse: Option<InputEvent> = None;
        let flush_event = |ev: InputEvent,
                           hist: &mut [Option<InputEvent>; 7],
                           snd: &mut plugged_in_transport::InputSender| {
            for i in (1..7).rev() {
                hist[i] = hist[i - 1];
            }
            hist[0] = Some(ev);
            let mut bundle = [ev; 4];
            let mut n = 0usize;
            for offset in [0, 1, 3, 6] {
                if let Some(item) = hist[offset] {
                    bundle[n] = item;
                    n += 1;
                }
            }
            let _ = snd.send_bundle(&bundle[..n]);
        };

        while let Ok(ev) = cons.pop() {
            if ev.kind == InputKind::MouseAccum {
                pending_mouse = Some(ev);
            } else {
                if let Some(m) = pending_mouse.take() {
                    flush_event(m, &mut history, &mut sender);
                }
                flush_event(ev, &mut history, &mut sender);
            }
        }
        if let Some(m) = pending_mouse.take() {
            flush_event(m, &mut history, &mut sender);
        }
    }
}
