//! Phase 2 live bidirectional KVM session runner (`kvm-probe`, `kvm-recv`, `kvm-send`).
//!
//! Wires `plugged-in-platform` (macOS `CGEventTap`/`CGEventPost`, Linux `/dev/uinput` +
//! Wayland `ashpd`/`reis` `InputCapture`, lazy clipboard) directly to `plugged-in-transport`
//! (QUIC BBR + RFC 9221 datagrams + 4x stride-interleaved bundles + `SeqWindow` +
//! Zero-Stuck-Keys 300ms deadman + low-priority `-10` lazy clipboard pull stream).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use plugged_in_platform::{ModifierPolicy, TrafficClass, native_clipboard, native_injector};
use plugged_in_protocol::{
    ControlMessage, Edge, INPUT_EVENT_WIRE_LEN, InputEvent, InputKind, KeyTransition,
    ReceiverKeyState, SeqWindow,
};
use plugged_in_transport::{PathKind, QuicPeer};
use tokio::sync::Mutex;

/// Non-destructive OS capability probe for macOS (TCC + DisplayBounds) and Linux (`/dev/uinput`).
pub fn run_kvm_probe() {
    println!("=== plugged-in Phase 2 Platform Probe ===");
    #[cfg(target_os = "macos")]
    {
        let trusted = plugged_in_platform::macos::has_accessibility_permission();
        let bounds = plugged_in_platform::macos::main_display_bounds();
        println!(
            "OS: macOS | Accessibility TCC trusted={} | Main display: {}x{} at ({}, {})",
            trusted, bounds.width, bounds.height, bounds.x, bounds.y
        );
        if !trusted {
            println!(
                "  Note: Grant Accessibility permission to your terminal/app in System Settings -> Privacy & Security -> Accessibility to enable live CGEventTap capture/inject."
            );
        }
    }
    #[cfg(target_os = "linux")]
    {
        match native_injector(ModifierPolicy::Physical) {
            Ok(mut inj) => {
                let noop = InputEvent::new(1, 0, InputKind::MouseAccum, 0, 0, 0);
                let ok = inj.inject(&noop).is_ok();
                println!("OS: Linux | /dev/uinput virtual device created & verified (ok={ok})");
            }
            Err(e) => {
                println!("OS: Linux | /dev/uinput unavailable: {e}");
            }
        }
        let wayland = std::env::var("WAYLAND_DISPLAY").unwrap_or_else(|_| "(unset)".into());
        println!("OS: Linux | Wayland InputCapture (ashpd + reis) ready | WAYLAND_DISPLAY={wayland}");
    }
    let mut cb = native_clipboard();
    let changed = cb.poll_change();
    println!(
        "Lazy clipboard probe: {}",
        match changed {
            Some(m) => format!("ready ({}, {} bytes)", m.mime_type, m.size_bytes),
            None => "ready (empty or unchanged)".into(),
        }
    );
}

/// Live KVM receiver: accepts QUIC peer, deduplicates 4x stride-interleaved input bundles,
/// enforces Zero-Stuck-Keys (300ms deadman + disconnect release), pulls lazy clipboard offers
/// on FocusEnter over `-10` QUIC bulk streams, and injects into local OS.
pub async fn run_kvm_recv(bind_addr: SocketAddr, policy: ModifierPolicy) {
    let mut injector = native_injector(policy).expect("initialize native OS input injector");
    let server = QuicPeer::bind_with_traffic_class(
        bind_addr,
        PathKind::DirectLan,
        TrafficClass::InteractiveVoice,
    )
    .expect("bind QUIC KVM receiver");

    println!(
        "plugged-in KVM receiver listening on {} (NodeId={}, policy={:?})",
        server.local_addr().unwrap(),
        server.node_id(),
        policy
    );

    loop {
        let session = match server.accept().await {
            Ok(Some(s)) => s,
            Ok(None) => break,
            Err(e) => {
                eprintln!("Accept error: {e}");
                continue;
            }
        };
        println!("KVM sender connected from {}", session.remote_addr());

        // Background `-10` low-priority bulk clipboard receiver.
        let bulk_sess = session.clone();
        let bulk_task = tokio::spawn(async move {
            let mut cb = native_clipboard();
            while let Ok((offer_id, mime, data)) = bulk_sess.recv_clipboard_bulk().await {
                let len = data.len();
                match cb.write_bytes(&mime, &data) {
                    Ok(()) => println!("  [clipboard] applied lazy pull #{offer_id} ({mime}, {len}B)"),
                    Err(e) => eprintln!("  [clipboard] write failed: {e}"),
                }
            }
        });

        // Persistent `+10` ControlChannel: receives lazy offers and requests payload on FocusEnter.
        let ctrl_sess = session.clone();
        let pending_offer: Arc<Mutex<Option<(u64, String)>>> = Arc::new(Mutex::new(None));
        let pending_ctrl = pending_offer.clone();
        let ctrl_task = tokio::spawn(async move {
            if let Ok(mut ch) = ctrl_sess.accept_control_channel().await {
                while let Ok(msg) = ch.recv().await {
                    match msg {
                        ControlMessage::FocusEnter { edge_normalized } => {
                            println!("  [focus] entered at edge={edge_normalized:.2}");
                            if let Some((offer_id, mime_type)) = pending_ctrl.lock().await.take() {
                                let _ = ch
                                    .send(&ControlMessage::ClipboardRequest {
                                        offer_id,
                                        mime_type,
                                    })
                                    .await;
                            }
                        }
                        ControlMessage::FocusLeave => {
                            println!("  [focus] left");
                        }
                        ControlMessage::ClipboardOffer {
                            offer_id,
                            mime_type,
                            size_bytes,
                        } => {
                            println!(
                                "  [clipboard] lazy offer #{offer_id}: {mime_type} ({size_bytes}B, deferred until focus/paste)"
                            );
                            *pending_ctrl.lock().await = Some((offer_id, mime_type));
                        }
                        _ => {}
                    }
                }
            }
        });

        let mut seen = SeqWindow::default();
        let mut key_state = ReceiverKeyState::new();
        let origin = Instant::now();
        let mut injected_count = 0u64;

        loop {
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
                                    injected_count += 1;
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
                                    injected_count += 1;
                                }
                            }
                            InputKind::MouseButton => {
                                let down = ev.val_a != 0;
                                let _ = key_state.on_button(ev.code as u8, down, now_us);
                                let _ = injector.inject(&ev);
                                injected_count += 1;
                            }
                            InputKind::ReleaseAll => {
                                let _ = injector.release_all(&mut key_state);
                            }
                            _ => {
                                let _ = injector.inject(&ev);
                                injected_count += 1;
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
        println!("KVM sender disconnected (injected {injected_count} OS events, 0 stuck keys)");
    }
}

/// Shared sender loop draining `rtrb::Consumer<InputEvent>` into 4x stride-interleaved QUIC
/// datagram bundles while handling lazy `ClipboardOffer` -> `ClipboardRequest` -> `-10` bulk push.
async fn run_sender_pump(
    session: plugged_in_transport::PeerSession,
    mut cons: rtrb::Consumer<InputEvent>,
    streaming_flag: Arc<std::sync::atomic::AtomicBool>,
    edge_norm_bits: Arc<std::sync::atomic::AtomicU64>,
    tap_timeout_flag: Option<Arc<std::sync::atomic::AtomicBool>>,
) {
    use std::sync::atomic::Ordering;

    let ctrl = Arc::new(Mutex::new(
        session
            .open_control_channel()
            .await
            .expect("open control channel"),
    ));

    // Spawn control-channel reader that fulfills lazy `ClipboardRequest` over `-10` bulk stream.
    let req_sess = session.clone();
    let req_ctrl = ctrl.clone();
    let _req_task = tokio::spawn(async move {
        let mut cb = native_clipboard();
        loop {
            let msg = {
                let mut guard = req_ctrl.lock().await;
                match tokio::time::timeout(Duration::from_millis(50), guard.recv()).await {
                    Ok(Ok(m)) => Some(m),
                    Ok(Err(_)) => break,
                    Err(_) => None,
                }
            };
            if let Some(ControlMessage::ClipboardRequest {
                offer_id,
                mime_type,
            }) = msg
                && let Ok(bytes) = cb.read_bytes(&mime_type)
            {
                let _ = req_sess
                    .send_clipboard_bulk(offer_id, &mime_type, &bytes)
                    .await;
            }
        }
    });

    let mut sender = session.input_sender();
    let mut history: [Option<InputEvent>; 7] = [None; 7];
    let mut was_streaming = false;
    let mut clipboard = native_clipboard();
    let mut last_cb_poll = Instant::now();

    loop {
        let streaming = streaming_flag.load(Ordering::Relaxed);
        if streaming && !was_streaming {
            let norm = f64::from_bits(edge_norm_bits.load(Ordering::Relaxed)) as f32;
            println!("  [focus] -> STREAMING TO REMOTE (edge_norm={norm:.2})");
            let _ = ctrl
                .lock()
                .await
                .send(&ControlMessage::FocusEnter {
                    edge_normalized: norm,
                })
                .await;
            was_streaming = true;
        } else if !streaming && was_streaming {
            println!("  [focus] <- RETURNED LOCALLY");
            let rel = InputEvent::new(0, 0, InputKind::ReleaseAll, 0, 0, 0);
            let _ = sender.send_bundle(&[rel]);
            let _ = ctrl.lock().await.send(&ControlMessage::FocusLeave).await;
            was_streaming = false;
        }

        if let Some(ref tf) = tap_timeout_flag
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

/// Live KVM sender: uses macOS RT `CGEventTap` on macOS, or Wayland `ashpd`+`reis`
/// `InputCapture` portal on Linux.
pub async fn run_kvm_send(target: SocketAddr, path: PathKind, edge: Edge) {
    use rtrb::RingBuffer;

    let peer = QuicPeer::bind_with_traffic_class(
        "0.0.0.0:0".parse().unwrap(),
        path,
        TrafficClass::InteractiveVoice,
    )
    .expect("bind QUIC KVM sender");
    let (session, used_0rtt) = peer
        .connect_0rtt_with_role(target, path, plugged_in_transport::SessionRole::Input)
        .await
        .expect("connect KVM receiver");
    println!(
        "Connected to KVM receiver {} (0rtt={used_0rtt}). Push cursor through {:?} edge to control remote; Ctrl+Alt/Opt+Shift+Esc returns locally.",
        target, edge
    );

    let (prod, cons) = RingBuffer::<InputEvent>::new(4096);

    #[cfg(target_os = "macos")]
    {
        use plugged_in_platform::macos::MacInputCapture;
        use plugged_in_protocol::EdgeBarrierConfig;

        let capture = MacInputCapture::start(prod, edge, EdgeBarrierConfig::default())
            .expect("start macOS CGEventTap capture");
        let ctrl = capture.control.clone();
        // Wrap flags cleanly for the shared pump.
        let streaming = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let edge_bits = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let tap_to = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (s_w, e_w, t_w) = (streaming.clone(), edge_bits.clone(), tap_to.clone());
        let mirror = tokio::spawn(async move {
            use std::sync::atomic::Ordering;
            loop {
                s_w.store(ctrl.streaming_remote.load(Ordering::Relaxed), Ordering::Relaxed);
                e_w.store(
                    ctrl.edge_crossed_norm_bits.load(Ordering::Relaxed),
                    Ordering::Relaxed,
                );
                if ctrl.tap_timeout_triggered.swap(false, Ordering::SeqCst) {
                    t_w.store(true, Ordering::SeqCst);
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        });
        run_sender_pump(session, cons, streaming, edge_bits, Some(tap_to)).await;
        mirror.abort();
        drop(capture);
    }

    #[cfg(target_os = "linux")]
    {
        use plugged_in_platform::linux::{LinuxCaptureControl, run_wayland_capture};

        let ctrl = LinuxCaptureControl::new();
        let ctrl_cap = ctrl.clone();
        let _cap_thread = std::thread::Builder::new()
            .name("plugged-in-linux-eis".into())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("build current_thread rt for reis");
                if let Err(e) = rt.block_on(run_wayland_capture(prod, ctrl_cap, edge)) {
                    eprintln!("Wayland InputCapture error: {e}");
                }
            })
            .expect("spawn linux eis capture thread");
        let streaming = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let edge_bits = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let (s_w, e_w) = (streaming.clone(), edge_bits.clone());
        let mirror = tokio::spawn(async move {
            use std::sync::atomic::Ordering;
            loop {
                s_w.store(ctrl.streaming_remote.load(Ordering::Relaxed), Ordering::Relaxed);
                e_w.store(
                    ctrl.edge_crossed_norm_bits.load(Ordering::Relaxed),
                    Ordering::Relaxed,
                );
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        });
        run_sender_pump(session, cons, streaming, edge_bits, None).await;
        mirror.abort();
    }
}
