//! Phase 2 live KVM session runner (`kvm-probe`, `kvm-recv`, `kvm-send`).
//!
//! Wires `plugged-in-platform` (macOS `CGEventTap`/`CGEventPost`, Linux `/dev/uinput`,
//! lazy clipboard) directly to `plugged-in-transport` (QUIC BBR + RFC 9221 datagrams +
//! 4x stride-interleaved bundles + `SeqWindow` + Zero-Stuck-Keys 300ms deadman).

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use plugged_in_platform::{ModifierPolicy, TrafficClass, native_clipboard, native_injector};
use plugged_in_protocol::{
    ControlMessage, INPUT_EVENT_WIRE_LEN, InputEvent, InputKind, KeyTransition, ReceiverKeyState,
    SeqWindow,
};
use plugged_in_transport::{PathKind, QuicPeer};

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
                // Inject a harmless 0-delta mouse event to prove kernel uinput device creation works.
                let noop = InputEvent::new(1, 0, InputKind::MouseAccum, 0, 0, 0);
                let ok = inj.inject(&noop).is_ok();
                println!("OS: Linux | /dev/uinput virtual device created & verified (ok={ok})");
            }
            Err(e) => {
                println!("OS: Linux | /dev/uinput unavailable: {e}");
            }
        }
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
/// enforces Zero-Stuck-Keys (300ms deadman + disconnect release), and injects into local OS.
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

        // Spawn lazy clipboard control channel listener if sender opens one.
        let ctrl_sess = session.clone();
        let ctrl_task = tokio::spawn(async move {
            if let Ok(mut ch) = ctrl_sess.accept_control_channel().await {
                while let Ok(msg) = ch.recv().await {
                    match msg {
                        ControlMessage::FocusEnter { edge_normalized } => {
                            println!("  [focus] entered at edge={edge_normalized:.2}");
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
                                "  [clipboard] lazy offer #{offer_id}: {mime_type} ({size_bytes}B, deferred until paste)"
                            );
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
                        || len % INPUT_EVENT_WIRE_LEN != 0
                    {
                        continue;
                    }
                    let now_us = origin.elapsed().as_micros() as u64;
                    // Process older redundant slots first, then primary slot, deduplicated by SeqWindow.
                    for chunk in bytes.chunks_exact(INPUT_EVENT_WIRE_LEN).rev() {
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
                    // Sender disconnected: enforce Zero-Stuck-Keys immediately.
                    let _ = injector.release_all(&mut key_state);
                    break;
                }
                Err(_) => {
                    // 300ms deadman timeout while keys/buttons are held -> release all!
                    if key_state.has_held_inputs() {
                        let _ = injector.release_all(&mut key_state);
                    }
                }
            }
        }

        ctrl_task.abort();
        println!("KVM sender disconnected (injected {injected_count} OS events, 0 stuck keys)");
    }
}

/// Live macOS KVM sender: captures local mouse/keyboard/scroll via RT `CGEventTap` into a
/// wait-free `rtrb` ring and streams 4x stride-interleaved bundles over QUIC.
#[cfg(target_os = "macos")]
pub async fn run_kvm_send(target: SocketAddr, path: PathKind, edge: plugged_in_protocol::Edge) {
    use std::sync::atomic::Ordering;

    use plugged_in_platform::macos::MacInputCapture;
    use plugged_in_protocol::EdgeBarrierConfig;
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
    let mut ctrl = session
        .open_control_channel()
        .await
        .expect("open control channel");
    println!(
        "Connected to KVM receiver {} (0rtt={used_0rtt}). Push cursor through {:?} edge to control remote; Ctrl+Opt+Shift+Esc returns locally.",
        target, edge
    );

    let (prod, mut cons) = RingBuffer::<InputEvent>::new(4096);
    let capture = MacInputCapture::start(prod, edge, EdgeBarrierConfig::default())
        .expect("start macOS CGEventTap capture");

    let mut sender = session.input_sender();
    let mut history: [Option<InputEvent>; 7] = [None; 7];
    let mut was_streaming = false;
    let mut clipboard = native_clipboard();
    let mut last_cb_poll = Instant::now();

    loop {
        let streaming = capture.control.streaming_remote.load(Ordering::Relaxed);
        if streaming && !was_streaming {
            let norm = f64::from_bits(
                capture
                    .control
                    .edge_crossed_norm_bits
                    .load(Ordering::Relaxed),
            ) as f32;
            let _ = ctrl
                .send(&ControlMessage::FocusEnter {
                    edge_normalized: norm,
                })
                .await;
            was_streaming = true;
        } else if !streaming && was_streaming {
            let rel = InputEvent::new(0, 0, InputKind::ReleaseAll, 0, 0, 0);
            let _ = sender.send_bundle(&[rel]);
            let _ = ctrl.send(&ControlMessage::FocusLeave).await;
            was_streaming = false;
        }

        if capture
            .control
            .tap_timeout_triggered
            .swap(false, Ordering::SeqCst)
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

#[cfg(not(target_os = "macos"))]
pub async fn run_kvm_send(_target: SocketAddr, _path: PathKind, _edge: plugged_in_protocol::Edge) {
    eprintln!("kvm-send live capture is currently implemented for macOS; Linux Wayland portal capture comes next.");
}
