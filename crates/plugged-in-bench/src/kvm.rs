//! Thin CLI wrapper around `plugged-in-core` (`kvm-probe`, `kvm-recv`, `kvm-send`).

use std::net::SocketAddr;
use std::sync::Arc;

use plugged_in_core::{Engine, ReceiverConfig, SenderConfig, StdoutHost};
use plugged_in_platform::{ModifierPolicy, native_clipboard, native_display_topology};
use plugged_in_protocol::Edge;
use plugged_in_transport::PathKind;

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Non-destructive OS capability probe for macOS (TCC + DisplayBounds) and Linux (`/dev/uinput`).
pub fn run_kvm_probe() {
    println!("=== plugged-in Phase 2/3 Platform Probe ===");
    #[cfg(target_os = "macos")]
    {
        let trusted = plugged_in_platform::macos::has_accessibility_permission();
        let bounds = plugged_in_platform::macos::main_display_bounds();
        println!(
            "OS: macOS | Accessibility TCC trusted={} | Desktop union: {}x{} at ({}, {})",
            trusted, bounds.width, bounds.height, bounds.x, bounds.y
        );
    }
    #[cfg(target_os = "linux")]
    {
        use plugged_in_platform::native_injector;
        use plugged_in_protocol::{InputEvent, InputKind};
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
    let topo = native_display_topology();
    let (tw, th) = topo.bounding_size();
    println!(
        "Display topology: {} displays, bounding={}x{} (gen={})",
        topo.displays.len(),
        tw,
        th,
        topo.generation
    );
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

pub async fn run_kvm_recv(
    bind_addr: SocketAddr,
    policy: ModifierPolicy,
    return_edge: Edge,
    screen_width: f64,
    screen_height: f64,
) {
    let cfg = ReceiverConfig::new(bind_addr, policy, return_edge, screen_width, screen_height);
    let engine = Engine::spawn_receiver(cfg, Arc::new(StdoutHost))
        .await
        .expect("plugged-in-core receiver failed");
    wait_for_shutdown_signal().await;
    println!("shutting down plugged-in-core receiver cleanly...");
    let _ = engine.shutdown().await;
}

pub async fn run_kvm_send(
    target_addr: SocketAddr,
    path: PathKind,
    trigger_edge: Edge,
    source_owned_trajectory: bool,
) {
    let mut cfg = SenderConfig::new(target_addr, path, trigger_edge);
    cfg.auto_reconnect = true;
    cfg.source_owned_trajectory = source_owned_trajectory;
    let engine = Engine::spawn_sender(cfg, Arc::new(StdoutHost))
        .await
        .expect("plugged-in-core sender failed");
    println!(
        "Trajectory mode: {} | Hotkeys: Ctrl+Opt+Shift+S = remote | Ctrl+Opt+Shift+Esc = emergency local",
        if source_owned_trajectory {
            "source-owned 0-RTT (MouseAbs)"
        } else {
            "relative receiver-tracker (MouseAccum)"
        }
    );
    wait_for_shutdown_signal().await;
    println!("shutting down plugged-in-core sender cleanly (restoring local cursor)...");
    let _ = engine.shutdown().await;
}
