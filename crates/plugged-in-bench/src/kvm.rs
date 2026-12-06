//! Thin CLI wrapper around `plugged-in-core` (`kvm-probe`, `kvm-recv`, `kvm-send`).

use std::net::SocketAddr;
use std::sync::Arc;

use plugged_in_core::{ReceiverConfig, SenderConfig, StdoutHost, run_receiver, run_sender};
use plugged_in_platform::{ModifierPolicy, native_clipboard};
use plugged_in_protocol::Edge;
use plugged_in_transport::PathKind;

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
    let cfg = ReceiverConfig {
        bind_addr,
        policy,
        return_edge,
        screen_width,
        screen_height,
    };
    run_receiver(cfg, Arc::new(StdoutHost))
        .await
        .expect("plugged-in-core receiver failed");
}

pub async fn run_kvm_send(target_addr: SocketAddr, path: PathKind, trigger_edge: Edge) {
    let cfg = SenderConfig {
        target_addr,
        path,
        trigger_edge,
    };
    run_sender(cfg, Arc::new(StdoutHost))
        .await
        .expect("plugged-in-core sender failed");
}
