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

/// Unified OS permission & capability doctor (`plugged-in-bench doctor [--fix]`).
pub fn run_doctor(fix: bool) {
    use plugged_in_platform::{
        PermissionStatus, probe_permissions, request_and_open_settings,
        reveal_current_app_in_finder,
    };

    let report = probe_permissions();
    println!("=== Plugged-In Permission & Capability Doctor ===");
    println!("  OS:              {}", report.os_label);
    println!("  Responsible app: {}", report.responsible_app);
    if let Some(ref bundle) = report.app_bundle_path {
        println!("  App bundle:      {bundle}");
    } else if cfg!(target_os = "macos") {
        println!(
            "  Note (CLI):      macOS TCC inherits from your terminal ({}).\n                   For app-scoped permissions, grant them to /Applications/Plugged-In.app or /Applications/Somewhere.app.",
            report.responsible_app
        );
    }
    println!();

    let mut missing = Vec::new();
    for entry in &report.entries {
        let tag = match entry.status {
            PermissionStatus::Granted => "OK     ",
            PermissionStatus::Missing => {
                missing.push(entry.kind);
                "MISSING"
            }
            PermissionStatus::NotApplicable => "N/A    ",
        };
        let relaunch = if entry.requires_relaunch && entry.status.is_missing() {
            " [requires app relaunch]"
        } else {
            ""
        };
        println!("  [{tag}] {}{relaunch}", entry.title());
        println!("            {}", entry.detail);
    }

    if fix && !missing.is_empty() {
        println!();
        for kind in missing {
            println!(
                "  -> Requesting & opening System Settings for {}...",
                report.display_title(kind)
            );
            if let Err(e) = request_and_open_settings(kind) {
                println!("     ({e})");
            }
            if !kind.auto_registers_on_macos() {
                let _ = reveal_current_app_in_finder();
            }
        }
    } else if !missing.is_empty() && cfg!(target_os = "macos") {
        println!(
            "\nTip: run `plugged-in-bench doctor --fix` to register and open System Settings for missing permissions."
        );
    }

    println!();
    run_kvm_probe();
}

/// Non-destructive OS capability probe for macOS (TCC + DisplayBounds) and Linux (`/dev/uinput`).
pub fn run_kvm_probe() {
    println!("=== plugged-in Phase 2/3 Platform Probe ===");
    #[cfg(target_os = "macos")]
    {
        let trusted = plugged_in_platform::macos::has_accessibility_permission();
        let bounds = plugged_in_platform::macos::main_display_bounds();
        println!(
            "OS: macOS | Device Control / Accessibility TCC trusted={} | Desktop union: {}x{} at ({}, {})",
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
        println!(
            "OS: Linux | Wayland InputCapture (ashpd + reis) ready | WAYLAND_DISPLAY={wayland}"
        );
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
    let _lease = plugged_in_platform::SeatLease::acquire("plugged-in-bench-recv").unwrap_or_else(|e| {
        eprintln!("Refusing to start plugged-in-bench kvm-recv while another seat owner is active: {e}");
        eprintln!("Stop the active owner (or pass --takeover to plugged-in-agent) to avoid port/injector collisions.");
        std::process::exit(1);
    });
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
    let _lease = plugged_in_platform::SeatLease::acquire("plugged-in-bench-send").unwrap_or_else(|e| {
        eprintln!("Refusing to start plugged-in-bench kvm-send while another seat owner is active: {e}");
        eprintln!("Stop the active owner (or pass --takeover to plugged-in-agent) to avoid CGEventTap collisions.");
        std::process::exit(1);
    });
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
