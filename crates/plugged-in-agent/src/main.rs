//! Single-owner user-session Plugged-In graphical seat agent.
//!
//! - On **Linux**: runs as a `systemd --user` socket-activated service (`plugged-in-agent.socket`),
//!   starting on demand when `swd` or a desktop UI connects to `$XDG_RUNTIME_DIR/plugged-in/seat.sock`.
//! - On **macOS**: runs inside the signed `LSUIElement` bundle `/Applications/Plugged-In Agent.app`
//!   launched in the active Aqua `gui/<uid>` session via `LaunchAgents`, giving it one permanent
//!   TCC identity that works even when all desktop app windows are closed.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use plugged_in_platform::{
    SeatLease, SeatLockError, bind_private_unix_listener, take_systemd_unix_listener,
};
use plugged_in_seat::{SeatOptions, SeatService, serve_seat_unix};
use plugged_in_seat_client::{SeatClient, UnixSeatClient};

fn acquire_lease_with_optional_takeover(takeover: bool) -> Result<SeatLease, String> {
    match SeatLease::acquire("plugged-in-agent") {
        Ok(lease) => Ok(lease),
        Err(SeatLockError::AlreadyHeld { holder_summary, .. }) if takeover => {
            if let Some(client) = UnixSeatClient::default_user() {
                let _ = client.request_yield();
            }
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(50));
                if let Ok(lease) = SeatLease::acquire("plugged-in-agent") {
                    return Ok(lease);
                }
            }
            Err(format!(
                "timed out waiting for previous seat owner to yield ({holder_summary})"
            ))
        }
        Err(e) => Err(e.to_string()),
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("plugged-in-agent [--takeover]");
        println!("Single-owner graphical seat agent for Plugged-In & Somewhere.");
        return;
    }
    let takeover = args.iter().any(|a| a == "--takeover");

    let lease = match acquire_lease_with_optional_takeover(takeover) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[plugged-in-agent] failed to acquire seat lease: {e}");
            std::process::exit(1);
        }
    };

    let listener = if let Some(sd_listener) = take_systemd_unix_listener() {
        eprintln!(
            "[plugged-in-agent] activated via systemd socket (pid={}, gen={})",
            lease.holder().pid,
            lease.generation()
        );
        sd_listener
    } else {
        match bind_private_unix_listener(&lease) {
            Ok(l) => {
                eprintln!(
                    "[plugged-in-agent] listening on {} (pid={}, gen={})",
                    lease.socket_path().display(),
                    lease.holder().pid,
                    lease.generation()
                );
                l
            }
            Err(e) => {
                eprintln!("[plugged-in-agent] failed to bind private seat socket: {e}");
                std::process::exit(1);
            }
        }
    };

    let service = Arc::new(SeatService::new(lease, SeatOptions::default()));
    let shutdown = service.shutdown_signal();

    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            } else {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        shutdown.notify_waiters();
    });

    if let Err(e) = serve_seat_unix(service, listener).await {
        eprintln!("[plugged-in-agent] server exited with error: {e}");
        std::process::exit(1);
    }
}
