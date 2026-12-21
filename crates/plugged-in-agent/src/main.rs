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

use plugged_in_platform::seat_lease::{SeatAuthPolicy, resolve_agent_auth_policy};
use plugged_in_platform::{
    NetworkCoordinator, PowerCoordinator, SeatLease, SeatLockError, bind_private_unix_listener,
    take_systemd_unix_listener,
};
use plugged_in_seat::{DisplayRestoreHook, SeatOptions, SeatService, serve_seat_unix};
use plugged_in_seat_client::{SeatClient, UnixSeatClient};

const EXIT_LEASE_HELD: i32 = if cfg!(target_os = "macos") { 0 } else { 75 };

/// `true` when environment variable `name` is `1` / `true` / `yes` / `on`.
fn env_flag(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

fn acquire_lease_with_optional_takeover(takeover: bool) -> Result<SeatLease, (i32, String)> {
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
            Err((
                1,
                format!("timed out waiting for previous seat owner to yield ({holder_summary})"),
            ))
        }
        Err(SeatLockError::AlreadyHeld { holder_summary, .. }) => Err((
            EXIT_LEASE_HELD,
            format!("seat lease already held ({holder_summary})"),
        )),
        Err(e) => Err((1, e.to_string())),
    }
}

/// Whether `seat.sock` peers must pass the client allowlist beyond same-UID.
///
/// `Release` (installed/signed agent) enforces it. On macOS the seat then re-derives the Team ID
/// (`PLUGGED_IN_SEAT_TEAM_ID` or this process's own `SecCodeCopySelf` signature) and fails
/// closed when none exists, so a `Release` policy with no Team ID rejects every peer.
const fn enforce_peer_allowlist_for(policy: &SeatAuthPolicy) -> bool {
    policy.enforces_client_allowlist()
}

/// Human-readable startup line for the active `seat.sock` auth policy.
fn describe_auth_policy(policy: &SeatAuthPolicy) -> String {
    match policy {
        SeatAuthPolicy::Release { team_id } if team_id.is_empty() && cfg!(target_os = "macos") => {
            format!(
                "seat.sock auth policy: {policy} (no Team ID available: all clients will be rejected; \
             set PLUGGED_IN_SEAT_TEAM_ID or install the Developer ID signed agent)"
            )
        }
        SeatAuthPolicy::Release { .. } if cfg!(target_os = "macos") => format!(
            "seat.sock auth policy: {policy} (same UID + Apple-anchored Team ID signature + client allowlist)"
        ),
        SeatAuthPolicy::Release { .. } => {
            format!("seat.sock auth policy: {policy} (same UID + installed client binaries)")
        }
        SeatAuthPolicy::DevSameUid => {
            format!("seat.sock auth policy: {policy} (same UID only; development mode)")
        }
    }
}

/// Log line for a display-mode restore outcome; `None` stays silent (`NoRecord`).
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn describe_restore_outcome(
    context: &str,
    outcome: &plugged_in_platform::DisplayModeRestoreOutcome,
) -> Option<String> {
    use plugged_in_platform::DisplayModeRestoreOutcome as Outcome;
    match outcome {
        Outcome::NoRecord => None,
        Outcome::Restored { display_id, mode } => Some(format!(
            "{context}: restored display {display_id} to {mode:?}"
        )),
        Outcome::SkippedUserModified {
            display_id,
            current,
            ..
        } => Some(format!(
            "{context}: display {display_id} was changed by the user ({current:?}); keeping it"
        )),
        Outcome::DisplayNotFound { display_id } => Some(format!(
            "{context}: display {display_id} is no longer attached; discarded restore record"
        )),
    }
}

/// Conditionally restore a session-applied display mode (silent when nothing is recorded or the
/// native backend is unavailable).
fn restore_display_mode(context: &str) {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        use plugged_in_platform::PlatformError;
        let outcome = match plugged_in_platform::native_display_mode_manager() {
            Ok(manager) => manager.restore_if_unchanged(),
            Err(e) => Err(e),
        };
        match outcome {
            Ok(outcome) => {
                if let Some(line) = describe_restore_outcome(context, &outcome) {
                    eprintln!("[plugged-in-agent] {line}");
                }
            }
            Err(PlatformError::Unavailable(_)) => {}
            Err(e) => eprintln!("[plugged-in-agent] {context}: display mode restore failed: {e}"),
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = context;
    }
}

fn main() {
    plugged_in_platform::configure_low_latency_gpu_env();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("plugged-in-agent [--takeover] [--arm-unattended]");
        #[cfg(target_os = "linux")]
        println!(
            "  --arm-display  set up and verify display sharing twice without requesting input or a virtual monitor"
        );
        println!("Single-owner graphical seat agent for Plugged-In & Somewhere.");
        println!(
            "  --arm-unattended  run the one-time interactive capture consent flow while seated \
             (Linux portal restore tokens for display + virtual) and print JSON status"
        );
        return;
    }
    #[cfg(target_os = "linux")]
    if args.iter().any(|a| a == "--arm-display") {
        let report = plugged_in_platform::arm_display();
        println!("{}", report.to_json());
        if !report.ok {
            std::process::exit(2);
        }
        return;
    }
    if args.iter().any(|a| a == "--arm-unattended") {
        let report = plugged_in_platform::arm_unattended_sources();
        println!("{}", report.to_json());
        if !report.ok {
            std::process::exit(2);
        }
        return;
    }
    let takeover = args.iter().any(|a| a == "--takeover");

    let exit_code = plugged_in_platform::run_main_thread_platform_loop(move || {
        let rt = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                eprintln!("[plugged-in-agent] failed to start Tokio runtime: {e}");
                return 1;
            }
        };
        rt.block_on(run_agent(takeover))
    });
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}

async fn run_agent(takeover: bool) -> i32 {
    let lease = match acquire_lease_with_optional_takeover(takeover) {
        Ok(l) => l,
        Err((code, e)) => {
            eprintln!("[plugged-in-agent] failed to acquire seat lease: {e}");
            return code;
        }
    };

    // Reboot / crash recovery: a previous agent may have died with a session display mode applied.
    restore_display_mode("startup recovery");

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
                return 1;
            }
        }
    };

    let auth_policy = resolve_agent_auth_policy();
    eprintln!("[plugged-in-agent] {}", describe_auth_policy(&auth_policy));
    let opts = SeatOptions {
        enforce_peer_allowlist: enforce_peer_allowlist_for(&auth_policy),
        auth_policy: Some(auth_policy.clone()),
        iroh_tier: plugged_in_seat::IrohTierOptions::from_env(),
        interactive_consent: env_flag("PLUGGED_IN_INTERACTIVE_CONSENT"),
        diagnostics_stress: env_flag("PLUGGED_IN_DIAGNOSTICS_STRESS"),
        ..SeatOptions::default()
    };
    let restore_hook: DisplayRestoreHook = Arc::new(|| restore_display_mode("session end"));
    let service = Arc::new(
        SeatService::new(lease, opts)
            .with_power_coordinator(PowerCoordinator::system())
            .with_network_coordinator(NetworkCoordinator::system())
            .with_display_restore_hook(restore_hook),
    );
    let shutdown_tx = service.shutdown_sender();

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
        let _ = shutdown_tx.send(true);
    });

    if let Err(e) = serve_seat_unix(service, listener).await {
        eprintln!("[plugged-in-agent] server exited with error: {e}");
        return 1;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugged_in_platform::seat_lease::{AgentAuthPolicyInputs, resolve_auth_policy_from};

    #[test]
    fn release_policy_enforces_allowlist_and_dev_does_not() {
        assert!(enforce_peer_allowlist_for(&SeatAuthPolicy::Release {
            team_id: "ABCDE12345".into()
        }));
        assert!(enforce_peer_allowlist_for(&SeatAuthPolicy::Release {
            team_id: String::new()
        }));
        assert!(!enforce_peer_allowlist_for(&SeatAuthPolicy::DevSameUid));
    }

    #[test]
    fn allow_same_uid_override_wins_over_installed_and_team() {
        let policy = resolve_auth_policy_from(&AgentAuthPolicyInputs {
            allow_same_uid_env: Some("1"),
            team_id_env: Some("ABCDE12345"),
            self_team_id: Some("ABCDE12345"),
            installed_location: true,
        });
        assert_eq!(policy, SeatAuthPolicy::DevSameUid);
        assert!(!enforce_peer_allowlist_for(&policy));
    }

    #[test]
    fn signed_or_installed_agent_enforces_and_dev_binary_does_not() {
        let env_team = resolve_auth_policy_from(&AgentAuthPolicyInputs {
            team_id_env: Some("ENVTEAM001"),
            ..AgentAuthPolicyInputs::default()
        });
        assert_eq!(
            env_team,
            SeatAuthPolicy::Release {
                team_id: "ENVTEAM001".into()
            }
        );
        let self_team = resolve_auth_policy_from(&AgentAuthPolicyInputs {
            self_team_id: Some("SELFTEAM01"),
            ..AgentAuthPolicyInputs::default()
        });
        assert!(enforce_peer_allowlist_for(&self_team));
        let installed = resolve_auth_policy_from(&AgentAuthPolicyInputs {
            installed_location: true,
            ..AgentAuthPolicyInputs::default()
        });
        assert!(enforce_peer_allowlist_for(&installed));
        let dev = resolve_auth_policy_from(&AgentAuthPolicyInputs::default());
        assert_eq!(dev, SeatAuthPolicy::DevSameUid);
    }

    #[test]
    fn startup_log_names_the_active_policy() {
        let release = describe_auth_policy(&SeatAuthPolicy::Release {
            team_id: "ABCDE12345".into(),
        });
        assert!(
            release.contains("Release { team_id: ABCDE12345 }"),
            "{release}"
        );
        let dev = describe_auth_policy(&SeatAuthPolicy::DevSameUid);
        assert!(dev.contains("DevSameUid"), "{dev}");
        let no_team = describe_auth_policy(&SeatAuthPolicy::Release {
            team_id: String::new(),
        });
        assert!(no_team.contains("<unavailable>"), "{no_team}");
    }

    #[test]
    fn live_resolution_matches_environment_override() {
        let policy = resolve_agent_auth_policy();
        if std::env::var("PLUGGED_IN_SEAT_ALLOW_SAME_UID")
            .ok()
            .as_deref()
            == Some("1")
        {
            assert_eq!(policy, SeatAuthPolicy::DevSameUid);
        } else if std::env::var("PLUGGED_IN_SEAT_TEAM_ID").is_err() {
            // A cargo-built test binary is ad-hoc signed and not installed: development mode.
            assert_eq!(policy, SeatAuthPolicy::DevSameUid);
        }
    }
}
