//! Runtime lifecycle controller for standalone Mouse & Keyboard Sharing (KVM) using
//! [`Engine::spawn_sender`] and [`Engine::spawn_receiver`].
//!
//! Keeps thread/Tokio management, clean start/stop switching, and focus dispatch inside
//! `plugged-in-core` so both `Plugged-In.app` and `Somewhere.app` share one implementation
//! without duplicating runtime plumbing or blocking their UI threads.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;

use plugged_in_platform::{ModifierPolicy, native_display_topology};
use plugged_in_protocol::Edge;
use plugged_in_transport::PathKind;
use tokio::sync::mpsc;

use crate::engine::{Engine, EngineCommand, ReceiverConfig, SenderConfig};
use crate::focus::FocusOwner;
use crate::host::{EngineHost, EngineSnapshot};

#[derive(Debug)]
enum ControllerCommand {
    StartSender {
        cfg: SenderConfig,
    },
    StartReceiver {
        cfg: ReceiverConfig,
    },
    Stop,
    RequestFocus(FocusOwner),
    Shutdown,
}

struct ControllerOwner {
    tx: mpsc::UnboundedSender<ControllerCommand>,
}

impl Drop for ControllerOwner {
    fn drop(&mut self) {
        // Signal graceful shutdown asynchronously (releases held keys + restores cursor)
        // without ever blocking the caller/UI thread on join().
        let _ = self.tx.send(ControllerCommand::Shutdown);
    }
}

/// Cloneable, UI-thread-safe controller that starts, stops, and switches a live
/// [`Engine`] on a dedicated background thread.
#[derive(Clone)]
pub struct KvmController {
    tx: mpsc::UnboundedSender<ControllerCommand>,
    _owner: Arc<ControllerOwner>,
}

impl fmt::Debug for KvmController {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KvmController").finish_non_exhaustive()
    }
}

impl KvmController {
    /// Spawn the background KVM controller thread wired to `host`.
    #[must_use]
    pub fn spawn(host: Arc<dyn EngineHost>) -> Self {
        let (tx, mut rx) = mpsc::unbounded_channel::<ControllerCommand>();
        let owner_tx = tx.clone();
        let host_err = Arc::clone(&host);

        let spawn_res = std::thread::Builder::new()
            .name("plugged-in-kvm-ctrl".into())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        host.on_log(&format!("[plugged-in-core] KVM runtime error: {e}"));
                        return;
                    }
                };
                rt.block_on(async move {
                    let mut active: Option<Engine> = None;

                    while let Some(cmd) = rx.recv().await {
                        match cmd {
                            ControllerCommand::StartSender { cfg } => {
                                if let Some(prev) = active.take() {
                                    let _ = prev.shutdown().await;
                                }
                                host.on_log(&format!(
                                    "[plugged-in-core] starting KVM sender -> {} (edge {:?})",
                                    cfg.target_addr, cfg.trigger_edge
                                ));
                                match Engine::spawn_sender(cfg, Arc::clone(&host)).await {
                                    Ok(engine) => {
                                        active = Some(engine);
                                    }
                                    Err(e) => {
                                        host.on_log(&format!(
                                            "[plugged-in-core] KVM sender failed: {e}"
                                        ));
                                        host.on_snapshot(EngineSnapshot::default());
                                    }
                                }
                            }
                            ControllerCommand::StartReceiver { cfg } => {
                                if let Some(prev) = active.take() {
                                    let _ = prev.shutdown().await;
                                }
                                host.on_log(&format!(
                                    "[plugged-in-core] starting KVM receiver on {} (return edge {:?})",
                                    cfg.bind_addr, cfg.return_edge
                                ));
                                match Engine::spawn_receiver(cfg, Arc::clone(&host)).await {
                                    Ok(engine) => {
                                        active = Some(engine);
                                    }
                                    Err(e) => {
                                        host.on_log(&format!(
                                            "[plugged-in-core] KVM receiver failed: {e}"
                                        ));
                                        host.on_snapshot(EngineSnapshot::default());
                                    }
                                }
                            }
                            ControllerCommand::Stop => {
                                if let Some(prev) = active.take() {
                                    host.on_log("[plugged-in-core] stopping KVM sharing...");
                                    let _ = prev.shutdown().await;
                                }
                                host.on_snapshot(EngineSnapshot::default());
                                host.on_log("[plugged-in-core] KVM sharing stopped");
                            }
                            ControllerCommand::RequestFocus(FocusOwner::Local) => {
                                if let Some(ref engine) = active {
                                    engine.send_command(EngineCommand::ReturnFocus {
                                        edge_normalized: 0.5,
                                    });
                                }
                            }
                            ControllerCommand::RequestFocus(FocusOwner::Remote {
                                edge_normalized,
                            }) => {
                                if let Some(ref engine) = active {
                                    engine.send_command(EngineCommand::FocusToRemote {
                                        edge_normalized,
                                    });
                                }
                            }
                            ControllerCommand::Shutdown => {
                                if let Some(prev) = active.take() {
                                    let _ = prev.shutdown().await;
                                }
                                break;
                            }
                        }
                    }
                });
            });

        if let Err(e) = spawn_res {
            host_err.on_log(&format!(
                "[plugged-in-core] failed to spawn KVM controller thread: {e}"
            ));
        }

        Self {
            tx,
            _owner: Arc::new(ControllerOwner { tx: owner_tx }),
        }
    }

    /// Start (or restart) KVM sender mode: this computer's mouse & keyboard control `target_addr`
    /// when crossing `trigger_edge` (0-RTT source-owned trajectory + auto-reconnect).
    pub fn start_sender(&self, target_addr: SocketAddr, trigger_edge: Edge) {
        let mut cfg = SenderConfig::new(target_addr, PathKind::DirectLan, trigger_edge);
        cfg.auto_reconnect = true;
        cfg.source_owned_trajectory = true;
        let _ = self.tx.send(ControllerCommand::StartSender { cfg });
    }

    /// Start (or restart) KVM receiver mode: listens on `bind_addr` for incoming remote mouse &
    /// keyboard control, returning focus across `return_edge`.
    pub fn start_receiver(
        &self,
        bind_addr: SocketAddr,
        return_edge: Edge,
        policy: ModifierPolicy,
    ) {
        let (w, h) = native_display_topology().bounding_size();
        let width = if w > 0 { f64::from(w) } else { 1920.0 };
        let height = if h > 0 { f64::from(h) } else { 1080.0 };
        let cfg = ReceiverConfig::new(bind_addr, policy, return_edge, width, height);
        self.start_receiver_with_config(cfg);
    }

    /// Start (or restart) KVM receiver mode with an explicit [`ReceiverConfig`].
    pub fn start_receiver_with_config(&self, cfg: ReceiverConfig) {
        let _ = self.tx.send(ControllerCommand::StartReceiver { cfg });
    }

    /// Stop the active KVM engine cleanly (releases held keys & restores local cursor).
    pub fn stop(&self) {
        let _ = self.tx.send(ControllerCommand::Stop);
    }

    /// Request a programmatic focus transition on the active KVM engine.
    pub fn request_focus(&self, target: FocusOwner) {
        let _ = self.tx.send(ControllerCommand::RequestFocus(target));
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::host::CoalescingHost;

    #[test]
    fn kvm_controller_starts_and_stops_receiver_cleanly() {
        let host = Arc::new(CoalescingHost::new(32, || {}));
        let ctrl = KvmController::spawn(Arc::clone(&host) as Arc<dyn EngineHost>);

        let bind_addr: SocketAddr = "127.0.0.1:0".parse().expect("parse");
        let mut cfg = ReceiverConfig::new(
            bind_addr,
            ModifierPolicy::Physical,
            Edge::Left,
            1920.0,
            1080.0,
        );
        cfg.inject_to_os = false;
        ctrl.start_receiver_with_config(cfg);

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if host.latest_snapshot().running {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            host.latest_snapshot().running,
            "expected receiver snapshot running=true"
        );

        ctrl.stop();
        let stop_deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < stop_deadline {
            if !host.latest_snapshot().running {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            !host.latest_snapshot().running,
            "expected receiver snapshot running=false after stop()"
        );
    }
}
