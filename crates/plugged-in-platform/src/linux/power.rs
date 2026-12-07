//! Native Linux [`PowerBackend`] over `systemd-logind` (`org.freedesktop.login1.Manager`).
//!
//! - Sleep: holds a `delay` inhibitor fd (`Inhibit("sleep", ..., "delay")`). On
//!   `PrepareForSleep(true)` the fd moves into the [`SleepAck`](crate::power::SleepAck) final-ack
//!   closure, so logind proceeds once every subscriber has released input and stopped media. On
//!   `PrepareForSleep(false)` a fresh delay inhibitor is taken and `SystemDidWake` is dispatched.
//! - Display sleep: holds an `Inhibit("idle", ..., "block")` fd, degrading to a no-op when the
//!   system bus is unavailable (headless containers / CI).
//! - Latency-critical activity and physical wake have no logind equivalent.
//!
//! Clean-room, derived from the freedesktop `org.freedesktop.login1` D-Bus API documentation.

use std::os::fd::OwnedFd;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use ashpd::zbus;
use futures_util::StreamExt;

use crate::power::{PowerBackend, PowerEventSink};
use crate::traits::PlatformError;

const LOGIND_BUS: &str = "org.freedesktop.login1";
const LOGIND_PATH: &str = "/org/freedesktop/login1";
const LOGIND_MANAGER: &str = "org.freedesktop.login1.Manager";
const INHIBIT_WHO: &str = "plugged-in";
const SLEEP_WHY: &str = "Release input and stop media before sleep";
const DBUS_TIMEOUT: Duration = Duration::from_secs(5);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn dbus_err(context: &str, e: impl std::fmt::Display) -> PlatformError {
    PlatformError::Unavailable(format!("{context}: {e}"))
}

async fn logind_proxy(conn: &zbus::Connection) -> Result<zbus::Proxy<'static>, PlatformError> {
    zbus::Proxy::new_owned(conn.clone(), LOGIND_BUS, LOGIND_PATH, LOGIND_MANAGER)
        .await
        .map_err(|e| dbus_err("logind proxy", e))
}

/// `Inhibit(what, who, why, mode) -> h`.
async fn inhibit(
    proxy: &zbus::Proxy<'_>,
    what: &str,
    why: &str,
    mode: &str,
) -> Result<OwnedFd, PlatformError> {
    let fd: zbus::OwnedFd = proxy
        .call("Inhibit", &(what, INHIBIT_WHO, why, mode))
        .await
        .map_err(|e| dbus_err("logind Inhibit", e))?;
    Ok(fd.into())
}

/// Run a short D-Bus future on a private current-thread runtime in its own OS thread, so callers
/// may be inside (or outside) any async runtime without nesting `block_on`.
fn run_blocking<T, F, Fut>(f: F) -> Result<T, PlatformError>
where
    T: Send + 'static,
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<T, PlatformError>>,
{
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("plugged-in-logind-call".into())
        .spawn(move || {
            let result = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(PlatformError::Io)
                .and_then(|rt| {
                    rt.block_on(async { tokio::time::timeout(DBUS_TIMEOUT, f()).await })
                        .unwrap_or_else(|_| {
                            Err(PlatformError::Unavailable("logind call timed out".into()))
                        })
                });
            let _ = tx.send(result);
        })
        .map_err(PlatformError::Io)?;
    rx.recv_timeout(DBUS_TIMEOUT + Duration::from_secs(1))
        .unwrap_or_else(|_| Err(PlatformError::Unavailable("logind call timed out".into())))
}

struct LinuxPowerMonitor {
    stop_tx: Option<tokio::sync::oneshot::Sender<()>>,
    handle: Option<JoinHandle<()>>,
}

impl LinuxPowerMonitor {
    fn start(sink: PowerEventSink) -> Result<Self, PlatformError> {
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), PlatformError>>();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let handle = std::thread::Builder::new()
            .name("plugged-in-linux-power".into())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = ready_tx.send(Err(PlatformError::Io(e)));
                        return;
                    }
                };
                rt.block_on(run_logind_monitor(sink, ready_tx, stop_rx));
            })
            .map_err(PlatformError::Io)?;
        match ready_rx.recv_timeout(DBUS_TIMEOUT + Duration::from_secs(1)) {
            Ok(Ok(())) => Ok(Self {
                stop_tx: Some(stop_tx),
                handle: Some(handle),
            }),
            Ok(Err(e)) => {
                let _ = handle.join();
                Err(e)
            }
            Err(_) => {
                let _ = stop_tx.send(());
                Err(PlatformError::Unavailable(
                    "logind sleep monitor did not start".into(),
                ))
            }
        }
    }
}

impl Drop for LinuxPowerMonitor {
    fn drop(&mut self) {
        if let Some(stop) = self.stop_tx.take() {
            let _ = stop.send(());
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

async fn run_logind_monitor(
    sink: PowerEventSink,
    ready_tx: std::sync::mpsc::Sender<Result<(), PlatformError>>,
    mut stop_rx: tokio::sync::oneshot::Receiver<()>,
) {
    let setup = async {
        let conn = zbus::Connection::system()
            .await
            .map_err(|e| dbus_err("system bus", e))?;
        let proxy = logind_proxy(&conn).await?;
        // Subscribe before taking the inhibitor so no `PrepareForSleep` can slip between them.
        let signals = proxy
            .receive_signal("PrepareForSleep")
            .await
            .map_err(|e| dbus_err("PrepareForSleep subscribe", e))?;
        let inhibitor = inhibit(&proxy, "sleep", SLEEP_WHY, "delay").await.ok();
        Ok::<_, PlatformError>((conn, proxy, signals, inhibitor))
    };
    let setup = tokio::select! {
        res = tokio::time::timeout(DBUS_TIMEOUT, setup) => res
            .unwrap_or_else(|_| Err(PlatformError::Unavailable("logind setup timed out".into()))),
        _ = &mut stop_rx => return,
    };
    let (_conn, proxy, mut signals, mut inhibitor) = match setup {
        Ok(parts) => parts,
        Err(e) => {
            let _ = ready_tx.send(Err(e));
            return;
        }
    };
    let _ = ready_tx.send(Ok(()));

    loop {
        let msg = tokio::select! {
            _ = &mut stop_rx => break,
            msg = signals.next() => msg,
        };
        let Some(msg) = msg else { break };
        let Ok(start) = msg.body().deserialize::<bool>() else {
            continue;
        };
        if start {
            let fd = inhibitor.take();
            sink.system_will_sleep(move || drop(fd));
        } else {
            if inhibitor.is_none() {
                inhibitor = inhibit(&proxy, "sleep", SLEEP_WHY, "delay").await.ok();
            }
            sink.system_did_wake();
        }
    }
}

/// Native Linux power backend over `systemd-logind`.
pub struct LinuxPowerBackend {
    idle_inhibitor: Mutex<Option<OwnedFd>>,
    monitor: Mutex<Option<LinuxPowerMonitor>>,
}

impl LinuxPowerBackend {
    #[must_use]
    pub fn new() -> Self {
        Self {
            idle_inhibitor: Mutex::new(None),
            monitor: Mutex::new(None),
        }
    }
}

impl Default for LinuxPowerBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl PowerBackend for LinuxPowerBackend {
    fn begin_latency_critical(&self) -> Result<(), PlatformError> {
        Ok(())
    }

    fn end_latency_critical(&self) {}

    fn create_display_sleep_assertion(&self, reason: &str) -> Result<(), PlatformError> {
        let why = reason.to_owned();
        let result = run_blocking(move || async move {
            let conn = zbus::Connection::system()
                .await
                .map_err(|e| dbus_err("system bus", e))?;
            let proxy = logind_proxy(&conn).await?;
            inhibit(&proxy, "idle", &why, "block").await
        });
        // Degrade gracefully (no-op) when logind / the system bus is unavailable.
        *lock(&self.idle_inhibitor) = result.ok();
        Ok(())
    }

    fn release_display_sleep_assertion(&self) {
        let fd = lock(&self.idle_inhibitor).take();
        drop(fd);
    }

    fn declare_user_activity(&self, _reason: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unavailable(
            "physical display wake is not supported via logind".into(),
        ))
    }

    fn start_monitor(&self, sink: PowerEventSink) -> Result<(), PlatformError> {
        let mut monitor = lock(&self.monitor);
        if monitor.is_none() {
            *monitor = Some(LinuxPowerMonitor::start(sink)?);
        }
        Ok(())
    }

    fn stop_monitor(&self) {
        let monitor = lock(&self.monitor).take();
        drop(monitor);
    }
}

impl Drop for LinuxPowerBackend {
    fn drop(&mut self) {
        self.stop_monitor();
        self.release_display_sleep_assertion();
    }
}
