//! Native Linux Wayland `xdg-desktop-portal` `ScreenCast` (`ashpd 0.14.3`) session manager
//! exporting a PipeWire remote `OwnedFd` + stream `node_id` for zero-copy GPU capture
//! (`pipewiresrc -> vapostproc -> vah265enc`).
//!
//! Persists single-use `restore_token`s in `$XDG_STATE_HOME/plugged-in/screencast_token.txt`
//! (`PersistMode::ExplicitlyRevoked`) so reconnects attach silently without re-prompting.

use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread::{self, JoinHandle};

use ashpd::desktop::screencast::{
    CursorMode, OpenPipeWireRemoteOptions, Screencast, SelectSourcesOptions, SourceType,
    StartCastOptions,
};
use ashpd::desktop::{CreateSessionOptions, PersistMode};

use crate::traits::PlatformError;

fn screencast_token_path() -> PathBuf {
    if let Ok(state) = std::env::var("XDG_STATE_HOME") {
        PathBuf::from(state)
            .join("plugged-in")
            .join("screencast_token.txt")
    } else if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home)
            .join(".local")
            .join("state")
            .join("plugged-in")
            .join("screencast_token.txt")
    } else {
        PathBuf::from("/tmp/plugged-in-screencast-token.txt")
    }
}

/// Returns `true` if a persisted `ScreenCast` portal restore token exists on disk
/// (allowing headless/SSH startup to attach silently without blocking on a GNOME confirmation dialog).
pub fn has_persisted_screencast_token() -> bool {
    let p = screencast_token_path();
    p.is_file()
        && std::fs::read_to_string(p)
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false)
}

/// Active PipeWire stream parameters returned by `xdg-desktop-portal` `ScreenCast`.
#[derive(Debug)]
pub struct PipeWireStreamInfo {
    pub pipewire_fd: OwnedFd,
    pub node_id: u32,
    pub width: u32,
    pub height: u32,
}

/// RAII owner of a live Wayland `ScreenCast` portal session.
///
/// Keeps the underlying D-Bus `ashpd::desktop::Session` open on a dedicated background runtime
/// thread so Mutter continues delivering PipeWire frames until [`LinuxScreenCastSession`] drops.
pub struct LinuxScreenCastSession {
    pipewire_fd: Option<OwnedFd>,
    node_id: u32,
    width: u32,
    height: u32,
    stop_tx: Option<tokio::sync::oneshot::Sender<()>>,
    handle: Option<JoinHandle<()>>,
}

impl LinuxScreenCastSession {
    /// Start a Wayland `ScreenCast` portal session targeting the primary monitor with
    /// `CursorMode::Hidden` (matching `plugged-in`'s hardware-cursor separation model).
    pub fn start(hide_cursor: bool) -> Result<Self, PlatformError> {
        let (ready_tx, ready_rx) = mpsc::channel::<Result<PipeWireStreamInfo, PlatformError>>();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();

        let handle = thread::Builder::new()
            .name("plugged-in-linux-screencast".into())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("screencast current_thread rt");
                rt.block_on(run_screencast_session(hide_cursor, ready_tx, stop_rx));
            })
            .map_err(PlatformError::Io)?;

        let info = ready_rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .map_err(|_| {
                PlatformError::Unavailable(
                    "ScreenCast portal setup timed out (30s) or exited early".into(),
                )
            })??;

        Ok(Self {
            pipewire_fd: Some(info.pipewire_fd),
            node_id: info.node_id,
            width: info.width,
            height: info.height,
            stop_tx: Some(stop_tx),
            handle: Some(handle),
        })
    }

    /// Take ownership of the PipeWire remote `OwnedFd` to hand to `LinuxVaapiHevcEncoder`.
    pub fn take_pipewire_fd(&mut self) -> Option<OwnedFd> {
        self.pipewire_fd.take()
    }

    /// Duplicate the PipeWire remote `OwnedFd` while keeping the session handle intact.
    pub fn clone_pipewire_fd(&self) -> Result<OwnedFd, PlatformError> {
        self.pipewire_fd
            .as_ref()
            .ok_or_else(|| PlatformError::Unavailable("PipeWire fd already taken".into()))?
            .try_clone()
            .map_err(PlatformError::Io)
    }

    pub fn node_id(&self) -> u32 {
        self.node_id
    }

    pub fn size(&self) -> (u32, u32) {
        (self.width, self.height)
    }
}

impl Drop for LinuxScreenCastSession {
    fn drop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

async fn run_screencast_session(
    hide_cursor: bool,
    ready_tx: mpsc::Sender<Result<PipeWireStreamInfo, PlatformError>>,
    stop_rx: tokio::sync::oneshot::Receiver<()>,
) {
    let setup = async {
        let portal = Screencast::new().await.map_err(|e| {
            PlatformError::Unavailable(format!("xdg-desktop-portal Screencast: {e}"))
        })?;
        let session = portal
            .create_session(CreateSessionOptions::default())
            .await
            .map_err(|e| PlatformError::PermissionDenied(format!("Screencast create_session: {e}")))?;

        let token_file = screencast_token_path();
        let existing_token = std::fs::read_to_string(&token_file)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let mut opts = SelectSourcesOptions::default()
            .set_sources(SourceType::MONITOR)
            .set_multiple(false)
            .set_cursor_mode(if hide_cursor {
                CursorMode::HIDDEN
            } else {
                CursorMode::EMBEDDED
            })
            .set_persist_mode(PersistMode::ExplicitlyRevoked);
        if let Some(ref tok) = existing_token {
            opts = opts.set_restore_token(tok.as_str());
        }

        portal
            .select_sources(&session, opts)
            .await
            .map_err(|e| PlatformError::Unavailable(format!("Screencast select_sources: {e}")))?;

        let started = match portal.start(&session, None, StartCastOptions::default()).await {
            Ok(req) => match req.response() {
                Ok(resp) => resp,
                Err(e) => {
                    if existing_token.is_some() {
                        let _ = std::fs::remove_file(&token_file);
                    }
                    return Err(PlatformError::PermissionDenied(format!(
                        "Screencast start response: {e}"
                    )));
                }
            },
            Err(e) => {
                if existing_token.is_some() {
                    let _ = std::fs::remove_file(&token_file);
                }
                return Err(PlatformError::PermissionDenied(format!(
                    "Screencast start: {e}"
                )));
            }
        };

        if let Some(new_tok) = started.restore_token() {
            if let Some(parent) = token_file.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let tmp = token_file.with_extension("tmp");
            if std::fs::write(&tmp, new_tok).is_ok() {
                let _ = std::fs::rename(&tmp, &token_file);
            }
        }

        let stream = started.streams().first().ok_or_else(|| {
            PlatformError::Unavailable("Screencast portal returned 0 PipeWire streams".into())
        })?;
        let node_id = stream.pipe_wire_node_id();
        let (width, height) = stream
            .size()
            .map(|(w, h)| (((w.max(2) as u32) & !1).max(2), ((h.max(2) as u32) & !1).max(2)))
            .unwrap_or((1920, 1080));

        let pipewire_fd = portal
            .open_pipe_wire_remote(&session, OpenPipeWireRemoteOptions::default())
            .await
            .map_err(|e| {
                PlatformError::Unavailable(format!("Screencast open_pipe_wire_remote: {e}"))
            })?;

        Ok((
            session,
            PipeWireStreamInfo {
                pipewire_fd,
                node_id,
                width,
                height,
            },
        ))
    }
    .await;

    match setup {
        Ok((session, info)) => {
            let _ = ready_tx.send(Ok(info));
            // Keep D-Bus portal session open until `LinuxScreenCastSession::drop` fires `stop_rx`.
            let _ = stop_rx.await;
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), session.close()).await;
        }
        Err(e) => {
            let _ = ready_tx.send(Err(e));
        }
    }
}
