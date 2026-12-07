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

/// Which Wayland `ScreenCast` source mode to request from `xdg-desktop-portal`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ScreenCastMode {
    /// Capture an existing physical monitor (`SourceType::MONITOR`).
    #[default]
    Monitor,
    /// Ask the compositor to create a headless virtual monitor (`SourceType::VIRTUAL`,
    /// mirroring macOS `CGVirtualDisplay` / Sidecar mode). Never silently falls back to Monitor.
    Virtual,
}

fn screencast_token_path_for(mode: ScreenCastMode) -> PathBuf {
    let filename = match mode {
        ScreenCastMode::Monitor => "screencast_token.txt",
        ScreenCastMode::Virtual => "screencast_virtual_token.txt",
    };
    if let Ok(state) = std::env::var("XDG_STATE_HOME") {
        PathBuf::from(state).join("plugged-in").join(filename)
    } else if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home)
            .join(".local")
            .join("state")
            .join("plugged-in")
            .join(filename)
    } else {
        PathBuf::from(format!("/tmp/plugged-in-{filename}"))
    }
}

/// Returns `true` if a persisted `ScreenCast` portal restore token exists on disk for the
/// default `Monitor` mode.
pub fn has_persisted_screencast_token() -> bool {
    has_persisted_screencast_token_for(ScreenCastMode::Monitor)
}

/// Returns `true` if a persisted `ScreenCast` portal restore token exists on disk for `mode`.
pub fn has_persisted_screencast_token_for(mode: ScreenCastMode) -> bool {
    let p = screencast_token_path_for(mode);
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
    pub mode: ScreenCastMode,
    /// `true` when the compositor accepted `CursorMode::METADATA` (separate cursor metadata).
    pub cursor_metadata: bool,
}

/// RAII owner of a live Wayland `ScreenCast` portal session.
///
/// Keeps the underlying D-Bus `ashpd::desktop::Session` open on a dedicated background runtime
/// thread so Mutter continues delivering PipeWire frames (and keeps virtual monitors alive)
/// until [`LinuxScreenCastSession`] drops.
pub struct LinuxScreenCastSession {
    pipewire_fd: Option<OwnedFd>,
    node_id: u32,
    width: u32,
    height: u32,
    mode: ScreenCastMode,
    cursor_metadata: bool,
    stop_tx: Option<tokio::sync::oneshot::Sender<()>>,
    handle: Option<JoinHandle<()>>,
}

impl LinuxScreenCastSession {
    /// Start a Wayland `ScreenCast` portal session targeting the primary monitor.
    pub fn start(hide_cursor: bool) -> Result<Self, PlatformError> {
        Self::start_with_mode(ScreenCastMode::Monitor, hide_cursor)
    }

    /// Start a Wayland `ScreenCast` portal session in either [`ScreenCastMode::Monitor`] or
    /// [`ScreenCastMode::Virtual`] (headless extended virtual display).
    pub fn start_with_mode(mode: ScreenCastMode, hide_cursor: bool) -> Result<Self, PlatformError> {
        let (ready_tx, ready_rx) = mpsc::channel::<Result<PipeWireStreamInfo, PlatformError>>();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();

        let handle = thread::Builder::new()
            .name("plugged-in-linux-screencast".into())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("screencast current_thread rt");
                rt.block_on(run_screencast_session(mode, hide_cursor, ready_tx, stop_rx));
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
            mode: info.mode,
            cursor_metadata: info.cursor_metadata,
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

    pub fn mode(&self) -> ScreenCastMode {
        self.mode
    }

    pub fn has_cursor_metadata(&self) -> bool {
        self.cursor_metadata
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
    mode: ScreenCastMode,
    hide_cursor: bool,
    ready_tx: mpsc::Sender<Result<PipeWireStreamInfo, PlatformError>>,
    mut stop_rx: tokio::sync::oneshot::Receiver<()>,
) {
    let setup = async {
        let portal = Screencast::new().await.map_err(|e| {
            PlatformError::Unavailable(format!("xdg-desktop-portal Screencast: {e}"))
        })?;

        let avail_sources = portal.available_source_types().await.unwrap_or(SourceType::MONITOR);
        let requested_source = match mode {
            ScreenCastMode::Monitor => SourceType::MONITOR,
            ScreenCastMode::Virtual => {
                if !avail_sources.contains(SourceType::VIRTUAL) {
                    return Err(PlatformError::Unavailable(
                        "xdg-desktop-portal ScreenCast does not advertise SourceType::VIRTUAL"
                            .into(),
                    ));
                }
                SourceType::VIRTUAL
            }
        };

        let avail_cursors = portal
            .available_cursor_modes()
            .await
            .unwrap_or(CursorMode::HIDDEN | CursorMode::EMBEDDED);
        let (cursor_mode, cursor_metadata) = if hide_cursor {
            if avail_cursors.contains(CursorMode::METADATA) {
                (CursorMode::METADATA, true)
            } else {
                (CursorMode::HIDDEN, false)
            }
        } else {
            (CursorMode::EMBEDDED, false)
        };

        let session = portal
            .create_session(CreateSessionOptions::default())
            .await
            .map_err(|e| PlatformError::PermissionDenied(format!("Screencast create_session: {e}")))?;

        let token_file = screencast_token_path_for(mode);
        let existing_token = std::fs::read_to_string(&token_file)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let mut opts = SelectSourcesOptions::default()
            .set_sources(requested_source)
            .set_multiple(false)
            .set_cursor_mode(cursor_mode)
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
            use std::io::Write;
            use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

            if let Some(parent) = token_file.parent() {
                let _ = std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent);
            }
            let tmp = token_file.with_extension("tmp");
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(&tmp)
                && f.write_all(new_tok.as_bytes()).is_ok()
            {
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
                mode,
                cursor_metadata,
            },
        ))
    };

    let setup_res = tokio::select! {
        res = setup => Some(res),
        _ = &mut stop_rx => None,
    };

    match setup_res {
        Some(Ok((session, info))) => {
            let _ = ready_tx.send(Ok(info));
            // Keep D-Bus portal session open until `LinuxScreenCastSession::drop` fires `stop_rx`.
            let _ = stop_rx.await;
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), session.close()).await;
        }
        Some(Err(e)) => {
            let _ = ready_tx.send(Err(e));
        }
        None => {}
    }
}
