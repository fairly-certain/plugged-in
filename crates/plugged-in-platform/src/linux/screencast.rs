//! Native Linux Wayland `xdg-desktop-portal` `ScreenCast` (`ashpd 0.14.3`) session manager
//! exporting a PipeWire remote `OwnedFd` + stream `node_id` for zero-copy GPU capture
//! (`pipewiresrc -> vapostproc -> vah265enc`).
//!
//! Persists single-use `restore_token`s in `$XDG_STATE_HOME/plugged-in/screencast_token.txt`
//! (`PersistMode::ExplicitlyRevoked`) to request restoration on reconnect.

use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ashpd::desktop::screencast::{
    CursorMode, OpenPipeWireRemoteOptions, Screencast, SelectSourcesOptions, SourceType,
    StartCastOptions,
};
use ashpd::desktop::{CreateSessionOptions, PersistMode};
use plugged_in_protocol::CursorOwner;

static PORTAL_CAPS: OnceLock<(SourceType, CursorMode)> = OnceLock::new();

use super::cursor::Observer;
use crate::cursor::{LinuxPortalCursorChoice, select_linux_portal_cursor_mode};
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

fn screencast_token_filename_for(mode: ScreenCastMode) -> &'static str {
    match mode {
        ScreenCastMode::Monitor => "screencast_token.txt",
        ScreenCastMode::Virtual => "screencast_virtual_token.txt",
    }
}

/// Map an `ashpd` error to a [`crate::portal_token::PortalFailure`]: only explicit portal
/// `Response` codes (`1` cancelled / `2` other) count as denial; everything else is transient.
pub(crate) fn classify_portal_error(e: &ashpd::Error) -> crate::portal_token::PortalFailure {
    use crate::portal_token::PortalFailure;
    use ashpd::desktop::ResponseError;
    match e {
        ashpd::Error::Response(ResponseError::Cancelled) => PortalFailure::ResponseCode(1),
        ashpd::Error::Response(ResponseError::Other) => PortalFailure::ResponseCode(2),
        _ => PortalFailure::Transient,
    }
}

/// Returns `true` if a persisted `ScreenCast` portal restore token exists on disk for the
/// default `Monitor` mode.
pub fn has_persisted_screencast_token() -> bool {
    has_persisted_screencast_token_for(ScreenCastMode::Monitor)
}

/// Returns `true` if a persisted `ScreenCast` portal restore token exists on disk for `mode`.
pub fn has_persisted_screencast_token_for(mode: ScreenCastMode) -> bool {
    crate::portal_token::has_token(screencast_token_filename_for(mode))
}

/// Active PipeWire stream parameters returned by `xdg-desktop-portal` `ScreenCast`.
#[derive(Debug)]
pub struct PipeWireStreamInfo {
    pub pipewire_fd: OwnedFd,
    pub node_id: u32,
    pub width: u32,
    pub height: u32,
    /// Stream dimensions explicitly reported by the portal, or `None` when omitted.
    pub reported_size: Option<(u32, u32)>,
    pub mode: ScreenCastMode,
    /// `true` when the compositor accepted `CursorMode::METADATA` (separate cursor metadata).
    pub cursor_metadata: bool,
    /// Resolved single cursor owner for this stream (never `PicrOverlay` with `EMBEDDED`).
    pub cursor_owner: CursorOwner,
}

/// RAII owner of a live Wayland `ScreenCast` portal session.
///
/// Keeps the underlying D-Bus `ashpd::desktop::Session` open on a dedicated background runtime
/// thread so Mutter continues delivering PipeWire frames (and keeps virtual monitors alive)
/// until [`LinuxScreenCastSession`] drops.
pub struct LinuxScreenCastSession {
    pipewire_fd: Option<OwnedFd>,
    observer: Option<Observer>,
    node_id: u32,
    width: u32,
    height: u32,
    reported_size: Option<(u32, u32)>,
    mode: ScreenCastMode,
    cursor_metadata: bool,
    pub cursor_owner: CursorOwner,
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
    ///
    /// `hide_cursor == true` requests [`CursorOwner::PicrOverlay`] (portal `METADATA`, else
    /// `HIDDEN`); `hide_cursor == false` requests [`CursorOwner::EmbeddedInVideo`] (`EMBEDDED`).
    pub fn start_with_mode(mode: ScreenCastMode, hide_cursor: bool) -> Result<Self, PlatformError> {
        let requested = if hide_cursor {
            CursorOwner::PicrOverlay
        } else {
            CursorOwner::EmbeddedInVideo
        };
        Self::start_with_cursor_owner(mode, requested, true, true)
    }

    /// Start a Wayland `ScreenCast` portal session, choosing the portal `CursorMode` with
    /// [`select_linux_portal_cursor_mode`] so exactly one side renders the cursor.
    ///
    /// `has_metadata_consumer`: a PipeWire `SPA_META_Cursor` consumer will forward portal
    /// cursor metadata to `PICR`. `has_external_sampler`: another cursor source (e.g. EIS)
    /// can feed `PICR` while the portal hides the cursor.
    pub fn start_with_cursor_owner(
        mode: ScreenCastMode,
        requested: CursorOwner,
        has_metadata_consumer: bool,
        has_external_sampler: bool,
    ) -> Result<Self, PlatformError> {
        Self::start_with_cursor_owner_cancelable(
            mode,
            requested,
            has_metadata_consumer,
            has_external_sampler,
            None,
        )
    }

    /// Cancelable variant of [`Self::start_with_cursor_owner`] that polls `stop_flag` every 150 ms
    /// while waiting for `xdg-desktop-portal` `ScreenCast` setup (up to 30 s). If `stop_flag` is
    /// raised, closes the pending D-Bus portal session immediately so any GNOME `ScreenCastDialog`
    /// dismisses cleanly and the background thread joins in `< 200 ms`.
    pub fn start_with_cursor_owner_cancelable(
        mode: ScreenCastMode,
        requested: CursorOwner,
        has_metadata_consumer: bool,
        has_external_sampler: bool,
        stop_flag: Option<&AtomicBool>,
    ) -> Result<Self, PlatformError> {
        Self::start_inner(
            mode,
            CursorPolicy {
                requested,
                has_metadata_consumer,
                has_external_sampler,
                native: false,
                prestart_only: false,
            },
            stop_flag,
        )
    }

    /// Manage a native observer only for real streams without an external sampler.
    pub fn start_for_stream(
        mode: ScreenCastMode,
        requested: CursorOwner,
        external: bool,
        stop: Option<&AtomicBool>,
    ) -> Result<Self, PlatformError> {
        Self::start_inner(mode, CursorPolicy::stream(requested, external), stop)
    }

    fn start_inner(
        mode: ScreenCastMode,
        cursor_policy: CursorPolicy,
        stop_flag: Option<&AtomicBool>,
    ) -> Result<Self, PlatformError> {
        if stop_flag.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return Err(PlatformError::Unavailable(
                "ScreenCast portal setup cancelled before start".into(),
            ));
        }

        let (ready_tx, ready_rx) = mpsc::channel();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();

        let handle = thread::Builder::new()
            .name("plugged-in-linux-screencast".into())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(err) => {
                        let _ = ready_tx.send(Err(PlatformError::Io(err)));
                        return;
                    }
                };
                rt.block_on(run_screencast_session(
                    mode,
                    cursor_policy,
                    ready_tx,
                    stop_rx,
                ));
            })
            .map_err(PlatformError::Io)?;

        let deadline = Instant::now() + Duration::from_secs(30);
        let poll_slice = Duration::from_millis(150);
        let info = loop {
            if stop_flag.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
                let _ = stop_tx.send(());
                let _ = handle.join();
                return Err(PlatformError::Unavailable(format!(
                    "ScreenCast portal setup cancelled before the {mode:?} stream was ready"
                )));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                eprintln!(
                    "[plugged-in-platform] ScreenCast portal setup timed out after 30s (mode={mode:?}); check the desktop portal and approve sharing if prompted."
                );
                let _ = stop_tx.send(());
                let _ = handle.join();
                return Err(PlatformError::Unavailable(format!(
                    "ScreenCast portal setup timed out (30s) before the {mode:?} stream was ready"
                )));
            }
            match ready_rx.recv_timeout(remaining.min(poll_slice)) {
                Ok(Ok(info)) => break info,
                Ok(Err(err)) => {
                    let _ = stop_tx.send(());
                    let _ = handle.join();
                    return Err(err);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    eprintln!(
                        "[plugged-in-platform] ScreenCast portal thread exited before {mode:?} stream setup completed"
                    );
                    let _ = stop_tx.send(());
                    let _ = handle.join();
                    return Err(PlatformError::Unavailable(
                        "ScreenCast portal thread exited early before stream setup completed"
                            .into(),
                    ));
                }
            }
        };

        let (info, cursor_fd) = info;
        let mut capture = Self {
            observer: None,
            pipewire_fd: Some(info.pipewire_fd),
            node_id: info.node_id,
            width: info.width,
            height: info.height,
            reported_size: info.reported_size,
            mode: info.mode,
            cursor_metadata: info.cursor_metadata,
            cursor_owner: info.cursor_owner,
            stop_tx: Some(stop_tx),
            handle: Some(handle),
        };
        if cursor_policy.native && info.cursor_metadata {
            capture.observer =
                cursor_fd.and_then(|fd| Observer::start(fd, info.node_id, stop_flag));
            if capture.observer.is_none() {
                // A failed consumer must never leave the viewer with cursorless video.
                // Release the previous session before using its rotated restore token.
                drop(capture);
                if !has_persisted_screencast_token_for(mode) {
                    return Err(PlatformError::Unavailable(
                        "PipeWire cursor unavailable without a restore token".into(),
                    ));
                }
                return Self::start_for_stream(
                    mode,
                    CursorOwner::EmbeddedInVideo,
                    false,
                    stop_flag,
                );
            }
        }
        Ok(capture)
    }

    /// The sampler never owns the portal or its worker.
    pub fn cursor_sampler(&self) -> Option<Arc<dyn crate::HostCursorSampler>> {
        self.observer.as_ref().map(|o| o.sampler.clone())
    }

    pub fn cursor_failed(&self) -> bool {
        self.observer.as_ref().is_some_and(Observer::failed)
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

    /// Stream dimensions explicitly reported by the portal, or `None` when omitted.
    pub fn reported_size(&self) -> Option<(u32, u32)> {
        self.reported_size
    }

    pub fn mode(&self) -> ScreenCastMode {
        self.mode
    }

    pub fn has_cursor_metadata(&self) -> bool {
        self.cursor_metadata
    }

    /// Resolved single cursor owner for this session.
    pub fn cursor_owner(&self) -> CursorOwner {
        self.cursor_owner
    }
}

/// Non-blocking RAII handle for a persisted `Monitor` `ScreenCast` portal setup overlapped with
/// QUIC handshake / `CLKP`. Dropping before completion cancels the pending portal call cleanly.
pub struct PendingLinuxScreenCast {
    stop_flag: Arc<AtomicBool>,
    handle: Option<JoinHandle<Result<LinuxScreenCastSession, PlatformError>>>,
}

impl PendingLinuxScreenCast {
    /// Spawn background `ScreenCastMode::Monitor` portal setup ONLY when a persisted restore token
    /// already exists on disk (never prompts on tokenless hosts).
    #[must_use]
    pub fn start_monitor_if_persisted(
        requested: CursorOwner,
        has_metadata_consumer: bool,
        has_external_sampler: bool,
    ) -> Option<Self> {
        Self::prestart_for_mode(
            ScreenCastMode::Monitor,
            CursorPolicy {
                requested,
                has_metadata_consumer,
                has_external_sampler,
                native: false,
                prestart_only: false,
            },
        )
    }

    pub fn prestart_stream(requested: CursorOwner, external: bool) -> Option<Self> {
        Self::prestart_for_mode(
            ScreenCastMode::Monitor,
            CursorPolicy::stream(requested, external),
        )
    }

    /// Spawn background `ScreenCastMode::Virtual` portal setup ONLY when a persisted virtual
    /// restore token (`screencast_virtual_token.txt`) already exists on disk, avoiding portal
    /// setup latency on high-refresh virtual monitor sessions.
    #[must_use]
    pub fn prestart_virtual_stream(requested: CursorOwner, external: bool) -> Option<Self> {
        Self::prestart_for_mode(
            ScreenCastMode::Virtual,
            CursorPolicy::stream(requested, external),
        )
    }

    fn prestart_for_mode(mode: ScreenCastMode, policy: CursorPolicy) -> Option<Self> {
        prestart_for_mode_with_check(
            mode,
            policy,
            move || has_persisted_screencast_token_for(mode),
            |m, p, stop| LinuxScreenCastSession::start_inner(m, p, Some(stop.as_ref())),
        )
    }

    /// Signal cancellation of any still-in-flight portal setup.
    pub fn cancel(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
    }

    /// Consume this handle and wait for the pre-started [`LinuxScreenCastSession`], propagating
    /// `external_stop` cancellation if provided.
    pub fn finish(
        mut self,
        external_stop: Option<&AtomicBool>,
    ) -> Result<LinuxScreenCastSession, PlatformError> {
        if external_stop.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            self.stop_flag.store(true, Ordering::SeqCst);
        }
        let Some(handle) = self.handle.take() else {
            return Err(PlatformError::Unavailable(
                "pre-started ScreenCast handle already consumed".into(),
            ));
        };
        if let Some(ext) = external_stop {
            let stop_flag = Arc::clone(&self.stop_flag);
            // Poll `external_stop` briefly if the prestart thread hasn't already completed so
            // cancellation while `finish()` waits wakes `stop_flag` promptly.
            while !handle.is_finished() {
                if ext.load(Ordering::Relaxed) {
                    stop_flag.store(true, Ordering::SeqCst);
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
        }
        handle.join().map_err(|_| {
            PlatformError::Unavailable("pre-started ScreenCast thread panicked".into())
        })?
    }
}

impl Drop for PendingLinuxScreenCast {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            self.stop_flag.store(true, Ordering::SeqCst);
            let _ = handle.join();
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct CursorPolicy {
    requested: CursorOwner,
    has_metadata_consumer: bool,
    has_external_sampler: bool,
    native: bool,
    prestart_only: bool,
}

impl CursorPolicy {
    fn stream(requested: CursorOwner, external: bool) -> Self {
        let native = cfg!(pipewire_cursor) && !external && requested.picr_renders_overlay();
        Self {
            requested,
            has_metadata_consumer: native,
            has_external_sampler: external,
            native,
            prestart_only: false,
        }
    }
}

impl Drop for LinuxScreenCastSession {
    fn drop(&mut self) {
        drop(self.observer.take());
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

async fn screencast_portal() -> Result<Screencast, ashpd::Error> {
    Screencast::with_connection(super::portal_connection().await?).await
}

/// Fail closed under the token rotation lock when a prestart raced a concurrent revocation.
fn check_prestart_token_gate(
    mode: ScreenCastMode,
    prestart_only: bool,
    has_token: bool,
) -> Result<(), PlatformError> {
    if prestart_only && !has_token {
        return Err(PlatformError::PermissionDenied(format!(
            "ScreenCast restore token revoked before prestart for {mode:?}"
        )));
    }
    Ok(())
}

fn prestart_for_mode_with_check(
    mode: ScreenCastMode,
    mut policy: CursorPolicy,
    token_check: impl Fn() -> bool + Send + 'static,
    launcher: impl FnOnce(
        ScreenCastMode,
        CursorPolicy,
        Arc<AtomicBool>,
    ) -> Result<LinuxScreenCastSession, PlatformError>
    + Send
    + 'static,
) -> Option<PendingLinuxScreenCast> {
    if !token_check() {
        return None;
    }
    policy.prestart_only = true;
    let stop_flag = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop_flag);
    let handle = thread::Builder::new()
        .name("plugged-in-screencast-prestart".into())
        .spawn(move || {
            let token_ok = {
                let _guard = rotation(mode).blocking_lock();
                token_check()
            };
            if !token_ok {
                return Err(PlatformError::PermissionDenied(format!(
                    "ScreenCast restore token revoked before prestart for {mode:?}"
                )));
            }
            launcher(mode, policy, thread_stop)
        })
        .ok()?;
    Some(PendingLinuxScreenCast {
        stop_flag,
        handle: Some(handle),
    })
}

// Separate portal threads run on separate runtimes. Only one start may read,
// spend and replace a given single-use token at a time. Never lock playback.
fn rotation(mode: ScreenCastMode) -> &'static tokio::sync::Mutex<()> {
    static DISPLAY: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    static VIRTUAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    match mode {
        ScreenCastMode::Monitor => &DISPLAY,
        ScreenCastMode::Virtual => &VIRTUAL,
    }
}

async fn finish_rotation<T>(
    start: impl std::future::Future<Output = T>,
    stop: &mut tokio::sync::oneshot::Receiver<()>,
    restoring: bool,
) -> Option<T> {
    // Never initiate a new Start after cancellation. Only an in-flight call
    // needs a bounded opportunity to return the replacement token.
    if !matches!(
        stop.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ) {
        return None;
    }
    tokio::pin!(start);
    tokio::select! {
        biased;
        _ = stop => {
            // A saved Start may have consumed the old token already. Drain
            // just its reply, never open PipeWire or publish a cancelled grant.
            if restoring {
                let _ = tokio::time::timeout(Duration::from_millis(350), start).await;
            }
            None
        }
        result = &mut start => Some(result),
    }
}

async fn run_screencast_session(
    mode: ScreenCastMode,
    cursor_policy: CursorPolicy,
    ready_tx: mpsc::Sender<Result<(PipeWireStreamInfo, Option<OwnedFd>), PlatformError>>,
    mut stop_rx: tokio::sync::oneshot::Receiver<()>,
) {
    let init_session = async {
        let portal = screencast_portal().await.map_err(|e| {
            PlatformError::Unavailable(format!("xdg-desktop-portal Screencast: {e}"))
        })?;

        let (avail_sources, avail_cursors, session) = if let Some(&(sources, cursors)) =
            PORTAL_CAPS.get()
        {
            if mode == ScreenCastMode::Virtual && !sources.contains(SourceType::VIRTUAL) {
                return Err(PlatformError::Unavailable(
                    "xdg-desktop-portal ScreenCast does not advertise SourceType::VIRTUAL".into(),
                ));
            }
            let session = portal
                .create_session(CreateSessionOptions::default())
                .await
                .map_err(|e| {
                    PlatformError::PermissionDenied(format!("Screencast create_session: {e}"))
                })?;
            (sources, cursors, session)
        } else if mode == ScreenCastMode::Monitor {
            // Cold Monitor path: overlap capability queries and `create_session` in 1 D-Bus RTT.
            let (src_res, cur_res, sess_res) = tokio::join!(
                portal.available_source_types(),
                portal.available_cursor_modes(),
                portal.create_session(CreateSessionOptions::default()),
            );
            let sources = src_res.unwrap_or(SourceType::MONITOR);
            let cursors = cur_res.unwrap_or(CursorMode::HIDDEN | CursorMode::EMBEDDED);
            let _ = PORTAL_CAPS.set((sources, cursors));
            let session = sess_res.map_err(|e| {
                PlatformError::PermissionDenied(format!("Screencast create_session: {e}"))
            })?;
            (sources, cursors, session)
        } else {
            // Cold Virtual path: validate `SourceType::VIRTUAL` before opening a portal session.
            let (src_res, cur_res) = tokio::join!(
                portal.available_source_types(),
                portal.available_cursor_modes()
            );
            let sources = src_res.unwrap_or(SourceType::MONITOR);
            let cursors = cur_res.unwrap_or(CursorMode::HIDDEN | CursorMode::EMBEDDED);
            let _ = PORTAL_CAPS.set((sources, cursors));
            if !sources.contains(SourceType::VIRTUAL) {
                return Err(PlatformError::Unavailable(
                    "xdg-desktop-portal ScreenCast does not advertise SourceType::VIRTUAL".into(),
                ));
            }
            let session = portal
                .create_session(CreateSessionOptions::default())
                .await
                .map_err(|e| {
                    PlatformError::PermissionDenied(format!("Screencast create_session: {e}"))
                })?;
            (sources, cursors, session)
        };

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

        let (choice, cursor_owner, cursor_metadata) = select_linux_portal_cursor_mode(
            avail_cursors.contains(CursorMode::METADATA),
            avail_cursors.contains(CursorMode::HIDDEN),
            avail_cursors.contains(CursorMode::EMBEDDED),
            cursor_policy.requested,
            cursor_policy.has_metadata_consumer,
            cursor_policy.has_external_sampler,
        );
        if choice == LinuxPortalCursorChoice::Hidden && !cursor_policy.has_external_sampler {
            return Err(PlatformError::Unavailable(
                "ScreenCast cannot provide an embedded or separate cursor".into(),
            ));
        }
        let cursor_mode = match choice {
            LinuxPortalCursorChoice::Metadata => CursorMode::METADATA,
            LinuxPortalCursorChoice::Hidden => CursorMode::HIDDEN,
            LinuxPortalCursorChoice::Embedded => CursorMode::EMBEDDED,
        };

        Ok((
            portal,
            session,
            requested_source,
            cursor_mode,
            cursor_owner,
            cursor_metadata,
        ))
    };

    let init_res = tokio::select! {
        res = init_session => Some(res),
        _ = &mut stop_rx => None,
    };

    let (portal, session, requested_source, cursor_mode, cursor_owner, cursor_metadata) =
        match init_res {
            Some(Ok(parts)) => parts,
            Some(Err(e)) => {
                eprintln!("[plugged-in-platform] ScreenCast portal init failed ({mode:?}): {e}");
                let _ = ready_tx.send(Err(e));
                return;
            }
            None => return,
        };

    let guard = tokio::select! {
        biased;
        _ = &mut stop_rx => None,
        guard = rotation(mode).lock() => Some(guard),
    };
    let Some(guard) = guard else {
        let _ = tokio::time::timeout(Duration::from_millis(150), session.close()).await;
        return;
    };
    let token_filename = screencast_token_filename_for(mode);
    let existing_token = crate::portal_token::read_token(token_filename);
    let select = async {
        check_prestart_token_gate(mode, cursor_policy.prestart_only, existing_token.is_some())?;
        if existing_token.is_none() && crate::portal_token::unattended_requires_token() {
            return Err(PlatformError::PermissionDenied(format!(
                "needs_consent: no persisted ScreenCast restore token for {mode:?}; run `plugged-in-agent --arm-unattended` while seated"
            )));
        }
        if existing_token.is_none() {
            eprintln!(
                "[plugged-in-platform] No persisted ScreenCast restore token for {mode:?} ({token_filename}); awaiting GNOME ScreenCast portal approval..."
            );
        }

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

        Ok::<_, PlatformError>(())
    };
    let selection = tokio::select! {
        biased;
        _ = &mut stop_rx => None,
        result = select => Some(result),
    };
    let start = async {
        let started = match portal
            .start(&session, None, StartCastOptions::default())
            .await
        {
            Ok(req) => match req.response() {
                Ok(resp) => resp,
                Err(e) => {
                    let failure = classify_portal_error(&e);
                    if existing_token.is_some()
                        && crate::portal_token::portal_failure_forgets_token(failure)
                    {
                        crate::portal_token::remove_token(token_filename);
                    }
                    eprintln!(
                        "[plugged-in-platform] ScreenCast portal start response failed ({mode:?}, {failure:?}): {e}"
                    );
                    return Err(PlatformError::PermissionDenied(format!(
                        "Screencast start response: {e}"
                    )));
                }
            },
            Err(e) => {
                let failure = classify_portal_error(&e);
                if existing_token.is_some()
                    && crate::portal_token::portal_failure_forgets_token(failure)
                {
                    crate::portal_token::remove_token(token_filename);
                }
                eprintln!(
                    "[plugged-in-platform] ScreenCast portal start failed ({mode:?}, {failure:?}): {e}"
                );
                return Err(PlatformError::PermissionDenied(format!(
                    "Screencast start: {e}"
                )));
            }
        };

        if let Some(new_tok) = started.restore_token() {
            crate::portal_token::write_token(token_filename, new_tok);
        }

        Ok(started)
    };
    let result = match selection {
        Some(Ok(())) => finish_rotation(start, &mut stop_rx, existing_token.is_some()).await,
        Some(Err(e)) => Some(Err(e)),
        None => None,
    };
    drop(guard);
    let Some(result) = result else {
        let _ = tokio::time::timeout(Duration::from_millis(150), session.close()).await;
        return;
    };
    let start_stream = async {
        let started = result?;
        let stream = started.streams().first().ok_or_else(|| {
            PlatformError::Unavailable("Screencast portal returned 0 PipeWire streams".into())
        })?;
        let node_id = stream.pipe_wire_node_id();
        let reported_size = normalize_reported_stream_size(stream.size());
        let (width, height) = reported_size.unwrap_or((1920, 1080));

        let pipewire_fd = portal
            .open_pipe_wire_remote(&session, OpenPipeWireRemoteOptions::default())
            .await
            .map_err(|e| {
                PlatformError::Unavailable(format!("Screencast open_pipe_wire_remote: {e}"))
            })?;

        // Open a second *connection* through the same authorised session. A dup
        // of pipewire_fd would let two protocol readers race on one socket.
        let cursor_fd = if cursor_metadata && cursor_policy.native {
            tokio::time::timeout(
                Duration::from_secs(1),
                portal.open_pipe_wire_remote(&session, OpenPipeWireRemoteOptions::default()),
            )
            .await
            .ok()
            .and_then(Result::ok)
        } else {
            None
        };
        Ok((
            PipeWireStreamInfo {
                pipewire_fd,
                node_id,
                width,
                height,
                reported_size,
                mode,
                cursor_metadata,
                cursor_owner,
            },
            cursor_fd,
        ))
    };

    let setup_res = tokio::select! {
        biased;
        _ = &mut stop_rx => None,
        res = start_stream => Some(res),
    };

    match setup_res {
        Some(Ok(info)) => {
            let _ = ready_tx.send(Ok(info));
            // Keep D-Bus portal session open until `LinuxScreenCastSession::drop` fires `stop_rx`.
            let _ = stop_rx.await;
            let _ = tokio::time::timeout(Duration::from_secs(2), session.close()).await;
        }
        Some(Err(e)) => {
            let _ = tokio::time::timeout(Duration::from_millis(150), session.close()).await;
            let _ = ready_tx.send(Err(e));
        }
        None => {
            // Cancelled while portal dialog / start was pending: close the D-Bus portal session
            // promptly so GNOME dismisses any open ScreenCastDialog.
            let _ = tokio::time::timeout(Duration::from_millis(150), session.close()).await;
        }
    }
}

/// Normalize an optional `(width, height)` reported by the xdg-desktop-portal PipeWire stream.
/// Treats non-positive dimensions such as `Some((0, 0))` as absent (`None`) so virtual streams can
/// honour requested virtual display dimensions instead of clamping `(0, 0)` to `(2, 2)` (R48 M11).
pub(crate) fn normalize_reported_stream_size(size: Option<(i32, i32)>) -> Option<(u32, u32)> {
    let (w, h) = size?;
    if w <= 0 || h <= 0 {
        return None;
    }
    Some((
        ((w as u32).max(2) & !1).max(2),
        ((h as u32).max(2) & !1).max(2),
    ))
}

#[cfg(test)]
mod portal_tests {
    use super::*;

    #[tokio::test]
    async fn cancellation_preserves_rotation_but_never_publishes_stream() {
        let guard = rotation(ScreenCastMode::Monitor).lock().await;
        assert!(rotation(ScreenCastMode::Virtual).try_lock().is_ok());
        let (cancel, mut stop) = tokio::sync::oneshot::channel();
        let mut saved = false;
        let reply = async {
            cancel.send(()).unwrap();
            tokio::task::yield_now().await;
            assert!(rotation(ScreenCastMode::Monitor).try_lock().is_err());
            saved = true;
        };
        assert_eq!(finish_rotation(reply, &mut stop, true).await, None);
        drop(guard);
        assert!(saved);
        assert!(rotation(ScreenCastMode::Monitor).try_lock().is_ok());
    }

    #[tokio::test]
    async fn cancelled_interactive_prompt_is_not_drained() {
        let (cancel, mut stop) = tokio::sync::oneshot::channel();
        cancel.send(()).unwrap();
        assert_eq!(
            finish_rotation(async { panic!("opened prompt") }, &mut stop, false).await,
            None::<()>
        );
    }

    #[test]
    fn managed_cursor_needs_a_consumer_and_stops_before_portal_access() {
        let native = CursorPolicy::stream(CursorOwner::PicrOverlay, false);
        assert_eq!(native.has_metadata_consumer, cfg!(pipewire_cursor));
        assert_eq!(native.native, native.has_metadata_consumer);
        let external = CursorPolicy::stream(CursorOwner::PicrOverlay, true);
        assert!(external.has_external_sampler && !external.native);
        let embedded = CursorPolicy::stream(CursorOwner::EmbeddedInVideo, false);
        assert!(!embedded.has_metadata_consumer && !embedded.has_external_sampler);
        for mode in [ScreenCastMode::Monitor, ScreenCastMode::Virtual] {
            let stop = AtomicBool::new(true);
            let result = LinuxScreenCastSession::start_for_stream(
                mode,
                CursorOwner::PicrOverlay,
                false,
                Some(&stop),
            );
            assert!(
                matches!(result, Err(PlatformError::Unavailable(msg)) if msg.contains("cancelled"))
            );
        }
    }

    #[test]
    fn prestart_virtual_stream_returns_none_without_persisted_virtual_token() {
        assert_eq!(
            screencast_token_filename_for(ScreenCastMode::Virtual),
            "screencast_virtual_token.txt"
        );
        assert_ne!(
            screencast_token_filename_for(ScreenCastMode::Monitor),
            screencast_token_filename_for(ScreenCastMode::Virtual)
        );
        // Without a token, `prestart_for_mode_with_check` must return `None` without spawning.
        let launched = Arc::new(AtomicBool::new(false));
        let launched_cb = Arc::clone(&launched);
        let none = prestart_for_mode_with_check(
            ScreenCastMode::Virtual,
            CursorPolicy::stream(CursorOwner::PicrOverlay, false),
            || false,
            move |_, _, _| {
                launched_cb.store(true, Ordering::SeqCst);
                Err(PlatformError::Unavailable("must not run".into()))
            },
        );
        assert!(none.is_none());
        assert!(!launched.load(Ordering::SeqCst));

        // Token revoked concurrently between initial check and rotation-lock recheck must fail
        // closed with PermissionDenied without invoking the portal launcher.
        let checks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let checks_cb = Arc::clone(&checks);
        let launched_cb2 = Arc::clone(&launched);
        let pending = prestart_for_mode_with_check(
            ScreenCastMode::Virtual,
            CursorPolicy::stream(CursorOwner::PicrOverlay, false),
            move || checks_cb.fetch_add(1, Ordering::SeqCst) == 0,
            move |mode, policy, _| {
                launched_cb2.store(true, Ordering::SeqCst);
                assert_eq!(mode, ScreenCastMode::Virtual);
                assert!(policy.prestart_only);
                Err(PlatformError::Unavailable("must not launch".into()))
            },
        )
        .expect("initial token check passed");
        let err = pending
            .finish(None)
            .err()
            .expect("revoked token must fail closed under rotation lock");
        assert!(
            matches!(err, PlatformError::PermissionDenied(msg) if msg.contains("revoked before prestart"))
        );
        assert!(!launched.load(Ordering::SeqCst));
        assert!(checks.load(Ordering::SeqCst) >= 2);

        // `check_prestart_token_gate` enforces the same invariant inside `run_screencast_session`.
        assert!(check_prestart_token_gate(ScreenCastMode::Virtual, true, false).is_err());
        assert!(check_prestart_token_gate(ScreenCastMode::Virtual, true, true).is_ok());
        assert!(check_prestart_token_gate(ScreenCastMode::Virtual, false, false).is_ok());

        // When no persisted virtual token exists in the real state dir, public API returns None.
        if !has_persisted_screencast_token_for(ScreenCastMode::Virtual) {
            assert!(
                PendingLinuxScreenCast::prestart_virtual_stream(CursorOwner::PicrOverlay, false)
                    .is_none()
            );
        }
    }

    #[cfg(pipewire_cursor)]
    #[test]
    #[ignore = "requires approved monitor and PIPEWIRE_MODULE_DIR=/nonexistent"]
    fn unavailable_observer_restores_embedded_monitor() {
        assert_eq!(
            std::env::var("PIPEWIRE_MODULE_DIR").as_deref(),
            Ok("/nonexistent")
        );
        assert!(has_persisted_screencast_token());
        for warm in [false, true] {
            let owner = CursorOwner::PicrOverlay;
            let session = if warm {
                PendingLinuxScreenCast::prestart_stream(owner, false)
                    .unwrap()
                    .finish(None)
            } else {
                LinuxScreenCastSession::start_for_stream(
                    ScreenCastMode::Monitor,
                    owner,
                    false,
                    None,
                )
            }
            .unwrap();
            assert_eq!(session.cursor_owner(), CursorOwner::EmbeddedInVideo);
            assert!(!session.has_cursor_metadata());
            assert!(session.cursor_sampler().is_none());
        }
    }

    /// Exercise the real session bus without requesting capture or reading any pixels.
    #[test]
    #[ignore = "requires a desktop session with the ScreenCast portal"]
    fn screencast_portal_survives_runtime_recreation() {
        for attempt in 1..=3 {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("portal runtime");
            runtime.block_on(async {
                let sources = tokio::time::timeout(Duration::from_secs(3), async {
                    let portal = screencast_portal().await.expect("ScreenCast proxy");
                    portal.available_source_types().await.expect("source types")
                })
                .await
                .unwrap_or_else(|_| panic!("portal stalled on attempt {attempt}"));
                assert!(sources.contains(SourceType::MONITOR));
            });
        }
    }

    #[test]
    fn r48_m11_normalize_reported_stream_size_treats_zero_as_absent() {
        assert_eq!(normalize_reported_stream_size(None), None);
        assert_eq!(normalize_reported_stream_size(Some((0, 0))), None);
        assert_eq!(normalize_reported_stream_size(Some((0, 1080))), None);
        assert_eq!(normalize_reported_stream_size(Some((-16, 1080))), None);
        assert_eq!(
            normalize_reported_stream_size(Some((2160, 1620))),
            Some((2160, 1620))
        );
        assert_eq!(
            normalize_reported_stream_size(Some((2161, 1621))),
            Some((2160, 1620))
        );
    }
}
