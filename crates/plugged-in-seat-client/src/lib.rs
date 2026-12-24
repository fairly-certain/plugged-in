//! Runtime-free (`#![forbid(unsafe_code)]`, zero async runtime) Unix domain socket client
//! and [`FakeSeatClient`] test double for `plugged-in-agent`.
//!
//! Designed for embedding in `swd`, desktop shells (`Somewhere.app`, `Plugged-In.app`),
//! and CLI tools without pulling in `plugged-in-core`, `quinn`, or `tokio`.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use plugged_in_protocol::seat::ScreenReplaceAnswer;
use plugged_in_protocol::{
    CandidateAddr, CandidateKind, Edge, IrohSessionEndpoints, PermissionKind, PinScheme,
    RelayDescriptor, SEAT_PROTOCOL_VERSION, ScreenDialDirection, ScreenPermission,
    ScreenShareAnswer, ScreenShareOffer, SeatAnswer, SeatDescriptor, SeatOffer, SeatRequest,
    SeatResponse, ViewerSessionGrant, is_valid_session_binding_token,
};
use thiserror::Error;

/// Maximum single JSON-line response size accepted from `seat.sock` (1 MiB).
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Error)]
pub enum SeatClientError {
    #[error("seat agent socket unavailable at {path}: {source}")]
    Unavailable {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("seat I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("seat wire JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("seat agent error ({code}): {message}")]
    Remote { code: String, message: String },
    #[error("unexpected seat response: {0}")]
    UnexpectedResponse(String),
}

/// Replacement keeps the active host grant and changes only the two transport legs.
pub struct ReplaceScreenSessionParams {
    pub session_id: String,
    pub pair_generation: u64,
    pub peer_daemon_id: Option<String>,
    pub viewer_node_id: String,
    pub viewer_media_node_id: String,
    pub session_binding_token: String,
    pub pin_scheme: PinScheme,
    pub direction: ScreenDialDirection,
    pub control_candidates: Vec<CandidateAddr>,
    pub media_candidates: Vec<CandidateAddr>,
}

/// Seat Wire Protocol v2 (`ADR-004`) request parameters for
/// [`SeatClient::prepare_screen_viewer_v2`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrepareScreenViewerParams {
    pub session_id: String,
    pub peer_daemon_id: Option<String>,
    pub peer_label: String,
    /// `"display"`, `"virtual"`, or `"synthetic"`.
    pub source_mode: String,
    pub allow_input: bool,
    /// Explicit interaction scope; `None` lets the agent derive it from `allow_input`.
    pub permissions: Option<ScreenPermission>,
    pub pin_scheme: PinScheme,
    /// Client-owned `VO` control identity (64-hex `NodeId`) the agent must echo.
    pub viewer_node_id: Option<String>,
    /// Client-owned `VI` media identity (64-hex `NodeId`) the agent must echo.
    pub viewer_media_node_id: Option<String>,
    pub direction: ScreenDialDirection,
    /// Viewer `VO` listener candidates (only meaningful on `HostDialsViewer`).
    pub control_candidates: Vec<CandidateAddr>,
    /// Viewer `VI` listener candidates (only meaningful on `HostDialsViewer`).
    pub media_candidates: Vec<CandidateAddr>,
    /// Optional receiver display/decoder frame-rate ceiling (e.g. `Some(120)` on ProMotion/desktop).
    pub max_fps: Option<u32>,
    /// Optional explicit virtual display width requested by the viewer.
    pub requested_width: Option<u32>,
    /// Optional explicit virtual display height requested by the viewer.
    pub requested_height: Option<u32>,
    /// Optional delegated viewer HEVC chroma/bit-depth capabilities.
    pub video_chroma: Option<plugged_in_protocol::VideoChromaCapabilities>,
}

fn version_skew(message: String) -> SeatClientError {
    SeatClientError::Remote {
        code: "agent_version_skew".into(),
        message,
    }
}

/// Fail-closed sovereignty check for Seat v2 `relay` / `iroh` grant blocks: any public
/// `*.iroh.network` / `*.n0.computer` relay URL or merged `VO`/`VI` id is rejected.
pub fn validate_wan_blocks(
    relay: Option<&RelayDescriptor>,
    iroh: Option<&IrohSessionEndpoints>,
) -> Result<(), SeatClientError> {
    if let Some(relay) = relay {
        relay.validate().map_err(|e| SeatClientError::Remote {
            code: "forbidden_relay".into(),
            message: e.to_string(),
        })?;
    }
    if let Some(iroh) = iroh {
        iroh.validate().map_err(|e| SeatClientError::Remote {
            code: "invalid_iroh_endpoints".into(),
            message: e.to_string(),
        })?;
    }
    Ok(())
}

fn node_id_matches(got: &str, expected: &str) -> bool {
    got.eq_ignore_ascii_case(expected.trim())
}

/// Resolve the default user-private `seat.sock` path (matching `plugged-in-platform::seat_socket_path`).
#[must_use]
pub fn default_seat_socket_path() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("PLUGGED_IN_SEAT_DIR") {
        let p = PathBuf::from(explicit.trim());
        if p.is_absolute() {
            return Some(p.join("seat.sock"));
        }
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var("HOME").ok()?;
        let h = PathBuf::from(home);
        if h.is_absolute() {
            return Some(h.join("Library/Application Support/plugged-in/run/seat.sock"));
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
            let p = PathBuf::from(xdg);
            if p.is_absolute() && p != Path::new("/tmp") {
                return Some(p.join("plugged-in/seat.sock"));
            }
        }
        let home = std::env::var("HOME").ok()?;
        let h = PathBuf::from(home);
        if h.is_absolute() {
            return Some(h.join(".local/state/plugged-in/run/seat.sock"));
        }
    }
    None
}

/// Abstract client interface implemented by [`UnixSeatClient`] and [`FakeSeatClient`].
pub trait SeatClient: Send + Sync + std::fmt::Debug {
    fn request(&self, req: &SeatRequest) -> Result<SeatResponse, SeatClientError>;

    fn status(&self) -> Result<SeatDescriptor, SeatClientError> {
        match self.request(&SeatRequest::Status)? {
            SeatResponse::Status { descriptor } => Ok(descriptor),
            SeatResponse::Error { code, message } => Err(SeatClientError::Remote { code, message }),
            other => Err(SeatClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    fn prepare_sender(
        &self,
        session_id: impl Into<String>,
        peer_label: impl Into<String>,
        trigger_edge: Edge,
        enable_clipboard: bool,
    ) -> Result<SeatOffer, SeatClientError> {
        let req = SeatRequest::PrepareSender {
            session_id: session_id.into(),
            peer_daemon_id: None,
            peer_label: peer_label.into(),
            trigger_edge,
            enable_clipboard,
        };
        match self.request(&req)? {
            SeatResponse::Offer { offer } => Ok(offer),
            SeatResponse::Error { code, message } => Err(SeatClientError::Remote { code, message }),
            other => Err(SeatClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    fn accept_offer(
        &self,
        offer: SeatOffer,
        modifier_policy: impl Into<String>,
    ) -> Result<SeatAnswer, SeatClientError> {
        let req = SeatRequest::AcceptOffer {
            offer,
            peer_daemon_id: None,
            modifier_policy: modifier_policy.into(),
        };
        match self.request(&req)? {
            SeatResponse::Answer { answer } => Ok(answer),
            SeatResponse::Error { code, message } => Err(SeatClientError::Remote { code, message }),
            other => Err(SeatClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    fn commit_sender(
        &self,
        session_id: impl Into<String>,
        answer: SeatAnswer,
    ) -> Result<String, SeatClientError> {
        let req = SeatRequest::CommitSender {
            session_id: session_id.into(),
            answer,
        };
        match self.request(&req)? {
            SeatResponse::Committed { message, .. } | SeatResponse::Ok { message } => Ok(message),
            SeatResponse::Error { code, message } => Err(SeatClientError::Remote { code, message }),
            other => Err(SeatClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    fn request_focus(&self, remote: bool) -> Result<String, SeatClientError> {
        match self.request(&SeatRequest::RequestFocus { remote })? {
            SeatResponse::Ok { message } => Ok(message),
            SeatResponse::Error { code, message } => Err(SeatClientError::Remote { code, message }),
            other => Err(SeatClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    fn stop_session(&self, session_id: Option<String>) -> Result<String, SeatClientError> {
        match self.request(&SeatRequest::StopSession { session_id })? {
            SeatResponse::Ok { message } => Ok(message),
            SeatResponse::Error { code, message } => Err(SeatClientError::Remote { code, message }),
            other => Err(SeatClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    fn prepare_screen_viewer(
        &self,
        session_id: impl Into<String>,
        peer_label: impl Into<String>,
        source_mode: impl Into<String>,
        allow_input: bool,
    ) -> Result<ScreenShareOffer, SeatClientError> {
        self.prepare_screen_viewer_with_node_id(
            session_id,
            peer_label,
            source_mode,
            allow_input,
            None,
        )
    }

    fn prepare_screen_viewer_with_node_id(
        &self,
        session_id: impl Into<String>,
        peer_label: impl Into<String>,
        source_mode: impl Into<String>,
        allow_input: bool,
        viewer_node_id: Option<String>,
    ) -> Result<ScreenShareOffer, SeatClientError> {
        self.prepare_screen_viewer_v2(PrepareScreenViewerParams {
            session_id: session_id.into(),
            peer_daemon_id: None,
            peer_label: peer_label.into(),
            source_mode: source_mode.into(),
            allow_input,
            permissions: Some(if allow_input {
                ScreenPermission::Interactive
            } else {
                ScreenPermission::ViewOnly
            }),
            pin_scheme: PinScheme::SpkiDerSha256V2,
            viewer_node_id,
            viewer_media_node_id: None,
            direction: ScreenDialDirection::ViewerDialsHost,
            control_candidates: Vec::new(),
            media_candidates: Vec::new(),
            max_fps: None,
            requested_width: None,
            requested_height: None,
            video_chroma: None,
        })
    }

    /// Seat Wire Protocol v2 (`ADR-004`) screen-viewer preparation.
    ///
    /// Fails closed when the agent does not echo the requested viewer identities or pin scheme,
    /// answers with a non-v2 offer, or omits a well-formed `session_binding_token`.
    fn prepare_screen_viewer_v2(
        &self,
        params: PrepareScreenViewerParams,
    ) -> Result<ScreenShareOffer, SeatClientError> {
        let PrepareScreenViewerParams {
            session_id,
            peer_daemon_id,
            peer_label,
            source_mode,
            allow_input,
            permissions,
            pin_scheme,
            viewer_node_id,
            viewer_media_node_id,
            direction,
            control_candidates,
            media_candidates,
            max_fps,
            requested_width,
            requested_height,
            video_chroma,
        } = params;
        let expected_node = viewer_node_id.clone();
        let expected_media = viewer_media_node_id.clone();
        let req = SeatRequest::PrepareScreenViewer {
            session_id,
            peer_daemon_id,
            peer_label,
            source_mode,
            allow_input,
            permissions,
            pin_scheme,
            viewer_node_id,
            viewer_media_node_id,
            direction,
            control_candidates,
            media_candidates,
            max_fps,
            requested_width,
            requested_height,
            video_chroma,
        };
        let offer = match self.request(&req)? {
            SeatResponse::ScreenOffer { offer } => offer,
            SeatResponse::Error { code, message } => {
                return Err(SeatClientError::Remote { code, message });
            }
            other => return Err(SeatClientError::UnexpectedResponse(format!("{other:?}"))),
        };
        if offer.protocol_version != SEAT_PROTOCOL_VERSION {
            return Err(version_skew(format!(
                "plugged-in-agent returned screen offer protocol_version {} (expected {})",
                offer.protocol_version, SEAT_PROTOCOL_VERSION
            )));
        }
        if offer.pin_scheme != pin_scheme {
            return Err(version_skew(format!(
                "plugged-in-agent answered with pin scheme {} (requested {})",
                offer.pin_scheme.prefix(),
                pin_scheme.prefix()
            )));
        }
        if let Some(expected) = expected_node
            && !node_id_matches(&offer.viewer_node_id, &expected)
        {
            return Err(version_skew(format!(
                "plugged-in-agent did not echo requested viewer_node_id (got {}, expected {})",
                offer.viewer_node_id, expected
            )));
        }
        if let Some(expected) = expected_media
            && !offer
                .viewer_media_node_id
                .as_deref()
                .is_some_and(|got| node_id_matches(got, &expected))
        {
            return Err(version_skew(format!(
                "plugged-in-agent did not echo requested viewer_media_node_id (got {:?}, expected {})",
                offer.viewer_media_node_id, expected
            )));
        }
        if !is_valid_session_binding_token(&offer.session_binding_token) {
            return Err(SeatClientError::Remote {
                code: "invalid_session_binding_token".into(),
                message: "plugged-in-agent returned a screen offer without a valid 32-hex session_binding_token".into(),
            });
        }
        validate_wan_blocks(offer.relay.as_ref(), offer.iroh.as_ref())?;
        Ok(offer)
    }

    fn accept_screen_offer(
        &self,
        offer: ScreenShareOffer,
    ) -> Result<ScreenShareAnswer, SeatClientError> {
        validate_wan_blocks(offer.relay.as_ref(), offer.iroh.as_ref())?;
        let req = SeatRequest::AcceptScreenOffer {
            offer,
            peer_daemon_id: None,
        };
        match self.request(&req)? {
            SeatResponse::ScreenAnswer { answer } => {
                validate_wan_blocks(answer.relay.as_ref(), answer.iroh.as_ref())?;
                Ok(answer)
            }
            SeatResponse::Error { code, message } => Err(SeatClientError::Remote { code, message }),
            other => Err(SeatClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    fn replace_screen_session(
        &self,
        params: ReplaceScreenSessionParams,
    ) -> Result<ScreenReplaceAnswer, SeatClientError> {
        let req = SeatRequest::ReplaceScreenSession {
            session_id: params.session_id.clone(),
            pair_generation: params.pair_generation,
            peer_daemon_id: params.peer_daemon_id,
            viewer_node_id: params.viewer_node_id,
            viewer_media_node_id: params.viewer_media_node_id,
            session_binding_token: params.session_binding_token,
            pin_scheme: params.pin_scheme,
            direction: params.direction,
            control_candidates: params.control_candidates,
            media_candidates: params.media_candidates,
        };
        match self.request(&req)? {
            SeatResponse::ScreenReplaceAnswer { answer }
                if answer.session_id == params.session_id
                    && answer.pair_generation == params.pair_generation
                    && answer.pin_scheme == params.pin_scheme
                    && answer.direction == params.direction
                    && answer.host_node_id != answer.host_media_node_id
                    && (answer.direction != ScreenDialDirection::ViewerDialsHost
                        || (!answer.control_candidates.is_empty()
                            && !answer.media_candidates.is_empty()))
                    && [&answer.host_node_id, &answer.host_media_node_id]
                        .iter()
                        .all(|id| id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())) =>
            {
                Ok(answer)
            }
            SeatResponse::Error { code, message } => Err(SeatClientError::Remote { code, message }),
            _ => Err(SeatClientError::UnexpectedResponse(
                "invalid replacement answer".into(),
            )),
        }
    }

    fn commit_screen_viewer(
        &self,
        session_id: impl Into<String>,
        answer: ScreenShareAnswer,
    ) -> Result<String, SeatClientError> {
        self.commit_screen_viewer_with_grant(session_id, answer)
            .map(|(message, _grant)| message)
    }

    /// Commits a screen viewer and returns `(message, viewer_grant)` (Seat Wire Protocol v2).
    ///
    /// A returned grant is checked for a matching `session_id` and `pin_scheme` and a
    /// well-formed `session_binding_token`.
    fn commit_screen_viewer_with_grant(
        &self,
        session_id: impl Into<String>,
        answer: ScreenShareAnswer,
    ) -> Result<(String, Option<ViewerSessionGrant>), SeatClientError> {
        let session_id = session_id.into();
        let answer_pin_scheme = answer.pin_scheme;
        let req = SeatRequest::CommitScreenViewer {
            session_id: session_id.clone(),
            answer,
        };
        match self.request(&req)? {
            SeatResponse::ScreenCommitted {
                message,
                viewer_grant,
                ..
            } => {
                if let Some(grant) = &viewer_grant {
                    if grant.session_id != session_id {
                        return Err(version_skew(format!(
                            "plugged-in-agent returned viewer_grant for session {} (expected {})",
                            grant.session_id, session_id
                        )));
                    }
                    if grant.pin_scheme != answer_pin_scheme {
                        return Err(version_skew(format!(
                            "plugged-in-agent returned viewer_grant with pin scheme {} (answer used {})",
                            grant.pin_scheme.prefix(),
                            answer_pin_scheme.prefix()
                        )));
                    }
                    if !is_valid_session_binding_token(&grant.session_binding_token) {
                        return Err(SeatClientError::Remote {
                            code: "invalid_session_binding_token".into(),
                            message: "plugged-in-agent returned a viewer_grant without a valid 32-hex session_binding_token".into(),
                        });
                    }
                    validate_wan_blocks(grant.relay.as_ref(), grant.iroh.as_ref())?;
                }
                Ok((message, viewer_grant))
            }
            SeatResponse::Ok { message } => Ok((message, None)),
            SeatResponse::Error { code, message } => Err(SeatClientError::Remote { code, message }),
            other => Err(SeatClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    fn stop_screen_session(&self, session_id: Option<String>) -> Result<String, SeatClientError> {
        match self.request(&SeatRequest::StopScreenSession { session_id })? {
            SeatResponse::Ok { message } => Ok(message),
            SeatResponse::Error { code, message } => Err(SeatClientError::Remote { code, message }),
            other => Err(SeatClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    fn request_permission(&self, kind: PermissionKind) -> Result<SeatDescriptor, SeatClientError> {
        match self.request(&SeatRequest::RequestPermission { kind })? {
            SeatResponse::Status { descriptor } => Ok(descriptor),
            SeatResponse::Error { code, message } => Err(SeatClientError::Remote { code, message }),
            other => Err(SeatClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    fn reveal_agent_in_finder(&self) -> Result<String, SeatClientError> {
        match self.request(&SeatRequest::RevealAgentInFinder)? {
            SeatResponse::Ok { message } => Ok(message),
            SeatResponse::Error { code, message } => Err(SeatClientError::Remote { code, message }),
            other => Err(SeatClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    fn request_yield(&self) -> Result<String, SeatClientError> {
        match self.request(&SeatRequest::Yield)? {
            SeatResponse::Ok { message } => Ok(message),
            SeatResponse::Error { code, message } => Err(SeatClientError::Remote { code, message }),
            other => Err(SeatClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    /// Export the host-side seat flight-recorder as a JSON bundle (`SCHEMA.md` compatible).
    fn export_telemetry(&self, session_id: Option<String>) -> Result<String, SeatClientError> {
        match self.request(&SeatRequest::ExportTelemetry { session_id })? {
            SeatResponse::Telemetry { bundle_json, .. } => Ok(bundle_json),
            SeatResponse::Error { code, message } => Err(SeatClientError::Remote { code, message }),
            other => Err(SeatClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }
}

/// Blocking Unix domain socket client talking to a local `plugged-in-agent`.
#[derive(Debug, Clone)]
pub struct UnixSeatClient {
    socket_path: PathBuf,
    timeout: Duration,
}

impl UnixSeatClient {
    #[must_use]
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            timeout: DEFAULT_IO_TIMEOUT,
        }
    }

    #[must_use]
    pub fn default_user() -> Option<Self> {
        default_seat_socket_path().map(Self::new)
    }

    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }
}

impl SeatClient for UnixSeatClient {
    fn request(&self, req: &SeatRequest) -> Result<SeatResponse, SeatClientError> {
        #[cfg(unix)]
        {
            use std::io::{BufRead, BufReader, Read, Write};
            use std::os::unix::fs::MetadataExt;
            use std::os::unix::net::UnixStream;

            let meta = std::fs::symlink_metadata(&self.socket_path).map_err(|source| {
                SeatClientError::Unavailable {
                    path: self.socket_path.clone(),
                    source,
                }
            })?;
            if meta.file_type().is_symlink() || (meta.mode() & 0o077) != 0 {
                return Err(SeatClientError::Unavailable {
                    path: self.socket_path.clone(),
                    source: std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "refusing insecure or symlink seat.sock",
                    ),
                });
            }

            let mut stream = UnixStream::connect(&self.socket_path).map_err(|source| {
                SeatClientError::Unavailable {
                    path: self.socket_path.clone(),
                    source,
                }
            })?;
            stream.set_read_timeout(Some(self.timeout))?;
            stream.set_write_timeout(Some(self.timeout))?;

            let mut payload = serde_json::to_vec(req)?;
            payload.push(b'\n');
            stream.write_all(&payload)?;
            stream.flush()?;

            let mut reader = BufReader::new(stream.take(MAX_RESPONSE_BYTES as u64));
            let mut line = String::new();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                return Err(SeatClientError::UnexpectedResponse(
                    "empty response (agent closed connection)".into(),
                ));
            }
            let resp: SeatResponse = serde_json::from_str(line.trim())?;
            Ok(resp)
        }
        #[cfg(not(unix))]
        {
            let _ = req;
            Err(SeatClientError::Unavailable {
                path: self.socket_path.clone(),
                source: std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "Unix domain sockets unsupported on this OS",
                ),
            })
        }
    }
}

/// Repeated pair forming the fixed 32-hex `session_binding_token` of [`FakeSeatClient`] offers.
const FAKE_SESSION_BINDING_TOKEN_REPEAT: &str = "ab";

/// Host `VO` control candidate advertised by [`FakeSeatClient`] on `ViewerDialsHost` answers.
const FAKE_HOST_CONTROL_ADDR: &str = "127.0.0.1:41000";
/// Host `VI` media candidate advertised by [`FakeSeatClient`] on `ViewerDialsHost` answers.
const FAKE_HOST_MEDIA_ADDR: &str = "127.0.0.1:41001";

fn fake_candidate(addr: &str) -> Vec<CandidateAddr> {
    addr.parse()
        .map(|addr| {
            vec![CandidateAddr {
                addr,
                kind: CandidateKind::DirectLan,
            }]
        })
        .unwrap_or_default()
}

/// Viewer-side state the fake remembers between `PrepareScreenViewer` and `CommitScreenViewer`.
#[derive(Debug, Clone)]
struct FakeScreenSession {
    session_binding_token: String,
    pin_scheme: PinScheme,
    direction: ScreenDialDirection,
    control_candidates: Vec<CandidateAddr>,
    media_candidates: Vec<CandidateAddr>,
    expires_at_unix_s: u64,
}

/// Deterministic in-memory test double for `swd` and UI tests.
#[derive(Debug, Clone)]
pub struct FakeSeatClient {
    descriptor: Arc<Mutex<SeatDescriptor>>,
    requests: Arc<Mutex<Vec<SeatRequest>>>,
    screen_sessions: Arc<Mutex<HashMap<String, FakeScreenSession>>>,
}

impl FakeSeatClient {
    #[must_use]
    pub fn new(descriptor: SeatDescriptor) -> Self {
        Self {
            descriptor: Arc::new(Mutex::new(descriptor)),
            requests: Arc::new(Mutex::new(Vec::new())),
            screen_sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    #[must_use]
    pub fn recorded_requests(&self) -> Vec<SeatRequest> {
        self.requests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn screen_sessions(&self) -> std::sync::MutexGuard<'_, HashMap<String, FakeScreenSession>> {
        self.screen_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl SeatClient for FakeSeatClient {
    fn request(&self, req: &SeatRequest) -> Result<SeatResponse, SeatClientError> {
        self.requests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(req.clone());
        let desc = self
            .descriptor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        match req {
            SeatRequest::Status | SeatRequest::RequestPermission { .. } => {
                Ok(SeatResponse::Status { descriptor: desc })
            }
            SeatRequest::PrepareSender {
                session_id,
                trigger_edge,
                enable_clipboard,
                ..
            } => Ok(SeatResponse::Offer {
                offer: SeatOffer {
                    protocol_version: SEAT_PROTOCOL_VERSION,
                    session_id: session_id.clone(),
                    pin_scheme: PinScheme::SpkiDerSha256V2,
                    sender_node_id: "00".repeat(32),
                    sender_label: desc.host_name.clone(),
                    trigger_edge: *trigger_edge,
                    enable_clipboard: *enable_clipboard,
                    candidates: Vec::new(),
                    topology: desc.topology,
                    expires_at_unix_s: u64::MAX,
                    ttl_secs: 30,
                },
            }),
            SeatRequest::AcceptOffer { offer, .. } => Ok(SeatResponse::Answer {
                answer: SeatAnswer {
                    protocol_version: SEAT_PROTOCOL_VERSION,
                    session_id: offer.session_id.clone(),
                    pin_scheme: offer.pin_scheme,
                    receiver_node_id: "11".repeat(32),
                    receiver_label: desc.host_name.clone(),
                    return_edge: match offer.trigger_edge {
                        Edge::Left => Edge::Right,
                        Edge::Right => Edge::Left,
                        Edge::Top => Edge::Bottom,
                        Edge::Bottom => Edge::Top,
                    },
                    candidates: Vec::new(),
                    topology: desc.topology.clone(),
                    readiness: desc.readiness,
                    permissions: desc.permissions,
                },
            }),
            SeatRequest::PrepareScreenViewer {
                session_id,
                source_mode,
                allow_input,
                permissions,
                pin_scheme,
                viewer_node_id,
                viewer_media_node_id,
                direction,
                control_candidates,
                media_candidates,
                max_fps,
                requested_width,
                requested_height,
                video_chroma,
                ..
            } => {
                if max_fps.is_some_and(|fps| fps == 0 || fps > 240) {
                    return Ok(SeatResponse::Error {
                        code: "invalid_request".into(),
                        message: "screen max_fps must be between 1 and 240 when specified".into(),
                    });
                }
                match (requested_width, requested_height) {
                    (Some(w), Some(h)) if (320..=7680).contains(w) && (240..=4320).contains(h) => {}
                    (None, None) => {}
                    _ => {
                        return Ok(SeatResponse::Error {
                            code: "invalid_request".into(),
                            message: "screen requested_width/requested_height must both be set within 320..=7680 x 240..=4320".into(),
                        });
                    }
                }
                let permissions = permissions.unwrap_or(if *allow_input {
                    ScreenPermission::Interactive
                } else {
                    ScreenPermission::ViewOnly
                });
                let session = FakeScreenSession {
                    session_binding_token: FAKE_SESSION_BINDING_TOKEN_REPEAT.repeat(16),
                    pin_scheme: *pin_scheme,
                    direction: *direction,
                    control_candidates: control_candidates.clone(),
                    media_candidates: media_candidates.clone(),
                    expires_at_unix_s: u64::MAX,
                };
                let offer = ScreenShareOffer {
                    protocol_version: SEAT_PROTOCOL_VERSION,
                    session_id: session_id.clone(),
                    pin_scheme: *pin_scheme,
                    direction: *direction,
                    viewer_node_id: viewer_node_id.clone().unwrap_or_else(|| "22".repeat(32)),
                    viewer_media_node_id: viewer_media_node_id.clone(),
                    viewer_label: desc.host_name,
                    source_mode: source_mode.clone(),
                    permissions,
                    allow_input: permissions == ScreenPermission::Interactive,
                    control_candidates: control_candidates.clone(),
                    media_candidates: media_candidates.clone(),
                    candidates: Vec::new(),
                    session_binding_token: session.session_binding_token.clone(),
                    expires_at_unix_s: session.expires_at_unix_s,
                    ttl_secs: 30,
                    iroh: None,
                    relay: None,
                    max_fps: *max_fps,
                    requested_width: *requested_width,
                    requested_height: *requested_height,
                    pifs_capabilities: None,
                    video_chroma: *video_chroma,
                    allow_mic: None,
                    allow_camera: None,
                };
                self.screen_sessions().insert(session_id.clone(), session);
                Ok(SeatResponse::ScreenOffer { offer })
            }
            SeatRequest::AcceptScreenOffer { offer, .. } => {
                let (control_candidates, media_candidates) = match offer.direction {
                    ScreenDialDirection::ViewerDialsHost => (
                        fake_candidate(FAKE_HOST_CONTROL_ADDR),
                        fake_candidate(FAKE_HOST_MEDIA_ADDR),
                    ),
                    ScreenDialDirection::HostDialsViewer => (Vec::new(), Vec::new()),
                };
                Ok(SeatResponse::ScreenAnswer {
                    answer: ScreenShareAnswer {
                        protocol_version: SEAT_PROTOCOL_VERSION,
                        session_id: offer.session_id.clone(),
                        pin_scheme: offer.pin_scheme,
                        direction: offer.direction,
                        host_node_id: "33".repeat(32),
                        host_media_node_id: Some("44".repeat(32)),
                        host_label: desc.host_name.clone(),
                        source_mode: offer.source_mode.clone(),
                        permissions: offer.permissions,
                        allow_input: offer.permissions == ScreenPermission::Interactive,
                        control_candidates,
                        media_candidates,
                        candidates: Vec::new(),
                        topology: desc.topology.clone(),
                        readiness: desc.readiness,
                        os_permissions: desc.permissions,
                        iroh: offer.iroh.as_ref().map(|_| IrohSessionEndpoints {
                            vo_endpoint_id: "55".repeat(32),
                            vi_endpoint_id: "66".repeat(32),
                            relay_urls: offer
                                .relay
                                .as_ref()
                                .map(|r| r.urls.clone())
                                .unwrap_or_default(),
                            ..IrohSessionEndpoints::default()
                        }),
                        relay: offer.relay.clone(),
                        pifs_capabilities: offer.pifs_capabilities,
                        video_chroma: offer.video_chroma,
                        negotiated_chroma: None,
                    },
                })
            }
            SeatRequest::CommitScreenViewer { session_id, answer } => {
                let Some(session) = self.screen_sessions().remove(session_id) else {
                    return Ok(SeatResponse::Error {
                        code: "unknown_session".into(),
                        message: format!("no prepared screen viewer for session {session_id}"),
                    });
                };
                // The grant carries the endpoints the viewer acts on: host candidates to dial
                // (`ViewerDialsHost`) or the viewer's own listeners (`HostDialsViewer`).
                let (control_candidates, media_candidates) = match session.direction {
                    ScreenDialDirection::ViewerDialsHost => (
                        answer.control_candidates.clone(),
                        answer.media_candidates.clone(),
                    ),
                    ScreenDialDirection::HostDialsViewer => {
                        (session.control_candidates, session.media_candidates)
                    }
                };
                Ok(SeatResponse::ScreenCommitted {
                    connected: true,
                    message: "ok".into(),
                    viewer_grant: Some(ViewerSessionGrant {
                        session_id: session_id.clone(),
                        host_label: answer.host_label.clone(),
                        host_node_id: answer.host_node_id.clone(),
                        host_media_node_id: answer.host_media_node_id.clone(),
                        pin_scheme: session.pin_scheme,
                        direction: session.direction,
                        permissions: answer.permissions,
                        control_candidates,
                        media_candidates,
                        session_binding_token: session.session_binding_token,
                        expires_at_unix_s: session.expires_at_unix_s,
                        carrier_tier: None,
                        iroh: answer.iroh.clone(),
                        relay: answer.relay.clone(),
                        negotiated_chroma: None,
                    }),
                })
            }
            SeatRequest::StopScreenSession { session_id } => {
                let mut sessions = self.screen_sessions();
                match session_id {
                    Some(id) => {
                        sessions.remove(id);
                    }
                    None => sessions.clear(),
                }
                Ok(SeatResponse::Ok {
                    message: "ok".into(),
                })
            }
            SeatRequest::ReplaceScreenSession { .. } => Ok(SeatResponse::Error {
                code: "unsupported".into(),
                message: "fake seat has no running host".into(),
            }),
            SeatRequest::CommitSender { .. }
            | SeatRequest::RequestFocus { .. }
            | SeatRequest::StopSession { .. }
            | SeatRequest::RevealAgentInFinder
            | SeatRequest::Yield => Ok(SeatResponse::Ok {
                message: "ok".into(),
            }),
            SeatRequest::ExportTelemetry { session_id } => Ok(SeatResponse::Telemetry {
                session_id: session_id.clone(),
                bundle_json: r#"{"schema":"plugged-in-flight-recorder/1","records":[]}"#.into(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugged_in_protocol::{DisplayTopology, PermissionReport, SeatReadiness};

    fn lan(addr: &str) -> CandidateAddr {
        CandidateAddr {
            addr: addr.parse().expect("valid socket addr"),
            kind: CandidateKind::DirectLan,
        }
    }

    /// Scripted client returning one canned response, for exercising client-side validation.
    #[derive(Debug)]
    struct CannedSeatClient(SeatResponse);

    impl SeatClient for CannedSeatClient {
        fn request(&self, _req: &SeatRequest) -> Result<SeatResponse, SeatClientError> {
            Ok(self.0.clone())
        }
    }

    fn v2_offer() -> ScreenShareOffer {
        ScreenShareOffer {
            protocol_version: SEAT_PROTOCOL_VERSION,
            session_id: "scr-v2".into(),
            pin_scheme: PinScheme::SpkiDerSha256V2,
            direction: ScreenDialDirection::ViewerDialsHost,
            viewer_node_id: "aa".repeat(32),
            viewer_media_node_id: None,
            viewer_label: "macbook".into(),
            source_mode: "display".into(),
            permissions: ScreenPermission::ViewOnly,
            allow_input: false,
            control_candidates: Vec::new(),
            media_candidates: Vec::new(),
            candidates: Vec::new(),
            session_binding_token: "cd".repeat(16),
            expires_at_unix_s: 1_800_000_000,
            ttl_secs: 30,
            iroh: None,
            relay: None,
            max_fps: None,
            requested_width: None,
            requested_height: None,
            pifs_capabilities: None,
            video_chroma: None,
            allow_mic: None,
            allow_camera: None,
        }
    }

    fn v2_params(session_id: &str) -> PrepareScreenViewerParams {
        PrepareScreenViewerParams {
            session_id: session_id.into(),
            peer_daemon_id: None,
            peer_label: "linux".into(),
            source_mode: "display".into(),
            allow_input: false,
            permissions: None,
            pin_scheme: PinScheme::SpkiDerSha256V2,
            viewer_node_id: None,
            viewer_media_node_id: None,
            direction: ScreenDialDirection::ViewerDialsHost,
            control_candidates: Vec::new(),
            media_candidates: Vec::new(),
            max_fps: None,
            requested_width: None,
            requested_height: None,
            video_chroma: None,
        }
    }

    #[test]
    fn phase1_seat_descriptor_json_remains_v1_compatible() {
        let phase1_json = serde_json::json!({
            "protocol_version": 1,
            "os": "macos",
            "host_name": "macbook",
            "form_factor": "desktop",
            "roles": ["input_source", "input_sink"],
            "readiness": "ready",
            "permissions": {
                "os_label": "macOS 27",
                "responsible_app": "Plugged-In Agent.app",
                "entries": []
            },
            "topology": { "generation": 1, "displays": [] },
            "owner_pid": 42,
            "owner_generation": 1
        });
        let parsed: SeatDescriptor =
            serde_json::from_value(phase1_json).expect("Phase 1 SeatDescriptor must deserialize");
        assert_eq!(parsed.protocol_version, 1);
        assert!(parsed.active_session.is_none());
        assert!(parsed.active_screen_session.is_none());
    }

    #[test]
    fn screen_share_seat_messages_round_trip_and_fake_client_handles_them() {
        let offer = ScreenShareOffer {
            permissions: ScreenPermission::Interactive,
            allow_input: true,
            direction: ScreenDialDirection::HostDialsViewer,
            viewer_media_node_id: Some("bb".repeat(32)),
            control_candidates: vec![lan("127.0.0.1:41234")],
            media_candidates: vec![lan("127.0.0.1:41235")],
            ..v2_offer()
        };
        let req = SeatRequest::AcceptScreenOffer {
            offer,
            peer_daemon_id: Some("daemon-1".into()),
        };
        let encoded = serde_json::to_string(&req).expect("serialize");
        let decoded: SeatRequest = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(decoded, req);

        let answer = ScreenShareAnswer {
            protocol_version: SEAT_PROTOCOL_VERSION,
            session_id: "scr-v2".into(),
            pin_scheme: PinScheme::SpkiDerSha256V2,
            direction: ScreenDialDirection::HostDialsViewer,
            host_node_id: "bb".repeat(32),
            host_media_node_id: Some("cc".repeat(32)),
            host_label: "linux-box".into(),
            source_mode: "display".into(),
            permissions: ScreenPermission::ViewOnly,
            allow_input: false,
            control_candidates: Vec::new(),
            media_candidates: Vec::new(),
            candidates: Vec::new(),
            topology: DisplayTopology::default(),
            readiness: SeatReadiness::Ready,
            os_permissions: PermissionReport::default(),
            iroh: None,
            relay: None,
            pifs_capabilities: None,
            video_chroma: None,
            negotiated_chroma: None,
        };
        let resp = SeatResponse::ScreenAnswer { answer };
        let resp_json = serde_json::to_string(&resp).expect("serialize resp");
        assert!(!resp_json.contains("session_binding_token"));
        let resp_dec: SeatResponse = serde_json::from_str(&resp_json).expect("deserialize resp");
        assert_eq!(resp_dec, resp);

        let fake = FakeSeatClient::new(SeatDescriptor::default());
        let f_offer = fake
            .prepare_screen_viewer("scr-2", "linux", "virtual", true)
            .expect("prepare screen viewer");
        assert_eq!(f_offer.protocol_version, SEAT_PROTOCOL_VERSION);
        assert_eq!(f_offer.permissions, ScreenPermission::Interactive);
        assert_eq!(f_offer.direction, ScreenDialDirection::ViewerDialsHost);
        assert_eq!(f_offer.pin_scheme, PinScheme::SpkiDerSha256V2);
        assert!(is_valid_session_binding_token(
            &f_offer.session_binding_token
        ));
        let f_answer = fake
            .accept_screen_offer(f_offer)
            .expect("accept screen offer");
        assert!(f_answer.allow_input);
        assert!(f_answer.candidates.is_empty());
        assert_eq!(
            fake.commit_screen_viewer("scr-2", f_answer)
                .expect("commit screen viewer"),
            "ok"
        );
        fake.stop_screen_session(Some("scr-2".into()))
            .expect("stop screen session");

        let custom_id = "ab".repeat(32);
        let custom_offer = fake
            .prepare_screen_viewer_with_node_id(
                "scr-3",
                "linux",
                "synthetic",
                false,
                Some(custom_id.clone()),
            )
            .expect("prepare with viewer_node_id");
        assert_eq!(custom_offer.viewer_node_id, custom_id);
        assert_eq!(custom_offer.permissions, ScreenPermission::ViewOnly);
        assert!(!custom_offer.allow_input);
        assert_eq!(fake.recorded_requests().len(), 5);
        match &fake.recorded_requests()[4] {
            SeatRequest::PrepareScreenViewer {
                permissions,
                pin_scheme,
                direction,
                ..
            } => {
                assert_eq!(*permissions, Some(ScreenPermission::ViewOnly));
                assert_eq!(*pin_scheme, PinScheme::SpkiDerSha256V2);
                assert_eq!(*direction, ScreenDialDirection::ViewerDialsHost);
            }
            other => panic!("unexpected recorded request {other:?}"),
        }
    }

    #[test]
    fn v2_viewer_dials_host_grant_carries_host_candidates() {
        let fake = FakeSeatClient::new(SeatDescriptor::default());
        let params = PrepareScreenViewerParams {
            allow_input: true,
            permissions: Some(ScreenPermission::Interactive),
            pin_scheme: PinScheme::SpkiDerSha256V2,
            viewer_node_id: Some("AA".repeat(32)),
            viewer_media_node_id: Some("bb".repeat(32)),
            ..v2_params("scr-vdh")
        };
        let offer = fake.prepare_screen_viewer_v2(params).expect("prepare v2");
        assert_eq!(
            offer.viewer_media_node_id.as_deref(),
            Some("bb".repeat(32).as_str())
        );
        assert_eq!(offer.session_binding_token, "ab".repeat(16));
        assert!(offer.candidates.is_empty());

        let answer = fake.accept_screen_offer(offer.clone()).expect("accept v2");
        assert_eq!(answer.direction, ScreenDialDirection::ViewerDialsHost);
        assert_eq!(answer.pin_scheme, PinScheme::SpkiDerSha256V2);
        assert_eq!(answer.permissions, ScreenPermission::Interactive);
        assert!(!answer.control_candidates.is_empty());
        assert!(!answer.media_candidates.is_empty());
        let answer_json = serde_json::to_value(&answer).expect("serialize answer");
        assert!(answer_json.get("session_binding_token").is_none());
        assert!(answer_json.get("candidates").is_none());

        let (message, grant) = fake
            .commit_screen_viewer_with_grant("scr-vdh", answer.clone())
            .expect("commit with grant");
        assert_eq!(message, "ok");
        let grant = grant.expect("v2 commit returns a viewer grant");
        assert_eq!(grant.session_id, "scr-vdh");
        assert_eq!(grant.session_binding_token, offer.session_binding_token);
        assert_eq!(grant.direction, ScreenDialDirection::ViewerDialsHost);
        assert_eq!(grant.pin_scheme, PinScheme::SpkiDerSha256V2);
        assert_eq!(grant.permissions, ScreenPermission::Interactive);
        assert_eq!(grant.host_node_id, answer.host_node_id);
        assert_eq!(grant.host_media_node_id, answer.host_media_node_id);
        assert_eq!(grant.control_candidates, answer.control_candidates);
        assert_eq!(grant.media_candidates, answer.media_candidates);

        let raw = serde_json::to_string(&SeatResponse::ScreenCommitted {
            connected: true,
            message,
            viewer_grant: Some(grant.clone()),
        })
        .expect("serialize committed");
        let back: SeatResponse = serde_json::from_str(&raw).expect("deserialize committed");
        assert!(matches!(
            back,
            SeatResponse::ScreenCommitted { viewer_grant: Some(g), .. } if g == grant
        ));

        // The fake consumes the prepared session on commit.
        let again = fake.commit_screen_viewer_with_grant("scr-vdh", answer);
        assert!(matches!(
            again,
            Err(SeatClientError::Remote { ref code, .. }) if code == "unknown_session"
        ));
    }

    #[test]
    fn fake_defaults_to_spki_v2_and_preserves_explicit_pin_scheme() {
        let fake = FakeSeatClient::new(SeatDescriptor::default());

        // KVM: the fake sender offers ML-DSA-65 RPK and the receiver echoes the offer's scheme.
        let offer = fake
            .prepare_sender("kvm-1", "linux", Edge::Right, false)
            .expect("prepare sender");
        assert_eq!(offer.pin_scheme, PinScheme::SpkiDerSha256V2);
        let answer = fake.accept_offer(offer, "physical").expect("accept offer");
        assert_eq!(answer.pin_scheme, PinScheme::SpkiDerSha256V2);
        let legacy = fake
            .accept_offer(
                SeatOffer {
                    pin_scheme: PinScheme::CertDerSha256V1,
                    ..fake
                        .prepare_sender("kvm-2", "linux", Edge::Left, false)
                        .expect("prepare sender")
                },
                "physical",
            )
            .expect("accept legacy offer");
        assert_eq!(legacy.pin_scheme, PinScheme::CertDerSha256V1);

        // Screen: an explicit scheme survives prepare -> accept -> commit -> grant unchanged.
        for scheme in [PinScheme::SpkiDerSha256V2, PinScheme::CertDerSha256V1] {
            let sid = format!("scr-{}", scheme.prefix());
            let offer = fake
                .prepare_screen_viewer_v2(PrepareScreenViewerParams {
                    pin_scheme: scheme,
                    ..v2_params(&sid)
                })
                .expect("prepare v2");
            assert_eq!(offer.pin_scheme, scheme);
            let answer = fake.accept_screen_offer(offer).expect("accept v2");
            assert_eq!(answer.pin_scheme, scheme);
            let (_, grant) = fake
                .commit_screen_viewer_with_grant(&sid, answer)
                .expect("commit with grant");
            assert_eq!(grant.expect("viewer grant").pin_scheme, scheme);
        }
    }

    #[test]
    fn v2_host_dials_viewer_grant_carries_viewer_listeners() {
        let fake = FakeSeatClient::new(SeatDescriptor::default());
        let control = vec![lan("192.168.0.10:51000")];
        let media = vec![lan("192.168.0.10:51001")];
        let params = PrepareScreenViewerParams {
            direction: ScreenDialDirection::HostDialsViewer,
            control_candidates: control.clone(),
            media_candidates: media.clone(),
            ..v2_params("scr-hdv")
        };
        let offer = fake.prepare_screen_viewer_v2(params).expect("prepare v2");
        assert_eq!(offer.direction, ScreenDialDirection::HostDialsViewer);
        assert_eq!(offer.permissions, ScreenPermission::ViewOnly);
        assert_eq!(offer.control_candidates, control);
        assert_eq!(offer.media_candidates, media);

        let offer_json = serde_json::to_value(&offer).expect("serialize offer");
        assert_eq!(offer_json["direction"], "host_dials_viewer");
        let offer_back: ScreenShareOffer =
            serde_json::from_value(offer_json).expect("deserialize offer");
        assert_eq!(offer_back, offer);

        let answer = fake.accept_screen_offer(offer.clone()).expect("accept v2");
        assert_eq!(answer.direction, ScreenDialDirection::HostDialsViewer);
        assert!(answer.control_candidates.is_empty());
        assert!(answer.media_candidates.is_empty());
        assert!(!answer.allow_input);

        let (_, grant) = fake
            .commit_screen_viewer_with_grant("scr-hdv", answer)
            .expect("commit with grant");
        let grant = grant.expect("viewer grant");
        assert_eq!(grant.session_binding_token, offer.session_binding_token);
        assert_eq!(grant.direction, ScreenDialDirection::HostDialsViewer);
        assert_eq!(grant.permissions, ScreenPermission::ViewOnly);
        assert_eq!(grant.control_candidates, control);
        assert_eq!(grant.media_candidates, media);
    }

    #[test]
    fn v2_prepare_rejects_skewed_or_tokenless_offers() {
        let expect_code =
            |offer: ScreenShareOffer, params: PrepareScreenViewerParams, code: &str| {
                let client = CannedSeatClient(SeatResponse::ScreenOffer { offer });
                match client.prepare_screen_viewer_v2(params) {
                    Err(SeatClientError::Remote { code: got, .. }) => assert_eq!(got, code),
                    other => panic!("expected {code}, got {other:?}"),
                }
            };

        expect_code(
            ScreenShareOffer {
                protocol_version: 1,
                ..v2_offer()
            },
            v2_params("scr-v2"),
            "agent_version_skew",
        );
        expect_code(
            ScreenShareOffer {
                session_binding_token: String::new(),
                ..v2_offer()
            },
            v2_params("scr-v2"),
            "invalid_session_binding_token",
        );
        expect_code(
            ScreenShareOffer {
                session_binding_token: "CD".repeat(16),
                ..v2_offer()
            },
            v2_params("scr-v2"),
            "invalid_session_binding_token",
        );
        expect_code(
            v2_offer(),
            PrepareScreenViewerParams {
                viewer_node_id: Some("ff".repeat(32)),
                ..v2_params("scr-v2")
            },
            "agent_version_skew",
        );
        expect_code(
            v2_offer(),
            PrepareScreenViewerParams {
                viewer_media_node_id: Some("ee".repeat(32)),
                ..v2_params("scr-v2")
            },
            "agent_version_skew",
        );

        expect_code(
            ScreenShareOffer {
                pin_scheme: PinScheme::CertDerSha256V1,
                ..v2_offer()
            },
            v2_params("scr-v2"),
            "agent_version_skew",
        );

        let ok = CannedSeatClient(SeatResponse::ScreenOffer { offer: v2_offer() })
            .prepare_screen_viewer_v2(PrepareScreenViewerParams {
                viewer_node_id: Some(format!(" {} ", "AA".repeat(32))),
                ..v2_params("scr-v2")
            })
            .expect("case-insensitive, trimmed echo is accepted");
        assert_eq!(ok, v2_offer());
    }

    #[test]
    fn commit_with_grant_rejects_mismatched_or_invalid_grants() {
        let grant = ViewerSessionGrant {
            session_id: "scr-v2".into(),
            host_label: "linux".into(),
            host_node_id: "dd".repeat(32),
            host_media_node_id: None,
            pin_scheme: PinScheme::SpkiDerSha256V2,
            direction: ScreenDialDirection::ViewerDialsHost,
            permissions: ScreenPermission::ViewOnly,
            control_candidates: vec![lan("127.0.0.1:41000")],
            media_candidates: vec![lan("127.0.0.1:41001")],
            session_binding_token: "cd".repeat(16),
            expires_at_unix_s: 1_800_000_000,
            carrier_tier: None,
            iroh: None,
            relay: None,
            negotiated_chroma: None,
        };
        let answer = ScreenShareAnswer {
            protocol_version: SEAT_PROTOCOL_VERSION,
            session_id: "scr-v2".into(),
            pin_scheme: PinScheme::SpkiDerSha256V2,
            direction: ScreenDialDirection::ViewerDialsHost,
            host_node_id: "dd".repeat(32),
            host_media_node_id: None,
            host_label: "linux".into(),
            source_mode: "display".into(),
            permissions: ScreenPermission::ViewOnly,
            allow_input: false,
            control_candidates: grant.control_candidates.clone(),
            media_candidates: grant.media_candidates.clone(),
            candidates: Vec::new(),
            topology: DisplayTopology::default(),
            readiness: SeatReadiness::Ready,
            os_permissions: PermissionReport::default(),
            iroh: None,
            relay: None,
            pifs_capabilities: None,
            video_chroma: None,
            negotiated_chroma: None,
        };
        let committed = |grant: Option<ViewerSessionGrant>| {
            CannedSeatClient(SeatResponse::ScreenCommitted {
                connected: true,
                message: "connected".into(),
                viewer_grant: grant,
            })
        };

        let (message, got) = committed(Some(grant.clone()))
            .commit_screen_viewer_with_grant("scr-v2", answer.clone())
            .expect("valid grant");
        assert_eq!(message, "connected");
        assert_eq!(got, Some(grant.clone()));

        let (_, none) = committed(None)
            .commit_screen_viewer_with_grant("scr-v2", answer.clone())
            .expect("grant-less commit stays accepted");
        assert!(none.is_none());

        assert!(
            committed(Some(grant.clone()))
                .commit_screen_viewer_with_grant("scr-other", answer.clone())
                .is_err()
        );
        assert!(matches!(
            committed(Some(ViewerSessionGrant {
                pin_scheme: PinScheme::CertDerSha256V1,
                ..grant.clone()
            }))
            .commit_screen_viewer_with_grant("scr-v2", answer.clone()),
            Err(SeatClientError::Remote { ref code, .. }) if code == "agent_version_skew"
        ));
        assert!(
            committed(Some(ViewerSessionGrant {
                session_binding_token: "short".into(),
                ..grant
            }))
            .commit_screen_viewer_with_grant("scr-v2", answer.clone())
            .is_err()
        );

        let msg = CannedSeatClient(SeatResponse::Ok {
            message: "legacy".into(),
        })
        .commit_screen_viewer("scr-v2", answer)
        .expect("legacy Ok response");
        assert_eq!(msg, "legacy");
    }

    #[test]
    fn wan_blocks_fail_closed_on_public_n0_relays_and_export_telemetry() {
        let fake = FakeSeatClient::new(SeatDescriptor::default());
        let mut offer = v2_offer();
        offer.relay = Some(RelayDescriptor {
            urls: vec!["https://use1-1.relay.iroh.network".into()],
            ..RelayDescriptor::default()
        });
        let err = fake
            .accept_screen_offer(offer.clone())
            .expect_err("n0 relay rejected");
        assert!(
            matches!(err, SeatClientError::Remote { ref code, .. } if code == "forbidden_relay")
        );

        offer.relay = Some(RelayDescriptor {
            urls: vec!["https://relay.example.org".into()],
            ..RelayDescriptor::default()
        });
        offer.iroh = Some(IrohSessionEndpoints {
            vo_endpoint_id: "77".repeat(32),
            vi_endpoint_id: "88".repeat(32),
            relay_urls: vec!["https://relay.example.org".into()],
            ..IrohSessionEndpoints::default()
        });
        let answer = fake
            .accept_screen_offer(offer)
            .expect("sovereign relay accepted");
        assert_eq!(
            answer.relay.as_ref().map(|r| r.urls.clone()),
            Some(vec!["https://relay.example.org".to_owned()])
        );
        assert!(answer.iroh.as_ref().is_some_and(|i| i.validate().is_ok()));

        let bundle = fake.export_telemetry(Some("scr-1".into())).expect("export");
        let v: serde_json::Value = serde_json::from_str(&bundle).expect("json bundle");
        assert!(v["records"].is_array());
    }

    #[test]
    fn phase2_screen_messages_remain_v1_compatible() {
        let phase2_active_json = serde_json::json!({
            "session_id": "scr-old",
            "peer_label": "macbook",
            "role": "host",
            "source_mode": "display",
            "local_addr": "127.0.0.1:40000",
            "connected": true,
            "allow_input": false
        });
        let parsed: plugged_in_protocol::ActiveScreenSession =
            serde_json::from_value(phase2_active_json)
                .expect("Phase 2 ActiveScreenSession must deserialize");
        assert_eq!(parsed.frames_sent, 0);
        assert_eq!(parsed.bitrate_kbps, 0);
        assert_eq!(parsed.width, 0);
        assert_eq!(parsed.height, 0);

        let phase2_prepare_json = serde_json::json!({
            "op": "prepare_screen_viewer",
            "session_id": "scr-old",
            "peer_label": "macbook",
            "source_mode": "display",
            "allow_input": true
        });
        let req: SeatRequest = serde_json::from_value(phase2_prepare_json)
            .expect("Phase 2 PrepareScreenViewer without viewer_node_id must deserialize");
        assert!(matches!(
            req,
            SeatRequest::PrepareScreenViewer {
                viewer_node_id: None,
                ..
            }
        ));
    }
}
