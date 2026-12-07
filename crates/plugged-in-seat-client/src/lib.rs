//! Runtime-free (`#![forbid(unsafe_code)]`, zero async runtime) Unix domain socket client
//! and [`FakeSeatClient`] test double for `plugged-in-agent`.
//!
//! Designed for embedding in `swd`, desktop shells (`Somewhere.app`, `Plugged-In.app`),
//! and CLI tools without pulling in `plugged-in-core`, `quinn`, or `tokio`.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use plugged_in_protocol::{
    Edge, PermissionKind, SeatAnswer, SeatDescriptor, SeatOffer, SeatRequest, SeatResponse,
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

            let mut stream =
                UnixStream::connect(&self.socket_path).map_err(|source| {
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

/// Deterministic in-memory test double for `swd` and UI tests.
#[derive(Debug, Clone)]
pub struct FakeSeatClient {
    descriptor: Arc<Mutex<SeatDescriptor>>,
    requests: Arc<Mutex<Vec<SeatRequest>>>,
}

impl FakeSeatClient {
    #[must_use]
    pub fn new(descriptor: SeatDescriptor) -> Self {
        Self {
            descriptor: Arc::new(Mutex::new(descriptor)),
            requests: Arc::new(Mutex::new(Vec::new())),
        }
    }

    #[must_use]
    pub fn recorded_requests(&self) -> Vec<SeatRequest> {
        self.requests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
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
                    protocol_version: plugged_in_protocol::SEAT_PROTOCOL_VERSION,
                    session_id: session_id.clone(),
                    sender_node_id: "00".repeat(32),
                    sender_label: desc.host_name.clone(),
                    trigger_edge: *trigger_edge,
                    enable_clipboard: *enable_clipboard,
                    candidates: Vec::new(),
                    topology: desc.topology.clone(),
                    expires_at_unix_s: u64::MAX,
                    ttl_secs: 30,
                },
            }),
            SeatRequest::AcceptOffer { offer, .. } => Ok(SeatResponse::Answer {
                answer: SeatAnswer {
                    protocol_version: plugged_in_protocol::SEAT_PROTOCOL_VERSION,
                    session_id: offer.session_id.clone(),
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
            SeatRequest::CommitSender { .. }
            | SeatRequest::RequestFocus { .. }
            | SeatRequest::StopSession { .. }
            | SeatRequest::RevealAgentInFinder
            | SeatRequest::Yield => Ok(SeatResponse::Ok {
                message: "ok".into(),
            }),
        }
    }
}
