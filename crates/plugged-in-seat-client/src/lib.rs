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
    Edge, PermissionKind, ScreenShareAnswer, ScreenShareOffer, SeatAnswer, SeatDescriptor,
    SeatOffer, SeatRequest, SeatResponse,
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
        let expected_pin = viewer_node_id.clone();
        let req = SeatRequest::PrepareScreenViewer {
            session_id: session_id.into(),
            peer_daemon_id: None,
            peer_label: peer_label.into(),
            source_mode: source_mode.into(),
            allow_input,
            viewer_node_id,
        };
        match self.request(&req)? {
            SeatResponse::ScreenOffer { offer } => {
                if let Some(expected) = expected_pin
                    && !offer.viewer_node_id.eq_ignore_ascii_case(expected.trim())
                {
                    return Err(SeatClientError::Remote {
                        code: "agent_version_skew".into(),
                        message: format!(
                            "plugged-in-agent did not echo requested viewer_node_id (got {}, expected {})",
                            offer.viewer_node_id, expected
                        ),
                    });
                }
                Ok(offer)
            }
            SeatResponse::Error { code, message } => Err(SeatClientError::Remote { code, message }),
            other => Err(SeatClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    fn accept_screen_offer(
        &self,
        offer: ScreenShareOffer,
    ) -> Result<ScreenShareAnswer, SeatClientError> {
        let req = SeatRequest::AcceptScreenOffer {
            offer,
            peer_daemon_id: None,
        };
        match self.request(&req)? {
            SeatResponse::ScreenAnswer { answer } => Ok(answer),
            SeatResponse::Error { code, message } => Err(SeatClientError::Remote { code, message }),
            other => Err(SeatClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    fn commit_screen_viewer(
        &self,
        session_id: impl Into<String>,
        answer: ScreenShareAnswer,
    ) -> Result<String, SeatClientError> {
        let req = SeatRequest::CommitScreenViewer {
            session_id: session_id.into(),
            answer,
        };
        match self.request(&req)? {
            SeatResponse::ScreenCommitted { message, .. } | SeatResponse::Ok { message } => {
                Ok(message)
            }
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
            SeatRequest::PrepareScreenViewer {
                session_id,
                source_mode,
                allow_input,
                viewer_node_id,
                ..
            } => Ok(SeatResponse::ScreenOffer {
                offer: ScreenShareOffer {
                    protocol_version: plugged_in_protocol::SEAT_PROTOCOL_VERSION,
                    session_id: session_id.clone(),
                    viewer_node_id: viewer_node_id
                        .clone()
                        .unwrap_or_else(|| "22".repeat(32)),
                    viewer_label: desc.host_name.clone(),
                    source_mode: source_mode.clone(),
                    allow_input: *allow_input,
                    candidates: Vec::new(),
                    expires_at_unix_s: u64::MAX,
                    ttl_secs: 30,
                },
            }),
            SeatRequest::AcceptScreenOffer { offer, .. } => Ok(SeatResponse::ScreenAnswer {
                answer: ScreenShareAnswer {
                    protocol_version: plugged_in_protocol::SEAT_PROTOCOL_VERSION,
                    session_id: offer.session_id.clone(),
                    host_node_id: "33".repeat(32),
                    host_label: desc.host_name.clone(),
                    source_mode: offer.source_mode.clone(),
                    allow_input: offer.allow_input,
                    candidates: Vec::new(),
                    topology: desc.topology.clone(),
                    readiness: desc.readiness,
                    permissions: desc.permissions,
                },
            }),
            SeatRequest::CommitScreenViewer { .. } => Ok(SeatResponse::ScreenCommitted {
                connected: true,
                message: "ok".into(),
            }),
            SeatRequest::CommitSender { .. }
            | SeatRequest::RequestFocus { .. }
            | SeatRequest::StopSession { .. }
            | SeatRequest::StopScreenSession { .. }
            | SeatRequest::RevealAgentInFinder
            | SeatRequest::Yield => Ok(SeatResponse::Ok {
                message: "ok".into(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugged_in_protocol::{
        CandidateAddr, CandidateKind, DisplayTopology, PermissionReport, SEAT_PROTOCOL_VERSION,
        SeatReadiness,
    };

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
            protocol_version: SEAT_PROTOCOL_VERSION,
            session_id: "scr-1".into(),
            viewer_node_id: "aa".repeat(32),
            viewer_label: "macbook".into(),
            source_mode: "display".into(),
            allow_input: true,
            candidates: vec![CandidateAddr {
                addr: "127.0.0.1:41234".parse().unwrap(),
                kind: CandidateKind::DirectLan,
            }],
            expires_at_unix_s: 1_800_000_000,
            ttl_secs: 30,
        };
        let req = SeatRequest::AcceptScreenOffer {
            offer: offer.clone(),
            peer_daemon_id: Some("daemon-1".into()),
        };
        let encoded = serde_json::to_string(&req).expect("serialize");
        let decoded: SeatRequest = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(decoded, req);

        let answer = ScreenShareAnswer {
            protocol_version: SEAT_PROTOCOL_VERSION,
            session_id: "scr-1".into(),
            host_node_id: "bb".repeat(32),
            host_label: "linux-box".into(),
            source_mode: "display".into(),
            allow_input: false,
            candidates: offer.candidates.clone(),
            topology: DisplayTopology::default(),
            readiness: SeatReadiness::Ready,
            permissions: PermissionReport::default(),
        };
        let resp = SeatResponse::ScreenAnswer { answer };
        let resp_json = serde_json::to_string(&resp).expect("serialize resp");
        let resp_dec: SeatResponse = serde_json::from_str(&resp_json).expect("deserialize resp");
        assert_eq!(resp_dec, resp);

        let fake = FakeSeatClient::new(SeatDescriptor::default());
        let f_offer = fake
            .prepare_screen_viewer("scr-2", "linux", "virtual", true)
            .expect("prepare screen viewer");
        let f_answer = fake.accept_screen_offer(f_offer).expect("accept screen offer");
        fake.commit_screen_viewer("scr-2", f_answer)
            .expect("commit screen viewer");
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
        assert_eq!(fake.recorded_requests().len(), 5);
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
