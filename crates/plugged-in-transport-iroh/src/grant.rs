//! Mandatory post-handshake authenticated `SessionGrant` binding (`W4-05`).
//!
//! Because `iroh 1.6.0` configures TLS 1.3 early data support internally on its `noq`
//! endpoints, `plugged-in-transport-iroh` enforces replay safety at three layers:
//! 1. Never calls `into_0rtt()` and sets `max_tls_tickets(0)` on every endpoint.
//! 2. Rejects any stream where `RecvStream::is_0rtt()` is `true`.
//! 3. Requires both peers to complete a post-handshake 1-RTT [`SessionGrant`] exchange
//!    bound to RFC 5705 `export_keying_material` from the completed TLS 1.3
//!    `X25519MLKEM768` handshake before any `InputEvent`, `ControlMessage`, video
//!    datagram, or clipboard stream is accepted or transmitted.

use plugged_in_protocol::is_valid_session_binding_token;
use plugged_in_transport::{
    ConnectionFailure, SessionRole, StreamReadFailure, StreamWriteFailure, TransportError,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::{IrohEndpointId, alpn_for_role};
use crate::crypto::{ct_eq_32, ct_eq_bytes};

const GRANT_WIRE_VERSION: u8 = 2;
const GRANT_EKM_LABEL: &[u8] = b"plugged-in-iroh-session-grant-v2";
const MAX_GRANT_FRAME_BYTES: usize = 4096;

/// Role tag embedded in a [`SessionGrant`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GrantRole {
    Input,
    Media,
}

impl From<SessionRole> for GrantRole {
    fn from(role: SessionRole) -> Self {
        match role {
            SessionRole::Input => Self::Input,
            SessionRole::Media => Self::Media,
        }
    }
}

/// Verified post-handshake session grant metadata returned after a successful bind.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionGrant {
    pub role: GrantRole,
    pub peer_endpoint_id: IrohEndpointId,
    pub session_binding_token: String,
    pub expires_at_unix_secs: u64,
    pub nonce: [u8; 16],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct GrantRequest {
    version: u8,
    role: GrantRole,
    session_binding_token: String,
    expires_at_unix_secs: u64,
    nonce: [u8; 16],
    client_proof: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct GrantAck {
    version: u8,
    accepted: bool,
    server_proof: [u8; 32],
    reason: Option<String>,
}

fn export_grant_ekm(
    conn: &iroh::endpoint::Connection,
    role: SessionRole,
) -> Result<[u8; 32], TransportError> {
    let mut ekm = [0u8; 32];
    conn.export_keying_material(&mut ekm, GRANT_EKM_LABEL, alpn_for_role(role))
        .map_err(|e| {
            TransportError::Identity(format!("failed to export TLS 1.3 keying material: {e:?}"))
        })?;
    Ok(ekm)
}

fn compute_grant_proof(
    ekm: &[u8; 32],
    direction: &[u8],
    role: GrantRole,
    token: &str,
    client_id: IrohEndpointId,
    server_id: IrohEndpointId,
    nonce: &[u8; 16],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ekm);
    hasher.update(direction);
    hasher.update([match role {
        GrantRole::Input => 1u8,
        GrantRole::Media => 2u8,
    }]);
    hasher.update(token.as_bytes());
    hasher.update(client_id.as_bytes());
    hasher.update(server_id.as_bytes());
    hasher.update(nonce);
    hasher.finalize().into()
}

/// Client/initiator side of the mandatory post-handshake 1-RTT `SessionGrant` bind.
pub(crate) async fn exchange_grant_client(
    conn: &iroh::endpoint::Connection,
    local_id: IrohEndpointId,
    role: SessionRole,
    session_binding_token: &str,
    now_unix_secs: u64,
    expires_at_unix_secs: u64,
) -> Result<SessionGrant, TransportError> {
    if !is_valid_session_binding_token(session_binding_token) {
        return Err(TransportError::Identity(
            "invalid session_binding_token for post-handshake grant".into(),
        ));
    }
    if now_unix_secs >= expires_at_unix_secs {
        return Err(TransportError::Identity(
            "session grant already expired before exchange".into(),
        ));
    }

    let remote_id = IrohEndpointId::from_iroh(conn.remote_id());
    let ekm = export_grant_ekm(conn, role)?;
    let mut nonce = [0u8; 16];
    rand::fill(&mut nonce);
    let grant_role = GrantRole::from(role);
    let client_proof = compute_grant_proof(
        &ekm,
        b"client-to-server",
        grant_role,
        session_binding_token,
        local_id,
        remote_id,
        &nonce,
    );

    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| TransportError::Connection(ConnectionFailure::new(e.to_string(), false)))?;
    let _ = send.set_priority(20);

    let req = GrantRequest {
        version: GRANT_WIRE_VERSION,
        role: grant_role,
        session_binding_token: session_binding_token.to_owned(),
        expires_at_unix_secs,
        nonce,
        client_proof,
    };
    let wire = postcard::to_allocvec(&req)?;
    send.write_all(&wire)
        .await
        .map_err(|e| TransportError::Write(StreamWriteFailure::new(e.to_string())))?;
    send.finish()
        .map_err(|e| TransportError::Config(e.to_string()))?;

    if recv.is_0rtt() {
        conn.close(1u32.into(), b"0-rtt-grant-rejected");
        return Err(TransportError::Identity(
            "0-RTT early data rejected on grant stream".into(),
        ));
    }
    let ack_bytes = recv
        .read_to_end(MAX_GRANT_FRAME_BYTES)
        .await
        .map_err(|e| match e {
            iroh::endpoint::ReadToEndError::Read(iroh::endpoint::ReadError::ConnectionLost(
                iroh::endpoint::ConnectionError::ApplicationClosed(close),
            )) => TransportError::Identity(format!(
                "remote closed connection during post-handshake grant: {}",
                String::from_utf8_lossy(&close.reason)
            )),
            other => TransportError::Read(StreamReadFailure::new(other.to_string())),
        })?;
    let ack: GrantAck = postcard::from_bytes(&ack_bytes)?;
    if ack.version != GRANT_WIRE_VERSION || !ack.accepted {
        let reason = ack
            .reason
            .unwrap_or_else(|| "remote rejected post-handshake session grant".into());
        conn.close(2u32.into(), b"grant-rejected");
        return Err(TransportError::Identity(reason));
    }

    let expected_server_proof = compute_grant_proof(
        &ekm,
        b"server-to-client",
        grant_role,
        session_binding_token,
        local_id,
        remote_id,
        &nonce,
    );
    if !ct_eq_32(&ack.server_proof, &expected_server_proof) {
        conn.close(3u32.into(), b"grant-server-proof-mismatch");
        return Err(TransportError::Identity(
            "post-handshake session grant server EKM proof mismatch".into(),
        ));
    }

    Ok(SessionGrant {
        role: grant_role,
        peer_endpoint_id: remote_id,
        session_binding_token: session_binding_token.to_owned(),
        expires_at_unix_secs,
        nonce,
    })
}

/// Server/acceptor side of the mandatory post-handshake 1-RTT `SessionGrant` bind.
pub(crate) async fn verify_grant_server(
    conn: &iroh::endpoint::Connection,
    local_id: IrohEndpointId,
    role: SessionRole,
    expected_token: &str,
    expected_peer: Option<IrohEndpointId>,
    now_unix_secs: u64,
) -> Result<SessionGrant, TransportError> {
    if !is_valid_session_binding_token(expected_token) {
        return Err(TransportError::Identity(
            "invalid expected session_binding_token".into(),
        ));
    }

    let remote_id = IrohEndpointId::from_iroh(conn.remote_id());
    if let Some(expected) = expected_peer
        && !ct_eq_32(remote_id.as_bytes(), expected.as_bytes())
    {
        conn.close(4u32.into(), b"peer-id-mismatch");
        return Err(TransportError::Identity(format!(
            "unexpected iroh peer {remote_id} (expected {expected})"
        )));
    }

    let (mut send, mut recv) = conn
        .accept_bi()
        .await
        .map_err(|e| TransportError::Connection(ConnectionFailure::new(e.to_string(), false)))?;
    let _ = send.set_priority(20);

    if recv.is_0rtt() {
        conn.close(1u32.into(), b"0-rtt-grant-rejected");
        return Err(TransportError::Identity(
            "0-RTT early data rejected on incoming grant stream".into(),
        ));
    }

    let raw = recv
        .read_to_end(MAX_GRANT_FRAME_BYTES)
        .await
        .map_err(|e| TransportError::Read(StreamReadFailure::new(e.to_string())))?;
    let req: GrantRequest = postcard::from_bytes(&raw)?;
    let expected_role = GrantRole::from(role);

    let reject = |reason: &str| GrantAck {
        version: GRANT_WIRE_VERSION,
        accepted: false,
        server_proof: [0u8; 32],
        reason: Some(reason.to_owned()),
    };

    let failure_reason: Option<&str> = if req.version != GRANT_WIRE_VERSION {
        Some("unsupported session grant version")
    } else if req.role != expected_role {
        Some("session grant role mismatch between VO and VI endpoints")
    } else if now_unix_secs >= req.expires_at_unix_secs {
        Some("session grant expired")
    } else if !ct_eq_bytes(
        req.session_binding_token.as_bytes(),
        expected_token.as_bytes(),
    ) {
        Some("session binding token mismatch")
    } else {
        None
    };

    if let Some(reason) = failure_reason {
        let _ = send.write_all(&postcard::to_allocvec(&reject(reason))?).await;
        let _ = send.finish();
        conn.close(5u32.into(), reason.as_bytes());
        return Err(TransportError::Identity(reason.into()));
    }

    let ekm = export_grant_ekm(conn, role)?;
    let expected_client_proof = compute_grant_proof(
        &ekm,
        b"client-to-server",
        expected_role,
        expected_token,
        remote_id,
        local_id,
        &req.nonce,
    );
    if !ct_eq_32(&req.client_proof, &expected_client_proof) {
        let reason = "post-handshake session grant EKM proof mismatch";
        let _ = send.write_all(&postcard::to_allocvec(&reject(reason))?).await;
        let _ = send.finish();
        conn.close(6u32.into(), b"grant-proof-mismatch");
        return Err(TransportError::Identity(reason.into()));
    }

    let server_proof = compute_grant_proof(
        &ekm,
        b"server-to-client",
        expected_role,
        expected_token,
        remote_id,
        local_id,
        &req.nonce,
    );
    let ack = GrantAck {
        version: GRANT_WIRE_VERSION,
        accepted: true,
        server_proof,
        reason: None,
    };
    send.write_all(&postcard::to_allocvec(&ack)?)
        .await
        .map_err(|e| TransportError::Write(StreamWriteFailure::new(e.to_string())))?;
    send.finish()
        .map_err(|e| TransportError::Config(e.to_string()))?;

    Ok(SessionGrant {
        role: expected_role,
        peer_endpoint_id: remote_id,
        session_binding_token: req.session_binding_token,
        expires_at_unix_secs: req.expires_at_unix_secs,
        nonce: req.nonce,
    })
}
