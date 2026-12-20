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

use std::net::SocketAddr;

use plugged_in_protocol::is_valid_session_binding_token;
use plugged_in_transport::{
    ConnectionFailure, SessionRole, StreamReadFailure, StreamWriteFailure, TransportError,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::{IrohEndpointId, alpn_for_role};
use crate::crypto::{ct_eq_32, ct_eq_bytes};

const GRANT_WIRE_VERSION: u8 = 2;
/// Four-byte extension tag appended *after* the exact legacy v2 `GrantRequestV2` / `GrantAckV2`
/// postcard payload when advertising a `DirectMediaOffer`. Because `postcard::from_bytes` in
/// postcard 1.x decodes the fixed v2 struct prefix and ignores trailing bytes, legacy v2 servers
/// and clients remain 100% wire-compatible with zero version-mismatch failures and zero extra RTT.
const DIRECT_MEDIA_EXT_MAGIC: &[u8; 4] = b"DM01";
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

/// IP-only advertisement for a sibling `RelayMode::Disabled` direct-only media endpoint.
///
/// Contains strictly UDP `SocketAddr` candidates (never a relay URL) so direct media lanes
/// cannot ever traverse a relay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DirectMediaOffer {
    pub endpoint_id: IrohEndpointId,
    pub direct_addrs: Vec<SocketAddr>,
}

/// Exact legacy v2 wire request (postcard encodes structs positionally with no field names,
/// so the v2 prefix must remain byte-for-byte unchanged).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct GrantRequestV2 {
    version: u8,
    role: GrantRole,
    session_binding_token: String,
    expires_at_unix_secs: u64,
    nonce: [u8; 16],
    client_proof: [u8; 32],
}

/// Exact legacy v2 wire acknowledgement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct GrantAckV2 {
    version: u8,
    accepted: bool,
    server_proof: [u8; 32],
    reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DecodedGrantRequest {
    version: u8,
    role: GrantRole,
    session_binding_token: String,
    expires_at_unix_secs: u64,
    nonce: [u8; 16],
    client_proof: [u8; 32],
    direct_media: Option<DirectMediaOffer>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DecodedGrantAck {
    version: u8,
    accepted: bool,
    server_proof: [u8; 32],
    reason: Option<String>,
    direct_media: Option<DirectMediaOffer>,
}

fn append_direct_media_ext(
    wire: &mut Vec<u8>,
    offer: Option<&DirectMediaOffer>,
) -> Result<(), TransportError> {
    if let Some(offer) = offer {
        wire.extend_from_slice(DIRECT_MEDIA_EXT_MAGIC);
        wire.extend_from_slice(&postcard::to_allocvec(offer)?);
    }
    Ok(())
}

fn decode_direct_media_ext(rest: &[u8]) -> Result<Option<DirectMediaOffer>, TransportError> {
    if rest.is_empty() {
        return Ok(None);
    }
    let Some(tail) = rest.strip_prefix(DIRECT_MEDIA_EXT_MAGIC) else {
        return Err(TransportError::Identity(
            "unexpected trailing bytes in post-handshake session grant".into(),
        ));
    };
    let (offer, rem): (DirectMediaOffer, &[u8]) = postcard::take_from_bytes(tail)?;
    if !rem.is_empty() {
        return Err(TransportError::Identity(
            "unexpected trailing bytes after direct-media grant extension".into(),
        ));
    }
    Ok(Some(offer))
}

fn encode_grant_request(req: &DecodedGrantRequest) -> Result<Vec<u8>, TransportError> {
    if req.version != GRANT_WIRE_VERSION {
        return Err(TransportError::Identity(format!(
            "unsupported session grant request version {}",
            req.version
        )));
    }
    let v2 = GrantRequestV2 {
        version: GRANT_WIRE_VERSION,
        role: req.role,
        session_binding_token: req.session_binding_token.clone(),
        expires_at_unix_secs: req.expires_at_unix_secs,
        nonce: req.nonce,
        client_proof: req.client_proof,
    };
    let mut wire = postcard::to_allocvec(&v2)?;
    append_direct_media_ext(&mut wire, req.direct_media.as_ref())?;
    Ok(wire)
}

fn decode_grant_request(raw: &[u8]) -> Result<DecodedGrantRequest, TransportError> {
    if raw.is_empty() {
        return Err(TransportError::Identity(
            "empty post-handshake session grant request".into(),
        ));
    }
    let (v2, rest): (GrantRequestV2, &[u8]) = postcard::take_from_bytes(raw)?;
    if v2.version != GRANT_WIRE_VERSION {
        return Err(TransportError::Identity(format!(
            "unsupported session grant version {}",
            v2.version
        )));
    }
    let direct_media = decode_direct_media_ext(rest)?;
    Ok(DecodedGrantRequest {
        version: v2.version,
        role: v2.role,
        session_binding_token: v2.session_binding_token,
        expires_at_unix_secs: v2.expires_at_unix_secs,
        nonce: v2.nonce,
        client_proof: v2.client_proof,
        direct_media,
    })
}

fn encode_grant_ack(ack: &DecodedGrantAck) -> Result<Vec<u8>, TransportError> {
    if ack.version != GRANT_WIRE_VERSION {
        return Err(TransportError::Identity(format!(
            "unsupported session grant ack version {}",
            ack.version
        )));
    }
    let v2 = GrantAckV2 {
        version: GRANT_WIRE_VERSION,
        accepted: ack.accepted,
        server_proof: ack.server_proof,
        reason: ack.reason.clone(),
    };
    let mut wire = postcard::to_allocvec(&v2)?;
    append_direct_media_ext(&mut wire, ack.direct_media.as_ref())?;
    Ok(wire)
}

fn decode_grant_ack(raw: &[u8]) -> Result<DecodedGrantAck, TransportError> {
    if raw.is_empty() {
        return Err(TransportError::Identity(
            "empty post-handshake session grant ack".into(),
        ));
    }
    let (v2, rest): (GrantAckV2, &[u8]) = postcard::take_from_bytes(raw)?;
    if v2.version != GRANT_WIRE_VERSION {
        return Err(TransportError::Identity(format!(
            "unsupported session grant ack version {}",
            v2.version
        )));
    }
    let direct_media = decode_direct_media_ext(rest)?;
    Ok(DecodedGrantAck {
        version: v2.version,
        accepted: v2.accepted,
        server_proof: v2.server_proof,
        reason: v2.reason,
        direct_media,
    })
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
    local_direct_media: Option<DirectMediaOffer>,
) -> Result<(SessionGrant, Option<DirectMediaOffer>), TransportError> {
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

    let req = DecodedGrantRequest {
        version: GRANT_WIRE_VERSION,
        role: grant_role,
        session_binding_token: session_binding_token.to_owned(),
        expires_at_unix_secs,
        nonce,
        client_proof,
        direct_media: local_direct_media,
    };
    let wire = encode_grant_request(&req)?;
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
    let ack = decode_grant_ack(&ack_bytes)?;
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

    let peer_direct_media = ack
        .direct_media
        .filter(|offer| !offer.direct_addrs.is_empty());
    Ok((
        SessionGrant {
            role: grant_role,
            peer_endpoint_id: remote_id,
            session_binding_token: session_binding_token.to_owned(),
            expires_at_unix_secs,
            nonce,
        },
        peer_direct_media,
    ))
}

/// Server/acceptor side of the mandatory post-handshake 1-RTT `SessionGrant` bind.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn verify_grant_server(
    conn: &iroh::endpoint::Connection,
    local_id: IrohEndpointId,
    role: SessionRole,
    expected_token: &str,
    expected_peer: Option<IrohEndpointId>,
    now_unix_secs: u64,
    local_direct_media: Option<DirectMediaOffer>,
    on_client_direct_media: impl FnOnce(&DirectMediaOffer),
) -> Result<(SessionGrant, Option<DirectMediaOffer>), TransportError> {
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

    let reject = |reason: &str| DecodedGrantAck {
        version: GRANT_WIRE_VERSION,
        accepted: false,
        server_proof: [0u8; 32],
        reason: Some(reason.to_owned()),
        direct_media: None,
    };

    let req = match decode_grant_request(&raw) {
        Ok(req) => req,
        Err(err) => {
            let reason = "unsupported session grant version";
            if let Ok(bytes) = encode_grant_ack(&reject(reason)) {
                let _ = send.write_all(&bytes).await;
            }
            let _ = send.finish();
            conn.close(5u32.into(), reason.as_bytes());
            return Err(err);
        }
    };
    let expected_role = GrantRole::from(role);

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
        let _ = send.write_all(&encode_grant_ack(&reject(reason))?).await;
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
        let _ = send.write_all(&encode_grant_ack(&reject(reason))?).await;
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
    let peer_direct_media = req
        .direct_media
        .filter(|offer| !offer.direct_addrs.is_empty());
    // Register the expected peer direct-media EndpointId BEFORE sending `GrantAck` so the
    // initiator cannot race ahead of our accept registry.
    if let Some(ref offer) = peer_direct_media {
        on_client_direct_media(offer);
    }
    let advertised_direct = if peer_direct_media.is_some() {
        local_direct_media
    } else {
        None
    };
    let ack = DecodedGrantAck {
        version: GRANT_WIRE_VERSION,
        accepted: true,
        server_proof,
        reason: None,
        direct_media: advertised_direct,
    };
    send.write_all(&encode_grant_ack(&ack)?)
        .await
        .map_err(|e| TransportError::Write(StreamWriteFailure::new(e.to_string())))?;
    send.finish()
        .map_err(|e| TransportError::Config(e.to_string()))?;

    Ok((
        SessionGrant {
            role: expected_role,
            peer_endpoint_id: remote_id,
            session_binding_token: req.session_binding_token,
            expires_at_unix_secs: req.expires_at_unix_secs,
            nonce: req.nonce,
        },
        peer_direct_media,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_offer() -> DirectMediaOffer {
        DirectMediaOffer {
            endpoint_id: IrohEndpointId::from_bytes([0x42; 32]),
            direct_addrs: vec!["192.0.2.10:41234".parse().unwrap()],
        }
    }

    #[test]
    fn grant_v2_and_direct_media_extension_wire_compat() {
        // 1. Exact legacy v2 bytes decode cleanly with `direct_media == None`.
        let v2_req = GrantRequestV2 {
            version: GRANT_WIRE_VERSION,
            role: GrantRole::Media,
            session_binding_token: "0123456789abcdef0123456789abcdef".into(),
            expires_at_unix_secs: 999,
            nonce: [7u8; 16],
            client_proof: [0xAB; 32],
        };
        let exact_v2_req_bytes = postcard::to_allocvec(&v2_req).unwrap();
        let decoded_v2_req = decode_grant_request(&exact_v2_req_bytes).unwrap();
        assert_eq!(decoded_v2_req.version, GRANT_WIRE_VERSION);
        assert_eq!(decoded_v2_req.direct_media, None);
        assert_eq!(
            encode_grant_request(&decoded_v2_req).unwrap(),
            exact_v2_req_bytes,
            "v2 request encoding without offer must remain byte-for-byte identical"
        );

        let v2_ack = GrantAckV2 {
            version: GRANT_WIRE_VERSION,
            accepted: true,
            server_proof: [0xCD; 32],
            reason: None,
        };
        let exact_v2_ack_bytes = postcard::to_allocvec(&v2_ack).unwrap();
        let decoded_v2_ack = decode_grant_ack(&exact_v2_ack_bytes).unwrap();
        assert_eq!(decoded_v2_ack.version, GRANT_WIRE_VERSION);
        assert_eq!(decoded_v2_ack.direct_media, None);
        assert_eq!(
            encode_grant_ack(&decoded_v2_ack).unwrap(),
            exact_v2_ack_bytes,
            "v2 ack encoding without offer must remain byte-for-byte identical"
        );

        // 2. Request/ack with `DirectMediaOffer` uses v2 prefix + `DM01` trailing extension:
        //    both new decoder AND legacy `postcard::from_bytes::<GrantRequestV2>` succeed.
        let offer = sample_offer();
        let ext_req = DecodedGrantRequest {
            direct_media: Some(offer.clone()),
            ..decoded_v2_req
        };
        let ext_req_bytes = encode_grant_request(&ext_req).unwrap();
        assert!(ext_req_bytes.starts_with(&exact_v2_req_bytes));
        assert_eq!(decode_grant_request(&ext_req_bytes).unwrap(), ext_req);
        // Legacy v2 server decoding verbatim:
        let legacy_parsed_req: GrantRequestV2 = postcard::from_bytes(&ext_req_bytes).unwrap();
        assert_eq!(legacy_parsed_req, v2_req);

        let ext_ack = DecodedGrantAck {
            direct_media: Some(offer),
            ..decoded_v2_ack
        };
        let ext_ack_bytes = encode_grant_ack(&ext_ack).unwrap();
        assert!(ext_ack_bytes.starts_with(&exact_v2_ack_bytes));
        assert_eq!(decode_grant_ack(&ext_ack_bytes).unwrap(), ext_ack);
        let legacy_parsed_ack: GrantAckV2 = postcard::from_bytes(&ext_ack_bytes).unwrap();
        assert_eq!(legacy_parsed_ack, v2_ack);

        // 3. Unknown versions, empty payloads, and corrupt trailing bytes fail closed.
        assert!(decode_grant_request(&[]).is_err());
        assert!(decode_grant_ack(&[]).is_err());
        assert!(decode_grant_request(&[1, 0, 0]).is_err());
        assert!(decode_grant_request(&[99, 0, 0]).is_err());
        assert!(decode_grant_ack(&[99, 0, 0]).is_err());
        let mut garbage_tail = exact_v2_req_bytes.clone();
        garbage_tail.extend_from_slice(b"NOPE");
        assert!(decode_grant_request(&garbage_tail).is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mixed_version_live_handshake_between_legacy_v2_and_direct_media_peer() {
        use iroh::endpoint::{Builder, presets};
        use std::net::{IpAddr, Ipv4Addr};
        use std::time::Duration;

        let token = "0123456789abcdef0123456789abcdef";
        let now = 1_750_000_000u64;

        async fn bind_loopback_pair() -> (
            iroh::Endpoint,
            iroh::Endpoint,
            iroh::endpoint::Connection,
            iroh::endpoint::Connection,
        ) {
            let server_ep = Builder::new(presets::Minimal)
                .alpns(vec![alpn_for_role(SessionRole::Media).to_vec()])
                .bind_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .unwrap()
                .bind()
                .await
                .unwrap();
            let client_ep = Builder::new(presets::Minimal)
                .bind_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .unwrap()
                .bind()
                .await
                .unwrap();
            let server_addr = server_ep.addr();
            let (c_conn, s_conn) = tokio::time::timeout(Duration::from_secs(5), async {
                let s_fut = async { server_ep.accept().await.unwrap().await.unwrap() };
                let c_fut = async {
                    client_ep
                        .connect(server_addr, alpn_for_role(SessionRole::Media))
                        .await
                        .unwrap()
                };
                tokio::join!(c_fut, s_fut)
            })
            .await
            .unwrap();
            (client_ep, server_ep, c_conn, s_conn)
        }

        // Case A: New client (sending `DirectMediaOffer` trailing extension) <-> legacy v2 server.
        let (c_ep, s_ep, c_conn, s_conn) = bind_loopback_pair().await;
        let c_id = IrohEndpointId::from_iroh(c_ep.id());
        let s_id = IrohEndpointId::from_iroh(s_ep.id());
        let (c_res, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            let client_task = exchange_grant_client(
                &c_conn,
                c_id,
                SessionRole::Media,
                token,
                now,
                now + 300,
                Some(sample_offer()),
            );
            let legacy_server_task = async {
                let (mut send, mut recv) = s_conn.accept_bi().await.unwrap();
                let raw = recv.read_to_end(MAX_GRANT_FRAME_BYTES).await.unwrap();
                let req: GrantRequestV2 = postcard::from_bytes(&raw).unwrap();
                assert_eq!(req.version, GRANT_WIRE_VERSION);
                assert_eq!(req.session_binding_token, token);
                let ekm = export_grant_ekm(&s_conn, SessionRole::Media).unwrap();
                let expected = compute_grant_proof(
                    &ekm,
                    b"client-to-server",
                    GrantRole::Media,
                    token,
                    c_id,
                    s_id,
                    &req.nonce,
                );
                assert_eq!(req.client_proof, expected);
                let server_proof = compute_grant_proof(
                    &ekm,
                    b"server-to-client",
                    GrantRole::Media,
                    token,
                    c_id,
                    s_id,
                    &req.nonce,
                );
                let ack = GrantAckV2 {
                    version: GRANT_WIRE_VERSION,
                    accepted: true,
                    server_proof,
                    reason: None,
                };
                send.write_all(&postcard::to_allocvec(&ack).unwrap())
                    .await
                    .unwrap();
                send.finish().unwrap();
            };
            tokio::join!(client_task, legacy_server_task)
        })
        .await
        .unwrap();
        let (grant, peer_offer) =
            c_res.expect("new client must interoperate with legacy v2 server");
        assert_eq!(grant.peer_endpoint_id, s_id);
        assert_eq!(peer_offer, None);
        c_ep.close().await;
        s_ep.close().await;

        // Case B: Legacy v2 client (no extension) <-> new server (has `DirectMediaOffer`).
        let (c_ep2, s_ep2, c_conn2, s_conn2) = bind_loopback_pair().await;
        let c_id2 = IrohEndpointId::from_iroh(c_ep2.id());
        let s_id2 = IrohEndpointId::from_iroh(s_ep2.id());
        let (c_ack, s_res2) = tokio::time::timeout(Duration::from_secs(5), async {
            let legacy_client_task = async {
                let (mut send, mut recv) = c_conn2.open_bi().await.unwrap();
                let nonce = [0x55u8; 16];
                let ekm = export_grant_ekm(&c_conn2, SessionRole::Media).unwrap();
                let client_proof = compute_grant_proof(
                    &ekm,
                    b"client-to-server",
                    GrantRole::Media,
                    token,
                    c_id2,
                    s_id2,
                    &nonce,
                );
                let req = GrantRequestV2 {
                    version: GRANT_WIRE_VERSION,
                    role: GrantRole::Media,
                    session_binding_token: token.into(),
                    expires_at_unix_secs: now + 300,
                    nonce,
                    client_proof,
                };
                send.write_all(&postcard::to_allocvec(&req).unwrap())
                    .await
                    .unwrap();
                send.finish().unwrap();
                let raw = recv.read_to_end(MAX_GRANT_FRAME_BYTES).await.unwrap();
                let (ack, rem): (GrantAckV2, &[u8]) = postcard::take_from_bytes(&raw).unwrap();
                assert!(
                    rem.is_empty(),
                    "new server must send exact v2 ack to legacy v2 client"
                );
                ack
            };
            let new_server_task = verify_grant_server(
                &s_conn2,
                s_id2,
                SessionRole::Media,
                token,
                Some(c_id2),
                now,
                Some(sample_offer()),
                |_| panic!("legacy v2 client has no direct media offer"),
            );
            tokio::join!(legacy_client_task, new_server_task)
        })
        .await
        .unwrap();
        assert!(c_ack.accepted);
        let (s_grant, s_peer_offer) =
            s_res2.expect("new server must interoperate with legacy v2 client");
        assert_eq!(s_grant.peer_endpoint_id, c_id2);
        assert_eq!(s_peer_offer, None);
        c_ep2.close().await;
        s_ep2.close().await;
    }
}
