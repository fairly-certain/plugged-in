//! Legacy (non-seat) `ctrl_session` ↔ `media_session` pairing without `port + 1` or source-IP
//! matching (ADR-004 `W1-03`).
//!
//! The listener binds its media endpoint on an OS-assigned ephemeral port (or an explicit
//! address) and, once a control session connects, announces it on that control session:
//!
//! ```text
//! MAGIC_MEDI: [b"MEDI" (4B) | media_port (u16 LE) | sid_len (u16 LE) | sid | token (32B)]
//! ```
//!
//! The dialer dials the announced (or explicit) media address and completes a single-use
//! [`MAGIC_BIND`](crate::binding::MAGIC_BIND) proof for [`BindLegRole::Media`], which the
//! listener verifies against a fresh [`SingleUseBindSlot`]. Media sessions are therefore
//! paired cryptographically to the control session that received the announcement, never by
//! `remote_addr().ip()`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use plugged_in_protocol::{SESSION_BINDING_TOKEN_HEX_LEN, is_valid_session_binding_token};
use plugged_in_transport::{PathKind, PeerSession, QuicPeer, SessionRole};
use tokio::time::Instant;

use crate::binding::{
    BIND_RETRANSMIT_INTERVAL, BindLegRole, MAX_BIND_SESSION_ID_LEN, SingleUseBindSlot,
    generate_session_binding_token, send_bind_proof, verify_incoming_bind,
    verify_incoming_bind_deferred,
};

/// Media-port + binding-token announcement sent by the listener on `ctrl_session`.
pub(crate) const MAGIC_MEDI: [u8; 4] = *b"MEDI";
/// Bound on the whole media pairing exchange (announcement → bound media session).
pub(crate) const MEDIA_PAIRING_TIMEOUT: Duration = Duration::from_secs(5);

const MEDI_HDR_LEN: usize = 4 + 2 + 2;

/// Parsed `MAGIC_MEDI` announcement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MediaAnnouncement {
    pub(crate) media_port: u16,
    pub(crate) session_id: String,
    pub(crate) token: String,
}

pub(crate) fn encode_medi(media_port: u16, session_id: &str, token: &str) -> Option<Bytes> {
    let sid = session_id.as_bytes();
    if sid.is_empty()
        || sid.len() > MAX_BIND_SESSION_ID_LEN
        || !is_valid_session_binding_token(token)
    {
        return None;
    }
    let sid_len = u16::try_from(sid.len()).ok()?;
    let mut out = Vec::with_capacity(MEDI_HDR_LEN + sid.len() + SESSION_BINDING_TOKEN_HEX_LEN);
    out.extend_from_slice(&MAGIC_MEDI);
    out.extend_from_slice(&media_port.to_le_bytes());
    out.extend_from_slice(&sid_len.to_le_bytes());
    out.extend_from_slice(sid);
    out.extend_from_slice(token.as_bytes());
    Some(Bytes::from(out))
}

pub(crate) fn decode_medi(buf: &[u8]) -> Option<MediaAnnouncement> {
    if buf.len() < MEDI_HDR_LEN || buf[0..4] != MAGIC_MEDI {
        return None;
    }
    let media_port = u16::from_le_bytes([buf[4], buf[5]]);
    let sid_len = usize::from(u16::from_le_bytes([buf[6], buf[7]]));
    if media_port == 0
        || sid_len == 0
        || sid_len > MAX_BIND_SESSION_ID_LEN
        || buf.len() != MEDI_HDR_LEN + sid_len + SESSION_BINDING_TOKEN_HEX_LEN
    {
        return None;
    }
    let session_id = std::str::from_utf8(&buf[MEDI_HDR_LEN..MEDI_HDR_LEN + sid_len]).ok()?;
    let token = std::str::from_utf8(&buf[MEDI_HDR_LEN + sid_len..]).ok()?;
    if !is_valid_session_binding_token(token) {
        return None;
    }
    Some(MediaAnnouncement {
        media_port,
        session_id: session_id.to_owned(),
        token: token.to_owned(),
    })
}

/// Accept the first session on `peer` that proves `slot`'s token for `leg` before `deadline`.
///
/// Every pending handshake + bind verification runs in its own task so a stalled, stray, or
/// hostile peer can never head-of-line block the genuine dialer; dropping the returned future
/// (or returning) aborts all losing handshakes. Rejected sessions are closed immediately.
pub(crate) async fn accept_bound_leg(
    peer: &QuicPeer,
    leg: BindLegRole,
    slot: Arc<SingleUseBindSlot>,
    deadline: Instant,
) -> Result<PeerSession, String> {
    accept_bound_leg_mode(peer, leg, slot, deadline, false).await
}

/// [`accept_bound_leg`] that only VERIFIES the `MAGIC_BIND` proof (`deferred = true`): no slot
/// bit is consumed and no `MAGIC_BOK` is sent, so the caller can commit `VO` + `VI` together.
pub(crate) async fn accept_bound_leg_mode(
    peer: &QuicPeer,
    leg: BindLegRole,
    slot: Arc<SingleUseBindSlot>,
    deadline: Instant,
    deferred: bool,
) -> Result<PeerSession, String> {
    let mut handshakes: tokio::task::JoinSet<Option<PeerSession>> = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = tokio::time::sleep_until(deadline) => {
                return Err(format!("{leg} leg: no bound session before deadline"));
            }
            Some(joined) = handshakes.join_next(), if !handshakes.is_empty() => {
                if let Ok(Some(session)) = joined {
                    return Ok(session);
                }
            }
            incoming = peer.accept_incoming() => {
                let Some(incoming) = incoming else {
                    return Err(format!("{leg} listener closed"));
                };
                let slot = Arc::clone(&slot);
                handshakes.spawn(async move {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    let session = tokio::time::timeout(remaining, incoming).await.ok()?.ok()?;
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if deferred {
                        verify_incoming_bind_deferred(&session, leg, &slot, remaining)
                            .await
                            .ok()?;
                    } else {
                        verify_incoming_bind(&session, leg, &slot, remaining).await.ok()?;
                    }
                    Some(session)
                });
            }
        }
    }
}

/// Listener side: announce the media endpoint + a fresh single-use token on `ctrl_session`
/// (retransmitting every 40 ms) and accept the first media session on `media_peer` that
/// proves the token for [`BindLegRole::Media`]. Never pairs by source IP.
pub(crate) async fn listener_pair_media(
    ctrl_session: &PeerSession,
    media_peer: &QuicPeer,
    timeout: Duration,
) -> Result<PeerSession, String> {
    let media_port = media_peer
        .local_addr()
        .map_err(|e| format!("media listener local_addr failed: {e}"))?
        .port();
    let token = generate_session_binding_token()?;
    let session_id = format!("medi-{}", &generate_session_binding_token()?[..16]);
    let slot =
        Arc::new(SingleUseBindSlot::new(session_id.clone(), &token).map_err(|e| e.to_string())?);
    let announce = encode_medi(media_port, &session_id, &token)
        .ok_or_else(|| "failed to encode MAGIC_MEDI announcement".to_owned())?;

    let deadline = Instant::now() + timeout;
    let accept = accept_bound_leg(media_peer, BindLegRole::Media, slot, deadline);
    tokio::pin!(accept);
    let mut retransmit = tokio::time::interval(BIND_RETRANSMIT_INTERVAL);
    retransmit.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            res = &mut accept => return res,
            () = ctrl_session.closed() => {
                return Err("control session closed during media pairing".into());
            }
            _ = retransmit.tick() => {
                let _ = ctrl_session.send_raw_datagram(announce.clone());
            }
        }
    }
}

/// Dialer side: wait for `MAGIC_MEDI` on `ctrl_session`, dial the announced media port on the
/// control target's IP (or `explicit_media_target` when configured), and complete the
/// single-use `MAGIC_BIND` proof for [`BindLegRole::Media`].
pub(crate) async fn dialer_pair_media(
    ctrl_session: &PeerSession,
    media_peer: &QuicPeer,
    ctrl_target: SocketAddr,
    explicit_media_target: Option<SocketAddr>,
    path: PathKind,
    timeout: Duration,
) -> Result<PeerSession, String> {
    let deadline = Instant::now() + timeout;
    let announcement = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(remaining, ctrl_session.recv_raw_datagram()).await {
            Ok(Ok(d)) => {
                if let Some(a) = decode_medi(&d) {
                    break a;
                }
            }
            Ok(Err(e)) => return Err(format!("control session closed before MAGIC_MEDI: {e}")),
            Err(_) => return Err("no MAGIC_MEDI media announcement received".into()),
        }
    };
    let media_target = explicit_media_target
        .unwrap_or_else(|| SocketAddr::new(ctrl_target.ip(), announcement.media_port));
    let remaining = deadline.saturating_duration_since(Instant::now());
    let media_session = tokio::time::timeout(
        remaining,
        media_peer.connect_with_role(media_target, path, SessionRole::Media),
    )
    .await
    .map_err(|_| format!("media connect to {media_target} timed out"))?
    .map_err(|e| format!("media connect to {media_target} failed: {e}"))?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    send_bind_proof(
        &media_session,
        &announcement.session_id,
        BindLegRole::Media,
        &announcement.token,
        remaining,
    )
    .await?;
    Ok(media_session)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn medi_roundtrip_and_strict_decode() {
        let token = generate_session_binding_token().expect("token");
        let pkt = encode_medi(41_234, "medi-abc", &token).expect("encode");
        let parsed = decode_medi(&pkt).expect("decode");
        assert_eq!(parsed.media_port, 41_234);
        assert_eq!(parsed.session_id, "medi-abc");
        assert_eq!(parsed.token, token);
        assert!(decode_medi(&pkt[..pkt.len() - 1]).is_none());
        assert!(encode_medi(1, "", &token).is_none());
        assert!(encode_medi(1, "x", "NOTHEX").is_none());
        let zero_port = encode_medi(0, "medi-abc", &token).expect("encode");
        assert!(decode_medi(&zero_port).is_none());
    }
}
