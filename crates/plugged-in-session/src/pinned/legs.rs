//! Dial / accept + single-use `MAGIC_BIND` proof for one pinned screen-session leg.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use plugged_in_transport::{NodeId, PathKind, PeerSession, QuicPeer, SessionRole, TransportError};
use tokio::time::Instant;

use super::PINNED_HAPPY_EYEBALLS_HEADSTART;
use crate::binding::{BindLegRole, SingleUseBindSlot, send_bind_proof};
use crate::pairing::accept_bound_leg;

/// Bounded reverse-dial retry schedule (ADR-004 §2): `0, 75, 200, 500, 1000 ms` then every 1 s.
const DIAL_RETRY_BACKOFF_MS: [u64; 5] = [0, 75, 200, 500, 1000];

/// Returns `true` for IPv6 link-local `fe80::/10` candidates without a local scope id.
///
/// `SocketAddr` JSON omits `scope_id`, and a remote interface index is meaningless locally, so
/// such candidates are not dialable as-is; they are skipped (never panicking).
pub(crate) fn is_unscoped_link_local(addr: SocketAddr) -> bool {
    match addr {
        SocketAddr::V6(v6) => (v6.ip().segments()[0] & 0xffc0) == 0xfe80 && v6.scope_id() == 0,
        SocketAddr::V4(_) => false,
    }
}

type PinnedDialFuture<'a> = Pin<
    Box<
        dyn Future<Output = (SocketAddr, PathKind, Result<PeerSession, TransportError>)>
            + Send
            + 'a,
    >,
>;

async fn dial_pinned_happy_eyeballs(
    peer: &QuicPeer,
    candidates: &[(SocketAddr, PathKind)],
    role: SessionRole,
    expected_peer: NodeId,
) -> Result<(PeerSession, SocketAddr, PathKind), TransportError> {
    if candidates.is_empty() {
        return Err(TransportError::Config(
            "no dialable pinned screen candidates".into(),
        ));
    }
    if candidates.len() == 1 {
        let (addr, path) = candidates[0];
        let sess = peer
            .connect_pinned_with_role(addr, path, role, expected_peer)
            .await?;
        return Ok((sess, addr, path));
    }

    let has_lan = candidates.iter().any(|(_, p)| *p == PathKind::DirectLan);
    let has_ts = candidates.iter().any(|(_, p)| *p == PathKind::Tailscale);
    let (wave_a, mut wave_b): (Vec<_>, Vec<_>) = if has_lan && has_ts {
        candidates
            .iter()
            .copied()
            .partition(|(_, p)| *p == PathKind::DirectLan)
    } else {
        (vec![candidates[0]], candidates[1..].to_vec())
    };

    let make_fut = |addr: SocketAddr, path: PathKind| -> PinnedDialFuture<'_> {
        Box::pin(async move {
            let res = peer
                .connect_pinned_with_role(addr, path, role, expected_peer)
                .await;
            (addr, path, res)
        })
    };

    let mut active: Vec<PinnedDialFuture<'_>> =
        wave_a.into_iter().map(|(a, p)| make_fut(a, p)).collect();
    let mut last_err: Option<TransportError> = None;
    let stagger = tokio::time::sleep(PINNED_HAPPY_EYEBALLS_HEADSTART);
    tokio::pin!(stagger);

    loop {
        if active.is_empty() {
            if wave_b.is_empty() {
                return Err(last_err.unwrap_or_else(|| {
                    TransportError::Config("all pinned screen dial candidates failed".into())
                }));
            }
            for (a, p) in wave_b.drain(..) {
                active.push(make_fut(a, p));
            }
        }

        let poll_next = std::future::poll_fn(|cx| {
            for idx in 0..active.len() {
                if let std::task::Poll::Ready((addr, path, res)) = active[idx].as_mut().poll(cx) {
                    let _completed = active.swap_remove(idx);
                    return std::task::Poll::Ready(res.map(|s| (s, addr, path)));
                }
            }
            std::task::Poll::Pending
        });

        tokio::select! {
            biased;
            res = poll_next => match res {
                Ok(winner) => {
                    // Cancel every losing leg immediately.
                    drop(active);
                    return Ok(winner);
                }
                Err(e) => last_err = Some(e),
            },
            () = &mut stagger, if !wave_b.is_empty() => {
                for (a, p) in wave_b.drain(..) {
                    active.push(make_fut(a, p));
                }
            }
        }
    }
}

/// Dial one pinned leg (Happy-Eyeballs with a 120 ms LAN headstart, bounded retry backoff for
/// reverse-dial races against a not-yet-armed listener) and complete the single-use
/// `MAGIC_BIND` proof for `leg` before returning the bound session.
///
/// Unscoped IPv6 `fe80::/10` candidates are skipped. Bind-proof rejection is never retried.
#[allow(clippy::too_many_arguments)]
pub async fn dial_pinned_leg(
    peer: &QuicPeer,
    candidates: &[(SocketAddr, PathKind)],
    role: SessionRole,
    expected_peer: NodeId,
    session_id: &str,
    leg: BindLegRole,
    token: &str,
    deadline: Duration,
) -> Result<(PeerSession, SocketAddr, PathKind), String> {
    let dialable: Vec<(SocketAddr, PathKind)> = candidates
        .iter()
        .copied()
        .filter(|(addr, _)| !is_unscoped_link_local(*addr) && addr.port() != 0)
        .collect();
    if dialable.is_empty() {
        return Err(format!("{leg} leg: no dialable candidates"));
    }
    let deadline_at = Instant::now() + deadline;
    let mut attempt = 0usize;
    let (session, addr, path) = loop {
        let backoff = DIAL_RETRY_BACKOFF_MS.get(attempt).copied().unwrap_or(1000);
        if backoff > 0 {
            let wake = Instant::now() + Duration::from_millis(backoff);
            if wake >= deadline_at {
                return Err(format!("{leg} leg dial deadline exceeded"));
            }
            tokio::time::sleep_until(wake).await;
        }
        attempt += 1;
        let remaining = deadline_at.saturating_duration_since(Instant::now());
        match tokio::time::timeout(
            remaining,
            dial_pinned_happy_eyeballs(peer, &dialable, role, expected_peer),
        )
        .await
        {
            Ok(Ok(won)) => break won,
            Ok(Err(e)) => {
                if Instant::now() >= deadline_at {
                    return Err(format!("{leg} leg dial failed: {e}"));
                }
            }
            Err(_) => return Err(format!("{leg} leg dial timed out")),
        }
    };
    let remaining = deadline_at.saturating_duration_since(Instant::now());
    send_bind_proof(&session, session_id, leg, token, remaining).await?;
    Ok((session, addr, path))
}

/// Accept one pinned leg on `peer` and verify its single-use `MAGIC_BIND` proof against
/// `slot` (concurrent handshakes so a bad peer cannot head-of-line block the real dialer).
pub async fn accept_pinned_leg(
    peer: &QuicPeer,
    leg: BindLegRole,
    slot: Arc<SingleUseBindSlot>,
    deadline: Duration,
) -> Result<PeerSession, String> {
    accept_bound_leg(peer, leg, slot, Instant::now() + deadline).await
}
