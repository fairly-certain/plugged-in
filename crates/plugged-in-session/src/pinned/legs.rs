//! Dial / accept + single-use `MAGIC_BIND` proof for one pinned screen-session leg.

use std::collections::VecDeque;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use plugged_in_platform::{InterfaceAddr, NetworkCoordinator};
use plugged_in_transport::{
    NodeId, PathKind, PeerSession, QuicPeer, SessionRole, TailscaleLanProximityHint,
    TransportError, discover_tailscale, expand_dial_candidates, is_link_local_socket_addr,
};
use tokio::time::Instant;

use super::{PINNED_HAPPY_EYEBALLS_HEADSTART, PINNED_LINK_LOCAL_HEADSTART};
use crate::binding::{BindLegRole, SingleUseBindSlot, send_bind_proof};
use crate::pairing::accept_bound_leg;

/// Bounded lookup budget for the best-effort Tailscale `CurAddr` scheduling hint.
const TAILSCALE_HINT_TIMEOUT: Duration = Duration::from_millis(120);

/// Bounded reverse-dial retry schedule (ADR-004 §2): `0, 75, 200, 500, 1000 ms` then every 1 s.
const DIAL_RETRY_BACKOFF_MS: [u64; 5] = [0, 75, 200, 500, 1000];

/// Local LAN IPv6 interface indices used to scope `fe80::/10` candidates, from `network` or
/// the process-global [`NetworkCoordinator::system`].
///
/// Only enumerates interfaces when a link-local candidate is actually present.
pub(crate) fn local_scope_ids_for(
    candidates: &[(SocketAddr, PathKind)],
    network: Option<&Arc<NetworkCoordinator>>,
) -> Vec<u32> {
    if !candidates
        .iter()
        .any(|(addr, _)| is_link_local_socket_addr(*addr))
    {
        return Vec::new();
    }
    network.map_or_else(
        || NetworkCoordinator::system().active_lan_ipv6_scope_ids(),
        |n| n.active_lan_ipv6_scope_ids(),
    )
}

type PinnedDialFuture<'a> = Pin<
    Box<
        dyn Future<Output = (SocketAddr, PathKind, Result<PeerSession, TransportError>)>
            + Send
            + 'a,
    >,
>;

/// A /24 mismatch is a scheduling hint only. Keep the normal delay without
/// IPv4 evidence on both sides, or if any local LAN could reach a peer directly.
fn off_subnet(routable: &[(SocketAddr, PathKind)], interfaces: &[InterfaceAddr]) -> bool {
    let mut compared = false;
    for interface in interfaces.iter().filter(|i| i.is_active_lan()) {
        let std::net::IpAddr::V4(local) = interface.ip else {
            continue;
        };
        for &(addr, _) in routable {
            if let SocketAddr::V4(remote) = addr {
                if remote.ip().is_loopback() || local.octets()[..3] == remote.ip().octets()[..3] {
                    return false;
                }
                compared = true;
            }
        }
    }
    compared
}

/// Split an already expanded, ranked dial list into staggered Happy-Eyeballs waves.
///
/// 1. routable [`PathKind::DirectLan`] (IPv4, IPv6 ULA/GUA, loopback) starts at once;
/// 2. locally scoped `fe80::/10` `DirectLan` starts [`PINNED_LINK_LOCAL_HEADSTART`] later, or
///    at once when there is no routable LAN candidate;
/// 3. [`PathKind::Tailscale`] starts [`PINNED_HAPPY_EYEBALLS_HEADSTART`] after the first wave.
///
/// On an IPv4 /24 mismatch, poll all candidates in the first wave. This removes
/// the WAN fallback timer while keeping LAN first on simultaneous success.
/// A later wave also starts as soon as every attempt already in flight has failed. Returns
/// `(start offset, candidates)` for every non-empty wave, in start order.
#[cfg(test)]
pub(crate) fn pinned_dial_waves(
    candidates: &[(SocketAddr, PathKind)],
    interfaces: &[InterfaceAddr],
) -> Vec<(Duration, Vec<(SocketAddr, PathKind)>)> {
    pinned_dial_waves_with_hint(candidates, interfaces, TailscaleLanProximityHint::Unknown)
}

/// Like [`pinned_dial_waves`], incorporating a best-effort [`TailscaleLanProximityHint`]:
///
/// - [`TailscaleLanProximityHint::DifferentNat`] collapses the Tailscale stagger to `0 ms` even
///   when both hosts share a colliding RFC 1918 `/24` (e.g. `192.168.0.x` on two separate home
///   routers or `172.28.0.x` bridges), while keeping Direct LAN candidates ahead in wave 0.
/// - [`TailscaleLanProximityHint::SameLan`] promotes any `DirectLan` candidate matching
///   `direct_ip` to slot 0 of wave 0.
pub(crate) fn pinned_dial_waves_with_hint(
    candidates: &[(SocketAddr, PathKind)],
    interfaces: &[InterfaceAddr],
    hint: TailscaleLanProximityHint,
) -> Vec<(Duration, Vec<(SocketAddr, PathKind)>)> {
    let mut routable = Vec::new();
    let mut link_local = Vec::new();
    let mut tailscale = Vec::new();
    for &(addr, path) in candidates {
        match path {
            PathKind::Tailscale => tailscale.push((addr, path)),
            PathKind::DirectLan if is_link_local_socket_addr(addr) => link_local.push((addr, path)),
            PathKind::DirectLan => routable.push((addr, path)),
        }
    }
    if let TailscaleLanProximityHint::SameLan { direct_ip } = hint {
        if let Some(pos) = routable.iter().position(|(a, _)| a.ip() == direct_ip) {
            let promoted = routable.remove(pos);
            routable.insert(0, promoted);
        } else if let Some(pos) = link_local.iter().position(|(a, _)| a.ip() == direct_ip) {
            let promoted = link_local.remove(pos);
            link_local.insert(0, promoted);
        }
    }
    if !tailscale.is_empty()
        && (hint == TailscaleLanProximityHint::DifferentNat || off_subnet(&routable, interfaces))
    {
        // A single wave avoids an extra timer wake. A /24 mismatch or WAN CurAddr hint does not
        // rule out routed LAN or IPv6 reachability. Still race every address with LAN first.
        routable.extend(link_local);
        routable.extend(tailscale);
        return vec![(Duration::ZERO, routable)];
    }
    let link_local_at = if routable.is_empty() {
        Duration::ZERO
    } else {
        PINNED_LINK_LOCAL_HEADSTART
    };
    let tailscale_at = if routable.is_empty() && link_local.is_empty() {
        Duration::ZERO
    } else {
        PINNED_HAPPY_EYEBALLS_HEADSTART
    };
    [
        (Duration::ZERO, routable),
        (link_local_at, link_local),
        (tailscale_at, tailscale),
    ]
    .into_iter()
    .filter(|(_, wave)| !wave.is_empty())
    .collect()
}

async fn lookup_tailscale_proximity_hint(
    dialable: &[(SocketAddr, PathKind)],
    interfaces: &[InterfaceAddr],
) -> TailscaleLanProximityHint {
    let Some((ts_addr, _)) = dialable.iter().find(|(_, p)| *p == PathKind::Tailscale) else {
        return TailscaleLanProximityHint::Unknown;
    };
    if !dialable.iter().any(|(_, p)| *p == PathKind::DirectLan) {
        return TailscaleLanProximityHint::Unknown;
    }
    match tokio::time::timeout(TAILSCALE_HINT_TIMEOUT, discover_tailscale()).await {
        Ok(Ok(status)) => status.lan_proximity_hint_for_peer(ts_addr.ip(), interfaces),
        Ok(Err(_)) | Err(_) => TailscaleLanProximityHint::Unknown,
    }
}

async fn dial_pinned_happy_eyeballs(
    peer: &QuicPeer,
    candidates: &[(SocketAddr, PathKind)],
    role: SessionRole,
    expected_peer: NodeId,
    interfaces: &[InterfaceAddr],
    hint: TailscaleLanProximityHint,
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

    let make_fut = |addr: SocketAddr, path: PathKind| -> PinnedDialFuture<'_> {
        Box::pin(async move {
            let res = peer
                .connect_pinned_with_role(addr, path, role, expected_peer)
                .await;
            (addr, path, res)
        })
    };

    let started = Instant::now();
    let mut pending: VecDeque<(Duration, Vec<(SocketAddr, PathKind)>)> =
        pinned_dial_waves_with_hint(candidates, interfaces, hint).into();
    let mut active: Vec<PinnedDialFuture<'_>> = Vec::new();
    let mut last_err: Option<TransportError> = None;

    loop {
        // Start the next wave early once every in-flight attempt has failed.
        if active.is_empty() {
            let Some((_, wave)) = pending.pop_front() else {
                return Err(last_err.unwrap_or_else(|| {
                    TransportError::Config("all pinned screen dial candidates failed".into())
                }));
            };
            active.extend(wave.into_iter().map(|(a, p)| make_fut(a, p)));
        }
        let next_wave_at = pending.front().map(|(at, _)| started + *at);

        let poll_next = std::future::poll_fn(|cx| {
            for idx in 0..active.len() {
                if let std::task::Poll::Ready((addr, path, res)) = active[idx].as_mut().poll(cx) {
                    // Preserve LAN priority if multiple attempts are ready on the next poll.
                    let _completed = active.remove(idx);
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
            () = sleep_until_opt(next_wave_at) => {
                if let Some((_, wave)) = pending.pop_front() {
                    active.extend(wave.into_iter().map(|(a, p)| make_fut(a, p)));
                }
            }
        }
    }
}

/// Sleep until `at`, or forever when `None`.
async fn sleep_until_opt(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// Dial one pinned leg (staggered three-wave Happy-Eyeballs, bounded retry backoff for
/// reverse-dial races against a not-yet-armed listener) and complete the single-use
/// `MAGIC_BIND` proof for `leg` before returning the bound session.
///
/// Every incoming IPv6 `scope_id` is discarded, and each `fe80::/10` candidate is re-scoped
/// once per active local LAN IPv6 interface (from [`NetworkCoordinator::system`]); see
/// [`dial_pinned_leg_with_scope_ids`]. Bind-proof rejection is never retried.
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
    let scope_ids = local_scope_ids_for(candidates, None);
    dial_pinned_leg_with_scope_ids(
        peer,
        candidates,
        role,
        expected_peer,
        session_id,
        leg,
        token,
        deadline,
        &scope_ids,
    )
    .await
}

/// [`dial_pinned_leg`] with explicit local LAN IPv6 interface indices.
///
/// Candidates go through [`expand_dial_candidates`]: `port == 0` and addresses the endpoint's
/// socket family cannot reach are dropped, any foreign `scope_id` is stripped, and each
/// `fe80::/10` candidate is expanded once per non-zero index in `local_scope_ids` (dropped when
/// there is none). Ranking is routable LAN, then scoped link-local, then Tailscale.
#[allow(clippy::too_many_arguments)]
pub async fn dial_pinned_leg_with_scope_ids(
    peer: &QuicPeer,
    candidates: &[(SocketAddr, PathKind)],
    role: SessionRole,
    expected_peer: NodeId,
    session_id: &str,
    leg: BindLegRole,
    token: &str,
    deadline: Duration,
    local_scope_ids: &[u32],
) -> Result<(PeerSession, SocketAddr, PathKind), String> {
    let dialable = expand_dial_candidates(candidates, Some(peer.socket_family()), local_scope_ids);
    if dialable.is_empty() {
        return Err(format!("{leg} leg: no dialable candidates"));
    }
    let deadline_at = Instant::now() + deadline;
    // Snapshot once per mixed leg, never for a single transport or on retries.
    let interfaces = if dialable.iter().any(|(_, p)| *p == PathKind::Tailscale)
        && dialable.iter().any(|(_, p)| *p == PathKind::DirectLan)
    {
        NetworkCoordinator::system()
            .snapshot_interfaces()
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let proximity_hint = lookup_tailscale_proximity_hint(&dialable, &interfaces).await;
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
            dial_pinned_happy_eyeballs(
                peer,
                &dialable,
                role,
                expected_peer,
                &interfaces,
                proximity_hint,
            ),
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
    if leg == BindLegRole::Media {
        plugged_in_media::prewarm_platform_encoder_async();
    }
    accept_bound_leg(peer, leg, slot, Instant::now() + deadline).await
}

#[cfg(test)]
mod hint_tests {
    use super::*;

    fn lan_iface(ip: &str) -> InterfaceAddr {
        InterfaceAddr {
            if_name: "wlp2s0".into(),
            if_index: 3,
            ip: ip.parse().unwrap(),
            is_up: true,
            is_running: true,
            is_loopback: false,
            is_point_to_point: false,
            is_tunnel_or_virtual: false,
        }
    }

    #[test]
    fn different_nat_hint_collapses_stagger_even_on_rfc1918_collision() {
        let local = [lan_iface("192.168.0.65")];
        let candidates = [
            ("192.168.0.12:9000".parse().unwrap(), PathKind::DirectLan),
            ("100.64.0.3:9000".parse().unwrap(), PathKind::Tailscale),
        ];
        // Without hint, same /24 keeps Tailscale staggered.
        let baseline = pinned_dial_waves_with_hint(
            &candidates,
            &local,
            TailscaleLanProximityHint::Unknown,
        );
        assert_eq!(baseline.len(), 2);
        assert_eq!(baseline[1].0, PINNED_HAPPY_EYEBALLS_HEADSTART);

        // With DifferentNat hint, both race in wave 0 (0 ms stagger) while keeping LAN first.
        let collapsed = pinned_dial_waves_with_hint(
            &candidates,
            &local,
            TailscaleLanProximityHint::DifferentNat,
        );
        assert_eq!(collapsed.len(), 1);
        assert_eq!(collapsed[0].0, Duration::ZERO);
        assert_eq!(collapsed[0].1[0].1, PathKind::DirectLan);
        assert_eq!(collapsed[0].1[1].1, PathKind::Tailscale);
    }

    #[test]
    fn same_lan_hint_promotes_matching_cur_addr_to_slot_zero() {
        let local = [lan_iface("192.168.0.65")];
        let candidates = [
            ("10.0.0.5:9000".parse().unwrap(), PathKind::DirectLan),
            ("192.168.0.12:9000".parse().unwrap(), PathKind::DirectLan),
            ("100.64.0.2:9000".parse().unwrap(), PathKind::Tailscale),
        ];
        let waves = pinned_dial_waves_with_hint(
            &candidates,
            &local,
            TailscaleLanProximityHint::SameLan {
                direct_ip: "192.168.0.12".parse().unwrap(),
            },
        );
        assert_eq!(waves[0].0, Duration::ZERO);
        assert_eq!(waves[0].1[0].0, "192.168.0.12:9000".parse().unwrap());
    }
}
