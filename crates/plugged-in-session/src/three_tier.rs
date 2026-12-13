//! 3-tier Happy-Eyeballs media transport (`G3`): Tier 1 `DirectLan` `quinn`, Tier 2
//! `Tailscale` `quinn`, Tier 3 sovereign `iroh` ([`crate::LegPair::Iroh`]).
//!
//! Viewer dial schedule:
//! - Tier 1 at `t = 0 ms` (when `DirectLan` candidates exist);
//! - Tier 2 at `t = +30 ms` (`+15 ms` on an IPv4 `/24` mismatch, or `0 ms` when Tier 1 is empty);
//! - Tier 3 at `t = +250 ms` (or `0 ms` when Tiers 1 & 2 are empty).
//!
//! Tiers 1 and 2 run inside the existing per-leg `quinn` Happy-Eyeballs waves
//! ([`crate::dial_pinned_leg_with_scope_ids`]); Tier 3 races them as one atomic `VO` + `VI`
//! pair. Both sides share ONE [`SingleUseBindSlot`] per `session_binding_token`: `quinn` legs
//! verify separately then commit both bits atomically, as does `iroh`
//! ([`SingleUseBindSlot::verify_and_consume_pair`]), so a token consumed on one tier can never
//! be replayed on another and a session can never be split across tiers.

use std::time::Duration;

use plugged_in_transport::PathKind;

/// Tier 2 (`Tailscale`) headstart behind Tier 1.
pub const TIER2_HEADSTART: Duration = Duration::from_millis(30);
/// Tier 3 (`iroh`) headstart behind Tier 1.
pub const TIER3_HEADSTART: Duration = Duration::from_millis(250);
/// Tier 3 commit request (`VO`), written by the dialer on a dedicated bidirectional QUIC
/// stream right after the `SessionGrant` on both legs.
pub const MAGIC_TIER3_REQ: [u8; 4] = *b"T3RQ";
/// Tier 3 acceptance acknowledgement (`VO`), written by the acceptor on the same reliable
/// stream after it consumed the shared bind slot, so the dialer never adopts a tier the
/// acceptor rejected. Being a stream byte (not a datagram), one lost packet on a lossy relay
/// is retransmitted by QUIC instead of failing Tier 3 setup.
pub const MAGIC_TIER3_OK: [u8; 4] = *b"T3OK";

/// Start offsets of each non-empty tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ThreeTierSchedule {
    pub tier1_at: Option<Duration>,
    pub tier2_at: Option<Duration>,
    pub tier3_at: Option<Duration>,
}

/// Base schedule by candidate class. The per-leg race can halve the Tier 2
/// delay on a /24 mismatch or advance a wave once earlier attempts fail.
#[must_use]
pub fn three_tier_schedule(
    has_lan: bool,
    has_tailscale: bool,
    has_iroh: bool,
) -> ThreeTierSchedule {
    ThreeTierSchedule {
        tier1_at: has_lan.then_some(Duration::ZERO),
        tier2_at: has_tailscale.then_some(if has_lan {
            TIER2_HEADSTART
        } else {
            Duration::ZERO
        }),
        tier3_at: has_iroh.then_some(if has_lan || has_tailscale {
            TIER3_HEADSTART
        } else {
            Duration::ZERO
        }),
    }
}

/// Schedule for a ranked `quinn` candidate list plus an optional `iroh` grant block.
#[must_use]
pub fn schedule_for_candidates(
    candidates: &[(std::net::SocketAddr, PathKind)],
    has_iroh: bool,
) -> ThreeTierSchedule {
    let has_lan = candidates.iter().any(|(_, p)| *p == PathKind::DirectLan);
    let has_ts = candidates.iter().any(|(_, p)| *p == PathKind::Tailscale);
    three_tier_schedule(has_lan, has_ts, has_iroh)
}

#[cfg(feature = "iroh-wan")]
pub use iroh_tier::*;

#[cfg(feature = "iroh-wan")]
mod iroh_tier {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    use plugged_in_transport::{NodeId, PathKind, PeerSession, QuicPeer};
    use plugged_in_transport_iroh::{IrohDualRig, IrohDualSession, IrohEndpointId, IrohPeerTicket};
    use tokio::time::Instant;

    use super::{MAGIC_TIER3_OK, MAGIC_TIER3_REQ, schedule_for_candidates};
    use crate::binding::{BindLegRole, SingleUseBindSlot, acknowledge_bind};
    use crate::leg_pair::LegPair;
    use crate::pairing::accept_bound_leg_mode;
    use crate::pinned::dial_pinned_leg_with_scope_ids;

    fn now_unix_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    /// Tier 1/2 `quinn` half of a 3-tier dial.
    pub struct QuinnTierDial<'a> {
        pub control_peer: &'a QuicPeer,
        pub media_peer: &'a QuicPeer,
        pub control_candidates: &'a [(SocketAddr, PathKind)],
        pub media_candidates: &'a [(SocketAddr, PathKind)],
        pub expected_control: NodeId,
        pub expected_media: NodeId,
        pub local_scope_ids: &'a [u32],
    }

    /// Tier 3 `iroh` half of a 3-tier dial.
    pub struct IrohTierDial<'a> {
        pub rig: &'a IrohDualRig,
        pub ticket: IrohPeerTicket,
    }

    /// Viewer-side 3-tier dial (`ViewerDialsHost`).
    pub struct ThreeTierDial<'a> {
        pub quinn: Option<QuinnTierDial<'a>>,
        pub iroh: Option<IrohTierDial<'a>>,
        pub session_id: &'a str,
        pub token: &'a str,
        pub deadline: Duration,
    }

    async fn dial_quinn_pair(
        q: &QuinnTierDial<'_>,
        session_id: &str,
        token: &str,
        deadline: Duration,
    ) -> Result<LegPair, String> {
        let (control, media) = tokio::try_join!(
            dial_pinned_leg_with_scope_ids(
                q.control_peer,
                q.control_candidates,
                plugged_in_transport::SessionRole::Input,
                q.expected_control,
                session_id,
                BindLegRole::Control,
                token,
                deadline,
                q.local_scope_ids,
            ),
            dial_pinned_leg_with_scope_ids(
                q.media_peer,
                q.media_candidates,
                plugged_in_transport::SessionRole::Media,
                q.expected_media,
                session_id,
                BindLegRole::Media,
                token,
                deadline,
                q.local_scope_ids,
            ),
        )?;
        Ok(LegPair::Quinn {
            control: control.0,
            media: media.0,
        })
    }

    async fn dial_iroh_pair(
        i: &IrohTierDial<'_>,
        start_at: Instant,
        deadline: Duration,
    ) -> Result<LegPair, String> {
        if start_at > Instant::now() {
            tokio::time::sleep_until(start_at).await;
        }
        let started = Instant::now();
        let dual = i
            .rig
            .connect_ticket(&i.ticket, now_unix_secs())
            .await
            .map_err(|e| format!("tier3 iroh dial: {e}"))?;
        // Reliable commit handshake on a `VO` bidirectional stream: the acceptor answers
        // `T3OK` only after it consumed the shared bind slot for BOTH legs.
        let remaining = deadline.saturating_sub(started.elapsed());
        let ack = tokio::time::timeout(
            remaining,
            dual.vo_input
                .request_commit(MAGIC_TIER3_REQ, MAGIC_TIER3_OK),
        )
        .await;
        match ack {
            Ok(Ok(())) => Ok(LegPair::Iroh(dual)),
            Ok(Err(e)) => {
                dual.close();
                Err(format!("tier3 iroh rejected by acceptor: {e}"))
            }
            Err(_) => {
                dual.close();
                Err("tier3 iroh acknowledgement timed out".into())
            }
        }
    }

    /// Race Tier 1/2 `quinn` against Tier 3 `iroh` on the 3-tier schedule; the first tier
    /// to establish BOTH legs wins and every losing attempt is cancelled.
    pub async fn dial_three_tier(d: ThreeTierDial<'_>) -> Result<LegPair, String> {
        let start_at = iroh_start_at(d.quinn.as_ref());
        let iroh_fut = async {
            match d.iroh.as_ref() {
                Some(i) => dial_iroh_pair(i, start_at, d.deadline).await,
                None => Err("no tier3 iroh grant".to_owned()),
            }
        };
        race_dials(
            d.quinn.as_ref(),
            iroh_fut,
            d.session_id,
            d.token,
            d.deadline,
        )
        .await
    }

    fn iroh_start_at(quinn: Option<&QuinnTierDial<'_>>) -> Instant {
        let candidates = quinn
            .filter(|q| !q.media_candidates.is_empty())
            .map_or(&[][..], |q| q.control_candidates);
        Instant::now()
            + schedule_for_candidates(candidates, true)
                .tier3_at
                .unwrap_or_default()
    }

    async fn race_dials(
        quinn: Option<&QuinnTierDial<'_>>,
        iroh: impl Future<Output = Result<LegPair, String>>,
        session_id: &str,
        token: &str,
        deadline: Duration,
    ) -> Result<LegPair, String> {
        let quinn_fut = async {
            match quinn {
                Some(q) => dial_quinn_pair(q, session_id, token, deadline).await,
                None => Err("no tier1/2 quinn candidates".to_owned()),
            }
        };
        race_first_ok(quinn_fut, iroh, deadline).await
    }

    /// The caller validates the grant first. Only binding is speculative. Start
    /// the headstart clock before binding, so a slow bind never adds another 250 ms.
    pub(crate) async fn dial_with_iroh_prep(
        quinn: Option<QuinnTierDial<'_>>,
        prepare: impl Future<Output = Result<IrohDualRig, plugged_in_transport::TransportError>>,
        ticket: IrohPeerTicket,
        session_id: &str,
        token: &str,
        deadline: Duration,
    ) -> Result<(LegPair, Option<IrohDualRig>), String> {
        let start_at = iroh_start_at(quinn.as_ref());
        // Keep ownership outside the race so that dropping the losing dial
        // cancels a pending bind or lets us close an already bound rig.
        let mut prepared = None;
        let iroh = async {
            let rig = prepared.insert(
                prepare
                    .await
                    .map_err(|e| format!("tier3 iroh rig bind: {e}"))?,
            );
            dial_iroh_pair(&IrohTierDial { rig, ticket }, start_at, deadline).await
        };
        let result = race_dials(quinn.as_ref(), iroh, session_id, token, deadline).await;
        if result.as_ref().is_ok_and(LegPair::is_iroh) {
            return result.map(|pair| (pair, prepared));
        }
        if let Some(rig) = prepared {
            rig.close().await;
        }
        result.map(|pair| (pair, None))
    }

    #[cfg(test)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn iroh_only_prepares_immediately_and_returns_the_live_rig() {
        use plugged_in_transport_iroh::IrohDualRigConfig;

        let sid = "scr-iroh-only-prep";
        let token = crate::generate_session_binding_token().unwrap();
        let slot = Arc::new(SingleUseBindSlot::new(sid, &token).unwrap());
        let host = IrohDualRig::bind(IrohDualRigConfig::loopback_direct())
            .await
            .unwrap();
        let ticket = host
            .issue_ticket(token.clone(), now_unix_secs(), 60)
            .unwrap();
        let deadline = Duration::from_secs(10);
        assert!(iroh_start_at(None) <= Instant::now());
        let (accepted, dialed) = tokio::join!(
            accept_iroh_tier(&host, Arc::clone(&slot), &token, None, None, deadline),
            dial_with_iroh_prep(
                None,
                IrohDualRig::bind(IrohDualRigConfig::loopback_direct()),
                ticket,
                sid,
                &token,
                deadline,
            ),
        );
        let host_pair = accepted.unwrap();
        let (viewer_pair, rig) = dialed.unwrap();
        assert!(host_pair.is_iroh() && viewer_pair.is_iroh());
        assert!(slot.is_consumed(BindLegRole::Control) && slot.is_consumed(BindLegRole::Media));
        let viewer = rig.expect("winning rig retained for rebind and shutdown");
        host_pair.close();
        viewer_pair.close();
        tokio::join!(host.close(), viewer.close());
    }

    /// Acceptor side of Tier 3: accept a dual `VO` + `VI` iroh session, verify the EKM-bound
    /// `SessionGrant` on both legs, then atomically consume BOTH legs of the shared `slot`.
    /// Rejected (replayed / cross-tier) sessions are closed and the next attempt is awaited.
    pub async fn accept_iroh_tier(
        rig: &IrohDualRig,
        slot: Arc<SingleUseBindSlot>,
        token: &str,
        expected_vo: Option<IrohEndpointId>,
        expected_vi: Option<IrohEndpointId>,
        deadline: Duration,
    ) -> Result<LegPair, String> {
        let deadline_at = Instant::now() + deadline;
        loop {
            let remaining = deadline_at.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("tier3 iroh accept deadline exceeded".into());
            }
            let dual: IrohDualSession = match tokio::time::timeout(
                remaining,
                rig.accept_dual(token, expected_vo, expected_vi, now_unix_secs()),
            )
            .await
            {
                Ok(Ok(dual)) => dual,
                Ok(Err(e)) => {
                    if Instant::now() >= deadline_at {
                        return Err(format!("tier3 iroh accept: {e}"));
                    }
                    continue;
                }
                Err(_) => return Err("tier3 iroh accept timed out".into()),
            };
            // Wait for the dialer's reliable `T3RQ` (proves it is still live on this tier)
            // BEFORE consuming the slot, so a stalled Tier 3 attempt never poisons it.
            let remaining = deadline_at.saturating_duration_since(Instant::now());
            let responder = match tokio::time::timeout(
                remaining,
                dual.vo_input.accept_commit_request(MAGIC_TIER3_REQ),
            )
            .await
            {
                Ok(Ok(responder)) => responder,
                Ok(Err(_)) => {
                    dual.close();
                    continue;
                }
                Err(_) => {
                    dual.close();
                    return Err("tier3 iroh commit request timed out".into());
                }
            };
            match slot.verify_and_consume_pair(slot.session_id(), token.as_bytes()) {
                Ok(()) => {
                    if let Err(e) = responder.acknowledge(MAGIC_TIER3_OK).await {
                        dual.close();
                        return Err(format!("tier3 iroh commit ack failed: {e}"));
                    }
                    return Ok(LegPair::Iroh(dual));
                }
                Err(e) => {
                    drop(responder);
                    dual.close();
                    return Err(format!("tier3 iroh bind rejected: {e}"));
                }
            }
        }
    }

    /// Closes the held leg on drop unless disarmed (half-open legs never linger).
    struct CloseOnDrop(Option<PeerSession>);

    impl CloseOnDrop {
        fn take(mut self) -> PeerSession {
            self.0.take().expect("armed leg")
        }
    }

    impl Drop for CloseOnDrop {
        fn drop(&mut self) {
            if let Some(s) = self.0.take() {
                s.close();
            }
        }
    }

    async fn accept_verified_quinn_leg(
        peer: &QuicPeer,
        leg: BindLegRole,
        slot: Arc<SingleUseBindSlot>,
        deadline_at: Instant,
    ) -> Result<CloseOnDrop, String> {
        if leg == BindLegRole::Media {
            plugged_in_media::prewarm_platform_encoder_async();
        }
        accept_bound_leg_mode(peer, leg, slot, deadline_at, true)
            .await
            .map(|s| CloseOnDrop(Some(s)))
    }

    /// Acceptor side of Tiers 1/2: accept both `quinn` legs against the shared `slot`.
    ///
    /// Each leg's `MAGIC_BIND` proof is VERIFIED first without consuming anything; only once
    /// BOTH `VO` and `VI` verified is the pair committed atomically
    /// (`compare_exchange(0, 3)`, like Tier 3). A stalled half-open attempt (`VO` without
    /// `VI`) therefore never poisons the slot and never blocks the `+250 ms` Tier 3 fallback.
    /// Any half-open leg is closed when the join fails, the commit loses to another tier, or
    /// this future is dropped by the 3-tier race.
    pub async fn accept_quinn_tier(
        control_peer: &QuicPeer,
        media_peer: &QuicPeer,
        slot: Arc<SingleUseBindSlot>,
        deadline: Duration,
    ) -> Result<LegPair, String> {
        let deadline_at = Instant::now() + deadline;
        let (control, media) = tokio::try_join!(
            accept_verified_quinn_leg(
                control_peer,
                BindLegRole::Control,
                Arc::clone(&slot),
                deadline_at,
            ),
            accept_verified_quinn_leg(
                media_peer,
                BindLegRole::Media,
                Arc::clone(&slot),
                deadline_at
            ),
        )?;
        // Both guards still armed: a lost commit closes both legs on drop.
        slot.commit_verified_pair()
            .map_err(|e| format!("tier1/2 quinn bind rejected: {e}"))?;
        let control = control.take();
        let media = media.take();
        acknowledge_bind(&control, BindLegRole::Control);
        acknowledge_bind(&media, BindLegRole::Media);
        Ok(LegPair::Quinn { control, media })
    }

    /// Acceptor: race Tier 1/2 `quinn` against Tier 3 `iroh` over one shared slot.
    pub async fn accept_three_tier(
        quinn: Option<(&QuicPeer, &QuicPeer)>,
        iroh: Option<(&IrohDualRig, Option<IrohEndpointId>, Option<IrohEndpointId>)>,
        slot: Arc<SingleUseBindSlot>,
        token: &str,
        deadline: Duration,
    ) -> Result<LegPair, String> {
        let quinn_slot = Arc::clone(&slot);
        let quinn_fut = async move {
            match quinn {
                Some((c, m)) => accept_quinn_tier(c, m, quinn_slot, deadline).await,
                None => Err("no tier1/2 quinn listeners".to_owned()),
            }
        };
        let iroh_fut = async move {
            match iroh {
                Some((rig, vo, vi)) => accept_iroh_tier(rig, slot, token, vo, vi, deadline).await,
                None => Err("no tier3 iroh rig".to_owned()),
            }
        };
        race_first_ok(quinn_fut, iroh_fut, deadline).await
    }

    /// First `Ok` of two futures wins (the loser is dropped/cancelled); an `Err` from one
    /// keeps waiting on the other; both `Err` -> combined error.
    pub(crate) async fn race_first_ok<A, B>(
        a: A,
        b: B,
        deadline: Duration,
    ) -> Result<LegPair, String>
    where
        A: std::future::Future<Output = Result<LegPair, String>>,
        B: std::future::Future<Output = Result<LegPair, String>>,
    {
        tokio::pin!(a);
        tokio::pin!(b);
        let mut a_err: Option<String> = None;
        let mut b_err: Option<String> = None;
        let sleep = tokio::time::sleep(deadline);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                biased;
                res = &mut a, if a_err.is_none() => match res {
                    Ok(pair) => return Ok(pair),
                    Err(e) => a_err = Some(e),
                },
                res = &mut b, if b_err.is_none() => match res {
                    Ok(pair) => return Ok(pair),
                    Err(e) => b_err = Some(e),
                },
                () = &mut sleep => {
                    return Err("3-tier establish deadline exceeded".into());
                }
            }
            if let (Some(ea), Some(eb)) = (&a_err, &b_err) {
                return Err(format!("all tiers failed: [quinn: {ea}] [iroh: {eb}]"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedule_matches_spec() {
        let s = three_tier_schedule(true, true, true);
        assert_eq!(s.tier1_at, Some(Duration::ZERO));
        assert_eq!(s.tier2_at, Some(Duration::from_millis(30)));
        assert_eq!(s.tier3_at, Some(Duration::from_millis(250)));

        let s = three_tier_schedule(false, true, true);
        assert_eq!(s.tier1_at, None);
        assert_eq!(s.tier2_at, Some(Duration::ZERO));
        assert_eq!(s.tier3_at, Some(Duration::from_millis(250)));

        let s = three_tier_schedule(false, false, true);
        assert_eq!(s.tier3_at, Some(Duration::ZERO));

        let s = three_tier_schedule(true, false, false);
        assert_eq!(s.tier2_at, None);
        assert_eq!(s.tier3_at, None);
    }
}
