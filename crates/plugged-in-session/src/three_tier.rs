//! 3-tier Happy-Eyeballs media transport (`G3`): Tier 1 `DirectLan` `quinn`, Tier 2
//! `Tailscale` `quinn`, Tier 3 sovereign `iroh` ([`crate::LegPair::Iroh`]).
//!
//! Viewer dial schedule:
//! - Tier 1 at `t = 0 ms` (when `DirectLan` candidates exist);
//! - Tier 2 at `t = +120 ms` (or `0 ms` when Tier 1 is empty);
//! - Tier 3 at `t = +250 ms` (or `0 ms` when Tiers 1 & 2 are empty).
//!
//! Tiers 1 and 2 run inside the existing per-leg `quinn` Happy-Eyeballs waves
//! ([`crate::dial_pinned_leg_with_scope_ids`]); Tier 3 races them as one atomic `VO` + `VI`
//! pair. Both sides share ONE [`SingleUseBindSlot`] per `session_binding_token`: `quinn` legs
//! consume their own leg bit, `iroh` consumes both bits atomically
//! ([`SingleUseBindSlot::verify_and_consume_pair`]), so a token consumed on one tier can never
//! be replayed on another and a session can never be split across tiers.

use std::time::Duration;

use plugged_in_transport::PathKind;

/// Tier 2 (`Tailscale`) headstart behind Tier 1.
pub const TIER2_HEADSTART: Duration = Duration::from_millis(120);
/// Tier 3 (`iroh`) headstart behind Tier 1.
pub const TIER3_HEADSTART: Duration = Duration::from_millis(250);
/// Tier 3 acceptance acknowledgement datagram (`VO`), sent by the acceptor after it consumed
/// the shared bind slot, so the dialer never adopts a tier the acceptor rejected.
pub const MAGIC_TIER3_OK: [u8; 4] = *b"T3OK";

/// Start offsets of each non-empty tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ThreeTierSchedule {
    pub tier1_at: Option<Duration>,
    pub tier2_at: Option<Duration>,
    pub tier3_at: Option<Duration>,
}

/// Compute the 3-tier dial schedule from which candidate classes are present.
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

    use bytes::Bytes;
    use plugged_in_transport::{NodeId, PathKind, QuicPeer, TransportSession};
    use plugged_in_transport_iroh::{IrohDualRig, IrohDualSession, IrohEndpointId, IrohPeerTicket};
    use tokio::time::Instant;

    use super::{MAGIC_TIER3_OK, schedule_for_candidates};
    use crate::binding::{BindLegRole, SingleUseBindSlot};
    use crate::leg_pair::LegPair;
    use crate::pinned::{accept_pinned_leg, dial_pinned_leg_with_scope_ids};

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
        start_at: Duration,
        deadline: Duration,
    ) -> Result<LegPair, String> {
        tokio::time::sleep(start_at).await;
        let started = Instant::now();
        let dual = i
            .rig
            .connect_ticket(&i.ticket, now_unix_secs())
            .await
            .map_err(|e| format!("tier3 iroh dial: {e}"))?;
        // Wait for the acceptor's slot-consumed acknowledgement on `VO`.
        let remaining = deadline.saturating_sub(started.elapsed());
        let ack = tokio::time::timeout(remaining, async {
            loop {
                match dual.vo_input.recv_raw_datagram().await {
                    Ok(d) if d.len() >= 4 && d[..4] == MAGIC_TIER3_OK => return Ok(()),
                    Ok(_) => {}
                    Err(e) => return Err(format!("tier3 iroh rejected by acceptor: {e}")),
                }
            }
        })
        .await;
        match ack {
            Ok(Ok(())) => Ok(LegPair::Iroh(dual)),
            Ok(Err(e)) => {
                dual.close();
                Err(e)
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
        let quinn_cands: Vec<(SocketAddr, PathKind)> = d
            .quinn
            .as_ref()
            .map(|q| q.control_candidates.to_vec())
            .unwrap_or_default();
        let schedule = schedule_for_candidates(&quinn_cands, d.iroh.is_some());
        let tier3_at = schedule.tier3_at.unwrap_or(Duration::ZERO);

        let quinn_fut = async {
            match d.quinn.as_ref() {
                Some(q) => dial_quinn_pair(q, d.session_id, d.token, d.deadline).await,
                None => Err("no tier1/2 quinn candidates".to_owned()),
            }
        };
        let iroh_fut = async {
            match d.iroh.as_ref() {
                Some(i) => dial_iroh_pair(i, tier3_at, d.deadline).await,
                None => Err("no tier3 iroh grant".to_owned()),
            }
        };
        race_first_ok(quinn_fut, iroh_fut, d.deadline).await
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
            match slot.verify_and_consume_pair(slot.session_id(), token.as_bytes()) {
                Ok(()) => {
                    for _ in 0..3 {
                        let _ = dual
                            .vo_input
                            .send_raw_datagram(Bytes::from_static(&MAGIC_TIER3_OK));
                    }
                    return Ok(LegPair::Iroh(dual));
                }
                Err(e) => {
                    dual.close();
                    return Err(format!("tier3 iroh bind rejected: {e}"));
                }
            }
        }
    }

    /// Acceptor side of Tiers 1/2: accept both `quinn` legs against the shared `slot`.
    pub async fn accept_quinn_tier(
        control_peer: &QuicPeer,
        media_peer: &QuicPeer,
        slot: Arc<SingleUseBindSlot>,
        deadline: Duration,
    ) -> Result<LegPair, String> {
        let (control, media) = tokio::try_join!(
            accept_pinned_leg(
                control_peer,
                BindLegRole::Control,
                Arc::clone(&slot),
                deadline
            ),
            accept_pinned_leg(media_peer, BindLegRole::Media, slot, deadline),
        )?;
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
        assert_eq!(s.tier2_at, Some(Duration::from_millis(120)));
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
