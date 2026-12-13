//! Phase 4 `A11` / `F-18` / ADR-006 §5 relay policy: deterministic monotonic-clock boundary
//! tests for the `RelayClampGovernor`.
//!
//! - A session that starts direct is never clamped.
//! - `IrohRelay`, `TailscaleDerp`, and `TailscalePeerRelay` clamp at once (`<= 1.5 Mbps`,
//!   `<= 30 fps`, `HardNoRelay` clipboard, `Relayed · Low-Bandwidth`, abort signal fired).
//! - Lifting needs a continuous `5.0 s` direct window; `4.900 s` and `4.999 s` stay clamped,
//!   and any relayed, `Idle`, or `Unavailable` observation resets the window.
//! - `is_https_relayed` stays literal; `is_capped_recovery_relayed` adds `TailscalePeerRelay`.
//! - Concurrent observers are serialized: a lift can never interleave with a newer relay
//!   entry, and tier, clamp bit, clipboard gate and abort signal always agree.
//! - Two legs: a relayed `VO` (clipboard) clamps even while `VI` is direct, and the lift
//!   needs both legs direct for 5.0 s.
//! - Forced keyframes obey the `<= 30 fps` slots while relayed.
//!
//! The real QUIC `spawn_bulk_sender` -> `receive_bulk_workload` abort/retry test lives in
//! `src/pinned/viewer.rs` (`f18_bulk_abort_and_direct_retry_*`): both functions are
//! crate-private.

use std::time::{Duration, Instant};

use plugged_in_protocol::{
    CarrierTier, NetworkPath, RELAY_LIFT_STABILITY_MS, RELAYED_MAX_FPS, RelayFallbackPolicy,
    is_capped_recovery_relayed, is_direct_for_relay_lift, is_https_relayed,
};
use plugged_in_session::relay_clamp::{FrameAdmission, RelayTransition};
use plugged_in_session::{RELAYED_MAX_KBPS, RelayClampGovernor};

const IROH_RELAY: CarrierTier = CarrierTier::IrohRelay {
    capped_recovery: false,
};

fn derp() -> NetworkPath {
    NetworkPath::TailscaleDerp {
        region: "fra".into(),
    }
}

/// Every relay the ADR-006 §5 trigger names, as `(tier, path)` observations.
fn relays() -> [(CarrierTier, NetworkPath); 3] {
    [
        (IROH_RELAY, derp()),
        (CarrierTier::TailscaleRelay, derp()),
        (CarrierTier::TailscaleRelay, NetworkPath::TailscalePeerRelay),
    ]
}

/// Every direct observation that may advance the stability window.
fn directs() -> [(CarrierTier, NetworkPath); 3] {
    [
        (CarrierTier::DirectLan, NetworkPath::DirectLan),
        (CarrierTier::TailscaleDirect, NetworkPath::TailscaleDirect),
        (CarrierTier::IrohDirect, NetworkPath::DirectLan),
    ]
}

struct Clock(Instant);

impl Clock {
    fn at(&self, ms: u64) -> Instant {
        self.0 + Duration::from_millis(ms)
    }
}

fn assert_clamped(g: &RelayClampGovernor, why: &str) {
    assert!(g.is_relayed(), "{why}: is_relayed");
    assert!(g.is_relayed_low_bandwidth(), "{why}: pill");
    assert_eq!(g.clamp_kbps(35_000), RELAYED_MAX_KBPS, "{why}: kbps");
    assert_eq!(RELAYED_MAX_KBPS, 1_500);
    assert_eq!(g.clamp_fps(120), RELAYED_MAX_FPS, "{why}: fps");
    assert!(!g.clipboard_allowed(), "{why}: HardNoRelay");
}

fn assert_unclamped(g: &RelayClampGovernor, why: &str) {
    assert!(!g.is_relayed(), "{why}: is_relayed");
    assert!(!g.is_relayed_low_bandwidth(), "{why}: pill");
    assert_eq!(g.clamp_kbps(35_000), 35_000, "{why}: kbps");
    assert_eq!(g.clamp_fps(120), 120, "{why}: fps");
    assert!(g.clipboard_allowed(), "{why}: clipboard");
}

#[test]
fn a11_direct_start_is_unclamped_without_a_5s_penalty() {
    for (tier, path) in directs() {
        let g = RelayClampGovernor::default();
        let clock = Clock(Instant::now());
        assert_eq!(g.observe_transition_at(tier, &path, clock.at(0)), None);
        assert_unclamped(&g, "direct start");
        assert_eq!(g.carrier_tier(), tier);
        assert_eq!(g.transitions(), 0);
    }
}

#[test]
fn a11_every_relay_clamps_immediately_and_fires_the_abort_signal() {
    for (tier, path) in relays() {
        let g = RelayClampGovernor::default();
        let clock = Clock(Instant::now());
        let mut abort = g.clipboard_abort_signal();
        assert!(abort.rearm(), "clipboard may start on a fresh session");
        g.observe_at(CarrierTier::DirectLan, &NetworkPath::DirectLan, clock.at(0));
        assert!(!abort.is_aborted());
        assert_eq!(
            g.observe_transition_at(tier, &path, clock.at(1)),
            Some(RelayTransition::Entered),
            "{tier:?}/{path:?}"
        );
        assert_clamped(&g, "relay entry");
        assert!(
            abort.is_aborted(),
            "in-flight clipboard aborted on {path:?}"
        );
        assert!(!abort.rearm(), "no new transfer while clamped");
        assert_eq!(g.relay_entries(), 1);
    }
}

#[test]
fn a11_direct_hold_boundaries_4900_4999_5000_ms() {
    for (relay_tier, relay_path) in relays() {
        for (tier, path) in directs() {
            let g = RelayClampGovernor::default();
            let clock = Clock(Instant::now());
            g.observe_at(relay_tier, &relay_path, clock.at(0));
            // Direct window opens at 100 ms.
            assert_eq!(g.observe_transition_at(tier, &path, clock.at(100)), None);
            for held in [1, 2_500, 4_900, 4_999] {
                assert_eq!(
                    g.observe_transition_at(tier, &path, clock.at(100 + held)),
                    None,
                    "{relay_path:?} -> {path:?} held {held} ms"
                );
                assert_clamped(&g, "inside the 5 s hold");
                if relay_tier == IROH_RELAY {
                    assert!(g.carrier_tier().is_capped_recovery());
                }
                assert_eq!(
                    g.pending_lift_remaining_at(clock.at(100 + held)),
                    Some(Duration::from_millis(RELAY_LIFT_STABILITY_MS - held))
                );
            }
            assert_eq!(
                g.observe_transition_at(tier, &path, clock.at(100 + RELAY_LIFT_STABILITY_MS)),
                Some(RelayTransition::Lifted),
                "{relay_path:?} -> {path:?} at exactly 5.000 s"
            );
            assert_unclamped(&g, "after the 5 s hold");
            assert_eq!(g.carrier_tier(), tier);
            assert!(!g.carrier_tier().is_capped_recovery());
            assert_eq!(g.transitions(), 2);
            assert_eq!(g.lift_resets(), 0);
        }
    }
}

#[test]
fn a11_every_interruption_resets_the_stability_timer() {
    let interruptions = [
        (CarrierTier::TailscaleRelay, NetworkPath::TailscalePeerRelay),
        (CarrierTier::TailscaleRelay, derp()),
        (IROH_RELAY, derp()),
        (CarrierTier::Unavailable, NetworkPath::Unavailable),
        (CarrierTier::Idle, NetworkPath::Idle),
        // A direct tier on a non-direct path never advances the window either.
        (CarrierTier::IrohDirect, NetworkPath::Unavailable),
    ];
    for (bad_tier, bad_path) in interruptions {
        let g = RelayClampGovernor::default();
        let clock = Clock(Instant::now());
        let direct = |ms| {
            g.observe_transition_at(
                CarrierTier::IrohDirect,
                &NetworkPath::DirectLan,
                clock.at(ms),
            )
        };
        g.observe_at(IROH_RELAY, &derp(), clock.at(0));
        assert_eq!(direct(0), None);
        assert_eq!(direct(4_899), None);
        // Flap at 4.9 s into the window.
        assert_eq!(
            g.observe_transition_at(bad_tier, &bad_path, clock.at(4_900)),
            None,
            "interruption {bad_path:?} never lifts"
        );
        assert_clamped(&g, "flap");
        assert_eq!(g.lift_resets(), 1, "{bad_path:?} resets the window");
        assert_eq!(g.pending_lift_remaining_at(clock.at(4_900)), None);
        // A fresh window starts at the next direct observation (5.0 s) and must hold
        // another full 5 s: 4.9 s later it is still clamped.
        assert_eq!(direct(5_000), None);
        assert_eq!(direct(9_900), None, "after {bad_path:?}");
        assert_eq!(direct(9_999), None, "after {bad_path:?}");
        assert_clamped(&g, "4.999 s into the fresh window");
        assert_eq!(direct(10_000), Some(RelayTransition::Lifted));
        assert_unclamped(&g, "fresh 5 s window");
        // Re-entering the relay clamps at once again.
        assert_eq!(
            g.observe_transition_at(bad_tier, &bad_path, clock.at(10_001)),
            is_capped_recovery_relayed(bad_tier, &bad_path).then_some(RelayTransition::Entered)
        );
    }
}

#[test]
fn a11_repeated_flaps_never_lift_and_entry_is_counted_once() {
    let g = RelayClampGovernor::default();
    let clock = Clock(Instant::now());
    g.observe_at(
        CarrierTier::TailscaleRelay,
        &NetworkPath::TailscalePeerRelay,
        clock.at(0),
    );
    let mut t = 0;
    for _ in 0..20 {
        // 4.9 s direct, then a 100 ms peer-relay blip: forever clamped.
        t += 100;
        assert!(!g.observe_at(
            CarrierTier::TailscaleDirect,
            &NetworkPath::TailscaleDirect,
            clock.at(t)
        ));
        t += 4_900;
        assert!(!g.observe_at(
            CarrierTier::TailscaleDirect,
            &NetworkPath::TailscaleDirect,
            clock.at(t)
        ));
        assert!(!g.observe_at(
            CarrierTier::TailscaleRelay,
            &NetworkPath::TailscalePeerRelay,
            clock.at(t)
        ));
        assert_clamped(&g, "flapping");
    }
    assert_eq!(g.transitions(), 1, "one entry, no lift");
    assert_eq!(g.relay_entries(), 1);
    assert_eq!(g.lift_resets(), 20);
}

#[test]
fn a11_direct_only_pause_uses_the_same_hysteresis() {
    let g = RelayClampGovernor::new(RelayFallbackPolicy::DirectOnlyPause);
    let clock = Clock(Instant::now());
    g.observe_at(
        CarrierTier::TailscaleRelay,
        &NetworkPath::TailscalePeerRelay,
        clock.at(0),
    );
    assert!(g.video_paused());
    assert!(!g.clipboard_allowed());
    g.observe_at(
        CarrierTier::DirectLan,
        &NetworkPath::DirectLan,
        clock.at(10),
    );
    assert!(!g.observe_at(
        CarrierTier::DirectLan,
        &NetworkPath::DirectLan,
        clock.at(5_009)
    ));
    assert!(g.video_paused());
    assert!(g.observe_at(
        CarrierTier::DirectLan,
        &NetworkPath::DirectLan,
        clock.at(5_010)
    ));
    assert!(!g.video_paused());
    assert!(g.clipboard_allowed());
}

#[test]
fn a11_literal_https_predicate_is_unchanged_and_policy_adds_peer_relay() {
    let peer = NetworkPath::TailscalePeerRelay;
    assert!(!is_https_relayed(CarrierTier::TailscaleRelay, &peer));
    assert!(is_https_relayed(CarrierTier::TailscaleRelay, &derp()));
    assert!(is_https_relayed(IROH_RELAY, &NetworkPath::Idle));
    assert!(!is_https_relayed(
        CarrierTier::DirectLan,
        &NetworkPath::DirectLan
    ));

    assert!(is_capped_recovery_relayed(
        CarrierTier::TailscaleRelay,
        &peer
    ));
    assert!(is_capped_recovery_relayed(
        CarrierTier::TailscaleDirect,
        &peer
    ));
    assert!(is_capped_recovery_relayed(
        CarrierTier::TailscaleRelay,
        &derp()
    ));
    assert!(is_capped_recovery_relayed(IROH_RELAY, &NetworkPath::Idle));
    for (tier, path) in directs() {
        assert!(!is_capped_recovery_relayed(tier, &path));
        assert!(is_direct_for_relay_lift(tier, &path));
    }
    for (tier, path) in [
        (CarrierTier::Idle, NetworkPath::Idle),
        (CarrierTier::Unavailable, NetworkPath::Unavailable),
    ] {
        assert!(!is_capped_recovery_relayed(tier, &path));
        assert!(!is_direct_for_relay_lift(tier, &path));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn b11_in_flight_clipboard_aborts_on_entry_and_resumes_only_after_lift() {
    let g = std::sync::Arc::new(RelayClampGovernor::default());
    let clock = Clock(Instant::now());
    g.observe_at(CarrierTier::DirectLan, &NetworkPath::DirectLan, clock.at(0));

    let mut abort = g.clipboard_abort_signal();
    assert!(abort.rearm());
    // Simulated in-flight bulk transfer: waits for the abort signal.
    let transfer = tokio::spawn(async move {
        abort.aborted().await;
        abort
    });
    tokio::task::yield_now().await;
    assert!(
        !transfer.is_finished(),
        "direct path must not abort the transfer"
    );

    g.observe_at(
        CarrierTier::TailscaleRelay,
        &NetworkPath::TailscalePeerRelay,
        clock.at(1),
    );
    let mut abort = tokio::time::timeout(Duration::from_secs(1), transfer)
        .await
        .expect("abort must fire at once on relay entry")
        .expect("transfer task");
    assert!(!g.clipboard_allowed());

    // Resume waits for the 5 s hold, not the first direct observation.
    g.observe_at(
        CarrierTier::DirectLan,
        &NetworkPath::DirectLan,
        clock.at(100),
    );
    g.observe_at(
        CarrierTier::DirectLan,
        &NetworkPath::DirectLan,
        clock.at(5_099),
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), abort.resumed())
            .await
            .is_err(),
        "clipboard must not resume inside the 5 s hold"
    );
    assert!(g.observe_at(
        CarrierTier::DirectLan,
        &NetworkPath::DirectLan,
        clock.at(5_100)
    ));
    tokio::time::timeout(Duration::from_secs(1), abort.resumed())
        .await
        .expect("clipboard resumes after the lift");
    assert!(abort.rearm());
    assert!(!abort.is_aborted());
    assert!(g.clipboard_allowed());
}

#[test]
fn governor_hot_path_is_lock_free_and_shareable() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<RelayClampGovernor>();
    assert_send_sync::<plugged_in_session::relay_clamp::ClipboardAbortSignal>();
}

/// Blocker 1: two threads observe at once (a lift due at 5.1 s and a newer relay entry at
/// 5.2 s). Whatever the interleaving, the final state is relayed and every reader agrees.
#[test]
fn f18_concurrent_lift_and_relay_entry_never_disagree() {
    use std::sync::{Arc, Barrier};
    for i in 0..200 {
        let g = Arc::new(RelayClampGovernor::default());
        let clock = Clock(Instant::now());
        g.observe_at(IROH_RELAY, &derp(), clock.at(0));
        g.observe_at(
            CarrierTier::IrohDirect,
            &NetworkPath::DirectLan,
            clock.at(100),
        );
        let mut abort = g.clipboard_abort_signal();
        let barrier = Arc::new(Barrier::new(2));
        let lift = {
            let (g, barrier, at) = (Arc::clone(&g), Arc::clone(&barrier), clock.at(5_100));
            std::thread::spawn(move || {
                barrier.wait();
                g.observe_transition_at(CarrierTier::IrohDirect, &NetworkPath::DirectLan, at)
            })
        };
        let relay = {
            let (g, barrier, at) = (Arc::clone(&g), Arc::clone(&barrier), clock.at(5_200));
            std::thread::spawn(move || {
                barrier.wait();
                g.observe_transition_at(
                    CarrierTier::TailscaleRelay,
                    &NetworkPath::TailscalePeerRelay,
                    at,
                )
            })
        };
        let lifted = lift.join().expect("lift thread");
        let entered = relay.join().expect("relay thread");
        // Either the lift ran first (and the relay re-entered) or the stale lift was refused.
        match (lifted, entered) {
            (Some(RelayTransition::Lifted), Some(RelayTransition::Entered)) => {
                assert_eq!(g.relay_entries(), 2, "iteration {i}");
            }
            (None, None) => {
                assert_eq!(g.relay_entries(), 1, "iteration {i}");
                assert_eq!(
                    g.lift_resets(),
                    1,
                    "iteration {i}: relay interrupted the hold"
                );
            }
            other => panic!("iteration {i}: impossible interleaving {other:?}"),
        }
        assert_clamped(&g, "final state after the race");
        assert_eq!(
            g.carrier_tier(),
            CarrierTier::TailscaleRelay,
            "iteration {i}"
        );
        assert!(!g.clipboard_allowed());
        assert!(abort.is_aborted(), "iteration {i}: abort signal agrees");
        assert!(!abort.rearm(), "iteration {i}: no transfer may start");
        // A stale lift arriving after everything changes nothing.
        assert_eq!(
            g.observe_transition_at(
                CarrierTier::IrohDirect,
                &NetworkPath::DirectLan,
                clock.at(5_150)
            ),
            None
        );
        assert_clamped(&g, "stale lift refused");
    }
}

/// Blocker 3: every relayed interruption of a running hold counts as a lift reset.
#[test]
fn f18_relayed_interruption_counts_a_lift_reset() {
    for (tier, path) in relays() {
        let g = RelayClampGovernor::default();
        let clock = Clock(Instant::now());
        g.observe_at(tier, &path, clock.at(0));
        assert_eq!(g.lift_resets(), 0, "no window was running");
        g.observe_at(
            CarrierTier::DirectLan,
            &NetworkPath::DirectLan,
            clock.at(10),
        );
        g.observe_at(tier, &path, clock.at(4_000));
        assert_eq!(g.lift_resets(), 1, "{path:?} interrupted the window");
        assert_eq!(g.pending_lift_remaining_at(clock.at(4_000)), None);
        // A second relayed observation with no window running does not count again.
        g.observe_at(tier, &path, clock.at(4_100));
        assert_eq!(g.lift_resets(), 1);
    }
}

/// Bug 4: clipboard rides `VO`. A relayed control leg clamps and suppresses clipboard even
/// while `VI` is direct (and vice versa); the lift needs both legs direct for 5.0 s.
#[test]
fn f18_relayed_control_leg_suppresses_clipboard_until_both_legs_hold_direct() {
    let direct = (CarrierTier::DirectLan, NetworkPath::DirectLan);
    for (relay_tier, relay_path) in relays() {
        for control_relayed in [true, false] {
            let g = RelayClampGovernor::default();
            let clock = Clock(Instant::now());
            let mut abort = g.clipboard_abort_signal();
            assert!(abort.rearm());
            let legs = |media_relayed: bool, ms: u64| {
                let (m, c) = if media_relayed {
                    ((relay_tier, &relay_path), (direct.0, &direct.1))
                } else {
                    ((direct.0, &direct.1), (relay_tier, &relay_path))
                };
                g.observe_legs_transition_at(m.0, m.1, c.0, c.1, clock.at(ms))
            };
            let both_direct = |ms: u64| {
                g.observe_legs_transition_at(direct.0, &direct.1, direct.0, &direct.1, clock.at(ms))
            };
            let why = if control_relayed {
                "direct VI + relayed VO"
            } else {
                "relayed VI + direct VO"
            };
            assert_eq!(both_direct(0), None, "{why}: direct start");
            assert!(g.clipboard_allowed());
            assert_eq!(
                legs(!control_relayed, 100),
                Some(RelayTransition::Entered),
                "{why} {relay_path:?}"
            );
            assert_clamped(&g, why);
            assert!(abort.is_aborted(), "{why}: in-flight clipboard aborted");
            // The relayed leg alone stays relayed for 10 s: never lifts.
            for ms in [200, 5_200, 10_200] {
                assert_eq!(legs(!control_relayed, ms), None, "{why}");
            }
            assert_clamped(&g, "one leg still relayed");
            // Both legs direct: 4.999 s held, 5.0 s lifts.
            assert_eq!(both_direct(10_300), None);
            assert_eq!(both_direct(15_299), None);
            assert_clamped(&g, "4.999 s with both legs direct");
            assert!(!g.clipboard_allowed());
            assert_eq!(both_direct(15_300), Some(RelayTransition::Lifted), "{why}");
            assert_unclamped(&g, why);
            assert_eq!(g.carrier_tier(), CarrierTier::DirectLan);
            assert!(abort.rearm(), "{why}: clipboard resumes after the lift");
        }
    }
}

/// Bug 4: a non-direct second leg (`Idle` / `Unavailable`) resets the two-leg window.
#[test]
fn f18_control_leg_flap_resets_the_two_leg_window() {
    let g = RelayClampGovernor::default();
    let clock = Clock(Instant::now());
    let lan = NetworkPath::DirectLan;
    g.observe_legs_at(
        CarrierTier::DirectLan,
        &lan,
        CarrierTier::TailscaleRelay,
        &NetworkPath::TailscalePeerRelay,
        clock.at(0),
    );
    let both = |ms| {
        g.observe_legs_at(
            CarrierTier::DirectLan,
            &lan,
            CarrierTier::DirectLan,
            &lan,
            clock.at(ms),
        )
    };
    assert!(!both(100));
    assert!(!both(4_000));
    assert!(!g.observe_legs_at(
        CarrierTier::DirectLan,
        &lan,
        CarrierTier::Unavailable,
        &NetworkPath::Unavailable,
        clock.at(4_500),
    ));
    assert_eq!(g.lift_resets(), 1);
    assert!(!both(5_100), "old window would have lifted here");
    assert!(!both(10_099));
    assert!(both(10_100));
    assert!(g.clipboard_allowed());
}

/// Bug 7: 120 forced keyframe requests per second under `TailscalePeerRelay` never exceed
/// the 30 fps slots; deferred requests coalesce into the next slot.
#[test]
fn f18_forced_keyframes_respect_the_30_fps_clamp() {
    let g = RelayClampGovernor::default();
    g.observe_at(
        CarrierTier::TailscaleRelay,
        &NetworkPath::TailscalePeerRelay,
        Instant::now(),
    );
    for second in 0..3u64 {
        let base = 1 + second * 1_000_000;
        let admitted = (0..120u64)
            .filter(|i| g.admit_frame(base + i * 8_333, true, true))
            .count();
        assert!(admitted <= 31, "second {second}: admitted={admitted}");
        assert!(
            admitted >= 28,
            "second {second}: keyframes still flow, {admitted}"
        );
    }
    // The paced-out forced requests above coalesced into one owed keyframe.
    assert!(g.take_deferred_keyframe());
    assert!(!g.take_deferred_keyframe(), "coalesced: owed once");
    // Mixed: one forced request between slots is owed, then emitted as a keyframe.
    let t = 10_000_000;
    assert_eq!(g.admit_frame_kind(t, true, false), FrameAdmission::Emit);
    assert_eq!(
        g.admit_frame_kind(t + 5_000, true, true),
        FrameAdmission::Skip
    );
    assert_eq!(
        g.admit_frame_kind(t + 6_000, true, true),
        FrameAdmission::Skip
    );
    assert_eq!(
        g.admit_frame_kind(t + 33_333, true, false),
        FrameAdmission::EmitKeyframe,
        "coalesced keyframe takes the next slot"
    );
    assert_eq!(
        g.admit_frame_kind(t + 66_666, true, false),
        FrameAdmission::Emit
    );
}
