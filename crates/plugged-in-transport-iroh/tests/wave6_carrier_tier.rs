//! Wave 6: `CarrierTier::IrohDirect` vs `CarrierTier::IrohRelay { capped_recovery }` telemetry
//! and the Seat v2 `iroh` grant block roundtrip over a live loopback `IrohDualRig`.

use std::time::{SystemTime, UNIX_EPOCH};

use plugged_in_protocol::{CarrierTier, RelayFallbackPolicy};
use plugged_in_transport::TransportSession;
use plugged_in_transport_iroh::{
    IrohDualRig, IrohDualRigConfig, IrohPeerTicket, IrohRelayConfig, MediaRelayPolicy,
};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn iroh_direct_then_relay_capped_recovery_carrier_tier() {
    // Relay configured to a dead loopback relay: direct UDP still wins, and a forced
    // direct-path loss reports the sovereign relay tier with the CappedRecovery clamp.
    let relay = IrohRelayConfig::Custom(vec!["http://127.0.0.1:9".into()]);
    let cfg = || IrohDualRigConfig {
        vo_relay_config: relay.clone(),
        vi_relay_config: relay.clone(),
        media_relay_policy: MediaRelayPolicy::from_relay_fallback(
            RelayFallbackPolicy::CappedRecovery,
        ),
        ..IrohDualRigConfig::loopback_direct()
    };
    let host = IrohDualRig::bind(cfg()).await.expect("host rig");
    let viewer = IrohDualRig::bind(cfg()).await.expect("viewer rig");

    let n = now();
    let block = host.session_endpoints(None);
    assert!(block.validate().is_ok());
    let ticket = IrohPeerTicket::from_session_endpoints(&block, TOKEN, n + 60).expect("ticket");

    let (viewer_dual, host_dual) = tokio::try_join!(
        viewer.connect_ticket(&ticket, n),
        host.accept_dual(
            TOKEN,
            Some(viewer.vo_input().endpoint_id()),
            Some(viewer.vi_media().endpoint_id()),
            n
        ),
    )
    .expect("dual connect");

    assert_eq!(viewer_dual.carrier_tier(), CarrierTier::IrohDirect);
    assert_eq!(host_dual.carrier_tier(), CarrierTier::IrohDirect);
    assert_eq!(
        host_dual.vi_media.stats().carrier_tier,
        CarrierTier::IrohDirect
    );
    assert!(!host_dual.vi_media.is_relayed_low_bandwidth());

    host_dual.vi_media.set_direct_path_lost(true);
    assert_eq!(
        host_dual.carrier_tier(),
        CarrierTier::IrohRelay {
            capped_recovery: true
        }
    );
    assert!(host_dual.vi_media.is_relayed_low_bandwidth());
    // Canonical 6-state path is untouched (still one of the original variants).
    assert!(matches!(
        host_dual.vi_media.network_path(),
        plugged_in_protocol::NetworkPath::TailscaleDerp { .. }
    ));

    // Instant un-clamp on hole-punch recovery.
    host_dual.vi_media.set_direct_path_lost(false);
    assert_eq!(host_dual.carrier_tier(), CarrierTier::IrohDirect);

    viewer_dual.close();
    host_dual.close();
    tokio::join!(viewer.close(), host.close());
}
