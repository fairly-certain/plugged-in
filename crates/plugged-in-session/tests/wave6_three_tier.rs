//! Wave 6 `G3`: `LegPair::Iroh` end-to-end `VO` + `VI`, shared `SingleUseBindSlot` cross-tier
//! replay rejection (both directions), 3-tier race consistency, and the `*.iroh.network`
//! sovereignty blocklist.
#![cfg(feature = "iroh-wan")]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use plugged_in_platform::{BufferProfile, TrafficClass};
use plugged_in_protocol::{CarrierTier, IrohSessionEndpoints};
use plugged_in_session::iroh_wan::{
    IrohDualRig, IrohDualRigConfig, IrohPeerTicket, IrohRelayConfig,
};
use plugged_in_session::{
    BindLegRole, IrohTierDial, LegPair, QuinnTierDial, SingleUseBindSlot, StressController,
    ThreeTierDial, accept_pinned_leg, accept_three_tier, dial_pinned_leg, dial_three_tier,
    generate_session_binding_token,
};
use plugged_in_transport::{PathKind, QuicPeer, SessionRole, TransportSession};

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

async fn rigs() -> (IrohDualRig, IrohDualRig) {
    tokio::try_join!(
        IrohDualRig::bind(IrohDualRigConfig::loopback_direct()),
        IrohDualRig::bind(IrohDualRigConfig::loopback_direct()),
    )
    .expect("bind rigs")
}

fn ticket_for(host: &IrohDualRig, token: &str) -> IrohPeerTicket {
    let block = host.session_endpoints(None);
    IrohPeerTicket::from_session_endpoints(&block, token, now() + 60).expect("ticket")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn legpair_iroh_end_to_end_vo_and_vi() {
    let (host, viewer) = rigs().await;
    let token = generate_session_binding_token().expect("token");
    let sid = "scr-w6-iroh-e2e";
    let slot = Arc::new(SingleUseBindSlot::new(sid, &token).expect("slot"));
    let ticket = ticket_for(&host, &token);

    let (host_pair, viewer_pair) = tokio::join!(
        accept_three_tier(
            None,
            Some((
                &host,
                Some(viewer.vo_input().endpoint_id()),
                Some(viewer.vi_media().endpoint_id()),
            )),
            Arc::clone(&slot),
            &token,
            Duration::from_secs(10),
        ),
        dial_three_tier(ThreeTierDial {
            quinn: None,
            iroh: Some(IrohTierDial {
                rig: &viewer,
                ticket,
            }),
            session_id: sid,
            token: &token,
            deadline: Duration::from_secs(10),
        }),
    );
    let host_pair = host_pair.expect("host tier3 accept");
    let viewer_pair = viewer_pair.expect("viewer tier3 dial");
    assert!(host_pair.is_iroh() && viewer_pair.is_iroh());
    assert_eq!(viewer_pair.carrier_tier(), CarrierTier::IrohDirect);
    assert!(slot.is_consumed(BindLegRole::Control) && slot.is_consumed(BindLegRole::Media));

    let stress = StressController::new_shared();
    let (host_vo, host_vi) = host_pair.into_legs(&stress);
    let (viewer_vo, viewer_vi) = viewer_pair.into_legs(&stress);
    assert!(host_vo.is_iroh() && viewer_vi.is_iroh());
    assert_eq!(host_vi.stats().carrier_tier, CarrierTier::IrohDirect);

    // `VO`: viewer -> host control/input datagram.
    viewer_vo
        .send_raw_datagram(Bytes::from_static(b"PIIN-test-input"))
        .expect("send VO");
    let got = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let d = host_vo.recv_raw_datagram().await.expect("recv VO");
            if &d[..] == b"PIIN-test-input" {
                return d;
            }
        }
    })
    .await
    .expect("VO datagram");
    assert_eq!(&got[..], b"PIIN-test-input");

    // `VI`: host -> viewer media datagram on the separate media connection.
    host_vi
        .send_raw_datagram(Bytes::from_static(b"PIVD-test-slice"))
        .expect("send VI");
    let got = tokio::time::timeout(Duration::from_secs(3), viewer_vi.recv_raw_datagram())
        .await
        .expect("VI datagram")
        .expect("recv VI");
    assert_eq!(&got[..], b"PIVD-test-slice");

    // Invariant #1: distinct connections per leg.
    assert_ne!(host_vo.remote_addr(), host_vi.remote_addr());

    host_vo.close();
    host_vi.close();
    tokio::join!(host.close(), viewer.close());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quinn_consumed_slot_rejects_tier3_iroh_replay() {
    let (host, viewer) = rigs().await;
    let token = generate_session_binding_token().expect("token");
    let sid = "scr-w6-replay-q2i";
    let slot = Arc::new(SingleUseBindSlot::new(sid, &token).expect("slot"));
    // Tier 1 `quinn` already consumed the `VO` leg with this token.
    slot.verify_and_consume(sid, BindLegRole::Control, token.as_bytes())
        .expect("quinn control bind");

    let ticket = ticket_for(&host, &token);
    let (host_res, viewer_res) = tokio::join!(
        accept_three_tier(
            None,
            Some((&host, None, None)),
            Arc::clone(&slot),
            &token,
            Duration::from_secs(5),
        ),
        dial_three_tier(ThreeTierDial {
            quinn: None,
            iroh: Some(IrohTierDial {
                rig: &viewer,
                ticket,
            }),
            session_id: sid,
            token: &token,
            deadline: Duration::from_secs(5),
        }),
    );
    let host_err = host_res.expect_err("tier3 replay must be rejected by the shared slot");
    assert!(
        host_err.contains("rejected") || host_err.contains("replay"),
        "{host_err}"
    );
    assert!(
        viewer_res.is_err(),
        "viewer must never adopt a rejected tier"
    );
    // The media leg stays available to its own `quinn` tier (no split consumption).
    assert!(!slot.is_consumed(BindLegRole::Media));
    tokio::join!(host.close(), viewer.close());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn iroh_consumed_slot_rejects_quinn_replay() {
    let (host, viewer) = rigs().await;
    let token = generate_session_binding_token().expect("token");
    let sid = "scr-w6-replay-i2q";
    let slot = Arc::new(SingleUseBindSlot::new(sid, &token).expect("slot"));
    let ticket = ticket_for(&host, &token);
    let (h, v) = tokio::join!(
        accept_three_tier(
            None,
            Some((&host, None, None)),
            Arc::clone(&slot),
            &token,
            Duration::from_secs(10),
        ),
        dial_three_tier(ThreeTierDial {
            quinn: None,
            iroh: Some(IrohTierDial {
                rig: &viewer,
                ticket,
            }),
            session_id: sid,
            token: &token,
            deadline: Duration::from_secs(10),
        }),
    );
    let (h, v) = (h.expect("host iroh"), v.expect("viewer iroh"));

    // A real Tier 1 `quinn` leg replaying the same token is refused by the shared slot.
    let viewer_ctrl = QuicPeer::bind_client_only(
        SocketAddr::new(LOOPBACK, 0),
        TrafficClass::InteractiveVoice,
        BufferProfile::Input,
    )
    .expect("viewer ctrl");
    let host_ctrl = QuicPeer::bind_mutual_pinned(
        SocketAddr::new(LOOPBACK, 0),
        PathKind::DirectLan,
        TrafficClass::InteractiveVoice,
        BufferProfile::Input,
        viewer_ctrl.node_id(),
    )
    .expect("host ctrl");
    let cands = [(host_ctrl.local_addr().expect("addr"), PathKind::DirectLan)];
    let (accepted, dialed) = tokio::join!(
        accept_pinned_leg(
            &host_ctrl,
            BindLegRole::Control,
            Arc::clone(&slot),
            Duration::from_secs(2),
        ),
        dial_pinned_leg(
            &viewer_ctrl,
            &cands,
            SessionRole::Input,
            host_ctrl.node_id(),
            sid,
            BindLegRole::Control,
            &token,
            Duration::from_secs(2),
        ),
    );
    assert!(
        accepted.is_err(),
        "host must refuse the replayed quinn bind"
    );
    assert!(
        dialed.is_err(),
        "viewer quinn bind must fail after iroh consumed the token"
    );
    assert!(
        slot.verify_and_consume(sid, BindLegRole::Media, token.as_bytes())
            .is_err(),
        "media leg must also be consumed by the iroh pair"
    );

    h.close();
    v.close();
    host_ctrl.close();
    viewer_ctrl.close();
    tokio::join!(host.close(), viewer.close());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_tier_race_settles_on_one_consistent_tier() {
    let (host_rig, viewer_rig) = rigs().await;
    let viewer_ctrl = QuicPeer::bind_client_only(
        SocketAddr::new(LOOPBACK, 0),
        TrafficClass::InteractiveVoice,
        BufferProfile::Input,
    )
    .expect("viewer ctrl");
    let viewer_media = QuicPeer::bind_client_only(
        SocketAddr::new(LOOPBACK, 0),
        TrafficClass::InteractiveVideo,
        BufferProfile::Media,
    )
    .expect("viewer media");
    let host_ctrl = QuicPeer::bind_mutual_pinned(
        SocketAddr::new(LOOPBACK, 0),
        PathKind::DirectLan,
        TrafficClass::InteractiveVoice,
        BufferProfile::Input,
        viewer_ctrl.node_id(),
    )
    .expect("host ctrl");
    let host_media = QuicPeer::bind_mutual_pinned(
        SocketAddr::new(LOOPBACK, 0),
        PathKind::DirectLan,
        TrafficClass::InteractiveVideo,
        BufferProfile::Media,
        viewer_media.node_id(),
    )
    .expect("host media");
    let token = generate_session_binding_token().expect("token");
    let sid = "scr-w6-race";
    let slot = Arc::new(SingleUseBindSlot::new(sid, &token).expect("slot"));
    let ctrl_c = [(host_ctrl.local_addr().expect("addr"), PathKind::DirectLan)];
    let media_c = [(host_media.local_addr().expect("addr"), PathKind::DirectLan)];
    let ticket = ticket_for(&host_rig, &token);

    let (h, v) = tokio::join!(
        accept_three_tier(
            Some((&host_ctrl, &host_media)),
            Some((&host_rig, None, None)),
            Arc::clone(&slot),
            &token,
            Duration::from_secs(10),
        ),
        dial_three_tier(ThreeTierDial {
            quinn: Some(QuinnTierDial {
                control_peer: &viewer_ctrl,
                media_peer: &viewer_media,
                control_candidates: &ctrl_c,
                media_candidates: &media_c,
                expected_control: host_ctrl.node_id(),
                expected_media: host_media.node_id(),
                local_scope_ids: &[],
            }),
            iroh: Some(IrohTierDial {
                rig: &viewer_rig,
                ticket,
            }),
            session_id: sid,
            token: &token,
            deadline: Duration::from_secs(10),
        }),
    );
    let (h, v): (LegPair, LegPair) = (h.expect("host"), v.expect("viewer"));
    // Tier 1 DirectLan starts 250 ms ahead of Tier 3 on loopback, and both peers must agree:
    // a session is never split across tiers.
    assert_eq!(
        h.is_iroh(),
        v.is_iroh(),
        "host and viewer settled on different tiers"
    );
    assert!(!v.is_iroh(), "Tier 1 DirectLan must win the loopback race");
    assert!(slot.is_consumed(BindLegRole::Control) && slot.is_consumed(BindLegRole::Media));

    h.close();
    v.close();
    for p in [&host_ctrl, &host_media, &viewer_ctrl, &viewer_media] {
        p.close();
    }
    tokio::join!(host_rig.close(), viewer_rig.close());
}

/// Gate 1B fix 5: a stalled half-open `quinn` attempt (`VO` bound, `VI` never arrives) must
/// not consume the shared slot, so the `+250 ms` Tier 3 `iroh` fallback still wins, and the
/// half-open `VO` is closed (never acknowledged).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn half_open_quinn_vo_never_blocks_tier3_iroh() {
    let (host_rig, viewer_rig) = rigs().await;
    let viewer_ctrl = QuicPeer::bind_client_only(
        SocketAddr::new(LOOPBACK, 0),
        TrafficClass::InteractiveVoice,
        BufferProfile::Input,
    )
    .expect("viewer ctrl");
    let host_ctrl = QuicPeer::bind_mutual_pinned(
        SocketAddr::new(LOOPBACK, 0),
        PathKind::DirectLan,
        TrafficClass::InteractiveVoice,
        BufferProfile::Input,
        viewer_ctrl.node_id(),
    )
    .expect("host ctrl");
    let host_media = QuicPeer::bind_mutual_pinned(
        SocketAddr::new(LOOPBACK, 0),
        PathKind::DirectLan,
        TrafficClass::InteractiveVideo,
        BufferProfile::Media,
        viewer_ctrl.node_id(),
    )
    .expect("host media");
    let token = generate_session_binding_token().expect("token");
    let sid = "scr-w6-half-open";
    let slot = Arc::new(SingleUseBindSlot::new(sid, &token).expect("slot"));
    let ctrl_c = [(host_ctrl.local_addr().expect("addr"), PathKind::DirectLan)];
    let ticket = ticket_for(&host_rig, &token);

    let (h, half_open, v) = tokio::join!(
        accept_three_tier(
            Some((&host_ctrl, &host_media)),
            Some((&host_rig, None, None)),
            Arc::clone(&slot),
            &token,
            Duration::from_secs(10),
        ),
        // Only the `VO` quinn leg ever dials: it verifies but must never be acknowledged.
        dial_pinned_leg(
            &viewer_ctrl,
            &ctrl_c,
            SessionRole::Input,
            host_ctrl.node_id(),
            sid,
            BindLegRole::Control,
            &token,
            Duration::from_secs(3),
        ),
        async {
            // Tier 3 starts after the half-open `VO` already verified.
            tokio::time::sleep(Duration::from_millis(400)).await;
            dial_three_tier(ThreeTierDial {
                quinn: None,
                iroh: Some(IrohTierDial {
                    rig: &viewer_rig,
                    ticket,
                }),
                session_id: sid,
                token: &token,
                deadline: Duration::from_secs(10),
            })
            .await
        },
    );
    let h = h.expect("host settles on tier3");
    let v = v.expect("viewer tier3");
    assert!(
        h.is_iroh() && v.is_iroh(),
        "tier3 iroh must win over a half-open quinn VO"
    );
    assert!(
        half_open.is_err(),
        "half-open quinn VO must never receive MAGIC_BOK"
    );
    assert!(slot.is_consumed(BindLegRole::Control) && slot.is_consumed(BindLegRole::Media));
    h.close();
    v.close();
    for p in [&host_ctrl, &host_media, &viewer_ctrl] {
        p.close();
    }
    tokio::join!(host_rig.close(), viewer_rig.close());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_n0_relays_are_rejected_fail_closed() {
    for forbidden in [
        "https://use1-1.relay.iroh.network",
        "https://euw1-1.relay.iroh.network/",
        "https://foo.iroh.network",
        "https://relay.n0.computer",
    ] {
        let cfg = IrohDualRigConfig {
            vo_relay_config: IrohRelayConfig::Custom(vec![forbidden.into()]),
            vi_relay_config: IrohRelayConfig::Custom(vec![forbidden.into()]),
            ..IrohDualRigConfig::loopback_direct()
        };
        assert!(
            IrohDualRig::bind(cfg).await.is_err(),
            "{forbidden} must be refused"
        );

        let block = IrohSessionEndpoints {
            vo_endpoint_id: "a".repeat(64),
            vi_endpoint_id: "b".repeat(64),
            relay_urls: vec![forbidden.into()],
            ..IrohSessionEndpoints::default()
        };
        assert!(block.validate().is_err());
        assert!(
            IrohPeerTicket::from_session_endpoints(&block, "0".repeat(32), now() + 60).is_err()
        );
    }
}

struct LabelSink {
    labels: std::sync::Mutex<Vec<String>>,
    connected: std::sync::atomic::AtomicBool,
}

impl plugged_in_session::ScreenShareHost for LabelSink {
    fn on_video_frame(
        &self,
        _frame: &plugged_in_session::VideoFrame,
        _is_warmup: bool,
    ) -> plugged_in_session::FramePresentation {
        plugged_in_session::FramePresentation {
            presented: true,
            zero_copy: true,
            used_nv12_renderer: false,
            gpu_ms: 0.0,
        }
    }

    fn on_transport_discovered(
        &self,
        _kind: plugged_in_session::SessionTransportKind,
        label: String,
    ) {
        self.labels.lock().expect("labels").push(label);
    }

    fn on_peer_connected(&self, _peer_addr: SocketAddr) {
        self.connected
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// The pinned viewer itself dials Tier 3 from a grant that carries only an `iroh` block
/// (UDP-reachable WAN host with no LAN / Tailscale candidates) and streams from a pinned host
/// running over `LegPair::Iroh`.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pinned_viewer_streams_over_tier3_iroh_only_grant() {
    use std::sync::atomic::Ordering;

    use plugged_in_protocol::{
        PinScheme, ScreenDialDirection, ScreenPermission, ViewerSessionGrant,
    };
    use plugged_in_session::{
        HostSourceMode, PinnedHostConfig, PinnedHostStats, PinnedViewerConfig,
        PinnedViewerTransport, VtDataRateLimitsMode, run_pinned_host_streamer, spawn_pinned_viewer,
    };

    let host_rig = IrohDualRig::bind(IrohDualRigConfig::loopback_direct())
        .await
        .expect("host rig");
    let token = generate_session_binding_token().expect("token");
    let sid = "scr-w6-viewer-tier3";
    let slot = Arc::new(SingleUseBindSlot::new(sid, &token).expect("slot"));
    let grant = ViewerSessionGrant {
        session_id: sid.into(),
        host_label: "tier3-host".into(),
        host_node_id: "a".repeat(64),
        host_media_node_id: Some("b".repeat(64)),
        pin_scheme: PinScheme::SpkiDerSha256V2,
        direction: ScreenDialDirection::ViewerDialsHost,
        permissions: ScreenPermission::ViewOnly,
        session_binding_token: token.clone(),
        expires_at_unix_s: now() + 120,
        iroh: Some(host_rig.session_endpoints(None)),
        ..ViewerSessionGrant::default()
    };

    let stats = Arc::new(PinnedHostStats::new());
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let host_task = {
        let (stats, slot, token) = (Arc::clone(&stats), Arc::clone(&slot), token.clone());
        tokio::spawn(async move {
            let pair = accept_three_tier(
                None,
                Some((&host_rig, None, None)),
                slot,
                &token,
                Duration::from_secs(10),
            )
            .await
            .expect("host tier3 accept");
            assert!(pair.is_iroh());
            let (control, media) = pair.into_legs(&StressController::new_shared());
            let res = run_pinned_host_streamer(PinnedHostConfig {
                recovery: None,
                control_session: control,
                media_session: media,
                source: HostSourceMode::Synthetic,
                permissions: ScreenPermission::ViewOnly,
                seat_lease: None,
                use_noop_injector: true,
                custom_injector: None,
                telemetry: None,
                shutdown: shutdown_rx,
                stats,
                power: None,
                physical_wake_policy: plugged_in_platform::PhysicalWakePolicy::default(),
                network: None,
                control_peer: None,
                media_peer: None,
                cursor_owner: None,
                cursor_sampler: None,
                bulk_pressure_feed: None,
                bulk_workload: None,
                target_bitrate_kbps: Some(4_000),
                high_entropy_synthetic: false,
                vt_data_rate_limits_mode: VtDataRateLimitsMode::Off,
                receiver_video_capability: None,
                requested_width: None,
                requested_height: None,
                pixel_format: None,
                relay_clamp: None,
                iroh_rig: None,
                diagnostics_stress: false,
                portal: None,
                static_tile_rx: None,
                gdr_loss_recovery: false,
            })
            .await;
            host_rig.close().await;
            res
        })
    };

    let (transport, _advert) =
        PinnedViewerTransport::bind_for_direction(LOOPBACK, ScreenDialDirection::ViewerDialsHost)
            .expect("viewer transport");
    let cfg = PinnedViewerConfig::from_grant(&grant, transport)
        .expect("iroh-only grant is dialable")
        .with_decoder_factory(Arc::new(plugged_in_media::NullDecoderFactory));
    let sink = Arc::new(LabelSink {
        labels: std::sync::Mutex::new(Vec::new()),
        connected: std::sync::atomic::AtomicBool::new(false),
    });
    let viewer = spawn_pinned_viewer(
        cfg,
        Arc::clone(&sink) as Arc<dyn plugged_in_session::ScreenShareHost>,
    );

    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while std::time::Instant::now() < deadline
        && !(sink.connected.load(Ordering::SeqCst) && stats.frames_sent() >= 3)
    {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        sink.connected.load(Ordering::SeqCst),
        "viewer must connect over tier 3"
    );
    assert!(
        stats.frames_sent() >= 3,
        "host must stream video over LegPair::Iroh"
    );
    assert!(
        stats.control_packets_rx() >= 1,
        "viewer VO traffic must reach the host"
    );
    assert_eq!(stats.carrier_tier(), CarrierTier::IrohDirect);
    assert_eq!(
        viewer.carrier_tier(),
        CarrierTier::IrohDirect,
        "viewer HUD must report Tier 3"
    );
    assert!(
        sink.labels
            .lock()
            .expect("labels")
            .iter()
            .any(|l| l.contains("iroh")),
        "transport label must name the iroh tier"
    );

    // Gate 1B fix 6: a Wi-Fi -> cellular transition rebinds the active iroh rig at once and
    // the Tier 3 session keeps streaming.
    let before = stats.frames_sent();
    viewer.notify_network_change(
        plugged_in_protocol::MobileNetworkKind::Cellular,
        Some("pdp_ip0".into()),
    );
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline && stats.frames_sent() < before + 3 {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        stats.frames_sent() >= before + 3,
        "tier3 must keep streaming across a mobile network change"
    );
    assert!(sink.connected.load(Ordering::SeqCst));

    viewer.shutdown();
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), host_task).await;
}

/// Gate 1B fix 6: a present-but-invalid `grant.iroh` fails the whole grant closed, even when
/// dialable `quinn` candidates exist (never silently filtered away).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_iroh_grant_block_fails_closed_even_with_quinn_candidates() {
    use plugged_in_protocol::{
        CandidateAddr, CandidateKind, PinScheme, ScreenDialDirection, ScreenPermission,
        ViewerSessionGrant,
    };
    use plugged_in_session::{PinnedViewerConfig, PinnedViewerTransport};

    let token = generate_session_binding_token().expect("token");
    let base = ViewerSessionGrant {
        session_id: "scr-w6-fail-closed".into(),
        host_label: "host".into(),
        host_node_id: "a".repeat(64),
        host_media_node_id: Some("b".repeat(64)),
        pin_scheme: PinScheme::SpkiDerSha256V2,
        direction: ScreenDialDirection::ViewerDialsHost,
        permissions: ScreenPermission::ViewOnly,
        session_binding_token: token,
        expires_at_unix_s: now() + 120,
        control_candidates: vec![CandidateAddr {
            addr: "127.0.0.1:40001".parse().expect("addr"),
            kind: CandidateKind::DirectLan,
        }],
        media_candidates: vec![CandidateAddr {
            addr: "127.0.0.1:40002".parse().expect("addr"),
            kind: CandidateKind::DirectLan,
        }],
        ..ViewerSessionGrant::default()
    };
    let bad_blocks = [
        IrohSessionEndpoints {
            vo_endpoint_id: "c".repeat(64),
            vi_endpoint_id: "d".repeat(64),
            relay_urls: vec!["https://use1-1.relay.iroh.network".into()],
            ..IrohSessionEndpoints::default()
        },
        IrohSessionEndpoints {
            vo_endpoint_id: "c".repeat(64),
            vi_endpoint_id: "c".repeat(64),
            relay_urls: vec!["https://relay.example.org".into()],
            ..IrohSessionEndpoints::default()
        },
    ];
    for block in bad_blocks {
        let grant = ViewerSessionGrant {
            iroh: Some(block),
            ..base.clone()
        };
        let (transport, _advert) = PinnedViewerTransport::bind_for_direction(
            LOOPBACK,
            ScreenDialDirection::ViewerDialsHost,
        )
        .expect("viewer transport");
        let err = PinnedViewerConfig::from_grant(&grant, transport)
            .expect_err("invalid iroh block must fail the grant closed");
        assert!(err.contains("iroh"), "{err}");
    }
    // The same grant without an `iroh` block stays a plain quinn grant.
    let (transport, _advert) =
        PinnedViewerTransport::bind_for_direction(LOOPBACK, ScreenDialDirection::ViewerDialsHost)
            .expect("viewer transport");
    assert!(PinnedViewerConfig::from_grant(&base, transport).is_ok());
}
