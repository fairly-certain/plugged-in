//! Phase 5 (`W4-05`) exit-gate integration tests for `plugged-in-transport-iroh`:
//! 1. WAN / No-Tailscale Dual `VO`+`VI` direct session + negotiated `X25519MLKEM768` KEX
//! 2. Zero restricted bytes on in-process custom HTTP/TCP relay canary (`HardNoRelay` +
//!    `DirectOnlyPause` + `SoftDirectSticky` + clamped `ExplicitLowRateFallback`)
//! 3. Zero public N0 egress (`*.relay.iroh.network` / `*.iroh.link` rejected; loopback-only)
//! 4. Raw TLS 1.2 ClientHello & pre-grant/wrong-token rejection + mobile `NWPathMonitor` /
//!    `ConnectivityManager` rebind recovery

use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use plugged_in_protocol::{
    ControlMessage, InputEvent, InputKind, MobileNetworkAction, MobileNetworkKind, NetworkPath,
};
use plugged_in_transport::{
    BulkYieldPolicy, PathKind, PerPathBulkYielder, SessionRole, TransportEndpoint, TransportError,
    TransportSession,
};
use plugged_in_transport_iroh::{
    ALPN_VI, ALPN_VO, ClipboardRelayPolicy, IrohDualRig, IrohDualRigConfig, IrohEndpoint,
    IrohEndpointConfig, IrohRelayConfig, MediaDatagramOutcome, MediaRelayPolicy,
    build_pq_crypto_provider, validate_sovereign_relay_url_str,
};
use plugged_in_uniffi::MobileNetworkBridge;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

const TEST_TOKEN: &str = "0123456789abcdef0123456789abcdef";
const WRONG_TOKEN: &str = "fedcba9876543210fedcba9876543210";
const VIDEO_SENTINEL: &[u8] = b"PI_VIDEO_RESTRICTED_CANARY_9221";
const CLIPBOARD_SENTINEL: &[u8] = b"PI_CLIPBOARD_SECRET_CANARY_BULK";

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_secs()
}

/// In-process custom HTTP/TCP relay canary server (`http://127.0.0.1:<ephemeral>`).
/// Counts every accepted TCP connection, every byte received, and detects whether any
/// video or restricted clipboard sentinel bytes ever touch the relay wire.
struct RelayCanaryServer {
    url: String,
    connections: Arc<AtomicU64>,
    total_bytes_received: Arc<AtomicU64>,
    video_sentinel_hits: Arc<AtomicU64>,
    clipboard_sentinel_hits: Arc<AtomicU64>,
    shutdown: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

impl RelayCanaryServer {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind relay canary listener");
        let addr = listener.local_addr().expect("canary local_addr");
        let url = format!("http://{addr}");

        let connections = Arc::new(AtomicU64::new(0));
        let total_bytes_received = Arc::new(AtomicU64::new(0));
        let video_sentinel_hits = Arc::new(AtomicU64::new(0));
        let clipboard_sentinel_hits = Arc::new(AtomicU64::new(0));
        let shutdown = Arc::new(AtomicBool::new(false));

        let c_conns = Arc::clone(&connections);
        let c_bytes = Arc::clone(&total_bytes_received);
        let c_video = Arc::clone(&video_sentinel_hits);
        let c_clip = Arc::clone(&clipboard_sentinel_hits);
        let c_shutdown = Arc::clone(&shutdown);

        let task = tokio::spawn(async move {
            while !c_shutdown.load(Ordering::Relaxed) {
                let accept_res =
                    tokio::time::timeout(Duration::from_millis(50), listener.accept()).await;
                let Ok(Ok((mut socket, _peer))) = accept_res else {
                    continue;
                };
                c_conns.fetch_add(1, Ordering::Relaxed);
                let b_bytes = Arc::clone(&c_bytes);
                let b_video = Arc::clone(&c_video);
                let b_clip = Arc::clone(&c_clip);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let mut rolling = Vec::new();
                    loop {
                        match tokio::time::timeout(
                            Duration::from_millis(200),
                            socket.read(&mut buf),
                        )
                        .await
                        {
                            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
                            Ok(Ok(n)) => {
                                b_bytes.fetch_add(n as u64, Ordering::Relaxed);
                                rolling.extend_from_slice(&buf[..n]);
                                if rolling
                                    .windows(VIDEO_SENTINEL.len())
                                    .any(|w| w == VIDEO_SENTINEL)
                                {
                                    b_video.fetch_add(1, Ordering::Relaxed);
                                }
                                if rolling
                                    .windows(CLIPBOARD_SENTINEL.len())
                                    .any(|w| w == CLIPBOARD_SENTINEL)
                                {
                                    b_clip.fetch_add(1, Ordering::Relaxed);
                                }
                                if rolling.len() > 64 * 1024 {
                                    let keep = rolling.len() - 1024;
                                    rolling.drain(..keep);
                                }
                                // Answer HTTP health/upgrade probes cleanly so iroh-relay client
                                // completes TCP/HTTP contact without hanging.
                                let _ = socket
                                    .write_all(
                                        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                    )
                                    .await;
                            }
                        }
                    }
                });
            }
        });

        Self {
            url,
            connections,
            total_bytes_received,
            video_sentinel_hits,
            clipboard_sentinel_hits,
            shutdown,
            task,
        }
    }

    fn url(&self) -> &str {
        &self.url
    }

    fn connections(&self) -> u64 {
        self.connections.load(Ordering::Relaxed)
    }

    fn total_bytes_received(&self) -> u64 {
        self.total_bytes_received.load(Ordering::Relaxed)
    }

    fn video_sentinel_hits(&self) -> u64 {
        self.video_sentinel_hits.load(Ordering::Relaxed)
    }

    fn clipboard_sentinel_hits(&self) -> u64 {
        self.clipboard_sentinel_hits.load(Ordering::Relaxed)
    }

    async fn stop(self) {
        self.shutdown.store(true, Ordering::Relaxed);
        let _ = self.task.await;
    }
}

/// Build a minimal raw TLS 1.2 ClientHello record (legacy_version 0x0303, NO TLS 1.3
/// supported_versions extension).
fn raw_tls12_client_hello() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // client_version = TLS 1.2
    body.extend_from_slice(&[0x42; 32]); // random
    body.push(0x00); // session_id_len = 0
    body.extend_from_slice(&[0x00, 0x02, 0xc0, 0x2f]); // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    body.extend_from_slice(&[0x01, 0x00]); // compression_methods = [null]
    body.extend_from_slice(&[0x00, 0x00]); // extensions_len = 0 (strictly TLS 1.2, no 1.3 ext)

    let hs_len = body.len();
    let mut handshake = vec![
        0x01, // ClientHello
        ((hs_len >> 16) & 0xff) as u8,
        ((hs_len >> 8) & 0xff) as u8,
        (hs_len & 0xff) as u8,
    ];
    handshake.extend_from_slice(&body);

    let rec_len = handshake.len() as u16;
    let mut record = vec![0x16, 0x03, 0x01]; // Handshake, TLS 1.0 record header
    record.extend_from_slice(&rec_len.to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

/// Exit Gate #1: Simulated Mobile ↔ Mac pair connects over dual `VO` + `VI` `IrohEndpoint`s
/// (`Builder::empty()`, no Tailscale, no VPN slot), completes post-handshake `SessionGrant`,
/// exchanges `InputEvent`s, `ControlMessage`s, paced clipboard bulk, and media datagrams,
/// and confirms negotiated KEX == `X25519MLKEM768` on both legs.
#[tokio::test]
async fn exit_gate_1_wan_dual_vo_vi_direct_session_and_x25519mlkem768() {
    let mac = IrohDualRig::bind(IrohDualRigConfig::loopback_direct())
        .await
        .expect("bind mac dual rig");
    let mobile = IrohDualRig::bind(IrohDualRigConfig::loopback_direct())
        .await
        .expect("bind mobile dual rig");

    // Invariant #1: VO and VI MUST be distinct endpoints with distinct sockets & ALPNs.
    assert_ne!(mac.vo_input().endpoint_id(), mac.vi_media().endpoint_id());
    assert_ne!(
        mac.vo_input().local_addr().expect("vo addr"),
        mac.vi_media().local_addr().expect("vi addr")
    );
    assert_eq!(mac.vo_input().alpn(), ALPN_VO);
    assert_eq!(mac.vi_media().alpn(), ALPN_VI);

    // Cross-role multiplexing on a single endpoint must be refused.
    let cross_role = mobile
        .vo_input()
        .connect_pinned_with_role(
            mac.vi_media().local_addr().expect("vi addr"),
            PathKind::DirectLan,
            SessionRole::Media,
            mac.vi_media().node_id(),
        )
        .await;
    assert!(
        matches!(cross_role, Err(TransportError::Config(_))),
        "expected cross-role dial on VO endpoint to fail closed"
    );

    let now = now_unix_secs();
    let ticket = mac
        .issue_ticket(TEST_TOKEN, now, 120)
        .expect("issue dual ticket");
    assert!(ticket.is_loopback_only());

    let (mobile_dual, mac_dual) = tokio::try_join!(
        mobile.connect_ticket(&ticket, now),
        mac.accept_dual(
            TEST_TOKEN,
            Some(mobile.vo_input().endpoint_id()),
            Some(mobile.vi_media().endpoint_id()),
            now,
        )
    )
    .expect("dual connect + post-handshake grant");

    // Verify negotiated KEX == X25519MLKEM768 on BOTH VO and VI on BOTH sides!
    for (label, session) in [
        ("mobile VO", &mobile_dual.vo_input),
        ("mac VO", &mac_dual.vo_input),
        ("mobile VI", &mobile_dual.vi_media),
        ("mac VI", &mac_dual.vi_media),
    ] {
        assert!(
            session.is_grant_verified(),
            "{label} must be grant-verified"
        );
        assert_eq!(
            session.negotiated_key_exchange_group(),
            Some(rustls::NamedGroup::X25519MLKEM768),
            "{label} must negotiate X25519MLKEM768"
        );
        assert!(
            session.has_active_direct_path(),
            "{label} must have active direct UDP path"
        );
    }
    assert_eq!(mobile_dual.vo_input.alpn(), ALPN_VO);
    assert_eq!(mobile_dual.vi_media.alpn(), ALPN_VI);

    // 1) Exchange real-time InputEvents over VO datagrams.
    let ev = InputEvent::new_in_epoch(42, 1_000, 7, InputKind::MouseAccum, 0, 12, -4);
    mobile_dual
        .vo_input
        .send_input_datagram(&ev)
        .expect("send input datagram");
    let got_ev = tokio::time::timeout(
        Duration::from_secs(3),
        mac_dual.vo_input.recv_input_datagram(),
    )
    .await
    .expect("input timeout")
    .expect("recv input datagram");
    assert_eq!(got_ev.seq, 42);
    assert_eq!(got_ev.epoch, 7);

    // 2) Exchange high-priority ControlMessage over VO stream.
    let ctrl = ControlMessage::FocusAck { epoch: 7 };
    let (send_res, recv_res) = tokio::join!(
        mobile_dual.vo_input.send_control(&ctrl),
        mac_dual.vo_input.recv_control(),
    );
    send_res.expect("send control");
    let got_ctrl = recv_res.expect("recv control");
    assert_eq!(got_ctrl, ctrl);

    // 3) Exchange paced bulk clipboard payload over VO `-10` stream.
    let payload: Vec<u8> = (0..128 * 1024).map(|i| (i % 251) as u8).collect();
    let mut yielder = PerPathBulkYielder::new(BulkYieldPolicy::default());
    let (bulk_stats_res, recv_bulk_res) = tokio::join!(
        mobile_dual
            .vo_input
            .send_clipboard_bulk_paced(77, "text/plain", &payload, &mut yielder),
        mac_dual.vo_input.recv_clipboard_bulk(),
    );
    let bulk_stats = bulk_stats_res.expect("send paced clipboard");
    assert_eq!(bulk_stats.bytes_sent, payload.len() as u64);
    let (offer_id, mime, got_payload) = recv_bulk_res.expect("recv clipboard");
    assert_eq!(offer_id, 77);
    assert_eq!(mime, "text/plain");
    assert_eq!(got_payload, payload);

    // 4) Exchange media datagram over VI endpoint.
    let video_slice = Bytes::from_static(b"h265-idr-slice-0001");
    let outcome = mac_dual
        .vi_media
        .send_media_datagram(video_slice.clone())
        .expect("send direct media datagram");
    assert_eq!(outcome, MediaDatagramOutcome::SentDirect);
    let got_video = tokio::time::timeout(
        Duration::from_secs(3),
        mobile_dual.vi_media.recv_raw_datagram(),
    )
    .await
    .expect("media timeout")
    .expect("recv media datagram");
    assert_eq!(got_video, video_slice);

    mobile_dual.close();
    mac_dual.close();
    mobile.close().await;
    mac.close().await;
}

/// Exit Gate #2: Zero restricted bytes on custom HTTP/TCP relay canary (`HardNoRelay` +
/// `DirectOnlyPause` + `SoftDirectSticky` + clamped `ExplicitLowRateFallback`).
#[tokio::test]
async fn exit_gate_2_zero_restricted_bytes_on_relay_canary() {
    let canary = RelayCanaryServer::start().await;
    let lo: SocketAddr = "127.0.0.1:0".parse().expect("lo");

    // Part A: Relay-configured rig with default `DirectOnlyPause` + `HardNoRelay`.
    let relay_cfg = IrohRelayConfig::Custom(vec![canary.url().to_owned()]);
    let mac_cfg = IrohDualRigConfig {
        vo_relay_config: relay_cfg.clone(),
        vi_relay_config: relay_cfg.clone(),
        bind_addrs: vec![lo],
        media_relay_policy: MediaRelayPolicy::DirectOnlyPause,
        clipboard_relay_policy: ClipboardRelayPolicy::HardNoRelay,
        ..IrohDualRigConfig::default()
    };
    let mobile_cfg = mac_cfg.clone();

    let mac = IrohDualRig::bind(mac_cfg).await.expect("bind mac");
    let mobile = IrohDualRig::bind(mobile_cfg).await.expect("bind mobile");

    let now = now_unix_secs();
    let ticket = mac.issue_ticket(TEST_TOKEN, now, 120).expect("ticket");
    assert_eq!(ticket.relay_url.as_deref(), Some(canary.url()));

    let (mobile_dual, mac_dual) = tokio::try_join!(
        mobile.connect_ticket(&ticket, now),
        mac.accept_dual(TEST_TOKEN, None, None, now),
    )
    .expect("connect dual with custom relay");
    assert!(
        mac_dual
            .vi_media
            .wait_direct_media_lane(Duration::from_secs(3))
            .await,
        "mac direct-only media lane must establish before direct media checks"
    );
    assert!(
        mobile_dual
            .vi_media
            .wait_direct_media_lane(Duration::from_secs(3))
            .await,
        "mobile direct-only media lane must establish before direct media checks"
    );

    // 1) Force direct-path loss / relay-only state while attempting video + restricted clipboard.
    mac_dual.vi_media.set_direct_path_lost(true);
    mobile_dual.vo_input.set_direct_path_lost(true);
    assert!(!mac_dual.vi_media.has_active_direct_path());
    assert_eq!(
        mac_dual.vi_media.network_path(),
        NetworkPath::TailscaleDerp {
            region: "iroh-custom-relay".into()
        }
    );

    // Attempt 64 tagged video datagrams (should all be gated as PausedNoDirectPath).
    let mut video_payload = Vec::with_capacity(900);
    while video_payload.len() < 900 {
        video_payload.extend_from_slice(VIDEO_SENTINEL);
    }
    video_payload.truncate(900);
    let video_bytes = Bytes::from(video_payload);
    for _ in 0..64 {
        let outcome = mac_dual
            .vi_media
            .send_media_datagram(video_bytes.clone())
            .expect("media gate must not terminate session");
        assert_eq!(outcome, MediaDatagramOutcome::PausedNoDirectPath);
    }
    assert_eq!(
        mac_dual.vi_media.gate_stats().media_paused_no_direct_path,
        64
    );
    assert!(!mac_dual.vi_media.is_closed());

    // Confirm receiver gets 0 paused video datagrams.
    let recv_during_pause = tokio::time::timeout(
        Duration::from_millis(120),
        mobile_dual.vi_media.recv_raw_datagram(),
    )
    .await;
    assert!(
        recv_during_pause.is_err(),
        "no video datagrams may be delivered while direct path is lost"
    );

    // VO input/control remains live and undisrupted!
    let ev = InputEvent::new_in_epoch(501, 2_000, 1, InputKind::KeyDown, 0x04, 1, 0);
    mobile_dual
        .vo_input
        .send_input_datagram(&ev)
        .expect("VO input stays active while VI is paused");
    let got_ev = tokio::time::timeout(
        Duration::from_secs(2),
        mac_dual.vo_input.recv_input_datagram(),
    )
    .await
    .expect("vo input timeout")
    .expect("recv vo input");
    assert_eq!(got_ev.seq, 501);

    // Attempt restricted clipboard transfer via BOTH send_clipboard_bulk & send_clipboard_bulk_paced.
    let mut secret_clip = Vec::with_capacity(64 * 1024);
    while secret_clip.len() < 64 * 1024 {
        secret_clip.extend_from_slice(CLIPBOARD_SENTINEL);
    }
    secret_clip.truncate(64 * 1024);
    assert!(
        mobile_dual
            .vo_input
            .send_clipboard_bulk(1, "text/plain", &secret_clip)
            .await
            .is_err(),
        "HardNoRelay must refuse send_clipboard_bulk on relay-attached / no-direct session"
    );
    let mut yielder = PerPathBulkYielder::new(BulkYieldPolicy::default());
    assert!(
        mobile_dual
            .vo_input
            .send_clipboard_bulk_paced(2, "text/plain", &secret_clip, &mut yielder)
            .await
            .is_err(),
        "HardNoRelay must refuse send_clipboard_bulk_paced on relay-attached / no-direct session"
    );
    assert!(
        mobile_dual
            .vo_input
            .gate_stats()
            .clipboard_blocked_no_direct_path
            >= 2
    );

    // 2) Restore direct path -> video resumes automatically, while HardNoRelay STILL refuses
    //    clipboard on the relay-attached endpoint (zero fallback race guarantee).
    mac_dual.vi_media.set_direct_path_lost(false);
    mobile_dual.vo_input.set_direct_path_lost(false);
    assert!(mac_dual.vi_media.has_active_direct_path());
    let resumed = mac_dual
        .vi_media
        .send_media_datagram(Bytes::from_static(b"video-resumed-direct"))
        .expect("resumed video send");
    assert_eq!(resumed, MediaDatagramOutcome::SentDirect);
    let got_resumed = tokio::time::timeout(
        Duration::from_secs(2),
        mobile_dual.vi_media.recv_raw_datagram(),
    )
    .await
    .expect("resumed video timeout")
    .expect("recv resumed video");
    assert_eq!(got_resumed, Bytes::from_static(b"video-resumed-direct"));

    assert!(
        mobile_dual
            .vo_input
            .send_clipboard_bulk(3, "text/plain", &secret_clip)
            .await
            .is_err(),
        "HardNoRelay requires RelayMode::Disabled endpoint, refusing even when direct path exists"
    );

    // Part B: SoftDirectSticky uses StreamAffinity::Sticky on direct IP and blocks on direct loss.
    let sticky_mac = IrohEndpoint::bind(
        IrohEndpointConfig::new(SessionRole::Input)
            .with_bind_addrs(vec![lo])
            .with_relay_config(relay_cfg.clone())
            .with_clipboard_relay_policy(ClipboardRelayPolicy::SoftDirectSticky),
    )
    .await
    .expect("bind sticky mac");
    let sticky_mob = IrohEndpoint::bind(
        IrohEndpointConfig::new(SessionRole::Input)
            .with_bind_addrs(vec![lo])
            .with_relay_config(relay_cfg)
            .with_clipboard_relay_policy(ClipboardRelayPolicy::SoftDirectSticky),
    )
    .await
    .expect("bind sticky mobile");
    let sticky_mac_addrs = sticky_mac.bound_sockets();
    let (s_cli, s_srv_opt) = tokio::try_join!(
        sticky_mob.connect_peer(
            sticky_mac.endpoint_id(),
            &sticky_mac_addrs,
            Some(canary.url()),
        ),
        sticky_mac.accept(),
    )
    .expect("sticky connect");
    let s_srv = s_srv_opt.expect("sticky accept");
    tokio::try_join!(
        s_cli.exchange_post_handshake_grant(TEST_TOKEN, now, now + 60),
        s_srv.verify_post_handshake_grant(TEST_TOKEN, Some(sticky_mob.endpoint_id()), now),
    )
    .expect("sticky grant");

    // Succeeds over direct IP via StreamAffinity::Sticky(direct_path_id).
    let (send_ok, recv_ok) = tokio::join!(
        s_cli.send_clipboard_bulk(9, "text/plain", b"direct-sticky-ok"),
        s_srv.recv_clipboard_bulk(),
    );
    send_ok.expect("sticky direct clipboard succeeds");
    assert_eq!(recv_ok.expect("recv sticky").2, b"direct-sticky-ok");

    // Blocks cleanly with 0 relay spill when direct path is lost.
    s_cli.set_direct_path_lost(true);
    assert!(
        s_cli
            .send_clipboard_bulk(10, "text/plain", &secret_clip)
            .await
            .is_err(),
        "SoftDirectSticky must block when no direct IP path is available"
    );

    // Give any async canary reads a moment to settle, then assert ZERO restricted bytes hit relay!
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        canary.video_sentinel_hits(),
        0,
        "0 video bytes may traverse relay under DirectOnlyPause"
    );
    assert_eq!(
        canary.clipboard_sentinel_hits(),
        0,
        "0 restricted clipboard bytes may traverse relay under HardNoRelay / SoftDirectSticky"
    );

    // Part C: Relay-disabled HardNoRelay session succeeds directly and touches relay canary 0 times.
    let direct_canary = RelayCanaryServer::start().await;
    let direct_mac = IrohDualRig::bind(IrohDualRigConfig::loopback_direct())
        .await
        .expect("bind direct mac");
    let direct_mob = IrohDualRig::bind(IrohDualRigConfig::loopback_direct())
        .await
        .expect("bind direct mob");
    let direct_ticket = direct_mac
        .issue_ticket(TEST_TOKEN, now, 120)
        .expect("direct ticket");
    let (dm_cli, dm_srv) = tokio::try_join!(
        direct_mob.connect_ticket(&direct_ticket, now),
        direct_mac.accept_dual(TEST_TOKEN, None, None, now),
    )
    .expect("direct dual");
    let (d_send, d_recv) = tokio::join!(
        dm_cli
            .vo_input
            .send_clipboard_bulk(11, "application/octet-stream", &secret_clip),
        dm_srv.vo_input.recv_clipboard_bulk(),
    );
    d_send.expect("relay-disabled HardNoRelay clipboard succeeds over direct UDP");
    assert_eq!(d_recv.expect("recv direct clipboard").2, secret_clip);
    assert_eq!(direct_canary.connections(), 0);
    assert_eq!(direct_canary.total_bytes_received(), 0);

    // Part D: ExplicitLowRateFallback (clamped to 1–2 Mbps, <= 30 fps) only emits when explicitly opted in.
    let low_rate_policy = MediaRelayPolicy::explicit_low_rate_fallback(10_000_000, 120);
    assert_eq!(
        low_rate_policy,
        MediaRelayPolicy::ExplicitLowRateFallback {
            max_bitrate_bps: 2_000_000,
            max_fps: 30,
        }
    );
    let lr_mac = IrohEndpoint::bind(
        IrohEndpointConfig::new(SessionRole::Media)
            .with_bind_addrs(vec![lo])
            .with_relay_config(IrohRelayConfig::Custom(vec![canary.url().to_owned()]))
            .with_media_relay_policy(low_rate_policy),
    )
    .await
    .expect("bind lr_mac");
    let lr_mob = IrohEndpoint::bind(
        IrohEndpointConfig::new(SessionRole::Media)
            .with_bind_addrs(vec![lo])
            .with_relay_config(IrohRelayConfig::Custom(vec![canary.url().to_owned()]))
            .with_media_relay_policy(low_rate_policy),
    )
    .await
    .expect("bind lr_mob");
    let lr_mac_addrs = lr_mac.bound_sockets();
    let (lr_cli, lr_srv_opt) = tokio::try_join!(
        lr_mob.connect_peer(lr_mac.endpoint_id(), &lr_mac_addrs, Some(canary.url())),
        lr_mac.accept(),
    )
    .expect("low-rate connect");
    let lr_srv = lr_srv_opt.expect("low-rate accept");
    tokio::try_join!(
        lr_cli.exchange_post_handshake_grant(TEST_TOKEN, now, now + 60),
        lr_srv.verify_post_handshake_grant(TEST_TOKEN, Some(lr_mob.endpoint_id()), now),
    )
    .expect("low-rate grant");
    lr_srv.set_direct_path_lost(true);
    let lr_outcome = lr_srv
        .send_media_datagram(Bytes::from_static(b"low-rate-approved"))
        .expect("explicit low-rate fallback allowed");
    assert_eq!(
        lr_outcome,
        MediaDatagramOutcome::SentRelayLowRate {
            max_bitrate_bps: 2_000_000,
            max_fps: 30,
        }
    );
    assert_eq!(lr_srv.gate_stats().media_relay_low_rate_sent, 1);
    lr_cli.close();
    lr_srv.close();
    lr_mob.close_gracefully().await;
    lr_mac.close_gracefully().await;

    // Cleanup
    dm_cli.close();
    dm_srv.close();
    direct_mob.close().await;
    direct_mac.close().await;
    direct_canary.stop().await;

    s_cli.close();
    s_srv.close();
    sticky_mob.close_gracefully().await;
    sticky_mac.close_gracefully().await;

    mobile_dual.close();
    mac_dual.close();
    mobile.close().await;
    mac.close().await;
    canary.stop().await;
}

/// Exit Gate #3: Zero public N0 egress (`*.relay.iroh.network`, `*.iroh.link`, `*.n0.computer`
/// rejected at config & ticket validation; active loopback session emits zero non-loopback paths).
#[tokio::test]
async fn exit_gate_3_zero_public_n0_egress_and_sovereignty() {
    for forbidden in [
        "https://use1-1.relay.iroh.network",
        "https://euw1-1.relay.iroh.network",
        "https://ap1-1.relay.iroh.network",
        "https://dns.iroh.link",
        "https://iroh.link",
        "https://relay.n0.computer",
    ] {
        assert!(
            validate_sovereign_relay_url_str(forbidden).is_err(),
            "public N0 URL {forbidden} must be rejected"
        );
        let cfg = IrohEndpointConfig::new(SessionRole::Input)
            .with_relay_config(IrohRelayConfig::Custom(vec![forbidden.to_owned()]));
        assert!(
            IrohEndpoint::bind(cfg).await.is_err(),
            "IrohEndpoint::bind must refuse public N0 relay {forbidden}"
        );
    }

    let a = IrohDualRig::bind(IrohDualRigConfig::loopback_direct())
        .await
        .expect("bind a");
    let b = IrohDualRig::bind(IrohDualRigConfig::loopback_direct())
        .await
        .expect("bind b");
    assert!(!a.vo_input().is_relay_enabled());
    assert!(!a.vi_media().is_relay_enabled());
    assert!(
        a.vo_input()
            .bound_sockets()
            .iter()
            .all(|s| s.ip().is_loopback())
    );
    assert!(
        a.vi_media()
            .bound_sockets()
            .iter()
            .all(|s| s.ip().is_loopback())
    );

    let now = now_unix_secs();
    let ticket = a.issue_ticket(TEST_TOKEN, now, 60).expect("ticket");
    assert!(ticket.relay_url.is_none());
    assert!(ticket.is_loopback_only());

    let (b_dual, a_dual) = tokio::try_join!(
        b.connect_ticket(&ticket, now),
        a.accept_dual(TEST_TOKEN, None, None, now),
    )
    .expect("sovereign loopback dual session");

    assert!(b_dual.vo_input.remote_addr().ip().is_loopback());
    assert!(b_dual.vi_media.remote_addr().ip().is_loopback());
    assert!(a_dual.vo_input.remote_addr().ip().is_loopback());
    assert!(a_dual.vi_media.remote_addr().ip().is_loopback());

    b_dual.close();
    a_dual.close();
    b.close().await;
    a.close().await;
}

/// Exit Gate #4: Raw TLS 1.2 ClientHello rejection, pre-grant / wrong-token / 0-RTT rejection,
/// and mobile `NWPathMonitor` / `ConnectivityManager` Wi-Fi -> Offline -> Cellular -> Wi-Fi
/// rebind recovery on live `VO` + `VI` channels.
#[tokio::test]
async fn exit_gate_4_tls12_pre_grant_rejection_and_mobile_rebind_recovery() {
    // 1) Protocol-level TLS 1.2 ClientHello rejection via `build_pq_crypto_provider()` + TLS13.
    let provider = build_pq_crypto_provider();
    let key_der =
        aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new())
            .expect("ed25519 pkcs8");
    let signing_key = provider
        .key_provider
        .load_private_key(rustls::pki_types::PrivateKeyDer::Pkcs8(
            key_der.as_ref().to_vec().into(),
        ))
        .expect("load signing key");
    let certified_key = Arc::new(rustls::sign::CertifiedKey::new(vec![], signing_key));
    let server_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls13 only")
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(
                rustls::server::AlwaysResolvesServerRawPublicKeys::new(certified_key),
            )),
    );
    let mut server_tls = rustls::ServerConnection::new(server_cfg).expect("server conn");
    let tls12_hello = raw_tls12_client_hello();
    let mut cursor = Cursor::new(&tls12_hello);
    let _ = server_tls.read_tls(&mut cursor).expect("read tls12 record");
    assert!(
        server_tls.process_new_packets().is_err(),
        "TLS 1.2 ClientHello MUST be rejected by TLS 1.3-only PQ provider"
    );

    // 2) Send raw TLS 1.2 ClientHello UDP datagram directly to a live `IrohEndpoint` and verify
    //    no session is accepted and the endpoint remains healthy.
    let lo: SocketAddr = "127.0.0.1:0".parse().expect("lo");
    let ep_srv =
        IrohEndpoint::bind(IrohEndpointConfig::new(SessionRole::Input).with_bind_addrs(vec![lo]))
            .await
            .expect("bind ep_srv");
    let srv_addr = ep_srv.local_addr().expect("srv_addr");

    let rogue_udp = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind rogue udp");
    rogue_udp
        .send_to(&tls12_hello, srv_addr)
        .await
        .expect("send raw tls12 hello over udp");
    // Also send a malformed QUIC Initial-header + TLS 1.2 payload.
    let mut fake_quic = vec![0xc0, 0x00, 0x00, 0x00, 0x01, 0x08];
    fake_quic.extend_from_slice(&[0xaa; 8]);
    fake_quic.push(0x00);
    fake_quic.extend_from_slice(&tls12_hello);
    fake_quic.resize(1200, 0);
    rogue_udp
        .send_to(&fake_quic, srv_addr)
        .await
        .expect("send fake quic+tls12 packet");

    assert!(
        tokio::time::timeout(Duration::from_millis(200), ep_srv.accept())
            .await
            .is_err(),
        "endpoint must never accept raw TLS 1.2 ClientHello / malformed pre-1.3 packets"
    );

    // 3) Pre-grant rejection & wrong-token rejection on a real QUIC connection.
    let ep_cli =
        IrohEndpoint::bind(IrohEndpointConfig::new(SessionRole::Input).with_bind_addrs(vec![lo]))
            .await
            .expect("bind ep_cli");
    let srv_addrs = [srv_addr];
    let (cli_sess, srv_sess_opt) = tokio::try_join!(
        ep_cli.connect_peer(ep_srv.endpoint_id(), &srv_addrs, None),
        ep_srv.accept(),
    )
    .expect("raw iroh connect");
    let srv_sess = srv_sess_opt.expect("accepted raw session");

    assert!(!cli_sess.is_grant_verified());
    assert!(!srv_sess.is_grant_verified());
    let ev = InputEvent::new_in_epoch(1, 100, 1, InputKind::MouseAccum, 0, 1, 1);
    assert!(matches!(
        cli_sess.send_input_datagram(&ev),
        Err(TransportError::Identity(_))
    ));
    assert!(matches!(
        cli_sess
            .send_control(&ControlMessage::TelemetryRequest)
            .await,
        Err(TransportError::Identity(_))
    ));
    assert!(matches!(
        cli_sess
            .send_clipboard_bulk(1, "text/plain", b"pre-grant")
            .await,
        Err(TransportError::Identity(_))
    ));
    assert_eq!(cli_sess.gate_stats().pre_grant_rejections, 3);

    // Wrong binding token fails closed and closes the connection.
    let now = now_unix_secs();
    let (bad_cli, bad_srv) = tokio::join!(
        cli_sess.exchange_post_handshake_grant(WRONG_TOKEN, now, now + 60),
        srv_sess.verify_post_handshake_grant(TEST_TOKEN, Some(ep_cli.endpoint_id()), now),
    );
    assert!(matches!(bad_cli, Err(TransportError::Identity(_))));
    assert!(matches!(bad_srv, Err(TransportError::Identity(_))));
    assert!(!cli_sess.is_grant_verified());
    assert!(!srv_sess.is_grant_verified());

    ep_cli.close_gracefully().await;
    ep_srv.close_gracefully().await;

    // 4) Mobile NWPathMonitor / ConnectivityManager Wi-Fi -> Offline -> Cellular -> Wi-Fi recovery!
    let mac = IrohDualRig::bind(IrohDualRigConfig::loopback_direct())
        .await
        .expect("bind mac");
    let mobile = IrohDualRig::bind(IrohDualRigConfig {
        mobile_debounce_ms: 15,
        ..IrohDualRigConfig::loopback_direct()
    })
    .await
    .expect("bind mobile");

    let ticket = mac.issue_ticket(TEST_TOKEN, now, 120).expect("ticket");
    let (mobile_dual, mac_dual) = tokio::try_join!(
        mobile.connect_ticket(&ticket, now),
        mac.accept_dual(TEST_TOKEN, None, None, now),
    )
    .expect("dual session for mobile recovery");

    // Drive UniFFI MobileNetworkBridge alongside IrohDualRig::on_mobile_network_change.
    let bridge = MobileNetworkBridge::with_debounce_ms(MobileNetworkKind::Wifi, 15);
    let b_off = bridge.on_android_network_lost();
    assert_eq!(b_off.action, MobileNetworkAction::SuspendMedia);

    let (t_vo_off, t_vi_off) = mobile
        .on_mobile_network_change(MobileNetworkKind::Offline, None)
        .await;
    assert_eq!(t_vo_off.action, MobileNetworkAction::SuspendMedia);
    assert_eq!(t_vi_off.action, MobileNetworkAction::SuspendMedia);
    assert_eq!(
        mobile_dual.vi_media.network_path(),
        NetworkPath::Unavailable
    );

    // While offline, media emission is immediately gated without dropping the session.
    assert_eq!(
        mobile_dual
            .vi_media
            .send_media_datagram(Bytes::from_static(b"offline-frame"))
            .expect("offline pause"),
        MediaDatagramOutcome::PausedNoDirectPath
    );

    // Transition Offline -> Cellular (Android ConnectivityManager onAvailable).
    let b_cell = bridge
        .on_android_network_available(MobileNetworkKind::Cellular, Some("rmnet_data0".into()));
    assert_eq!(b_cell.action, MobileNetworkAction::RefreshAndRebind);
    let (t_vo_cell, t_vi_cell) = mobile
        .on_mobile_network_change(MobileNetworkKind::Cellular, Some("rmnet_data0".into()))
        .await;
    assert_eq!(t_vo_cell.action, MobileNetworkAction::RefreshAndRebind);
    assert_eq!(t_vi_cell.action, MobileNetworkAction::RefreshAndRebind);
    bridge.mark_rebind_dispatched();

    // Transition Cellular -> Wi-Fi (iOS NWPathMonitor pathUpdateHandler).
    let b_wifi = bridge.on_ios_path_update(MobileNetworkKind::Wifi, Some("en0".into()));
    assert_eq!(b_wifi.action, MobileNetworkAction::RefreshAndRebind);
    let (t_vo_wifi, t_vi_wifi) = mobile
        .on_mobile_network_change(MobileNetworkKind::Wifi, Some("en0".into()))
        .await;
    assert_eq!(t_vo_wifi.action, MobileNetworkAction::RefreshAndRebind);
    assert_eq!(t_vi_wifi.action, MobileNetworkAction::RefreshAndRebind);
    bridge.mark_rebind_dispatched();

    // Verify BOTH VO input/control AND VI media recover live delivery cleanly after rebind!
    let post_ev = InputEvent::new_in_epoch(9001, 5_000, 2, InputKind::MouseAccum, 0, -7, 15);
    mobile_dual
        .vo_input
        .send_input_datagram(&post_ev)
        .expect("send post-rebind input");
    let got_post_ev = tokio::time::timeout(
        Duration::from_secs(3),
        mac_dual.vo_input.recv_input_datagram(),
    )
    .await
    .expect("post-rebind input timeout")
    .expect("recv post-rebind input");
    assert_eq!(got_post_ev.seq, 9001);

    let post_media = Bytes::from_static(b"post-rebind-keyframe");
    let post_outcome = mobile_dual
        .vi_media
        .send_media_datagram(post_media.clone())
        .expect("send post-rebind media");
    assert_eq!(post_outcome, MediaDatagramOutcome::SentDirect);
    let got_post_media = tokio::time::timeout(
        Duration::from_secs(3),
        mac_dual.vi_media.recv_raw_datagram(),
    )
    .await
    .expect("post-rebind media timeout")
    .expect("recv post-rebind media");
    assert_eq!(got_post_media, post_media);

    mobile_dual.close();
    mac_dual.close();
    mobile.close().await;
    mac.close().await;
}
