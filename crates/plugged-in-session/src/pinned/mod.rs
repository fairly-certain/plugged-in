//! Dual-channel (`VO` + `VI`) mutually-pinned screen-sharing host streamer and zero-copy viewer
//! (ADR-004 Seat Wire Protocol v2, `W1-03`).
//!
//! Every screen session runs two separate mutually-pinned QUIC connections in BOTH dial
//! directions (`ViewerDialsHost` and `HostDialsViewer`), each proven with a single-use
//! post-handshake [`MAGIC_BIND`](crate::binding::MAGIC_BIND) token:
//! - **Control (`VO`, `SessionRole::Input`, `TrafficClass::InteractiveVoice`)**: `VCFG`, `PICR`
//!   120 Hz cursor, `CLKP` / `CLKR` RTT probes, `SYNC`, `RDY0`, `VACK` ABR + keyframe feedback,
//!   and tagged `PIIN` input (ONLY when `ScreenPermission::Interactive`, with unconditional
//!   `release_all` on exit).
//! - **Media (`VI`, `SessionRole::Media`, `TrafficClass::InteractiveVideo`)**: `PIVD` FEC video
//!   slices sliced per frame against the live `max_datagram_size()`.

mod encoder;
mod host;
mod legs;
mod viewer;

pub use host::{PinnedHostConfig, PinnedHostStats, run_pinned_host_streamer};
pub use legs::{accept_pinned_leg, dial_pinned_leg};
pub use viewer::{
    PinnedViewerConfig, PinnedViewerHandle, PinnedViewerTransport, ViewerEndpointAdvertisement,
    spawn_pinned_viewer,
};

use std::time::Duration;

use bytes::Bytes;
use plugged_in_media::now_monotonic_us;
use plugged_in_protocol::{INPUT_EVENT_WIRE_LEN, InputEvent, InputKind};
use plugged_in_transport::TransportSession;

pub(crate) const PINNED_HAPPY_EYEBALLS_HEADSTART: Duration = Duration::from_millis(120);
/// Bound on establishing + binding both legs of a pinned screen session.
pub const PINNED_VIEWER_DIAL_DEADLINE: Duration = Duration::from_secs(10);
pub(crate) const MAGIC_PIIN: [u8; 4] = *b"PIIN";
pub(crate) const PINNED_INPUT_WIRE_LEN: usize = 4 + INPUT_EVENT_WIRE_LEN;
pub(crate) const PINNED_DEADMAN_TIMEOUT_US: u64 = 750_000;
pub(crate) const PINNED_INJECTOR_INIT_TIMEOUT: Duration = Duration::from_secs(6);

pub(crate) fn encode_pinned_input(ev: &InputEvent) -> Bytes {
    let mut wire = [0u8; PINNED_INPUT_WIRE_LEN];
    wire[0..4].copy_from_slice(&MAGIC_PIIN);
    let mut body = [0u8; INPUT_EVENT_WIRE_LEN];
    ev.encode(&mut body);
    wire[4..].copy_from_slice(&body);
    Bytes::copy_from_slice(&wire)
}

pub(crate) fn send_pinned_input_datagram<S: TransportSession>(session: &S, ev: &InputEvent) {
    let pkt = encode_pinned_input(ev);
    let copies = match ev.kind {
        InputKind::KeyDown | InputKind::KeyUp | InputKind::MouseButton => 2,
        InputKind::ReleaseAll => 3,
        _ => 1,
    };
    for _ in 0..copies {
        let _ = session.send_raw_datagram(pkt.clone());
    }
}

pub(crate) fn send_pinned_release_all<S: TransportSession>(session: &S) {
    let ev = InputEvent::new(0, now_monotonic_us(), InputKind::ReleaseAll, 0, 0, 0);
    send_pinned_input_datagram(session, &ev);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binding::{BindLegRole, SingleUseBindSlot, generate_session_binding_token, send_bind_proof};
    use crate::{FramePresentation, HostSourceMode, MAGIC_CLKP, ScreenShareHost, VideoFrame};
    use plugged_in_media::NullDecoderFactory;
    use plugged_in_platform::{BufferProfile, InputInjector, PlatformError, TrafficClass};
    use plugged_in_protocol::{
        CandidateAddr, CandidateKind, PinScheme, ReceiverKeyState, ScreenDialDirection,
        ScreenPermission, ViewerSessionGrant,
    };
    use plugged_in_transport::{NodeId, PathKind, PeerSession, QuicPeer, SessionRole};
    use std::collections::BTreeSet;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    struct PinnedUnitSink {
        frames: AtomicU64,
        connected: AtomicBool,
        disconnected: AtomicBool,
    }

    impl PinnedUnitSink {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                frames: AtomicU64::new(0),
                connected: AtomicBool::new(false),
                disconnected: AtomicBool::new(false),
            })
        }
    }

    impl ScreenShareHost for PinnedUnitSink {
        fn on_video_frame(&self, _frame: &VideoFrame, is_warmup: bool) -> FramePresentation {
            if !is_warmup {
                self.frames.fetch_add(1, Ordering::SeqCst);
            }
            FramePresentation {
                presented: !is_warmup,
                zero_copy: true,
                used_nv12_renderer: false,
                gpu_ms: 0.1,
            }
        }

        fn on_surface_rendered(&self, _frame_id: u32, _w: u32, _h: u32, _decode_done_us: u64) {
            self.frames.fetch_add(1, Ordering::SeqCst);
        }

        fn on_peer_connected(&self, _peer_addr: SocketAddr) {
            self.connected.store(true, Ordering::SeqCst);
        }

        fn on_peer_disconnected(&self, _listen_addr: SocketAddr) {
            self.disconnected.store(true, Ordering::SeqCst);
        }
    }

    /// Test injector tracking the OS-visible held-key set (for "0 stuck keys" assertions).
    #[derive(Default)]
    struct InjectorState {
        injected: u64,
        held: BTreeSet<u16>,
        release_all_calls: u64,
    }

    struct RecordingInjector(Arc<Mutex<InjectorState>>);

    impl InputInjector for RecordingInjector {
        fn inject(&mut self, event: &InputEvent) -> Result<(), PlatformError> {
            let mut g = self.0.lock().expect("injector state");
            g.injected += 1;
            match event.kind {
                InputKind::KeyDown => {
                    g.held.insert(event.code);
                }
                InputKind::KeyUp => {
                    g.held.remove(&event.code);
                }
                _ => {}
            }
            Ok(())
        }

        fn warp_normalized(&mut self, _x: f64, _y: f64) -> Result<(), PlatformError> {
            Ok(())
        }

        fn release_all(&mut self, key_state: &mut ReceiverKeyState) -> Result<(), PlatformError> {
            key_state.release_all(|_| {});
            let mut g = self.0.lock().expect("injector state");
            g.release_all_calls += 1;
            g.held.clear();
            Ok(())
        }
    }

    fn future_unix_s() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
            + 120
    }

    fn lan(addr: SocketAddr) -> CandidateAddr {
        CandidateAddr {
            addr,
            kind: CandidateKind::DirectLan,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn grant(
        session_id: &str,
        token: &str,
        direction: ScreenDialDirection,
        permissions: ScreenPermission,
        host_control: NodeId,
        host_media: NodeId,
        control_candidates: Vec<CandidateAddr>,
        media_candidates: Vec<CandidateAddr>,
    ) -> ViewerSessionGrant {
        ViewerSessionGrant {
            session_id: session_id.into(),
            host_label: "unit-host".into(),
            host_node_id: host_control.to_hex(),
            host_media_node_id: Some(host_media.to_hex()),
            pin_scheme: PinScheme::CertDerSha256V1,
            direction,
            permissions,
            control_candidates,
            media_candidates,
            session_binding_token: token.into(),
            expires_at_unix_s: future_unix_s(),
        }
    }

    /// Host-side pinned `VO` + `VI` listeners for `ViewerDialsHost`.
    fn bind_host_listeners(viewer_control: NodeId, viewer_media: NodeId) -> (QuicPeer, QuicPeer) {
        let ctrl = QuicPeer::bind_mutual_pinned(
            SocketAddr::new(LOOPBACK, 0),
            PathKind::DirectLan,
            TrafficClass::InteractiveVoice,
            BufferProfile::Input,
            viewer_control,
        )
        .expect("bind host control");
        let media = QuicPeer::bind_mutual_pinned(
            SocketAddr::new(LOOPBACK, 0),
            PathKind::DirectLan,
            TrafficClass::InteractiveVideo,
            BufferProfile::Media,
            viewer_media,
        )
        .expect("bind host media");
        (ctrl, media)
    }

    async fn accept_both(
        ctrl: &QuicPeer,
        media: &QuicPeer,
        slot: &Arc<SingleUseBindSlot>,
    ) -> (PeerSession, PeerSession) {
        tokio::try_join!(
            accept_pinned_leg(ctrl, BindLegRole::Control, Arc::clone(slot), Duration::from_secs(8)),
            accept_pinned_leg(media, BindLegRole::Media, Arc::clone(slot), Duration::from_secs(8)),
        )
        .expect("host accepts both bound legs")
    }

    fn host_cfg(
        control_session: PeerSession,
        media_session: PeerSession,
        permissions: ScreenPermission,
        injector: Arc<Mutex<InjectorState>>,
        shutdown: tokio::sync::watch::Receiver<bool>,
        stats: Arc<PinnedHostStats>,
    ) -> PinnedHostConfig {
        PinnedHostConfig {
            control_session,
            media_session,
            source: HostSourceMode::Synthetic,
            permissions,
            seat_lease: None,
            use_noop_injector: true,
            custom_injector: Some(Box::new(RecordingInjector(injector))),
            telemetry: None,
            shutdown,
            stats,
        }
    }

    async fn wait_until(deadline: Duration, mut cond: impl FnMut() -> bool) -> bool {
        let end = Instant::now() + deadline;
        while Instant::now() < end {
            if cond() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        cond()
    }

    fn key(code: u16, seq: u64, kind: InputKind) -> InputEvent {
        InputEvent::new(seq, now_monotonic_us(), kind, code, i32::from(kind == InputKind::KeyDown), 0)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pinned_viewer_dials_host_dual_channel_interactive_with_happy_eyeballs() {
        let (transport, advert) =
            PinnedViewerTransport::bind_for_direction(LOOPBACK, ScreenDialDirection::ViewerDialsHost)
                .expect("bind viewer legs");
        assert_ne!(advert.control_node_id, advert.media_node_id);
        let (host_ctrl, host_media) =
            bind_host_listeners(advert.control_node_id, advert.media_node_id);
        let host_ctrl_addr = host_ctrl.local_addr().expect("ctrl addr");
        let host_media_addr = host_media.local_addr().expect("media addr");
        assert_ne!(host_ctrl_addr.port(), host_media_addr.port());
        let host_ctrl_id = host_ctrl.node_id();
        let host_media_id = host_media.node_id();
        let token = generate_session_binding_token().expect("token");
        let sid = "scr-vdh-interactive";
        let slot = Arc::new(SingleUseBindSlot::new(sid, &token).expect("slot"));

        let stats = Arc::new(PinnedHostStats::new());
        let injector = Arc::new(Mutex::new(InjectorState::default()));
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let host_task = {
            let (slot, stats, injector) = (Arc::clone(&slot), Arc::clone(&stats), Arc::clone(&injector));
            tokio::spawn(async move {
                let (cs, ms) = accept_both(&host_ctrl, &host_media, &slot).await;
                let res = run_pinned_host_streamer(host_cfg(
                    cs,
                    ms,
                    ScreenPermission::Interactive,
                    injector,
                    shutdown_rx,
                    stats,
                ))
                .await;
                host_ctrl.close();
                host_media.close();
                res
            })
        };

        // Dead LAN candidate first so Happy-Eyeballs must race to the live Tailscale-class leg.
        let dead = std::net::UdpSocket::bind("127.0.0.1:0").expect("dead probe");
        let dead_addr = dead.local_addr().expect("dead addr");
        drop(dead);
        let g = grant(
            sid,
            &token,
            ScreenDialDirection::ViewerDialsHost,
            ScreenPermission::Interactive,
            host_ctrl_id,
            host_media_id,
            vec![
                lan(dead_addr),
                CandidateAddr {
                    addr: host_ctrl_addr,
                    kind: CandidateKind::Tailscale,
                },
            ],
            vec![lan(host_media_addr)],
        );
        let cfg = PinnedViewerConfig::from_grant(&g, transport)
            .expect("config from grant")
            .with_decoder_factory(Arc::new(NullDecoderFactory));
        let sink = PinnedUnitSink::new();
        let handle = spawn_pinned_viewer(cfg, Arc::clone(&sink) as Arc<dyn ScreenShareHost>);
        assert!(handle.allow_input());

        assert!(
            wait_until(Duration::from_secs(8), || sink.connected.load(Ordering::SeqCst)).await,
            "viewer must bind both legs"
        );
        handle.forward_input(key(0x04, 1, InputKind::KeyDown));
        handle.forward_input(InputEvent::new(
            2,
            now_monotonic_us(),
            InputKind::MouseAbs,
            0,
            32_768,
            32_768,
        ));
        assert!(
            wait_until(Duration::from_secs(8), || {
                sink.frames.load(Ordering::SeqCst) >= 3 && stats.injected_events() >= 2
            })
            .await,
            "frames={} injected={}",
            sink.frames.load(Ordering::SeqCst),
            stats.injected_events()
        );
        assert!(stats.frames_sent() > 0);
        assert_eq!(stats.oversized_datagram_drops(), 0);
        assert!(slot.is_consumed(BindLegRole::Control) && slot.is_consumed(BindLegRole::Media));

        // Host shutdown: clean exit, held KeyDown(0x04) released, viewer observes disconnect.
        let _ = shutdown_tx.send(true);
        let host_res = tokio::time::timeout(Duration::from_secs(3), host_task)
            .await
            .expect("host exit timeout")
            .expect("host join");
        assert!(host_res.is_ok(), "host exited with error: {host_res:?}");
        {
            let st = injector.lock().expect("injector");
            assert!(st.release_all_calls >= 1 && st.held.is_empty(), "0 stuck keys");
        }
        assert!(
            wait_until(Duration::from_secs(3), || sink.disconnected.load(Ordering::SeqCst)).await,
            "viewer must observe host closing both legs"
        );
        handle.shutdown();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pinned_host_dials_viewer_late_armed_dual_channel_and_viewer_shutdown_releases_keys() {
        let (transport, advert) =
            PinnedViewerTransport::bind_for_direction(LOOPBACK, ScreenDialDirection::HostDialsViewer)
                .expect("bind late-armed viewer legs");
        let host_ctrl_peer = QuicPeer::bind_client_only(
            SocketAddr::new(LOOPBACK, 0),
            TrafficClass::InteractiveVoice,
            BufferProfile::Input,
        )
        .expect("bind host control dialer");
        let host_media_peer = QuicPeer::bind_client_only(
            SocketAddr::new(LOOPBACK, 0),
            TrafficClass::InteractiveVideo,
            BufferProfile::Media,
        )
        .expect("bind host media dialer");
        let token = generate_session_binding_token().expect("token");
        let sid = "scr-hdv-interactive";
        let g = grant(
            sid,
            &token,
            ScreenDialDirection::HostDialsViewer,
            ScreenPermission::Interactive,
            host_ctrl_peer.node_id(),
            host_media_peer.node_id(),
            Vec::new(),
            Vec::new(),
        );

        let stats = Arc::new(PinnedHostStats::new());
        let injector = Arc::new(Mutex::new(InjectorState::default()));
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        // The host starts dialing BEFORE the viewer arms its listeners: early attempts are
        // refused and the bounded retry backoff must still complete both legs.
        let host_task = {
            let (stats, injector, token) =
                (Arc::clone(&stats), Arc::clone(&injector), token.clone());
            tokio::spawn(async move {
                let ctrl_cands = [(advert.control_addr, PathKind::DirectLan)];
                let media_cands = [(advert.media_addr, PathKind::DirectLan)];
                let ((cs, _, _), (ms, _, _)) = tokio::try_join!(
                    dial_pinned_leg(
                        &host_ctrl_peer,
                        &ctrl_cands,
                        SessionRole::Input,
                        advert.control_node_id,
                        sid,
                        BindLegRole::Control,
                        &token,
                        Duration::from_secs(8),
                    ),
                    dial_pinned_leg(
                        &host_media_peer,
                        &media_cands,
                        SessionRole::Media,
                        advert.media_node_id,
                        sid,
                        BindLegRole::Media,
                        &token,
                        Duration::from_secs(8),
                    ),
                )?;
                let res = run_pinned_host_streamer(host_cfg(
                    cs,
                    ms,
                    ScreenPermission::Interactive,
                    injector,
                    shutdown_rx,
                    stats,
                ))
                .await;
                host_ctrl_peer.close();
                host_media_peer.close();
                res
            })
        };
        tokio::time::sleep(Duration::from_millis(150)).await;

        let cfg = PinnedViewerConfig::from_grant(&g, transport)
            .expect("config from grant")
            .with_decoder_factory(Arc::new(NullDecoderFactory));
        let sink = PinnedUnitSink::new();
        let handle = spawn_pinned_viewer(cfg, Arc::clone(&sink) as Arc<dyn ScreenShareHost>);
        assert!(
            wait_until(Duration::from_secs(8), || sink.connected.load(Ordering::SeqCst)).await,
            "late-armed viewer must accept both host legs"
        );
        assert!(
            wait_until(Duration::from_secs(8), || sink.frames.load(Ordering::SeqCst) >= 2).await,
            "video must flow on VI"
        );

        handle.forward_input(key(0x04, 1, InputKind::KeyDown));
        assert!(
            wait_until(Duration::from_secs(3), || stats.injected_events() >= 1).await,
            "KeyDown must be injected"
        );
        assert_eq!(
            stats.injected_events(),
            1,
            "redundant KeyDown copies must deduplicate to exactly 1 injected event"
        );
        assert!(injector.lock().expect("state").held.contains(&0x04));

        // Shut down ONLY the viewer: host must observe ReleaseAll + close on both legs and
        // exit (releasing the held key) in well under 1 second.
        let shutdown_start = Instant::now();
        handle.shutdown();
        let host_res = tokio::time::timeout(Duration::from_secs(1), host_task)
            .await
            .expect("host must observe viewer shutdown in <1s")
            .expect("host join");
        assert!(host_res.is_ok(), "{host_res:?}");
        assert!(shutdown_start.elapsed() < Duration::from_secs(1));
        assert!(injector.lock().expect("state").held.is_empty(), "0 stuck keys");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pinned_view_only_hard_refuses_piin_and_never_uses_injector() {
        let viewer_ctrl = QuicPeer::bind_client_only(
            SocketAddr::new(LOOPBACK, 0),
            TrafficClass::InteractiveVoice,
            BufferProfile::Input,
        )
        .expect("bind viewer control");
        let viewer_media = QuicPeer::bind_client_only(
            SocketAddr::new(LOOPBACK, 0),
            TrafficClass::InteractiveVideo,
            BufferProfile::Media,
        )
        .expect("bind viewer media");
        let (host_ctrl, host_media) =
            bind_host_listeners(viewer_ctrl.node_id(), viewer_media.node_id());
        let host_ctrl_addr = host_ctrl.local_addr().expect("addr");
        let host_media_addr = host_media.local_addr().expect("addr");
        let (host_ctrl_id, host_media_id) = (host_ctrl.node_id(), host_media.node_id());
        let token = generate_session_binding_token().expect("token");
        let sid = "scr-view-only";
        let slot = Arc::new(SingleUseBindSlot::new(sid, &token).expect("slot"));

        let stats = Arc::new(PinnedHostStats::new());
        let injector = Arc::new(Mutex::new(InjectorState::default()));
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let host_task = {
            let (slot, stats, injector) = (Arc::clone(&slot), Arc::clone(&stats), Arc::clone(&injector));
            tokio::spawn(async move {
                let (cs, ms) = accept_both(&host_ctrl, &host_media, &slot).await;
                let res = run_pinned_host_streamer(host_cfg(
                    cs,
                    ms,
                    ScreenPermission::ViewOnly,
                    injector,
                    shutdown_rx,
                    stats,
                ))
                .await;
                host_ctrl.close();
                host_media.close();
                res
            })
        };

        // A misbehaving viewer binds both legs, then pushes PIIN input + CLKP on `VO`.
        let ctrl_cands = [(host_ctrl_addr, PathKind::DirectLan)];
        let media_cands = [(host_media_addr, PathKind::DirectLan)];
        let ((ctrl, _, _), (media, _, _)) = tokio::try_join!(
            dial_pinned_leg(
                &viewer_ctrl,
                &ctrl_cands,
                SessionRole::Input,
                host_ctrl_id,
                sid,
                BindLegRole::Control,
                &token,
                Duration::from_secs(5),
            ),
            dial_pinned_leg(
                &viewer_media,
                &media_cands,
                SessionRole::Media,
                host_media_id,
                sid,
                BindLegRole::Media,
                &token,
                Duration::from_secs(5),
            ),
        )
        .expect("bind both legs");
        for seq in 1..=4u64 {
            let ev = key(0x04, seq, InputKind::KeyDown);
            ctrl.send_raw_datagram(encode_pinned_input(&ev)).expect("send PIIN");
        }
        let mut ping = [0u8; 12];
        ping[0..4].copy_from_slice(&MAGIC_CLKP);
        ping[4..12].copy_from_slice(&now_monotonic_us().to_le_bytes());
        ctrl.send_raw_datagram(Bytes::copy_from_slice(&ping)).expect("send CLKP");

        assert!(
            wait_until(Duration::from_secs(3), || stats.control_packets_rx() >= 1).await,
            "host must still process CLKP on a ViewOnly session"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(stats.injected_events(), 0, "ViewOnly must inject 0 events");
        {
            let st = injector.lock().expect("state");
            assert_eq!(st.injected, 0, "custom injector must never be used on ViewOnly");
            assert_eq!(st.release_all_calls, 0, "ViewOnly never instantiates an injector");
        }

        let _ = shutdown_tx.send(true);
        let host_res = tokio::time::timeout(Duration::from_secs(3), host_task)
            .await
            .expect("host exit")
            .expect("join");
        assert!(host_res.is_ok());
        assert!(
            wait_until(Duration::from_secs(2), || ctrl.is_closed() && media.is_closed()).await,
            "host shutdown must close BOTH legs"
        );
        viewer_ctrl.close();
        viewer_media.close();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pinned_bind_rejects_cross_wired_leg_replay_and_wrong_token() {
        let client = QuicPeer::bind_client_only(
            SocketAddr::new(LOOPBACK, 0),
            TrafficClass::InteractiveVoice,
            BufferProfile::Input,
        )
        .expect("bind client");
        let host_ctrl = QuicPeer::bind_mutual_pinned(
            SocketAddr::new(LOOPBACK, 0),
            PathKind::DirectLan,
            TrafficClass::InteractiveVoice,
            BufferProfile::Input,
            client.node_id(),
        )
        .expect("bind host control");
        let addr = host_ctrl.local_addr().expect("addr");
        let host_id = host_ctrl.node_id();
        let token = generate_session_binding_token().expect("token");
        let sid = "scr-bind-attacks";
        let slot = Arc::new(SingleUseBindSlot::new(sid, &token).expect("slot"));
        let cands = [(addr, PathKind::DirectLan)];

        // 1) Cross-wired: a Media proof presented on the Control leg is rejected + closed.
        let (accepted, dialed) = tokio::join!(
            accept_pinned_leg(
                &host_ctrl,
                BindLegRole::Control,
                Arc::clone(&slot),
                Duration::from_millis(900)
            ),
            async {
                let s = client
                    .connect_pinned_with_role(addr, PathKind::DirectLan, SessionRole::Input, host_id)
                    .await
                    .map_err(|e| e.to_string())?;
                let res =
                    send_bind_proof(&s, sid, BindLegRole::Media, &token, Duration::from_millis(600))
                        .await;
                Ok::<_, String>((s, res))
            }
        );
        assert!(accepted.is_err(), "cross-wired leg must not be accepted");
        let (cross_sess, cross_res) = dialed.expect("tls handshake");
        assert!(cross_res.is_err());
        assert!(wait_until(Duration::from_secs(1), || cross_sess.is_closed()).await);
        assert!(!slot.is_consumed(BindLegRole::Control));

        // 2) Wrong token on the right leg is rejected.
        let wrong = generate_session_binding_token().expect("token");
        let (accepted, dialed) = tokio::join!(
            accept_pinned_leg(
                &host_ctrl,
                BindLegRole::Control,
                Arc::clone(&slot),
                Duration::from_millis(900)
            ),
            dial_pinned_leg(
                &client,
                &cands,
                SessionRole::Input,
                host_id,
                sid,
                BindLegRole::Control,
                &wrong,
                Duration::from_millis(700),
            )
        );
        assert!(accepted.is_err() && dialed.is_err());
        assert!(!slot.is_consumed(BindLegRole::Control));

        // 3) Valid proof binds exactly once.
        let (accepted, dialed) = tokio::join!(
            accept_pinned_leg(
                &host_ctrl,
                BindLegRole::Control,
                Arc::clone(&slot),
                Duration::from_secs(3)
            ),
            dial_pinned_leg(
                &client,
                &cands,
                SessionRole::Input,
                host_id,
                sid,
                BindLegRole::Control,
                &token,
                Duration::from_secs(3),
            )
        );
        let accepted = accepted.expect("valid bind accepted");
        let (dialed, _, _) = dialed.expect("valid bind acknowledged");
        assert!(slot.is_consumed(BindLegRole::Control));

        // 4) Replaying the same (session_id, Control) proof on a fresh connection fails closed.
        let (replay_accept, replay_dial) = tokio::join!(
            accept_pinned_leg(
                &host_ctrl,
                BindLegRole::Control,
                Arc::clone(&slot),
                Duration::from_millis(900)
            ),
            dial_pinned_leg(
                &client,
                &cands,
                SessionRole::Input,
                host_id,
                sid,
                BindLegRole::Control,
                &token,
                Duration::from_millis(700),
            )
        );
        assert!(replay_accept.is_err(), "replayed token must be rejected");
        assert!(replay_dial.is_err());
        assert!(!accepted.is_closed() && !dialed.is_closed(), "bound session unaffected");

        accepted.close();
        dialed.close();
        host_ctrl.close();
        client.close();
    }

    #[tokio::test]
    async fn grant_conversion_validates_direction_token_and_skips_unscoped_link_local() {
        let (transport, advert) =
            PinnedViewerTransport::bind_for_direction(LOOPBACK, ScreenDialDirection::ViewerDialsHost)
                .expect("bind");
        let token = generate_session_binding_token().expect("token");
        let link_local: SocketAddr = "[fe80::1]:41000".parse().expect("addr");
        let mut g = grant(
            "scr-grant",
            &token,
            ScreenDialDirection::ViewerDialsHost,
            ScreenPermission::ViewOnly,
            advert.control_node_id,
            advert.media_node_id,
            vec![lan(link_local), lan("192.168.0.10:41000".parse().expect("addr"))],
            vec![lan("192.168.0.10:41001".parse().expect("addr"))],
        );
        let cfg = PinnedViewerConfig::from_grant(&g, transport).expect("valid grant");
        assert_eq!(cfg.control_candidates.len(), 1, "unscoped fe80:: skipped");
        assert_eq!(cfg.permissions, ScreenPermission::ViewOnly);

        // Direction mismatch fails closed.
        let (late, _) =
            PinnedViewerTransport::bind_for_direction(LOOPBACK, ScreenDialDirection::HostDialsViewer)
                .expect("bind late");
        assert!(PinnedViewerConfig::from_grant(&g, late).is_err());

        // Malformed token fails closed.
        g.session_binding_token = "NOT-A-TOKEN".into();
        let (t2, _) =
            PinnedViewerTransport::bind_for_direction(LOOPBACK, ScreenDialDirection::ViewerDialsHost)
                .expect("bind");
        assert!(PinnedViewerConfig::from_grant(&g, t2).is_err());
    }

    #[tokio::test]
    async fn pinned_send_aborts_oversized_frame_and_requests_idr_without_closing() {
        use crate::recovery::{FirstPictureRecoveryConfig, GenerationFencedAbrGate};
        use crate::telemetry_hub::TelemetryHub;
        use host::{PinnedSendOutcome, handle_pinned_oversized_datagram, send_encoded_frame_pinned};
        use plugged_in_media::{EncodedFrame, VideoCodec};
        use plugged_in_transport::{NetProfile, SimSession};

        let (media_tx, media_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 21);
        media_tx.set_max_datagram_size(1452);
        let frame = EncodedFrame {
            frame_id: 7,
            capture_seq: 7,
            capture_ts_us: 1,
            source_pts_us: 0,
            encode_done_us: 0,
            last_injected_input_seq: 0,
            send_ts_us: 0,
            first_slice_rx_us: 0,
            fec_recovered: false,
            width: 1280,
            height: 720,
            codec: VideoCodec::Hevc,
            is_keyframe: false,
            param_sets: None,
            hvcc_payload: vec![0xA5; 12_000],
        };
        let stale = crate::media_send::effective_max_dgram(&media_tx, LOOPBACK);
        media_tx.set_max_datagram_size(1200);
        let outcome = send_encoded_frame_pinned(&media_tx, &frame, stale, 8).await;
        let PinnedSendOutcome::OversizedDatagram {
            attempted,
            max_allowed,
        } = outcome
        else {
            panic!("expected OversizedDatagram, got {outcome:?}");
        };
        assert_eq!(media_tx.stats().udp_tx.datagrams, 0, "remaining slices aborted");

        let stats = PinnedHostStats::new();
        let telemetry = TelemetryHub::in_memory();
        let abr = std::sync::Mutex::new(GenerationFencedAbrGate::new(
            1,
            20_000,
            750,
            35_000,
            FirstPictureRecoveryConfig::default(),
        ));
        let _ = abr.lock().map(|mut g| g.poll_action(now_monotonic_us(), false));
        handle_pinned_oversized_datagram(&stats, Some(&telemetry), &abr, &frame, attempted, max_allowed);
        assert_eq!(stats.oversized_datagram_drops(), 1);
        assert!(
            abr.lock()
                .map(|mut g| g.poll_action(now_monotonic_us(), false).force_keyframe)
                .unwrap_or(false)
        );
        assert!(telemetry.flight_recorder().to_trace_events("t").iter().any(|ev| matches!(
            ev.event,
            crate::telemetry::TraceEventKind::DropEvent {
                stage: crate::telemetry::DropStage::HostOversizedDatagram,
                ..
            }
        )));
        assert!(!media_tx.is_closed());

        // Next frame at the live ceiling sends cleanly with every slice <= 1200 B.
        let live = crate::media_send::effective_max_dgram(&media_tx, LOOPBACK);
        assert_eq!(
            send_encoded_frame_pinned(&media_tx, &frame, live, 8).await,
            PinnedSendOutcome::Sent
        );
        while let Ok(Ok(d)) =
            tokio::time::timeout(Duration::from_millis(20), media_rx.recv_raw_datagram()).await
        {
            assert!(d.len() <= 1200);
        }
    }
}
