//! UI-agnostic live screen-sharing and input-over-video session engine for `plugged-in`.
//!
//! Keeps all QUIC Control+Media pairing, hardware capture/encode/decode orchestration,
//! `LiveVideoAbr` (`VirtualAbrV4`), `PICR` 120 Hz hardware cursor streaming, `VACK`/`RDY0`
//! feedback, and host-side `InputInjector` + `ReceiverKeyState::release_all()` strictly inside
//! the core library — with `#![forbid(unsafe_code)]` and zero UI/GPU framework dependencies.
//!
//! Both standalone `plugged-in-desktop` and embedded `somewhere-desktop` (or any Swift/Kotlin/CLI
//! frontend) implement [`ScreenShareHost`] to present decoded [`VideoFrame`]s and fold status.
#![forbid(unsafe_code)]

pub mod audio;
pub mod binding;
pub mod leg_pair;
#[cfg(target_os = "linux")]
pub mod linux_audio;
#[cfg(target_os = "macos")]
pub mod mac_audio;
pub mod recovery;
pub mod relay_clamp;
pub mod stress;
pub mod telemetry;
pub mod three_tier;

mod capture_loop;
mod config;
mod directory;
mod host_streamer;
mod media_send;
mod pairing;
mod pinned;
mod runtime;
mod telemetry_hub;
mod viewer;
mod viewer_decode;

// Linux VA-API returns the coded samples. Untagged HEVC defaults to video range,
// including the output of vah265enc. GStreamer caps can explicitly override it.
// VideoToolbox instead outputs the range requested by its pixel buffer format.
const HEVC_DECODE_FALLBACK: plugged_in_media::ColorMatrix = if cfg!(target_os = "linux") {
    plugged_in_media::ColorMatrix::Bt709Video
} else {
    plugged_in_media::ColorMatrix::Bt709Full
};

pub use binding::{
    BindLegRole, SingleUseBindSlot, generate_session_binding_token, send_bind_proof,
    verify_incoming_bind,
};
pub use config::{
    CursorUpdate, FramePresentation, HostSourceMode, ScreenShareHandle, ScreenShareHost,
    SessionCommand, SessionConfig, SessionLinkStatus, SessionStats, SessionTransportKind,
};
pub use directory::{
    PeerDirectory, PeerDirectoryEntry, StaticPeerDirectory, TailscalePeerDirectory,
};
pub use leg_pair::{LegPair, LegSession, LegTransport};
pub use pinned::{
    PINNED_BULK_WORKLOAD_MIME, PINNED_BULK_WORKLOAD_OFFER_ID, PINNED_VIEWER_DIAL_DEADLINE,
    PinnedBulkWorkloadConfig, PinnedHostConfig, PinnedHostStats, PinnedViewerBulkStats,
    PinnedViewerConfig, PinnedViewerHandle, PinnedViewerTransport, PrestartedMonitorCapture,
    ViewerEndpointAdvertisement, VtDataRateLimitsMode, accept_pinned_leg, dial_pinned_leg,
    dial_pinned_leg_with_scope_ids, expected_bulk_workload_sha256_hex, fill_bulk_workload_chunk,
    run_desktop_host, run_pinned_host_streamer, run_pinned_host_streamer_prestarted,
    run_pinned_host_with_audio, spawn_pinned_viewer, spawn_pinned_viewer_audio_unavailable,
    spawn_pinned_viewer_with_audio,
};
pub use plugged_in_media::{
    AvcLevel, ClampedVideoMode, CodecLevel, CodecLevelLimits, CodecStandard, HevcLevel,
    ReceiverVideoCapability, VideoFrame, VideoModeRequest, clamp_negotiated_video_mode,
};
pub use plugged_in_media::{prewarm_platform_decoder_async, prewarm_platform_encoder_async};
pub use plugged_in_platform::{
    HostCursorSampler, MockCursorSampler, UnsupportedCursorSampler, native_cursor_sampler,
};
pub use plugged_in_protocol::{
    CURSOR_SCALE_1X_Q8, CURSOR_SCALE_2X_Q8, CapturedDisplayGeometry, CursorOwner,
    CursorOwnershipDecision, CursorShape, HostCursorSample, cursor_overlay_top_left_px,
    map_cursor_to_display, resolve_cursor_ownership,
};
pub use plugged_in_transport::{BulkPressureFeed, BulkYieldMode, BulkYieldPolicy};
#[cfg(feature = "iroh-wan")]
pub use plugged_in_transport_iroh as iroh_wan;
pub use relay_clamp::{RELAYED_MAX_KBPS, RelayClampGovernor};
pub use stress::{
    FlightBundleInput, NetemFaultConfig, SessionFlightRecorder, StressController, StressError,
    StressSnapshot, StressStage, WaterfallRecorder, WaterfallSnapshot,
    export_flight_recorder_bundle_json,
};
pub use telemetry_hub::TelemetryHub;
#[cfg(feature = "iroh-wan")]
pub use three_tier::{
    IrohTierDial, QuinnTierDial, ThreeTierDial, accept_iroh_tier, accept_quinn_tier,
    accept_three_tier, dial_three_tier,
};
pub use three_tier::{ThreeTierSchedule, three_tier_schedule};

/// Shared handle to an active Tier 3 `iroh` dual rig (`PinnedHostConfig::iroh_rig`).
#[cfg(feature = "iroh-wan")]
pub type IrohRigHandle = std::sync::Arc<plugged_in_transport_iroh::IrohDualRig>;
/// Uninhabited without `iroh-wan`: `Option<IrohRigHandle>` is always `None`.
#[cfg(not(feature = "iroh-wan"))]
pub type IrohRigHandle = std::convert::Infallible;
pub use recovery::{
    DEFAULT_FIRST_PICTURE_MAX_RETRIES, DEFAULT_FIRST_PICTURE_RETRY_CADENCE_US,
    FirstPictureAckResult, FirstPictureAction, FirstPictureRecovery, FirstPictureRecoveryConfig,
    FirstPictureState, GateAckOutcome, GatePollAction, GenerationFencedAbrGate,
    MAX_FIRST_PICTURE_RETRY_CADENCE_US, next_stream_generation, wire_stream_gen,
};

use std::net::SocketAddr;

use bytes::Bytes;
use plugged_in_protocol::{ControlMessage, VideoAckData};

pub(crate) const MAGIC_CLKP: [u8; 4] = *b"CLKP";
pub(crate) const MAGIC_CLKR: [u8; 4] = *b"CLKR";
pub(crate) const MAGIC_SYNC: [u8; 4] = *b"SYNC";
pub(crate) const MAGIC_RDY0: [u8; 4] = *b"RDY0";
pub(crate) const MAGIC_VACK: [u8; 4] = *b"VACK";
/// Tagged `ControlMessage::VideoStreamConfig` datagram announcing active `stream_gen` and
/// clamped `(width, height, fps)` from host to viewer so viewer `VACK` feedback stays fenced to
/// the exact current stream generation.
pub(crate) const MAGIC_VCFG: [u8; 4] = *b"VCFG";
/// 4-byte capability datagram sent by modern viewers on `ctrl_session` right after connect to
/// opt into `FLAG_HAS_EXT_META` (32-byte extended frame metadata). Legacy viewers never send
/// `EXTM` and continue receiving legacy frames without breakage.
pub(crate) const MAGIC_EXTM: [u8; 4] = *b"EXTM";
/// Authorized stress directive datagram (`VO`, viewer -> host): `STRS` + JSON
/// [`plugged_in_protocol::StressDirective`]. Applied only with the host-side
/// `diagnostics_stress` / owner permission.
pub const MAGIC_STRS: [u8; 4] = *b"STRS";
pub(crate) const MAX_HOLD_US: u32 = 10_000_000;

/// Encode an `STRS` stress directive datagram.
#[must_use]
pub fn encode_stress_directive(directive: &plugged_in_protocol::StressDirective) -> Option<Bytes> {
    let payload = serde_json::to_vec(directive).ok()?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&MAGIC_STRS);
    out.extend_from_slice(&payload);
    Some(Bytes::from(out))
}

/// Decode an `STRS` stress directive datagram (`None` when malformed).
#[must_use]
pub fn decode_stress_directive(dgram: &[u8]) -> Option<plugged_in_protocol::StressDirective> {
    if dgram.len() <= 4 || dgram[..4] != MAGIC_STRS || dgram.len() > 512 {
        return None;
    }
    serde_json::from_slice(&dgram[4..]).ok()
}
/// Minimum interval between prompt decoded-frame `VACK` datagrams (12 ms => up to ~60-83 Hz
/// live ABR feedback cadence, with the 50 ms `ack_tick` acting as the idle fallback timer).
pub(crate) const PROMPT_VACK_MIN_INTERVAL_US: u64 = 12_000;
/// Maximum safe QUIC media datagram payload over Tailscale's 1280 B IPv6/WireGuard floor.
pub(crate) const TAILSCALE_SAFE_MAX_DGRAM: usize = 1162;

pub(crate) fn encode_vack_datagram(ack: &VideoAckData) -> Option<Bytes> {
    let payload = ControlMessage::VideoAck(*ack).to_bytes().ok()?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&MAGIC_VACK);
    out.extend_from_slice(&payload);
    Some(Bytes::from(out))
}

pub(crate) fn encode_vcfg_datagram(
    stream_gen: u32,
    width: u32,
    height: u32,
    fps: u32,
    virtual_display: bool,
    cursor_separated: bool,
) -> Option<Bytes> {
    let msg = ControlMessage::VideoStreamConfig {
        stream_gen,
        width: width.min(u32::from(u16::MAX)) as u16,
        height: height.min(u32::from(u16::MAX)) as u16,
        fps: fps.min(u32::from(u16::MAX)) as u16,
        virtual_display,
        cursor_separated,
    };
    let payload = msg.to_bytes().ok()?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&MAGIC_VCFG);
    out.extend_from_slice(&payload);
    Some(Bytes::from(out))
}

pub(crate) fn ephemeral_bind_for(remote: SocketAddr) -> SocketAddr {
    if remote.is_ipv6() {
        SocketAddr::from(([0u16; 8], 0))
    } else {
        SocketAddr::from(([0u8; 4], 0))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use plugged_in_media::NullDecoderFactory;

    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use plugged_in_media::{CursorDatagram, now_monotonic_us};
    use plugged_in_protocol::{InputEvent, InputKind};
    use plugged_in_transport::{PathKind, QuicPeer, SessionRole};

    use crate::directory::resolve_peer_transport;

    struct TestSink {
        frames: AtomicU64,
        surface_frames: AtomicU64,
        last_surface_dims: Mutex<(u32, u32)>,
        injected: AtomicU64,
        connected: AtomicBool,
        last_echoed_input_seq: AtomicU64,
        last_capture_seq: AtomicU64,
        presented_callbacks: AtomicU64,
        cursor_updates: AtomicU64,
        transport_events: Mutex<Vec<(SessionTransportKind, String)>>,
    }

    impl TestSink {
        fn new() -> Self {
            Self {
                frames: AtomicU64::new(0),
                surface_frames: AtomicU64::new(0),
                last_surface_dims: Mutex::new((0, 0)),
                injected: AtomicU64::new(0),
                connected: AtomicBool::new(false),
                last_echoed_input_seq: AtomicU64::new(0),
                last_capture_seq: AtomicU64::new(0),
                presented_callbacks: AtomicU64::new(0),
                cursor_updates: AtomicU64::new(0),
                transport_events: Mutex::new(Vec::new()),
            }
        }
    }

    impl ScreenShareHost for TestSink {
        fn on_video_frame(&self, _frame: &VideoFrame, is_warmup: bool) -> FramePresentation {
            if !is_warmup {
                self.frames.fetch_add(1, Ordering::SeqCst);
            }
            FramePresentation {
                presented: !is_warmup,
                zero_copy: true,
                used_nv12_renderer: false,
                gpu_ms: 0.25,
            }
        }

        fn on_surface_rendered(
            &self,
            _frame_id: u32,
            width: u32,
            height: u32,
            _decode_done_us: u64,
        ) {
            if let Ok(mut d) = self.last_surface_dims.lock() {
                *d = (width, height);
            }
            self.surface_frames.fetch_add(1, Ordering::SeqCst);
        }

        fn on_frame_meta(
            &self,
            _frame_id: u32,
            capture_seq: u64,
            _source_pts_us: u64,
            last_injected_input_seq: u64,
        ) {
            if capture_seq > 0 {
                self.last_capture_seq.store(capture_seq, Ordering::SeqCst);
            }
            if last_injected_input_seq > 0 {
                self.last_echoed_input_seq
                    .store(last_injected_input_seq, Ordering::SeqCst);
            }
        }

        fn on_frame_presented(&self, _frame_id: u32, _present_ts_us: u64) {
            self.presented_callbacks.fetch_add(1, Ordering::SeqCst);
        }

        fn on_cursor(&self, _cursor: CursorUpdate) {
            self.cursor_updates.fetch_add(1, Ordering::SeqCst);
        }

        fn on_transport_discovered(&self, kind: SessionTransportKind, label: String) {
            if let Ok(mut g) = self.transport_events.lock() {
                g.push((kind, label));
            }
        }

        fn on_peer_connected(&self, _peer_addr: SocketAddr) {
            self.connected.store(true, Ordering::SeqCst);
        }

        fn on_host_injected_count(&self, count: u64) {
            self.injected.store(count, Ordering::SeqCst);
        }
    }

    /// Reserve a free loopback UDP control address (the media leg is OS-assigned and announced
    /// via `MAGIC_MEDI`; no `port + 1` neighbour is required).
    fn alloc_ephemeral_loopback_addr() -> Option<SocketAddr> {
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").ok()?;
        probe.local_addr().ok()
    }

    #[test]
    fn screen_share_session_synthetic_loopback_delivers_frames_and_input() {
        let Some(listen_addr) = alloc_ephemeral_loopback_addr() else {
            return;
        };

        let sink = Arc::new(TestSink::new());
        let mut cfg = SessionConfig::new(listen_addr);
        cfg.use_noop_injector = true;

        let handle = ScreenShareHandle::spawn(cfg, Arc::clone(&sink) as Arc<dyn ScreenShareHost>);
        std::thread::sleep(Duration::from_millis(120));

        // Dynamically start outgoing synthetic sharing to our own loopback listener.
        handle.start_host(listen_addr, HostSourceMode::Synthetic);

        let deadline = Instant::now() + Duration::from_secs(6);
        let mut sent_input = false;
        while Instant::now() < deadline {
            if sink.connected.load(Ordering::SeqCst) && !sent_input {
                handle.send(SessionCommand::ForwardInput(InputEvent::new(
                    77,
                    now_monotonic_us(),
                    InputKind::MouseAbs,
                    0,
                    32768,
                    32768,
                )));
                handle.frame_presented(1, now_monotonic_us());
                sent_input = true;
            }
            if sink.frames.load(Ordering::SeqCst) >= 3
                && sink.injected.load(Ordering::SeqCst) >= 1
                && sink.last_echoed_input_seq.load(Ordering::SeqCst) == 77
                && sink.presented_callbacks.load(Ordering::SeqCst) >= 1
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        let got_frames = sink.frames.load(Ordering::SeqCst);
        let got_injected = sink.injected.load(Ordering::SeqCst);
        let got_echoed = sink.last_echoed_input_seq.load(Ordering::SeqCst);
        let got_cap_seq = sink.last_capture_seq.load(Ordering::SeqCst);
        let got_presented = sink.presented_callbacks.load(Ordering::SeqCst);
        handle.stop_host();
        handle.shutdown();

        assert!(
            got_frames >= 3,
            "expected >= 3 decoded loopback frames, got {got_frames}"
        );
        assert!(
            got_injected >= 1,
            "expected >= 1 host-injected input event, got {got_injected}"
        );
        assert_eq!(
            got_echoed, 77,
            "expected host to echo last_injected_input_seq=77 over wire, got {got_echoed}"
        );
        assert!(
            got_cap_seq >= 1,
            "expected non-zero capture_seq over wire, got {got_cap_seq}"
        );
        assert!(
            got_presented >= 1,
            "expected FramePresented callback to fire, got {got_presented}"
        );
    }

    #[test]
    fn viewer_dials_host_with_null_decoder_factory_works_over_loopback() {
        let Some(host_listen_addr) = alloc_ephemeral_loopback_addr() else {
            return;
        };
        let Some(dummy_viewer_listen) = alloc_ephemeral_loopback_addr() else {
            return;
        };

        let host_sink = Arc::new(TestSink::new());
        let mut host_cfg = SessionConfig::new(dummy_viewer_listen)
            .with_host_listen_addr(host_listen_addr)
            .with_peer_directory(Arc::new(StaticPeerDirectory::default()));
        host_cfg.initial_host_source = HostSourceMode::Synthetic;
        host_cfg.use_noop_injector = true;

        let viewer_sink = Arc::new(TestSink::new());
        let mut viewer_cfg = SessionConfig::new(dummy_viewer_listen)
            .with_viewer_dial_target(host_listen_addr)
            .with_decoder_factory(Arc::new(NullDecoderFactory))
            .with_peer_directory(Arc::new(StaticPeerDirectory::default()));
        viewer_cfg.use_noop_injector = true;

        let host_handle =
            ScreenShareHandle::spawn(host_cfg, Arc::clone(&host_sink) as Arc<dyn ScreenShareHost>);
        std::thread::sleep(Duration::from_millis(120));
        let viewer_handle = ScreenShareHandle::spawn(
            viewer_cfg,
            Arc::clone(&viewer_sink) as Arc<dyn ScreenShareHost>,
        );

        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            if viewer_sink.surface_frames.load(Ordering::SeqCst) >= 3 {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        let surface_frames = viewer_sink.surface_frames.load(Ordering::SeqCst);
        viewer_handle.shutdown();
        host_handle.shutdown();

        assert!(
            surface_frames >= 3,
            "expected >= 3 NullVideoDecoder RenderedToSurface frames in viewer-dials-host mode, got {surface_frames}"
        );
    }

    #[tokio::test]
    async fn peer_directory_matches_exact_connected_ip_not_first_peer() {
        let dir = StaticPeerDirectory::new(vec![
            PeerDirectoryEntry {
                host_name: "alpha-phone".into(),
                ips: vec!["100.64.0.10".parse().expect("ip")],
                transport_kind: SessionTransportKind::DerpRelay,
                relay: Some("fra".into()),
                hybrid_pq: false,
            },
            PeerDirectoryEntry {
                host_name: "maybe".into(),
                ips: vec!["100.64.0.20".parse().expect("ip")],
                transport_kind: SessionTransportKind::TailscaleDirect,
                relay: None,
                hybrid_pq: true,
            },
        ]);

        let (kind_maybe, label_maybe) =
            resolve_peer_transport(&dir, Some("100.64.0.20".parse().expect("ip"))).await;
        assert_eq!(kind_maybe, SessionTransportKind::TailscaleDirect);
        assert!(label_maybe.contains("maybe"), "label was: {label_maybe}");

        let (kind_phone, label_phone) =
            resolve_peer_transport(&dir, Some("100.64.0.10".parse().expect("ip"))).await;
        assert_eq!(kind_phone, SessionTransportKind::DerpRelay);
        assert!(
            label_phone.contains("alpha-phone") && label_phone.contains("fra"),
            "label was: {label_phone}"
        );

        let (kind_lan, label_lan) =
            resolve_peer_transport(&dir, Some("192.168.0.50".parse().expect("ip"))).await;
        assert_eq!(kind_lan, SessionTransportKind::DirectLan);
        assert!(label_lan.contains("192.168.0.50"), "label was: {label_lan}");

        // Unknown Tailscale IP still classifies as Tailscale via PathKind::classify_ip!
        let (kind_unknown_ts, _) =
            resolve_peer_transport(&dir, Some("100.120.5.29".parse().expect("ip"))).await;
        assert_eq!(kind_unknown_ts, SessionTransportKind::TailscaleDirect);
    }

    #[tokio::test]
    async fn picr_cursor_datagrams_over_ctrl_deliver_immediately_without_50ms_throttling() {
        let Some(listen_addr) = alloc_ephemeral_loopback_addr() else {
            return;
        };

        let sink = Arc::new(TestSink::new());
        let mut cfg = SessionConfig::new(listen_addr)
            .with_decoder_factory(Arc::new(NullDecoderFactory))
            .with_peer_directory(Arc::new(StaticPeerDirectory::default()));
        cfg.use_noop_injector = true;

        let handle = ScreenShareHandle::spawn(cfg, Arc::clone(&sink) as Arc<dyn ScreenShareHost>);
        tokio::time::sleep(Duration::from_millis(120)).await;

        let client_ctrl = QuicPeer::bind("127.0.0.1:0".parse().expect("addr"), PathKind::DirectLan)
            .expect("bind ctrl");
        let client_media =
            QuicPeer::bind("127.0.0.1:0".parse().expect("addr"), PathKind::DirectLan)
                .expect("bind media");
        let ctrl_sess = client_ctrl
            .connect_with_role(listen_addr, PathKind::DirectLan, SessionRole::Input)
            .await
            .expect("connect ctrl");
        // Learn the viewer's ephemeral media port + single-use token from `MAGIC_MEDI` on the
        // control leg, then dial media and prove the token (no `port + 1`, no IP pairing).
        let announcement = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let d = ctrl_sess.recv_raw_datagram().await.expect("ctrl recv");
                if let Some(a) = crate::pairing::decode_medi(&d) {
                    break a;
                }
            }
        })
        .await
        .expect("MAGIC_MEDI announcement");
        let media_addr = SocketAddr::new(listen_addr.ip(), announcement.media_port);
        let media_sess = client_media
            .connect_with_role(media_addr, PathKind::DirectLan, SessionRole::Media)
            .await
            .expect("connect media");
        send_bind_proof(
            &media_sess,
            &announcement.session_id,
            BindLegRole::Media,
            &announcement.token,
            Duration::from_secs(2),
        )
        .await
        .expect("media bind proof");

        // Wait until viewer accepts both connections.
        let wait_conn = Instant::now() + Duration::from_secs(2);
        while !sink.connected.load(Ordering::SeqCst) && Instant::now() < wait_conn {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(sink.connected.load(Ordering::SeqCst));

        // Send 5 distinct PICR updates over ctrl_session within ~10ms.
        // If throttled by the 50ms ack_tick, they would coalesce to <= 1 update; with immediate
        // delivery, all 5 must arrive promptly.
        let t0 = Instant::now();
        for seq in 1..=5u32 {
            let pkt =
                CursorDatagram::from_norm(1, 1, seq, 1, true, seq as f32 * 0.1, seq as f32 * 0.1)
                    .encode();
            ctrl_sess
                .send_raw_datagram(Bytes::copy_from_slice(&pkt))
                .expect("send PICR on ctrl");
            tokio::time::sleep(Duration::from_millis(2)).await;
        }

        let deadline = Instant::now() + Duration::from_millis(500);
        while sink.cursor_updates.load(Ordering::SeqCst) < 5 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let elapsed = t0.elapsed();
        let got = sink.cursor_updates.load(Ordering::SeqCst);

        ctrl_sess.close();
        client_ctrl.close();
        client_media.close();
        handle.shutdown();

        assert_eq!(
            got, 5,
            "all 5 PICR cursor updates must be delivered uncoalesced"
        );
        assert!(
            elapsed < Duration::from_millis(150),
            "expected immediate PICR delivery without 50ms tick coalescing, took {elapsed:?}"
        );
    }

    #[test]
    fn negotiated_video_mode_clamps_odd_4k120_to_receiver_1080p60_over_loopback() {
        let Some(host_listen_addr) = alloc_ephemeral_loopback_addr() else {
            return;
        };
        let Some(dummy_viewer_listen) = alloc_ephemeral_loopback_addr() else {
            return;
        };

        let host_sink = Arc::new(TestSink::new());
        let mut host_cfg = SessionConfig::new(dummy_viewer_listen)
            .with_host_listen_addr(host_listen_addr)
            .with_peer_directory(Arc::new(StaticPeerDirectory::default()))
            .with_requested_video_mode(VideoModeRequest {
                width: 3841,
                height: 2161,
                fps: 120,
            })
            .with_receiver_video_capability(ReceiverVideoCapability::hevc_1080p60());
        host_cfg.initial_host_source = HostSourceMode::Synthetic;
        host_cfg.use_noop_injector = true;

        let viewer_sink = Arc::new(TestSink::new());
        let mut viewer_cfg = SessionConfig::new(dummy_viewer_listen)
            .with_viewer_dial_target(host_listen_addr)
            .with_decoder_factory(Arc::new(NullDecoderFactory))
            .with_peer_directory(Arc::new(StaticPeerDirectory::default()));
        viewer_cfg.use_noop_injector = true;

        let host_handle =
            ScreenShareHandle::spawn(host_cfg, Arc::clone(&host_sink) as Arc<dyn ScreenShareHost>);
        std::thread::sleep(Duration::from_millis(120));
        let viewer_handle = ScreenShareHandle::spawn(
            viewer_cfg,
            Arc::clone(&viewer_sink) as Arc<dyn ScreenShareHost>,
        );

        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            if viewer_sink.surface_frames.load(Ordering::SeqCst) >= 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        let surface_frames = viewer_sink.surface_frames.load(Ordering::SeqCst);
        let dims = *viewer_sink.last_surface_dims.lock().expect("dims lock");
        viewer_handle.shutdown();
        host_handle.shutdown();

        assert!(
            surface_frames >= 2,
            "expected >= 2 clamped loopback frames, got {surface_frames}"
        );
        let expected = clamp_negotiated_video_mode(
            VideoModeRequest {
                width: 3841,
                height: 2161,
                fps: 120,
            },
            ReceiverVideoCapability::hevc_1080p60(),
        );
        assert!(expected.was_clamped);
        assert_eq!(dims, (expected.width, expected.height));
        assert!(dims.0.is_multiple_of(2) && dims.1.is_multiple_of(2));
        assert!(dims.0 <= 1920 && dims.1 <= 1080);
    }
}
