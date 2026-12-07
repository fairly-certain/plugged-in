//! Single-connection mutually-pinned Phase 3A screen-sharing host streamer and zero-copy viewer.
//!
//! Operates over a single ephemeral mutually-pinned QUIC `PeerSession` (`SessionRole::Media`),
//! demultiplexing unambiguous RFC 9221 datagrams:
//! - `PIVD` video slices (`FrameReassembler` + hardware HEVC encode/decode)
//! - `PICR` 120 Hz hardware cursor updates (`CursorDatagram`)
//! - `VACK` 50 ms ABR + keyframe recovery feedback (`LiveVideoAbr`)
//! - `CLKP` / `CLKR` RTT probes, `SYNC`, and `RDY0` warm-up confirmation
//! - 32-byte `InputEvent` (ONLY when `allow_input == true`, with unconditional `release_all` on exit)

mod encoder;
mod host;
mod viewer;

pub use host::{PinnedHostConfig, PinnedHostStats, run_pinned_host_streamer};
pub use viewer::{PinnedViewerConfig, PinnedViewerHandle, spawn_pinned_viewer};

use std::time::Duration;

use bytes::Bytes;
use plugged_in_media::now_monotonic_us;
use plugged_in_protocol::{INPUT_EVENT_WIRE_LEN, InputEvent, InputKind};
use plugged_in_transport::PeerSession;

pub(crate) const PINNED_HAPPY_EYEBALLS_HEADSTART: Duration = Duration::from_millis(120);
pub(crate) const PINNED_VIEWER_DIAL_DEADLINE: Duration = Duration::from_secs(6);
pub(crate) const PINNED_MTU_CLAMP: usize = 1162;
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

pub(crate) fn send_pinned_input_datagram(session: &PeerSession, ev: &InputEvent) {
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

pub(crate) fn send_pinned_release_all(session: &PeerSession) {
    let ev = InputEvent::new(0, now_monotonic_us(), InputKind::ReleaseAll, 0, 0, 0);
    send_pinned_input_datagram(session, &ev);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FramePresentation, VideoFrame};
    use plugged_in_platform::{BufferProfile, TrafficClass};
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::Instant;

    use plugged_in_transport::{PathKind, QuicPeer, SessionRole};

    use crate::{HostSourceMode, MAGIC_CLKP, ScreenShareHost};

    struct PinnedUnitSink {
        frames: AtomicU64,
        connected: AtomicBool,
        disconnected: AtomicBool,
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

        fn on_peer_connected(&self, _peer_addr: SocketAddr) {
            self.connected.store(true, Ordering::SeqCst);
        }

        fn on_peer_disconnected(&self, _listen_addr: SocketAddr) {
            self.disconnected.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn pinned_host_and_viewer_enforce_allow_input_and_happy_eyeballs() {
        // Case 1: allow_input = true with Happy-Eyeballs (dead candidate + real host candidate).
        let viewer_peer = QuicPeer::bind_client_only(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            TrafficClass::InteractiveVideo,
            BufferProfile::Media,
        )
        .expect("bind viewer peer");
        let host_peer = QuicPeer::bind_mutual_pinned(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            PathKind::DirectLan,
            TrafficClass::InteractiveVideo,
            BufferProfile::Media,
            viewer_peer.node_id(),
        )
        .expect("bind host peer");

        let host_addr = host_peer.local_addr().expect("host addr");
        let host_node_id = host_peer.node_id();
        let stats = Arc::new(PinnedHostStats::new());
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        let stats_host = Arc::clone(&stats);
        let host_task = tokio::spawn(async move {
            let sess = host_peer
                .accept()
                .await
                .expect("accept ok")
                .expect("session");
            let res = run_pinned_host_streamer(PinnedHostConfig {
                session: sess.clone(),
                source: HostSourceMode::Synthetic,
                allow_input: true,
                seat_lease: None,
                use_noop_injector: true,
                shutdown: shutdown_rx,
                stats: stats_host,
            })
            .await;
            sess.close();
            host_peer.close();
            res
        });

        let sink = Arc::new(PinnedUnitSink {
            frames: AtomicU64::new(0),
            connected: AtomicBool::new(false),
            disconnected: AtomicBool::new(false),
        });
        // Put an unreachable port first, then the real host as Tailscale fallback so Happy-Eyeballs
        // must race and pick the live candidate cleanly.
        let dead_probe = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind dead probe");
        let dead_addr = dead_probe.local_addr().expect("dead addr");
        drop(dead_probe);

        let handle = spawn_pinned_viewer(
            PinnedViewerConfig {
                peer: viewer_peer,
                expected_host: host_node_id,
                candidates: vec![
                    (dead_addr, PathKind::DirectLan),
                    (host_addr, PathKind::Tailscale),
                ],
                allow_input: true,
            },
            Arc::clone(&sink) as Arc<dyn ScreenShareHost>,
        );

        let deadline = Instant::now() + Duration::from_secs(6);
        let mut sent_input = false;
        while Instant::now() < deadline {
            if sink.connected.load(Ordering::SeqCst) && !sent_input {
                handle.forward_input(InputEvent::new(
                    1,
                    now_monotonic_us(),
                    InputKind::KeyDown,
                    0x04,
                    1,
                    0,
                ));
                handle.forward_input(InputEvent::new(
                    2,
                    now_monotonic_us(),
                    InputKind::MouseAbs,
                    0,
                    32768,
                    32768,
                ));
                sent_input = true;
            }
            if sink.frames.load(Ordering::SeqCst) >= 3 && stats.injected_events() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        assert!(sink.frames.load(Ordering::SeqCst) >= 3);
        assert!(stats.frames_sent() > 0);
        assert!(stats.injected_events() >= 2);

        // Shutting down host must cleanly release held keys (KeyDown 0x04 above) and exit Ok(()).
        let _ = shutdown_tx.send(true);
        let host_res = tokio::time::timeout(Duration::from_secs(3), host_task)
            .await
            .expect("host exit timeout")
            .expect("host join");
        assert!(host_res.is_ok(), "host exited with error: {host_res:?}");
        handle.shutdown();

        // Case 2: allow_input = false must ignore any incoming InputEvent datagrams on host.
        let viewer_peer2 = QuicPeer::bind_client_only(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            TrafficClass::InteractiveVideo,
            BufferProfile::Media,
        )
        .expect("bind viewer peer 2");
        let host_peer2 = QuicPeer::bind_mutual_pinned(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            PathKind::DirectLan,
            TrafficClass::InteractiveVideo,
            BufferProfile::Media,
            viewer_peer2.node_id(),
        )
        .expect("bind host peer 2");
        let host_addr2 = host_peer2.local_addr().expect("host addr 2");
        let host_node_id2 = host_peer2.node_id();
        let stats2 = Arc::new(PinnedHostStats::new());
        let (shutdown_tx2, shutdown_rx2) = tokio::sync::watch::channel(false);

        let stats_host2 = Arc::clone(&stats2);
        let host_task2 = tokio::spawn(async move {
            let sess = host_peer2
                .accept()
                .await
                .expect("accept ok")
                .expect("session");
            let res = run_pinned_host_streamer(PinnedHostConfig {
                session: sess.clone(),
                source: HostSourceMode::Synthetic,
                allow_input: false,
                seat_lease: None,
                use_noop_injector: true,
                shutdown: shutdown_rx2,
                stats: stats_host2,
            })
            .await;
            sess.close();
            host_peer2.close();
            res
        });

        // Connect raw client session and send a raw 32-byte InputEvent + CLKP directly to verify
        // host-side enforcement even if a misbehaving viewer tries to inject input.
        let raw_sess = viewer_peer2
            .connect_pinned_with_role(
                host_addr2,
                PathKind::DirectLan,
                SessionRole::Media,
                host_node_id2,
            )
            .await
            .expect("connect view-only");
        let ev = InputEvent::new(1, now_monotonic_us(), InputKind::KeyDown, 0x04, 1, 0);
        raw_sess
            .send_raw_datagram(encode_pinned_input(&ev))
            .expect("send tagged input");
        let mut ping = [0u8; 12];
        ping[0..4].copy_from_slice(&MAGIC_CLKP);
        ping[4..12].copy_from_slice(&now_monotonic_us().to_le_bytes());
        raw_sess
            .send_raw_datagram(Bytes::copy_from_slice(&ping))
            .expect("send clkp");

        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < wait_deadline && stats2.control_packets_rx() == 0 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(
            stats2.control_packets_rx() >= 1,
            "host must process CLKP even when allow_input == false"
        );
        assert_eq!(
            stats2.injected_events(),
            0,
            "host MUST ignore InputEvent datagrams when allow_input == false"
        );

        let _ = shutdown_tx2.send(true);
        raw_sess.close();
        viewer_peer2.close();
        let host_res2 = tokio::time::timeout(Duration::from_secs(3), host_task2)
            .await
            .expect("host2 exit timeout")
            .expect("host2 join");
        assert!(host_res2.is_ok());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pinned_viewer_shutdown_releases_held_key_under_one_second() {
        let viewer_peer = QuicPeer::bind_client_only(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            TrafficClass::InteractiveVideo,
            BufferProfile::Media,
        )
        .expect("bind viewer peer");
        let host_peer = QuicPeer::bind_mutual_pinned(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            PathKind::DirectLan,
            TrafficClass::InteractiveVideo,
            BufferProfile::Media,
            viewer_peer.node_id(),
        )
        .expect("bind host peer");
        let host_addr = host_peer.local_addr().expect("host addr");
        let host_node_id = host_peer.node_id();
        let stats = Arc::new(PinnedHostStats::new());
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        let stats_host = Arc::clone(&stats);
        let host_task = tokio::spawn(async move {
            let sess = host_peer
                .accept()
                .await
                .expect("accept ok")
                .expect("session");
            let res = run_pinned_host_streamer(PinnedHostConfig {
                session: sess.clone(),
                source: HostSourceMode::Synthetic,
                allow_input: true,
                seat_lease: None,
                use_noop_injector: true,
                shutdown: shutdown_rx,
                stats: stats_host,
            })
            .await;
            sess.close();
            host_peer.close();
            res
        });

        let sink = Arc::new(PinnedUnitSink {
            frames: AtomicU64::new(0),
            connected: AtomicBool::new(false),
            disconnected: AtomicBool::new(false),
        });
        let handle = spawn_pinned_viewer(
            PinnedViewerConfig {
                peer: viewer_peer,
                expected_host: host_node_id,
                candidates: vec![(host_addr, PathKind::DirectLan)],
                allow_input: true,
            },
            sink.clone(),
        );

        let connect_deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < connect_deadline && !sink.connected.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(sink.connected.load(Ordering::Acquire), "viewer must connect");

        handle.forward_input(InputEvent::new(
            1,
            now_monotonic_us(),
            InputKind::KeyDown,
            0x04,
            1,
            0,
        ));
        let key_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < key_deadline && stats.injected_events() == 0 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(
            stats.injected_events(),
            1,
            "redundant KeyDown must deduplicate to exactly 1 injected event"
        );

        // Shut down ONLY the viewer (host shutdown_tx is NOT triggered!): host must receive
        // ReleaseAll + CONNECTION_CLOSE and exit cleanly in well under 1 second.
        let shutdown_start = Instant::now();
        handle.shutdown();
        let host_res = tokio::time::timeout(Duration::from_secs(1), host_task)
            .await
            .expect("host must observe viewer shutdown & release held keys in <1s")
            .expect("host join");
        assert!(host_res.is_ok());
        assert!(
            shutdown_start.elapsed() < Duration::from_secs(1),
            "viewer shutdown must close host session in <1s (took {:?})",
            shutdown_start.elapsed()
        );
    }
}
