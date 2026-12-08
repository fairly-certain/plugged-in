//! `W3-05` per-path bulk yielding through the real clipboard workers (`clean-room-spec-only`,
//! ADR-001).
//!
//! - A real 32 MiB clipboard payload crosses a mutually pinned loopback QUIC pair on the `-10`
//!   bulk stream while `+10` control RPCs and input datagrams stay prompt.
//! - Pressure on one peer's bulk path paces only that peer: an unrelated clean peer keeps
//!   full-size chunks with zero yields (simulated and real QUIC).
//! - `BulkYieldPolicy::disabled()` is a clean single-variable A/B toggle.
#![cfg(feature = "engine")]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use plugged_in_core::clipboard::{ClipboardObserver, shared_clipboard};
use plugged_in_core::{
    BulkPressureFeed, BulkTransferStats, BulkYieldMode, BulkYieldPolicy,
    CLIPBOARD_WORKER_QUEUE_CAPACITY, ClipboardBulkTransport, ClipboardCancelReason,
    ClipboardReceiverSession, ClipboardSenderSession, ClipboardTransferEvent,
    MAX_CLIPBOARD_PAYLOAD_BYTES, RequestDisposition,
};
use plugged_in_platform::PlatformError;
use plugged_in_platform::traits::{
    ClipboardGeneration, ClipboardMeta, ClipboardProvider, payload_too_large_error,
};
use plugged_in_platform::{BufferProfile, TrafficClass};
use plugged_in_protocol::{
    ControlMessage, DisplayRect, DisplayTopology, InputEvent, InputKind, ReceiverKeyState,
};
use plugged_in_transport::{NetProfile, PathKind, PeerSession, QuicPeer, SessionRole, SimSession};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

const MIB: usize = 1024 * 1024;
const MIME_OCTET: &str = "application/octet-stream";
const MIN_CHUNK: usize = 16 * 1024;
const MAX_CHUNK: usize = 64 * 1024;
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(120);

// ---------------------------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------------------------

/// Deterministic, non-repeating payload byte at absolute `offset`.
fn payload_byte(offset: usize, seed: u64) -> u8 {
    let x = (offset as u64 ^ seed).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    ((x >> 56) as u8) ^ (offset as u8)
}

fn deterministic_payload(len: usize, seed: u64) -> Vec<u8> {
    (0..len).map(|i| payload_byte(i, seed)).collect()
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// What a receiver-side provider applied (digest only: the bytes are never retained).
#[derive(Clone, Debug, PartialEq, Eq)]
struct AppliedPayload {
    mime_type: String,
    len: usize,
    digest: [u8; 32],
}

/// Shared view into an [`InMemoryClipboardProvider`] after it is boxed into a
/// `SharedClipboard`.
#[derive(Clone, Default)]
struct ProviderProbe {
    applied: Arc<StdMutex<Option<AppliedPayload>>>,
    reads: Arc<AtomicU64>,
}

impl ProviderProbe {
    fn applied(&self) -> Option<AppliedPayload> {
        self.applied
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn reads(&self) -> u64 {
        self.reads.load(Ordering::Acquire)
    }
}

/// Minimal generation-tracking clipboard holding exactly ONE copy of the local payload.
///
/// The lazy read moves that copy out (no clone); writes are hashed and dropped.
struct InMemoryClipboardProvider {
    generation: u64,
    mime_type: String,
    payload: Option<Vec<u8>>,
    probe: ProviderProbe,
}

impl InMemoryClipboardProvider {
    /// Empty clipboard (receiver side).
    fn empty() -> (Self, ProviderProbe) {
        let probe = ProviderProbe::default();
        let provider = Self {
            generation: 1,
            mime_type: String::new(),
            payload: None,
            probe: probe.clone(),
        };
        (provider, probe)
    }

    /// Clipboard holding `payload` as a fresh local copy (sender side).
    fn with_copy(mime_type: &str, payload: Vec<u8>) -> (Self, ProviderProbe, ClipboardMeta) {
        assert!(payload.len() <= MAX_CLIPBOARD_PAYLOAD_BYTES);
        let (mut provider, probe) = Self::empty();
        provider.generation += 1;
        provider.mime_type = mime_type.to_string();
        let meta = ClipboardMeta {
            change_id: provider.generation,
            mime_type: mime_type.to_string(),
            size_bytes: payload.len() as u64,
            generation: ClipboardGeneration(provider.generation),
        };
        provider.payload = Some(payload);
        (provider, probe, meta)
    }
}

impl ClipboardProvider for InMemoryClipboardProvider {
    fn poll_change(&mut self) -> Option<ClipboardMeta> {
        None
    }

    fn read_bytes(&mut self, mime_type: &str) -> Result<Vec<u8>, PlatformError> {
        if mime_type != self.mime_type {
            return Err(PlatformError::Unavailable("mime mismatch".into()));
        }
        let bytes = self
            .payload
            .take()
            .ok_or_else(|| PlatformError::Unavailable("payload already read".into()))?;
        self.probe.reads.fetch_add(1, Ordering::AcqRel);
        Ok(bytes)
    }

    fn write_bytes(&mut self, mime_type: &str, data: &[u8]) -> Result<(), PlatformError> {
        if data.len() > MAX_CLIPBOARD_PAYLOAD_BYTES {
            return Err(payload_too_large_error(data.len()));
        }
        self.generation += 1;
        self.mime_type = mime_type.to_string();
        *self
            .probe
            .applied
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(AppliedPayload {
            mime_type: mime_type.to_string(),
            len: data.len(),
            digest: sha256(data),
        });
        Ok(())
    }

    fn current_generation(&mut self) -> ClipboardGeneration {
        ClipboardGeneration(self.generation)
    }
}

/// Per-test staging directory removed on drop.
struct TempStagingDir(PathBuf);

impl TempStagingDir {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir()
            .join("plugged-in-core-bulk-tests")
            .join(format!("{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create staging dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempStagingDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Files left under `dir` (recursively); a missing directory counts as empty.
fn leftover_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(leftover_files(&path));
        } else {
            out.push(path);
        }
    }
    out
}

fn event_channel() -> (
    ClipboardObserver,
    mpsc::UnboundedReceiver<ClipboardTransferEvent>,
) {
    let (tx, rx) = mpsc::unbounded_channel();
    let observer: ClipboardObserver = Arc::new(move |ev: &ClipboardTransferEvent| {
        let _ = tx.send(ev.clone());
    });
    (observer, rx)
}

/// Wait for the first event matching `pred`, panicking on timeout or a terminal failure.
async fn wait_for_event(
    rx: &mut mpsc::UnboundedReceiver<ClipboardTransferEvent>,
    what: &str,
    pred: impl Fn(&ClipboardTransferEvent) -> bool,
) -> ClipboardTransferEvent {
    let deadline = tokio::time::Instant::now() + TRANSFER_TIMEOUT;
    loop {
        let ev = tokio::time::timeout_at(deadline, rx.recv())
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for {what}"))
            .unwrap_or_else(|| panic!("event channel closed waiting for {what}"));
        if pred(&ev) {
            return ev;
        }
        assert!(
            !matches!(
                ev,
                ClipboardTransferEvent::SendFailed { .. }
                    | ClipboardTransferEvent::ApplyFailed { .. }
                    | ClipboardTransferEvent::ReadFailed { .. }
                    | ClipboardTransferEvent::Cancelled { .. }
            ),
            "unexpected failure while waiting for {what}: {ev:?}"
        );
    }
}

/// One sender/receiver clipboard session pair over a dedicated transport pair.
struct ClipboardLink {
    sender: Arc<ClipboardSenderSession>,
    receiver: Arc<ClipboardReceiverSession>,
    sender_probe: ProviderProbe,
    receiver_probe: ProviderProbe,
    sender_events: mpsc::UnboundedReceiver<ClipboardTransferEvent>,
    receiver_events: mpsc::UnboundedReceiver<ClipboardTransferEvent>,
    meta: ClipboardMeta,
    expected_digest: [u8; 32],
    expected_len: usize,
    staging: TempStagingDir,
}

impl ClipboardLink {
    fn spawn<T: ClipboardBulkTransport>(
        tag: &str,
        send_transport: Arc<T>,
        recv_transport: Arc<T>,
        payload: Vec<u8>,
        policy: BulkYieldPolicy,
        pressure_feed: Option<BulkPressureFeed>,
    ) -> Self {
        let expected_digest = sha256(&payload);
        let expected_len = payload.len();
        let (sender_cb, sender_probe, meta) =
            InMemoryClipboardProvider::with_copy(MIME_OCTET, payload);
        let (receiver_cb, receiver_probe) = InMemoryClipboardProvider::empty();
        let (sender_obs, sender_events) = event_channel();
        let (receiver_obs, receiver_events) = event_channel();
        let staging = TempStagingDir::new(tag);
        let sender = ClipboardSenderSession::spawn_with_policy(
            send_transport,
            shared_clipboard(Box::new(sender_cb)),
            true,
            policy,
            pressure_feed,
            sender_obs,
        );
        let receiver = ClipboardReceiverSession::spawn(
            recv_transport,
            shared_clipboard(Box::new(receiver_cb)),
            staging.path(),
            true,
            receiver_obs,
        );
        Self {
            sender,
            receiver,
            sender_probe,
            receiver_probe,
            sender_events,
            receiver_events,
            meta,
            expected_digest,
            expected_len,
            staging,
        }
    }

    /// Offer -> receiver authorize -> `ClipboardRequest` (exactly the control-plane sequence).
    fn request(&self) {
        let rec = self
            .sender
            .register_offer(&self.meta)
            .expect("offer registered");
        assert!(self.receiver.authorize(rec.offer_id, &rec.mime_type));
        assert_eq!(
            self.sender.handle_request(rec.offer_id, &rec.mime_type),
            RequestDisposition::Queued
        );
    }

    /// Wait until both sides report completion, then assert exact bytes + digest.
    async fn finish(&mut self) -> BulkTransferStats {
        let offer_id = self.meta.change_id;
        let expected_len = self.expected_len;
        wait_for_event(&mut self.sender_events, "Sent", |ev| {
            matches!(ev, ClipboardTransferEvent::Sent { offer_id: id, bytes }
                if *id == offer_id && *bytes == expected_len)
        })
        .await;
        wait_for_event(&mut self.receiver_events, "Applied", |ev| {
            matches!(ev, ClipboardTransferEvent::Applied { offer_id: id, bytes, .. }
                if *id == offer_id && *bytes == expected_len)
        })
        .await;
        let applied = self
            .receiver_probe
            .applied()
            .expect("receiver applied payload");
        assert_eq!(applied.mime_type, MIME_OCTET);
        assert_eq!(applied.len, self.expected_len, "byte count mismatch");
        assert_eq!(applied.digest, self.expected_digest, "SHA-256 mismatch");
        assert_eq!(self.sender_probe.reads(), 1, "exactly one lazy read");
        let stats = self.sender.last_bulk_stats().expect("bulk stats recorded");
        assert_eq!(stats.bytes_sent, self.expected_len as u64);
        assert_eq!(
            self.sender.total_bulk_bytes_sent(),
            self.expected_len as u64
        );
        stats
    }

    /// Shut both workers down and assert no spool files remain.
    async fn shutdown(self) {
        assert!(
            self.sender
                .shutdown(ClipboardCancelReason::Shutdown, Duration::from_secs(5))
                .await
        );
        assert!(
            self.receiver
                .shutdown(ClipboardCancelReason::Shutdown, Duration::from_secs(5))
                .await
        );
        let left = leftover_files(self.staging.path());
        assert!(left.is_empty(), "spool files left behind: {left:?}");
        assert!(
            !self.receiver.spool_dir().exists()
                || leftover_files(self.receiver.spool_dir()).is_empty()
        );
    }
}

/// Mutually pinned loopback QUIC pair: `(dialer_session, acceptor_session, endpoints)`.
async fn quic_pair() -> (PeerSession, PeerSession, (QuicPeer, QuicPeer)) {
    let loopback: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let client = QuicPeer::bind_with_options(
        loopback,
        PathKind::DirectLan,
        TrafficClass::InteractiveVoice,
        BufferProfile::Input,
    )
    .expect("bind client");
    let server = QuicPeer::bind_mutual_pinned(
        loopback,
        PathKind::DirectLan,
        TrafficClass::InteractiveVoice,
        BufferProfile::Input,
        client.node_id(),
    )
    .expect("bind mutual-pinned server");
    let addr = server.local_addr().expect("server addr");
    let server_id = server.node_id();
    let (dialed, accepted) = tokio::join!(
        client.connect_pinned_with_role(addr, PathKind::DirectLan, SessionRole::Input, server_id),
        server.accept(),
    );
    let dialed = dialed.expect("pinned dial");
    let accepted = accepted.expect("accept").expect("session");
    (dialed, accepted, (client, server))
}

/// Keep `feed` under live ABR stress until `done` fires (the ABR fields go stale after
/// `pressure_stale_after`, so a long transfer needs periodic refresh like a real ABR loop).
fn spawn_abr_stress(
    feed: BulkPressureFeed,
    drain_pause_ms: u64,
    abr_queue_us: u64,
) -> tokio::sync::oneshot::Sender<()> {
    let (done_tx, mut done_rx) = tokio::sync::oneshot::channel::<()>();
    feed.update_abr_now(Some(drain_pause_ms), true, abr_queue_us);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(25));
        loop {
            tokio::select! {
                _ = &mut done_rx => return,
                _ = tick.tick() => feed.update_abr_now(Some(drain_pause_ms), true, abr_queue_us),
            }
        }
    });
    done_tx
}

// ---------------------------------------------------------------------------------------------
// Test 1: real 32 MiB end-to-end QUIC transfer with concurrent +10 control and input
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_32mib_quic_clipboard_transfer_and_concurrent_control() {
    const TOTAL: usize = 32 * MIB;
    assert_eq!(TOTAL, 33_554_432);
    assert_eq!(TOTAL, MAX_CLIPBOARD_PAYLOAD_BYTES);
    assert_eq!(CLIPBOARD_WORKER_QUEUE_CAPACITY, 4);

    let (a, b, endpoints) = quic_pair().await;

    // Persistent +10 control channel (alongside the -10 bulk stream). The acceptor only sees
    // the bidi stream once the opener writes, so the first RPC also establishes it.
    let mut ctrl_a = a.open_control_channel().await.expect("open control");
    ctrl_a
        .send(&ControlMessage::FocusEnter {
            epoch: 0,
            edge_normalized: 0.5,
        })
        .await
        .expect("prime control");
    let mut ctrl_b = b.accept_control_channel().await.expect("accept control");
    assert!(matches!(
        ctrl_b.recv().await.expect("prime recv"),
        ControlMessage::FocusEnter { epoch: 0, .. }
    ));
    // Echo server on peer B: FocusEnter -> FocusAck, TopologyUpdate -> TopologyUpdate.
    let echo = tokio::spawn(async move {
        while let Ok(msg) = ctrl_b.recv().await {
            let reply = match msg {
                ControlMessage::FocusEnter { epoch, .. } => ControlMessage::FocusAck { epoch },
                topo @ ControlMessage::TopologyUpdate(_) => topo,
                _ => continue,
            };
            if ctrl_b.send(&reply).await.is_err() {
                return;
            }
        }
    });

    // Input receiver on peer B feeding the zero-stuck-keys tracker.
    let (input_tx, mut input_rx) = mpsc::unbounded_channel::<(InputKind, usize)>();
    let input_sess = b.clone();
    let input_task = tokio::spawn(async move {
        let mut keys = ReceiverKeyState::new();
        while let Ok(ev) = input_sess.recv_input_datagram().await {
            match ev.kind {
                InputKind::KeyDown => {
                    keys.on_key_down(ev.code as u8, ev.ts_us);
                }
                InputKind::KeyUp => {
                    keys.on_key_up(ev.code as u8, ev.ts_us);
                }
                InputKind::ReleaseAll => keys.release_all(|_| {}),
                _ => continue,
            }
            let mut held = 0usize;
            keys.pressed_keys().for_each_set(|_| held += 1);
            if input_tx.send((ev.kind, held)).is_err() {
                return;
            }
        }
    });

    let send_transport = Arc::new(a.clone());
    let recv_transport = Arc::new(b.clone());
    let payload = deterministic_payload(TOTAL, 0x32);
    let mut link = ClipboardLink::spawn(
        "quic-32mib",
        send_transport,
        recv_transport,
        payload,
        BulkYieldPolicy::default(),
        None,
    );
    let started = Instant::now();
    link.request();

    // Wait until the outbound worker has dequeued the job and lazily read the payload.
    while link.sender_probe.reads() == 0 {
        assert!(
            started.elapsed() < TRANSFER_TIMEOUT,
            "worker never read payload"
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    // Bounded worker queue: with the worker busy, exactly CAPACITY further requests queue and
    // the next is dropped instead of stalling the control reader. These offers carry a stale
    // generation so the queued jobs send nothing.
    let mut dispositions = Vec::new();
    for i in 0..=CLIPBOARD_WORKER_QUEUE_CAPACITY as u64 {
        let stale = ClipboardMeta {
            change_id: 1_000 + i,
            mime_type: MIME_OCTET.to_string(),
            size_bytes: 1,
            generation: ClipboardGeneration(0),
        };
        let rec = link.sender.register_offer(&stale).expect("stale offer");
        dispositions.push(link.sender.handle_request(rec.offer_id, &rec.mime_type));
    }
    assert_eq!(
        &dispositions[..CLIPBOARD_WORKER_QUEUE_CAPACITY],
        &[RequestDisposition::Queued; CLIPBOARD_WORKER_QUEUE_CAPACITY]
    );
    assert_eq!(
        dispositions[CLIPBOARD_WORKER_QUEUE_CAPACITY],
        RequestDisposition::QueueFull
    );

    // +10 control RPCs while the -10 bulk transfer is in flight.
    let mut rpc_max = Duration::ZERO;
    let mut rpcs_during_bulk = 0u32;
    for epoch in 1..=16u32 {
        let in_flight = link.sender.last_bulk_stats().is_none();
        let t0 = Instant::now();
        let req = if epoch % 2 == 0 {
            ControlMessage::TopologyUpdate(DisplayTopology {
                generation: epoch,
                displays: vec![DisplayRect {
                    x: 0,
                    y: 0,
                    width: 2560,
                    height: 1440,
                    scale_milli: 2000,
                }],
            })
        } else {
            ControlMessage::FocusEnter {
                epoch,
                edge_normalized: 0.25,
            }
        };
        ctrl_a.send(&req).await.expect("control send");
        let reply = tokio::time::timeout(Duration::from_secs(2), ctrl_a.recv())
            .await
            .expect("control RPC stalled behind bulk")
            .expect("control recv");
        match (&req, &reply) {
            (
                ControlMessage::FocusEnter { epoch: e, .. },
                ControlMessage::FocusAck { epoch: r },
            ) => {
                assert_eq!(e, r);
            }
            (ControlMessage::TopologyUpdate(t), ControlMessage::TopologyUpdate(r)) => {
                assert_eq!(t, r);
            }
            other => panic!("unexpected RPC pair {other:?}"),
        }
        rpc_max = rpc_max.max(t0.elapsed());
        if in_flight && link.sender.last_bulk_stats().is_none() {
            rpcs_during_bulk += 1;
        }
    }

    // Input datagrams (KeyDown -> KeyUp -> ReleaseAll) during the bulk transfer. Datagrams are
    // unreliable, so each step is resent until observed (loopback loss is rare).
    let mut seq = 0u64;
    let mut input_max = Duration::ZERO;
    let mut inputs_during_bulk = 0u32;
    for (kind, code, expect_held) in [
        (InputKind::KeyDown, 0x04u16, 1usize),
        (InputKind::KeyUp, 0x04, 0),
        (InputKind::KeyDown, 0x05, 1),
        (InputKind::ReleaseAll, 0, 0),
    ] {
        let in_flight = link.sender.last_bulk_stats().is_none();
        let t0 = Instant::now();
        let mut observed = None;
        for _attempt in 0..20 {
            seq += 1;
            let ev = InputEvent::new(seq, seq * 1_000, kind, code, 1, 0);
            a.send_input_datagram(&ev).expect("input datagram");
            if let Ok(Some(got)) =
                tokio::time::timeout(Duration::from_millis(100), input_rx.recv()).await
            {
                // Drain duplicates of earlier steps.
                if got.0 == kind {
                    observed = Some(got);
                    break;
                }
            }
        }
        let (got_kind, held) = observed.unwrap_or_else(|| panic!("{kind:?} never arrived"));
        assert_eq!(got_kind, kind);
        assert_eq!(held, expect_held, "held keys after {kind:?}");
        input_max = input_max.max(t0.elapsed());
        if in_flight && link.sender.last_bulk_stats().is_none() {
            inputs_during_bulk += 1;
        }
    }

    let stats = link.finish().await;
    let elapsed = started.elapsed();
    eprintln!(
        "32 MiB: {elapsed:?}, chunks={}, yields={}, chunk=[{}..{}], rpc_max={rpc_max:?} \
         ({rpcs_during_bulk} during bulk), input_max={input_max:?} ({inputs_during_bulk} during bulk)",
        stats.chunks_sent, stats.yield_events, stats.min_chunk_bytes, stats.max_chunk_bytes
    );
    assert!(stats.chunks_sent >= (TOTAL / MAX_CHUNK) as u64);
    assert!(stats.max_chunk_bytes <= MAX_CHUNK);
    assert!(stats.min_chunk_bytes >= MIN_CHUNK);
    assert!(
        rpcs_during_bulk > 0,
        "no control RPC completed while the bulk transfer was in flight"
    );
    assert!(
        rpc_max < Duration::from_millis(500),
        "slow control RPC: {rpc_max:?}"
    );
    assert!(
        input_max < Duration::from_millis(500),
        "slow input: {input_max:?}"
    );

    // The queued stale jobs drain without sending anything.
    for _ in 0..CLIPBOARD_WORKER_QUEUE_CAPACITY {
        wait_for_event(&mut link.sender_events, "StaleOffer", |ev| {
            matches!(ev, ClipboardTransferEvent::StaleOffer { .. })
        })
        .await;
    }
    assert_eq!(link.sender.total_bulk_bytes_sent(), TOTAL as u64);

    link.shutdown().await;
    echo.abort();
    input_task.abort();
    a.close();
    b.close();
    endpoints.0.close();
    endpoints.1.close();
}

// ---------------------------------------------------------------------------------------------
// Test 2: per-path yielding isolates an unrelated peer (deterministic SimSession)
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn per_path_yielding_isolates_unrelated_peer_sim() {
    const LEN: usize = MIB;

    // Peer A: normal 1 ms RTT that becomes congested mid-transfer, plus ABR pressure.
    let (a_send, a_recv) = SimSession::pair(NetProfile::LAN_CLEAN, 0xA);
    a_send.set_rtt_override(Some(Duration::from_millis(1)));
    let feed_a = BulkPressureFeed::new();
    let stop_a = spawn_abr_stress(feed_a.clone(), 10, 18_000);
    let a_send = Arc::new(a_send);
    let congest = {
        let a = Arc::clone(&a_send);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            a.set_rtt_override(Some(Duration::from_millis(25)));
            a.inject_congestion_events(4);
        })
    };

    // Peer B: clean low-RTT path, no congestion, no ABR pressure.
    let (b_send, b_recv) = SimSession::pair(NetProfile::LAN_CLEAN, 0xB);

    let mut link_a = ClipboardLink::spawn(
        "sim-a",
        a_send,
        Arc::new(a_recv),
        deterministic_payload(LEN, 0xA),
        BulkYieldPolicy::default(),
        Some(feed_a),
    );
    let mut link_b = ClipboardLink::spawn(
        "sim-b",
        Arc::new(b_send),
        Arc::new(b_recv),
        deterministic_payload(LEN, 0xB),
        BulkYieldPolicy::default(),
        None,
    );
    assert_eq!(
        link_a.sender.bulk_yield_policy().mode,
        BulkYieldMode::Enabled
    );
    assert_eq!(
        link_b.sender.bulk_yield_policy().mode,
        BulkYieldMode::Enabled
    );

    let t0 = Instant::now();
    link_a.request();
    link_b.request();
    let (stats_a, stats_b) = tokio::join!(
        async {
            let s = link_a.finish().await;
            (s, t0.elapsed())
        },
        async {
            let s = link_b.finish().await;
            (s, t0.elapsed())
        }
    );
    let _ = stop_a.send(());
    congest.await.unwrap();
    let ((stats_a, wall_a), (stats_b, wall_b)) = (stats_a, stats_b);
    eprintln!("sim A: {stats_a:?} wall={wall_a:?}");
    eprintln!("sim B: {stats_b:?} wall={wall_b:?}");

    // Peer A is paced down to the minimum chunk and still delivers every byte.
    assert!(link_a.sender.total_bulk_yield_events() > 0);
    assert_eq!(stats_a.min_chunk_bytes, MIN_CHUNK);
    assert!(stats_a.chunks_sent >= (LEN / MAX_CHUNK) as u64 * 2);

    // Peer B never yields and keeps full-size chunks.
    assert_eq!(link_b.sender.total_bulk_yield_events(), 0);
    assert_eq!(stats_b.yield_events, 0);
    assert_eq!(stats_b.min_chunk_bytes, MAX_CHUNK);
    assert_eq!(stats_b.max_chunk_bytes, MAX_CHUNK);
    assert_eq!(stats_b.chunks_sent, (LEN / MAX_CHUNK) as u64);

    // ...and finishes significantly faster.
    assert!(
        stats_b.duration_us.saturating_mul(4) < stats_a.duration_us,
        "B {}us vs A {}us",
        stats_b.duration_us,
        stats_a.duration_us
    );
    assert!(wall_b < wall_a, "B {wall_b:?} vs A {wall_a:?}");

    link_a.shutdown().await;
    link_b.shutdown().await;
}

// ---------------------------------------------------------------------------------------------
// Test 3: per-path yielding isolates an unrelated peer (real QUIC PeerSession)
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn per_path_yielding_isolates_unrelated_peer_real_quic() {
    const LEN: usize = 4 * MIB;

    let (a_send, a_recv, endpoints_a) = quic_pair().await;
    let (b_send, b_recv, endpoints_b) = quic_pair().await;

    // Only pair A's sender gets a pressure feed under live ABR stress.
    let feed_a = BulkPressureFeed::new();
    let stop_a = spawn_abr_stress(feed_a.clone(), 12, 18_000);

    let mut link_a = ClipboardLink::spawn(
        "quic-a",
        Arc::new(a_send.clone()),
        Arc::new(a_recv.clone()),
        deterministic_payload(LEN, 0xA),
        BulkYieldPolicy::default(),
        Some(feed_a),
    );
    let mut link_b = ClipboardLink::spawn(
        "quic-b",
        Arc::new(b_send.clone()),
        Arc::new(b_recv.clone()),
        deterministic_payload(LEN, 0xB),
        BulkYieldPolicy::default(),
        None,
    );

    link_a.request();
    link_b.request();
    let (stats_a, stats_b) = tokio::join!(link_a.finish(), link_b.finish());
    let _ = stop_a.send(());
    eprintln!("quic A: {stats_a:?}");
    eprintln!("quic B: {stats_b:?}");

    assert!(link_a.sender.total_bulk_yield_events() > 0);
    assert_eq!(stats_a.min_chunk_bytes, MIN_CHUNK);

    assert_eq!(link_b.sender.total_bulk_yield_events(), 0);
    assert_eq!(stats_b.min_chunk_bytes, MAX_CHUNK);
    assert!(stats_b.duration_us < stats_a.duration_us);

    link_a.shutdown().await;
    link_b.shutdown().await;
    for s in [&a_send, &a_recv, &b_send, &b_recv] {
        s.close();
    }
    for e in [
        &endpoints_a.0,
        &endpoints_a.1,
        &endpoints_b.0,
        &endpoints_b.1,
    ] {
        e.close();
    }
}

// ---------------------------------------------------------------------------------------------
// Test 4: BulkYieldPolicy::disabled() is a clean A/B toggle
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disabled_policy_never_yields_under_pressure() {
    const LEN: usize = MIB;

    // Simulated path under severe pressure from the first chunk.
    let (sim_send, sim_recv) = SimSession::pair(NetProfile::LAN_CLEAN, 0xD);
    sim_send.set_rtt_override(Some(Duration::from_millis(1)));
    sim_send.set_datagram_send_buffer_space(1024);
    let sim_feed = BulkPressureFeed::new();
    let stop_sim = spawn_abr_stress(sim_feed.clone(), 25, 40_000);
    let sim_send = Arc::new(sim_send);
    sim_send.set_rtt_override(Some(Duration::from_millis(30)));
    sim_send.inject_congestion_events(8);
    sim_send.inject_packet_loss(8, 8 * 1200);

    // Real QUIC path under the same ABR stress.
    let (q_send, q_recv, endpoints) = quic_pair().await;
    let quic_feed = BulkPressureFeed::new();
    let stop_quic = spawn_abr_stress(quic_feed.clone(), 25, 40_000);

    let mut sim_link = ClipboardLink::spawn(
        "disabled-sim",
        Arc::clone(&sim_send),
        Arc::new(sim_recv),
        deterministic_payload(LEN, 0xD),
        BulkYieldPolicy::disabled(),
        Some(sim_feed),
    );
    let mut quic_link = ClipboardLink::spawn(
        "disabled-quic",
        Arc::new(q_send.clone()),
        Arc::new(q_recv.clone()),
        deterministic_payload(LEN, 0xE),
        BulkYieldPolicy::for_mode(BulkYieldMode::Disabled),
        Some(quic_feed),
    );
    assert_eq!(
        sim_link.sender.bulk_yield_policy(),
        BulkYieldPolicy::disabled()
    );

    sim_link.request();
    quic_link.request();
    // Keep injecting congestion while the transfers run.
    sim_send.inject_congestion_events(4);
    let (sim_stats, quic_stats) = tokio::join!(sim_link.finish(), quic_link.finish());
    let _ = stop_sim.send(());
    let _ = stop_quic.send(());

    for (name, link, stats) in [
        ("sim", &sim_link, sim_stats),
        ("quic", &quic_link, quic_stats),
    ] {
        assert_eq!(link.sender.total_bulk_yield_events(), 0, "{name} yielded");
        assert_eq!(stats.yield_events, 0, "{name} yielded");
        assert_eq!(stats.total_yield_us, 0, "{name} yielded");
        assert_eq!(stats.min_chunk_bytes, MAX_CHUNK, "{name} shrank chunks");
        assert_eq!(stats.max_chunk_bytes, MAX_CHUNK, "{name} chunk ceiling");
        assert_eq!(stats.chunks_sent, (LEN / MAX_CHUNK) as u64);
    }

    sim_link.shutdown().await;
    quic_link.shutdown().await;
    q_send.close();
    q_recv.close();
    endpoints.0.close();
    endpoints.1.close();
}
